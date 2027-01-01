//! Guided first-run setup wizard (`--setup`), ready-to-paste MCP client configuration
//! (`--print-mcp-config`), and safe 1-click loopback browser launcher (`--open`).
//!
//! Security invariants:
//! - Writes `config.json` atomically with `0600` owner-only permissions (never through symlinks).
//! - Always initializes in safe `fast_hold` mode with `enable_auto_submit = false` and
//!   `mcp_allow_turbo_arm = false`.
//! - Never places any UI or MCP secret token on a subprocess command line (`ps aux` clean).
//! - `--open` writes an ephemeral `0600` local HTML redirect file containing ONLY a single-use,
//!   60-second launch code exchanged via `POST /api/session/exchange`.

use crate::cdp::client::{detect_chrome_binary, CdpClient, ChromeProcess};
use crate::cdp::executor::run_doctor;
use crate::config::{
    write_secure_config, AppConfig, BrowserConfig, ConfigError, ExecutionMode, FeedConfig,
    PurchaseConfig, StorageConfig, UiConfig, WebhookRxConfig, CAP_MAX_CHECKOUT_TOTAL_MINOR,
    CAP_MAX_DAILY_COUNT, CAP_MAX_DAILY_SPEND_MINOR, CAP_MAX_ITEM_PRICE_MINOR,
};
use crate::feed::batch::DiscoveryClient;
use crate::markets::{decimal_to_minor, extract_listing_id, MarketRegistry};
use crate::rules::{RuleDef, RulesConfig};
use crate::store::Store;
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use url::Url;

pub const DEFAULT_VINOTIFY_BASE_URL: &str = "https://vinotify.me";
const DEFAULT_SSE_PATH: &str = "/api/v1/integrations/events/stream";
const DEFAULT_BATCH_PATH: &str = "/api/v1/integrations/events/batch";
pub const DEFAULT_DISCOVERY_PATH: &str = "/api/v1/integrations/discovery/v2";
const DEFAULT_RESELLING_IMPORT_PATH: &str = "/api/v1/integrations/reselling/orders/import";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpClientKind {
    Generic,
    Claude,
    Cursor,
    Codex,
}

#[derive(Debug, Clone)]
pub struct SetupParams {
    pub feed_base_url: String,
    pub bearer_token: String,
    pub markets: Vec<String>,
    pub max_item_price_minor: i64,
    pub max_checkout_total_minor: i64,
    pub max_daily_spend_minor: i64,
    pub max_daily_count: u32,
    pub title_exclude_all: Vec<String>,
    pub chrome_path: Option<String>,
    pub user_data_dir: PathBuf,
    pub debug_port: u16,
    pub db_path: PathBuf,
}

/// Formats integer minor units as human-readable major currency (`5000` -> `"50.00"`).
pub fn format_minor_major(minor: i64) -> String {
    let sign = if minor < 0 { "-" } else { "" };
    let abs = minor.unsigned_abs();
    format!("{sign}{}.{:02}", abs / 100, abs % 100)
}

/// Parses comma- or space-separated Vinted market codes (`"uk, fr"` -> `["UK", "FR"]`),
/// defaulting to `["UK"]` on blank input and validating against `MarketRegistry`.
pub fn parse_market_codes(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    let codes: Vec<String> = if trimmed.is_empty() {
        vec!["UK".to_string()]
    } else {
        let mut out = Vec::new();
        for tok in trimmed.split([',', ' ', ';']) {
            let up = tok.trim().to_ascii_uppercase();
            if !up.is_empty() && !out.contains(&up) {
                out.push(up);
            }
        }
        out
    };
    if codes.is_empty() {
        return Err("enter at least one market code (for example UK, FR, DE)".to_string());
    }
    MarketRegistry::new(&codes, &HashMap::new())
        .map_err(|e| format!("invalid market code: {e}"))?;
    Ok(codes)
}

/// Parses a human currency amount (e.g. `"50"`, `"50.00"`, `"£65.50"`) into exact minor units
/// using integer decimal parsing (zero float rounding) and enforces `min_minor..=max_minor`.
pub fn parse_major_currency_to_minor(
    raw: &str,
    default_minor: i64,
    min_minor: i64,
    max_minor: i64,
) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default_minor);
    }
    let cleaned = trimmed
        .trim_start_matches(['£', '€', '$', ' '])
        .trim_end_matches(['£', '€', '$', ' ']);
    let minor = decimal_to_minor(cleaned)
        .ok_or_else(|| format!("could not parse amount '{trimmed}' (example: 50 or 50.00)"))?;
    if minor < min_minor || minor > max_minor {
        return Err(format!(
            "amount must be between {} and {}",
            format_minor_major(min_minor),
            format_minor_major(max_minor)
        ));
    }
    Ok(minor)
}

/// Parses comma-separated title exclusion words (`"none"` clears the list; empty keeps defaults).
pub fn parse_exclude_words(raw: &str, defaults: &[&str]) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return defaults.iter().map(|s| (*s).to_string()).collect();
    }
    if trimmed.eq_ignore_ascii_case("none") || trimmed == "-" {
        return Vec::new();
    }
    let mut out = Vec::new();
    for piece in trimmed.split(',') {
        let w = piece.trim();
        if !w.is_empty() && !out.iter().any(|existing: &String| existing.eq_ignore_ascii_case(w)) {
            out.push(w.to_string());
        }
    }
    out
}

/// Builds a safe, validated `AppConfig` from guided setup answers.
/// Always defaults to `fast_hold`, `enable_auto_submit = false`, and match-all Vinotify searches.
pub fn build_guided_config(params: SetupParams) -> Result<AppConfig, ConfigError> {
    let cfg = AppConfig {
        feed: FeedConfig {
            base_url: params.feed_base_url,
            bearer_token: params.bearer_token,
            sse_path: DEFAULT_SSE_PATH.to_string(),
            batch_path: DEFAULT_BATCH_PATH.to_string(),
            discovery_path: DEFAULT_DISCOVERY_PATH.to_string(),
            reselling_import_path: DEFAULT_RESELLING_IMPORT_PATH.to_string(),
            enable_reselling_export: false,
            long_poll_seconds: 25,
            discovery_refresh_seconds: 60,
            search_allowlist: vec![],
            webhook_rx: WebhookRxConfig::default(),
        },
        purchase: PurchaseConfig {
            markets: params.markets,
            mode: ExecutionMode::FastHold,
            max_item_price_minor: params.max_item_price_minor,
            max_checkout_total_minor: params.max_checkout_total_minor,
            max_daily_spend_minor: params.max_daily_spend_minor,
            max_daily_count: params.max_daily_count,
            max_hourly_checkouts: 20,
            min_seconds_between_attempts: 10,
            max_consecutive_failures: 5,
            max_event_age_ms: 120_000,
            arm_duration_seconds: 1_800,
            max_active_holds: 6,
            hold_ttl_seconds: 300,
            hide_reposts_window_seconds: 600,
            enable_auto_submit: false,
            enable_direct_session: false,
            rules: RulesConfig {
                defaults: RuleDef {
                    title_exclude_all: params.title_exclude_all,
                    ..RuleDef::default()
                },
                searches: HashMap::new(),
            },
            market_labels: HashMap::new(),
        },
        browser: BrowserConfig {
            chrome_path: params.chrome_path,
            user_data_dir: params.user_data_dir,
            debug_port: params.debug_port,
            ..BrowserConfig::default()
        },
        ui: UiConfig::default(),
        storage: StorageConfig {
            db_path: params.db_path,
        },
    };
    cfg.validate()?;
    Ok(cfg)
}

/// Renders ready-to-paste MCP client configuration with exact absolute paths.
pub fn render_mcp_client_config(
    client: McpClientKind,
    binary_path: &Path,
    config_path: &Path,
) -> String {
    let bin = binary_path.display().to_string();
    let cfg = config_path.display().to_string();
    match client {
        McpClientKind::Codex => {
            let esc = |s: &str| serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""));
            format!(
                "[mcp_servers.magpie-v2]\ncommand = {}\nargs = [\"--config\", {}, \"--mcp-stdio\"]\n",
                esc(&bin),
                esc(&cfg)
            )
        }
        McpClientKind::Generic | McpClientKind::Claude | McpClientKind::Cursor => {
            let obj = serde_json::json!({
                "mcpServers": {
                    "magpie-v2": {
                        "command": bin,
                        "args": ["--config", cfg, "--mcp-stdio"]
                    }
                }
            });
            serde_json::to_string_pretty(&obj).unwrap_or_default()
        }
    }
}

/// Resolves an absolute path cleanly even when the target file does not exist yet.
pub fn resolve_absolute_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(path)
}

/// RAII cleanup guard for an ephemeral `0600` local browser launch redirect file.
pub struct EphemeralLauncherGuard {
    path: PathBuf,
}

impl EphemeralLauncherGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralLauncherGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_file() {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

fn validate_loopback_http_ui_url(ui_url: &str) -> Result<String, ConfigError> {
    let parsed = Url::parse(ui_url)
        .map_err(|_| ConfigError::Validation("UI launch URL must be a valid URL".to_string()))?;
    let host_ok = parsed
        .host_str()
        .map(|h| {
            let clean = h.trim_start_matches('[').trim_end_matches(']');
            clean.eq_ignore_ascii_case("localhost")
                || clean
                    .parse::<IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    if parsed.scheme() != "http"
        || !host_ok
        || parsed.port().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ConfigError::Validation(
            "UI launch URL must be a loopback http://host:port URL".to_string(),
        ));
    }
    Ok(format!(
        "http://{}:{}",
        parsed.host_str().unwrap_or("127.0.0.1"),
        parsed.port().unwrap_or(43121)
    ))
}

/// Writes an owner-only (`0600`) ephemeral HTML file that redirects the user's browser to
/// `http://<loopback>:<port>/#launch=<one_time_code>` without placing ANY secret in `ps aux` argv.
pub fn write_ephemeral_ui_launcher(
    dir: &Path,
    ui_url: &str,
    launch_code: &str,
) -> Result<EphemeralLauncherGuard, ConfigError> {
    let base_url = validate_loopback_http_ui_url(ui_url)?;
    if launch_code.len() != 64 || !launch_code.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ConfigError::Validation(
            "launch code must be a 64-character hex string".to_string(),
        ));
    }
    let raw_parent = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let parent: PathBuf = raw_parent.components().collect();
    if let Ok(meta) = fs::symlink_metadata(&parent) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(ConfigError::Validation(format!(
                "refusing to write UI launcher in non-directory/symlink {}",
                dir.display()
            )));
        }
    }
    fs::create_dir_all(&parent).map_err(|source| ConfigError::Io {
        path: parent.display().to_string(),
        source,
    })?;
    let parent_meta = fs::symlink_metadata(&parent).map_err(|source| ConfigError::Io {
        path: parent.display().to_string(),
        source,
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(ConfigError::Validation(format!(
            "refusing to write UI launcher in non-directory/symlink {}",
            dir.display()
        )));
    }
    let target_url = format!("{base_url}/#launch={launch_code}");
    let html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<title>Opening Magpie v2 Control UI...</title>\n</head>\n<body>\n<script>window.location.replace({target_json});</script>\n<noscript>Open {base_url} and unlock with your local token file.</noscript>\n</body>\n</html>\n",
        target_json = serde_json::to_string(&target_url)?,
    );
    let file_path = parent.join(format!(".magpie-v2-open-{}.html", uuid::Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&file_path)
            .map_err(|source| ConfigError::Io {
                path: file_path.display().to_string(),
                source,
            })?;
        if let Err(source) = f.write_all(html.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&file_path);
            return Err(ConfigError::Io {
                path: file_path.display().to_string(),
                source,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&file_path)
            .map_err(|source| ConfigError::Io {
                path: file_path.display().to_string(),
                source,
            })?;
        if let Err(source) = f.write_all(html.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&file_path);
            return Err(ConfigError::Io {
                path: file_path.display().to_string(),
                source,
            });
        }
    }
    Ok(EphemeralLauncherGuard { path: file_path })
}

/// Opens a local file path in the user's default browser without passing any secret in argv.
/// Canonicalizes the path, guards options with `--` on macOS, and resolves the absolute
/// `%SystemRoot%\System32\rundll32.exe` path on Windows to prevent current-directory hijacking.
pub fn open_path_in_browser(path: &Path) -> Result<(), String> {
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("failed to canonicalize launcher path {}: {e}", path.display()))?;
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("/usr/bin/open");
        c.arg("--").arg(&canon);
        c
    };
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(&canon);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        // Resolve absolute %SystemRoot%\System32\rundll32.exe (never unqualified name or cmd.exe).
        let sys_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .ok_or_else(|| "SystemRoot environment variable is unavailable".to_string())?;
        let rundll = sys_root.join("System32").join("rundll32.exe");
        let meta = fs::symlink_metadata(&rundll)
            .map_err(|e| format!("cannot inspect {}: {e}", rundll.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing non-regular browser helper {}",
                rundll.display()
            ));
        }
        let mut c = Command::new(&rundll);
        c.arg("url.dll,FileProtocolHandler").arg(&canon);
        c
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = canon;
        return Err("browser launch is unsupported on this OS".to_string());
    }
    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to launch system browser: {e}"))
    }
}

fn prompt_line(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut buf = String::new();
    let n = io::stdin().read_line(&mut buf)?;
    if n == 0 {
        bail!("setup cancelled (end of input)");
    }
    Ok(buf.trim().to_string())
}

pub(crate) fn mask_token(tok: &str) -> String {
    let chars: Vec<char> = tok.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail}")
}

fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    loop {
        let ans = prompt_line(&format!("{label} {hint}: "))?;
        let low = ans.to_ascii_lowercase();
        if low.is_empty() {
            return Ok(default_yes);
        }
        if matches!(low.as_str(), "y" | "yes") {
            return Ok(true);
        }
        if matches!(low.as_str(), "n" | "no") {
            return Ok(false);
        }
        println!("Please answer y or n.");
    }
}

/// Runs the guided first-run setup wizard (`magpie-v2 --setup`).
pub async fn run_interactive_setup(
    config_path: &Path,
    cdp_port_override: Option<u16>,
    user_data_dir_override: Option<PathBuf>,
) -> Result<()> {
    println!("=== Magpie v2 Guided Setup ===");
    println!("Config file: {}\n", config_path.display());

    if let Ok(meta) = fs::symlink_metadata(config_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            bail!(
                "refusing setup: {} must be a regular non-symlink file path",
                config_path.display()
            );
        }
        let overwrite = prompt_yes_no(
            &format!("{} already exists. Overwrite it?", config_path.display()),
            false,
        )?;
        if !overwrite {
            println!("Setup cancelled. Existing config was not changed.");
            return Ok(());
        }
    }

    // 1. Detect Chrome / Chromium
    let detected_chrome = detect_chrome_binary(None);
    let chrome_path = match detected_chrome {
        Some(path) => {
            println!("Chrome detected: {path}");
            None
        }
        None => {
            println!("Chrome was not detected in default system paths.");
            let custom = prompt_line("Chrome binary path (leave blank to set later): ")?;
            (!custom.is_empty()).then_some(custom)
        }
    };

    // 2. Vinotify feed URL & Integration Token (optional connection check)
    let env_url = std::env::var("MAGPIE_FEED_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_VINOTIFY_BASE_URL.to_string());
    crate::feed::resolve_same_origin_feed_url(&env_url, DEFAULT_DISCOVERY_PATH)
        .map_err(|e| anyhow::anyhow!("invalid MAGPIE_FEED_URL '{env_url}': {e}"))?;
    let env_token = std::env::var("MAGPIE_FEED_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    println!("\nGet a read-only Integration API token (vni_...) from your Vinotify account settings.");
    let bearer_token = loop {
        let candidate = if let Some(ref existing) = env_token {
            let input = prompt_line(&format!(
                "Vinotify token (press Enter to use MAGPIE_FEED_TOKEN {}): ",
                mask_token(existing)
            ))?;
            if input.is_empty() {
                existing.clone()
            } else {
                input
            }
        } else {
            prompt_line("Paste your Vinotify token (vni_...): ")?
        };
        if candidate.is_empty() {
            println!("Token cannot be empty.");
            continue;
        }
        let check_now = prompt_yes_no(
            &format!("Check this token with {env_url}{DEFAULT_DISCOVERY_PATH} now?"),
            false,
        )?;
        if !check_now {
            break candidate;
        }
        println!("Checking {env_url}{DEFAULT_DISCOVERY_PATH} ...");
        match DiscoveryClient::new(&env_url, &candidate, DEFAULT_DISCOVERY_PATH) {
            Ok(client) => match client.discover(&[]).await {
                Ok(disc) => {
                    println!(
                        "Connected! Found {} active search(es) on your Vinotify account.",
                        disc.searches.len()
                    );
                    for s in disc.searches.iter().take(5) {
                        println!(
                            "  - search #{}: {}",
                            s.id,
                            s.name.as_deref().unwrap_or("(unnamed)")
                        );
                    }
                    if disc.searches.len() > 5 {
                        println!("  ... and {} more", disc.searches.len() - 5);
                    }
                    break candidate;
                }
                Err(e) => {
                    println!("Connection check failed: {e}");
                    let choice =
                        prompt_line("Type [r] retry token, [s] save anyway, or [q] quit [r]: ")?;
                    match choice.to_ascii_lowercase().as_str() {
                        "s" => break candidate,
                        "q" => bail!("setup cancelled"),
                        _ => continue,
                    }
                }
            },
            Err(e) => {
                println!("Invalid feed URL or client config: {e}");
                bail!("setup failed");
            }
        }
    };

    // 3. Markets
    println!();
    let markets = loop {
        let raw = prompt_line("Vinted market(s) (comma-separated, e.g. UK, FR, DE) [UK]: ")?;
        match parse_market_codes(&raw) {
            Ok(codes) => break codes,
            Err(msg) => println!("{msg}"),
        }
    };
    let registry = MarketRegistry::new(&markets, &HashMap::new())?;
    let primary_cur = registry
        .profiles()
        .first()
        .map(|p| p.currency.as_str())
        .unwrap_or("GBP");
    println!(
        "Selected market(s): {} (primary currency: {primary_cur})\n",
        markets.join(", ")
    );

    // 4. Spend caps in human currency
    println!("Set safety spend limits in {primary_cur} (press Enter to accept defaults):");
    let max_item = loop {
        let raw = prompt_line(&format!("  Max item price ({primary_cur}) [50.00]: "))?;
        match parse_major_currency_to_minor(&raw, 5_000, 1, CAP_MAX_ITEM_PRICE_MINOR) {
            Ok(v) => break v,
            Err(e) => println!("  {e}"),
        }
    };
    let default_checkout = (max_item.saturating_add(1_500)).min(CAP_MAX_CHECKOUT_TOTAL_MINOR);
    let max_checkout = loop {
        let raw = prompt_line(&format!(
            "  Max checkout total incl. shipping & fee ({primary_cur}) [{}]: ",
            format_minor_major(default_checkout)
        ))?;
        match parse_major_currency_to_minor(
            &raw,
            default_checkout,
            max_item,
            CAP_MAX_CHECKOUT_TOTAL_MINOR,
        ) {
            Ok(v) => break v,
            Err(e) => println!("  {e}"),
        }
    };
    let default_daily = (max_checkout.saturating_mul(4)).clamp(20_000, CAP_MAX_DAILY_SPEND_MINOR);
    let max_daily = loop {
        let raw = prompt_line(&format!(
            "  Max daily spend ({primary_cur}) [{}]: ",
            format_minor_major(default_daily)
        ))?;
        match parse_major_currency_to_minor(
            &raw,
            default_daily,
            max_checkout,
            CAP_MAX_DAILY_SPEND_MINOR,
        ) {
            Ok(v) => break v,
            Err(e) => println!("  {e}"),
        }
    };
    let max_daily_count = loop {
        let raw = prompt_line("  Max daily orders [5]: ")?;
        if raw.is_empty() {
            break 5u32;
        }
        match raw.parse::<u32>() {
            Ok(n) if (1..=CAP_MAX_DAILY_COUNT).contains(&n) => break n,
            _ => println!("  Enter a whole number between 1 and {CAP_MAX_DAILY_COUNT}."),
        }
    };

    // 5. Simple exclusion words (defaults match all Vinotify searches cleanly!)
    let default_excludes = ["fake", "replica", "damaged", "ripped"];
    let raw_excl = prompt_line(
        "Title words to block (comma-separated, or 'none') [fake, replica, damaged, ripped]: ",
    )?;
    let title_exclude_all = parse_exclude_words(&raw_excl, &default_excludes);

    let abs_config_path = resolve_absolute_path(config_path);
    let base_dir = abs_config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let user_data_dir = user_data_dir_override
        .map(|p| resolve_absolute_path(&p))
        .unwrap_or_else(|| base_dir.join(".magpie-v2-chrome-profile"));
    let db_path = base_dir.join("magpie-v2.sqlite3");
    let debug_port = cdp_port_override.unwrap_or(9222);

    let config = build_guided_config(SetupParams {
        feed_base_url: env_url,
        bearer_token,
        markets: markets.clone(),
        max_item_price_minor: max_item,
        max_checkout_total_minor: max_checkout,
        max_daily_spend_minor: max_daily,
        max_daily_count,
        title_exclude_all,
        chrome_path,
        user_data_dir,
        debug_port,
        db_path,
    })
    .context("guided config validation failed")?;

    write_secure_config(config_path, &config)
        .with_context(|| format!("failed to write 0600 config to {}", config_path.display()))?;
    println!(
        "\nSaved owner-only (0600) config to {} (mode=fast_hold, auto_submit=false).",
        config_path.display()
    );

    // 6. Optional inline Vinted login + live doctor in one shared Chrome session
    let primary_market = registry
        .profiles()
        .first()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("no markets configured"))?;
    if prompt_yes_no(
        &format!(
            "Launch Chrome now to sign in to {} ({})?",
            primary_market.code, primary_market.origin
        ),
        true,
    )? {
        let chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
        let cdp = CdpClient::connect(&chrome.ws_url).await?;
        let tid = cdp
            .create_target(&format!("{}/", primary_market.origin), false)
            .await?;
        let _ = cdp.activate_target(&tid).await;
        println!(
            "Opened {} in dedicated Chrome profile ({}).",
            primary_market.origin,
            config.browser.user_data_dir.display()
        );
        println!("Sign in to Vinted, verify your address and card, and check balance is off.");
        let _ = prompt_line("Press Enter here after signing in: ")?;

        let doc_url = prompt_line(&format!(
            "Optional: paste a live {} /items/<id> URL to run doctor now (Enter to skip): ",
            primary_market.origin
        ))?;
        if !doc_url.is_empty() {
            match (registry.profile_for_url(&doc_url), extract_listing_id(&doc_url)) {
                (Some(prof), Some(item_id)) => {
                    let (store, _lock) = Store::open_locked(&config.storage.db_path)
                        .context("failed to lock database for doctor")?;
                    match store.count_unsettled_payments() {
                        Ok(0) => {}
                        Ok(n) => {
                            println!("Refusing doctor: {n} unsettled payment(s) require reconciliation first.");
                            return Ok(());
                        }
                        Err(e) => {
                            bail!("refusing doctor: failed to verify unsettled payments ({e})");
                        }
                    }
                    let report = run_doctor(
                        &cdp,
                        prof,
                        &doc_url,
                        &item_id,
                        config.browser.nav_timeout_ms,
                    )
                    .await;
                    println!("=== Doctor Report [market={}] ===", report.market);
                    for step in &report.steps {
                        println!(
                            "  [{}] ({}) {}: {}",
                            if step.ok { "OK" } else { "FAIL" },
                            step.scope,
                            step.id,
                            step.detail
                        );
                    }
                    if let Some(pass) = &report.pass {
                        let key = config.doctor_profile_key();
                        store.record_doctor_pass_for_profile(&key, pass)?;
                        println!(
                            "Saved doctor proof: hold_passed={}, pay_passed={}",
                            pass.hold_passed, pass.pay_passed
                        );
                    }
                }
                _ => {
                    println!(
                        "Skipped doctor: URL must be a direct {}/items/<id> link.",
                        primary_market.origin
                    );
                }
            }
        }
    }

    println!("\n=== Setup Complete ===");
    println!("Start Magpie v2 and open the unlocked Control UI in one step:");
    println!("  magpie-v2 --config {} --open", config_path.display());
    println!("Print ready-to-paste MCP config for Claude/Cursor/Codex:");
    println!("  magpie-v2 --config {} --print-mcp-config", config_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_markets_and_major_currency_without_float_rounding() {
        assert_eq!(parse_market_codes("").unwrap(), vec!["UK"]);
        assert_eq!(parse_market_codes("uk, fr; de").unwrap(), vec!["UK", "FR", "DE"]);
        assert!(parse_market_codes("NOPE").is_err());

        assert_eq!(parse_major_currency_to_minor("", 5_000, 1, 50_000).unwrap(), 5_000);
        assert_eq!(parse_major_currency_to_minor("£49.99", 5_000, 1, 50_000).unwrap(), 4_999);
        assert_eq!(parse_major_currency_to_minor("65", 5_000, 1, 75_000).unwrap(), 6_500);
        assert!(parse_major_currency_to_minor("9999", 5_000, 1, 50_000).is_err());
        assert!(parse_major_currency_to_minor("-5", 5_000, 1, 50_000).is_err());

        assert_eq!(
            parse_exclude_words("", &["fake", "replica"]),
            vec!["fake", "replica"]
        );
        assert!(parse_exclude_words("none", &["fake"]).is_empty());
        assert_eq!(
            parse_exclude_words("fake, Fake, damaged", &[]),
            vec!["fake", "damaged"]
        );
    }

    #[test]
    fn builds_safe_guided_config_and_renders_mcp_configs() {
        let dir = std::env::temp_dir().join(format!("magpie_setup_t_{}", uuid::Uuid::new_v4()));
        let cfg = build_guided_config(SetupParams {
            feed_base_url: "https://vinotify.me".to_string(),
            bearer_token: "vni_test_token_1234567890".to_string(),
            markets: vec!["UK".to_string()],
            max_item_price_minor: 5_000,
            max_checkout_total_minor: 6_500,
            max_daily_spend_minor: 20_000,
            max_daily_count: 5,
            title_exclude_all: vec!["fake".to_string()],
            chrome_path: None,
            user_data_dir: dir.join(".magpie-v2-chrome-profile"),
            debug_port: 9222,
            db_path: dir.join("magpie-v2.sqlite3"),
        })
        .unwrap();
        assert_eq!(cfg.purchase.mode, ExecutionMode::FastHold);
        assert!(!cfg.purchase.enable_auto_submit);
        assert!(!cfg.ui.mcp_allow_turbo_arm);
        assert!(cfg.purchase.rules.defaults.brands.is_empty());

        let json_out = render_mcp_client_config(
            McpClientKind::Claude,
            Path::new("/usr/local/bin/magpie-v2"),
            Path::new("/home/user/config.json"),
        );
        let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["mcpServers"]["magpie-v2"]["command"], "/usr/local/bin/magpie-v2");
        assert_eq!(parsed["mcpServers"]["magpie-v2"]["args"][2], "--mcp-stdio");

        let toml_out = render_mcp_client_config(
            McpClientKind::Codex,
            Path::new("/usr/local/bin/magpie-v2"),
            Path::new("/home/user/config.json"),
        );
        assert!(toml_out.contains("[mcp_servers.magpie-v2]"));
        assert!(toml_out.contains("--mcp-stdio"));
    }

    #[test]
    fn ephemeral_ui_launcher_enforces_loopback_hex_0600_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("magpie_launch_t_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let good_code = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        assert!(write_ephemeral_ui_launcher(&dir, "https://evil.example:43121", good_code).is_err());
        assert!(write_ephemeral_ui_launcher(&dir, "http://127.0.0.1:43121", "not-hex").is_err());

        let guard = write_ephemeral_ui_launcher(&dir, "http://127.0.0.1:43121", good_code).unwrap();
        let p = guard.path().to_path_buf();
        assert!(p.exists());
        let body = fs::read_to_string(&p).unwrap();
        assert!(body.contains(&format!("http://127.0.0.1:43121/#launch={good_code}")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        drop(guard);
        assert!(!p.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
