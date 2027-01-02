//! Magpie v2 CLI entrypoint.
//!
//! Hardened startup & runtime lifecycle:
//! - Startup crash recovery (`store.recover_incomplete_pay_claims()` -> `unknown_reconcile`).
//! - Dedicated `ctrl_c()` panic watcher spawned BEFORE the main loop so Ctrl+C during an
//!   in-flight checkout immediately sets the `AtomicBool` panic stop & triggers shutdown.
//! - CDP disconnect monitor immediately disarms and cleanly shuts down if Chrome drops.
//! - Zero-DB `orch.current_mode_and_epoch()` passed into `handle_feed_message_with_mode`
//!   preventing `FastHold -> TurboAutoPay` concurrency races.

use anyhow::{bail, Context, Result};
use clap::Parser;
use magpie_v2::benchmark::{print_benchmark_table, run_synthetic_benchmark};
use magpie_v2::cdp::client::{CdpClient, ChromeProcess};
use magpie_v2::cdp::direct_session::run_doctor_capture;
use magpie_v2::cdp::executor::run_doctor;
use magpie_v2::cdp::probes::probe_fingerprint;
use magpie_v2::config::{
    read_secure_token_file, resolve_env_mcp_token, resolve_mcp_token_path, resolve_ui_token_path,
    AppConfig, ExecutionMode,
};
use magpie_v2::markets::{extract_listing_id, TOOL_VERSION};
use magpie_v2::mcp::run_mcp_stdio_bridge;
use magpie_v2::rules::CompiledEngine;
use magpie_v2::runtime::{run_live_runtime, RuntimeOptions};
use magpie_v2::setup::{
    render_mcp_client_config, resolve_absolute_path, run_interactive_setup, McpClientKind,
};
use magpie_v2::setup_ui::{run_browser_setup, SetupOutcome};
use magpie_v2::store::Store;
use std::io::Write;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "magpie-v2",
    version = TOOL_VERSION,
    about = "Ultra-low-latency Rust Vinted sniper & purchasing companion"
)]
struct Cli {
    /// Path to owner-only (0600) JSON configuration file.
    #[arg(long, default_value = "config.json")]
    config: PathBuf,

    /// Select a named local Chrome profile defined in `browser.profiles`.
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Override loopback Chrome DevTools port (`127.0.0.1:<PORT>`, >= 1024).
    #[arg(long, value_name = "PORT")]
    cdp_port: Option<u16>,

    /// Override local Chrome `user-data-dir` path for this run.
    #[arg(long, value_name = "DIR")]
    user_data_dir: Option<PathBuf>,

    /// Open the local browser GUI setup wizard (`127.0.0.1`) to create an owner-only (0600)
    /// `config.json`, optionally check your Vinotify token, sign in to Vinted, and run `doctor`.
    #[arg(long)]
    setup: bool,

    /// Run the terminal-only guided setup wizard instead of the browser GUI setup page.
    #[arg(long)]
    setup_cli: bool,

    /// Automatically open the unlocked Control UI in your browser on startup (uses a single-use
    /// 60-second launch code via an ephemeral 0600 redirect file; zero tokens on command lines).
    #[arg(long)]
    open: bool,

    /// Force generation of fresh local API and MCP token files on startup (invalidating older browser cookies).
    #[arg(long)]
    rotate_tokens: bool,

    /// Print ready-to-paste MCP client configuration (Claude, Cursor, Codex, or generic) and exit.
    #[arg(long)]
    print_mcp_config: bool,

    /// Target client format for `--print-mcp-config` (`generic`, `claude`, `cursor`, `codex`).
    #[arg(long, value_enum, default_value_t = McpClientKind::Generic)]
    mcp_client: McpClientKind,

    /// Validate config permissions, hard limits, profiles, markets, and rules, then exit.
    #[arg(long)]
    check_config: bool,

    /// Launch visible Chrome on a market origin so you can sign in to Vinted manually.
    #[arg(long, value_name = "MARKET", num_args = 0..=1, default_missing_value = "")]
    login: Option<String>,

    /// Run forced-practice live `doctor` check on a Vinted item URL (never clicks Pay).
    #[arg(long, value_name = "ITEM_URL")]
    doctor: Option<String>,

    /// Close Chrome immediately after `--doctor` completes (default keeps Chrome open until Enter).
    #[arg(long)]
    close: bool,

    /// Capture same-origin checkout API endpoints over CDP for a market (no cookies/secrets).
    #[arg(long, value_name = "MARKET")]
    doctor_capture: Option<String>,

    /// Duration in seconds for `--doctor-capture` recording window.
    #[arg(long, default_value_t = 30)]
    capture_seconds: u64,

    /// Run the built-in local synthetic latency benchmark (mock SSE + mock CDP).
    #[arg(long)]
    benchmark: bool,

    /// Number of events per mode in `--benchmark` (capped at 20 for TurboAutoPay daily count ceiling).
    #[arg(long, default_value_t = 20)]
    iterations: usize,

    /// Run as a loopback-only MCP stdio bridge forwarding JSON-RPC 2.0 stdin/stdout to a running daemon's `POST /mcp`.
    #[arg(long)]
    mcp_stdio: bool,

    /// Optional loopback MCP endpoint URL override for `--mcp-stdio` (defaults to `http://{ui.bind_host}:{ui.port}/mcp`).
    #[arg(long, value_name = "URL")]
    mcp_url: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("magpie_v2=info")),
        )
        .init();

    let cli = Cli::parse();

    if cli.print_mcp_config {
        let exe_path = std::env::current_exe()
            .map(|p| resolve_absolute_path(&p))
            .unwrap_or_else(|_| PathBuf::from("magpie-v2"));
        let cfg_path = resolve_absolute_path(&cli.config);
        println!(
            "{}",
            render_mcp_client_config(cli.mcp_client, &exe_path, &cfg_path)
        );
        return Ok(());
    }

    if cli.setup_cli {
        return run_interactive_setup(&cli.config, cli.cdp_port, cli.user_data_dir.clone()).await;
    }

    let mut auto_open_ui = cli.open;
    if cli.setup {
        match run_browser_setup(&cli.config, cli.cdp_port, cli.user_data_dir.clone()).await? {
            SetupOutcome::Exit => return Ok(()),
            SetupOutcome::StartRuntime => {
                auto_open_ui = true;
            }
        }
    }

    if cli.mcp_stdio {
        let env_token = resolve_env_mcp_token().context("invalid MAGPIE_MCP_TOKEN")?;
        let (mcp_url, token) = if let (Some(url), Some(tok)) = (cli.mcp_url.clone(), env_token.clone()) {
            (url, tok)
        } else {
            let config = AppConfig::load_from_path(&cli.config)
                .with_context(|| format!("failed to load config from {}", cli.config.display()))?;
            if !config.ui.mcp_enabled {
                bail!("ui.mcp_enabled is false in {}", cli.config.display());
            }
            let url = cli.mcp_url.unwrap_or_else(|| {
                let host = if config.ui.bind_host.contains(':')
                    && !config.ui.bind_host.starts_with('[')
                {
                    format!("[{}]", config.ui.bind_host)
                } else {
                    config.ui.bind_host.clone()
                };
                format!("http://{host}:{}/mcp", config.ui.port)
            });
            let tok = match env_token {
                Some(t) => t,
                None => {
                    let token_path = resolve_mcp_token_path(&config);
                    read_secure_token_file(&token_path).with_context(|| {
                        format!(
                            "failed to read scoped MCP token from {} (is the magpie-v2 daemon running?)",
                            token_path.display()
                        )
                    })?
                }
            };
            (url, tok)
        };
        return run_mcp_stdio_bridge(&mcp_url, &token).await;
    }

    if cli.benchmark {
        let fast_hold = run_synthetic_benchmark(ExecutionMode::FastHold, cli.iterations).await?;
        print_benchmark_table(&fast_hold);

        let pay_iters = cli.iterations.min(20);
        let turbo_pay = run_synthetic_benchmark(ExecutionMode::TurboAutoPay, pay_iters).await?;
        print_benchmark_table(&turbo_pay);
        return Ok(());
    }

    if let Ok(meta) = std::fs::symlink_metadata(&cli.config) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            bail!(
                "config path {} must be a regular non-symlink file",
                cli.config.display()
            );
        }
    }

    if !cli.config.exists() {
        if cli.check_config
            || cli.login.is_some()
            || cli.doctor.is_some()
            || cli.doctor_capture.is_some()
        {
            bail!(
                "config file {} not found; run 'magpie-v2 --setup' to create it",
                cli.config.display()
            );
        }
        match run_browser_setup(&cli.config, cli.cdp_port, cli.user_data_dir.clone()).await? {
            SetupOutcome::Exit => return Ok(()),
            SetupOutcome::StartRuntime => {
                auto_open_ui = true;
            }
        }
    }

    // One-shot CLI modes (--check-config, --login, --doctor, --doctor-capture)
    if cli.check_config
        || cli.login.is_some()
        || cli.doctor.is_some()
        || cli.doctor_capture.is_some()
    {
        let mut config = AppConfig::load_from_path(&cli.config)
            .with_context(|| format!("failed to load config from {}", cli.config.display()))?;
        let active_profile = config
            .apply_profile_overrides(
                cli.profile.as_deref(),
                cli.cdp_port,
                cli.user_data_dir.clone(),
            )
            .context("failed to apply local browser profile / CDP overrides")?;
        let registry = config.build_market_registry()?;
        let _compiled_rules =
            CompiledEngine::compile(&config.purchase, &config.feed.search_allowlist, &registry)?;

        if cli.check_config {
            println!(
                "OK: magpie-v2 v{} config valid (probe_fingerprint={})",
                TOOL_VERSION,
                probe_fingerprint()
            );
            println!(
                "  profile      : {} (127.0.0.1:{}, dir={})",
                active_profile,
                config.browser.debug_port,
                config.browser.user_data_dir.display()
            );
            println!("  markets      : {}", registry.codes().join(", "));
            println!("  mode         : {}", config.purchase.mode.as_str());
            println!(
                "  caps (minor) : item={}, checkout={}, daily={} (max {} orders, {}/hr)",
                config.purchase.max_item_price_minor,
                config.purchase.max_checkout_total_minor,
                config.purchase.max_daily_spend_minor,
                config.purchase.max_daily_count,
                config.purchase.max_hourly_checkouts
            );
            println!(
                "  3ds ux       : {:?}, audio_chime={}",
                config.browser.three_ds_action, config.ui.three_ds_audio_chime
            );
            println!(
                "  reselling    : export_enabled={} ({})",
                config.feed.enable_reselling_export, config.feed.reselling_import_path
            );
            println!("  ui bind      : http://{}:{}", config.ui.bind_host, config.ui.port);
            println!(
                "  local api    : token_file={}",
                resolve_ui_token_path(&config).display()
            );
            println!(
                "  local mcp    : enabled={}, allow_turbo_arm={}, mcp_token_file={}",
                config.ui.mcp_enabled,
                config.ui.mcp_allow_turbo_arm,
                resolve_mcp_token_path(&config).display()
            );
            return Ok(());
        }

        if let Some(market_arg) = cli.login {
            let profile = if market_arg.trim().is_empty() {
                registry
                    .profiles()
                    .first()
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("no markets configured"))?
            } else {
                registry
                    .profile(&market_arg)
                    .ok_or_else(|| anyhow::anyhow!("market {market_arg} is not bound in config"))?
            };
            let chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
            let cdp = CdpClient::connect(&chrome.ws_url).await?;
            let tid = cdp
                .create_target(&format!("{}/", profile.origin), false)
                .await?;
            let _ = cdp.activate_target(&tid).await;
            println!(
                "Opened {} in visible local Chrome (profile='{}', dir={}).",
                profile.origin,
                active_profile,
                config.browser.user_data_dir.display()
            );
            println!("Sign in to Vinted and verify your delivery address and card in Chrome.");
            print!("Press Enter here when finished to close Chrome cleanly (or Ctrl+C to leave Chrome open): ");
            let _ = std::io::stdout().flush();
            let enter_task = tokio::task::spawn_blocking(|| {
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
            });
            tokio::select! {
                _ = enter_task => {}
                _ = tokio::signal::ctrl_c() => {
                    chrome.set_keep_open(true);
                    println!("\nLeaving Chrome open.");
                }
            }
            return Ok(());
        }

        let (store, _db_lock) = Store::open_locked(&config.storage.db_path)
            .context("failed to acquire exclusive Magpie v2 runtime lock; stop any running instance first")?;
        let recovered = store.recover_incomplete_pay_claims()?;
        if recovered > 0 {
            tracing::warn!(
                recovered,
                "recovered incomplete pay_claimed rows to unknown_reconcile on startup"
            );
        }

        if let Some(item_url) = cli.doctor {
            let unsettled = store.count_unsettled_payments()?;
            if unsettled > 0 {
                bail!(
                    "refusing --doctor while {unsettled} unsettled payment(s) need reconciliation in the Control UI"
                );
            }
            let profile = registry.profile_for_url(&item_url).ok_or_else(|| {
                anyhow::anyhow!(
                    "URL does not match any bound market origin ({})",
                    registry.origins().join(", ")
                )
            })?;
            let item_id = extract_listing_id(&item_url)
                .ok_or_else(|| anyhow::anyhow!("URL must be a direct Vinted /items/<id> link"))?;

            let chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
            let cdp = CdpClient::connect(&chrome.ws_url).await?;
            let report = run_doctor(
                &cdp,
                profile,
                &item_url,
                &item_id,
                config.browser.nav_timeout_ms,
            )
            .await;

            println!("=== Doctor Report [market={}, profile={}] ===", report.market, active_profile);
            for step in &report.steps {
                println!(
                    "  [{}] ({}) {}: {}",
                    if step.ok { "OK" } else { "FAIL" },
                    step.scope,
                    step.id,
                    step.detail
                );
            }
            if !report.facts.is_empty() {
                println!("--- Observed Checkout Facts (digits masked) ---");
                for (k, v) in &report.facts {
                    println!("  {k:<22}: {v}");
                }
            }
            if let Some(pass) = &report.pass {
                let doctor_key = config.doctor_profile_key();
                store.record_doctor_pass_for_profile(&doctor_key, pass)?;
                println!(
                    "Saved doctor proof [profile={}, key={}]: hold_passed={}, pay_passed={}, labels_hash={}, probe={}",
                    active_profile, doctor_key, pass.hold_passed, pass.pay_passed, pass.labels_hash, pass.probe_fingerprint
                );
            }
            if !cli.close {
                print!("Inspect Chrome, then press Enter to close Chrome (or Ctrl+C to leave it open): ");
                let _ = std::io::stdout().flush();
                let enter_task = tokio::task::spawn_blocking(|| {
                    let mut line = String::new();
                    let _ = std::io::stdin().read_line(&mut line);
                });
                tokio::select! {
                    _ = enter_task => {}
                    _ = tokio::signal::ctrl_c() => {
                        chrome.set_keep_open(true);
                        println!("\nLeaving Chrome open.");
                    }
                }
            }
            if !report.hold_passed {
                bail!("doctor hold checks failed");
            }
            return Ok(());
        }

        if let Some(market_code) = cli.doctor_capture {
            let profile = registry
                .profile(&market_code)
                .ok_or_else(|| anyhow::anyhow!("market {market_code} is not bound in config"))?;
            let _chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
            let cdp = CdpClient::connect(&_chrome.ws_url).await?;
            let tid = cdp
                .create_target(&format!("{}/", profile.origin), false)
                .await?;
            let sid = cdp.attach_to_target(&tid).await?;
            let _ = cdp
                .send_command("Network.enable", serde_json::json!({}), Some(&sid))
                .await;
            println!(
                "Recording same-origin Vinted API calls on {} for {}s. Walk a listing -> checkout in Chrome (do NOT click Pay)...",
                profile.origin, cli.capture_seconds
            );
            let captured = run_doctor_capture(&cdp, profile, cli.capture_seconds).await;
            println!("{}", serde_json::to_string_pretty(&captured)?);
            return Ok(());
        }
    }

    run_live_runtime(
        RuntimeOptions {
            config_path: cli.config,
            profile: cli.profile,
            cdp_port: cli.cdp_port,
            user_data_dir: cli.user_data_dir,
            auto_open_ui,
            rotate_tokens: cli.rotate_tokens,
        },
        None,
    )
    .await
}
