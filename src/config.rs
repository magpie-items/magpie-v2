//! Fail-closed configuration loader with environment overrides, Unix 0600
//! permission enforcement, hard code ceilings, and loopback-only network bounds.

use crate::markets::{MarketError, MarketLabelOverride, MarketRegistry};
use crate::rules::RulesConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use thiserror::Error;
use url::Url;

/// Hard code-level spend and pacing ceilings (mirroring Magpie v1).
/// A typo in JSON cannot raise these limits; changing them requires editing code.
pub const CAP_MAX_ITEM_PRICE_MINOR: i64 = 50_000; // 500.00
pub const CAP_MAX_CHECKOUT_TOTAL_MINOR: i64 = 75_000; // 750.00
pub const CAP_MAX_DAILY_SPEND_MINOR: i64 = 250_000; // 2,500.00
pub const CAP_MAX_DAILY_COUNT: u32 = 20;
pub const CAP_MAX_HOURLY_CHECKOUTS: u32 = 60;
pub const CAP_MIN_SECONDS_BETWEEN_ATTEMPTS: u32 = 600;
pub const CAP_MAX_CONSECUTIVE_FAILURES: u32 = 50;
pub const CAP_MAX_EVENT_AGE_MS: i64 = 300_000;
pub const CAP_ARM_DURATION_SECONDS: u32 = 3_600;
pub const CAP_WARM_TAB_POOL_SIZE: usize = 6;
pub const CAP_MAX_ACTIVE_HOLDS: usize = 20;
pub const CAP_HOLD_TTL_SECONDS: u64 = 1_800;
pub const CAP_HIDE_REPOSTS_WINDOW_SECONDS: u64 = 86_400;
pub const CAP_DISCOVERY_REFRESH_SECONDS: u64 = 600;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("config file permissions too broad ({mode:#o}); must be owner-only (0600)")]
    InsecurePermissions { mode: u32 },
    #[error("config JSON invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("config validation failed: {0}")]
    Validation(String),
    #[error("market error: {0}")]
    Market(#[from] MarketError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyPreset {
    Safe,
    Balanced,
    Fast,
}

impl SafetyPreset {
    pub fn defaults(self) -> (u32, u32, u32) {
        // (min_seconds_between_attempts, max_hourly_checkouts, max_consecutive_failures)
        match self {
            SafetyPreset::Safe => (25, 20, 5),
            SafetyPreset::Balanced => (10, 35, 8),
            SafetyPreset::Fast => (0, 50, 15),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    /// Focuses / navigates a pre-warmed tab immediately (< 20 ms, zero click automation).
    OpenInstant,
    /// Multi-tab checkout hold: navigates warm tab with media blocked, runs atomic listing
    /// probe, clicks Buy now once, verifies checkout, leaves tab ready for 1-click Pay.
    #[default]
    FastHold,
    /// Prepares checkout, asks operator via local Control UI, re-checks, atomic CAS click.
    PromptedPay,
    /// Explicit opt-in zero-prompt Pay keeping every financial invariant + CAS + Panic stop.
    TurboAutoPay,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecutionMode::OpenInstant => "open_instant",
            ExecutionMode::FastHold => "fast_hold",
            ExecutionMode::PromptedPay => "prompted_pay",
            ExecutionMode::TurboAutoPay => "turbo_auto_pay",
        }
    }

    pub fn requires_hold_doctor(self) -> bool {
        !matches!(self, ExecutionMode::OpenInstant)
    }

    pub fn requires_pay_doctor(self) -> bool {
        matches!(self, ExecutionMode::PromptedPay | ExecutionMode::TurboAutoPay)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThreeDsAction {
    /// Bring the Vinted checkout / 3DS tab to the foreground in the current Chrome window.
    #[default]
    FocusTab,
    /// Open a dedicated browser window notice alongside focusing the 3DS tab.
    NewWindow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfileConfig {
    #[serde(default)]
    pub chrome_path: Option<String>,
    pub user_data_dir: PathBuf,
    pub debug_port: u16,
    #[serde(default)]
    pub markets: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedConfig {
    pub base_url: String,
    #[serde(default)]
    pub bearer_token: String,
    #[serde(default = "default_sse_path")]
    pub sse_path: String,
    #[serde(default = "default_batch_path")]
    pub batch_path: String,
    #[serde(default = "default_discovery_path")]
    pub discovery_path: String,
    #[serde(default = "default_reselling_import_path")]
    pub reselling_import_path: String,
    #[serde(default)]
    pub enable_reselling_export: bool,
    #[serde(default = "default_long_poll_seconds")]
    pub long_poll_seconds: u64,
    /// Interval (seconds) for periodic account search discovery sync (15..=600).
    #[serde(default = "default_discovery_refresh_seconds")]
    pub discovery_refresh_seconds: u64,
    #[serde(default)]
    pub search_allowlist: Vec<String>,
    /// Optional local direct-to-webhook receiver settings.
    #[serde(default)]
    pub webhook_rx: WebhookRxConfig,
}

fn default_sse_path() -> String {
    "/api/v1/integrations/events/stream".to_string()
}
fn default_batch_path() -> String {
    "/api/v1/integrations/events/batch".to_string()
}
fn default_discovery_path() -> String {
    "/api/v1/integrations/discovery/v2".to_string()
}
fn default_reselling_import_path() -> String {
    "/api/v1/integrations/reselling/orders/import".to_string()
}
fn default_long_poll_seconds() -> u64 {
    25
}
fn default_discovery_refresh_seconds() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookRxConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_loopback_host")]
    pub bind_host: String,
    #[serde(default = "default_webhook_port")]
    pub port: u16,
    #[serde(default)]
    pub shared_secret: String,
}

impl Default for WebhookRxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_host: default_loopback_host(),
            port: default_webhook_port(),
            shared_secret: String::new(),
        }
    }
}

fn default_loopback_host() -> String {
    "127.0.0.1".to_string()
}
fn default_webhook_port() -> u16 {
    43122
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurchaseConfig {
    pub markets: Vec<String>,
    #[serde(default)]
    pub mode: ExecutionMode,
    pub max_item_price_minor: i64,
    pub max_checkout_total_minor: i64,
    pub max_daily_spend_minor: i64,
    pub max_daily_count: u32,
    #[serde(default = "default_max_hourly")]
    pub max_hourly_checkouts: u32,
    #[serde(default = "default_min_spacing")]
    pub min_seconds_between_attempts: u32,
    #[serde(default = "default_max_failures")]
    pub max_consecutive_failures: u32,
    #[serde(default = "default_max_event_age_ms")]
    pub max_event_age_ms: i64,
    #[serde(default = "default_arm_duration")]
    pub arm_duration_seconds: u32,
    /// Max concurrent open FastHold / Auto-Reserve tabs (1..=15, default 6).
    #[serde(default = "default_max_active_holds")]
    pub max_active_holds: usize,
    /// Auto-release held FastHold checkout tabs after this many seconds (0 disables auto-reap, max 1800).
    #[serde(default = "default_hold_ttl_seconds")]
    pub hold_ttl_seconds: u64,
    /// Suppress relisted reposts matching `(market, title, price, seller/photo)` within this window in seconds (0 = off).
    #[serde(default)]
    pub hide_reposts_window_seconds: u64,
    /// Must be explicitly true AND paired with session `PAY` phrase + full limits + doctor proof.
    #[serde(default)]
    pub enable_auto_submit: bool,
    /// Explicit opt-in for same-origin `window.fetch` direct-session engine (requires verified capture contract).
    #[serde(default)]
    pub enable_direct_session: bool,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub market_labels: HashMap<String, MarketLabelOverride>,
}

fn default_max_hourly() -> u32 {
    20
}
fn default_min_spacing() -> u32 {
    25
}
fn default_max_failures() -> u32 {
    5
}
fn default_max_event_age_ms() -> i64 {
    120_000
}
fn default_arm_duration() -> u32 {
    1_800
}
fn default_max_active_holds() -> usize {
    6
}
fn default_hold_ttl_seconds() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserConfig {
    #[serde(default)]
    pub chrome_path: Option<String>,
    #[serde(default = "default_user_data_dir")]
    pub user_data_dir: PathBuf,
    #[serde(default = "default_cdp_port")]
    pub debug_port: u16,
    #[serde(default = "default_warm_pool_size")]
    pub warm_pool_size: usize,
    #[serde(default = "default_block_media")]
    pub block_heavy_media: bool,
    #[serde(default = "default_nav_timeout_ms")]
    pub nav_timeout_ms: u64,
    /// Optional named local Chrome profile selector (multi-profile local runner; strictly user-owned local profiles).
    #[serde(default)]
    pub active_profile: Option<String>,
    /// Named local Chrome profiles (`name -> { user_data_dir, debug_port, chrome_path?, markets? }`).
    #[serde(default)]
    pub profiles: HashMap<String, BrowserProfileConfig>,
    /// How Magpie surfaces a bank 3-D Secure confirmation challenge.
    #[serde(default)]
    pub three_ds_action: ThreeDsAction,
}

fn default_user_data_dir() -> PathBuf {
    PathBuf::from("./.magpie-v2-chrome-profile")
}
fn default_cdp_port() -> u16 {
    9222
}
fn default_warm_pool_size() -> usize {
    3
}
fn default_block_media() -> bool {
    true
}
fn default_nav_timeout_ms() -> u64 {
    8_000
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            chrome_path: None,
            user_data_dir: default_user_data_dir(),
            debug_port: default_cdp_port(),
            warm_pool_size: default_warm_pool_size(),
            block_heavy_media: default_block_media(),
            nav_timeout_ms: default_nav_timeout_ms(),
            active_profile: None,
            profiles: HashMap::new(),
            three_ds_action: ThreeDsAction::FocusTab,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiConfig {
    #[serde(default = "default_loopback_host")]
    pub bind_host: String,
    #[serde(default = "default_ui_port")]
    pub port: u16,
    #[serde(default = "default_three_ds_chime")]
    pub three_ds_audio_chime: bool,
}

fn default_ui_port() -> u16 {
    43121
}
fn default_three_ds_chime() -> bool {
    true
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            bind_host: default_loopback_host(),
            port: default_ui_port(),
            three_ds_audio_chime: default_three_ds_chime(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
}

fn default_db_path() -> PathBuf {
    PathBuf::from("./magpie-v2.sqlite3")
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: default_db_path(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppConfig {
    pub feed: FeedConfig,
    pub purchase: PurchaseConfig,
    #[serde(default)]
    pub browser: BrowserConfig,
    #[serde(default)]
    pub ui: UiConfig,
    #[serde(default)]
    pub storage: StorageConfig,
}

/// Checks Unix file mode is strictly owner-only (no group/other bits: `mode & 0o077 == 0`).
pub fn enforce_owner_only_permissions(path: &Path) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ConfigError::InsecurePermissions { mode });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Atomically write a config JSON file with `0600` permissions on Unix.
pub fn write_secure_config(path: &Path, cfg: &AppConfig) -> Result<(), ConfigError> {
    cfg.validate()?;
    let content = serde_json::to_string_pretty(cfg)?;
    let tmp_path = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|source| ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
        f.write_all(content.as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|source| ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, content).map_err(|source| ConfigError::Io {
            path: tmp_path.display().to_string(),
            source,
        })?;
    }
    fs::rename(&tmp_path, path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

impl AppConfig {
    /// Load config from disk (enforcing Unix 0600 permissions) and apply env overrides.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        enforce_owner_only_permissions(path)?;
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let mut cfg: AppConfig = serde_json::from_str(&raw)?;
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(token) = std::env::var("MAGPIE_FEED_TOKEN") {
            if !token.trim().is_empty() {
                self.feed.bearer_token = token.trim().to_string();
            }
        }
        if let Ok(url) = std::env::var("MAGPIE_FEED_URL") {
            if !url.trim().is_empty() {
                self.feed.base_url = url.trim().to_string();
            }
        }
        if let Ok(chrome) = std::env::var("MAGPIE_CHROME_PATH") {
            if !chrome.trim().is_empty() {
                self.browser.chrome_path = Some(chrome.trim().to_string());
            }
        }
        if let Ok(secret) = std::env::var("MAGPIE_WEBHOOK_SECRET") {
            if !secret.trim().is_empty() {
                self.feed.webhook_rx.shared_secret = secret.trim().to_string();
            }
        }
    }

    pub fn build_market_registry(&self) -> Result<MarketRegistry, MarketError> {
        MarketRegistry::new(&self.purchase.markets, &self.purchase.market_labels)
    }

    /// Resolves a named local Chrome profile (`--profile` or `browser.active_profile`) plus
    /// optional `--cdp-port` and `--user-data-dir` CLI overrides, re-validating bounds fail-closed.
    pub fn apply_profile_overrides(
        &mut self,
        profile_name: Option<&str>,
        cdp_port: Option<u16>,
        user_data_dir: Option<PathBuf>,
    ) -> Result<String, ConfigError> {
        let selected = profile_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                self.browser
                    .active_profile
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            });

        let active_name = if let Some(name) = selected {
            let prof = self.browser.profiles.get(&name).cloned().ok_or_else(|| {
                ConfigError::Validation(format!(
                    "browser profile '{name}' not found in browser.profiles"
                ))
            })?;
            self.browser.user_data_dir = prof.user_data_dir;
            self.browser.debug_port = prof.debug_port;
            if let Some(cp) = prof.chrome_path {
                self.browser.chrome_path = Some(cp);
            }
            if let Some(mkts) = prof.markets {
                if !mkts.is_empty() {
                    self.purchase.markets = mkts;
                }
            }
            self.browser.active_profile = Some(name.clone());
            name
        } else {
            "default".to_string()
        };

        if let Some(port) = cdp_port {
            self.browser.debug_port = port;
        }
        if let Some(dir) = user_data_dir {
            self.browser.user_data_dir = dir;
        }
        self.validate()?;
        Ok(active_name)
    }

    /// Returns the sorted list of configured local profile names (always including `"default"`).
    pub fn available_profile_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.browser.profiles.keys().cloned().collect();
        names.sort();
        if names.is_empty() {
            names.push("default".to_string());
        }
        names
    }

    pub fn active_profile_name(&self) -> String {
        self.browser
            .active_profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_string()
    }

    /// Validates all fail-closed invariants and hard code ceilings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        // 1. Feed URL & token
        let parsed = Url::parse(&self.feed.base_url).map_err(|_| {
            ConfigError::Validation("feed.base_url must be a valid URL".to_string())
        })?;
        let scheme = parsed.scheme();
        let is_local = parsed
            .host_str()
            .map(is_loopback_host)
            .unwrap_or(false);
        if scheme != "https" && !(scheme == "http" && is_local) {
            return Err(ConfigError::Validation(
                "feed.base_url must use https (http is allowed only for loopback testing)"
                    .to_string(),
            ));
        }
        if self.feed.bearer_token.trim().is_empty() {
            return Err(ConfigError::Validation(
                "feed.bearer_token (or MAGPIE_FEED_TOKEN) is required".to_string(),
            ));
        }
        if self.feed.long_poll_seconds > 120 {
            return Err(ConfigError::Validation(
                "feed.long_poll_seconds must be <= 120".to_string(),
            ));
        }
        if self.feed.discovery_refresh_seconds < 15
            || self.feed.discovery_refresh_seconds > CAP_DISCOVERY_REFRESH_SECONDS
        {
            return Err(ConfigError::Validation(format!(
                "feed.discovery_refresh_seconds must be in 15..={CAP_DISCOVERY_REFRESH_SECONDS}"
            )));
        }

        // 2. Markets & labels
        let _registry = self.build_market_registry()?;

        // 3. Hard code ceilings on spend & pacing
        let p = &self.purchase;
        if p.max_item_price_minor <= 0 || p.max_item_price_minor > CAP_MAX_ITEM_PRICE_MINOR {
            return Err(ConfigError::Validation(format!(
                "max_item_price_minor must be in 1..={CAP_MAX_ITEM_PRICE_MINOR}"
            )));
        }
        if p.max_checkout_total_minor <= 0
            || p.max_checkout_total_minor > CAP_MAX_CHECKOUT_TOTAL_MINOR
        {
            return Err(ConfigError::Validation(format!(
                "max_checkout_total_minor must be in 1..={CAP_MAX_CHECKOUT_TOTAL_MINOR}"
            )));
        }
        if p.max_daily_spend_minor <= 0 || p.max_daily_spend_minor > CAP_MAX_DAILY_SPEND_MINOR {
            return Err(ConfigError::Validation(format!(
                "max_daily_spend_minor must be in 1..={CAP_MAX_DAILY_SPEND_MINOR}"
            )));
        }
        if p.max_daily_count == 0 || p.max_daily_count > CAP_MAX_DAILY_COUNT {
            return Err(ConfigError::Validation(format!(
                "max_daily_count must be in 1..={CAP_MAX_DAILY_COUNT}"
            )));
        }
        if p.max_hourly_checkouts == 0 || p.max_hourly_checkouts > CAP_MAX_HOURLY_CHECKOUTS {
            return Err(ConfigError::Validation(format!(
                "max_hourly_checkouts must be in 1..={CAP_MAX_HOURLY_CHECKOUTS}"
            )));
        }
        if p.min_seconds_between_attempts > CAP_MIN_SECONDS_BETWEEN_ATTEMPTS {
            return Err(ConfigError::Validation(format!(
                "min_seconds_between_attempts must be <= {CAP_MIN_SECONDS_BETWEEN_ATTEMPTS}"
            )));
        }
        if p.max_consecutive_failures > CAP_MAX_CONSECUTIVE_FAILURES {
            return Err(ConfigError::Validation(format!(
                "max_consecutive_failures must be <= {CAP_MAX_CONSECUTIVE_FAILURES}"
            )));
        }
        if p.max_event_age_ms < 0 || p.max_event_age_ms > CAP_MAX_EVENT_AGE_MS {
            return Err(ConfigError::Validation(format!(
                "max_event_age_ms must be in 0..={CAP_MAX_EVENT_AGE_MS}"
            )));
        }
        if p.arm_duration_seconds == 0 || p.arm_duration_seconds > CAP_ARM_DURATION_SECONDS {
            return Err(ConfigError::Validation(format!(
                "arm_duration_seconds must be in 1..={CAP_ARM_DURATION_SECONDS}"
            )));
        }
        if p.max_active_holds == 0 || p.max_active_holds > CAP_MAX_ACTIVE_HOLDS {
            return Err(ConfigError::Validation(format!(
                "max_active_holds must be in 1..={CAP_MAX_ACTIVE_HOLDS}"
            )));
        }
        if p.hold_ttl_seconds > CAP_HOLD_TTL_SECONDS {
            return Err(ConfigError::Validation(format!(
                "hold_ttl_seconds must be <= {CAP_HOLD_TTL_SECONDS}"
            )));
        }
        if p.hide_reposts_window_seconds > CAP_HIDE_REPOSTS_WINDOW_SECONDS {
            return Err(ConfigError::Validation(format!(
                "hide_reposts_window_seconds must be <= {CAP_HIDE_REPOSTS_WINDOW_SECONDS}"
            )));
        }
        if p.max_checkout_total_minor < p.max_item_price_minor {
            return Err(ConfigError::Validation(
                "max_checkout_total_minor cannot be lower than max_item_price_minor".to_string(),
            ));
        }
        if p.max_daily_spend_minor < p.max_checkout_total_minor {
            return Err(ConfigError::Validation(
                "max_daily_spend_minor cannot be lower than max_checkout_total_minor".to_string(),
            ));
        }
        if p.mode == ExecutionMode::TurboAutoPay && !p.enable_auto_submit {
            return Err(ConfigError::Validation(
                "mode turbo_auto_pay requires purchase.enable_auto_submit = true".to_string(),
            ));
        }

        // Validate rules compile cleanly
        p.rules
            .validate()
            .map_err(|e| ConfigError::Validation(format!("rules invalid: {e}")))?;

        // 4. Loopback-only UI & webhook receiver
        if !is_loopback_host(&self.ui.bind_host) {
            return Err(ConfigError::Validation(
                "ui.bind_host must be loopback (127.0.0.1 or ::1)".to_string(),
            ));
        }
        if self.feed.webhook_rx.enabled {
            if !is_loopback_host(&self.feed.webhook_rx.bind_host) {
                return Err(ConfigError::Validation(
                    "feed.webhook_rx.bind_host must be loopback (127.0.0.1 or ::1)".to_string(),
                ));
            }
            if self.feed.webhook_rx.shared_secret.len() < 16 {
                return Err(ConfigError::Validation(
                    "feed.webhook_rx.shared_secret must be at least 16 characters when enabled"
                        .to_string(),
                ));
            }
        }

        // 5. Browser bounds & local multi-profile validation
        if self.browser.warm_pool_size == 0 || self.browser.warm_pool_size > CAP_WARM_TAB_POOL_SIZE
        {
            return Err(ConfigError::Validation(format!(
                "browser.warm_pool_size must be in 1..={CAP_WARM_TAB_POOL_SIZE}"
            )));
        }
        if self.browser.debug_port < 1024 {
            return Err(ConfigError::Validation(
                "browser.debug_port must be >= 1024".to_string(),
            ));
        }
        let mut seen_ports = std::collections::HashSet::new();
        for (name, prof) in &self.browser.profiles {
            if name.is_empty()
                || name.len() > 32
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ConfigError::Validation(format!(
                    "browser.profiles key '{name}' must be 1..=32 ASCII alphanumeric/-/_ chars"
                )));
            }
            if prof.debug_port < 1024 {
                return Err(ConfigError::Validation(format!(
                    "browser.profiles.{name}.debug_port must be >= 1024"
                )));
            }
            if !seen_ports.insert(prof.debug_port) {
                return Err(ConfigError::Validation(format!(
                    "browser.profiles.{name}.debug_port {} conflicts with another local profile",
                    prof.debug_port
                )));
            }
            if prof.user_data_dir.as_os_str().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "browser.profiles.{name}.user_data_dir cannot be empty"
                )));
            }
            if let Some(mkts) = &prof.markets {
                if !mkts.is_empty() {
                    MarketRegistry::new(mkts, &self.purchase.market_labels)?;
                }
            }
        }
        if let Some(active) = &self.browser.active_profile {
            let trimmed = active.trim();
            if !trimmed.is_empty() && !self.browser.profiles.contains_key(trimmed) {
                return Err(ConfigError::Validation(format!(
                    "browser.active_profile '{trimmed}' is not defined in browser.profiles"
                )));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> AppConfig {
        AppConfig {
            feed: FeedConfig {
                base_url: "https://vinotify.me".to_string(),
                bearer_token: "test_token_123456".to_string(),
                sse_path: default_sse_path(),
                batch_path: default_batch_path(),
                discovery_path: default_discovery_path(),
                reselling_import_path: default_reselling_import_path(),
                enable_reselling_export: false,
                long_poll_seconds: 25,
                discovery_refresh_seconds: 60,
                search_allowlist: vec![],
                webhook_rx: WebhookRxConfig::default(),
            },
            purchase: PurchaseConfig {
                markets: vec!["UK".to_string()],
                mode: ExecutionMode::FastHold,
                max_item_price_minor: 5_000,
                max_checkout_total_minor: 6_500,
                max_daily_spend_minor: 20_000,
                max_daily_count: 5,
                max_hourly_checkouts: 20,
                min_seconds_between_attempts: 10,
                max_consecutive_failures: 5,
                max_event_age_ms: 120_000,
                arm_duration_seconds: 1_800,
                max_active_holds: 6,
                hold_ttl_seconds: 300,
                hide_reposts_window_seconds: 0,
                enable_auto_submit: false,
                enable_direct_session: false,
                rules: RulesConfig::default(),
                market_labels: HashMap::new(),
            },
            browser: BrowserConfig::default(),
            ui: UiConfig::default(),
            storage: StorageConfig::default(),
        }
    }

    #[test]
    fn enforces_hard_ceilings_and_loopback() {
        let mut cfg = sample_config();
        assert!(cfg.validate().is_ok());

        cfg.purchase.max_item_price_minor = CAP_MAX_ITEM_PRICE_MINOR + 1;
        assert!(cfg.validate().is_err());

        let mut cfg2 = sample_config();
        cfg2.ui.bind_host = "0.0.0.0".to_string();
        assert!(cfg2.validate().is_err());

        let mut cfg3 = sample_config();
        cfg3.purchase.mode = ExecutionMode::TurboAutoPay;
        assert!(cfg3.validate().is_err());
        cfg3.purchase.enable_auto_submit = true;
        assert!(cfg3.validate().is_ok());

        let mut cfg4 = sample_config();
        cfg4.purchase.max_active_holds = CAP_MAX_ACTIVE_HOLDS + 1;
        assert!(cfg4.validate().is_err());
        cfg4.purchase.max_active_holds = 6;
        cfg4.purchase.hold_ttl_seconds = CAP_HOLD_TTL_SECONDS + 1;
        assert!(cfg4.validate().is_err());
        cfg4.purchase.hold_ttl_seconds = 300;
        cfg4.feed.discovery_refresh_seconds = 5;
        assert!(cfg4.validate().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_world_readable_config() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("magpie_cfg_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.json");
        let cfg = sample_config();
        write_secure_config(&file, &cfg).unwrap();
        assert!(AppConfig::load_from_path(&file).is_ok());

        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            AppConfig::load_from_path(&file),
            Err(ConfigError::InsecurePermissions { .. })
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_and_applies_local_multi_profile_overrides() {
        let mut cfg = sample_config();
        cfg.browser.profiles.insert(
            "uk-main".to_string(),
            BrowserProfileConfig {
                chrome_path: None,
                user_data_dir: PathBuf::from("./.profile-uk"),
                debug_port: 9223,
                markets: Some(vec!["UK".to_string()]),
            },
        );
        cfg.browser.profiles.insert(
            "eu-alt".to_string(),
            BrowserProfileConfig {
                chrome_path: None,
                user_data_dir: PathBuf::from("./.profile-eu"),
                debug_port: 9224,
                markets: Some(vec!["FR".to_string()]),
            },
        );
        assert!(cfg.validate().is_ok());

        let active = cfg
            .apply_profile_overrides(Some("eu-alt"), Some(9230), None)
            .unwrap();
        assert_eq!(active, "eu-alt");
        assert_eq!(cfg.browser.debug_port, 9230);
        assert_eq!(cfg.browser.user_data_dir, PathBuf::from("./.profile-eu"));
        assert_eq!(cfg.purchase.markets, vec!["FR".to_string()]);

        // Duplicate port across profiles rejected
        let mut dup = sample_config();
        dup.browser.profiles.insert(
            "p1".to_string(),
            BrowserProfileConfig {
                chrome_path: None,
                user_data_dir: PathBuf::from("./p1"),
                debug_port: 9225,
                markets: None,
            },
        );
        dup.browser.profiles.insert(
            "p2".to_string(),
            BrowserProfileConfig {
                chrome_path: None,
                user_data_dir: PathBuf::from("./p2"),
                debug_port: 9225,
                markets: None,
            },
        );
        assert!(dup.validate().is_err());
    }
}
