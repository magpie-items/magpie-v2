//! Fail-closed configuration loader with environment overrides, Unix 0600
//! permission enforcement, hard code ceilings, and loopback-only network bounds.

use crate::markets::{MarketError, MarketLabelOverride, MarketRegistry};
use crate::rules::RulesConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
pub const MIN_ARM_DURATION_SECONDS: u32 = 10;
pub const CAP_ARM_DURATION_SECONDS: u32 = 3_600;
pub const CAP_WARM_TAB_POOL_SIZE: usize = 6;
pub const CAP_MAX_ACTIVE_HOLDS: usize = 20;
pub const CAP_HOLD_TTL_SECONDS: u64 = 1_800;
pub const CAP_HIDE_REPOSTS_WINDOW_SECONDS: u64 = 86_400;
pub const CAP_DISCOVERY_REFRESH_SECONDS: u64 = 600;
pub const MIN_UI_TOKEN_LEN: usize = 32;

/// Mutable runtime spend, pacing, and auto-reserve limits (always bounded by hard code ceilings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLimits {
    pub max_item_price_minor: i64,
    pub max_checkout_total_minor: i64,
    pub max_daily_spend_minor: i64,
    pub max_daily_count: u32,
    pub max_hourly_checkouts: u32,
    pub min_seconds_between_attempts: u32,
    pub max_consecutive_failures: u32,
    pub max_active_holds: usize,
    pub hold_ttl_seconds: u64,
}

/// Partial patch for `POST /api/limits` and MCP `magpie_update_limits`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLimitsPatch {
    pub max_item_price_minor: Option<i64>,
    pub max_checkout_total_minor: Option<i64>,
    pub max_daily_spend_minor: Option<i64>,
    pub max_daily_count: Option<u32>,
    pub max_hourly_checkouts: Option<u32>,
    pub min_seconds_between_attempts: Option<u32>,
    pub max_consecutive_failures: Option<u32>,
    pub max_active_holds: Option<usize>,
    pub hold_ttl_seconds: Option<u64>,
}

impl RuntimeLimits {
    pub fn from_purchase(p: &PurchaseConfig) -> Self {
        Self {
            max_item_price_minor: p.max_item_price_minor,
            max_checkout_total_minor: p.max_checkout_total_minor,
            max_daily_spend_minor: p.max_daily_spend_minor,
            max_daily_count: p.max_daily_count,
            max_hourly_checkouts: p.max_hourly_checkouts,
            min_seconds_between_attempts: p.min_seconds_between_attempts,
            max_consecutive_failures: p.max_consecutive_failures,
            max_active_holds: p.max_active_holds,
            hold_ttl_seconds: p.hold_ttl_seconds,
        }
    }

    pub fn apply_patch(&self, patch: &RuntimeLimitsPatch) -> Result<Self, String> {
        let next = Self {
            max_item_price_minor: patch
                .max_item_price_minor
                .unwrap_or(self.max_item_price_minor),
            max_checkout_total_minor: patch
                .max_checkout_total_minor
                .unwrap_or(self.max_checkout_total_minor),
            max_daily_spend_minor: patch
                .max_daily_spend_minor
                .unwrap_or(self.max_daily_spend_minor),
            max_daily_count: patch.max_daily_count.unwrap_or(self.max_daily_count),
            max_hourly_checkouts: patch
                .max_hourly_checkouts
                .unwrap_or(self.max_hourly_checkouts),
            min_seconds_between_attempts: patch
                .min_seconds_between_attempts
                .unwrap_or(self.min_seconds_between_attempts),
            max_consecutive_failures: patch
                .max_consecutive_failures
                .unwrap_or(self.max_consecutive_failures),
            max_active_holds: patch.max_active_holds.unwrap_or(self.max_active_holds),
            hold_ttl_seconds: patch.hold_ttl_seconds.unwrap_or(self.hold_ttl_seconds),
        };
        next.validate()?;
        Ok(next)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_item_price_minor <= 0 || self.max_item_price_minor > CAP_MAX_ITEM_PRICE_MINOR {
            return Err(format!(
                "max_item_price_minor must be in 1..={CAP_MAX_ITEM_PRICE_MINOR}"
            ));
        }
        if self.max_checkout_total_minor <= 0
            || self.max_checkout_total_minor > CAP_MAX_CHECKOUT_TOTAL_MINOR
        {
            return Err(format!(
                "max_checkout_total_minor must be in 1..={CAP_MAX_CHECKOUT_TOTAL_MINOR}"
            ));
        }
        if self.max_daily_spend_minor <= 0
            || self.max_daily_spend_minor > CAP_MAX_DAILY_SPEND_MINOR
        {
            return Err(format!(
                "max_daily_spend_minor must be in 1..={CAP_MAX_DAILY_SPEND_MINOR}"
            ));
        }
        if self.max_daily_count == 0 || self.max_daily_count > CAP_MAX_DAILY_COUNT {
            return Err(format!(
                "max_daily_count must be in 1..={CAP_MAX_DAILY_COUNT}"
            ));
        }
        if self.max_hourly_checkouts == 0 || self.max_hourly_checkouts > CAP_MAX_HOURLY_CHECKOUTS {
            return Err(format!(
                "max_hourly_checkouts must be in 1..={CAP_MAX_HOURLY_CHECKOUTS}"
            ));
        }
        if self.min_seconds_between_attempts > CAP_MIN_SECONDS_BETWEEN_ATTEMPTS {
            return Err(format!(
                "min_seconds_between_attempts must be <= {CAP_MIN_SECONDS_BETWEEN_ATTEMPTS}"
            ));
        }
        if self.max_consecutive_failures > CAP_MAX_CONSECUTIVE_FAILURES {
            return Err(format!(
                "max_consecutive_failures must be <= {CAP_MAX_CONSECUTIVE_FAILURES}"
            ));
        }
        if self.max_active_holds == 0 || self.max_active_holds > CAP_MAX_ACTIVE_HOLDS {
            return Err(format!(
                "max_active_holds must be in 1..={CAP_MAX_ACTIVE_HOLDS}"
            ));
        }
        if self.hold_ttl_seconds > CAP_HOLD_TTL_SECONDS {
            return Err(format!(
                "hold_ttl_seconds must be <= {CAP_HOLD_TTL_SECONDS}"
            ));
        }
        if self.max_checkout_total_minor < self.max_item_price_minor {
            return Err(
                "max_checkout_total_minor cannot be lower than max_item_price_minor".to_string(),
            );
        }
        if self.max_daily_spend_minor < self.max_checkout_total_minor {
            return Err(
                "max_daily_spend_minor cannot be lower than max_checkout_total_minor".to_string(),
            );
        }
        Ok(())
    }

    /// True when any spend, count, checkout-rate, hold, TTL, or failure-breaker limit loosened.
    pub fn relaxes_safety_vs(&self, prev: &Self) -> bool {
        let failures_relaxed = match (prev.max_consecutive_failures, self.max_consecutive_failures)
        {
            (0, _) => false,
            (_, 0) => true,
            (p, n) => n > p,
        };
        let hold_ttl_relaxed = match (prev.hold_ttl_seconds, self.hold_ttl_seconds) {
            (0, _) => false,
            (_, 0) => true,
            (p, n) => n > p,
        };
        self.max_item_price_minor > prev.max_item_price_minor
            || self.max_checkout_total_minor > prev.max_checkout_total_minor
            || self.max_daily_spend_minor > prev.max_daily_spend_minor
            || self.max_daily_count > prev.max_daily_count
            || self.max_hourly_checkouts > prev.max_hourly_checkouts
            || self.min_seconds_between_attempts < prev.min_seconds_between_attempts
            || failures_relaxed
            || self.max_active_holds > prev.max_active_holds
            || hold_ttl_relaxed
    }

    pub fn hard_ceilings_json() -> serde_json::Value {
        serde_json::json!({
            "max_item_price_minor": CAP_MAX_ITEM_PRICE_MINOR,
            "max_checkout_total_minor": CAP_MAX_CHECKOUT_TOTAL_MINOR,
            "max_daily_spend_minor": CAP_MAX_DAILY_SPEND_MINOR,
            "max_daily_count": CAP_MAX_DAILY_COUNT,
            "max_hourly_checkouts": CAP_MAX_HOURLY_CHECKOUTS,
            "min_seconds_between_attempts": CAP_MIN_SECONDS_BETWEEN_ATTEMPTS,
            "max_consecutive_failures": CAP_MAX_CONSECUTIVE_FAILURES,
            "max_active_holds": CAP_MAX_ACTIVE_HOLDS,
            "hold_ttl_seconds": CAP_HOLD_TTL_SECONDS,
        })
    }
}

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

    /// Monotonic privilege rank so a per-search mode override can safely downshift
    /// (e.g. OpenInstant or FastHold under a PromptedPay window) but never escalate.
    pub fn privilege_rank(self) -> u8 {
        match self {
            ExecutionMode::OpenInstant => 0,
            ExecutionMode::FastHold => 1,
            ExecutionMode::PromptedPay => 2,
            ExecutionMode::TurboAutoPay => 3,
        }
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
    /// Optional owner-only (`0600`) file where the active human Control UI / HTTP API token is written at runtime.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Optional owner-only (`0600`) file where the separate scoped MCP-only token is written at runtime.
    #[serde(default)]
    pub mcp_token_file: Option<PathBuf>,
    /// Enable the loopback-only MCP Streamable HTTP endpoint at `POST /mcp` (default true).
    #[serde(default = "default_true_flag")]
    pub mcp_enabled: bool,
    /// Fail-closed gate: MCP tools CANNOT arm `turbo_auto_pay` unless explicitly true AND `purchase.enable_auto_submit == true`.
    #[serde(default)]
    pub mcp_allow_turbo_arm: bool,
}

fn default_ui_port() -> u16 {
    43121
}
fn default_three_ds_chime() -> bool {
    true
}
fn default_true_flag() -> bool {
    true
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            bind_host: default_loopback_host(),
            port: default_ui_port(),
            three_ds_audio_chime: default_three_ds_chime(),
            token_file: None,
            mcp_token_file: None,
            mcp_enabled: true,
            mcp_allow_turbo_arm: false,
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

/// Validates arm window duration consistently across config, HTTP API, MCP, and orchestrator.
pub fn validate_arm_duration_seconds(secs: u32) -> Result<u32, String> {
    if !(MIN_ARM_DURATION_SECONDS..=CAP_ARM_DURATION_SECONDS).contains(&secs) {
        return Err(format!(
            "arm_duration_seconds must be in {MIN_ARM_DURATION_SECONDS}..={CAP_ARM_DURATION_SECONDS}"
        ));
    }
    Ok(secs)
}

/// Validates an operator-supplied or file-loaded loopback API/MCP token fail-closed.
pub fn validate_ui_token(raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.len() < MIN_UI_TOKEN_LEN || trimmed.len() > 256 {
        return Err(ConfigError::Validation(format!(
            "API/MCP token must be {MIN_UI_TOKEN_LEN}..=256 printable ASCII characters"
        )));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ConfigError::Validation(
            "API/MCP token must contain printable non-whitespace ASCII characters only".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Reads optional `MAGPIE_UI_TOKEN` from environment, failing closed if present and weak.
pub fn resolve_env_ui_token() -> Result<Option<String>, ConfigError> {
    match std::env::var("MAGPIE_UI_TOKEN") {
        Ok(raw) if !raw.trim().is_empty() => Ok(Some(validate_ui_token(&raw)?)),
        _ => Ok(None),
    }
}

/// Reads optional `MAGPIE_MCP_TOKEN` from environment (separate scoped MCP credential), failing closed if weak.
pub fn resolve_env_mcp_token() -> Result<Option<String>, ConfigError> {
    match std::env::var("MAGPIE_MCP_TOKEN") {
        Ok(raw) if !raw.trim().is_empty() => Ok(Some(validate_ui_token(&raw)?)),
        _ => Ok(None),
    }
}

pub(crate) fn canonicalize_path_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = normalized.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return normalized;
        };
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            return normalized;
        };
        cur = parent;
    }
    let mut base = fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

/// Rejects token file paths that would overwrite a database, sidecar, lock, config, or source file (R2-P2-10).
pub fn validate_token_file_path(path: &Path, db_path: &Path) -> Result<(), ConfigError> {
    if path.as_os_str().is_empty() {
        return Err(ConfigError::Validation(
            "token file path cannot be empty".to_string(),
        ));
    }
    let canon_tok = canonicalize_path_best_effort(path);
    let canon_db = canonicalize_path_best_effort(db_path);
    if path == db_path || canon_tok == canon_db {
        return Err(ConfigError::Validation(
            "token file path cannot equal storage.db_path".to_string(),
        ));
    }
    for suffix in [".lock", "-wal", "-shm", "-journal"] {
        let mut companion = canon_db.as_os_str().to_os_string();
        companion.push(suffix);
        if canon_tok.as_os_str() == companion {
            return Err(ConfigError::Validation(format!(
                "token file path {} cannot target database sidecar/lock file",
                path.display()
            )));
        }
    }
    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
        let lower_name = fname.to_ascii_lowercase();
        if lower_name.ends_with("-wal")
            || lower_name.ends_with("-shm")
            || lower_name.ends_with("-journal")
            || lower_name.ends_with(".lock")
        {
            return Err(ConfigError::Validation(format!(
                "refusing token file path {} targeting database sidecar or lock file",
                path.display()
            )));
        }
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "json"
                | "sqlite"
                | "sqlite3"
                | "db"
                | "wal"
                | "shm"
                | "journal"
                | "lock"
                | "toml"
                | "rs"
                | "yml"
                | "yaml"
        ) {
            return Err(ConfigError::Validation(format!(
                "refusing token file path {} with sensitive extension .{lower}",
                path.display()
            )));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.file_type().is_dir() {
            return Err(ConfigError::Validation(format!(
                "token file path {} must not be a symlink or directory",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Atomically write a secret token file with owner-only `0600` permissions on Unix.
pub fn write_secure_token_file(path: &Path, token: &str) -> Result<(), ConfigError> {
    let valid = validate_ui_token(token)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ConfigError::Validation(format!(
                "refusing to write API/MCP token through symlink {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(ConfigError::Validation(format!(
                "API/MCP token path {} is not a regular file",
                path.display()
            )));
        }
    }
    let parent: PathBuf = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .components()
        .collect();
    if let Ok(meta) = fs::symlink_metadata(&parent) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(ConfigError::Validation(format!(
                "refusing to write API/MCP token in non-directory/symlink {}",
                parent.display()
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
            "refusing to write API/MCP token in non-directory/symlink {}",
            parent.display()
        )));
    }
    let tmp_path = parent.join(format!(".magpie-token-{}.tmp", uuid::Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|source| ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
        if let Err(source) = f.write_all(valid.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            });
        }
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|source| ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
        if let Err(source) = f.write_all(valid.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            });
        }
    }
    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: path.display().to_string(),
            source,
        });
    }
    Ok(())
}

/// Reads a loopback API/MCP token from an owner-only (`0600`) regular token file fail-closed.
pub fn read_secure_token_file(path: &Path) -> Result<String, ConfigError> {
    let meta = fs::symlink_metadata(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ConfigError::Validation(format!(
            "API/MCP token file {} must be a regular non-symlink file",
            path.display()
        )));
    }
    enforce_owner_only_permissions(path)?;
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    validate_ui_token(&raw)
}

/// Generates a 256-bit hex token using two random UUIDv4 values hashed through SHA-256.
pub fn generate_random_token_hex() -> String {
    let mut h = Sha256::new();
    h.update(uuid::Uuid::new_v4().as_bytes());
    h.update(uuid::Uuid::new_v4().as_bytes());
    hex::encode(h.finalize())
}

/// Loads an existing owner-only (`0600`) token file or creates a fresh 256-bit token atomically.
/// Fails closed if an existing path is a symlink, directory, or readable by group/other.
pub fn load_or_create_secure_token_file(
    path: &Path,
    explicit_token: Option<&str>,
    force_rotate: bool,
) -> Result<String, ConfigError> {
    if let Some(tok) = explicit_token {
        let valid = validate_ui_token(tok)?;
        write_secure_token_file(path, &valid)?;
        return Ok(valid);
    }
    if !force_rotate {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(ConfigError::Validation(format!(
                        "API/MCP token file {} must be a regular non-symlink file",
                        path.display()
                    )));
                }
                enforce_owner_only_permissions(path)?;
                let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
                if let Ok(valid) = validate_ui_token(&raw) {
                    return Ok(valid);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ConfigError::Io {
                    path: path.display().to_string(),
                    source,
                });
            }
        }
    }
    let fresh = generate_random_token_hex();
    write_secure_token_file(path, &fresh)?;
    Ok(fresh)
}

/// Resolves the OS-standard config path for the zero-CLI desktop app.
/// On macOS, preserves an existing `~/.config/magpie-v2/config.json` automatically so
/// alpha CLI users upgrading to `Magpie.app` keep their config, database, and searches.
pub fn default_desktop_config_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            let home_dir = PathBuf::from(home);
            let legacy = home_dir
                .join(".config")
                .join("magpie-v2")
                .join("config.json");
            if legacy.exists() {
                return legacy;
            }
            return home_dir
                .join("Library")
                .join("Application Support")
                .join("Magpie")
                .join("config.json");
        }
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|s| !s.is_empty()) {
            return PathBuf::from(appdata).join("Magpie").join("config.json");
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
            return PathBuf::from(profile)
                .join(".config")
                .join("magpie-v2")
                .join("config.json");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(xdg).join("magpie-v2").join("config.json");
        }
        if let Some(home) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
            return PathBuf::from(home)
                .join(".config")
                .join("magpie-v2")
                .join("config.json");
        }
    }
    PathBuf::from("config.json")
}

/// Resolves the default owner-only human Control UI/API token file path.
pub fn resolve_ui_token_path(cfg: &AppConfig) -> PathBuf {
    if let Some(p) = &cfg.ui.token_file {
        return p.clone();
    }
    let dir = cfg
        .storage
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(".magpie-v2-api.token")
}

/// Resolves the default owner-only scoped MCP token file path (distinct from human Control UI token).
pub fn resolve_mcp_token_path(cfg: &AppConfig) -> PathBuf {
    if let Some(p) = &cfg.ui.mcp_token_file {
        return p.clone();
    }
    let dir = cfg
        .storage
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    dir.join(".magpie-v2-mcp.token")
}

/// Atomically write a config JSON file with `0600` permissions on Unix (refusing symlinks/dirs).
pub fn write_secure_config(path: &Path, cfg: &AppConfig) -> Result<(), ConfigError> {
    cfg.validate()?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(ConfigError::Validation(format!(
                "refusing to write config through symlink {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(ConfigError::Validation(format!(
                "config path {} is not a regular file",
                path.display()
            )));
        }
    }
    let raw_parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent: PathBuf = raw_parent.components().collect();
    if let Ok(meta) = fs::symlink_metadata(&parent) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(ConfigError::Validation(format!(
                "refusing to write config inside symlink or non-directory {}",
                raw_parent.display()
            )));
        }
    }
    fs::create_dir_all(&parent).map_err(|source| ConfigError::Io {
        path: parent.display().to_string(),
        source,
    })?;
    let content = serde_json::to_string_pretty(cfg)?;
    let tmp_path = parent.join(format!(".magpie-config-{}.tmp", uuid::Uuid::new_v4()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|source| ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
        if let Err(source) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            });
        }
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|source| ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            })?;
        if let Err(source) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(ConfigError::Io {
                path: tmp_path.display().to_string(),
                source,
            });
        }
    }
    if let Err(source) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigError::Io {
            path: path.display().to_string(),
            source,
        });
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn resolve_relative_to_dir(base_dir: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn canonical_path_key(path: &Path) -> String {
    let canon = canonicalize_path_best_effort(path);
    let s = canon.to_string_lossy().into_owned();
    #[cfg(any(target_os = "macos", windows))]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        s
    }
}

impl AppConfig {
    /// Load config from disk (refusing symlinks, enforcing Unix 0600 permissions on the open FD,
    /// resolving relative paths against the config file's directory) and apply env overrides.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        use std::io::Read;
        let sym_meta = fs::symlink_metadata(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
            return Err(ConfigError::Validation(format!(
                "config file {} must be a regular non-symlink file",
                path.display()
            )));
        }
        let mut file = fs::File::open(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let fd_meta = file.metadata().map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if !fd_meta.file_type().is_file() {
            return Err(ConfigError::Validation(format!(
                "config file {} must be a regular non-symlink file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if sym_meta.dev() != fd_meta.dev() || sym_meta.ino() != fd_meta.ino() {
                return Err(ConfigError::Validation(format!(
                    "config file {} changed concurrently while opening",
                    path.display()
                )));
            }
            let mode = fd_meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(ConfigError::InsecurePermissions { mode });
            }
        }
        let mut raw = String::new();
        file.read_to_string(&mut raw).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let mut cfg: AppConfig = serde_json::from_str(&raw)?;
        let config_dir = canonicalize_path_best_effort(path)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        cfg.resolve_relative_paths(&config_dir);
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Resolves relative storage, browser profile, and token paths against `base_dir` so
    /// invoking `magpie-v2 --config /path/to/config.json` from any CWD uses the same state.
    pub fn resolve_relative_paths(&mut self, base_dir: &Path) {
        self.storage.db_path = resolve_relative_to_dir(base_dir, &self.storage.db_path);
        self.browser.user_data_dir = resolve_relative_to_dir(base_dir, &self.browser.user_data_dir);
        for prof in self.browser.profiles.values_mut() {
            prof.user_data_dir = resolve_relative_to_dir(base_dir, &prof.user_data_dir);
        }
        if let Some(p) = &self.ui.token_file {
            self.ui.token_file = Some(resolve_relative_to_dir(base_dir, p));
        }
        if let Some(p) = &self.ui.mcp_token_file {
            self.ui.mcp_token_file = Some(resolve_relative_to_dir(base_dir, p));
        }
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

    /// Stable doctor-proof namespace bound to BOTH the active profile name AND the canonical
    /// Chrome `user_data_dir` so changing `--user-data-dir` invalidates prior proofs (R2-P1-07).
    pub fn doctor_profile_key(&self) -> String {
        let canon = canonicalize_path_best_effort(&self.browser.user_data_dir);
        let mut hasher = Sha256::new();
        hasher.update(canon.to_string_lossy().as_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("{}@{}", self.active_profile_name(), &digest[..16])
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
        for (label, path) in [
            ("feed.sse_path", self.feed.sse_path.as_str()),
            ("feed.batch_path", self.feed.batch_path.as_str()),
            ("feed.discovery_path", self.feed.discovery_path.as_str()),
            (
                "feed.reselling_import_path",
                self.feed.reselling_import_path.as_str(),
            ),
        ] {
            crate::feed::resolve_same_origin_feed_url(&self.feed.base_url, path).map_err(|e| {
                ConfigError::Validation(format!("{label} invalid: {e}"))
            })?;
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
        if let Err(msg) = validate_arm_duration_seconds(p.arm_duration_seconds) {
            return Err(ConfigError::Validation(msg));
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

        // 4. Loopback-only UI & webhook receiver + safe distinct token file paths
        if !is_loopback_host(&self.ui.bind_host) {
            return Err(ConfigError::Validation(
                "ui.bind_host must be loopback (127.0.0.1 or ::1)".to_string(),
            ));
        }
        let ui_tok_path = resolve_ui_token_path(self);
        let mcp_tok_path = resolve_mcp_token_path(self);
        validate_token_file_path(&ui_tok_path, &self.storage.db_path)?;
        validate_token_file_path(&mcp_tok_path, &self.storage.db_path)?;
        if canonical_path_key(&ui_tok_path) == canonical_path_key(&mcp_tok_path) {
            return Err(ConfigError::Validation(
                "ui.token_file and ui.mcp_token_file must be distinct files".to_string(),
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
            if prof.debug_port == self.browser.debug_port
                && canonicalize_path_best_effort(&prof.user_data_dir)
                    != canonicalize_path_best_effort(&self.browser.user_data_dir)
            {
                return Err(ConfigError::Validation(format!(
                    "browser.profiles.{name}.debug_port {} conflicts with browser.debug_port using a different user_data_dir",
                    prof.debug_port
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

    #[cfg(unix)]
    #[test]
    fn reuses_and_rotates_secure_token_file_fail_closed() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("magpie_tok_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let tok_path = dir.join(".magpie-v2-api.token");

        let first = load_or_create_secure_token_file(&tok_path, None, false).unwrap();
        assert_eq!(first.len(), 64);

        // Reuses identical token on restart
        let second = load_or_create_secure_token_file(&tok_path, None, false).unwrap();
        assert_eq!(first, second);

        // Rotates cleanly when requested
        let rotated = load_or_create_secure_token_file(&tok_path, None, true).unwrap();
        assert_ne!(first, rotated);

        // Fails closed on loose permissions
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_or_create_secure_token_file(&tok_path, None, false),
            Err(ConfigError::InsecurePermissions { .. })
        ));

        // Fails closed on symlinks
        let target = dir.join("real_tok");
        write_secure_token_file(&target, &rotated).unwrap();
        let sym = dir.join("sym_tok");
        symlink(&target, &sym).unwrap();
        assert!(load_or_create_secure_token_file(&sym, None, false).is_err());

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
