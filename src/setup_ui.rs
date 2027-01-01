//! Local browser GUI setup wizard (`magpie-v2` on first run or `magpie-v2 --setup`).
//!
//! Security invariants:
//! - Strictly loopback-only (`127.0.0.1`) with strict `Host`, `Origin`, and `Sec-Fetch-Site`
//!   checks blocking DNS rebinding and cross-site CSRF.
//! - Per-session 256-bit `setup_token` is NEVER embedded in `GET /` HTML and NEVER placed on
//!   a subprocess command line (`ps aux` clean). Browser auto-unlock uses a single-use, 60-second
//!   launch code via an ephemeral `0600` local HTML redirect file exchanged at
//!   `POST /setup/api/session/exchange`.
//! - Zero automatic network calls: Vinotify `/discovery/v2` is called ONLY when the user clicks
//!   "Check Token", and only against the server-configured `feed_base_url` (no SSRF).
//! - Writes `config.json` atomically with owner-only `0600` permissions (never through symlinks),
//!   requires explicit overwrite confirmation if `config.json` already exists, and initializes
//!   in safe `fast_hold` mode with `enable_auto_submit = false` and `mcp_allow_turbo_arm = false`.
//! - Zero `innerHTML` string interpolation in the Setup HTML/JS (pure DOM `createElement` +
//!   `.textContent` + `addEventListener`).

use crate::cdp::client::{detect_chrome_binary, CdpClient, ChromeProcess};
use crate::cdp::executor::run_doctor;
use crate::config::{
    write_secure_config, AppConfig, CAP_MAX_CHECKOUT_TOTAL_MINOR, CAP_MAX_DAILY_COUNT,
    CAP_MAX_DAILY_SPEND_MINOR, CAP_MAX_ITEM_PRICE_MINOR,
};
use crate::feed::batch::DiscoveryClient;
use crate::markets::{extract_listing_id, market_table, MarketRegistry};
use crate::setup::{
    build_guided_config, format_minor_major, mask_token, open_path_in_browser,
    parse_exclude_words, parse_major_currency_to_minor, resolve_absolute_path,
    write_ephemeral_ui_launcher, EphemeralLauncherGuard, SetupParams, DEFAULT_DISCOVERY_PATH,
    DEFAULT_VINOTIFY_BASE_URL,
};
use crate::store::Store;
use anyhow::{bail, Context, Result};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupOutcome {
    StartRuntime,
    Exit,
}

#[derive(Debug, Clone)]
pub struct SetupUiOptions {
    pub config_path: PathBuf,
    pub cdp_port_override: Option<u16>,
    pub user_data_dir_override: Option<PathBuf>,
    pub feed_base_url: String,
    pub env_token: Option<String>,
    pub expected_port: Option<u16>,
}

struct OneTimeSetupCode {
    code: String,
    expires_at: chrono::DateTime<Utc>,
    failed_attempts: u8,
}

#[derive(Clone)]
pub struct SetupLaunchHandle {
    slot: Arc<Mutex<Option<OneTimeSetupCode>>>,
}

impl SetupLaunchHandle {
    pub fn mint_launch_code(&self, ttl_secs: i64) -> String {
        let code = generate_setup_token();
        let clamped = ttl_secs.clamp(5, 120);
        if let Ok(mut guard) = self.slot.lock() {
            *guard = Some(OneTimeSetupCode {
                code: code.clone(),
                expires_at: Utc::now() + chrono::Duration::seconds(clamped),
                failed_attempts: 0,
            });
        }
        code
    }
}

struct SetupBrowserSession {
    chrome: ChromeProcess,
    cdp: CdpClient,
}

#[derive(Debug, Clone, Serialize)]
struct DoctorSummary {
    market: String,
    hold_passed: bool,
    pay_passed: bool,
}

#[derive(Clone)]
struct SetupState {
    opts: Arc<SetupUiOptions>,
    setup_token: Arc<String>,
    launch_slot: Arc<Mutex<Option<OneTimeSetupCode>>>,
    saved_config: Arc<Mutex<Option<AppConfig>>>,
    doctor_summary: Arc<Mutex<Option<DoctorSummary>>>,
    browser: Arc<AsyncMutex<Option<SetupBrowserSession>>>,
    finish_tx: Arc<Mutex<Option<oneshot::Sender<SetupOutcome>>>>,
}

fn generate_setup_token() -> String {
    let mut h = Sha256::new();
    h.update(Uuid::new_v4().as_bytes());
    h.update(Uuid::new_v4().as_bytes());
    hex::encode(h.finalize())
}

fn token_matches(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() || b.is_empty() {
        return false;
    }
    a.ct_eq(b).into()
}

fn is_allowed_loopback_host_header(host: &str, expected_port: Option<u16>) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let allowed_names = ["127.0.0.1", "[::1]", "localhost"];
    match expected_port {
        Some(port) => allowed_names.iter().any(|name| h == format!("{name}:{port}")),
        None => allowed_names.iter().any(|name| {
            h == *name
                || h.strip_prefix(&format!("{name}:"))
                    .map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                    .unwrap_or(false)
        }),
    }
}

fn is_allowed_origin_header(origin: &str, expected_port: Option<u16>) -> bool {
    let trimmed = origin.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') || rest.contains('@') {
        return false;
    }
    is_allowed_loopback_host_header(rest, expected_port)
}

fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

fn validate_config_path_not_symlink(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "config path {} must be a regular non-symlink file",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}

async fn setup_security_middleware(
    State(state): State<SetupState>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Strict loopback Host header check (defeats DNS rebinding)
    let host_ok = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|h| is_allowed_loopback_host_header(h, state.opts.expected_port))
        .unwrap_or(false);
    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "host_not_loopback" })),
        )
            .into_response();
    }

    // 2. Strict Origin header check when present on any request
    if let Some(origin_hdr) = req.headers().get("origin") {
        let origin_ok = origin_hdr
            .to_str()
            .ok()
            .map(|o| is_allowed_origin_header(o, state.opts.expected_port))
            .unwrap_or(false);
        if !origin_ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "origin_forbidden" })),
            )
                .into_response();
        }
    }

    let path = req.uri().path();
    let is_post = req.method() == Method::POST;

    // 3. Require loopback Origin + Sec-Fetch-Site: same-origin (when present) on all POST routes
    if is_post && path.starts_with("/setup/api/") {
        let origin_present_and_loopback = req
            .headers()
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .map(|o| is_allowed_origin_header(o, state.opts.expected_port))
            .unwrap_or(false);
        if !origin_present_and_loopback {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "origin_required_for_setup_post" })),
            )
                .into_response();
        }
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            if !sfs.eq_ignore_ascii_case("same-origin") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "cross_site_setup_request_blocked" })),
                )
                    .into_response();
            }
        }
    }

    // 4. Per-session setup token required on every `/setup/api/*` route except single-use exchange
    if path.starts_with("/setup/api/") && !(path == "/setup/api/session/exchange" && is_post) {
        let header_tok = req
            .headers()
            .get("x-magpie-setup-token")
            .and_then(|v| v.to_str().ok());
        let bearer_tok = extract_bearer_token(req.headers());
        let authorized = header_tok
            .or(bearer_tok)
            .map(|t| token_matches(t, &state.setup_token))
            .unwrap_or(false);
        if !authorized {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "setup_token_required" })),
            )
                .into_response();
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "referrer-policy",
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    resp
}

/// Builds the hardened local Setup UI router, returning `(Router, setup_token, launch_handle, outcome_rx)`.
pub fn build_setup_router(
    opts: SetupUiOptions,
) -> (Router, String, SetupLaunchHandle, oneshot::Receiver<SetupOutcome>) {
    let setup_token = generate_setup_token();
    let launch_slot = Arc::new(Mutex::new(None));
    let launch_handle = SetupLaunchHandle {
        slot: Arc::clone(&launch_slot),
    };
    let (finish_tx, finish_rx) = oneshot::channel();
    let state = SetupState {
        opts: Arc::new(opts),
        setup_token: Arc::new(setup_token.clone()),
        launch_slot,
        saved_config: Arc::new(Mutex::new(None)),
        doctor_summary: Arc::new(Mutex::new(None)),
        browser: Arc::new(AsyncMutex::new(None)),
        finish_tx: Arc::new(Mutex::new(Some(finish_tx))),
    };

    let router = Router::new()
        .route("/", get(setup_index_html))
        .route("/setup/api/session/exchange", post(post_setup_exchange))
        .route("/setup/api/state", get(get_setup_state))
        .route("/setup/api/test-token", post(post_test_token))
        .route("/setup/api/save", post(post_save_setup))
        .route("/setup/api/login", post(post_launch_login))
        .route("/setup/api/doctor", post(post_run_doctor))
        .route("/setup/api/finish", post(post_finish_setup))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            setup_security_middleware,
        ))
        .with_state(state);

    (router, setup_token, launch_handle, finish_rx)
}

/// Runs the local Browser GUI Setup wizard on loopback (`127.0.0.1:43121`, or an ephemeral
/// loopback port if 43121 is busy) and returns whether the user chose to start Magpie immediately.
pub async fn run_browser_setup(
    config_path: &Path,
    cdp_port_override: Option<u16>,
    user_data_dir_override: Option<PathBuf>,
) -> Result<SetupOutcome> {
    if let Err(msg) = validate_config_path_not_symlink(config_path) {
        bail!("refusing setup: {msg}");
    }

    let feed_base_url = std::env::var("MAGPIE_FEED_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_VINOTIFY_BASE_URL.to_string());
    crate::feed::resolve_same_origin_feed_url(&feed_base_url, DEFAULT_DISCOVERY_PATH)
        .map_err(|e| anyhow::anyhow!("invalid MAGPIE_FEED_URL '{feed_base_url}': {e}"))?;
    let env_token = std::env::var("MAGPIE_FEED_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let listener = match TcpListener::bind("127.0.0.1:43121").await {
        Ok(l) => l,
        Err(_) => TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind local loopback port for Setup UI")?,
    };
    let bound_port = listener.local_addr()?.port();
    let setup_url = format!("http://127.0.0.1:{bound_port}");

    let (router, setup_token, launch_handle, finish_rx) = build_setup_router(SetupUiOptions {
        config_path: config_path.to_path_buf(),
        cdp_port_override,
        user_data_dir_override,
        feed_base_url,
        env_token,
        expected_port: Some(bound_port),
    });

    // Launch browser via an ephemeral 0600 redirect file carrying ONLY a single-use 60s code
    struct ClearLauncherOnDrop(Arc<Mutex<Option<EphemeralLauncherGuard>>>);
    impl Drop for ClearLauncherOnDrop {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.0.lock() {
                let _ = slot.take();
            }
        }
    }
    let launcher_slot: Arc<Mutex<Option<EphemeralLauncherGuard>>> = Arc::new(Mutex::new(None));
    let _launcher_drop_guard = ClearLauncherOnDrop(Arc::clone(&launcher_slot));

    let launch_code = launch_handle.mint_launch_code(60);
    let launcher_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.exists())
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let opened = match write_ephemeral_ui_launcher(&launcher_dir, &setup_url, &launch_code) {
        Ok(guard) => {
            let path = guard.path().to_path_buf();
            if let Ok(mut slot) = launcher_slot.lock() {
                *slot = Some(guard);
            }
            let ok = open_path_in_browser(&path).is_ok();
            let slot_c = Arc::clone(&launcher_slot);
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                if let Ok(mut slot) = slot_c.lock() {
                    let _ = slot.take();
                }
            });
            ok
        }
        Err(_) => false,
    };

    println!("=== Magpie v2 Browser Setup ===");
    println!("Setup URL : {setup_url}");
    println!("Config    : {}", config_path.display());
    if opened {
        println!("Opened the setup page in your browser.");
        println!("If the browser did not open, visit {setup_url} and paste this one-time setup token:");
    } else {
        println!("Open {setup_url} in your browser and paste this one-time setup token:");
    }
    println!("  {setup_token}");
    println!("Press Ctrl+C to cancel setup.");

    let outcome_cell: Arc<Mutex<SetupOutcome>> = Arc::new(Mutex::new(SetupOutcome::Exit));
    let outcome_c = Arc::clone(&outcome_cell);
    let shutdown_signal = async move {
        tokio::select! {
            res = finish_rx => {
                if let Ok(outcome) = res {
                    if let Ok(mut g) = outcome_c.lock() {
                        *g = outcome;
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\nSetup cancelled.");
            }
        }
    };

    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal)
        .await
        .context("Setup UI server exited with error")?;

    let outcome = outcome_cell
        .lock()
        .map(|g| *g)
        .unwrap_or(SetupOutcome::Exit);
    Ok(outcome)
}

async fn setup_index_html() -> Html<&'static str> {
    Html(SETUP_HTML)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangePayload {
    code: String,
}

async fn post_setup_exchange(
    State(state): State<SetupState>,
    Json(body): Json<ExchangePayload>,
) -> (StatusCode, Json<Value>) {
    let candidate = body.code.trim();
    if candidate.len() != 64 || !candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_launch_code" })),
        );
    }
    let mut guard = match state.launch_slot.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "launch_slot_poisoned" })),
            );
        }
    };
    let Some(entry) = guard.as_mut() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "launch_code_unavailable_or_used" })),
        );
    };
    if Utc::now() > entry.expires_at {
        *guard = None;
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "launch_code_expired" })),
        );
    }
    if token_matches(candidate, &entry.code) {
        *guard = None;
        (
            StatusCode::OK,
            Json(json!({ "ok": true, "setup_token": state.setup_token.as_str() })),
        )
    } else {
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        if entry.failed_attempts >= 3 {
            *guard = None;
        }
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_launch_code" })),
        )
    }
}

fn sorted_market_options() -> Vec<Value> {
    let featured = ["UK", "FR", "DE", "IT", "ES", "NL", "PL", "US", "AU"];
    let table = market_table();
    let mut codes: Vec<&String> = table.keys().collect();
    codes.sort_by(|a, b| {
        let pa = featured.iter().position(|f| f == &a.as_str()).unwrap_or(999);
        let pb = featured.iter().position(|f| f == &b.as_str()).unwrap_or(999);
        pa.cmp(&pb).then_with(|| a.cmp(b))
    });
    codes
        .into_iter()
        .filter_map(|c| {
            let p = table.get(c)?;
            Some(json!({
                "code": p.code,
                "origin": p.origin,
                "currency": p.currency,
                "pay_eligible": p.pay_eligible,
                "featured": featured.contains(&p.code.as_str()),
            }))
        })
        .collect()
}

async fn get_setup_state(State(state): State<SetupState>) -> (StatusCode, Json<Value>) {
    let config_exists = validate_config_path_not_symlink(&state.opts.config_path).unwrap_or(false);
    let saved = state
        .saved_config
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false);
    let doctor = state
        .doctor_summary
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let chrome_open = state.browser.lock().await.is_some();
    let detected_chrome = detect_chrome_binary(None);
    let discovery_url = format!(
        "{}{DEFAULT_DISCOVERY_PATH}",
        state.opts.feed_base_url.trim_end_matches('/')
    );

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "config_path": state.opts.config_path.display().to_string(),
            "config_exists": config_exists,
            "saved": saved,
            "feed_base_url": state.opts.feed_base_url,
            "discovery_url": discovery_url,
            "has_env_token": state.opts.env_token.is_some(),
            "env_token_masked": state.opts.env_token.as_deref().map(mask_token),
            "detected_chrome": detected_chrome,
            "chrome_open": chrome_open,
            "doctor": doctor,
            "markets": sorted_market_options(),
            "defaults": {
                "markets": ["UK"],
                "max_item_price": "50.00",
                "max_checkout_total": "65.00",
                "max_daily_spend": "200.00",
                "max_daily_count": 5,
                "title_exclude_all": "fake, replica, damaged, ripped",
                "debug_port": state.opts.cdp_port_override.unwrap_or(9222),
            },
            "ceilings": {
                "max_item_price": format_minor_major(CAP_MAX_ITEM_PRICE_MINOR),
                "max_checkout_total": format_minor_major(CAP_MAX_CHECKOUT_TOTAL_MINOR),
                "max_daily_spend": format_minor_major(CAP_MAX_DAILY_SPEND_MINOR),
                "max_daily_count": CAP_MAX_DAILY_COUNT,
            }
        })),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestTokenPayload {
    #[serde(default)]
    bearer_token: Option<String>,
    #[serde(default)]
    use_env_token: bool,
}

fn resolve_bearer_token(
    opts: &SetupUiOptions,
    provided: Option<&str>,
    use_env: bool,
) -> Result<String, String> {
    if use_env {
        if let Some(tok) = opts.env_token.as_deref() {
            if !tok.trim().is_empty() {
                return Ok(tok.trim().to_string());
            }
        }
        return Err("MAGPIE_FEED_TOKEN is not set in the environment".to_string());
    }
    let tok = provided.unwrap_or("").trim();
    if tok.is_empty() {
        return Err("Paste your Vinotify token (vni_...) first".to_string());
    }
    Ok(tok.to_string())
}

async fn post_test_token(
    State(state): State<SetupState>,
    Json(body): Json<TestTokenPayload>,
) -> (StatusCode, Json<Value>) {
    let token = match resolve_bearer_token(
        &state.opts,
        body.bearer_token.as_deref(),
        body.use_env_token,
    ) {
        Ok(t) => t,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": msg })),
            );
        }
    };

    let client = match DiscoveryClient::new(
        &state.opts.feed_base_url,
        &token,
        DEFAULT_DISCOVERY_PATH,
    ) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Invalid feed configuration: {e}") })),
            );
        }
    };

    match client.discover(&[]).await {
        Ok(disc) => {
            let searches: Vec<Value> = disc
                .searches
                .iter()
                .take(8)
                .map(|s| {
                    json!({
                        "id": s.id,
                        "name": s.name.as_deref().unwrap_or("(unnamed)"),
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "search_count": disc.searches.len(),
                    "searches": searches,
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": format!("Connection check failed: {e}") })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveSetupPayload {
    #[serde(default)]
    bearer_token: Option<String>,
    #[serde(default)]
    use_env_token: bool,
    markets: Vec<String>,
    max_item_price: String,
    max_checkout_total: String,
    max_daily_spend: String,
    max_daily_count: u32,
    #[serde(default)]
    title_exclude_all: String,
    #[serde(default)]
    chrome_path: Option<String>,
    #[serde(default)]
    overwrite: bool,
}

async fn post_save_setup(
    State(state): State<SetupState>,
    Json(body): Json<SaveSetupPayload>,
) -> (StatusCode, Json<Value>) {
    let config_exists = match validate_config_path_not_symlink(&state.opts.config_path) {
        Ok(exists) => exists,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": msg })),
            );
        }
    };
    let already_saved_here = state
        .saved_config
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(false);
    if config_exists && !already_saved_here && !body.overwrite {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "error": "config_exists_confirm_overwrite",
                "message": "config.json already exists. Check the overwrite box to replace it."
            })),
        );
    }

    let bearer_token = match resolve_bearer_token(
        &state.opts,
        body.bearer_token.as_deref(),
        body.use_env_token,
    ) {
        Ok(t) => t,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": msg })),
            );
        }
    };

    let mut markets = Vec::new();
    for m in &body.markets {
        let up = m.trim().to_ascii_uppercase();
        if !up.is_empty() && !markets.contains(&up) {
            markets.push(up);
        }
    }
    if markets.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Select at least one Vinted market" })),
        );
    }
    let registry = match MarketRegistry::new(&markets, &HashMap::new()) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Invalid market: {e}") })),
            );
        }
    };

    let max_item_price_minor = match parse_major_currency_to_minor(
        &body.max_item_price,
        5_000,
        1,
        CAP_MAX_ITEM_PRICE_MINOR,
    ) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Max item price: {msg}") })),
            );
        }
    };
    let max_checkout_total_minor = match parse_major_currency_to_minor(
        &body.max_checkout_total,
        (max_item_price_minor + 1_500).min(CAP_MAX_CHECKOUT_TOTAL_MINOR),
        max_item_price_minor,
        CAP_MAX_CHECKOUT_TOTAL_MINOR,
    ) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Max checkout total: {msg}") })),
            );
        }
    };
    let max_daily_spend_minor = match parse_major_currency_to_minor(
        &body.max_daily_spend,
        (max_checkout_total_minor * 4).clamp(20_000, CAP_MAX_DAILY_SPEND_MINOR),
        max_checkout_total_minor,
        CAP_MAX_DAILY_SPEND_MINOR,
    ) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Max daily spend: {msg}") })),
            );
        }
    };
    if body.max_daily_count == 0 || body.max_daily_count > CAP_MAX_DAILY_COUNT {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": format!("Max daily orders must be between 1 and {CAP_MAX_DAILY_COUNT}")
            })),
        );
    }

    let chrome_path = match body
        .chrome_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => {
            if detect_chrome_binary(None).is_some() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": "Chrome is already detected automatically; use config.json or MAGPIE_CHROME_PATH to override it."
                    })),
                );
            }
            let candidate = Path::new(p);
            if !candidate.is_absolute() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": "Chrome binary path must be an absolute path."
                    })),
                );
            }
            let allowed_names = [
                "google chrome",
                "chromium",
                "microsoft edge",
                "brave browser",
                "chrome",
                "chrome.exe",
                "chromium-browser",
                "google-chrome",
                "google-chrome-stable",
                "msedge",
                "msedge.exe",
                "brave",
                "brave.exe",
            ];
            let name_ok = candidate
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| allowed_names.contains(&n.to_ascii_lowercase().as_str()))
                .unwrap_or(false);
            if !name_ok {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": "Chrome binary path must point to a Chromium-family browser executable."
                    })),
                );
            }
            match fs::symlink_metadata(candidate) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if (meta.permissions().mode() & 0o111) == 0 {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "ok": false,
                                    "error": "Chrome binary path is not executable."
                                })),
                            );
                        }
                    }
                    Some(p.to_string())
                }
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(json!({
                            "ok": false,
                            "error": "Chrome binary path must point to an existing non-symlink file."
                        })),
                    );
                }
            }
        }
        None => None,
    };

    let title_exclude_all = parse_exclude_words(&body.title_exclude_all, &[]);
    let abs_config_path = resolve_absolute_path(&state.opts.config_path);
    let base_dir = abs_config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let user_data_dir = state
        .opts
        .user_data_dir_override
        .clone()
        .map(|p| resolve_absolute_path(&p))
        .unwrap_or_else(|| base_dir.join(".magpie-v2-chrome-profile"));
    let db_path = base_dir.join("magpie-v2.sqlite3");
    let debug_port = state.opts.cdp_port_override.unwrap_or(9222);

    let cfg = match build_guided_config(SetupParams {
        feed_base_url: state.opts.feed_base_url.clone(),
        bearer_token,
        markets: markets.clone(),
        max_item_price_minor,
        max_checkout_total_minor,
        max_daily_spend_minor,
        max_daily_count: body.max_daily_count,
        title_exclude_all,
        chrome_path,
        user_data_dir,
        debug_port,
        db_path,
    }) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Config validation failed: {e}") })),
            );
        }
    };

    if let Err(e) = write_secure_config(&state.opts.config_path, &cfg) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("Failed to save config.json: {e}") })),
        );
    }

    if let Ok(mut slot) = state.saved_config.lock() {
        *slot = Some(cfg);
    }
    let primary = registry.profiles().first().copied();
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "config_path": state.opts.config_path.display().to_string(),
            "markets": markets,
            "primary_market": primary.map(|p| p.code.as_str()).unwrap_or("UK"),
            "primary_origin": primary.map(|p| p.origin.as_str()).unwrap_or("https://www.vinted.co.uk"),
            "mode": "fast_hold",
            "auto_submit": false
        })),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchLoginPayload {
    #[serde(default)]
    market: Option<String>,
}

async fn ensure_setup_browser<'a>(
    guard: &'a mut Option<SetupBrowserSession>,
    cfg: &AppConfig,
) -> Result<&'a SetupBrowserSession, String> {
    let mut ready = false;
    if let Some(sess) = guard.as_mut() {
        if !sess.cdp.is_closed() {
            ready = true;
        } else if let Ok(cdp) = CdpClient::connect(&sess.chrome.ws_url).await {
            // Preserve existing Chrome process ownership while reconnecting the WebSocket.
            sess.cdp = cdp;
            ready = true;
        }
    }
    if !ready {
        let chrome = ChromeProcess::connect_or_launch(&cfg.browser)
            .await
            .map_err(|e| format!("Failed to launch Chrome: {e}"))?;
        let cdp = CdpClient::connect(&chrome.ws_url)
            .await
            .map_err(|e| format!("Failed to connect to Chrome DevTools: {e}"))?;
        *guard = Some(SetupBrowserSession { chrome, cdp });
    }
    guard
        .as_ref()
        .ok_or_else(|| "Chrome session unavailable".to_string())
}

async fn post_launch_login(
    State(state): State<SetupState>,
    Json(body): Json<LaunchLoginPayload>,
) -> (StatusCode, Json<Value>) {
    let cfg = match state.saved_config.lock().ok().and_then(|g| g.clone()) {
        Some(c) => c,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Save config.json first before launching Chrome." })),
            );
        }
    };
    let registry = match cfg.build_market_registry() {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Market config invalid: {e}") })),
            );
        }
    };
    let profile = match body.market.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(code) => match registry.profile(code) {
            Some(p) => p,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("Market {code} is not selected in config.") })),
                );
            }
        },
        None => match registry.profiles().first().copied() {
            Some(p) => p,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "No markets configured." })),
                );
            }
        },
    };

    let mut guard = state.browser.lock().await;
    let sess = match ensure_setup_browser(&mut guard, &cfg).await {
        Ok(s) => s,
        Err(msg) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": msg })),
            );
        }
    };
    let url = format!("{}/", profile.origin);
    match sess.cdp.create_target(&url, false).await {
        Ok(tid) => {
            let _ = sess.cdp.activate_target(&tid).await;
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "market": profile.code,
                    "origin": profile.origin,
                    "user_data_dir": cfg.browser.user_data_dir.display().to_string(),
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": format!("Failed to open Vinted tab: {e}") })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorSetupPayload {
    item_url: String,
}

async fn post_run_doctor(
    State(state): State<SetupState>,
    Json(body): Json<DoctorSetupPayload>,
) -> (StatusCode, Json<Value>) {
    let cfg = match state.saved_config.lock().ok().and_then(|g| g.clone()) {
        Some(c) => c,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Save config.json first before running doctor." })),
            );
        }
    };
    let registry = match cfg.build_market_registry() {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Market config invalid: {e}") })),
            );
        }
    };
    let item_url = body.item_url.trim();
    let Some(profile) = registry.profile_for_url(item_url) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": format!(
                    "URL must match one of your selected Vinted markets ({})",
                    registry.origins().join(", ")
                )
            })),
        );
    };
    let Some(item_id) = extract_listing_id(item_url) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "Paste a direct Vinted listing link ending in /items/<id>."
            })),
        );
    };

    let (store, _db_lock) = match Store::open_locked(&cfg.storage.db_path) {
        Ok(pair) => pair,
        Err(e) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "error": format!("Database is locked by another Magpie instance: {e}")
                })),
            );
        }
    };
    match store.count_unsettled_payments() {
        Ok(0) => {}
        Ok(n) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({
                    "ok": false,
                    "error": format!("Refusing doctor while {n} unsettled payment(s) need reconciliation.")
                })),
            );
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "ok": false,
                    "error": format!("Refusing doctor: could not verify unsettled payments ({e}).")
                })),
            );
        }
    }

    let mut guard = state.browser.lock().await;
    let sess = match ensure_setup_browser(&mut guard, &cfg).await {
        Ok(s) => s,
        Err(msg) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "ok": false, "error": msg })),
            );
        }
    };

    let report = run_doctor(
        &sess.cdp,
        profile,
        item_url,
        &item_id,
        cfg.browser.nav_timeout_ms,
    )
    .await;

    if let Some(pass) = &report.pass {
        let key = cfg.doctor_profile_key();
        if let Err(e) = store.record_doctor_pass_for_profile(&key, pass) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("Failed to save doctor proof: {e}") })),
            );
        }
        if let Ok(mut d) = state.doctor_summary.lock() {
            *d = Some(DoctorSummary {
                market: report.market.clone(),
                hold_passed: pass.hold_passed,
                pay_passed: pass.pay_passed,
            });
        }
    }

    let steps: Vec<Value> = report
        .steps
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "scope": s.scope,
                "ok": s.ok,
                "detail": s.detail,
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "market": report.market,
            "hold_passed": report.hold_passed,
            "pay_passed": report.pay_passed,
            "steps": steps,
        })),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishSetupPayload {
    start_magpie: bool,
}

async fn post_finish_setup(
    State(state): State<SetupState>,
    Json(body): Json<FinishSetupPayload>,
) -> (StatusCode, Json<Value>) {
    if body.start_magpie {
        let has_saved = state
            .saved_config
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false);
        if !has_saved {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Save config.json first before starting Magpie."
                })),
            );
        }
        // Keep the freshly signed-in Chrome open so main startup reattaches immediately
        if let Some(sess) = state.browser.lock().await.as_ref() {
            sess.chrome.set_keep_open(true);
        }
    }

    let outcome = if body.start_magpie {
        SetupOutcome::StartRuntime
    } else {
        SetupOutcome::Exit
    };
    let tx_opt = state.finish_tx.lock().ok().and_then(|mut g| g.take());
    if let Some(tx) = tx_opt {
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let _ = tx.send(outcome);
        });
    }

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "action": if body.start_magpie { "starting" } else { "exiting" }
        })),
    )
}

const SETUP_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Magpie v2 — Guided Setup</title>
<style>
  :root {
    --bg: #0b0e14; --panel: #131823; --panel-2: #182030; --border: #253045;
    --text: #e6edf7; --muted: #93a4be; --green: #22c55e;
    --amber: #f59e0b; --red: #ef4444; --blue: #3b82f6;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text); padding: 28px 18px 48px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.45;
  }
  code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .wrap { max-width: 760px; margin: 0 auto; }
  .header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 20px; flex-wrap: wrap; }
  .title { font-size: 22px; font-weight: 800; letter-spacing: .2px; }
  .subtitle { color: var(--muted); font-size: 13px; margin-top: 4px; }
  .badge { background: rgba(34,197,94,.14); color: var(--green); border: 1px solid rgba(34,197,94,.35); padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; white-space: nowrap; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 16px; }
  .card.dim { opacity: .62; }
  .step-head { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
  .step-num { width: 26px; height: 26px; border-radius: 999px; background: var(--panel-2); border: 1px solid var(--border); display: inline-flex; align-items: center; justify-content: center; font-weight: 800; font-size: 13px; color: var(--green); }
  .step-title { font-size: 16px; font-weight: 700; }
  .hint { color: var(--muted); font-size: 12.5px; margin: 4px 0 10px; }
  .field { margin-bottom: 12px; }
  .field label { display: block; font-size: 12.5px; font-weight: 600; color: #cbd5e1; margin-bottom: 5px; }
  input[type="text"], input[type="number"], input[type="password"], select {
    width: 100%; background: var(--panel-2); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 9px 11px; font-size: 13.5px;
  }
  input:focus, select:focus { outline: 2px solid rgba(59,130,246,.55); border-color: var(--blue); }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  button {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 14px; font-size: 13.5px; font-weight: 600; cursor: pointer;
  }
  button:hover:not(:disabled) { border-color: #465878; }
  button:disabled { opacity: .45; cursor: not-allowed; }
  button.primary { background: var(--green); color: #052e16; border: 0; font-weight: 800; }
  button.primary:hover:not(:disabled) { filter: brightness(1.06); }
  button.secondary { background: rgba(59,130,246,.16); color: #93c5fd; border-color: rgba(59,130,246,.45); }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; margin: 6px 0 8px; }
  .chip {
    display: inline-flex; align-items: center; gap: 6px; padding: 6px 11px;
    border-radius: 8px; border: 1px solid var(--border); background: var(--panel-2);
    font-size: 13px; font-weight: 600; cursor: pointer; user-select: none;
  }
  .chip.active { background: rgba(34,197,94,.16); border-color: var(--green); color: #bbf7d0; }
  .chip small { color: var(--muted); font-weight: 500; }
  .banner { border-radius: 10px; padding: 12px 14px; margin-bottom: 14px; display: none; justify-content: space-between; align-items: center; gap: 10px; font-size: 13px; }
  .banner.show { display: flex; }
  .banner.err { background: rgba(239,68,68,.14); border: 1px solid var(--red); color: #fecaca; }
  .banner.ok { background: rgba(34,197,94,.14); border: 1px solid var(--green); color: #bbf7d0; }
  .banner.warn { background: rgba(245,158,11,.14); border: 1px solid var(--amber); color: #fde68a; }
  .status-box { margin-top: 10px; padding: 10px 12px; border-radius: 8px; background: var(--panel-2); border: 1px solid var(--border); font-size: 12.5px; display: none; }
  .status-box.show { display: block; }
  .ok-text { color: var(--green); font-weight: 700; }
  .err-text { color: var(--red); font-weight: 700; }
  .check-row { display: flex; align-items: center; gap: 8px; font-size: 13px; color: #cbd5e1; margin: 8px 0; cursor: pointer; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border-bottom: 1px solid var(--border); padding: 6px 8px; text-align: left; }
  th { color: var(--muted); }
  .hidden { display: none !important; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <div class="title">Magpie v2 — Guided Setup</div>
      <div class="subtitle">Local setup wizard on <code>127.0.0.1</code>. No network check runs unless you click a button.</div>
    </div>
    <span class="badge">Safe default: fast_hold</span>
  </div>

  <div class="banner err" id="err-banner"><span id="err-text"></span><button id="btn-err-close" type="button">Dismiss</button></div>
  <div class="banner ok" id="ok-banner"><span id="ok-text"></span></div>

  <div class="card hidden" id="unlock-card">
    <div class="step-head"><span class="step-num">!</span><span class="step-title">Unlock Setup Page</span></div>
    <div class="hint">Paste the one-time setup token shown in your terminal.</div>
    <div class="row">
      <input id="setup-token-input" type="text" placeholder="Paste 64-character setup token from terminal" style="flex:1;min-width:240px" />
      <button class="primary" id="btn-unlock-setup" type="button">Unlock</button>
    </div>
  </div>

  <div id="wizard-body" class="hidden">
    <div class="card">
      <div class="step-head"><span class="step-num">1</span><span class="step-title">Vinotify Integration Token</span></div>
      <div class="hint">Get a read-only Integration API token (<code>vni_...</code>) from your Vinotify account settings.</div>
      <label class="check-row hidden" id="env-token-wrap">
        <input type="checkbox" id="chk-env-token" />
        <span id="env-token-label">Use MAGPIE_FEED_TOKEN from environment</span>
      </label>
      <div class="row">
        <input id="token-input" class="mono" type="text" placeholder="vni_..." autocomplete="off" spellcheck="false" style="flex:1;min-width:240px" />
        <button class="secondary" id="btn-test-token" type="button">Check Token</button>
      </div>
      <div class="hint" id="discovery-hint">Optional: sends a read-only check only when you click Check Token.</div>
      <div class="status-box" id="token-result"></div>
    </div>

    <div class="card">
      <div class="step-head"><span class="step-num">2</span><span class="step-title">Vinted Market &amp; Safety Spend Limits</span></div>
      <div class="field">
        <label>Select Vinted market(s)</label>
        <div class="chips" id="featured-markets"></div>
        <div class="row" style="margin-top:6px">
          <select id="more-markets" style="max-width:260px"></select>
          <button id="btn-add-market" type="button">Add Market</button>
          <span class="hint" id="selected-markets-hint" style="margin:0"></span>
        </div>
      </div>

      <div class="grid2">
        <div class="field">
          <label id="lbl-max-item">Max item price (GBP)</label>
          <input id="inp-max-item" type="text" value="50.00" />
        </div>
        <div class="field">
          <label id="lbl-max-checkout">Max checkout total incl. shipping &amp; fee (GBP)</label>
          <input id="inp-max-checkout" type="text" value="65.00" />
        </div>
        <div class="field">
          <label id="lbl-max-daily">Max daily spend (GBP)</label>
          <input id="inp-max-daily" type="text" value="200.00" />
        </div>
        <div class="field">
          <label id="lbl-max-count">Max daily orders</label>
          <input id="inp-max-count" type="number" min="1" max="20" value="5" />
        </div>
      </div>
      <div class="hint" id="ceilings-hint"></div>

      <div class="field">
        <label>Title words to block (comma-separated, leave blank for none)</label>
        <input id="inp-excludes" type="text" value="fake, replica, damaged, ripped" />
      </div>

      <div class="field">
        <label>Google Chrome / Chromium</label>
        <div class="hint" id="chrome-status" style="margin-top:0"></div>
        <input id="inp-chrome-path" class="mono hidden" type="text" placeholder="Full path to Chrome binary (leave blank for default)" />
      </div>

      <label class="check-row hidden" id="overwrite-wrap">
        <input type="checkbox" id="chk-overwrite" />
        <span id="overwrite-label">config.json already exists — overwrite it</span>
      </label>

      <div class="row" style="margin-top:14px">
        <button class="primary" id="btn-save" type="button">Save config.json</button>
        <span class="hint" id="save-meta" style="margin:0">Saves owner-only (0600) config in safe fast_hold mode (auto_submit = false).</span>
      </div>
      <div class="status-box" id="save-result"></div>
    </div>

    <div class="card dim" id="step3-card">
      <div class="step-head"><span class="step-num">3</span><span class="step-title">Sign in to Vinted &amp; Start Magpie</span></div>
      <div class="hint">Save <code>config.json</code> above first. Then sign in to Vinted inside Magpie's dedicated Chrome profile and optionally run a live <code>doctor</code> check.</div>

      <div class="row" style="margin-bottom:14px">
        <button class="secondary" id="btn-login" type="button" disabled>Open Chrome to Sign in to Vinted</button>
        <span class="hint" id="login-status" style="margin:0"></span>
      </div>

      <div class="field">
        <label>Optional: run live doctor check on a Vinted item URL (presses Buy now once, NEVER presses Pay)</label>
        <div class="row">
          <input id="inp-doctor-url" class="mono" type="text" placeholder="https://www.vinted.co.uk/items/123456789" style="flex:1;min-width:240px" disabled />
          <button id="btn-doctor" type="button" disabled>Run Doctor</button>
        </div>
        <div class="status-box" id="doctor-result"></div>
      </div>

      <div class="row" style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border)">
        <button class="primary" id="btn-start" type="button" disabled>Start Magpie &amp; Open Control UI</button>
        <button id="btn-exit" type="button">Finish &amp; Exit</button>
      </div>
    </div>
  </div>
</div>

<script>
let SETUP_TOKEN = "";
let ALL_MARKETS = [];
let SELECTED_MARKETS = ["UK"];
let CONFIG_SAVED = false;

function el(tag, text, cls) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = String(text);
  return n;
}

function showError(msg) {
  const b = document.getElementById("err-banner");
  const t = document.getElementById("err-text");
  if (msg) {
    t.textContent = String(msg);
    b.classList.add("show");
  } else {
    t.textContent = "";
    b.classList.remove("show");
  }
}

function showOk(msg) {
  const b = document.getElementById("ok-banner");
  const t = document.getElementById("ok-text");
  if (msg) {
    t.textContent = String(msg);
    b.classList.add("show");
  } else {
    t.textContent = "";
    b.classList.remove("show");
  }
}

async function setupApi(path, method = "GET", body = null) {
  const headers = { "X-Magpie-Setup-Token": SETUP_TOKEN };
  if (body !== null) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : null,
  });
  const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
  return { ok: res.ok, status: res.status, data };
}

function primaryCurrency() {
  const first = ALL_MARKETS.find((m) => m.code === SELECTED_MARKETS[0]);
  return first ? first.currency : "GBP";
}

function primaryOrigin() {
  const first = ALL_MARKETS.find((m) => m.code === SELECTED_MARKETS[0]);
  return first ? first.origin : "https://www.vinted.co.uk";
}

function updateCurrencyLabels() {
  const cur = primaryCurrency();
  document.getElementById("lbl-max-item").textContent = `Max item price (${cur})`;
  document.getElementById("lbl-max-checkout").textContent = `Max checkout total incl. shipping & fee (${cur})`;
  document.getElementById("lbl-max-daily").textContent = `Max daily spend per currency (${cur}, resets 00:00 UTC)`;
  document.getElementById("selected-markets-hint").textContent = `Selected: ${SELECTED_MARKETS.join(", ")} (primary ${cur}; daily order count is global)`;
  document.getElementById("inp-doctor-url").placeholder = `${primaryOrigin()}/items/123456789`;
}

function markDirty() {
  if (CONFIG_SAVED) {
    setStep3Enabled(false);
    showOk("");
  }
}

function renderMarkets() {
  const chips = document.getElementById("featured-markets");
  chips.replaceChildren();
  const visible = ALL_MARKETS.filter((m) => m.featured || SELECTED_MARKETS.includes(m.code));
  for (const m of visible) {
    const active = SELECTED_MARKETS.includes(m.code);
    const btn = el("button", "", active ? "chip active" : "chip");
    btn.type = "button";
    btn.appendChild(el("span", m.code));
    btn.appendChild(el("small", m.currency));
    btn.addEventListener("click", () => {
      if (SELECTED_MARKETS.includes(m.code)) {
        if (SELECTED_MARKETS.length > 1) {
          SELECTED_MARKETS = SELECTED_MARKETS.filter((c) => c !== m.code);
        }
      } else {
        SELECTED_MARKETS.push(m.code);
      }
      renderMarkets();
      updateCurrencyLabels();
      markDirty();
    });
    chips.appendChild(btn);
  }

  const sel = document.getElementById("more-markets");
  sel.replaceChildren();
  const opt0 = el("option", "Other supported markets...");
  opt0.value = "";
  sel.appendChild(opt0);
  for (const m of ALL_MARKETS) {
    if (!SELECTED_MARKETS.includes(m.code)) {
      const opt = el("option", `${m.code} — ${m.origin} (${m.currency})`);
      opt.value = m.code;
      sel.appendChild(opt);
    }
  }
  updateCurrencyLabels();
}

function setStep3Enabled(enabled) {
  CONFIG_SAVED = enabled;
  document.getElementById("step3-card").classList.toggle("dim", !enabled);
  document.getElementById("btn-login").disabled = !enabled;
  document.getElementById("inp-doctor-url").disabled = !enabled;
  document.getElementById("btn-doctor").disabled = !enabled;
  document.getElementById("btn-start").disabled = !enabled;
}

async function loadState() {
  const { ok, data } = await setupApi("/setup/api/state");
  if (!ok || !data.ok) {
    document.getElementById("unlock-card").classList.remove("hidden");
    document.getElementById("wizard-body").classList.add("hidden");
    return false;
  }
  document.getElementById("unlock-card").classList.add("hidden");
  document.getElementById("wizard-body").classList.remove("hidden");
  ALL_MARKETS = Array.isArray(data.markets) ? data.markets : [];
  SELECTED_MARKETS = Array.isArray(data.defaults && data.defaults.markets)
    ? [...data.defaults.markets]
    : ["UK"];
  renderMarkets();

  document.getElementById("discovery-hint").textContent =
    `Optional: sends a read-only request to ${data.discovery_url} only when you click Check Token.`;
  document.getElementById("ceilings-hint").textContent =
    `Hard safety ceilings: item <= ${data.ceilings.max_item_price}, checkout <= ${data.ceilings.max_checkout_total}, daily <= ${data.ceilings.max_daily_spend}, orders <= ${data.ceilings.max_daily_count}.`;

  if (data.has_env_token) {
    const wrap = document.getElementById("env-token-wrap");
    wrap.classList.remove("hidden");
    document.getElementById("env-token-label").textContent =
      `Use MAGPIE_FEED_TOKEN from environment (${data.env_token_masked || "set"})`;
  }

  const chromeStatus = document.getElementById("chrome-status");
  const chromeInput = document.getElementById("inp-chrome-path");
  if (data.detected_chrome) {
    chromeStatus.textContent = `Detected Chrome: ${data.detected_chrome}`;
    chromeInput.classList.add("hidden");
  } else {
    chromeStatus.textContent = "Chrome was not found in default paths. Enter a path below or leave blank to set later.";
    chromeInput.classList.remove("hidden");
  }

  if (data.config_exists && !data.saved) {
    document.getElementById("overwrite-wrap").classList.remove("hidden");
    document.getElementById("overwrite-label").textContent =
      `${data.config_path} already exists — check to overwrite it`;
  }
  setStep3Enabled(Boolean(data.saved));
  return true;
}

async function initAuth() {
  try {
    const hash = window.location.hash || "";
    const match = hash.match(/(?:^#|&)launch=([0-9a-fA-F]{64})(?:&|$)/);
    if (match && match[1]) {
      const code = match[1];
      history.replaceState(null, "", window.location.pathname + window.location.search);
      const res = await fetch("/setup/api/session/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok && data.setup_token) {
        SETUP_TOKEN = String(data.setup_token).trim();
        sessionStorage.setItem("magpie_setup_token", SETUP_TOKEN);
      }
    } else {
      SETUP_TOKEN = (sessionStorage.getItem("magpie_setup_token") || "").trim();
    }
  } catch {}
  if (SETUP_TOKEN) {
    const ok = await loadState();
    if (ok) return;
  }
  document.getElementById("unlock-card").classList.remove("hidden");
}

document.getElementById("btn-err-close").addEventListener("click", () => showError(""));

document.getElementById("btn-unlock-setup").addEventListener("click", async () => {
  showError("");
  const val = document.getElementById("setup-token-input").value.trim();
  if (!val) return;
  SETUP_TOKEN = val;
  try { sessionStorage.setItem("magpie_setup_token", SETUP_TOKEN); } catch {}
  const ok = await loadState();
  if (!ok) {
    showError("Invalid setup token. Copy the token printed in your terminal.");
  }
});

document.getElementById("chk-env-token").addEventListener("change", (ev) => {
  document.getElementById("token-input").disabled = Boolean(ev.target.checked);
});

document.getElementById("btn-add-market").addEventListener("click", () => {
  const code = document.getElementById("more-markets").value;
  if (code && !SELECTED_MARKETS.includes(code)) {
    SELECTED_MARKETS.push(code);
    renderMarkets();
    markDirty();
  }
});

["token-input", "inp-max-item", "inp-max-checkout", "inp-max-daily", "inp-max-count", "inp-excludes", "inp-chrome-path"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => markDirty());
});
document.getElementById("chk-env-token").addEventListener("change", () => markDirty());

document.getElementById("btn-test-token").addEventListener("click", async () => {
  showError("");
  const box = document.getElementById("token-result");
  box.replaceChildren(el("span", "Checking token..."));
  box.classList.add("show");
  const useEnv = document.getElementById("chk-env-token").checked;
  const tok = document.getElementById("token-input").value.trim();
  const { ok, data } = await setupApi("/setup/api/test-token", "POST", {
    bearer_token: useEnv ? null : tok,
    use_env_token: useEnv,
  });
  box.replaceChildren();
  if (ok && data.ok) {
    box.appendChild(el("div", `Connected! Found ${data.search_count} active search(es) on Vinotify.`, "ok-text"));
    if (Array.isArray(data.searches) && data.searches.length > 0) {
      const ul = el("div", "", "hint");
      ul.style.marginTop = "6px";
      for (const s of data.searches) {
        ul.appendChild(el("div", `• #${s.id}: ${s.name}`));
      }
      box.appendChild(ul);
    }
  } else {
    box.appendChild(el("div", data.error || "Token check failed.", "err-text"));
  }
});

document.getElementById("btn-save").addEventListener("click", async () => {
  showError("");
  showOk("");
  const useEnv = document.getElementById("chk-env-token").checked;
  const tok = document.getElementById("token-input").value.trim();
  const rawCount = document.getElementById("inp-max-count").value.trim();
  if (!/^\d+$/.test(rawCount)) {
    setStep3Enabled(false);
    showError("Max daily orders must be a whole number (no decimals).");
    return;
  }
  const countVal = Number(rawCount);
  const chromeVal = document.getElementById("inp-chrome-path").value.trim();
  const overwrite = document.getElementById("chk-overwrite").checked;
  const payload = {
    bearer_token: useEnv ? null : tok,
    use_env_token: useEnv,
    markets: SELECTED_MARKETS,
    max_item_price: document.getElementById("inp-max-item").value.trim(),
    max_checkout_total: document.getElementById("inp-max-checkout").value.trim(),
    max_daily_spend: document.getElementById("inp-max-daily").value.trim(),
    max_daily_count: Number.isSafeInteger(countVal) ? countVal : 0,
    title_exclude_all: document.getElementById("inp-excludes").value,
    chrome_path: chromeVal || null,
    overwrite,
  };
  const { ok, data } = await setupApi("/setup/api/save", "POST", payload);
  const box = document.getElementById("save-result");
  box.replaceChildren();
  if (ok && data.ok) {
    box.classList.add("show");
    box.appendChild(
      el("div", `Saved owner-only (0600) config to ${data.config_path} (mode=${data.mode}, auto_submit=${data.auto_submit}).`, "ok-text")
    );
    document.getElementById("overwrite-wrap").classList.add("hidden");
    setStep3Enabled(true);
    showOk("config.json saved. Continue to Step 3 below to sign in to Vinted or start Magpie.");
  } else {
    setStep3Enabled(false);
    box.classList.remove("show");
    if (data.error === "config_exists_confirm_overwrite") {
      document.getElementById("overwrite-wrap").classList.remove("hidden");
    }
    showError(data.message || data.error || "Could not save config.json");
  }
});

document.getElementById("btn-login").addEventListener("click", async () => {
  showError("");
  const st = document.getElementById("login-status");
  st.textContent = "Launching Chrome...";
  const { ok, data } = await setupApi("/setup/api/login", "POST", {
    market: SELECTED_MARKETS[0] || null,
  });
  if (ok && data.ok) {
    st.textContent = `Opened ${data.origin}. Sign in, check address & card, and make sure Vinted balance is off.`;
  } else {
    st.textContent = "";
    showError(data.error || "Could not open Chrome.");
  }
});

document.getElementById("btn-doctor").addEventListener("click", async () => {
  showError("");
  const url = document.getElementById("inp-doctor-url").value.trim();
  if (!url) {
    showError("Paste a direct Vinted /items/<id> URL first.");
    return;
  }
  const box = document.getElementById("doctor-result");
  box.replaceChildren(el("span", "Running live doctor check in Chrome (never clicks Pay)..."));
  box.classList.add("show");
  const { ok, data } = await setupApi("/setup/api/doctor", "POST", { item_url: url });
  box.replaceChildren();
  if (!ok || !data.ok) {
    box.appendChild(el("div", data.error || "Doctor failed.", "err-text"));
    return;
  }
  box.appendChild(
    el(
      "div",
      `Doctor [${data.market}]: hold_passed=${data.hold_passed}, pay_passed=${data.pay_passed}`,
      data.hold_passed ? "ok-text" : "err-text"
    )
  );
  if (Array.isArray(data.steps) && data.steps.length > 0) {
    const tbl = el("table");
    const thead = el("thead");
    const hr = el("tr");
    ["Status", "Scope", "Check", "Detail"].forEach((h) => hr.appendChild(el("th", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);
    const tbody = el("tbody");
    for (const s of data.steps) {
      const tr = el("tr");
      tr.appendChild(el("td", s.ok ? "OK" : "FAIL", s.ok ? "ok-text" : "err-text"));
      tr.appendChild(el("td", s.scope));
      tr.appendChild(el("td", s.id, "mono"));
      tr.appendChild(el("td", s.detail));
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    box.appendChild(tbl);
  }
});

async function finishSetup(startMagpie) {
  showError("");
  document.getElementById("btn-start").disabled = true;
  document.getElementById("btn-exit").disabled = true;
  const { ok, data } = await setupApi("/setup/api/finish", "POST", { start_magpie: startMagpie });
  if (!ok || !data.ok) {
    document.getElementById("btn-start").disabled = !CONFIG_SAVED;
    document.getElementById("btn-exit").disabled = false;
    showError(data.error || "Could not finish setup.");
    return;
  }
  try { sessionStorage.removeItem("magpie_setup_token"); } catch {}
  if (startMagpie) {
    showOk("Setup complete! Starting Magpie v2 — the unlocked Control UI will open in a moment. You can close this tab.");
  } else {
    showOk("Setup complete! You can close this tab. Run 'magpie-v2 --open' whenever you are ready.");
  }
}

document.getElementById("btn-start").addEventListener("click", () => finishSetup(true));
document.getElementById("btn-exit").addEventListener("click", () => finishSetup(false));

initAuth();
</script>
</body>
</html>
"#;
