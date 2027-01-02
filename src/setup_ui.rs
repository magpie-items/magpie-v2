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
use crate::markets::{all_market_codes, extract_listing_id, market_table, MarketRegistry};
use crate::setup::{
    build_guided_config, format_minor_major, mask_token, open_path_in_browser,
    parse_exclude_words, parse_major_currency_to_minor, resolve_absolute_path,
    write_ephemeral_ui_launcher, EphemeralLauncherGuard, SetupParams, DEFAULT_DISCOVERY_PATH,
    DEFAULT_VINOTIFY_BASE_URL,
};
use crate::store::Store;
use crate::ui_theme::SHARED_UI_CSS;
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
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};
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

const SETUP_SESSION_COOKIE_NAME: &str = "magpie_setup_session";

fn extract_cookie_value<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    let v_trimmed = v.trim();
                    if !v_trimmed.is_empty() {
                        return Some(v_trimmed);
                    }
                }
            }
        }
    }
    None
}

fn build_setup_cookie_header(token: &str) -> Option<HeaderValue> {
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    HeaderValue::from_str(&format!(
        "{SETUP_SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/"
    ))
    .ok()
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

    // 4. Per-session setup token (header or HttpOnly same-origin cookie) required on every `/setup/api/*` route except exchange
    if path.starts_with("/setup/api/") && !(path == "/setup/api/session/exchange" && is_post) {
        let header_tok = req
            .headers()
            .get("x-magpie-setup-token")
            .and_then(|v| v.to_str().ok());
        let bearer_tok = extract_bearer_token(req.headers());
        let explicit_candidate = header_tok.or(bearer_tok);
        let cookie_candidate = extract_cookie_value(req.headers(), SETUP_SESSION_COOKIE_NAME);
        let explicit_ok = explicit_candidate
            .map(|t| token_matches(t, &state.setup_token))
            .unwrap_or(false);
        let cookie_ok = !explicit_ok
            && explicit_candidate.is_none()
            && cookie_candidate
                .map(|t| token_matches(t, &state.setup_token))
                .unwrap_or(false);
        if cookie_ok {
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
            if is_post {
                let csrf_hdr = req
                    .headers()
                    .get("x-magpie-requested-with")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v.trim() == "1")
                    .unwrap_or(false);
                if !csrf_hdr {
                    return (
                        StatusCode::FORBIDDEN,
                        Json(json!({ "ok": false, "error": "csrf_header_required_for_setup_cookie_post" })),
                    )
                        .into_response();
                }
            }
        } else if !explicit_ok {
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
        .route("/favicon.ico", get(favicon_no_content))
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

/// Optional desktop hooks for `run_browser_setup_with_hooks`.
pub struct SetupSessionHooks {
    pub shutdown_rx: Option<watch::Receiver<bool>>,
    pub on_ready: Option<Box<dyn FnOnce(String, SetupLaunchHandle) + Send>>,
}

/// Runs the local Browser GUI Setup wizard on loopback (`127.0.0.1:43121`, or an ephemeral
/// loopback port if 43121 is busy) and returns whether the user chose to start Magpie immediately.
pub async fn run_browser_setup(
    config_path: &Path,
    cdp_port_override: Option<u16>,
    user_data_dir_override: Option<PathBuf>,
) -> Result<SetupOutcome> {
    run_browser_setup_with_hooks(
        config_path,
        cdp_port_override,
        user_data_dir_override,
        SetupSessionHooks {
            shutdown_rx: None,
            on_ready: None,
        },
    )
    .await
}

/// Runs the local Browser GUI Setup wizard with optional desktop lifecycle & launch hooks.
pub async fn run_browser_setup_with_hooks(
    config_path: &Path,
    cdp_port_override: Option<u16>,
    user_data_dir_override: Option<PathBuf>,
    mut hooks: SetupSessionHooks,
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

    if let Some(on_ready) = hooks.on_ready.take() {
        on_ready(setup_url.clone(), launch_handle.clone());
    }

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

    let suppress_browser = std::env::var("MAGPIE_NO_BROWSER")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let launch_code = launch_handle.mint_launch_code(60);
    let launcher_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty() && p.exists())
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let opened = if suppress_browser {
        false
    } else {
        match write_ephemeral_ui_launcher(&launcher_dir, &setup_url, &launch_code) {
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
        }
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
    let mut external_shutdown_rx = hooks.shutdown_rx.take();
    let shutdown_signal = async move {
        let external_fut = async {
            if let Some(rx) = external_shutdown_rx.as_mut() {
                loop {
                    if *rx.borrow() {
                        return;
                    }
                    if rx.changed().await.is_err() {
                        return;
                    }
                }
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            res = finish_rx => {
                if let Ok(outcome) = res {
                    if let Ok(mut g) = outcome_c.lock() {
                        *g = outcome;
                    }
                }
            }
            _ = external_fut => {
                tracing::info!("Setup UI received external shutdown signal");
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

async fn setup_index_html() -> Html<String> {
    Html(SETUP_HTML_TEMPLATE.replace("/*__SHARED_UI_CSS__*/", SHARED_UI_CSS))
}

async fn favicon_no_content() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangePayload {
    code: String,
}

async fn post_setup_exchange(
    State(state): State<SetupState>,
    Json(body): Json<ExchangePayload>,
) -> Response {
    let candidate = body.code.trim();
    if candidate.len() != 64 || !candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_launch_code" })),
        )
            .into_response();
    }
    let mut guard = match state.launch_slot.lock() {
        Ok(g) => g,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "launch_slot_poisoned" })),
            )
                .into_response();
        }
    };
    let Some(entry) = guard.as_mut() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "launch_code_unavailable_or_used" })),
        )
            .into_response();
    };
    if Utc::now() > entry.expires_at {
        *guard = None;
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "launch_code_expired" })),
        )
            .into_response();
    }
    if token_matches(candidate, &entry.code) {
        *guard = None;
        let mut resp = (
            StatusCode::OK,
            Json(json!({ "ok": true, "setup_token": state.setup_token.as_str() })),
        )
            .into_response();
        if let Some(cookie_val) = build_setup_cookie_header(state.setup_token.as_str()) {
            resp.headers_mut().insert(header::SET_COOKIE, cookie_val);
        }
        resp
    } else {
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        if entry.failed_attempts >= 3 {
            *guard = None;
        }
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_launch_code" })),
        )
            .into_response()
    }
}

fn sorted_market_options() -> Vec<Value> {
    let featured = ["UK", "FR", "DE", "IT", "ES", "NL", "PL", "US"];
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
                "markets": all_market_codes(),
                "max_item_price": format_minor_major(CAP_MAX_ITEM_PRICE_MINOR),
                "max_checkout_total": format_minor_major(CAP_MAX_CHECKOUT_TOTAL_MINOR),
                "max_daily_spend": format_minor_major(CAP_MAX_DAILY_SPEND_MINOR),
                "max_daily_count": CAP_MAX_DAILY_COUNT,
                "title_exclude_all": "",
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
            let active_markets = disc.active_markets();
            let searches: Vec<Value> = disc
                .searches
                .iter()
                .take(8)
                .map(|s| {
                    json!({
                        "id": s.id,
                        "name": s.name.as_deref().unwrap_or("(unnamed)"),
                        "markets": s.markets,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "search_count": disc.searches.len(),
                    "active_markets": active_markets,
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
    #[serde(default)]
    markets: Option<Vec<String>>,
    #[serde(default)]
    max_item_price: Option<String>,
    #[serde(default)]
    max_checkout_total: Option<String>,
    #[serde(default)]
    max_daily_spend: Option<String>,
    #[serde(default)]
    max_daily_count: Option<u32>,
    #[serde(default)]
    title_exclude_all: Option<String>,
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

    let markets = match body.markets {
        Some(list) => {
            let mut parsed = Vec::new();
            for m in &list {
                let up = m.trim().to_ascii_uppercase();
                if !up.is_empty() && !parsed.contains(&up) {
                    parsed.push(up);
                }
            }
            if parsed.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "Select at least one Vinted market" })),
                );
            }
            parsed
        }
        None => all_market_codes(),
    };
    let registry = match MarketRegistry::new(&markets, &HashMap::new()) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Invalid market: {e}") })),
            );
        }
    };

    let max_item_price_minor = match body.max_item_price.as_deref() {
        Some(raw) => match parse_major_currency_to_minor(
            raw,
            CAP_MAX_ITEM_PRICE_MINOR,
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
        },
        None => CAP_MAX_ITEM_PRICE_MINOR,
    };
    let max_checkout_total_minor = match body.max_checkout_total.as_deref() {
        Some(raw) => match parse_major_currency_to_minor(
            raw,
            CAP_MAX_CHECKOUT_TOTAL_MINOR,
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
        },
        None => CAP_MAX_CHECKOUT_TOTAL_MINOR,
    };
    let max_daily_spend_minor = match body.max_daily_spend.as_deref() {
        Some(raw) => match parse_major_currency_to_minor(
            raw,
            CAP_MAX_DAILY_SPEND_MINOR,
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
        },
        None => CAP_MAX_DAILY_SPEND_MINOR,
    };
    let max_daily_count = body.max_daily_count.unwrap_or(CAP_MAX_DAILY_COUNT);
    if max_daily_count == 0 || max_daily_count > CAP_MAX_DAILY_COUNT {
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

    let title_exclude_all = body
        .title_exclude_all
        .as_deref()
        .map(|s| parse_exclude_words(s, &[]))
        .unwrap_or_default();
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
        max_daily_count,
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

    let observed_url = report
        .facts
        .iter()
        .find(|(k, _)| k == "url" || k == "listing_url")
        .map(|(_, v)| v.clone());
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
            "observed_url": observed_url,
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

const SETUP_HTML_TEMPLATE: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Magpie — Setup</title>
<style>
/*__SHARED_UI_CSS__*/
.chrome-line {
  display: flex;
  align-items: center;
  gap: var(--space-1);
  min-height: var(--compact-h);
  font-size: var(--text-sm);
  font-weight: 600;
  color: var(--ink);
}
.saved-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
  padding-bottom: var(--space-3);
  margin-bottom: var(--space-3);
  border-bottom: 1px solid var(--border);
}
.saved-heading {
  display: flex;
  align-items: center;
  gap: var(--space-1);
  font-size: var(--text-md);
  font-weight: 600;
  color: var(--ink);
}
.footer-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
  margin-top: var(--space-3);
  padding-top: var(--space-3);
  border-top: 1px solid var(--border);
}
.status-list {
  margin-top: var(--space-1);
  display: flex;
  flex-direction: column;
  gap: 4px;
  font-size: var(--text-sm);
  font-weight: 400;
  color: var(--muted);
}
.doctor-table-wrap {
  margin-top: var(--space-1);
  color: var(--ink);
  font-weight: 400;
}
.step-pass { color: var(--accent); font-weight: 600; }
.step-fail { color: var(--danger); font-weight: 600; }
@media (max-width: 640px) {
  .saved-bar, .footer-bar { flex-direction: column; align-items: stretch; }
}
</style>
</head>
<body>
<main class="page page--narrow">
  <header class="page-header">
    <div class="page-title-group">
      <h1>Magpie</h1>
      <span class="meta-text" id="page-subtitle">Setup</span>
    </div>
    <span class="status-tag" id="header-status">
      <svg class="status-icon" id="header-icon-unsaved" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="8" cy="8" r="5" stroke="currentColor" stroke-width="1.75"/></svg>
      <svg class="status-icon hidden" id="header-icon-saved" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M3.5 8.5L6.5 11.5L12.5 4.5" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
      <span id="header-status-text">Not connected</span>
    </span>
  </header>

  <div class="notice notice--danger" id="err-banner" role="alert">
    <span id="err-text"></span>
    <button class="btn-compact" id="btn-err-close" type="button">Dismiss</button>
  </div>
  <div class="notice notice--accent" id="ok-banner" role="status">
    <span id="ok-text"></span>
  </div>

  <section class="surface stack-md hidden" id="unlock-card" aria-labelledby="unlock-heading">
    <h2 id="unlock-heading">Unlock setup</h2>
    <div class="input-row">
      <input id="setup-token-input" type="text" placeholder="Paste setup token from terminal" autocomplete="off" spellcheck="false" aria-label="Setup token" />
      <button class="btn-primary" id="btn-unlock-setup" type="button">Unlock</button>
    </div>
  </section>

  <div id="wizard-body" class="hidden">
    <section class="surface" id="config-view" aria-label="Connect Vinotify">
      <div class="stack-md">
        <h2 style="margin:0">Connect Vinotify</h2>
        <label class="check-control hidden" id="env-token-wrap">
          <input type="checkbox" id="chk-env-token" />
          <span id="env-token-label">Use MAGPIE_FEED_TOKEN</span>
        </label>
        <div class="field">
          <label class="field-label" for="token-input">API token</label>
          <div class="input-row">
            <input id="token-input" type="text" placeholder="vni_..." autocomplete="off" spellcheck="false" />
            <button id="btn-test-token" type="button">Check token</button>
          </div>
          <div class="inline-feedback" id="token-result" role="status"></div>
        </div>
        <div class="field" id="chrome-ready-row">
          <div class="chrome-line">
            <svg class="status-icon" style="color:var(--accent)" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M3.5 8.5L6.5 11.5L12.5 4.5" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
            <span id="chrome-status">Chrome ready · All 27 markets</span>
          </div>
        </div>
        <div class="field hidden" id="chrome-manual-row">
          <label class="field-label" for="inp-chrome-path">Chrome executable path</label>
          <input id="inp-chrome-path" type="text" placeholder="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" />
        </div>
        <label class="check-control hidden" id="overwrite-wrap">
          <input type="checkbox" id="chk-overwrite" />
          <span id="overwrite-label">Replace existing config.json</span>
        </label>
      </div>

      <div class="footer-bar">
        <button class="btn-primary" id="btn-save" type="button">Save and continue</button>
        <button id="btn-exit-config" type="button">Exit</button>
      </div>
    </section>

    <section class="surface hidden" id="ready-view" aria-label="Sign in to Vinted and start">
      <div class="saved-bar">
        <div class="saved-heading">
          <svg class="status-icon" style="color:var(--accent)" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M3.5 8.5L6.5 11.5L12.5 4.5" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>
          <span>Vinotify connected</span>
        </div>
        <button id="btn-edit-config" type="button">Edit token</button>
      </div>

      <div class="section-block" style="margin-top:0;padding-top:0;border-top:0">
        <h2>Vinted sign-in</h2>
        <div class="field">
          <label class="field-label" for="login-market">Vinted site</label>
          <div class="input-row">
            <div class="select-wrap">
              <select id="login-market" aria-label="Vinted site"></select>
              <svg class="select-chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4 6L8 10L12 6" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </div>
            <button id="btn-login" type="button">Open Chrome</button>
          </div>
          <div class="inline-feedback" id="login-status" role="status"></div>
        </div>
      </div>

      <div class="section-block">
        <h2>Checkout check</h2>
        <div class="field">
          <label class="field-label" for="inp-doctor-url">Vinted item URL</label>
          <div class="input-row">
            <input id="inp-doctor-url" type="text" placeholder="vinted.co.uk/items/..." autocomplete="off" spellcheck="false" />
            <button id="btn-doctor" type="button">Run check</button>
          </div>
          <div class="inline-feedback" id="doctor-result" role="status"></div>
        </div>
      </div>

      <div class="footer-bar">
        <button class="btn-primary" id="btn-start" type="button">Start Magpie</button>
        <button id="btn-exit" type="button">Exit</button>
      </div>
    </section>
  </div>
</main>

<script>
let SETUP_TOKEN = "";
let ALL_MARKETS = [];
let LOGIN_MARKET = "UK";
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

function setHeaderStatus(saved) {
  const tag = document.getElementById("header-status");
  const txt = document.getElementById("header-status-text");
  tag.classList.toggle("status-tag--accent", saved);
  document.getElementById("header-icon-unsaved").classList.toggle("hidden", saved);
  document.getElementById("header-icon-saved").classList.toggle("hidden", !saved);
  txt.textContent = saved ? "Connected" : "Not connected";
}

function showView(viewName) {
  const isReady = viewName === "ready";
  document.getElementById("config-view").classList.toggle("hidden", isReady);
  document.getElementById("ready-view").classList.toggle("hidden", !isReady);
  document.getElementById("page-subtitle").textContent = isReady ? "Ready" : "Setup";
}

async function setupApi(path, method = "GET", body = null) {
  const headers = { "X-Magpie-Requested-With": "1" };
  if (SETUP_TOKEN) headers["X-Magpie-Setup-Token"] = SETUP_TOKEN;
  if (body !== null) headers["Content-Type"] = "application/json";
  try {
    const res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers,
      body: body !== null ? JSON.stringify(body) : null,
    });
    const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: { ok: false, error: err && err.message ? err.message : "Connection failed" } };
  }
}

function selectedMarketProfile() {
  return ALL_MARKETS.find((m) => m.code === LOGIN_MARKET) || ALL_MARKETS[0] || { code: "UK", origin: "https://www.vinted.co.uk" };
}

function updateDoctorPlaceholder() {
  const prof = selectedMarketProfile();
  const host = String(prof.origin || "https://www.vinted.co.uk").replace(/^https?:\/\/(?:www\.)?/, "");
  document.getElementById("inp-doctor-url").placeholder = `${host}/items/...`;
}

function renderLoginMarketSelect() {
  const sel = document.getElementById("login-market");
  sel.replaceChildren();
  for (const m of ALL_MARKETS) {
    const host = String(m.origin || "").replace(/^https?:\/\/(?:www\.)?/, "");
    const opt = el("option", `${m.code} — ${host}`);
    opt.value = m.code;
    sel.appendChild(opt);
  }
  if (ALL_MARKETS.some((m) => m.code === LOGIN_MARKET)) {
    sel.value = LOGIN_MARKET;
  } else if (ALL_MARKETS.length > 0) {
    LOGIN_MARKET = ALL_MARKETS[0].code;
    sel.value = LOGIN_MARKET;
  }
  updateDoctorPlaceholder();
}

function markDirty() {
  if (CONFIG_SAVED) {
    CONFIG_SAVED = false;
    setHeaderStatus(false);
    showOk("");
  }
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
  renderLoginMarketSelect();

  if (data.has_env_token) {
    document.getElementById("env-token-wrap").classList.remove("hidden");
    document.getElementById("env-token-label").textContent =
      `Use MAGPIE_FEED_TOKEN (${data.env_token_masked || "set"})`;
  }

  if (data.detected_chrome) {
    document.getElementById("chrome-ready-row").classList.remove("hidden");
    document.getElementById("chrome-manual-row").classList.add("hidden");
    document.getElementById("chrome-status").textContent = "Chrome ready · All 27 markets";
  } else {
    document.getElementById("chrome-ready-row").classList.add("hidden");
    document.getElementById("chrome-manual-row").classList.remove("hidden");
  }

  if (data.config_exists && !data.saved) {
    document.getElementById("overwrite-wrap").classList.remove("hidden");
  }

  CONFIG_SAVED = Boolean(data.saved);
  setHeaderStatus(CONFIG_SAVED);
  showView(CONFIG_SAVED ? "ready" : "config");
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
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Magpie-Requested-With": "1",
        },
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
  const ok = await loadState();
  if (ok) return;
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
    showError("Invalid setup token. Copy the token shown in your terminal.");
  }
});

document.getElementById("chk-env-token").addEventListener("change", (ev) => {
  document.getElementById("token-input").disabled = Boolean(ev.target.checked);
  markDirty();
});

["token-input", "inp-chrome-path"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => markDirty());
});

document.getElementById("login-market").addEventListener("change", (ev) => {
  LOGIN_MARKET = ev.target.value || "UK";
  updateDoctorPlaceholder();
});

document.getElementById("btn-test-token").addEventListener("click", async () => {
  showError("");
  const box = document.getElementById("token-result");
  box.className = "inline-feedback show";
  box.replaceChildren(el("span", "Checking..."));
  const useEnv = document.getElementById("chk-env-token").checked;
  const tok = document.getElementById("token-input").value.trim();
  const { ok, data } = await setupApi("/setup/api/test-token", "POST", {
    bearer_token: useEnv ? null : tok,
    use_env_token: useEnv,
  });
  box.replaceChildren();
  if (ok && data.ok) {
    if (Array.isArray(data.active_markets) && data.active_markets.length > 0) {
      LOGIN_MARKET = data.active_markets[0];
      renderLoginMarketSelect();
    }
    box.className = "inline-feedback inline-feedback--ok show";
    const sc = Number(data.search_count || 0);
    box.appendChild(el("div", `Connected — ${sc} active ${sc === 1 ? "search" : "searches"}`));
    if (Array.isArray(data.searches) && data.searches.length > 0) {
      const list = el("div", "", "status-list");
      for (const s of data.searches) {
        const mkts = Array.isArray(s.markets) && s.markets.length > 0 ? ` · ${s.markets.join(", ")}` : "";
        list.appendChild(el("div", `${s.name}${mkts}`));
      }
      box.appendChild(list);
    }
  } else {
    box.className = "inline-feedback inline-feedback--err show";
    box.appendChild(el("div", data.error || "Connection check failed."));
  }
});

document.getElementById("btn-save").addEventListener("click", async () => {
  showError("");
  showOk("");
  const useEnv = document.getElementById("chk-env-token").checked;
  const tok = document.getElementById("token-input").value.trim();
  const chromeVal = document.getElementById("inp-chrome-path").value.trim();
  const overwrite = document.getElementById("chk-overwrite").checked;
  const payload = {
    bearer_token: useEnv ? null : tok,
    use_env_token: useEnv,
    chrome_path: chromeVal || null,
    overwrite,
  };
  const { ok, data } = await setupApi("/setup/api/save", "POST", payload);
  if (ok && data.ok) {
    document.getElementById("overwrite-wrap").classList.add("hidden");
    CONFIG_SAVED = true;
    setHeaderStatus(true);
    showView("ready");
  } else {
    CONFIG_SAVED = false;
    setHeaderStatus(false);
    if (data.error === "config_exists_confirm_overwrite") {
      document.getElementById("overwrite-wrap").classList.remove("hidden");
    }
    showError(data.message || data.error || "Could not save configuration.");
  }
});

document.getElementById("btn-edit-config").addEventListener("click", () => {
  showError("");
  showView("config");
});

document.getElementById("btn-login").addEventListener("click", async () => {
  showError("");
  const st = document.getElementById("login-status");
  st.className = "inline-feedback show";
  st.textContent = "Opening Chrome...";
  const { ok, data } = await setupApi("/setup/api/login", "POST", {
    market: LOGIN_MARKET || "UK",
  });
  if (ok && data.ok) {
    st.className = "inline-feedback inline-feedback--ok show";
    st.textContent = `Opened ${data.origin}`;
  } else {
    st.className = "inline-feedback";
    st.textContent = "";
    showError(data.error || "Could not open Chrome.");
  }
});

document.getElementById("btn-doctor").addEventListener("click", async () => {
  showError("");
  const url = document.getElementById("inp-doctor-url").value.trim();
  if (!url) {
    showError("Enter a Vinted /items/<id> URL.");
    return;
  }
  const box = document.getElementById("doctor-result");
  box.className = "inline-feedback show";
  box.replaceChildren(el("span", "Running check..."));
  const { ok, data } = await setupApi("/setup/api/doctor", "POST", { item_url: url });
  box.replaceChildren();
  if (!ok || !data.ok) {
    box.className = "inline-feedback inline-feedback--err show";
    box.appendChild(el("div", data.error || "Check failed."));
    return;
  }
  box.className = "inline-feedback show";
  const summary = el(
    "div",
    `${data.market}: hold ${data.hold_passed ? "passed" : "failed"}, pay ${data.pay_passed ? "passed" : "failed"}`,
    data.hold_passed ? "inline-feedback--ok" : "inline-feedback--err"
  );
  box.appendChild(summary);
  if (data.observed_url && !data.hold_passed) {
    box.appendChild(el("div", `Page opened: ${data.observed_url}`, "meta-text"));
  }
  const fmtStepName = (id) => {
    const clean = String(id || "").replace(/_/g, " ");
    return clean ? clean.charAt(0).toUpperCase() + clean.slice(1) : "";
  };
  if (Array.isArray(data.steps) && data.steps.length > 0) {
    const wrap = el("div", "", "data-table-wrap doctor-table-wrap");
    const tbl = el("table", "", "responsive-table");
    const thead = el("thead");
    const hr = el("tr");
    ["Result", "Check", "Detail"].forEach((h) => hr.appendChild(el("th", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);
    const tbody = el("tbody");
    for (const s of data.steps) {
      const tr = el("tr");
      const td1 = el("td", s.ok ? "Pass" : "Fail", s.ok ? "step-pass" : "step-fail");
      td1.setAttribute("data-label", "Result");
      const td2 = el("td", fmtStepName(s.id));
      td2.setAttribute("data-label", "Check");
      const td3 = el("td", s.detail);
      td3.setAttribute("data-label", "Detail");
      tr.appendChild(td1);
      tr.appendChild(td2);
      tr.appendChild(td3);
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    box.appendChild(wrap);
  }
});

async function finishSetup(startMagpie) {
  showError("");
  document.getElementById("btn-start").disabled = true;
  document.getElementById("btn-exit").disabled = true;
  document.getElementById("btn-exit-config").disabled = true;
  const { ok, data } = await setupApi("/setup/api/finish", "POST", { start_magpie: startMagpie });
  if (!ok || !data.ok) {
    document.getElementById("btn-start").disabled = false;
    document.getElementById("btn-exit").disabled = false;
    document.getElementById("btn-exit-config").disabled = false;
    showError(data.error || "Could not finish setup.");
    return;
  }
  try { sessionStorage.removeItem("magpie_setup_token"); } catch {}
  showOk(startMagpie ? "Starting Magpie — Control UI will open shortly." : "Setup closed.");
}

document.getElementById("btn-start").addEventListener("click", () => finishSetup(true));
document.getElementById("btn-exit").addEventListener("click", () => finishSetup(false));
document.getElementById("btn-exit-config").addEventListener("click", () => finishSetup(false));

initAuth();
</script>
</body>
</html>
"##;
