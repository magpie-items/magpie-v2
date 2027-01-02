//! Local Axum HTTP + SSE Control & Telemetry Dashboard (`http://127.0.0.1:43121`).
//!
//! Hardened P0 Web Security:
//! - Strict loopback `Host` header enforcement (`127.0.0.1[:port]`, `[::1][:port]`, `localhost[:port]`)
//!   defeating DNS rebinding (`403 Forbidden` otherwise).
//! - Strict `Origin` header enforcement (absent or matching loopback origin, `403 Forbidden` otherwise)
//!   defeating cross-site CSRF.
//! - Random per-process 256-bit `X-Magpie-UI-Token` required (constant-time comparison) on EVERY
//!   `/api/*` endpoint (`401 Unauthorized` otherwise).
//! - Zero `innerHTML` string interpolation & zero inline `onclick="..."` handlers — all DOM nodes
//!   constructed safely via `document.createElement`, `.textContent`, and `addEventListener`.

use crate::config::{
    validate_ui_token, ExecutionMode, RuntimeLimits, RuntimeLimitsPatch,
};
use crate::engine::{BulkSearchRulesUpdate, Orchestrator};
use crate::feed::push_orders_to_reselling_v3;
use crate::mcp::{handle_mcp_request, McpHttpResponse, SUPPORTED_PROTOCOL_VERSIONS};
use crate::rules::RuleDef;
use crate::store::{ExportedOrder, SavedReplyTemplate};
use crate::ui_theme::SHARED_UI_CSS;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
use uuid::Uuid;

struct OneTimeLaunchCode {
    code: String,
    expires_at: chrono::DateTime<Utc>,
    failed_attempts: u8,
}

/// Handle allowing the local CLI (`--open`) to mint a single-use, short-lived browser launch code
/// exchanged via `POST /api/session/exchange` without embedding tokens in `GET /` or argv.
#[derive(Clone)]
pub struct UiLaunchHandle {
    slot: Arc<std::sync::Mutex<Option<OneTimeLaunchCode>>>,
}

impl UiLaunchHandle {
    pub fn mint_launch_code(&self, ttl_secs: i64) -> String {
        let code = generate_ui_token();
        let clamped = ttl_secs.clamp(5, 120);
        if let Ok(mut guard) = self.slot.lock() {
            *guard = Some(OneTimeLaunchCode {
                code: code.clone(),
                expires_at: Utc::now() + chrono::Duration::seconds(clamped),
                failed_attempts: 0,
            });
        }
        code
    }
}

#[derive(Clone)]
struct UiState {
    orch: Arc<Orchestrator>,
    ui_token: Arc<String>,
    mcp_token: Arc<String>,
    expected_port: Option<u16>,
    rendered_html: Arc<String>,
    launch_slot: Arc<std::sync::Mutex<Option<OneTimeLaunchCode>>>,
}

fn generate_ui_token() -> String {
    let mut h = Sha256::new();
    h.update(Uuid::new_v4().as_bytes());
    h.update(Uuid::new_v4().as_bytes());
    hex::encode(h.finalize())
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

fn token_matches(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() || b.is_empty() {
        return false;
    }
    a.ct_eq(b).into()
}

fn extract_query_token(query: Option<&str>) -> Option<&str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some(val) = pair.strip_prefix("token=") {
            return Some(val);
        }
    }
    None
}

const UI_SESSION_COOKIE_NAME: &str = "magpie_ui_session";

fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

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

fn is_cookie_safe_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn build_session_cookie_header(token: &str) -> Option<HeaderValue> {
    if !is_cookie_safe_token(token) {
        return None;
    }
    HeaderValue::from_str(&format!(
        "{UI_SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000"
    ))
    .ok()
}

fn has_valid_same_origin_post_headers(
    headers: &axum::http::HeaderMap,
    expected_port: Option<u16>,
) -> Result<(), (&'static str, StatusCode)> {
    let origin_ok = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(|o| is_allowed_origin_header(o, expected_port))
        .unwrap_or(false);
    if !origin_ok {
        return Err(("origin_required_for_cookie_post", StatusCode::FORBIDDEN));
    }
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        if !sfs.eq_ignore_ascii_case("same-origin") {
            return Err(("cross_site_cookie_request_blocked", StatusCode::FORBIDDEN));
        }
    }
    let csrf_hdr = headers
        .get("x-magpie-requested-with")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    if !csrf_hdr {
        return Err(("csrf_header_required_for_cookie_post", StatusCode::FORBIDDEN));
    }
    Ok(())
}

async fn security_guard_middleware(
    State(state): State<UiState>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Strict Host header check (prevents DNS rebinding)
    let host_ok = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(|h| is_allowed_loopback_host_header(h, state.expected_port))
        .unwrap_or(false);
    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "host_not_loopback" })),
        )
            .into_response();
    }

    // 2. Strict Origin header check when present (prevents cross-site CSRF)
    if let Some(origin_hdr) = req.headers().get("origin") {
        let origin_ok = origin_hdr
            .to_str()
            .ok()
            .map(|o| is_allowed_origin_header(o, state.expected_port))
            .unwrap_or(false);
        if !origin_ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "origin_forbidden" })),
            )
                .into_response();
        }
    }

    // 3. Strictly scoped per-process credentials (R2-P1-06):
    //    - `POST /api/session/exchange` exchanges a single-use 60s `--open` launch code for
    //      `ui_token`, requiring a strict loopback `Origin` header and `Sec-Fetch-Site: same-origin`
    //      when present (never accepting cross-origin requests).
    //    - All other `/api/*` endpoints require `ui_token`; MCP tokens are rejected with 403.
    //    - `/mcp` requires the separate scoped MCP token (`mcp_token`).
    let path = req.uri().path();
    if path == "/api/session/exchange" && req.method() == Method::POST {
        let origin_present_and_loopback = req
            .headers()
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .map(|o| is_allowed_origin_header(o, state.expected_port))
            .unwrap_or(false);
        if !origin_present_and_loopback {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "origin_required_for_session_exchange" })),
            )
                .into_response();
        }
        if let Some(sfs) = req.headers().get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
            if !sfs.eq_ignore_ascii_case("same-origin") {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({ "ok": false, "error": "cross_site_session_exchange_blocked" })),
                )
                    .into_response();
            }
        }
    } else if path.starts_with("/api/") {
        let header_tok = req
            .headers()
            .get("x-magpie-ui-token")
            .and_then(|v| v.to_str().ok());
        let bearer_tok = extract_bearer_token(req.headers());
        // EventSource cannot send custom headers, so allow `?token=` ONLY on GET /api/events
        let sse_query_tok = if req.method() == Method::GET && path == "/api/events" {
            extract_query_token(req.uri().query())
        } else {
            None
        };
        let explicit_candidate = header_tok.or(bearer_tok).or(sse_query_tok);
        let cookie_candidate = extract_cookie_value(req.headers(), UI_SESSION_COOKIE_NAME);
        let candidate_for_mcp_check = explicit_candidate.or(cookie_candidate);
        if candidate_for_mcp_check.is_some_and(|t| token_matches(t, &state.mcp_token))
            && !candidate_for_mcp_check.is_some_and(|t| token_matches(t, &state.ui_token))
        {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "mcp_token_cannot_access_human_api" })),
            )
                .into_response();
        }
        let explicit_ok = explicit_candidate
            .map(|t| token_matches(t, &state.ui_token))
            .unwrap_or(false);
        let allow_cookie = path != "/api/session/launch-code";
        let cookie_ok = allow_cookie
            && !explicit_ok
            && explicit_candidate.is_none()
            && cookie_candidate
                .map(|t| token_matches(t, &state.ui_token))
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
                        Json(json!({ "ok": false, "error": "cross_site_cookie_request_blocked" })),
                    )
                        .into_response();
                }
            }
            if req.method() != Method::GET && req.method() != Method::HEAD {
                if let Err((err_code, status)) =
                    has_valid_same_origin_post_headers(req.headers(), state.expected_port)
                {
                    return (status, Json(json!({ "ok": false, "error": err_code }))).into_response();
                }
            }
        } else if !explicit_ok {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "ui_token_required" })),
            )
                .into_response();
        }
    } else if path == "/mcp" {
        let header_tok = req
            .headers()
            .get("x-magpie-mcp-token")
            .and_then(|v| v.to_str().ok());
        let bearer_tok = extract_bearer_token(req.headers());
        let authorized = header_tok
            .or(bearer_tok)
            .map(|t| token_matches(t, &state.mcp_token))
            .unwrap_or(false);
        if !authorized {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "ok": false, "error": "mcp_token_required" })),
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

/// Builds the hardened Control UI + Local Control API + Local MCP router with
/// strictly separate credentials plus a `UiLaunchHandle` for `--open` 1-click browser unlock.
pub fn ui_router_with_launch(
    orch: Arc<Orchestrator>,
    expected_port: Option<u16>,
    explicit_ui_token: Option<String>,
    explicit_mcp_token: Option<String>,
) -> (Router, String, String, UiLaunchHandle) {
    let ui_token = explicit_ui_token
        .and_then(|t| validate_ui_token(&t).ok())
        .unwrap_or_else(generate_ui_token);
    let mut mcp_token = explicit_mcp_token
        .and_then(|t| validate_ui_token(&t).ok())
        .unwrap_or_else(generate_ui_token);
    if token_matches(&mcp_token, &ui_token) {
        mcp_token = generate_ui_token();
    }
    let launch_slot = Arc::new(std::sync::Mutex::new(None));
    let launch_handle = UiLaunchHandle {
        slot: Arc::clone(&launch_slot),
    };
    // NEVER embed credentials in unauthenticated `GET /` HTML (R2-P1-06).
    let rendered = DASHBOARD_HTML.replace("/*__SHARED_UI_CSS__*/", SHARED_UI_CSS);
    let state = UiState {
        orch,
        ui_token: Arc::new(ui_token.clone()),
        mcp_token: Arc::new(mcp_token.clone()),
        expected_port,
        rendered_html: Arc::new(rendered),
        launch_slot,
    };

    let router = Router::new()
        .route("/", get(index_html))
        .route("/favicon.ico", get(favicon_no_content))
        .route("/mcp", post(post_mcp))
        .route("/api/session/exchange", post(post_session_exchange))
        .route("/api/session/cookie", post(post_session_cookie))
        .route("/api/session/launch-code", post(post_session_launch_code))
        .route("/api/status", get(get_status))
        .route("/api/config/public", get(get_public_config))
        .route("/api/searches", get(get_searches))
        .route("/api/searches/bulk", post(post_searches_bulk))
        .route("/api/searches/{search_id}/rules", post(post_search_rules))
        .route("/api/doctor", post(post_doctor))
        .route("/api/open-vinted", post(post_open_vinted))
        .route("/api/limits", get(get_limits).post(post_limits))
        .route("/api/holds", get(get_holds))
        .route("/api/unsettled", get(get_unsettled))
        .route("/api/telemetry/7d", get(get_seven_day_telemetry))
        .route("/api/latency", get(get_latency))
        .route("/api/attempts", get(get_attempts))
        .route("/api/events", get(sse_telemetry))
        .route(
            "/api/saved-replies",
            get(get_saved_replies).post(post_saved_replies),
        )
        .route("/api/orders/export", get(get_orders_export))
        .route("/api/orders/push-reselling", post(post_orders_push_reselling))
        .route("/api/holds/{attempt_id}/focus", post(post_hold_focus))
        .route("/api/holds/{attempt_id}/release", post(post_hold_release))
        .route("/api/arm", post(post_arm))
        .route("/api/disarm", post(post_disarm))
        .route("/api/mode", post(post_mode))
        .route("/api/panic", post(post_panic))
        .route("/api/panic/clear", post(post_clear_panic))
        .route("/api/cooldown/clear", post(post_clear_cooldown))
        .route("/api/approve/{attempt_id}", post(post_approve))
        .route("/api/reconcile/{attempt_id}", post(post_reconcile))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_guard_middleware,
        ))
        .with_state(state);

    (router, ui_token, mcp_token, launch_handle)
}

/// Builds the hardened Control UI + Local Control API + Local MCP router with
/// strictly separate credentials: `(Router, ui_token, mcp_token)` (R2-P1-06).
pub fn ui_router_with_tokens(
    orch: Arc<Orchestrator>,
    expected_port: Option<u16>,
    explicit_ui_token: Option<String>,
    explicit_mcp_token: Option<String>,
) -> (Router, String, String) {
    let (router, ui_token, mcp_token, _launch) =
        ui_router_with_launch(orch, expected_port, explicit_ui_token, explicit_mcp_token);
    (router, ui_token, mcp_token)
}

/// Builds the hardened Control UI + Local Control API router and returns `(Router, ui_token)`.
pub fn ui_router_with_options(
    orch: Arc<Orchestrator>,
    expected_port: Option<u16>,
    explicit_token: Option<String>,
) -> (Router, String) {
    let (router, ui_token, _mcp_token) =
        ui_router_with_tokens(orch, expected_port, explicit_token, None);
    (router, ui_token)
}

/// Builds the hardened Control UI router and returns `(Router, ui_token)`.
pub fn ui_router_with_port(orch: Arc<Orchestrator>, expected_port: Option<u16>) -> (Router, String) {
    ui_router_with_options(orch, expected_port, None)
}

pub fn ui_router(orch: Arc<Orchestrator>) -> (Router, String) {
    ui_router_with_options(orch, None, None)
}

async fn index_html(State(state): State<UiState>) -> Html<String> {
    Html((*state.rendered_html).clone())
}

async fn favicon_no_content() -> StatusCode {
    StatusCode::NO_CONTENT
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionExchangePayload {
    code: String,
}

async fn post_session_exchange(
    State(state): State<UiState>,
    Json(payload): Json<SessionExchangePayload>,
) -> Response {
    let provided = payload.code.trim();
    if provided.len() != 64 || !provided.bytes().all(|b| b.is_ascii_hexdigit()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_or_expired_launch_code" })),
        )
            .into_response();
    }
    let Ok(mut slot) = state.launch_slot.lock() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": "launch_slot_poisoned" })),
        )
            .into_response();
    };
    let now = Utc::now();
    let matched = match slot.as_mut() {
        Some(entry) if now <= entry.expires_at => {
            if token_matches(provided, &entry.code) {
                true
            } else {
                entry.failed_attempts = entry.failed_attempts.saturating_add(1);
                if entry.failed_attempts >= 3 {
                    *slot = None;
                }
                false
            }
        }
        Some(_) => {
            *slot = None;
            false
        }
        None => false,
    };
    if matched {
        *slot = None;
        let mut resp = (
            StatusCode::OK,
            Json(json!({ "ok": true, "ui_token": state.ui_token.as_str() })),
        )
            .into_response();
        if let Some(cookie_val) = build_session_cookie_header(state.ui_token.as_str()) {
            resp.headers_mut().insert(header::SET_COOKIE, cookie_val);
        }
        resp
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_or_expired_launch_code" })),
        )
            .into_response()
    }
}

async fn post_session_cookie(State(state): State<UiState>, req: Request) -> Response {
    if let Err((err_code, status)) =
        has_valid_same_origin_post_headers(req.headers(), state.expected_port)
    {
        return (status, Json(json!({ "ok": false, "error": err_code }))).into_response();
    }
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    if let Some(cookie_val) = build_session_cookie_header(state.ui_token.as_str()) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie_val);
    }
    resp
}

async fn post_session_launch_code(State(state): State<UiState>) -> Response {
    let handle = UiLaunchHandle {
        slot: Arc::clone(&state.launch_slot),
    };
    let code = handle.mint_launch_code(60);
    (StatusCode::OK, Json(json!({ "ok": true, "code": code }))).into_response()
}

async fn post_mcp(
    State(state): State<UiState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !state.orch.config.ui.mcp_enabled {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "mcp_disabled_in_config" })),
        )
            .into_response();
    }
    // MCP 2025-06-18 Streamable HTTP spec: reject unsupported MCP-Protocol-Version header with HTTP 400 (P2-11)
    if let Some(proto_hdr) = headers.get("mcp-protocol-version") {
        let valid = proto_hdr
            .to_str()
            .ok()
            .map(str::trim)
            .is_some_and(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(&v));
        if !valid {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "unsupported_mcp_protocol_version",
                    "supported": SUPPORTED_PROTOCOL_VERSIONS
                })),
            )
                .into_response();
        }
    }
    match handle_mcp_request(&state.orch, body).await {
        McpHttpResponse::Accepted => StatusCode::ACCEPTED.into_response(),
        McpHttpResponse::Json(val) => (StatusCode::OK, Json(val)).into_response(),
    }
}

async fn get_status(State(state): State<UiState>) -> Json<Value> {
    Json(json!(state.orch.snapshot()))
}

async fn get_public_config(State(state): State<UiState>) -> Json<Value> {
    Json(state.orch.public_config_json())
}

async fn get_searches(State(state): State<UiState>) -> Json<Value> {
    let searches = state.orch.list_searches_with_rules();
    Json(json!({
        "ok": true,
        "count": searches.len(),
        "searches": searches,
        "hard_ceilings": RuntimeLimits::hard_ceilings_json(),
    }))
}

fn deserialize_optional_nullable<'de, T, D>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BulkSearchRulesPayload {
    #[serde(default)]
    search_ids: Vec<String>,
    #[serde(default)]
    paused: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    mode: Option<Option<ExecutionMode>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    max_price_minor: Option<Option<i64>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    max_estimated_total_minor: Option<Option<i64>>,
    #[serde(default)]
    title_exclude_all: Option<Vec<String>>,
    #[serde(default)]
    title_include_any: Option<Vec<String>>,
    #[serde(default)]
    hide_new_sellers: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    min_seller_reviews: Option<Option<u32>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    min_seller_rating: Option<Option<f64>>,
}

async fn post_searches_bulk(
    State(state): State<UiState>,
    Json(body): Json<BulkSearchRulesPayload>,
) -> (StatusCode, Json<Value>) {
    let update = BulkSearchRulesUpdate {
        paused: body.paused,
        mode: body.mode,
        max_price_minor: body.max_price_minor,
        max_estimated_total_minor: body.max_estimated_total_minor,
        title_exclude_all: body.title_exclude_all,
        title_include_any: body.title_include_any,
        hide_new_sellers: body.hide_new_sellers,
        min_seller_reviews: body.min_seller_reviews,
        min_seller_rating: body.min_seller_rating,
    };
    match state.orch.bulk_update_search_rules(&body.search_ids, update) {
        Ok(updated) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "updated": updated,
            })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DoctorPayload {
    item_url: String,
}

async fn post_doctor(
    State(state): State<UiState>,
    Json(body): Json<DoctorPayload>,
) -> (StatusCode, Json<Value>) {
    match state.orch.run_live_doctor(&body.item_url).await {
        Ok(report) => {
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
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenVintedPayload {
    #[serde(default)]
    market: Option<String>,
}

async fn post_open_vinted(
    State(state): State<UiState>,
    Json(body): Json<OpenVintedPayload>,
) -> (StatusCode, Json<Value>) {
    match state.orch.open_vinted_site(body.market.as_deref()).await {
        Ok((market, origin)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "market": market, "origin": origin })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateSearchRulePayload {
    #[serde(default)]
    brands: Vec<String>,
    #[serde(default)]
    sizes: Vec<String>,
    #[serde(default)]
    conditions: Vec<String>,
    #[serde(default)]
    title_include_any: Vec<String>,
    #[serde(default)]
    title_exclude_all: Vec<String>,
    #[serde(default)]
    min_price_minor: Option<i64>,
    #[serde(default)]
    max_price_minor: Option<i64>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    hide_new_sellers: bool,
    #[serde(default)]
    min_seller_reviews: Option<u32>,
    #[serde(default)]
    min_seller_rating: Option<f64>,
    #[serde(default)]
    require_seller_info: bool,
    #[serde(default)]
    blocked_sellers: Vec<String>,
    #[serde(default)]
    max_estimated_total_minor: Option<i64>,
    #[serde(default)]
    estimated_shipping_minor: Option<i64>,
    #[serde(default)]
    highlight_words: Vec<String>,
    #[serde(default)]
    paused: bool,
    #[serde(default)]
    mode: Option<ExecutionMode>,
}

async fn post_search_rules(
    State(state): State<UiState>,
    Path(search_id): Path<String>,
    Json(body): Json<UpdateSearchRulePayload>,
) -> (StatusCode, Json<Value>) {
    let rule = RuleDef {
        brands: body.brands,
        sizes: body.sizes,
        conditions: body.conditions,
        title_include_any: body.title_include_any,
        title_exclude_all: body.title_exclude_all,
        min_price_minor: body.min_price_minor,
        max_price_minor: body.max_price_minor,
        currency: body.currency,
        hide_new_sellers: body.hide_new_sellers,
        min_seller_reviews: body.min_seller_reviews,
        min_seller_rating: body.min_seller_rating,
        require_seller_info: body.require_seller_info,
        blocked_sellers: body.blocked_sellers,
        max_estimated_total_minor: body.max_estimated_total_minor,
        estimated_shipping_minor: body.estimated_shipping_minor,
        highlight_words: body.highlight_words,
        paused: body.paused,
        mode: body.mode,
    };
    match state.orch.update_search_rule(&search_id, rule) {
        Ok(saved) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "search_id": search_id,
                "rule": saved,
            })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

async fn get_limits(State(state): State<UiState>) -> Json<Value> {
    Json(json!({
        "limits": state.orch.current_limits(),
        "config_baseline_limits": state.orch.initial_limits(),
        "hard_ceilings": RuntimeLimits::hard_ceilings_json(),
    }))
}

async fn post_limits(
    State(state): State<UiState>,
    Json(patch): Json<RuntimeLimitsPatch>,
) -> (StatusCode, Json<Value>) {
    match state.orch.update_limits(patch) {
        Ok(limits) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "limits": limits,
                "hard_ceilings": RuntimeLimits::hard_ceilings_json(),
            })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

async fn get_holds(State(state): State<UiState>) -> Json<Value> {
    let limits = state.orch.current_limits();
    let active_holds = state.orch.active_holds();
    let closing_holds = state.orch.closing_holds();
    Json(json!({
        "count": active_holds.len(),
        "closing_count": closing_holds.len(),
        "max_active_holds": limits.max_active_holds,
        "hold_ttl_seconds": limits.hold_ttl_seconds,
        "active_holds": active_holds,
        "closing_holds": closing_holds,
    }))
}

async fn get_unsettled(State(state): State<UiState>) -> Json<Value> {
    match state.orch.store.list_unsettled_attempts() {
        Ok(attempts) => Json(json!({ "count": attempts.len(), "attempts": attempts })),
        Err(e) => Json(json!({ "error": e.to_string() })),
    }
}

async fn get_seven_day_telemetry(State(state): State<UiState>) -> Json<Value> {
    let limits = state.orch.current_limits();
    let primary_cur = state
        .orch
        .registry
        .profiles()
        .first()
        .map(|p| p.currency.as_str())
        .unwrap_or("GBP");
    match state.orch.store.seven_day_summary(
        Utc::now(),
        primary_cur,
        limits.max_daily_spend_minor,
        limits.max_daily_count,
    ) {
        Ok(summary) => Json(json!(summary)),
        Err(e) => Json(json!({ "error": e.to_string() })),
    }
}

async fn get_saved_replies(State(state): State<UiState>) -> Json<Value> {
    match state.orch.store.list_saved_replies() {
        Ok(templates) => Json(json!({ "templates": templates })),
        Err(e) => Json(json!({ "error": e.to_string() })),
    }
}

#[derive(Deserialize)]
struct SavedRepliesPayload {
    templates: Vec<SavedReplyTemplate>,
}

async fn post_saved_replies(
    State(state): State<UiState>,
    Json(body): Json<SavedRepliesPayload>,
) -> (StatusCode, Json<Value>) {
    match state.orch.store.save_saved_replies(&body.templates) {
        Ok(()) => {
            let saved = state.orch.store.list_saved_replies().unwrap_or_default();
            (StatusCode::OK, Json(json!({ "ok": true, "templates": saved })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize, Default)]
struct ExportQuery {
    format: Option<String>,
}

fn csv_escape_cell(raw: &str) -> String {
    let first_b = raw.as_bytes().first().copied();
    let trimmed_b = raw
        .trim_start_matches(|c: char| c.is_whitespace() || c.is_control())
        .as_bytes()
        .first()
        .copied();
    let has_delim_formula = raw
        .split([';', '\t'])
        .skip(1)
        .any(|seg| {
            matches!(
                seg.trim_start_matches(|c: char| c.is_whitespace() || c.is_control())
                    .as_bytes()
                    .first(),
                Some(b'=') | Some(b'+') | Some(b'-') | Some(b'@')
            )
        });
    let dangerous = matches!(
        first_b,
        Some(b'=') | Some(b'+') | Some(b'-') | Some(b'@') | Some(b'\t') | Some(b'\r') | Some(b'\n')
    ) || matches!(
        trimmed_b,
        Some(b'=') | Some(b'+') | Some(b'-') | Some(b'@')
    ) || has_delim_formula;
    let safe = if dangerous {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains(',')
        || safe.contains(';')
        || safe.contains('\t')
        || safe.contains('"')
        || safe.contains('\n')
        || safe.contains('\r')
    {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn orders_to_csv(orders: &[ExportedOrder]) -> String {
    let mut out = String::from(
        "attempt_id,item_id,search_id,market,currency,title,url,mode,item_price_minor,final_total_minor,order_id,pay_clicked_at,completed_at\n",
    );
    for o in orders {
        let row = [
            csv_escape_cell(&o.attempt_id),
            csv_escape_cell(&o.item_id),
            csv_escape_cell(&o.search_id),
            csv_escape_cell(&o.market),
            csv_escape_cell(&o.currency),
            csv_escape_cell(&o.title),
            csv_escape_cell(&o.url),
            csv_escape_cell(&o.mode),
            o.item_price_minor.to_string(),
            o.final_total_minor
                .map(|v| v.to_string())
                .unwrap_or_default(),
            csv_escape_cell(o.order_id.as_deref().unwrap_or("")),
            csv_escape_cell(o.pay_clicked_at.as_deref().unwrap_or("")),
            csv_escape_cell(&o.completed_at),
        ];
        out.push_str(&row.join(","));
        out.push('\n');
    }
    out
}

async fn get_orders_export(
    State(state): State<UiState>,
    Query(q): Query<ExportQuery>,
) -> Response {
    let orders = match state.orch.store.list_exportable_orders(500) {
        Ok(rows) => rows,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
    };
    if q.format.as_deref().unwrap_or("json").eq_ignore_ascii_case("csv") {
        let csv = orders_to_csv(&orders);
        let mut resp = (StatusCode::OK, csv).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"magpie-orders.csv\""),
        );
        return resp;
    }
    Json(json!({
        "source": "magpie-v2",
        "exported_at": Utc::now().to_rfc3339(),
        "count": orders.len(),
        "orders": orders
    }))
    .into_response()
}

async fn post_orders_push_reselling(State(state): State<UiState>) -> (StatusCode, Json<Value>) {
    if !state.orch.config.feed.enable_reselling_export {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "reselling_export_disabled_in_config" })),
        );
    }
    let orders = match state.orch.store.list_exportable_orders(200) {
        Ok(rows) => rows,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            );
        }
    };
    if orders.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "pushed": 0, "message": "no_confirmed_orders" })),
        );
    }
    let payload_values: Vec<Value> = orders
        .iter()
        .filter_map(|o| serde_json::to_value(o).ok())
        .collect();
    match push_orders_to_reselling_v3(
        &state.orch.config.feed.base_url,
        &state.orch.config.feed.bearer_token,
        &state.orch.config.feed.reselling_import_path,
        &payload_values,
    )
    .await
    {
        Ok(resp) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "pushed": payload_values.len(), "remote": resp })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn get_latency(State(state): State<UiState>) -> Json<Value> {
    match state.orch.store.latency_summary(500) {
        Ok(summary) => Json(json!(summary)),
        Err(e) => Json(json!({ "error": e.to_string() })),
    }
}

async fn get_attempts(State(state): State<UiState>) -> Json<Value> {
    match state.orch.store.list_recent_attempts(50) {
        Ok(rows) => Json(json!({ "attempts": rows })),
        Err(e) => Json(json!({ "error": e.to_string() })),
    }
}

async fn sse_telemetry(
    State(state): State<UiState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.orch.subscribe_telemetry();
    let stream = BroadcastStream::new(rx).filter_map(|res| match res {
        Ok(ev) => {
            let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
            Some(Ok(Event::default().event(ev.kind).data(data)))
        }
        Err(_) => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[derive(Deserialize)]
struct ArmPayload {
    mode: ExecutionMode,
    duration_seconds: Option<u32>,
    confirm_phrase: Option<String>,
}

async fn post_arm(
    State(state): State<UiState>,
    Json(body): Json<ArmPayload>,
) -> (StatusCode, Json<Value>) {
    match state.orch.arm(
        body.mode,
        body.duration_seconds,
        body.confirm_phrase.as_deref(),
    ) {
        Ok(until) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "armed_until": until.to_rfc3339() })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

async fn post_disarm(State(state): State<UiState>) -> Json<Value> {
    let in_flight = state.orch.disarm("operator_ui");
    Json(json!({ "ok": true, "in_flight_pay_dispatches": in_flight }))
}

#[derive(Deserialize)]
struct ModePayload {
    mode: ExecutionMode,
}

async fn post_mode(
    State(state): State<UiState>,
    Json(body): Json<ModePayload>,
) -> (StatusCode, Json<Value>) {
    match state.orch.set_mode(body.mode) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

#[derive(Deserialize, Default)]
struct PanicPayload {
    reason: Option<String>,
}

async fn post_panic(
    State(state): State<UiState>,
    body: Option<Json<PanicPayload>>,
) -> Json<Value> {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "operator_panic_button".to_string());
    state.orch.trigger_panic(reason);
    Json(json!({ "ok": true, "panic_active": true }))
}

async fn post_clear_panic(State(state): State<UiState>) -> Json<Value> {
    state.orch.clear_panic();
    let snap = state.orch.snapshot();
    Json(json!({
        "ok": true,
        "panic_active": snap.panic_active,
        "armed": snap.armed
    }))
}

async fn post_clear_cooldown(State(state): State<UiState>) -> (StatusCode, Json<Value>) {
    match state.orch.clear_cooldown() {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e })),
        ),
    }
}

#[derive(Deserialize)]
struct ApprovePayload {
    approved: bool,
}

async fn post_approve(
    State(state): State<UiState>,
    Path(attempt_id): Path<String>,
    Json(body): Json<ApprovePayload>,
) -> (StatusCode, Json<Value>) {
    if state.orch.resolve_approval(&attempt_id, body.approved) {
        (StatusCode::OK, Json(json!({ "ok": true })))
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "approval_not_found" })),
        )
    }
}

async fn post_hold_focus(
    State(state): State<UiState>,
    Path(attempt_id): Path<String>,
) -> (StatusCode, Json<Value>) {
    match state.orch.focus_held_tab(&attempt_id).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(err) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

async fn post_hold_release(
    State(state): State<UiState>,
    Path(attempt_id): Path<String>,
) -> (StatusCode, Json<Value>) {
    match state
        .orch
        .release_held_tab(&attempt_id, "operator_released")
        .await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(err) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconcilePayload {
    confirmed_paid: bool,
    order_id: Option<String>,
    #[serde(alias = "actual_total_minor")]
    final_total_minor: Option<i64>,
    paid_day_key: Option<String>,
}

async fn post_reconcile(
    State(state): State<UiState>,
    Path(attempt_id): Path<String>,
    Json(body): Json<ReconcilePayload>,
) -> (StatusCode, Json<Value>) {
    match state.orch.reconcile_attempt_detailed(
        &attempt_id,
        body.confirmed_paid,
        body.order_id.as_deref(),
        body.final_total_minor,
        body.paid_day_key.as_deref(),
    ) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(crate::store::StoreError::InvalidReconcileState(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": msg })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Magpie — Control</title>
<style>
/*__SHARED_UI_CSS__*/
.control-bar {
  display: grid;
  grid-template-columns: minmax(200px, 1fr) minmax(180px, 240px) auto auto auto auto;
  gap: var(--space-1);
  align-items: center;
}
.control-subrow {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
  margin-top: var(--space-2);
  padding-top: var(--space-2);
  border-top: 1px solid var(--border);
}
.doctor-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-1);
}
.searches-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
  margin-bottom: var(--space-2);
}
.searches-head-right {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  min-width: 0;
}
.search-filter-input {
  width: 260px !important;
}
.searches-bulk-bar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
  padding-bottom: var(--space-2);
  margin-bottom: var(--space-2);
  border-bottom: 1px solid var(--border);
}
.searches-bulk-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-1);
}
.searches-more {
  margin-top: var(--space-2);
  padding-top: var(--space-2);
  border-top: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--space-2);
}
.amt-input {
  width: 144px !important;
  height: var(--compact-h) !important;
  font-size: var(--text-sm) !important;
}
.table-actions {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-1);
  align-items: center;
}
.search-item {
  padding: var(--space-2) 0;
  border-bottom: 1px solid var(--border);
}
.search-item:first-child { padding-top: 0; }
.search-item:last-child { padding-bottom: 0; border-bottom: 0; }
.search-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  align-items: center;
  gap: var(--space-2);
  min-width: 0;
}
.search-row > div { min-width: 0; }
.search-controls {
  display: flex;
  flex-wrap: nowrap;
  align-items: center;
  gap: var(--space-1);
}
.btn-arm-toggle {
  width: 96px;
  padding: 0 10px;
}
.search-editor {
  margin-top: var(--space-2);
  padding-top: var(--space-2);
  border-top: 1px solid var(--border);
}
.doctor-table-wrap {
  margin-top: var(--space-1);
  color: var(--ink);
  font-weight: 400;
}
.step-pass { color: var(--accent); font-weight: 600; }
.step-fail { color: var(--danger); font-weight: 600; }
.bulk-limits-panel {
  padding-bottom: var(--space-2);
  margin-bottom: var(--space-2);
  border-bottom: 1px solid var(--border);
}
.empty-row td {
  color: var(--muted);
  padding: var(--space-2) 0;
}
@media (max-width: 1023px) {
  .control-bar { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  table.responsive-table tr.empty-row td::before { display: none; }
}
@media (max-width: 768px) {
  .search-row { grid-template-columns: 1fr; }
}
@media (max-width: 640px) {
  .control-bar { grid-template-columns: 1fr; }
  .searches-head { flex-direction: column; align-items: stretch; }
  .searches-head-right { flex-direction: column; align-items: stretch; }
  .search-filter-input { width: 100% !important; }
}
</style>
</head>
<body>
<main class="page page--wide stack-lg">
  <header class="page-header" style="margin-bottom:0">
    <div class="page-title-group">
      <h1>Magpie</h1>
      <span class="meta-text" id="meta">Control</span>
    </div>
    <button class="btn-danger" id="btn-panic" type="button">Stop everything</button>
  </header>

  <section class="surface stack-md hidden" id="auth-bar">
    <div class="action-row action-row--between">
      <h2 style="margin:0">Unlock control</h2>
      <span class="meta-text" id="auth-status">Locked</span>
    </div>
    <div class="input-row">
      <input id="ui-token-input" type="password" placeholder="Paste token from .magpie-v2-api.token" aria-label="Control UI token" />
      <button class="btn-primary" id="btn-unlock" type="button">Unlock</button>
    </div>
  </section>

  <div class="notice notice--danger" id="err-banner" role="alert" style="margin-bottom:0"><span id="err"></span><button class="btn-compact" id="btn-err-dismiss" type="button">Dismiss</button></div>
  <div class="notice notice--accent" id="inflight-banner" role="status" style="margin-bottom:0"><span id="inflight-text"></span><button class="btn-compact" id="btn-inflight-dismiss" type="button">Dismiss</button></div>
  <div class="notice notice--danger" id="unsettled-banner" role="alert" style="margin-bottom:0"><span id="unsettled-text"></span></div>
  <div class="notice notice--danger" id="threeds-banner" role="alert" style="margin-bottom:0"><span id="threeds-text"></span><button class="btn-compact" id="btn-threeds-dismiss" type="button">Acknowledge</button></div>

  <div id="unsettled-panel" class="stack-md dynamic-slot"></div>
  <div id="approvals" class="stack-md dynamic-slot"></div>
  <div id="holds-panel" class="stack-md dynamic-slot"></div>

  <section class="surface" aria-label="Engine controls">
    <div class="control-bar">
      <div class="select-wrap">
        <select id="mode" aria-label="Execution mode">
          <option value="open_instant">Open instant</option>
          <option value="fast_hold">Auto-reserve</option>
          <option value="prompted_pay">Prompted pay</option>
          <option value="turbo_auto_pay">Auto pay</option>
        </select>
        <svg class="select-chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4 6L8 10L12 6" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>
      </div>
      <input id="phrase" type="text" placeholder="Type PAY for auto pay" aria-label="Auto pay confirmation phrase" />
      <button class="btn-primary" id="btn-arm" type="button">Arm</button>
      <button id="btn-disarm" type="button">Disarm</button>
      <button id="btn-clear-panic" type="button">Clear stop</button>
      <button id="btn-clear-cooldown" type="button">Clear cooldown</button>
    </div>
    <div class="control-subrow">
      <div class="doctor-strip" id="sd-doctor"><span class="meta-text">Checkout checks: —</span></div>
      <div class="action-row">
        <label class="check-control"><input type="checkbox" id="chk-chime" checked /><span>3DS chime</span></label>
        <button class="btn-compact" id="btn-test-chime" type="button">Test chime</button>
      </div>
    </div>
  </section>

  <section class="kpi-grid" aria-label="Live metrics">
    <div class="kpi-card"><span class="kpi-label">State</span><div class="kpi-value" id="st-armed">—</div></div>
    <div class="kpi-card"><span class="kpi-label">Feed</span><div class="kpi-value" id="st-transport">—</div></div>
    <div class="kpi-card"><span class="kpi-label">Browser</span><div class="kpi-value" id="st-tabs">—</div></div>
    <div class="kpi-card"><span class="kpi-label">Active holds</span><div class="kpi-value" id="st-holds">—</div></div>
    <div class="kpi-card"><span class="kpi-label">Daily spend</span><div class="kpi-value" id="st-spend">—</div></div>
    <div class="kpi-card"><span class="kpi-label">Hourly checkouts</span><div class="kpi-value" id="st-hourly">—</div></div>
    <div class="kpi-card"><span class="kpi-label">Cooldown</span><div class="kpi-value" id="st-cool">—</div></div>
    <div class="kpi-card">
      <span class="kpi-label">7-day spend</span>
      <div class="kpi-value" id="sd-spend">—</div>
    </div>
  </section>

  <section class="surface" id="searches-section">
    <div class="searches-head">
      <div class="action-row">
        <h2 style="margin:0">Searches</h2>
        <span class="meta-text" id="searches-count">0 synced</span>
      </div>
      <div class="searches-head-right">
        <input id="search-filter" class="search-filter-input" type="text" placeholder="Filter searches" aria-label="Filter searches" />
      </div>
    </div>
    <div class="searches-bulk-bar" id="searches-bulk-bar">
      <div class="searches-bulk-group">
        <button class="btn-compact" id="btn-bulk-arm" type="button">Arm all</button>
        <button class="btn-compact" id="btn-bulk-disarm" type="button">Disarm all</button>
        <button class="btn-compact" id="btn-bulk-limits-toggle" type="button">Limits for all</button>
      </div>
      <div class="searches-bulk-group">
        <div class="select-wrap select-wrap--compact">
          <select id="bulk-mode" class="select-compact" aria-label="Mode for bulk apply">
            <option value="">Default mode</option>
            <option value="open_instant">Open instant</option>
            <option value="fast_hold">Auto-reserve</option>
            <option value="prompted_pay">Prompted pay</option>
            <option value="turbo_auto_pay">Auto pay</option>
          </select>
          <svg class="select-chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4 6L8 10L12 6" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>
        </div>
        <button class="btn-compact" id="btn-bulk-mode" type="button">Apply mode</button>
      </div>
    </div>
    <div class="bulk-limits-panel stack-md hidden" id="bulk-limits-panel">
      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="bl-max-price">Max item price</label>
          <input id="bl-max-price" type="text" inputmode="decimal" placeholder="Leave blank to keep" />
        </div>
        <div class="field">
          <label class="field-label" for="bl-max-total">Max checkout total</label>
          <input id="bl-max-total" type="text" inputmode="decimal" placeholder="Leave blank to keep" />
        </div>
        <div class="field">
          <label class="field-label" for="bl-exclude">Blocked title words</label>
          <input id="bl-exclude" type="text" placeholder="Leave blank to keep" />
        </div>
        <div class="field">
          <label class="field-label" for="bl-include">Required title words</label>
          <input id="bl-include" type="text" placeholder="Leave blank to keep" />
        </div>
        <div class="field">
          <label class="field-label" for="bl-reviews">Min seller reviews</label>
          <input id="bl-reviews" type="text" inputmode="numeric" placeholder="Leave blank to keep" />
        </div>
        <div class="field">
          <label class="field-label" for="bl-rating">Min seller rating</label>
          <input id="bl-rating" type="text" inputmode="decimal" placeholder="0.0 to 5.0" />
        </div>
      </div>
      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="bl-hide-new">New sellers</label>
          <div class="select-wrap">
            <select id="bl-hide-new">
              <option value="">Keep unchanged</option>
              <option value="true">Hide new sellers</option>
              <option value="false">Allow new sellers</option>
            </select>
            <svg class="select-chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4 6L8 10L12 6" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>
          </div>
        </div>
      </div>
      <div class="action-row">
        <button class="btn-primary" id="btn-bulk-limits-apply" type="button">Apply to all</button>
        <button id="btn-bulk-limits-clear" type="button">Clear all limits</button>
        <button id="btn-bulk-limits-cancel" type="button">Cancel</button>
      </div>
    </div>
    <div id="searches-list"><div class="meta-text">No synced searches yet</div></div>
  </section>

  <section class="surface" id="settings-section" aria-label="Settings and checkout check">
    <div class="section-block" id="doctor-section" style="margin-top:0;padding-top:0;border-top:0">
      <h2>Checkout check</h2>
      <div class="stack-md">
        <div class="field">
          <label class="field-label" for="doc-market">Vinted site</label>
          <div class="input-row">
            <div class="select-wrap">
              <select id="doc-market" aria-label="Vinted site"></select>
              <svg class="select-chevron" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M4 6L8 10L12 6" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"/></svg>
            </div>
            <button id="btn-open-vinted" type="button">Open Chrome</button>
          </div>
          <div class="inline-feedback" id="doc-login-status" role="status"></div>
        </div>
        <div class="field">
          <label class="field-label" for="doc-url">Vinted item URL</label>
          <div class="input-row">
            <input id="doc-url" type="text" placeholder="vinted.co.uk/items/..." autocomplete="off" spellcheck="false" />
            <button class="btn-primary" id="btn-run-doctor" type="button">Run check</button>
          </div>
          <div class="inline-feedback" id="doc-result" role="status"></div>
        </div>
      </div>
    </div>

    <div class="section-block">
      <h2>Limits and pacing</h2>
      <div class="stack-md">
        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="set-max-holds">Max active holds (1–20)</label>
            <input id="set-max-holds" type="text" inputmode="numeric" />
          </div>
          <div class="field">
            <label class="field-label" for="set-hold-ttl">Hold duration in seconds (0–1800)</label>
            <input id="set-hold-ttl" type="text" inputmode="numeric" />
          </div>
          <div class="field">
            <label class="field-label" for="set-max-hourly">Hourly checkouts (1–60)</label>
            <input id="set-max-hourly" type="text" inputmode="numeric" />
          </div>
          <div class="field">
            <label class="field-label" for="set-min-spacing">Spacing between checks in seconds (0–600)</label>
            <input id="set-min-spacing" type="text" inputmode="numeric" />
          </div>
          <div class="field">
            <label class="field-label" id="lbl-set-daily-spend" for="set-daily-spend">Daily spend cap (GBP, max 2500)</label>
            <input id="set-daily-spend" type="text" inputmode="decimal" />
          </div>
          <div class="field">
            <label class="field-label" for="set-daily-count">Daily order cap (1–20)</label>
            <input id="set-daily-count" type="text" inputmode="numeric" />
          </div>
        </div>
        <div class="action-row">
          <button class="btn-primary" id="btn-save-settings" type="button">Save settings</button>
          <span class="meta-text" id="settings-status"></span>
        </div>
      </div>
    </div>
  </section>

  <section class="surface">
    <div class="action-row action-row--between" style="margin-bottom:var(--space-2)">
      <h2 style="margin:0">Recent attempts</h2>
      <div class="action-row">
        <span class="meta-text" id="sd-hold">Holds: —</span>
        <span class="meta-text" id="sd-pay">Paid: —</span>
        <span class="meta-text" id="sd-p50">Median: —</span>
      </div>
    </div>
    <div class="data-table-wrap">
      <table class="responsive-table">
        <thead><tr><th>Time</th><th>Market</th><th>Item</th><th>Mode</th><th>State</th><th>Price / total</th><th>Reason</th><th>Actions</th></tr></thead>
        <tbody id="att-body"></tbody>
      </table>
    </div>
  </section>

  <section class="surface">
    <h2>Latency (ms)</h2>
    <div class="data-table-wrap">
      <table class="responsive-table">
        <thead><tr><th>Stage</th><th>Count</th><th>Min</th><th>p50</th><th>p95</th><th>p99</th><th>Max</th></tr></thead>
        <tbody id="lat-body"></tbody>
      </table>
    </div>
  </section>
</main>

<script>
let UI_TOKEN = "";
let COOKIE_AUTH = false;
const isUnlocked = () => Boolean(UI_TOKEN) || COOKIE_AUTH;
const fmtMoney = (m, c) => m == null ? "—" : `${(m/100).toFixed(2)} ${c||""}`;
const MODE_LABELS = {
  open_instant: "Open instant",
  fast_hold: "Auto-reserve",
  prompted_pay: "Prompted pay",
  turbo_auto_pay: "Auto pay"
};
const TRANSPORT_LABELS = {
  sse: "Live",
  batch_long_poll: "Polling",
  webhook: "Webhook"
};
const MARKET_HOST = {
  UK: "vinted.co.uk", FR: "vinted.fr", DE: "vinted.de", IT: "vinted.it", ES: "vinted.es",
  NL: "vinted.nl", PL: "vinted.pl", US: "vinted.com", AU: "vinted.com.au", AT: "vinted.at",
  BE: "vinted.be", CZ: "vinted.cz", DK: "vinted.dk", EE: "vinted.ee", FI: "vinted.fi",
  GR: "vinted.gr", HR: "vinted.hr", HU: "vinted.hu", IE: "vinted.ie", LT: "vinted.lt",
  LU: "vinted.lu", LV: "vinted.lv", PT: "vinted.pt", RO: "vinted.ro", SE: "vinted.se",
  SI: "vinted.si", SK: "vinted.sk"
};
const MARKET_CURRENCY = {
  UK: "GBP", US: "USD", AU: "AUD", PL: "PLN", CZ: "CZK",
  HU: "HUF", RO: "RON", SE: "SEK", DK: "DKK"
};
const marketCurrency = (code) => MARKET_CURRENCY[String(code || "").toUpperCase()] || "EUR";
const fmtMode = (m) => MODE_LABELS[m] || String(m || "—").replace(/_/g, " ");
const fmtTransport = (t) => TRANSPORT_LABELS[t] || String(t || "—").replace(/_/g, " ");
const fmtCode = (s) => {
  if (!s) return "—";
  const clean = String(s).replace(/_/g, " ");
  return clean.charAt(0).toUpperCase() + clean.slice(1);
};
function formatMinorInput(minor) {
  if (minor == null) return "";
  return (minor / 100).toFixed(2);
}
function parseMajorInput(raw) {
  const trimmed = String(raw || "").trim().replace(/^[£€$\s]+|[£€$\s]+$/g, "");
  if (!trimmed) return { ok: true, value: null };
  const normalized = trimmed.replace(",", ".");
  if (!/^\d+(?:\.\d{1,2})?$/.test(normalized)) {
    return { ok: false, error: `Invalid amount "${trimmed}". Use a number such as 35 or 35.50.` };
  }
  const parts = normalized.split(".");
  const whole = Number(parts[0]);
  const frac = parts[1] ? Number(parts[1].padEnd(2, "0")) : 0;
  const minor = whole * 100 + frac;
  if (!Number.isSafeInteger(minor) || minor <= 0) {
    return { ok: false, error: "Amount must be greater than 0." };
  }
  return { ok: true, value: minor };
}
function parseWordsInput(raw) {
  const out = [];
  for (const piece of String(raw || "").split(",")) {
    const w = piece.trim();
    if (w && !out.some((x) => x.toLowerCase() === w.toLowerCase())) out.push(w);
  }
  return out;
}
function cell(label, text, cls) {
  const td = el("td", text, cls);
  td.setAttribute("data-label", label);
  return td;
}
let chimeEnabled = true;
let syncedSearches = [];
let lastSearchesJson = "";
let editingSearchId = null;
let searchFilterText = "";
let showAllSearches = false;
let modeSelectDirty = false;
let autoSubmitConfigured = false;
let masterMode = "fast_hold";
let settingsDirty = false;
let settingsLoaded = false;
let docMarketsPopulated = false;
let bulkLimitsOpen = false;
let eventSource = null;
const reconcileDrafts = new Map();

async function initTokenFromSessionOrFragment() {
  try {
    const hash = window.location.hash || "";
    const launchMatch = hash.match(/(?:^#|&)launch=([0-9a-fA-F]{64})(?:&|$)/);
    if (launchMatch && launchMatch[1]) {
      const code = launchMatch[1];
      history.replaceState(null, "", window.location.pathname + window.location.search);
      const res = await fetch("/api/session/exchange", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-Magpie-Requested-With": "1"
        },
        body: JSON.stringify({ code })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok && data.ui_token) {
        UI_TOKEN = String(data.ui_token).trim();
        COOKIE_AUTH = true;
        sessionStorage.setItem("magpie_ui_token", UI_TOKEN);
        updateAuthBar();
        return;
      }
    }
    UI_TOKEN = (sessionStorage.getItem("magpie_ui_token") || "").trim();
    if (!UI_TOKEN) {
      const probe = await fetch("/api/status", {
        method: "GET",
        credentials: "same-origin",
        headers: { "X-Magpie-Requested-With": "1" }
      });
      if (probe.ok) {
        COOKIE_AUTH = true;
      }
    }
  } catch {}
  updateAuthBar();
}

function updateAuthBar() {
  const bar = document.getElementById("auth-bar");
  const statusEl = document.getElementById("auth-status");
  if (isUnlocked()) {
    bar.classList.add("hidden");
    statusEl.textContent = "Unlocked";
  } else {
    bar.classList.remove("hidden");
    statusEl.textContent = "Locked";
  }
}

function connectEventStream() {
  if (!isUnlocked()) return;
  if (eventSource) {
    try { eventSource.close(); } catch {}
    eventSource = null;
  }
  try {
    const sseUrl = COOKIE_AUTH
      ? "/api/events"
      : `/api/events?token=${encodeURIComponent(UI_TOKEN)}`;
    eventSource = new EventSource(sseUrl);
    eventSource.onmessage = () => refresh();
    eventSource.addEventListener("three_ds_challenge", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        const p = data.payload || {};
        document.getElementById("threeds-text").textContent = `Bank verification required: ${p.title || p.item_id || "Order"} (${fmtMoney(p.final_total_minor, p.currency)}). Finish in Chrome, then reconcile below.`;
        document.getElementById("threeds-banner").classList.add("show");
        if (p.audio_chime !== false) playThreeDsChime();
      } catch {}
      refresh();
    });
    ["attempt_completed","panic","armed","disarmed","approval_requested","rate_limit_cooldown","hold_opened","hold_released","searches_synced","search_rule_updated","limits_updated","doctor_completed","attempt_reconciled","persistence_error"].forEach(ev => eventSource.addEventListener(ev, () => refresh()));
  } catch {}
}

document.getElementById("btn-unlock").addEventListener("click", async () => {
  showError("");
  const val = document.getElementById("ui-token-input").value.trim();
  if (!val) return;
  UI_TOKEN = val;
  document.getElementById("ui-token-input").value = "";
  const cookieRes = await api("/api/session/cookie", "POST", null, true);
  if (cookieRes.ok) {
    COOKIE_AUTH = true;
    try { sessionStorage.setItem("magpie_ui_token", UI_TOKEN); } catch {}
    updateAuthBar();
    connectEventStream();
    loadSearches(true);
    refresh();
  } else {
    UI_TOKEN = "";
    COOKIE_AUTH = false;
    try { sessionStorage.removeItem("magpie_ui_token"); } catch {}
    updateAuthBar();
    showError("Invalid token. Open Magpie from the menu bar or copy the token from .magpie-v2-api.token.");
  }
});
document.getElementById("search-filter").addEventListener("input", (ev) => {
  searchFilterText = String(ev.target.value || "").trim().toLowerCase();
  renderSearches();
});
function filteredSearches() {
  return syncedSearches.filter((s) => {
    if (!searchFilterText) return true;
    const hay = `${s.name || ""} ${(s.markets || []).join(" ")} ${s.id || ""}`.toLowerCase();
    return hay.includes(searchFilterText);
  });
}
async function applyBulkSearches(payload) {
  showError("");
  const targets = filteredSearches();
  if (!targets.length) return;
  const body = {
    search_ids: searchFilterText ? targets.map((s) => s.id) : [],
    ...payload
  };
  const res = await api("/api/searches/bulk", "POST", body);
  if (res.ok) await loadSearches(true);
}
document.getElementById("btn-bulk-arm").addEventListener("click", () => applyBulkSearches({ paused: false }));
document.getElementById("btn-bulk-disarm").addEventListener("click", () => applyBulkSearches({ paused: true }));
document.getElementById("btn-bulk-mode").addEventListener("click", () => {
  const raw = document.getElementById("bulk-mode").value;
  applyBulkSearches({ mode: raw || null });
});
document.getElementById("btn-bulk-limits-toggle").addEventListener("click", () => {
  bulkLimitsOpen = !bulkLimitsOpen;
  document.getElementById("bulk-limits-panel").classList.toggle("hidden", !bulkLimitsOpen);
  document.getElementById("btn-bulk-limits-toggle").textContent = bulkLimitsOpen
    ? "Close limits"
    : (searchFilterText ? `Limits for ${filteredSearches().length}` : "Limits for all");
});
document.getElementById("btn-bulk-limits-cancel").addEventListener("click", () => {
  bulkLimitsOpen = false;
  document.getElementById("bulk-limits-panel").classList.add("hidden");
  renderSearches();
});
document.getElementById("btn-bulk-limits-apply").addEventListener("click", async () => {
  showError("");
  const payload = {};
  const rawPrice = document.getElementById("bl-max-price").value.trim();
  if (rawPrice !== "") {
    const p = parseMajorInput(rawPrice);
    if (!p.ok) { showError(p.error); return; }
    payload.max_price_minor = p.value;
  }
  const rawTotal = document.getElementById("bl-max-total").value.trim();
  if (rawTotal !== "") {
    const t = parseMajorInput(rawTotal);
    if (!t.ok) { showError(t.error); return; }
    payload.max_estimated_total_minor = t.value;
  }
  const rawExcl = document.getElementById("bl-exclude").value.trim();
  if (rawExcl !== "") payload.title_exclude_all = parseWordsInput(rawExcl);
  const rawIncl = document.getElementById("bl-include").value.trim();
  if (rawIncl !== "") payload.title_include_any = parseWordsInput(rawIncl);
  const rawRev = document.getElementById("bl-reviews").value.trim();
  if (rawRev !== "") {
    if (!/^\d+$/.test(rawRev)) { showError("Min seller reviews must be a whole number."); return; }
    payload.min_seller_reviews = Number(rawRev);
  }
  const rawRat = document.getElementById("bl-rating").value.trim().replace(",", ".");
  if (rawRat !== "") {
    const rVal = Number(rawRat);
    if (!Number.isFinite(rVal) || rVal < 0 || rVal > 5) {
      showError("Min seller rating must be between 0 and 5.");
      return;
    }
    payload.min_seller_rating = rVal;
  }
  const hideVal = document.getElementById("bl-hide-new").value;
  if (hideVal === "true") payload.hide_new_sellers = true;
  else if (hideVal === "false") payload.hide_new_sellers = false;

  if (Object.keys(payload).length === 0) {
    showError("Enter at least one limit or filter to apply.");
    return;
  }
  await applyBulkSearches(payload);
  bulkLimitsOpen = false;
  document.getElementById("bulk-limits-panel").classList.add("hidden");
  ["bl-max-price","bl-max-total","bl-exclude","bl-include","bl-reviews","bl-rating"].forEach((id) => {
    document.getElementById(id).value = "";
  });
  document.getElementById("bl-hide-new").value = "";
  renderSearches();
});
document.getElementById("btn-bulk-limits-clear").addEventListener("click", async () => {
  await applyBulkSearches({
    max_price_minor: null,
    max_estimated_total_minor: null,
    title_exclude_all: [],
    title_include_any: [],
    hide_new_sellers: false,
    min_seller_reviews: null,
    min_seller_rating: null
  });
  bulkLimitsOpen = false;
  document.getElementById("bulk-limits-panel").classList.add("hidden");
  renderSearches();
});

function updateDocPlaceholder() {
  const code = document.getElementById("doc-market").value || "UK";
  const host = MARKET_HOST[code] || "vinted.co.uk";
  document.getElementById("doc-url").placeholder = `${host}/items/...`;
}
function populateDocMarkets(markets, activeMarkets) {
  if (docMarketsPopulated || !Array.isArray(markets) || markets.length === 0) return;
  docMarketsPopulated = true;
  const sel = document.getElementById("doc-market");
  sel.replaceChildren();
  for (const code of markets) {
    const host = MARKET_HOST[code] || `vinted.${code.toLowerCase()}`;
    const opt = el("option", `${code} — ${host}`);
    opt.value = code;
    sel.appendChild(opt);
  }
  const preferred = (Array.isArray(activeMarkets) && activeMarkets.length > 0 && markets.includes(activeMarkets[0]))
    ? activeMarkets[0]
    : (markets.includes("UK") ? "UK" : markets[0]);
  sel.value = preferred;
  updateDocPlaceholder();
}
document.getElementById("doc-market").addEventListener("change", updateDocPlaceholder);

document.getElementById("btn-open-vinted").addEventListener("click", async () => {
  showError("");
  const market = document.getElementById("doc-market").value || "UK";
  const st = document.getElementById("doc-login-status");
  st.className = "inline-feedback show";
  st.textContent = "Opening Chrome...";
  const r = await api("/api/open-vinted", "POST", { market });
  if (r.ok && r.data && r.data.ok) {
    st.className = "inline-feedback inline-feedback--ok show";
    st.textContent = `Opened ${r.data.origin}`;
  } else {
    st.className = "inline-feedback";
    st.textContent = "";
  }
});

document.getElementById("btn-run-doctor").addEventListener("click", async () => {
  showError("");
  const itemUrl = document.getElementById("doc-url").value.trim();
  if (!itemUrl) {
    showError("Enter a Vinted /items/<id> URL.");
    return;
  }
  const box = document.getElementById("doc-result");
  box.className = "inline-feedback show";
  box.replaceChildren(el("span", "Running checkout check..."));
  const r = await api("/api/doctor", "POST", { item_url: itemUrl });
  box.replaceChildren();
  if (!r.ok || !r.data || !r.data.ok) {
    box.className = "inline-feedback inline-feedback--err show";
    box.appendChild(el("div", (r.data && r.data.error) || "Checkout check failed."));
    return;
  }
  const data = r.data;
  box.className = "inline-feedback show";
  box.appendChild(
    el(
      "div",
      `${data.market}: hold ${data.hold_passed ? "passed" : "failed"}, pay ${data.pay_passed ? "passed" : "failed"}`,
      data.hold_passed ? "inline-feedback--ok" : "inline-feedback--err"
    )
  );
  if (data.observed_url && !data.hold_passed) {
    box.appendChild(el("div", `Page opened: ${data.observed_url}`, "meta-text"));
  }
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
      const tr = document.createElement("tr");
      tr.appendChild(cell("Result", s.ok ? "Pass" : "Fail", s.ok ? "step-pass" : "step-fail"));
      tr.appendChild(cell("Check", fmtCode(s.id)));
      tr.appendChild(cell("Detail", s.detail));
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    box.appendChild(wrap);
  }
  refresh();
});

["set-max-holds","set-hold-ttl","set-max-hourly","set-min-spacing","set-daily-spend","set-daily-count"].forEach((id) => {
  document.getElementById(id).addEventListener("input", () => {
    settingsDirty = true;
    document.getElementById("settings-status").textContent = "";
  });
});

function syncSettingsFields(limits, cur) {
  if (!limits || (settingsLoaded && settingsDirty)) return;
  settingsLoaded = true;
  document.getElementById("set-max-holds").value = String(limits.max_active_holds);
  document.getElementById("set-hold-ttl").value = String(limits.hold_ttl_seconds);
  document.getElementById("set-max-hourly").value = String(limits.max_hourly_checkouts);
  document.getElementById("set-min-spacing").value = String(limits.min_seconds_between_attempts);
  document.getElementById("set-daily-spend").value = formatMinorInput(limits.max_daily_spend_minor);
  document.getElementById("set-daily-count").value = String(limits.max_daily_count);
  const cLabel = cur || "GBP";
  document.getElementById("lbl-set-daily-spend").textContent = `Daily spend cap (${cLabel}, max 2500)`;
}

document.getElementById("btn-save-settings").addEventListener("click", async () => {
  showError("");
  const stEl = document.getElementById("settings-status");
  stEl.textContent = "";
  const parseIntField = (id, label) => {
    const raw = document.getElementById(id).value.trim();
    if (!/^\d+$/.test(raw)) return { ok: false, error: `${label} must be a whole number.` };
    return { ok: true, value: Number(raw) };
  };
  const holds = parseIntField("set-max-holds", "Max active holds");
  if (!holds.ok) { showError(holds.error); return; }
  const ttl = parseIntField("set-hold-ttl", "Hold duration");
  if (!ttl.ok) { showError(ttl.error); return; }
  const hourly = parseIntField("set-max-hourly", "Hourly checkouts");
  if (!hourly.ok) { showError(hourly.error); return; }
  const spacing = parseIntField("set-min-spacing", "Spacing");
  if (!spacing.ok) { showError(spacing.error); return; }
  const dailySpend = parseMajorInput(document.getElementById("set-daily-spend").value);
  if (!dailySpend.ok || dailySpend.value == null) {
    showError(dailySpend.error || "Enter a daily spend cap.");
    return;
  }
  const dailyCount = parseIntField("set-daily-count", "Daily order cap");
  if (!dailyCount.ok) { showError(dailyCount.error); return; }

  const r = await api("/api/limits", "POST", {
    max_active_holds: holds.value,
    hold_ttl_seconds: ttl.value,
    max_hourly_checkouts: hourly.value,
    min_seconds_between_attempts: spacing.value,
    max_daily_spend_minor: dailySpend.value,
    max_daily_count: dailyCount.value
  });
  if (r.ok) {
    settingsDirty = false;
    stEl.textContent = "Settings saved";
    refresh();
  }
});
document.getElementById("btn-inflight-dismiss").addEventListener("click", () => {
  document.getElementById("inflight-banner").classList.remove("show");
});

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showError(msg) {
  const banner = document.getElementById("err-banner");
  const errNode = document.getElementById("err");
  if (msg) {
    errNode.textContent = String(msg);
    banner.classList.add("show");
  } else {
    errNode.textContent = "";
    banner.classList.remove("show");
  }
}

function playThreeDsChime() {
  if (!chimeEnabled) return;
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const notes = [880, 1174.66, 880];
    notes.forEach((freq, idx) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sine";
      osc.frequency.value = freq;
      const start = ctx.currentTime + idx * 0.16;
      gain.gain.setValueAtTime(0.001, start);
      gain.gain.exponentialRampToValueAtTime(0.18, start + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.001, start + 0.14);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(start);
      osc.stop(start + 0.15);
    });
  } catch {}
}

async function api(path, method="GET", body=null, silent=false) {
  const headers = { "X-Magpie-Requested-With": "1" };
  if (UI_TOKEN) headers["X-Magpie-UI-Token"] = UI_TOKEN;
  if (body) headers["Content-Type"] = "application/json";
  try {
    const res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers,
      body: body ? JSON.stringify(body) : null
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = { ok: false, error: `Invalid JSON (HTTP ${res.status})` };
    }
    if (!silent) {
      showError(res.ok ? "" : ((data && data.error) || `HTTP ${res.status}`));
    }
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    const msg = `Connection error: ${err && err.message ? err.message : "daemon unreachable"}`;
    if (!silent) showError(msg);
    return { ok: false, status: 0, data: { ok: false, error: msg } };
  }
}

document.getElementById("btn-err-dismiss").addEventListener("click", () => showError(""));
document.getElementById("btn-threeds-dismiss").addEventListener("click", () => {
  document.getElementById("threeds-banner").classList.remove("show");
});
document.getElementById("btn-test-chime").addEventListener("click", () => playThreeDsChime());
document.getElementById("chk-chime").addEventListener("change", (ev) => {
  chimeEnabled = Boolean(ev.target.checked);
});

document.getElementById("btn-panic").addEventListener("click", async () => {
  await api("/api/panic", "POST", { reason: "ui_panic_button" });
  refresh();
});
document.getElementById("mode").addEventListener("change", () => {
  modeSelectDirty = true;
});
document.getElementById("btn-arm").addEventListener("click", async () => {
  const mode = document.getElementById("mode").value;
  const confirm_phrase = document.getElementById("phrase").value || null;
  modeSelectDirty = false;
  await api("/api/arm", "POST", { mode, confirm_phrase });
  refresh();
});
document.getElementById("btn-disarm").addEventListener("click", async () => {
  const res = await api("/api/disarm", "POST");
  if (res.ok && res.data && (res.data.in_flight_pay_dispatches || 0) > 0) {
    document.getElementById("inflight-text").textContent = `${res.data.in_flight_pay_dispatches} payment dispatch(es) were already in flight. Check Chrome and reconcile below.`;
    document.getElementById("inflight-banner").classList.add("show");
  }
  refresh();
});
document.getElementById("btn-clear-panic").addEventListener("click", async () => {
  await api("/api/panic/clear", "POST");
  refresh();
});
document.getElementById("btn-clear-cooldown").addEventListener("click", async () => {
  await api("/api/cooldown/clear", "POST");
  refresh();
});

const MODE_RANK = {
  open_instant: 0,
  fast_hold: 1,
  prompted_pay: 2,
  turbo_auto_pay: 3
};

function cloneRulePayload(r, overrides = {}) {
  return {
    brands: r.brands || [],
    sizes: r.sizes || [],
    conditions: r.conditions || [],
    title_include_any: r.title_include_any || [],
    title_exclude_all: r.title_exclude_all || [],
    min_price_minor: r.min_price_minor != null ? r.min_price_minor : null,
    max_price_minor: r.max_price_minor != null ? r.max_price_minor : null,
    currency: r.currency || null,
    hide_new_sellers: Boolean(r.hide_new_sellers),
    min_seller_reviews: r.min_seller_reviews != null ? r.min_seller_reviews : null,
    min_seller_rating: r.min_seller_rating != null ? r.min_seller_rating : null,
    require_seller_info: Boolean(r.require_seller_info),
    blocked_sellers: r.blocked_sellers || [],
    max_estimated_total_minor: r.max_estimated_total_minor != null ? r.max_estimated_total_minor : null,
    estimated_shipping_minor: r.estimated_shipping_minor != null ? r.estimated_shipping_minor : null,
    highlight_words: r.highlight_words || [],
    paused: Boolean(r.paused),
    mode: r.mode || null,
    ...overrides
  };
}

function searchSummaryText(s) {
  const cur = (s.markets && s.markets.length > 0) ? marketCurrency(s.markets[0]) : "GBP";
  const r = s.rule || {};
  const parts = [];
  if (s.markets && s.markets.length > 0) {
    parts.push(s.markets.join(", "));
  } else {
    parts.push("All markets");
  }
  if (r.paused) {
    parts.push("Disarmed");
  } else if (r.mode) {
    const needsHigher = (MODE_RANK[r.mode] || 0) > (MODE_RANK[masterMode] || 0);
    parts.push(needsHigher ? `${fmtMode(r.mode)} (arm master as ${fmtMode(r.mode)})` : fmtMode(r.mode));
  }
  const rules = [];
  if (r.max_price_minor != null) rules.push(`Max ${fmtMoney(r.max_price_minor, cur)}`);
  if (r.max_estimated_total_minor != null) rules.push(`Checkout ${fmtMoney(r.max_estimated_total_minor, cur)}`);
  if (Array.isArray(r.title_exclude_all) && r.title_exclude_all.length > 0) {
    rules.push(`Block: ${r.title_exclude_all.join(", ")}`);
  }
  if (Array.isArray(r.title_include_any) && r.title_include_any.length > 0) {
    rules.push(`Require: ${r.title_include_any.join(", ")}`);
  }
  if (r.hide_new_sellers) rules.push("Hide new sellers");
  if (r.min_seller_reviews != null) rules.push(`Min ${r.min_seller_reviews} reviews`);
  if (r.min_seller_rating != null) rules.push(`Min ${Number(r.min_seller_rating).toFixed(1)} rating`);
  parts.push(rules.length > 0 ? rules.join(" · ") : "No limits set");
  return parts.join(" · ");
}

function makeChevronSvg() {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "select-chevron");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("fill", "none");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", "M4 6L8 10L12 6");
  path.setAttribute("stroke", "currentColor");
  path.setAttribute("stroke-width", "1.75");
  path.setAttribute("stroke-linecap", "round");
  path.setAttribute("stroke-linejoin", "round");
  svg.appendChild(path);
  return svg;
}

function renderSearches() {
  const list = document.getElementById("searches-list");
  const countEl = document.getElementById("searches-count");
  const bulkBar = document.getElementById("searches-bulk-bar");
  const syncedCount = syncedSearches.filter((s) => s.synced).length;
  const armedCount = syncedSearches.filter((s) => !(s.rule && s.rule.paused)).length;
  const filtered = filteredSearches();
  countEl.textContent = searchFilterText
    ? `${filtered.length} of ${syncedCount} synced`
    : `${syncedCount} synced · ${armedCount} armed`;
  const bulkModeSel = document.getElementById("bulk-mode");
  if (bulkModeSel) {
    const turboOpt = bulkModeSel.querySelector('option[value="turbo_auto_pay"]');
    if (turboOpt) turboOpt.disabled = !autoSubmitConfigured;
  }
  const hasTargets = filtered.length > 0;
  bulkBar.classList.toggle("hidden", syncedSearches.length === 0);
  const btnBulkArm = document.getElementById("btn-bulk-arm");
  const btnBulkDisarm = document.getElementById("btn-bulk-disarm");
  const btnBulkLimits = document.getElementById("btn-bulk-limits-toggle");
  const btnBulkMode = document.getElementById("btn-bulk-mode");
  const btnBulkApply = document.getElementById("btn-bulk-limits-apply");
  btnBulkArm.textContent = searchFilterText ? `Arm ${filtered.length} shown` : "Arm all";
  btnBulkDisarm.textContent = searchFilterText ? `Disarm ${filtered.length} shown` : "Disarm all";
  btnBulkLimits.textContent = bulkLimitsOpen
    ? "Close limits"
    : (searchFilterText ? `Limits for ${filtered.length}` : "Limits for all");
  btnBulkMode.textContent = searchFilterText ? `Apply mode (${filtered.length})` : "Apply mode";
  btnBulkApply.textContent = searchFilterText ? `Apply to ${filtered.length}` : "Apply to all";
  btnBulkArm.disabled = !hasTargets;
  btnBulkDisarm.disabled = !hasTargets;
  btnBulkLimits.disabled = !hasTargets;
  btnBulkMode.disabled = !hasTargets;
  btnBulkApply.disabled = !hasTargets;
  list.replaceChildren();
  if (!syncedSearches.length) {
    list.appendChild(el("div", "No synced searches yet", "meta-text"));
    return;
  }
  if (!filtered.length) {
    list.appendChild(el("div", "No matching searches", "meta-text"));
    return;
  }
  const PAGE_SIZE = 8;
  const visible = (showAllSearches || searchFilterText) ? filtered : filtered.slice(0, PAGE_SIZE);
  for (const s of visible) {
    const item = el("div", null, "search-item");
    const row = el("div", null, "search-row");
    const info = document.createElement("div");
    info.appendChild(el("div", s.name || `Search #${s.id}`, "row-title"));
    info.appendChild(el("div", searchSummaryText(s), "meta-text"));
    row.appendChild(info);

    const r = s.rule || {};
    const ctrls = el("div", null, "search-controls");

    const modeWrap = el("div", null, "select-wrap select-wrap--compact");
    const modeSel = document.createElement("select");
    modeSel.className = "select-compact";
    modeSel.setAttribute("aria-label", `Mode for ${s.name || s.id}`);
    const modeOpts = [
      ["", "Default mode"],
      ["open_instant", "Open instant"],
      ["fast_hold", "Auto-reserve"],
      ["prompted_pay", "Prompted pay"],
      ["turbo_auto_pay", "Auto pay"]
    ];
    for (const [val, lbl] of modeOpts) {
      const opt = el("option", lbl);
      opt.value = val;
      if (val === "turbo_auto_pay" && !autoSubmitConfigured) opt.disabled = true;
      modeSel.appendChild(opt);
    }
    modeSel.value = r.mode || "";
    modeSel.addEventListener("change", async () => {
      showError("");
      const nextMode = modeSel.value || null;
      const payload = cloneRulePayload(r, { mode: nextMode, paused: false });
      const res = await api(`/api/searches/${encodeURIComponent(s.id)}/rules`, "POST", payload);
      if (res.ok) await loadSearches(true);
      else modeSel.value = r.mode || "";
    });
    modeWrap.appendChild(modeSel);
    modeWrap.appendChild(makeChevronSvg());
    ctrls.appendChild(modeWrap);

    const isArmed = !r.paused;
    const btnToggle = el("button", isArmed ? "Armed" : "Disarmed", isArmed ? "btn-accent btn-compact btn-arm-toggle" : "btn-compact btn-arm-toggle");
    btnToggle.type = "button";
    btnToggle.setAttribute("aria-pressed", isArmed ? "true" : "false");
    btnToggle.addEventListener("click", async () => {
      showError("");
      const payload = cloneRulePayload(r, { paused: isArmed });
      const res = await api(`/api/searches/${encodeURIComponent(s.id)}/rules`, "POST", payload);
      if (res.ok) await loadSearches(true);
    });
    ctrls.appendChild(btnToggle);

    const isOpen = editingSearchId === s.id;
    const btnEdit = el("button", isOpen ? "Close" : "Edit", "btn-compact");
    btnEdit.type = "button";
    btnEdit.addEventListener("click", () => {
      editingSearchId = isOpen ? null : s.id;
      renderSearches();
    });
    ctrls.appendChild(btnEdit);
    row.appendChild(ctrls);
    item.appendChild(row);

    if (isOpen) {
      const cur = (s.markets && s.markets.length > 0) ? marketCurrency(s.markets[0]) : "GBP";
      const r = s.rule || {};
      const ed = el("div", null, "search-editor stack-md");
      const grid = el("div", null, "grid-2");

      const mkField = (labelText, idSuffix, value, placeholder, inputMode) => {
        const f = el("div", null, "field");
        const fid = `sr-${s.id}-${idSuffix}`;
        const lbl = el("label", labelText, "field-label");
        lbl.setAttribute("for", fid);
        const inp = document.createElement("input");
        inp.type = "text";
        inp.id = fid;
        inp.value = value;
        inp.placeholder = placeholder;
        if (inputMode) inp.setAttribute("inputmode", inputMode);
        f.appendChild(lbl);
        f.appendChild(inp);
        return { field: f, input: inp };
      };

      const fMaxPrice = mkField(`Max item price (${cur})`, "max-price", formatMinorInput(r.max_price_minor), "No limit", "decimal");
      const fMaxTotal = mkField(`Max checkout total (${cur})`, "max-total", formatMinorInput(r.max_estimated_total_minor), "No limit", "decimal");
      const fExclude = mkField("Blocked title words", "exclude", (r.title_exclude_all || []).join(", "), "fake, replica, damaged", null);
      const fInclude = mkField("Required title words", "include", (r.title_include_any || []).join(", "), "Optional, comma-separated", null);
      const fMinRev = mkField("Min seller reviews", "reviews", r.min_seller_reviews != null ? String(r.min_seller_reviews) : "", "Any", "numeric");
      const fMinRat = mkField("Min seller rating", "rating", r.min_seller_rating != null ? String(r.min_seller_rating) : "", "0.0 to 5.0", "decimal");

      grid.appendChild(fMaxPrice.field);
      grid.appendChild(fMaxTotal.field);
      grid.appendChild(fExclude.field);
      grid.appendChild(fInclude.field);
      grid.appendChild(fMinRev.field);
      grid.appendChild(fMinRat.field);
      ed.appendChild(grid);

      const chkWrap = el("label", null, "check-control");
      const chkNew = document.createElement("input");
      chkNew.type = "checkbox";
      chkNew.checked = Boolean(r.hide_new_sellers);
      chkWrap.appendChild(chkNew);
      chkWrap.appendChild(el("span", "Hide new sellers"));
      ed.appendChild(chkWrap);

      const acts = el("div", null, "action-row");
      const bSave = el("button", "Save", "btn-primary");
      bSave.type = "button";
      bSave.addEventListener("click", async () => {
        showError("");
        const pPrice = parseMajorInput(fMaxPrice.input.value);
        if (!pPrice.ok) { showError(pPrice.error); return; }
        const pTotal = parseMajorInput(fMaxTotal.input.value);
        if (!pTotal.ok) { showError(pTotal.error); return; }
        const revRaw = fMinRev.input.value.trim();
        let minRev = null;
        if (revRaw !== "") {
          if (!/^\d+$/.test(revRaw)) { showError("Min seller reviews must be a whole number."); return; }
          minRev = Number(revRaw);
        }
        const ratRaw = fMinRat.input.value.trim().replace(",", ".");
        let minRat = null;
        if (ratRaw !== "") {
          const parsed = Number(ratRaw);
          if (!Number.isFinite(parsed) || parsed < 0 || parsed > 5) {
            showError("Min seller rating must be between 0 and 5.");
            return;
          }
          minRat = parsed;
        }
        const payload = cloneRulePayload(r, {
          title_include_any: parseWordsInput(fInclude.input.value),
          title_exclude_all: parseWordsInput(fExclude.input.value),
          max_price_minor: pPrice.value,
          hide_new_sellers: Boolean(chkNew.checked),
          min_seller_reviews: minRev,
          min_seller_rating: minRat,
          max_estimated_total_minor: pTotal.value
        });
        const res = await api(`/api/searches/${encodeURIComponent(s.id)}/rules`, "POST", payload);
        if (res.ok) {
          editingSearchId = null;
          await loadSearches(true);
        }
      });

      const bClear = el("button", "Clear");
      bClear.type = "button";
      bClear.addEventListener("click", async () => {
        showError("");
        const payload = cloneRulePayload(r, {
          title_include_any: [],
          title_exclude_all: [],
          max_price_minor: null,
          hide_new_sellers: false,
          min_seller_reviews: null,
          min_seller_rating: null,
          max_estimated_total_minor: null
        });
        const res = await api(`/api/searches/${encodeURIComponent(s.id)}/rules`, "POST", payload);
        if (res.ok) {
          editingSearchId = null;
          await loadSearches(true);
        }
      });

      const bCancel = el("button", "Cancel");
      bCancel.type = "button";
      bCancel.addEventListener("click", () => {
        editingSearchId = null;
        renderSearches();
      });

      acts.appendChild(bSave);
      acts.appendChild(bClear);
      acts.appendChild(bCancel);
      ed.appendChild(acts);
      item.appendChild(ed);
    }

    list.appendChild(item);
  }
  if (!searchFilterText && filtered.length > PAGE_SIZE) {
    const remaining = filtered.length - visible.length;
    const bar = el("div", null, "searches-more");
    bar.appendChild(el("span", remaining > 0 ? `${remaining} more` : `Showing all ${filtered.length}`, "meta-text"));
    const btnMore = el("button", remaining > 0 ? `Show all ${filtered.length}` : "Show fewer", "btn-compact");
    btnMore.type = "button";
    btnMore.addEventListener("click", () => {
      showAllSearches = !showAllSearches;
      renderSearches();
    });
    bar.appendChild(btnMore);
    list.appendChild(bar);
  }
}

async function loadSearches(forceRender = false) {
  const r = await api("/api/searches", "GET", null, true);
  if (!r.ok || !r.data || !Array.isArray(r.data.searches)) return;
  const serialized = JSON.stringify(r.data.searches);
  syncedSearches = r.data.searches;
  if (forceRender || (editingSearchId === null && serialized !== lastSearchesJson)) {
    lastSearchesJson = serialized;
    renderSearches();
  }
}

async function refresh() {
  const [stRes, latRes, attRes] = await Promise.all([
    api("/api/status", "GET", null, true),
    api("/api/latency", "GET", null, true),
    api("/api/attempts", "GET", null, true)
  ]);
  if (!stRes.ok || !stRes.data || typeof stRes.data.armed !== "boolean" || !stRes.data.daily_usage) {
    const armedNode = document.getElementById("st-armed");
    armedNode.replaceChildren();
    armedNode.appendChild(el("span", "Status unknown", "status-tag status-tag--danger"));
    if (stRes.status === 401 || stRes.status === 403) {
      if (UI_TOKEN) {
        UI_TOKEN = "";
        try { sessionStorage.removeItem("magpie_ui_token"); } catch {}
        const cookieProbe = await fetch("/api/status", {
          method: "GET",
          credentials: "same-origin",
          headers: { "X-Magpie-Requested-With": "1" }
        }).catch(() => null);
        if (cookieProbe && cookieProbe.ok) {
          COOKIE_AUTH = true;
          updateAuthBar();
          connectEventStream();
          refresh();
          return;
        }
      }
      COOKIE_AUTH = false;
      updateAuthBar();
      if (eventSource) {
        try { eventSource.close(); } catch {}
        eventSource = null;
      }
      showError("Session locked. Open Magpie from the menu bar or paste the token from .magpie-v2-api.token.");
    } else {
      showError((stRes.data && stRes.data.error) || `Status refresh failed (HTTP ${stRes.status}).`);
    }
    return;
  }
  const st = stRes.data;
  const lat = (latRes.ok && latRes.data) ? latRes.data : { stages: [] };
  const att = (attRes.ok && attRes.data) ? attRes.data : { attempts: [] };

  const marketsList = st.markets || [];
  const marketLabel = marketsList.length >= 27 ? "All markets" : marketsList.join(", ");
  document.getElementById("meta").textContent = `v${st.tool_version} · ${marketLabel} · ${st.active_profile}`;
  const prevAuto = autoSubmitConfigured;
  const prevMode = masterMode;
  autoSubmitConfigured = Boolean(st.auto_submit_configured);
  if (st.mode) masterMode = st.mode;
  if (!modeSelectDirty && st.mode) {
    document.getElementById("mode").value = st.mode;
  }
  if ((prevAuto !== autoSubmitConfigured || prevMode !== masterMode) && editingSearchId === null) {
    renderSearches();
  }

  const unBanner = document.getElementById("unsettled-banner");
  const unPanel = document.getElementById("unsettled-panel");
  unPanel.replaceChildren();
  const unsettledRows = st.unsettled_attempts || [];
  if ((st.unsettled_payments || 0) > 0 || unsettledRows.length > 0) {
    document.getElementById("unsettled-text").textContent = `${st.unsettled_payments || unsettledRows.length} unsettled payment(s) require reconciliation before arming.`;
    unBanner.classList.add("show");
    if (unsettledRows.length > 0) {
      const wrap = el("section", null, "surface");
      wrap.appendChild(el("h2", `Unsettled payments (${unsettledRows.length})`));
      for (const u of unsettledRows) {
        const row = el("div", null, "list-row");
        const info = document.createElement("div");
        info.appendChild(el("div", `[${u.market}] ${u.title || u.item_id} — ${fmtMoney(u.final_total_minor != null ? u.final_total_minor : u.item_price_minor, u.currency)}`, "row-title"));
        info.appendChild(el("div", `${fmtCode(u.state)} · #${u.item_id} · ${fmtCode(u.reason)}`, "meta-text"));
        row.appendChild(info);
        const acts = el("div", null, "table-actions");
        const amtInput = document.createElement("input");
        amtInput.type = "text";
        amtInput.className = "amt-input";
        amtInput.placeholder = "Total (minor)";
        if (reconcileDrafts.has(u.attempt_id)) {
          amtInput.value = reconcileDrafts.get(u.attempt_id);
        } else if (u.final_total_minor != null) {
          amtInput.value = String(u.final_total_minor);
        }
        amtInput.addEventListener("input", () => {
          reconcileDrafts.set(u.attempt_id, amtInput.value);
        });
        const bPaid = el("button", "Paid", "btn-primary btn-compact");
        bPaid.type = "button";
        bPaid.addEventListener("click", async () => {
          const rawAmt = amtInput.value.trim();
          const payload = { confirmed_paid: true };
          if (rawAmt !== "") {
            if (!/^\d+$/.test(rawAmt)) {
              showError("Total must be a whole integer in minor units (e.g. 2469).");
              return;
            }
            const parsedAmt = Number(rawAmt);
            if (!Number.isSafeInteger(parsedAmt) || parsedAmt <= 0) {
              showError("Total must be a positive integer in minor units.");
              return;
            }
            payload.final_total_minor = parsedAmt;
          }
          const r = await api(`/api/reconcile/${encodeURIComponent(u.attempt_id)}`, "POST", payload);
          if (r.ok) reconcileDrafts.delete(u.attempt_id);
          refresh();
        });
        const bNot = el("button", "Not paid", "btn-compact");
        bNot.type = "button";
        bNot.addEventListener("click", async () => {
          const r = await api(`/api/reconcile/${encodeURIComponent(u.attempt_id)}`, "POST", { confirmed_paid: false });
          if (r.ok) reconcileDrafts.delete(u.attempt_id);
          refresh();
        });
        acts.appendChild(amtInput);
        acts.appendChild(bPaid);
        acts.appendChild(bNot);
        row.appendChild(acts);
        wrap.appendChild(row);
      }
      unPanel.appendChild(wrap);
    }
  } else {
    unBanner.classList.remove("show");
  }

  const sd = st.seven_day || {};
  document.getElementById("sd-hold").textContent = `7d holds: ${sd.fast_hold_held || 0}/${sd.fast_hold_attempts || 0}`;
  document.getElementById("sd-pay").textContent = `7d paid: ${sd.pay_succeeded || 0}/${(sd.prompted_pay_attempts || 0) + (sd.turbo_pay_attempts || 0)}`;
  const p50Chk = sd.p50_ingest_to_checkout_ms != null ? `${Number(sd.p50_ingest_to_checkout_ms).toFixed(0)} ms` : "—";
  document.getElementById("sd-p50").textContent = `Median checkout: ${p50Chk}`;
  document.getElementById("sd-spend").textContent = fmtMoney(sd.spend_7d_minor || 0, sd.currency);

  const docNode = document.getElementById("sd-doctor");
  docNode.replaceChildren();
  docNode.appendChild(el("span", "Checkout checks:", "meta-text"));
  const allDocs = st.doctor_status || [];
  const activeSet = new Set(st.active_markets || []);
  let visibleDocs = marketsList.length >= 27
    ? allDocs.filter((d) => activeSet.has(d.market) || d.hold_current || d.pay_current)
    : allDocs;
  if (visibleDocs.length === 0 && allDocs.length > 0) {
    const uk = allDocs.find((d) => d.market === "UK") || allDocs[0];
    visibleDocs = [uk];
  }
  for (const d of visibleDocs) {
    const cls = d.pay_current
      ? "status-tag status-tag--accent btn-compact"
      : (d.hold_current ? "status-tag btn-compact" : "status-tag status-tag--danger btn-compact");
    const label = d.pay_current ? `${d.market} · Pay ready` : (d.hold_current ? `${d.market} · Hold ready` : `${d.market} · Check needed`);
    const tagBtn = el("button", label, cls);
    tagBtn.type = "button";
    tagBtn.addEventListener("click", () => {
      const sel = document.getElementById("doc-market");
      if (sel) {
        sel.value = d.market;
        updateDocPlaceholder();
      }
      document.getElementById("doctor-section").scrollIntoView({ behavior: "smooth", block: "start" });
      document.getElementById("doc-url").focus();
    });
    docNode.appendChild(tagBtn);
  }

  populateDocMarkets(marketsList, st.active_markets || []);
  const spendCur = (st.daily_usage && st.daily_usage.currency) || (sd && sd.currency) || "GBP";
  syncSettingsFields(st.limits, spendCur);

  const armedNode = document.getElementById("st-armed");
  armedNode.replaceChildren();
  if (st.panic_active) armedNode.appendChild(el("span", "Stopped", "status-tag status-tag--danger"));
  else if (st.armed) armedNode.appendChild(el("span", `Armed · ${fmtMode(st.mode)}`, "status-tag status-tag--accent"));
  else armedNode.appendChild(el("span", "Disarmed", "status-tag"));

  document.getElementById("st-transport").textContent = st.feed_blocked
    ? `Blocked (${st.auth_error || "401"})`
    : `${fmtTransport(st.transport)} · ${st.synced_search_count || 0}`;
  document.getElementById("st-tabs").textContent = `${st.warm_tab_count} warm`;
  const holds = st.active_holds || [];
  document.getElementById("st-holds").textContent = `${holds.length} / ${st.max_active_holds || 6}`;
  document.getElementById("st-spend").textContent = fmtMoney(st.daily_usage.total_spend_minor, spendCur);
  document.getElementById("st-hourly").textContent = `${st.hourly_checkouts} / ${st.max_hourly_checkouts}`;
  document.getElementById("st-cool").textContent = st.cooldown.active ? `${st.cooldown.remaining_seconds}s` : "Clear";
  loadSearches(false);

  const holdsDiv = document.getElementById("holds-panel");
  holdsDiv.replaceChildren();
  if (holds.length > 0) {
    const wrap = el("section", null, "surface");
    wrap.appendChild(el("h2", `Active holds (${holds.length}/${st.max_active_holds || 6})`));
    for (const h of holds) {
      const row = el("div", null, "list-row");
      const info = document.createElement("div");
      const rem = h.expires_at ? Math.max(0, Math.floor((Date.parse(h.expires_at) - Date.now()) / 1000)) : null;
      const ttlTxt = rem != null ? ` · ${rem}s left` : "";
      info.appendChild(el("div", `[${h.market}] ${h.title || h.item_id} — ${fmtMoney(h.total_minor, h.currency)}`, "row-title"));
      info.appendChild(el("div", `#${h.item_id} · list ${fmtMoney(h.item_price_minor, h.currency)}${ttlTxt}`, "meta-text"));
      row.appendChild(info);
      const btns = el("div", null, "table-actions");
      const bFocus = el("button", "Focus", "btn-primary btn-compact");
      bFocus.type = "button";
      bFocus.addEventListener("click", async () => { await api(`/api/holds/${encodeURIComponent(h.attempt_id)}/focus`, "POST"); refresh(); });
      const bPaid = el("button", "Record paid", "btn-compact");
      bPaid.type = "button";
      bPaid.addEventListener("click", async () => {
        const payload = { confirmed_paid: true };
        if (h.total_minor != null && h.total_minor > 0) payload.final_total_minor = h.total_minor;
        await api(`/api/reconcile/${encodeURIComponent(h.attempt_id)}`, "POST", payload);
        refresh();
      });
      const bRel = el("button", "Release", "btn-compact");
      bRel.type = "button";
      bRel.addEventListener("click", async () => { await api(`/api/holds/${encodeURIComponent(h.attempt_id)}/release`, "POST"); refresh(); });
      btns.appendChild(bFocus);
      btns.appendChild(bPaid);
      btns.appendChild(bRel);
      row.appendChild(btns);
      wrap.appendChild(row);
    }
    holdsDiv.appendChild(wrap);
  }

  const appDiv = document.getElementById("approvals");
  appDiv.replaceChildren();
  for (const p of (st.pending_approvals || [])) {
    const card = el("section", null, "surface stack-md");
    card.appendChild(el("h2", "Confirm purchase"));
    card.appendChild(el("div", `${p.title} (#${p.item_id}) — ${fmtMoney(p.total_minor, p.currency)} via ${p.payment_method}`));
    const btns = el("div", null, "action-row");
    const btnOk = el("button", "Confirm pay", "btn-primary");
    btnOk.type = "button";
    btnOk.addEventListener("click", async () => { await api(`/api/approve/${encodeURIComponent(p.attempt_id)}`, "POST", { approved: true }); refresh(); });
    const btnNo = el("button", "Reject");
    btnNo.type = "button";
    btnNo.addEventListener("click", async () => { await api(`/api/approve/${encodeURIComponent(p.attempt_id)}`, "POST", { approved: false }); refresh(); });
    btns.appendChild(btnOk);
    btns.appendChild(btnNo);
    card.appendChild(btns);
    appDiv.appendChild(card);
  }

  const latBody = document.getElementById("lat-body");
  latBody.replaceChildren();
  const stages = lat.stages || [];
  if (!stages.length) {
    const tr = el("tr", null, "empty-row");
    const td = el("td", "No latency samples yet", "meta-text");
    td.colSpan = 7;
    tr.appendChild(td);
    latBody.appendChild(tr);
  }
  for (const s of stages) {
    const tr = document.createElement("tr");
    tr.appendChild(cell("Stage", fmtCode(s.stage)));
    tr.appendChild(cell("Count", s.count));
    tr.appendChild(cell("Min", Number(s.min_ms).toFixed(2)));
    tr.appendChild(cell("p50", Number(s.p50_ms).toFixed(2), "row-title"));
    tr.appendChild(cell("p95", Number(s.p95_ms).toFixed(2)));
    tr.appendChild(cell("p99", Number(s.p99_ms).toFixed(2)));
    tr.appendChild(cell("Max", Number(s.max_ms).toFixed(2)));
    latBody.appendChild(tr);
  }

  const attBody = document.getElementById("att-body");
  attBody.replaceChildren();
  const attempts = att.attempts || [];
  if (!attempts.length) {
    const tr = el("tr", null, "empty-row");
    const td = el("td", "No attempts yet", "meta-text");
    td.colSpan = 8;
    tr.appendChild(td);
    attBody.appendChild(tr);
  }
  for (const a of attempts) {
    const tr = document.createElement("tr");
    tr.appendChild(cell("Time", (a.created_at || "").slice(11, 19)));
    tr.appendChild(cell("Market", a.market));
    tr.appendChild(cell("Item", a.item_id));
    tr.appendChild(cell("Mode", fmtMode(a.mode)));
    tr.appendChild(cell("State", fmtCode(a.state)));
    tr.appendChild(cell("Price / total", `${fmtMoney(a.item_price_minor, a.currency)} / ${fmtMoney(a.final_total_minor, a.currency)}`));
    tr.appendChild(cell("Reason", fmtCode(a.reason || a.reasons_json)));
    const actTd = document.createElement("td");
    actTd.setAttribute("data-label", "Actions");
    const actWrap = el("div", null, "table-actions");
    if (a.state === "unknown_reconcile" || a.state === "submitted" || a.state === "needs_user_action") {
      const bPaid = el("button", "Paid", "btn-compact");
      bPaid.type = "button";
      bPaid.addEventListener("click", async () => { await api(`/api/reconcile/${encodeURIComponent(a.attempt_id)}`, "POST", { confirmed_paid: true }); refresh(); });
      const bNot = el("button", "Not paid", "btn-compact");
      bNot.type = "button";
      bNot.addEventListener("click", async () => { await api(`/api/reconcile/${encodeURIComponent(a.attempt_id)}`, "POST", { confirmed_paid: false }); refresh(); });
      actWrap.appendChild(bPaid);
      actWrap.appendChild(bNot);
    } else if (a.mode === "fast_hold" && (a.state === "held" || a.state === "released")) {
      const bPaid = el("button", "Record paid", "btn-compact");
      bPaid.type = "button";
      bPaid.addEventListener("click", async () => {
        const payload = { confirmed_paid: true };
        if (a.final_total_minor != null && a.final_total_minor > 0) payload.final_total_minor = a.final_total_minor;
        await api(`/api/reconcile/${encodeURIComponent(a.attempt_id)}`, "POST", payload);
        refresh();
      });
      actWrap.appendChild(bPaid);
    }
    if (actWrap.childNodes.length > 0) {
      actTd.appendChild(actWrap);
    }
    tr.appendChild(actTd);
    attBody.appendChild(tr);
  }
}

(async () => {
  await initTokenFromSessionOrFragment();
  if (isUnlocked()) {
    connectEventStream();
    loadSearches(true);
    refresh();
  }
})();
setInterval(() => { if (isUnlocked()) refresh(); }, 2000);
</script>
</body>
</html>
"#;
