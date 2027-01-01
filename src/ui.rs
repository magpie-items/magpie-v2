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
use crate::engine::Orchestrator;
use crate::feed::push_orders_to_reselling_v3;
use crate::mcp::{handle_mcp_request, McpHttpResponse, SUPPORTED_PROTOCOL_VERSIONS};
use crate::store::{ExportedOrder, SavedReplyTemplate};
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

fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token.trim())
    } else {
        None
    }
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
        let candidate = header_tok.or(bearer_tok).or(sse_query_tok);
        if candidate.is_some_and(|t| token_matches(t, &state.mcp_token))
            && !candidate.is_some_and(|t| token_matches(t, &state.ui_token))
        {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "mcp_token_cannot_access_human_api" })),
            )
                .into_response();
        }
        let authorized = candidate
            .map(|t| token_matches(t, &state.ui_token))
            .unwrap_or(false);
        if !authorized {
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
    let state = UiState {
        orch,
        ui_token: Arc::new(ui_token.clone()),
        mcp_token: Arc::new(mcp_token.clone()),
        expected_port,
        rendered_html: Arc::new(DASHBOARD_HTML.to_string()),
        launch_slot,
    };

    let router = Router::new()
        .route("/", get(index_html))
        .route("/mcp", post(post_mcp))
        .route("/api/session/exchange", post(post_session_exchange))
        .route("/api/status", get(get_status))
        .route("/api/config/public", get(get_public_config))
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
        (
            StatusCode::OK,
            Json(json!({ "ok": true, "ui_token": state.ui_token.as_str() })),
        )
            .into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_or_expired_launch_code" })),
        )
            .into_response()
    }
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
<title>Magpie v2 — HFT Sniper & Control Console</title>
<style>
  :root {
    --bg: #0b0e14; --panel: #131823; --border: #232c3d;
    --text: #e6edf7; --muted: #8b9bb4; --green: #22c55e;
    --amber: #f59e0b; --red: #ef4444; --blue: #3b82f6;
  }
  * { box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; }
  .top { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 18px; }
  .title { font-size: 20px; font-weight: 700; letter-spacing: .5px; }
  .panic-btn { background: var(--red); color: #fff; border: 0; padding: 14px 24px; font-size: 16px; font-weight: 800; border-radius: 8px; cursor: pointer; box-shadow: 0 0 24px rgba(239,68,68,.4); }
  .panic-btn:hover { filter: brightness(1.1); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .8px; }
  .val { font-size: 20px; font-weight: 700; margin-top: 6px; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 18px; }
  button, select, input { background: #1a2233; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; font-size: 13px; }
  button { cursor: pointer; }
  button.primary { background: var(--green); color: #052e16; font-weight: 700; border: 0; }
  button.warn { background: var(--amber); color: #1c1917; font-weight: 700; border: 0; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border-bottom: 1px solid var(--border); padding: 8px 10px; text-align: left; }
  th { color: var(--muted); font-weight: 600; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; margin-right: 6px; }
  .ok { background: rgba(34,197,94,.18); color: var(--green); }
  .bad { background: rgba(239,68,68,.18); color: var(--red); }
  .hold { background: rgba(245,158,11,.18); color: var(--amber); }
  .banner { border-radius: 10px; padding: 12px 14px; margin-bottom: 14px; display: none; justify-content: space-between; align-items: center; gap: 12px; }
  .banner.show { display: flex; }
  .banner.err { background: rgba(239,68,68,.14); border: 1px solid var(--red); color: #fecaca; }
  .banner.warn { background: rgba(245,158,11,.14); border: 1px solid var(--amber); color: #fde68a; }
  .bar-7d { display: flex; flex-wrap: wrap; gap: 18px; align-items: center; font-size: 12px; margin-bottom: 14px; }
  .reply-row { display: flex; justify-content: space-between; align-items: center; gap: 10px; padding: 8px 0; border-bottom: 1px solid var(--border); }
  .split { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; margin-bottom: 18px; }
</style>
</head>
<body>
  <div class="top">
    <div>
      <div class="title">MAGPIE v2 // RUST HFT CONTROL CONSOLE</div>
      <div class="label" id="meta">127.0.0.1 loopback only</div>
    </div>
    <button class="panic-btn" id="btn-panic">STOP EVERYTHING</button>
  </div>

  <div class="card" id="auth-bar" style="display:flex;gap:8px;align-items:center;margin-bottom:14px;flex-wrap:wrap">
    <span class="label">Control UI Token</span>
    <input id="ui-token-input" type="password" placeholder="Paste token from .magpie-v2-api.token" style="flex:1;min-width:260px" />
    <button class="primary" id="btn-unlock">Unlock Console</button>
    <span id="auth-status" style="color:var(--muted);font-size:12px">Locked</span>
  </div>

  <div class="banner err" id="err-banner"><span id="err"></span><button id="btn-err-dismiss">Dismiss</button></div>
  <div class="banner warn" id="inflight-banner"><span id="inflight-text"></span><button id="btn-inflight-dismiss">Dismiss</button></div>
  <div class="banner warn" id="unsettled-banner"><span id="unsettled-text"></span></div>
  <div id="unsettled-panel"></div>
  <div class="banner err" id="threeds-banner"><span id="threeds-text"></span><button id="btn-threeds-dismiss">Acknowledge</button></div>

  <div class="card bar-7d" id="bar-7d">
    <div><span class="label">7-Day Telemetry</span></div>
    <div id="sd-hold">FastHold: —</div>
    <div id="sd-pay">Pay: —</div>
    <div id="sd-p50">p50: —</div>
    <div id="sd-spend">7d Spend: —</div>
    <div id="sd-doctor">Doctor: —</div>
  </div>

  <div class="controls card">
    <select id="mode">
      <option value="open_instant">OpenInstant (&lt;20ms)</option>
      <option value="fast_hold">FastHold (Multi-Tab Auto-Hold)</option>
      <option value="prompted_pay">PromptedPay (UI Confirm)</option>
      <option value="turbo_auto_pay">TurboAutoPay (Zero-Prompt)</option>
    </select>
    <input id="phrase" placeholder="Type PAY for TurboAutoPay" style="width:210px" />
    <button class="primary" id="btn-arm">ARM ENGINE</button>
    <button id="btn-disarm">DISARM</button>
    <button class="warn" id="btn-clear-panic">CLEAR PANIC</button>
    <button id="btn-clear-cooldown">CLEAR 429 / FAILURES</button>
    <button id="btn-test-chime">TEST 3DS CHIME</button>
    <label style="font-size:12px;color:var(--muted)"><input type="checkbox" id="chk-chime" checked /> 3DS Audio Chime</label>
  </div>

  <div id="approvals"></div>
  <div id="holds-panel"></div>

  <div class="grid">
    <div class="card"><div class="label">State</div><div class="val" id="st-armed">—</div></div>
    <div class="card"><div class="label">Feed &amp; Synced Searches</div><div class="val" id="st-transport">—</div></div>
    <div class="card"><div class="label">Local Profile &amp; Tabs</div><div class="val" id="st-tabs">—</div></div>
    <div class="card"><div class="label">Active Reserves</div><div class="val" id="st-holds">—</div></div>
    <div class="card"><div class="label">Daily Spend (Primary Cur / Global Count)</div><div class="val" id="st-spend">—</div></div>
    <div class="card"><div class="label">Hourly Checkouts</div><div class="val" id="st-hourly">—</div></div>
    <div class="card"><div class="label">429 Cooldown</div><div class="val" id="st-cool">—</div></div>
  </div>

  <div class="card" style="margin-bottom:18px">
    <div class="label">HFT Latency Breakdown (milliseconds — p50 / p95 / p99)</div>
    <table>
      <thead><tr><th>Stage</th><th>Count</th><th>Min ms</th><th>p50 ms</th><th>p95 ms</th><th>p99 ms</th><th>Max ms</th></tr></thead>
      <tbody id="lat-body"></tbody>
    </table>
  </div>

  <div class="split">
    <div class="card">
      <div class="label">Local Saved Reply Templates (Copy-Only — Never Auto-Sent)</div>
      <div id="replies-list" style="margin-top:8px"></div>
      <div style="display:flex;gap:8px;margin-top:10px;flex-wrap:wrap">
        <input id="reply-label" placeholder="Label" style="width:130px" />
        <input id="reply-body" placeholder="Reply text to copy manually..." style="flex:1;min-width:180px" />
        <button id="btn-add-reply">Add</button>
      </div>
    </div>
    <div class="card">
      <div class="label">Local Order Export &amp; Vinotify Reselling V3</div>
      <div style="color:var(--muted);font-size:12px;margin:8px 0 12px">Export confirmed local orders (item, price, order ID only; zero cookies or card data).</div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button id="btn-export-json">Download JSON</button>
        <button id="btn-export-csv">Download CSV</button>
        <button class="primary" id="btn-push-reselling">Push to Reselling V3</button>
      </div>
      <div id="export-msg" style="color:var(--green);font-size:12px;margin-top:10px"></div>
    </div>
  </div>

  <div class="card">
    <div class="label">Recent Attempts &amp; Reconciliation</div>
    <table>
      <thead><tr><th>Time</th><th>Market</th><th>Item</th><th>Mode</th><th>State</th><th>Price / Total</th><th>Reason</th><th>Actions</th></tr></thead>
      <tbody id="att-body"></tbody>
    </table>
  </div>

<script>
let UI_TOKEN = "";
const fmtMoney = (m, c) => m == null ? "—" : `${(m/100).toFixed(2)} ${c||""}`;
let chimeEnabled = true;
let savedReplies = [];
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
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code })
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok && data.ui_token) {
        UI_TOKEN = String(data.ui_token).trim();
        sessionStorage.setItem("magpie_ui_token", UI_TOKEN);
      } else {
        UI_TOKEN = (sessionStorage.getItem("magpie_ui_token") || "").trim();
        if (!UI_TOKEN) {
          showError("Launch code expired or already used — paste token from .magpie-v2-api.token.");
        }
      }
      updateAuthBar();
      return;
    }
    UI_TOKEN = (sessionStorage.getItem("magpie_ui_token") || "").trim();
  } catch {}
  updateAuthBar();
}

function updateAuthBar() {
  const statusEl = document.getElementById("auth-status");
  if (UI_TOKEN) {
    statusEl.textContent = "Unlocked (session memory)";
    statusEl.style.color = "var(--green)";
  } else {
    statusEl.textContent = "Locked — paste token from .magpie-v2-api.token";
    statusEl.style.color = "var(--amber)";
  }
}

function connectEventStream() {
  if (!UI_TOKEN) return;
  if (eventSource) {
    try { eventSource.close(); } catch {}
    eventSource = null;
  }
  try {
    eventSource = new EventSource(`/api/events?token=${encodeURIComponent(UI_TOKEN)}`);
    eventSource.onmessage = () => refresh();
    eventSource.addEventListener("three_ds_challenge", (ev) => {
      try {
        const data = JSON.parse(ev.data || "{}");
        const p = data.payload || {};
        document.getElementById("threeds-text").textContent = `3DS BANK CHECK REQUIRED: ${p.title || p.item_id || "Order"} (${fmtMoney(p.final_total_minor, p.currency)}) — complete verification in Chrome, then reconcile below.`;
        document.getElementById("threeds-banner").classList.add("show");
        if (p.audio_chime !== false) playThreeDsChime();
      } catch {}
      refresh();
    });
    ["attempt_completed","panic","armed","disarmed","approval_requested","rate_limit_cooldown","hold_opened","hold_released","searches_synced","limits_updated","attempt_reconciled","persistence_error"].forEach(ev => eventSource.addEventListener(ev, () => refresh()));
  } catch {}
}

document.getElementById("btn-unlock").addEventListener("click", () => {
  const val = document.getElementById("ui-token-input").value.trim();
  if (!val) return;
  UI_TOKEN = val;
  document.getElementById("ui-token-input").value = "";
  try { sessionStorage.setItem("magpie_ui_token", UI_TOKEN); } catch {}
  updateAuthBar();
  connectEventStream();
  loadReplies();
  refresh();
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
  const headers = { "X-Magpie-UI-Token": UI_TOKEN };
  if (body) headers["Content-Type"] = "application/json";
  try {
    const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : null });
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
document.getElementById("btn-arm").addEventListener("click", async () => {
  const mode = document.getElementById("mode").value;
  const confirm_phrase = document.getElementById("phrase").value || null;
  await api("/api/arm", "POST", { mode, confirm_phrase });
  refresh();
});
document.getElementById("btn-disarm").addEventListener("click", async () => {
  const res = await api("/api/disarm", "POST");
  if (res.ok && res.data && (res.data.in_flight_pay_dispatches || 0) > 0) {
    document.getElementById("inflight-text").textContent = `WARNING: ${res.data.in_flight_pay_dispatches} payment dispatch(es) were already past cancellation when disarm completed. Check Chrome and reconcile below.`;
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

async function downloadExport(format, filename) {
  const res = await fetch(`/api/orders/export?format=${encodeURIComponent(format)}`, {
    headers: { "X-Magpie-UI-Token": UI_TOKEN }
  });
  if (!res.ok) {
    showError(`Export failed (HTTP ${res.status})`);
    return;
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  document.getElementById("export-msg").textContent = `Downloaded ${filename}`;
}

document.getElementById("btn-export-json").addEventListener("click", () => downloadExport("json", "magpie-orders.json"));
document.getElementById("btn-export-csv").addEventListener("click", () => downloadExport("csv", "magpie-orders.csv"));
document.getElementById("btn-push-reselling").addEventListener("click", async () => {
  const r = await api("/api/orders/push-reselling", "POST");
  if (r.ok) {
    document.getElementById("export-msg").textContent = `Pushed ${r.data.pushed} order(s) to Reselling V3.`;
  }
});

function renderReplies() {
  const list = document.getElementById("replies-list");
  list.replaceChildren();
  for (const tpl of savedReplies) {
    const row = el("div", null, "reply-row");
    const info = document.createElement("div");
    info.appendChild(el("strong", tpl.label));
    const txt = el("div", tpl.body);
    txt.style.color = "var(--muted)";
    txt.style.fontSize = "12px";
    info.appendChild(txt);
    row.appendChild(info);
    const btns = document.createElement("div");
    const copyBtn = el("button", "Copy");
    copyBtn.style.marginRight = "6px";
    copyBtn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(tpl.body); copyBtn.textContent = "Copied"; setTimeout(() => { copyBtn.textContent = "Copy"; }, 1200); } catch {}
    });
    const delBtn = el("button", "Remove");
    delBtn.addEventListener("click", async () => {
      const next = savedReplies.filter(x => x.id !== tpl.id);
      const r = await api("/api/saved-replies", "POST", { templates: next });
      if (r.ok) { savedReplies = r.data.templates || []; renderReplies(); }
    });
    btns.appendChild(copyBtn);
    btns.appendChild(delBtn);
    row.appendChild(btns);
    list.appendChild(row);
  }
}

document.getElementById("btn-add-reply").addEventListener("click", async () => {
  const label = document.getElementById("reply-label").value.trim();
  const body = document.getElementById("reply-body").value.trim();
  if (!label || !body) return;
  const next = savedReplies.concat([{ id: "", label, body }]);
  const r = await api("/api/saved-replies", "POST", { templates: next });
  if (r.ok) {
    savedReplies = r.data.templates || [];
    document.getElementById("reply-label").value = "";
    document.getElementById("reply-body").value = "";
    renderReplies();
  }
});

async function loadReplies() {
  const r = await api("/api/saved-replies", "GET", null, true);
  if (r.ok && r.data.templates) {
    savedReplies = r.data.templates;
    renderReplies();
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
    armedNode.appendChild(el("span", "STATUS UNKNOWN", "pill bad"));
    if (stRes.status === 401 || stRes.status === 403) {
      const statusEl = document.getElementById("auth-status");
      statusEl.textContent = "Locked — re-unlock required (HTTP " + stRes.status + ")";
      statusEl.style.color = "var(--red)";
      if (eventSource) {
        try { eventSource.close(); } catch {}
        eventSource = null;
      }
      showError("Control UI session unauthorized — unlock again with token from .magpie-v2-api.token. Daemon state is unknown.");
    } else {
      showError((stRes.data && stRes.data.error) || `Status refresh failed (HTTP ${stRes.status}). Daemon state is unknown.`);
    }
    return;
  }
  const st = stRes.data;
  const lat = (latRes.ok && latRes.data) ? latRes.data : { stages: [] };
  const att = (attRes.ok && attRes.data) ? attRes.data : { attempts: [] };

  document.getElementById("meta").textContent = `v${st.tool_version} · profile ${st.active_profile} (127.0.0.1:${st.debug_port}) · 3DS ${st.three_ds_action} · MCP ${st.mcp_enabled ? "ON" : "OFF"} · markets: ${(st.markets||[]).join(",")}`;

  const unBanner = document.getElementById("unsettled-banner");
  const unPanel = document.getElementById("unsettled-panel");
  unPanel.replaceChildren();
  const unsettledRows = st.unsettled_attempts || [];
  if ((st.unsettled_payments || 0) > 0 || unsettledRows.length > 0) {
    document.getElementById("unsettled-text").textContent = `${st.unsettled_payments || unsettledRows.length} unsettled payment(s) require reconciliation below before buying can arm again.`;
    unBanner.classList.add("show");
    if (unsettledRows.length > 0) {
      const wrap = el("div", null, "card");
      wrap.style.borderColor = "var(--amber)";
      wrap.style.marginBottom = "14px";
      wrap.appendChild(el("div", `Unsettled Payments Requiring Reconciliation (${unsettledRows.length})`, "label"));
      for (const u of unsettledRows) {
        const row = el("div", null, "reply-row");
        const info = document.createElement("div");
        info.appendChild(el("strong", `[${u.market}] ${u.title || u.item_id} (${u.state}) — ${fmtMoney(u.final_total_minor != null ? u.final_total_minor : u.item_price_minor, u.currency)}`));
        const sub = el("div", `Attempt ${u.attempt_id.slice(0, 8)} · Item #${u.item_id} · Reason: ${u.reason || "—"}`);
        sub.style.color = "var(--muted)";
        sub.style.fontSize = "12px";
        info.appendChild(sub);
        row.appendChild(info);
        const acts = document.createElement("div");
        acts.style.display = "flex";
        acts.style.gap = "6px";
        acts.style.alignItems = "center";
        const amtInput = document.createElement("input");
        amtInput.placeholder = "Actual total (minor)";
        amtInput.style.width = "145px";
        if (reconcileDrafts.has(u.attempt_id)) {
          amtInput.value = reconcileDrafts.get(u.attempt_id);
        } else if (u.final_total_minor != null) {
          amtInput.value = String(u.final_total_minor);
        }
        amtInput.addEventListener("input", () => {
          reconcileDrafts.set(u.attempt_id, amtInput.value);
        });
        const bPaid = el("button", "Paid", "primary");
        bPaid.addEventListener("click", async () => {
          const rawAmt = amtInput.value.trim();
          const payload = { confirmed_paid: true };
          if (rawAmt !== "") {
            if (!/^\d+$/.test(rawAmt)) {
              showError("Actual total must be a whole integer in minor units (e.g. 2469)");
              return;
            }
            const parsedAmt = Number(rawAmt);
            if (!Number.isSafeInteger(parsedAmt) || parsedAmt <= 0) {
              showError("Actual total must be a positive integer in minor units");
              return;
            }
            payload.final_total_minor = parsedAmt;
          }
          const r = await api(`/api/reconcile/${encodeURIComponent(u.attempt_id)}`, "POST", payload);
          if (r.ok) reconcileDrafts.delete(u.attempt_id);
          refresh();
        });
        const bNot = el("button", "Not Paid");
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

  // 7-Day Telemetry Summary Bar
  const sd = st.seven_day || {};
  document.getElementById("sd-hold").textContent = `FastHold 7d: ${sd.fast_hold_held || 0}/${sd.fast_hold_attempts || 0} held`;
  document.getElementById("sd-pay").textContent = `Pay 7d: ${sd.pay_succeeded || 0}/${(sd.prompted_pay_attempts || 0) + (sd.turbo_pay_attempts || 0)} paid`;
  const p50Chk = sd.p50_ingest_to_checkout_ms != null ? `${Number(sd.p50_ingest_to_checkout_ms).toFixed(1)}ms chk` : "—";
  const p50Pay = sd.p50_ingest_to_pay_ms != null ? `${Number(sd.p50_ingest_to_pay_ms).toFixed(1)}ms pay` : "—";
  document.getElementById("sd-p50").textContent = `p50: ${p50Chk} / ${p50Pay}`;
  document.getElementById("sd-spend").textContent = `7d Committed: ${fmtMoney(sd.spend_7d_minor || 0, sd.currency)} (today ${fmtMoney(sd.spend_today_committed_minor || 0, sd.currency)} + res ${fmtMoney(sd.spend_today_reserved_minor || 0, sd.currency)} / ${fmtMoney(sd.daily_cap_minor || 0, sd.currency)})`;

  const docNode = document.getElementById("sd-doctor");
  docNode.replaceChildren();
  docNode.appendChild(el("span", "Doctor: "));
  for (const d of (st.doctor_status || [])) {
    const label = `${d.market} H:${d.hold_current ? "OK" : "NO"} P:${d.pay_current ? "OK" : "NO"}`;
    docNode.appendChild(el("span", label, d.pay_current ? "pill ok" : (d.hold_current ? "pill hold" : "pill bad")));
  }

  const armedNode = document.getElementById("st-armed");
  armedNode.replaceChildren();
  if (st.panic_active) armedNode.appendChild(el("span", "PANIC STOP", "pill bad"));
  else if (st.armed) armedNode.appendChild(el("span", `ARMED (${st.mode})`, "pill ok"));
  else armedNode.appendChild(el("span", "DISARMED", "pill hold"));

  document.getElementById("st-transport").textContent = st.feed_blocked
    ? `FEED BLOCKED (${st.auth_error || "401/403"})`
    : `${st.transport || "—"} · ${st.synced_search_count || 0} search(es)`;
  document.getElementById("st-tabs").textContent = `${st.active_profile} · ${st.warm_tab_count} warm`;
  const holds = st.active_holds || [];
  document.getElementById("st-holds").textContent = `${holds.length} / ${st.max_active_holds || 6}`;
  document.getElementById("st-spend").textContent = `${(st.daily_usage.total_spend_minor/100).toFixed(2)} / ${(st.max_daily_spend_minor/100).toFixed(2)} (${st.daily_usage.total_count}/${st.max_daily_count})`;
  document.getElementById("st-hourly").textContent = `${st.hourly_checkouts} / ${st.max_hourly_checkouts}`;
  document.getElementById("st-cool").textContent = st.cooldown.active ? `${st.cooldown.remaining_seconds}s (${st.cooldown.reason||"429"})` : "Clear";

  // Active Held Checkouts (FastHold Auto-Reserve) with Focus / Release buttons
  const holdsDiv = document.getElementById("holds-panel");
  holdsDiv.replaceChildren();
  if (holds.length > 0) {
    const wrap = el("div", null, "card");
    wrap.style.borderColor = "var(--green)";
    wrap.style.marginBottom = "14px";
    wrap.appendChild(el("div", `Active Auto-Reserve Checkouts (${holds.length}/${st.max_active_holds || 6})`, "label"));
    for (const h of holds) {
      const row = el("div", null, "reply-row");
      const info = document.createElement("div");
      const rem = h.expires_at ? Math.max(0, Math.floor((Date.parse(h.expires_at) - Date.now()) / 1000)) : null;
      const ttlTxt = rem != null ? ` · expires ${rem}s` : "";
      info.appendChild(el("strong", `[${h.market}] ${h.title || h.item_id} — ${fmtMoney(h.total_minor, h.currency)}`));
      if (h.highlighted_words && h.highlighted_words.length > 0) {
        const badgeWrap = document.createElement("span");
        badgeWrap.style.marginLeft = "8px";
        for (const w of h.highlighted_words) {
          badgeWrap.appendChild(el("span", w, "pill bad"));
        }
        info.appendChild(badgeWrap);
      }
      const sub = el("div", `Item #${h.item_id} · list ${fmtMoney(h.item_price_minor, h.currency)}${ttlTxt}`);
      sub.style.color = "var(--muted)";
      sub.style.fontSize = "12px";
      info.appendChild(sub);
      row.appendChild(info);
      const btns = document.createElement("div");
      const bFocus = el("button", "Focus Tab", "primary");
      bFocus.style.marginRight = "6px";
      bFocus.addEventListener("click", async () => { await api(`/api/holds/${encodeURIComponent(h.attempt_id)}/focus`, "POST"); refresh(); });
      const bPaid = el("button", "Record Paid");
      bPaid.style.marginRight = "6px";
      bPaid.addEventListener("click", async () => {
        const payload = { confirmed_paid: true };
        if (h.total_minor != null && h.total_minor > 0) payload.final_total_minor = h.total_minor;
        await api(`/api/reconcile/${encodeURIComponent(h.attempt_id)}`, "POST", payload);
        refresh();
      });
      const bRel = el("button", "Release / Close");
      bRel.addEventListener("click", async () => { await api(`/api/holds/${encodeURIComponent(h.attempt_id)}/release`, "POST"); refresh(); });
      btns.appendChild(bFocus);
      btns.appendChild(bPaid);
      btns.appendChild(bRel);
      row.appendChild(btns);
      wrap.appendChild(row);
    }
    holdsDiv.appendChild(wrap);
  }

  // Approvals rendered purely via createElement + textContent + addEventListener
  const appDiv = document.getElementById("approvals");
  appDiv.replaceChildren();
  for (const p of (st.pending_approvals || [])) {
    const card = el("div", null, "card");
    card.style.borderColor = "var(--amber)";
    card.style.marginBottom = "14px";
    card.appendChild(el("div", "PromptedPay Confirmation Required", "label"));
    const line = el("div", `${p.title} (${p.item_id}) — Total: ${fmtMoney(p.total_minor, p.currency)} (Item ${fmtMoney(p.item_price_minor, p.currency)} + Post ${fmtMoney(p.postage_minor, p.currency)} + Fee ${fmtMoney(p.fee_minor, p.currency)}) via ${p.payment_method}`);
    line.style.margin = "8px 0";
    card.appendChild(line);
    const btnOk = el("button", "CONFIRM PAY", "primary");
    btnOk.style.marginRight = "8px";
    btnOk.addEventListener("click", async () => { await api(`/api/approve/${encodeURIComponent(p.attempt_id)}`, "POST", { approved: true }); refresh(); });
    const btnNo = el("button", "REJECT");
    btnNo.addEventListener("click", async () => { await api(`/api/approve/${encodeURIComponent(p.attempt_id)}`, "POST", { approved: false }); refresh(); });
    card.appendChild(btnOk);
    card.appendChild(btnNo);
    appDiv.appendChild(card);
  }

  const latBody = document.getElementById("lat-body");
  latBody.replaceChildren();
  for (const s of (lat.stages || [])) {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", s.stage));
    tr.appendChild(el("td", s.count));
    tr.appendChild(el("td", Number(s.min_ms).toFixed(3)));
    const p50td = document.createElement("td");
    p50td.appendChild(el("strong", Number(s.p50_ms).toFixed(3)));
    tr.appendChild(p50td);
    tr.appendChild(el("td", Number(s.p95_ms).toFixed(3)));
    tr.appendChild(el("td", Number(s.p99_ms).toFixed(3)));
    tr.appendChild(el("td", Number(s.max_ms).toFixed(3)));
    latBody.appendChild(tr);
  }

  const attBody = document.getElementById("att-body");
  attBody.replaceChildren();
  for (const a of (att.attempts || [])) {
    const tr = document.createElement("tr");
    tr.appendChild(el("td", (a.created_at || "").slice(11, 19)));
    tr.appendChild(el("td", a.market));
    tr.appendChild(el("td", a.item_id));
    tr.appendChild(el("td", a.mode));
    tr.appendChild(el("td", a.state));
    tr.appendChild(el("td", `${fmtMoney(a.item_price_minor, a.currency)} / ${fmtMoney(a.final_total_minor, a.currency)}`));
    tr.appendChild(el("td", a.reason || a.reasons_json || "—"));
    const actTd = document.createElement("td");
    if (a.state === "unknown_reconcile" || a.state === "submitted" || a.state === "needs_user_action") {
      const bPaid = el("button", "Paid");
      bPaid.style.marginRight = "6px";
      bPaid.addEventListener("click", async () => { await api(`/api/reconcile/${encodeURIComponent(a.attempt_id)}`, "POST", { confirmed_paid: true }); refresh(); });
      const bNot = el("button", "Not Paid");
      bNot.addEventListener("click", async () => { await api(`/api/reconcile/${encodeURIComponent(a.attempt_id)}`, "POST", { confirmed_paid: false }); refresh(); });
      actTd.appendChild(bPaid);
      actTd.appendChild(bNot);
    } else if (a.mode === "fast_hold" && (a.state === "held" || a.state === "released")) {
      const bPaid = el("button", "Record Paid");
      bPaid.addEventListener("click", async () => {
        const payload = { confirmed_paid: true };
        if (a.final_total_minor != null && a.final_total_minor > 0) payload.final_total_minor = a.final_total_minor;
        await api(`/api/reconcile/${encodeURIComponent(a.attempt_id)}`, "POST", payload);
        refresh();
      });
      actTd.appendChild(bPaid);
    }
    tr.appendChild(actTd);
    attBody.appendChild(tr);
  }
}

(async () => {
  await initTokenFromSessionOrFragment();
  if (UI_TOKEN) {
    connectEventStream();
    loadReplies();
    refresh();
  }
})();
setInterval(() => { if (UI_TOKEN) refresh(); }, 2000);
</script>
</body>
</html>
"#;
