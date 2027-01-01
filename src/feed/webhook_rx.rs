//! Optional local HTTP Direct-to-Webhook receiver (`POST /webhook`).
//!
//! Loopback-only listener with constant-time shared secret authentication so power
//! users pushing Vinotify Direct-to-Webhook (e.g. via Tailscale/tunnel) can feed
//! Magpie v2 directly with sub-millisecond local ingestion.

use crate::feed::{normalize_feed_event, now_us, FeedMessage, FeedTransport};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{json, Value};
use std::sync::Arc;
use subtle::ConstantTimeEq;

const MAX_WEBHOOK_ITEMS: usize = 200;

#[derive(Clone)]
pub struct WebhookRxState {
    shared_secret: Arc<Vec<u8>>,
    tx: tokio::sync::mpsc::Sender<FeedMessage>,
}

fn is_loopback_webhook_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    ["127.0.0.1", "localhost", "[::1]"].iter().any(|name| {
        h == *name
            || h.strip_prefix(&format!("{name}:"))
                .map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                .unwrap_or(false)
    })
}

impl WebhookRxState {
    pub fn new(shared_secret: String, tx: tokio::sync::mpsc::Sender<FeedMessage>) -> Self {
        Self {
            shared_secret: Arc::new(shared_secret.into_bytes()),
            tx,
        }
    }

    fn verify_secret(&self, headers: &HeaderMap) -> bool {
        let candidate = headers
            .get("x-magpie-secret")
            .and_then(|v| v.to_str().ok())
            .or_else(|| {
                headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.strip_prefix("Bearer "))
            });
        let Some(provided) = candidate else {
            return false;
        };
        let p_bytes = provided.as_bytes();
        if p_bytes.len() != self.shared_secret.len() || self.shared_secret.is_empty() {
            return false;
        }
        p_bytes.ct_eq(self.shared_secret.as_slice()).into()
    }
}

async fn webhook_security_middleware(
    State(state): State<WebhookRxState>,
    req: Request,
    next: Next,
) -> Response {
    if req.headers().contains_key("origin") {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "origin_forbidden" })),
        )
            .into_response();
    }
    if let Some(host_hdr) = req.headers().get("host") {
        let ok = host_hdr
            .to_str()
            .ok()
            .map(is_loopback_webhook_host)
            .unwrap_or(false);
        if !ok {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "host_not_loopback" })),
            )
                .into_response();
        }
    }
    if !state.verify_secret(req.headers()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_secret" })),
        )
            .into_response();
    }
    next.run(req).await
}

pub fn webhook_router(state: WebhookRxState) -> Router {
    Router::new()
        .route("/webhook", post(handle_webhook))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            webhook_security_middleware,
        ))
        .with_state(state)
}

async fn handle_webhook(
    State(state): State<WebhookRxState>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.verify_secret(&headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "invalid_secret" })),
        );
    }

    let received_at_us = now_us();
    let received_at = Utc::now();

    match normalize_feed_event(&payload, FeedTransport::Webhook, received_at, received_at_us) {
        Ok(event) => {
            let event_id = event.event_id.clone();
            let item_count = event.items.len();
            if item_count > MAX_WEBHOOK_ITEMS {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "too_many_webhook_items" })),
                );
            }
            match state.tx.try_send(FeedMessage::Event(event)) {
                Ok(()) => (
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "ok": true,
                        "event_id": event_id,
                        "items": item_count
                    })),
                ),
                Err(_) => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "ok": false, "error": "engine_unavailable" })),
                ),
            }
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[tokio::test]
    async fn webhook_verifies_secret_and_ingests_legacy_new_items_payload() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let state = WebhookRxState::new("super_secret_key_12345".to_string(), tx);

        let payload = json!({
            "event": "new_items",
            "search_id": 42,
            "search_name": "Vintage",
            "items": [{
                "id": 555111,
                "title": "Jacket",
                "price": "19.50",
                "currency": "GBP",
                "url": "https://www.vinted.co.uk/items/555111-jacket"
            }]
        });

        // Missing secret -> 401
        let (status, _) =
            handle_webhook(State(state.clone()), HeaderMap::new(), Json(payload.clone())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Wrong secret -> 401
        let mut wrong_hdrs = HeaderMap::new();
        wrong_hdrs.insert("x-magpie-secret", HeaderValue::from_static("wrong_secret"));
        let (status, _) =
            handle_webhook(State(state.clone()), wrong_hdrs, Json(payload.clone())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Valid x-magpie-secret -> 202 and FeedTransport::Webhook event with synthesized ID
        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(
            "x-magpie-secret",
            HeaderValue::from_static("super_secret_key_12345"),
        );
        let (status, Json(body)) =
            handle_webhook(State(state.clone()), ok_hdrs, Json(payload.clone())).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body["ok"], true);
        assert_eq!(body["event_id"], "wh_42_555111");
        match rx.try_recv().unwrap() {
            FeedMessage::Event(ev) => {
                assert_eq!(ev.transport, FeedTransport::Webhook);
                assert_eq!(ev.event_id, "wh_42_555111");
            }
            other => panic!("expected FeedMessage::Event, got {other:?}"),
        }

        // Valid Authorization: Bearer -> 202
        let mut bearer_hdrs = HeaderMap::new();
        bearer_hdrs.insert(
            "authorization",
            HeaderValue::from_static("Bearer super_secret_key_12345"),
        );
        let (status, _) = handle_webhook(State(state), bearer_hdrs, Json(payload)).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(matches!(rx.try_recv(), Ok(FeedMessage::Event(_))));
    }
}
