//! Feed ingestion subsystem:
//! - Primary: HFT SSE push stream (`GET /api/v1/integrations/events/stream`)
//! - Fallback: Multi-search batch long-poll (`POST /api/v1/integrations/events/batch`)
//! - Discovery: Account-scoped search discovery (`GET /api/v1/integrations/discovery/v2`)
//! - Local push: Optional loopback Direct-to-Webhook receiver (`POST /webhook`)

pub mod batch;
pub mod sse;
pub mod webhook_rx;

use crate::markets::{decimal_to_minor, get_market, market_from_url, normalize_currency};
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use thiserror::Error;
use url::{Host, Url};

pub const USER_AGENT: &str = concat!("magpie-v2/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedTransport {
    Sse,
    BatchLongPoll,
    Webhook,
}

impl FeedTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sse => "sse",
            Self::BatchLongPoll => "batch_long_poll",
            Self::Webhook => "webhook",
        }
    }
}

#[derive(Debug, Error)]
pub enum FeedError {
    #[error("SSE stream endpoint unsupported (HTTP {status})")]
    SseUnsupported { status: u16 },
    #[error("unauthorized feed token (HTTP {status})")]
    Unauthorized { status: u16 },
    #[error("discovery account_fingerprint mismatch (expected {expected}, got {observed})")]
    AccountFingerprintMismatch { expected: String, observed: String },
    #[error("rate limited by feed (retry after {retry_after_secs}s)")]
    RateLimited { retry_after_secs: u64 },
    #[error("feed cursor expired (reset_cursor={reset_cursor})")]
    CursorExpired {
        search_id: Option<String>,
        requested_cursor: Option<String>,
        oldest_cursor: Option<String>,
        reset_cursor: String,
    },
    #[error("http error {status}: {message}")]
    Http { status: u16, message: String },
    #[error("schema invalid: {0}")]
    SchemaInvalid(String),
    #[error("network/transport error: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoverySearch {
    pub id: u64,
    pub name: Option<String>,
    #[serde(default)]
    pub markets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub account_fingerprint: String,
    pub searches: Vec<DiscoverySearch>,
}

impl DiscoveryResult {
    pub fn search_ids(&self) -> Vec<u64> {
        self.searches.iter().map(|s| s.id).collect()
    }

    /// Returns distinct valid Vinted market codes referenced by discovered searches.
    pub fn active_markets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in &self.searches {
            for m in &s.markets {
                let code = crate::markets::normalize_market_code(m);
                if crate::markets::get_market(&code).is_some() && !out.contains(&code) {
                    out.push(code);
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedItem {
    pub item_id: String,
    pub search_id: String,
    pub market: String,
    pub currency: String,
    pub url: String,
    pub title: String,
    pub price_minor: i64,
    pub brand: Option<String>,
    pub size: Option<String>,
    pub condition: Option<String>,
    pub condition_code: Option<String>,
    pub is_pre_alert: bool,
    pub listed_at_us: Option<i64>,
    pub fetched_at_us: Option<i64>,
    #[serde(default)]
    pub seller_id: Option<String>,
    #[serde(default)]
    pub seller_login: Option<String>,
    #[serde(default)]
    pub seller_feedback_count: Option<u32>,
    #[serde(default)]
    pub seller_rating: Option<f64>,
    #[serde(default)]
    pub estimated_total_minor: Option<i64>,
    #[serde(default)]
    pub photo_key: Option<String>,
    pub raw_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedEvent {
    pub event_id: String,
    pub schema_version: u32,
    pub search_id: String,
    pub search_name: Option<String>,
    pub market: String,
    pub currency: String,
    pub detected_at: DateTime<Utc>,
    pub received_at: DateTime<Utc>,
    pub received_at_us: i64,
    pub cursor: Option<String>,
    pub transport: FeedTransport,
    pub items: Vec<FeedItem>,
    pub raw_json: String,
}

/// Messages pushed from feed transports into the HFT engine.
#[derive(Debug, Clone)]
pub enum FeedMessage {
    TransportActive(FeedTransport),
    Event(FeedEvent),
    CursorAdvance {
        search_id: String,
        cursor: String,
    },
    Heartbeat {
        transport: FeedTransport,
        at: DateTime<Utc>,
    },
    SearchesSynced {
        search_ids: Vec<u64>,
        searches: Option<Vec<DiscoverySearch>>,
        at: DateTime<Utc>,
    },
    AuthFailed(String),
    AccountFingerprintMismatch(String),
}

pub fn now_us() -> i64 {
    Utc::now().timestamp_micros()
}

pub fn parse_retry_after_header(val: Option<&str>, body: Option<&Value>) -> u64 {
    if let Some(raw) = val {
        let trimmed = raw.trim();
        if let Ok(secs) = trimmed.parse::<f64>() {
            if secs.is_finite() && secs > 0.0 {
                return (secs.ceil() as u64).clamp(1, 300);
            }
        }
        if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
            let delta = (dt.with_timezone(&Utc) - Utc::now()).num_seconds();
            if delta > 0 {
                return (delta as u64).clamp(1, 300);
            }
        }
    }
    if let Some(b) = body {
        for candidate in [
            b.pointer("/detail/retry_after"),
            b.get("retry_after"),
            b.get("retryAfter"),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(n) = candidate.as_f64() {
                if n.is_finite() && n > 0.0 {
                    return (n.ceil() as u64).clamp(1, 300);
                }
            }
            if let Some(s) = candidate.as_str() {
                if let Ok(n) = s.trim().parse::<f64>() {
                    if n.is_finite() && n > 0.0 {
                        return (n.ceil() as u64).clamp(1, 300);
                    }
                }
            }
        }
    }
    5
}

fn value_as_id(v: Option<&Value>) -> Option<String> {
    let v = v?;
    match v {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn value_as_str<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

fn parse_timestamp_us(v: Option<&Value>) -> Option<i64> {
    let v = v?;
    match v {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                // Distinguish epoch seconds vs ms vs us
                if i > 1_000_000_000_000_000 {
                    Some(i)
                } else if i > 1_000_000_000_000 {
                    Some(i * 1_000)
                } else if i > 1_000_000_000 {
                    Some(i * 1_000_000)
                } else {
                    None
                }
            } else if let Some(f) = n.as_f64() {
                if f > 1e9 {
                    Some((f * 1_000_000.0) as i64)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::String(s) => DateTime::parse_from_rfc3339(s.trim())
            .ok()
            .map(|dt| dt.with_timezone(&Utc).timestamp_micros()),
        _ => None,
    }
}

fn value_as_nonempty_str(v: Option<&Value>) -> Option<String> {
    v?.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn parse_u32_count(v: Option<&Value>) -> Option<u32> {
    match v? {
        Value::Number(n) => n.as_u64().and_then(|u| u32::try_from(u).ok()),
        Value::String(s) => s
            .trim()
            .parse::<u64>()
            .ok()
            .and_then(|u| u32::try_from(u).ok()),
        _ => None,
    }
}

fn parse_seller_rating(v: Option<&Value>) -> Option<f64> {
    let raw = match v? {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !raw.is_finite() || !(0.0..=5.0).contains(&raw) {
        return None;
    }
    if raw <= 1.0 {
        Some(raw * 5.0)
    } else {
        Some(raw)
    }
}

fn normalize_photo_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let segment = if let Ok(url) = Url::parse(trimmed) {
        url.path_segments()
            .and_then(|mut segs| segs.rfind(|s| !s.is_empty()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    } else {
        let no_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed).trim();
        no_query
            .rsplit('/')
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(String::from)
    }?;
    let key: String = segment.chars().take(128).collect();
    (!key.is_empty()).then_some(key)
}

fn parse_price_value_minor(price: &Value) -> Option<i64> {
    match price {
        Value::Object(map) => {
            if let Some(am) = map
                .get("amount_minor")
                .or_else(|| map.get("amountMinor"))
                .and_then(|v| v.as_i64())
            {
                return (am >= 0).then_some(am);
            }
            if let Some(amt) = map.get("amount") {
                return match amt {
                    Value::String(s) => decimal_to_minor(s),
                    Value::Number(n) => decimal_to_minor(&n.to_string()),
                    _ => None,
                };
            }
            None
        }
        Value::String(s) => decimal_to_minor(s),
        Value::Number(n) => decimal_to_minor(&n.to_string()),
        _ => None,
    }
}

fn parse_price_minor(raw: &Value) -> Option<i64> {
    for key in ["price_minor", "priceMinor"] {
        if let Some(v) = raw.get(key) {
            if let Some(n) = v.as_i64() {
                return (n >= 0).then_some(n);
            }
            if let Some(s) = v.as_str() {
                return s.trim().parse::<i64>().ok().filter(|&n| n >= 0);
            }
        }
    }
    parse_price_value_minor(raw.get("price")?)
}

fn parse_estimated_total_minor(raw: &Value) -> Option<i64> {
    for key in ["estimated_total_minor", "estimatedTotalMinor"] {
        if let Some(v) = raw.get(key) {
            if let Some(n) = v.as_i64().filter(|&n| n >= 0) {
                return Some(n);
            }
            if let Some(n) = v
                .as_str()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|&n| n >= 0)
            {
                return Some(n);
            }
        }
    }
    for key in ["estimated_total_price", "total_item_price"] {
        if let Some(minor) = raw.get(key).and_then(parse_price_value_minor) {
            return Some(minor);
        }
    }
    None
}

/// Normalizes a raw Vinotify event JSON object (from SSE, Batch, or Webhook).
pub fn normalize_feed_event(
    raw: &Value,
    transport: FeedTransport,
    received_at: DateTime<Utc>,
    received_at_us: i64,
) -> Result<FeedEvent, FeedError> {
    if !raw.is_object() {
        return Err(FeedError::SchemaInvalid(
            "feed event must be a JSON object".to_string(),
        ));
    }
    let schema_version = raw
        .get("schema_version")
        .or_else(|| raw.get("schemaVersion"))
        .and_then(|v| v.as_u64())
        .unwrap_or(2) as u32;
    if schema_version != 2 {
        return Err(FeedError::SchemaInvalid(format!(
            "unsupported schema_version: {schema_version}"
        )));
    }
    let is_legacy_webhook = transport == FeedTransport::Webhook
        && raw.get("event").and_then(|v| v.as_str()) == Some("new_items");

    let raw_items: Vec<&Value> = if let Some(arr) = raw.get("items").and_then(|v| v.as_array()) {
        arr.iter().collect()
    } else if let Some(single) = raw.get("item").filter(|v| v.is_object()) {
        // SSE single-item shorthand support
        vec![single]
    } else {
        Vec::new()
    };

    let explicit_event_id = value_as_id(
        raw.get("event_id")
            .or_else(|| raw.get("eventId"))
            .or_else(|| raw.get("id")),
    );
    if !is_legacy_webhook && explicit_event_id.is_none() {
        return Err(FeedError::SchemaInvalid("missing event_id".to_string()));
    }

    let search_id = value_as_id(raw.get("search_id").or_else(|| raw.get("searchId")))
        .ok_or_else(|| FeedError::SchemaInvalid("missing search_id".to_string()))?;

    let event_id = match explicit_event_id {
        Some(id) => id,
        None => {
            let suffix = raw_items
                .first()
                .and_then(|item| {
                    value_as_id(
                        item.get("item_id")
                            .or_else(|| item.get("itemId"))
                            .or_else(|| item.get("id")),
                    )
                })
                .unwrap_or_else(|| received_at_us.to_string());
            format!("wh_{search_id}_{suffix}")
        }
    };

    let search_name = value_as_str(raw, &["search_name", "searchName"]).map(String::from);

    let detected_at = match value_as_str(
        raw,
        &["detected_at", "detectedAt", "created_at", "createdAt"],
    ) {
        Some(detected_str) => DateTime::parse_from_rfc3339(detected_str)
            .map_err(|_| FeedError::SchemaInvalid(format!("invalid detected_at: {detected_str}")))?
            .with_timezone(&Utc),
        None if is_legacy_webhook => raw_items
            .first()
            .and_then(|item| value_as_str(item, &["fetched_at", "fetchedAt"]))
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(received_at),
        None => {
            return Err(FeedError::SchemaInvalid("missing detected_at".to_string()));
        }
    };

    let mut market = value_as_str(raw, &["market", "country"])
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    if market.is_empty() {
        for item in &raw_items {
            if let Some(m) = value_as_str(item, &["market", "market_code"]) {
                market = m.to_ascii_uppercase();
                break;
            }
            if let Some(u) = value_as_str(item, &["url", "item_url", "itemUrl"]) {
                if let Some(prof) = market_from_url(u) {
                    market = prof.code.clone();
                    break;
                }
            }
        }
    }

    let mut currency = value_as_str(raw, &["currency"])
        .and_then(normalize_currency)
        .map(String::from)
        .unwrap_or_default();
    if currency.is_empty() && !market.is_empty() {
        if let Some(prof) = get_market(&market) {
            currency = prof.currency.clone();
        }
    }
    if market.is_empty() || currency.is_empty() {
        return Err(FeedError::SchemaInvalid(format!(
            "event {event_id} missing market or currency"
        )));
    }

    let mut items = Vec::with_capacity(raw_items.len());
    for raw_item in raw_items {
        let item_id = value_as_id(
            raw_item
                .get("item_id")
                .or_else(|| raw_item.get("itemId"))
                .or_else(|| raw_item.get("id")),
        )
        .ok_or_else(|| FeedError::SchemaInvalid("feed item missing item_id".to_string()))?;

        let url = value_as_str(raw_item, &["url", "item_url", "itemUrl"])
            .ok_or_else(|| FeedError::SchemaInvalid(format!("item {item_id} missing url")))?
            .to_string();
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err(FeedError::SchemaInvalid(format!(
                "item {item_id} invalid url"
            )));
        }

        let item_market = value_as_str(raw_item, &["market", "market_code"])
            .map(|s| s.to_ascii_uppercase())
            .or_else(|| market_from_url(&url).map(|p| p.code.clone()))
            .unwrap_or_else(|| market.clone());

        let item_currency = value_as_str(raw_item, &["currency"])
            .or_else(|| raw_item.pointer("/price/currency_code").and_then(|v| v.as_str()))
            .or_else(|| raw_item.pointer("/price/currency").and_then(|v| v.as_str()))
            .and_then(normalize_currency)
            .map(String::from)
            .unwrap_or_else(|| currency.clone());

        let price_minor = parse_price_minor(raw_item).ok_or_else(|| {
            FeedError::SchemaInvalid(format!("item {item_id} missing/invalid price"))
        })?;

        let title = value_as_str(raw_item, &["title"]).unwrap_or("").to_string();
        let brand = value_as_str(raw_item, &["brand", "brand_title"]).map(String::from);
        let size = value_as_str(raw_item, &["size", "size_title"]).map(String::from);
        let condition = value_as_str(raw_item, &["condition", "status"]).map(String::from);
        let condition_code = value_as_str(raw_item, &["condition_code"]).map(String::from);

        let is_pre_alert = raw_item
            .get("pre_alert")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || raw_item
                .get("is_pre")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || raw_item.get("_source").and_then(|v| v.as_str()) == Some("pre")
            || raw.get("pre_alert").and_then(|v| v.as_bool()).unwrap_or(false);

        let listed_at_us = parse_timestamp_us(
            raw_item
                .get("listed_at")
                .or_else(|| raw_item.get("listedAt"))
                .or_else(|| raw_item.get("created_at_ts"))
                .or_else(|| raw.get("listed_at")),
        );
        let fetched_at_us = parse_timestamp_us(
            raw_item
                .get("fetched_at")
                .or_else(|| raw_item.get("fetchedAt"))
                .or_else(|| raw.get("fetched_at")),
        );

        let seller_id = value_as_id(raw_item.get("seller_id"))
            .or_else(|| value_as_id(raw_item.get("user_id")))
            .or_else(|| value_as_id(raw_item.pointer("/seller/id")))
            .or_else(|| value_as_id(raw_item.pointer("/user/id")));

        let seller_login = value_as_nonempty_str(raw_item.get("seller_login"))
            .or_else(|| value_as_nonempty_str(raw_item.get("seller_username")))
            .or_else(|| value_as_nonempty_str(raw_item.pointer("/seller/login")))
            .or_else(|| value_as_nonempty_str(raw_item.pointer("/user/login")))
            .or_else(|| value_as_nonempty_str(raw_item.pointer("/seller/username")));

        let seller_feedback_count = parse_u32_count(raw_item.get("seller_feedback_count"))
            .or_else(|| parse_u32_count(raw_item.get("feedback_count")))
            .or_else(|| parse_u32_count(raw_item.get("seller_reviews")))
            .or_else(|| parse_u32_count(raw_item.pointer("/seller/feedback_count")))
            .or_else(|| parse_u32_count(raw_item.pointer("/user/feedback_count")));

        let seller_rating = parse_seller_rating(raw_item.get("seller_rating"))
            .or_else(|| parse_seller_rating(raw_item.get("feedback_reputation")))
            .or_else(|| parse_seller_rating(raw_item.pointer("/seller/feedback_reputation")))
            .or_else(|| parse_seller_rating(raw_item.pointer("/user/feedback_reputation")))
            .or_else(|| parse_seller_rating(raw_item.pointer("/seller/rating")));

        let estimated_total_minor = parse_estimated_total_minor(raw_item);

        let photo_key = raw_item
            .get("photo")
            .and_then(|v| v.as_str())
            .and_then(normalize_photo_key)
            .or_else(|| {
                raw_item
                    .pointer("/photo/url")
                    .and_then(|v| v.as_str())
                    .and_then(normalize_photo_key)
            })
            .or_else(|| {
                raw_item
                    .get("photo_url")
                    .and_then(|v| v.as_str())
                    .and_then(normalize_photo_key)
            });

        items.push(FeedItem {
            item_id,
            search_id: search_id.clone(),
            market: item_market,
            currency: item_currency,
            url,
            title,
            price_minor,
            brand,
            size,
            condition,
            condition_code,
            is_pre_alert,
            listed_at_us,
            fetched_at_us,
            seller_id,
            seller_login,
            seller_feedback_count,
            seller_rating,
            estimated_total_minor,
            photo_key,
            raw_json: raw_item.to_string(),
        });
    }

    let cursor = value_as_str(raw, &["cursor"]).map(String::from);

    Ok(FeedEvent {
        event_id,
        schema_version,
        search_id,
        search_name,
        market,
        currency,
        detected_at,
        received_at,
        received_at_us,
        cursor,
        transport,
        items,
        raw_json: raw.to_string(),
    })
}

/// Payload posted to Vinotify's optional Reselling V3 order import endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResellingOrderExportPayload {
    pub source: String,
    pub tool_version: String,
    pub orders: Vec<Value>,
}

fn is_allowed_feed_url(url: &Url) -> bool {
    match url.scheme() {
        "https" => url.host().is_some(),
        "http" => match url.host() {
            Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

/// Validates that `base_url` is HTTPS (or loopback HTTP) and that `path` is a same-origin
/// relative path starting with `/` (never `//` or an absolute URL overriding scheme/host).
pub fn resolve_same_origin_feed_url(base_url: &str, path: &str) -> Result<Url, FeedError> {
    let parsed_base = Url::parse(base_url.trim())
        .map_err(|e| FeedError::SchemaInvalid(format!("base_url: {e}")))?;
    if !is_allowed_feed_url(&parsed_base) {
        return Err(FeedError::SchemaInvalid(
            "base_url must use https (http is allowed only for loopback)".to_string(),
        ));
    }
    let trimmed_path = path.trim();
    if trimmed_path.is_empty()
        || !trimmed_path.starts_with('/')
        || trimmed_path.starts_with("//")
        || trimmed_path
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(FeedError::SchemaInvalid(
            "feed path must be a clean same-origin path starting with '/'".to_string(),
        ));
    }
    let url = parsed_base
        .join(trimmed_path)
        .map_err(|e| FeedError::SchemaInvalid(format!("feed path: {e}")))?;
    if url.origin() != parsed_base.origin() || !is_allowed_feed_url(&url) {
        return Err(FeedError::SchemaInvalid(
            "feed path must stay on the same origin as base_url".to_string(),
        ));
    }
    Ok(url)
}

/// Reads at most `max_bytes` from an HTTP response body (preventing unbounded OOM on hostile error bodies).
pub(crate) async fn read_bounded_response_text(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> String {
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = max_bytes - buf.len();
                let take = chunk.len().min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// POSTs purchased orders to an optional Vinotify Reselling V3 import endpoint.
///
/// Validates `base_url` as HTTPS or loopback HTTP, prevents cross-origin path overrides
/// and HTTP redirects, and maps `401/403` -> `FeedError::Unauthorized` and `404/405` ->
/// `FeedError::Http { status, message: "reselling_import_endpoint_not_enabled" }`.
pub async fn push_orders_to_reselling_v3(
    base_url: &str,
    bearer_token: &str,
    import_path: &str,
    orders: &[serde_json::Value],
) -> Result<serde_json::Value, FeedError> {
    let url = resolve_same_origin_feed_url(base_url, import_path)?;

    let http = build_http_client(Some(15))?;
    let payload = ResellingOrderExportPayload {
        source: "magpie-v2".to_string(),
        tool_version: crate::markets::TOOL_VERSION.to_string(),
        orders: orders.to_vec(),
    };

    let resp = http
        .post(url)
        .header("Accept", "application/json")
        .bearer_auth(bearer_token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| FeedError::Transport(e.to_string()))?;

    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err(FeedError::Unauthorized {
            status: status.as_u16(),
        });
    }
    if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
        return Err(FeedError::Http {
            status: status.as_u16(),
            message: "reselling_import_endpoint_not_enabled".to_string(),
        });
    }
    if status == StatusCode::TOO_MANY_REQUESTS {
        let hdr = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let raw = read_bounded_response_text(resp, 64 * 1024).await;
        let body: Option<Value> = serde_json::from_str(&raw).ok();
        return Err(FeedError::RateLimited {
            retry_after_secs: parse_retry_after_header(hdr.as_deref(), body.as_ref()),
        });
    }
    if !status.is_success() {
        let text = read_bounded_response_text(resp, 64 * 1024).await;
        return Err(FeedError::Http {
            status: status.as_u16(),
            message: text,
        });
    }

    if status == StatusCode::NO_CONTENT {
        return Ok(serde_json::json!({ "ok": true }));
    }

    let raw = read_bounded_response_text(resp, 512 * 1024).await;
    serde_json::from_str::<Value>(&raw)
        .map_err(|e| FeedError::SchemaInvalid(format!("reselling export invalid JSON: {e}")))
}

/// Builds an HFT-tuned `reqwest::Client` (`rustls-tls`, `TCP_NODELAY`, 10s connect timeout, HTTP/2 keepalive).
pub fn build_http_client(timeout_secs: Option<u64>) -> Result<reqwest::Client, FeedError> {
    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .tcp_nodelay(true)
        .connect_timeout(std::time::Duration::from_secs(10))
        .pool_idle_timeout(std::time::Duration::from_secs(90))
        .http2_keep_alive_interval(Some(std::time::Duration::from_secs(15)))
        .http2_keep_alive_timeout(std::time::Duration::from_secs(10))
        .http2_keep_alive_while_idle(true)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(secs) = timeout_secs {
        builder = builder.timeout(std::time::Duration::from_secs(secs));
    }
    builder
        .build()
        .map_err(|e| FeedError::Transport(e.to_string()))
}

/// Runs the adaptive feed loop: attempts primary HFT SSE push first; if `/events/stream`
/// returns `404` or `405`, seamlessly falls back to `POST /api/v1/integrations/events/batch`.
#[allow(clippy::too_many_arguments)]
pub async fn run_feed_with_fallback(
    base_url: String,
    bearer_token: String,
    sse_path: String,
    batch_path: String,
    search_ids: Vec<u64>,
    mut cursors: HashMap<String, String>,
    long_poll_seconds: u64,
    tx: tokio::sync::mpsc::Sender<FeedMessage>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let sse_client = match sse::SseFeedClient::new(&base_url, &bearer_token, &sse_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("failed to construct SSE client: {e}");
            return;
        }
    };
    let batch_client =
        match batch::BatchFeedClient::new(&base_url, &bearer_token, &batch_path, long_poll_seconds) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("failed to construct Batch client: {e}");
                return;
            }
        };

    let mut use_batch_fallback = false;
    let mut backoff_ms = 250u64;
    let mut last_event_id: Option<String> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }

        if !use_batch_fallback {
            let _ = tx.send(FeedMessage::TransportActive(FeedTransport::Sse)).await;
            let started = std::time::Instant::now();
            match sse_client
                .stream_once(
                    &search_ids,
                    &mut cursors,
                    &mut last_event_id,
                    &tx,
                    &mut shutdown,
                )
                .await
            {
                Ok(()) => {
                    if started.elapsed() >= std::time::Duration::from_secs(5) {
                        backoff_ms = 250;
                    } else {
                        // Quick/clean EOF backoff prevents tight reconnect spin
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                            _ = shutdown.changed() => break,
                        }
                        backoff_ms = (backoff_ms * 2).min(10_000);
                    }
                    continue;
                }
                Err(FeedError::SseUnsupported { status }) => {
                    tracing::warn!(
                        status,
                        "SSE endpoint unsupported; falling back to POST /events/batch long-poll"
                    );
                    use_batch_fallback = true;
                    backoff_ms = 250;
                    continue;
                }
                Err(FeedError::Unauthorized { status }) => {
                    let msg = format!("Feed bearer token rejected (HTTP {status})");
                    tracing::error!("{msg}");
                    let _ = tx.send(FeedMessage::AuthFailed(msg)).await;
                    break;
                }
                Err(FeedError::CursorExpired {
                    search_id,
                    reset_cursor,
                    ..
                }) => {
                    last_event_id = None;
                    tracing::warn!(
                        search_id = ?search_id,
                        reset_cursor,
                        "SSE cursor expired; resetting affected cursor(s)"
                    );
                    if let Some(sid) = search_id {
                        cursors.insert(sid.clone(), reset_cursor.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid,
                                cursor: reset_cursor,
                            })
                            .await;
                    } else {
                        for id in &search_ids {
                            let sid = id.to_string();
                            cursors.insert(sid.clone(), reset_cursor.clone());
                            let _ = tx
                                .send(FeedMessage::CursorAdvance {
                                    search_id: sid,
                                    cursor: reset_cursor.clone(),
                                })
                                .await;
                        }
                    }
                    if started.elapsed() >= std::time::Duration::from_secs(5) {
                        backoff_ms = 250;
                    } else {
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                            _ = shutdown.changed() => break,
                        }
                        backoff_ms = (backoff_ms * 2).min(10_000);
                    }
                    continue;
                }
                Err(FeedError::RateLimited { retry_after_secs }) => {
                    tracing::warn!(retry_after_secs, "SSE rate limited; sleeping");
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                        _ = shutdown.changed() => break,
                    }
                    continue;
                }
                Err(err) => {
                    tracing::warn!(error = %err, backoff_ms, "SSE stream error; reconnecting");
                    if started.elapsed() >= std::time::Duration::from_secs(5) {
                        backoff_ms = 250;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                        _ = shutdown.changed() => break,
                    }
                    backoff_ms = (backoff_ms * 2).min(10_000);
                    continue;
                }
            }
        } else {
            let _ = tx
                .send(FeedMessage::TransportActive(FeedTransport::BatchLongPoll))
                .await;
            match batch_client.poll(&search_ids, &cursors, "$").await {
                Ok(page) => {
                    backoff_ms = 250;
                    // Send events BEFORE advancing cursors in durable storage
                    for ev in page.events {
                        if tx.send(FeedMessage::Event(ev)).await.is_err() {
                            return;
                        }
                    }
                    for (sid, next_cur) in &page.next_cursors {
                        cursors.insert(sid.clone(), next_cur.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid.clone(),
                                cursor: next_cur.clone(),
                            })
                            .await;
                    }
                    for (sid, exp) in &page.cursor_expired {
                        cursors.insert(sid.clone(), exp.reset_cursor.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid.clone(),
                                cursor: exp.reset_cursor.clone(),
                            })
                            .await;
                    }
                    let _ = tx
                        .send(FeedMessage::Heartbeat {
                            transport: FeedTransport::BatchLongPoll,
                            at: Utc::now(),
                        })
                        .await;
                }
                Err(FeedError::Unauthorized { status }) => {
                    let msg = format!("Batch feed bearer token rejected (HTTP {status})");
                    tracing::error!("{msg}");
                    let _ = tx.send(FeedMessage::AuthFailed(msg)).await;
                    break;
                }
                Err(FeedError::CursorExpired {
                    search_id,
                    reset_cursor,
                    ..
                }) => {
                    if let Some(sid) = search_id {
                        cursors.insert(sid.clone(), reset_cursor.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid,
                                cursor: reset_cursor,
                            })
                            .await;
                    } else {
                        for id in &search_ids {
                            let sid = id.to_string();
                            cursors.insert(sid.clone(), reset_cursor.clone());
                            let _ = tx
                                .send(FeedMessage::CursorAdvance {
                                    search_id: sid,
                                    cursor: reset_cursor.clone(),
                                })
                                .await;
                        }
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                        _ = shutdown.changed() => break,
                    }
                    backoff_ms = (backoff_ms * 2).min(10_000);
                }
                Err(FeedError::RateLimited { retry_after_secs }) => {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                        _ = shutdown.changed() => break,
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, backoff_ms, "Batch poll error; retrying");
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                        _ = shutdown.changed() => break,
                    }
                    backoff_ms = (backoff_ms * 2).min(10_000);
                }
            }
        }
    }
}

enum DiscoverySyncOutcome {
    Synced { changed: bool },
    RateLimited(u64),
    TransientError,
    FatalStop,
    Shutdown,
}

async fn wait_for_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn prune_cursors_to_search_ids(cursors: &mut HashMap<String, String>, search_ids: &[u64]) {
    let active: HashSet<String> = search_ids.iter().map(|id| id.to_string()).collect();
    cursors.retain(|k, _| active.contains(k));
}

async fn emit_fatal_feed_error(
    tx: &tokio::sync::mpsc::Sender<FeedMessage>,
    on_fatal: Option<&std::sync::Arc<dyn Fn(String) + Send + Sync>>,
    msg: FeedMessage,
) {
    if let Some(cb) = on_fatal {
        let err_text = match &msg {
            FeedMessage::AuthFailed(s) | FeedMessage::AccountFingerprintMismatch(s) => s.clone(),
            _ => String::new(),
        };
        if !err_text.is_empty() {
            cb(err_text);
        }
        // Non-blocking: never stall behind a full event queue when disarming fail-closed (R2-P1-02)
        let _ = tx.try_send(msg);
    } else {
        let _ = tx.send(msg).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn sync_discovery(
    discovery_client: &batch::DiscoveryClient,
    search_allowlist: &[String],
    expected_account_fingerprint: &str,
    search_ids: &mut Vec<u64>,
    cursors: &mut HashMap<String, String>,
    last_discovery: &mut std::time::Instant,
    tx: &tokio::sync::mpsc::Sender<FeedMessage>,
    on_fatal: Option<&std::sync::Arc<dyn Fn(String) + Send + Sync>>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> DiscoverySyncOutcome {
    let discover_res = tokio::select! {
        _ = wait_for_shutdown(shutdown) => {
            return DiscoverySyncOutcome::Shutdown;
        }
        res = discovery_client
            .discover_for_account(search_allowlist, Some(expected_account_fingerprint)) => res,
    };

    match discover_res {
        Ok(res) => {
            if res.account_fingerprint != expected_account_fingerprint {
                let msg = format!(
                    "Discovery account_fingerprint mismatch (expected {expected_account_fingerprint}, got {})",
                    res.account_fingerprint
                );
                tracing::error!("{msg}");
                emit_fatal_feed_error(tx, on_fatal, FeedMessage::AccountFingerprintMismatch(msg))
                    .await;
                return DiscoverySyncOutcome::FatalStop;
            }
            let prev_ids = search_ids.clone();
            let prev_cursor_len = cursors.len();
            let mut refreshed_ids = res.search_ids();
            refreshed_ids.sort_unstable();
            refreshed_ids.dedup();
            *search_ids = refreshed_ids;
            prune_cursors_to_search_ids(cursors, search_ids);
            *last_discovery = std::time::Instant::now();
            let changed = *search_ids != prev_ids || cursors.len() != prev_cursor_len;
            let _ = tx.try_send(FeedMessage::SearchesSynced {
                search_ids: search_ids.clone(),
                searches: Some(res.searches.clone()),
                at: Utc::now(),
            });
            DiscoverySyncOutcome::Synced { changed }
        }
        Err(FeedError::AccountFingerprintMismatch { expected, observed }) => {
            let msg = format!(
                "Discovery account_fingerprint mismatch (expected {expected}, got {observed})"
            );
            tracing::error!("{msg}");
            emit_fatal_feed_error(tx, on_fatal, FeedMessage::AccountFingerprintMismatch(msg)).await;
            DiscoverySyncOutcome::FatalStop
        }
        Err(FeedError::Unauthorized { status }) => {
            let msg = format!("Discovery bearer token rejected (HTTP {status})");
            tracing::error!("{msg}");
            emit_fatal_feed_error(tx, on_fatal, FeedMessage::AuthFailed(msg)).await;
            DiscoverySyncOutcome::FatalStop
        }
        Err(FeedError::RateLimited { retry_after_secs }) => {
            DiscoverySyncOutcome::RateLimited(retry_after_secs)
        }
        Err(err) => {
            tracing::warn!(error = %err, "Discovery refresh failed; retaining current searches");
            DiscoverySyncOutcome::TransientError
        }
    }
}

/// Runs the adaptive feed loop with zero-restart Vinotify search synchronization:
/// - In SSE mode, omits `search_ids` when `search_allowlist` is empty so Vinotify
///   enables server-side active-search refresh and reports `ready.search_ids`.
/// - Re-runs discovery on HTTP 400 (paused/deleted search) and periodically on SSE
///   reconnect or Batch long-poll, pruning stale cursors and enforcing
///   `account_fingerprint` continuity fail-closed.
#[allow(clippy::too_many_arguments)]
pub async fn run_feed_with_sync(
    base_url: String,
    bearer_token: String,
    sse_path: String,
    batch_path: String,
    discovery_path: String,
    search_allowlist: Vec<String>,
    expected_account_fingerprint: String,
    search_ids: Vec<u64>,
    cursors: HashMap<String, String>,
    long_poll_seconds: u64,
    discovery_refresh_seconds: u64,
    tx: tokio::sync::mpsc::Sender<FeedMessage>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    run_feed_with_sync_and_fatal(
        base_url,
        bearer_token,
        sse_path,
        batch_path,
        discovery_path,
        search_allowlist,
        expected_account_fingerprint,
        search_ids,
        cursors,
        long_poll_seconds,
        discovery_refresh_seconds,
        tx,
        None,
        shutdown,
    )
    .await;
}

/// Like `run_feed_with_sync`, accepting an immediate synchronous `on_fatal` callback invoked
/// BEFORE any channel send on `AuthFailed` / `AccountFingerprintMismatch`, so a full event
/// queue (e.g. while `PromptedPay` blocks the consumer) NEVER delays fail-closed disarm (R2-P1-02).
#[allow(clippy::too_many_arguments)]
pub async fn run_feed_with_sync_and_fatal(
    base_url: String,
    bearer_token: String,
    sse_path: String,
    batch_path: String,
    discovery_path: String,
    search_allowlist: Vec<String>,
    expected_account_fingerprint: String,
    mut search_ids: Vec<u64>,
    mut cursors: HashMap<String, String>,
    long_poll_seconds: u64,
    discovery_refresh_seconds: u64,
    tx: tokio::sync::mpsc::Sender<FeedMessage>,
    on_fatal: Option<std::sync::Arc<dyn Fn(String) + Send + Sync>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let all_active_searches = search_allowlist.is_empty();
    let sse_client = match sse::SseFeedClient::new(&base_url, &bearer_token, &sse_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("failed to construct SSE client: {e}");
            return;
        }
    };
    let batch_client =
        match batch::BatchFeedClient::new(&base_url, &bearer_token, &batch_path, long_poll_seconds) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("failed to construct Batch client: {e}");
                return;
            }
        };
    let discovery_client =
        match batch::DiscoveryClient::new(&base_url, &bearer_token, &discovery_path) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("failed to construct Discovery client: {e}");
                return;
            }
        };

    search_ids.sort_unstable();
    search_ids.dedup();
    prune_cursors_to_search_ids(&mut cursors, &search_ids);

    let discovery_refresh_interval =
        std::time::Duration::from_secs(discovery_refresh_seconds.max(15));
    let mut last_discovery = std::time::Instant::now();
    let mut use_batch_fallback = false;
    let mut backoff_ms = 250u64;
    let mut last_event_id: Option<String> = None;

    loop {
        if *shutdown.borrow() || tx.is_closed() {
            break;
        }

        if !use_batch_fallback {
            if last_discovery.elapsed() >= discovery_refresh_interval {
                match sync_discovery(
                    &discovery_client,
                    &search_allowlist,
                    &expected_account_fingerprint,
                    &mut search_ids,
                    &mut cursors,
                    &mut last_discovery,
                    &tx,
                    on_fatal.as_ref(),
                    &mut shutdown,
                )
                .await
                {
                    DiscoverySyncOutcome::Synced { .. } => {}
                    DiscoverySyncOutcome::FatalStop | DiscoverySyncOutcome::Shutdown => break,
                    DiscoverySyncOutcome::RateLimited(retry_after_secs) => {
                        tracing::warn!(retry_after_secs, "Discovery rate limited; sleeping");
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                            _ = wait_for_shutdown(&mut shutdown) => break,
                        }
                        continue;
                    }
                    DiscoverySyncOutcome::TransientError => {
                        last_discovery = std::time::Instant::now();
                    }
                }
            }

            let _ = tx.try_send(FeedMessage::TransportActive(FeedTransport::Sse));
            let started = std::time::Instant::now();
            match sse_client
                .stream_once_synced(
                    &mut search_ids,
                    &mut cursors,
                    &mut last_event_id,
                    &tx,
                    &mut shutdown,
                    all_active_searches,
                    &search_allowlist,
                )
                .await
            {
                Ok(()) => {
                    if started.elapsed() >= std::time::Duration::from_secs(5) {
                        backoff_ms = 250;
                    } else {
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                            _ = wait_for_shutdown(&mut shutdown) => break,
                        }
                        backoff_ms = (backoff_ms * 2).min(10_000);
                    }
                    continue;
                }
                Err(FeedError::SseUnsupported { status }) => {
                    tracing::warn!(
                        status,
                        "SSE endpoint unsupported; falling back to POST /events/batch long-poll"
                    );
                    use_batch_fallback = true;
                    backoff_ms = 250;
                    continue;
                }
                Err(FeedError::Unauthorized { status }) => {
                    let msg = format!("Feed bearer token rejected (HTTP {status})");
                    tracing::error!("{msg}");
                    emit_fatal_feed_error(&tx, on_fatal.as_ref(), FeedMessage::AuthFailed(msg))
                        .await;
                    break;
                }
                Err(FeedError::Http {
                    status: 400,
                    message,
                }) => {
                    tracing::warn!(
                        message,
                        "SSE returned HTTP 400; refreshing discovery and pruning stale cursors"
                    );
                    last_event_id = None;
                    match sync_discovery(
                        &discovery_client,
                        &search_allowlist,
                        &expected_account_fingerprint,
                        &mut search_ids,
                        &mut cursors,
                        &mut last_discovery,
                        &tx,
                        on_fatal.as_ref(),
                        &mut shutdown,
                    )
                    .await
                    {
                        DiscoverySyncOutcome::Synced { changed } => {
                            if changed || started.elapsed() >= std::time::Duration::from_secs(5) {
                                backoff_ms = 250;
                            } else {
                                tokio::select! {
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                                    _ = wait_for_shutdown(&mut shutdown) => break,
                                }
                                backoff_ms = (backoff_ms * 2).min(10_000);
                            }
                        }
                        DiscoverySyncOutcome::FatalStop | DiscoverySyncOutcome::Shutdown => break,
                        DiscoverySyncOutcome::RateLimited(retry_after_secs) => {
                            tracing::warn!(
                                retry_after_secs,
                                "Discovery rate limited after SSE 400; sleeping"
                            );
                            tokio::select! {
                                _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                                _ = wait_for_shutdown(&mut shutdown) => break,
                            }
                        }
                        DiscoverySyncOutcome::TransientError => {
                            tokio::select! {
                                _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                                _ = wait_for_shutdown(&mut shutdown) => break,
                            }
                            backoff_ms = (backoff_ms * 2).min(10_000);
                        }
                    }
                    continue;
                }
                Err(FeedError::CursorExpired {
                    search_id,
                    reset_cursor,
                    ..
                }) => {
                    last_event_id = None;
                    tracing::warn!(
                        search_id = ?search_id,
                        reset_cursor,
                        "SSE cursor expired; resetting affected cursor(s)"
                    );
                    if let Some(sid) = search_id {
                        cursors.insert(sid.clone(), reset_cursor.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid,
                                cursor: reset_cursor,
                            })
                            .await;
                    } else {
                        for id in &search_ids {
                            let sid = id.to_string();
                            cursors.insert(sid.clone(), reset_cursor.clone());
                            let _ = tx
                                .send(FeedMessage::CursorAdvance {
                                    search_id: sid,
                                    cursor: reset_cursor.clone(),
                                })
                                .await;
                        }
                    }
                    if started.elapsed() >= std::time::Duration::from_secs(5) {
                        backoff_ms = 250;
                    } else {
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                            _ = wait_for_shutdown(&mut shutdown) => break,
                        }
                        backoff_ms = (backoff_ms * 2).min(10_000);
                    }
                    continue;
                }
                Err(FeedError::RateLimited { retry_after_secs }) => {
                    tracing::warn!(retry_after_secs, "SSE rate limited; sleeping");
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                        _ = wait_for_shutdown(&mut shutdown) => break,
                    }
                    continue;
                }
                Err(err) => {
                    tracing::warn!(error = %err, backoff_ms, "SSE stream error; reconnecting");
                    if started.elapsed() >= std::time::Duration::from_secs(5) {
                        backoff_ms = 250;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                        _ = wait_for_shutdown(&mut shutdown) => break,
                    }
                    backoff_ms = (backoff_ms * 2).min(10_000);
                    continue;
                }
            }
        } else {
            if last_discovery.elapsed() >= discovery_refresh_interval {
                match sync_discovery(
                    &discovery_client,
                    &search_allowlist,
                    &expected_account_fingerprint,
                    &mut search_ids,
                    &mut cursors,
                    &mut last_discovery,
                    &tx,
                    on_fatal.as_ref(),
                    &mut shutdown,
                )
                .await
                {
                    DiscoverySyncOutcome::Synced { .. } => {}
                    DiscoverySyncOutcome::FatalStop | DiscoverySyncOutcome::Shutdown => break,
                    DiscoverySyncOutcome::RateLimited(retry_after_secs) => {
                        tracing::warn!(retry_after_secs, "Discovery rate limited; sleeping");
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                            _ = wait_for_shutdown(&mut shutdown) => break,
                        }
                        continue;
                    }
                    DiscoverySyncOutcome::TransientError => {
                        last_discovery = std::time::Instant::now();
                    }
                }
            }

            let _ = tx.try_send(FeedMessage::TransportActive(FeedTransport::BatchLongPoll));
            let poll_res = tokio::select! {
                _ = wait_for_shutdown(&mut shutdown) => break,
                res = batch_client.poll(&search_ids, &cursors, "$") => res,
            };
            match poll_res {
                Ok(page) => {
                    backoff_ms = 250;
                    // Send events BEFORE advancing cursors in durable storage
                    for ev in page.events {
                        if tx.send(FeedMessage::Event(ev)).await.is_err() {
                            return;
                        }
                    }
                    for (sid, next_cur) in &page.next_cursors {
                        cursors.insert(sid.clone(), next_cur.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid.clone(),
                                cursor: next_cur.clone(),
                            })
                            .await;
                    }
                    for (sid, exp) in &page.cursor_expired {
                        cursors.insert(sid.clone(), exp.reset_cursor.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid.clone(),
                                cursor: exp.reset_cursor.clone(),
                            })
                            .await;
                    }
                    let _ = tx.try_send(FeedMessage::Heartbeat {
                        transport: FeedTransport::BatchLongPoll,
                        at: Utc::now(),
                    });
                }
                Err(FeedError::Unauthorized { status }) => {
                    let msg = format!("Batch feed bearer token rejected (HTTP {status})");
                    tracing::error!("{msg}");
                    emit_fatal_feed_error(&tx, on_fatal.as_ref(), FeedMessage::AuthFailed(msg))
                        .await;
                    break;
                }
                Err(FeedError::Http {
                    status: 400,
                    message,
                }) => {
                    tracing::warn!(
                        message,
                        "Batch poll returned HTTP 400; refreshing discovery and pruning stale cursors"
                    );
                    match sync_discovery(
                        &discovery_client,
                        &search_allowlist,
                        &expected_account_fingerprint,
                        &mut search_ids,
                        &mut cursors,
                        &mut last_discovery,
                        &tx,
                        on_fatal.as_ref(),
                        &mut shutdown,
                    )
                    .await
                    {
                        DiscoverySyncOutcome::Synced { changed } => {
                            if changed {
                                backoff_ms = 250;
                            } else {
                                tokio::select! {
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                                    _ = wait_for_shutdown(&mut shutdown) => break,
                                }
                                backoff_ms = (backoff_ms * 2).min(10_000);
                            }
                        }
                        DiscoverySyncOutcome::FatalStop | DiscoverySyncOutcome::Shutdown => break,
                        DiscoverySyncOutcome::RateLimited(retry_after_secs) => {
                            tokio::select! {
                                _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                                _ = wait_for_shutdown(&mut shutdown) => break,
                            }
                        }
                        DiscoverySyncOutcome::TransientError => {
                            tokio::select! {
                                _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                                _ = wait_for_shutdown(&mut shutdown) => break,
                            }
                            backoff_ms = (backoff_ms * 2).min(10_000);
                        }
                    }
                }
                Err(FeedError::CursorExpired {
                    search_id,
                    reset_cursor,
                    ..
                }) => {
                    if let Some(sid) = search_id {
                        cursors.insert(sid.clone(), reset_cursor.clone());
                        let _ = tx
                            .send(FeedMessage::CursorAdvance {
                                search_id: sid,
                                cursor: reset_cursor,
                            })
                            .await;
                    } else {
                        for id in &search_ids {
                            let sid = id.to_string();
                            cursors.insert(sid.clone(), reset_cursor.clone());
                            let _ = tx
                                .send(FeedMessage::CursorAdvance {
                                    search_id: sid,
                                    cursor: reset_cursor.clone(),
                                })
                                .await;
                        }
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                        _ = wait_for_shutdown(&mut shutdown) => break,
                    }
                    backoff_ms = (backoff_ms * 2).min(10_000);
                }
                Err(FeedError::RateLimited { retry_after_secs }) => {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(retry_after_secs)) => {}
                        _ = wait_for_shutdown(&mut shutdown) => break,
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, backoff_ms, "Batch poll error; retrying");
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)) => {}
                        _ = wait_for_shutdown(&mut shutdown) => break,
                    }
                    backoff_ms = (backoff_ms * 2).min(10_000);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_legacy_vinotify_webhook_only_on_webhook_transport() {
        let now = Utc::now();
        let now_ts_us = 1_700_000_000_123_456i64;
        let payload = json!({
            "event": "new_items",
            "search_id": 42,
            "search_name": "Nike UK",
            "items": [{
                "id": 987654321,
                "title": "Nike Dunk Low",
                "price": "35.00",
                "currency": "GBP",
                "url": "https://www.vinted.co.uk/items/987654321-nike-dunk",
                "fetched_at": "2026-12-28T06:00:00Z"
            }]
        });

        // Strict behavior preserved for SSE and BatchLongPoll
        assert!(normalize_feed_event(&payload, FeedTransport::Sse, now, now_ts_us).is_err());
        assert!(
            normalize_feed_event(&payload, FeedTransport::BatchLongPoll, now, now_ts_us).is_err()
        );

        // Webhook accepts legacy shape with deterministic event_id and first item's fetched_at
        let ev = normalize_feed_event(&payload, FeedTransport::Webhook, now, now_ts_us).unwrap();
        assert_eq!(ev.event_id, "wh_42_987654321");
        assert_eq!(ev.search_id, "42");
        assert_eq!(ev.search_name.as_deref(), Some("Nike UK"));
        assert_eq!(ev.market, "UK");
        assert_eq!(ev.currency, "GBP");
        assert_eq!(
            ev.detected_at,
            DateTime::parse_from_rfc3339("2026-12-28T06:00:00Z")
                .unwrap()
                .with_timezone(&Utc)
        );
        assert_eq!(ev.items.len(), 1);
        assert_eq!(ev.items[0].price_minor, 3500);

        // Empty items falls back to received_at_us and received_at (still requires market/currency)
        let empty_payload = json!({
            "event": "new_items",
            "search_id": 42,
            "market": "UK",
            "currency": "GBP",
            "items": []
        });
        let ev_empty =
            normalize_feed_event(&empty_payload, FeedTransport::Webhook, now, now_ts_us).unwrap();
        assert_eq!(ev_empty.event_id, format!("wh_42_{now_ts_us}"));
        assert_eq!(ev_empty.detected_at, now);

        // Invalid price or URL still fails closed on legacy webhook
        let bad_url_payload = json!({
            "event": "new_items",
            "search_id": 42,
            "market": "UK",
            "currency": "GBP",
            "items": [{
                "id": 999,
                "price": "10.00",
                "url": "javascript:alert(1)"
            }]
        });
        assert!(
            normalize_feed_event(&bad_url_payload, FeedTransport::Webhook, now, now_ts_us).is_err()
        );
    }

    #[tokio::test]
    async fn push_orders_to_reselling_v3_validates_url_and_maps_statuses() {
        use axum::http::{HeaderMap, StatusCode as AxumStatusCode};
        use axum::routing::post;
        use axum::{Json, Router};
        use tokio::net::TcpListener;

        // Rejects non-loopback HTTP and cross-origin import_path
        assert!(matches!(
            push_orders_to_reselling_v3(
                "http://example.com",
                "tok",
                "/api/v1/integrations/reselling/orders/import",
                &[]
            )
            .await,
            Err(FeedError::SchemaInvalid(_))
        ));
        assert!(matches!(
            push_orders_to_reselling_v3(
                "https://vinotify.me",
                "tok",
                "https://evil.example/steal",
                &[]
            )
            .await,
            Err(FeedError::SchemaInvalid(_))
        ));

        let app = Router::new()
            .route(
                "/ok",
                post(|headers: HeaderMap, Json(body): Json<ResellingOrderExportPayload>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != "Bearer secret-tok" {
                        return (AxumStatusCode::UNAUTHORIZED, Json(json!({ "ok": false })));
                    }
                    (
                        AxumStatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "source": body.source,
                            "tool_version": body.tool_version,
                            "count": body.orders.len()
                        })),
                    )
                }),
            )
            .route(
                "/disabled",
                post(|| async { (AxumStatusCode::NOT_FOUND, Json(json!({ "detail": "not found" }))) }),
            )
            .route(
                "/method-disabled",
                post(|| async {
                    (
                        AxumStatusCode::METHOD_NOT_ALLOWED,
                        Json(json!({ "detail": "method not allowed" })),
                    )
                }),
            )
            .route(
                "/forbidden",
                post(|| async { (AxumStatusCode::FORBIDDEN, Json(json!({ "detail": "forbidden" }))) }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://127.0.0.1:{}", addr.port());
        let orders = vec![json!({ "item_id": "123", "price_minor": 1500 })];

        let ok_res = push_orders_to_reselling_v3(&base, "secret-tok", "/ok", &orders)
            .await
            .unwrap();
        assert_eq!(ok_res["source"], "magpie-v2");
        assert_eq!(ok_res["tool_version"], crate::markets::TOOL_VERSION);
        assert_eq!(ok_res["count"], 1);

        assert!(matches!(
            push_orders_to_reselling_v3(&base, "wrong-tok", "/ok", &orders).await,
            Err(FeedError::Unauthorized { status: 401 })
        ));
        assert!(matches!(
            push_orders_to_reselling_v3(&base, "secret-tok", "/forbidden", &orders).await,
            Err(FeedError::Unauthorized { status: 403 })
        ));
        assert!(matches!(
            push_orders_to_reselling_v3(&base, "secret-tok", "/disabled", &orders).await,
            Err(FeedError::Http { status: 404, ref message })
                if message == "reselling_import_endpoint_not_enabled"
        ));
        assert!(matches!(
            push_orders_to_reselling_v3(&base, "secret-tok", "/method-disabled", &orders).await,
            Err(FeedError::Http { status: 405, ref message })
                if message == "reselling_import_endpoint_not_enabled"
        ));

        srv.abort();
    }

    #[test]
    fn extracts_seller_estimated_total_and_photo_metadata_fail_open() {
        let now = Utc::now();
        let now_ts_us = 1_700_000_000_000_000i64;
        let long_seg = "a".repeat(160);
        let long_photo_url = format!("https://images1.vinted.net/t/01/f800/{long_seg}?sig=xyz");

        let payload = json!({
            "schema_version": 2,
            "event_id": "evt_meta_1",
            "search_id": 10,
            "detected_at": "2026-12-28T06:00:00Z",
            "market": "UK",
            "currency": "GBP",
            "items": [
                {
                    "id": 1001,
                    "title": "Flat Metadata Jacket",
                    "price": "25.00",
                    "url": "https://www.vinted.co.uk/items/1001-jacket",
                    "seller_id": 55501,
                    "seller_login": "flat_seller",
                    "seller_feedback_count": "42",
                    "seller_rating": 0.96,
                    "estimated_total_minor": 2950,
                    "photo": "https://images1.vinted.net/t/01_abc/f800/1735000001.jpeg?s=deadbeef"
                },
                {
                    "id": 1002,
                    "title": "Nested Seller Jacket",
                    "price": "20.00",
                    "url": "https://www.vinted.co.uk/items/1002-jacket",
                    "seller": {
                        "id": "88802",
                        "login": "nested_seller",
                        "feedback_count": 120,
                        "feedback_reputation": 1.0
                    },
                    "total_item_price": {
                        "amount": "24.75",
                        "currency_code": "GBP"
                    },
                    "photo": {
                        "url": "https://images2.vinted.net/t/02/f800/repost_key.jpg?sig=999"
                    }
                },
                {
                    "id": 1003,
                    "title": "Direct Five-Star Rating & Long Photo",
                    "price": "15.00",
                    "url": "https://www.vinted.co.uk/items/1003-jacket",
                    "user": {
                        "id": 77703,
                        "login": "user_nested",
                        "feedback_count": 5,
                        "feedback_reputation": 4.6
                    },
                    "estimated_total_price": "18.50",
                    "photo_url": long_photo_url
                },
                {
                    "id": 1004,
                    "title": "Malformed Metadata Fails Open",
                    "price": "10.00",
                    "url": "https://www.vinted.co.uk/items/1004-jacket",
                    "seller_id": { "unexpected": true },
                    "seller_login": 12345,
                    "seller_feedback_count": -5,
                    "seller_rating": 5.5,
                    "estimated_total_minor": -100,
                    "photo": true
                }
            ]
        });

        let ev = normalize_feed_event(&payload, FeedTransport::Sse, now, now_ts_us).unwrap();
        assert_eq!(ev.items.len(), 4);

        let i0 = &ev.items[0];
        assert_eq!(i0.seller_id.as_deref(), Some("55501"));
        assert_eq!(i0.seller_login.as_deref(), Some("flat_seller"));
        assert_eq!(i0.seller_feedback_count, Some(42));
        assert!((i0.seller_rating.unwrap() - 4.8).abs() < 1e-9);
        assert_eq!(i0.estimated_total_minor, Some(2950));
        assert_eq!(i0.photo_key.as_deref(), Some("1735000001.jpeg"));

        let i1 = &ev.items[1];
        assert_eq!(i1.seller_id.as_deref(), Some("88802"));
        assert_eq!(i1.seller_login.as_deref(), Some("nested_seller"));
        assert_eq!(i1.seller_feedback_count, Some(120));
        assert!((i1.seller_rating.unwrap() - 5.0).abs() < 1e-9);
        assert_eq!(i1.estimated_total_minor, Some(2475));
        assert_eq!(i1.photo_key.as_deref(), Some("repost_key.jpg"));

        let i2 = &ev.items[2];
        assert_eq!(i2.seller_id.as_deref(), Some("77703"));
        assert_eq!(i2.seller_login.as_deref(), Some("user_nested"));
        assert_eq!(i2.seller_feedback_count, Some(5));
        assert!((i2.seller_rating.unwrap() - 4.6).abs() < 1e-9);
        assert_eq!(i2.estimated_total_minor, Some(1850));
        assert_eq!(i2.photo_key.as_deref().map(str::len), Some(128));

        let i3 = &ev.items[3];
        assert_eq!(i3.seller_id, None);
        assert_eq!(i3.seller_login, None);
        assert_eq!(i3.seller_feedback_count, None);
        assert_eq!(i3.seller_rating, None);
        assert_eq!(i3.estimated_total_minor, None);
        assert_eq!(i3.photo_key, None);

        // Legacy serialized FeedItem without the additive optional fields still deserializes.
        let legacy_item_json = json!({
            "item_id": "1005",
            "search_id": "10",
            "market": "UK",
            "currency": "GBP",
            "url": "https://www.vinted.co.uk/items/1005",
            "title": "Legacy",
            "price_minor": 1000,
            "brand": null,
            "size": null,
            "condition": null,
            "condition_code": null,
            "is_pre_alert": false,
            "listed_at_us": null,
            "fetched_at_us": null,
            "raw_json": "{}"
        });
        let legacy_item: FeedItem = serde_json::from_value(legacy_item_json).unwrap();
        assert_eq!(legacy_item.seller_id, None);
        assert_eq!(legacy_item.estimated_total_minor, None);
        assert_eq!(legacy_item.photo_key, None);
    }

    #[tokio::test]
    async fn run_feed_with_sync_recovers_from_sse_400_and_stops_on_fingerprint_mismatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Part A: Initial stale cursor pruned, HTTP 400 triggers discovery sync + cursor prune + clean reconnect.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_sse_targets = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_clone = std::sync::Arc::clone(&seen_sse_targets);

        let srv = tokio::spawn(async move {
            let mut sse_calls = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                if target.starts_with(batch::DEFAULT_DISCOVERY_PATH) {
                    let body = r#"{"account_fingerprint":"fp_ok","searches":[{"id":1,"name":"S1"},{"id":2,"name":"S2"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len(),
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                } else if target.starts_with(sse::DEFAULT_SSE_PATH) {
                    seen_clone.lock().unwrap().push(target);
                    sse_calls += 1;
                    if sse_calls == 1 {
                        let body = r#"{"detail":"stale_search"}"#;
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len(),
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.flush().await;
                    } else {
                        let ready =
                            r#"{"schema_version":2,"search_ids":[1,2],"cursors":{"1":"10-0"}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: ready\ndata: {ready}\n\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    }
                }
            }
        });

        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        let (stx, srx) = tokio::sync::watch::channel(false);
        let initial_cursors = HashMap::from([
            ("1".to_string(), "10-0".to_string()),
            ("99".to_string(), "5-0".to_string()),
            ("777".to_string(), "1-0".to_string()),
        ]);

        let handle = tokio::spawn(run_feed_with_sync(
            format!("http://127.0.0.1:{}", addr.port()),
            "tok_test_123456".to_string(),
            sse::DEFAULT_SSE_PATH.to_string(),
            batch::DEFAULT_BATCH_PATH.to_string(),
            batch::DEFAULT_DISCOVERY_PATH.to_string(),
            Vec::new(),
            "fp_ok".to_string(),
            vec![1, 99],
            initial_cursors,
            5,
            60,
            tx,
            srx,
        ));

        let mut synced_events = Vec::new();
        let mut saw_sse_heartbeat = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await {
                Ok(Some(FeedMessage::SearchesSynced { search_ids, .. })) => {
                    synced_events.push(search_ids);
                }
                Ok(Some(FeedMessage::Heartbeat {
                    transport: FeedTransport::Sse,
                    ..
                })) => {
                    saw_sse_heartbeat = true;
                    break;
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }

        let _ = stx.send(true);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        srv.abort();

        assert!(saw_sse_heartbeat);
        assert!(synced_events.contains(&vec![1, 2]));
        let targets = seen_sse_targets.lock().unwrap().clone();
        assert_eq!(targets.len(), 2);

        let first_url = Url::parse(&format!("http://localhost{}", targets[0])).unwrap();
        let first_pairs: HashMap<String, String> = first_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert!(!first_pairs.contains_key("search_ids"));
        assert_eq!(
            first_pairs.get("cursors").map(String::as_str),
            Some("1:10-0,99:5-0")
        );

        let second_url = Url::parse(&format!("http://localhost{}", targets[1])).unwrap();
        let second_pairs: HashMap<String, String> = second_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert!(!second_pairs.contains_key("search_ids"));
        assert_eq!(
            second_pairs.get("cursors").map(String::as_str),
            Some("1:10-0")
        );

        // Part B: Account fingerprint mismatch fails closed and exits loop.
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let srv_b = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener_b.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let target = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if target.starts_with(batch::DEFAULT_DISCOVERY_PATH) {
                    let body = r#"{"account_fingerprint":"fp_hijacked","searches":[{"id":1}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len(),
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                } else {
                    let body = r#"{"detail":"stale_search"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len(),
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                }
            }
        });

        let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(16);
        let (_stx_b, srx_b) = tokio::sync::watch::channel(false);
        let handle_b = tokio::spawn(run_feed_with_sync(
            format!("http://127.0.0.1:{}", addr_b.port()),
            "tok_test_123456".to_string(),
            sse::DEFAULT_SSE_PATH.to_string(),
            batch::DEFAULT_BATCH_PATH.to_string(),
            batch::DEFAULT_DISCOVERY_PATH.to_string(),
            Vec::new(),
            "fp_expected".to_string(),
            vec![1],
            HashMap::new(),
            5,
            60,
            tx_b,
            srx_b,
        ));

        let mut saw_mismatch = false;
        while let Ok(Some(msg)) =
            tokio::time::timeout(std::time::Duration::from_secs(3), rx_b.recv()).await
        {
            if matches!(msg, FeedMessage::AccountFingerprintMismatch(_)) {
                saw_mismatch = true;
                break;
            }
        }
        assert!(saw_mismatch);
        // Task must terminate fail-closed without needing shutdown signal.
        tokio::time::timeout(std::time::Duration::from_secs(2), handle_b)
            .await
            .expect("feed sync task should exit on fingerprint mismatch")
            .unwrap();
        srv_b.abort();
    }
}
