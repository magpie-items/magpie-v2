//! Fallback multi-search long-poll client (`POST /api/v1/integrations/events/batch`)
//! and account-scoped search discovery (`GET /api/v1/integrations/discovery/v2`).

use crate::feed::{
    build_http_client, normalize_feed_event, now_us, parse_retry_after_header, DiscoveryResult,
    DiscoverySearch, FeedError, FeedEvent, FeedTransport,
};
use chrono::Utc;
use reqwest::StatusCode;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use url::Url;

pub const DEFAULT_BATCH_PATH: &str = "/api/v1/integrations/events/batch";
pub const DEFAULT_DISCOVERY_PATH: &str = "/api/v1/integrations/discovery/v2";

#[derive(Debug, Clone)]
pub struct ExpiredCursorInfo {
    pub requested_cursor: Option<String>,
    pub oldest_cursor: Option<String>,
    pub reset_cursor: String,
}

#[derive(Debug, Clone)]
pub struct BatchFeedPage {
    pub events: Vec<FeedEvent>,
    pub next_cursors: HashMap<String, String>,
    pub cursor_expired: HashMap<String, ExpiredCursorInfo>,
    pub has_more: bool,
}

pub struct DiscoveryClient {
    base_url: Url,
    bearer_token: String,
    discovery_path: String,
    http: reqwest::Client,
}

impl DiscoveryClient {
    pub fn new(
        base_url: &str,
        bearer_token: &str,
        discovery_path: &str,
    ) -> Result<Self, FeedError> {
        let base_url =
            Url::parse(base_url).map_err(|e| FeedError::SchemaInvalid(format!("base_url: {e}")))?;
        let http = build_http_client(Some(30))?;
        Ok(Self {
            base_url,
            bearer_token: bearer_token.to_string(),
            discovery_path: discovery_path.to_string(),
            http,
        })
    }

    /// Calls `GET /api/v1/integrations/discovery/v2`, enforcing `account_fingerprint` presence
    /// and validating optional `search_allowlist` subset fail-closed.
    pub async fn discover(
        &self,
        search_allowlist: &[String],
    ) -> Result<DiscoveryResult, FeedError> {
        self.discover_for_account(search_allowlist, None).await
    }

    /// Like `discover`, checking `expected_account_fingerprint` IMMEDIATELY after parsing
    /// `account_fingerprint` (before `searches`/`search_allowlist` validation) so an account
    /// switch to a replacement account lacking allowlisted searches always triggers a fatal
    /// `AccountFingerprintMismatch` rather than a transient `SchemaInvalid` error (R2-P1-02).
    pub async fn discover_for_account(
        &self,
        search_allowlist: &[String],
        expected_account_fingerprint: Option<&str>,
    ) -> Result<DiscoveryResult, FeedError> {
        let url = self
            .base_url
            .join(&self.discovery_path)
            .map_err(|e| FeedError::SchemaInvalid(format!("discovery_path: {e}")))?;
        let resp = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .bearer_auth(&self.bearer_token)
            .send()
            .await
            .map_err(|e| FeedError::Transport(e.to_string()))?;

        let status = resp.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(FeedError::Unauthorized {
                status: status.as_u16(),
            });
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let hdr = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let body: Option<Value> = resp.json().await.ok();
            return Err(FeedError::RateLimited {
                retry_after_secs: parse_retry_after_header(hdr.as_deref(), body.as_ref()),
            });
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(FeedError::Http {
                status: status.as_u16(),
                message: text,
            });
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| FeedError::SchemaInvalid(format!("invalid JSON: {e}")))?;

        let fp = body
            .get("account_fingerprint")
            .or_else(|| body.get("accountFingerprint"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .ok_or_else(|| {
                FeedError::SchemaInvalid(
                    "discovery response missing account_fingerprint".to_string(),
                )
            })?
            .to_string();

        if let Some(expected) = expected_account_fingerprint {
            if fp != expected {
                return Err(FeedError::AccountFingerprintMismatch {
                    expected: expected.to_string(),
                    observed: fp,
                });
            }
        }

        let entries = body
            .get("searches")
            .or_else(|| body.get("search_ids"))
            .or_else(|| body.get("items"))
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                FeedError::SchemaInvalid("discovery response missing searches array".to_string())
            })?;

        let mut seen = HashSet::new();
        let mut searches = Vec::with_capacity(entries.len());
        for entry in entries {
            let id_val = if entry.is_object() {
                entry
                    .get("id")
                    .or_else(|| entry.get("search_id"))
                    .or_else(|| entry.get("searchId"))
            } else {
                Some(entry)
            };
            let id = id_val
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
                })
                .filter(|&n| n > 0)
                .ok_or_else(|| {
                    FeedError::SchemaInvalid("invalid search ID in discovery response".to_string())
                })?;
            if seen.insert(id) {
                let name = entry
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                searches.push(DiscoverySearch { id, name });
            }
        }
        searches.sort_by_key(|s| s.id);

        if !search_allowlist.is_empty() {
            let allowed: HashSet<u64> = search_allowlist
                .iter()
                .map(|s| {
                    s.trim()
                        .parse::<u64>()
                        .map_err(|_| FeedError::SchemaInvalid(format!("invalid search_allowlist id: {s}")))
                })
                .collect::<Result<_, _>>()?;
            let discovered_ids: HashSet<u64> = searches.iter().map(|s| s.id).collect();
            if allowed.iter().any(|id| !discovered_ids.contains(id)) {
                return Err(FeedError::SchemaInvalid(
                    "configured search_allowlist contains search IDs absent from discovery"
                        .to_string(),
                ));
            }
            searches.retain(|s| allowed.contains(&s.id));
        }

        Ok(DiscoveryResult {
            account_fingerprint: fp,
            searches,
        })
    }
}

pub struct BatchFeedClient {
    base_url: Url,
    bearer_token: String,
    batch_path: String,
    long_poll_seconds: u64,
    http: reqwest::Client,
}

impl BatchFeedClient {
    pub fn new(
        base_url: &str,
        bearer_token: &str,
        batch_path: &str,
        long_poll_seconds: u64,
    ) -> Result<Self, FeedError> {
        let base_url =
            Url::parse(base_url).map_err(|e| FeedError::SchemaInvalid(format!("base_url: {e}")))?;
        let http = build_http_client(Some(long_poll_seconds.saturating_add(15)))?;
        Ok(Self {
            base_url,
            bearer_token: bearer_token.to_string(),
            batch_path: batch_path.to_string(),
            long_poll_seconds,
            http,
        })
    }

    pub async fn poll(
        &self,
        search_ids: &[u64],
        cursors: &HashMap<String, String>,
        default_cursor: &str,
    ) -> Result<BatchFeedPage, FeedError> {
        let url = self
            .base_url
            .join(&self.batch_path)
            .map_err(|e| FeedError::SchemaInvalid(format!("batch_path: {e}")))?;

        let mut scoped_cursors = HashMap::new();
        for id in search_ids {
            let key = id.to_string();
            if let Some(cur) = cursors.get(&key) {
                if !cur.trim().is_empty() {
                    scoped_cursors.insert(key, cur.trim().to_string());
                }
            }
        }

        let payload = json!({
            "search_ids": search_ids,
            "cursors": scoped_cursors,
            "cursor": default_cursor,
            "limit": 50,
            "wait_seconds": self.long_poll_seconds,
        });

        let resp = self
            .http
            .post(url)
            .header("Accept", "application/json")
            .bearer_auth(&self.bearer_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| FeedError::Transport(e.to_string()))?;

        let status = resp.status();
        if status == StatusCode::NO_CONTENT {
            return Ok(BatchFeedPage {
                events: Vec::new(),
                next_cursors: scoped_cursors,
                cursor_expired: HashMap::new(),
                has_more: false,
            });
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(FeedError::Unauthorized {
                status: status.as_u16(),
            });
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let hdr = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let body: Option<Value> = resp.json().await.ok();
            return Err(FeedError::RateLimited {
                retry_after_secs: parse_retry_after_header(hdr.as_deref(), body.as_ref()),
            });
        }
        if status == StatusCode::GONE {
            let body: Option<Value> = resp.json().await.ok();
            let detail = body
                .as_ref()
                .and_then(|b| b.get("detail"))
                .filter(|v| v.is_object())
                .or(body.as_ref());
            let search_id = detail.and_then(|d| {
                d.get("search_id")
                    .or_else(|| d.get("searchId"))
                    .and_then(|v| {
                        v.as_str()
                            .map(String::from)
                            .or_else(|| v.as_u64().map(|n| n.to_string()))
                    })
            });
            let requested_cursor = detail
                .and_then(|d| {
                    d.get("requested_cursor")
                        .or_else(|| d.get("requestedCursor"))
                        .and_then(|v| v.as_str())
                })
                .map(String::from);
            let oldest_cursor = detail
                .and_then(|d| {
                    d.get("oldest_cursor")
                        .or_else(|| d.get("oldestCursor"))
                        .and_then(|v| v.as_str())
                })
                .map(String::from);
            let reset_cursor = detail
                .and_then(|d| {
                    d.get("reset_cursor")
                        .or_else(|| d.get("resetCursor"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("0-0")
                .to_string();
            return Err(FeedError::CursorExpired {
                search_id,
                requested_cursor,
                oldest_cursor,
                reset_cursor,
            });
        }
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(FeedError::Http {
                status: status.as_u16(),
                message: text,
            });
        }

        let received_at_us = now_us();
        let received_at = Utc::now();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| FeedError::SchemaInvalid(format!("batch JSON: {e}")))?;

        let mut events = Vec::new();
        if let Some(arr) = body.get("events").and_then(|v| v.as_array()) {
            for raw_ev in arr {
                match normalize_feed_event(
                    raw_ev,
                    FeedTransport::BatchLongPoll,
                    received_at,
                    received_at_us,
                ) {
                    Ok(ev) => events.push(ev),
                    Err(e) => {
                        tracing::warn!(error = %e, "skipping malformed event in batch feed page");
                    }
                }
            }
        }

        let mut next_cursors = HashMap::new();
        if let Some(obj) = body
            .get("next_cursors")
            .or_else(|| body.get("nextCursors"))
            .and_then(|v| v.as_object())
        {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    next_cursors.insert(k.clone(), s.to_string());
                }
            }
        }

        let mut cursor_expired = HashMap::new();
        if let Some(obj) = body
            .get("cursor_expired")
            .or_else(|| body.get("cursorExpired"))
            .and_then(|v| v.as_object())
        {
            for (k, v) in obj {
                let reset_cursor = v
                    .get("reset_cursor")
                    .or_else(|| v.get("resetCursor"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("0-0")
                    .to_string();
                cursor_expired.insert(
                    k.clone(),
                    ExpiredCursorInfo {
                        requested_cursor: v
                            .get("requested_cursor")
                            .and_then(|s| s.as_str())
                            .map(String::from),
                        oldest_cursor: v
                            .get("oldest_cursor")
                            .and_then(|s| s.as_str())
                            .map(String::from),
                        reset_cursor,
                    },
                );
            }
        }

        let has_more = body
            .get("has_more")
            .or_else(|| body.get("hasMore"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        Ok(BatchFeedPage {
            events,
            next_cursors,
            cursor_expired,
            has_more,
        })
    }
}
