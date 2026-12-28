//! Primary HFT Server-Sent Events (SSE) push client for
//! `GET /api/v1/integrations/events/stream`.
//!
//! Hardening:
//! - Buffers raw `Vec<u8>` up to `\n` (1 MiB cap) and UTF-8 decodes complete lines only
//!   (never corrupts multi-byte UTF-8 sequences like `€` or `abîmé` split across TCP chunks!).
//! - 45s read idle timeout (`tokio::time::timeout`) so dead TCP sockets reconnect promptly.
//! - Tracks & sends `Last-Event-ID` across reconnects; always clears `id` on blank lines.
//! - Sends `FeedMessage::Event` BEFORE `CursorAdvance` and persists `ready`/`reconnect` cursors.
//! - Handles `ready` (including `cursor_expired`), `item`, `reconnect`, `error`, `: keepalive`,
//!   `410 cursor_expired`, `429 Retry-After`, `401/403` fail-closed, and `404/405` -> `FeedError::SseUnsupported`.

use crate::feed::{
    build_http_client, normalize_feed_event, now_us, parse_retry_after_header, FeedError,
    FeedMessage, FeedTransport,
};
use chrono::Utc;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::Value;
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

pub const DEFAULT_SSE_PATH: &str = "/api/v1/integrations/events/stream";
pub const MAX_SSE_LINE_BYTES: usize = 1_048_576; // 1 MiB cap
pub const SSE_IDLE_TIMEOUT_SECS: u64 = 45;

pub struct SseFeedClient {
    base_url: Url,
    bearer_token: String,
    sse_path: String,
    http: reqwest::Client,
    read_timeout: Duration,
}

impl SseFeedClient {
    pub fn new(base_url: &str, bearer_token: &str, sse_path: &str) -> Result<Self, FeedError> {
        let base_url =
            Url::parse(base_url).map_err(|e| FeedError::SchemaInvalid(format!("base_url: {e}")))?;
        let http = build_http_client(None)?;
        Ok(Self {
            base_url,
            bearer_token: bearer_token.to_string(),
            sse_path: sse_path.to_string(),
            http,
            read_timeout: Duration::from_secs(SSE_IDLE_TIMEOUT_SECS),
        })
    }

    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    pub fn build_url(
        &self,
        search_ids: &[u64],
        cursors: &HashMap<String, String>,
    ) -> Result<Url, FeedError> {
        self.build_url_scoped(search_ids, cursors, false)
    }

    pub fn build_url_scoped(
        &self,
        search_ids: &[u64],
        cursors: &HashMap<String, String>,
        omit_search_ids: bool,
    ) -> Result<Url, FeedError> {
        let mut url = self
            .base_url
            .join(&self.sse_path)
            .map_err(|e| FeedError::SchemaInvalid(format!("sse_path: {e}")))?;
        let search_ids_param = (!omit_search_ids && !search_ids.is_empty()).then(|| {
            search_ids
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
                .join(",")
        });
        let cursors_param = if !cursors.is_empty() {
            let mut entries: Vec<String> = search_ids
                .iter()
                .filter_map(|id| {
                    let k = id.to_string();
                    cursors
                        .get(&k)
                        .map(|c| c.trim())
                        .filter(|c| !c.is_empty())
                        .map(|c| format!("{k}:{c}"))
                })
                .collect();
            entries.sort();
            entries.dedup();
            (!entries.is_empty()).then(|| entries.join(","))
        } else {
            None
        };
        if search_ids_param.is_some() || cursors_param.is_some() {
            let mut pairs = url.query_pairs_mut();
            if let Some(csv) = search_ids_param {
                pairs.append_pair("search_ids", &csv);
            }
            if let Some(csv) = cursors_param {
                pairs.append_pair("cursors", &csv);
            }
        }
        Ok(url)
    }

    /// Connects to the SSE stream and dispatches frames until server asks for `reconnect`,
    /// stream closes, idle timeout expires, shutdown fires, or an error occurs.
    pub async fn stream_once(
        &self,
        search_ids: &[u64],
        cursors: &mut HashMap<String, String>,
        last_event_id: &mut Option<String>,
        tx: &tokio::sync::mpsc::Sender<FeedMessage>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), FeedError> {
        self.stream_once_scoped(search_ids, cursors, last_event_id, tx, shutdown, false)
            .await
    }

    /// Connects to the SSE stream with optional `search_ids` query omission so Vinotify
    /// enables server-side dynamic active-search refresh while still scoping `cursors`.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_once_scoped(
        &self,
        search_ids: &[u64],
        cursors: &mut HashMap<String, String>,
        last_event_id: &mut Option<String>,
        tx: &tokio::sync::mpsc::Sender<FeedMessage>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
        omit_search_ids: bool,
    ) -> Result<(), FeedError> {
        let url = self.build_url_scoped(search_ids, cursors, omit_search_ids)?;
        let mut req = self
            .http
            .get(url)
            .header("Accept", "text/event-stream")
            .header("Cache-Control", "no-cache")
            .bearer_auth(&self.bearer_token);
        if let Some(lei) = last_event_id.as_deref() {
            if !lei.is_empty() {
                req = req.header("Last-Event-ID", lei);
            }
        }
        // P1 #7: Bound initial response-headers wait with read_timeout (45s) + shutdown select
        let send_fut = req.send();
        tokio::pin!(send_fut);
        let deadline = tokio::time::sleep(self.read_timeout);
        tokio::pin!(deadline);
        let resp = loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
                _ = &mut deadline => {
                    return Err(FeedError::Transport(
                        "sse_response_headers_timeout".to_string(),
                    ));
                }
                res = &mut send_fut => {
                    break res.map_err(|e| FeedError::Transport(e.to_string()))?;
                }
            }
        };

        let status = resp.status();
        if status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED {
            return Err(FeedError::SseUnsupported {
                status: status.as_u16(),
            });
        }
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Err(FeedError::Unauthorized {
                status: status.as_u16(),
            });
        }
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_hdr = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let body: Option<Value> =
                read_bounded_error_json(resp, self.read_timeout, shutdown).await;
            let retry_after_secs =
                parse_retry_after_header(retry_hdr.as_deref(), body.as_ref());
            return Err(FeedError::RateLimited { retry_after_secs });
        }
        if status == StatusCode::GONE {
            let body: Option<Value> =
                read_bounded_error_json(resp, self.read_timeout, shutdown).await;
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
            let reset_cursor = detail
                .and_then(|d| {
                    d.get("reset_cursor")
                        .or_else(|| d.get("resetCursor"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("$")
                .to_string();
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
            return Err(FeedError::CursorExpired {
                search_id,
                requested_cursor,
                oldest_cursor,
                reset_cursor,
            });
        }
        if !status.is_success() {
            let text = read_bounded_error_text(resp, self.read_timeout, shutdown)
                .await
                .unwrap_or_default();
            return Err(FeedError::Http {
                status: status.as_u16(),
                message: text,
            });
        }

        let mut byte_stream = resp.bytes_stream();
        let mut raw_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut parser = SseFrameParser::default();

        loop {
            let chunk = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                timed = tokio::time::timeout(
                    self.read_timeout,
                    byte_stream.next()
                ) => {
                    match timed {
                        Ok(next) => next,
                        Err(_) => {
                            return Err(FeedError::Transport("sse_stream_idle_timeout".to_string()));
                        }
                    }
                }
            };

            let Some(chunk_res) = chunk else {
                return Ok(());
            };
            let bytes = chunk_res.map_err(|e| FeedError::Transport(e.to_string()))?;
            if raw_buf.len().saturating_add(bytes.len()) > MAX_SSE_LINE_BYTES {
                // Only reject if we don't even have a newline within the 1 MiB cap
                if !bytes.contains(&b'\n') && !raw_buf.contains(&b'\n') {
                    return Err(FeedError::SchemaInvalid(
                        "sse_line_exceeded_1mib_cap".to_string(),
                    ));
                }
            }
            raw_buf.extend_from_slice(&bytes);

            while let Some(pos) = raw_buf.iter().position(|&b| b == b'\n') {
                if pos > MAX_SSE_LINE_BYTES {
                    return Err(FeedError::SchemaInvalid(
                        "sse_line_exceeded_1mib_cap".to_string(),
                    ));
                }
                let mut line_bytes = raw_buf.drain(..=pos).collect::<Vec<u8>>();
                line_bytes.pop(); // remove '\n'
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                // Decode complete line as UTF-8 ONLY after newline boundary
                let line = String::from_utf8_lossy(&line_bytes);

                if let Some(frame) = parser.feed_line(&line) {
                    let received_at_us = now_us();
                    let received_at = Utc::now();
                    match frame {
                        SseFrame::Comment(_comment) => {
                            let _ = tx
                                .send(FeedMessage::Heartbeat {
                                    transport: FeedTransport::Sse,
                                    at: received_at,
                                })
                                .await;
                        }
                        SseFrame::Event {
                            event_type,
                            data,
                            id,
                        } => {
                            if let Some(ref ev_id) = id {
                                if !ev_id.is_empty() {
                                    *last_event_id = Some(ev_id.clone());
                                }
                            }
                            let ev_name = event_type.as_deref().unwrap_or("item");
                            match ev_name {
                                "ready" => {
                                    if let Ok(v) = serde_json::from_str::<Value>(&data) {
                                        if let Some(arr) =
                                            v.get("search_ids").and_then(|s| s.as_array())
                                        {
                                            let mut synced: Vec<u64> = arr
                                                .iter()
                                                .filter_map(|entry| {
                                                    entry.as_u64().or_else(|| {
                                                        entry
                                                            .as_str()
                                                            .and_then(|s| s.trim().parse::<u64>().ok())
                                                    })
                                                })
                                                .filter(|&id| id > 0)
                                                .collect();
                                            synced.sort_unstable();
                                            synced.dedup();
                                            let _ = tx
                                                .send(FeedMessage::SearchesSynced {
                                                    search_ids: synced,
                                                    at: received_at,
                                                })
                                                .await;
                                        }
                                        if let Some(map) =
                                            v.get("cursors").and_then(|c| c.as_object())
                                        {
                                            for (k, val) in map {
                                                if let Some(cur) = val.as_str() {
                                                    cursors.insert(k.clone(), cur.to_string());
                                                    let _ = tx
                                                        .send(FeedMessage::CursorAdvance {
                                                            search_id: k.clone(),
                                                            cursor: cur.to_string(),
                                                        })
                                                        .await;
                                                }
                                            }
                                        }
                                        if let Some(expired_map) = v
                                            .get("cursor_expired")
                                            .and_then(|c| c.as_object())
                                            .filter(|m| !m.is_empty())
                                        {
                                            let mut expired_ids =
                                                Vec::with_capacity(expired_map.len());
                                            for (sid, info) in expired_map {
                                                let reset_cursor =
                                                    resolve_expired_reset_cursor(info);
                                                cursors.insert(sid.clone(), reset_cursor.clone());
                                                let _ = tx
                                                    .send(FeedMessage::CursorAdvance {
                                                        search_id: sid.clone(),
                                                        cursor: reset_cursor,
                                                    })
                                                    .await;
                                                expired_ids.push(sid.clone());
                                            }
                                            expired_ids.sort();
                                            tracing::warn!(
                                                expired_search_ids = ?expired_ids,
                                                "SSE ready reported expired cursors; resetting and reconnecting"
                                            );
                                            return Ok(());
                                        }
                                    }
                                    let _ = tx
                                        .send(FeedMessage::Heartbeat {
                                            transport: FeedTransport::Sse,
                                            at: received_at,
                                        })
                                        .await;
                                }
                                "reconnect" => {
                                    if let Ok(v) = serde_json::from_str::<Value>(&data) {
                                        if let Some(map) =
                                            v.get("cursors").and_then(|c| c.as_object())
                                        {
                                            for (k, val) in map {
                                                if let Some(cur) = val.as_str() {
                                                    cursors.insert(k.clone(), cur.to_string());
                                                    let _ = tx
                                                        .send(FeedMessage::CursorAdvance {
                                                            search_id: k.clone(),
                                                            cursor: cur.to_string(),
                                                        })
                                                        .await;
                                                }
                                            }
                                        }
                                    }
                                    tracing::info!("SSE server requested graceful reconnect");
                                    return Ok(());
                                }
                                "cursor_expired" => {
                                    let parsed = serde_json::from_str::<Value>(&data).ok();
                                    let search_id = parsed.as_ref().and_then(|v| {
                                        v.get("search_id")
                                            .or_else(|| v.get("searchId"))
                                            .and_then(|s| {
                                                s.as_str()
                                                    .map(String::from)
                                                    .or_else(|| s.as_u64().map(|n| n.to_string()))
                                            })
                                    });
                                    let reset_cursor = parsed
                                        .as_ref()
                                        .and_then(|v| {
                                            v.get("reset_cursor")
                                                .and_then(|c| c.as_str())
                                                .map(String::from)
                                        })
                                        .unwrap_or_else(|| "$".to_string());
                                    return Err(FeedError::CursorExpired {
                                        search_id,
                                        requested_cursor: None,
                                        oldest_cursor: None,
                                        reset_cursor,
                                    });
                                }
                                "error" => {
                                    let parsed = serde_json::from_str::<Value>(&data).ok();
                                    let err_code = parsed
                                        .as_ref()
                                        .and_then(|v| v.get("error"))
                                        .and_then(|e| e.as_str())
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or("unknown");
                                    if err_code.eq_ignore_ascii_case("unauthorized")
                                        || err_code.eq_ignore_ascii_case("forbidden")
                                    {
                                        return Err(FeedError::Unauthorized { status: 401 });
                                    }
                                    return Err(FeedError::Transport(format!(
                                        "sse_server_error:{err_code}"
                                    )));
                                }
                                _ => {
                                    if data.trim().is_empty() {
                                        continue;
                                    }
                                    match serde_json::from_str::<Value>(&data) {
                                        Ok(val) => {
                                            match normalize_feed_event(
                                                &val,
                                                FeedTransport::Sse,
                                                received_at,
                                                received_at_us,
                                            ) {
                                                Ok(mut ev) => {
                                                    if ev.cursor.is_none() {
                                                        ev.cursor = id.clone();
                                                    }
                                                    let next_cursor = ev.cursor.clone();
                                                    let ev_search_id = ev.search_id.clone();
                                                    // CRITICAL: Send Event BEFORE CursorAdvance!
                                                    if tx.send(FeedMessage::Event(ev)).await.is_err()
                                                    {
                                                        return Ok(());
                                                    }
                                                    if let Some(cur) = next_cursor {
                                                        cursors.insert(
                                                            ev_search_id.clone(),
                                                            cur.clone(),
                                                        );
                                                        let _ = tx
                                                            .send(FeedMessage::CursorAdvance {
                                                                search_id: ev_search_id,
                                                                cursor: cur,
                                                            })
                                                            .await;
                                                    }
                                                }
                                                Err(e) => {
                                                    tracing::warn!(error = %e, "ignoring malformed SSE item event");
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            tracing::warn!(error = %e, "ignoring non-JSON SSE event data");
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if raw_buf.len() > MAX_SSE_LINE_BYTES {
                return Err(FeedError::SchemaInvalid(
                    "sse_line_exceeded_1mib_cap".to_string(),
                ));
            }
        }
    }
}

fn resolve_expired_reset_cursor(info: &Value) -> String {
    info.get("reset_cursor")
        .or_else(|| info.get("resetCursor"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "0-0")
        .unwrap_or("$")
        .to_string()
}

const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

async fn read_bounded_error_text(
    resp: reqwest::Response,
    timeout: Duration,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<String> {
    if *shutdown.borrow() {
        return None;
    }
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return None;
                }
            }
            _ = &mut deadline => {
                return None;
            }
            next = stream.next() => {
                match next {
                    Some(Ok(chunk)) => {
                        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
                        if remaining == 0 {
                            break;
                        }
                        let take = chunk.len().min(remaining);
                        buf.extend_from_slice(&chunk[..take]);
                        if buf.len() >= MAX_ERROR_BODY_BYTES {
                            break;
                        }
                    }
                    Some(Err(_)) => return None,
                    None => break,
                }
            }
        }
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

async fn read_bounded_error_json(
    resp: reqwest::Response,
    timeout: Duration,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<Value> {
    let text = read_bounded_error_text(resp, timeout, shutdown).await?;
    serde_json::from_str::<Value>(&text).ok()
}

#[derive(Debug, PartialEq, Eq)]
pub enum SseFrame {
    Comment(String),
    Event {
        event_type: Option<String>,
        data: String,
        id: Option<String>,
    },
}

#[derive(Default)]
pub struct SseFrameParser {
    event_type: Option<String>,
    id: Option<String>,
    data_lines: Vec<String>,
}

impl SseFrameParser {
    pub fn feed_line(&mut self, line: &str) -> Option<SseFrame> {
        if line.is_empty() {
            // ALWAYS clear `id` and `event_type` on blank lines so stale ids never leak
            let ev_type = self.event_type.take();
            let id = self.id.take();
            if self.data_lines.is_empty() && ev_type.is_none() {
                return None;
            }
            let data = self.data_lines.join("\n");
            self.data_lines.clear();
            return Some(SseFrame::Event {
                event_type: ev_type,
                data,
                id,
            });
        }
        if let Some(comment) = line.strip_prefix(':') {
            return Some(SseFrame::Comment(comment.trim().to_string()));
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = Some(raw_value.to_string()),
            "data" => self.data_lines.push(raw_value.to_string()),
            "id" => self.id = Some(raw_value.to_string()),
            _ => {}
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sse_keepalive_ready_item_and_clears_stale_id() {
        let mut p = SseFrameParser::default();
        assert_eq!(
            p.feed_line(": keepalive"),
            Some(SseFrame::Comment("keepalive".to_string()))
        );
        // Orphan id followed by blank line must be cleared, not leaked to next frame
        assert_eq!(p.feed_line("id: stale-999"), None);
        assert_eq!(p.feed_line(""), None);

        assert_eq!(p.feed_line("event: ready"), None);
        assert_eq!(p.feed_line("data: {\"cursors\":{\"1\":\"10-0\"}}"), None);
        assert_eq!(
            p.feed_line(""),
            Some(SseFrame::Event {
                event_type: Some("ready".to_string()),
                data: "{\"cursors\":{\"1\":\"10-0\"}}".to_string(),
                id: None,
            })
        );
    }

    #[test]
    fn parses_sse_error_and_ready_cursor_expired_frames() {
        let mut p = SseFrameParser::default();

        assert_eq!(p.feed_line("event: error"), None);
        assert_eq!(p.feed_line("data: {\"error\":\"unauthorized\"}"), None);
        assert_eq!(
            p.feed_line(""),
            Some(SseFrame::Event {
                event_type: Some("error".to_string()),
                data: "{\"error\":\"unauthorized\"}".to_string(),
                id: None,
            })
        );

        assert_eq!(p.feed_line("event: error"), None);
        assert_eq!(p.feed_line("data: {\"error\":\"stream_unavailable\"}"), None);
        assert_eq!(
            p.feed_line(""),
            Some(SseFrame::Event {
                event_type: Some("error".to_string()),
                data: "{\"error\":\"stream_unavailable\"}".to_string(),
                id: None,
            })
        );

        let ready_data = r#"{"schema_version":2,"search_ids":[1,42],"cursors":{"1":"10-0"},"cursor_expired":{"42":{"requested_cursor":"1-0","oldest_cursor":"5-0","reset_cursor":"0-0"}}}"#;
        assert_eq!(p.feed_line("event: ready"), None);
        assert_eq!(p.feed_line(&format!("data: {ready_data}")), None);
        assert_eq!(
            p.feed_line(""),
            Some(SseFrame::Event {
                event_type: Some("ready".to_string()),
                data: ready_data.to_string(),
                id: None,
            })
        );

        assert_eq!(
            resolve_expired_reset_cursor(&serde_json::json!({"reset_cursor": "0-0"})),
            "$"
        );
        assert_eq!(
            resolve_expired_reset_cursor(&serde_json::json!({"reset_cursor": ""})),
            "$"
        );
        assert_eq!(
            resolve_expired_reset_cursor(&serde_json::json!({})),
            "$"
        );
        assert_eq!(
            resolve_expired_reset_cursor(&serde_json::json!({"reset_cursor": "1700000000000-0"})),
            "1700000000000-0"
        );
    }

    #[tokio::test]
    async fn stream_once_resets_ready_cursor_expired_and_reconnects_immediately() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let ready = r#"{"schema_version":2,"search_ids":[1,42],"cursors":{"1":"10-0"},"cursor_expired":{"42":{"requested_cursor":"1-0","oldest_cursor":"5-0","reset_cursor":"0-0"}}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: ready\ndata: {ready}\n\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
                // Keep socket open to prove stream_once returns immediately instead of waiting for EOF.
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let client = SseFeedClient::new(
            &format!("http://127.0.0.1:{}", addr.port()),
            "tok_test_123456",
            DEFAULT_SSE_PATH,
        )
        .unwrap()
        .with_read_timeout(Duration::from_secs(2));

        let mut cursors = HashMap::from([
            ("1".to_string(), "9-0".to_string()),
            ("42".to_string(), "1-0".to_string()),
        ]);
        let mut last_event_id = None;
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let (_stx, mut srx) = tokio::sync::watch::channel(false);

        let started = std::time::Instant::now();
        client
            .stream_once(&[1, 42], &mut cursors, &mut last_event_id, &tx, &mut srx)
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(cursors.get("1").map(String::as_str), Some("10-0"));
        assert_eq!(cursors.get("42").map(String::as_str), Some("$"));

        let mut advances = HashMap::new();
        while let Ok(msg) = rx.try_recv() {
            if let FeedMessage::CursorAdvance { search_id, cursor } = msg {
                advances.insert(search_id, cursor);
            }
        }
        assert_eq!(advances.get("1").map(String::as_str), Some("10-0"));
        assert_eq!(advances.get("42").map(String::as_str), Some("$"));

        srv.abort();
    }

    #[tokio::test]
    async fn stream_once_handles_error_events() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        for (payload, expect_unauth) in [
            (r#"{"error":"unauthorized"}"#, true),
            (r#"{"error":"forbidden"}"#, true),
            (r#"{"error":"stream_unavailable"}"#, false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let payload_owned = payload.to_string();

            let srv = tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 2048];
                    let _ = sock.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: error\ndata: {payload_owned}\n\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            });

            let client = SseFeedClient::new(
                &format!("http://127.0.0.1:{}", addr.port()),
                "tok_test_123456",
                DEFAULT_SSE_PATH,
            )
            .unwrap()
            .with_read_timeout(Duration::from_secs(2));

            let mut cursors = HashMap::new();
            let mut last_event_id = None;
            let (tx, _rx) = tokio::sync::mpsc::channel(16);
            let (_stx, mut srx) = tokio::sync::watch::channel(false);

            let err = client
                .stream_once(&[42], &mut cursors, &mut last_event_id, &tx, &mut srx)
                .await
                .unwrap_err();
            if expect_unauth {
                assert!(matches!(err, FeedError::Unauthorized { status: 401 }));
            } else {
                assert!(matches!(
                    err,
                    FeedError::Transport(ref msg) if msg == "sse_server_error:stream_unavailable"
                ));
            }
            srv.abort();
        }
    }

    #[test]
    fn build_url_scoped_omits_search_ids_and_scopes_cursors() {
        let client =
            SseFeedClient::new("https://vinotify.me", "tok_test_123456", DEFAULT_SSE_PATH).unwrap();
        let cursors = HashMap::from([
            ("1".to_string(), "10-0".to_string()),
            ("42".to_string(), "20-0".to_string()),
            ("999".to_string(), "stale-0".to_string()),
        ]);

        // Default build_url includes search_ids and scopes cursors to search_ids.
        let full = client.build_url(&[1, 42], &cursors).unwrap();
        let full_pairs: HashMap<String, String> = full
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(full_pairs.get("search_ids").map(String::as_str), Some("1,42"));
        assert_eq!(
            full_pairs.get("cursors").map(String::as_str),
            Some("1:10-0,42:20-0")
        );

        // Scoped with omit_search_ids=true omits search_ids while preserving strictly scoped cursors.
        let scoped = client.build_url_scoped(&[1, 42], &cursors, true).unwrap();
        let scoped_pairs: HashMap<String, String> = scoped
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert!(!scoped_pairs.contains_key("search_ids"));
        assert_eq!(
            scoped_pairs.get("cursors").map(String::as_str),
            Some("1:10-0,42:20-0")
        );

        // Scoped with omit_search_ids=true and no matching cursors leaves query empty.
        let empty = client
            .build_url_scoped(&[1, 42], &HashMap::new(), true)
            .unwrap();
        assert!(empty.query().is_none());
    }

    #[tokio::test]
    async fn stream_once_scoped_emits_searches_synced_on_ready() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured_target = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let captured_clone = std::sync::Arc::clone(&captured_target);

        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if let Some(target) = req.lines().next().and_then(|l| l.split_whitespace().nth(1)) {
                    *captured_clone.lock().unwrap() = target.to_string();
                }
                let ready =
                    r#"{"schema_version":2,"search_ids":[42,7,42,1],"cursors":{"1":"10-0"}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: ready\ndata: {ready}\n\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });

        let client = SseFeedClient::new(
            &format!("http://127.0.0.1:{}", addr.port()),
            "tok_test_123456",
            DEFAULT_SSE_PATH,
        )
        .unwrap()
        .with_read_timeout(Duration::from_secs(2));

        let mut cursors = HashMap::from([
            ("1".to_string(), "9-0".to_string()),
            ("999".to_string(), "stale-0".to_string()),
        ]);
        let mut last_event_id = None;
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let (_stx, mut srx) = tokio::sync::watch::channel(false);

        client
            .stream_once_scoped(&[1], &mut cursors, &mut last_event_id, &tx, &mut srx, true)
            .await
            .unwrap();

        let target = captured_target.lock().unwrap().clone();
        let parsed = Url::parse(&format!("http://localhost{target}")).unwrap();
        let pairs: HashMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert!(!pairs.contains_key("search_ids"));
        assert_eq!(pairs.get("cursors").map(String::as_str), Some("1:9-0"));

        let mut synced_ids: Option<Vec<u64>> = None;
        while let Ok(msg) = rx.try_recv() {
            if let FeedMessage::SearchesSynced { search_ids, .. } = msg {
                synced_ids = Some(search_ids);
            }
        }
        assert_eq!(synced_ids, Some(vec![1, 7, 42]));

        srv.abort();
    }
}
