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
    build_http_client, normalize_feed_event, now_us, parse_retry_after_header,
    resolve_same_origin_feed_url, FeedError, FeedMessage, FeedTransport,
};
use chrono::Utc;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;
use url::Url;

pub const DEFAULT_SSE_PATH: &str = "/api/v1/integrations/events/stream";
pub const MAX_SSE_LINE_BYTES: usize = 1_048_576; // 1 MiB cap
pub const SSE_IDLE_TIMEOUT_SECS: u64 = 45;

pub struct SseFeedClient {
    endpoint_url: Url,
    bearer_token: String,
    http: reqwest::Client,
    read_timeout: Duration,
}

impl SseFeedClient {
    pub fn new(base_url: &str, bearer_token: &str, sse_path: &str) -> Result<Self, FeedError> {
        let endpoint_url = resolve_same_origin_feed_url(base_url, sse_path)?;
        let http = build_http_client(None)?;
        Ok(Self {
            endpoint_url,
            bearer_token: bearer_token.to_string(),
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
        let mut url = self.endpoint_url.clone();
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
        let mut owned_ids = search_ids.to_vec();
        self.stream_once_synced(
            &mut owned_ids,
            cursors,
            last_event_id,
            tx,
            shutdown,
            omit_search_ids,
            &[],
        )
        .await
    }

    /// Connects to the SSE stream and updates `search_ids` in-place when `event: ready`
    /// advertises newly created/paused searches so the next reconnect scopes cursors accurately.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_once_synced(
        &self,
        search_ids: &mut Vec<u64>,
        cursors: &mut HashMap<String, String>,
        last_event_id: &mut Option<String>,
        tx: &tokio::sync::mpsc::Sender<FeedMessage>,
        shutdown: &mut tokio::sync::watch::Receiver<bool>,
        omit_search_ids: bool,
        search_allowlist: &[String],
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
            *last_event_id = None;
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

        struct PendingSseMsg {
            msg: FeedMessage,
            cursor_update: Option<(String, String)>,
            event_id_update: Option<Option<String>>,
        }

        let mut byte_stream = resp.bytes_stream();
        let mut raw_buf: Vec<u8> = Vec::with_capacity(4096);
        let mut parser = SseFrameParser::default();
        let mut outbound: VecDeque<PendingSseMsg> = VecDeque::new();
        let mut backpressure_overflow = false;
        const MAX_SSE_OUTBOUND_QUEUE: usize = 1024;

        let apply_delivery = |cursors: &mut HashMap<String, String>,
                              last_event_id: &mut Option<String>,
                              cursor_update: Option<(String, String)>,
                              event_id_update: Option<Option<String>>| {
            if let Some((sid, cur)) = cursor_update {
                cursors.insert(sid, cur);
            }
            if let Some(ev_id) = event_id_update {
                *last_event_id = ev_id;
            }
        };

        let push_ordered = |tx: &tokio::sync::mpsc::Sender<FeedMessage>,
                            outbound: &mut VecDeque<PendingSseMsg>,
                            cursors: &mut HashMap<String, String>,
                            last_event_id: &mut Option<String>,
                            item: PendingSseMsg|
         -> bool {
            if outbound.is_empty() {
                match tx.try_send(item.msg) {
                    Ok(()) => {
                        apply_delivery(
                            cursors,
                            last_event_id,
                            item.cursor_update,
                            item.event_id_update,
                        );
                        true
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(m)) => {
                        outbound.push_back(PendingSseMsg {
                            msg: m,
                            cursor_update: item.cursor_update,
                            event_id_update: item.event_id_update,
                        });
                        true
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
                }
            } else {
                outbound.push_back(item);
                true
            }
        };

        loop {
            while let Some(front) = outbound.pop_front() {
                match tx.try_send(front.msg) {
                    Ok(()) => {
                        apply_delivery(
                            cursors,
                            last_event_id,
                            front.cursor_update,
                            front.event_id_update,
                        );
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(m)) => {
                        outbound.push_front(PendingSseMsg {
                            msg: m,
                            cursor_update: front.cursor_update,
                            event_id_update: front.event_id_update,
                        });
                        break;
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                }
            }
            // Once all queued pre-overflow events are delivered, reconnect cleanly from the
            // exact last delivered cursor so deferred overflow events are replayed with zero loss.
            if backpressure_overflow && outbound.is_empty() {
                return Ok(());
            }

            let chunk = tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                    continue;
                }
                permit_res = tx.reserve(), if !outbound.is_empty() => {
                    match permit_res {
                        Ok(permit) => {
                            if let Some(front) = outbound.pop_front() {
                                permit.send(front.msg);
                                apply_delivery(
                                    cursors,
                                    last_event_id,
                                    front.cursor_update,
                                    front.event_id_update,
                                );
                            }
                            continue;
                        }
                        Err(_) => return Ok(()),
                    }
                }
                // ALWAYS keep reading incoming SSE frames even when `outbound` is full so
                // `event: error {"error":"unauthorized"}` disarms immediately with zero queue delay!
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
                while let Some(front) = outbound.pop_front() {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                return Ok(());
                            }
                        }
                        res = tx.send(front.msg) => {
                            if res.is_err() {
                                return Ok(());
                            }
                            apply_delivery(
                                cursors,
                                last_event_id,
                                front.cursor_update,
                                front.event_id_update,
                            );
                        }
                    }
                }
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

                if let Some(frame) = parser.feed_line_checked(&line)? {
                    let received_at_us = now_us();
                    let received_at = Utc::now();
                    match frame {
                        SseFrame::Comment(_comment) => {
                            let _ = tx.try_send(FeedMessage::Heartbeat {
                                transport: FeedTransport::Sse,
                                at: received_at,
                            });
                        }
                        SseFrame::IdUpdate(ev_id) => {
                            // Standalone `id:` block (including empty `id:\n\n` reset per WHATWG spec; R2-P2-08)
                            if !backpressure_overflow {
                                let next_id = if ev_id.is_empty() { None } else { Some(ev_id) };
                                if outbound.is_empty() {
                                    *last_event_id = next_id;
                                } else if let Some(last) = outbound.back_mut() {
                                    last.event_id_update = Some(next_id);
                                }
                            }
                        }
                        SseFrame::Event {
                            event_type,
                            data,
                            id,
                        } => {
                            let ev_name = event_type.as_deref().unwrap_or("item");
                            let frame_id_update = id.as_ref().map(|ev_id| {
                                if ev_id.is_empty() {
                                    None
                                } else {
                                    Some(ev_id.clone())
                                }
                            });
                            match ev_name {
                                "ready" => {
                                    let mut ready_emitted_cursor = false;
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
                                            if search_allowlist.is_empty() {
                                                *search_ids = synced.clone();
                                                let keep: std::collections::HashSet<String> =
                                                    search_ids.iter().map(|id| id.to_string()).collect();
                                                cursors.retain(|k, _| keep.contains(k));
                                            }
                                            let _ = tx.try_send(FeedMessage::SearchesSynced {
                                                search_ids: synced,
                                                searches: None,
                                                at: received_at,
                                            });
                                        }
                                        let has_expired = v
                                            .get("cursor_expired")
                                            .and_then(|c| c.as_object())
                                            .is_some_and(|m| !m.is_empty());
                                        if !backpressure_overflow {
                                            if let Some(map) =
                                                v.get("cursors").and_then(|c| c.as_object())
                                            {
                                                let pairs: Vec<(String, String)> = map
                                                    .iter()
                                                    .filter_map(|(k, val)| {
                                                        val.as_str().map(|cur| {
                                                            (k.clone(), cur.to_string())
                                                        })
                                                    })
                                                    .collect();
                                                let last_idx = pairs.len().saturating_sub(1);
                                                for (idx, (k, cur)) in pairs.into_iter().enumerate() {
                                                    ready_emitted_cursor = true;
                                                    // If `cursor_expired` is also present in this `ready` frame,
                                                    // defer ID update until the final expired reset is delivered!
                                                    let ev_id_on_last =
                                                        if !has_expired && idx == last_idx {
                                                            frame_id_update.clone()
                                                        } else {
                                                            None
                                                        };
                                                    if !push_ordered(
                                                        tx,
                                                        &mut outbound,
                                                        cursors,
                                                        last_event_id,
                                                        PendingSseMsg {
                                                            msg: FeedMessage::CursorAdvance {
                                                                search_id: k.clone(),
                                                                cursor: cur.clone(),
                                                            },
                                                            cursor_update: Some((k, cur)),
                                                            event_id_update: ev_id_on_last,
                                                        },
                                                    ) {
                                                        return Ok(());
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(expired_map) = v
                                            .get("cursor_expired")
                                            .and_then(|c| c.as_object())
                                            .filter(|m| !m.is_empty())
                                        {
                                            let exp_pairs: Vec<(String, String)> = expired_map
                                                .iter()
                                                .map(|(sid, info)| {
                                                    (sid.clone(), resolve_expired_reset_cursor(info))
                                                })
                                                .collect();
                                            let last_exp_idx = exp_pairs.len().saturating_sub(1);
                                            let mut expired_ids =
                                                Vec::with_capacity(exp_pairs.len());
                                            for (idx, (sid, reset_cursor)) in
                                                exp_pairs.into_iter().enumerate()
                                            {
                                                if !push_ordered(
                                                    tx,
                                                    &mut outbound,
                                                    cursors,
                                                    last_event_id,
                                                    PendingSseMsg {
                                                        msg: FeedMessage::CursorAdvance {
                                                            search_id: sid.clone(),
                                                            cursor: reset_cursor.clone(),
                                                        },
                                                        cursor_update: Some((
                                                            sid.clone(),
                                                            reset_cursor,
                                                        )),
                                                        event_id_update: (idx == last_exp_idx)
                                                            .then_some(None),
                                                    },
                                                ) {
                                                    return Ok(());
                                                }
                                                expired_ids.push(sid);
                                            }
                                            expired_ids.sort();
                                            tracing::warn!(
                                                expired_search_ids = ?expired_ids,
                                                "SSE ready reported expired cursors; resetting and reconnecting"
                                            );
                                            while let Some(front) = outbound.pop_front() {
                                                tokio::select! {
                                                    _ = shutdown.changed() => {
                                                        if *shutdown.borrow() {
                                                            return Ok(());
                                                        }
                                                    }
                                                    res = tx.send(front.msg) => {
                                                        if res.is_err() {
                                                            return Ok(());
                                                        }
                                                        apply_delivery(
                                                            cursors,
                                                            last_event_id,
                                                            front.cursor_update,
                                                            front.event_id_update,
                                                        );
                                                    }
                                                }
                                            }
                                            return Ok(());
                                        }
                                    }
                                    // If `ready` had no cursor updates, apply its `id:` only in delivery order
                                    if !ready_emitted_cursor && !backpressure_overflow {
                                        if let Some(next_id) = frame_id_update {
                                            if outbound.is_empty() {
                                                *last_event_id = next_id;
                                            } else if let Some(last) = outbound.back_mut() {
                                                last.event_id_update = Some(next_id);
                                            }
                                        }
                                    }
                                    let _ = tx.try_send(FeedMessage::Heartbeat {
                                        transport: FeedTransport::Sse,
                                        at: received_at,
                                    });
                                }
                                "reconnect" => {
                                    // Flush all queued events BEFORE applying reconnect cursors and ID so
                                    // undelivered events are never dropped while advancing resume state!
                                    while let Some(front) = outbound.pop_front() {
                                        tokio::select! {
                                            _ = shutdown.changed() => {
                                                if *shutdown.borrow() {
                                                    return Ok(());
                                                }
                                            }
                                            res = tx.send(front.msg) => {
                                                if res.is_err() {
                                                    return Ok(());
                                                }
                                                apply_delivery(
                                                    cursors,
                                                    last_event_id,
                                                    front.cursor_update,
                                                    front.event_id_update,
                                                );
                                            }
                                        }
                                    }
                                    if !backpressure_overflow {
                                        if let Ok(v) = serde_json::from_str::<Value>(&data) {
                                            if let Some(map) =
                                                v.get("cursors").and_then(|c| c.as_object())
                                            {
                                                for (k, val) in map {
                                                    if let Some(cur) = val.as_str() {
                                                        let msg = FeedMessage::CursorAdvance {
                                                            search_id: k.clone(),
                                                            cursor: cur.to_string(),
                                                        };
                                                        tokio::select! {
                                                            _ = shutdown.changed() => {
                                                                if *shutdown.borrow() {
                                                                    return Ok(());
                                                                }
                                                            }
                                                            res = tx.send(msg) => {
                                                                if res.is_err() {
                                                                    return Ok(());
                                                                }
                                                                cursors.insert(k.clone(), cur.to_string());
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(next_id) = frame_id_update {
                                            *last_event_id = next_id;
                                        }
                                    }
                                    tracing::info!("SSE server requested graceful reconnect");
                                    return Ok(());
                                }
                                "cursor_expired" => {
                                    *last_event_id = None;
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
                                                    // If consumer is heavily backed up, stop buffering new items without
                                                    // advancing cursors/last_event_id, while continuing to read stream
                                                    // control/unauthorized frames immediately (R2-P1-02).
                                                    if backpressure_overflow
                                                        || outbound.len().saturating_add(2)
                                                            > MAX_SSE_OUTBOUND_QUEUE
                                                    {
                                                        backpressure_overflow = true;
                                                        continue;
                                                    }
                                                    // CRITICAL: Enqueue Event BEFORE CursorAdvance; only mutate
                                                    // `cursors` and `last_event_id` when delivered to `tx`!
                                                    let ev_id_for_event = if next_cursor.is_none() {
                                                        frame_id_update.clone()
                                                    } else {
                                                        None
                                                    };
                                                    if !push_ordered(
                                                        tx,
                                                        &mut outbound,
                                                        cursors,
                                                        last_event_id,
                                                        PendingSseMsg {
                                                            msg: FeedMessage::Event(ev),
                                                            cursor_update: None,
                                                            event_id_update: ev_id_for_event,
                                                        },
                                                    ) {
                                                        return Ok(());
                                                    }
                                                    if let Some(cur) = next_cursor {
                                                        if !push_ordered(
                                                            tx,
                                                            &mut outbound,
                                                            cursors,
                                                            last_event_id,
                                                            PendingSseMsg {
                                                                msg: FeedMessage::CursorAdvance {
                                                                    search_id: ev_search_id.clone(),
                                                                    cursor: cur.clone(),
                                                                },
                                                                cursor_update: Some((
                                                                    ev_search_id,
                                                                    cur,
                                                                )),
                                                                event_id_update: frame_id_update
                                                                    .clone(),
                                                            },
                                                        ) {
                                                            return Ok(());
                                                        }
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
    /// Standalone `id:` block with no event/data lines (including empty `id:\n\n` Last-Event-ID reset).
    IdUpdate(String),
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
    data_bytes: usize,
}

impl SseFrameParser {
    pub fn feed_line(&mut self, line: &str) -> Option<SseFrame> {
        self.feed_line_checked(line).ok().flatten()
    }

    /// Parses one SSE line while enforcing the cumulative `MAX_SSE_LINE_BYTES` (1 MiB) event cap.
    pub fn feed_line_checked(&mut self, line: &str) -> Result<Option<SseFrame>, FeedError> {
        if line.is_empty() {
            // ALWAYS clear `id`, `event_type`, and byte counter on blank lines so stale state never leaks
            let ev_type = self.event_type.take();
            let id = self.id.take();
            self.data_bytes = 0;
            if self.data_lines.is_empty() && ev_type.is_none() {
                return Ok(id.map(SseFrame::IdUpdate));
            }
            let data = self.data_lines.join("\n");
            self.data_lines.clear();
            return Ok(Some(SseFrame::Event {
                event_type: ev_type,
                data,
                id,
            }));
        }
        if let Some(comment) = line.strip_prefix(':') {
            return Ok(Some(SseFrame::Comment(comment.trim().to_string())));
        }
        let (field, raw_value) = match line.split_once(':') {
            Some((k, v)) => (k, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = Some(raw_value.to_string()),
            "data" => {
                let added = raw_value.len().saturating_add(1);
                let next_bytes = self.data_bytes.saturating_add(added);
                if next_bytes > MAX_SSE_LINE_BYTES {
                    self.event_type = None;
                    self.id = None;
                    self.data_lines.clear();
                    self.data_bytes = 0;
                    return Err(FeedError::SchemaInvalid(
                        "sse_event_exceeded_1mib_cap".to_string(),
                    ));
                }
                self.data_bytes = next_bytes;
                self.data_lines.push(raw_value.to_string());
            }
            "id" if !raw_value.contains('\0') => self.id = Some(raw_value.to_string()),
            _ => {}
        }
        Ok(None)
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
        // Standalone `id:` emits IdUpdate and is cleared so it never leaks to the next event frame
        assert_eq!(p.feed_line("id: stale-999"), None);
        assert_eq!(
            p.feed_line(""),
            Some(SseFrame::IdUpdate("stale-999".to_string()))
        );
        // Standalone empty `id:` emits IdUpdate("") to reset Last-Event-ID per WHATWG spec (R2-P2-08)
        assert_eq!(p.feed_line("id:"), None);
        assert_eq!(p.feed_line(""), Some(SseFrame::IdUpdate(String::new())));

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
