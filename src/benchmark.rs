//! Built-in local synthetic HFT benchmark (`--benchmark`).
//!
//! Spins up a real local loopback Mock SSE Server + Mock CDP WebSocket Server
//! and runs the complete Rust pipeline (`SseFeedClient` -> `CompiledEngine` ->
//! `Store` (SQLite WAL) -> `WarmTabPool` -> `CdpExecutionEngine` -> `Orchestrator`)
//! in both `FastHold` and `TurboAutoPay` modes, reporting true p50/p95/p99 latency!

use crate::cdp::client::CdpClient;
use crate::cdp::executor::CdpExecutionEngine;
use crate::cdp::probes::probe_fingerprint;
use crate::cdp::tab_pool::WarmTabPool;
use crate::config::{
    AppConfig, BrowserConfig, ExecutionMode, FeedConfig, PurchaseConfig, StorageConfig, UiConfig,
    WebhookRxConfig,
};
use crate::engine::Orchestrator;
use crate::feed::sse::SseFeedClient;
use crate::feed::FeedMessage;
use crate::markets::{get_market, DoctorPass, MarketRegistry, TOOL_VERSION};
use crate::rules::{CompiledEngine, RuleDef, RulesConfig};
use crate::store::{LatencySummary, Store};
use axum::response::sse::{Event, Sse};
use axum::routing::get;
use axum::Router;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

/// Spawns a local loopback Mock CDP WebSocket server implementing all CDP methods
/// used by `WarmTabPool` and `CdpExecutionEngine`.
pub async fn spawn_mock_cdp_server(
    sim_checkout_delay_ms: u64,
    price_minor: i64,
    postage_minor: i64,
    fee_minor: i64,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock CDP");
    let addr: SocketAddr = listener.local_addr().unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", addr.port());

    let handle = tokio::spawn(async move {
        let next_tid = Arc::new(AtomicU64::new(1));
        while let Ok((stream, _)) = listener.accept().await {
            let tid_gen = Arc::clone(&next_tid);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                    return;
                };
                let (mut sink, mut read) = ws.split();
                // Track per-session URL + page phase ("home", "listing", "checkout", "paid")
                let mut target_urls: HashMap<String, String> = HashMap::new();
                let mut session_urls: HashMap<String, String> = HashMap::new();
                let mut session_phase: HashMap<String, String> = HashMap::new();
                let mut session_item: HashMap<String, String> = HashMap::new();

                while let Some(Ok(msg)) = read.next().await {
                    let text = match msg {
                        Message::Text(t) => t.to_string(),
                        Message::Close(_) => break,
                        _ => continue,
                    };
                    let Ok(req) = serde_json::from_str::<Value>(&text) else {
                        continue;
                    };
                    let id = req.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
                    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let sid = req
                        .get("sessionId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);

                    let result = match method {
                        "Target.createTarget" => {
                            let n = tid_gen.fetch_add(1, Ordering::Relaxed);
                            let tid = format!("target-{n}");
                            if let Some(u) = params.get("url").and_then(|v| v.as_str()) {
                                if !u.is_empty() && u != "about:blank" {
                                    target_urls.insert(tid.clone(), u.to_string());
                                }
                            }
                            json!({ "targetId": tid })
                        }
                        "Target.attachToTarget" => {
                            let tid = params
                                .get("targetId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("t");
                            let s = format!("sess-{tid}");
                            let initial_url = target_urls
                                .get(tid)
                                .cloned()
                                .unwrap_or_else(|| "https://www.vinted.co.uk/".to_string());
                            if let Some(iid) = crate::markets::extract_listing_id(&initial_url) {
                                session_item.insert(s.clone(), iid);
                                session_phase.insert(s.clone(), "listing".to_string());
                            } else {
                                session_phase.insert(s.clone(), "home".to_string());
                            }
                            session_urls.insert(s.clone(), initial_url);
                            json!({ "sessionId": s })
                        }
                        "Page.enable"
                        | "Network.enable"
                        | "Network.setBlockedURLs"
                        | "Target.activateTarget"
                        | "Target.closeTarget"
                        | "Target.setDiscoverTargets" => json!({}),
                        "Page.navigate" => {
                            let url = params
                                .get("url")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            if let Some(iid) = crate::markets::extract_listing_id(&url) {
                                session_item.insert(sid.clone(), iid);
                                session_phase.insert(sid.clone(), "listing".to_string());
                            }
                            session_urls.insert(sid.clone(), url);
                            json!({ "frameId": "main-frame" })
                        }
                        "Input.dispatchMouseEvent" => {
                            let ev_type = params.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            if ev_type == "mouseReleased" {
                                if sim_checkout_delay_ms > 0 {
                                    tokio::time::sleep(std::time::Duration::from_millis(
                                        sim_checkout_delay_ms,
                                    ))
                                    .await;
                                }
                                let phase = session_phase
                                    .get(&sid)
                                    .cloned()
                                    .unwrap_or_else(|| "listing".to_string());
                                if phase == "listing" {
                                    session_phase.insert(sid.clone(), "checkout".to_string());
                                    let iid = session_item
                                        .get(&sid)
                                        .cloned()
                                        .unwrap_or_else(|| "1001".to_string());
                                    session_urls.insert(
                                        sid.clone(),
                                        format!("https://www.vinted.co.uk/checkout?item_id={iid}"),
                                    );
                                } else if phase == "checkout" {
                                    session_phase.insert(sid.clone(), "paid".to_string());
                                    session_urls.insert(
                                        sid.clone(),
                                        "https://www.vinted.co.uk/orders/ORD-999123".to_string(),
                                    );
                                }
                            }
                            json!({})
                        }
                        "Runtime.evaluate" => {
                            let expr = params
                                .get("expression")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let url = session_urls
                                .get(&sid)
                                .cloned()
                                .unwrap_or_else(|| "https://www.vinted.co.uk/".to_string());
                            let iid = session_item
                                .get(&sid)
                                .cloned()
                                .unwrap_or_else(|| "1001".to_string());
                            let phase = session_phase
                                .get(&sid)
                                .cloned()
                                .unwrap_or_else(|| "listing".to_string());
                            let total_minor = price_minor + postage_minor + fee_minor;

                            let val = if expr.contains("price_candidates") {
                                json!({
                                    "url_before": url,
                                    "url_after": url,
                                    "ready_state": "complete",
                                    "page_state": "normal",
                                    "title": "Arc'teryx Beta Jacket",
                                    "available": true,
                                    "price_candidates": [{
                                        "text": format!("£{:.2}", price_minor as f64 / 100.0),
                                        "amount_attr": null,
                                        "currency_attr": null
                                    }],
                                    "buy_buttons": [{
                                        "label": "Buy now",
                                        "enabled": true,
                                        "x": 640.0,
                                        "y": 420.0,
                                        "in_viewport": true,
                                        "hit_ok": true
                                    }]
                                })
                            } else if expr.contains("area_options") {
                                json!({
                                    "url_before": url,
                                    "url_after": url,
                                    "ready_state": "complete",
                                    "page_state": "normal",
                                    "setup_required": false,
                                    "item_links": [{
                                        "href": format!("/items/{iid}-arcteryx-jacket"),
                                        "text": "Arc'teryx Beta Jacket"
                                    }],
                                    "item_links_too_many": false,
                                    "item_title": "Arc'teryx Beta Jacket",
                                    "total": { "text": format!("£{:.2}", total_minor as f64 / 100.0), "amount_attr": null, "currency_attr": null },
                                    "postage": { "text": format!("£{:.2}", postage_minor as f64 / 100.0), "amount_attr": null, "currency_attr": null },
                                    "fee": { "text": format!("£{:.2}", fee_minor as f64 / 100.0), "amount_attr": null, "currency_attr": null },
                                    "area_options": {
                                        "too_many": false,
                                        "items": [{ "checked": true, "label": "Bank card Use a credit or debit card" }]
                                    },
                                    "page_options": {
                                        "too_many": false,
                                        "items": [{ "checked": true, "label": "Bank card Use a credit or debit card" }]
                                    },
                                    "extras": {
                                        "too_many": false,
                                        "items": [{ "checked": false, "label": "Use balance" }]
                                    },
                                    "balances": { "too_many": false, "texts": ["£0.00"], "has_nonzero": false },
                                    "unknown_controls_count": 0,
                                    "unknown_controls_too_many": false,
                                    "pay_buttons": [{
                                        "label": "Pay",
                                        "enabled": true,
                                        "x": 640.0,
                                        "y": 680.0,
                                        "in_viewport": true,
                                        "hit_ok": true
                                    }]
                                })
                            } else {
                                json!({
                                    "url": url,
                                    "state": if phase == "paid" { "success" } else { "unknown" },
                                    "order_id": if phase == "paid" { Some(format!("ORD-{iid}")) } else { None },
                                    "item_ids": if phase == "paid" { vec![iid] } else { vec![] }
                                })
                            };
                            json!({ "result": { "type": "object", "value": val } })
                        }
                        _ => json!({}),
                    };

                    let resp = json!({ "id": id, "result": result });
                    if sink.send(Message::Text(resp.to_string().into())).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (ws_url, handle)
}

/// Spawns a local loopback Mock SSE Server that emits `count` valid Vinted item events.
pub async fn spawn_mock_sse_server(
    count: usize,
    base_item_id: u64,
    price_minor: i64,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/api/v1/integrations/events/stream",
        get(move || async move {
            let stream = async_stream_events(count, base_item_id, price_minor);
            Sse::new(stream)
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock SSE");
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base_url, handle)
}

fn async_stream_events(
    count: usize,
    base_item_id: u64,
    price_minor: i64,
) -> impl futures_util::Stream<Item = Result<Event, Infallible>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);
    tokio::spawn(async move {
        let _ = tx
            .send(Ok(Event::default()
                .event("ready")
                .data(r#"{"cursors":{"42":"0-0"}}"#)))
            .await;
        for i in 0..count {
            // Pace drops slightly (5 ms) so each item measures true live SSE-arrival ->
            // execution latency without artificial all-at-once head-of-line queueing.
            if i > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let item_id = base_item_id + i as u64;
            let now = Utc::now().to_rfc3339();
            let payload = json!({
                "schema_version": 2,
                "event_id": format!("bench-evt-{item_id}"),
                "search_id": "42",
                "market": "UK",
                "currency": "GBP",
                "detected_at": now,
                "cursor": format!("1700000000000-{i}"),
                "items": [{
                    "item_id": item_id.to_string(),
                    "market": "UK",
                    "currency": "GBP",
                    "url": format!("https://www.vinted.co.uk/items/{item_id}-arcteryx-jacket"),
                    "title": "Arc'teryx Beta Jacket Gore-Tex",
                    "price_minor": price_minor,
                    "brand": "Arc'teryx",
                    "size": "M / 38 / 10",
                    "condition": "Very good",
                    "pre_alert": i % 2 == 0
                }]
            });
            if tx
                .send(Ok(Event::default()
                    .event("item")
                    .id(format!("1700000000000-{i}"))
                    .data(payload.to_string())))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

#[derive(Debug, Clone)]
pub struct BenchmarkOutput {
    pub mode: ExecutionMode,
    pub iterations: usize,
    pub completed: usize,
    pub summary: LatencySummary,
}

/// Runs an end-to-end synthetic HFT benchmark (local SSE -> Rust SSE client ->
/// Pre-compiled Rule Engine -> SQLite WAL -> Warm Tab Pool -> Raw CDP WS -> Orchestrator).
pub async fn run_synthetic_benchmark(
    mode: ExecutionMode,
    iterations: usize,
) -> anyhow::Result<BenchmarkOutput> {
    let price_minor = 2_000;
    let postage_minor = 299;
    let fee_minor = 170;

    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, price_minor, postage_minor, fee_minor).await;
    let (sse_base, sse_srv) = spawn_mock_sse_server(iterations, 900_000, price_minor).await;

    let cdp = CdpClient::connect(&ws_url).await?;
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 3, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory()?;
    let uk = get_market("UK").unwrap();

    let mut searches = HashMap::new();
    searches.insert(
        "42".to_string(),
        RuleDef {
            brands: vec!["Arc'teryx".to_string()],
            sizes: vec!["M".to_string()],
            conditions: vec!["Very good".to_string()],
            title_include_any: vec!["jacket".to_string()],
            title_exclude_all: vec!["replica".to_string()],
            min_price_minor: Some(500),
            max_price_minor: Some(4_500),
            currency: Some("GBP".to_string()),
            ..Default::default()
        },
    );

    let cfg = AppConfig {
        feed: FeedConfig {
            base_url: sse_base.clone(),
            bearer_token: "bench-token-123456".to_string(),
            sse_path: "/api/v1/integrations/events/stream".to_string(),
            batch_path: "/api/v1/integrations/events/batch".to_string(),
            discovery_path: "/api/v1/integrations/discovery/v2".to_string(),
            reselling_import_path: "/api/v1/integrations/reselling/orders/import".to_string(),
            enable_reselling_export: false,
            long_poll_seconds: 1,
            discovery_refresh_seconds: 60,
            search_allowlist: vec![],
            webhook_rx: WebhookRxConfig::default(),
        },
        purchase: PurchaseConfig {
            markets: vec!["UK".to_string()],
            mode,
            max_item_price_minor: 5_000,
            max_checkout_total_minor: 6_500,
            max_daily_spend_minor: 250_000,
            max_daily_count: 20,
            max_hourly_checkouts: 60,
            min_seconds_between_attempts: 0,
            max_consecutive_failures: 50,
            max_event_age_ms: 120_000,
            arm_duration_seconds: 1_800,
            max_active_holds: 20,
            hold_ttl_seconds: 0,
            hide_reposts_window_seconds: 0,
            enable_auto_submit: mode == ExecutionMode::TurboAutoPay,
            enable_direct_session: false,
            rules: RulesConfig {
                defaults: RuleDef::default(),
                searches,
            },
            market_labels: HashMap::new(),
        },
        browser: BrowserConfig {
            nav_timeout_ms: 2_000,
            ..Default::default()
        },
        ui: UiConfig::default(),
        storage: StorageConfig::default(),
    };

    store.record_doctor_pass_for_profile(
        &cfg.doctor_profile_key(),
        &DoctorPass {
            market: "UK".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            probe_fingerprint: probe_fingerprint().to_string(),
            labels_hash: uk.labels_hash(),
            hold_passed: true,
            pay_passed: true,
            verified_at: Utc::now().to_rfc3339(),
        },
    )?;

    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry)?;
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 500, 1_000));
    let orch = Orchestrator::new(cfg, registry, compiled, store.clone(), executor);

    let phrase = if mode == ExecutionMode::TurboAutoPay {
        Some("PAY")
    } else {
        None
    };
    orch.arm(mode, Some(600), phrase)
        .map_err(|e| anyhow::anyhow!("arm failed: {e}"))?;

    let sse_client =
        SseFeedClient::new(&sse_base, "bench-token-123456", "/api/v1/integrations/events/stream")?;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<FeedMessage>(256);
    let (_shut_tx, mut shut_rx) = tokio::sync::watch::channel(false);

    let sse_task = tokio::spawn(async move {
        let mut cursors = HashMap::new();
        let mut last_event_id = None;
        let _ = sse_client
            .stream_once(&[42], &mut cursors, &mut last_event_id, &tx, &mut shut_rx)
            .await;
    });

    let mut completed = 0usize;
    while let Some(msg) = rx.recv().await {
        if let FeedMessage::Event(ev) = msg {
            let reps = orch.process_feed_event(ev).await;
            completed += reps.len();
        }
    }
    let _ = sse_task.await;
    sse_srv.abort();
    cdp_srv.abort();

    let summary = store.latency_summary(iterations.max(100))?;
    Ok(BenchmarkOutput {
        mode,
        iterations,
        completed,
        summary,
    })
}

pub fn print_benchmark_table(out: &BenchmarkOutput) {
    println!(
        "\n=== Magpie v2 Synthetic HFT Benchmark [mode={}, iterations={}, executed={}] ===",
        out.mode.as_str(),
        out.iterations,
        out.completed
    );
    println!(
        "{:<28} {:>6} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "STAGE", "COUNT", "MIN (ms)", "p50 (ms)", "p95 (ms)", "p99 (ms)", "MAX (ms)"
    );
    println!("{}", "-".repeat(90));
    for s in &out.summary.stages {
        if s.count == 0 {
            continue;
        }
        println!(
            "{:<28} {:>6} {:>10.3} {:>10.3} {:>10.3} {:>10.3} {:>10.3}",
            s.stage, s.count, s.min_ms, s.p50_ms, s.p95_ms, s.p99_ms, s.max_ms
        );
    }
}
