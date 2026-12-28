//! End-to-end integration & P0/P1 adversarial audit regression test suite for Magpie v2.

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use magpie_v2::benchmark::{run_synthetic_benchmark, spawn_mock_cdp_server};
use magpie_v2::cdp::client::{CdpClient, CdpError};
use magpie_v2::cdp::direct_session::{
    save_direct_session_contract, DirectSessionContract, DirectSessionEngine,
};
use magpie_v2::cdp::executor::CdpExecutionEngine;
use magpie_v2::cdp::probes::{
    probe_fingerprint, verify_checkout_probe, verify_listing_probe, ProbeFailure, RawBalanceGroup,
    RawButton, RawCheckoutProbe, RawItemLink, RawListingProbe, RawMoneyCandidate, RawOptionGroup,
    RawOptionItem,
};
use magpie_v2::cdp::tab_pool::WarmTabPool;
use magpie_v2::cdp::{ExecutionEngine, ExecutionOutcome};
use magpie_v2::config::{
    AppConfig, BrowserConfig, ExecutionMode, FeedConfig, PurchaseConfig, StorageConfig, UiConfig,
    WebhookRxConfig,
};
use magpie_v2::engine::Orchestrator;
use magpie_v2::feed::sse::SseFeedClient;
use magpie_v2::feed::webhook_rx::{webhook_router, WebhookRxState};
use magpie_v2::feed::{
    normalize_feed_event, now_us, run_feed_with_fallback, run_feed_with_sync, FeedError,
    FeedMessage, FeedTransport,
};
use magpie_v2::markets::{
    decimal_to_minor, get_market, parse_money, DoctorPass, MarketRegistry, COMMA_FORMAT,
    POINT_FORMAT, TOOL_VERSION,
};
use magpie_v2::rules::{CompiledEngine, MatchInput, MatchScratch, RuleDef, RuleReason, RulesConfig};
use magpie_v2::store::{utc_day_key, AttemptState, Store, StoreError};
use magpie_v2::ui::ui_router_with_port;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

fn make_test_config(mode: ExecutionMode, enable_auto_submit: bool) -> AppConfig {
    let mut searches = HashMap::new();
    searches.insert(
        "42".to_string(),
        RuleDef {
            brands: vec!["Arc'teryx".to_string(), "Patagonia".to_string()],
            sizes: vec!["M".to_string(), "L".to_string()],
            conditions: vec!["Very good".to_string()],
            title_include_any: vec!["jacket".to_string(), "fleece".to_string()],
            title_exclude_all: vec!["fake".to_string(), "replica".to_string()],
            min_price_minor: Some(500),
            max_price_minor: Some(4_500),
            currency: Some("GBP".to_string()),
            ..Default::default()
        },
    );
    AppConfig {
        feed: FeedConfig {
            base_url: "http://127.0.0.1:18080".to_string(),
            bearer_token: "test_bearer_token_123456".to_string(),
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
            max_daily_spend_minor: 20_000,
            max_daily_count: 5,
            max_hourly_checkouts: 10,
            min_seconds_between_attempts: 0,
            max_consecutive_failures: 3,
            max_event_age_ms: 120_000,
            arm_duration_seconds: 1_800,
            max_active_holds: 6,
            hold_ttl_seconds: 300,
            hide_reposts_window_seconds: 0,
            enable_auto_submit,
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
    }
}

fn record_uk_doctor_pass(store: &Store) {
    let uk = get_market("UK").unwrap();
    store
        .record_doctor_pass(&DoctorPass {
            market: "UK".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            probe_fingerprint: probe_fingerprint().to_string(),
            labels_hash: uk.labels_hash(),
            hold_passed: true,
            pay_passed: true,
            verified_at: Utc::now().to_rfc3339(),
        })
        .unwrap();
}

fn sample_event_for_search(
    search_id: &str,
    item_id: &str,
    price_minor: i64,
    url_override: Option<&str>,
) -> magpie_v2::feed::FeedEvent {
    let now = Utc::now();
    let url = url_override
        .map(String::from)
        .unwrap_or_else(|| format!("https://www.vinted.co.uk/items/{item_id}-arcteryx-jacket"));
    let raw = json!({
        "schema_version": 2,
        "event_id": format!("evt-{search_id}-{item_id}"),
        "search_id": search_id,
        "market": "UK",
        "currency": "GBP",
        "detected_at": now.to_rfc3339(),
        "items": [{
            "item_id": item_id,
            "market": "UK",
            "currency": "GBP",
            "url": url,
            "title": "Arc'teryx Beta Jacket",
            "price_minor": price_minor,
            "brand": "Arc'teryx",
            "size": "M / 38 / 10",
            "condition": "Very good",
            "pre_alert": true
        }]
    });
    normalize_feed_event(&raw, FeedTransport::Sse, now, now_us()).unwrap()
}

fn sample_event(item_id: &str, price_minor: i64) -> magpie_v2::feed::FeedEvent {
    sample_event_for_search("42", item_id, price_minor, None)
}

/// 1. Rule engine throughput (< 50 µs/item) + market-currency desync rejection (P1 #8).
#[test]
fn rule_engine_throughput_under_50_us_and_rejects_currency_desync() {
    let mut cfg = make_test_config(ExecutionMode::FastHold, false);
    cfg.purchase.markets = vec!["UK".to_string(), "FR".to_string()];
    let registry = cfg.build_market_registry().unwrap();
    let engine = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let now = Utc::now();
    let mut scratch = MatchScratch::with_capacity(128);

    let input = MatchInput {
        search_id: "42",
        market: "UK",
        currency: "GBP",
        title: "Arc'teryx Beta AR Gore-Tex Jacket",
        price_minor: Some(3_400),
        brand: Some("Arc'teryx"),
        size: Some("M / 38 / 10"),
        condition: Some("Very good"),
        condition_code: None,
        seller_id: Some("1001"),
        seller_login: Some("trusted_seller"),
        seller_feedback_count: Some(25),
        seller_rating: Some(4.9),
        estimated_total_minor: None,
        is_pre_alert: true,
        detected_at: now,
    };

    // Market <-> currency desync (UK market claiming EUR) MUST be rejected!
    let desync = MatchInput {
        search_id: "99",
        market: "UK",
        currency: "EUR",
        ..input
    };
    let res_desync = engine.evaluate(&desync, now, &mut scratch);
    assert!(!res_desync.matched);
    assert!(res_desync.reasons.contains(&RuleReason::CurrencyMismatch));

    let n = 20_000u32;
    let t0 = Instant::now();
    let mut hits = 0u32;
    for _ in 0..n {
        if engine.evaluate(&input, now, &mut scratch).matched {
            hits += 1;
        }
    }
    let avg_us = t0.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(n);
    assert_eq!(hits, n);
    assert!(avg_us < 50.0, "Expected < 50 µs/item, measured {avg_us:.2} µs/item");
}

/// 2. Financial invariants: sum mismatch, masked/pre-mask Vinted balance, daily/hourly caps,
///    atomic CAS click-once, cross-search dedup, Panic stop, and 429 cooldown (P0 #1, #2, #6, #7).
#[tokio::test]
async fn financial_invariants_sum_balance_caps_cas_panic_and_429() {
    let uk = get_market("UK").unwrap();
    let base_probe = RawCheckoutProbe {
        url_before: "https://www.vinted.co.uk/checkout?id=1".to_string(),
        url_after: "https://www.vinted.co.uk/checkout?id=1".to_string(),
        ready_state: "complete".to_string(),
        page_state: "normal".to_string(),
        setup_required: false,
        item_links: vec![RawItemLink {
            href: "/items/555001-jacket".to_string(),
            text: "Arc'teryx Jacket".to_string(),
        }],
        item_links_too_many: false,
        item_title: "Arc'teryx Jacket".to_string(),
        total: Some(RawMoneyCandidate {
            text: "£24.69".to_string(),
            amount_attr: None,
            currency_attr: None,
        }),
        postage: Some(RawMoneyCandidate {
            text: "£2.99".to_string(),
            amount_attr: None,
            currency_attr: None,
        }),
        fee: Some(RawMoneyCandidate {
            text: "£1.70".to_string(),
            amount_attr: None,
            currency_attr: None,
        }),
        area_options: RawOptionGroup {
            too_many: false,
            items: vec![RawOptionItem {
                checked: Some(true),
                label: "Bank card Use a credit or debit card".to_string(),
            }],
        },
        page_options: RawOptionGroup {
            too_many: false,
            items: vec![RawOptionItem {
                checked: Some(true),
                label: "Bank card Use a credit or debit card".to_string(),
            }],
        },
        extras: RawOptionGroup {
            too_many: false,
            items: vec![],
        },
        balances: RawBalanceGroup {
            too_many: false,
            texts: vec!["£0.00".to_string()],
            has_nonzero: false,
        },
        unknown_controls_count: 0,
        unknown_controls_too_many: false,
        pay_buttons: vec![RawButton {
            label: "Pay".to_string(),
            enabled: true,
            x: 500.0,
            y: 600.0,
            in_viewport: true,
            hit_ok: true,
        }],
    };
    assert!(verify_checkout_probe(&base_probe, uk, "555001", 2_000, 6_500, true).is_ok());

    let mut mismatch = base_probe.clone();
    mismatch.total.as_mut().unwrap().text = "£25.00".to_string();
    assert_eq!(
        verify_checkout_probe(&mismatch, uk, "555001", 2_000, 6_500, true).unwrap_err(),
        ProbeFailure::Refused("checkout_parts_do_not_add_up")
    );

    // Masked balance "£****" and pre-mask has_nonzero BOTH refuse
    let mut masked_balance = base_probe.clone();
    masked_balance.balances.texts = vec!["£****".to_string()];
    assert_eq!(
        verify_checkout_probe(&masked_balance, uk, "555001", 2_000, 6_500, true).unwrap_err(),
        ProbeFailure::Refused("payment_balance_in_use")
    );

    // Listing probe hit-test & viewport checks (P0 #7)
    let bad_listing = RawListingProbe {
        url_before: "https://www.vinted.co.uk/items/555001".to_string(),
        url_after: "https://www.vinted.co.uk/items/555001".to_string(),
        ready_state: "complete".to_string(),
        page_state: "normal".to_string(),
        title: "Jacket".to_string(),
        available: Some(true),
        price_candidates: vec![RawMoneyCandidate {
            text: "£20.00".to_string(),
            amount_attr: None,
            currency_attr: None,
        }],
        buy_buttons: vec![RawButton {
            label: "Buy now".to_string(),
            enabled: true,
            x: 500.0,
            y: 400.0,
            in_viewport: true,
            hit_ok: false,
        }],
    };
    assert_eq!(
        verify_listing_probe(&bad_listing, uk, "555001", 2_000).unwrap_err(),
        ProbeFailure::Refused("buy_button_occluded")
    );

    // Atomic CAS + Cross-search duplicate (market, item_id) guard
    let store = Store::open_in_memory().unwrap();
    let day = utc_day_key(Utc::now());
    let (ik, _) = store
        .record_feed_item(
            "e1", "42", "UK", "GBP", &Utc::now().to_rfc3339(), &Utc::now().to_rfc3339(),
            "555001", "https://www.vinted.co.uk/items/555001", "Jacket", 2_000, false, "{}", "{}",
        )
        .unwrap();
    let aid = store
        .create_attempt(
            &ik, "e1", "42", "555001", "UK", "GBP", "Jacket",
            "https://www.vinted.co.uk/items/555001", "turbo_auto_pay", AttemptState::Held, None, None, 2_000,
        )
        .unwrap();
    assert!(store.claim_pay_click(&aid, &day, "GBP", 2_469, 3_000, 2).is_ok());
    assert!(matches!(
        store.claim_pay_click(&aid, &day, "GBP", 2_469, 3_000, 2),
        Err(StoreError::AlreadyClaimed(_))
    ));

    // Orchestrator: Panic, 429 cooldown, Cross-search dedup, and Hourly cap
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 2, true);
    tab_pool.warm_all().await;

    let mut cfg = make_test_config(ExecutionMode::TurboAutoPay, true);
    cfg.purchase.max_hourly_checkouts = 2;
    let store2 = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store2);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store2.clone(), executor);

    // TurboAutoPay without PAY phrase fails closed
    assert!(orch.arm(ExecutionMode::TurboAutoPay, Some(60), None).is_err());
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();
    let epoch_before = orch.current_arm_epoch();

    // Switching out of TurboAutoPay clears pay_phrase_confirmed (P0 #6)
    orch.set_mode(ExecutionMode::FastHold).unwrap();
    orch.set_mode(ExecutionMode::TurboAutoPay).unwrap();
    assert!(!orch.snapshot().armed, "Re-entering TurboAutoPay must require re-arming with PAY phrase");

    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();
    assert!(orch.current_arm_epoch() > epoch_before);

    // Panic stop blocks immediately
    orch.trigger_panic("test_emergency");
    let reps_panic = orch.process_feed_event(sample_event("700001", 2_000)).await;
    assert!(reps_panic.is_empty());
    assert_eq!(store2.list_recent_attempts(5).unwrap()[0].reason.as_deref(), Some("panic_stop_active"));

    // Clear panic, re-arm, trigger 429 cooldown
    orch.clear_panic();
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();
    orch.record_vinted_rate_limit(120, "x-envoy-ratelimited");
    let reps_429 = orch.process_feed_event(sample_event("700002", 2_000)).await;
    assert!(reps_429.is_empty());
    assert_eq!(store2.list_recent_attempts(5).unwrap()[0].reason.as_deref(), Some("vinted_rate_limit_cooldown"));

    // Clear cooldown -> 1st item succeeds, SAME item from another search ("99") is deduplicated BEFORE checkout!
    store2.clear_rate_limit_cooldown().unwrap();
    let reps_ok = orch.process_feed_event(sample_event("700003", 2_000)).await;
    assert_eq!(reps_ok.len(), 1);
    assert_eq!(reps_ok[0].outcome, ExecutionOutcome::SubmittedConfirmed);

    let reps_dup_search = orch
        .process_feed_event(sample_event_for_search("99", "700003", 2_000, None))
        .await;
    assert!(reps_dup_search.is_empty(), "Cross-search duplicate item MUST be skipped before checkout");
    assert_eq!(
        store2.list_recent_attempts(5).unwrap()[0].reason.as_deref(),
        Some("duplicate_item_across_searches")
    );

    // 2nd distinct item succeeds, 3rd hits hourly cap (max_hourly_checkouts = 2)
    let reps_ok2 = orch.process_feed_event(sample_event("700004", 2_000)).await;
    assert_eq!(reps_ok2.len(), 1);
    let reps_hourly = orch.process_feed_event(sample_event("700005", 2_000)).await;
    assert!(reps_hourly.is_empty());
    assert_eq!(
        store2.list_recent_attempts(5).unwrap()[0].reason.as_deref(),
        Some("hourly_checkout_limit_reached")
    );

    cdp_srv.abort();
}

/// 3. P0 #3 regression: European comma decimals, 100x misparse prevention, negative prices, attr mismatch.
#[test]
fn p0_european_price_parsing_and_negative_rejection() {
    // Feed normalization with European comma string "12,50" -> 1250 minor (NEVER 125_000!)
    let now = Utc::now();
    let raw_eu = json!({
        "schema_version": 2,
        "event_id": "eu-1",
        "search_id": "42",
        "market": "FR",
        "currency": "EUR",
        "detected_at": now.to_rfc3339(),
        "items": [{
            "item_id": "44001",
            "url": "https://www.vinted.fr/items/44001-veste",
            "title": "Veste abîmée",
            "price": "12,50"
        }]
    });
    let ev = normalize_feed_event(&raw_eu, FeedTransport::Sse, now, now_us()).unwrap();
    assert_eq!(ev.items[0].price_minor, 1250);

    // Negative feed price fails closed
    let raw_neg = json!({
        "schema_version": 2,
        "event_id": "eu-neg",
        "search_id": "42",
        "market": "FR",
        "currency": "EUR",
        "detected_at": now.to_rfc3339(),
        "items": [{
            "item_id": "44002",
            "url": "https://www.vinted.fr/items/44002-veste",
            "title": "Veste",
            "price": "-12,50"
        }]
    });
    assert!(normalize_feed_event(&raw_neg, FeedTransport::Sse, now, now_us()).is_err());

    assert_eq!(decimal_to_minor("12,50"), Some(1250));
    assert_eq!(decimal_to_minor("−12,50"), None);
    assert_eq!(parse_money("12.50 €", None, None, Some(COMMA_FORMAT), Some("EUR")), None);
    assert_eq!(parse_money("£12,50", None, None, Some(POINT_FORMAT), Some("GBP")), None);
    assert_eq!(parse_money("£20.00", Some("12.50"), None, Some(POINT_FORMAT), Some("GBP")), None);
}

/// 4. P0 #4 regression: Control UI Host (DNS rebinding), Origin (CSRF), X-Magpie-UI-Token, XSS-free HTML.
#[tokio::test]
async fn control_ui_blocks_dns_rebinding_csrf_unauthenticated_api_and_xss() {
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 1, true);
    let store = Store::open_in_memory().unwrap();
    let cfg = make_test_config(ExecutionMode::FastHold, false);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor: Arc<dyn ExecutionEngine> = Arc::new(CdpExecutionEngine::new(cdp, tab_pool));
    let orch = Orchestrator::new(cfg, registry, compiled, store, executor);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (router, ui_token) = ui_router_with_port(orch, Some(addr.port()));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let http = reqwest::Client::new();

    // 1. Non-loopback Host header (DNS rebinding) -> 403 Forbidden
    let r_rebind = http
        .get(format!("{base}/api/status"))
        .header("Host", format!("attacker.evil:{}", addr.port()))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r_rebind.status(), StatusCode::FORBIDDEN);

    // 2. Foreign Origin header (CSRF) -> 403 Forbidden
    let r_csrf = http
        .post(format!("{base}/api/panic"))
        .header("Origin", "https://evil.example")
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r_csrf.status(), StatusCode::FORBIDDEN);

    // 3. Missing or wrong X-Magpie-UI-Token -> 401 Unauthorized
    let r_no_tok = http.get(format!("{base}/api/status")).send().await.unwrap();
    assert_eq!(r_no_tok.status(), StatusCode::UNAUTHORIZED);

    let r_bad_tok = http
        .post(format!("{base}/api/panic"))
        .header("X-Magpie-UI-Token", "wrong_token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_tok.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid token + loopback Host/Origin -> 200 OK
    let st: Value = http
        .get(format!("{base}/api/status"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(st["panic_active"], false);

    let p: Value = http
        .post(format!("{base}/api/panic"))
        .header("Origin", &base)
        .header("X-Magpie-UI-Token", &ui_token)
        .json(&json!({"reason": "ui_test"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p["panic_active"], true);

    // 5. HTML embeds token safely with ZERO innerHTML or inline onclick handlers
    let html = http.get(format!("{base}/")).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("STOP EVERYTHING"));
    assert!(html.contains(&ui_token));
    assert!(!html.contains("innerHTML"), "UI HTML must not use innerHTML");
    assert!(!html.contains("onclick="), "UI HTML must not use inline onclick handlers");

    srv.abort();
    cdp_srv.abort();
}

/// 5. P0 #5 regression: Off-origin URL blocked even in OpenInstant; post-Pay off-origin redirect
///    becomes VerificationRequired; post-Pay login_required/captcha becomes UnknownReconcile + disarms!
#[tokio::test]
async fn p0_origin_guard_and_post_pay_off_origin_and_captcha_handling() {
    // Custom mock CDP server allowing us to inject post-pay reconcile responses
    let post_pay_mode = Arc::new(AtomicUsize::new(0)); // 0 = off-origin bank 3DS, 1 = post-pay captcha
    let pp_mode = Arc::clone(&post_pay_mode);
    let nav_count = Arc::new(AtomicUsize::new(0));
    let nav_counter = Arc::clone(&nav_count);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", addr.port());

    let cdp_srv = tokio::spawn(async move {
        let mut tid = 1u64;
        while let Ok((stream, _)) = listener.accept().await {
            let pp = Arc::clone(&pp_mode);
            let nc = Arc::clone(&nav_counter);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                let (mut sink, mut read) = ws.split();
                let mut urls: HashMap<String, String> = HashMap::new();
                let mut phases: HashMap<String, String> = HashMap::new();
                let mut items: HashMap<String, String> = HashMap::new();
                while let Some(Ok(msg)) = read.next().await {
                    let Message::Text(t) = msg else { continue };
                    let Ok(req) = serde_json::from_str::<Value>(&t) else { continue };
                    let id = req["id"].as_u64().unwrap_or(0);
                    let method = req["method"].as_str().unwrap_or("");
                    let sid = req["sessionId"].as_str().unwrap_or("").to_string();
                    let params = &req["params"];
                    let res = match method {
                        "Target.createTarget" => {
                            tid += 1;
                            json!({ "targetId": format!("t-{tid}") })
                        }
                        "Target.attachToTarget" => {
                            let s = format!("s-{}", params["targetId"].as_str().unwrap_or("x"));
                            phases.insert(s.clone(), "home".to_string());
                            json!({ "sessionId": s })
                        }
                        "Page.navigate" => {
                            let u = params["url"].as_str().unwrap_or("").to_string();
                            if u.contains("/items/") {
                                nc.fetch_add(1, Ordering::SeqCst);
                                if let Some(iid) = magpie_v2::markets::extract_listing_id(&u) {
                                    items.insert(sid.clone(), iid);
                                }
                                phases.insert(sid.clone(), "listing".to_string());
                            }
                            urls.insert(sid.clone(), u);
                            json!({ "frameId": "f1" })
                        }
                        "Input.dispatchMouseEvent" => {
                            if params["type"].as_str() == Some("mouseReleased") {
                                let ph = phases.get(&sid).cloned().unwrap_or_default();
                                if ph == "listing" {
                                    phases.insert(sid.clone(), "checkout".to_string());
                                    let iid = items.get(&sid).cloned().unwrap_or_else(|| "1".to_string());
                                    urls.insert(sid.clone(), format!("https://www.vinted.co.uk/checkout?id={iid}"));
                                } else if ph == "checkout" {
                                    phases.insert(sid.clone(), "paid".to_string());
                                }
                            }
                            json!({})
                        }
                        "Runtime.evaluate" => {
                            let expr = params["expression"].as_str().unwrap_or("");
                            let u = urls.get(&sid).cloned().unwrap_or_default();
                            let iid = items.get(&sid).cloned().unwrap_or_else(|| "1".to_string());
                            let val = if expr.contains("price_candidates") {
                                json!({
                                    "url_before": u, "url_after": u, "ready_state": "complete",
                                    "page_state": "normal", "title": "Arc'teryx Jacket", "available": true,
                                    "price_candidates": [{"text": "£20.00", "amount_attr": null, "currency_attr": null}],
                                    "buy_buttons": [{"label": "Buy now", "enabled": true, "x": 500.0, "y": 400.0, "in_viewport": true, "hit_ok": true}]
                                })
                            } else if expr.contains("area_options") {
                                json!({
                                    "url_before": u, "url_after": u, "ready_state": "complete",
                                    "page_state": "normal", "setup_required": false,
                                    "item_links": [{"href": format!("/items/{iid}-jacket"), "text": "Arc'teryx Jacket"}],
                                    "item_links_too_many": false, "item_title": "Arc'teryx Jacket",
                                    "total": {"text": "£24.69", "amount_attr": null, "currency_attr": null},
                                    "postage": {"text": "£2.99", "amount_attr": null, "currency_attr": null},
                                    "fee": {"text": "£1.70", "amount_attr": null, "currency_attr": null},
                                    "area_options": {"too_many": false, "items": [{"checked": true, "label": "Bank card Use a credit or debit card"}]},
                                    "page_options": {"too_many": false, "items": [{"checked": true, "label": "Bank card Use a credit or debit card"}]},
                                    "extras": {"too_many": false, "items": []},
                                    "balances": {"too_many": false, "texts": ["£0.00"], "has_nonzero": false},
                                    "unknown_controls_count": 0, "unknown_controls_too_many": false,
                                    "pay_buttons": [{"label": "Pay", "enabled": true, "x": 500.0, "y": 600.0, "in_viewport": true, "hit_ok": true}]
                                })
                            } else {
                                let mode = pp.load(Ordering::SeqCst);
                                if mode == 0 {
                                    // Off-origin bank 3DS redirect claiming "success" text MUST NOT be SubmittedConfirmed!
                                    json!({ "url": "https://acs.bank-3ds.example/challenge", "state": "success", "order_id": "FAKE-1" })
                                } else {
                                    // Post-Pay captcha MUST become UnknownReconcile and disarm!
                                    json!({ "url": "https://www.vinted.co.uk/checkout", "state": "captcha", "order_id": null })
                                }
                            };
                            json!({ "result": { "type": "object", "value": val } })
                        }
                        _ => json!({}),
                    };
                    let _ = sink.send(Message::Text(json!({ "id": id, "result": res }).to_string().into())).await;
                }
            });
        }
    });

    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 2, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let cfg = make_test_config(ExecutionMode::OpenInstant, true);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store.clone(), executor);

    // 1. Off-origin URL blocked BEFORE any navigation even in OpenInstant!
    orch.arm(ExecutionMode::OpenInstant, Some(60), None).unwrap();
    let evil = sample_event_for_search("42", "660001", 2_000, Some("https://evil.example/items/660001"));
    let r_evil = orch.process_feed_event(evil).await;
    assert!(r_evil.is_empty());
    assert_eq!(nav_count.load(Ordering::SeqCst), 0, "Evil off-origin URL must NEVER be navigated to");

    // 2. Post-Pay off-origin redirect -> VerificationRequired (NOT SubmittedConfirmed!), disarms,
    //    AND locks arming until operator reconciles unsettled payment!
    let mut telem_rx = orch.subscribe_telemetry();
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();
    post_pay_mode.store(0, Ordering::SeqCst);
    let r_3ds = orch.process_feed_event(sample_event("660002", 2_000)).await;
    assert_eq!(r_3ds.len(), 1);
    assert_eq!(r_3ds[0].outcome, ExecutionOutcome::VerificationRequired);
    assert!(!orch.snapshot().armed, "3DS VerificationRequired MUST disarm engine");
    assert_eq!(orch.snapshot().unsettled_payments, 1);
    assert_eq!(
        orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap_err(),
        "unsettled_payment_reconcile_required"
    );
    let mut saw_3ds_event = false;
    while let Ok(ev) = telem_rx.try_recv() {
        if ev.kind == "three_ds_challenge" {
            saw_3ds_event = true;
        }
    }
    assert!(saw_3ds_event, "VerificationRequired must emit three_ds_challenge telemetry event");

    // Reconcile 660002 so we can re-arm and test post-Pay captcha
    let unsettled_rec = store
        .list_recent_attempts(10)
        .unwrap()
        .into_iter()
        .find(|a| a.item_id == "660002")
        .unwrap();
    store.reconcile_attempt(&unsettled_rec.attempt_id, false, None).unwrap();
    assert_eq!(orch.snapshot().unsettled_payments, 0);
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();

    // 3. Post-Pay captcha -> UnknownReconcile AND disarms engine!
    post_pay_mode.store(1, Ordering::SeqCst);
    let r_cap = orch.process_feed_event(sample_event("660003", 2_000)).await;
    assert_eq!(r_cap.len(), 1);
    assert_eq!(r_cap[0].outcome, ExecutionOutcome::UnknownReconcile);
    assert!(!orch.snapshot().armed, "Post-Pay captcha/UnknownReconcile MUST disarm engine");
    assert_eq!(orch.snapshot().unsettled_payments, 1);

    cdp_srv.abort();
}

/// 6. Live Mock SSE -> Rust SSE client -> Rule engine -> Mock CDP WS -> FastHold & TurboAutoPay.
#[tokio::test]
async fn end_to_end_sse_to_cdp_fast_hold_and_turbo_auto_pay() {
    let hold = run_synthetic_benchmark(ExecutionMode::FastHold, 15).await.unwrap();
    assert_eq!(hold.completed, 15);
    let hold_e2e = hold.summary.stages.iter().find(|s| s.stage == "ingest_to_checkout").unwrap();
    assert_eq!(hold_e2e.count, 15);
    assert!(hold_e2e.p95_ms < 100.0, "Mock FastHold p95 was {:.3} ms", hold_e2e.p95_ms);

    let pay = run_synthetic_benchmark(ExecutionMode::TurboAutoPay, 10).await.unwrap();
    assert_eq!(pay.completed, 10);
    let pay_e2e = pay.summary.stages.iter().find(|s| s.stage == "ingest_to_pay").unwrap();
    assert_eq!(pay_e2e.count, 10);
    assert!(pay_e2e.p95_ms < 100.0, "Mock TurboAutoPay p95 was {:.3} ms", pay_e2e.p95_ms);
}

/// 7. Automatic fallback from `/events/stream` HTTP 404 -> `POST /events/batch`.
#[tokio::test]
async fn sse_404_automatically_falls_back_to_batch_endpoint() {
    let batch_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&batch_hits);

    let app = Router::new()
        .route("/api/v1/integrations/events/stream", get(|| async { StatusCode::NOT_FOUND }))
        .route(
            "/api/v1/integrations/events/batch",
            post(move || {
                let c = Arc::clone(&hits_clone);
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        let now = Utc::now().to_rfc3339();
                        Json(json!({
                            "schema_version": 2,
                            "search_ids": [42],
                            "events": [{
                                "schema_version": 2,
                                "event_id": "batch-evt-1",
                                "search_id": "42",
                                "market": "UK",
                                "currency": "GBP",
                                "detected_at": now,
                                "items": [{
                                    "item_id": "88001",
                                    "market": "UK",
                                    "currency": "GBP",
                                    "url": "https://www.vinted.co.uk/items/88001-fleece",
                                    "title": "Patagonia Fleece",
                                    "price_minor": 1800
                                }]
                            }],
                            "cursors": { "42": "0-0" },
                            "next_cursors": { "42": "1700000000001-0" },
                            "cursor_expired": {},
                            "has_more": false
                        }))
                    } else {
                        Json(json!({
                            "schema_version": 2,
                            "search_ids": [42],
                            "events": [],
                            "cursors": { "42": "1700000000001-0" },
                            "next_cursors": { "42": "1700000000001-0" },
                            "cursor_expired": {},
                            "has_more": false
                        }))
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let runner = tokio::spawn(run_feed_with_fallback(
        format!("http://127.0.0.1:{}", addr.port()),
        "tok_123456".to_string(),
        "/api/v1/integrations/events/stream".to_string(),
        "/api/v1/integrations/events/batch".to_string(),
        vec![42],
        HashMap::new(),
        0,
        tx,
        shut_rx,
    ));

    let mut saw_batch_transport = false;
    let mut saw_event = false;
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while Instant::now() < deadline && !(saw_batch_transport && saw_event) {
        if let Ok(Some(msg)) = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await {
            match msg {
                FeedMessage::TransportActive(FeedTransport::BatchLongPoll) => saw_batch_transport = true,
                FeedMessage::Event(ev) if ev.event_id == "batch-evt-1" => {
                    assert_eq!(ev.transport, FeedTransport::BatchLongPoll);
                    saw_event = true;
                }
                _ => {}
            }
        }
    }
    let _ = shut_tx.send(true);
    let _ = runner.await;
    srv.abort();

    assert!(saw_batch_transport);
    assert!(saw_event);
    assert!(batch_hits.load(Ordering::SeqCst) >= 1);
}

/// 8. P1 #12 regression: SSE multi-byte UTF-8 split across TCP chunks, Event-before-CursorAdvance,
///    Last-Event-ID on reconnect, and 401/410/429 handling.
#[tokio::test]
async fn p1_sse_utf8_chunk_splitting_last_event_id_event_before_cursor_and_errors() {
    let saw_last_id = Arc::new(std::sync::Mutex::new(None::<String>));
    let saw_last_id_srv = Arc::clone(&saw_last_id);

    let app = Router::new()
        .route("/401", get(|| async { StatusCode::UNAUTHORIZED }))
        .route(
            "/410",
            get(|| async {
                (
                    StatusCode::GONE,
                    Json(json!({ "error": "cursor_expired", "search_id": "42", "reset_cursor": "$" })),
                )
            }),
        )
        .route(
            "/429",
            get(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [("retry-after", "17")],
                    Json(json!({ "error": "rate_limited" })),
                )
            }),
        )
        .route(
            "/utf8",
            get(move |headers: HeaderMap| {
                let cap = Arc::clone(&saw_last_id_srv);
                async move {
                    if let Some(v) = headers.get("last-event-id").and_then(|h| h.to_str().ok()) {
                        *cap.lock().unwrap() = Some(v.to_string());
                    }
                    let now = Utc::now().to_rfc3339();
                    let payload = json!({
                        "schema_version": 2,
                        "event_id": "utf8-evt-1",
                        "search_id": "42",
                        "market": "FR",
                        "currency": "EUR",
                        "detected_at": now,
                        "cursor": "1700-1",
                        "items": [{
                            "item_id": "77001",
                            "market": "FR",
                            "currency": "EUR",
                            "url": "https://www.vinted.fr/items/77001-veste",
                            "title": "Veste abîmée 15€",
                            "price_minor": 1500
                        }]
                    });
                    let full = format!("event: item\nid: ev-77001\ndata: {payload}\n\n").into_bytes();
                    // Split right in the middle of the multi-byte UTF-8 sequence '€' (0xE2 0x82 0xAC)!
                    let euro_pos = full.windows(3).position(|w| w == "€".as_bytes()).unwrap();
                    let part1 = full[..euro_pos + 1].to_vec();
                    let part2 = full[euro_pos + 1..].to_vec();
                    let stream = futures_util::stream::iter(vec![
                        Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(part1)),
                        Ok::<bytes::Bytes, std::io::Error>(bytes::Bytes::from(part2)),
                    ]);
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from_stream(stream))
                        .unwrap()
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://127.0.0.1:{}", addr.port());
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let (_stx, mut srx) = tokio::sync::watch::channel(false);

    // Verify UTF-8 chunk split + Event BEFORE CursorAdvance + Last-Event-ID tracking
    let mut cur = HashMap::new();
    let mut last_id: Option<String> = Some("prev-id-123".to_string());
    let c_utf8 = SseFeedClient::new(&base, "tok", "/utf8").unwrap();
    c_utf8.stream_once(&[42], &mut cur, &mut last_id, &tx, &mut srx).await.unwrap();

    assert_eq!(saw_last_id.lock().unwrap().as_deref(), Some("prev-id-123"));
    assert_eq!(last_id.as_deref(), Some("ev-77001"));

    // First message MUST be Event (with intact UTF-8 "Veste abîmée 15€"), SECOND MUST be CursorAdvance!
    let first = rx.recv().await.unwrap();
    match first {
        FeedMessage::Event(ev) => assert_eq!(ev.items[0].title, "Veste abîmée 15€"),
        other => panic!("Expected Event BEFORE CursorAdvance, got {other:?}"),
    }
    let second = rx.recv().await.unwrap();
    assert!(matches!(second, FeedMessage::CursorAdvance { ref search_id, ref cursor } if search_id == "42" && cursor == "1700-1"));

    // Verify 401, 410 (with search_id), 429
    let c401 = SseFeedClient::new(&base, "tok", "/401").unwrap();
    assert!(matches!(c401.stream_once(&[42], &mut cur, &mut last_id, &tx, &mut srx).await, Err(FeedError::Unauthorized { status: 401 })));

    let c410 = SseFeedClient::new(&base, "tok", "/410").unwrap();
    assert!(matches!(
        c410.stream_once(&[42], &mut cur, &mut last_id, &tx, &mut srx).await,
        Err(FeedError::CursorExpired { search_id: Some(ref sid), ref reset_cursor, .. }) if sid == "42" && reset_cursor == "$"
    ));

    let c429 = SseFeedClient::new(&base, "tok", "/429").unwrap();
    assert!(matches!(c429.stream_once(&[42], &mut cur, &mut last_id, &tx, &mut srx).await, Err(FeedError::RateLimited { retry_after_secs: 17 })));

    srv.abort();
}

/// 9. Local Direct-to-Webhook receiver (`POST /webhook`).
#[tokio::test]
async fn local_webhook_receiver_enforces_secret_and_ingests() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let state = WebhookRxState::new("super_secret_webhook_key_12345".to_string(), tx);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, webhook_router(state)).await;
    });

    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{}/webhook", addr.port());
    let payload = json!({
        "schema_version": 2,
        "event_id": "wh-evt-1",
        "search_id": "42",
        "market": "UK",
        "currency": "GBP",
        "detected_at": Utc::now().to_rfc3339(),
        "items": [{
            "item_id": "99100",
            "market": "UK",
            "currency": "GBP",
            "url": "https://www.vinted.co.uk/items/99100-jacket",
            "title": "Arc'teryx Jacket",
            "price_minor": 2100,
            "pre_alert": true
        }]
    });

    assert_eq!(client.post(&url).json(&payload).send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        client.post(&url).header("X-Magpie-Secret", "wrong_secret").json(&payload).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client.post(&url).header("X-Magpie-Secret", "super_secret_webhook_key_12345").json(&payload).send().await.unwrap().status(),
        StatusCode::ACCEPTED
    );

    match rx.recv().await.unwrap() {
        FeedMessage::Event(ev) => {
            assert_eq!(ev.event_id, "wh-evt-1");
            assert_eq!(ev.transport, FeedTransport::Webhook);
        }
        other => panic!("unexpected msg: {other:?}"),
    }
    srv.abort();
}

/// 10. P0 #2 regression: DirectSessionEngine refuses non-TurboAutoPay, rejects //evil.example paths,
///     and fails closed without verified contract.
#[tokio::test]
async fn direct_session_engine_enforces_turbo_only_safe_paths_and_contract() {
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 1, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);

    // Protocol-relative //evil.example path MUST fail contract validation!
    let mut bad_c = DirectSessionContract {
        market: "UK".to_string(),
        origin: "https://www.vinted.co.uk".to_string(),
        tool_version: TOOL_VERSION.to_string(),
        checkout_init_path: "//evil.example/api/checkout".to_string(),
        checkout_init_method: "POST".to_string(),
        checkout_read_path: None,
        checkout_submit_path: Some("/api/v2/submit".to_string()),
        checkout_submit_method: "POST".to_string(),
        captured_at: Utc::now().to_rfc3339(),
        contract_hash: String::new(),
    };
    bad_c.contract_hash = bad_c.compute_hash();
    assert!(!bad_c.is_valid_for(get_market("UK").unwrap()));

    // Non-TurboAutoPay mode (FastHold) refused by DirectSessionEngine
    let cfg = make_test_config(ExecutionMode::FastHold, true);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let engine = Arc::new(DirectSessionEngine::new(cdp.clone(), tab_pool.clone(), store.clone()));
    let orch = Orchestrator::new(cfg, registry.clone(), compiled, store.clone(), engine);
    orch.arm(ExecutionMode::FastHold, Some(60), None).unwrap();
    let r_hold = orch.process_feed_event(sample_event("610000", 2_000)).await;
    assert_eq!(r_hold[0].outcome, ExecutionOutcome::RefusedBeforeClick);
    assert_eq!(r_hold[0].reason.as_deref(), Some("direct_session_requires_turbo_auto_pay"));

    // TurboAutoPay without contract refuses fail-closed
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();
    let r_nocontract = orch.process_feed_event(sample_event("610001", 2_000)).await;
    assert_eq!(r_nocontract[0].outcome, ExecutionOutcome::RefusedBeforeClick);
    assert_eq!(r_nocontract[0].reason.as_deref(), Some("direct_session_contract_missing"));

    // Valid `/api/` contract validates cleanly
    let mut good_c = DirectSessionContract {
        market: "UK".to_string(),
        origin: "https://www.vinted.co.uk".to_string(),
        tool_version: TOOL_VERSION.to_string(),
        checkout_init_path: "/api/v2/captured/checkout/{item_id}".to_string(),
        checkout_init_method: "POST".to_string(),
        checkout_read_path: None,
        checkout_submit_path: Some("/web/api/captured/submit/{checkout_id}".to_string()),
        checkout_submit_method: "POST".to_string(),
        captured_at: Utc::now().to_rfc3339(),
        contract_hash: String::new(),
    };
    good_c.contract_hash = good_c.compute_hash();
    assert!(good_c.is_valid_for(get_market("UK").unwrap()));
    save_direct_session_contract(&store, &good_c).unwrap();

    cdp_srv.abort();
}

/// 11. PromptedPay interactive approval + OpenInstant + Multi-order TurboAutoPay.
#[tokio::test]
async fn prompted_pay_open_instant_and_multi_order_turbo_auto_pay() {
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 3, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let mut cfg = make_test_config(ExecutionMode::PromptedPay, true);
    cfg.purchase.max_daily_count = 3;
    cfg.purchase.max_daily_spend_minor = 50_000;
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 2_000));
    let orch = Orchestrator::new(cfg, registry, compiled, store.clone(), executor);

    // OpenInstant
    orch.arm(ExecutionMode::OpenInstant, Some(60), None).unwrap();
    let open_reps = orch.process_feed_event(sample_event("810001", 2_000)).await;
    assert_eq!(open_reps[0].outcome, ExecutionOutcome::OpenedTab);

    // PromptedPay approve -> order #1
    orch.arm(ExecutionMode::PromptedPay, Some(60), None).unwrap();
    let orch_a = Arc::clone(&orch);
    let t_a = tokio::spawn(async move {
        for _ in 0..50 {
            if let Some(t) = orch_a.snapshot().pending_approvals.first() {
                orch_a.resolve_approval(&t.attempt_id, true);
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        false
    });
    let pay1 = orch.process_feed_event(sample_event("810002", 2_000)).await;
    assert!(t_a.await.unwrap());
    assert_eq!(pay1[0].outcome, ExecutionOutcome::SubmittedConfirmed);

    // PromptedPay reject -> refused before click
    let orch_r = Arc::clone(&orch);
    let t_r = tokio::spawn(async move {
        for _ in 0..50 {
            if let Some(t) = orch_r.snapshot().pending_approvals.first() {
                orch_r.resolve_approval(&t.attempt_id, false);
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        false
    });
    let rej = orch.process_feed_event(sample_event("810003", 2_000)).await;
    assert!(t_r.await.unwrap());
    assert_eq!(rej[0].outcome, ExecutionOutcome::RefusedBeforeClick);

    // TurboAutoPay multi-order: orders #2 and #3 succeed; #4 stops at max_daily_count = 3
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();
    for id in ["810004", "810005"] {
        let reps = orch.process_feed_event(sample_event(id, 2_000)).await;
        assert_eq!(reps[0].outcome, ExecutionOutcome::SubmittedConfirmed);
    }
    let reps_cap = orch.process_feed_event(sample_event("810006", 2_000)).await;
    assert!(reps_cap.is_empty());
    assert_eq!(
        store.list_recent_attempts(5).unwrap()[0].reason.as_deref(),
        Some("daily_count_exceeds_limit")
    );

    cdp_srv.abort();
}

/// 12. P1 #10 regression: CdpClient disconnect signals immediately and rejects subsequent commands.
#[tokio::test]
async fn p1_cdp_disconnect_signals_watch_and_fails_commands_immediately() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", addr.port());

    let srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                let _ = ws.close(None).await;
            }
        }
    });

    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let mut disc_rx = cdp.subscribe_disconnect();
    tokio::time::timeout(std::time::Duration::from_secs(2), disc_rx.changed())
        .await
        .expect("disconnect watch must notify")
        .unwrap();
    assert!(cdp.is_closed());
    assert!(matches!(
        cdp.send_command("Target.createTarget", json!({"url": "about:blank"}), None).await,
        Err(CdpError::Closed)
    ));
    let _ = srv.await;
}

/// 13. P1 #1 regression: Target.activateTarget MUST run BEFORE listing Runtime.evaluate & Buy now click!
#[tokio::test]
async fn p1_activate_target_called_before_listing_probe_and_buy_click() {
    let trace_methods = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let trace_srv = Arc::clone(&trace_methods);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", addr.port());

    let cdp_srv = tokio::spawn(async move {
        let mut tid = 1u64;
        while let Ok((stream, _)) = listener.accept().await {
            let tr = Arc::clone(&trace_srv);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                let (mut sink, mut read) = ws.split();
                let mut urls: HashMap<String, String> = HashMap::new();
                let mut phases: HashMap<String, String> = HashMap::new();
                while let Some(Ok(msg)) = read.next().await {
                    let Message::Text(t) = msg else { continue };
                    let Ok(req) = serde_json::from_str::<Value>(&t) else { continue };
                    let id = req["id"].as_u64().unwrap_or(0);
                    let method = req["method"].as_str().unwrap_or("");
                    let sid = req["sessionId"].as_str().unwrap_or("").to_string();
                    let params = &req["params"];

                    // Record order once listing navigation begins
                    if matches!(method, "Target.activateTarget" | "Runtime.evaluate" | "Input.dispatchMouseEvent") {
                        let tag = if method == "Runtime.evaluate" {
                            let expr = params["expression"].as_str().unwrap_or("");
                            if expr.contains("price_candidates") { "LISTING_PROBE" } else { "CHECKOUT_PROBE" }
                        } else {
                            method
                        };
                        tr.lock().unwrap().push(tag.to_string());
                    }

                    let res = match method {
                        "Target.createTarget" => { tid += 1; json!({ "targetId": format!("t-{tid}") }) }
                        "Target.attachToTarget" => {
                            let s = format!("s-{}", params["targetId"].as_str().unwrap_or("x"));
                            phases.insert(s.clone(), "home".to_string());
                            json!({ "sessionId": s })
                        }
                        "Page.navigate" => {
                            let u = params["url"].as_str().unwrap_or("").to_string();
                            if u.contains("/items/") {
                                phases.insert(sid.clone(), "listing".to_string());
                            }
                            urls.insert(sid.clone(), u);
                            json!({ "frameId": "f1" })
                        }
                        "Input.dispatchMouseEvent" => {
                            if params["type"].as_str() == Some("mouseReleased") && phases.get(&sid).map(|s| s.as_str()) == Some("listing") {
                                phases.insert(sid.clone(), "checkout".to_string());
                                urls.insert(sid.clone(), "https://www.vinted.co.uk/checkout?id=710001".to_string());
                            }
                            json!({})
                        }
                        "Runtime.evaluate" => {
                            let expr = params["expression"].as_str().unwrap_or("");
                            let u = urls.get(&sid).cloned().unwrap_or_default();
                            let val = if expr.contains("price_candidates") {
                                json!({
                                    "url_before": u, "url_after": u, "ready_state": "complete",
                                    "page_state": "normal", "title": "Arc'teryx Jacket", "available": true,
                                    "price_candidates": [{"text": "£20.00", "amount_attr": null, "currency_attr": null}],
                                    "buy_buttons": [{"label": "Buy now", "enabled": true, "x": 500.0, "y": 400.0, "in_viewport": true, "hit_ok": true}]
                                })
                            } else {
                                json!({
                                    "url_before": u, "url_after": u, "ready_state": "complete",
                                    "page_state": "normal", "setup_required": false,
                                    "item_links": [{"href": "/items/710001-jacket", "text": "Arc'teryx Jacket"}],
                                    "item_links_too_many": false, "item_title": "Arc'teryx Jacket",
                                    "total": {"text": "£24.69", "amount_attr": null, "currency_attr": null},
                                    "postage": null, "fee": null,
                                    "area_options": {"too_many": false, "items": []},
                                    "page_options": {"too_many": false, "items": []},
                                    "extras": {"too_many": false, "items": []},
                                    "balances": {"too_many": false, "texts": [], "has_nonzero": false},
                                    "unknown_controls_count": 0, "unknown_controls_too_many": false,
                                    "pay_buttons": []
                                })
                            };
                            json!({ "result": { "type": "object", "value": val } })
                        }
                        _ => json!({}),
                    };
                    let _ = sink.send(Message::Text(json!({ "id": id, "result": res }).to_string().into())).await;
                }
            });
        }
    });

    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 1, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let cfg = make_test_config(ExecutionMode::FastHold, false);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store, executor);
    orch.arm(ExecutionMode::FastHold, Some(60), None).unwrap();

    let reps = orch.process_feed_event(sample_event("710001", 2_000)).await;
    assert_eq!(reps.len(), 1);
    assert_eq!(reps[0].outcome, ExecutionOutcome::HeldAtCheckout);

    let seq = trace_methods.lock().unwrap().clone();
    let pos_activate = seq.iter().position(|s| s == "Target.activateTarget").expect("must activate tab");
    let pos_listing = seq.iter().position(|s| s == "LISTING_PROBE").expect("must run listing probe");
    let pos_click = seq.iter().position(|s| s == "Input.dispatchMouseEvent").expect("must click buy now");
    assert!(
        pos_activate < pos_listing && pos_listing < pos_click,
        "Target.activateTarget MUST precede LISTING_PROBE & Buy click; got sequence: {seq:?}"
    );

    cdp_srv.abort();
}

/// 14. P1 #2 regression: 3 concurrent FastHold items under min_seconds_between_attempts = 600 -> EXACTLY 1 checkout!
#[tokio::test]
async fn p1_concurrent_fast_hold_pacing_allows_exact_one_checkout() {
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(15, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 3, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let mut cfg = make_test_config(ExecutionMode::FastHold, false);
    cfg.purchase.min_seconds_between_attempts = 600;
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store.clone(), executor);
    orch.arm(ExecutionMode::FastHold, Some(60), None).unwrap();

    let (r1, r2, r3) = tokio::join!(
        orch.process_feed_event(sample_event("720001", 2_000)),
        orch.process_feed_event(sample_event("720002", 2_000)),
        orch.process_feed_event(sample_event("720003", 2_000)),
    );
    let total_executed = r1.len() + r2.len() + r3.len();
    assert_eq!(total_executed, 1, "Exactly 1 concurrent FastHold checkout allowed under 600s pacing");

    let attempts = store.list_recent_attempts(10).unwrap();
    let pacing_skips = attempts
        .iter()
        .filter(|a| a.reason.as_deref() == Some("attempt_pacing_cooldown"))
        .count();
    assert_eq!(pacing_skips, 2);

    cdp_srv.abort();
}

/// 15. P1 #3 regression: 2 concurrent events from different searches for the SAME (market, item_id) -> EXACTLY 1 checkout!
#[tokio::test]
async fn p1_concurrent_cross_search_same_item_allows_exact_one_checkout() {
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(15, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 3, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let cfg = make_test_config(ExecutionMode::FastHold, false);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store.clone(), executor);
    orch.arm(ExecutionMode::FastHold, Some(60), None).unwrap();

    let ev_s1 = sample_event_for_search("42", "730001", 2_000, None);
    let ev_s2 = sample_event_for_search("99", "730001", 2_000, None);
    let (r1, r2) = tokio::join!(
        orch.process_feed_event(ev_s1),
        orch.process_feed_event(ev_s2),
    );
    assert_eq!(
        r1.len() + r2.len(),
        1,
        "Concurrent cross-search duplicate (market, item_id) MUST open exactly 1 checkout"
    );
    let attempts = store.list_recent_attempts(10).unwrap();
    assert!(
        attempts.iter().any(|a| a.reason.as_deref() == Some("duplicate_item_across_searches")),
        "Expected duplicate_item_across_searches skip row"
    );

    cdp_srv.abort();
}

/// 16. P1 #4 regression: Manual "Paid" reconciliation after released budget MUST count toward daily limits!
#[test]
fn p1_manual_reconcile_paid_after_released_budget_counts_against_daily_limits() {
    let store = Store::open_in_memory().unwrap();
    let day = utc_day_key(Utc::now());
    let now = Utc::now().to_rfc3339();

    let (ik, _) = store
        .record_feed_item(
            "evt-man-1", "42", "UK", "GBP", &now, &now, "740001",
            "https://www.vinted.co.uk/items/740001", "Jacket", 3_000, false, "{}", "{}",
        )
        .unwrap();
    let aid = store
        .create_attempt(
            &ik, "evt-man-1", "42", "740001", "UK", "GBP", "Jacket",
            "https://www.vinted.co.uk/items/740001", "turbo_auto_pay", AttemptState::NeedsUserAction,
            Some("captcha"), None, 3_000,
        )
        .unwrap();

    // Reserve conservative 3_500, then release because captcha interrupted before Pay click
    store.reserve_budget(&aid, &day, "GBP", 3_500, 5_000, 1).unwrap();
    store.release_budget(&aid).unwrap();
    let usage_released = store.get_daily_usage(&day, "GBP").unwrap();
    assert_eq!(usage_released.total_spend_minor, 0);
    assert_eq!(usage_released.total_count, 0);

    // Operator pays manually in Chrome and clicks "Paid" -> MUST commit budget & count against daily cap!
    store.reconcile_attempt(&aid, true, Some("ORD-MANUAL-740001")).unwrap();
    let usage_paid = store.get_daily_usage(&day, "GBP").unwrap();
    assert_eq!(usage_paid.committed_spend_minor, 3_500);
    assert_eq!(usage_paid.total_count, 1);

    // Next attempt trying to exceed max_daily_count = 1 MUST now be blocked!
    let (ik2, _) = store
        .record_feed_item(
            "evt-man-2", "42", "UK", "GBP", &now, &now, "740002",
            "https://www.vinted.co.uk/items/740002", "Jacket 2", 1_000, false, "{}", "{}",
        )
        .unwrap();
    let aid2 = store
        .create_attempt(
            &ik2, "evt-man-2", "42", "740002", "UK", "GBP", "Jacket 2",
            "https://www.vinted.co.uk/items/740002", "turbo_auto_pay", AttemptState::Queued,
            None, None, 1_000,
        )
        .unwrap();
    assert!(matches!(
        store.reserve_budget(&aid2, &day, "GBP", 1_000, 5_000, 1),
        Err(StoreError::DailyCountCapExceeded { .. })
    ));
}

/// 17. P1 #5 regression: Shorter 429 cooldown NEVER shortens an active longer 429 cooldown!
#[test]
fn p1_rate_limit_cooldown_never_shortened_by_shorter_429() {
    let store = Store::open_in_memory().unwrap();
    let t0 = Utc::now();

    let c600 = store.set_rate_limit_cooldown(600, "retry_after_600", t0).unwrap();
    assert!(c600.active);
    assert_eq!(c600.remaining_seconds, 600);

    // Second 429 without Retry-After (default 60s) 5 seconds later MUST keep the 600s deadline!
    let t1 = t0 + chrono::Duration::seconds(5);
    let c60 = store.set_rate_limit_cooldown(60, "default_60", t1).unwrap();
    assert!(c60.active);
    assert!(
        c60.remaining_seconds >= 590,
        "Active 600s cooldown was shortened to {}s!",
        c60.remaining_seconds
    );
    assert_eq!(c60.until, c600.until);

    let read_back = store.get_rate_limit_cooldown(t1).unwrap();
    assert!(read_back.remaining_seconds >= 590);
}

/// 18. P1 #6 regression: Feed 401 disarms & sets feed_blocked WITHOUT closing runtime/Chrome!
#[tokio::test]
async fn p1_feed_401_disarms_and_sets_feed_blocked_without_terminating_runtime() {
    let app = Router::new().route(
        "/api/v1/integrations/events/stream",
        get(|| async { StatusCode::UNAUTHORIZED }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 1, true);
    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let cfg = make_test_config(ExecutionMode::FastHold, false);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp.clone(), tab_pool));
    let orch = Orchestrator::new(cfg, registry, compiled, store, executor);
    orch.arm(ExecutionMode::FastHold, Some(60), None).unwrap();
    assert!(orch.snapshot().armed);

    let (feed_tx, mut feed_rx) = tokio::sync::mpsc::channel(16);
    let _keepalive = feed_tx.clone();
    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);

    let feed_task = tokio::spawn(run_feed_with_fallback(
        format!("http://127.0.0.1:{}", addr.port()),
        "expired_token".to_string(),
        "/api/v1/integrations/events/stream".to_string(),
        "/api/v1/integrations/events/batch".to_string(),
        vec![42],
        HashMap::new(),
        1,
        feed_tx,
        shut_rx,
    ));

    // Drain messages until AuthFailed arrives and feed task terminates
    while let Ok(Some(msg)) = tokio::time::timeout(std::time::Duration::from_millis(400), feed_rx.recv()).await {
        let is_auth = matches!(msg, FeedMessage::AuthFailed(_));
        orch.handle_feed_message(msg).await;
        if is_auth {
            break;
        }
    }
    let _ = feed_task.await;

    let snap = orch.snapshot();
    assert!(!snap.armed, "401 MUST immediately disarm engine");
    assert!(snap.feed_blocked, "401 MUST mark feed_blocked = true for UI");
    assert!(snap.auth_error.is_some());
    assert!(!cdp.is_closed(), "401 MUST NOT close Chrome/CDP connection");

    // Verify keepalive prevents feed_rx from closing unexpectedly
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), feed_rx.recv())
            .await
            .is_err(),
        "feed_rx should remain open (pending shutdown), NOT return None and exit the runtime"
    );

    let _ = shut_tx.send(true);
    srv.abort();
    cdp_srv.abort();
}

/// 19. P1 #7 regression: Silent TCP server accepting connection without HTTP headers times out cleanly!
#[tokio::test]
async fn p1_sse_initial_send_times_out_cleanly_on_silent_tcp_server() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Accept TCP socket and hold it silently open with ZERO bytes sent
    let silent_srv = tokio::spawn(async move {
        if let Ok((_sock, _)) = listener.accept().await {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let client = SseFeedClient::new(
        &format!("http://127.0.0.1:{}", addr.port()),
        "tok_123456",
        "/api/v1/integrations/events/stream",
    )
    .unwrap()
    .with_read_timeout(std::time::Duration::from_millis(150));

    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let (_shut_tx, mut shut_rx) = tokio::sync::watch::channel(false);
    let mut cursors = HashMap::new();
    let mut last_event_id = None;

    let t0 = Instant::now();
    let err = client
        .stream_once(&[42], &mut cursors, &mut last_event_id, &tx, &mut shut_rx)
        .await
        .unwrap_err();
    let elapsed = t0.elapsed();

    assert!(
        matches!(err, FeedError::Transport(ref msg) if msg == "sse_response_headers_timeout"),
        "Expected sse_response_headers_timeout, got {err:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "Silent TCP hang should time out near 150ms, took {:?}",
        elapsed
    );

    silent_srv.abort();
}

/// 20. P1 regression: Stalled error response bodies (429, 410, 503) time out cleanly and preserve status/Retry-After.
#[tokio::test]
async fn p1_sse_stalled_error_bodies_429_410_503_timeout_preserving_status_and_retry_after() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (status_line, extra_hdr) in [
        ("HTTP/1.1 429 Too Many Requests", "Retry-After: 42\r\n"),
        ("HTTP/1.1 410 Gone", ""),
        ("HTTP/1.1 503 Service Unavailable", ""),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let response_hdrs = format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n{extra_hdr}\r\n"
        );

        let stalled_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = sock.read(&mut req_buf).await;
                let _ = sock.write_all(response_hdrs.as_bytes()).await;
                let _ = sock.flush().await;
                // Hold connection open without sending the 1024-byte body
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
        });

        let client = SseFeedClient::new(
            &format!("http://127.0.0.1:{}", addr.port()),
            "tok_123456",
            "/api/v1/integrations/events/stream",
        )
        .unwrap()
        .with_read_timeout(std::time::Duration::from_millis(150));

        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let (_shut_tx, mut shut_rx) = tokio::sync::watch::channel(false);
        let mut cursors = HashMap::new();
        let mut last_event_id = None;

        let t0 = Instant::now();
        let err = client
            .stream_once(&[42], &mut cursors, &mut last_event_id, &tx, &mut shut_rx)
            .await
            .unwrap_err();
        let elapsed = t0.elapsed();

        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "{status_line} stalled body should time out near 150ms, took {:?}",
            elapsed
        );
        if status_line.contains("429") {
            assert!(
                matches!(err, FeedError::RateLimited { retry_after_secs: 42 }),
                "Expected RateLimited(42), got {err:?}"
            );
        } else if status_line.contains("410") {
            assert!(
                matches!(err, FeedError::CursorExpired { .. }),
                "Expected CursorExpired, got {err:?}"
            );
        } else {
            assert!(
                matches!(err, FeedError::Http { status: 503, .. }),
                "Expected Http(503), got {err:?}"
            );
        }
        stalled_srv.abort();
    }
}

/// 21. Live Vinotify SSE contract: `ready.cursor_expired` resets cursors & reconnects immediately;
///     `event: error` (`unauthorized` / `stream_unavailable`) fails closed instead of looping as malformed item.
#[tokio::test]
async fn sse_ready_cursor_expired_and_error_events() {
    let app = Router::new()
        .route(
            "/ready-expired",
            get(|| async {
                let body = concat!(
                    "event: ready\n",
                    "data: {\"schema_version\":2,\"search_ids\":[42,99],\"cursors\":{\"99\":\"1700-1\"},\"cursor_expired\":{\"42\":{\"requested_cursor\":\"100-0\",\"oldest_cursor\":\"1700-0\",\"reset_cursor\":\"0-0\"}}}\n\n",
                    ": keepalive\n\n"
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(body))
                    .unwrap()
            }),
        )
        .route(
            "/err-unauth",
            get(|| async {
                let body = "event: error\ndata: {\"error\":\"unauthorized\"}\n\n";
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(body))
                    .unwrap()
            }),
        )
        .route(
            "/err-unavail",
            get(|| async {
                let body = "event: error\ndata: {\"error\":\"stream_unavailable\"}\n\n";
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(body))
                    .unwrap()
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://127.0.0.1:{}", addr.port());
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let (_stx, mut srx) = tokio::sync::watch::channel(false);

    // 1. ready with cursor_expired resets search 42 to "$" and returns Ok(()) immediately
    let mut cursors = HashMap::from([("42".to_string(), "100-0".to_string())]);
    let mut last_id = None;
    let c_exp = SseFeedClient::new(&base, "tok", "/ready-expired").unwrap();
    c_exp
        .stream_once(&[42, 99], &mut cursors, &mut last_id, &tx, &mut srx)
        .await
        .unwrap();
    assert_eq!(cursors.get("42").map(String::as_str), Some("$"));
    assert_eq!(cursors.get("99").map(String::as_str), Some("1700-1"));
    let mut saw_42_reset = false;
    while let Ok(msg) = rx.try_recv() {
        if matches!(msg, FeedMessage::CursorAdvance { ref search_id, ref cursor } if search_id == "42" && cursor == "$")
        {
            saw_42_reset = true;
        }
    }
    assert!(saw_42_reset, "cursor_expired in ready must emit CursorAdvance reset for search 42");

    // 2. event: error unauthorized -> FeedError::Unauthorized(401)
    let c_unauth = SseFeedClient::new(&base, "tok", "/err-unauth").unwrap();
    assert!(matches!(
        c_unauth
            .stream_once(&[42], &mut cursors, &mut last_id, &tx, &mut srx)
            .await,
        Err(FeedError::Unauthorized { status: 401 })
    ));

    // 3. event: error stream_unavailable -> FeedError::Transport
    let c_unavail = SseFeedClient::new(&base, "tok", "/err-unavail").unwrap();
    assert!(matches!(
        c_unavail
            .stream_once(&[42], &mut cursors, &mut last_id, &tx, &mut srx)
            .await,
        Err(FeedError::Transport(_))
    ));

    srv.abort();
}

/// 22. Vinotify legacy webhook payload compatibility + identity-bound post-Pay confirmation.
#[tokio::test]
async fn legacy_webhook_payload_and_identity_bound_order_success() {
    // Part A: Legacy Vinotify outbound webhook shape accepted when secret matches
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let state = WebhookRxState::new("secret_webhook_token_abcdef".to_string(), tx);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wh_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, webhook_router(state)).await;
    });

    let http = reqwest::Client::new();
    let legacy_payload = json!({
        "event": "new_items",
        "search_id": 42,
        "search_name": "UK Jackets",
        "item_count": 1,
        "items": [{
            "id": "777123",
            "title": "Arc'teryx Jacket",
            "brand": "Arc'teryx",
            "size": "M",
            "condition": "Very good",
            "price": 25.0,
            "url": "https://www.vinted.co.uk/items/777123-arcteryx-jacket"
        }]
    });
    let resp = http
        .post(format!("http://127.0.0.1:{}/webhook", addr.port()))
        .header("X-Magpie-Secret", "secret_webhook_token_abcdef")
        .json(&legacy_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    match rx.recv().await.unwrap() {
        FeedMessage::Event(ev) => {
            assert_eq!(ev.search_id, "42");
            assert_eq!(ev.market, "UK");
            assert_eq!(ev.currency, "GBP");
            assert_eq!(ev.items.len(), 1);
            assert_eq!(ev.items[0].item_id, "777123");
            assert_eq!(ev.items[0].price_minor, 2_500);
        }
        other => panic!("expected FeedMessage::Event, got {other:?}"),
    }
    wh_srv.abort();

    // Part B: Post-Pay "success" page with mismatched/missing item_ids MUST NOT mark SubmittedConfirmed!
    let cdp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp_addr = cdp_listener.local_addr().unwrap();
    let ws_url = format!("ws://127.0.0.1:{}", cdp_addr.port());
    let cdp_srv = tokio::spawn(async move {
        let mut tid = 1u64;
        while let Ok((stream, _)) = cdp_listener.accept().await {
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(stream).await else { return; };
                let (mut sink, mut read) = ws.split();
                let mut urls: HashMap<String, String> = HashMap::new();
                let mut phases: HashMap<String, String> = HashMap::new();
                let mut items: HashMap<String, String> = HashMap::new();
                while let Some(Ok(msg)) = read.next().await {
                    let Message::Text(t) = msg else { continue };
                    let Ok(req) = serde_json::from_str::<Value>(&t) else { continue };
                    let id = req["id"].as_u64().unwrap_or(0);
                    let method = req["method"].as_str().unwrap_or("");
                    let sid = req["sessionId"].as_str().unwrap_or("").to_string();
                    let params = &req["params"];
                    let res = match method {
                        "Target.createTarget" => { tid += 1; json!({ "targetId": format!("t-{tid}") }) }
                        "Target.attachToTarget" => {
                            let s = format!("s-{}", params["targetId"].as_str().unwrap_or("x"));
                            phases.insert(s.clone(), "home".to_string());
                            json!({ "sessionId": s })
                        }
                        "Page.navigate" => {
                            let u = params["url"].as_str().unwrap_or("").to_string();
                            if let Some(iid) = magpie_v2::markets::extract_listing_id(&u) {
                                items.insert(sid.clone(), iid);
                                phases.insert(sid.clone(), "listing".to_string());
                            }
                            urls.insert(sid.clone(), u);
                            json!({ "frameId": "f1" })
                        }
                        "Input.dispatchMouseEvent" => {
                            if params["type"].as_str() == Some("mouseReleased") {
                                if phases.get(&sid).map(String::as_str) == Some("listing") {
                                    phases.insert(sid.clone(), "checkout".to_string());
                                    let iid = items.get(&sid).cloned().unwrap_or_default();
                                    urls.insert(sid.clone(), format!("https://www.vinted.co.uk/checkout?id={iid}"));
                                } else {
                                    phases.insert(sid.clone(), "paid".to_string());
                                    urls.insert(sid.clone(), "https://www.vinted.co.uk/orders/OLD-999".to_string());
                                }
                            }
                            json!({})
                        }
                        "Runtime.evaluate" => {
                            let expr = params["expression"].as_str().unwrap_or("");
                            let u = urls.get(&sid).cloned().unwrap_or_default();
                            let iid = items.get(&sid).cloned().unwrap_or_default();
                            let val = if expr.contains("price_candidates") {
                                json!({
                                    "url_before": u, "url_after": u, "ready_state": "complete",
                                    "page_state": "normal", "title": "Arc'teryx Jacket", "available": true,
                                    "price_candidates": [{"text": "£20.00", "amount_attr": null, "currency_attr": null}],
                                    "buy_buttons": [{"label": "Buy now", "enabled": true, "x": 500.0, "y": 400.0, "in_viewport": true, "hit_ok": true}]
                                })
                            } else if expr.contains("area_options") {
                                json!({
                                    "url_before": u, "url_after": u, "ready_state": "complete",
                                    "page_state": "normal", "setup_required": false,
                                    "item_links": [{"href": format!("/items/{iid}-jacket"), "text": "Arc'teryx Jacket"}],
                                    "item_links_too_many": false, "item_title": "Arc'teryx Jacket",
                                    "total": {"text": "£24.69", "amount_attr": null, "currency_attr": null},
                                    "postage": {"text": "£2.99", "amount_attr": null, "currency_attr": null},
                                    "fee": {"text": "£1.70", "amount_attr": null, "currency_attr": null},
                                    "area_options": {"too_many": false, "items": [{"checked": true, "label": "Bank card Use a credit or debit card"}]},
                                    "page_options": {"too_many": false, "items": [{"checked": true, "label": "Bank card Use a credit or debit card"}]},
                                    "extras": {"too_many": false, "items": []},
                                    "balances": {"too_many": false, "texts": ["£0.00"], "has_nonzero": false},
                                    "unknown_controls_count": 0, "unknown_controls_too_many": false,
                                    "pay_buttons": [{"label": "Pay", "enabled": true, "x": 500.0, "y": 600.0, "in_viewport": true, "hit_ok": true}]
                                })
                            } else {
                                // Old/unrelated order page showing a DIFFERENT item ID!
                                json!({ "url": u, "state": "success", "order_id": "OLD-999", "item_ids": ["111111"] })
                            };
                            json!({ "result": { "type": "object", "value": val } })
                        }
                        _ => json!({}),
                    };
                    let _ = sink.send(Message::Text(json!({ "id": id, "result": res }).to_string().into())).await;
                }
            });
        }
    });

    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 1, true);
    tab_pool.warm_all().await;
    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let cfg = make_test_config(ExecutionMode::TurboAutoPay, true);
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 150, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store, executor);
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();

    let reps = orch.process_feed_event(sample_event("777999", 2_000)).await;
    assert_eq!(reps.len(), 1);
    assert_eq!(
        reps[0].outcome,
        ExecutionOutcome::UnknownReconcile,
        "Order confirmation with wrong item_id MUST fail closed to UnknownReconcile"
    );
    assert!(!orch.snapshot().armed);
    cdp_srv.abort();
}

/// 23. Control UI endpoints: 7-day telemetry, copy-only saved replies, JSON/CSV order export,
///     and optional authenticated Reselling V3 order push.
#[tokio::test]
async fn control_ui_7d_telemetry_saved_replies_order_export_and_reselling_push() {
    let pushed_count = Arc::new(AtomicUsize::new(0));
    let pushed_srv = Arc::clone(&pushed_count);
    let reselling_app = Router::new().route(
        "/api/v1/integrations/reselling/orders/import",
        post(move |headers: HeaderMap, Json(body): Json<Value>| {
            let cnt = Arc::clone(&pushed_srv);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer test_bearer_token_123456" {
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" })));
                }
                let n = body["orders"].as_array().map(|a| a.len()).unwrap_or(0);
                cnt.fetch_add(n, Ordering::SeqCst);
                (StatusCode::OK, Json(json!({ "imported": n })))
            }
        }),
    );
    let res_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let res_addr = res_listener.local_addr().unwrap();
    let res_srv = tokio::spawn(async move {
        let _ = axum::serve(res_listener, reselling_app).await;
    });

    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 1, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let mut cfg = make_test_config(ExecutionMode::TurboAutoPay, true);
    cfg.feed.base_url = format!("http://127.0.0.1:{}", res_addr.port());
    cfg.feed.enable_reselling_export = true;
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 500, 1_000));
    let orch = Orchestrator::new(cfg, registry, compiled, store, executor);

    // Execute one confirmed order with formula-like title to test CSV injection neutralization too
    orch.arm(ExecutionMode::TurboAutoPay, Some(60), Some("PAY")).unwrap();
    let mut ev = sample_event("888001", 2_000);
    ev.items[0].title = "=HYPERLINK(\"evil\") Arc'teryx Jacket".to_string();
    let reps = orch.process_feed_event(ev).await;
    assert_eq!(reps[0].outcome, ExecutionOutcome::SubmittedConfirmed);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (router, ui_token) = ui_router_with_port(orch, Some(addr.port()));
    let ui_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let base = format!("http://127.0.0.1:{}", addr.port());
    let http = reqwest::Client::new();

    // 1. 7-day telemetry endpoint
    let td: Value = http
        .get(format!("{base}/api/telemetry/7d"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(td["turbo_pay_attempts"], 1);
    assert_eq!(td["pay_succeeded"], 1);
    assert_eq!(td["spend_7d_minor"], 2_469);

    // 2. Saved replies CRUD (copy-only)
    let sr: Value = http
        .get(format!("{base}/api/saved-replies"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!sr["templates"].as_array().unwrap().is_empty());

    let sr_post: Value = http
        .post(format!("{base}/api/saved-replies"))
        .header("X-Magpie-UI-Token", &ui_token)
        .json(&json!({
            "templates": [{ "id": "custom-1", "label": "Fast ship", "body": "Thanks for the quick sale!" }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sr_post["ok"], true);
    assert_eq!(sr_post["templates"].as_array().unwrap().len(), 1);

    // 3. JSON & CSV local order export (formula prefix escaped in CSV!)
    let exp_json: Value = http
        .get(format!("{base}/api/orders/export?format=json"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp_json["count"], 1);
    assert_eq!(exp_json["orders"][0]["item_id"], "888001");

    let exp_csv = http
        .get(format!("{base}/api/orders/export?format=csv"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(exp_csv.contains("888001"));
    assert!(
        exp_csv.contains("\"'=HYPERLINK"),
        "CSV export must neutralize spreadsheet formula prefix; got: {exp_csv}"
    );

    // 4. Push confirmed orders to Vinotify Reselling V3 import endpoint
    let push_res: Value = http
        .post(format!("{base}/api/orders/push-reselling"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(push_res["ok"], true);
    assert_eq!(push_res["pushed"], 1);
    assert_eq!(pushed_count.load(Ordering::SeqCst), 1);

    ui_srv.abort();
    cdp_srv.abort();
    res_srv.abort();
}

/// 24. Auto-Reserve (FastHold) hold manager: tracks active holds, enforces max_active_holds cap,
///     exposes Control UI Focus & Release APIs, handles external tab close, and auto-reaps expired holds.
#[tokio::test]
async fn autocop_hold_manager_caps_focus_release_and_ttl_reap() {
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 2, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let mut cfg = make_test_config(ExecutionMode::FastHold, false);
    cfg.purchase.max_active_holds = 2;
    cfg.purchase.hold_ttl_seconds = 1;
    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store.clone(), executor);
    orch.arm(ExecutionMode::FastHold, Some(60), None).unwrap();

    // Hold 2 items -> both tracked
    let r1 = orch.process_feed_event(sample_event("910001", 2_000)).await;
    let r2 = orch.process_feed_event(sample_event("910002", 2_000)).await;
    assert_eq!(r1[0].outcome, ExecutionOutcome::HeldAtCheckout);
    assert_eq!(r2[0].outcome, ExecutionOutcome::HeldAtCheckout);
    assert_eq!(orch.snapshot().active_holds.len(), 2);

    // 3rd item blocked by max_active_holds = 2
    let r3 = orch.process_feed_event(sample_event("910003", 2_000)).await;
    assert!(r3.is_empty(), "3rd concurrent FastHold must be blocked at max_active_holds=2");
    let skipped = store
        .list_recent_attempts(10)
        .unwrap()
        .into_iter()
        .find(|a| a.item_id == "910003")
        .unwrap();
    assert_eq!(skipped.reason.as_deref(), Some("max_active_holds_reached"));

    // Control UI Focus & Release endpoints work on held tabs
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (router, ui_token) = ui_router_with_port(Arc::clone(&orch), Some(addr.port()));
    let ui_srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://127.0.0.1:{}", addr.port());
    let http = reqwest::Client::new();

    let first_hold_id = orch.snapshot().active_holds[0].attempt_id.clone();
    let focus_res = http
        .post(format!("{base}/api/holds/{first_hold_id}/focus"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap();
    assert_eq!(focus_res.status(), StatusCode::OK);

    let rel_res = http
        .post(format!("{base}/api/holds/{first_hold_id}/release"))
        .header("X-Magpie-UI-Token", &ui_token)
        .send()
        .await
        .unwrap();
    assert_eq!(rel_res.status(), StatusCode::OK);
    assert_eq!(orch.snapshot().active_holds.len(), 1);
    let released_row = store
        .list_recent_attempts(10)
        .unwrap()
        .into_iter()
        .find(|a| a.attempt_id == first_hold_id)
        .unwrap();
    assert_eq!(released_row.state, "released");

    // Wait for 1s hold TTL to expire and verify reap_expired_holds() cleans up remaining hold
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let reaped = orch.reap_expired_holds().await;
    assert_eq!(reaped, 1);
    assert!(orch.snapshot().active_holds.is_empty());

    ui_srv.abort();
    cdp_srv.abort();
}

/// 25. Autocop local precision filters: hide_new_sellers, blocked_sellers, max_estimated_total_minor,
///     highlight_words propagated to HeldCheckoutTab, and local repost suppression.
#[tokio::test]
async fn autocop_seller_reviews_estimated_total_highlights_and_repost_suppression() {
    let (ws_url, cdp_srv) = spawn_mock_cdp_server(0, 2_000, 299, 170).await;
    let cdp = CdpClient::connect(&ws_url).await.unwrap();
    let registry = MarketRegistry::uk();
    let tab_pool = WarmTabPool::new(cdp.clone(), &registry, 2, true);
    tab_pool.warm_all().await;

    let store = Store::open_in_memory().unwrap();
    record_uk_doctor_pass(&store);
    let mut cfg = make_test_config(ExecutionMode::FastHold, false);
    cfg.purchase.hide_reposts_window_seconds = 600;
    let rule = cfg.purchase.rules.searches.get_mut("42").unwrap();
    rule.hide_new_sellers = true;
    rule.min_seller_reviews = Some(5);
    rule.min_seller_rating = Some(4.5);
    rule.blocked_sellers = vec!["scammer99".to_string()];
    rule.max_estimated_total_minor = Some(2_600);
    rule.estimated_shipping_minor = Some(299);
    rule.highlight_words = vec!["gore-tex".to_string()];

    let compiled = CompiledEngine::compile(&cfg.purchase, &[], &registry).unwrap();
    let executor = Arc::new(CdpExecutionEngine::new(cdp, tab_pool).with_timings(1, 300, 500));
    let orch = Orchestrator::new(cfg, registry, compiled, store.clone(), executor);
    orch.arm(ExecutionMode::FastHold, Some(60), None).unwrap();

    let make_rich = |item_id: &str, price: i64, seller: &str, reviews: u32, rating: f64, title: &str| {
        let now = Utc::now();
        let raw = json!({
            "schema_version": 2,
            "event_id": format!("evt-rich-{item_id}"),
            "search_id": "42",
            "market": "UK",
            "currency": "GBP",
            "detected_at": now.to_rfc3339(),
            "items": [{
                "item_id": item_id,
                "market": "UK",
                "currency": "GBP",
                "url": format!("https://www.vinted.co.uk/items/{item_id}-jacket"),
                "title": title,
                "price_minor": price,
                "brand": "Arc'teryx",
                "size": "M",
                "condition": "Very good",
                "seller_login": seller,
                "seller_feedback_count": reviews,
                "seller_rating": rating,
                "photo": "https://images1.vinted.net/t/same_photo_abc.webp?w=800"
            }]
        });
        normalize_feed_event(&raw, FeedTransport::Sse, now, now_us()).unwrap()
    };

    // New seller (0 reviews) -> skipped
    assert!(orch
        .process_feed_event(make_rich("920001", 2_000, "brandnew", 0, 5.0, "Arc'teryx Gore-Tex Jacket"))
        .await
        .is_empty());
    // Blocked seller -> skipped
    assert!(orch
        .process_feed_event(make_rich("920002", 2_000, "Scammer99", 50, 4.9, "Arc'teryx Gore-Tex Jacket"))
        .await
        .is_empty());
    // High estimated total (2400 + 190 fee + 299 ship = 2889 > 2600) -> skipped
    assert!(orch
        .process_feed_event(make_rich("920003", 2_400, "good_seller", 20, 4.9, "Arc'teryx Gore-Tex Jacket"))
        .await
        .is_empty());

    // Valid trusted seller with highlight keyword (2000 + 170 fee + 299 ship = 2469 <= 2600) -> Held!
    let ok_rep = orch
        .process_feed_event(make_rich("920004", 2_000, "good_seller", 20, 0.98, "Arc'teryx Gore-Tex Jacket"))
        .await;
    assert_eq!(ok_rep.len(), 1);
    assert_eq!(ok_rep[0].outcome, ExecutionOutcome::HeldAtCheckout);
    assert_eq!(
        orch.snapshot().active_holds[0].highlighted_words,
        vec!["gore-tex".to_string()]
    );

    // Rapid repost (different item_id, same market/title/price/seller) within 600s -> suppressed!
    let repost = orch
        .process_feed_event(make_rich("920005", 2_000, "good_seller", 20, 0.98, "Arc'teryx Gore-Tex Jacket"))
        .await;
    assert!(repost.is_empty(), "Repost within hide_reposts_window_seconds must be suppressed");
    let rp_row = store
        .list_recent_attempts(10)
        .unwrap()
        .into_iter()
        .find(|a| a.item_id == "920005")
        .unwrap();
    assert_eq!(rp_row.reason.as_deref(), Some("repost_suppressed"));

    cdp_srv.abort();
}

/// 26. Zero-restart SSE search sync: omits search_ids when allowlist empty, syncs ready.search_ids,
///     and recovers from HTTP 400 stale cursor by re-running discovery and pruning paused searches.
#[tokio::test]
async fn autocop_zero_restart_sse_search_sync_and_400_cursor_prune() {
    let sse_calls = Arc::new(AtomicUsize::new(0));
    let sse_calls_srv = Arc::clone(&sse_calls);
    let saw_omitted_ids = Arc::new(AtomicUsize::new(0));
    let saw_omitted_srv = Arc::clone(&saw_omitted_ids);

    let app = Router::new()
        .route(
            "/api/v1/integrations/discovery/v2",
            get(|| async {
                Json(json!({
                    "account_fingerprint": "acct_sync_fp_1",
                    "searches": [
                        { "id": 42, "name": "UK Jackets" },
                        { "id": 99, "name": "New Search Added Live" }
                    ]
                }))
            }),
        )
        .route(
            "/api/v1/integrations/events/stream",
            get(move |axum::extract::RawQuery(raw_q): axum::extract::RawQuery| {
                let calls = Arc::clone(&sse_calls_srv);
                let omitted = Arc::clone(&saw_omitted_srv);
                async move {
                    let q = raw_q.unwrap_or_default();
                    if !q.contains("search_ids=") {
                        omitted.fetch_add(1, Ordering::SeqCst);
                    }
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        // Simulate paused search cursor causing HTTP 400 on first connect
                        Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Body::from("cursors names a search that is not in this request: 77"))
                            .unwrap()
                    } else {
                        // Second connect must have pruned search 77 and receives ready with [42, 99]
                        assert!(
                            !q.contains("77:"),
                            "Stale cursor 77 must be pruned after discovery refresh; query={q}"
                        );
                        let body = "event: ready\ndata: {\"schema_version\":2,\"search_ids\":[42,99],\"cursors\":{\"42\":\"10-0\",\"99\":\"20-0\"},\"cursor_expired\":{}}\n\n: keepalive\n\n";
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(body))
                            .unwrap()
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (tx, mut rx) = tokio::sync::mpsc::channel(32);
    let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
    let initial_cursors = HashMap::from([
        ("42".to_string(), "10-0".to_string()),
        ("77".to_string(), "9-0".to_string()),
    ]);
    let runner = tokio::spawn(run_feed_with_sync(
        format!("http://127.0.0.1:{}", addr.port()),
        "tok_sync_123456".to_string(),
        "/api/v1/integrations/events/stream".to_string(),
        "/api/v1/integrations/events/batch".to_string(),
        "/api/v1/integrations/discovery/v2".to_string(),
        vec![],
        "acct_sync_fp_1".to_string(),
        vec![42, 77],
        initial_cursors,
        1,
        60,
        tx,
        shut_rx,
    ));

    let mut synced_ids: Vec<u64> = Vec::new();
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    while Instant::now() < deadline
        && (synced_ids != vec![42, 99] || sse_calls.load(Ordering::SeqCst) < 2)
    {
        if let Ok(Some(FeedMessage::SearchesSynced { search_ids, .. })) =
            tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await
        {
            synced_ids = search_ids;
        }
    }
    let _ = shut_tx.send(true);
    let _ = runner.await;
    srv.abort();

    assert_eq!(synced_ids, vec![42, 99]);
    assert!(
        sse_calls.load(Ordering::SeqCst) >= 2,
        "Expected second SSE connect after HTTP 400 discovery refresh"
    );
    assert!(
        saw_omitted_ids.load(Ordering::SeqCst) >= 2,
        "Empty search_allowlist must omit search_ids on SSE for live server-side search refresh"
    );
}
