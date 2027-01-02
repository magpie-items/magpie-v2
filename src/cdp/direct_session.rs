//! Opt-in local browser-context `DirectSessionEngine` (`150–350 ms` execution track)
//! and `doctor --capture` CDP network-recording helper.
//!
//! Hardened safety invariants:
//! - Refuses ALL modes except `ExecutionMode::TurboAutoPay`.
//! - ZERO guessed or hardcoded private Vinted checkout API endpoints.
//! - Contract paths MUST start with `/api/` or `/web/api/` and NEVER `//`.
//! - JS checks `window.location.origin === cfg.expectedOrigin` before every `window.fetch`.
//! - JS returns `balance_minor: null` (NEVER `0`) when missing; Rust fails closed unless `Some(0)`.
//! - Rejects negative amounts, uses `checked_add`, verifies exact sum + card-only + caps.
//! - Enforces Panic `AtomicBool` both BEFORE and AFTER atomic SQLite CAS `claim_pay_click`.
//! - Requires non-empty `order_id` on HTTP 200 submit (else returns `UnknownReconcile`).

use crate::cdp::client::CdpClient;
use crate::cdp::tab_pool::WarmTabPool;
use crate::cdp::{
    ExecutionEngine, ExecutionGuard, ExecutionOutcome, ExecutionReport, ExecutionRequest,
    ExecutionTimings,
};
use crate::config::ExecutionMode;
use crate::feed::now_us;
use crate::markets::{is_allowed_listing_url, MarketProfile, TOOL_VERSION};
use crate::store::Store;
use async_trait::async_trait;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Map as JsonMap, Number as JsonNumber, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;
use url::Url;

fn is_safe_same_origin_api_path(path: &str) -> bool {
    !path.starts_with("//") && (path.starts_with("/api/") || path.starts_with("/web/api/"))
}

/// Operator-captured, verified same-origin checkout endpoint contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectSessionContract {
    pub market: String,
    pub origin: String,
    pub tool_version: String,
    pub checkout_init_path: String,
    pub checkout_init_method: String,
    pub checkout_read_path: Option<String>,
    pub checkout_submit_path: Option<String>,
    pub checkout_submit_method: String,
    pub captured_at: String,
    pub contract_hash: String,
}

impl DirectSessionContract {
    pub fn compute_hash(&self) -> String {
        let payload = json!({
            "market": self.market,
            "origin": self.origin,
            "tool_version": self.tool_version,
            "init": [&self.checkout_init_method, &self.checkout_init_path],
            "read": &self.checkout_read_path,
            "submit": [&self.checkout_submit_method, &self.checkout_submit_path],
        });
        let mut h = Sha256::new();
        h.update(payload.to_string().as_bytes());
        hex::encode(h.finalize())[..32].to_string()
    }

    pub fn is_valid_for(&self, profile: &MarketProfile) -> bool {
        if self.market != profile.code || self.origin != profile.origin {
            return false;
        }
        if self.tool_version != TOOL_VERSION {
            return false;
        }
        if !is_safe_same_origin_api_path(&self.checkout_init_path) {
            return false;
        }
        if let Some(sub) = &self.checkout_submit_path {
            if !is_safe_same_origin_api_path(sub) {
                return false;
            }
        }
        self.contract_hash == self.compute_hash()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedEndpoint {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub content_type: Option<String>,
}

pub async fn run_doctor_capture(
    cdp: &CdpClient,
    profile: &MarketProfile,
    capture_seconds: u64,
) -> Vec<CapturedEndpoint> {
    let mut rx = cdp.subscribe_events();
    let deadline = Instant::now() + Duration::from_secs(capture_seconds.clamp(1, 180));
    let mut seen = BTreeSet::new();
    let mut captured = Vec::new();
    let mut methods_by_req_id = std::collections::HashMap::<String, String>::new();

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(ev)) => {
                if ev.method == "Network.requestWillBeSent" {
                    let req_id = ev
                        .params
                        .get("requestId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let method = ev
                        .params
                        .pointer("/request/method")
                        .and_then(|v| v.as_str())
                        .unwrap_or("GET");
                    if !req_id.is_empty() {
                        methods_by_req_id.insert(req_id.to_string(), method.to_uppercase());
                    }
                } else if ev.method == "Network.responseReceived" {
                    let req_id = ev
                        .params
                        .get("requestId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let url_str = ev
                        .params
                        .pointer("/response/url")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let status = ev
                        .params
                        .pointer("/response/status")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0) as u16;
                    let content_type = ev
                        .params
                        .pointer("/response/mimeType")
                        .and_then(|v| v.as_str())
                        .map(String::from);

                    if let Ok(parsed) = Url::parse(url_str) {
                        if parsed.scheme() == "https"
                            && parsed.host_str() == Some(profile.host.as_str())
                            && (parsed.path().starts_with("/api/")
                                || parsed.path().starts_with("/web/api/")
                                || parsed.path().contains("/checkout"))
                        {
                            let method = methods_by_req_id
                                .remove(req_id)
                                .unwrap_or_else(|| "GET".to_string());
                            let path = parsed.path().to_string();
                            let key = (method.clone(), path.clone(), status);
                            if seen.insert(key) {
                                captured.push(CapturedEndpoint {
                                    method,
                                    path,
                                    status,
                                    content_type,
                                });
                            }
                        }
                    }
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
            Err(_) => break,
        }
    }

    captured
}

pub fn save_direct_session_contract(
    store: &Store,
    contract: &DirectSessionContract,
) -> Result<(), crate::store::StoreError> {
    let key = format!("direct_session_contract:{}", contract.market.to_ascii_uppercase());
    store.set_setting(&key, contract)
}

pub fn load_direct_session_contract(
    store: &Store,
    market: &str,
) -> Result<Option<DirectSessionContract>, crate::store::StoreError> {
    let key = format!("direct_session_contract:{}", market.to_ascii_uppercase());
    store.get_setting(&key)
}

#[derive(Debug, Deserialize)]
struct FetchCheckoutPreview {
    ok: bool,
    status: u16,
    #[serde(default)]
    origin_mismatch: bool,
    #[serde(default)]
    raw_body: Option<String>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    item_price_minor: Option<i64>,
    #[serde(default)]
    postage_minor: Option<i64>,
    #[serde(default)]
    fee_minor: Option<i64>,
    #[serde(default)]
    total_minor: Option<i64>,
    #[serde(default)]
    balance_minor: Option<i64>,
    #[serde(default)]
    payment_method_kind: Option<String>,
    #[serde(default)]
    checkout_id: Option<String>,
}

/// Strict recursive JSON deserializer that rejects ANY duplicate object keys (exact or
/// case-insensitive) at every nesting level so duplicate JSON keys cannot conceal conflicting
/// payment statuses, order IDs, checkout IDs, or 3DS requirements (R2-P1-03).
struct StrictNoDupValue;

impl<'de> DeserializeSeed<'de> for StrictNoDupValue {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::Number(JsonNumber::from(v)))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::Number(JsonNumber::from(v)))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
                JsonNumber::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> Result<Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element_seed(StrictNoDupValue)? {
                    vec.push(elem);
                }
                Ok(Value::Array(vec))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut out = JsonMap::new();
                let mut seen_folded = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    // NFKC + full Unicode lowercase prevents compatibility/case-folding bypasses
                    // such as U+212A Kelvin sign (`checKout_id` vs `checkout_id`)!
                    let folded = key.nfkc().collect::<String>().to_lowercase();
                    if !seen_folded.insert(folded) {
                        return Err(de::Error::custom("duplicate_json_key"));
                    }
                    let val = map.next_value_seed(StrictNoDupValue)?;
                    out.insert(key, val);
                }
                Ok(Value::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

fn parse_strict_json_object(raw_text: &str) -> Result<JsonMap<String, Value>, &'static str> {
    let mut de = serde_json::Deserializer::from_str(raw_text);
    let val = StrictNoDupValue
        .deserialize(&mut de)
        .map_err(|_| "strict_json_parse_failed")?;
    de.end().map_err(|_| "strict_json_trailing_data")?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err("strict_json_not_object"),
    }
}

fn parse_preview_fields(raw: &FetchCheckoutPreview) -> Result<FetchCheckoutPreview, &'static str> {
    let Some(raw_text) = &raw.raw_body else {
        return Ok(FetchCheckoutPreview {
            ok: raw.ok,
            status: raw.status,
            origin_mismatch: raw.origin_mismatch,
            raw_body: None,
            truncated: raw.truncated,
            item_id: raw.item_id.clone(),
            currency: raw.currency.clone(),
            item_price_minor: raw.item_price_minor,
            postage_minor: raw.postage_minor,
            fee_minor: raw.fee_minor,
            total_minor: raw.total_minor,
            balance_minor: raw.balance_minor,
            payment_method_kind: raw.payment_method_kind.clone(),
            checkout_id: raw.checkout_id.clone(),
        });
    };
    if raw.truncated {
        return Err("direct_session_preview_truncated");
    }
    let map = parse_strict_json_object(raw_text).map_err(|_| "direct_session_preview_invalid_json")?;
    let get_id = |k: &str| -> Result<Option<String>, &'static str> {
        match map.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => extract_exact_id_value(v).map_err(|_| "direct_session_preview_invalid_id"),
        }
    };
    let get_i64 = |k: &str| -> Option<i64> {
        map.get(k).and_then(|v| v.as_i64())
    };
    let get_str = |k: &str| -> Option<String> {
        map.get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    Ok(FetchCheckoutPreview {
        ok: raw.ok,
        status: raw.status,
        origin_mismatch: raw.origin_mismatch,
        raw_body: None,
        truncated: false,
        item_id: get_id("item_id")?,
        currency: get_str("currency"),
        item_price_minor: get_i64("item_price_minor"),
        postage_minor: get_i64("postage_minor"),
        fee_minor: get_i64("fee_minor"),
        total_minor: get_i64("total_minor"),
        balance_minor: get_i64("balance_minor"),
        payment_method_kind: get_str("payment_method_kind"),
        checkout_id: get_id("checkout_id")?,
    })
}

#[derive(Debug, Deserialize)]
struct FetchSubmitResult {
    ok: bool,
    status: u16,
    #[serde(default)]
    origin_mismatch: bool,
    #[serde(default)]
    raw_body: Option<String>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    order_id: Option<String>,
    #[serde(default)]
    order_ids: Vec<String>,
    #[serde(default)]
    requires_3ds: Option<bool>,
    #[serde(default)]
    payment_status: Option<String>,
    #[serde(default)]
    payment_statuses: Vec<String>,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    item_ids: Vec<String>,
    #[serde(default)]
    checkout_id: Option<String>,
    #[serde(default)]
    checkout_ids: Vec<String>,
}

#[derive(Default)]
struct ParsedSubmitEvidence {
    requires_3ds: bool,
    order_ids: Vec<String>,
    payment_statuses: Vec<String>,
    item_ids: Vec<String>,
    checkout_ids: Vec<String>,
    ambiguous: bool,
}

fn push_unique(list: &mut Vec<String>, val: String) {
    if !val.is_empty() && !list.contains(&val) {
        list.push(val);
    }
}

fn extract_exact_id_value(v: &Value) -> Result<Option<String>, ()> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => {
            let t = s.trim();
            Ok((!t.is_empty()).then(|| t.to_string()))
        }
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(Some(u.to_string()))
            } else if let Some(i) = n.as_i64() {
                Ok(Some(i.to_string()))
            } else {
                // Non-integer or >u64::MAX float cannot be trusted as an exact ID
                Err(())
            }
        }
        _ => Err(()),
    }
}

fn collect_submit_evidence_recursive(
    v: &Value,
    parent_key: Option<&str>,
    depth: usize,
    nodes: &mut usize,
    acc: &mut ParsedSubmitEvidence,
) {
    if depth > 12 || *nodes >= 512 {
        acc.ambiguous = true;
        return;
    }
    *nodes += 1;
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                let kl = k.nfkc().collect::<String>().to_lowercase();
                if kl == "requires_3ds" {
                    match val {
                        Value::Null | Value::Bool(false) => {}
                        Value::Bool(true) => acc.requires_3ds = true,
                        Value::String(s) => {
                            let norm = s.trim().to_ascii_lowercase();
                            if matches!(norm.as_str(), "true" | "1" | "yes" | "required") {
                                acc.requires_3ds = true;
                            } else {
                                acc.ambiguous = true;
                            }
                        }
                        Value::Number(n) => {
                            if n.as_i64().is_some_and(|v| v != 0)
                                || n.as_u64().is_some_and(|v| v != 0)
                            {
                                acc.requires_3ds = true;
                            } else {
                                acc.ambiguous = true;
                            }
                        }
                        _ => acc.ambiguous = true,
                    }
                }
                if kl == "payment_status" {
                    match val {
                        Value::Null => {}
                        Value::String(s) => {
                            let norm = s.trim().to_ascii_lowercase();
                            if !norm.is_empty() {
                                push_unique(&mut acc.payment_statuses, norm);
                            }
                        }
                        _ => acc.ambiguous = true,
                    }
                }
                if kl == "order_id" || (kl == "id" && parent_key == Some("order")) {
                    match extract_exact_id_value(val) {
                        Ok(Some(id)) => push_unique(&mut acc.order_ids, id),
                        Ok(None) => {}
                        Err(()) => acc.ambiguous = true,
                    }
                }
                if kl == "item_id" || (kl == "id" && parent_key == Some("item")) {
                    match extract_exact_id_value(val) {
                        Ok(Some(id)) => push_unique(&mut acc.item_ids, id),
                        Ok(None) => {}
                        Err(()) => acc.ambiguous = true,
                    }
                }
                if kl == "checkout_id" || (kl == "id" && parent_key == Some("checkout")) {
                    match extract_exact_id_value(val) {
                        Ok(Some(id)) => push_unique(&mut acc.checkout_ids, id),
                        Ok(None) => {}
                        Err(()) => acc.ambiguous = true,
                    }
                }
                let child_parent = match kl.as_str() {
                    "orders" => Some("order"),
                    "items" => Some("item"),
                    "checkouts" => Some("checkout"),
                    other => Some(other),
                };
                collect_submit_evidence_recursive(val, child_parent, depth + 1, nodes, acc);
            }
        }
        Value::Array(arr) => {
            for elem in arr {
                collect_submit_evidence_recursive(elem, parent_key, depth + 1, nodes, acc);
            }
        }
        _ => {}
    }
}

fn parse_submit_evidence(r: &FetchSubmitResult) -> ParsedSubmitEvidence {
    let mut acc = ParsedSubmitEvidence {
        requires_3ds: r.requires_3ds == Some(true),
        ..Default::default()
    };
    if let Some(raw_text) = &r.raw_body {
        if r.truncated {
            acc.ambiguous = true;
            return acc;
        }
        match parse_strict_json_object(raw_text) {
            Ok(map) => {
                let mut nodes = 0usize;
                collect_submit_evidence_recursive(
                    &Value::Object(map),
                    None,
                    0,
                    &mut nodes,
                    &mut acc,
                );
            }
            Err(_) => {
                acc.ambiguous = true;
            }
        }
        return acc;
    }
    for s in r.payment_status.iter().chain(r.payment_statuses.iter()) {
        let norm = s.trim().to_ascii_lowercase();
        push_unique(&mut acc.payment_statuses, norm);
    }
    for s in r.order_id.iter().chain(r.order_ids.iter()) {
        push_unique(&mut acc.order_ids, s.trim().to_string());
    }
    for s in r.item_id.iter().chain(r.item_ids.iter()) {
        push_unique(&mut acc.item_ids, s.trim().to_string());
    }
    for s in r.checkout_id.iter().chain(r.checkout_ids.iter()) {
        push_unique(&mut acc.checkout_ids, s.trim().to_string());
    }
    acc
}

pub struct DirectSessionEngine {
    cdp: CdpClient,
    tab_pool: WarmTabPool,
    store: Store,
}

impl DirectSessionEngine {
    pub fn new(cdp: CdpClient, tab_pool: WarmTabPool, store: Store) -> Self {
        Self {
            cdp,
            tab_pool,
            store,
        }
    }
}

fn refuse(
    reason: impl Into<String>,
    crossed_checkout: bool,
    final_total_minor: Option<i64>,
    target_id: Option<String>,
    mut timings: ExecutionTimings,
) -> ExecutionReport {
    timings.completed_at_us = Some(now_us());
    ExecutionReport {
        outcome: ExecutionOutcome::RefusedBeforeClick,
        reason: Some(reason.into()),
        final_total_minor,
        order_id: None,
        crossed_checkout,
        pay_claimed: false,
        rate_limited: false,
        retry_after_secs: None,
        target_id,
        timings,
    }
}

#[async_trait]
impl ExecutionEngine for DirectSessionEngine {
    fn warm_tab_count(&self) -> usize {
        self.tab_pool.total_warm_tabs()
    }

    async fn focus_tab(&self, target_id: &str) -> Result<(), String> {
        self.cdp
            .activate_target(target_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn close_tab(&self, target_id: &str) -> Result<(), String> {
        self.cdp
            .close_target(target_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn run_doctor_check(
        &self,
        profile: &MarketProfile,
        item_url: &str,
        item_id: &str,
        nav_timeout_ms: u64,
    ) -> Result<crate::cdp::executor::DoctorReport, String> {
        Ok(crate::cdp::executor::run_doctor(
            &self.cdp,
            profile,
            item_url,
            item_id,
            nav_timeout_ms,
        )
        .await)
    }

    async fn open_market_tab(&self, origin: &str) -> Result<String, String> {
        let tid = self
            .cdp
            .create_target(&format!("{origin}/"), false)
            .await
            .map_err(|e| e.to_string())?;
        let _ = self.cdp.activate_target(&tid).await;
        Ok(tid)
    }

    async fn execute(
        &self,
        req: ExecutionRequest,
        guard: Arc<dyn ExecutionGuard>,
    ) -> ExecutionReport {
        let mut timings = ExecutionTimings::default();
        let panic_flag = guard.panic_flag();

        // DirectSessionEngine ONLY permits TurboAutoPay (never bypasses human Hold/PromptedPay!)
        if req.mode != ExecutionMode::TurboAutoPay {
            return refuse("direct_session_requires_turbo_auto_pay", false, None, None, timings);
        }

        // Exact origin + listing URL validation
        if !is_allowed_listing_url(&req.item_url, &req.item_id, &req.market) {
            return refuse("listing_url_origin_blocked", false, None, None, timings);
        }

        if panic_flag.load(Ordering::Acquire) {
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::Panicked,
                reason: Some("panic_stop_active".to_string()),
                final_total_minor: None,
                order_id: None,
                crossed_checkout: false,
                pay_claimed: false,
                rate_limited: false,
                retry_after_secs: None,
                target_id: None,
                timings,
            };
        }
        if let Some(reason) = guard.stop_reason(req.mode, req.arm_epoch) {
            return refuse(reason, false, None, None, timings);
        }

        let contract = match load_direct_session_contract(&self.store, &req.market.code) {
            Ok(Some(c)) if c.is_valid_for(&req.market) => c,
            _ => {
                return refuse("direct_session_contract_missing", false, None, None, timings);
            }
        };

        let Some(submit_path_tpl) = &contract.checkout_submit_path else {
            return refuse("direct_session_submit_path_unverified", false, None, None, timings);
        };

        let tab = match self.tab_pool.acquire(&req.market).await {
            Ok(t) => t,
            Err(e) => return refuse(format!("tab_acquire_failed:{e}"), false, None, None, timings),
        };

        timings.nav_started_at_us = Some(now_us());
        let init_path = contract
            .checkout_init_path
            .replace("{item_id}", &req.item_id);
        if !is_safe_same_origin_api_path(&init_path) {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse("direct_session_unsafe_init_path", false, None, Some(tab.target_id), timings);
        }

        let init_cfg = json!({
            "expectedOrigin": req.market.origin,
            "path": init_path,
            "method": contract.checkout_init_method,
            "itemId": req.item_id,
        });

        let init_expr = format!(
            r#"(async (cfg) => {{
                if (window.location.origin !== cfg.expectedOrigin) {{
                    return {{ ok: false, status: 0, origin_mismatch: true }};
                }}
                const resp = await window.fetch(cfg.path, {{
                    method: cfg.method,
                    credentials: "include",
                    headers: {{ "Accept": "application/json", "Content-Type": "application/json" }},
                    body: cfg.method === "GET" ? undefined : JSON.stringify({{ item_id: cfg.itemId }})
                }});
                const rawText = await resp.text().catch(() => "");
                const maxBytes = 65536;
                return {{
                    ok: resp.ok,
                    status: resp.status,
                    origin_mismatch: false,
                    raw_body: rawText.slice(0, maxBytes),
                    truncated: rawText.length > maxBytes
                }};
            }})({init_cfg})"#
        );

        let preview_raw = match self
            .cdp
            .evaluate_json::<FetchCheckoutPreview>(&tab.session_id, &init_expr, true)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                let _ = self.cdp.close_target(&tab.target_id).await;
                return refuse(
                    format!("direct_session_init_failed:{e}"),
                    true,
                    None,
                    Some(tab.target_id),
                    timings,
                );
            }
        };

        if preview_raw.origin_mismatch {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse("checkout_origin_blocked", true, None, Some(tab.target_id), timings);
        }
        if preview_raw.status == 429 {
            let _ = self.cdp.close_target(&tab.target_id).await;
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::RateLimited,
                reason: Some("rate_limited".to_string()),
                final_total_minor: None,
                order_id: None,
                crossed_checkout: true,
                pay_claimed: false,
                rate_limited: true,
                retry_after_secs: Some(60),
                target_id: Some(tab.target_id),
                timings,
            };
        }
        if !preview_raw.ok {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse(
                format!("direct_session_http_{}", preview_raw.status),
                true,
                None,
                Some(tab.target_id),
                timings,
            );
        }
        let preview = match parse_preview_fields(&preview_raw) {
            Ok(p) => p,
            Err(reason) => {
                let _ = self.cdp.close_target(&tab.target_id).await;
                return refuse(reason, true, None, Some(tab.target_id), timings);
            }
        };
        timings.checkout_ready_at_us = Some(now_us());

        let (Some(item_id), Some(cur), Some(item_p), Some(postage), Some(fee), Some(total)) = (
            preview.item_id.as_deref(),
            preview.currency.as_deref(),
            preview.item_price_minor,
            preview.postage_minor,
            preview.fee_minor,
            preview.total_minor,
        ) else {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse("checkout_sum_not_checked", true, None, Some(tab.target_id), timings);
        };

        // Fail closed on negative values, overflow, balance missing/nonzero, sum mismatch, non-card, or live limit reduction
        let live_limits = guard.live_limits();
        let effective_max_total = req
            .max_checkout_total_minor
            .min(live_limits.max_checkout_total_minor);
        let expected_sum = item_p.checked_add(postage).and_then(|v| v.checked_add(fee));
        let violation = if item_p < 0 || postage < 0 || fee < 0 || total < 0 {
            Some("checkout_negative_amount")
        } else if item_id != req.item_id {
            Some("checkout_item_mismatch")
        } else if !cur.eq_ignore_ascii_case(&req.market.currency) {
            Some("checkout_currency_mismatch")
        } else if item_p != req.expected_price_minor {
            Some("checkout_item_price_changed")
        } else if item_p > live_limits.max_item_price_minor {
            Some("item_price_exceeds_limit")
        } else if expected_sum != Some(total) {
            Some("checkout_parts_do_not_add_up")
        } else if total > effective_max_total {
            Some("checkout_total_exceeds_limit")
        } else if preview.balance_minor.is_none() {
            Some("payment_balance_unreadable")
        } else if preview.balance_minor != Some(0) {
            Some("payment_balance_in_use")
        } else if preview.payment_method_kind.as_deref() != Some("card") {
            Some("payment_method_not_card")
        } else {
            None
        };
        if let Some(reason) = violation {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse(reason, true, Some(total), Some(tab.target_id), timings);
        }

        if submit_path_tpl.contains("{checkout_id}") {
            let safe_cid = preview
                .checkout_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|cid| {
                    !cid.is_empty()
                        && cid.len() <= 128
                        && cid
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                });
            if !safe_cid {
                let _ = self.cdp.close_target(&tab.target_id).await;
                return refuse(
                    "direct_session_invalid_checkout_id",
                    true,
                    Some(total),
                    Some(tab.target_id),
                    timings,
                );
            }
        }
        let submit_path = submit_path_tpl
            .replace("{item_id}", &req.item_id)
            .replace("{checkout_id}", preview.checkout_id.as_deref().unwrap_or(""));
        if !is_safe_same_origin_api_path(&submit_path) {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse(
                "direct_session_unsafe_submit_path",
                true,
                Some(total),
                Some(tab.target_id),
                timings,
            );
        }

        if panic_flag.load(Ordering::Acquire) {
            let _ = self.cdp.close_target(&tab.target_id).await;
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::Panicked,
                reason: Some("panic_before_pay_click".to_string()),
                final_total_minor: Some(total),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: false,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }
        if let Some(reason) = guard.stop_reason(req.mode, req.arm_epoch) {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse(reason, true, Some(total), Some(tab.target_id), timings);
        }

        // Atomic SQLite CAS click-once financial invariant coordinated under control + live limits lock
        let (_claim_token, _dispatch_guard) = match guard.claim_pay_click(
            req.mode,
            req.arm_epoch,
            &req.attempt_id,
            cur,
            req.expected_price_minor,
            total,
            effective_max_total,
            req.max_daily_spend_minor,
            req.max_daily_count,
        ) {
            Ok(v) => v,
            Err(err_reason) => {
                let _ = self.cdp.close_target(&tab.target_id).await;
                return refuse(err_reason, true, Some(total), Some(tab.target_id), timings);
            }
        };

        if let Err(e) = guard.record_pay_dispatch_intent(&req.attempt_id) {
            tracing::error!(
                attempt_id = %req.attempt_id,
                error = %e,
                "failed to record direct-session dispatch intent; aborting fail-closed before submit"
            );
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some(format!("pay_dispatch_intent_persist_failed:{e}")),
                final_total_minor: Some(total),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }

        // FINAL SERIALIZED DISPATCH AUTHORIZATION immediately before window.fetch (R2-P1-01 / R2-P2-09)
        if panic_flag.load(Ordering::Acquire) {
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::Panicked,
                reason: Some("panic_after_cas_before_click".to_string()),
                final_total_minor: Some(total),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }
        if let Err(stop) = guard.authorize_dispatch(
            req.mode,
            req.arm_epoch,
            &req.attempt_id,
            req.expected_price_minor,
            total,
            effective_max_total,
        ) {
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some(format!("dispatch_aborted_after_cas_before_click:{stop}")),
                final_total_minor: Some(total),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }

        timings.pay_clicked_at_us = Some(now_us());
        let submit_cfg = json!({
            "expectedOrigin": req.market.origin,
            "path": submit_path,
            "method": contract.checkout_submit_method,
            "checkoutId": preview.checkout_id,
        });
        let submit_expr = format!(
            r#"(async (cfg) => {{
                if (window.location.origin !== cfg.expectedOrigin) {{
                    return {{ ok: false, status: 0, origin_mismatch: true }};
                }}
                const resp = await window.fetch(cfg.path, {{
                    method: cfg.method,
                    credentials: "include",
                    headers: {{ "Accept": "application/json", "Content-Type": "application/json" }},
                    body: JSON.stringify({{ checkout_id: cfg.checkoutId }})
                }});
                const rawText = await resp.text().catch(() => "");
                const maxBytes = 65536;
                return {{
                    ok: resp.ok,
                    status: resp.status,
                    origin_mismatch: false,
                    raw_body: rawText.slice(0, maxBytes),
                    truncated: rawText.length > maxBytes
                }};
            }})({submit_cfg})"#
        );

        let submit_res = self
            .cdp
            .evaluate_json::<FetchSubmitResult>(&tab.session_id, &submit_expr, true)
            .await;
        guard.record_pay_dispatched(&req.attempt_id);
        timings.completed_at_us = Some(now_us());

        match submit_res {
            Ok(r) if r.origin_mismatch => ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some("direct_session_submit_origin_mismatch_reconcile".to_string()),
                final_total_minor: Some(total),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            },
            Ok(r) if r.ok => {
                let ev = parse_submit_evidence(&r);
                let single_order_id = if ev.order_ids.len() == 1 {
                    Some(ev.order_ids[0].clone())
                } else {
                    None
                };
                if ev.requires_3ds {
                    return ExecutionReport {
                        outcome: ExecutionOutcome::VerificationRequired,
                        reason: Some("3ds_verification_required".to_string()),
                        final_total_minor: Some(total),
                        order_id: single_order_id,
                        crossed_checkout: true,
                        pay_claimed: true,
                        rate_limited: false,
                        retry_after_secs: None,
                        target_id: Some(tab.target_id),
                        timings,
                    };
                }
                if ev.ambiguous {
                    return ExecutionReport {
                        outcome: ExecutionOutcome::UnknownReconcile,
                        reason: Some(
                            "direct_session_ambiguous_or_unconfirmed_payment_reconcile".to_string(),
                        ),
                        final_total_minor: Some(total),
                        order_id: single_order_id,
                        crossed_checkout: true,
                        pay_claimed: true,
                        rate_limited: false,
                        retry_after_secs: None,
                        target_id: Some(tab.target_id),
                        timings,
                    };
                }

                let expected_checkout = preview
                    .checkout_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let single_status = if ev.payment_statuses.len() == 1 {
                    Some(ev.payment_statuses[0].as_str())
                } else {
                    None
                };
                let explicitly_paid = matches!(
                    single_status,
                    Some("paid" | "succeeded" | "confirmed" | "captured")
                );
                let item_conflict = ev.item_ids.iter().any(|id| id != &req.item_id);
                let checkout_conflict = match expected_checkout {
                    Some(exp) => ev.checkout_ids.iter().any(|id| id != exp),
                    None => !ev.checkout_ids.is_empty(),
                };
                let has_verified_identity =
                    (!ev.item_ids.is_empty() || !ev.checkout_ids.is_empty())
                        && !item_conflict
                        && !checkout_conflict;

                match single_order_id {
                    Some(oid) if explicitly_paid && has_verified_identity => ExecutionReport {
                        outcome: ExecutionOutcome::SubmittedConfirmed,
                        reason: None,
                        final_total_minor: Some(total),
                        order_id: Some(oid),
                        crossed_checkout: true,
                        pay_claimed: true,
                        rate_limited: false,
                        retry_after_secs: None,
                        target_id: Some(tab.target_id),
                        timings,
                    },
                    Some(oid)
                        if matches!(
                            single_status,
                            Some("pending" | "processing" | "requires_action")
                        ) && !item_conflict
                            && !checkout_conflict =>
                    {
                        ExecutionReport {
                            outcome: ExecutionOutcome::PaymentPending,
                            reason: Some(format!(
                                "direct_session_status_{}",
                                single_status.unwrap_or("pending")
                            )),
                            final_total_minor: Some(total),
                            order_id: Some(oid),
                            crossed_checkout: true,
                            pay_claimed: true,
                            rate_limited: false,
                            retry_after_secs: None,
                            target_id: Some(tab.target_id),
                            timings,
                        }
                    }
                    other_oid => ExecutionReport {
                        outcome: ExecutionOutcome::UnknownReconcile,
                        reason: Some(
                            "direct_session_ambiguous_or_unconfirmed_payment_reconcile".to_string(),
                        ),
                        final_total_minor: Some(total),
                        order_id: other_oid,
                        crossed_checkout: true,
                        pay_claimed: true,
                        rate_limited: false,
                        retry_after_secs: None,
                        target_id: Some(tab.target_id),
                        timings,
                    },
                }
            }
            Ok(r) if r.status == 429 => {
                let ev = parse_submit_evidence(&r);
                ExecutionReport {
                    outcome: ExecutionOutcome::UnknownReconcile,
                    reason: Some("rate_limited_after_submit_reconcile".to_string()),
                    final_total_minor: Some(total),
                    order_id: (ev.order_ids.len() == 1).then(|| ev.order_ids[0].clone()),
                    crossed_checkout: true,
                    pay_claimed: true,
                    rate_limited: true,
                    retry_after_secs: Some(60),
                    target_id: Some(tab.target_id),
                    timings,
                }
            }
            _ => ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some("direct_session_submit_uncertain_reconcile".to_string()),
                final_total_minor: Some(total),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            },
        }
    }
}
