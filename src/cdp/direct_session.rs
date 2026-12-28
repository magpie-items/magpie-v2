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
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::time::{Duration, Instant};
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
    item_id: Option<String>,
    currency: Option<String>,
    item_price_minor: Option<i64>,
    postage_minor: Option<i64>,
    fee_minor: Option<i64>,
    total_minor: Option<i64>,
    balance_minor: Option<i64>,
    payment_method_kind: Option<String>,
    checkout_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FetchSubmitResult {
    ok: bool,
    status: u16,
    #[serde(default)]
    origin_mismatch: bool,
    order_id: Option<String>,
    requires_3ds: Option<bool>,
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
                const body = await resp.json().catch(() => ({{}}));
                return {{
                    ok: resp.ok,
                    status: resp.status,
                    origin_mismatch: false,
                    item_id: body.item_id ? String(body.item_id) : null,
                    currency: body.currency || null,
                    item_price_minor: typeof body.item_price_minor === "number" ? body.item_price_minor : null,
                    postage_minor: typeof body.postage_minor === "number" ? body.postage_minor : null,
                    fee_minor: typeof body.fee_minor === "number" ? body.fee_minor : null,
                    total_minor: typeof body.total_minor === "number" ? body.total_minor : null,
                    balance_minor: typeof body.balance_minor === "number" ? body.balance_minor : null,
                    payment_method_kind: body.payment_method_kind || null,
                    checkout_id: body.checkout_id ? String(body.checkout_id) : null
                }};
            }})({init_cfg})"#
        );

        let preview = match self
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

        if preview.origin_mismatch {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse("checkout_origin_blocked", true, None, Some(tab.target_id), timings);
        }
        if preview.status == 429 {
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
        if !preview.ok {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse(
                format!("direct_session_http_{}", preview.status),
                true,
                None,
                Some(tab.target_id),
                timings,
            );
        }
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

        // Fail closed on negative values, overflow, balance missing/nonzero, sum mismatch, non-card
        let expected_sum = item_p.checked_add(postage).and_then(|v| v.checked_add(fee));
        let violation = if item_p < 0 || postage < 0 || fee < 0 || total < 0 {
            Some("checkout_negative_amount")
        } else if item_id != req.item_id {
            Some("checkout_item_mismatch")
        } else if !cur.eq_ignore_ascii_case(&req.market.currency) {
            Some("checkout_currency_mismatch")
        } else if item_p != req.expected_price_minor {
            Some("checkout_item_price_changed")
        } else if expected_sum != Some(total) {
            Some("checkout_parts_do_not_add_up")
        } else if total > req.max_checkout_total_minor {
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

        // Atomic SQLite CAS click-once financial invariant
        if let Err(err_reason) = guard.claim_pay_click(
            &req.attempt_id,
            &req.day_key,
            cur,
            total,
            req.max_daily_spend_minor,
            req.max_daily_count,
        ) {
            let _ = self.cdp.close_target(&tab.target_id).await;
            return refuse(err_reason, true, Some(total), Some(tab.target_id), timings);
        }

        // Post-CAS panic check immediately before firing submit fetch!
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
                const body = await resp.json().catch(() => ({{}}));
                return {{
                    ok: resp.ok,
                    status: resp.status,
                    origin_mismatch: false,
                    order_id: body.order_id ? String(body.order_id).trim() : null,
                    requires_3ds: Boolean(body.requires_3ds)
                }};
            }})({submit_cfg})"#
        );

        let submit_res = self
            .cdp
            .evaluate_json::<FetchSubmitResult>(&tab.session_id, &submit_expr, true)
            .await;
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
            Ok(r) if r.ok && r.requires_3ds == Some(true) => ExecutionReport {
                outcome: ExecutionOutcome::VerificationRequired,
                reason: Some("3ds_verification_required".to_string()),
                final_total_minor: Some(total),
                order_id: r.order_id,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            },
            // Require a non-empty order_id on HTTP 200 (never mark SubmittedConfirmed without proof!)
            Ok(r) if r.ok => match r.order_id.filter(|s| !s.is_empty()) {
                Some(oid) => ExecutionReport {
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
                None => ExecutionReport {
                    outcome: ExecutionOutcome::UnknownReconcile,
                    reason: Some("direct_session_missing_order_id_reconcile".to_string()),
                    final_total_minor: Some(total),
                    order_id: None,
                    crossed_checkout: true,
                    pay_claimed: true,
                    rate_limited: false,
                    retry_after_secs: None,
                    target_id: Some(tab.target_id),
                    timings,
                },
            },
            Ok(r) if r.status == 429 => ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some("rate_limited_after_submit_reconcile".to_string()),
                final_total_minor: Some(total),
                order_id: r.order_id,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: true,
                retry_after_secs: Some(60),
                target_id: Some(tab.target_id),
                timings,
            },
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
