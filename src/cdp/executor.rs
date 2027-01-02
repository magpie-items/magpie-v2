//! Raw CDP `ExecutionEngine` implementing all 4 browser execution modes with
//! hardened P0/P1 safety invariants:
//! - Exact origin + `/items/<id>` check BEFORE acquiring a tab or navigating (including `OpenInstant`)
//! - Awaits `Page.domContentEventFired` / `Page.navigatedWithinDocument` (bounded fallback) before polling
//! - Checks `panic_flag` + `stop_reason(mode, arm_epoch)` on EVERY listing/checkout probe iteration
//! - Clears URL blocker before `OpenInstant`, `FastHold`/`NeedsUserAction` handoff, and Pay (fail-closed!)
//! - Activates purchase tab before clicking; sends `mouseMoved` BEFORE final re-check & CAS,
//!   then pipelines `mousePressed` + `mouseReleased` immediately after post-CAS panic check
//! - Closes abandoned tabs on `RefusedBeforeClick`, pre-CAS `Panicked`, and pre-CAS `RateLimited`
//! - Post-Pay watch requires exact `url_matches_profile` for `"success"`, treats off-origin redirect as
//!   `VerificationRequired`, and maps post-Pay `login_required`/`captcha` to `UnknownReconcile`.

use crate::cdp::blocker::clear_url_blocker;
use crate::cdp::client::{CdpClient, CdpEvent};
use crate::cdp::probes::{
    build_checkout_probe_expression, build_listing_probe_expression,
    build_reconcile_probe_expression, compare_checkout_evidence, extract_checkout_facts,
    probe_fingerprint, verify_checkout_probe, verify_listing_probe, ProbeFailure, RawCheckoutProbe,
    RawListingProbe, RawReconcileProbe, VerifiedCheckout, VerifiedListing,
};
use crate::cdp::tab_pool::WarmTabPool;
use crate::cdp::{
    ExecutionEngine, ExecutionGuard, ExecutionOutcome, ExecutionReport, ExecutionRequest,
    ExecutionTimings, PromptedCheckoutSummary,
};
use crate::config::{ExecutionMode, ThreeDsAction};
use crate::feed::now_us;
use crate::markets::{
    is_allowed_listing_url, url_matches_profile, DoctorPass, MarketProfile, TOOL_VERSION,
};
use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio::time::{sleep, Duration, Instant};

pub struct CdpExecutionEngine {
    cdp: CdpClient,
    tab_pool: WarmTabPool,
    poll_interval_ms: u64,
    result_watch_ms: u64,
    prompt_timeout_ms: u64,
    dom_event_wait_ms: u64,
    three_ds_action: ThreeDsAction,
}

impl CdpExecutionEngine {
    pub fn new(cdp: CdpClient, tab_pool: WarmTabPool) -> Self {
        Self {
            cdp,
            tab_pool,
            poll_interval_ms: 25,
            result_watch_ms: 75_000,
            prompt_timeout_ms: 15_000,
            dom_event_wait_ms: 120,
            three_ds_action: ThreeDsAction::FocusTab,
        }
    }

    pub fn with_three_ds_action(mut self, action: ThreeDsAction) -> Self {
        self.three_ds_action = action;
        self
    }

    pub fn with_timings(
        mut self,
        poll_interval_ms: u64,
        result_watch_ms: u64,
        prompt_timeout_ms: u64,
    ) -> Self {
        self.poll_interval_ms = poll_interval_ms.max(1);
        self.result_watch_ms = result_watch_ms.max(50);
        self.prompt_timeout_ms = prompt_timeout_ms.max(200);
        // Low-latency tests / mock CDP without DOM lifecycle events skip initial event wait
        self.dom_event_wait_ms = 0;
        self
    }

    /// Awaits `Page.domContentEventFired` or `Page.navigatedWithinDocument` for `session_id`
    /// up to `self.dom_event_wait_ms`, avoiding wasted `Runtime.evaluate` RPCs during navigation.
    async fn await_dom_ready_event(
        &self,
        mut events: broadcast::Receiver<CdpEvent>,
        session_id: &str,
    ) {
        if self.dom_event_wait_ms == 0 {
            return;
        }
        let deadline = Instant::now() + Duration::from_millis(self.dom_event_wait_ms);
        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, events.recv()).await {
                Ok(Ok(ev)) => {
                    if ev.session_id.as_deref() == Some(session_id)
                        && (ev.method == "Page.domContentEventFired"
                            || ev.method == "Page.navigatedWithinDocument")
                    {
                        return;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                _ => return,
            }
        }
    }

    /// Polls `LISTING_PROBE_JS`, checking `panic_flag` and `stop_reason` on EVERY iteration.
    #[allow(clippy::too_many_arguments)]
    async fn wait_and_verify_listing(
        &self,
        session_id: &str,
        profile: &MarketProfile,
        item_id: &str,
        expected_price_minor: i64,
        mode: ExecutionMode,
        arm_epoch: u64,
        guard: &Arc<dyn ExecutionGuard>,
        timeout_ms: u64,
    ) -> Result<VerifiedListing, WaitError> {
        let expr = build_listing_probe_expression(profile);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let panic_flag = guard.panic_flag();
        let mut last_err;

        loop {
            if panic_flag.load(Ordering::Acquire) {
                return Err(WaitError::Panicked("panic_during_listing_wait"));
            }
            if let Some(reason) = guard.stop_reason(mode, arm_epoch) {
                return Err(WaitError::Probe(ProbeFailure::Refused(reason)));
            }

            match self
                .cdp
                .evaluate_json::<RawListingProbe>(session_id, &expr, false)
                .await
            {
                Ok(raw) => match verify_listing_probe(&raw, profile, item_id, expected_price_minor)
                {
                    Ok(verified) => return Ok(verified),
                    Err(ProbeFailure::BlockedState(s)) => {
                        return Err(WaitError::Probe(ProbeFailure::BlockedState(s)));
                    }
                    Err(ProbeFailure::Refused(r)) => {
                        if raw.ready_state == "complete"
                            && matches!(
                                r,
                                "listing_unavailable"
                                    | "listing_price_mismatch"
                                    | "buy_button_denied"
                                    | "buy_button_occluded"
                                    | "buy_button_out_of_viewport"
                            )
                        {
                            return Err(WaitError::Probe(ProbeFailure::Refused(r)));
                        }
                        last_err = ProbeFailure::Refused(r);
                    }
                },
                Err(_) => {
                    last_err = ProbeFailure::Refused("listing_probe_failed");
                }
            }

            if Instant::now() >= deadline {
                return Err(WaitError::Probe(last_err));
            }
            sleep(Duration::from_millis(self.poll_interval_ms)).await;
        }
    }

    /// Polls `CHECKOUT_PROBE_JS`, checking `panic_flag` and `stop_reason` on EVERY iteration.
    #[allow(clippy::too_many_arguments)]
    async fn wait_and_verify_checkout(
        &self,
        session_id: &str,
        profile: &MarketProfile,
        item_id: &str,
        expected_item_price_minor: i64,
        max_checkout_total_minor: i64,
        require_pay_ready: bool,
        mode: ExecutionMode,
        arm_epoch: u64,
        guard: &Arc<dyn ExecutionGuard>,
        timeout_ms: u64,
    ) -> Result<VerifiedCheckout, WaitError> {
        let expr = build_checkout_probe_expression(profile);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let panic_flag = guard.panic_flag();
        let mut last_err;

        loop {
            if panic_flag.load(Ordering::Acquire) {
                return Err(WaitError::Panicked("panic_during_checkout_wait"));
            }
            if let Some(reason) = guard.stop_reason(mode, arm_epoch) {
                return Err(WaitError::Probe(ProbeFailure::Refused(reason)));
            }

            match self
                .cdp
                .evaluate_json::<RawCheckoutProbe>(session_id, &expr, false)
                .await
            {
                Ok(raw) => {
                    match verify_checkout_probe(
                        &raw,
                        profile,
                        item_id,
                        expected_item_price_minor,
                        max_checkout_total_minor,
                        require_pay_ready,
                    ) {
                        Ok(verified) => return Ok(verified),
                        Err(ProbeFailure::BlockedState(s)) => {
                            return Err(WaitError::Probe(ProbeFailure::BlockedState(s)));
                        }
                        Err(ProbeFailure::Refused(r)) => {
                            if crate::markets::is_allowed_checkout_url(&raw.url_before, profile)
                                && raw.ready_state == "complete"
                                && matches!(
                                    r,
                                    "checkout_total_exceeds_limit"
                                        | "checkout_currency_mismatch"
                                        | "checkout_not_single_item"
                                        | "checkout_item_mismatch"
                                        | "checkout_parts_do_not_add_up"
                                        | "payment_method_not_card"
                                        | "payment_balance_in_use"
                                        | "payment_extra_option_selected"
                                        | "payment_area_unknown_control"
                                        | "checkout_setup_required"
                                        | "pay_button_occluded"
                                        | "pay_button_out_of_viewport"
                                )
                            {
                                return Err(WaitError::Probe(ProbeFailure::Refused(r)));
                            }
                            last_err = ProbeFailure::Refused(r);
                        }
                    }
                }
                Err(_) => {
                    last_err = ProbeFailure::Refused("checkout_probe_failed");
                }
            }

            if Instant::now() >= deadline {
                return Err(WaitError::Probe(last_err));
            }
            sleep(Duration::from_millis(self.poll_interval_ms)).await;
        }
    }

    /// Read-only post-click observer. NEVER clicks Pay again!
    /// - Requires BOTH `url_matches_profile(&raw.url, profile)` AND matching `expected_item_id`
    ///   (identity-bound reconciliation) before accepting `"success"`.
    /// - Off-origin navigation after Pay click -> `VerificationRequired` (e.g. bank 3DS).
    /// - Post-Pay `login_required` or `captcha` -> `UnknownReconcile` (forces disarm + reconcile UI).
    async fn watch_after_pay_click(
        &self,
        session_id: &str,
        target_id: &str,
        expected_item_id: &str,
        profile: &MarketProfile,
        guard: &Arc<dyn ExecutionGuard>,
    ) -> (ExecutionOutcome, Option<String>, Option<String>, bool) {
        let expr = build_reconcile_probe_expression();
        let deadline = Instant::now() + Duration::from_millis(self.result_watch_ms);
        let panic_flag = guard.panic_flag();

        loop {
            if panic_flag.load(Ordering::Acquire) {
                return (
                    ExecutionOutcome::UnknownReconcile,
                    Some("panic_during_result_watch".to_string()),
                    None,
                    false,
                );
            }
            if let Ok(raw) = self
                .cdp
                .evaluate_json::<RawReconcileProbe>(session_id, expr, false)
                .await
            {
                let same_origin = url_matches_profile(&raw.url, profile);
                // Off-origin navigation after Pay click (e.g. bank 3DS / ACS / Stripe / Adyen)
                if !raw.url.is_empty() && !same_origin {
                    let _ = self.cdp.activate_target(target_id).await;
                    return (
                        ExecutionOutcome::VerificationRequired,
                        Some("off_origin_bank_verification_required".to_string()),
                        None,
                        false,
                    );
                }
                match raw.state.as_str() {
                    "success" if same_origin => {
                        let item_matched = raw.item_ids.len() == 1
                            && raw.item_ids[0] == expected_item_id;
                        let has_order_id = raw
                            .order_id
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|id| !id.is_empty());
                        if item_matched && has_order_id {
                            return (
                                ExecutionOutcome::SubmittedConfirmed,
                                None,
                                raw.order_id,
                                false,
                            );
                        }
                        // Unverified/mismatched item or missing order_id on success page:
                        // keep polling until full proof appears or timeout -> UnknownReconcile.
                    }
                    "verification_required" => {
                        let _ = self.cdp.activate_target(target_id).await;
                        return (
                            ExecutionOutcome::VerificationRequired,
                            Some("3ds_or_bank_verification_required".to_string()),
                            raw.order_id,
                            false,
                        );
                    }
                    "payment_pending" => {
                        return (
                            ExecutionOutcome::PaymentPending,
                            Some("payment_processing".to_string()),
                            raw.order_id,
                            false,
                        );
                    }
                    "rate_limited" => {
                        return (
                            ExecutionOutcome::UnknownReconcile,
                            Some("rate_limited_after_pay_reconcile".to_string()),
                            raw.order_id,
                            true,
                        );
                    }
                    "payment_failed" => {
                        return (
                            ExecutionOutcome::UnknownReconcile,
                            Some("payment_failed_or_cancelled_reconcile".to_string()),
                            raw.order_id,
                            false,
                        );
                    }
                    "login_required" | "captcha" => {
                        // NEVER treat post-Pay login/captcha as unpaid NeedsUserAction!
                        return (
                            ExecutionOutcome::UnknownReconcile,
                            Some(format!("post_pay_{}_reconcile", raw.state)),
                            raw.order_id,
                            false,
                        );
                    }
                    _ => {}
                }
            }

            if Instant::now() >= deadline {
                return (
                    ExecutionOutcome::UnknownReconcile,
                    Some("payment_result_timeout_reconcile".to_string()),
                    None,
                    false,
                );
            }
            sleep(Duration::from_millis(self.poll_interval_ms.max(20))).await;
        }
    }

    async fn close_abandoned_tab(&self, target_id: &str) {
        let _ = self.cdp.close_target(target_id).await;
    }
}

enum WaitError {
    Panicked(&'static str),
    Probe(ProbeFailure),
}

fn refused_report(
    reason: &str,
    crossed_checkout: bool,
    target_id: Option<String>,
    mut timings: ExecutionTimings,
) -> ExecutionReport {
    timings.completed_at_us = Some(now_us());
    ExecutionReport {
        outcome: ExecutionOutcome::RefusedBeforeClick,
        reason: Some(reason.to_string()),
        final_total_minor: None,
        order_id: None,
        crossed_checkout,
        pay_claimed: false,
        rate_limited: false,
        retry_after_secs: None,
        target_id,
        timings,
    }
}

fn panicked_report(
    reason: &str,
    crossed_checkout: bool,
    pay_claimed: bool,
    final_total_minor: Option<i64>,
    target_id: Option<String>,
    mut timings: ExecutionTimings,
) -> ExecutionReport {
    timings.completed_at_us = Some(now_us());
    ExecutionReport {
        outcome: ExecutionOutcome::Panicked,
        reason: Some(reason.to_string()),
        final_total_minor,
        order_id: None,
        crossed_checkout,
        pay_claimed,
        rate_limited: false,
        retry_after_secs: None,
        target_id,
        timings,
    }
}

fn blocked_report(
    state: &str,
    crossed_checkout: bool,
    target_id: Option<String>,
    mut timings: ExecutionTimings,
) -> ExecutionReport {
    timings.completed_at_us = Some(now_us());
    let is_rl = state == "rate_limited";
    ExecutionReport {
        outcome: if is_rl {
            ExecutionOutcome::RateLimited
        } else {
            ExecutionOutcome::NeedsUserAction
        },
        reason: Some(state.to_string()),
        final_total_minor: None,
        order_id: None,
        crossed_checkout,
        pay_claimed: false,
        rate_limited: is_rl,
        retry_after_secs: if is_rl { Some(60) } else { None },
        target_id,
        timings,
    }
}

#[async_trait]
impl ExecutionEngine for CdpExecutionEngine {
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
    ) -> Result<DoctorReport, String> {
        Ok(run_doctor(&self.cdp, profile, item_url, item_id, nav_timeout_ms).await)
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

        // P0 ORIGIN GUARD: Validate exact origin + /items/<id> BEFORE acquiring any tab or navigating
        // (protects OpenInstant, FastHold, PromptedPay, and TurboAutoPay alike!).
        if !is_allowed_listing_url(&req.item_url, &req.item_id, &req.market) {
            return refused_report("listing_url_origin_blocked", false, None, timings);
        }

        if panic_flag.load(Ordering::Acquire) {
            return panicked_report("panic_stop_active", false, false, None, None, timings);
        }
        if let Some(reason) = guard.stop_reason(req.mode, req.arm_epoch) {
            return refused_report(reason, false, None, timings);
        }

        // Acquire warm tab in O(1)
        let tab = match self.tab_pool.acquire(&req.market).await {
            Ok(t) => t,
            Err(e) => {
                return refused_report(&format!("tab_acquire_failed:{e}"), false, None, timings);
            }
        };

        // MODE 1: OpenInstant — clear media blocker so user sees full listing, navigate & activate
        if req.mode == ExecutionMode::OpenInstant {
            let _ = clear_url_blocker(&self.cdp, &tab.session_id).await;
            timings.nav_started_at_us = Some(now_us());
            if let Err(e) = self.cdp.navigate(&tab.session_id, &req.item_url).await {
                self.close_abandoned_tab(&tab.target_id).await;
                return refused_report(
                    &format!("navigate_failed:{e}"),
                    false,
                    Some(tab.target_id),
                    timings,
                );
            }
            let _ = self.cdp.activate_target(&tab.target_id).await;
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::OpenedTab,
                reason: None,
                final_total_minor: None,
                order_id: None,
                crossed_checkout: false,
                pay_claimed: false,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }

        // Subscribe to DOM lifecycle events BEFORE navigate
        let nav_events = self.cdp.subscribe_events();
        timings.nav_started_at_us = Some(now_us());
        if let Err(e) = self.cdp.navigate(&tab.session_id, &req.item_url).await {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(
                &format!("navigate_failed:{e}"),
                false,
                Some(tab.target_id),
                timings,
            );
        }
        self.await_dom_ready_event(nav_events, &tab.session_id).await;

        // P1 #1: Activate the purchase tab BEFORE running the listing probe so Chrome settles
        // to its final foreground viewport height before Buy now coordinates are measured!
        let _ = self.cdp.activate_target(&tab.target_id).await;

        // Step 1: Single-round-trip atomic listing verification (checks panic/stop every tick)
        let listing = match self
            .wait_and_verify_listing(
                &tab.session_id,
                &req.market,
                &req.item_id,
                req.expected_price_minor,
                req.mode,
                req.arm_epoch,
                &guard,
                req.nav_timeout_ms,
            )
            .await
        {
            Ok(v) => v,
            Err(WaitError::Panicked(r)) => {
                self.close_abandoned_tab(&tab.target_id).await;
                return panicked_report(r, false, false, None, Some(tab.target_id), timings);
            }
            Err(WaitError::Probe(ProbeFailure::BlockedState(st))) => {
                if st == "rate_limited" {
                    self.close_abandoned_tab(&tab.target_id).await;
                } else {
                    let _ = clear_url_blocker(&self.cdp, &tab.session_id).await;
                    let _ = self.cdp.activate_target(&tab.target_id).await;
                }
                return blocked_report(&st, false, Some(tab.target_id), timings);
            }
            Err(WaitError::Probe(ProbeFailure::Refused(r))) => {
                self.close_abandoned_tab(&tab.target_id).await;
                return refused_report(r, false, Some(tab.target_id), timings);
            }
        };

        if panic_flag.load(Ordering::Acquire) {
            self.close_abandoned_tab(&tab.target_id).await;
            return panicked_report(
                "panic_before_buy_now",
                false,
                false,
                None,
                Some(tab.target_id),
                timings,
            );
        }
        if let Some(reason) = guard.stop_reason(req.mode, req.arm_epoch) {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(reason, false, Some(tab.target_id), timings);
        }

        // Click Buy now using post-activation coordinates measured above
        let checkout_events = self.cdp.subscribe_events();
        if let Err(e) = self
            .cdp
            .dispatch_click(&tab.session_id, listing.buy_x, listing.buy_y)
            .await
        {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(
                &format!("buy_click_failed:{e}"),
                false,
                Some(tab.target_id),
                timings,
            );
        }
        self.await_dom_ready_event(checkout_events, &tab.session_id).await;

        // Step 2: Wait for `/checkout` & run single-round-trip atomic checkout verification
        let require_pay_ready = matches!(
            req.mode,
            ExecutionMode::PromptedPay | ExecutionMode::TurboAutoPay
        );
        let checkout = match self
            .wait_and_verify_checkout(
                &tab.session_id,
                &req.market,
                &req.item_id,
                req.expected_price_minor,
                req.max_checkout_total_minor,
                require_pay_ready,
                req.mode,
                req.arm_epoch,
                &guard,
                req.nav_timeout_ms,
            )
            .await
        {
            Ok(v) => v,
            Err(WaitError::Panicked(r)) => {
                self.close_abandoned_tab(&tab.target_id).await;
                return panicked_report(r, true, false, None, Some(tab.target_id), timings);
            }
            Err(WaitError::Probe(ProbeFailure::BlockedState(st))) => {
                if st == "rate_limited" {
                    self.close_abandoned_tab(&tab.target_id).await;
                } else {
                    let _ = clear_url_blocker(&self.cdp, &tab.session_id).await;
                    let _ = self.cdp.activate_target(&tab.target_id).await;
                }
                return blocked_report(&st, true, Some(tab.target_id), timings);
            }
            Err(WaitError::Probe(ProbeFailure::Refused(r))) => {
                self.close_abandoned_tab(&tab.target_id).await;
                return refused_report(r, true, Some(tab.target_id), timings);
            }
        };
        timings.checkout_ready_at_us = Some(now_us());

        // MODE 2: FastHold — clear media blocker + focus tab for 1-click human Pay
        if req.mode == ExecutionMode::FastHold {
            let _ = clear_url_blocker(&self.cdp, &tab.session_id).await;
            let _ = self.cdp.activate_target(&tab.target_id).await;
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::HeldAtCheckout,
                reason: None,
                final_total_minor: Some(checkout.total_minor),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: false,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }

        // MODE 3: PromptedPay — request operator approval via local Control UI
        if req.mode == ExecutionMode::PromptedPay {
            let now = Utc::now();
            let summary = PromptedCheckoutSummary {
                attempt_id: req.attempt_id.clone(),
                item_id: checkout.item_id.clone(),
                title: checkout.title.clone(),
                market: req.market.code.clone(),
                currency: checkout.currency.clone(),
                item_price_minor: checkout.item_price_minor,
                postage_minor: checkout.postage_minor,
                fee_minor: checkout.fee_minor,
                total_minor: checkout.total_minor,
                payment_method: checkout.payment_method.clone(),
                requested_at: now,
                expires_at: now + ChronoDuration::milliseconds(self.prompt_timeout_ms as i64),
            };
            if let Err(reason) = guard
                .request_prompted_approval(&req.attempt_id, summary, self.prompt_timeout_ms)
                .await
            {
                self.close_abandoned_tab(&tab.target_id).await;
                return refused_report(reason, true, Some(tab.target_id), timings);
            }
        }

        // Clear URL blocker BEFORE Pay click — FAIL CLOSED if clearing fails! (Preserves 3DS/challenge UI)
        if clear_url_blocker(&self.cdp, &tab.session_id).await.is_err() {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(
                "clear_url_blocker_failed_before_pay",
                true,
                Some(tab.target_id),
                timings,
            );
        }

        // Activate purchase tab and send mouseMoved BEFORE final checkout re-check + CAS
        let _ = self.cdp.activate_target(&tab.target_id).await;
        if let Err(e) = self
            .cdp
            .move_mouse(&tab.session_id, checkout.pay_x, checkout.pay_y)
            .await
        {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(
                &format!("pay_mouse_move_failed:{e}"),
                true,
                Some(tab.target_id),
                timings,
            );
        }

        // Mandatory fresh checkout re-check + drift check + live runtime limit check right before CAS
        let live_before_recheck = guard.live_limits();
        if req.expected_price_minor > live_before_recheck.max_item_price_minor {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(
                "item_price_exceeds_limit",
                true,
                Some(tab.target_id),
                timings,
            );
        }
        let effective_max_checkout_total = req
            .max_checkout_total_minor
            .min(live_before_recheck.max_checkout_total_minor);

        let final_checkout = match self
            .wait_and_verify_checkout(
                &tab.session_id,
                &req.market,
                &req.item_id,
                req.expected_price_minor,
                effective_max_checkout_total,
                true,
                req.mode,
                req.arm_epoch,
                &guard,
                2_000,
            )
            .await
        {
            Ok(v) => v,
            Err(WaitError::Panicked(r)) => {
                self.close_abandoned_tab(&tab.target_id).await;
                return panicked_report(r, true, false, None, Some(tab.target_id), timings);
            }
            Err(WaitError::Probe(ProbeFailure::BlockedState(st))) => {
                if st == "rate_limited" {
                    self.close_abandoned_tab(&tab.target_id).await;
                }
                return blocked_report(&st, true, Some(tab.target_id), timings);
            }
            Err(WaitError::Probe(ProbeFailure::Refused(r))) => {
                self.close_abandoned_tab(&tab.target_id).await;
                return refused_report(r, true, Some(tab.target_id), timings);
            }
        };
        if let Err(drift) = compare_checkout_evidence(&checkout, &final_checkout) {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(drift, true, Some(tab.target_id), timings);
        }

        // FINAL PANIC + STOP CHECK IMMEDIATELY BEFORE ATOMIC CAS CLAIM
        if panic_flag.load(Ordering::Acquire) {
            self.close_abandoned_tab(&tab.target_id).await;
            return panicked_report(
                "panic_before_pay_click",
                true,
                false,
                Some(final_checkout.total_minor),
                Some(tab.target_id),
                timings,
            );
        }
        if let Some(reason) = guard.stop_reason(req.mode, req.arm_epoch) {
            self.close_abandoned_tab(&tab.target_id).await;
            return refused_report(reason, true, Some(tab.target_id), timings);
        }

        // ATOMIC SQLITE CAS CLAIM coordinated under control + live limits lock (click-once invariant!)
        let (_claim_token, _dispatch_guard) = match guard.claim_pay_click(
            req.mode,
            req.arm_epoch,
            &req.attempt_id,
            &final_checkout.currency,
            req.expected_price_minor,
            final_checkout.total_minor,
            effective_max_checkout_total,
            req.max_daily_spend_minor,
            req.max_daily_count,
        ) {
            Ok(v) => v,
            Err(err_reason) => {
                self.close_abandoned_tab(&tab.target_id).await;
                return refused_report(&err_reason, true, Some(tab.target_id), timings);
            }
        };

        // Record pre-dispatch intent in SQLite BEFORE the final authorization check (P3-06 / R2-P1-01)
        if let Err(e) = guard.record_pay_dispatch_intent(&req.attempt_id) {
            tracing::error!(
                attempt_id = %req.attempt_id,
                error = %e,
                "failed to record pay dispatch intent; aborting fail-closed before click"
            );
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some(format!("pay_dispatch_intent_persist_failed:{e}")),
                final_total_minor: Some(final_checkout.total_minor),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }

        // FINAL SERIALIZED DISPATCH AUTHORIZATION immediately before browser Pay click!
        // Catches panic, disarm, mode change, auth_error, 429 cooldown, active-claim integrity,
        // and live per-item/checkout/daily limit tightening right before sending CDP click (R2-P1-01).
        if panic_flag.load(Ordering::Acquire) {
            return panicked_report(
                "panic_after_cas_before_click",
                true,
                true,
                Some(final_checkout.total_minor),
                Some(tab.target_id),
                timings,
            );
        }
        if let Err(stop) = guard.authorize_dispatch(
            req.mode,
            req.arm_epoch,
            &req.attempt_id,
            req.expected_price_minor,
            final_checkout.total_minor,
            effective_max_checkout_total,
        ) {
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some(format!("dispatch_aborted_after_cas_before_click:{stop}")),
                final_total_minor: Some(final_checkout.total_minor),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }

        // Dispatch mousePressed + mouseReleased immediately with zero intervening SQLite I/O!
        timings.pay_clicked_at_us = Some(now_us());
        let click_res = self
            .cdp
            .press_and_release_click(&tab.session_id, final_checkout.pay_x, final_checkout.pay_y)
            .await;
        guard.record_pay_dispatched(&req.attempt_id);
        if let Err(e) = click_res {
            timings.completed_at_us = Some(now_us());
            return ExecutionReport {
                outcome: ExecutionOutcome::UnknownReconcile,
                reason: Some(format!("pay_click_dispatch_error:{e}")),
                final_total_minor: Some(final_checkout.total_minor),
                order_id: None,
                crossed_checkout: true,
                pay_claimed: true,
                rate_limited: false,
                retry_after_secs: None,
                target_id: Some(tab.target_id),
                timings,
            };
        }

        // Read-only post-click watch
        let (outcome, reason, order_id, rl) = self
            .watch_after_pay_click(
                &tab.session_id,
                &tab.target_id,
                &req.item_id,
                &req.market,
                &guard,
            )
            .await;
        if outcome == ExecutionOutcome::VerificationRequired
            && self.three_ds_action == ThreeDsAction::NewWindow
        {
            // Keep the active 3DS tab untouched (never navigate away from a bank POST session)
            // and open a dedicated NEW Chrome attention window (P3-04), then re-focus the 3DS tab.
            if let Ok(notice_tid) = self.cdp.create_window_target("about:blank").await {
                if let Ok(notice_sid) = self.cdp.attach_to_target(&notice_tid).await {
                    let msg = serde_json::to_string(&format!(
                        "Magpie v2: 3DS Bank Verification Required for item {} ({}). Complete verification in the active Vinted checkout tab, then reconcile in the Control UI.",
                        req.item_id, req.market.code
                    ))
                    .unwrap_or_else(|_| "\"Magpie v2: 3DS Verification Required\"".to_string());
                    let expr = format!(
                        "(function(){{document.title='Magpie v2 - 3DS Verification Required';document.body.style.cssText='background:#111;color:#fde68a;font:18px/1.5 monospace;padding:32px';document.body.textContent={msg};}})()"
                    );
                    let _ = self.cdp.evaluate_json::<serde_json::Value>(&notice_sid, &expr, false).await;
                }
            }
            let _ = self.cdp.activate_target(&tab.target_id).await;
        }
        timings.completed_at_us = Some(now_us());

        ExecutionReport {
            outcome,
            reason,
            final_total_minor: Some(final_checkout.total_minor),
            order_id,
            crossed_checkout: true,
            pay_claimed: true,
            rate_limited: rl,
            retry_after_secs: if rl { Some(60) } else { None },
            target_id: Some(tab.target_id),
            timings,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub market: String,
    pub hold_passed: bool,
    pub pay_passed: bool,
    pub steps: Vec<DoctorStep>,
    pub facts: Vec<(String, String)>,
    pub pass: Option<DoctorPass>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorStep {
    pub id: String,
    pub ok: bool,
    pub scope: String,
    pub detail: String,
}

pub async fn run_doctor(
    cdp: &CdpClient,
    profile: &MarketProfile,
    item_url: &str,
    item_id: &str,
    nav_timeout_ms: u64,
) -> DoctorReport {
    let mut steps = Vec::new();
    let mut facts = Vec::new();
    let mut add = |id: &str, ok: bool, scope: &str, detail: String| {
        steps.push(DoctorStep {
            id: id.to_string(),
            ok,
            scope: scope.to_string(),
            detail,
        });
    };
    let timeout_ms = nav_timeout_ms.clamp(3_000, 30_000);

    if profile.buy_now_labels.is_empty() {
        add(
            "buy_now_label",
            false,
            "hold",
            "No Buy now label configured for market".to_string(),
        );
        return DoctorReport {
            market: profile.code.clone(),
            hold_passed: false,
            pay_passed: false,
            steps,
            facts,
            pass: None,
        };
    }
    add("buy_now_label", true, "hold", profile.buy_now_labels.join(", "));

    let target_id = match cdp.create_target(item_url, false).await {
        Ok(id) => id,
        Err(e) => {
            add("open_item", false, "hold", e.to_string());
            return DoctorReport {
                market: profile.code.clone(),
                hold_passed: false,
                pay_passed: false,
                steps,
                facts,
                pass: None,
            };
        }
    };
    let session_id = match cdp.attach_to_target(&target_id).await {
        Ok(s) => s,
        Err(e) => {
            add("attach_tab", false, "hold", e.to_string());
            return DoctorReport {
                market: profile.code.clone(),
                hold_passed: false,
                pay_passed: false,
                steps,
                facts,
                pass: None,
            };
        }
    };
    let _ = cdp.enable_page(&session_id).await;
    let _ = cdp.activate_target(&target_id).await;

    // Bounded polling loop waiting for live Vinted SPA hydration on the listing page
    let listing_expr = build_listing_probe_expression(profile);
    let listing_deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut last_listing_raw: Option<RawListingProbe> = None;
    let mut verified_listing_pair: Option<(crate::markets::ParsedMoney, VerifiedListing)> = None;
    let mut last_listing_err = "listing_probe_timeout".to_string();

    while Instant::now() < listing_deadline {
        match cdp
            .evaluate_json::<RawListingProbe>(&session_id, &listing_expr, false)
            .await
        {
            Ok(raw) => {
                if raw.page_state != "normal" {
                    last_listing_err = raw.page_state.clone();
                    last_listing_raw = Some(raw);
                    break;
                }
                let obs = raw.price_candidates.iter().find_map(|c| {
                    crate::markets::parse_money(
                        &c.text,
                        c.amount_attr.as_deref(),
                        c.currency_attr.as_deref(),
                        Some(profile.number),
                        Some(&profile.currency),
                    )
                    .filter(|m| m.currency == profile.currency)
                });
                if let Some(price) = obs {
                    match verify_listing_probe(&raw, profile, item_id, price.amount_minor) {
                        Ok(v) => {
                            verified_listing_pair = Some((price, v));
                            last_listing_raw = Some(raw);
                            break;
                        }
                        Err(ProbeFailure::BlockedState(st)) => {
                            last_listing_err = st;
                            last_listing_raw = Some(raw);
                            break;
                        }
                        Err(ProbeFailure::Refused(r)) => {
                            last_listing_err = r.to_string();
                            last_listing_raw = Some(raw);
                        }
                    }
                } else {
                    last_listing_err = "listing_price_unreadable".to_string();
                    last_listing_raw = Some(raw);
                }
            }
            Err(e) => {
                last_listing_err = e.to_string();
            }
        }
        sleep(Duration::from_millis(250)).await;
    }

    let Some((obs_price, verified_listing)) = verified_listing_pair else {
        if let Some(raw) = last_listing_raw {
            facts.push(("listing_url".to_string(), raw.url_before));
            facts.push(("listing_page_state".to_string(), raw.page_state));
            facts.push(("listing_ready_state".to_string(), raw.ready_state));
            facts.push((
                "listing_price_candidates".to_string(),
                raw.price_candidates
                    .iter()
                    .map(|p| p.text.clone())
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
            facts.push((
                "listing_buy_buttons".to_string(),
                raw.buy_buttons
                    .iter()
                    .map(|b| b.label.clone())
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
        add("listing_verify", false, "hold", last_listing_err);
        return DoctorReport {
            market: profile.code.clone(),
            hold_passed: false,
            pay_passed: false,
            steps,
            facts,
            pass: None,
        };
    };

    add(
        "listing_price",
        true,
        "hold",
        format!(
            "{:.2} {}",
            obs_price.amount_minor as f64 / 100.0,
            obs_price.currency
        ),
    );
    add(
        "listing_verify",
        true,
        "hold",
        format!("Buy button '{}'", verified_listing.buy_label),
    );

    if let Err(e) = cdp
        .dispatch_click(&session_id, verified_listing.buy_x, verified_listing.buy_y)
        .await
    {
        add("press_buy_now", false, "hold", e.to_string());
        return DoctorReport {
            market: profile.code.clone(),
            hold_passed: false,
            pay_passed: false,
            steps,
            facts,
            pass: None,
        };
    }
    add("press_buy_now", true, "hold", "Clicked Buy now once".to_string());

    // Bounded polling loop waiting for /checkout navigation + hydration
    let checkout_expr = build_checkout_probe_expression(profile);
    let checkout_deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut last_checkout_raw: Option<RawCheckoutProbe> = None;
    let mut last_checkout_err = "checkout_probe_timeout".to_string();

    while Instant::now() < checkout_deadline {
        match cdp
            .evaluate_json::<RawCheckoutProbe>(&session_id, &checkout_expr, false)
            .await
        {
            Ok(raw) => {
                let on_checkout = crate::markets::is_allowed_checkout_url(&raw.url_before, profile);
                let blocked = raw.page_state != "normal";
                let hold_ready = on_checkout
                    && verify_checkout_probe(
                        &raw,
                        profile,
                        item_id,
                        obs_price.amount_minor,
                        i64::MAX,
                        false,
                    )
                    .is_ok();
                let pay_ready = hold_ready
                    && (!profile.pay_eligible
                        || !profile.checkout_labels.is_complete_for_pay()
                        || verify_checkout_probe(
                            &raw,
                            profile,
                            item_id,
                            obs_price.amount_minor,
                            i64::MAX,
                            true,
                        )
                        .is_ok());
                let setup_blocked = on_checkout && raw.setup_required;
                last_checkout_raw = Some(raw);
                if blocked || setup_blocked || pay_ready {
                    break;
                }
                if hold_ready {
                    // Give checkout payment widgets a short moment to hydrate before final check
                    sleep(Duration::from_millis(400)).await;
                    if let Ok(settled) = cdp
                        .evaluate_json::<RawCheckoutProbe>(&session_id, &checkout_expr, false)
                        .await
                    {
                        last_checkout_raw = Some(settled);
                    }
                    break;
                }
            }
            Err(e) => {
                last_checkout_err = e.to_string();
            }
        }
        sleep(Duration::from_millis(250)).await;
    }

    let Some(raw_checkout) = last_checkout_raw else {
        add("checkout_probe", false, "hold", last_checkout_err);
        return DoctorReport {
            market: profile.code.clone(),
            hold_passed: false,
            pay_passed: false,
            steps,
            facts,
            pass: None,
        };
    };

    facts = extract_checkout_facts(&raw_checkout);

    let hold_ok = match verify_checkout_probe(
        &raw_checkout,
        profile,
        item_id,
        obs_price.amount_minor,
        i64::MAX,
        false,
    ) {
        Ok(v) => {
            add(
                "checkout_hold",
                true,
                "hold",
                format!(
                    "Reached /checkout; total {:.2} {}",
                    v.total_minor as f64 / 100.0,
                    v.currency
                ),
            );
            true
        }
        Err(e) => {
            add("checkout_hold", false, "hold", e.reason().to_string());
            false
        }
    };

    let pay_ok =
        if hold_ok && profile.pay_eligible && profile.checkout_labels.is_complete_for_pay() {
            match verify_checkout_probe(
                &raw_checkout,
                profile,
                item_id,
                obs_price.amount_minor,
                i64::MAX,
                true,
            ) {
                Ok(v) => {
                    add(
                        "checkout_pay_readiness",
                        true,
                        "pay",
                        format!(
                            "Verified sum ({} + {} + {} = {}), Bank card only, 0 balance, Pay button pinned (NOT clicked)",
                            v.item_price_minor, v.postage_minor, v.fee_minor, v.total_minor
                        ),
                    );
                    true
                }
                Err(e) => {
                    add("checkout_pay_readiness", false, "pay", e.reason().to_string());
                    false
                }
            }
        } else {
            add(
                "checkout_pay_readiness",
                false,
                "pay",
                "Market not pay-eligible or hold checks failed".to_string(),
            );
            false
        };

    let pass = Some(DoctorPass {
        market: profile.code.clone(),
        tool_version: TOOL_VERSION.to_string(),
        probe_fingerprint: probe_fingerprint().to_string(),
        labels_hash: profile.labels_hash(),
        hold_passed: hold_ok,
        pay_passed: pay_ok,
        verified_at: Utc::now().to_rfc3339(),
    });

    DoctorReport {
        market: profile.code.clone(),
        hold_passed: hold_ok,
        pay_passed: pay_ok,
        steps,
        facts,
        pass,
    }
}
