//! Central HFT Orchestrator tying Feed -> Pre-compiled Rule Engine -> Policy/Budget/CAS ->
//! Execution Engine -> SQLite Latency Telemetry + Instant `AtomicBool` Panic Kill-Switch
//! + Monotonic `arm_epoch` Anti-Race Guard.

use crate::cdp::probes::probe_fingerprint;
use crate::cdp::{
    ExecutionEngine, ExecutionGuard, ExecutionOutcome, ExecutionReport, ExecutionRequest,
    PendingApproval, PromptedCheckoutSummary,
};
use crate::config::{AppConfig, ExecutionMode, ThreeDsAction, CAP_ARM_DURATION_SECONDS};
use crate::feed::{now_us, FeedEvent, FeedItem, FeedMessage, FeedTransport};
use crate::markets::{
    doctor_pass_is_current, is_allowed_listing_url, DoctorScope, MarketRegistry, TOOL_VERSION,
};
use crate::rules::{fold_text, CompiledEngine, ItemPriority, MatchInput, MatchScratch};
use crate::store::{
    utc_day_key, AdmitOutcome, AttemptState, CooldownState, DailyUsage, LatencyTrace,
    PayClaimToken, SevenDaySummary, Store, StoreError,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketDoctorStatus {
    pub market: String,
    pub hold_current: bool,
    pub pay_current: bool,
    pub verified_at: Option<String>,
}

/// Live `FastHold` (Auto-Reserve) browser tab parked on `/checkout`, controllable from the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeldCheckoutTab {
    pub attempt_id: String,
    pub target_id: String,
    pub item_id: String,
    pub search_id: String,
    pub market: String,
    pub title: String,
    pub url: String,
    pub item_price_minor: i64,
    pub total_minor: i64,
    pub currency: String,
    pub highlighted_words: Vec<String>,
    pub held_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    pub armed: bool,
    pub armed_until: Option<DateTime<Utc>>,
    pub arm_epoch: u64,
    pub mode: ExecutionMode,
    pub panic_active: bool,
    pub panic_reason: Option<String>,
    pub transport: FeedTransport,
    pub last_heartbeat: Option<DateTime<Utc>>,
    pub synced_search_count: usize,
    pub last_discovery_at: Option<DateTime<Utc>>,
    pub warm_tab_count: usize,
    pub active_holds: Vec<HeldCheckoutTab>,
    pub max_active_holds: usize,
    pub hold_ttl_seconds: u64,
    pub hide_reposts_window_seconds: u64,
    pub markets: Vec<String>,
    pub active_profile: String,
    pub available_profiles: Vec<String>,
    pub debug_port: u16,
    pub three_ds_action: ThreeDsAction,
    pub three_ds_audio_chime: bool,
    pub unsettled_payments: u32,
    pub doctor_status: Vec<MarketDoctorStatus>,
    pub seven_day: SevenDaySummary,
    pub daily_usage: DailyUsage,
    pub max_daily_spend_minor: i64,
    pub max_daily_count: u32,
    pub hourly_checkouts: u32,
    pub max_hourly_checkouts: u32,
    pub consecutive_failures: u32,
    pub max_consecutive_failures: u32,
    pub cooldown: CooldownState,
    pub pending_approvals: Vec<PromptedCheckoutSummary>,
    pub feed_blocked: bool,
    pub auth_error: Option<String>,
    pub auto_submit_configured: bool,
    pub reselling_export_enabled: bool,
    pub tool_version: String,
    pub probe_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub kind: String,
    pub at: DateTime<Utc>,
    pub payload: serde_json::Value,
}

struct LiveControl {
    armed: bool,
    armed_until: Option<DateTime<Utc>>,
    mode: ExecutionMode,
    panic_reason: Option<String>,
    transport: FeedTransport,
    last_heartbeat: Option<DateTime<Utc>>,
    synced_search_count: usize,
    last_discovery_at: Option<DateTime<Utc>>,
    auth_error: Option<String>,
    pay_phrase_confirmed: bool,
}

#[derive(Default)]
struct HoldTracker {
    tabs: HashMap<String, HeldCheckoutTab>,
    in_flight: usize,
}

struct HoldSlotGuard {
    tracker: Arc<Mutex<HoldTracker>>,
    released: bool,
}

impl HoldSlotGuard {
    fn commit(mut self, attempt_id: String, tab: HeldCheckoutTab) {
        if let Ok(mut guard) = self.tracker.lock() {
            guard.in_flight = guard.in_flight.saturating_sub(1);
            guard.tabs.insert(attempt_id, tab);
        }
        self.released = true;
    }
}

impl Drop for HoldSlotGuard {
    fn drop(&mut self) {
        if !self.released {
            if let Ok(mut guard) = self.tracker.lock() {
                guard.in_flight = guard.in_flight.saturating_sub(1);
            }
        }
    }
}

pub struct Orchestrator {
    pub config: AppConfig,
    pub registry: MarketRegistry,
    pub rules: CompiledEngine,
    pub store: Store,
    pub executor: Arc<dyn ExecutionEngine>,
    panic_stop: Arc<AtomicBool>,
    keep_chrome_open: Mutex<Option<Arc<AtomicBool>>>,
    arm_epoch: AtomicU64,
    control: Mutex<LiveControl>,
    approvals: Mutex<HashMap<String, PendingApproval>>,
    held_tabs: Arc<Mutex<HoldTracker>>,
    telemetry_tx: broadcast::Sender<TelemetryEvent>,
}

impl Orchestrator {
    pub fn new(
        config: AppConfig,
        registry: MarketRegistry,
        rules: CompiledEngine,
        store: Store,
        executor: Arc<dyn ExecutionEngine>,
    ) -> Arc<Self> {
        let (telemetry_tx, _) = broadcast::channel(512);
        let initial_mode = config.purchase.mode;
        Arc::new(Self {
            config,
            registry,
            rules,
            store,
            executor,
            panic_stop: Arc::new(AtomicBool::new(false)),
            keep_chrome_open: Mutex::new(None),
            arm_epoch: AtomicU64::new(0),
            control: Mutex::new(LiveControl {
                armed: false,
                armed_until: None,
                mode: initial_mode,
                panic_reason: None,
                transport: FeedTransport::Sse,
                last_heartbeat: None,
                synced_search_count: 0,
                last_discovery_at: None,
                auth_error: None,
                pay_phrase_confirmed: false,
            }),
            approvals: Mutex::new(HashMap::new()),
            held_tabs: Arc::new(Mutex::new(HoldTracker::default())),
            telemetry_tx,
        })
    }

    pub fn set_synced_searches(&self, count: usize, at: DateTime<Utc>) {
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.synced_search_count = count;
            ctrl.last_discovery_at = Some(at);
        }
    }

    pub fn active_holds(&self) -> Vec<HeldCheckoutTab> {
        let mut list: Vec<HeldCheckoutTab> = self
            .held_tabs
            .lock()
            .map(|m| m.tabs.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by_key(|b| std::cmp::Reverse(b.held_at));
        list
    }

    fn try_reserve_hold_slot(&self) -> Option<HoldSlotGuard> {
        let mut tracker = self.held_tabs.lock().ok()?;
        if tracker.tabs.len().saturating_add(tracker.in_flight)
            >= self.config.purchase.max_active_holds
        {
            return None;
        }
        tracker.in_flight += 1;
        Some(HoldSlotGuard {
            tracker: Arc::clone(&self.held_tabs),
            released: false,
        })
    }

    pub async fn focus_held_tab(&self, attempt_id: &str) -> Result<(), String> {
        let target_id = self
            .held_tabs
            .lock()
            .ok()
            .and_then(|m| m.tabs.get(attempt_id).map(|h| h.target_id.clone()))
            .ok_or_else(|| "held_tab_not_found".to_string())?;
        self.executor.focus_tab(&target_id).await?;
        self.emit("hold_focused", serde_json::json!({ "attempt_id": attempt_id }));
        Ok(())
    }

    pub async fn release_held_tab(&self, attempt_id: &str, reason: &str) -> Result<(), String> {
        let removed = self
            .held_tabs
            .lock()
            .ok()
            .and_then(|mut m| m.tabs.remove(attempt_id))
            .ok_or_else(|| "held_tab_not_found".to_string())?;
        let _ = self.executor.close_tab(&removed.target_id).await;
        let _ = self.store.release_held_attempt(attempt_id, reason);
        self.emit(
            "hold_released",
            serde_json::json!({ "attempt_id": attempt_id, "reason": reason }),
        );
        Ok(())
    }

    /// Releases and closes any `FastHold` tabs whose `expires_at` has elapsed.
    pub async fn reap_expired_holds(&self) -> usize {
        let now = Utc::now();
        let expired: Vec<HeldCheckoutTab> = self
            .held_tabs
            .lock()
            .map(|mut tracker| {
                let ids: Vec<String> = tracker
                    .tabs
                    .iter()
                    .filter_map(|(k, v)| {
                        v.expires_at
                            .filter(|exp| *exp <= now)
                            .map(|_| k.clone())
                    })
                    .collect();
                ids.into_iter()
                    .filter_map(|id| tracker.tabs.remove(&id))
                    .collect()
            })
            .unwrap_or_default();

        let count = expired.len();
        for tab in expired {
            let _ = self.executor.close_tab(&tab.target_id).await;
            let _ = self
                .store
                .release_held_attempt(&tab.attempt_id, "hold_ttl_expired");
            self.emit(
                "hold_released",
                serde_json::json!({ "attempt_id": tab.attempt_id, "reason": "hold_ttl_expired" }),
            );
        }
        count
    }

    /// Removes a held tab record when the user closes the Chrome tab directly.
    pub fn evict_held_target(&self, target_id: &str) -> bool {
        let removed = self.held_tabs.lock().ok().and_then(|mut tracker| {
            let key = tracker
                .tabs
                .iter()
                .find(|(_, v)| v.target_id == target_id)
                .map(|(k, _)| k.clone())?;
            tracker.tabs.remove(&key)
        });
        if let Some(tab) = removed {
            let _ = self
                .store
                .release_held_attempt(&tab.attempt_id, "tab_closed_externally");
            self.emit(
                "hold_released",
                serde_json::json!({ "attempt_id": tab.attempt_id, "reason": "tab_closed_externally" }),
            );
            true
        } else {
            false
        }
    }

    pub fn bind_keep_chrome_open(&self, flag: Arc<AtomicBool>) {
        if let Ok(mut slot) = self.keep_chrome_open.lock() {
            *slot = Some(flag);
        }
    }

    fn mark_keep_chrome_open(&self) {
        if let Ok(slot) = self.keep_chrome_open.lock() {
            if let Some(flag) = slot.as_ref() {
                flag.store(true, Ordering::Release);
            }
        }
    }

    pub fn subscribe_telemetry(&self) -> broadcast::Receiver<TelemetryEvent> {
        self.telemetry_tx.subscribe()
    }

    fn emit(&self, kind: &str, payload: serde_json::Value) {
        let _ = self.telemetry_tx.send(TelemetryEvent {
            kind: kind.to_string(),
            at: Utc::now(),
            payload,
        });
    }

    /// Zero-DB hot-path read of current execution mode and arm epoch.
    pub fn current_mode_and_epoch(&self) -> (ExecutionMode, u64) {
        let epoch = self.arm_epoch.load(Ordering::Acquire);
        let mode = self
            .control
            .lock()
            .map(|c| c.mode)
            .unwrap_or(ExecutionMode::FastHold);
        (mode, epoch)
    }

    pub fn current_mode(&self) -> ExecutionMode {
        self.current_mode_and_epoch().0
    }

    pub fn current_arm_epoch(&self) -> u64 {
        self.arm_epoch.load(Ordering::Acquire)
    }

    /// Instant in-memory Panic kill switch — checked on every probe loop and right before every click.
    pub fn trigger_panic(&self, reason: impl Into<String>) {
        let reason_str = reason.into();
        self.panic_stop.store(true, Ordering::Release);
        self.arm_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.armed = false;
            ctrl.armed_until = None;
            ctrl.pay_phrase_confirmed = false;
            ctrl.panic_reason = Some(reason_str.clone());
        }
        if let Ok(mut pending) = self.approvals.lock() {
            for (_, ticket) in pending.drain() {
                let _ = ticket.responder.send(false);
            }
        }
        tracing::error!(reason = %reason_str, "PANIC STOP TRIGGERED");
        self.emit("panic", serde_json::json!({ "reason": reason_str }));
    }

    pub fn clear_panic(&self) {
        self.panic_stop.store(false, Ordering::Release);
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.panic_reason = None;
        }
        self.emit("panic_cleared", serde_json::json!({}));
    }

    pub fn is_panicked(&self) -> bool {
        self.panic_stop.load(Ordering::Acquire)
    }

    pub fn disarm(&self, reason: &str) {
        self.arm_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.armed = false;
            ctrl.armed_until = None;
            ctrl.pay_phrase_confirmed = false;
        }
        self.emit("disarmed", serde_json::json!({ "reason": reason }));
    }

    pub fn arm(
        &self,
        mode: ExecutionMode,
        duration_secs: Option<u32>,
        confirm_phrase: Option<&str>,
    ) -> Result<DateTime<Utc>, String> {
        if self.is_panicked() {
            return Err("panic_stop_active_clear_first".to_string());
        }
        if mode != ExecutionMode::OpenInstant {
            match self.store.count_unsettled_payments() {
                Ok(n) if n > 0 => {
                    return Err("unsettled_payment_reconcile_required".to_string());
                }
                Err(_) => return Err("store_error_fail_closed".to_string()),
                Ok(_) => {}
            }
        }
        if let Some(gate) = self.rules.pay_gate_reason(mode) {
            return Err(gate.to_string());
        }
        if mode == ExecutionMode::TurboAutoPay && confirm_phrase != Some("PAY") {
            return Err("turbo_auto_pay_requires_PAY_confirmation_phrase".to_string());
        }

        let fp = probe_fingerprint();
        for code in self.registry.codes() {
            let pass = self.store.get_doctor_pass(code).ok().flatten();
            self.registry
                .mode_allowed(
                    code,
                    mode.requires_hold_doctor(),
                    mode.requires_pay_doctor(),
                    pass.as_ref(),
                    TOOL_VERSION,
                    fp,
                )
                .map_err(|r| format!("{code}:{r}"))?;
        }

        let secs = duration_secs
            .unwrap_or(self.config.purchase.arm_duration_seconds)
            .clamp(10, CAP_ARM_DURATION_SECONDS);
        let until = Utc::now() + ChronoDuration::seconds(i64::from(secs));

        let new_epoch = self.arm_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.mode = mode;
            ctrl.armed = true;
            ctrl.armed_until = Some(until);
            ctrl.pay_phrase_confirmed = mode == ExecutionMode::TurboAutoPay;
        }
        self.emit(
            "armed",
            serde_json::json!({
                "mode": mode.as_str(),
                "arm_epoch": new_epoch,
                "until": until.to_rfc3339()
            }),
        );
        Ok(until)
    }

    pub fn set_mode(&self, mode: ExecutionMode) -> Result<(), String> {
        if mode == ExecutionMode::TurboAutoPay && !self.config.purchase.enable_auto_submit {
            return Err("pay_not_enabled".to_string());
        }
        if let Ok(mut ctrl) = self.control.lock() {
            if mode != ExecutionMode::TurboAutoPay {
                // Leaving TurboAutoPay ALWAYS clears PAY phrase confirmation!
                ctrl.pay_phrase_confirmed = false;
            } else if !ctrl.pay_phrase_confirmed {
                ctrl.armed = false;
                ctrl.armed_until = None;
            }
            ctrl.mode = mode;
        }
        self.emit("mode_changed", serde_json::json!({ "mode": mode.as_str() }));
        Ok(())
    }

    pub fn resolve_approval(&self, attempt_id: &str, approved: bool) -> bool {
        let ticket = self
            .approvals
            .lock()
            .ok()
            .and_then(|mut map| map.remove(attempt_id));
        if let Some(t) = ticket {
            let _ = t.responder.send(approved);
            self.emit(
                "approval_resolved",
                serde_json::json!({ "attempt_id": attempt_id, "approved": approved }),
            );
            true
        } else {
            false
        }
    }

    pub fn record_vinted_rate_limit(&self, retry_after_secs: u64, reason: &str) {
        let now = Utc::now();
        if let Ok(cd) = self
            .store
            .set_rate_limit_cooldown(retry_after_secs, reason, now)
        {
            self.emit("rate_limit_cooldown", serde_json::json!(cd));
        }
    }

    pub fn snapshot(&self) -> RuntimeSnapshot {
        let now = Utc::now();
        let day_key = utc_day_key(now);
        let primary_cur = self
            .registry
            .profiles()
            .first()
            .map(|p| p.currency.as_str())
            .unwrap_or("GBP");
        let daily_usage = self
            .store
            .get_daily_usage(&day_key, primary_cur)
            .unwrap_or_default();
        let seven_day = self
            .store
            .seven_day_summary(
                now,
                primary_cur,
                self.rules.max_daily_spend_minor(),
                self.rules.max_daily_count(),
            )
            .unwrap_or_default();
        let unsettled_payments = self.store.count_unsettled_payments().unwrap_or(1);
        let fp = probe_fingerprint();
        let doctor_status = self
            .registry
            .profiles()
            .into_iter()
            .map(|prof| {
                let pass = self.store.get_doctor_pass(&prof.code).ok().flatten();
                MarketDoctorStatus {
                    market: prof.code.clone(),
                    hold_current: doctor_pass_is_current(
                        pass.as_ref(),
                        prof,
                        TOOL_VERSION,
                        fp,
                        DoctorScope::Hold,
                    ),
                    pay_current: doctor_pass_is_current(
                        pass.as_ref(),
                        prof,
                        TOOL_VERSION,
                        fp,
                        DoctorScope::Pay,
                    ),
                    verified_at: pass.map(|p| p.verified_at),
                }
            })
            .collect();
        let hourly_checkouts = self.store.hourly_checkout_count(now).unwrap_or(0);
        let consecutive_failures = self.store.consecutive_failures().unwrap_or(0);
        let cooldown = self.store.get_rate_limit_cooldown(now).unwrap_or_default();
        let pending_approvals = self
            .approvals
            .lock()
            .map(|m| m.values().map(|p| p.summary.clone()).collect())
            .unwrap_or_default();

        let (
            armed,
            armed_until,
            mode,
            panic_reason,
            transport,
            last_heartbeat,
            synced_search_count,
            last_discovery_at,
            auth_error,
        ) = self
            .control
            .lock()
            .map(|c| {
                let still_armed =
                    c.armed && c.armed_until.map(|u| u > now).unwrap_or(false) && !self.is_panicked();
                (
                    still_armed,
                    if still_armed { c.armed_until } else { None },
                    c.mode,
                    c.panic_reason.clone(),
                    c.transport,
                    c.last_heartbeat,
                    c.synced_search_count,
                    c.last_discovery_at,
                    c.auth_error.clone(),
                )
            })
            .unwrap_or((
                false,
                None,
                ExecutionMode::FastHold,
                None,
                FeedTransport::Sse,
                None,
                0,
                None,
                None,
            ));

        let active_holds = self.active_holds();

        RuntimeSnapshot {
            armed,
            armed_until,
            arm_epoch: self.current_arm_epoch(),
            mode,
            panic_active: self.is_panicked(),
            panic_reason,
            transport,
            last_heartbeat,
            synced_search_count,
            last_discovery_at,
            warm_tab_count: self.executor.warm_tab_count(),
            active_holds,
            max_active_holds: self.config.purchase.max_active_holds,
            hold_ttl_seconds: self.config.purchase.hold_ttl_seconds,
            hide_reposts_window_seconds: self.config.purchase.hide_reposts_window_seconds,
            markets: self.registry.codes().to_vec(),
            active_profile: self.config.active_profile_name(),
            available_profiles: self.config.available_profile_names(),
            debug_port: self.config.browser.debug_port,
            three_ds_action: self.config.browser.three_ds_action,
            three_ds_audio_chime: self.config.ui.three_ds_audio_chime,
            unsettled_payments,
            doctor_status,
            seven_day,
            daily_usage,
            max_daily_spend_minor: self.rules.max_daily_spend_minor(),
            max_daily_count: self.rules.max_daily_count(),
            hourly_checkouts,
            max_hourly_checkouts: self.rules.max_hourly_checkouts(),
            consecutive_failures,
            max_consecutive_failures: self.rules.max_consecutive_failures(),
            cooldown,
            pending_approvals,
            feed_blocked: auth_error.is_some(),
            auth_error,
            auto_submit_configured: self.config.purchase.enable_auto_submit,
            reselling_export_enabled: self.config.feed.enable_reselling_export,
            tool_version: TOOL_VERSION.to_string(),
            probe_fingerprint: fp.to_string(),
        }
    }

    pub async fn handle_feed_message(self: &Arc<Self>, msg: FeedMessage) {
        self.handle_feed_message_with_mode(msg, None).await;
    }

    pub async fn handle_feed_message_with_mode(
        self: &Arc<Self>,
        msg: FeedMessage,
        pinned_mode_epoch: Option<(ExecutionMode, u64)>,
    ) {
        match msg {
            FeedMessage::TransportActive(t) => {
                if let Ok(mut ctrl) = self.control.lock() {
                    ctrl.transport = t;
                }
                self.emit("transport", serde_json::json!({ "transport": t.as_str() }));
            }
            FeedMessage::CursorAdvance { search_id, cursor } => {
                let _ = self.store.upsert_cursor(&search_id, &cursor, None, true);
            }
            FeedMessage::Heartbeat { transport, at } => {
                if let Ok(mut ctrl) = self.control.lock() {
                    ctrl.transport = transport;
                    ctrl.last_heartbeat = Some(at);
                }
            }
            FeedMessage::SearchesSynced { search_ids, at } => {
                let count = search_ids.len();
                self.set_synced_searches(count, at);
                self.emit(
                    "searches_synced",
                    serde_json::json!({ "count": count, "search_ids": search_ids }),
                );
            }
            FeedMessage::AuthFailed(err) | FeedMessage::AccountFingerprintMismatch(err) => {
                self.arm_epoch.fetch_add(1, Ordering::AcqRel);
                if let Ok(mut ctrl) = self.control.lock() {
                    ctrl.auth_error = Some(err.clone());
                    ctrl.armed = false;
                    ctrl.armed_until = None;
                }
                self.emit("auth_failed", serde_json::json!({ "error": err }));
            }
            FeedMessage::Event(event) => {
                self.process_feed_event_with_mode(event, pinned_mode_epoch)
                    .await;
            }
        }
    }

    pub async fn process_feed_event(self: &Arc<Self>, event: FeedEvent) -> Vec<ExecutionReport> {
        self.process_feed_event_with_mode(event, None).await
    }

    pub async fn process_feed_event_with_mode(
        self: &Arc<Self>,
        mut event: FeedEvent,
        pinned_mode_epoch: Option<(ExecutionMode, u64)>,
    ) -> Vec<ExecutionReport> {
        event
            .items
            .sort_by_key(|item| std::cmp::Reverse(item.is_pre_alert));

        let mut scratch = MatchScratch::with_capacity(128);
        let mut reports = Vec::new();

        for item in event.items {
            if let Some(report) = self
                .process_single_item(
                    &event.event_id,
                    event.detected_at,
                    event.received_at,
                    event.received_at_us,
                    event.transport,
                    &event.raw_json,
                    &item,
                    pinned_mode_epoch,
                    &mut scratch,
                )
                .await
            {
                reports.push(report);
            }
        }
        reports
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_single_item(
        self: &Arc<Self>,
        event_id: &str,
        detected_at: DateTime<Utc>,
        received_at: DateTime<Utc>,
        received_at_us: i64,
        transport: FeedTransport,
        raw_event_json: &str,
        item: &FeedItem,
        pinned_mode_epoch: Option<(ExecutionMode, u64)>,
        scratch: &mut MatchScratch,
    ) -> Option<ExecutionReport> {
        let now = Utc::now();
        let (mode, arm_epoch) = pinned_mode_epoch.unwrap_or_else(|| self.current_mode_and_epoch());

        // 1. Pre-compiled hot-path rule evaluation (< 50 µs)
        let match_input = MatchInput {
            search_id: &item.search_id,
            market: &item.market,
            currency: &item.currency,
            title: &item.title,
            price_minor: Some(item.price_minor),
            brand: item.brand.as_deref(),
            size: item.size.as_deref(),
            condition: item.condition.as_deref(),
            condition_code: item.condition_code.as_deref(),
            seller_id: item.seller_id.as_deref(),
            seller_login: item.seller_login.as_deref(),
            seller_feedback_count: item.seller_feedback_count,
            seller_rating: item.seller_rating,
            estimated_total_minor: item.estimated_total_minor,
            is_pre_alert: item.is_pre_alert,
            detected_at,
        };
        let decision = self.rules.evaluate(&match_input, now, scratch);
        let matched_at_us = now_us();

        // 2. Durable idempotent persistence of feed item
        let (item_key, is_new) = match self.store.record_feed_item(
            event_id,
            &item.search_id,
            &item.market,
            &item.currency,
            &detected_at.to_rfc3339(),
            &received_at.to_rfc3339(),
            &item.item_id,
            &item.url,
            &item.title,
            item.price_minor,
            item.is_pre_alert,
            raw_event_json,
            &item.raw_json,
        ) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(error = %e, "failed to record feed item");
                return None;
            }
        };
        if !is_new {
            return None;
        }

        let trace_id = Uuid::new_v4().to_string();

        // 3. Record skipped items with EVERY failure reason
        if !decision.matched {
            let reason_strs: Vec<&'static str> =
                decision.reasons.iter().map(|r| r.as_str()).collect();
            let primary = reason_strs.first().copied().unwrap_or("rule_not_matched");
            let reasons_json = serde_json::to_string(&reason_strs).ok();
            let attempt_id = self
                .store
                .create_attempt(
                    &item_key,
                    event_id,
                    &item.search_id,
                    &item.item_id,
                    &item.market,
                    &item.currency,
                    &item.title,
                    &item.url,
                    mode.as_str(),
                    AttemptState::Skipped,
                    Some(primary),
                    reasons_json.as_deref(),
                    item.price_minor,
                )
                .ok();
            let _ = self.store.record_latency_trace(&LatencyTrace {
                trace_id,
                attempt_id,
                event_id: event_id.to_string(),
                item_id: item.item_id.clone(),
                search_id: item.search_id.clone(),
                market: item.market.clone(),
                mode: mode.as_str().to_string(),
                transport: transport.as_str().to_string(),
                is_pre_alert: decision.priority == ItemPriority::PreAlert,
                listed_at_us: item.listed_at_us,
                fetched_at_us: item.fetched_at_us,
                received_at_us,
                matched_at_us: Some(matched_at_us),
                completed_at_us: Some(now_us()),
                outcome: format!("skipped:{primary}"),
                ..Default::default()
            });
            return None;
        }

        // 4. Pre-execution guardrails (includes arm, epoch, panic, AND 429 cooldown fail-closed!)
        if let Some(stop) = self.stop_reason(mode, arm_epoch) {
            return self.record_pre_exec_skip(
                &item_key,
                event_id,
                item,
                mode,
                transport,
                trace_id,
                received_at_us,
                matched_at_us,
                stop,
            );
        }

        let Some(profile) = self.registry.profile(&item.market).cloned() else {
            return self.record_pre_exec_skip(
                &item_key,
                event_id,
                item,
                mode,
                transport,
                trace_id,
                received_at_us,
                matched_at_us,
                "market_not_bound",
            );
        };

        // P0 ORIGIN GUARD: validate listing URL matches market origin + item_id BEFORE any tab or navigation
        if !is_allowed_listing_url(&item.url, &item.item_id, &profile) {
            return self.record_pre_exec_skip(
                &item_key,
                event_id,
                item,
                mode,
                transport,
                trace_id,
                received_at_us,
                matched_at_us,
                "listing_url_origin_blocked",
            );
        }

        let doctor_pass = self.store.get_doctor_pass(&profile.code).ok().flatten();
        if let Err(reason) = self.registry.mode_allowed(
            &profile.code,
            mode.requires_hold_doctor(),
            mode.requires_pay_doctor(),
            doctor_pass.as_ref(),
            TOOL_VERSION,
            probe_fingerprint(),
        ) {
            return self.record_pre_exec_skip(
                &item_key,
                event_id,
                item,
                mode,
                transport,
                trace_id,
                received_at_us,
                matched_at_us,
                reason,
            );
        }

        // Consecutive failures auto-pause check
        let max_fail = self.rules.max_consecutive_failures();
        if max_fail > 0 {
            if let Ok(fails) = self.store.consecutive_failures() {
                if fails >= max_fail {
                    self.disarm("consecutive_failures_paused");
                    return self.record_pre_exec_skip(
                        &item_key,
                        event_id,
                        item,
                        mode,
                        transport,
                        trace_id,
                        received_at_us,
                        matched_at_us,
                        "consecutive_failures_paused",
                    );
                }
            }
        }

        // Optional local repost suppression (blocks rapid identical relists within configured window)
        if self.config.purchase.hide_reposts_window_seconds > 0 {
            let fp = compute_repost_fingerprint(item);
            if let Ok(true) = self.store.check_and_record_repost(
                &item.market,
                &item.item_id,
                &fp,
                self.config.purchase.hide_reposts_window_seconds,
                now,
            ) {
                return self.record_pre_exec_skip(
                    &item_key,
                    event_id,
                    item,
                    mode,
                    transport,
                    trace_id,
                    received_at_us,
                    matched_at_us,
                    "repost_suppressed",
                );
            }
        }

        // FastHold Auto-Reserve concurrency ceiling (reaps expired holds & atomically reserves slot!)
        let hold_slot_guard = if mode == ExecutionMode::FastHold {
            let _ = self.reap_expired_holds().await;
            match self.try_reserve_hold_slot() {
                Some(g) => Some(g),
                None => {
                    return self.record_pre_exec_skip(
                        &item_key,
                        event_id,
                        item,
                        mode,
                        transport,
                        trace_id,
                        received_at_us,
                        matched_at_us,
                        "max_active_holds_reached",
                    );
                }
            }
        } else {
            None
        };

        // 5. ATOMIC ADMISSION GATE (P1 #2 & #3):
        // Single SQLite `BEGIN IMMEDIATE` tx atomically verifies & claims:
        // - Cross-search `(market, item_id)` dedup
        // - Rolling 60-min `max_hourly_checkouts` + `min_seconds_between_attempts` pacing
        // - Daily spend + global daily count caps & conservative budget reservation (Pay modes)
        let day_key = utc_day_key(now);
        let counts_as_checkout = mode != ExecutionMode::OpenInstant;
        let needs_budget = matches!(mode, ExecutionMode::PromptedPay | ExecutionMode::TurboAutoPay);
        let reserve_amt = self.rules.reservation_amount_minor(item.price_minor);

        let attempt_id = match self.store.try_admit_and_create_attempt(
            &item_key,
            event_id,
            &item.search_id,
            &item.item_id,
            &item.market,
            &item.currency,
            &item.title,
            &item.url,
            mode.as_str(),
            item.price_minor,
            counts_as_checkout,
            self.rules.max_hourly_checkouts(),
            self.rules.min_seconds_between_attempts(),
            needs_budget,
            &day_key,
            reserve_amt,
            self.rules.max_daily_spend_minor(),
            self.rules.max_daily_count(),
            now,
        ) {
            Ok(AdmitOutcome::Admitted { attempt_id }) => attempt_id,
            Ok(AdmitOutcome::Rejected { reason }) => {
                let _ = self.store.record_latency_trace(&LatencyTrace {
                    trace_id,
                    attempt_id: None,
                    event_id: event_id.to_string(),
                    item_id: item.item_id.clone(),
                    search_id: item.search_id.clone(),
                    market: item.market.clone(),
                    mode: mode.as_str().to_string(),
                    transport: transport.as_str().to_string(),
                    is_pre_alert: item.is_pre_alert,
                    listed_at_us: item.listed_at_us,
                    fetched_at_us: item.fetched_at_us,
                    received_at_us,
                    matched_at_us: Some(matched_at_us),
                    completed_at_us: Some(now_us()),
                    outcome: format!("blocked:{reason}"),
                    ..Default::default()
                });
                return None;
            }
            Err(StoreError::DuplicateItem(_)) => return None,
            Err(e) => {
                tracing::error!(error = %e, "atomic admission transaction failed (fail-closed)");
                return None;
            }
        };

        // 6. Execute via ExecutionEngine
        let req = ExecutionRequest {
            attempt_id: attempt_id.clone(),
            item_id: item.item_id.clone(),
            item_url: item.url.clone(),
            market: profile,
            expected_price_minor: item.price_minor,
            max_checkout_total_minor: self.rules.max_checkout_total_minor(),
            max_daily_spend_minor: self.rules.max_daily_spend_minor(),
            max_daily_count: self.rules.max_daily_count(),
            day_key,
            mode,
            arm_epoch,
            nav_timeout_ms: self.config.browser.nav_timeout_ms,
        };

        let guard: Arc<dyn ExecutionGuard> = Arc::clone(self) as Arc<dyn ExecutionGuard>;
        let report = self.executor.execute(req, guard).await;

        // 7. Reconcile state, budget, failure counters, and cooldown from report
        let new_state = match report.outcome {
            ExecutionOutcome::OpenedTab => {
                let _ = self.store.reset_consecutive_failures();
                AttemptState::Navigated
            }
            ExecutionOutcome::HeldAtCheckout => {
                let _ = self.store.reset_consecutive_failures();
                if let Some(ref tid) = report.target_id {
                    let held_now = Utc::now();
                    let expires_at = if self.config.purchase.hold_ttl_seconds > 0 {
                        Some(
                            held_now
                                + ChronoDuration::seconds(
                                    self.config.purchase.hold_ttl_seconds as i64,
                                ),
                        )
                    } else {
                        None
                    };
                    let held_tab = HeldCheckoutTab {
                        attempt_id: attempt_id.clone(),
                        target_id: tid.clone(),
                        item_id: item.item_id.clone(),
                        search_id: item.search_id.clone(),
                        market: item.market.clone(),
                        title: item.title.clone(),
                        url: item.url.clone(),
                        item_price_minor: item.price_minor,
                        total_minor: report.final_total_minor.unwrap_or(item.price_minor),
                        currency: item.currency.clone(),
                        highlighted_words: decision.highlighted_words.clone(),
                        held_at: held_now,
                        expires_at,
                    };
                    if let Some(guard) = hold_slot_guard {
                        guard.commit(attempt_id.clone(), held_tab.clone());
                    } else if let Ok(mut tracker) = self.held_tabs.lock() {
                        tracker.tabs.insert(attempt_id.clone(), held_tab.clone());
                    }
                    self.emit("hold_opened", serde_json::json!(held_tab));
                }
                AttemptState::Held
            }
            ExecutionOutcome::SubmittedConfirmed => {
                let _ = self.store.reset_consecutive_failures();
                if let Some(total) = report.final_total_minor {
                    let _ = self.store.commit_budget(&attempt_id, total);
                }
                AttemptState::Succeeded
            }
            ExecutionOutcome::VerificationRequired => {
                self.mark_keep_chrome_open();
                self.disarm("verification_required_3ds");
                self.emit(
                    "three_ds_challenge",
                    serde_json::json!({
                        "attempt_id": attempt_id,
                        "item_id": item.item_id,
                        "title": item.title,
                        "market": item.market,
                        "currency": item.currency,
                        "final_total_minor": report.final_total_minor,
                        "three_ds_action": self.config.browser.three_ds_action,
                        "audio_chime": self.config.ui.three_ds_audio_chime,
                    }),
                );
                AttemptState::Submitted
            }
            ExecutionOutcome::PaymentPending => {
                self.mark_keep_chrome_open();
                self.disarm("payment_pending_reconcile_required");
                AttemptState::Submitted
            }
            ExecutionOutcome::NeedsUserAction => {
                if needs_budget && !report.pay_claimed {
                    let _ = self.store.release_budget(&attempt_id);
                }
                let _ = self.store.record_consecutive_failure();
                AttemptState::NeedsUserAction
            }
            ExecutionOutcome::RefusedBeforeClick => {
                if needs_budget && !report.pay_claimed {
                    let _ = self.store.release_budget(&attempt_id);
                }
                if let Ok(fails) = self.store.record_consecutive_failure() {
                    if max_fail > 0 && fails >= max_fail {
                        self.disarm("consecutive_failures_paused");
                    }
                }
                AttemptState::FailedBeforeSubmit
            }
            ExecutionOutcome::Panicked => {
                if report.pay_claimed {
                    // Panic occurred after CAS commit -> transition to UnknownReconcile so
                    // operator can reconcile and release committed budget cleanly!
                    self.disarm("panic_after_cas_reconcile_required");
                    AttemptState::UnknownReconcile
                } else {
                    if needs_budget {
                        let _ = self.store.release_budget(&attempt_id);
                    }
                    AttemptState::FailedBeforeSubmit
                }
            }
            ExecutionOutcome::RateLimited => {
                if needs_budget && !report.pay_claimed {
                    let _ = self.store.release_budget(&attempt_id);
                }
                self.record_vinted_rate_limit(
                    report.retry_after_secs.unwrap_or(60),
                    report.reason.as_deref().unwrap_or("vinted_429"),
                );
                AttemptState::RateLimited
            }
            ExecutionOutcome::UnknownReconcile => {
                self.mark_keep_chrome_open();
                if report.rate_limited {
                    self.record_vinted_rate_limit(
                        report.retry_after_secs.unwrap_or(60),
                        "rate_limited_after_pay",
                    );
                }
                self.disarm("unknown_reconcile_required");
                AttemptState::UnknownReconcile
            }
        };

        let _ = self.store.transition_attempt(
            &attempt_id,
            new_state,
            report.reason.as_deref(),
            report.final_total_minor,
            report.order_id.as_deref(),
            Some(report.crossed_checkout),
        );

        let _ = self.store.record_latency_trace(&LatencyTrace {
            trace_id,
            attempt_id: Some(attempt_id.clone()),
            event_id: event_id.to_string(),
            item_id: item.item_id.clone(),
            search_id: item.search_id.clone(),
            market: item.market.clone(),
            mode: mode.as_str().to_string(),
            transport: transport.as_str().to_string(),
            is_pre_alert: item.is_pre_alert,
            listed_at_us: item.listed_at_us,
            fetched_at_us: item.fetched_at_us,
            received_at_us,
            matched_at_us: Some(matched_at_us),
            nav_started_at_us: report.timings.nav_started_at_us,
            checkout_ready_at_us: report.timings.checkout_ready_at_us,
            pay_clicked_at_us: report.timings.pay_clicked_at_us,
            completed_at_us: report.timings.completed_at_us,
            outcome: format!("{:?}", report.outcome),
        });

        self.emit(
            "attempt_completed",
            serde_json::json!({
                "attempt_id": attempt_id,
                "item_id": item.item_id,
                "outcome": report.outcome,
                "reason": report.reason,
                "final_total_minor": report.final_total_minor,
            }),
        );

        Some(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_pre_exec_skip(
        &self,
        item_key: &str,
        event_id: &str,
        item: &FeedItem,
        mode: ExecutionMode,
        transport: FeedTransport,
        trace_id: String,
        received_at_us: i64,
        matched_at_us: i64,
        reason: &str,
    ) -> Option<ExecutionReport> {
        let attempt_id = self
            .store
            .create_attempt(
                item_key,
                event_id,
                &item.search_id,
                &item.item_id,
                &item.market,
                &item.currency,
                &item.title,
                &item.url,
                mode.as_str(),
                AttemptState::Skipped,
                Some(reason),
                None,
                item.price_minor,
            )
            .ok();
        let _ = self.store.record_latency_trace(&LatencyTrace {
            trace_id,
            attempt_id,
            event_id: event_id.to_string(),
            item_id: item.item_id.clone(),
            search_id: item.search_id.clone(),
            market: item.market.clone(),
            mode: mode.as_str().to_string(),
            transport: transport.as_str().to_string(),
            is_pre_alert: item.is_pre_alert,
            listed_at_us: item.listed_at_us,
            fetched_at_us: item.fetched_at_us,
            received_at_us,
            matched_at_us: Some(matched_at_us),
            completed_at_us: Some(now_us()),
            outcome: format!("blocked:{reason}"),
            ..Default::default()
        });
        None
    }
}

#[async_trait]
impl ExecutionGuard for Orchestrator {
    fn stop_reason(&self, mode: ExecutionMode, expected_epoch: u64) -> Option<&'static str> {
        if self.panic_stop.load(Ordering::Acquire) {
            return Some("panic_stop_active");
        }
        if self.arm_epoch.load(Ordering::Acquire) != expected_epoch {
            return Some("arm_epoch_changed");
        }
        // Snapshot control state in a short block and DROP the lock BEFORE calling SQLite!
        let ctrl_check = {
            let Ok(ctrl) = self.control.lock() else {
                return Some("control_lock_poisoned");
            };
            if !ctrl.armed {
                Some("not_armed")
            } else if let Some(until) = ctrl.armed_until {
                if Utc::now() > until {
                    Some("arm_window_expired")
                } else if ctrl.mode != mode {
                    Some("mode_changed")
                } else if mode == ExecutionMode::TurboAutoPay && !ctrl.pay_phrase_confirmed {
                    Some("pay_phrase_not_confirmed")
                } else {
                    None
                }
            } else {
                Some("not_armed")
            }
        };
        if let Some(reason) = ctrl_check {
            return Some(reason);
        }
        // Fail closed on store errors AND unsettled payments (never buy while 3DS/pending/unknown payment exists!)
        if mode != ExecutionMode::OpenInstant {
            match self.store.count_unsettled_payments() {
                Ok(n) if n > 0 => return Some("unsettled_payment_reconcile_required"),
                Ok(_) => {}
                Err(_) => return Some("store_error_fail_closed"),
            }
        }
        match self.store.get_rate_limit_cooldown(Utc::now()) {
            Ok(cd) if cd.active => Some("vinted_rate_limit_cooldown"),
            Ok(_) => None,
            Err(_) => Some("store_error_fail_closed"),
        }
    }

    fn claim_pay_click(
        &self,
        attempt_id: &str,
        day_key: &str,
        currency: &str,
        final_total_minor: i64,
        max_daily_spend_minor: i64,
        max_daily_count: u32,
    ) -> Result<PayClaimToken, String> {
        self.store
            .claim_pay_click(
                attempt_id,
                day_key,
                currency,
                final_total_minor,
                max_daily_spend_minor,
                max_daily_count,
            )
            .map_err(|e| match e {
                StoreError::AlreadyClaimed(r) => r,
                StoreError::DailySpendCapExceeded { .. } => "daily_spend_exceeds_limit".to_string(),
                StoreError::DailyCountCapExceeded { .. } => "daily_count_exceeds_limit".to_string(),
                other => other.to_string(),
            })
    }

    async fn request_prompted_approval(
        &self,
        attempt_id: &str,
        summary: PromptedCheckoutSummary,
        timeout_ms: u64,
    ) -> Result<(), &'static str> {
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .approvals
                .lock()
                .map_err(|_| "approval_lock_poisoned")?;
            map.insert(
                attempt_id.to_string(),
                PendingApproval {
                    summary: summary.clone(),
                    responder: tx,
                },
            );
        }
        self.emit("approval_requested", serde_json::json!(summary));

        let decision =
            tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), rx).await;

        if let Ok(mut map) = self.approvals.lock() {
            map.remove(attempt_id);
        }

        match decision {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err("operator_rejected"),
            Ok(Err(_)) => Err("approval_cancelled"),
            Err(_) => Err("approval_timeout"),
        }
    }

    fn panic_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.panic_stop)
    }
}

fn compute_repost_fingerprint(item: &FeedItem) -> String {
    let title_norm = fold_text(&item.title);
    let seller_or_photo = item
        .seller_id
        .as_deref()
        .or(item.seller_login.as_deref())
        .or(item.photo_key.as_deref())
        .unwrap_or("");
    let mut h = Sha256::new();
    h.update(item.market.to_ascii_uppercase().as_bytes());
    h.update(b"|");
    h.update(title_norm.as_bytes());
    h.update(b"|");
    h.update(item.price_minor.to_string().as_bytes());
    h.update(b"|");
    h.update(seller_or_photo.to_ascii_lowercase().as_bytes());
    hex::encode(h.finalize())[..32].to_string()
}
