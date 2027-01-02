//! Central HFT Orchestrator tying Feed -> Pre-compiled Rule Engine -> Policy/Budget/CAS ->
//! Execution Engine -> SQLite Latency Telemetry + Instant `AtomicBool` Panic Kill-Switch
//! + Monotonic `arm_epoch` Anti-Race Guard.

use crate::cdp::executor::DoctorReport;
use crate::cdp::probes::probe_fingerprint;
use crate::cdp::{
    ExecutionEngine, ExecutionGuard, ExecutionOutcome, ExecutionReport, ExecutionRequest,
    PayDispatchGuard, PendingApproval, PromptedCheckoutSummary,
};
use crate::config::{
    validate_arm_duration_seconds, write_secure_config, AppConfig, ExecutionMode, RuntimeLimits,
    RuntimeLimitsPatch, ThreeDsAction, CAP_MAX_CHECKOUT_TOTAL_MINOR, CAP_MAX_ITEM_PRICE_MINOR,
};
use crate::feed::{now_us, DiscoverySearch, FeedEvent, FeedItem, FeedMessage, FeedTransport};
use crate::markets::{
    doctor_pass_is_current, extract_listing_id, get_market, is_allowed_listing_url, market_table,
    normalize_market_code, DoctorScope, MarketRegistry, TOOL_VERSION,
};
use crate::rules::{
    fold_text, CompiledEngine, ItemPriority, MatchInput, MatchScratch, RuleDef, RulesConfig,
};
use crate::store::{
    utc_day_key, AdmitOutcome, AttemptRecord, AttemptState, CooldownState, DailyUsage,
    FinalBudgetAction, LatencyTrace, PayClaimToken, SevenDaySummary, Store, StoreError,
};
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

#[derive(Debug, Clone, Default)]
pub struct BulkSearchRulesUpdate {
    pub paused: Option<bool>,
    pub mode: Option<Option<ExecutionMode>>,
    pub max_price_minor: Option<Option<i64>>,
    pub max_estimated_total_minor: Option<Option<i64>>,
    pub title_exclude_all: Option<Vec<String>>,
    pub title_include_any: Option<Vec<String>>,
    pub hide_new_sellers: Option<bool>,
    pub min_seller_reviews: Option<Option<u32>>,
    pub min_seller_rating: Option<Option<f64>>,
}

impl BulkSearchRulesUpdate {
    pub fn is_empty(&self) -> bool {
        self.paused.is_none()
            && self.mode.is_none()
            && self.max_price_minor.is_none()
            && self.max_estimated_total_minor.is_none()
            && self.title_exclude_all.is_none()
            && self.title_include_any.is_none()
            && self.hide_new_sellers.is_none()
            && self.min_seller_reviews.is_none()
            && self.min_seller_rating.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchRuleView {
    pub id: String,
    pub name: String,
    pub markets: Vec<String>,
    pub synced: bool,
    pub rule: RuleDef,
}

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
    pub closing_holds: Vec<HeldCheckoutTab>,
    pub max_active_holds: usize,
    pub hold_ttl_seconds: u64,
    pub hide_reposts_window_seconds: u64,
    pub markets: Vec<String>,
    pub active_markets: Vec<String>,
    pub active_profile: String,
    pub available_profiles: Vec<String>,
    pub debug_port: u16,
    pub three_ds_action: ThreeDsAction,
    pub three_ds_audio_chime: bool,
    pub unsettled_payments: u32,
    pub unsettled_attempts: Vec<AttemptRecord>,
    pub in_flight_pay_dispatches: usize,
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
    pub mcp_enabled: bool,
    pub mcp_allow_turbo_arm: bool,
    pub limits: RuntimeLimits,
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
    cooldown_until: Option<DateTime<Utc>>,
    pay_phrase_confirmed: bool,
}

#[derive(Default)]
struct HoldTracker {
    tabs: HashMap<String, HeldCheckoutTab>,
    /// Tabs currently being closed (`(tab, tab_closed_in_browser)`), still consuming hold capacity
    /// until both browser close AND SQLite persistence succeed.
    closing: HashMap<String, (HeldCheckoutTab, bool)>,
    in_flight: usize,
}

#[derive(Debug, Clone)]
struct ActivePayClaim {
    day_key: String,
    currency: String,
    limits_rev_at_claim: u64,
    post_claim_daily_spend_minor: i64,
    post_claim_daily_count: u32,
}

struct ActiveAttemptGuard {
    attempt_id: String,
    active_attempts: Arc<Mutex<HashSet<String>>>,
}

impl ActiveAttemptGuard {
    fn acquire(attempt_id: String, active_attempts: Arc<Mutex<HashSet<String>>>) -> Self {
        if let Ok(mut set) = active_attempts.lock() {
            set.insert(attempt_id.clone());
        }
        Self {
            attempt_id,
            active_attempts,
        }
    }
}

impl Drop for ActiveAttemptGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.active_attempts.lock() {
            set.remove(&self.attempt_id);
        }
    }
}

#[derive(Default)]
struct SearchCursorQueue {
    next_seq: u64,
    in_flight: VecDeque<(u64, bool)>,
    pending_cursors: VecDeque<(u64, String)>,
    /// Earliest sequence number where durable feed-item persistence failed; cursors at or past
    /// this barrier are never persisted so failed events are not skipped on restart (P2-06 / R2-P2-04).
    blocked_from_seq: Option<u64>,
}

struct HoldSlotGuard {
    tracker: Arc<Mutex<HoldTracker>>,
    released: bool,
}

impl HoldSlotGuard {
    fn commit(
        mut self,
        attempt_id: String,
        mut tab: HeldCheckoutTab,
        limits: &RwLock<RuntimeLimits>,
    ) -> HeldCheckoutTab {
        // Hold `limits` read lock ACROSS `held_tabs` lock (same lock order as update_limits_bounded;
        // eliminates P2-04 insert/tighten window completely!).
        let limits_guard = limits.read().unwrap_or_else(|e| e.into_inner());
        let hold_ttl = limits_guard.hold_ttl_seconds;
        tab.expires_at = if hold_ttl > 0 {
            Some(tab.held_at + ChronoDuration::seconds(hold_ttl as i64))
        } else {
            None
        };
        let committed = tab.clone();
        if let Ok(mut guard) = self.tracker.lock() {
            guard.in_flight = guard.in_flight.saturating_sub(1);
            guard.tabs.insert(attempt_id, tab);
        }
        drop(limits_guard);
        self.released = true;
        committed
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
    rules: RwLock<CompiledEngine>,
    rules_config: RwLock<RulesConfig>,
    discovered_searches: Mutex<Vec<DiscoverySearch>>,
    config_path: Mutex<Option<PathBuf>>,
    pub store: Store,
    pub executor: Arc<dyn ExecutionEngine>,
    panic_stop: Arc<AtomicBool>,
    keep_chrome_open: Mutex<Option<Arc<AtomicBool>>>,
    arm_epoch: AtomicU64,
    control_rev: AtomicU64,
    limits_rev: AtomicU64,
    in_flight_pay_dispatches: Arc<AtomicUsize>,
    active_pay_claims: Arc<Mutex<HashMap<String, ActivePayClaim>>>,
    active_attempts: Arc<Mutex<HashSet<String>>>,
    control: Mutex<LiveControl>,
    initial_limits: RuntimeLimits,
    limits: RwLock<RuntimeLimits>,
    approvals: Mutex<HashMap<String, PendingApproval>>,
    held_tabs: Arc<Mutex<HoldTracker>>,
    cursor_queues: Mutex<HashMap<String, SearchCursorQueue>>,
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
        let initial_limits = RuntimeLimits::from_purchase(&config.purchase);
        let initial_rules_cfg = config.purchase.rules.clone();
        Arc::new(Self {
            config,
            registry,
            rules: RwLock::new(rules),
            rules_config: RwLock::new(initial_rules_cfg),
            discovered_searches: Mutex::new(Vec::new()),
            config_path: Mutex::new(None),
            store,
            executor,
            panic_stop: Arc::new(AtomicBool::new(false)),
            keep_chrome_open: Mutex::new(None),
            arm_epoch: AtomicU64::new(0),
            control_rev: AtomicU64::new(0),
            limits_rev: AtomicU64::new(0),
            in_flight_pay_dispatches: Arc::new(AtomicUsize::new(0)),
            active_pay_claims: Arc::new(Mutex::new(HashMap::new())),
            active_attempts: Arc::new(Mutex::new(HashSet::new())),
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
                cooldown_until: None,
                pay_phrase_confirmed: false,
            }),
            limits: RwLock::new(initial_limits.clone()),
            initial_limits,
            approvals: Mutex::new(HashMap::new()),
            held_tabs: Arc::new(Mutex::new(HoldTracker::default())),
            cursor_queues: Mutex::new(HashMap::new()),
            telemetry_tx,
        })
    }

    pub fn current_limits(&self) -> RuntimeLimits {
        self.limits
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn current_limits_rev(&self) -> u64 {
        self.limits_rev.load(Ordering::Acquire)
    }

    pub fn initial_limits(&self) -> &RuntimeLimits {
        &self.initial_limits
    }

    /// Registers an in-flight event on `search_id` so durable cursor checkpoints never overtake it.
    pub fn begin_search_event(&self, search_id: &str) -> u64 {
        if let Ok(mut queues) = self.cursor_queues.lock() {
            let q = queues.entry(search_id.to_string()).or_default();
            q.next_seq = q.next_seq.saturating_add(1);
            let seq = q.next_seq;
            q.in_flight.push_back((seq, false));
            seq
        } else {
            0
        }
    }

    /// Marks an in-flight event done and flushes buffered cursors durably under lock (P2-06 / R2-P2-04).
    /// When `durable_ok` is false (e.g. `record_feed_item` failed), a barrier is latched at `seq`
    /// so neither buffered nor subsequent cursors for `search_id` advance past the failed event.
    pub fn finish_search_event(&self, search_id: &str, seq: u64, durable_ok: bool) {
        if let Ok(mut queues) = self.cursor_queues.lock() {
            if let Some(q) = queues.get_mut(search_id) {
                for (s, done) in &mut q.in_flight {
                    if *s == seq {
                        *done = true;
                        break;
                    }
                }
                if !durable_ok {
                    // Never advance a cursor past a failed feed-item persistence (buffered OR future)
                    q.blocked_from_seq = Some(match q.blocked_from_seq {
                        Some(existing) => existing.min(seq),
                        None => seq,
                    });
                    if let Some(barrier) = q.blocked_from_seq {
                        q.pending_cursors.retain(|(c_seq, _)| *c_seq < barrier);
                    }
                }
                while q.in_flight.front().is_some_and(|(_, done)| *done) {
                    q.in_flight.pop_front();
                }
                let in_flight_floor = q.in_flight.front().map(|(s, _)| *s);
                let blocked_floor = match (in_flight_floor, q.blocked_from_seq) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                let mut latest: Option<String> = None;
                while let Some((c_seq, _)) = q.pending_cursors.front() {
                    if blocked_floor.is_some_and(|floor| *c_seq >= floor) {
                        break;
                    }
                    if let Some((_, cur)) = q.pending_cursors.pop_front() {
                        latest = Some(cur);
                    }
                }
                if let Some(cur) = latest {
                    let _ = self.store.upsert_cursor(search_id, &cur, None, true);
                }
            }
        }
    }

    /// Latches a persistence-failure cursor barrier when an event fails outside `begin_search_event`.
    fn note_direct_persistence_failure(&self, search_id: &str) {
        if let Ok(mut queues) = self.cursor_queues.lock() {
            let q = queues.entry(search_id.to_string()).or_default();
            if q.in_flight.is_empty() {
                let barrier = q.next_seq;
                q.blocked_from_seq = Some(match q.blocked_from_seq {
                    Some(existing) => existing.min(barrier),
                    None => barrier,
                });
                if let Some(b) = q.blocked_from_seq {
                    q.pending_cursors.retain(|(c_seq, _)| *c_seq < b);
                }
            }
        }
    }

    /// Advances a search cursor durably under `cursor_queues` lock so older writes can never overwrite newer ones
    /// and cursors never advance past a failed feed-item persistence (P2-06 / R2-P2-04).
    pub fn advance_cursor_ordered(&self, search_id: &str, cursor: &str) {
        if let Ok(mut queues) = self.cursor_queues.lock() {
            let persist_now = if let Some(q) = queues.get_mut(search_id) {
                if q.blocked_from_seq.is_some_and(|b| q.next_seq >= b) {
                    return;
                }
                if q.in_flight.is_empty() {
                    true
                } else {
                    q.pending_cursors
                        .push_back((q.next_seq, cursor.to_string()));
                    false
                }
            } else {
                true
            };
            if persist_now {
                let _ = self.store.upsert_cursor(search_id, cursor, None, true);
            }
        }
    }

    /// Updates mutable spend/pacing/hold limits within hard code ceilings.
    /// Tightening limits is always permitted (and immediately tightens existing holds & cancels
    /// pending PromptedPay approvals that exceed the new cap); relaxing any limit is refused
    /// while armed or while unsettled payments exist.
    pub fn update_limits(&self, patch: RuntimeLimitsPatch) -> Result<RuntimeLimits, String> {
        self.update_limits_bounded(patch, false)
    }

    /// Like `update_limits`, optionally capping all limits at the startup `config.json`
    /// baseline (used by MCP tools to prevent indirect prompt-injection cap escalation).
    pub fn update_limits_bounded(
        &self,
        patch: RuntimeLimitsPatch,
        cap_at_initial: bool,
    ) -> Result<RuntimeLimits, String> {
        let now = Utc::now();
        // Lock order: control -> limits -> store (deadlock-free; Store never calls back into Orchestrator)
        let ctrl = self
            .control
            .lock()
            .map_err(|_| "control_lock_poisoned".to_string())?;
        let still_armed =
            ctrl.armed && ctrl.armed_until.map(|u| u > now).unwrap_or(false) && !self.is_panicked();
        let mut guard = self
            .limits
            .write()
            .map_err(|_| "limits_lock_poisoned".to_string())?;
        let prev = guard.clone();
        let next = prev.apply_patch(&patch)?;
        if cap_at_initial && next.relaxes_safety_vs(&self.initial_limits) {
            return Err("mcp_cannot_exceed_config_limits".to_string());
        }
        if next.relaxes_safety_vs(&prev) {
            if still_armed {
                return Err("cannot_relax_limits_while_armed".to_string());
            }
            match self.store.count_unsettled_payments() {
                Ok(n) if n > 0 => return Err("unsettled_payment_reconcile_required".to_string()),
                Err(_) => return Err("store_error_fail_closed".to_string()),
                Ok(_) => {}
            }
        }
        if !cap_at_initial {
            let bound_path = self.config_path.lock().ok().and_then(|g| g.clone());
            if let Some(path) = bound_path {
                let mut disk_cfg = AppConfig::load_from_path(&path)
                    .map_err(|e| format!("Failed to read config before saving settings: {e}"))?;
                disk_cfg.purchase.max_item_price_minor = next.max_item_price_minor;
                disk_cfg.purchase.max_checkout_total_minor = next.max_checkout_total_minor;
                disk_cfg.purchase.max_daily_spend_minor = next.max_daily_spend_minor;
                disk_cfg.purchase.max_daily_count = next.max_daily_count;
                disk_cfg.purchase.max_hourly_checkouts = next.max_hourly_checkouts;
                disk_cfg.purchase.min_seconds_between_attempts = next.min_seconds_between_attempts;
                disk_cfg.purchase.max_consecutive_failures = next.max_consecutive_failures;
                disk_cfg.purchase.max_active_holds = next.max_active_holds;
                disk_cfg.purchase.hold_ttl_seconds = next.hold_ttl_seconds;
                write_secure_config(&path, &disk_cfg)
                    .map_err(|e| format!("Failed to persist settings to config: {e}"))?;
            }
        }

        *guard = next.clone();
        let new_rev = self.limits_rev.fetch_add(1, Ordering::AcqRel) + 1;

        // P2-04: Update both active AND closing hold deadlines while holding `limits` write lock
        // (same lock order `limits -> held_tabs` as HoldSlotGuard::commit — eliminates insert/tighten race!)
        if next.hold_ttl_seconds > 0
            && (prev.hold_ttl_seconds == 0 || next.hold_ttl_seconds < prev.hold_ttl_seconds)
        {
            if let Ok(mut tracker) = self.held_tabs.lock() {
                for tab in tracker.tabs.values_mut() {
                    let tightened =
                        tab.held_at + ChronoDuration::seconds(next.hold_ttl_seconds as i64);
                    tab.expires_at = Some(match tab.expires_at {
                        Some(existing) => existing.min(tightened),
                        None => tightened,
                    });
                }
                for (tab, _) in tracker.closing.values_mut() {
                    let tightened =
                        tab.held_at + ChronoDuration::seconds(next.hold_ttl_seconds as i64);
                    tab.expires_at = Some(match tab.expires_at {
                        Some(existing) => existing.min(tightened),
                        None => tightened,
                    });
                }
            }
        }
        drop(guard);
        drop(ctrl);

        // P1-01: Cancel any pending PromptedPay approvals invalidated by per-item, checkout, OR daily cap reductions!
        let today = utc_day_key(now);
        let mut cancelled_approvals = Vec::new();
        if let Ok(mut pending) = self.approvals.lock() {
            let invalid_ids: Vec<String> = pending
                .iter()
                .filter_map(|(aid, ticket)| {
                    if ticket.summary.total_minor > next.max_checkout_total_minor
                        || ticket.summary.item_price_minor > next.max_item_price_minor
                    {
                        return Some(aid.clone());
                    }
                    let usage = self
                        .store
                        .get_daily_usage(&today, &ticket.summary.currency)
                        .ok();
                    if let Some(u) = usage {
                        if u.committed_spend_minor.saturating_add(ticket.summary.total_minor)
                            > next.max_daily_spend_minor
                            || u.committed_count >= next.max_daily_count
                        {
                            return Some(aid.clone());
                        }
                    }
                    None
                })
                .collect();
            for aid in invalid_ids {
                if let Some(ticket) = pending.remove(&aid) {
                    let _ = ticket.responder.send(false);
                    cancelled_approvals.push(aid);
                }
            }
        }
        for aid in cancelled_approvals {
            self.emit(
                "approval_cancelled_limit_reduced",
                serde_json::json!({ "attempt_id": aid, "limits_rev": new_rev }),
            );
        }

        self.emit(
            "limits_updated",
            serde_json::json!({ "limits": &next, "limits_rev": new_rev }),
        );
        Ok(next)
    }

    /// Returns a strictly sanitized, non-secret public view of runtime configuration.
    pub fn public_config_json(&self) -> serde_json::Value {
        let limits = self.current_limits();
        serde_json::json!({
            "tool_version": TOOL_VERSION,
            "probe_fingerprint": probe_fingerprint(),
            "markets": self.registry.codes(),
            "browser": {
                "active_profile": self.config.active_profile_name(),
                "available_profiles": self.config.available_profile_names(),
                "debug_port": self.config.browser.debug_port,
                "warm_pool_size": self.config.browser.warm_pool_size,
                "block_heavy_media": self.config.browser.block_heavy_media,
                "nav_timeout_ms": self.config.browser.nav_timeout_ms,
                "three_ds_action": self.config.browser.three_ds_action,
            },
            "feed": {
                "base_url": self.config.feed.base_url,
                "sse_path": self.config.feed.sse_path,
                "batch_path": self.config.feed.batch_path,
                "discovery_path": self.config.feed.discovery_path,
                "discovery_refresh_seconds": self.config.feed.discovery_refresh_seconds,
                "long_poll_seconds": self.config.feed.long_poll_seconds,
                "search_allowlist": self.config.feed.search_allowlist,
                "webhook_rx_enabled": self.config.feed.webhook_rx.enabled,
                "enable_reselling_export": self.config.feed.enable_reselling_export,
            },
            "ui": {
                "bind_host": self.config.ui.bind_host,
                "port": self.config.ui.port,
                "three_ds_audio_chime": self.config.ui.three_ds_audio_chime,
                "mcp_enabled": self.config.ui.mcp_enabled,
                "mcp_allow_turbo_arm": self.config.ui.mcp_allow_turbo_arm,
            },
            "purchase": {
                "configured_mode": self.config.purchase.mode,
                "enable_auto_submit": self.config.purchase.enable_auto_submit,
                "enable_direct_session": self.config.purchase.enable_direct_session,
                "max_event_age_ms": self.config.purchase.max_event_age_ms,
                "arm_duration_seconds": self.config.purchase.arm_duration_seconds,
                "hide_reposts_window_seconds": self.config.purchase.hide_reposts_window_seconds,
            },
            "limits": limits,
            "config_baseline_limits": self.initial_limits,
            "hard_ceilings": RuntimeLimits::hard_ceilings_json(),
        })
    }

    pub fn set_synced_searches(&self, count: usize, at: DateTime<Utc>) {
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.synced_search_count = count;
            ctrl.last_discovery_at = Some(at);
        }
    }

    pub fn bind_config_path(&self, path: PathBuf) {
        if let Ok(mut slot) = self.config_path.lock() {
            *slot = Some(path);
        }
    }

    pub fn set_discovered_searches(&self, searches: Vec<DiscoverySearch>, at: DateTime<Utc>) {
        let count = searches.len();
        if let Ok(mut slot) = self.discovered_searches.lock() {
            *slot = searches;
        }
        self.set_synced_searches(count, at);
    }

    pub fn active_markets(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(searches) = self.discovered_searches.lock() {
            for s in searches.iter() {
                for m in &s.markets {
                    let code = normalize_market_code(m);
                    if get_market(&code).is_some() && !out.contains(&code) {
                        out.push(code);
                    }
                }
            }
        }
        out
    }

    /// Returns every synced Vinotify search (plus any custom `rules.searches` keys) paired
    /// with its active per-search rule.
    pub fn list_searches_with_rules(&self) -> Vec<SearchRuleView> {
        let synced = self
            .discovered_searches
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let rules_cfg = self
            .rules_config
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let mut seen = HashSet::with_capacity(synced.len());
        let mut views = Vec::with_capacity(synced.len() + rules_cfg.searches.len());
        for s in synced {
            let sid = s.id.to_string();
            seen.insert(sid.clone());
            let rule = rules_cfg.searches.get(&sid).cloned().unwrap_or_default();
            views.push(SearchRuleView {
                id: sid.clone(),
                name: s
                    .name
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| format!("Search #{sid}")),
                markets: s.markets,
                synced: true,
                rule,
            });
        }
        let mut extra_ids: Vec<String> = rules_cfg
            .searches
            .keys()
            .filter(|k| !seen.contains(*k))
            .cloned()
            .collect();
        extra_ids.sort_by_key(|k| k.parse::<u64>().unwrap_or(u64::MAX));
        for sid in extra_ids {
            if let Some(rule) = rules_cfg.searches.get(&sid) {
                views.push(SearchRuleView {
                    id: sid.clone(),
                    name: format!("Search #{sid}"),
                    markets: Vec::new(),
                    synced: false,
                    rule: rule.clone(),
                });
            }
        }
        views
    }

    /// Updates per-search limits and filters live (hot-recompiling `CompiledEngine` and
    /// atomically persisting `0600` `config.json` when bound).
    pub fn update_search_rule(&self, search_id: &str, rule: RuleDef) -> Result<RuleDef, String> {
        let sid = search_id.trim();
        if sid.is_empty()
            || sid.len() > 15
            || sid.starts_with('0')
            || !sid.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("Search ID must be a positive number.".to_string());
        }
        if let Some(max_p) = rule.max_price_minor {
            if max_p <= 0 || max_p > CAP_MAX_ITEM_PRICE_MINOR {
                return Err(format!(
                    "Max item price must be between 0.01 and {:.2}.",
                    CAP_MAX_ITEM_PRICE_MINOR as f64 / 100.0
                ));
            }
        }
        if let Some(max_tot) = rule.max_estimated_total_minor {
            if max_tot <= 0 || max_tot > CAP_MAX_CHECKOUT_TOTAL_MINOR {
                return Err(format!(
                    "Max checkout total must be between 0.01 and {:.2}.",
                    CAP_MAX_CHECKOUT_TOTAL_MINOR as f64 / 100.0
                ));
            }
        }
        if let (Some(max_p), Some(max_tot)) = (rule.max_price_minor, rule.max_estimated_total_minor)
        {
            if max_tot < max_p {
                return Err("Max checkout total cannot be lower than max item price.".to_string());
            }
        }
        if rule.mode == Some(ExecutionMode::TurboAutoPay) && !self.config.purchase.enable_auto_submit
        {
            return Err("Auto pay requires enable_auto_submit to be enabled in config.".to_string());
        }

        let mut rules_cfg = self
            .rules_config
            .write()
            .map_err(|_| "rules_config_lock_poisoned".to_string())?;
        let mut next_cfg = rules_cfg.clone();
        if rule.is_empty() {
            next_cfg.searches.remove(sid);
        } else {
            next_cfg.searches.insert(sid.to_string(), rule.clone());
        }
        next_cfg.validate().map_err(|e| e.to_string())?;

        let mut purchase_copy = self.config.purchase.clone();
        purchase_copy.rules = next_cfg.clone();
        let next_compiled = CompiledEngine::compile(
            &purchase_copy,
            &self.config.feed.search_allowlist,
            &self.registry,
        )
        .map_err(|e| e.to_string())?;

        let bound_path = self.config_path.lock().ok().and_then(|g| g.clone());
        if let Some(path) = bound_path {
            let mut disk_cfg = AppConfig::load_from_path(&path)
                .map_err(|e| format!("Failed to read config before saving search rule: {e}"))?;
            disk_cfg.purchase.rules = next_cfg.clone();
            write_secure_config(&path, &disk_cfg)
                .map_err(|e| format!("Failed to persist search rule to config: {e}"))?;
        }

        {
            let mut compiled_guard = self
                .rules
                .write()
                .map_err(|_| "rules_lock_poisoned".to_string())?;
            *compiled_guard = next_compiled;
        }
        *rules_cfg = next_cfg;
        drop(rules_cfg);

        self.emit(
            "search_rule_updated",
            serde_json::json!({ "search_id": sid, "rule": &rule }),
        );
        Ok(rule)
    }

    /// Atomically updates `paused`, `mode`, and/or per-search limits/filters across multiple
    /// searches in a single rule compilation and a single `0600` config persistence write.
    pub fn bulk_update_search_rules(
        &self,
        search_ids: &[String],
        update: BulkSearchRulesUpdate,
    ) -> Result<usize, String> {
        if update.is_empty() {
            return Err("Provide at least one field to update.".to_string());
        }
        if matches!(update.mode, Some(Some(ExecutionMode::TurboAutoPay)))
            && !self.config.purchase.enable_auto_submit
        {
            return Err("Auto pay requires enable_auto_submit to be enabled in config.".to_string());
        }
        if let Some(Some(max_p)) = update.max_price_minor {
            if max_p <= 0 || max_p > CAP_MAX_ITEM_PRICE_MINOR {
                return Err(format!(
                    "Max item price must be between 0.01 and {:.2}.",
                    CAP_MAX_ITEM_PRICE_MINOR as f64 / 100.0
                ));
            }
        }
        if let Some(Some(max_tot)) = update.max_estimated_total_minor {
            if max_tot <= 0 || max_tot > CAP_MAX_CHECKOUT_TOTAL_MINOR {
                return Err(format!(
                    "Max checkout total must be between 0.01 and {:.2}.",
                    CAP_MAX_CHECKOUT_TOTAL_MINOR as f64 / 100.0
                ));
            }
        }

        let target_ids: Vec<String> = if search_ids.is_empty() {
            let mut ids: Vec<String> = self
                .list_searches_with_rules()
                .into_iter()
                .map(|s| s.id)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            ids
        } else {
            let mut ids = Vec::with_capacity(search_ids.len());
            for raw in search_ids {
                let sid = raw.trim();
                if sid.is_empty()
                    || sid.len() > 15
                    || sid.starts_with('0')
                    || !sid.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(format!("Invalid search ID '{sid}'."));
                }
                if !ids.iter().any(|x| x == sid) {
                    ids.push(sid.to_string());
                }
            }
            ids
        };

        if target_ids.is_empty() {
            return Ok(0);
        }

        let mut rules_cfg = self
            .rules_config
            .write()
            .map_err(|_| "rules_config_lock_poisoned".to_string())?;
        let mut next_cfg = rules_cfg.clone();

        for sid in &target_ids {
            let mut rule = next_cfg.searches.get(sid).cloned().unwrap_or_default();
            if let Some(p) = update.paused {
                rule.paused = p;
            }
            if let Some(m) = update.mode {
                rule.mode = m;
            }
            if let Some(mp) = update.max_price_minor {
                rule.max_price_minor = mp;
            }
            if let Some(mt) = update.max_estimated_total_minor {
                rule.max_estimated_total_minor = mt;
            }
            if let Some(ref excl) = update.title_exclude_all {
                rule.title_exclude_all = excl.clone();
            }
            if let Some(ref incl) = update.title_include_any {
                rule.title_include_any = incl.clone();
            }
            if let Some(hide) = update.hide_new_sellers {
                rule.hide_new_sellers = hide;
            }
            if let Some(rev) = update.min_seller_reviews {
                rule.min_seller_reviews = rev;
            }
            if let Some(rat) = update.min_seller_rating {
                rule.min_seller_rating = rat;
            }
            if let (Some(max_p), Some(max_tot)) =
                (rule.max_price_minor, rule.max_estimated_total_minor)
            {
                if max_tot < max_p {
                    return Err(format!(
                        "Max checkout total cannot be lower than max item price on search #{sid}."
                    ));
                }
            }
            if rule.is_empty() {
                next_cfg.searches.remove(sid);
            } else {
                next_cfg.searches.insert(sid.clone(), rule);
            }
        }
        next_cfg.validate().map_err(|e| e.to_string())?;

        let mut purchase_copy = self.config.purchase.clone();
        purchase_copy.rules = next_cfg.clone();
        let next_compiled = CompiledEngine::compile(
            &purchase_copy,
            &self.config.feed.search_allowlist,
            &self.registry,
        )
        .map_err(|e| e.to_string())?;

        let bound_path = self.config_path.lock().ok().and_then(|g| g.clone());
        if let Some(path) = bound_path {
            let mut disk_cfg = AppConfig::load_from_path(&path)
                .map_err(|e| format!("Failed to read config before saving search rules: {e}"))?;
            disk_cfg.purchase.rules = next_cfg.clone();
            write_secure_config(&path, &disk_cfg)
                .map_err(|e| format!("Failed to persist search rules to config: {e}"))?;
        }

        {
            let mut compiled_guard = self
                .rules
                .write()
                .map_err(|_| "rules_lock_poisoned".to_string())?;
            *compiled_guard = next_compiled;
        }
        *rules_cfg = next_cfg;
        drop(rules_cfg);

        let updated = target_ids.len();
        self.emit(
            "search_rule_updated",
            serde_json::json!({ "bulk": true, "updated": updated }),
        );
        Ok(updated)
    }

    /// Opens a Vinted market origin in the running visible Chrome window for sign-in.
    pub async fn open_vinted_site(&self, market: Option<&str>) -> Result<(String, String), String> {
        let profile = match market.map(str::trim).filter(|s| !s.is_empty()) {
            Some(code) => self
                .registry
                .profile(code)
                .ok_or_else(|| format!("Unknown Vinted market '{code}'."))?,
            None => self
                .registry
                .profile("UK")
                .or_else(|| self.registry.profiles().first().copied())
                .ok_or_else(|| "No markets configured.".to_string())?,
        };
        self.executor.open_market_tab(&profile.origin).await?;
        Ok((profile.code.clone(), profile.origin.clone()))
    }

    /// Runs a live forced-practice checkout check (`doctor`, never clicks Pay) over the running
    /// Chrome CDP session and saves the verified proof to SQLite.
    pub async fn run_live_doctor(&self, item_url: &str) -> Result<DoctorReport, String> {
        let now = Utc::now();
        {
            let ctrl = self
                .control
                .lock()
                .map_err(|_| "control_lock_poisoned".to_string())?;
            let still_armed = ctrl.armed
                && ctrl.armed_until.map(|u| u > now).unwrap_or(false)
                && !self.is_panicked();
            if still_armed {
                return Err("Disarm Magpie before running a checkout check.".to_string());
            }
        }
        match self.store.count_unsettled_payments() {
            Ok(0) => {}
            Ok(n) => {
                return Err(format!(
                    "Reconcile {n} unsettled payment(s) before running a checkout check."
                ));
            }
            Err(e) => return Err(format!("Could not verify unsettled payments: {e}")),
        }

        let trimmed = item_url.trim();
        let profile = self
            .registry
            .profile_for_url(trimmed)
            .ok_or_else(|| "Paste a valid Vinted listing URL (for example https://www.vinted.co.uk/items/123456).".to_string())?
            .clone();
        let item_id = extract_listing_id(trimmed)
            .ok_or_else(|| "Paste a direct Vinted listing link ending in /items/<id>.".to_string())?;

        let report = self
            .executor
            .run_doctor_check(&profile, trimmed, &item_id, self.config.browser.nav_timeout_ms)
            .await?;

        if let Some(pass) = &report.pass {
            let key = self.config.doctor_profile_key();
            self.store
                .record_doctor_pass_for_profile(&key, pass)
                .map_err(|e| format!("Failed to save checkout check proof: {e}"))?;
        }

        self.emit(
            "doctor_completed",
            serde_json::json!({
                "market": &report.market,
                "hold_passed": report.hold_passed,
                "pay_passed": report.pay_passed,
            }),
        );
        Ok(report)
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

    pub fn closing_holds(&self) -> Vec<HeldCheckoutTab> {
        let mut list: Vec<HeldCheckoutTab> = self
            .held_tabs
            .lock()
            .map(|m| m.closing.values().map(|(t, _)| t.clone()).collect())
            .unwrap_or_default();
        list.sort_by_key(|b| std::cmp::Reverse(b.held_at));
        list
    }

    fn try_reserve_hold_slot_live(&self) -> Option<HoldSlotGuard> {
        let limits_guard = self.limits.read().unwrap_or_else(|e| e.into_inner());
        let max_active_holds = limits_guard.max_active_holds;
        let mut tracker = self.held_tabs.lock().ok()?;
        let occupied = tracker
            .tabs
            .len()
            .saturating_add(tracker.closing.len())
            .saturating_add(tracker.in_flight);
        if occupied >= max_active_holds {
            return None;
        }
        tracker.in_flight += 1;
        drop(limits_guard);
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

    /// Releases a held tab safely: keeps capacity occupied in `closing` until BOTH browser tab
    /// closure AND SQLite persistence succeed (P2-03).
    pub async fn release_held_tab(&self, attempt_id: &str, reason: &str) -> Result<(), String> {
        let (tab, already_closed) = {
            let mut tracker = self
                .held_tabs
                .lock()
                .map_err(|_| "hold_tracker_poisoned".to_string())?;
            if let Some(active) = tracker.tabs.remove(attempt_id) {
                tracker
                    .closing
                    .insert(attempt_id.to_string(), (active.clone(), false));
                (active, false)
            } else if let Some((closing_tab, closed)) = tracker.closing.get(attempt_id).cloned() {
                (closing_tab, closed)
            } else {
                return Err("held_tab_not_found".to_string());
            }
        };

        if !already_closed {
            if let Err(err) = self.executor.close_tab(&tab.target_id).await {
                // Failed browser closure: hold `limits` read lock ACROSS `held_tabs` restoration
                // (lock order `limits -> held_tabs`, eliminating P2-03/P2-04 race!).
                // Only restore if the tab was NOT already closed externally while awaiting close_tab.
                let limits_guard = self.limits.read().unwrap_or_else(|e| e.into_inner());
                let live_ttl = limits_guard.hold_ttl_seconds;
                let mut closed_externally = false;
                if let Ok(mut tracker) = self.held_tabs.lock() {
                    match tracker.closing.get(attempt_id) {
                        Some((_, false)) => {
                            let mut restored = tab;
                            if live_ttl > 0 {
                                let tightened =
                                    restored.held_at + ChronoDuration::seconds(live_ttl as i64);
                                restored.expires_at = Some(match restored.expires_at {
                                    Some(old) => old.min(tightened),
                                    None => tightened,
                                });
                            }
                            tracker.closing.remove(attempt_id);
                            tracker.tabs.insert(attempt_id.to_string(), restored);
                        }
                        _ => {
                            closed_externally = true;
                        }
                    }
                }
                drop(limits_guard);
                if closed_externally {
                    // External closure already won while close_tab errored; finish persistence idempotently.
                    let _ = self.store.release_held_attempt(attempt_id, reason);
                    if let Ok(mut tracker) = self.held_tabs.lock() {
                        tracker.closing.remove(attempt_id);
                    }
                    return Ok(());
                }
                return Err(format!("close_tab_failed:{err}"));
            }
            if let Ok(mut tracker) = self.held_tabs.lock() {
                if let Some((_, closed_flag)) = tracker.closing.get_mut(attempt_id) {
                    *closed_flag = true;
                }
            }
        }

        if let Err(e) = self.store.release_held_attempt(attempt_id, reason) {
            return Err(format!("release_persist_failed:{e}"));
        }

        if let Ok(mut tracker) = self.held_tabs.lock() {
            tracker.closing.remove(attempt_id);
        }
        self.emit(
            "hold_released",
            serde_json::json!({ "attempt_id": attempt_id, "reason": reason }),
        );
        Ok(())
    }

    /// Releases and closes expired `FastHold` tabs AND retries any `closing` records whose
    /// browser tab already closed but SQLite release previously failed (P2-03 / R2-P2-02).
    pub async fn reap_expired_holds(&self) -> usize {
        let now = Utc::now();
        let (expired_ids, retry_closing_ids): (Vec<String>, Vec<String>) = self
            .held_tabs
            .lock()
            .map(|tracker| {
                let exp = tracker
                    .tabs
                    .iter()
                    .filter_map(|(k, v)| {
                        v.expires_at
                            .filter(|exp| *exp <= now)
                            .map(|_| k.clone())
                    })
                    .collect();
                let retry = tracker
                    .closing
                    .iter()
                    .filter(|(_, (_, closed))| *closed)
                    .map(|(k, _)| k.clone())
                    .collect();
                (exp, retry)
            })
            .unwrap_or_default();

        let mut reaped = 0usize;
        for aid in expired_ids {
            match self.release_held_tab(&aid, "hold_ttl_expired").await {
                Ok(()) => reaped += 1,
                Err(e) => {
                    tracing::warn!(attempt_id = %aid, error = %e, "failed to reap expired held tab; retaining hold capacity");
                }
            }
        }
        for aid in retry_closing_ids {
            match self.release_held_tab(&aid, "hold_release_retry").await {
                Ok(()) => reaped += 1,
                Err(e) => {
                    tracing::warn!(attempt_id = %aid, error = %e, "failed to retry closing hold persistence");
                }
            }
        }
        reaped
    }

    /// Handles external Chrome tab closure safely: moves the hold into `closing` with
    /// `tab_closed = true` and frees capacity ONLY after SQLite release succeeds (P2-03).
    pub fn evict_held_target(&self, target_id: &str) -> bool {
        let found = self.held_tabs.lock().ok().and_then(|mut tracker| {
            if let Some(key) = tracker
                .tabs
                .iter()
                .find(|(_, v)| v.target_id == target_id)
                .map(|(k, _)| k.clone())
            {
                if let Some(tab) = tracker.tabs.remove(&key) {
                    tracker.closing.insert(key.clone(), (tab.clone(), true));
                    return Some((key, tab));
                }
            }
            if let Some(key) = tracker
                .closing
                .iter()
                .find(|(_, (v, _))| v.target_id == target_id)
                .map(|(k, _)| k.clone())
            {
                if let Some((tab, closed)) = tracker.closing.get_mut(&key) {
                    *closed = true;
                    return Some((key, tab.clone()));
                }
            }
            None
        });
        let Some((aid, tab)) = found else {
            return false;
        };
        match self
            .store
            .release_held_attempt(&tab.attempt_id, "tab_closed_externally")
        {
            Ok(_) => {
                if let Ok(mut tracker) = self.held_tabs.lock() {
                    tracker.closing.remove(&aid);
                }
                self.emit(
                    "hold_released",
                    serde_json::json!({ "attempt_id": tab.attempt_id, "reason": "tab_closed_externally" }),
                );
                true
            }
            Err(e) => {
                tracing::error!(
                    attempt_id = %tab.attempt_id,
                    error = %e,
                    "failed to persist external tab closure; retaining hold capacity in closing state"
                );
                false
            }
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

    /// Instant in-memory Panic kill switch — all control revision updates serialized under `control` lock (P1-02).
    pub fn trigger_panic(&self, reason: impl Into<String>) {
        let reason_str = reason.into();
        self.panic_stop.store(true, Ordering::Release);
        if let Ok(mut ctrl) = self.control.lock() {
            self.arm_epoch.fetch_add(1, Ordering::AcqRel);
            self.control_rev.fetch_add(1, Ordering::AcqRel);
            ctrl.armed = false;
            ctrl.armed_until = None;
            ctrl.pay_phrase_confirmed = false;
            ctrl.panic_reason = Some(reason_str.clone());
        } else {
            self.arm_epoch.fetch_add(1, Ordering::AcqRel);
            self.control_rev.fetch_add(1, Ordering::AcqRel);
        }
        if let Ok(mut pending) = self.approvals.lock() {
            for (_, ticket) in pending.drain() {
                let _ = ticket.responder.send(false);
            }
        }
        tracing::error!(reason = %reason_str, "PANIC STOP TRIGGERED");
        self.emit("panic", serde_json::json!({ "reason": reason_str }));
    }

    /// Clears panic stop while guaranteeing the engine remains strictly disarmed (P1-02).
    pub fn clear_panic(&self) {
        if let Ok(mut ctrl) = self.control.lock() {
            self.arm_epoch.fetch_add(1, Ordering::AcqRel);
            self.control_rev.fetch_add(1, Ordering::AcqRel);
            ctrl.armed = false;
            ctrl.armed_until = None;
            ctrl.pay_phrase_confirmed = false;
            ctrl.panic_reason = None;
            self.panic_stop.store(false, Ordering::Release);
        } else {
            self.arm_epoch.fetch_add(1, Ordering::AcqRel);
            self.control_rev.fetch_add(1, Ordering::AcqRel);
            self.panic_stop.store(false, Ordering::Release);
        }
        self.emit("panic_cleared", serde_json::json!({ "armed": false }));
    }

    pub fn is_panicked(&self) -> bool {
        self.panic_stop.load(Ordering::Acquire)
    }

    /// Lightweight, lock-brief snapshot `(panic_active, armed, mode)` for desktop menu-bar status.
    pub fn desktop_status_summary(&self) -> (bool, bool, ExecutionMode) {
        let panic = self.is_panicked();
        match self.control.lock() {
            Ok(ctrl) => {
                let armed_now = ctrl.armed
                    && ctrl
                        .armed_until
                        .map(|until| Utc::now() < until)
                        .unwrap_or(false);
                (panic, armed_now && !panic, ctrl.mode)
            }
            Err(_) => (panic, false, self.config.purchase.mode),
        }
    }

    /// Disarms immediately under `control` lock, invalidates arm epoch, cancels pending PromptedPay
    /// approvals, and returns the count of already-dispatched post-CAS payment operations (P1-04).
    pub fn disarm(&self, reason: &str) -> usize {
        let in_flight = {
            if let Ok(mut ctrl) = self.control.lock() {
                self.arm_epoch.fetch_add(1, Ordering::AcqRel);
                self.control_rev.fetch_add(1, Ordering::AcqRel);
                ctrl.armed = false;
                ctrl.armed_until = None;
                ctrl.pay_phrase_confirmed = false;
            } else {
                self.arm_epoch.fetch_add(1, Ordering::AcqRel);
                self.control_rev.fetch_add(1, Ordering::AcqRel);
            }
            self.in_flight_pay_dispatches.load(Ordering::Acquire)
        };
        if let Ok(mut pending) = self.approvals.lock() {
            for (_, ticket) in pending.drain() {
                let _ = ticket.responder.send(false);
            }
        }
        self.emit(
            "disarmed",
            serde_json::json!({
                "reason": reason,
                "in_flight_pay_dispatches": in_flight
            }),
        );
        in_flight
    }

    /// Records a fatal feed auth or account-fingerprint mismatch fail-closed (R2-P1-02).
    pub fn record_auth_error(&self, err: impl Into<String>) {
        let err_str = err.into();
        if let Ok(mut ctrl) = self.control.lock() {
            self.arm_epoch.fetch_add(1, Ordering::AcqRel);
            self.control_rev.fetch_add(1, Ordering::AcqRel);
            ctrl.auth_error = Some(err_str.clone());
            ctrl.armed = false;
            ctrl.armed_until = None;
            ctrl.pay_phrase_confirmed = false;
        }
        if let Ok(mut pending) = self.approvals.lock() {
            for (_, ticket) in pending.drain() {
                let _ = ticket.responder.send(false);
            }
        }
        self.emit("auth_failed", serde_json::json!({ "error": err_str }));
    }

    pub fn arm(
        &self,
        mode: ExecutionMode,
        duration_secs: Option<u32>,
        confirm_phrase: Option<&str>,
    ) -> Result<DateTime<Utc>, String> {
        let secs = validate_arm_duration_seconds(
            duration_secs.unwrap_or(self.config.purchase.arm_duration_seconds),
        )?;
        let start_rev = {
            let ctrl = self
                .control
                .lock()
                .map_err(|_| "control_lock_poisoned".to_string())?;
            if self.is_panicked() {
                return Err("panic_stop_active_clear_first".to_string());
            }
            if ctrl.auth_error.is_some() {
                return Err("feed_auth_or_account_error".to_string());
            }
            self.control_rev.load(Ordering::Acquire)
        };
        if mode != ExecutionMode::OpenInstant {
            match self.store.count_unsettled_payments() {
                Ok(n) if n > 0 => {
                    return Err("unsettled_payment_reconcile_required".to_string());
                }
                Err(_) => return Err("store_error_fail_closed".to_string()),
                Ok(_) => {}
            }
        }
        let limits = self.current_limits();
        {
            let rules_guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
            if let Some(gate) = rules_guard.pay_gate_reason_for_limits(mode, &limits) {
                return Err(gate.to_string());
            }
        }
        if mode == ExecutionMode::TurboAutoPay && confirm_phrase != Some("PAY") {
            return Err("turbo_auto_pay_requires_PAY_confirmation_phrase".to_string());
        }

        let fp = probe_fingerprint();
        let doctor_profile = self.config.doctor_profile_key();
        if mode.requires_hold_doctor() || mode.requires_pay_doctor() {
            let all_markets_enabled = self.registry.codes().len() >= market_table().len();
            if all_markets_enabled {
                // With all 27 markets enabled, require at least one market to hold a current
                // doctor proof for `mode`; per-item execution still enforces `mode_allowed`
                // fail-closed for each item's exact market.
                let mut any_verified = false;
                for code in self.registry.codes() {
                    let pass = self
                        .store
                        .get_doctor_pass_for_profile(&doctor_profile, code)
                        .ok()
                        .flatten();
                    if self
                        .registry
                        .mode_allowed(
                            code,
                            mode.requires_hold_doctor(),
                            mode.requires_pay_doctor(),
                            pass.as_ref(),
                            TOOL_VERSION,
                            fp,
                        )
                        .is_ok()
                    {
                        any_verified = true;
                        break;
                    }
                }
                if !any_verified {
                    let active = self.active_markets();
                    let primary = active
                        .first()
                        .map(String::as_str)
                        .or_else(|| self.registry.profile("UK").map(|p| p.code.as_str()))
                        .or_else(|| self.registry.codes().first().map(String::as_str))
                        .unwrap_or("UK");
                    let pass = self
                        .store
                        .get_doctor_pass_for_profile(&doctor_profile, primary)
                        .ok()
                        .flatten();
                    if let Err(r) = self.registry.mode_allowed(
                        primary,
                        mode.requires_hold_doctor(),
                        mode.requires_pay_doctor(),
                        pass.as_ref(),
                        TOOL_VERSION,
                        fp,
                    ) {
                        return Err(format!("{primary}:{r}"));
                    }
                }
            } else {
                for code in self.registry.codes() {
                    let pass = self
                        .store
                        .get_doctor_pass_for_profile(&doctor_profile, code)
                        .ok()
                        .flatten();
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
            }
        }

        // Atomic final validation + state commit under control lock (eliminates P1-02 & R2-P1-02 races!)
        let (until, new_epoch) = {
            let mut ctrl = self
                .control
                .lock()
                .map_err(|_| "control_lock_poisoned".to_string())?;
            if self.is_panicked() {
                return Err("panic_stop_active_clear_first".to_string());
            }
            if ctrl.auth_error.is_some() {
                return Err("feed_auth_or_account_error".to_string());
            }
            if self.control_rev.load(Ordering::Acquire) != start_rev {
                return Err("control_state_changed_during_arm".to_string());
            }
            let live_limits = self.current_limits();
            {
                let rules_guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
                if let Some(gate) = rules_guard.pay_gate_reason_for_limits(mode, &live_limits) {
                    return Err(gate.to_string());
                }
            }
            let until = Utc::now() + ChronoDuration::seconds(i64::from(secs));
            let new_epoch = self.arm_epoch.fetch_add(1, Ordering::AcqRel) + 1;
            self.control_rev.fetch_add(1, Ordering::AcqRel);
            ctrl.mode = mode;
            ctrl.armed = true;
            ctrl.armed_until = Some(until);
            ctrl.pay_phrase_confirmed = mode == ExecutionMode::TurboAutoPay;
            (until, new_epoch)
        };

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
        let mut disarmed_on_switch = false;
        if let Ok(mut ctrl) = self.control.lock() {
            if ctrl.mode != mode {
                // Switching execution mode ALWAYS disarms & invalidates in-flight epochs
                // so a lower-privilege armed window (e.g. OpenInstant) cannot escalate silently.
                ctrl.armed = false;
                ctrl.armed_until = None;
                ctrl.pay_phrase_confirmed = false;
                ctrl.mode = mode;
                disarmed_on_switch = true;
                self.arm_epoch.fetch_add(1, Ordering::AcqRel);
                self.control_rev.fetch_add(1, Ordering::AcqRel);
            } else if mode != ExecutionMode::TurboAutoPay {
                ctrl.pay_phrase_confirmed = false;
            }
        }
        if disarmed_on_switch {
            if let Ok(mut pending) = self.approvals.lock() {
                for (_, ticket) in pending.drain() {
                    let _ = ticket.responder.send(false);
                }
            }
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

    /// Records a Vinted 429 cooldown IMMEDIATELY in memory (preventing post-CAS dispatch races)
    /// and persists to SQLite, disarming fail-closed if persistence fails (R2-P1-01 / R2-P2-05).
    pub fn record_vinted_rate_limit(&self, retry_after_secs: u64, reason: &str) {
        let now = Utc::now();
        let clamped = retry_after_secs.clamp(15, 3600);
        let candidate_until = now + ChronoDuration::seconds(clamped as i64);
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.cooldown_until = Some(match ctrl.cooldown_until {
                Some(existing) if existing > candidate_until => existing,
                _ => candidate_until,
            });
        }
        match self
            .store
            .set_rate_limit_cooldown(retry_after_secs, reason, now)
        {
            Ok(cd) => {
                if let Some(until) = cd.until {
                    if let Ok(mut ctrl) = self.control.lock() {
                        ctrl.cooldown_until = Some(match ctrl.cooldown_until {
                            Some(existing) if existing > until => existing,
                            _ => until,
                        });
                    }
                }
                self.emit("rate_limit_cooldown", serde_json::json!(cd));
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to persist Vinted 429 cooldown; disarming fail-closed");
                self.disarm("cooldown_persistence_failed");
            }
        }
    }

    pub fn clear_cooldown(&self) -> Result<(), String> {
        self.store
            .clear_rate_limit_cooldown()
            .map_err(|e| e.to_string())?;
        let _ = self.store.reset_consecutive_failures();
        if let Ok(mut ctrl) = self.control.lock() {
            ctrl.cooldown_until = None;
        }
        self.emit("cooldown_cleared", serde_json::json!({}));
        Ok(())
    }

    /// Coordinated operator reconciliation: serialized under `control` lock against `claim_pay_click`
    /// and `authorize_dispatch` so no reconciliation can run while ANY payment dispatch is active
    /// (preventing both active-claim mutation R2-P2-09 AND post-authorization daily-budget bypass),
    /// and removes manually paid FastHold tabs from active/closing trackers (R2-P2-03).
    pub fn reconcile_attempt_detailed(
        &self,
        attempt_id: &str,
        confirmed_paid: bool,
        order_id: Option<&str>,
        actual_total_minor: Option<i64>,
        paid_day_key: Option<&str>,
    ) -> Result<(), StoreError> {
        // Lock order: control -> active_pay_claims / active_attempts -> store -> held_tabs
        let _ctrl = self.control.lock().map_err(|_| StoreError::LockPoisoned)?;
        let (attempt_in_flight, pay_dispatch_active, allow_pay_claimed) = {
            let claims = self
                .active_pay_claims
                .lock()
                .map_err(|_| StoreError::LockPoisoned)?;
            let attempts = self
                .active_attempts
                .lock()
                .map_err(|_| StoreError::LockPoisoned)?;
            let in_flight = claims.contains_key(attempt_id) || attempts.contains(attempt_id);
            let pay_active = !claims.is_empty();
            let allow = claims.is_empty() && attempts.is_empty();
            (in_flight, pay_active, allow)
        };
        if attempt_in_flight {
            return Err(StoreError::InvalidReconcileState(
                "attempt_in_flight".to_string(),
            ));
        }
        if pay_dispatch_active {
            return Err(StoreError::InvalidReconcileState(
                "pay_dispatch_in_flight".to_string(),
            ));
        }
        self.store.reconcile_attempt_with_options(
            attempt_id,
            confirmed_paid,
            order_id,
            actual_total_minor,
            paid_day_key,
            allow_pay_claimed,
        )?;
        // Bump limits_rev under control lock so any concurrent post-claim state sees the budget update
        self.limits_rev.fetch_add(1, Ordering::AcqRel);
        drop(_ctrl);
        if let Ok(mut tracker) = self.held_tabs.lock() {
            tracker.tabs.remove(attempt_id);
            tracker.closing.remove(attempt_id);
        }
        self.emit(
            "attempt_reconciled",
            serde_json::json!({
                "attempt_id": attempt_id,
                "confirmed_paid": confirmed_paid
            }),
        );
        Ok(())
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
        let limits = self.current_limits();
        let seven_day = self
            .store
            .seven_day_summary(
                now,
                primary_cur,
                limits.max_daily_spend_minor,
                limits.max_daily_count,
            )
            .unwrap_or_default();
        let unsettled_attempts = self.store.list_unsettled_attempts().unwrap_or_default();
        let unsettled_payments = self
            .store
            .count_unsettled_payments()
            .unwrap_or_else(|_| unsettled_attempts.len().max(1) as u32);
        let fp = probe_fingerprint();
        let doctor_profile = self.config.doctor_profile_key();
        let doctor_status = self
            .registry
            .profiles()
            .into_iter()
            .map(|prof| {
                let pass = self
                    .store
                    .get_doctor_pass_for_profile(&doctor_profile, &prof.code)
                    .ok()
                    .flatten();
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
        let closing_holds = self.closing_holds();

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
            closing_holds,
            max_active_holds: limits.max_active_holds,
            hold_ttl_seconds: limits.hold_ttl_seconds,
            hide_reposts_window_seconds: self.config.purchase.hide_reposts_window_seconds,
            markets: self.registry.codes().to_vec(),
            active_markets: self.active_markets(),
            active_profile: self.config.active_profile_name(),
            available_profiles: self.config.available_profile_names(),
            debug_port: self.config.browser.debug_port,
            three_ds_action: self.config.browser.three_ds_action,
            three_ds_audio_chime: self.config.ui.three_ds_audio_chime,
            unsettled_payments,
            unsettled_attempts,
            in_flight_pay_dispatches: self.in_flight_pay_dispatches.load(Ordering::Acquire),
            doctor_status,
            seven_day,
            daily_usage,
            max_daily_spend_minor: limits.max_daily_spend_minor,
            max_daily_count: limits.max_daily_count,
            hourly_checkouts,
            max_hourly_checkouts: limits.max_hourly_checkouts,
            consecutive_failures,
            max_consecutive_failures: limits.max_consecutive_failures,
            cooldown,
            pending_approvals,
            feed_blocked: auth_error.is_some(),
            auth_error,
            auto_submit_configured: self.config.purchase.enable_auto_submit,
            reselling_export_enabled: self.config.feed.enable_reselling_export,
            mcp_enabled: self.config.ui.mcp_enabled,
            mcp_allow_turbo_arm: self.config.ui.mcp_allow_turbo_arm,
            limits,
            tool_version: TOOL_VERSION.to_string(),
            probe_fingerprint: fp.to_string(),
        }
    }

    pub async fn handle_feed_message(self: &Arc<Self>, msg: FeedMessage) {
        let _ = self.handle_feed_message_with_mode(msg, None).await;
    }

    /// Processes a feed message and returns `true` if durable item persistence succeeded (R2-P2-04).
    pub async fn handle_feed_message_with_mode(
        self: &Arc<Self>,
        msg: FeedMessage,
        pinned_mode_epoch: Option<(ExecutionMode, u64)>,
    ) -> bool {
        match msg {
            FeedMessage::TransportActive(t) => {
                if let Ok(mut ctrl) = self.control.lock() {
                    ctrl.transport = t;
                }
                self.emit("transport", serde_json::json!({ "transport": t.as_str() }));
                true
            }
            FeedMessage::CursorAdvance { search_id, cursor } => {
                self.advance_cursor_ordered(&search_id, &cursor);
                true
            }
            FeedMessage::Heartbeat { transport, at } => {
                if let Ok(mut ctrl) = self.control.lock() {
                    ctrl.transport = transport;
                    ctrl.last_heartbeat = Some(at);
                }
                true
            }
            FeedMessage::SearchesSynced {
                search_ids,
                searches,
                at,
            } => {
                let count = search_ids.len();
                if let Some(list) = searches {
                    self.set_discovered_searches(list, at);
                } else {
                    self.set_synced_searches(count, at);
                }
                self.emit(
                    "searches_synced",
                    serde_json::json!({ "count": count, "search_ids": search_ids }),
                );
                true
            }
            FeedMessage::AuthFailed(err) | FeedMessage::AccountFingerprintMismatch(err) => {
                self.record_auth_error(err);
                true
            }
            FeedMessage::Event(event) => {
                let search_id = event.search_id.clone();
                let durable_ok = self
                    .process_feed_event_checked(event, pinned_mode_epoch)
                    .await
                    .1;
                if !durable_ok {
                    self.note_direct_persistence_failure(&search_id);
                }
                durable_ok
            }
        }
    }

    pub async fn process_feed_event(self: &Arc<Self>, event: FeedEvent) -> Vec<ExecutionReport> {
        self.process_feed_event_with_mode(event, None).await
    }

    pub async fn process_feed_event_with_mode(
        self: &Arc<Self>,
        event: FeedEvent,
        pinned_mode_epoch: Option<(ExecutionMode, u64)>,
    ) -> Vec<ExecutionReport> {
        self.process_feed_event_checked(event, pinned_mode_epoch)
            .await
            .0
    }

    async fn process_feed_event_checked(
        self: &Arc<Self>,
        mut event: FeedEvent,
        pinned_mode_epoch: Option<(ExecutionMode, u64)>,
    ) -> (Vec<ExecutionReport>, bool) {
        event
            .items
            .sort_by_key(|item| std::cmp::Reverse(item.is_pre_alert));

        let mut scratch = MatchScratch::with_capacity(128);
        let mut reports = Vec::new();
        let mut all_durable = true;

        for item in event.items {
            let (maybe_report, item_durable) = self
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
                .await;
            if !item_durable {
                all_durable = false;
            }
            if let Some(report) = maybe_report {
                reports.push(report);
            }
        }
        (reports, all_durable)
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
    ) -> (Option<ExecutionReport>, bool) {
        let now = Utc::now();
        let (armed_mode, arm_epoch) =
            pinned_mode_epoch.unwrap_or_else(|| self.current_mode_and_epoch());
        let limits = self.current_limits();

        // 1. Pre-compiled hot-path rule evaluation (< 50 µs) honoring live runtime limits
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
        let (decision, eff_checkout_cap, search_mode) = {
            let rules_guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
            let d = rules_guard.evaluate_with_limits(
                &match_input,
                now,
                scratch,
                limits.max_item_price_minor,
                limits.max_checkout_total_minor,
            );
            let cap = rules_guard
                .effective_max_checkout_total_minor(&item.search_id, limits.max_checkout_total_minor);
            let sm = rules_guard.search_mode(&item.search_id);
            (d, cap, sm)
        };
        let (mode, search_mode_exceeds_armed) = match search_mode {
            Some(sm) if sm.privilege_rank() > armed_mode.privilege_rank() => (sm, true),
            Some(sm) => (sm, false),
            None => (armed_mode, false),
        };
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
                return (None, false);
            }
        };
        if !is_new {
            return (None, true);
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
            return (None, true);
        }

        // 4. Pre-execution guardrails (includes arm, epoch, panic, auth_error, AND 429 cooldown fail-closed!)
        if let Some(stop) = self.stop_reason(armed_mode, arm_epoch) {
            return (
                self.record_pre_exec_skip(
                    &item_key,
                    event_id,
                    item,
                    mode,
                    transport,
                    trace_id,
                    received_at_us,
                    matched_at_us,
                    stop,
                ),
                true,
            );
        }
        if search_mode_exceeds_armed {
            return (
                self.record_pre_exec_skip(
                    &item_key,
                    event_id,
                    item,
                    mode,
                    transport,
                    trace_id,
                    received_at_us,
                    matched_at_us,
                    "search_mode_exceeds_armed_mode",
                ),
                true,
            );
        }

        let Some(profile) = self.registry.profile(&item.market).cloned() else {
            return (
                self.record_pre_exec_skip(
                    &item_key,
                    event_id,
                    item,
                    mode,
                    transport,
                    trace_id,
                    received_at_us,
                    matched_at_us,
                    "market_not_bound",
                ),
                true,
            );
        };

        // P0 ORIGIN GUARD: validate listing URL matches market origin + item_id BEFORE any tab or navigation
        if !is_allowed_listing_url(&item.url, &item.item_id, &profile) {
            return (
                self.record_pre_exec_skip(
                    &item_key,
                    event_id,
                    item,
                    mode,
                    transport,
                    trace_id,
                    received_at_us,
                    matched_at_us,
                    "listing_url_origin_blocked",
                ),
                true,
            );
        }

        let doctor_profile = self.config.doctor_profile_key();
        let doctor_pass = self
            .store
            .get_doctor_pass_for_profile(&doctor_profile, &profile.code)
            .ok()
            .flatten();
        if let Err(reason) = self.registry.mode_allowed(
            &profile.code,
            mode.requires_hold_doctor(),
            mode.requires_pay_doctor(),
            doctor_pass.as_ref(),
            TOOL_VERSION,
            probe_fingerprint(),
        ) {
            return (
                self.record_pre_exec_skip(
                    &item_key,
                    event_id,
                    item,
                    mode,
                    transport,
                    trace_id,
                    received_at_us,
                    matched_at_us,
                    reason,
                ),
                true,
            );
        }

        // Consecutive failures auto-pause check
        let max_fail = limits.max_consecutive_failures;
        if max_fail > 0 {
            if let Ok(fails) = self.store.consecutive_failures() {
                if fails >= max_fail {
                    self.disarm("consecutive_failures_paused");
                    return (
                        self.record_pre_exec_skip(
                            &item_key,
                            event_id,
                            item,
                            mode,
                            transport,
                            trace_id,
                            received_at_us,
                            matched_at_us,
                            "consecutive_failures_paused",
                        ),
                        true,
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
                return (
                    self.record_pre_exec_skip(
                        &item_key,
                        event_id,
                        item,
                        mode,
                        transport,
                        trace_id,
                        received_at_us,
                        matched_at_us,
                        "repost_suppressed",
                    ),
                    true,
                );
            }
        }

        // FastHold Auto-Reserve concurrency ceiling (reaps expired holds & atomically reserves slot under live limit!)
        let hold_slot_guard = if mode == ExecutionMode::FastHold {
            let _ = self.reap_expired_holds().await;
            match self.try_reserve_hold_slot_live() {
                Some(g) => Some(g),
                None => {
                    return (
                        self.record_pre_exec_skip(
                            &item_key,
                            event_id,
                            item,
                            mode,
                            transport,
                            trace_id,
                            received_at_us,
                            matched_at_us,
                            "max_active_holds_reached",
                        ),
                        true,
                    );
                }
            }
        } else {
            None
        };

        // 5. ATOMIC ADMISSION GATE (P1 #2 & #3):
        let day_key = utc_day_key(now);
        let counts_as_checkout = mode != ExecutionMode::OpenInstant;
        let needs_budget = matches!(mode, ExecutionMode::PromptedPay | ExecutionMode::TurboAutoPay);
        let reserve_amt =
            CompiledEngine::reservation_amount_minor_for_limits(eff_checkout_cap, item.price_minor);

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
            limits.max_hourly_checkouts,
            limits.min_seconds_between_attempts,
            needs_budget,
            &day_key,
            reserve_amt,
            limits.max_daily_spend_minor,
            limits.max_daily_count,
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
                return (None, true);
            }
            Err(StoreError::DuplicateItem(_)) => return (None, true),
            Err(e) => {
                tracing::error!(error = %e, "atomic admission transaction failed (fail-closed)");
                return (None, false);
            }
        };

        // Keep `attempt_id` protected from concurrent reconciliation across execution + finalization (R2-P2-09)
        let _active_attempt_guard =
            ActiveAttemptGuard::acquire(attempt_id.clone(), Arc::clone(&self.active_attempts));

        // 6. Execute via ExecutionEngine
        let req = ExecutionRequest {
            attempt_id: attempt_id.clone(),
            item_id: item.item_id.clone(),
            item_url: item.url.clone(),
            market: profile,
            expected_price_minor: item.price_minor,
            max_checkout_total_minor: eff_checkout_cap,
            max_daily_spend_minor: limits.max_daily_spend_minor,
            max_daily_count: limits.max_daily_count,
            day_key,
            mode,
            arm_epoch,
            nav_timeout_ms: self.config.browser.nav_timeout_ms,
        };

        let guard: Arc<dyn ExecutionGuard> = Arc::clone(self) as Arc<dyn ExecutionGuard>;
        let report = self.executor.execute(req, guard).await;

        // 7. Reconcile state, budget, failure counters, and cooldown from report atomically (P2-05)
        let mut budget_action = FinalBudgetAction::None;
        let new_state = match report.outcome {
            ExecutionOutcome::OpenedTab => {
                let _ = self.store.reset_consecutive_failures();
                AttemptState::Navigated
            }
            ExecutionOutcome::HeldAtCheckout => {
                let _ = self.store.reset_consecutive_failures();
                if let Some(ref tid) = report.target_id {
                    let held_now = Utc::now();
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
                        expires_at: None,
                    };
                    let emitted_tab = if let Some(guard) = hold_slot_guard {
                        guard.commit(attempt_id.clone(), held_tab, &self.limits)
                    } else {
                        let limits_guard = self.limits.read().unwrap_or_else(|e| e.into_inner());
                        let live_ttl = limits_guard.hold_ttl_seconds;
                        let mut tab_copy = held_tab;
                        tab_copy.expires_at = if live_ttl > 0 {
                            Some(held_now + ChronoDuration::seconds(live_ttl as i64))
                        } else {
                            None
                        };
                        let emitted = tab_copy.clone();
                        if let Ok(mut tracker) = self.held_tabs.lock() {
                            tracker.tabs.insert(attempt_id.clone(), tab_copy);
                        }
                        drop(limits_guard);
                        emitted
                    };
                    self.emit("hold_opened", serde_json::json!(emitted_tab));
                }
                AttemptState::Held
            }
            ExecutionOutcome::SubmittedConfirmed => {
                let _ = self.store.reset_consecutive_failures();
                if let Some(total) = report.final_total_minor {
                    budget_action = FinalBudgetAction::Commit(total);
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
                    budget_action = FinalBudgetAction::Release;
                }
                let _ = self.store.record_consecutive_failure();
                AttemptState::NeedsUserAction
            }
            ExecutionOutcome::RefusedBeforeClick => {
                if needs_budget && !report.pay_claimed {
                    budget_action = FinalBudgetAction::Release;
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
                        budget_action = FinalBudgetAction::Release;
                    }
                    AttemptState::FailedBeforeSubmit
                }
            }
            ExecutionOutcome::RateLimited => {
                if needs_budget && !report.pay_claimed {
                    budget_action = FinalBudgetAction::Release;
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

        let finalize_res = self.store.finalize_attempt_outcome(
            &attempt_id,
            new_state,
            report.reason.as_deref(),
            report.final_total_minor,
            report.order_id.as_deref(),
            Some(report.crossed_checkout),
            budget_action,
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

        match finalize_res {
            Ok(()) => {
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
            }
            Err(e) => {
                tracing::error!(
                    attempt_id = %attempt_id,
                    error = %e,
                    "failed to persist final attempt outcome; disarming for reconciliation"
                );
                if report.pay_claimed {
                    self.mark_keep_chrome_open();
                }
                self.disarm("persistence_failure_reconcile_required");
                self.emit(
                    "persistence_error",
                    serde_json::json!({
                        "attempt_id": attempt_id,
                        "item_id": item.item_id,
                        "outcome": report.outcome,
                        "error": e.to_string(),
                        "reconcile_required": true,
                    }),
                );
            }
        }

        (Some(report), true)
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
    fn control_stop_reason_fast(
        &self,
        mode: ExecutionMode,
        expected_epoch: u64,
    ) -> Option<&'static str> {
        if self.panic_stop.load(Ordering::Acquire) {
            return Some("panic_stop_active");
        }
        if self.arm_epoch.load(Ordering::Acquire) != expected_epoch {
            return Some("arm_epoch_changed");
        }
        let Ok(ctrl) = self.control.lock() else {
            return Some("control_lock_poisoned");
        };
        if ctrl.auth_error.is_some() {
            return Some("feed_auth_or_account_error");
        }
        let now = Utc::now();
        if ctrl.cooldown_until.is_some_and(|u| u > now) {
            return Some("vinted_rate_limit_cooldown");
        }
        if !ctrl.armed {
            Some("not_armed")
        } else if let Some(until) = ctrl.armed_until {
            if now > until {
                Some("arm_window_expired")
            } else if mode.privilege_rank() > ctrl.mode.privilege_rank() {
                Some("mode_changed")
            } else if mode == ExecutionMode::TurboAutoPay && !ctrl.pay_phrase_confirmed {
                Some("pay_phrase_not_confirmed")
            } else {
                None
            }
        } else {
            Some("not_armed")
        }
    }

    fn stop_reason(&self, mode: ExecutionMode, expected_epoch: u64) -> Option<&'static str> {
        if let Some(reason) = self.control_stop_reason_fast(mode, expected_epoch) {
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

    fn live_limits(&self) -> RuntimeLimits {
        self.current_limits()
    }

    fn authorize_dispatch(
        &self,
        mode: ExecutionMode,
        expected_epoch: u64,
        attempt_id: &str,
        expected_item_price_minor: i64,
        final_total_minor: i64,
        max_checkout_total_minor: i64,
    ) -> Result<(), &'static str> {
        // Lock order: control -> limits -> active_pay_claims (zero SQLite I/O on normal path;
        // falls back to live daily-usage check ONLY if `limits_rev` changed post-CAS! R2-P1-01 / R2-P2-09)
        let ctrl = self.control.lock().map_err(|_| "control_lock_poisoned")?;
        let now = Utc::now();
        if self.panic_stop.load(Ordering::Acquire) {
            return Err("panic_stop_active");
        }
        if self.arm_epoch.load(Ordering::Acquire) != expected_epoch {
            return Err("arm_epoch_changed");
        }
        if ctrl.auth_error.is_some() {
            return Err("feed_auth_or_account_error");
        }
        if ctrl.cooldown_until.is_some_and(|u| u > now) {
            return Err("vinted_rate_limit_cooldown");
        }
        if !ctrl.armed || ctrl.armed_until.map(|u| now > u).unwrap_or(true) {
            return Err("not_armed");
        }
        if mode.privilege_rank() > ctrl.mode.privilege_rank() {
            return Err("mode_changed");
        }
        if mode == ExecutionMode::TurboAutoPay && !ctrl.pay_phrase_confirmed {
            return Err("pay_phrase_not_confirmed");
        }
        let live = self.limits.read().unwrap_or_else(|e| e.into_inner());
        if expected_item_price_minor > live.max_item_price_minor {
            return Err("item_price_exceeds_limit");
        }
        if final_total_minor > max_checkout_total_minor.min(live.max_checkout_total_minor) {
            return Err("checkout_total_exceeds_limit");
        }
        let claim = {
            let claims = self
                .active_pay_claims
                .lock()
                .map_err(|_| "active_claims_lock_poisoned")?;
            claims
                .get(attempt_id)
                .cloned()
                .ok_or("pay_claim_not_active")?
        };
        if claim.post_claim_daily_spend_minor > live.max_daily_spend_minor {
            return Err("daily_spend_exceeds_limit");
        }
        if claim.post_claim_daily_count > live.max_daily_count {
            return Err("daily_count_exceeds_limit");
        }
        // Unconditionally verify live SQLite daily totals right before irrevocable dispatch so
        // concurrent held-tab reconciliation or budget mutations can NEVER bypass daily caps!
        let _ = claim.limits_rev_at_claim;
        let usage = self
            .store
            .get_daily_usage(&claim.day_key, &claim.currency)
            .map_err(|_| "store_error_fail_closed")?;
        if usage.total_spend_minor > live.max_daily_spend_minor
            || usage.committed_spend_minor > live.max_daily_spend_minor
        {
            return Err("daily_spend_exceeds_limit");
        }
        if usage.total_count > live.max_daily_count
            || usage.committed_count > live.max_daily_count
        {
            return Err("daily_count_exceeds_limit");
        }
        Ok(())
    }

    fn claim_pay_click(
        &self,
        mode: ExecutionMode,
        expected_epoch: u64,
        attempt_id: &str,
        currency: &str,
        expected_item_price_minor: i64,
        final_total_minor: i64,
        max_checkout_total_minor: i64,
        max_daily_spend_minor: i64,
        max_daily_count: u32,
    ) -> Result<(PayClaimToken, PayDispatchGuard), String> {
        // Lock order: control -> limits -> store -> active_pay_claims (deadlock-free; blocks
        // disarm/panic/limit/429/auth/reconcile races cleanly!)
        let ctrl = self
            .control
            .lock()
            .map_err(|_| "control_lock_poisoned".to_string())?;
        let now = Utc::now();
        if self.panic_stop.load(Ordering::Acquire) {
            return Err("panic_stop_active".to_string());
        }
        if self.arm_epoch.load(Ordering::Acquire) != expected_epoch {
            return Err("arm_epoch_changed".to_string());
        }
        if ctrl.auth_error.is_some() {
            return Err("feed_auth_or_account_error".to_string());
        }
        if ctrl.cooldown_until.is_some_and(|u| u > now) {
            return Err("vinted_rate_limit_cooldown".to_string());
        }
        if !ctrl.armed || ctrl.armed_until.map(|u| now > u).unwrap_or(true) {
            return Err("not_armed".to_string());
        }
        if mode.privilege_rank() > ctrl.mode.privilege_rank() {
            return Err("mode_changed".to_string());
        }
        if mode == ExecutionMode::TurboAutoPay && !ctrl.pay_phrase_confirmed {
            return Err("pay_phrase_not_confirmed".to_string());
        }

        // Re-check live runtime limits right inside the claim critical section (P1-01)
        let live_guard = self.limits.read().unwrap_or_else(|e| e.into_inner());
        let claim_limits_rev = self.limits_rev.load(Ordering::Acquire);
        if expected_item_price_minor > live_guard.max_item_price_minor {
            return Err("item_price_exceeds_limit".to_string());
        }
        let eff_checkout_cap = max_checkout_total_minor.min(live_guard.max_checkout_total_minor);
        if final_total_minor > eff_checkout_cap {
            return Err("checkout_total_exceeds_limit".to_string());
        }
        let eff_daily_spend = max_daily_spend_minor.min(live_guard.max_daily_spend_minor);
        let eff_daily_count = max_daily_count.min(live_guard.max_daily_count);
        drop(live_guard);

        // Store derives UTC accounting day AFTER acquiring BEGIN IMMEDIATE (P1-06)
        let token = self
            .store
            .claim_pay_click(
                attempt_id,
                "",
                currency,
                final_total_minor,
                eff_daily_spend,
                eff_daily_count,
            )
            .map_err(|e| match e {
                StoreError::AlreadyClaimed(r) => r,
                StoreError::DailySpendCapExceeded { .. } => "daily_spend_exceeds_limit".to_string(),
                StoreError::DailyCountCapExceeded { .. } => "daily_count_exceeds_limit".to_string(),
                other => other.to_string(),
            })?;

        let active_claim = ActivePayClaim {
            day_key: token.day_key.clone(),
            currency: token.currency.clone(),
            limits_rev_at_claim: claim_limits_rev,
            post_claim_daily_spend_minor: token.post_claim_daily_spend_minor,
            post_claim_daily_count: token.post_claim_daily_count,
        };
        if let Ok(mut claims) = self.active_pay_claims.lock() {
            claims.insert(attempt_id.to_string(), active_claim);
        }
        self.in_flight_pay_dispatches.fetch_add(1, Ordering::AcqRel);
        drop(ctrl);

        let claims_ref = Arc::clone(&self.active_pay_claims);
        let counter_ref = Arc::clone(&self.in_flight_pay_dispatches);
        let aid_owned = attempt_id.to_string();
        Ok((
            token,
            PayDispatchGuard::from_release(move || {
                if let Ok(mut claims) = claims_ref.lock() {
                    claims.remove(&aid_owned);
                }
                counter_ref.fetch_sub(1, Ordering::AcqRel);
            }),
        ))
    }

    fn record_pay_dispatch_intent(&self, attempt_id: &str) -> Result<(), String> {
        self.store
            .record_pay_dispatch_intent(attempt_id)
            .map_err(|e| e.to_string())
    }

    fn record_pay_dispatched(&self, attempt_id: &str) {
        if let Err(e) = self.store.record_pay_dispatched(attempt_id) {
            tracing::warn!(attempt_id, error = %e, "failed to persist pay_dispatched_at timestamp");
        }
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
