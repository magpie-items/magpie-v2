//! Raw Rust Chrome DevTools Protocol (CDP) execution layer.
//!
//! Zero Playwright, zero Node.js: speaks raw JSON-RPC over WebSocket (`tokio-tungstenite`)
//! directly to a local loopback visible Chrome process with a dedicated `user-data-dir`.

pub mod blocker;
pub mod client;
pub mod direct_session;
pub mod executor;
pub mod probes;
pub mod tab_pool;

use crate::config::{ExecutionMode, RuntimeLimits};
use crate::markets::MarketProfile;
use crate::store::PayClaimToken;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::oneshot;

/// RAII guard tracking an in-flight post-CAS payment dispatch (releases tracking on drop).
pub struct PayDispatchGuard {
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl PayDispatchGuard {
    pub fn from_release(f: impl FnOnce() + Send + 'static) -> Self {
        Self {
            on_drop: Some(Box::new(f)),
        }
    }

    pub fn noop() -> Self {
        Self { on_drop: None }
    }
}

impl Drop for PayDispatchGuard {
    fn drop(&mut self) {
        if let Some(release) = self.on_drop.take() {
            release();
        }
    }
}

/// Request passed into any `ExecutionEngine` implementation.
#[derive(Debug, Clone)]
pub struct ExecutionRequest {
    pub attempt_id: String,
    pub item_id: String,
    pub item_url: String,
    pub market: MarketProfile,
    pub expected_price_minor: i64,
    pub max_checkout_total_minor: i64,
    pub max_daily_spend_minor: i64,
    pub max_daily_count: u32,
    pub day_key: String,
    pub mode: ExecutionMode,
    pub arm_epoch: u64,
    pub nav_timeout_ms: u64,
}

/// Callback interface allowing an execution engine to coordinate PromptedPay approval
/// and atomic CAS pay-click claims with the orchestrator & store.
#[async_trait]
pub trait ExecutionGuard: Send + Sync {
    /// Checked on every probe iteration and immediately before every click (`Buy now` and `Pay`).
    /// Returns `Some(reason)` if execution MUST abort right now (including arm-epoch mismatch or DB error).
    fn stop_reason(&self, mode: ExecutionMode, expected_epoch: u64) -> Option<&'static str>;

    /// Fast in-memory-only post-CAS pre-dispatch check (panic, arm epoch, armed window, mode, PAY phrase)
    /// without re-querying SQLite unsettled count (since this attempt itself is now `pay_claimed`).
    fn control_stop_reason_fast(
        &self,
        mode: ExecutionMode,
        expected_epoch: u64,
    ) -> Option<&'static str>;

    /// Reads the live runtime spend/pacing/hold limits (reflecting mid-flight limit reductions).
    fn live_limits(&self) -> RuntimeLimits;

    /// Atomic SQLite CAS pay-click claim coordinated under the control + limits lock so no
    /// disarm, mode switch, panic, or limit reduction can race with payment authorization.
    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<(PayClaimToken, PayDispatchGuard), String>;

    /// Final lock-serialized dispatch gate run immediately before the irrevocable browser Pay
    /// command. Validates panic, arm epoch, armed window, mode, auth_error, in-memory 429 cooldown,
    /// active pay-claim ownership, and live per-item/checkout/daily RuntimeLimits (R2-P1-01 / R2-P2-09).
    fn authorize_dispatch(
        &self,
        mode: ExecutionMode,
        expected_epoch: u64,
        attempt_id: &str,
        expected_item_price_minor: i64,
        final_total_minor: i64,
        max_checkout_total_minor: i64,
    ) -> Result<(), &'static str>;

    /// Records pre-dispatch intent in SQLite BEFORE the final `authorize_dispatch` check.
    fn record_pay_dispatch_intent(&self, attempt_id: &str) -> Result<(), String>;

    /// Records post-dispatch timestamp after the browser command returns.
    fn record_pay_dispatched(&self, attempt_id: &str);

    /// Requests interactive operator approval via the local Control UI (`PromptedPay` only).
    async fn request_prompted_approval(
        &self,
        attempt_id: &str,
        summary: PromptedCheckoutSummary,
        timeout_ms: u64,
    ) -> Result<(), &'static str>;

    /// Shared panic kill-switch atomic reference for ultra-fast inline checks.
    fn panic_flag(&self) -> Arc<AtomicBool>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptedCheckoutSummary {
    pub attempt_id: String,
    pub item_id: String,
    pub title: String,
    pub market: String,
    pub currency: String,
    pub item_price_minor: i64,
    pub postage_minor: i64,
    pub fee_minor: i64,
    pub total_minor: i64,
    pub payment_method: String,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Microsecond timestamps recorded inside the executor for HFT telemetry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExecutionTimings {
    pub nav_started_at_us: Option<i64>,
    pub checkout_ready_at_us: Option<i64>,
    pub pay_clicked_at_us: Option<i64>,
    pub completed_at_us: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    OpenedTab,
    HeldAtCheckout,
    SubmittedConfirmed,
    VerificationRequired,
    PaymentPending,
    NeedsUserAction,
    RefusedBeforeClick,
    RateLimited,
    UnknownReconcile,
    Panicked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub outcome: ExecutionOutcome,
    pub reason: Option<String>,
    pub final_total_minor: Option<i64>,
    pub order_id: Option<String>,
    pub crossed_checkout: bool,
    /// True once atomic CAS `claim_pay_click` succeeded (so panic/error afterward requires reconcile).
    pub pay_claimed: bool,
    pub rate_limited: bool,
    pub retry_after_secs: Option<u64>,
    pub target_id: Option<String>,
    pub timings: ExecutionTimings,
}

#[async_trait]
pub trait ExecutionEngine: Send + Sync {
    async fn execute(
        &self,
        req: ExecutionRequest,
        guard: Arc<dyn ExecutionGuard>,
    ) -> ExecutionReport;

    fn warm_tab_count(&self) -> usize {
        0
    }

    async fn focus_tab(&self, _target_id: &str) -> Result<(), String> {
        Ok(())
    }

    async fn close_tab(&self, _target_id: &str) -> Result<(), String> {
        Ok(())
    }

    async fn run_doctor_check(
        &self,
        _profile: &MarketProfile,
        _item_url: &str,
        _item_id: &str,
        _nav_timeout_ms: u64,
    ) -> Result<crate::cdp::executor::DoctorReport, String> {
        Err("doctor_unavailable_for_executor".to_string())
    }

    async fn open_market_tab(&self, _origin: &str) -> Result<String, String> {
        Err("open_market_unavailable_for_executor".to_string())
    }
}

/// Pending confirmation ticket stored by the orchestrator for `PromptedPay`.
pub struct PendingApproval {
    pub summary: PromptedCheckoutSummary,
    pub responder: oneshot::Sender<bool>,
}
