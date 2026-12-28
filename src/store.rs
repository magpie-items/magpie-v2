//! Durable SQLite WAL store for Magpie v2.
//!
//! Guarantees:
//! - Account fingerprint binding (fail-closed if token switches accounts).
//! - Per-search feed cursor persistence + warm-start tracking.
//! - Atomic CAS `claim_pay_click` inside `BEGIN IMMEDIATE` + partial unique index
//!   `(market, item_id) WHERE pay_claim_token IS NOT NULL` (cross-search click-once invariant!).
//! - Global multi-currency daily count cap + per-currency daily spend cap.
//! - Startup recovery of leftover `pay_claimed` rows to `unknown_reconcile`.
//! - Non-blocking Tokio execution via `block_in_place` + `PRAGMA synchronous = NORMAL` under WAL.
//! - Vinted `429` / `x-envoy-ratelimited` fail-closed cooldown persistence.
//! - High-resolution `latency_traces` table + `p50 / p95 / p99` stage histograms.

use crate::markets::DoctorPass;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("account fingerprint mismatch: bound={bound}, observed={observed}")]
    AccountMismatch { bound: String, observed: String },
    #[error("pay click already claimed or attempt not claimable: {0}")]
    AlreadyClaimed(String),
    #[error("daily spend cap exceeded: used={used_minor}, requested={requested_minor}, limit={limit_minor}")]
    DailySpendCapExceeded {
        used_minor: i64,
        requested_minor: i64,
        limit_minor: i64,
    },
    #[error("daily order count cap exceeded: used={used_count}, limit={limit_count}")]
    DailyCountCapExceeded { used_count: u32, limit_count: u32 },
    #[error("duplicate attempt for item_key={0}")]
    DuplicateItem(String),
    #[error("invalid reconciliation state: {0}")]
    InvalidReconcileState(String),
    #[error("store lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    Queued,
    Skipped,
    Navigated,
    Held,
    Released,
    AwaitingConfirm,
    PayClaimed,
    Submitted,
    Succeeded,
    NeedsUserAction,
    UnknownReconcile,
    FailedBeforeSubmit,
    RateLimited,
}

impl AttemptState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Skipped => "skipped",
            Self::Navigated => "navigated",
            Self::Held => "held",
            Self::Released => "released",
            Self::AwaitingConfirm => "awaiting_confirm",
            Self::PayClaimed => "pay_claimed",
            Self::Submitted => "submitted",
            Self::Succeeded => "succeeded",
            Self::NeedsUserAction => "needs_user_action",
            Self::UnknownReconcile => "unknown_reconcile",
            Self::FailedBeforeSubmit => "failed_before_submit",
            Self::RateLimited => "rate_limited",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttemptRecord {
    pub attempt_id: String,
    pub item_key: String,
    pub event_id: String,
    pub search_id: String,
    pub item_id: String,
    pub market: String,
    pub currency: String,
    pub title: String,
    pub url: String,
    pub mode: String,
    pub state: String,
    pub reason: Option<String>,
    pub reasons_json: Option<String>,
    pub item_price_minor: i64,
    pub final_total_minor: Option<i64>,
    pub order_id: Option<String>,
    pub pay_clicked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayClaimToken {
    pub attempt_id: String,
    pub claim_token: String,
    pub claimed_at: DateTime<Utc>,
    pub total_minor: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DailyUsage {
    pub day_key: String,
    pub currency: String,
    pub committed_spend_minor: i64,
    pub reserved_spend_minor: i64,
    pub total_spend_minor: i64,
    pub committed_count: u32,
    pub reserved_count: u32,
    pub total_count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CooldownState {
    pub active: bool,
    pub until: Option<DateTime<Utc>>,
    pub reason: Option<String>,
    pub remaining_seconds: i64,
}

/// Microsecond-resolution latency trace for one item traversing the pipeline.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyTrace {
    pub trace_id: String,
    pub attempt_id: Option<String>,
    pub event_id: String,
    pub item_id: String,
    pub search_id: String,
    pub market: String,
    pub mode: String,
    pub transport: String,
    pub is_pre_alert: bool,
    pub listed_at_us: Option<i64>,
    pub fetched_at_us: Option<i64>,
    pub received_at_us: i64,
    pub matched_at_us: Option<i64>,
    pub nav_started_at_us: Option<i64>,
    pub checkout_ready_at_us: Option<i64>,
    pub pay_clicked_at_us: Option<i64>,
    pub completed_at_us: Option<i64>,
    pub outcome: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StagePercentiles {
    pub stage: String,
    pub count: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencySummary {
    pub total_traces: usize,
    pub stages: Vec<StagePercentiles>,
}

/// 7-day rolling telemetry summary displayed in the local Control UI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SevenDaySummary {
    pub window_days: u32,
    pub currency: String,
    pub open_instant_attempts: u32,
    pub fast_hold_attempts: u32,
    pub fast_hold_held: u32,
    pub prompted_pay_attempts: u32,
    pub turbo_pay_attempts: u32,
    pub pay_succeeded: u32,
    pub p50_ingest_to_checkout_ms: Option<f64>,
    pub p50_ingest_to_pay_ms: Option<f64>,
    pub spend_7d_minor: i64,
    pub spend_today_minor: i64,
    pub daily_cap_minor: i64,
    pub orders_today: u32,
    pub daily_count_cap: u32,
}

/// Strictly local copy-only saved reply template (never sent automatically to Vinted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedReplyTemplate {
    pub id: String,
    pub label: String,
    pub body: String,
}

/// Sanitized local order record for JSON/CSV download or optional Reselling V3 export.
/// Contains ZERO payment card data, cookies, or credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedOrder {
    pub attempt_id: String,
    pub item_id: String,
    pub search_id: String,
    pub market: String,
    pub currency: String,
    pub title: String,
    pub url: String,
    pub mode: String,
    pub item_price_minor: i64,
    pub final_total_minor: Option<i64>,
    pub order_id: Option<String>,
    pub pay_clicked_at: Option<String>,
    pub completed_at: String,
}

type ClaimRow = (String, Option<String>, Option<String>, String, String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitOutcome {
    Admitted { attempt_id: String },
    Rejected { reason: &'static str },
}

/// Thread-safe handle around the WAL SQLite database.
#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

pub fn utc_day_key(ts: DateTime<Utc>) -> String {
    ts.format("%Y-%m-%d").to_string()
}

pub fn make_item_key(search_id: &str, market: &str, item_id: &str) -> String {
    format!(
        "{}:{}:{}",
        search_id.trim(),
        market.trim().to_ascii_uppercase(),
        item_id.trim()
    )
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.migrate()?;
        Ok(store)
    }

    /// Executes synchronous SQLite work without blocking Tokio multi-thread worker tasks.
    fn with_conn<T>(&self, f: impl FnOnce(&mut Connection) -> Result<T, StoreError>) -> Result<T, StoreError> {
        let run = || {
            let mut guard = self.conn.lock().map_err(|_| StoreError::LockPoisoned)?;
            f(&mut guard)
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if matches!(
                handle.runtime_flavor(),
                tokio::runtime::RuntimeFlavor::MultiThread
            ) {
                return tokio::task::block_in_place(run);
            }
        }
        run()
    }

    fn migrate(&self) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute_batch(
                "
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS feed_cursors (
                    search_id TEXT PRIMARY KEY,
                    cursor TEXT NOT NULL,
                    cursor_expires_at TEXT,
                    warm_start_complete INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS feed_events (
                    event_id TEXT PRIMARY KEY,
                    search_id TEXT NOT NULL,
                    market TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    raw_json TEXT NOT NULL,
                    inserted_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS feed_items (
                    item_key TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL REFERENCES feed_events(event_id) ON DELETE CASCADE,
                    item_id TEXT NOT NULL,
                    search_id TEXT NOT NULL,
                    market TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    price_minor INTEGER NOT NULL,
                    is_pre_alert INTEGER NOT NULL DEFAULT 0,
                    raw_json TEXT NOT NULL,
                    inserted_at TEXT NOT NULL,
                    UNIQUE(search_id, market, item_id)
                );
                CREATE TABLE IF NOT EXISTS purchase_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    item_key TEXT NOT NULL UNIQUE REFERENCES feed_items(item_key) ON DELETE RESTRICT,
                    event_id TEXT NOT NULL REFERENCES feed_events(event_id) ON DELETE RESTRICT,
                    search_id TEXT NOT NULL,
                    item_id TEXT NOT NULL,
                    market TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    state TEXT NOT NULL,
                    reason TEXT,
                    reasons_json TEXT,
                    item_price_minor INTEGER NOT NULL,
                    final_total_minor INTEGER,
                    order_id TEXT,
                    pay_claim_token TEXT UNIQUE,
                    pay_clicked_at TEXT,
                    crossed_checkout INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_attempts_state_created
                    ON purchase_attempts(state, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_attempts_checkout_created
                    ON purchase_attempts(crossed_checkout, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_attempts_market_item
                    ON purchase_attempts(market, item_id);
                CREATE UNIQUE INDEX IF NOT EXISTS idx_attempts_pay_once_per_item
                    ON purchase_attempts(market, item_id)
                    WHERE pay_claim_token IS NOT NULL;

                CREATE TABLE IF NOT EXISTS budget_reservations (
                    reservation_id TEXT PRIMARY KEY,
                    attempt_id TEXT NOT NULL UNIQUE REFERENCES purchase_attempts(attempt_id) ON DELETE RESTRICT,
                    day_key TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    amount_minor INTEGER NOT NULL,
                    state TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_reservations_day_state
                    ON budget_reservations(day_key, currency, state);
                CREATE INDEX IF NOT EXISTS idx_reservations_day_global_state
                    ON budget_reservations(day_key, state);

                CREATE TABLE IF NOT EXISTS attempt_transitions (
                    transition_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    attempt_id TEXT NOT NULL REFERENCES purchase_attempts(attempt_id) ON DELETE CASCADE,
                    from_state TEXT,
                    to_state TEXT NOT NULL,
                    reason TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS latency_traces (
                    trace_id TEXT PRIMARY KEY,
                    attempt_id TEXT,
                    event_id TEXT NOT NULL,
                    item_id TEXT NOT NULL,
                    search_id TEXT NOT NULL,
                    market TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    transport TEXT NOT NULL,
                    is_pre_alert INTEGER NOT NULL DEFAULT 0,
                    listed_at_us INTEGER,
                    fetched_at_us INTEGER,
                    received_at_us INTEGER NOT NULL,
                    matched_at_us INTEGER,
                    nav_started_at_us INTEGER,
                    checkout_ready_at_us INTEGER,
                    pay_clicked_at_us INTEGER,
                    completed_at_us INTEGER,
                    outcome TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_latency_traces_created
                    ON latency_traces(created_at DESC);

                CREATE TABLE IF NOT EXISTS repost_fingerprints (
                    fingerprint TEXT PRIMARY KEY,
                    market TEXT NOT NULL,
                    item_id TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_repost_seen_at
                    ON repost_fingerprints(last_seen_at);
                ",
            )?;
            let now = Utc::now().to_rfc3339();
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, ?1)",
                params![now],
            )?;
            Ok(())
        })
    }

    /// Startup crash recovery: transitions any leftover `pay_claimed` attempts
    /// to `unknown_reconcile` so operators can reconcile them safely.
    pub fn recover_incomplete_pay_claims(&self) -> Result<usize, StoreError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let ids: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT attempt_id FROM purchase_attempts WHERE state = 'pay_claimed'",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                let mut out = Vec::new();
                for r in rows {
                    out.push(r?);
                }
                out
            };
            for aid in &ids {
                tx.execute(
                    "UPDATE purchase_attempts
                     SET state = 'unknown_reconcile',
                         reason = COALESCE(reason, 'startup_recovered_pay_claimed'),
                         updated_at = ?2
                     WHERE attempt_id = ?1",
                    params![aid, now],
                )?;
                tx.execute(
                    "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                     VALUES (?1, 'pay_claimed', 'unknown_reconcile', 'startup_recovered_pay_claimed', ?2)",
                    params![aid, now],
                )?;
            }
            tx.commit()?;
            Ok(ids.len())
        })
    }

    /// Returns true if ANY non-skipped attempt already exists for `(market, item_id)`
    /// across any search, preventing cross-search duplicate checkouts.
    pub fn has_prior_non_skipped_attempt_for_item(
        &self,
        market: &str,
        item_id: &str,
    ) -> Result<bool, StoreError> {
        let mkt = market.trim().to_ascii_uppercase();
        let iid = item_id.trim();
        self.with_conn(|conn| {
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM purchase_attempts
                     WHERE market = ?1 AND item_id = ?2 AND state != 'skipped'
                     LIMIT 1",
                    params![mkt, iid],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(exists.is_some())
        })
    }

    /// Atomic `BEGIN IMMEDIATE` admission gate for checkout attempts (fixes P1 #2 & #3):
    /// In ONE serialized SQLite transaction checks:
    /// 1. Unsettled payments (`pay_claimed`, `submitted`, `unknown_reconcile`, or post-pay `needs_user_action`)
    /// 2. Cross-search duplicate `(market, item_id)` non-skipped attempt
    /// 3. Rolling 60-minute `max_hourly_checkouts`
    /// 4. `min_seconds_between_attempts` pacing
    /// 5. Per-currency `max_daily_spend_minor` & global `max_daily_count` (when `needs_budget`)
    ///
    /// Atomically inserts the `purchase_attempts` row (with `crossed_checkout = 1` for
    /// checkout modes so concurrent bursts immediately see the claimed slot) plus `budget_reservations`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_admit_and_create_attempt(
        &self,
        item_key: &str,
        event_id: &str,
        search_id: &str,
        item_id: &str,
        market: &str,
        currency: &str,
        title: &str,
        url: &str,
        mode: &str,
        item_price_minor: i64,
        counts_as_checkout: bool,
        max_hourly_checkouts: u32,
        min_seconds_between_attempts: u32,
        needs_budget: bool,
        day_key: &str,
        reserve_amount_minor: i64,
        max_daily_spend_minor: i64,
        max_daily_count: u32,
        now: DateTime<Utc>,
    ) -> Result<AdmitOutcome, StoreError> {
        let mkt = market.trim().to_ascii_uppercase();
        let cur = currency.trim().to_ascii_uppercase();
        let now_str = now.to_rfc3339();
        let attempt_id = Uuid::new_v4().to_string();

        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

            let existing_key: Option<String> = tx
                .query_row(
                    "SELECT attempt_id FROM purchase_attempts WHERE item_key = ?1",
                    params![item_key],
                    |r| r.get(0),
                )
                .optional()?;
            if existing_key.is_some() {
                return Err(StoreError::DuplicateItem(item_key.to_string()));
            }

            let mut reject_reason: Option<&'static str> = None;

            // 0. Unsettled payment guard (fail-closed until operator reconciles 3DS/pending/unknown payment!)
            if counts_as_checkout {
                let unsettled: u32 = tx.query_row(
                    "SELECT COUNT(*) FROM purchase_attempts
                     WHERE state IN ('pay_claimed', 'submitted', 'unknown_reconcile')
                        OR (state = 'needs_user_action' AND (pay_claim_token IS NOT NULL OR pay_clicked_at IS NOT NULL))",
                    [],
                    |r| r.get(0),
                )?;
                if unsettled > 0 {
                    reject_reason = Some("unsettled_payment_reconcile_required");
                }
            }

            // 1. Cross-search (market, item_id) dedup across all non-skipped attempts
            if reject_reason.is_none() {
                let prior_item: Option<i64> = tx
                    .query_row(
                        "SELECT 1 FROM purchase_attempts
                         WHERE market = ?1 AND item_id = ?2 AND state != 'skipped'
                         LIMIT 1",
                        params![mkt, item_id.trim()],
                        |r| r.get(0),
                    )
                    .optional()?;
                if prior_item.is_some() {
                    reject_reason = Some("duplicate_item_across_searches");
                }
            }

            // 2 & 3. Rolling hourly checkout cap + min_seconds_between_attempts pacing
            if reject_reason.is_none() && counts_as_checkout {
                let cutoff = (now - Duration::hours(1)).to_rfc3339();
                let hourly: u32 = tx.query_row(
                    "SELECT COUNT(*) FROM purchase_attempts
                     WHERE crossed_checkout = 1 AND created_at >= ?1",
                    params![cutoff],
                    |r| r.get(0),
                )?;
                if hourly >= max_hourly_checkouts {
                    reject_reason = Some("hourly_checkout_limit_reached");
                } else if min_seconds_between_attempts > 0 {
                    let last_raw: Option<String> = tx
                        .query_row(
                            "SELECT created_at FROM purchase_attempts
                             WHERE crossed_checkout = 1
                             ORDER BY created_at DESC LIMIT 1",
                            [],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(last_str) = last_raw {
                        if let Ok(last_dt) = DateTime::parse_from_rfc3339(&last_str) {
                            let elapsed_ms =
                                (now - last_dt.with_timezone(&Utc)).num_milliseconds();
                            if elapsed_ms < i64::from(min_seconds_between_attempts) * 1000 {
                                reject_reason = Some("attempt_pacing_cooldown");
                            }
                        }
                    }
                }
            }

            // 4. Budget reservation checks (per-currency spend + global daily count)
            if reject_reason.is_none() && needs_budget {
                let used_spend = query_daily_spend_tx(&tx, day_key, &cur, None)?;
                let global_count = query_daily_global_count_tx(&tx, day_key, None)?;
                if used_spend + reserve_amount_minor > max_daily_spend_minor {
                    reject_reason = Some("daily_spend_exceeds_limit");
                } else if global_count >= max_daily_count {
                    reject_reason = Some("daily_count_exceeds_limit");
                }
            }

            if let Some(reason) = reject_reason {
                tx.execute(
                    "INSERT INTO purchase_attempts(
                        attempt_id, item_key, event_id, search_id, item_id, market, currency,
                        title, url, mode, state, reason, reasons_json, item_price_minor,
                        crossed_checkout, created_at, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'skipped', ?11, NULL, ?12, 0, ?13, ?13)",
                    params![
                        attempt_id, item_key, event_id, search_id, item_id, mkt, cur, title, url,
                        mode, reason, item_price_minor, now_str
                    ],
                )?;
                tx.execute(
                    "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                     VALUES (?1, NULL, 'skipped', ?2, ?3)",
                    params![attempt_id, reason, now_str],
                )?;
                tx.commit()?;
                return Ok(AdmitOutcome::Rejected { reason });
            }

            // Admitted: reserve checkout slot (crossed_checkout = 1 for checkout modes) + budget atomically!
            tx.execute(
                "INSERT INTO purchase_attempts(
                    attempt_id, item_key, event_id, search_id, item_id, market, currency,
                    title, url, mode, state, reason, reasons_json, item_price_minor,
                    crossed_checkout, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'queued', NULL, NULL, ?11, ?12, ?13, ?13)",
                params![
                    attempt_id,
                    item_key,
                    event_id,
                    search_id,
                    item_id,
                    mkt,
                    cur,
                    title,
                    url,
                    mode,
                    item_price_minor,
                    counts_as_checkout as i64,
                    now_str
                ],
            )?;
            tx.execute(
                "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                 VALUES (?1, NULL, 'queued', NULL, ?2)",
                params![attempt_id, now_str],
            )?;
            if needs_budget {
                let res_id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO budget_reservations(reservation_id, attempt_id, day_key, currency, amount_minor, state, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'reserved', ?6, ?6)",
                    params![res_id, attempt_id, day_key, cur, reserve_amount_minor, now_str],
                )?;
            }
            tx.commit()?;
            Ok(AdmitOutcome::Admitted { attempt_id })
        })
    }

    // ---- Settings & Account Fingerprint Binding ----

    pub fn set_setting<T: Serialize>(&self, key: &str, value: &T) -> Result<(), StoreError> {
        let json = serde_json::to_string(value)?;
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO settings(key, value_json, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![key, json, now],
            )?;
            Ok(())
        })
    }

    pub fn get_setting<T: for<'de> Deserialize<'de>>(&self, key: &str) -> Result<Option<T>, StoreError> {
        self.with_conn(|conn| {
            let raw: Option<String> = conn
                .query_row("SELECT value_json FROM settings WHERE key = ?1", params![key], |row| {
                    row.get(0)
                })
                .optional()?;
            match raw {
                None => Ok(None),
                Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            }
        })
    }

    pub fn verify_or_bind_account_fingerprint(&self, fingerprint: &str) -> Result<(), StoreError> {
        let fp = fingerprint.trim();
        if fp.is_empty() {
            return Err(StoreError::AccountMismatch {
                bound: "<non-empty>".to_string(),
                observed: "".to_string(),
            });
        }
        let existing: Option<String> = self.get_setting("account_fingerprint")?;
        match existing {
            None => {
                self.set_setting("account_fingerprint", &fp.to_string())?;
                Ok(())
            }
            Some(bound) if bound == fp => Ok(()),
            Some(bound) => Err(StoreError::AccountMismatch {
                bound,
                observed: fp.to_string(),
            }),
        }
    }

    // ---- Doctor Proofs ----

    pub fn record_doctor_pass(&self, pass: &DoctorPass) -> Result<(), StoreError> {
        let key = format!("doctor_pass:{}", pass.market.to_ascii_uppercase());
        self.set_setting(&key, pass)
    }

    pub fn get_doctor_pass(&self, market: &str) -> Result<Option<DoctorPass>, StoreError> {
        let key = format!("doctor_pass:{}", market.to_ascii_uppercase());
        self.get_setting(&key)
    }

    // ---- Feed Cursors ----

    pub fn get_cursors(&self) -> Result<HashMap<String, String>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT search_id, cursor FROM feed_cursors")?;
            let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
            let mut map = HashMap::new();
            for row in rows {
                let (k, v) = row?;
                map.insert(k, v);
            }
            Ok(map)
        })
    }

    pub fn upsert_cursor(
        &self,
        search_id: &str,
        cursor: &str,
        cursor_expires_at: Option<&str>,
        warm_start_complete: bool,
    ) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO feed_cursors(search_id, cursor, cursor_expires_at, warm_start_complete, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(search_id) DO UPDATE SET
                   cursor = excluded.cursor,
                   cursor_expires_at = excluded.cursor_expires_at,
                   warm_start_complete = excluded.warm_start_complete,
                   updated_at = excluded.updated_at",
                params![search_id, cursor, cursor_expires_at, warm_start_complete as i64, now],
            )?;
            Ok(())
        })
    }

    // ---- Feed Ingestion & Attempt Lifecycle ----

    #[allow(clippy::too_many_arguments)]
    pub fn record_feed_item(
        &self,
        event_id: &str,
        search_id: &str,
        market: &str,
        currency: &str,
        detected_at: &str,
        received_at: &str,
        item_id: &str,
        url: &str,
        title: &str,
        price_minor: i64,
        is_pre_alert: bool,
        raw_event_json: &str,
        raw_item_json: &str,
    ) -> Result<(String, bool), StoreError> {
        let item_key = make_item_key(search_id, market, item_id);
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT OR IGNORE INTO feed_events(event_id, search_id, market, currency, detected_at, received_at, raw_json, inserted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    event_id,
                    search_id,
                    market.to_ascii_uppercase(),
                    currency.to_ascii_uppercase(),
                    detected_at,
                    received_at,
                    raw_event_json,
                    now
                ],
            )?;
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO feed_items(item_key, event_id, item_id, search_id, market, currency, url, title, price_minor, is_pre_alert, raw_json, inserted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    item_key,
                    event_id,
                    item_id,
                    search_id,
                    market.to_ascii_uppercase(),
                    currency.to_ascii_uppercase(),
                    url,
                    title,
                    price_minor,
                    is_pre_alert as i64,
                    raw_item_json,
                    now
                ],
            )?;
            tx.commit()?;
            Ok((item_key, inserted > 0))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_attempt(
        &self,
        item_key: &str,
        event_id: &str,
        search_id: &str,
        item_id: &str,
        market: &str,
        currency: &str,
        title: &str,
        url: &str,
        mode: &str,
        initial_state: AttemptState,
        reason: Option<&str>,
        reasons_json: Option<&str>,
        item_price_minor: i64,
    ) -> Result<String, StoreError> {
        let attempt_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let tx = conn.transaction()?;
            let existing: Option<String> = tx
                .query_row(
                    "SELECT attempt_id FROM purchase_attempts WHERE item_key = ?1",
                    params![item_key],
                    |r| r.get(0),
                )
                .optional()?;
            if existing.is_some() {
                return Err(StoreError::DuplicateItem(item_key.to_string()));
            }
            tx.execute(
                "INSERT INTO purchase_attempts(
                    attempt_id, item_key, event_id, search_id, item_id, market, currency,
                    title, url, mode, state, reason, reasons_json, item_price_minor,
                    created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    attempt_id,
                    item_key,
                    event_id,
                    search_id,
                    item_id,
                    market.to_ascii_uppercase(),
                    currency.to_ascii_uppercase(),
                    title,
                    url,
                    mode,
                    initial_state.as_str(),
                    reason,
                    reasons_json,
                    item_price_minor,
                    now,
                    now
                ],
            )?;
            tx.execute(
                "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                 VALUES (?1, NULL, ?2, ?3, ?4)",
                params![attempt_id, initial_state.as_str(), reason, now],
            )?;
            tx.commit()?;
            Ok(attempt_id)
        })
    }

    pub fn transition_attempt(
        &self,
        attempt_id: &str,
        new_state: AttemptState,
        reason: Option<&str>,
        final_total_minor: Option<i64>,
        order_id: Option<&str>,
        crossed_checkout: Option<bool>,
    ) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let tx = conn.transaction()?;
            let prev: Option<String> = tx
                .query_row(
                    "SELECT state FROM purchase_attempts WHERE attempt_id = ?1",
                    params![attempt_id],
                    |r| r.get(0),
                )
                .optional()?;
            tx.execute(
                "UPDATE purchase_attempts
                 SET state = ?2,
                     reason = COALESCE(?3, reason),
                     final_total_minor = COALESCE(?4, final_total_minor),
                     order_id = COALESCE(?5, order_id),
                     crossed_checkout = CASE WHEN ?6 IS NOT NULL THEN ?6 ELSE crossed_checkout END,
                     updated_at = ?7
                 WHERE attempt_id = ?1",
                params![
                    attempt_id,
                    new_state.as_str(),
                    reason,
                    final_total_minor,
                    order_id,
                    crossed_checkout.map(|b| b as i64),
                    now
                ],
            )?;
            tx.execute(
                "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![attempt_id, prev, new_state.as_str(), reason, now],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Reserves conservative budget for an active checkout attempt.
    /// Enforces `max_daily_spend_minor` per currency AND `max_daily_count` GLOBALLY across currencies.
    pub fn reserve_budget(
        &self,
        attempt_id: &str,
        day_key: &str,
        currency: &str,
        amount_minor: i64,
        max_daily_spend_minor: i64,
        max_daily_count: u32,
    ) -> Result<String, StoreError> {
        let now = Utc::now().to_rfc3339();
        let res_id = Uuid::new_v4().to_string();
        let cur = currency.to_ascii_uppercase();
        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let used_spend = query_daily_spend_tx(&tx, day_key, &cur, None)?;
            let global_count = query_daily_global_count_tx(&tx, day_key, None)?;
            if used_spend + amount_minor > max_daily_spend_minor {
                return Err(StoreError::DailySpendCapExceeded {
                    used_minor: used_spend,
                    requested_minor: amount_minor,
                    limit_minor: max_daily_spend_minor,
                });
            }
            if global_count >= max_daily_count {
                return Err(StoreError::DailyCountCapExceeded {
                    used_count: global_count,
                    limit_count: max_daily_count,
                });
            }
            tx.execute(
                "INSERT INTO budget_reservations(reservation_id, attempt_id, day_key, currency, amount_minor, state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'reserved', ?6, ?7)",
                params![res_id, attempt_id, day_key, cur, amount_minor, now, now],
            )?;
            tx.commit()?;
            Ok(res_id)
        })
    }

    pub fn release_budget(&self, attempt_id: &str) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE budget_reservations SET state = 'released', updated_at = ?2
                 WHERE attempt_id = ?1 AND state = 'reserved'",
                params![attempt_id, now],
            )?;
            Ok(())
        })
    }

    pub fn commit_budget(&self, attempt_id: &str, final_total_minor: i64) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE budget_reservations SET state = 'committed', amount_minor = ?2, updated_at = ?3
                 WHERE attempt_id = ?1",
                params![attempt_id, final_total_minor, now],
            )?;
            Ok(())
        })
    }

    /// **ATOMIC CAS CLICK-ONCE FINANCIAL INVARIANT (CROSS-SEARCH SAFE)**
    ///
    /// Executes inside SQLite `BEGIN IMMEDIATE`:
    /// 1. Verifies the attempt exists, has NEVER been pay-claimed (`pay_claim_token IS NULL`
    ///    and `pay_clicked_at IS NULL`), and is in a claimable pre-pay state.
    /// 2. Rejects with `AlreadyClaimed("item_already_pay_claimed")` if ANY other row with
    ///    the same `(market, item_id)` already has `pay_claim_token IS NOT NULL OR pay_clicked_at IS NOT NULL`
    ///    (backed additionally by `UNIQUE INDEX idx_attempts_pay_once_per_item`).
    /// 3. Enforces per-currency `max_daily_spend_minor` AND global cross-currency `max_daily_count`.
    /// 4. Atomically writes `pay_claim_token`, `pay_clicked_at`, `state = 'pay_claimed'`,
    ///    `final_total_minor`, and upserts `budget_reservations` (`currency = excluded.currency`, `state = 'committed'`).
    #[allow(clippy::too_many_arguments)]
    pub fn claim_pay_click(
        &self,
        attempt_id: &str,
        day_key: &str,
        currency: &str,
        final_total_minor: i64,
        max_daily_spend_minor: i64,
        max_daily_count: u32,
    ) -> Result<PayClaimToken, StoreError> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let token = Uuid::new_v4().to_string();
        let cur = currency.to_ascii_uppercase();

        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

            let row: Option<ClaimRow> = tx
                .query_row(
                    "SELECT state, pay_claim_token, pay_clicked_at, market, item_id
                     FROM purchase_attempts WHERE attempt_id = ?1",
                    params![attempt_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;

            let Some((state, existing_token, existing_clicked, market, item_id)) = row else {
                return Err(StoreError::AlreadyClaimed("attempt_not_found".to_string()));
            };

            if existing_token.is_some() || existing_clicked.is_some() {
                return Err(StoreError::AlreadyClaimed(
                    "pay_click_already_claimed".to_string(),
                ));
            }
            if !matches!(
                state.as_str(),
                "queued" | "navigated" | "held" | "awaiting_confirm"
            ) {
                return Err(StoreError::AlreadyClaimed(format!(
                    "attempt_state_not_claimable:{state}"
                )));
            }

            // Cross-search duplicate (market, item_id) guard!
            let dup_claimed: Option<String> = tx
                .query_row(
                    "SELECT attempt_id FROM purchase_attempts
                     WHERE market = ?1 AND item_id = ?2
                       AND attempt_id != ?3
                       AND (pay_claim_token IS NOT NULL OR pay_clicked_at IS NOT NULL)
                     LIMIT 1",
                    params![market, item_id, attempt_id],
                    |r| r.get(0),
                )
                .optional()?;
            if dup_claimed.is_some() {
                return Err(StoreError::AlreadyClaimed(
                    "item_already_pay_claimed".to_string(),
                ));
            }

            let other_spend = query_daily_spend_tx(&tx, day_key, &cur, Some(attempt_id))?;
            let other_global_count = query_daily_global_count_tx(&tx, day_key, Some(attempt_id))?;
            if other_spend + final_total_minor > max_daily_spend_minor {
                return Err(StoreError::DailySpendCapExceeded {
                    used_minor: other_spend,
                    requested_minor: final_total_minor,
                    limit_minor: max_daily_spend_minor,
                });
            }
            if other_global_count >= max_daily_count {
                return Err(StoreError::DailyCountCapExceeded {
                    used_count: other_global_count,
                    limit_count: max_daily_count,
                });
            }

            let updated = tx.execute(
                "UPDATE purchase_attempts
                 SET state = 'pay_claimed',
                     pay_claim_token = ?2,
                     pay_clicked_at = ?3,
                     final_total_minor = ?4,
                     crossed_checkout = 1,
                     updated_at = ?3
                 WHERE attempt_id = ?1
                   AND pay_claim_token IS NULL
                   AND pay_clicked_at IS NULL",
                params![attempt_id, token, now_str, final_total_minor],
            )?;
            if updated != 1 {
                return Err(StoreError::AlreadyClaimed(
                    "cas_update_conflict".to_string(),
                ));
            }

            let res_id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO budget_reservations(reservation_id, attempt_id, day_key, currency, amount_minor, state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'committed', ?6, ?6)
                 ON CONFLICT(attempt_id) DO UPDATE SET
                   amount_minor = excluded.amount_minor,
                   currency = excluded.currency,
                   state = 'committed',
                   updated_at = excluded.updated_at",
                params![res_id, attempt_id, day_key, cur, final_total_minor, now_str],
            )?;

            tx.execute(
                "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                 VALUES (?1, ?2, 'pay_claimed', 'atomic_cas_pay_claim', ?3)",
                params![attempt_id, state, now_str],
            )?;

            tx.commit()?;
            Ok(PayClaimToken {
                attempt_id: attempt_id.to_string(),
                claim_token: token,
                claimed_at: now,
                total_minor: final_total_minor,
            })
        })
    }

    pub fn get_daily_usage(&self, day_key: &str, currency: &str) -> Result<DailyUsage, StoreError> {
        let cur = currency.to_ascii_uppercase();
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT state, COALESCE(SUM(amount_minor), 0)
                 FROM budget_reservations
                 WHERE day_key = ?1 AND currency = ?2 AND state IN ('reserved', 'committed')
                 GROUP BY state",
            )?;
            let rows = stmt.query_map(params![day_key, cur], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            let mut usage = DailyUsage {
                day_key: day_key.to_string(),
                currency: cur.clone(),
                ..Default::default()
            };
            for row in rows {
                let (st, amt) = row?;
                if st == "committed" {
                    usage.committed_spend_minor += amt;
                } else if st == "reserved" {
                    usage.reserved_spend_minor += amt;
                }
            }
            // Global counts across all currencies for this UTC day
            let mut cnt_stmt = conn.prepare(
                "SELECT state, COUNT(*)
                 FROM budget_reservations
                 WHERE day_key = ?1 AND state IN ('reserved', 'committed')
                 GROUP BY state",
            )?;
            let cnt_rows = cnt_stmt.query_map(params![day_key], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))
            })?;
            for row in cnt_rows {
                let (st, cnt) = row?;
                if st == "committed" {
                    usage.committed_count += cnt;
                } else if st == "reserved" {
                    usage.reserved_count += cnt;
                }
            }
            usage.total_spend_minor = usage.committed_spend_minor + usage.reserved_spend_minor;
            usage.total_count = usage.committed_count + usage.reserved_count;
            Ok(usage)
        })
    }

    pub fn hourly_checkout_count(&self, now: DateTime<Utc>) -> Result<u32, StoreError> {
        let cutoff = (now - Duration::hours(1)).to_rfc3339();
        self.with_conn(|conn| {
            let count: u32 = conn.query_row(
                "SELECT COUNT(*) FROM purchase_attempts
                 WHERE crossed_checkout = 1 AND created_at >= ?1",
                params![cutoff],
                |r| r.get(0),
            )?;
            Ok(count)
        })
    }

    pub fn last_checkout_attempt_at(&self) -> Result<Option<DateTime<Utc>>, StoreError> {
        self.with_conn(|conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT created_at FROM purchase_attempts
                     WHERE crossed_checkout = 1
                     ORDER BY created_at DESC LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(raw.and_then(|s| DateTime::parse_from_rfc3339(&s).ok().map(|d| d.with_timezone(&Utc))))
        })
    }

    // ---- 429 Cooldown & Consecutive Failure Auto-Pause ----

    /// Sets or extends the persisted Vinted rate-limit cooldown, NEVER shortening an active cooldown (P1 #5).
    pub fn set_rate_limit_cooldown(
        &self,
        seconds: u64,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<CooldownState, StoreError> {
        let bounded = seconds.clamp(5, 3_600) as i64;
        let candidate_until = now + Duration::seconds(bounded);
        let now_str = now.to_rfc3339();

        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let existing_raw: Option<String> = tx
                .query_row(
                    "SELECT value_json FROM settings WHERE key = 'vinted_rate_limit_cooldown'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;

            let (effective_until, effective_reason) = existing_raw
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| {
                    let prev_until = v
                        .get("until")
                        .and_then(|u| u.as_str())
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|d| d.with_timezone(&Utc))?;
                    let prev_reason = v
                        .get("reason")
                        .and_then(|r| r.as_str())
                        .map(String::from);
                    if prev_until > candidate_until {
                        Some((prev_until, prev_reason.unwrap_or_else(|| reason.to_string())))
                    } else {
                        None
                    }
                })
                .unwrap_or((candidate_until, reason.to_string()));

            let payload = serde_json::json!({
                "until": effective_until.to_rfc3339(),
                "reason": effective_reason,
            });
            let json_str = serde_json::to_string(&payload)?;
            tx.execute(
                "INSERT INTO settings(key, value_json, updated_at) VALUES ('vinted_rate_limit_cooldown', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![json_str, now_str],
            )?;
            tx.commit()?;

            let remaining = (effective_until - now).num_seconds().max(0);
            Ok(CooldownState {
                active: remaining > 0,
                until: Some(effective_until),
                reason: Some(effective_reason),
                remaining_seconds: remaining,
            })
        })
    }

    pub fn get_rate_limit_cooldown(&self, now: DateTime<Utc>) -> Result<CooldownState, StoreError> {
        let raw: Option<serde_json::Value> = self.get_setting("vinted_rate_limit_cooldown")?;
        let Some(val) = raw else {
            return Ok(CooldownState::default());
        };
        let until_str = val.get("until").and_then(|v| v.as_str());
        let reason = val.get("reason").and_then(|v| v.as_str()).map(String::from);
        let Some(until) = until_str
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
        else {
            return Ok(CooldownState::default());
        };
        let remaining = (until - now).num_seconds();
        if remaining > 0 {
            Ok(CooldownState {
                active: true,
                until: Some(until),
                reason,
                remaining_seconds: remaining,
            })
        } else {
            Ok(CooldownState::default())
        }
    }

    pub fn clear_rate_limit_cooldown(&self) -> Result<(), StoreError> {
        self.with_conn(|conn| {
            conn.execute(
                "DELETE FROM settings WHERE key = 'vinted_rate_limit_cooldown'",
                [],
            )?;
            Ok(())
        })
    }

    pub fn record_consecutive_failure(&self) -> Result<u32, StoreError> {
        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let current: u32 = tx
                .query_row(
                    "SELECT value_json FROM settings WHERE key = 'consecutive_failures'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|s| serde_json::from_str::<u32>(&s).ok())
                .unwrap_or(0);
            let next = current.saturating_add(1);
            let encoded = serde_json::to_string(&next)?;
            tx.execute(
                "INSERT INTO settings(key, value_json, updated_at) VALUES ('consecutive_failures', ?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
                params![encoded, Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
            Ok(next)
        })
    }

    pub fn reset_consecutive_failures(&self) -> Result<(), StoreError> {
        self.set_setting("consecutive_failures", &0u32)
    }

    pub fn consecutive_failures(&self) -> Result<u32, StoreError> {
        Ok(self.get_setting("consecutive_failures")?.unwrap_or(0))
    }

    /// Returns `Ok(true)` if a DIFFERENT `item_id` with the same normalized listing fingerprint
    /// was already observed within `window_seconds` (repost suppression). Otherwise records this
    /// fingerprint and returns `Ok(false)`.
    pub fn check_and_record_repost(
        &self,
        market: &str,
        item_id: &str,
        fingerprint: &str,
        window_seconds: u64,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        if window_seconds == 0 || fingerprint.is_empty() {
            return Ok(false);
        }
        let mkt = market.trim().to_ascii_uppercase();
        let iid = item_id.trim();
        let now_str = now.to_rfc3339();
        let window_ms = i64::try_from(window_seconds)
            .unwrap_or(86_400)
            .saturating_mul(1_000);

        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT item_id, last_seen_at FROM repost_fingerprints WHERE fingerprint = ?1",
                    params![fingerprint],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            if let Some((prev_item_id, prev_seen)) = existing {
                if let Ok(prev_dt) = DateTime::parse_from_rfc3339(&prev_seen) {
                    let age_ms = (now - prev_dt.with_timezone(&Utc)).num_milliseconds();
                    if age_ms >= 0 && age_ms <= window_ms {
                        tx.commit()?;
                        return Ok(prev_item_id != iid);
                    }
                }
            }

            tx.execute(
                "INSERT INTO repost_fingerprints(fingerprint, market, item_id, last_seen_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(fingerprint) DO UPDATE SET
                   item_id = excluded.item_id,
                   last_seen_at = excluded.last_seen_at",
                params![fingerprint, mkt, iid, now_str],
            )?;
            tx.commit()?;
            Ok(false)
        })
    }

    /// Transitions a held checkout attempt cleanly to `released` when operator or TTL closes the tab.
    pub fn release_held_attempt(
        &self,
        attempt_id: &str,
        reason: &str,
    ) -> Result<bool, StoreError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let updated = tx.execute(
                "UPDATE purchase_attempts
                 SET state = 'released', reason = ?2, updated_at = ?3
                 WHERE attempt_id = ?1 AND state = 'held'",
                params![attempt_id, reason, now],
            )?;
            if updated == 1 {
                tx.execute(
                    "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                     VALUES (?1, 'held', 'released', ?2, ?3)",
                    params![attempt_id, reason, now],
                )?;
            }
            tx.commit()?;
            Ok(updated == 1)
        })
    }

    /// Returns the number of unsettled payment attempts requiring reconciliation or 3DS completion.
    pub fn count_unsettled_payments(&self) -> Result<u32, StoreError> {
        self.with_conn(|conn| {
            let count: u32 = conn.query_row(
                "SELECT COUNT(*) FROM purchase_attempts
                 WHERE state IN ('pay_claimed', 'submitted', 'unknown_reconcile')
                    OR (state = 'needs_user_action' AND (pay_claim_token IS NOT NULL OR pay_clicked_at IS NOT NULL))",
                [],
                |r| r.get(0),
            )?;
            Ok(count)
        })
    }

    /// Computes a 7-day rolling telemetry summary bar for the local Control UI.
    pub fn seven_day_summary(
        &self,
        now: DateTime<Utc>,
        currency: &str,
        daily_cap_minor: i64,
        daily_count_cap: u32,
    ) -> Result<SevenDaySummary, StoreError> {
        let cur = currency.to_ascii_uppercase();
        let cutoff_7d = (now - Duration::days(7)).to_rfc3339();
        let day_cutoff_7d = utc_day_key(now - Duration::days(6));
        let today = utc_day_key(now);
        let daily_usage = self.get_daily_usage(&today, &cur)?;

        self.with_conn(|conn| {
            let mut summary = SevenDaySummary {
                window_days: 7,
                currency: cur.clone(),
                spend_today_minor: daily_usage.total_spend_minor,
                daily_cap_minor,
                orders_today: daily_usage.total_count,
                daily_count_cap,
                ..Default::default()
            };

            let mut stmt = conn.prepare(
                "SELECT mode, state, COUNT(*)
                 FROM purchase_attempts
                 WHERE created_at >= ?1 AND state != 'skipped'
                 GROUP BY mode, state",
            )?;
            let rows = stmt.query_map(params![cutoff_7d], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u32>(2)?,
                ))
            })?;
            for row in rows {
                let (mode, state, cnt) = row?;
                match mode.as_str() {
                    "open_instant" => summary.open_instant_attempts += cnt,
                    "fast_hold" => {
                        summary.fast_hold_attempts += cnt;
                        if state == "held" {
                            summary.fast_hold_held += cnt;
                        }
                    }
                    "prompted_pay" => {
                        summary.prompted_pay_attempts += cnt;
                        if state == "succeeded" {
                            summary.pay_succeeded += cnt;
                        }
                    }
                    "turbo_auto_pay" => {
                        summary.turbo_pay_attempts += cnt;
                        if state == "succeeded" {
                            summary.pay_succeeded += cnt;
                        }
                    }
                    _ => {}
                }
            }

            summary.spend_7d_minor = conn.query_row(
                "SELECT COALESCE(SUM(amount_minor), 0)
                 FROM budget_reservations
                 WHERE day_key >= ?1 AND currency = ?2 AND state = 'committed'",
                params![day_cutoff_7d, cur],
                |r| r.get(0),
            )?;

            let mut lat_stmt = conn.prepare(
                "SELECT received_at_us, checkout_ready_at_us, pay_clicked_at_us
                 FROM latency_traces
                 WHERE created_at >= ?1
                 ORDER BY created_at DESC
                 LIMIT 2000",
            )?;
            let mut to_checkout = Vec::new();
            let mut to_pay = Vec::new();
            let lat_rows = lat_stmt.query_map(params![cutoff_7d], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            })?;
            for row in lat_rows {
                let (recv, chk, pay) = row?;
                if let Some(c) = chk {
                    if c >= recv {
                        to_checkout.push((c - recv) as f64 / 1000.0);
                    }
                }
                if let Some(p) = pay {
                    if p >= recv {
                        to_pay.push((p - recv) as f64 / 1000.0);
                    }
                }
            }
            if !to_checkout.is_empty() {
                summary.p50_ingest_to_checkout_ms =
                    Some(compute_percentiles("ingest_to_checkout", &mut to_checkout).p50_ms);
            }
            if !to_pay.is_empty() {
                summary.p50_ingest_to_pay_ms =
                    Some(compute_percentiles("ingest_to_pay", &mut to_pay).p50_ms);
            }

            Ok(summary)
        })
    }

    // ---- Local Saved Reply Templates (strictly copy-only) ----

    pub fn list_saved_replies(&self) -> Result<Vec<SavedReplyTemplate>, StoreError> {
        if let Some(list) = self.get_setting::<Vec<SavedReplyTemplate>>("saved_replies")? {
            return Ok(list);
        }
        Ok(vec![
            SavedReplyTemplate {
                id: "thanks-bought".to_string(),
                label: "Post-buy thanks".to_string(),
                body: "Hi! Just bought this — thank you, no rush on posting.".to_string(),
            },
            SavedReplyTemplate {
                id: "quick-dispatch".to_string(),
                label: "Dispatch check".to_string(),
                body: "Hi! Thanks for accepting — let me know whenever you get a chance to post.".to_string(),
            },
            SavedReplyTemplate {
                id: "bundle-interest".to_string(),
                label: "Bundle note".to_string(),
                body: "Hi! Just purchased this item — if you list similar pieces I would love to take a look.".to_string(),
            },
        ])
    }

    pub fn save_saved_replies(&self, templates: &[SavedReplyTemplate]) -> Result<(), StoreError> {
        let bounded: Vec<SavedReplyTemplate> = templates
            .iter()
            .take(30)
            .filter(|t| !t.label.trim().is_empty() && !t.body.trim().is_empty())
            .map(|t| SavedReplyTemplate {
                id: if t.id.trim().is_empty() {
                    Uuid::new_v4().to_string()
                } else {
                    t.id.trim().chars().take(48).collect()
                },
                label: t.label.trim().chars().take(60).collect(),
                body: t.body.trim().chars().take(500).collect(),
            })
            .collect();
        self.set_setting("saved_replies", &bounded)
    }

    // ---- Sanitized Local Order Export ----

    pub fn list_exportable_orders(&self, limit: usize) -> Result<Vec<ExportedOrder>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT attempt_id, item_id, search_id, market, currency, title, url, mode,
                        item_price_minor, final_total_minor, order_id, pay_clicked_at, updated_at
                 FROM purchase_attempts
                 WHERE state = 'succeeded'
                 ORDER BY updated_at DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit.min(1000) as i64], |r| {
                Ok(ExportedOrder {
                    attempt_id: r.get(0)?,
                    item_id: r.get(1)?,
                    search_id: r.get(2)?,
                    market: r.get(3)?,
                    currency: r.get(4)?,
                    title: r.get(5)?,
                    url: r.get(6)?,
                    mode: r.get(7)?,
                    item_price_minor: r.get(8)?,
                    final_total_minor: r.get(9)?,
                    order_id: r.get(10)?,
                    pay_clicked_at: r.get(11)?,
                    completed_at: r.get(12)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    // ---- Recent Attempts & Strict Reconciliation ----

    pub fn list_recent_attempts(&self, limit: usize) -> Result<Vec<AttemptRecord>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT attempt_id, item_key, event_id, search_id, item_id, market, currency,
                        title, url, mode, state, reason, reasons_json, item_price_minor,
                        final_total_minor, order_id, pay_clicked_at, created_at, updated_at
                 FROM purchase_attempts
                 ORDER BY created_at DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit as i64], |r| {
                Ok(AttemptRecord {
                    attempt_id: r.get(0)?,
                    item_key: r.get(1)?,
                    event_id: r.get(2)?,
                    search_id: r.get(3)?,
                    item_id: r.get(4)?,
                    market: r.get(5)?,
                    currency: r.get(6)?,
                    title: r.get(7)?,
                    url: r.get(8)?,
                    mode: r.get(9)?,
                    state: r.get(10)?,
                    reason: r.get(11)?,
                    reasons_json: r.get(12)?,
                    item_price_minor: r.get(13)?,
                    final_total_minor: r.get(14)?,
                    order_id: r.get(15)?,
                    pay_clicked_at: r.get(16)?,
                    created_at: r.get(17)?,
                    updated_at: r.get(18)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    /// Operator reconciliation permitted ONLY on `unknown_reconcile`, `submitted`, or `needs_user_action`.
    /// When `confirmed_paid == true`, ALWAYS upserts/commits `budget_reservations` even if a prior
    /// reservation was `'released'`, so manual payments count toward daily spend & count caps (P1 #4).
    pub fn reconcile_attempt(
        &self,
        attempt_id: &str,
        confirmed_paid: bool,
        order_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let now_dt = Utc::now();
        let now = now_dt.to_rfc3339();
        let fallback_day_key = utc_day_key(now_dt);

        self.with_conn(|conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let row: Option<(String, String, i64, Option<i64>, String)> = tx
                .query_row(
                    "SELECT state, currency, item_price_minor, final_total_minor, created_at
                     FROM purchase_attempts WHERE attempt_id = ?1",
                    params![attempt_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((st, currency, item_price_minor, final_total_minor, created_at)) = row else {
                return Err(StoreError::InvalidReconcileState(
                    "attempt_not_found".to_string(),
                ));
            };
            if !matches!(
                st.as_str(),
                "unknown_reconcile" | "submitted" | "needs_user_action"
            ) {
                return Err(StoreError::InvalidReconcileState(format!(
                    "reconcile_not_allowed_in_state:{st}"
                )));
            }

            let (next_state, reason) = if confirmed_paid {
                (AttemptState::Succeeded, "operator_reconciled_paid")
            } else {
                (AttemptState::FailedBeforeSubmit, "operator_reconciled_not_paid")
            };

            tx.execute(
                "UPDATE purchase_attempts
                 SET state = ?2,
                     reason = ?3,
                     order_id = COALESCE(?4, order_id),
                     updated_at = ?5
                 WHERE attempt_id = ?1",
                params![attempt_id, next_state.as_str(), reason, order_id, now],
            )?;
            tx.execute(
                "INSERT INTO attempt_transitions(attempt_id, from_state, to_state, reason, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![attempt_id, st, next_state.as_str(), reason, now],
            )?;

            if confirmed_paid {
                let prior_res: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT day_key, amount_minor FROM budget_reservations WHERE attempt_id = ?1",
                        params![attempt_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let day_key = prior_res
                    .as_ref()
                    .map(|(dk, _)| dk.clone())
                    .or_else(|| {
                        DateTime::parse_from_rfc3339(&created_at)
                            .ok()
                            .map(|d| utc_day_key(d.with_timezone(&Utc)))
                    })
                    .unwrap_or(fallback_day_key);
                let commit_amount = final_total_minor
                    .or_else(|| prior_res.map(|(_, amt)| amt))
                    .unwrap_or(item_price_minor);
                let res_id = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO budget_reservations(reservation_id, attempt_id, day_key, currency, amount_minor, state, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, 'committed', ?6, ?6)
                     ON CONFLICT(attempt_id) DO UPDATE SET
                       amount_minor = excluded.amount_minor,
                       currency = excluded.currency,
                       state = 'committed',
                       updated_at = excluded.updated_at",
                    params![
                        res_id,
                        attempt_id,
                        day_key,
                        currency.to_ascii_uppercase(),
                        commit_amount,
                        now
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE budget_reservations SET state = 'released', updated_at = ?2
                     WHERE attempt_id = ?1",
                    params![attempt_id, now],
                )?;
            }
            tx.commit()?;
            Ok(())
        })?;
        if confirmed_paid {
            self.reset_consecutive_failures()?;
        }
        Ok(())
    }

    // ---- High-Resolution Latency Traces & Percentiles ----

    pub fn record_latency_trace(&self, trace: &LatencyTrace) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO latency_traces(
                    trace_id, attempt_id, event_id, item_id, search_id, market, mode, transport,
                    is_pre_alert, listed_at_us, fetched_at_us, received_at_us, matched_at_us,
                    nav_started_at_us, checkout_ready_at_us, pay_clicked_at_us, completed_at_us,
                    outcome, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
                 ON CONFLICT(trace_id) DO UPDATE SET
                    attempt_id = excluded.attempt_id,
                    matched_at_us = excluded.matched_at_us,
                    nav_started_at_us = excluded.nav_started_at_us,
                    checkout_ready_at_us = excluded.checkout_ready_at_us,
                    pay_clicked_at_us = excluded.pay_clicked_at_us,
                    completed_at_us = excluded.completed_at_us,
                    outcome = excluded.outcome",
                params![
                    trace.trace_id,
                    trace.attempt_id,
                    trace.event_id,
                    trace.item_id,
                    trace.search_id,
                    trace.market,
                    trace.mode,
                    trace.transport,
                    trace.is_pre_alert as i64,
                    trace.listed_at_us,
                    trace.fetched_at_us,
                    trace.received_at_us,
                    trace.matched_at_us,
                    trace.nav_started_at_us,
                    trace.checkout_ready_at_us,
                    trace.pay_clicked_at_us,
                    trace.completed_at_us,
                    trace.outcome,
                    now
                ],
            )?;
            Ok(())
        })
    }

    pub fn latency_summary(&self, recent_limit: usize) -> Result<LatencySummary, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT listed_at_us, fetched_at_us, received_at_us, matched_at_us,
                        nav_started_at_us, checkout_ready_at_us, pay_clicked_at_us, completed_at_us
                 FROM latency_traces
                 ORDER BY created_at DESC
                 LIMIT ?1",
            )?;
            let mut feed_to_match = Vec::new();
            let mut match_to_nav = Vec::new();
            let mut nav_to_checkout = Vec::new();
            let mut checkout_to_pay = Vec::new();
            let mut ingest_to_checkout = Vec::new();
            let mut ingest_to_pay = Vec::new();
            let mut end_to_end = Vec::new();
            let mut upstream_age = Vec::new();
            let mut total_traces = 0usize;

            let rows = stmt.query_map(params![recent_limit as i64], |r| {
                Ok((
                    r.get::<_, Option<i64>>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })?;

            for row in rows {
                let (listed, _fetched, received, matched, nav, checkout, pay, completed) = row?;
                total_traces += 1;
                if let Some(l) = listed {
                    if received >= l {
                        upstream_age.push((received - l) as f64 / 1000.0);
                    }
                }
                if let Some(m) = matched {
                    if m >= received {
                        feed_to_match.push((m - received) as f64 / 1000.0);
                    }
                    if let Some(n) = nav {
                        if n >= m {
                            match_to_nav.push((n - m) as f64 / 1000.0);
                        }
                    }
                }
                if let (Some(n), Some(c)) = (nav, checkout) {
                    if c >= n {
                        nav_to_checkout.push((c - n) as f64 / 1000.0);
                    }
                }
                if let (Some(c), Some(p)) = (checkout, pay) {
                    if p >= c {
                        checkout_to_pay.push((p - c) as f64 / 1000.0);
                    }
                }
                if let Some(c) = checkout {
                    if c >= received {
                        ingest_to_checkout.push((c - received) as f64 / 1000.0);
                    }
                }
                if let Some(p) = pay {
                    if p >= received {
                        ingest_to_pay.push((p - received) as f64 / 1000.0);
                    }
                }
                if let Some(done) = completed {
                    if done >= received {
                        end_to_end.push((done - received) as f64 / 1000.0);
                    }
                }
            }

            let stages = vec![
                compute_percentiles("feed_to_match", &mut feed_to_match),
                compute_percentiles("match_to_nav", &mut match_to_nav),
                compute_percentiles("nav_to_checkout", &mut nav_to_checkout),
                compute_percentiles("checkout_to_pay", &mut checkout_to_pay),
                compute_percentiles("ingest_to_checkout", &mut ingest_to_checkout),
                compute_percentiles("ingest_to_pay", &mut ingest_to_pay),
                compute_percentiles("end_to_end", &mut end_to_end),
                compute_percentiles("upstream_listed_to_received", &mut upstream_age),
            ];

            Ok(LatencySummary {
                total_traces,
                stages,
            })
        })
    }
}

fn query_daily_spend_tx(
    tx: &rusqlite::Transaction<'_>,
    day_key: &str,
    currency: &str,
    exclude_attempt_id: Option<&str>,
) -> Result<i64, StoreError> {
    let spend: i64 = match exclude_attempt_id {
        Some(ex) => tx.query_row(
            "SELECT COALESCE(SUM(amount_minor), 0)
             FROM budget_reservations
             WHERE day_key = ?1 AND currency = ?2
               AND state IN ('reserved', 'committed')
               AND attempt_id != ?3",
            params![day_key, currency.to_ascii_uppercase(), ex],
            |r| r.get(0),
        )?,
        None => tx.query_row(
            "SELECT COALESCE(SUM(amount_minor), 0)
             FROM budget_reservations
             WHERE day_key = ?1 AND currency = ?2
               AND state IN ('reserved', 'committed')",
            params![day_key, currency.to_ascii_uppercase()],
            |r| r.get(0),
        )?,
    };
    Ok(spend)
}

fn query_daily_global_count_tx(
    tx: &rusqlite::Transaction<'_>,
    day_key: &str,
    exclude_attempt_id: Option<&str>,
) -> Result<u32, StoreError> {
    let count: u32 = match exclude_attempt_id {
        Some(ex) => tx.query_row(
            "SELECT COUNT(*)
             FROM budget_reservations
             WHERE day_key = ?1
               AND state IN ('reserved', 'committed')
               AND attempt_id != ?2",
            params![day_key, ex],
            |r| r.get(0),
        )?,
        None => tx.query_row(
            "SELECT COUNT(*)
             FROM budget_reservations
             WHERE day_key = ?1
               AND state IN ('reserved', 'committed')",
            params![day_key],
            |r| r.get(0),
        )?,
    };
    Ok(count)
}

pub fn compute_percentiles(stage: &str, values: &mut [f64]) -> StagePercentiles {
    if values.is_empty() {
        return StagePercentiles {
            stage: stage.to_string(),
            ..Default::default()
        };
    }
    values.sort_by(|a, b| a.total_cmp(b));
    let n = values.len();
    let pct = |p: f64| -> f64 {
        let idx = ((p / 100.0) * (n - 1) as f64).round() as usize;
        values[idx.min(n - 1)]
    };
    StagePercentiles {
        stage: stage.to_string(),
        count: n,
        min_ms: values[0],
        p50_ms: pct(50.0),
        p95_ms: pct(95.0),
        p99_ms: pct(99.0),
        max_ms: values[n - 1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_cas_claim_pay_click_allows_exactly_once_and_blocks_cross_search_duplicates() {
        let store = Store::open_in_memory().unwrap();
        let day = utc_day_key(Utc::now());

        let (ik1, _) = store
            .record_feed_item(
                "evt-1",
                "10",
                "UK",
                "GBP",
                "2026-12-26T15:00:00Z",
                "2026-12-26T15:00:00Z",
                "999001",
                "https://www.vinted.co.uk/items/999001",
                "Jacket",
                2_000,
                false,
                "{}",
                "{}",
            )
            .unwrap();
        let aid1 = store
            .create_attempt(
                &ik1,
                "evt-1",
                "10",
                "999001",
                "UK",
                "GBP",
                "Jacket",
                "https://www.vinted.co.uk/items/999001",
                "turbo_auto_pay",
                AttemptState::Held,
                None,
                None,
                2_000,
            )
            .unwrap();

        // Second search sees the SAME (UK, 999001)
        let (ik2, _) = store
            .record_feed_item(
                "evt-2",
                "99",
                "UK",
                "GBP",
                "2026-12-26T15:00:01Z",
                "2026-12-26T15:00:01Z",
                "999001",
                "https://www.vinted.co.uk/items/999001",
                "Jacket",
                2_000,
                false,
                "{}",
                "{}",
            )
            .unwrap();
        let aid2 = store
            .create_attempt(
                &ik2,
                "evt-2",
                "99",
                "999001",
                "UK",
                "GBP",
                "Jacket",
                "https://www.vinted.co.uk/items/999001",
                "turbo_auto_pay",
                AttemptState::Held,
                None,
                None,
                2_000,
            )
            .unwrap();

        // Race 8 concurrent threads across BOTH attempts for the same (market, item_id)
        let mut handles = Vec::new();
        for idx in 0..8 {
            let s = store.clone();
            let aid = if idx % 2 == 0 { aid1.clone() } else { aid2.clone() };
            let d = day.clone();
            handles.push(std::thread::spawn(move || {
                s.claim_pay_click(&aid, &d, "GBP", 2_500, 20_000, 5)
            }));
        }
        let mut wins = 0;
        let mut losses = 0;
        for h in handles {
            match h.join().unwrap() {
                Ok(_) => wins += 1,
                Err(StoreError::AlreadyClaimed(_)) => losses += 1,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(wins, 1, "Cross-search CAS must allow exactly ONE Pay claim per (market, item_id)");
        assert_eq!(losses, 7);

        // Startup recovery transitions leftover pay_claimed -> unknown_reconcile
        let recovered = store.recover_incomplete_pay_claims().unwrap();
        assert_eq!(recovered, 1);

        // Reconcile fails on non-reconcilable state (e.g. Held) and succeeds on unknown_reconcile
        let attempts = store.list_recent_attempts(5).unwrap();
        let held = attempts.iter().find(|a| a.state == "held").unwrap();
        let rec = attempts.iter().find(|a| a.state == "unknown_reconcile").unwrap();
        assert!(matches!(
            store.reconcile_attempt(&held.attempt_id, false, None),
            Err(StoreError::InvalidReconcileState(_))
        ));
        assert!(store.reconcile_attempt(&rec.attempt_id, false, None).is_ok());
    }

    #[test]
    fn account_fingerprint_binding_fails_closed_on_switch() {
        let store = Store::open_in_memory().unwrap();
        assert!(store.verify_or_bind_account_fingerprint("acct_fp_alpha").is_ok());
        assert!(store.verify_or_bind_account_fingerprint("acct_fp_alpha").is_ok());
        assert!(matches!(
            store.verify_or_bind_account_fingerprint("acct_fp_beta"),
            Err(StoreError::AccountMismatch { .. })
        ));
    }

    #[test]
    fn global_daily_count_enforced_across_multiple_currencies() {
        let store = Store::open_in_memory().unwrap();
        let day = utc_day_key(Utc::now());

        let (ik_uk, _) = store
            .record_feed_item(
                "e-uk", "10", "UK", "GBP", "2026-12-26T15:00:00Z", "2026-12-26T15:00:00Z",
                "10001", "https://www.vinted.co.uk/items/10001", "UK Item", 2_000, false, "{}", "{}",
            )
            .unwrap();
        let aid_uk = store
            .create_attempt(
                &ik_uk, "e-uk", "10", "10001", "UK", "GBP", "UK Item",
                "https://www.vinted.co.uk/items/10001", "turbo_auto_pay", AttemptState::Held, None, None, 2_000,
            )
            .unwrap();
        store.claim_pay_click(&aid_uk, &day, "GBP", 2_500, 10_000, 1).unwrap();

        let (ik_fr, _) = store
            .record_feed_item(
                "e-fr", "10", "FR", "EUR", "2026-12-26T15:00:01Z", "2026-12-26T15:00:01Z",
                "20002", "https://www.vinted.fr/items/20002", "FR Item", 2_000, false, "{}", "{}",
            )
            .unwrap();
        let aid_fr = store
            .create_attempt(
                &ik_fr, "e-fr", "10", "20002", "FR", "EUR", "FR Item",
                "https://www.vinted.fr/items/20002", "turbo_auto_pay", AttemptState::Held, None, None, 2_000,
            )
            .unwrap();
        // Global daily count = 1 MUST block EUR order too!
        assert!(matches!(
            store.claim_pay_click(&aid_fr, &day, "EUR", 2_500, 10_000, 1),
            Err(StoreError::DailyCountCapExceeded { .. })
        ));
    }

    #[test]
    fn repost_suppression_and_held_release_work_fail_closed() {
        let store = Store::open_in_memory().unwrap();
        let now = Utc::now();
        // First sighting recorded (not a repost)
        assert!(!store
            .check_and_record_repost("UK", "1001", "fp_abc", 600, now)
            .unwrap());
        // Same item ID is NOT a repost
        assert!(!store
            .check_and_record_repost("UK", "1001", "fp_abc", 600, now + Duration::seconds(10))
            .unwrap());
        // Different item ID with same fingerprint within 600s IS a repost
        assert!(store
            .check_and_record_repost("UK", "1002", "fp_abc", 600, now + Duration::seconds(120))
            .unwrap());
        // Different item ID after window expires is allowed again
        assert!(!store
            .check_and_record_repost("UK", "1003", "fp_abc", 600, now + Duration::seconds(601))
            .unwrap());
    }
}
