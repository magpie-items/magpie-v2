//! Pre-Warmed Vinted Tab Pool.
//!
//! Hardened lifecycle:
//! - Spawns background tabs at `"about:blank"` (`background: true`), attaches, enables
//!   Page + Network + host-scoped URL blocker, THEN navigates to `https://www.vinted.<tld>/`
//!   (closing the target on any setup failure so tabs never leak).
//! - Tracks `in_flight` creations under the pool lock so concurrent acquires never over-spawn.
//! - Enables `Target.setDiscoverTargets(true)` and watches `Target.targetDestroyed` /
//!   `Target.detachedFromTarget` to evict dead warm tabs and automatically replenish.

use crate::cdp::blocker::enable_network_and_blocker;
use crate::cdp::client::{CdpClient, CdpError};
use crate::markets::{MarketProfile, MarketRegistry};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct WarmTab {
    pub market: String,
    pub target_id: String,
    pub session_id: String,
}

#[derive(Default)]
struct PoolState {
    pools: HashMap<String, VecDeque<WarmTab>>,
    in_flight: HashMap<String, usize>,
}

struct InFlightGuard {
    state: Arc<Mutex<PoolState>>,
    market: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            if let Some(cnt) = st.in_flight.get_mut(&self.market) {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }
}

#[derive(Clone)]
pub struct WarmTabPool {
    cdp: CdpClient,
    target_per_market: usize,
    block_heavy_media: bool,
    state: Arc<Mutex<PoolState>>,
    origins: Arc<HashMap<String, String>>,
    watcher_started: Arc<AtomicBool>,
    refill_paused: Arc<AtomicBool>,
}

impl WarmTabPool {
    pub fn new(
        cdp: CdpClient,
        registry: &MarketRegistry,
        target_per_market: usize,
        block_heavy_media: bool,
    ) -> Self {
        let mut origins = HashMap::new();
        let mut pools = HashMap::new();
        let mut in_flight = HashMap::new();
        for prof in registry.profiles() {
            origins.insert(prof.code.clone(), prof.origin.clone());
            pools.insert(prof.code.clone(), VecDeque::with_capacity(target_per_market));
            in_flight.insert(prof.code.clone(), 0);
        }
        Self {
            cdp,
            target_per_market: target_per_market.max(1),
            block_heavy_media,
            state: Arc::new(Mutex::new(PoolState { pools, in_flight })),
            origins: Arc::new(origins),
            watcher_started: Arc::new(AtomicBool::new(false)),
            refill_paused: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_refill_paused(&self, paused: bool) {
        self.refill_paused.store(paused, Ordering::Release);
    }

    pub fn is_refill_paused(&self) -> bool {
        self.refill_paused.load(Ordering::Acquire)
    }

    /// Starts the Target lifecycle watcher (idempotent) to evict destroyed/detached warm tabs.
    pub async fn start_lifecycle_watcher(&self) {
        if self.watcher_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.cdp.set_discover_targets(true).await;
        let pool = self.clone();
        let mut rx = self.cdp.subscribe_events();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if ev.method == "Target.targetDestroyed" {
                            if let Some(tid) = ev.params.get("targetId").and_then(|v| v.as_str()) {
                                pool.evict_target(tid);
                            }
                        } else if ev.method == "Target.detachedFromTarget" {
                            if let Some(sid) = ev.params.get("sessionId").and_then(|v| v.as_str()) {
                                pool.evict_session(sid);
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    fn evict_target(&self, target_id: &str) {
        // Never auto-respawn tabs when a user closes a tab or Chrome window —
        // doing so creates a reopen storm and triggers Vinted 429 rate limits.
        if let Ok(mut st) = self.state.lock() {
            for q in st.pools.values_mut() {
                q.retain(|t| t.target_id != target_id);
            }
        }
    }

    fn evict_session(&self, session_id: &str) {
        // Never auto-respawn tabs when a session detaches externally.
        if let Ok(mut st) = self.state.lock() {
            for q in st.pools.values_mut() {
                q.retain(|t| t.session_id != session_id);
            }
        }
    }

    /// Pre-warms `target_per_market` tabs concurrently across all bound markets.
    pub async fn warm_all(&self) -> usize {
        let all: Vec<String> = self.origins.keys().cloned().collect();
        self.warm_specific(&all).await
    }

    /// Pre-warms `target_per_market` tabs ONLY for the requested active markets (capped at 4
    /// markets on startup so enabling all 27 Vinted markets never spawns dozens of idle tabs).
    /// Other markets still work seamlessly on demand via `acquire()`.
    pub async fn warm_markets(&self, markets: &[String]) -> usize {
        const MAX_STARTUP_WARM_MARKETS: usize = 4;
        let mut selected = Vec::new();
        for m in markets {
            let code = crate::markets::normalize_market_code(m);
            if self.origins.contains_key(&code) && !selected.contains(&code) {
                selected.push(code);
                if selected.len() >= MAX_STARTUP_WARM_MARKETS {
                    break;
                }
            }
        }
        if selected.is_empty() {
            if self.origins.contains_key("UK") {
                selected.push("UK".to_string());
            } else if let Some(first) = self.origins.keys().next() {
                selected.push(first.clone());
            }
        }
        self.warm_specific(&selected).await
    }

    async fn warm_specific(&self, markets: &[String]) -> usize {
        self.start_lifecycle_watcher().await;
        let mut handles = Vec::new();
        for market in markets {
            let Some(origin) = self.origins.get(market) else {
                continue;
            };
            for _ in 0..self.target_per_market {
                let pool = self.clone();
                let m = market.clone();
                let o = origin.clone();
                handles.push(tokio::spawn(async move {
                    if let Ok(tab) = pool.spawn_warm_tab(&m, &o).await {
                        if let Ok(mut st) = pool.state.lock() {
                            st.pools.entry(m).or_default().push_back(tab);
                        }
                        1usize
                    } else {
                        0usize
                    }
                }));
            }
        }
        let mut count = 0;
        for h in handles {
            if let Ok(n) = h.await {
                count += n;
            }
        }
        tracing::info!(warm_tabs = count, warmed_markets = ?markets, "warm tab pool initialized");
        count
    }

    /// Safe warm-tab creation: `about:blank` (background) -> attach -> enable Page & Network blocker
    /// -> navigate to market origin. Closes `target_id` on any failure so tabs never leak.
    async fn spawn_warm_tab(&self, market: &str, origin: &str) -> Result<WarmTab, CdpError> {
        let target_id = self.cdp.create_target("about:blank", true).await?;
        let setup: Result<String, CdpError> = async {
            let session_id = self.cdp.attach_to_target(&target_id).await?;
            self.cdp.enable_page(&session_id).await?;
            enable_network_and_blocker(&self.cdp, &session_id, self.block_heavy_media).await?;
            self.cdp.navigate(&session_id, &format!("{origin}/")).await?;
            Ok(session_id)
        }
        .await;

        match setup {
            Ok(session_id) => Ok(WarmTab {
                market: market.to_string(),
                target_id,
                session_id,
            }),
            Err(err) => {
                let _ = self.cdp.close_target(&target_id).await;
                Err(err)
            }
        }
    }

    /// O(1) acquire of a pre-warmed tab for `profile`. Schedules bounded background refill.
    pub async fn acquire(&self, profile: &MarketProfile) -> Result<WarmTab, CdpError> {
        let popped = self
            .state
            .lock()
            .ok()
            .and_then(|mut st| st.pools.get_mut(&profile.code).and_then(|q| q.pop_front()));

        self.schedule_refill(profile.code.clone(), profile.origin.clone());

        if let Some(tab) = popped {
            return Ok(tab);
        }

        self.spawn_warm_tab(&profile.code, &profile.origin).await
    }

    /// Gently warms at most 1 tab per market (up to `max_markets`) when armed and not paused,
    /// skipping any market that already has a warm tab or in-flight creation.
    pub async fn warm_one_per_market(&self, markets: &[String], max_markets: usize) -> usize {
        if self.cdp.is_closed() || self.is_refill_paused() || max_markets == 0 {
            return 0;
        }
        self.start_lifecycle_watcher().await;
        let mut selected = Vec::new();
        for m in markets {
            let code = crate::markets::normalize_market_code(m);
            if self.origins.contains_key(&code) && !selected.contains(&code) {
                selected.push(code);
                if selected.len() >= max_markets {
                    break;
                }
            }
        }
        if selected.is_empty() {
            if self.origins.contains_key("UK") {
                selected.push("UK".to_string());
            } else if let Some(first) = self.origins.keys().next() {
                selected.push(first.clone());
            }
        }
        let mut spawned = 0usize;
        for market in selected {
            if self.cdp.is_closed() || self.is_refill_paused() {
                break;
            }
            let Some(origin) = self.origins.get(&market).cloned() else {
                continue;
            };
            let should_spawn = {
                let Ok(mut st) = self.state.lock() else {
                    break;
                };
                let ready = st.pools.get(&market).map(|q| q.len()).unwrap_or(0);
                let inflight = *st.in_flight.get(&market).unwrap_or(&0);
                if ready + inflight == 0 {
                    *st.in_flight.entry(market.clone()).or_insert(0) += 1;
                    true
                } else {
                    false
                }
            };
            if !should_spawn {
                continue;
            }
            let _guard = InFlightGuard {
                state: Arc::clone(&self.state),
                market: market.clone(),
            };
            if let Ok(tab) = self.spawn_warm_tab(&market, &origin).await {
                if let Ok(mut st) = self.state.lock() {
                    st.pools.entry(market).or_default().push_back(tab);
                }
                spawned += 1;
            }
        }
        if spawned > 0 {
            tracing::info!(warm_tabs = spawned, "armed warm tab ready");
        }
        spawned
    }

    fn schedule_refill(&self, market: String, origin: String) {
        if self.cdp.is_closed() || self.is_refill_paused() {
            return;
        }
        // Reserve an in-flight slot under lock so concurrent refills never over-spawn
        let should_spawn = {
            let Ok(mut st) = self.state.lock() else {
                return;
            };
            let ready = st.pools.get(&market).map(|q| q.len()).unwrap_or(0);
            let inflight = *st.in_flight.get(&market).unwrap_or(&0);
            if ready + inflight < self.target_per_market {
                *st.in_flight.entry(market.clone()).or_insert(0) += 1;
                true
            } else {
                false
            }
        };
        if !should_spawn {
            return;
        }

        let pool = self.clone();
        tokio::spawn(async move {
            let _guard = InFlightGuard {
                state: Arc::clone(&pool.state),
                market: market.clone(),
            };
            match pool.spawn_warm_tab(&market, &origin).await {
                Ok(tab) => {
                    let overflow = {
                        let Ok(mut st) = pool.state.lock() else {
                            return;
                        };
                        let q = st.pools.entry(market).or_default();
                        if q.len() < pool.target_per_market {
                            q.push_back(tab);
                            None
                        } else {
                            Some(tab.target_id)
                        }
                    };
                    if let Some(tid) = overflow {
                        let _ = pool.cdp.close_target(&tid).await;
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "background warm tab refill failed");
                }
            }
        });
    }

    pub fn total_warm_tabs(&self) -> usize {
        self.state
            .lock()
            .map(|st| st.pools.values().map(|q| q.len()).sum())
            .unwrap_or(0)
    }

    pub fn warm_tabs_for_market(&self, market: &str) -> usize {
        self.state
            .lock()
            .ok()
            .and_then(|st| st.pools.get(market).map(|q| q.len()))
            .unwrap_or(0)
    }
}
