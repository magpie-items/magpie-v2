//! Shared Magpie v2 runtime lifecycle used by both the `magpie-v2` CLI and the
//! zero-CLI `magpie-desktop` menu-bar / system-tray app.

use crate::cdp::blocker::spawn_rate_limit_monitor_for_hosts;
use crate::cdp::client::{CdpClient, ChromeProcess};
use crate::cdp::direct_session::DirectSessionEngine;
use crate::cdp::executor::CdpExecutionEngine;
use crate::cdp::tab_pool::WarmTabPool;
use crate::cdp::ExecutionEngine;
use crate::config::{
    generate_random_token_hex, load_or_create_secure_token_file, read_secure_token_file,
    resolve_env_mcp_token, resolve_env_ui_token, resolve_mcp_token_path, resolve_ui_token_path,
    write_secure_token_file, AppConfig, ExecutionMode,
};
use crate::engine::Orchestrator;
use crate::feed::batch::DiscoveryClient;
use crate::feed::webhook_rx::{webhook_router, WebhookRxState};
use crate::feed::{run_feed_with_sync_and_fatal, FeedMessage};
use crate::rules::CompiledEngine;
use crate::setup::{
    open_loopback_url_in_browser, open_path_in_browser, write_ephemeral_ui_launcher,
    EphemeralLauncherGuard,
};
use crate::setup_ui::{
    run_browser_setup_with_hooks, SetupLaunchHandle, SetupOutcome, SetupSessionHooks,
};
use crate::store::Store;
use crate::ui::{ui_router_with_launch, UiLaunchHandle};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Configuration for running the Magpie runtime (used by both CLI and Desktop).
#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    pub config_path: PathBuf,
    pub profile: Option<String>,
    pub cdp_port: Option<u16>,
    pub user_data_dir: Option<PathBuf>,
    pub auto_open_ui: bool,
    pub rotate_tokens: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesktopPhase {
    Starting,
    Setup,
    Running,
    Error(String),
    Stopped,
}

struct DesktopControlInner {
    phase: DesktopPhase,
    launcher_dir: PathBuf,
    setup_target: Option<(String, SetupLaunchHandle)>,
    ui_target: Option<(String, UiLaunchHandle)>,
    orch: Option<Arc<Orchestrator>>,
    active_launchers: Vec<EphemeralLauncherGuard>,
    on_status: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

/// Thread-safe handle allowing a desktop menu-bar / system-tray UI to inspect live status,
/// open Setup or Control UI unlocked in one click, trigger an immediate Panic stop, and quit cleanly.
#[derive(Clone)]
pub struct DesktopControlHandle {
    inner: Arc<Mutex<DesktopControlInner>>,
    shutdown_tx: watch::Sender<bool>,
}

fn format_mode_short(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::OpenInstant => "Open instant",
        ExecutionMode::FastHold => "Auto-reserve",
        ExecutionMode::PromptedPay => "Prompted pay",
        ExecutionMode::TurboAutoPay => "Auto pay",
    }
}

fn browser_launch_suppressed() -> bool {
    std::env::var("MAGPIE_NO_BROWSER")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

impl DesktopControlHandle {
    pub fn new(
        launcher_dir: PathBuf,
        on_status: Option<Arc<dyn Fn(String) + Send + Sync>>,
    ) -> (Self, watch::Receiver<bool>) {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = Self {
            inner: Arc::new(Mutex::new(DesktopControlInner {
                phase: DesktopPhase::Starting,
                launcher_dir,
                setup_target: None,
                ui_target: None,
                orch: None,
                active_launchers: Vec::new(),
                on_status,
            })),
            shutdown_tx,
        };
        (handle, shutdown_rx)
    }

    pub fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn status_text(&self) -> String {
        let Ok(guard) = self.inner.lock() else {
            return "Status: Unknown".to_string();
        };
        Self::format_status_locked(&guard)
    }

    fn format_status_locked(guard: &DesktopControlInner) -> String {
        match &guard.phase {
            DesktopPhase::Starting => "Status: Starting...".to_string(),
            DesktopPhase::Setup => "Status: Setup required".to_string(),
            DesktopPhase::Stopped => "Status: Stopped".to_string(),
            DesktopPhase::Error(msg) => {
                let short: String = msg.chars().take(48).collect();
                format!("Status: Error ({short})")
            }
            DesktopPhase::Running => {
                if let Some(orch) = &guard.orch {
                    let (panic_active, armed, mode) = orch.desktop_status_summary();
                    if panic_active {
                        return "Status: Stopped".to_string();
                    }
                    if armed {
                        return format!("Status: Armed ({})", format_mode_short(mode));
                    }
                    return "Status: Disarmed".to_string();
                }
                "Status: Running".to_string()
            }
        }
    }

    fn notify_status(&self) {
        let (cb, text) = {
            let Ok(guard) = self.inner.lock() else {
                return;
            };
            (guard.on_status.clone(), Self::format_status_locked(&guard))
        };
        if let Some(cb) = cb {
            cb(text);
        }
    }

    pub fn set_setup_ready(&self, url: String, launch: SetupLaunchHandle) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.phase = DesktopPhase::Setup;
            guard.setup_target = Some((url, launch));
            guard.ui_target = None;
        }
        self.notify_status();
    }

    pub fn clear_setup_ready(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.setup_target = None;
        }
    }

    pub fn set_runtime_ready(
        &self,
        url: String,
        launch: UiLaunchHandle,
        orch: Arc<Orchestrator>,
        launcher_dir: PathBuf,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.phase = DesktopPhase::Running;
            guard.launcher_dir = launcher_dir;
            guard.setup_target = None;
            guard.ui_target = Some((url, launch));
            guard.orch = Some(orch);
        }
        self.notify_status();
    }

    pub fn set_error(&self, err: String) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.phase = DesktopPhase::Error(err);
        }
        self.notify_status();
    }

    pub fn refresh_status(&self) {
        self.notify_status();
    }

    /// Mints a fresh single-use 60-second launch code for the active Setup or Control UI,
    /// writes an ephemeral `0600` redirect file, and opens the user's browser already unlocked.
    pub fn open_ui(&self) -> Result<(), String> {
        if browser_launch_suppressed() {
            return Ok(());
        }
        let (target_url, launch_code, launcher_dir) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| "desktop control lock poisoned".to_string())?;
            if let Some((url, handle)) = &guard.ui_target {
                (url.clone(), handle.mint_launch_code(60), guard.launcher_dir.clone())
            } else if let Some((url, handle)) = &guard.setup_target {
                (url.clone(), handle.mint_launch_code(60), guard.launcher_dir.clone())
            } else {
                return Err("Magpie is still starting".to_string());
            }
        };

        let dir = if launcher_dir.exists() {
            launcher_dir
        } else {
            std::env::temp_dir()
        };
        let guard = write_ephemeral_ui_launcher(&dir, &target_url, &launch_code)
            .map_err(|e| format!("failed to write browser launcher: {e}"))?;
        let path = guard.path().to_path_buf();
        if let Ok(mut inner) = self.inner.lock() {
            inner.active_launchers.push(guard);
        }
        let open_res = open_path_in_browser(&path);

        // Clean up the ephemeral 0600 HTML redirect file after 15 seconds.
        let inner_c = Arc::clone(&self.inner);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(15));
            if let Ok(mut inner) = inner_c.lock() {
                inner.active_launchers.retain(|g| g.path() != path);
            }
        });

        open_res
    }

    /// Triggers an immediate in-memory Panic stop even when the browser is closed.
    pub fn trigger_panic(&self, reason: &str) -> bool {
        let orch = self
            .inner
            .lock()
            .ok()
            .and_then(|g| g.orch.clone());
        if let Some(o) = orch {
            o.trigger_panic(reason);
            self.notify_status();
            true
        } else {
            false
        }
    }

    /// Fail-closed shutdown: triggers Panic stop, signals all async tasks to exit, and removes
    /// any temporary browser launcher files.
    pub fn request_shutdown(&self) {
        let _ = self.trigger_panic("desktop_quit");
        if let Ok(mut guard) = self.inner.lock() {
            guard.phase = DesktopPhase::Stopped;
            guard.active_launchers.clear();
        }
        let _ = self.shutdown_tx.send(true);
        self.notify_status();
    }
}

fn format_ui_url(bind_host: &str, port: u16) -> String {
    let host = if bind_host.contains(':') && !bind_host.starts_with('[') {
        format!("[{bind_host}]")
    } else {
        bind_host.to_string()
    };
    format!("http://{host}:{port}")
}

/// Checks whether another Magpie instance is already listening on the configured local UI port.
/// If so, mints a fresh single-use launch code (using the owner-only `0600` token file) and opens
/// the existing instance in the browser already unlocked, returning `Ok(true)`.
pub async fn try_activate_running_instance(config_path: &Path) -> Result<bool> {
    let (bind_host, port, token_path, launcher_dir) =
        match AppConfig::load_from_path(config_path) {
            Ok(cfg) => {
                let dir = cfg
                    .storage
                    .db_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(std::env::temp_dir);
                (
                    cfg.ui.bind_host.clone(),
                    cfg.ui.port,
                    Some(resolve_ui_token_path(&cfg)),
                    dir,
                )
            }
            Err(_) => (
                "127.0.0.1".to_string(),
                43121,
                None,
                config_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty() && p.exists())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(std::env::temp_dir),
            ),
        };

    let ui_url = format_ui_url(&bind_host, port);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(600))
        .no_proxy()
        .build()?;

    let Ok(resp) = client.get(format!("{ui_url}/")).send().await else {
        return Ok(false);
    };
    if !resp.status().is_success() {
        return Ok(false);
    }
    let body = resp.text().await.unwrap_or_default();
    let is_control = body.contains("<title>Magpie — Control</title>");
    let is_setup = body.contains("<title>Magpie — Setup</title>");
    if !is_control && !is_setup {
        return Ok(false);
    }

    if browser_launch_suppressed() {
        return Ok(true);
    }

    if is_control {
        if let Some(tok_path) = token_path {
            if let Ok(ui_token) = read_secure_token_file(&tok_path) {
                let launch_resp = client
                    .post(format!("{ui_url}/api/session/launch-code"))
                    .header("Authorization", format!("Bearer {ui_token}"))
                    .send()
                    .await;
                if let Ok(lr) = launch_resp {
                    if lr.status().is_success() {
                        if let Ok(val) = lr.json::<serde_json::Value>().await {
                            if let Some(code) = val["code"].as_str() {
                                let dir = if launcher_dir.exists() {
                                    launcher_dir
                                } else {
                                    std::env::temp_dir()
                                };
                                if let Ok(guard) =
                                    write_ephemeral_ui_launcher(&dir, &ui_url, code)
                                {
                                    let _ = open_path_in_browser(guard.path());
                                    // Keep ephemeral redirect file long enough for browser load.
                                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                                    return Ok(true);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = open_loopback_url_in_browser(&ui_url);
    Ok(true)
}

/// Runs the desktop lifecycle: opens Setup automatically when `config.json` does not exist yet,
/// transitions directly into the live Magpie runtime, and updates `control` throughout.
pub async fn run_desktop_lifecycle(
    opts: RuntimeOptions,
    control: DesktopControlHandle,
) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(&opts.config_path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            bail!(
                "config path {} must be a regular non-symlink file",
                opts.config_path.display()
            );
        }
    }

    if !opts.config_path.exists() {
        let ctrl_ready = control.clone();
        let outcome = run_browser_setup_with_hooks(
            &opts.config_path,
            opts.cdp_port,
            opts.user_data_dir.clone(),
            SetupSessionHooks {
                shutdown_rx: Some(control.shutdown_receiver()),
                on_ready: Some(Box::new(move |url, launch| {
                    ctrl_ready.set_setup_ready(url, launch);
                })),
            },
        )
        .await?;
        control.clear_setup_ready();
        if outcome == SetupOutcome::Exit || *control.shutdown_receiver().borrow() {
            return Ok(());
        }
    }

    run_live_runtime(opts, Some(control)).await
}

/// Runs the hardened Magpie v2 live runtime (DB lock, crash recovery, Vinotify discovery,
/// Chrome CDP, WarmTabPool, Orchestrator, HTTP/SSE Control UI + MCP, and feed loop).
pub async fn run_live_runtime(
    opts: RuntimeOptions,
    desktop_control: Option<DesktopControlHandle>,
) -> Result<()> {
    let mut config = AppConfig::load_from_path(&opts.config_path)
        .with_context(|| format!("failed to load config from {}", opts.config_path.display()))?;
    let _active_profile = config
        .apply_profile_overrides(
            opts.profile.as_deref(),
            opts.cdp_port,
            opts.user_data_dir.clone(),
        )
        .context("failed to apply local browser profile / CDP overrides")?;
    let registry = config.build_market_registry()?;
    let compiled_rules =
        CompiledEngine::compile(&config.purchase, &config.feed.search_allowlist, &registry)?;

    // Atomically acquire exclusive OS-enforced DB runtime lock AND verify opened DB inode
    // BEFORE startup recovery so symlinks/hardlinks/swaps cannot mutate an active `pay_claimed` (R2-P1-05).
    let (store, _db_lock) = Store::open_locked(&config.storage.db_path)
        .context("failed to acquire exclusive Magpie v2 runtime lock; stop any running instance first")?;

    // Startup crash recovery: move leftover `pay_claimed` -> `unknown_reconcile` and release abandoned pre-claim reservations
    let recovered = store.recover_incomplete_pay_claims()?;
    if recovered > 0 {
        tracing::warn!(
            recovered,
            "recovered incomplete pay_claimed rows to unknown_reconcile on startup"
        );
    }

    let discovery_client = DiscoveryClient::new(
        &config.feed.base_url,
        &config.feed.bearer_token,
        &config.feed.discovery_path,
    )?;
    let discovered = discovery_client
        .discover(&config.feed.search_allowlist)
        .await
        .context("Vinotify /discovery/v2 failed")?;
    store
        .verify_or_bind_account_fingerprint(&discovered.account_fingerprint)
        .context("account fingerprint verification failed (fail-closed)")?;

    let search_ids = discovered.search_ids();
    tracing::info!(
        searches = search_ids.len(),
        markets = ?registry.codes(),
        "account discovery verified and bound"
    );

    let chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
    if !matches!(store.count_unsettled_payments(), Ok(0)) {
        chrome.set_keep_open(true);
        tracing::warn!(
            "unsettled payments present (or unverified) on startup; buying locked until reconciled"
        );
    }
    let cdp = CdpClient::connect(&chrome.ws_url).await?;
    let mut cdp_disconnect_rx = cdp.subscribe_disconnect();

    let active_markets = discovered.active_markets();
    let tab_pool = WarmTabPool::new(
        cdp.clone(),
        &registry,
        config.browser.warm_pool_size.min(2),
        config.browser.block_heavy_media,
    );
    // Start disarmed with ZERO Vinted tabs opened automatically — warm 1 tab only when armed,
    // and never auto-respawn tabs closed by the user or while rate-limited.
    tab_pool.set_refill_paused(true);
    tab_pool.start_lifecycle_watcher().await;

    let executor: Arc<dyn ExecutionEngine> = if config.purchase.enable_direct_session {
        Arc::new(DirectSessionEngine::new(
            cdp.clone(),
            tab_pool.clone(),
            store.clone(),
        ))
    } else {
        Arc::new(
            CdpExecutionEngine::new(cdp.clone(), tab_pool.clone())
                .with_three_ds_action(config.browser.three_ds_action),
        )
    };

    let orch = Orchestrator::new(
        config.clone(),
        registry,
        compiled_rules,
        store.clone(),
        executor,
    );
    orch.bind_keep_chrome_open(chrome.keep_open_handle());
    orch.bind_config_path(opts.config_path.clone());
    orch.set_discovered_searches(discovered.searches.clone(), chrono::Utc::now());

    // Prune closed FastHold tabs immediately if the operator closes a Chrome checkout tab manually
    let orch_tab_watch = Arc::clone(&orch);
    let mut tab_events = cdp.subscribe_events();
    tokio::spawn(async move {
        loop {
            match tab_events.recv().await {
                Ok(ev) if ev.method == "Target.targetDestroyed" => {
                    if let Some(tid) = ev.params.get("targetId").and_then(|v| v.as_str()) {
                        orch_tab_watch.evict_held_target(tid);
                    }
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let allowed_rl_hosts: Vec<String> = orch
        .registry
        .profiles()
        .iter()
        .filter_map(|p| {
            url::Url::parse(&p.origin)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
        })
        .collect();
    let orch_rl = Arc::clone(&orch);
    let tab_pool_rl = tab_pool.clone();
    let _rl_monitor = spawn_rate_limit_monitor_for_hosts(
        cdp.clone(),
        allowed_rl_hosts,
        Arc::new(move |hit| {
            tab_pool_rl.set_refill_paused(true);
            let reason = if hit.envoy_rate_limited {
                "x-envoy-ratelimited"
            } else {
                "vinted_http_429"
            };
            orch_rl.record_vinted_rate_limit(hit.retry_after_secs, reason);
        }),
    );

    let (feed_tx, mut feed_rx) = tokio::sync::mpsc::channel::<FeedMessage>(512);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Keep warm-tab pool paused while disarmed, panicked, or in 429 cooldown; gently warm
    // at most 1 tab for the primary active market when the user clicks Arm.
    {
        let pool_ev = tab_pool.clone();
        let active_mkts = active_markets.clone();
        let mut ev_rx = orch.subscribe_telemetry();
        let mut ev_shut = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = ev_rx.recv() => {
                        match res {
                            Ok(ev) => match ev.kind.as_str() {
                                "armed" => {
                                    pool_ev.set_refill_paused(false);
                                    let p = pool_ev.clone();
                                    let mkts = active_mkts.clone();
                                    tokio::spawn(async move {
                                        p.warm_one_per_market(&mkts, 1).await;
                                    });
                                }
                                "disarmed" | "panic" | "rate_limit_cooldown" => {
                                    pool_ev.set_refill_paused(true);
                                }
                                _ => {}
                            },
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = ev_shut.changed() => {
                        if *ev_shut.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Bridge external desktop quit signal into the runtime shutdown channel.
    if let Some(ctrl) = &desktop_control {
        let mut ext_rx = ctrl.shutdown_receiver();
        let shut_ext = shutdown_tx.clone();
        let orch_ext = Arc::clone(&orch);
        tokio::spawn(async move {
            loop {
                if *ext_rx.borrow() {
                    orch_ext.trigger_panic("desktop_quit");
                    let _ = shut_ext.send(true);
                    break;
                }
                if ext_rx.changed().await.is_err() {
                    break;
                }
            }
        });
    }

    // Periodically reap expired FastHold auto-reserve tabs (always spawned so live limit updates take effect)
    {
        let orch_reap = Arc::clone(&orch);
        let mut shut_reap = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let reaped = orch_reap.reap_expired_holds().await;
                        if reaped > 0 {
                            tracing::info!(reaped, "auto-released expired FastHold checkout tab(s)");
                        }
                    }
                    _ = shut_reap.changed() => {
                        if *shut_reap.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // P0 DEDICATED CTRL+C WATCHER: runs concurrently even while a Pay attempt is in flight!
    let orch_ctrlc = Arc::clone(&orch);
    let shut_ctrlc = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::warn!("Ctrl+C received — triggering immediate Panic stop and shutdown");
            orch_ctrlc.trigger_panic("ctrl_c");
            let _ = shut_ctrlc.send(true);
        }
    });

    if config.feed.webhook_rx.enabled {
        let wh_addr = format!(
            "{}:{}",
            config.feed.webhook_rx.bind_host, config.feed.webhook_rx.port
        );
        let wh_state =
            WebhookRxState::new(config.feed.webhook_rx.shared_secret.clone(), feed_tx.clone());
        let wh_listener = TcpListener::bind(&wh_addr).await?;
        tracing::info!(addr = %wh_addr, "local Direct-to-Webhook receiver listening");
        tokio::spawn(async move {
            let _ = axum::serve(wh_listener, webhook_router(wh_state)).await;
        });
    }

    // Persist owner-only (0600) tokens across restarts so the browser's HttpOnly cookie stays unlocked
    // across restarts (pass `--rotate-tokens` to force fresh credentials).
    let env_ui_token = resolve_env_ui_token().context("invalid MAGPIE_UI_TOKEN")?;
    let env_mcp_token = resolve_env_mcp_token().context("invalid MAGPIE_MCP_TOKEN")?;
    let ui_token_path = resolve_ui_token_path(&config);
    let mcp_token_path = resolve_mcp_token_path(&config);

    let persisted_ui_token = load_or_create_secure_token_file(
        &ui_token_path,
        env_ui_token.as_deref(),
        opts.rotate_tokens,
    )
    .with_context(|| {
        format!(
            "failed to load or write 0600 UI token file {}",
            ui_token_path.display()
        )
    })?;

    let persisted_mcp_token = if config.ui.mcp_enabled {
        let mut tok = load_or_create_secure_token_file(
            &mcp_token_path,
            env_mcp_token.as_deref(),
            opts.rotate_tokens,
        )
        .with_context(|| {
            format!(
                "failed to load or write 0600 MCP token file {}",
                mcp_token_path.display()
            )
        })?;
        if tok == persisted_ui_token {
            tok = generate_random_token_hex();
            write_secure_token_file(&mcp_token_path, &tok).with_context(|| {
                format!(
                    "failed to write distinct 0600 MCP token file {}",
                    mcp_token_path.display()
                )
            })?;
        }
        Some(tok)
    } else {
        env_mcp_token
    };

    let ui_addr = format!("{}:{}", config.ui.bind_host, config.ui.port);
    let ui_listener = TcpListener::bind(&ui_addr).await?;
    let (ui_app, _ui_token, _mcp_token, ui_launch) = ui_router_with_launch(
        Arc::clone(&orch),
        Some(config.ui.port),
        Some(persisted_ui_token),
        persisted_mcp_token,
    );

    let ui_url = format_ui_url(&config.ui.bind_host, config.ui.port);
    tracing::info!(
        url = %ui_url,
        mcp_enabled = config.ui.mcp_enabled,
        ui_token_file = %ui_token_path.display(),
        mcp_token_file = %mcp_token_path.display(),
        "Control UI, Local API, and MCP listening (loopback-only, separate 0600 credentials)"
    );
    let mut ui_shut_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = axum::serve(ui_listener, ui_app)
            .with_graceful_shutdown(async move {
                loop {
                    if *ui_shut_rx.borrow() {
                        break;
                    }
                    if ui_shut_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    let launcher_dir = config
        .storage
        .db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    if let Some(ctrl) = &desktop_control {
        ctrl.set_runtime_ready(
            ui_url.clone(),
            ui_launch.clone(),
            Arc::clone(&orch),
            launcher_dir.clone(),
        );
        // Keep tray menu status synchronized with live orchestrator state changes.
        let ctrl_ev = ctrl.clone();
        let mut ev_rx = orch.subscribe_telemetry();
        let mut ev_shut = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = ev_rx.recv() => {
                        match res {
                            Ok(_) => ctrl_ev.refresh_status(),
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => ctrl_ev.refresh_status(),
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = ev_shut.changed() => {
                        if *ev_shut.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Optional 1-click browser launch (`--open` or desktop startup): writes an ephemeral 0600
    // redirect file carrying ONLY a single-use 60s launch code and removes it after 15s or on exit.
    struct ClearLauncherOnDrop(Arc<Mutex<Option<EphemeralLauncherGuard>>>);
    impl Drop for ClearLauncherOnDrop {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.0.lock() {
                let _ = slot.take();
            }
        }
    }
    let launcher_slot: Arc<Mutex<Option<EphemeralLauncherGuard>>> = Arc::new(Mutex::new(None));
    let _launcher_drop_guard = ClearLauncherOnDrop(Arc::clone(&launcher_slot));
    if opts.auto_open_ui && !browser_launch_suppressed() {
        let launch_code = ui_launch.mint_launch_code(60);
        match write_ephemeral_ui_launcher(&launcher_dir, &ui_url, &launch_code) {
            Ok(guard) => {
                let launch_path = guard.path().to_path_buf();
                if let Ok(mut slot) = launcher_slot.lock() {
                    *slot = Some(guard);
                }
                if let Err(e) = open_path_in_browser(&launch_path) {
                    tracing::warn!(error = %e, "could not open browser automatically");
                    println!("Could not open browser automatically ({e}). Open {ui_url} manually.");
                } else {
                    println!("Opened Control UI in your browser ({ui_url}).");
                }
                let slot_c = Arc::clone(&launcher_slot);
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                    if let Ok(mut slot) = slot_c.lock() {
                        let _ = slot.take();
                    }
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to create ephemeral UI launcher file");
            }
        }
    } else if !opts.auto_open_ui {
        println!("Magpie v2 running — Control UI: {ui_url}");
        println!("  Unlock token file : {}", ui_token_path.display());
        println!("  Tip: run with --open next time to open the Control UI unlocked in one step.");
    }
    if desktop_control.is_none() {
        println!("  Press Ctrl+C at any time for immediate Panic stop.");
    }

    // Direct synchronous fatal-error callback so AuthFailed / AccountFingerprintMismatch
    // immediately disarms even when `feed_tx` is completely full during PromptedPay waits (R2-P1-02).
    let _feed_tx_keepalive = feed_tx.clone();
    let orch_fatal = Arc::clone(&orch);
    let on_fatal: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |err| {
        orch_fatal.record_auth_error(err);
    });

    let initial_cursors = store.get_cursors().unwrap_or_default();
    let feed_cfg = config.feed.clone();
    tokio::spawn(run_feed_with_sync_and_fatal(
        feed_cfg.base_url,
        feed_cfg.bearer_token,
        feed_cfg.sse_path,
        feed_cfg.batch_path,
        feed_cfg.discovery_path,
        feed_cfg.search_allowlist,
        discovered.account_fingerprint,
        search_ids,
        initial_cursors,
        feed_cfg.long_poll_seconds,
        feed_cfg.discovery_refresh_seconds,
        feed_tx,
        Some(on_fatal),
        shutdown_rx.clone(),
    ));

    let multi_tab_sem = Arc::new(tokio::sync::Semaphore::new(
        config.browser.warm_pool_size.max(1),
    ));

    let mut feed_channel_open = true;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("shutdown signal received; exiting");
                    break;
                }
            }
            _ = cdp_disconnect_rx.changed() => {
                if *cdp_disconnect_rx.borrow() {
                    tracing::error!("CDP WebSocket disconnected; disarming and shutting down");
                    orch.disarm("cdp_disconnected");
                    let _ = shutdown_tx.send(true);
                    break;
                }
            }
            maybe_msg = feed_rx.recv(), if feed_channel_open => {
                match maybe_msg {
                    Some(FeedMessage::Event(ev)) => {
                        let (mode, epoch) = orch.current_mode_and_epoch();
                        let sid = ev.search_id.clone();
                        let seq = orch.begin_search_event(&sid);
                        if matches!(mode, ExecutionMode::OpenInstant | ExecutionMode::FastHold) {
                            let orch_c = Arc::clone(&orch);
                            let sem_c = Arc::clone(&multi_tab_sem);
                            tokio::spawn(async move {
                                let _permit = sem_c.acquire_owned().await;
                                let durable_ok = orch_c
                                    .handle_feed_message_with_mode(
                                        FeedMessage::Event(ev),
                                        Some((mode, epoch)),
                                    )
                                    .await;
                                orch_c.finish_search_event(&sid, seq, durable_ok);
                            });
                        } else {
                            let durable_ok = orch
                                .handle_feed_message_with_mode(
                                    FeedMessage::Event(ev),
                                    Some((mode, epoch)),
                                )
                                .await;
                            orch.finish_search_event(&sid, seq, durable_ok);
                        }
                    }
                    Some(msg) => orch.handle_feed_message(msg).await,
                    None => {
                        tracing::warn!("feed channel closed; keeping Control UI and Chrome open until manual shutdown");
                        feed_channel_open = false;
                    }
                }
            }
        }
    }

    Ok(())
}
