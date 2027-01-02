//! Magpie v2 CLI entrypoint.
//!
//! Hardened startup & runtime lifecycle:
//! - Startup crash recovery (`store.recover_incomplete_pay_claims()` -> `unknown_reconcile`).
//! - Dedicated `ctrl_c()` panic watcher spawned BEFORE the main loop so Ctrl+C during an
//!   in-flight checkout immediately sets the `AtomicBool` panic stop & triggers shutdown.
//! - CDP disconnect monitor immediately disarms and cleanly shuts down if Chrome drops.
//! - Zero-DB `orch.current_mode_and_epoch()` passed into `handle_feed_message_with_mode`
//!   preventing `FastHold -> TurboAutoPay` concurrency races.

use anyhow::{bail, Context, Result};
use clap::Parser;
use magpie_v2::benchmark::{print_benchmark_table, run_synthetic_benchmark};
use magpie_v2::cdp::blocker::spawn_rate_limit_monitor_for_hosts;
use magpie_v2::cdp::client::{CdpClient, ChromeProcess};
use magpie_v2::cdp::direct_session::{run_doctor_capture, DirectSessionEngine};
use magpie_v2::cdp::executor::{run_doctor, CdpExecutionEngine};
use magpie_v2::cdp::probes::probe_fingerprint;
use magpie_v2::cdp::tab_pool::WarmTabPool;
use magpie_v2::cdp::ExecutionEngine;
use magpie_v2::config::{
    read_secure_token_file, resolve_env_mcp_token, resolve_env_ui_token, resolve_mcp_token_path,
    resolve_ui_token_path, write_secure_token_file, AppConfig, ExecutionMode,
};
use magpie_v2::engine::Orchestrator;
use magpie_v2::feed::batch::DiscoveryClient;
use magpie_v2::feed::webhook_rx::{webhook_router, WebhookRxState};
use magpie_v2::feed::{run_feed_with_sync_and_fatal, FeedMessage};
use magpie_v2::markets::{extract_listing_id, TOOL_VERSION};
use magpie_v2::mcp::run_mcp_stdio_bridge;
use magpie_v2::rules::CompiledEngine;
use magpie_v2::setup::{
    open_path_in_browser, render_mcp_client_config, resolve_absolute_path, run_interactive_setup,
    write_ephemeral_ui_launcher, EphemeralLauncherGuard, McpClientKind,
};
use magpie_v2::setup_ui::{run_browser_setup, SetupOutcome};
use magpie_v2::store::Store;
use magpie_v2::ui::ui_router_with_launch;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(
    name = "magpie-v2",
    version = TOOL_VERSION,
    about = "Ultra-low-latency Rust Vinted sniper & purchasing companion"
)]
struct Cli {
    /// Path to owner-only (0600) JSON configuration file.
    #[arg(long, default_value = "config.json")]
    config: PathBuf,

    /// Select a named local Chrome profile defined in `browser.profiles`.
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Override loopback Chrome DevTools port (`127.0.0.1:<PORT>`, >= 1024).
    #[arg(long, value_name = "PORT")]
    cdp_port: Option<u16>,

    /// Override local Chrome `user-data-dir` path for this run.
    #[arg(long, value_name = "DIR")]
    user_data_dir: Option<PathBuf>,

    /// Open the local browser GUI setup wizard (`127.0.0.1`) to create an owner-only (0600)
    /// `config.json`, optionally check your Vinotify token, sign in to Vinted, and run `doctor`.
    #[arg(long)]
    setup: bool,

    /// Run the terminal-only guided setup wizard instead of the browser GUI setup page.
    #[arg(long)]
    setup_cli: bool,

    /// Automatically open the unlocked Control UI in your browser on startup (uses a single-use
    /// 60-second launch code via an ephemeral 0600 redirect file; zero tokens on command lines).
    #[arg(long)]
    open: bool,

    /// Print ready-to-paste MCP client configuration (Claude, Cursor, Codex, or generic) and exit.
    #[arg(long)]
    print_mcp_config: bool,

    /// Target client format for `--print-mcp-config` (`generic`, `claude`, `cursor`, `codex`).
    #[arg(long, value_enum, default_value_t = McpClientKind::Generic)]
    mcp_client: McpClientKind,

    /// Validate config permissions, hard limits, profiles, markets, and rules, then exit.
    #[arg(long)]
    check_config: bool,

    /// Launch visible Chrome on a market origin so you can sign in to Vinted manually.
    #[arg(long, value_name = "MARKET", num_args = 0..=1, default_missing_value = "")]
    login: Option<String>,

    /// Run forced-practice live `doctor` check on a Vinted item URL (never clicks Pay).
    #[arg(long, value_name = "ITEM_URL")]
    doctor: Option<String>,

    /// Close Chrome immediately after `--doctor` completes (default keeps Chrome open until Enter).
    #[arg(long)]
    close: bool,

    /// Capture same-origin checkout API endpoints over CDP for a market (no cookies/secrets).
    #[arg(long, value_name = "MARKET")]
    doctor_capture: Option<String>,

    /// Duration in seconds for `--doctor-capture` recording window.
    #[arg(long, default_value_t = 30)]
    capture_seconds: u64,

    /// Run the built-in local synthetic latency benchmark (mock SSE + mock CDP).
    #[arg(long)]
    benchmark: bool,

    /// Number of events per mode in `--benchmark` (capped at 20 for TurboAutoPay daily count ceiling).
    #[arg(long, default_value_t = 20)]
    iterations: usize,

    /// Run as a loopback-only MCP stdio bridge forwarding JSON-RPC 2.0 stdin/stdout to a running daemon's `POST /mcp`.
    #[arg(long)]
    mcp_stdio: bool,

    /// Optional loopback MCP endpoint URL override for `--mcp-stdio` (defaults to `http://{ui.bind_host}:{ui.port}/mcp`).
    #[arg(long, value_name = "URL")]
    mcp_url: Option<String>,
}

/// Removes an owned token file on clean exit ONLY if its contents still match our token (R2-P2-10).
struct TokenFileGuard {
    path: PathBuf,
    expected_token: String,
}

impl Drop for TokenFileGuard {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if meta.file_type().is_file() {
                if let Ok(contents) = std::fs::read(&self.path) {
                    if contents == self.expected_token.as_bytes() {
                        let _ = std::fs::remove_file(&self.path);
                    }
                }
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("magpie_v2=info")),
        )
        .init();

    let cli = Cli::parse();

    if cli.print_mcp_config {
        let exe_path = std::env::current_exe()
            .map(|p| resolve_absolute_path(&p))
            .unwrap_or_else(|_| PathBuf::from("magpie-v2"));
        let cfg_path = resolve_absolute_path(&cli.config);
        println!(
            "{}",
            render_mcp_client_config(cli.mcp_client, &exe_path, &cfg_path)
        );
        return Ok(());
    }

    if cli.setup_cli {
        return run_interactive_setup(&cli.config, cli.cdp_port, cli.user_data_dir.clone()).await;
    }

    let mut auto_open_ui = cli.open;
    if cli.setup {
        match run_browser_setup(&cli.config, cli.cdp_port, cli.user_data_dir.clone()).await? {
            SetupOutcome::Exit => return Ok(()),
            SetupOutcome::StartRuntime => {
                auto_open_ui = true;
            }
        }
    }

    if cli.mcp_stdio {
        let env_token = resolve_env_mcp_token().context("invalid MAGPIE_MCP_TOKEN")?;
        let (mcp_url, token) = if let (Some(url), Some(tok)) = (cli.mcp_url.clone(), env_token.clone()) {
            (url, tok)
        } else {
            let config = AppConfig::load_from_path(&cli.config)
                .with_context(|| format!("failed to load config from {}", cli.config.display()))?;
            if !config.ui.mcp_enabled {
                bail!("ui.mcp_enabled is false in {}", cli.config.display());
            }
            let url = cli.mcp_url.unwrap_or_else(|| {
                let host = if config.ui.bind_host.contains(':')
                    && !config.ui.bind_host.starts_with('[')
                {
                    format!("[{}]", config.ui.bind_host)
                } else {
                    config.ui.bind_host.clone()
                };
                format!("http://{host}:{}/mcp", config.ui.port)
            });
            let tok = match env_token {
                Some(t) => t,
                None => {
                    let token_path = resolve_mcp_token_path(&config);
                    read_secure_token_file(&token_path).with_context(|| {
                        format!(
                            "failed to read scoped MCP token from {} (is the magpie-v2 daemon running?)",
                            token_path.display()
                        )
                    })?
                }
            };
            (url, tok)
        };
        return run_mcp_stdio_bridge(&mcp_url, &token).await;
    }

    if cli.benchmark {
        let fast_hold = run_synthetic_benchmark(ExecutionMode::FastHold, cli.iterations).await?;
        print_benchmark_table(&fast_hold);

        let pay_iters = cli.iterations.min(20);
        let turbo_pay = run_synthetic_benchmark(ExecutionMode::TurboAutoPay, pay_iters).await?;
        print_benchmark_table(&turbo_pay);
        return Ok(());
    }

    if let Ok(meta) = std::fs::symlink_metadata(&cli.config) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            bail!(
                "config path {} must be a regular non-symlink file",
                cli.config.display()
            );
        }
    }

    if !cli.config.exists() {
        if cli.check_config
            || cli.login.is_some()
            || cli.doctor.is_some()
            || cli.doctor_capture.is_some()
        {
            bail!(
                "config file {} not found; run 'magpie-v2 --setup' to create it",
                cli.config.display()
            );
        }
        match run_browser_setup(&cli.config, cli.cdp_port, cli.user_data_dir.clone()).await? {
            SetupOutcome::Exit => return Ok(()),
            SetupOutcome::StartRuntime => {
                auto_open_ui = true;
            }
        }
    }

    let mut config = AppConfig::load_from_path(&cli.config)
        .with_context(|| format!("failed to load config from {}", cli.config.display()))?;
    let active_profile = config
        .apply_profile_overrides(
            cli.profile.as_deref(),
            cli.cdp_port,
            cli.user_data_dir.clone(),
        )
        .context("failed to apply local browser profile / CDP overrides")?;
    let registry = config.build_market_registry()?;
    let compiled_rules =
        CompiledEngine::compile(&config.purchase, &config.feed.search_allowlist, &registry)?;

    if cli.check_config {
        println!(
            "OK: magpie-v2 v{} config valid (probe_fingerprint={})",
            TOOL_VERSION,
            probe_fingerprint()
        );
        println!("  profile      : {} (127.0.0.1:{}, dir={})", active_profile, config.browser.debug_port, config.browser.user_data_dir.display());
        println!("  markets      : {}", registry.codes().join(", "));
        println!("  mode         : {}", config.purchase.mode.as_str());
        println!(
            "  caps (minor) : item={}, checkout={}, daily={} (max {} orders, {}/hr)",
            config.purchase.max_item_price_minor,
            config.purchase.max_checkout_total_minor,
            config.purchase.max_daily_spend_minor,
            config.purchase.max_daily_count,
            config.purchase.max_hourly_checkouts
        );
        println!(
            "  3ds ux       : {:?}, audio_chime={}",
            config.browser.three_ds_action, config.ui.three_ds_audio_chime
        );
        println!(
            "  reselling    : export_enabled={} ({})",
            config.feed.enable_reselling_export, config.feed.reselling_import_path
        );
        println!("  ui bind      : http://{}:{}", config.ui.bind_host, config.ui.port);
        println!(
            "  local api    : token_file={}",
            resolve_ui_token_path(&config).display()
        );
        println!(
            "  local mcp    : enabled={}, allow_turbo_arm={}, mcp_token_file={}",
            config.ui.mcp_enabled,
            config.ui.mcp_allow_turbo_arm,
            resolve_mcp_token_path(&config).display()
        );
        return Ok(());
    }

    if let Some(market_arg) = cli.login {
        let profile = if market_arg.trim().is_empty() {
            registry
                .profiles()
                .first()
                .copied()
                .ok_or_else(|| anyhow::anyhow!("no markets configured"))?
        } else {
            registry
                .profile(&market_arg)
                .ok_or_else(|| anyhow::anyhow!("market {market_arg} is not bound in config"))?
        };
        let chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
        let cdp = CdpClient::connect(&chrome.ws_url).await?;
        let tid = cdp
            .create_target(&format!("{}/", profile.origin), false)
            .await?;
        let _ = cdp.activate_target(&tid).await;
        println!(
            "Opened {} in visible local Chrome (profile='{}', dir={}).",
            profile.origin,
            active_profile,
            config.browser.user_data_dir.display()
        );
        println!("Sign in to Vinted and verify your delivery address and card in Chrome.");
        print!("Press Enter here when finished to close Chrome cleanly (or Ctrl+C to leave Chrome open): ");
        let _ = std::io::stdout().flush();
        let enter_task = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        });
        tokio::select! {
            _ = enter_task => {}
            _ = tokio::signal::ctrl_c() => {
                chrome.set_keep_open(true);
                println!("\nLeaving Chrome open.");
            }
        }
        return Ok(());
    }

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

    if let Some(item_url) = cli.doctor {
        let unsettled = store.count_unsettled_payments()?;
        if unsettled > 0 {
            bail!(
                "refusing --doctor while {unsettled} unsettled payment(s) need reconciliation in the Control UI"
            );
        }
        let profile = registry.profile_for_url(&item_url).ok_or_else(|| {
            anyhow::anyhow!(
                "URL does not match any bound market origin ({})",
                registry.origins().join(", ")
            )
        })?;
        let item_id = extract_listing_id(&item_url)
            .ok_or_else(|| anyhow::anyhow!("URL must be a direct Vinted /items/<id> link"))?;

        let chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
        let cdp = CdpClient::connect(&chrome.ws_url).await?;
        let report = run_doctor(
            &cdp,
            profile,
            &item_url,
            &item_id,
            config.browser.nav_timeout_ms,
        )
        .await;

        println!("=== Doctor Report [market={}, profile={}] ===", report.market, active_profile);
        for step in &report.steps {
            println!(
                "  [{}] ({}) {}: {}",
                if step.ok { "OK" } else { "FAIL" },
                step.scope,
                step.id,
                step.detail
            );
        }
        if !report.facts.is_empty() {
            println!("--- Observed Checkout Facts (digits masked) ---");
            for (k, v) in &report.facts {
                println!("  {k:<22}: {v}");
            }
        }
        if let Some(pass) = &report.pass {
            let doctor_key = config.doctor_profile_key();
            store.record_doctor_pass_for_profile(&doctor_key, pass)?;
            println!(
                "Saved doctor proof [profile={}, key={}]: hold_passed={}, pay_passed={}, labels_hash={}, probe={}",
                active_profile, doctor_key, pass.hold_passed, pass.pay_passed, pass.labels_hash, pass.probe_fingerprint
            );
        }
        if !cli.close {
            print!("Inspect Chrome, then press Enter to close Chrome (or Ctrl+C to leave it open): ");
            let _ = std::io::stdout().flush();
            let enter_task = tokio::task::spawn_blocking(|| {
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
            });
            tokio::select! {
                _ = enter_task => {}
                _ = tokio::signal::ctrl_c() => {
                    chrome.set_keep_open(true);
                    println!("\nLeaving Chrome open.");
                }
            }
        }
        if !report.hold_passed {
            bail!("doctor hold checks failed");
        }
        return Ok(());
    }

    if let Some(market_code) = cli.doctor_capture {
        let profile = registry
            .profile(&market_code)
            .ok_or_else(|| anyhow::anyhow!("market {market_code} is not bound in config"))?;
        let _chrome = ChromeProcess::connect_or_launch(&config.browser).await?;
        let cdp = CdpClient::connect(&_chrome.ws_url).await?;
        let tid = cdp
            .create_target(&format!("{}/", profile.origin), false)
            .await?;
        let sid = cdp.attach_to_target(&tid).await?;
        let _ = cdp
            .send_command("Network.enable", serde_json::json!({}), Some(&sid))
            .await;
        println!(
            "Recording same-origin Vinted API calls on {} for {}s. Walk a listing -> checkout in Chrome (do NOT click Pay)...",
            profile.origin, cli.capture_seconds
        );
        let captured = run_doctor_capture(&cdp, profile, cli.capture_seconds).await;
        println!("{}", serde_json::to_string_pretty(&captured)?);
        return Ok(());
    }

    // Normal runtime startup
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
        tracing::warn!("unsettled payments present (or unverified) on startup; buying locked until reconciled");
    }
    let cdp = CdpClient::connect(&chrome.ws_url).await?;
    let mut cdp_disconnect_rx = cdp.subscribe_disconnect();

    let active_markets = discovered.active_markets();
    let tab_pool = WarmTabPool::new(
        cdp.clone(),
        &registry,
        config.browser.warm_pool_size,
        config.browser.block_heavy_media,
    );
    tab_pool.warm_markets(&active_markets).await;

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
    orch.bind_config_path(cli.config.clone());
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
    let _rl_monitor = spawn_rate_limit_monitor_for_hosts(
        cdp.clone(),
        allowed_rl_hosts,
        Arc::new(move |hit| {
            let reason = if hit.envoy_rate_limited {
                "x-envoy-ratelimited"
            } else {
                "vinted_http_429"
            };
            orch_rl.record_vinted_rate_limit(hit.retry_after_secs, reason);
        }),
    );

    let (feed_tx, mut feed_rx) = tokio::sync::mpsc::channel::<FeedMessage>(512);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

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

    let env_ui_token = resolve_env_ui_token().context("invalid MAGPIE_UI_TOKEN")?;
    let env_mcp_token = resolve_env_mcp_token().context("invalid MAGPIE_MCP_TOKEN")?;
    let ui_addr = format!("{}:{}", config.ui.bind_host, config.ui.port);
    let ui_listener = TcpListener::bind(&ui_addr).await?;
    let (ui_app, ui_token, mcp_token, ui_launch) = ui_router_with_launch(
        Arc::clone(&orch),
        Some(config.ui.port),
        env_ui_token,
        env_mcp_token,
    );
    let ui_token_path = resolve_ui_token_path(&config);
    write_secure_token_file(&ui_token_path, &ui_token)
        .with_context(|| format!("failed to write 0600 UI token file {}", ui_token_path.display()))?;
    let _ui_token_guard = TokenFileGuard {
        path: ui_token_path.clone(),
        expected_token: ui_token,
    };
    let mcp_token_path = resolve_mcp_token_path(&config);
    let _mcp_token_guard = if config.ui.mcp_enabled {
        write_secure_token_file(&mcp_token_path, &mcp_token).with_context(|| {
            format!(
                "failed to write 0600 MCP token file {}",
                mcp_token_path.display()
            )
        })?;
        Some(TokenFileGuard {
            path: mcp_token_path.clone(),
            expected_token: mcp_token,
        })
    } else {
        None
    };
    let ui_url = {
        let host = if config.ui.bind_host.contains(':') && !config.ui.bind_host.starts_with('[') {
            format!("[{}]", config.ui.bind_host)
        } else {
            config.ui.bind_host.clone()
        };
        format!("http://{host}:{}", config.ui.port)
    };
    tracing::info!(
        url = %ui_url,
        mcp_enabled = config.ui.mcp_enabled,
        ui_token_file = %ui_token_path.display(),
        mcp_token_file = %mcp_token_path.display(),
        "Control UI, Local API, and MCP listening (loopback-only, separate 0600 credentials)"
    );
    tokio::spawn(async move {
        let _ = axum::serve(ui_listener, ui_app).await;
    });

    // Optional 1-click browser launch (`--open`): writes an ephemeral 0600 redirect file carrying
    // ONLY a single-use 60s launch code (never puts `ui_token` in argv or GET / HTML) and removes
    // the file after 15s or on daemon exit.
    struct ClearLauncherOnDrop(Arc<std::sync::Mutex<Option<EphemeralLauncherGuard>>>);
    impl Drop for ClearLauncherOnDrop {
        fn drop(&mut self) {
            if let Ok(mut slot) = self.0.lock() {
                let _ = slot.take();
            }
        }
    }
    let launcher_slot: Arc<std::sync::Mutex<Option<EphemeralLauncherGuard>>> =
        Arc::new(std::sync::Mutex::new(None));
    let _launcher_drop_guard = ClearLauncherOnDrop(Arc::clone(&launcher_slot));
    if auto_open_ui {
        let launch_code = ui_launch.mint_launch_code(60);
        let launcher_dir = config
            .storage
            .db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        match write_ephemeral_ui_launcher(launcher_dir, &ui_url, &launch_code) {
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
    } else {
        println!("Magpie v2 running — Control UI: {ui_url}");
        println!("  Unlock token file : {}", ui_token_path.display());
        println!("  Tip: run with --open next time to open the Control UI unlocked in one step.");
    }
    println!("  Press Ctrl+C at any time for immediate Panic stop.");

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
                        // Zero-DB snapshot of (mode, arm_epoch) pinned into the execution task.
                        // Track durable persistence on BOTH concurrent and serial paths (P2-06 / R2-P2-04).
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
                        // Never exit or close Chrome if feed stream closes — wait for explicit shutdown/Ctrl+C!
                        tracing::warn!("feed channel closed; keeping Control UI and Chrome open until manual shutdown");
                        feed_channel_open = false;
                    }
                }
            }
        }
    }

    Ok(())
}
