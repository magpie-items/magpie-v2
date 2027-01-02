//! Magpie v2 zero-CLI desktop app (`Magpie.app` on macOS, `Magpie.exe` on Windows).
//!
//! Runs the exact hardened Magpie runtime in-process behind a native menu-bar / system-tray
//! icon with zero terminal window and zero manual API token copying.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use clap::Parser;
use magpie_v2::config::default_desktop_config_path;
use magpie_v2::markets::TOOL_VERSION;
use magpie_v2::runtime::{
    run_desktop_lifecycle, try_activate_running_instance, DesktopControlHandle, RuntimeOptions,
};
use std::path::PathBuf;
use std::sync::Arc;
use tao::event::Event;
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder, TrayIconEvent};

#[derive(Parser, Debug)]
#[command(
    name = "magpie-desktop",
    version = TOOL_VERSION,
    about = "Magpie v2 desktop menu-bar and system-tray app"
)]
struct DesktopCli {
    /// Optional path to owner-only (0600) config.json (defaults to OS application data folder).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Select a named local Chrome profile defined in `browser.profiles`.
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Override loopback Chrome DevTools port (`127.0.0.1:<PORT>`, >= 1024).
    #[arg(long, value_name = "PORT")]
    cdp_port: Option<u16>,

    /// Override local Chrome `user-data-dir` path for this run.
    #[arg(long, value_name = "DIR")]
    user_data_dir: Option<PathBuf>,

    /// Force generation of fresh local API and MCP token files on startup.
    #[arg(long)]
    rotate_tokens: bool,
}

#[derive(Debug)]
enum UserEvent {
    Menu(MenuEvent),
    Tray(TrayIconEvent),
    StatusChanged(String),
    BackendExited(Option<String>),
}

/// Renders a crisp 32x32 monochrome (macOS template) or high-contrast RGBA Magpie icon.
fn build_tray_icon() -> Result<Icon, tray_icon::BadIcon> {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    #[cfg(target_os = "macos")]
    let (bg_r, bg_g, bg_b, bg_a, fg_r, fg_g, fg_b, fg_a) = (0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 255u8);
    #[cfg(not(target_os = "macos"))]
    let (bg_r, bg_g, bg_b, bg_a, fg_r, fg_g, fg_b, fg_a) =
        (10u8, 13u8, 18u8, 255u8, 255u8, 255u8, 255u8, 255u8);

    // Draw a crisp geometric 'M' monogram inside a rounded frame (macOS template draws solid black
    // foreground on transparent background so AppKit adapts automatically to light/dark menu bars).
    for y in 0..SIZE {
        for x in 0..SIZE {
            let idx = (y * SIZE + x) * 4;
            let xf = x as f32 + 0.5;
            let yf = y as f32 + 0.5;

            // Rounded outer badge bounds [2..30] with radius 6
            let in_rounded_box = |px: f32, py: f32, min_c: f32, max_c: f32, r: f32| -> bool {
                if px < min_c || px > max_c || py < min_c || py > max_c {
                    return false;
                }
                let cx = px.clamp(min_c + r, max_c - r);
                let cy = py.clamp(min_c + r, max_c - r);
                let dx = px - cx;
                let dy = py - cy;
                dx * dx + dy * dy <= r * r
            };

            let in_outer = in_rounded_box(xf, yf, 2.0, 30.0, 6.5);
            let in_inner = in_rounded_box(xf, yf, 4.6, 27.4, 4.2);

            // Stylized bold M inside [7.5..24.5] x [8..24]
            let in_left_stem = (8.0..=11.2).contains(&xf) && (8.5..=23.5).contains(&yf);
            let in_right_stem = (20.8..=24.0).contains(&xf) && (8.5..=23.5).contains(&yf);
            let diag_left = {
                // Line from (9.8, 9.5) to (16.0, 17.5)
                let t = ((xf - 9.8) / 6.2).clamp(0.0, 1.0);
                let ly = 9.5 + t * 8.0;
                (9.0..=16.4).contains(&xf) && (yf - ly).abs() <= 1.85
            };
            let diag_right = {
                // Line from (22.2, 9.5) to (16.0, 17.5)
                let t = ((22.2 - xf) / 6.2).clamp(0.0, 1.0);
                let ly = 9.5 + t * 8.0;
                (15.6..=23.0).contains(&xf) && (yf - ly).abs() <= 1.85
            };
            let is_m = in_left_stem || in_right_stem || diag_left || diag_right;

            #[cfg(target_os = "macos")]
            let is_fg = (in_outer && !in_inner) || is_m;
            #[cfg(not(target_os = "macos"))]
            let is_fg = is_m;

            if is_fg {
                rgba[idx] = fg_r;
                rgba[idx + 1] = fg_g;
                rgba[idx + 2] = fg_b;
                rgba[idx + 3] = fg_a;
            } else if in_outer {
                rgba[idx] = bg_r;
                rgba[idx + 1] = bg_g;
                rgba[idx + 2] = bg_b;
                rgba[idx + 3] = bg_a;
            }
        }
    }
    Icon::from_rgba(rgba, SIZE as u32, SIZE as u32)
}

fn init_desktop_logging(config_path: &std::path::Path) {
    let log_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::create_dir_all(&log_dir);
    let log_path = log_dir.join("magpie-desktop.log");

    // Best-effort owner-only (0600) log file for troubleshooting zero-terminal launches.
    let file_opt = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if std::fs::symlink_metadata(&log_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                None
            } else {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(&log_path)
                    .ok()
            }
        }
        #[cfg(not(unix))]
        {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .ok()
        }
    };

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("magpie_v2=info"));

    if let Some(file) = file_opt {
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .with_env_filter(filter)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .try_init();
    }
}

fn main() {
    let cli = DesktopCli::parse();
    let config_path = cli.config.unwrap_or_else(default_desktop_config_path);
    init_desktop_logging(&config_path);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("magpie-runtime")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "failed to create Tokio runtime");
            std::process::exit(1);
        }
    };

    // Single-instance check: if Magpie is already running, open the existing instance unlocked
    // in the browser and exit cleanly instead of colliding on the SQLite runtime lock.
    match rt.block_on(try_activate_running_instance(&config_path)) {
        Ok(true) => {
            tracing::info!("activated already-running Magpie instance in browser");
            return;
        }
        Ok(false) => {}
        Err(e) => {
            tracing::debug!(error = %e, "single-instance probe did not find a running instance");
        }
    }

    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    #[cfg(target_os = "macos")]
    {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
    }

    let menu_proxy = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(Arc::new(move |event| {
        let _ = menu_proxy.send_event(UserEvent::Menu(event));
    })));

    let tray_proxy = event_loop.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = tray_proxy.send_event(UserEvent::Tray(event));
    }));

    let status_item = MenuItem::new("Status: Starting...", false, None);
    let open_item = MenuItem::new("Open Magpie", true, None);
    let stop_item = MenuItem::new("Stop everything", true, None);
    let quit_item = MenuItem::new("Quit Magpie", true, None);

    let tray_menu = Menu::new();
    let _ = tray_menu.append(&status_item);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&open_item);
    let _ = tray_menu.append(&stop_item);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&quit_item);

    let icon = match build_tray_icon() {
        Ok(i) => i,
        Err(e) => {
            tracing::error!(error = %e, "failed to construct tray icon");
            std::process::exit(1);
        }
    };

    let mut tray_builder = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip(format!("Magpie v{TOOL_VERSION}"));
    #[cfg(target_os = "macos")]
    {
        tray_builder = tray_builder
            .with_icon_templated(icon)
            .with_menu_on_left_click(true);
    }
    #[cfg(not(target_os = "macos"))]
    {
        tray_builder = tray_builder.with_icon(icon);
    }

    let mut tray_icon = match tray_builder.build() {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::error!(error = %e, "failed to build system tray icon");
            std::process::exit(1);
        }
    };

    let status_proxy = event_loop.create_proxy();
    let launcher_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);

    let (control, _shut_rx) = DesktopControlHandle::new(
        launcher_dir,
        Some(Arc::new(move |text| {
            let _ = status_proxy.send_event(UserEvent::StatusChanged(text));
        })),
    );

    let runtime_opts = RuntimeOptions {
        config_path,
        profile: cli.profile,
        cdp_port: cli.cdp_port,
        user_data_dir: cli.user_data_dir,
        auto_open_ui: true,
        rotate_tokens: cli.rotate_tokens,
    };

    let exit_proxy = event_loop.create_proxy();
    let control_bg = control.clone();
    let rt_handle = std::thread::spawn(move || {
        let res = rt.block_on(run_desktop_lifecycle(runtime_opts, control_bg.clone()));
        match res {
            Ok(()) => {
                let _ = exit_proxy.send_event(UserEvent::BackendExited(None));
            }
            Err(e) => {
                let msg = format!("{e:#}");
                tracing::error!(error = %msg, "Magpie desktop runtime failed");
                control_bg.set_error(e.to_string());
                let _ = exit_proxy.send_event(UserEvent::BackendExited(Some(msg)));
            }
        }
        drop(rt);
    });
    let mut rt_thread = Some(rt_handle);

    let open_id = open_item.id().clone();
    let stop_id = stop_item.id().clone();
    let quit_id = quit_item.id().clone();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::UserEvent(UserEvent::StatusChanged(text)) => {
                status_item.set_text(text);
            }
            Event::UserEvent(UserEvent::Menu(menu_ev)) => {
                if menu_ev.id == open_id {
                    if let Err(e) = control.open_ui() {
                        tracing::warn!(error = %e, "could not open Magpie UI from tray menu");
                    }
                } else if menu_ev.id == stop_id {
                    control.trigger_panic("tray_menu_panic");
                    status_item.set_text("Status: Stopped");
                } else if menu_ev.id == quit_id {
                    control.request_shutdown();
                    if let Some(handle) = rt_thread.take() {
                        // Give the async runtime a brief window to flush and release the DB lock cleanly.
                        let _ = std::thread::spawn(move || {
                            let _ = handle.join();
                        });
                        std::thread::sleep(std::time::Duration::from_millis(250));
                    }
                    tray_icon.take();
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::Tray(tray_ev)) => {
                #[cfg(not(target_os = "macos"))]
                {
                    use tray_icon::{MouseButton, MouseButtonState};
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = tray_ev
                    {
                        let _ = control.open_ui();
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    let _ = tray_ev;
                }
            }
            Event::UserEvent(UserEvent::BackendExited(err_opt)) => {
                if let Some(err) = err_opt {
                    let short: String = err.chars().take(48).collect();
                    status_item.set_text(format!("Status: Error ({short})"));
                } else {
                    tray_icon.take();
                    *control_flow = ControlFlow::Exit;
                }
            }
            _ => {}
        }
    });
}
