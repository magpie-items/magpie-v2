//! Raw Rust Chrome DevTools Protocol (CDP) WebSocket client with concurrent
//! request-ID multiplexing, instant disconnect signaling, and visible-only local Chrome launching.
//!
//! Security invariants:
//! - Loopback debug port (`127.0.0.1`) ONLY.
//! - Dedicated `user-data-dir` ONLY.
//! - NEVER headless (`--headless` is never passed).
//! - NEVER invokes `Network.getCookies`, `Storage.*`, or reads card inputs.

use crate::config::BrowserConfig;
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::time::{timeout, Duration};
use tokio_tungstenite::tungstenite::Message;
use url::Url;

#[derive(Debug, Error)]
pub enum CdpError {
    #[error("websocket connect failed: {0}")]
    Connect(String),
    #[error("websocket closed")]
    Closed,
    #[error("cdp timeout waiting for {method}")]
    Timeout { method: String },
    #[error("cdp protocol error ({code}): {message}")]
    Protocol { code: i64, message: String },
    #[error("cdp js exception: {0}")]
    JsException(String),
    #[error("cdp response decode failed: {0}")]
    Decode(String),
    #[error("chrome launch failed: {0}")]
    Launch(String),
}

#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub method: String,
    pub session_id: Option<String>,
    pub params: Value,
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, CdpError>>>>>;

fn mark_disconnected(
    closed: &AtomicBool,
    disconnect_tx: &watch::Sender<bool>,
    pending: &PendingMap,
) {
    closed.store(true, Ordering::Release);
    let _ = disconnect_tx.send(true);
    if let Ok(mut map) = pending.lock() {
        for (_, tx) in map.drain() {
            let _ = tx.send(Err(CdpError::Closed));
        }
    }
}

/// Multiplexed CDP connection supporting concurrent sessions, event subscribers,
/// and instant disconnect notification.
#[derive(Clone)]
pub struct CdpClient {
    next_id: Arc<AtomicU64>,
    outbound_tx: mpsc::Sender<String>,
    pending: PendingMap,
    events_tx: broadcast::Sender<CdpEvent>,
    closed: Arc<AtomicBool>,
    disconnect_rx: watch::Receiver<bool>,
    command_timeout: Duration,
}

impl CdpClient {
    pub async fn connect(ws_url: &str) -> Result<Self, CdpError> {
        let (ws_stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .map_err(|e| CdpError::Connect(e.to_string()))?;

        let (mut ws_sink, mut ws_read) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<String>(512);
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel::<CdpEvent>(1024);
        let closed = Arc::new(AtomicBool::new(false));
        let (disconnect_tx, disconnect_rx) = watch::channel(false);

        // Writer task
        let closed_writer = Arc::clone(&closed);
        let pending_writer = Arc::clone(&pending);
        let disc_writer = disconnect_tx.clone();
        tokio::spawn(async move {
            while let Some(msg) = outbound_rx.recv().await {
                if ws_sink.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
            let _ = ws_sink.close().await;
            mark_disconnected(&closed_writer, &disc_writer, &pending_writer);
        });

        // Reader / demux task
        let pending_reader = Arc::clone(&pending);
        let events_reader = events_tx.clone();
        let closed_reader = Arc::clone(&closed);
        let disc_reader = disconnect_tx;
        tokio::spawn(async move {
            while let Some(frame) = ws_read.next().await {
                let Ok(msg) = frame else {
                    break;
                };
                let text = match msg {
                    Message::Text(t) => t.to_string(),
                    Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
                    Message::Close(_) => break,
                    _ => continue,
                };
                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if let Some(id) = val.get("id").and_then(|v| v.as_u64()) {
                    let tx_opt = pending_reader
                        .lock()
                        .ok()
                        .and_then(|mut map| map.remove(&id));
                    if let Some(tx) = tx_opt {
                        if let Some(err) = val.get("error") {
                            let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
                            let message = err
                                .get("message")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown cdp error")
                                .to_string();
                            let _ = tx.send(Err(CdpError::Protocol { code, message }));
                        } else {
                            let result = val.get("result").cloned().unwrap_or(Value::Null);
                            let _ = tx.send(Ok(result));
                        }
                    }
                } else if let Some(method) = val.get("method").and_then(|v| v.as_str()) {
                    let session_id = val
                        .get("sessionId")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                    let params = val.get("params").cloned().unwrap_or(Value::Null);
                    let _ = events_reader.send(CdpEvent {
                        method: method.to_string(),
                        session_id,
                        params,
                    });
                }
            }
            mark_disconnected(&closed_reader, &disc_reader, &pending_reader);
        });

        Ok(Self {
            next_id: Arc::new(AtomicU64::new(1)),
            outbound_tx,
            pending,
            events_tx,
            closed,
            disconnect_rx,
            command_timeout: Duration::from_secs(10),
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn subscribe_disconnect(&self) -> watch::Receiver<bool> {
        self.disconnect_rx.clone()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    pub async fn send_command(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, CdpError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CdpError::Closed);
        }
        // Guardrail: never allow cookie or storage extraction methods.
        if method.starts_with("Network.getCookies")
            || method.starts_with("Network.getAllCookies")
            || method.starts_with("Storage.getCookies")
            || method.starts_with("DOMStorage.")
        {
            return Err(CdpError::Protocol {
                code: -32099,
                message: format!("blocked sensitive CDP method: {method}"),
            });
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut req = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            req["sessionId"] = Value::String(sid.to_string());
        }

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending.lock().map_err(|_| CdpError::Closed)?;
            if self.closed.load(Ordering::Acquire) {
                return Err(CdpError::Closed);
            }
            guard.insert(id, tx);
        }

        if self.outbound_tx.send(req.to_string()).await.is_err() {
            if let Ok(mut guard) = self.pending.lock() {
                guard.remove(&id);
            }
            return Err(CdpError::Closed);
        }

        match timeout(self.command_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(CdpError::Closed),
            Err(_) => {
                if let Ok(mut guard) = self.pending.lock() {
                    guard.remove(&id);
                }
                Err(CdpError::Timeout {
                    method: method.to_string(),
                })
            }
        }
    }

    pub async fn set_discover_targets(&self, discover: bool) -> Result<(), CdpError> {
        let _ = self
            .send_command("Target.setDiscoverTargets", json!({ "discover": discover }), None)
            .await?;
        Ok(())
    }

    pub async fn create_target(&self, url: &str, background: bool) -> Result<String, CdpError> {
        let params = if background {
            json!({ "url": url, "background": true })
        } else {
            json!({ "url": url })
        };
        let res = self.send_command("Target.createTarget", params, None).await?;
        res.get("targetId")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| CdpError::Decode("missing targetId".to_string()))
    }

    pub async fn create_window_target(&self, url: &str) -> Result<String, CdpError> {
        let res = self
            .send_command(
                "Target.createTarget",
                json!({ "url": url, "newWindow": true }),
                None,
            )
            .await?;
        res.get("targetId")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| CdpError::Decode("missing targetId".to_string()))
    }

    pub async fn attach_to_target(&self, target_id: &str) -> Result<String, CdpError> {
        let res = self
            .send_command(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                None,
            )
            .await?;
        res.get("sessionId")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| CdpError::Decode("missing sessionId".to_string()))
    }

    pub async fn activate_target(&self, target_id: &str) -> Result<(), CdpError> {
        let _ = self
            .send_command("Target.activateTarget", json!({ "targetId": target_id }), None)
            .await?;
        Ok(())
    }

    pub async fn close_target(&self, target_id: &str) -> Result<(), CdpError> {
        let _ = self
            .send_command("Target.closeTarget", json!({ "targetId": target_id }), None)
            .await?;
        Ok(())
    }

    pub async fn enable_page(&self, session_id: &str) -> Result<(), CdpError> {
        let _ = self
            .send_command("Page.enable", json!({}), Some(session_id))
            .await?;
        Ok(())
    }

    pub async fn navigate(&self, session_id: &str, url: &str) -> Result<Value, CdpError> {
        self.send_command("Page.navigate", json!({ "url": url }), Some(session_id))
            .await
    }

    pub async fn evaluate_json<T: DeserializeOwned>(
        &self,
        session_id: &str,
        expression: &str,
        await_promise: bool,
    ) -> Result<T, CdpError> {
        let res = self
            .send_command(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": await_promise,
                }),
                Some(session_id),
            )
            .await?;

        if let Some(exc) = res.get("exceptionDetails") {
            let text = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("js evaluation threw exception");
            return Err(CdpError::JsException(text.to_string()));
        }

        let value = res
            .pointer("/result/value")
            .cloned()
            .ok_or_else(|| CdpError::Decode("missing result.value in Runtime.evaluate".to_string()))?;

        serde_json::from_value(value).map_err(|e| CdpError::Decode(e.to_string()))
    }

    /// Positions the mouse pointer at `(x, y)` BEFORE final checkout verification & CAS.
    pub async fn move_mouse(&self, session_id: &str, x: f64, y: f64) -> Result<(), CdpError> {
        self.send_command(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseMoved",
                "x": x,
                "y": y,
                "button": "none",
                "clickCount": 0,
            }),
            Some(session_id),
        )
        .await?;
        Ok(())
    }

    /// Dispatches `mousePressed` + `mouseReleased` immediately after atomic CAS + final panic check.
    pub async fn press_and_release_click(
        &self,
        session_id: &str,
        x: f64,
        y: f64,
    ) -> Result<(), CdpError> {
        self.send_command(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": x,
                "y": y,
                "button": "left",
                "clickCount": 1,
            }),
            Some(session_id),
        )
        .await?;
        self.send_command(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseReleased",
                "x": x,
                "y": y,
                "button": "left",
                "clickCount": 1,
            }),
            Some(session_id),
        )
        .await?;
        Ok(())
    }

    pub async fn dispatch_click(&self, session_id: &str, x: f64, y: f64) -> Result<(), CdpError> {
        self.move_mouse(session_id, x, y).await?;
        self.press_and_release_click(session_id, x, y).await
    }
}

/// Manages a visible local Chrome process bound strictly to `127.0.0.1` with its own profile dir.
pub struct ChromeProcess {
    child: Option<Child>,
    keep_open_on_drop: Arc<AtomicBool>,
    pub ws_url: String,
    pub debug_port: u16,
}

impl ChromeProcess {
    /// Returns a shared handle that lets runtime safety guards keep Chrome open on exit
    /// (for example, when a bank 3DS verification or unsettled payment tab is open).
    pub fn keep_open_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.keep_open_on_drop)
    }

    pub fn set_keep_open(&self, keep: bool) {
        self.keep_open_on_drop.store(keep, Ordering::Release);
    }
}

impl Drop for ChromeProcess {
    fn drop(&mut self) {
        if self.keep_open_on_drop.load(Ordering::Acquire) {
            // Deliberately detach without killing Chrome so open 3DS/checkout/login tabs remain usable.
            let _ = self.child.take();
            return;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn detect_chrome_binary(configured: Option<&str>) -> Option<String> {
    if let Some(path) = configured {
        if Path::new(path).exists() {
            return Some(path.to_string());
        }
    }
    #[cfg(windows)]
    {
        let mut win_candidates: Vec<String> = Vec::new();
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                win_candidates.push(format!(r"{base}\Google\Chrome\Application\chrome.exe"));
                win_candidates.push(format!(r"{base}\Microsoft\Edge\Application\msedge.exe"));
                win_candidates.push(format!(
                    r"{base}\BraveSoftware\Brave-Browser\Application\brave.exe"
                ));
            }
        }
        for c in win_candidates {
            if Path::new(&c).exists() {
                return Some(c);
            }
        }
    }
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/microsoft-edge",
    ];
    for c in candidates {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

async fn fetch_debugger_ws_url(port: u16) -> Result<String, CdpError> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| CdpError::Connect(e.to_string()))?;
    let url = format!("http://127.0.0.1:{port}/json/version");
    let resp: Value = http
        .get(&url)
        .send()
        .await
        .map_err(|e| CdpError::Connect(e.to_string()))?
        .json()
        .await
        .map_err(|e| CdpError::Decode(e.to_string()))?;
    if resp
        .get("Browser")
        .and_then(|v| v.as_str())
        .is_some_and(|b| b.to_ascii_lowercase().contains("headless"))
    {
        return Err(CdpError::Connect(
            "refusing to attach to headless Chrome; Magpie requires visible Chrome".to_string(),
        ));
    }
    resp.get("webSocketDebuggerUrl")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| CdpError::Decode("missing webSocketDebuggerUrl".to_string()))
}

fn is_valid_devtools_browser_path(path: &str) -> bool {
    let Some(guid) = path.strip_prefix("/devtools/browser/") else {
        return false;
    };
    !guid.is_empty()
        && guid.len() <= 128
        && guid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_loopback_debugger_ws_url(ws_url: &str, expected_port: u16) -> Result<String, CdpError> {
    if ws_url.contains("..") || ws_url.contains('%') {
        return Err(CdpError::Connect(format!(
            "refusing untrusted Chrome debugger URL on 127.0.0.1:{expected_port}"
        )));
    }
    let parsed = Url::parse(ws_url).map_err(|_| {
        CdpError::Connect(format!(
            "refusing invalid Chrome debugger URL on 127.0.0.1:{expected_port}"
        ))
    })?;
    let host_is_loopback = parsed
        .host_str()
        .map(|h| {
            let unbracketed = h.trim_start_matches('[').trim_end_matches(']');
            unbracketed.eq_ignore_ascii_case("localhost")
                || unbracketed
                    .parse::<std::net::IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
        })
        .unwrap_or(false);
    let path = parsed.path();
    let valid = parsed.scheme() == "ws"
        && host_is_loopback
        && parsed.port() == Some(expected_port)
        && is_valid_devtools_browser_path(path)
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.query().is_none()
        && parsed.fragment().is_none();
    if !valid {
        return Err(CdpError::Connect(format!(
            "refusing untrusted Chrome debugger URL on 127.0.0.1:{expected_port}"
        )));
    }
    Ok(path.to_string())
}

/// Strips trailing `/` and `/.` components so POSIX `lstat()` (`symlink_metadata`) checks
/// the directory entry itself rather than dereferencing a symlinked directory (R2-P1-07).
fn strip_trailing_dir_dot_and_slashes(dir: &Path) -> std::path::PathBuf {
    let mut out = std::path::PathBuf::new();
    for comp in dir.components() {
        out.push(comp.as_os_str());
    }
    out
}

fn ensure_non_symlink_dir(dir: &Path, context_label: &str) -> Result<std::path::PathBuf, CdpError> {
    let normalized = strip_trailing_dir_dot_and_slashes(dir);
    let dir_meta = std::fs::symlink_metadata(&normalized).map_err(|e| {
        CdpError::Connect(format!(
            "{context_label}: profile dir {} unavailable ({e})",
            dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(CdpError::Connect(format!(
            "{context_label}: profile dir {} must be a regular non-symlink directory",
            dir.display()
        )));
    }
    Ok(normalized)
}

/// Verifies that an already-running Chrome instance on `cfg.debug_port` actually owns
/// `cfg.user_data_dir` by matching a non-symlink regular `<user_data_dir>/DevToolsActivePort`
/// AND strictly verifying the WebSocket URL's scheme, loopback host, exact port, and GUID path (R2-P1-07).
pub fn verify_existing_chrome_profile(cfg: &BrowserConfig, ws_url: &str) -> Result<(), CdpError> {
    let profile_dir = ensure_non_symlink_dir(
        &cfg.user_data_dir,
        &format!("refusing to attach to existing Chrome on 127.0.0.1:{}", cfg.debug_port),
    )?;
    let port_file = profile_dir.join("DevToolsActivePort");
    let file_meta = std::fs::symlink_metadata(&port_file).map_err(|_| {
        CdpError::Connect(format!(
            "refusing to attach to existing Chrome on 127.0.0.1:{}: {} missing (profile mismatch)",
            cfg.debug_port,
            port_file.display()
        ))
    })?;
    if file_meta.file_type().is_symlink() || !file_meta.file_type().is_file() {
        return Err(CdpError::Connect(format!(
            "refusing to attach to existing Chrome on 127.0.0.1:{}: {} must be a regular non-symlink file",
            cfg.debug_port,
            port_file.display()
        )));
    }
    let content = std::fs::read_to_string(&port_file).map_err(|_| {
        CdpError::Connect(format!(
            "refusing to attach to existing Chrome on 127.0.0.1:{}: {} unreadable",
            cfg.debug_port,
            port_file.display()
        ))
    })?;
    let mut lines = content.lines().map(str::trim).filter(|l| !l.is_empty());
    let file_port = lines.next().unwrap_or("");
    let file_ws_path = lines.next().unwrap_or("");
    let parsed_path = validate_loopback_debugger_ws_url(ws_url, cfg.debug_port)?;
    if file_port != cfg.debug_port.to_string()
        || !is_valid_devtools_browser_path(file_ws_path)
        || parsed_path != file_ws_path
    {
        return Err(CdpError::Connect(format!(
            "refusing to attach to existing Chrome on 127.0.0.1:{}: DevToolsActivePort in {} does not match debugger session",
            cfg.debug_port,
            cfg.user_data_dir.display()
        )));
    }
    Ok(())
}

fn write_verified_active_port_file(
    user_data_dir: &Path,
    port_file: &Path,
    port: u16,
    ws_path: &str,
) -> Result<(), CdpError> {
    let normalized_dir = ensure_non_symlink_dir(
        user_data_dir,
        "refusing to persist DevToolsActivePort",
    )
    .map_err(|e| CdpError::Launch(e.to_string()))?;
    if let Ok(meta) = std::fs::symlink_metadata(port_file) {
        if meta.file_type().is_symlink() || meta.file_type().is_dir() {
            return Err(CdpError::Launch(format!(
                "refusing to overwrite non-regular {}",
                port_file.display()
            )));
        }
    }
    let tmp_path = normalized_dir.join(format!(".DevToolsActivePort-{}.tmp", uuid::Uuid::new_v4()));
    let body = format!("{port}\n{ws_path}\n");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| CdpError::Launch(format!("create {}: {e}", tmp_path.display())))?;
        if let Err(e) = f.write_all(body.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CdpError::Launch(format!("write {}: {e}", tmp_path.display())));
        }
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| CdpError::Launch(format!("create {}: {e}", tmp_path.display())))?;
        if let Err(e) = f.write_all(body.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CdpError::Launch(format!("write {}: {e}", tmp_path.display())));
        }
    }
    if let Err(e) = std::fs::rename(&tmp_path, port_file) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CdpError::Launch(format!(
            "persist {}: {e}",
            port_file.display()
        )));
    }
    Ok(())
}

impl ChromeProcess {
    pub async fn connect_or_launch(cfg: &BrowserConfig) -> Result<Self, CdpError> {
        if let Ok(ws_url) = fetch_debugger_ws_url(cfg.debug_port).await {
            verify_existing_chrome_profile(cfg, &ws_url)?;
            tracing::info!(
                port = cfg.debug_port,
                user_data_dir = %cfg.user_data_dir.display(),
                "connected to verified existing loopback Chrome profile"
            );
            return Ok(Self {
                child: None,
                keep_open_on_drop: Arc::new(AtomicBool::new(false)),
                ws_url,
                debug_port: cfg.debug_port,
            });
        }

        let bin = if let Some(configured) = cfg.chrome_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let p = Path::new(configured);
            match std::fs::metadata(p) {
                Ok(m) if m.is_file() => configured.to_string(),
                _ => {
                    return Err(CdpError::Launch(format!(
                        "configured browser.chrome_path does not exist or is not a file: {configured}"
                    )));
                }
            }
        } else {
            detect_chrome_binary(None).ok_or_else(|| {
                CdpError::Launch(
                    "Chrome/Chromium binary not found; set browser.chrome_path or MAGPIE_CHROME_PATH"
                        .to_string(),
                )
            })?
        };

        let normalized_user_data_dir = strip_trailing_dir_dot_and_slashes(&cfg.user_data_dir);
        if let Ok(meta) = std::fs::symlink_metadata(&normalized_user_data_dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(CdpError::Launch(format!(
                    "refusing launch: browser user_data_dir {} must be a regular non-symlink directory",
                    cfg.user_data_dir.display()
                )));
            }
        }
        std::fs::create_dir_all(&normalized_user_data_dir).map_err(|e| {
            CdpError::Launch(format!(
                "cannot create browser user_data_dir {}: {e}",
                cfg.user_data_dir.display()
            ))
        })?;
        ensure_non_symlink_dir(&normalized_user_data_dir, "refusing launch")
            .map_err(|e| CdpError::Launch(e.to_string()))?;
        // Fail closed if a stale DevToolsActivePort exists and CANNOT be removed before spawn!
        let port_file = normalized_user_data_dir.join("DevToolsActivePort");
        match std::fs::remove_file(&port_file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CdpError::Launch(format!(
                    "refusing launch: cannot remove stale {}: {e}",
                    port_file.display()
                )));
            }
        }

        // Visible window only — NEVER pass --headless!
        // Pipe stderr so we verify `DevTools listening on ws://...` directly from our own child
        // (Chromium/Chrome 159 does NOT write DevToolsActivePort for fixed --remote-debugging-port!).
        let mut child = Command::new(&bin)
            .arg("--remote-debugging-address=127.0.0.1")
            .arg(format!("--remote-debugging-port={}", cfg.debug_port))
            .arg(format!("--user-data-dir={}", cfg.user_data_dir.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--hide-crash-restore-bubble")
            .arg("--disable-background-timer-throttling")
            .arg("--disable-renderer-backgrounding")
            .arg("--window-size=1280,920")
            .arg("about:blank")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| CdpError::Launch(format!("spawn {bin}: {e}")))?;

        let stderr_ws_url: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        if let Some(stderr) = child.stderr.take() {
            let slot = Arc::clone(&stderr_ws_url);
            std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    if let Some(idx) = line.find("DevTools listening on ") {
                        let candidate = line[idx + "DevTools listening on ".len()..].trim();
                        if !candidate.is_empty() {
                            if let Ok(mut guard) = slot.lock() {
                                if guard.is_none() {
                                    *guard = Some(candidate.to_string());
                                }
                            }
                        }
                    }
                }
            });
        }

        let mut last_err = CdpError::Launch("timed out waiting for Chrome DevTools port".to_string());
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            if let Ok(Some(status)) = child.try_wait() {
                last_err = CdpError::Launch(format!(
                    "Chrome exited prematurely ({status}) before verifying profile {}",
                    cfg.user_data_dir.display()
                ));
                break;
            }
            match fetch_debugger_ws_url(cfg.debug_port).await {
                Ok(ws_url) => match validate_loopback_debugger_ws_url(&ws_url, cfg.debug_port) {
                    Ok(ws_path) => {
                        let child_stderr_matched = stderr_ws_url
                            .lock()
                            .ok()
                            .and_then(|g| g.clone())
                            .is_some_and(|announced| announced == ws_url);
                        let file_verified = verify_existing_chrome_profile(cfg, &ws_url).is_ok();
                        // Re-check child is still alive right at verification time
                        let child_alive = matches!(child.try_wait(), Ok(None));
                        if child_alive && (child_stderr_matched || file_verified) {
                            if child_stderr_matched && !file_verified {
                                // Persist verified DevToolsActivePort fail-closed so subsequent
                                // safe re-attach works and marker tampering is caught immediately.
                                if let Err(e) = write_verified_active_port_file(
                                    &cfg.user_data_dir,
                                    &port_file,
                                    cfg.debug_port,
                                    &ws_path,
                                ) {
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    return Err(e);
                                }
                            }
                            tracing::info!(
                                port = cfg.debug_port,
                                binary = %bin,
                                user_data_dir = %cfg.user_data_dir.display(),
                                verified_via = if child_stderr_matched { "child_stderr" } else { "active_port_file" },
                                "launched and verified visible Chrome"
                            );
                            return Ok(Self {
                                child: Some(child),
                                keep_open_on_drop: Arc::new(AtomicBool::new(false)),
                                ws_url,
                                debug_port: cfg.debug_port,
                            });
                        }
                        last_err = CdpError::Connect(format!(
                            "debugger on 127.0.0.1:{} not yet verified as belonging to {}",
                            cfg.debug_port,
                            cfg.user_data_dir.display()
                        ));
                    }
                    Err(e) => last_err = e,
                },
                Err(e) => last_err = e,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(last_err)
    }
}
