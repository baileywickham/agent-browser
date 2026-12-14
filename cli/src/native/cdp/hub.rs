//! Shared local CDP WebSocket multiplexer for `--auto-connect`.
//!
//! Chrome 144+ shows an "Allow remote debugging?" dialog once per WebSocket
//! connection to `DevToolsActivePort`. Without a shared hub, every new
//! `--session` daemon dials Chrome directly and triggers another approval
//! dialog. This module keeps a single approved upstream WebSocket open to
//! Chrome and multiplexes any number of local `agent-browser` sessions over it.
//!
//! Isolation & security:
//! - Listens only on `127.0.0.1:0` and requires a random 128-bit path token
//!   stored in `0600` `<socket_dir>/_cdp-hub.json`.
//! - Rejects any WebSocket upgrade carrying an `Origin` header (blocks
//!   browser-originated Cross-Site WebSocket Hijacking).
//! - Tracks CDP `sessionId` ownership per client so session-scoped events
//!   (`Fetch.requestPaused`, `Page.javascriptDialogOpening`, console, network)
//!   route only to the owning session, and detaches owned sessions when a
//!   client disconnects.
//! - Intercepts `Browser.close` so no single session can terminate Chrome.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;

use super::client::CdpClient;
use crate::connection::{get_socket_dir, is_pid_alive};

pub const ENV_CDP_HUB: &str = "AGENT_BROWSER_CDP_HUB";
pub const ENV_CDP_HUB_UPSTREAM: &str = "AGENT_BROWSER_CDP_HUB_UPSTREAM";
pub const ENV_CDP_HUB_TIMEOUT_MS: &str = "AGENT_BROWSER_CDP_HUB_TIMEOUT_MS";
pub const ENV_NO_HUB: &str = "AGENT_BROWSER_NO_HUB";

const HUB_STATE_FILE: &str = "_cdp-hub.json";
const HUB_LOCK_FILE: &str = "_cdp-hub.lock";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HubRecord {
    port: u16,
    pid: u32,
    #[serde(rename = "upstreamUrl")]
    upstream_url: String,
    token: String,
}

impl HubRecord {
    fn ws_url(&self) -> String {
        format!(
            "ws://127.0.0.1:{}/devtools/browser/{}",
            self.port, self.token
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct HubStartupLine {
    ok: bool,
    #[serde(rename = "wsUrl", skip_serializing_if = "Option::is_none")]
    ws_url: Option<String>,
    #[serde(rename = "awaitingApproval", default)]
    awaiting_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub enum HubConnectOutcome {
    Connected(Box<CdpClient>, String),
    AwaitingApproval,
    Failed,
}

pub fn hub_disabled() -> bool {
    std::env::var(ENV_NO_HUB)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn generate_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|e| format!("Failed to generate hub token: {e}"))?;
    Ok(hex::encode(bytes))
}

fn hub_state_path(socket_dir: &Path) -> PathBuf {
    socket_dir.join(HUB_STATE_FILE)
}

fn hub_lock_path(socket_dir: &Path) -> PathBuf {
    socket_dir.join(HUB_LOCK_FILE)
}

fn read_hub_record(socket_dir: &Path) -> Option<HubRecord> {
    let raw = fs::read_to_string(hub_state_path(socket_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_hub_record(socket_dir: &Path, record: &HubRecord) -> Result<(), String> {
    fs::create_dir_all(socket_dir).map_err(|e| format!("Failed to create socket dir: {e}"))?;
    let path = hub_state_path(socket_dir);
    let tmp = socket_dir.join(format!("{HUB_STATE_FILE}.{}.tmp", std::process::id()));
    let body = serde_json::to_string(record).map_err(|e| e.to_string())?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Failed to write hub state: {e}"))?;
    file.write_all(body.as_bytes())
        .map_err(|e| format!("Failed to write hub state: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("Failed to publish hub state: {e}"))?;
    Ok(())
}

fn remove_hub_record_if_owned(socket_dir: &Path, pid: u32) {
    if read_hub_record(socket_dir).is_some_and(|r| r.pid == pid) {
        let _ = fs::remove_file(hub_state_path(socket_dir));
    }
}

struct HubLockGuard {
    _file: File,
}

impl HubLockGuard {
    fn acquire(socket_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(socket_dir).map_err(|e| format!("Failed to create socket dir: {e}"))?;
        let path = hub_lock_path(socket_dir);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("Failed to open hub lock: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return Err(format!(
                    "Failed to lock hub: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(Self { _file: file })
    }
}

#[cfg(unix)]
impl Drop for HubLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

async fn try_connect_existing_hub(
    socket_dir: &Path,
    upstream_url: &str,
) -> Option<(CdpClient, String)> {
    let record = read_hub_record(socket_dir)?;
    if record.upstream_url != upstream_url {
        return None;
    }
    if !is_pid_alive(record.pid) {
        let _ = fs::remove_file(hub_state_path(socket_dir));
        return None;
    }
    let hub_ws = record.ws_url();
    let client = tokio::time::timeout(Duration::from_secs(3), CdpClient::connect(&hub_ws))
        .await
        .ok()?
        .ok()?;
    let probe = tokio::time::timeout(
        Duration::from_secs(3),
        client.send_command("Browser.getVersion", None, None),
    )
    .await;
    match probe {
        Ok(Ok(_)) => Some((client, hub_ws)),
        _ => {
            client.close().await;
            None
        }
    }
}

/// Connects to Chrome's `DevToolsActivePort` through the shared local hub,
/// starting the hub on demand so only the first session prompts Chrome.
pub async fn connect_via_hub(upstream_url: &str, timeout: Duration) -> HubConnectOutcome {
    let socket_dir = get_socket_dir();

    // Fast path: reuse an already-running hub without taking the startup lock.
    if let Some((client, hub_ws)) = try_connect_existing_hub(&socket_dir, upstream_url).await {
        return HubConnectOutcome::Connected(Box::new(client), hub_ws);
    }

    // Serialize hub startup so concurrent `--auto-connect` commands do not
    // spawn duplicate hubs or trigger duplicate Chrome approval prompts.
    let lock_dir = socket_dir.clone();
    let _lock = match tokio::task::spawn_blocking(move || HubLockGuard::acquire(&lock_dir)).await {
        Ok(Ok(guard)) => guard,
        _ => return HubConnectOutcome::Failed,
    };

    // Re-check now that we hold the lock: a peer may have just started the hub.
    if let Some((client, hub_ws)) = try_connect_existing_hub(&socket_dir, upstream_url).await {
        return HubConnectOutcome::Connected(Box::new(client), hub_ws);
    }

    // If an old hub was pointing at a previous Chrome instance, stop it.
    if let Some(old) = read_hub_record(&socket_dir) {
        if old.upstream_url != upstream_url && is_pid_alive(old.pid) {
            #[cfg(unix)]
            unsafe {
                libc::kill(old.pid as libc::pid_t, libc::SIGTERM);
            }
        }
        let _ = fs::remove_file(hub_state_path(&socket_dir));
    }

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(_) => return HubConnectOutcome::Failed,
    };

    let upstream = upstream_url.to_string();
    let timeout_ms = timeout.as_millis().to_string();
    let dir_str = socket_dir.to_string_lossy().to_string();
    let wait_budget = timeout + Duration::from_secs(5);

    let spawn_result = tokio::time::timeout(
        wait_budget,
        tokio::task::spawn_blocking(move || {
            spawn_and_read_hub_line(&exe, &upstream, &timeout_ms, &dir_str)
        }),
    )
    .await;

    let startup = match spawn_result {
        Ok(Ok(Ok(line))) => line,
        Ok(Ok(Err(_))) => return HubConnectOutcome::Failed,
        Ok(Err(_)) => return HubConnectOutcome::Failed,
        Err(_) => return HubConnectOutcome::AwaitingApproval,
    };

    if !startup.ok {
        return if startup.awaiting_approval {
            HubConnectOutcome::AwaitingApproval
        } else {
            HubConnectOutcome::Failed
        };
    }

    let Some(hub_ws) = startup.ws_url else {
        return HubConnectOutcome::Failed;
    };

    match tokio::time::timeout(Duration::from_secs(5), CdpClient::connect(&hub_ws)).await {
        Ok(Ok(client)) => HubConnectOutcome::Connected(Box::new(client), hub_ws),
        _ => HubConnectOutcome::Failed,
    }
}

fn spawn_and_read_hub_line(
    exe: &Path,
    upstream_url: &str,
    timeout_ms: &str,
    socket_dir: &str,
) -> Result<HubStartupLine, String> {
    let mut cmd = Command::new(exe);
    cmd.env(ENV_CDP_HUB, "1")
        .env(ENV_CDP_HUB_UPSTREAM, upstream_url)
        .env(ENV_CDP_HUB_TIMEOUT_MS, timeout_ms)
        .env("AGENT_BROWSER_SOCKET_DIR", socket_dir)
        .env_remove("AGENT_BROWSER_DAEMON")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn CDP hub: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "CDP hub stdout pipe unavailable".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read CDP hub startup status: {e}"))?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        let _ = child.wait();
        return Err("CDP hub exited without status".to_string());
    }
    let parsed: HubStartupLine = serde_json::from_str(trimmed)
        .map_err(|e| format!("Invalid CDP hub startup status: {e}"))?;
    if !parsed.ok {
        let _ = child.wait();
    }
    Ok(parsed)
}

fn emit_startup_line(line: &HubStartupLine) {
    if let Ok(json) = serde_json::to_string(line) {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{json}");
        let _ = stdout.flush();
    }
    // Close/redirect stdout to /dev/null so the parent's `read_line` never
    // blocks waiting for EOF and later writes can never trigger SIGPIPE.
    #[cfg(unix)]
    {
        use std::os::unix::io::IntoRawFd;
        if let Ok(devnull) = fs::File::create("/dev/null") {
            let fd = devnull.into_raw_fd();
            unsafe {
                libc::dup2(fd, 1);
                libc::close(fd);
            }
        }
    }
}

/// Entrypoint for the detached `AGENT_BROWSER_CDP_HUB=1` background process.
pub async fn run_hub_process() {
    let upstream_url = match std::env::var(ENV_CDP_HUB_UPSTREAM) {
        Ok(u) if !u.trim().is_empty() => u,
        _ => {
            emit_startup_line(&HubStartupLine {
                ok: false,
                ws_url: None,
                awaiting_approval: false,
                error: Some("Missing upstream URL".to_string()),
            });
            std::process::exit(1);
        }
    };
    let timeout_ms: u64 = std::env::var(ENV_CDP_HUB_TIMEOUT_MS)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60_000);
    let timeout = Duration::from_millis(timeout_ms);
    let socket_dir = get_socket_dir();
    let pid = std::process::id();

    let server = match HubServer::start(&upstream_url, timeout).await {
        Ok(server) => server,
        Err(HubStartError::AwaitingApproval) => {
            emit_startup_line(&HubStartupLine {
                ok: false,
                ws_url: None,
                awaiting_approval: true,
                error: Some("Awaiting Chrome remote-debugging approval".to_string()),
            });
            std::process::exit(1);
        }
        Err(HubStartError::Failed(msg)) => {
            emit_startup_line(&HubStartupLine {
                ok: false,
                ws_url: None,
                awaiting_approval: false,
                error: Some(msg),
            });
            std::process::exit(1);
        }
    };

    let record = HubRecord {
        port: server.port,
        pid,
        upstream_url: upstream_url.clone(),
        token: server.token.clone(),
    };
    if let Err(err) = write_hub_record(&socket_dir, &record) {
        emit_startup_line(&HubStartupLine {
            ok: false,
            ws_url: None,
            awaiting_approval: false,
            error: Some(err),
        });
        std::process::exit(1);
    }

    emit_startup_line(&HubStartupLine {
        ok: true,
        ws_url: Some(record.ws_url()),
        awaiting_approval: false,
        error: None,
    });

    server.serve_until_closed().await;
    remove_hub_record_if_owned(&socket_dir, pid);
}

#[derive(Debug)]
enum HubStartError {
    AwaitingApproval,
    Failed(String),
}

struct PendingRequest {
    client_id: u64,
    orig_id: Value,
    method: String,
}

#[derive(Default)]
struct HubRouter {
    clients: HashMap<u64, mpsc::UnboundedSender<Message>>,
    pending: HashMap<u64, PendingRequest>,
    /// CDP `sessionId` -> owning client id.
    session_owner: HashMap<String, u64>,
    /// Client id -> set of CDP `sessionId`s it owns.
    client_sessions: HashMap<u64, HashSet<String>>,
}

impl HubRouter {
    fn register_session(&mut self, session_id: String, client_id: u64) {
        if let Some(prev) = self.session_owner.insert(session_id.clone(), client_id) {
            if prev != client_id {
                if let Some(set) = self.client_sessions.get_mut(&prev) {
                    set.remove(&session_id);
                }
            }
        }
        self.client_sessions
            .entry(client_id)
            .or_default()
            .insert(session_id);
    }

    fn unregister_session(&mut self, session_id: &str) -> Option<u64> {
        let owner = self.session_owner.remove(session_id)?;
        if let Some(set) = self.client_sessions.get_mut(&owner) {
            set.remove(session_id);
        }
        Some(owner)
    }

    fn remove_client(&mut self, client_id: u64) -> Vec<String> {
        self.clients.remove(&client_id);
        self.pending.retain(|_, req| req.client_id != client_id);
        let sessions: Vec<String> = self
            .client_sessions
            .remove(&client_id)
            .map(|s| s.into_iter().collect())
            .unwrap_or_default();
        for sid in &sessions {
            self.session_owner.remove(sid);
        }
        sessions
    }
}

/// In-process CDP multiplexing server. Used both by `run_hub_process()` and
/// directly by unit tests.
struct HubServer {
    port: u16,
    token: String,
    listener: TcpListener,
    upstream_tx: mpsc::UnboundedSender<Message>,
    router: Arc<Mutex<HubRouter>>,
    next_hub_id: Arc<AtomicU64>,
    next_client_id: Arc<AtomicU64>,
    upstream_closed: Arc<Notify>,
}

impl HubServer {
    #[cfg(test)]
    fn ws_url(&self) -> String {
        format!(
            "ws://127.0.0.1:{}/devtools/browser/{}",
            self.port, self.token
        )
    }

    async fn start(upstream_url: &str, timeout: Duration) -> Result<Self, HubStartError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let ws_config = crate::native::connect::websocket_config();
        let request = crate::native::connect::Endpoint::websocket_request(upstream_url, &[])
            .map_err(HubStartError::Failed)?;

        let ws_stream = tokio::time::timeout_at(
            deadline,
            super::proxy::connect(request, Some(ws_config), None),
        )
        .await
        .map_err(|_| HubStartError::AwaitingApproval)?
        .map_err(|e| HubStartError::Failed(format!("Upstream connect failed: {e:?}")))?;

        let (mut up_tx, mut up_rx) = ws_stream.split();

        // Verify the upstream speaks CDP before publishing the hub.
        let probe_cmd = json!({ "id": 1, "method": "Browser.getVersion" }).to_string();
        tokio::time::timeout_at(deadline, up_tx.send(Message::Text(probe_cmd)))
            .await
            .map_err(|_| HubStartError::AwaitingApproval)?
            .map_err(|e| HubStartError::Failed(format!("Upstream probe send failed: {e}")))?;

        let verified = tokio::time::timeout_at(deadline, async {
            while let Some(Ok(msg)) = up_rx.next().await {
                if let Message::Text(text) = msg {
                    if let Ok(v) = serde_json::from_str::<Value>(&text) {
                        if v.get("id").and_then(Value::as_u64) == Some(1) {
                            return Ok(v.get("error").is_none());
                        }
                    }
                }
            }
            Ok::<bool, ()>(false)
        })
        .await
        .map_err(|_| HubStartError::AwaitingApproval)?
        .unwrap_or(false);

        if !verified {
            let _ = up_tx.close().await;
            return Err(HubStartError::Failed(
                "Upstream did not return a valid Browser.getVersion reply".to_string(),
            ));
        }

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| HubStartError::Failed(format!("Failed to bind hub listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| HubStartError::Failed(format!("Failed to get hub port: {e}")))?
            .port();
        let token = generate_token().map_err(HubStartError::Failed)?;

        let (upstream_tx, mut upstream_rx) = mpsc::unbounded_channel::<Message>();
        let router = Arc::new(Mutex::new(HubRouter::default()));
        let upstream_closed = Arc::new(Notify::new());

        // Upstream writer task.
        let closed_w = upstream_closed.clone();
        tokio::spawn(async move {
            while let Some(msg) = upstream_rx.recv().await {
                if up_tx.send(msg).await.is_err() {
                    break;
                }
            }
            let _ = up_tx.close().await;
            closed_w.notify_waiters();
        });

        // Upstream reader task: route replies & events back to local clients.
        let router_r = router.clone();
        let closed_r = upstream_closed.clone();
        let tx_pong = upstream_tx.clone();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = up_rx.next().await {
                match msg {
                    Message::Text(text) => {
                        route_upstream_message(&router_r, text).await;
                    }
                    Message::Ping(data) => {
                        let _ = tx_pong.send(Message::Pong(data));
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            // Upstream Chrome closed: drop all client senders so clients see EOF.
            router_r.lock().await.clients.clear();
            closed_r.notify_waiters();
        });

        Ok(Self {
            port,
            token,
            listener,
            upstream_tx,
            router,
            next_hub_id: Arc::new(AtomicU64::new(10)),
            next_client_id: Arc::new(AtomicU64::new(1)),
            upstream_closed,
        })
    }

    async fn serve_until_closed(self) {
        let expected_path = format!("/devtools/browser/{}", self.token);
        loop {
            tokio::select! {
                _ = self.upstream_closed.notified() => break,
                _ = shutdown_signal() => break,
                accepted = self.listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        continue;
                    };
                    let expected = expected_path.clone();
                    let router = self.router.clone();
                    let upstream_tx = self.upstream_tx.clone();
                    let next_hub_id = self.next_hub_id.clone();
                    let client_id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        handle_client(
                            stream,
                            expected,
                            client_id,
                            router,
                            upstream_tx,
                            next_hub_id,
                        )
                        .await;
                    });
                }
            }
        }
        self.router.lock().await.clients.clear();
    }
}

async fn route_upstream_message(router: &Arc<Mutex<HubRouter>>, text: String) {
    let Ok(mut value) = serde_json::from_str::<Value>(&text) else {
        return;
    };

    // Reply to a specific client command.
    if let Some(hub_id) = value.get("id").and_then(Value::as_u64) {
        let mut guard = router.lock().await;
        let Some(req) = guard.pending.remove(&hub_id) else {
            return;
        };
        if req.method == "Target.attachToTarget" {
            if let Some(sid) = value
                .pointer("/result/sessionId")
                .and_then(Value::as_str)
                .map(ToString::to_string)
            {
                guard.register_session(sid, req.client_id);
            }
        }
        value["id"] = req.orig_id;
        if let Some(tx) = guard.clients.get(&req.client_id) {
            if let Ok(out) = serde_json::to_string(&value) {
                let _ = tx.send(Message::Text(out));
            }
        }
        return;
    }

    // Event from Chrome.
    let method = value
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let outer_session = value
        .get("sessionId")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let mut guard = router.lock().await;

    if method == "Target.attachedToTarget" {
        if let Some(child_sid) = value
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .map(ToString::to_string)
        {
            if let Some(owner) = outer_session
                .as_deref()
                .and_then(|s| guard.session_owner.get(s).copied())
            {
                guard.register_session(child_sid, owner);
                if let Some(tx) = guard.clients.get(&owner) {
                    let _ = tx.send(Message::Text(text));
                }
                return;
            }
        }
    }

    if method == "Target.detachedFromTarget" {
        if let Some(sid) = value.pointer("/params/sessionId").and_then(Value::as_str) {
            if let Some(owner) = guard.unregister_session(sid) {
                if let Some(tx) = guard.clients.get(&owner) {
                    let _ = tx.send(Message::Text(text));
                }
                return;
            }
        }
    }

    if let Some(sid) = outer_session.as_deref() {
        if let Some(owner) = guard.session_owner.get(sid).copied() {
            if let Some(tx) = guard.clients.get(&owner) {
                let _ = tx.send(Message::Text(text));
            }
            return;
        }
    }

    // Browser-level event (Target.targetCreated, targetDestroyed, etc.): broadcast.
    for tx in guard.clients.values() {
        let _ = tx.send(Message::Text(text.clone()));
    }
}

async fn handle_client(
    stream: TcpStream,
    expected_path: String,
    client_id: u64,
    router: Arc<Mutex<HubRouter>>,
    upstream_tx: mpsc::UnboundedSender<Message>,
    next_hub_id: Arc<AtomicU64>,
) {
    let ws_config = crate::native::connect::websocket_config();
    #[allow(clippy::result_large_err)]
    let ws = tokio_tungstenite::accept_hdr_async_with_config(
        stream,
        |req: &Request, response: Response| -> Result<Response, ErrorResponse> {
            // Block browser-originated CSWSH attempts.
            if req.headers().contains_key("origin") {
                let mut err = ErrorResponse::new(Some("Origin header not allowed".to_string()));
                *err.status_mut() = StatusCode::FORBIDDEN;
                return Err(err);
            }
            if req.uri().path() != expected_path {
                let mut err = ErrorResponse::new(Some("Unauthorized hub path".to_string()));
                *err.status_mut() = StatusCode::FORBIDDEN;
                return Err(err);
            }
            Ok(response)
        },
        Some(ws_config),
    )
    .await;

    let Ok(ws) = ws else {
        return;
    };

    let (mut client_tx, mut client_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    router
        .lock()
        .await
        .clients
        .insert(client_id, out_tx.clone());

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if client_tx.send(msg).await.is_err() {
                break;
            }
        }
        let _ = client_tx.close().await;
    });

    while let Some(Ok(msg)) = client_rx.next().await {
        match msg {
            Message::Text(text) => {
                let Ok(mut cmd) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                let Some(orig_id) = cmd.get("id").cloned() else {
                    continue;
                };
                let method = cmd
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();

                // Never let one attached session close the shared Chrome browser.
                if method == "Browser.close" {
                    let reply = json!({ "id": orig_id, "result": {} }).to_string();
                    let _ = out_tx.send(Message::Text(reply));
                    continue;
                }

                let hub_id = next_hub_id.fetch_add(1, Ordering::Relaxed);
                cmd["id"] = json!(hub_id);
                let Ok(encoded) = serde_json::to_string(&cmd) else {
                    continue;
                };

                router.lock().await.pending.insert(
                    hub_id,
                    PendingRequest {
                        client_id,
                        orig_id,
                        method,
                    },
                );
                if upstream_tx.send(Message::Text(encoded)).is_err() {
                    break;
                }
            }
            Message::Ping(data) => {
                let _ = out_tx.send(Message::Pong(data));
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    // Clean up client state and detach its CDP sessions so no Fetch or
    // emulation hooks linger in Chrome after this session exits.
    let owned_sessions = router.lock().await.remove_client(client_id);
    for sid in owned_sessions {
        let detach_id = next_hub_id.fetch_add(1, Ordering::Relaxed);
        let detach = json!({
            "id": detach_id,
            "method": "Target.detachFromTarget",
            "params": { "sessionId": sid },
        });
        if let Ok(encoded) = serde_json::to_string(&detach) {
            let _ = upstream_tx.send(Message::Text(encoded));
        }
    }
    writer.abort();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn hub_multiplexes_multiple_clients_over_single_chrome_socket() {
        let upstream_connections = Arc::new(AtomicUsize::new(0));
        let upstream_conns_task = upstream_connections.clone();
        let detached_sessions = Arc::new(Mutex::new(Vec::<String>::new()));
        let detached_task = detached_sessions.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!(
            "ws://127.0.0.1:{}/devtools/browser/mock-chrome",
            listener.local_addr().unwrap().port()
        );

        let chrome = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            upstream_conns_task.fetch_add(1, Ordering::SeqCst);
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let mut next_sid = 1u64;
            while let Some(Ok(msg)) = ws.next().await {
                let Message::Text(text) = msg else {
                    continue;
                };
                let cmd: Value = serde_json::from_str(&text).unwrap();
                let id = cmd["id"].as_u64().unwrap();
                let method = cmd["method"].as_str().unwrap_or("");
                let reply = match method {
                    "Browser.getVersion" => json!({
                        "id": id,
                        "result": { "protocolVersion": "1.3", "product": "Chrome/158" }
                    }),
                    "Target.attachToTarget" => {
                        let sid = format!("SID-{next_sid}");
                        next_sid += 1;
                        json!({ "id": id, "result": { "sessionId": sid } })
                    }
                    "Target.detachFromTarget" => {
                        if let Some(sid) = cmd.pointer("/params/sessionId").and_then(Value::as_str)
                        {
                            detached_task.lock().await.push(sid.to_string());
                        }
                        json!({ "id": id, "result": {} })
                    }
                    "Echo.session" => {
                        let sid = cmd["sessionId"].as_str().unwrap_or("");
                        // Also emit a session-scoped event for this session only.
                        let evt = json!({
                            "method": "Test.ping",
                            "sessionId": sid,
                            "params": { "owner": sid }
                        });
                        ws.send(Message::Text(evt.to_string())).await.unwrap();
                        json!({ "id": id, "result": { "sid": sid } })
                    }
                    _ => json!({ "id": id, "result": {} }),
                };
                ws.send(Message::Text(reply.to_string())).await.unwrap();
            }
        });

        let hub = HubServer::start(&upstream_url, Duration::from_secs(5))
            .await
            .expect("hub should connect once and verify Chrome");
        let hub_ws = hub.ws_url();
        let hub_task = tokio::spawn(hub.serve_until_closed());

        // Connect two independent CdpClients through the hub.
        let c1 = CdpClient::connect(&hub_ws).await.unwrap();
        let c2 = CdpClient::connect(&hub_ws).await.unwrap();
        let mut rx1 = c1.subscribe();
        let mut rx2 = c2.subscribe();

        let s1 = c1
            .send_command(
                "Target.attachToTarget",
                Some(json!({ "targetId": "T1", "flatten": true })),
                None,
            )
            .await
            .unwrap()["sessionId"]
            .as_str()
            .unwrap()
            .to_string();
        let s2 = c2
            .send_command(
                "Target.attachToTarget",
                Some(json!({ "targetId": "T2", "flatten": true })),
                None,
            )
            .await
            .unwrap()["sessionId"]
            .as_str()
            .unwrap()
            .to_string();

        // Trigger a session-scoped event on s1 and verify only c1 sees it.
        let r1 = c1
            .send_command("Echo.session", None, Some(&s1))
            .await
            .unwrap();
        assert_eq!(r1["sid"], json!(s1));
        let ev1 = tokio::time::timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("c1 should receive its session event")
            .unwrap();
        assert_eq!(ev1.method, "Test.ping");
        assert_eq!(ev1.session_id.as_deref(), Some(s1.as_str()));

        let leaked = tokio::time::timeout(Duration::from_millis(150), rx2.recv()).await;
        assert!(leaked.is_err(), "c2 must not receive c1's session events");

        // Closing c1 must detach s1 in Chrome while c2 keeps working.
        c1.close().await;
        let r2 = c2
            .send_command("Echo.session", None, Some(&s2))
            .await
            .unwrap();
        assert_eq!(r2["sid"], json!(s2));

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            detached_sessions.lock().await.contains(&s1),
            "disconnecting c1 should detach its owned CDP session"
        );
        assert_eq!(
            upstream_connections.load(Ordering::SeqCst),
            1,
            "Chrome must only see a single upstream WebSocket connection"
        );

        c2.close().await;
        hub_task.abort();
        chrome.abort();
    }

    #[tokio::test]
    async fn hub_rejects_browser_origin_header_and_wrong_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!(
            "ws://127.0.0.1:{}/devtools/browser/mock-sec",
            listener.local_addr().unwrap().port()
        );
        let chrome = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            if let Some(Ok(Message::Text(text))) = ws.next().await {
                let cmd: Value = serde_json::from_str(&text).unwrap();
                let reply = json!({ "id": cmd["id"], "result": { "product": "Chrome/158" } });
                ws.send(Message::Text(reply.to_string())).await.unwrap();
            }
            let _ = ws.next().await;
        });

        let hub = HubServer::start(&upstream_url, Duration::from_secs(5))
            .await
            .unwrap();
        let hub_ws = hub.ws_url();
        let wrong_ws = format!("ws://127.0.0.1:{}/devtools/browser/wrong-token", hub.port);
        let hub_task = tokio::spawn(hub.serve_until_closed());

        // Wrong token rejected.
        assert!(CdpClient::connect(&wrong_ws).await.is_err());

        // Browser Origin header rejected (blocks CSWSH).
        let with_origin = CdpClient::connect_with_headers(
            &hub_ws,
            Some(vec![(
                "Origin".to_string(),
                "https://evil.example".to_string(),
            )]),
        )
        .await;
        assert!(with_origin.is_err());

        hub_task.abort();
        chrome.abort();
    }
}
