//! Reverse MCP Hub tunnel registry and full-duplex WebSocket multiplexing.
//!
//! Runs inside `gemrelay broker` on the Chrome host:
//! - Workstations establish a single outbound full-duplex WebSocket (`GET /broker/v1/agent-ws`)
//!   authenticated with the broker Bearer token (plus optional Cloudflare Access headers).
//! - Gemini Web sends standard Streamable HTTP MCP requests to `/mcp/{hub_key}` (Mode A)
//!   or `/mcp/by-client/{client_id}/{hub_key}` (Mode B).
//! - Control messages (`Hello`, `Welcome`, `ReqStart`, `ReqCancel`, `RespStart`, `RespError`)
//!   travel as lightweight JSON Text frames; request/response payloads travel as raw Binary
//!   frames (`[4-byte meta_len][JSON BinaryChunkMeta][raw bytes]`) with zero Base64 overhead.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::ws::{Message, WebSocket};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{SinkExt, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, oneshot};

use super::protocol::{BrokerErrorBody, ConnectedAgentSummary};

/// Protocol version announced during reverse tunnel handshake.
pub const TUNNEL_PROTOCOL_VERSION: u32 = 1;
/// Maximum wait for a workstation to reconnect when transparently retrying an idempotent read-only MCP request.
const READONLY_RETRY_WAIT_MS: u64 = 1500;
/// Read-only MCP tool names safe to transparently retry once if the reverse tunnel drops before response headers arrive.
const READONLY_MCP_TOOLS: &[&str] = &[
    "workspace_snapshot",
    "code_outline",
    "code_search",
    "batch_read",
    "batch_query",
    "git_diff",
    "job_status",
    "job_list",
    "get_pending_task",
    "read_image",
];

/// Returns `true` when an incoming MCP HTTP request is strictly read-only / idempotent
/// and therefore safe to retry once across a transient WebSocket tunnel disconnect
/// before any response headers have been sent back to the caller.
pub fn is_idempotent_mcp_request(method: &str, body: &[u8]) -> bool {
    if !method.eq_ignore_ascii_case("POST") || body.is_empty() {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    if val.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
        return false;
    }
    match val.get("method").and_then(serde_json::Value::as_str) {
        Some("ping" | "tools/list" | "resources/list" | "prompts/list" | "server/discover") => true,
        Some("tools/call") => val
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|name| READONLY_MCP_TOOLS.contains(&name)),
        _ => false,
    }
}
/// Default maximum concurrent in-flight MCP HTTP requests per connected workstation.
pub const DEFAULT_MAX_INFLIGHT: usize = 64;
/// Bounded per-agent outbound WebSocket queue capacity.
pub const TUNNEL_QUEUE_CAPACITY: usize = 256;
/// Raw payload chunk size per Binary WebSocket frame (1 MiB).
pub const TUNNEL_CHUNK_RAW_BYTES: usize = 1024 * 1024;
/// Maximum WebSocket frame / message size (4 MiB).
pub const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTTP request body accepted on `/mcp/{hub_key}` (matches local gateway 16 MiB).
pub const MAX_HUB_MCP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// WebSocket Ping heartbeat interval (seconds).
pub const HEARTBEAT_INTERVAL_SEC: u64 = 20;
/// Idle deadline before declaring a silent WebSocket peer dead (3 missed heartbeats).
pub const HEARTBEAT_TIMEOUT_SEC: u64 = 60;
/// Maximum time allowed for the workstation to send its initial `Hello` frame.
const HELLO_TIMEOUT_SEC: u64 = 5;
/// Maximum time to wait for the workstation to send initial response headers (`RespStart`).
pub const TUNNEL_RESPONSE_HEAD_TIMEOUT_SEC: u64 = 120;
/// TTL for `Mcp-Session-Id -> client_id` affinity entries (30 minutes).
pub const MCP_SESSION_ROUTE_TTL_SEC: u64 = 1800;
/// Maximum cached `Mcp-Session-Id` route entries.
const MAX_MCP_SESSION_ROUTES: usize = 4096;
/// Maximum JSON metadata header size in a Binary chunk frame (16 KiB).
const MAX_BINARY_META_BYTES: usize = 16 * 1024;
/// Bounded per-request streaming body channel capacity (chunks).
const RESPONSE_BODY_CHANNEL_CAPACITY: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelHeader {
    pub name: String,
    pub value: String,
}

/// JSON control frames exchanged over WebSocket `Message::Text`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TunnelControlFrame {
    /// Agent -> Hub initial registration frame.
    Hello {
        protocol_version: u32,
        client_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mention: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_hint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_inflight: Option<usize>,
    },
    /// Hub -> Agent handshake acknowledgement.
    Welcome {
        protocol_version: u32,
        connection_id: String,
        client_id: String,
        heartbeat_interval_sec: u64,
        max_inflight: usize,
        max_body_bytes: usize,
    },
    /// Hub -> Agent start a tunneled MCP HTTP request.
    ReqStart {
        req_id: String,
        method: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query: Option<String>,
        headers: Vec<TunnelHeader>,
    },
    /// Hub -> Agent cancel an in-flight MCP HTTP request.
    ReqCancel { req_id: String },
    /// Agent -> Hub response status and headers (immediately flushes to Gemini Web).
    RespStart {
        req_id: String,
        status: u16,
        headers: Vec<TunnelHeader>,
    },
    /// Agent -> Hub terminal error for a tunneled request.
    RespError {
        req_id: String,
        status: u16,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkKind {
    ReqBody,
    RespBody,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BinaryChunkMeta {
    pub kind: ChunkKind,
    pub req_id: String,
    pub eof: bool,
}

/// Encode a raw body chunk into a Binary WebSocket frame:
/// `[4-byte big-endian meta_len][UTF-8 JSON BinaryChunkMeta][raw payload bytes]`.
pub fn encode_binary_chunk(
    kind: ChunkKind,
    req_id: &str,
    eof: bool,
    payload: &[u8],
) -> Result<Bytes, String> {
    let meta = BinaryChunkMeta {
        kind,
        req_id: req_id.to_owned(),
        eof,
    };
    let meta_bytes =
        serde_json::to_vec(&meta).map_err(|e| format!("failed to serialize chunk meta: {e}"))?;
    if meta_bytes.len() > MAX_BINARY_META_BYTES {
        return Err("binary chunk metadata exceeds maximum size".to_owned());
    }
    let total = 4usize
        .saturating_add(meta_bytes.len())
        .saturating_add(payload.len());
    if total > MAX_WS_FRAME_BYTES {
        return Err(format!(
            "binary chunk frame ({total} bytes) exceeds MAX_WS_FRAME_BYTES ({MAX_WS_FRAME_BYTES})"
        ));
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(&meta_bytes);
    buf.extend_from_slice(payload);
    Ok(Bytes::from(buf))
}

/// Decode a Binary WebSocket frame into `(BinaryChunkMeta, raw_payload_slice)`.
pub fn decode_binary_chunk(frame: &[u8]) -> Result<(BinaryChunkMeta, &[u8]), String> {
    if frame.len() < 4 {
        return Err("binary chunk frame shorter than 4-byte length prefix".to_owned());
    }
    let meta_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if meta_len == 0 || meta_len > MAX_BINARY_META_BYTES {
        return Err(format!("invalid binary chunk metadata length {meta_len}"));
    }
    let meta_end = 4usize.saturating_add(meta_len);
    if frame.len() < meta_end {
        return Err("truncated binary chunk metadata".to_owned());
    }
    let meta: BinaryChunkMeta = serde_json::from_slice(&frame[4..meta_end])
        .map_err(|e| format!("malformed binary chunk metadata JSON: {e}"))?;
    Ok((meta, &frame[meta_end..]))
}

#[derive(Clone, Debug)]
enum OutboundWsFrame {
    Text(String),
    Binary(Bytes),
}

struct ConnectedAgent {
    connection_id: String,
    client_id: String,
    mention: Option<String>,
    workspace_hint: Option<String>,
    version: Option<String>,
    connected_at_unix: u64,
    max_inflight: usize,
    inflight_count: Arc<AtomicUsize>,
    tx: mpsc::Sender<OutboundWsFrame>,
}

struct SessionRoute {
    client_id: String,
    last_used_unix: u64,
}

struct TunnelResponseHead {
    status: StatusCode,
    headers: Vec<TunnelHeader>,
}

struct InflightRequest {
    connection_id: String,
    client_id: String,
    header_tx: Option<oneshot::Sender<Result<TunnelResponseHead, (StatusCode, String)>>>,
    body_tx: mpsc::Sender<Result<Bytes, io::Error>>,
    inflight_counter: Arc<AtomicUsize>,
}

#[derive(Default)]
struct RoutingState {
    last_active_client_id: Option<String>,
    mcp_session_routes: HashMap<String, SessionRoute>,
}

/// Thread-safe registry of connected workstation WebSocket tunnels and in-flight MCP requests.
///
/// Uses fine-grained sharded locks (`agents` RwLock, `routing` RwLock, `inflight` Mutex) and
/// never holds two locks simultaneously so high-concurrency MCP dispatches never contend with
/// response chunk streaming or health checks.
#[derive(Default)]
pub struct AgentRegistry {
    agents: RwLock<HashMap<String, ConnectedAgent>>,
    routing: RwLock<RoutingState>,
    inflight: Mutex<HashMap<String, InflightRequest>>,
    connect_notify: Notify,
}

struct AgentConnectionGuard {
    registry: Arc<AgentRegistry>,
    client_id: String,
    connection_id: String,
}

impl Drop for AgentConnectionGuard {
    fn drop(&mut self) {
        self.registry
            .unregister_agent(&self.client_id, &self.connection_id);
    }
}

impl AgentRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the workstation that most recently acquired a Chrome Broker session.
    pub fn set_active_owner(&self, client_id: &str) {
        let trimmed = client_id.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut routing = self.routing.write().unwrap_or_else(|e| e.into_inner());
        routing.last_active_client_id = Some(trimmed.to_owned());
    }

    /// Serve a single upgraded workstation WebSocket connection until close or timeout.
    pub async fn serve_agent_websocket(self: Arc<Self>, mut socket: WebSocket) {
        // 1. Require Hello frame within HELLO_TIMEOUT_SEC.
        let hello =
            match tokio::time::timeout(Duration::from_secs(HELLO_TIMEOUT_SEC), socket.next()).await
            {
                Ok(Some(Ok(Message::Text(txt)))) => {
                    match serde_json::from_str::<TunnelControlFrame>(&txt) {
                        Ok(TunnelControlFrame::Hello {
                            protocol_version,
                            client_id,
                            mention,
                            workspace_hint,
                            version,
                            max_inflight,
                        }) => (
                            protocol_version,
                            client_id,
                            mention,
                            workspace_hint,
                            version,
                            max_inflight,
                        ),
                        Ok(_) => {
                            let _ = socket.close().await;
                            return;
                        }
                        Err(err) => {
                            crate::log_warn!(
                                target: "gemrelay::broker::tunnel",
                                "invalid Hello frame on /broker/v1/agent-ws: {err}"
                            );
                            let _ = socket.close().await;
                            return;
                        }
                    }
                }
                _ => {
                    let _ = socket.close().await;
                    return;
                }
            };

        let (protocol_version, raw_client_id, mention, workspace_hint, version, req_max_inflight) =
            hello;
        if protocol_version != TUNNEL_PROTOCOL_VERSION {
            crate::log_warn!(
                target: "gemrelay::broker::tunnel",
                "rejected agent with unsupported protocol_version={protocol_version}"
            );
            let _ = socket.close().await;
            return;
        }

        let client_id = raw_client_id.trim().to_owned();
        if !is_valid_client_id(&client_id) {
            crate::log_warn!(
                target: "gemrelay::broker::tunnel",
                "rejected agent with invalid client_id"
            );
            let _ = socket.close().await;
            return;
        }

        let max_inflight = req_max_inflight
            .unwrap_or(DEFAULT_MAX_INFLIGHT)
            .clamp(1, 256);
        let (connection_id, mut out_rx) = self.register_agent_internal(
            client_id.clone(),
            mention,
            workspace_hint,
            version,
            max_inflight,
        );
        let _conn_guard = AgentConnectionGuard {
            registry: self.clone(),
            client_id: client_id.clone(),
            connection_id: connection_id.clone(),
        };

        // 2. Send Welcome handshake response.
        let welcome_json = match serde_json::to_string(&TunnelControlFrame::Welcome {
            protocol_version: TUNNEL_PROTOCOL_VERSION,
            connection_id: connection_id.clone(),
            client_id: client_id.clone(),
            heartbeat_interval_sec: HEARTBEAT_INTERVAL_SEC,
            max_inflight,
            max_body_bytes: MAX_HUB_MCP_BODY_BYTES,
        }) {
            Ok(s) => s,
            Err(_) => return,
        };

        let (mut ws_sink, mut ws_stream) = socket.split();
        if ws_sink
            .send(Message::Text(welcome_json.into()))
            .await
            .is_err()
        {
            return;
        }

        // 3. Spawn dedicated writer task (outbound frames + 20s Ping heartbeat).
        let writer_handle = tokio::spawn(async move {
            let mut ping_interval =
                tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SEC));
            ping_interval.tick().await;
            loop {
                tokio::select! {
                    maybe_frame = out_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            let _ = ws_sink.send(Message::Close(None)).await;
                            break;
                        };
                        let ws_msg = match frame {
                            OutboundWsFrame::Text(txt) => Message::Text(txt.into()),
                            OutboundWsFrame::Binary(bin) => Message::Binary(bin),
                        };
                        if ws_sink.send(ws_msg).await.is_err() {
                            break;
                        }
                    }
                    _ = ping_interval.tick() => {
                        if ws_sink.send(Message::Ping(Bytes::new())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // 4. Reader loop with 60s dead-peer timeout.
        loop {
            let next_msg =
                tokio::time::timeout(Duration::from_secs(HEARTBEAT_TIMEOUT_SEC), ws_stream.next())
                    .await;

            let msg = match next_msg {
                Ok(Some(Ok(m))) => m,
                Ok(Some(Err(err))) => {
                    crate::log_debug!(
                        target: "gemrelay::broker::tunnel",
                        "agent '{client_id}' ({connection_id}) ws read error: {err}"
                    );
                    break;
                }
                Ok(None) => break,
                Err(_) => {
                    crate::log_warn!(
                        target: "gemrelay::broker::tunnel",
                        "agent '{client_id}' ({connection_id}) heartbeat timed out after {HEARTBEAT_TIMEOUT_SEC}s"
                    );
                    break;
                }
            };

            match msg {
                Message::Text(txt) => match serde_json::from_str::<TunnelControlFrame>(&txt) {
                    Ok(TunnelControlFrame::RespStart {
                        req_id,
                        status,
                        headers,
                    }) => {
                        self.handle_resp_start(&connection_id, &req_id, status, headers);
                    }
                    Ok(TunnelControlFrame::RespError {
                        req_id,
                        status,
                        message,
                    }) => {
                        self.handle_resp_error(&connection_id, &req_id, status, message)
                            .await;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        crate::log_warn!(
                            target: "gemrelay::broker::tunnel",
                            "ignoring malformed control frame from '{client_id}': {err}"
                        );
                    }
                },
                Message::Binary(bin) => match decode_binary_chunk(&bin) {
                    Ok((meta, payload)) if meta.kind == ChunkKind::RespBody => {
                        self.handle_resp_chunk(
                            &connection_id,
                            &meta.req_id,
                            Bytes::copy_from_slice(payload),
                            meta.eof,
                        )
                        .await;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        crate::log_warn!(
                            target: "gemrelay::broker::tunnel",
                            "ignoring malformed binary frame from '{client_id}': {err}"
                        );
                    }
                },
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => break,
            }
        }

        writer_handle.abort();
    }

    fn register_agent_internal(
        &self,
        client_id: String,
        mention: Option<String>,
        workspace_hint: Option<String>,
        version: Option<String>,
        max_inflight: usize,
    ) -> (String, mpsc::Receiver<OutboundWsFrame>) {
        let connection_id = generate_tunnel_id("conn");
        let (tx, rx) = mpsc::channel(TUNNEL_QUEUE_CAPACITY);
        let now = unix_now();

        let replaced_conn_id = {
            let mut agents = self.agents.write().unwrap_or_else(|e| e.into_inner());
            let prev = agents.insert(
                client_id.clone(),
                ConnectedAgent {
                    connection_id: connection_id.clone(),
                    client_id: client_id.clone(),
                    mention: mention
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    workspace_hint: workspace_hint
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    version: version
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    connected_at_unix: now,
                    max_inflight,
                    inflight_count: Arc::new(AtomicUsize::new(0)),
                    tx,
                },
            );
            prev.map(|old| old.connection_id)
        };
        {
            let mut routing = self.routing.write().unwrap_or_else(|e| e.into_inner());
            if routing.last_active_client_id.is_none() {
                routing.last_active_client_id = Some(client_id.clone());
            }
        }

        if let Some(old_conn) = replaced_conn_id {
            self.fail_inflight_for_connection(
                &old_conn,
                StatusCode::SERVICE_UNAVAILABLE,
                "workstation reconnected with a new WebSocket tunnel",
            );
            crate::log_info!(
                target: "gemrelay::broker::tunnel",
                "agent '{client_id}' replaced prior tunnel {old_conn} with {connection_id}"
            );
        } else {
            crate::log_info!(
                target: "gemrelay::broker::tunnel",
                "agent '{client_id}' connected on WebSocket tunnel {connection_id} (max_inflight={max_inflight})"
            );
        }
        self.connect_notify.notify_waiters();

        (connection_id, rx)
    }

    fn unregister_agent(&self, client_id: &str, connection_id: &str) {
        let removed = {
            let mut agents = self.agents.write().unwrap_or_else(|e| e.into_inner());
            if agents
                .get(client_id)
                .is_some_and(|a| a.connection_id == connection_id)
            {
                agents.remove(client_id);
                true
            } else {
                false
            }
        };
        self.fail_inflight_for_connection(
            connection_id,
            StatusCode::SERVICE_UNAVAILABLE,
            "workstation WebSocket tunnel disconnected",
        );
        if removed {
            crate::log_info!(
                target: "gemrelay::broker::tunnel",
                "agent '{client_id}' disconnected from tunnel {connection_id}"
            );
        }
    }

    fn fail_inflight_for_connection(&self, connection_id: &str, status: StatusCode, message: &str) {
        let failed: Vec<InflightRequest> = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<String> = inflight
                .iter()
                .filter(|(_, req)| req.connection_id == connection_id)
                .map(|(k, _)| k.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| inflight.remove(&id))
                .collect()
        };
        for mut req in failed {
            req.inflight_counter.fetch_sub(1, Ordering::Relaxed);
            if let Some(tx) = req.header_tx.take() {
                let _ = tx.send(Err((status, message.to_owned())));
            }
            let _ = req.body_tx.try_send(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                message.to_owned(),
            )));
        }
    }

    /// Snapshot of currently connected workstation agents for `/broker/v1/health`.
    pub fn list_agents(&self) -> Vec<ConnectedAgentSummary> {
        let agents = self.agents.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ConnectedAgentSummary> = agents
            .values()
            .map(|a| ConnectedAgentSummary {
                client_id: a.client_id.clone(),
                mention: a.mention.clone(),
                workspace_hint: a.workspace_hint.clone(),
                version: a.version.clone(),
                connected_at_unix: a.connected_at_unix,
                inflight_requests: a.inflight_count.load(Ordering::Relaxed),
            })
            .collect();
        out.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        out
    }

    /// Resolve which connected workstation should handle an incoming `/mcp/*` request.
    pub fn resolve_target(
        &self,
        explicit_client_id: Option<&str>,
        mcp_session_id: Option<&str>,
        active_session_clients: &[String],
    ) -> Result<String, (StatusCode, &'static str, String)> {
        // Mode B: explicit `/mcp/by-client/{client_id}/{hub_key}` (read-only fast path).
        if let Some(explicit) = explicit_client_id.map(str::trim).filter(|s| !s.is_empty()) {
            let agents = self.agents.read().unwrap_or_else(|e| e.into_inner());
            if agents.contains_key(explicit) {
                return Ok(explicit.to_owned());
            }
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "agent_offline",
                format!("workstation '{explicit}' is not connected to the broker tunnel"),
            ));
        }

        let now = unix_now();

        // Mode A priority 1: sticky Mcp-Session-Id route.
        let sticky_target =
            if let Some(session_id) = mcp_session_id.map(str::trim).filter(|s| !s.is_empty()) {
                let mut routing = self.routing.write().unwrap_or_else(|e| e.into_inner());
                routing.mcp_session_routes.retain(|_, route| {
                    now.saturating_sub(route.last_used_unix) < MCP_SESSION_ROUTE_TTL_SEC
                });
                routing.mcp_session_routes.get_mut(session_id).map(|route| {
                    route.last_used_unix = now;
                    (session_id.to_owned(), route.client_id.clone())
                })
            } else {
                None
            };

        if let Some((session_id, target)) = sticky_target {
            let agents = self.agents.read().unwrap_or_else(|e| e.into_inner());
            if agents.contains_key(&target) {
                return Ok(target);
            }
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "agent_offline",
                format!(
                    "workstation '{target}' owning MCP session '{session_id}' is currently offline"
                ),
            ));
        }

        // Snapshot last_active_client_id without holding agents lock simultaneously.
        let last_owner = {
            let routing = self.routing.read().unwrap_or_else(|e| e.into_inner());
            routing.last_active_client_id.clone()
        };

        let agents = self.agents.read().unwrap_or_else(|e| e.into_inner());

        // Mode A priority 2: currently leased Chrome Broker session owner.
        for active_client in active_session_clients {
            if agents.contains_key(active_client) {
                return Ok(active_client.clone());
            }
        }

        // Mode A priority 3: most recently active session owner.
        if let Some(last_owner) = last_owner.as_deref()
            && agents.contains_key(last_owner)
        {
            return Ok(last_owner.to_owned());
        }

        // Mode A priority 4: single connected workstation fallback.
        if agents.len() == 1
            && let Some(only) = agents.keys().next()
        {
            return Ok(only.clone());
        }

        if agents.is_empty() {
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "no_agent_connected",
                "no workstation is currently connected to the broker reverse tunnel".to_owned(),
            ));
        }

        let names: Vec<&str> = agents.keys().map(String::as_str).collect();
        Err((
            StatusCode::CONFLICT,
            "ambiguous_agent_target",
            format!(
                "multiple workstations connected ({}) with no active session owner; use /mcp/by-client/<client_id>/<hub_key>",
                names.join(", ")
            ),
        ))
    }

    /// Forward an incoming Gemini Web HTTP MCP request over the WebSocket tunnel and stream the response back.
    ///
    /// For strictly read-only / idempotent MCP requests, if an active tunnel drops before
    /// response headers are committed, briefly waits for the workstation to reconnect and
    /// retries once transparently. Mutating / shell tools always fail fast.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_http_request(
        self: &Arc<Self>,
        explicit_client_id: Option<&str>,
        active_session_clients: &[String],
        method: String,
        query: Option<String>,
        req_headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Response, (StatusCode, Json<BrokerErrorBody>)> {
        let can_retry = is_idempotent_mcp_request(&method, &body);
        match self
            .dispatch_http_request_once(
                explicit_client_id,
                active_session_clients,
                method.clone(),
                query.clone(),
                req_headers,
                body.clone(),
            )
            .await
        {
            Ok(resp) => Ok(resp),
            Err((Some(dropped_client_id), first_err)) if can_retry => {
                let notified = self.connect_notify.notified();
                let already_back = {
                    let agents = self.agents.read().unwrap_or_else(|e| e.into_inner());
                    agents.contains_key(&dropped_client_id)
                };
                if !already_back {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(READONLY_RETRY_WAIT_MS),
                        notified,
                    )
                    .await;
                }
                let is_back = {
                    let agents = self.agents.read().unwrap_or_else(|e| e.into_inner());
                    agents.contains_key(&dropped_client_id)
                };
                if !is_back {
                    return Err(first_err);
                }
                crate::log_info!(
                    target: "gemrelay::broker::tunnel",
                    "retrying read-only MCP request after transient tunnel disconnect on '{dropped_client_id}'"
                );
                self.dispatch_http_request_once(
                    explicit_client_id,
                    active_session_clients,
                    method,
                    query,
                    req_headers,
                    body,
                )
                .await
                .map_err(|(_, err)| err)
            }
            Err((_, err)) => Err(err),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_http_request_once(
        self: &Arc<Self>,
        explicit_client_id: Option<&str>,
        active_session_clients: &[String],
        method: String,
        query: Option<String>,
        req_headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Response, (Option<String>, (StatusCode, Json<BrokerErrorBody>))> {
        let mcp_session_id = req_headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok());
        let target_client_id = self
            .resolve_target(explicit_client_id, mcp_session_id, active_session_clients)
            .map_err(|(status, code, msg)| (None, tunnel_err(status, code, msg)))?;

        let req_id = generate_tunnel_id("req");
        let (header_tx, header_rx) = oneshot::channel();
        let (body_tx, body_rx) = mpsc::channel(RESPONSE_BODY_CHANNEL_CAPACITY);

        let (agent_tx, connection_id, counter) = {
            let agents = self.agents.read().unwrap_or_else(|e| e.into_inner());
            let Some(agent) = agents.get(&target_client_id) else {
                return Err((
                    None,
                    tunnel_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "agent_offline",
                        format!("workstation '{target_client_id}' disconnected"),
                    ),
                ));
            };
            let current_inflight = agent.inflight_count.load(Ordering::Relaxed);
            if current_inflight >= agent.max_inflight {
                return Err((
                    None,
                    tunnel_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "agent_overloaded",
                        format!(
                            "workstation '{target_client_id}' reached max_inflight ({})",
                            agent.max_inflight
                        ),
                    ),
                ));
            }
            agent.inflight_count.fetch_add(1, Ordering::Relaxed);
            (
                agent.tx.clone(),
                agent.connection_id.clone(),
                agent.inflight_count.clone(),
            )
        };
        {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            inflight.insert(
                req_id.clone(),
                InflightRequest {
                    connection_id: connection_id.clone(),
                    client_id: target_client_id.clone(),
                    header_tx: Some(header_tx),
                    body_tx,
                    inflight_counter: counter,
                },
            );
        }

        let mut guard = InflightCleanupGuard {
            registry: self.clone(),
            req_id: req_id.clone(),
            agent_tx: agent_tx.clone(),
            completed: false,
        };

        let forwarded_headers = filter_request_headers(req_headers);
        let start_json = serde_json::to_string(&TunnelControlFrame::ReqStart {
            req_id: req_id.clone(),
            method,
            query,
            headers: forwarded_headers,
        })
        .map_err(|err| {
            (
                None,
                tunnel_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serialize_failed",
                    format!("failed to serialize ReqStart: {err}"),
                ),
            )
        })?;
        if agent_tx
            .send(OutboundWsFrame::Text(start_json))
            .await
            .is_err()
        {
            return Err((
                Some(target_client_id.clone()),
                tunnel_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "agent_offline",
                    format!("workstation '{target_client_id}' tunnel closed before dispatch"),
                ),
            ));
        }

        if body.is_empty() {
            let frame =
                encode_binary_chunk(ChunkKind::ReqBody, &req_id, true, &[]).map_err(|err| {
                    (
                        None,
                        tunnel_err(StatusCode::INTERNAL_SERVER_ERROR, "encode_failed", err),
                    )
                })?;
            if agent_tx.send(OutboundWsFrame::Binary(frame)).await.is_err() {
                return Err((
                    Some(target_client_id.clone()),
                    tunnel_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "agent_offline",
                        format!("workstation '{target_client_id}' tunnel closed during body send"),
                    ),
                ));
            }
        } else {
            let total = body.len();
            let mut offset = 0usize;
            while offset < total {
                let end = (offset + TUNNEL_CHUNK_RAW_BYTES).min(total);
                let eof = end >= total;
                let frame =
                    encode_binary_chunk(ChunkKind::ReqBody, &req_id, eof, &body[offset..end])
                        .map_err(|err| {
                            (
                                None,
                                tunnel_err(StatusCode::INTERNAL_SERVER_ERROR, "encode_failed", err),
                            )
                        })?;
                if agent_tx.send(OutboundWsFrame::Binary(frame)).await.is_err() {
                    return Err((
                        Some(target_client_id.clone()),
                        tunnel_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "agent_offline",
                            format!(
                                "workstation '{target_client_id}' tunnel closed during body send"
                            ),
                        ),
                    ));
                }
                offset = end;
            }
        }

        let head = match tokio::time::timeout(
            Duration::from_secs(TUNNEL_RESPONSE_HEAD_TIMEOUT_SEC),
            header_rx,
        )
        .await
        {
            Ok(Ok(Ok(head))) => head,
            Ok(Ok(Err((status, message)))) => {
                guard.completed = true;
                let retry_client = (status == StatusCode::SERVICE_UNAVAILABLE
                    && (message.contains("tunnel disconnected")
                        || message.contains("reconnected with a new WebSocket tunnel")))
                .then(|| target_client_id.clone());
                return Err((
                    retry_client,
                    tunnel_err(status, "upstream_mcp_error", message),
                ));
            }
            Ok(Err(_)) => {
                guard.completed = true;
                return Err((
                    Some(target_client_id.clone()),
                    tunnel_err(
                        StatusCode::BAD_GATEWAY,
                        "agent_disconnected",
                        format!(
                            "workstation '{target_client_id}' (tunnel {connection_id}) closed before replying"
                        ),
                    ),
                ));
            }
            Err(_) => {
                return Err((
                    None,
                    tunnel_err(
                        StatusCode::GATEWAY_TIMEOUT,
                        "agent_timeout",
                        format!(
                            "workstation '{target_client_id}' did not reply within {TUNNEL_RESPONSE_HEAD_TIMEOUT_SEC}s"
                        ),
                    ),
                ));
            }
        };

        let mut builder = Response::builder().status(head.status);
        for hdr in &head.headers {
            if is_hop_by_hop_header(&hdr.name) {
                continue;
            }
            if let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(hdr.name.as_bytes()),
                HeaderValue::from_str(&hdr.value),
            ) {
                builder = builder.header(name, val);
            }
        }

        let stream = TunneledResponseBodyStream { rx: body_rx, guard };
        builder.body(Body::from_stream(stream)).map_err(|err| {
            (
                None,
                tunnel_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "response_build_failed",
                    format!("failed to construct tunneled MCP response: {err}"),
                ),
            )
        })
    }

    fn handle_resp_start(
        &self,
        connection_id: &str,
        req_id: &str,
        status: u16,
        headers: Vec<TunnelHeader>,
    ) {
        let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
        let (owner_client_id, header_tx) = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inflight.get_mut(req_id) else {
                return;
            };
            if entry.connection_id != connection_id {
                return;
            }
            (entry.client_id.clone(), entry.header_tx.take())
        };

        if let Some(session_hdr) = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("mcp-session-id"))
            .map(|h| h.value.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            let now = unix_now();
            let mut routing = self.routing.write().unwrap_or_else(|e| e.into_inner());
            if routing.mcp_session_routes.len() >= MAX_MCP_SESSION_ROUTES {
                routing.mcp_session_routes.retain(|_, route| {
                    now.saturating_sub(route.last_used_unix) < MCP_SESSION_ROUTE_TTL_SEC
                });
            }
            routing.mcp_session_routes.insert(
                session_hdr,
                SessionRoute {
                    client_id: owner_client_id,
                    last_used_unix: now,
                },
            );
        }

        if let Some(tx) = header_tx {
            let _ = tx.send(Ok(TunnelResponseHead {
                status: status_code,
                headers,
            }));
        }
    }

    async fn handle_resp_chunk(
        &self,
        connection_id: &str,
        req_id: &str,
        payload: Bytes,
        eof: bool,
    ) {
        let body_tx = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inflight.get(req_id) else {
                return;
            };
            if entry.connection_id != connection_id {
                return;
            }
            let tx = entry.body_tx.clone();
            if eof && let Some(removed) = inflight.remove(req_id) {
                removed.inflight_counter.fetch_sub(1, Ordering::Relaxed);
            }
            tx
        };
        if !payload.is_empty() {
            let _ = body_tx.send(Ok(payload)).await;
        }
    }

    async fn handle_resp_error(
        &self,
        connection_id: &str,
        req_id: &str,
        status: u16,
        message: String,
    ) {
        let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
        let removed = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            let matches = inflight
                .get(req_id)
                .is_some_and(|e| e.connection_id == connection_id);
            if !matches {
                return;
            }
            inflight.remove(req_id)
        };
        if let Some(mut req) = removed {
            req.inflight_counter.fetch_sub(1, Ordering::Relaxed);
            if let Some(tx) = req.header_tx.take() {
                let _ = tx.send(Err((status_code, message)));
            } else {
                let _ = req.body_tx.send(Err(io::Error::other(message))).await;
            }
        }
    }

    fn finish_or_cancel_inflight(
        &self,
        req_id: &str,
        agent_tx: &mpsc::Sender<OutboundWsFrame>,
        completed: bool,
    ) {
        let still_active = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(removed) = inflight.remove(req_id) {
                removed.inflight_counter.fetch_sub(1, Ordering::Relaxed);
                true
            } else {
                false
            }
        };
        if still_active
            && !completed
            && let Ok(cancel_json) = serde_json::to_string(&TunnelControlFrame::ReqCancel {
                req_id: req_id.to_owned(),
            })
        {
            let _ = agent_tx.try_send(OutboundWsFrame::Text(cancel_json));
        }
    }
}

struct InflightCleanupGuard {
    registry: Arc<AgentRegistry>,
    req_id: String,
    agent_tx: mpsc::Sender<OutboundWsFrame>,
    completed: bool,
}

impl Drop for InflightCleanupGuard {
    fn drop(&mut self) {
        self.registry
            .finish_or_cancel_inflight(&self.req_id, &self.agent_tx, self.completed);
    }
}

struct TunneledResponseBodyStream {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    guard: InflightCleanupGuard,
}

impl Stream for TunneledResponseBodyStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
            Poll::Ready(None) => {
                self.guard.completed = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(crate) fn is_valid_client_id(client_id: &str) -> bool {
    !client_id.is_empty()
        && client_id.len() <= 128
        && client_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Returns true for hop-by-hop or reverse-proxy headers that must not be forwarded across the tunnel.
pub fn is_hop_by_hop_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "content-length"
            | "authorization"
    ) || lower.starts_with("cf-")
        || lower.starts_with("x-forwarded-")
}

fn filter_request_headers(headers: &HeaderMap) -> Vec<TunnelHeader> {
    let mut out = Vec::new();
    for (name, val) in headers {
        let name_str = name.as_str();
        if is_hop_by_hop_header(name_str) {
            continue;
        }
        if let Ok(val_str) = val.to_str() {
            out.push(TunnelHeader {
                name: name_str.to_owned(),
                value: val_str.to_owned(),
            });
        }
    }
    out
}

fn generate_tunnel_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    rand::fill(&mut bytes);
    format!("{prefix}_{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn tunnel_err(
    status: StatusCode,
    error: &str,
    message: impl Into<String>,
) -> (StatusCode, Json<BrokerErrorBody>) {
    (
        status,
        Json(BrokerErrorBody {
            error: error.to_owned(),
            message: message.into(),
            retry_after_sec: None,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_chunk_roundtrip_and_bounds_checks() {
        let raw = b"hello\x00binary\xffpayload";
        let encoded = encode_binary_chunk(ChunkKind::RespBody, "req_123", true, raw).unwrap();
        let (meta, payload) = decode_binary_chunk(&encoded).unwrap();
        assert_eq!(
            meta,
            BinaryChunkMeta {
                kind: ChunkKind::RespBody,
                req_id: "req_123".to_owned(),
                eof: true,
            }
        );
        assert_eq!(payload, raw);

        assert!(decode_binary_chunk(&[0, 0]).is_err());
        assert!(decode_binary_chunk(&[0, 0, 0, 0]).is_err());
        assert!(decode_binary_chunk(&[0, 0, 0, 10, b'{']).is_err());
    }

    #[test]
    fn resolve_target_follows_mode_b_session_owner_and_single_fallback() {
        let reg = Arc::new(AgentRegistry::new());
        let err = reg.resolve_target(None, None, &[]).unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.1, "no_agent_connected");

        let (c1, _rx1) = reg.register_agent_internal("pc-alpha".into(), None, None, None, 64);
        assert_eq!(reg.resolve_target(None, None, &[]).unwrap(), "pc-alpha");
        assert_eq!(
            reg.resolve_target(Some("pc-alpha"), None, &[]).unwrap(),
            "pc-alpha"
        );
        let offline = reg.resolve_target(Some("pc-beta"), None, &[]).unwrap_err();
        assert_eq!(offline.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(offline.1, "agent_offline");

        let (c2, _rx2) = reg.register_agent_internal("pc-beta".into(), None, None, None, 64);
        assert_eq!(
            reg.resolve_target(Some("pc-beta"), None, &[]).unwrap(),
            "pc-beta"
        );
        assert_eq!(
            reg.resolve_target(None, None, &["pc-beta".to_owned()])
                .unwrap(),
            "pc-beta"
        );

        reg.routing.write().unwrap().last_active_client_id = None;
        let conflict = reg.resolve_target(None, None, &[]).unwrap_err();
        assert_eq!(conflict.0, StatusCode::CONFLICT);
        assert_eq!(conflict.1, "ambiguous_agent_target");

        reg.unregister_agent("pc-alpha", &c1);
        reg.unregister_agent("pc-beta", &c2);
        assert!(reg.list_agents().is_empty());
    }

    #[test]
    fn reconnect_replaces_old_connection_without_stale_unregister_clobber() {
        let reg = Arc::new(AgentRegistry::new());
        let (c1, _rx1) = reg.register_agent_internal("pc-alpha".into(), None, None, None, 64);
        let (c2, _rx2) = reg.register_agent_internal("pc-alpha".into(), None, None, None, 64);
        assert_eq!(reg.list_agents().len(), 1);
        // Stale disconnect from c1 must NOT remove newer c2.
        reg.unregister_agent("pc-alpha", &c1);
        assert_eq!(reg.list_agents().len(), 1);
        reg.unregister_agent("pc-alpha", &c2);
        assert!(reg.list_agents().is_empty());
    }

    #[test]
    fn hop_by_hop_and_proxy_headers_are_filtered() {
        assert!(is_hop_by_hop_header("Host"));
        assert!(is_hop_by_hop_header("Authorization"));
        assert!(is_hop_by_hop_header("CF-Connecting-IP"));
        assert!(is_hop_by_hop_header("X-Forwarded-For"));
        assert!(is_hop_by_hop_header("Transfer-Encoding"));
        assert!(!is_hop_by_hop_header("Content-Type"));
        assert!(!is_hop_by_hop_header("Mcp-Session-Id"));
        assert!(!is_hop_by_hop_header("Accept"));
        assert!(!is_hop_by_hop_header("Origin"));
    }

    #[test]
    fn idempotent_mcp_request_classifier_allows_only_readonly_ops() {
        assert!(is_idempotent_mcp_request(
            "POST",
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#
        ));
        assert!(is_idempotent_mcp_request(
            "POST",
            br#"{"jsonrpc":"2.0","id":2,"method":"server/discover","params":{}}"#
        ));
        assert!(is_idempotent_mcp_request(
            "POST",
            br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"batch_read","arguments":{}}}"#
        ));
        assert!(!is_idempotent_mcp_request(
            "POST",
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"safe_patch","arguments":{}}}"#
        ));
        assert!(!is_idempotent_mcp_request(
            "POST",
            br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}"#
        ));
        assert!(!is_idempotent_mcp_request(
            "POST",
            br#"{"jsonrpc":"2.0","id":6,"method":"initialize","params":{}}"#
        ));
        assert!(!is_idempotent_mcp_request(
            "GET",
            br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#
        ));
    }

    #[tokio::test]
    async fn readonly_mcp_request_retries_once_on_transient_disconnect_while_writes_fail_fast() {
        let reg = Arc::new(AgentRegistry::new());
        let (c1, mut rx1) = reg.register_agent_internal("pc-flaky".into(), None, None, None, 16);

        let reg_bg = reg.clone();
        let reconnect_task = tokio::spawn(async move {
            let _ = rx1.recv().await;
            let _ = rx1.recv().await;
            reg_bg.unregister_agent("pc-flaky", &c1);
            tokio::time::sleep(Duration::from_millis(40)).await;
            let (c2, mut rx2) =
                reg_bg.register_agent_internal("pc-flaky".into(), None, None, None, 16);
            if let Some(OutboundWsFrame::Text(txt)) = rx2.recv().await
                && let Ok(TunnelControlFrame::ReqStart { req_id, .. }) =
                    serde_json::from_str::<TunnelControlFrame>(&txt)
            {
                let _ = rx2.recv().await;
                reg_bg.handle_resp_start(
                    &c2,
                    &req_id,
                    200,
                    vec![TunnelHeader {
                        name: "content-type".into(),
                        value: "application/json".into(),
                    }],
                );
                reg_bg
                    .handle_resp_chunk(&c2, &req_id, Bytes::from_static(br#"{"ok":true}"#), true)
                    .await;
            }
            c2
        });

        let headers = HeaderMap::new();
        let ro_body = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workspace_snapshot","arguments":{}}}"#,
        );
        let resp = reg
            .dispatch_http_request(None, &[], "POST".into(), None, &headers, ro_body)
            .await
            .expect("read-only call should recover on reconnect");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(bytes.as_ref(), br#"{"ok":true}"#);
        let c2 = reconnect_task.await.unwrap();

        let (c3, mut rx3) = reg.register_agent_internal("pc-flaky".into(), None, None, None, 16);
        let reg_drop = reg.clone();
        let drop_task = tokio::spawn(async move {
            let _ = rx3.recv().await;
            let _ = rx3.recv().await;
            reg_drop.unregister_agent("pc-flaky", &c3);
        });
        let write_body = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"safe_patch","arguments":{}}}"#,
        );
        let err = reg
            .dispatch_http_request(None, &[], "POST".into(), None, &headers, write_body)
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);
        drop_task.await.unwrap();
        reg.unregister_agent("pc-flaky", &c2);
    }
}
