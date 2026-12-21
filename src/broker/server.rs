//! Axum HTTP server for the dedicated Chrome CDP Broker (`gemrelay broker`).
//!
//! Runs exclusively on the Chrome host:
//! - Listens on a private network address (`--bind <tailscale-ip>:3007`) with Bearer auth.
//! - Talks to Chrome strictly over loopback (`127.0.0.1:<cdp_port>`).
//! - Coordinates global FIFO slot leasing, cross-workstation model cooldowns,
//!   ephemeral 0600 attachment staging, and orphan session TTL reclamation.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{
    HeaderName, HeaderValue, StatusCode,
    header::{AUTHORIZATION, CACHE_CONTROL},
};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::{Json, Router};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::{Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::cdp::{CdpClient, activate_tab, close_tab, list_targets, open_tab};
use crate::delegate::is_specific_gemini_chat_url;
use crate::gemini_dom::{
    DOM_STATE_BINDING_NAME, DomSelectors, PageProbe, WebToolKind, activate_web_tool, attach_files,
    click_start_research_plan, ensure_ui_mode, ensure_web_model_candidates,
    extract_generated_images, install_dom_observer, probe_page, probe_unblocked_page,
    read_deep_research_report, read_last_reply, send_follow_up_with_mode, send_prompt_with_mode,
    ui_mode_matches, web_model_matches,
};

use super::client::retry_backoff_with_jitter;
use super::protocol::*;
use super::tunnel::{AgentRegistry, MAX_HUB_MCP_BODY_BYTES, MAX_WS_FRAME_BYTES};
use super::{BrokerConfig, IpCidr};

const TOKEN_LENGTH: usize = 43;
const GEMINI_APP_URL: &str = "https://gemini.google.com/app";
const REAPER_INTERVAL_SEC: u64 = 10;
const MAX_TRIGGER_BYTES: usize = 64 * 1024;
const MAX_ATTACHMENTS_PER_SESSION: usize = 16;
const AUTH_FAIL_WINDOW_SEC: u64 = 60;
const AUTH_FAIL_THRESHOLD: u32 = 10;
const AUTH_BAN_DURATION_SEC: u64 = 300;
const MAX_AUTH_TRACKER_ENTRIES: usize = 4096;
const WARM_TAB_MAX_AGE_SEC: u64 = 600;
const WARM_POOL_REFRESH_SEC: u64 = 15;
const MAX_PROBE_WAIT_MS: u64 = 10_000;

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

struct WarmTab {
    cdp_port: u16,
    target: crate::cdp::CdpTarget,
    cdp: CdpClient,
    created_at_unix: u64,
}

struct QueueWaitGuard {
    counter: Arc<AtomicUsize>,
}

impl QueueWaitGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for QueueWaitGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// RAII guard for a newly opened Chrome tab during `handle_acquire_session`.
/// Ensures the tab is closed if setup fails OR if the HTTP client disconnects
/// mid-request and Axum cancels the handler Future.
struct TabGuard {
    cdp_port: u16,
    target_id: String,
    armed: bool,
}

impl TabGuard {
    fn new(cdp_port: u16, target_id: String, armed: bool) -> Self {
        Self {
            cdp_port,
            target_id,
            armed,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TabGuard {
    fn drop(&mut self) {
        if self.armed {
            let port = self.cdp_port;
            let id = self.target_id.clone();
            tokio::spawn(async move {
                let _ = close_tab(port, &id, Duration::from_secs(2)).await;
            });
        }
    }
}

#[derive(Default)]
struct AuthFailureEntry {
    window_start_unix: u64,
    failures: u32,
    banned_until_unix: u64,
}

struct ActiveSession {
    session_id: String,
    client_id: String,
    task_id: String,
    mention: Option<String>,
    cdp_port: u16,
    target_id: String,
    opened_new_tab: bool,
    cdp: Arc<AsyncMutex<CdpClient>>,
    state_notify: Arc<Notify>,
    _observer_guard: AbortOnDrop,
    ttl_sec: u64,
    expires_at_unix: u64,
    _permit: OwnedSemaphorePermit,
}

struct BrokerState {
    config: BrokerConfig,
    cdp_ports: Vec<u16>,
    port_load: Mutex<HashMap<u16, usize>>,
    warm_tabs: AsyncMutex<VecDeque<WarmTab>>,
    warm_notify: Arc<Notify>,
    token: [u8; TOKEN_LENGTH],
    hub_mcp_key: [u8; TOKEN_LENGTH],
    selectors: DomSelectors,
    slots: Arc<Semaphore>,
    waiting_count: Arc<AtomicUsize>,
    sessions: AsyncMutex<HashMap<String, ActiveSession>>,
    cooldowns: Mutex<BTreeMap<String, CooldownEntry>>,
    notified_blocks: Mutex<HashSet<String>>,
    auth_failures: Mutex<HashMap<String, AuthFailureEntry>>,
    tunnel: Arc<AgentRegistry>,
}

impl BrokerState {
    fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(raw) = auth_header else {
            return false;
        };
        let Some(candidate) = raw.strip_prefix("Bearer ").map(str::trim) else {
            return false;
        };
        constant_time_token_eq(candidate, &self.token)
    }

    fn verify_hub_mcp_key(&self, candidate: &str) -> bool {
        constant_time_token_eq(candidate.trim(), &self.hub_mcp_key)
    }

    fn check_auth_ban(&self, ip: &str) -> Option<u64> {
        let now = unix_now();
        let map = self.auth_failures.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get(ip)?;
        if entry.banned_until_unix > now {
            Some(entry.banned_until_unix - now)
        } else {
            None
        }
    }

    fn record_auth_failure(&self, ip: &str) {
        let now = unix_now();
        let mut map = self.auth_failures.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_AUTH_TRACKER_ENTRIES {
            map.retain(|_, e| {
                e.banned_until_unix > now
                    || now.saturating_sub(e.window_start_unix) < AUTH_FAIL_WINDOW_SEC
            });
            if map.len() >= MAX_AUTH_TRACKER_ENTRIES {
                map.clear();
            }
        }
        let entry = map.entry(ip.to_owned()).or_default();
        if now.saturating_sub(entry.window_start_unix) >= AUTH_FAIL_WINDOW_SEC {
            entry.window_start_unix = now;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= AUTH_FAIL_THRESHOLD {
            entry.banned_until_unix = now.saturating_add(AUTH_BAN_DURATION_SEC);
            crate::log_warn!(
                target: "gemrelay::broker::auth",
                "banning {ip} for {AUTH_BAN_DURATION_SEC}s after {} failed auth attempts",
                entry.failures
            );
        }
    }

    fn clear_auth_failures(&self, ip: &str) {
        let mut map = self.auth_failures.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(ip);
    }

    fn select_least_loaded_cdp_port(&self) -> u16 {
        let load = self.port_load.lock().unwrap_or_else(|e| e.into_inner());
        self.cdp_ports
            .iter()
            .copied()
            .min_by_key(|p| load.get(p).copied().unwrap_or(0))
            .unwrap_or(self.config.cdp_port)
    }

    fn increment_port_load(&self, port: u16) {
        let mut load = self.port_load.lock().unwrap_or_else(|e| e.into_inner());
        *load.entry(port).or_insert(0) += 1;
    }

    fn decrement_port_load(&self, port: u16) {
        let mut load = self.port_load.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = load.get_mut(&port) {
            *count = count.saturating_sub(1);
        }
    }

    async fn pop_warm_tab(&self) -> Option<WarmTab> {
        let now = unix_now();
        let mut popped = None;
        let mut stale = Vec::new();
        {
            let mut pool = self.warm_tabs.lock().await;
            while let Some(tab) = pool.pop_front() {
                if now.saturating_sub(tab.created_at_unix) <= WARM_TAB_MAX_AGE_SEC {
                    popped = Some(tab);
                    break;
                }
                stale.push((tab.cdp_port, tab.target.id));
            }
        }
        for (port, id) in stale {
            let _ = close_tab(port, &id, Duration::from_secs(2)).await;
        }
        if popped.is_some() {
            self.warm_notify.notify_one();
        }
        popped
    }

    fn clear_notified_blocks(&self, session_id: &str) {
        let prefix = format!("{session_id}:");
        let mut set = self
            .notified_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.retain(|entry| !entry.starts_with(&prefix));
    }

    fn active_cooldowns(&self) -> BTreeMap<String, CooldownEntry> {
        let now = unix_now();
        let mut map = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.until_unix > now);
        map.clone()
    }

    fn record_cooldown(
        &self,
        model: &str,
        retry_after_sec: u64,
        reason: Option<String>,
    ) -> BTreeMap<String, CooldownEntry> {
        let now = unix_now();
        let mut map = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, entry| entry.until_unix > now);
        map.insert(
            model.to_owned(),
            CooldownEntry {
                until_unix: now.saturating_add(retry_after_sec.max(1)),
                reason,
            },
        );
        let snapshot = map.clone();
        drop(map);
        let _ = persist_cooldowns(&self.config.state_dir, &snapshot);
        snapshot
    }

    fn maybe_notify_block(
        &self,
        session_id: &str,
        client_id: &str,
        mention: Option<&str>,
        blocked: &BlockedInfo,
    ) {
        let Some(webhook_url) = self.config.notify_webhook.clone() else {
            return;
        };
        let dedup_key = format!("{session_id}:{:?}", blocked.kind);
        {
            let mut set = self
                .notified_blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if set.len() > 2048 {
                set.clear();
            }
            if !set.insert(dedup_key) {
                return;
            }
        }
        let payload = serde_json::json!({
            "event": "gemrelay_broker_blocked",
            "session_id": session_id,
            "client_id": client_id,
            "mention": mention,
            "kind": blocked.kind,
            "reason": blocked.reason,
            "novnc_url": blocked.novnc_url,
            "retry_after_sec": blocked.retry_after_sec,
            "timestamp_unix": unix_now(),
        })
        .to_string();
        tokio::spawn(async move {
            if let Err(err) = post_http_webhook(&webhook_url, &payload).await {
                crate::log_warn!(
                    target: "gemrelay::broker::webhook",
                    "notify_webhook failed: {err}"
                );
            }
        });
    }
}

/// RAII guard for staged attachment files on the Chrome host (always removed on Drop).
struct StagedAttachments {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl StagedAttachments {
    fn stage(
        state_dir: &Path,
        session_id: &str,
        items: &[AttachmentPayload],
    ) -> Result<Self, (StatusCode, Json<BrokerErrorBody>)> {
        let dir = state_dir.join("attachments").join(session_id);
        fs::create_dir_all(&dir).map_err(|e| {
            broker_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "staging_error",
                format!("failed to create attachment staging dir: {e}"),
                None,
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        let mut total_bytes = 0usize;
        let mut files = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            let safe_name = sanitize_filename(&item.filename, idx);
            let decoded = STANDARD.decode(item.content_base64.trim()).map_err(|e| {
                let _ = fs::remove_dir_all(&dir);
                broker_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_attachment",
                    format!("attachment '{}' is not valid base64: {e}", item.filename),
                    None,
                )
            })?;
            total_bytes = total_bytes.saturating_add(decoded.len());
            if total_bytes > MAX_BROKER_ATTACHMENT_BYTES {
                let _ = fs::remove_dir_all(&dir);
                return Err(broker_err(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "attachment_too_large",
                    format!("total attachment bytes exceed {MAX_BROKER_ATTACHMENT_BYTES}"),
                    None,
                ));
            }
            let file_path = dir.join(safe_name);
            let mut f = fs::File::create(&file_path).map_err(|e| {
                let _ = fs::remove_dir_all(&dir);
                broker_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "staging_error",
                    format!("failed to stage attachment: {e}"),
                    None,
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            f.write_all(&decoded).map_err(|e| {
                let _ = fs::remove_dir_all(&dir);
                broker_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "staging_error",
                    format!("failed to write staged attachment: {e}"),
                    None,
                )
            })?;
            files.push(file_path);
        }
        Ok(Self { dir, files })
    }
}

impl Drop for StagedAttachments {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub async fn run_broker_server(
    config: BrokerConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    fs::create_dir_all(&config.state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o700));
    }
    let token = load_or_generate_token(&config.token_file)?;
    if let Ok(token_str) = std::str::from_utf8(&token) {
        crate::logging::register_secret(token_str);
    }
    let hub_mcp_key = load_or_generate_token(&config.hub_mcp_key_file)?;
    if let Ok(key_str) = std::str::from_utf8(&hub_mcp_key) {
        crate::logging::register_secret(key_str);
    }
    let selectors = DomSelectors::load_optional(config.selectors_path.as_deref())?;
    let initial_cooldowns = load_cooldowns(&config.state_dir);
    let max_concurrency = config.max_concurrency.max(1);
    let cdp_ports = config.effective_cdp_ports();

    let state = Arc::new(BrokerState {
        config: config.clone(),
        cdp_ports: cdp_ports.clone(),
        port_load: Mutex::new(HashMap::new()),
        warm_tabs: AsyncMutex::new(VecDeque::new()),
        warm_notify: Arc::new(Notify::new()),
        token,
        hub_mcp_key,
        selectors,
        slots: Arc::new(Semaphore::new(max_concurrency)),
        waiting_count: Arc::new(AtomicUsize::new(0)),
        sessions: AsyncMutex::new(HashMap::new()),
        cooldowns: Mutex::new(initial_cooldowns),
        notified_blocks: Mutex::new(HashSet::new()),
        auth_failures: Mutex::new(HashMap::new()),
        tunnel: Arc::new(AgentRegistry::new()),
    });

    let shutdown = CancellationToken::new();
    spawn_orphan_reaper(state.clone(), shutdown.clone());
    if config.warm_pool_size > 0 {
        spawn_warm_pool_maintainer(state.clone(), shutdown.clone());
    }

    let app = build_broker_router(state.clone());

    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    let addr = listener.local_addr()?;
    let lan_udp_port = match config.lan_discovery_port {
        Some(0) => None,
        Some(port) => Some(port),
        None if !addr.ip().is_loopback() => Some(super::lan_discovery::DEFAULT_LAN_DISCOVERY_PORT),
        None => None,
    };
    if let Some(udp_port) = lan_udp_port {
        let udp_bind = SocketAddr::new(addr.ip(), udp_port);
        match super::lan_discovery::spawn_lan_discovery_responder(
            udp_bind,
            addr.port(),
            state.token.to_vec(),
            config.allow_cidrs.clone(),
            shutdown.clone(),
        )
        .await
        {
            Ok(bound) => crate::log_info!(
                target: "gemrelay::broker",
                "encrypted LAN discovery responder listening on udp://{bound} -> http_port={}",
                addr.port()
            ),
            Err(err) => crate::log_warn!(
                target: "gemrelay::broker",
                "failed to bind LAN discovery responder on udp://{udp_bind}: {err}"
            ),
        }
    }
    if !addr.ip().is_loopback() {
        if config.allow_cidrs.is_empty() {
            crate::log_warn!(
                target: "gemrelay::broker",
                "listening on non-loopback address {addr} without --allow-cidrs; prefer --bind 127.0.0.1:3007 behind cloudflared, or restrict direct LAN peers with --allow-cidrs (e.g. 192.168.0.0/16)"
            );
        } else {
            let allowed = config
                .allow_cidrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            crate::log_info!(
                target: "gemrelay::broker",
                "listening on {addr} with LAN allowlist [loopback, {allowed}]"
            );
        }
    }
    if let Some(webhook) = config.notify_webhook.as_deref() {
        let trimmed = webhook.trim();
        if trimmed.contains(['\r', '\n', '\0'])
            || (!trimmed.starts_with("http://") && !trimmed.starts_with("https://"))
        {
            crate::log_warn!(
                target: "gemrelay::broker",
                "--notify-webhook must be a valid http:// or https:// URL without control characters"
            );
        }
    }
    match list_targets(config.cdp_port, Duration::from_secs(2)).await {
        Ok(targets) => crate::log_info!(
            target: "gemrelay::broker",
            "listening on {addr}; cdp=127.0.0.1:{} (reachable, {} targets); max_concurrency={max_concurrency}; hub_mcp_key_file={}",
            config.cdp_port,
            targets.len(),
            config.hub_mcp_key_file.display()
        ),
        Err(err) => crate::log_warn!(
            target: "gemrelay::broker",
            "listening on {addr}; cdp=127.0.0.1:{} (NOT reachable yet: {err}); max_concurrency={max_concurrency}; hub_mcp_key_file={}",
            config.cdp_port,
            config.hub_mcp_key_file.display()
        ),
    }

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = tokio::signal::ctrl_c().await;
        shutdown.cancel();
    })
    .await?;
    Ok(())
}

fn constant_time_token_eq(candidate: &str, expected: &[u8; TOKEN_LENGTH]) -> bool {
    let mut received = [0u8; TOKEN_LENGTH];
    for (idx, slot) in received.iter_mut().enumerate() {
        *slot = candidate.as_bytes().get(idx).copied().unwrap_or(0);
    }
    let equal = received.ct_eq(expected);
    let same_len = (candidate.len() as u64).ct_eq(&(TOKEN_LENGTH as u64));
    bool::from(equal & same_len)
}

fn build_broker_router(state: Arc<BrokerState>) -> Router {
    let broker_api = Router::new()
        .route("/broker/v1/health", get(handle_health))
        .route("/broker/v1/ready", get(handle_ready))
        .route("/broker/v1/sessions", post(handle_acquire_session))
        .route("/broker/v1/sessions/{id}/probe", get(handle_probe_session))
        .route("/broker/v1/sessions/{id}/nudge", post(handle_nudge_session))
        .route(
            "/broker/v1/sessions/{id}/confirm-research",
            post(handle_confirm_research),
        )
        .route(
            "/broker/v1/sessions/{id}/images",
            get(handle_extract_images),
        )
        .route("/broker/v1/sessions/{id}", delete(handle_release_session))
        .route(
            "/broker/v1/cooldowns",
            get(handle_get_cooldowns).post(handle_report_cooldown),
        )
        .route("/broker/v1/log-level", post(handle_set_log_level))
        .route("/broker/v1/agent-ws", get(handle_agent_ws))
        .layer(DefaultBodyLimit::max(MAX_BROKER_BODY_BYTES))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer,
        ));

    let hub_mcp = Router::new()
        .route("/mcp/{hub_key}", any(handle_hub_mcp_default))
        .route(
            "/mcp/by-client/{client_id}/{hub_key}",
            any(handle_hub_mcp_by_client),
        )
        .layer(DefaultBodyLimit::max(MAX_HUB_MCP_BODY_BYTES))
        .route_layer(middleware::from_fn(hub_sse_safe_headers));

    Router::new()
        .merge(broker_api)
        .merge(hub_mcp)
        .with_state(state)
}

async fn hub_sse_safe_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    headers.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    response
}

async fn handle_agent_ws(
    State(state): State<Arc<BrokerState>>,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let registry = state.tunnel.clone();
    ws.max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| registry.serve_agent_websocket(socket))
}

async fn handle_hub_mcp_default(
    State(state): State<Arc<BrokerState>>,
    AxumPath(hub_key): AxumPath<String>,
    request: Request,
) -> Result<Response, (StatusCode, Json<BrokerErrorBody>)> {
    dispatch_hub_mcp(state, None, hub_key, request).await
}

async fn handle_hub_mcp_by_client(
    State(state): State<Arc<BrokerState>>,
    AxumPath((client_id, hub_key)): AxumPath<(String, String)>,
    request: Request,
) -> Result<Response, (StatusCode, Json<BrokerErrorBody>)> {
    dispatch_hub_mcp(state, Some(client_id), hub_key, request).await
}

async fn dispatch_hub_mcp(
    state: Arc<BrokerState>,
    explicit_client_id: Option<String>,
    hub_key: String,
    request: Request,
) -> Result<Response, (StatusCode, Json<BrokerErrorBody>)> {
    let client_ip = extract_client_ip(&request, &state.config.trusted_proxies);
    if let Some(retry_after_sec) = state.check_auth_ban(&client_ip) {
        crate::log_warn!(
            target: "gemrelay::broker::auth",
            "rejected banned client {client_ip} on /mcp (retry_after={retry_after_sec}s)"
        );
        return Err(broker_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_auth_failures",
            "temporarily blocked after repeated authentication failures",
            Some(retry_after_sec),
        ));
    }
    if !state.verify_hub_mcp_key(&hub_key) {
        state.record_auth_failure(&client_ip);
        crate::log_warn!(
            target: "gemrelay::broker::auth",
            "rejected invalid hub_mcp_key from {client_ip}"
        );
        return Err(broker_err(
            StatusCode::NOT_FOUND,
            "not_found",
            "not found",
            None,
        ));
    }
    state.clear_auth_failures(&client_ip);
    let method = request.method().as_str().to_owned();
    let query = request.uri().query().map(str::to_owned);
    let headers = request.headers().clone();
    let body = axum::body::to_bytes(request.into_body(), MAX_HUB_MCP_BODY_BYTES)
        .await
        .map_err(|err| {
            broker_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                "mcp_body_too_large",
                format!(
                    "failed to read MCP request body (max {MAX_HUB_MCP_BODY_BYTES} bytes): {err}"
                ),
                None,
            )
        })?;
    let active_clients: Vec<String> = {
        let guard = state.sessions.lock().await;
        guard.values().map(|s| s.client_id.clone()).collect()
    };
    if explicit_client_id.is_none() && super::mcp_fallback::is_fallback_session(&headers) {
        if super::mcp_fallback::is_tools_call_request(&method, &body) {
            if state
                .tunnel
                .resolve_target(None, None, &active_clients)
                .is_ok()
            {
                return Ok(super::mcp_fallback::expired_fallback_session_response());
            }
        } else if let Some(resp) =
            super::mcp_fallback::try_handle_fallback(&method, &headers, &body, None)
        {
            return Ok(resp);
        }
    }
    match state
        .tunnel
        .dispatch_http_request(
            explicit_client_id.as_deref(),
            &active_clients,
            method.clone(),
            query,
            &headers,
            body.clone(),
        )
        .await
    {
        Ok(resp) => Ok(resp),
        Err((status, Json(err))) => {
            if explicit_client_id.is_none()
                && super::mcp_fallback::is_fallback_eligible_error(&err)
                && let Some(resp) =
                    super::mcp_fallback::try_handle_fallback(&method, &headers, &body, Some(&err))
            {
                return Ok(resp);
            }
            Err((status, Json(err)))
        }
    }
}

fn peer_is_trusted_proxy(trusted_proxies: &[IpCidr], peer_ip: IpAddr) -> bool {
    let normalized = match peer_ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    if normalized.is_loopback() {
        return true;
    }
    trusted_proxies.iter().any(|cidr| cidr.contains(normalized))
}

fn extract_client_ip(request: &Request, trusted_proxies: &[IpCidr]) -> String {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    if peer_ip.is_some_and(|ip| peer_is_trusted_proxy(trusted_proxies, ip)) {
        if let Some(cf_ip) = request
            .headers()
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return cf_ip.to_owned();
        }
        if let Some(xff) = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return xff.to_owned();
        }
    }
    if let Some(ip) = peer_ip {
        return ip.to_string();
    }
    "unknown".to_owned()
}

fn peer_ip_allowed(allow_cidrs: &[IpCidr], peer_ip: IpAddr) -> bool {
    if allow_cidrs.is_empty() {
        return true;
    }
    let normalized = match peer_ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    if normalized.is_loopback() {
        return true;
    }
    allow_cidrs.iter().any(|cidr| cidr.contains(normalized))
}

async fn require_bearer(
    State(state): State<Arc<BrokerState>>,
    request: Request,
    next: Next,
) -> Result<Response, (StatusCode, Json<BrokerErrorBody>)> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let started = std::time::Instant::now();
    if !state.config.allow_cidrs.is_empty()
        && let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>()
        && !peer_ip_allowed(&state.config.allow_cidrs, peer.ip())
    {
        crate::log_warn!(
            target: "gemrelay::broker::auth",
            "rejected {method} {path} from disallowed peer {}",
            peer.ip()
        );
        return Err(broker_err(
            StatusCode::FORBIDDEN,
            "ip_not_allowed",
            format!("direct connection from {} is not allowed", peer.ip()),
            None,
        ));
    }
    let client_ip = extract_client_ip(&request, &state.config.trusted_proxies);
    if let Some(retry_after_sec) = state.check_auth_ban(&client_ip) {
        crate::log_warn!(
            target: "gemrelay::broker::auth",
            "rejected banned client {client_ip} on {method} {path} (retry_after={retry_after_sec}s)"
        );
        return Err(broker_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_auth_failures",
            "temporarily blocked after repeated authentication failures",
            Some(retry_after_sec),
        ));
    }
    let auth = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !state.verify_bearer(auth) {
        state.record_auth_failure(&client_ip);
        crate::log_warn!(
            target: "gemrelay::broker::auth",
            "unauthorized {method} {path} from {client_ip}"
        );
        return Err(broker_err(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "missing or invalid Bearer token",
            None,
        ));
    }
    state.clear_auth_failures(&client_ip);
    let response = next.run(request).await;
    let status = response.status().as_u16();
    let elapsed_ms = started.elapsed().as_millis();
    if status >= 500 {
        crate::log_warn!(
            target: "gemrelay::broker::http",
            "{client_ip} {method} {path} -> {status} ({elapsed_ms} ms)"
        );
    } else {
        crate::log_debug!(
            target: "gemrelay::broker::http",
            "{client_ip} {method} {path} -> {status} ({elapsed_ms} ms)"
        );
    }
    Ok(response)
}

async fn build_health_response(state: &Arc<BrokerState>) -> BrokerHealthResponse {
    let mut cdp_reachable = false;
    for &port in &state.cdp_ports {
        if list_targets(port, Duration::from_secs(2)).await.is_ok() {
            cdp_reachable = true;
            break;
        }
    }
    let active_sessions = {
        let guard = state.sessions.lock().await;
        guard
            .values()
            .map(|s| ActiveSessionSummary {
                session_id: s.session_id.clone(),
                client_id: s.client_id.clone(),
                task_id: s.task_id.clone(),
                mention: s.mention.clone(),
                expires_at_unix: s.expires_at_unix,
            })
            .collect()
    };
    let warm_tabs_ready = state.warm_tabs.lock().await.len();
    BrokerHealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        cdp_port: state.config.cdp_port,
        cdp_reachable,
        max_concurrency: state.config.max_concurrency.max(1),
        active_sessions,
        queue_depth: state.waiting_count.load(Ordering::Relaxed),
        cooldowns: state.active_cooldowns(),
        log_level: Some(crate::logging::max_level().as_str().to_ascii_lowercase()),
        connected_agents: state.tunnel.list_agents(),
        cdp_ports: state.cdp_ports.clone(),
        warm_tabs_ready,
    }
}

async fn handle_set_log_level(
    Json(req): Json<SetLogLevelRequest>,
) -> Result<Json<SetLogLevelResponse>, (StatusCode, Json<BrokerErrorBody>)> {
    let parsed = crate::logging::LogLevel::parse(&req.level)
        .map_err(|msg| broker_err(StatusCode::BAD_REQUEST, "invalid_log_level", msg, None))?;
    crate::logging::set_level(parsed);
    let level_str = parsed.as_str().to_ascii_lowercase();
    crate::log_info!(
        target: "gemrelay::broker",
        "runtime log level updated to '{level_str}'"
    );
    Ok(Json(SetLogLevelResponse {
        ok: true,
        log_level: level_str,
    }))
}

async fn handle_health(State(state): State<Arc<BrokerState>>) -> Json<BrokerHealthResponse> {
    Json(build_health_response(&state).await)
}

async fn handle_ready(
    State(state): State<Arc<BrokerState>>,
) -> (StatusCode, Json<BrokerHealthResponse>) {
    let body = build_health_response(&state).await;
    let status = if body.cdp_reachable {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body))
}

async fn handle_get_cooldowns(State(state): State<Arc<BrokerState>>) -> Json<CooldownsResponse> {
    Json(CooldownsResponse {
        cooldowns: state.active_cooldowns(),
    })
}

async fn handle_report_cooldown(
    State(state): State<Arc<BrokerState>>,
    Json(req): Json<ReportCooldownRequest>,
) -> Json<CooldownsResponse> {
    let cooldowns = state.record_cooldown(&req.model, req.retry_after_sec, req.reason);
    Json(CooldownsResponse { cooldowns })
}

async fn handle_acquire_session(
    State(state): State<Arc<BrokerState>>,
    Json(req): Json<AcquireSessionRequest>,
) -> Result<(StatusCode, Json<AcquireSessionResponse>), (StatusCode, Json<BrokerErrorBody>)> {
    if req.trigger_text.len() > MAX_TRIGGER_BYTES {
        return Err(broker_err(
            StatusCode::BAD_REQUEST,
            "trigger_too_large",
            format!("trigger_text exceeds {MAX_TRIGGER_BYTES} bytes"),
            None,
        ));
    }
    if req.attachments.len() > MAX_ATTACHMENTS_PER_SESSION {
        return Err(broker_err(
            StatusCode::BAD_REQUEST,
            "too_many_attachments",
            format!("attachments exceed maximum of {MAX_ATTACHMENTS_PER_SESSION}"),
            None,
        ));
    }

    // 1. Check global model cooldowns before waiting for a browser slot.
    let active_cd = state.active_cooldowns();
    let now = unix_now();
    let effective_models = if !req.web_model_candidates.is_empty() {
        let mut available = Vec::new();
        let mut min_retry: Option<u64> = None;
        for cand in &req.web_model_candidates {
            if let Some(entry) = active_cd.get(cand).or_else(|| active_cd.get("*"))
                && entry.until_unix > now
            {
                let rem = entry.until_unix - now;
                min_retry = Some(min_retry.map_or(rem, |cur| cur.min(rem)));
            } else {
                available.push(cand.clone());
            }
        }
        if available.is_empty() {
            return Err(broker_err(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "all requested web models are in global broker cooldown",
                min_retry,
            ));
        }
        available
    } else {
        Vec::new()
    };

    // 2. Acquire a browser slot from the global FIFO semaphore (RAII guard prevents counter leak on disconnect).
    let permit_res = {
        let _wait_guard = QueueWaitGuard::enter(state.waiting_count.clone());
        let wait_dur = Duration::from_secs(req.queue_wait_sec.clamp(1, 1800));
        tokio::time::timeout(wait_dur, state.slots.clone().acquire_owned()).await
    };

    let permit = match permit_res {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => {
            return Err(broker_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "broker_shutting_down",
                "broker semaphore closed",
                None,
            ));
        }
        Err(_) => {
            return Err(broker_err(
                StatusCode::CONFLICT,
                "slot_busy",
                format!(
                    "browser slot remained busy after waiting {}s",
                    req.queue_wait_sec
                ),
                None,
            ));
        }
    };

    // 3. Reuse an existing matching Gemini chat tab when continue_chat=true, otherwise claim a
    // pre-warmed tab from the warm pool or open a fresh tab on the least-loaded Chrome CDP port.
    let requested_url = if req.continue_chat {
        req.chat_url.as_deref().unwrap_or(GEMINI_APP_URL)
    } else {
        GEMINI_APP_URL
    };
    let max_attempts = if req.continue_chat { 1 } else { 2 };
    for attempt in 0..max_attempts {
        let mut reused_target = None;
        let mut preconnected_cdp: Option<CdpClient> = None;
        let mut selected_port = state.select_least_loaded_cdp_port();

        if req.continue_chat && is_specific_gemini_chat_url(requested_url) {
            for &port in &state.cdp_ports {
                if let Ok(targets) = list_targets(port, Duration::from_secs(3)).await
                    && let Some(found) = targets
                        .into_iter()
                        .find(|t| t.target_type == "page" && t.url == requested_url)
                {
                    selected_port = port;
                    reused_target = Some(found);
                    break;
                }
            }
        } else if !req.continue_chat
            && attempt == 0
            && let Some(warm) = state.pop_warm_tab().await
        {
            selected_port = warm.cdp_port;
            reused_target = Some(warm.target);
            preconnected_cdp = Some(warm.cdp);
        }

        let (target, opened_new_tab) = match (reused_target, preconnected_cdp.is_some()) {
            (Some(warm_target), true) => (warm_target, true),
            (Some(existing), false) => (existing, false),
            (None, _) => {
                match open_tab(selected_port, requested_url, Duration::from_secs(5)).await {
                    Ok(opened) => (opened, true),
                    Err(e) => {
                        if attempt + 1 < max_attempts {
                            tokio::time::sleep(retry_backoff_with_jitter(attempt, 1200, 3000))
                                .await;
                            continue;
                        }
                        return Err(broker_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "cdp_unavailable",
                            format!("Chrome CDP on 127.0.0.1:{selected_port} unavailable: {e}"),
                            None,
                        ));
                    }
                }
            }
        };

        let mut tab_guard = TabGuard::new(selected_port, target.id.clone(), opened_new_tab);
        match setup_session_on_tab(
            &state,
            &req,
            &effective_models,
            selected_port,
            &target,
            opened_new_tab,
            preconnected_cdp,
            &mut tab_guard,
        )
        .await
        {
            Ok(SetupOutcome::Blocked(response)) => {
                return Ok((StatusCode::OK, Json(response)));
            }
            Ok(SetupOutcome::Ready {
                response,
                cdp,
                state_notify,
                observer_guard,
                ttl_sec,
                expires_at_unix,
            }) => {
                let active = ActiveSession {
                    session_id: response.session_id.clone(),
                    client_id: req.client_id.clone(),
                    task_id: req.task_id.clone(),
                    mention: req.mention.clone(),
                    cdp_port: selected_port,
                    target_id: target.id.clone(),
                    opened_new_tab,
                    cdp: Arc::new(AsyncMutex::new(cdp)),
                    state_notify,
                    _observer_guard: observer_guard,
                    ttl_sec,
                    expires_at_unix,
                    _permit: permit,
                };
                state.increment_port_load(selected_port);
                state
                    .sessions
                    .lock()
                    .await
                    .insert(response.session_id.clone(), active);
                state.tunnel.set_active_owner(&req.client_id);
                tab_guard.disarm();
                return Ok((StatusCode::CREATED, Json(response)));
            }
            Err((_status, body))
                if attempt + 1 < max_attempts
                    && opened_new_tab
                    && matches!(
                        body.0.error.as_str(),
                        "cdp_unavailable" | "dom_error" | "send_failed"
                    ) =>
            {
                eprintln!(
                    "gemrelay broker WARNING: fresh tab setup failed ({}: {}); retrying on a new tab",
                    body.0.error, body.0.message
                );
                drop(tab_guard);
                tokio::time::sleep(retry_backoff_with_jitter(attempt, 1200, 3000)).await;
            }
            Err(err) => return Err(err),
        }
    }
    Err(broker_err(
        StatusCode::SERVICE_UNAVAILABLE,
        "cdp_unavailable",
        "failed to initialize Gemini Web session after retry",
        None,
    ))
}

enum SetupOutcome {
    Blocked(AcquireSessionResponse),
    Ready {
        response: AcquireSessionResponse,
        cdp: CdpClient,
        state_notify: Arc<Notify>,
        observer_guard: AbortOnDrop,
        ttl_sec: u64,
        expires_at_unix: u64,
    },
}

async fn attach_dom_state_listener(
    cdp: &CdpClient,
    selectors: &DomSelectors,
    notify: Arc<Notify>,
) -> AbortOnDrop {
    if cdp
        .enable_runtime_binding(DOM_STATE_BINDING_NAME)
        .await
        .is_err()
    {
        return AbortOnDrop(None);
    }
    if !install_dom_observer(cdp, selectors).await.unwrap_or(false) {
        return AbortOnDrop(None);
    }
    let mut rx = cdp.subscribe_events();
    let handle = tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if ev.method == "Runtime.bindingCalled"
                        && ev.params.get("name").and_then(|v| v.as_str())
                            == Some(DOM_STATE_BINDING_NAME)
                    {
                        notify.notify_waiters();
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    notify.notify_waiters();
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    AbortOnDrop(Some(handle))
}

#[allow(clippy::too_many_arguments)]
async fn setup_session_on_tab(
    state: &Arc<BrokerState>,
    req: &AcquireSessionRequest,
    effective_models: &[String],
    cdp_port: u16,
    target: &crate::cdp::CdpTarget,
    opened_new_tab: bool,
    preconnected_cdp: Option<CdpClient>,
    tab_guard: &mut TabGuard,
) -> Result<SetupOutcome, (StatusCode, Json<BrokerErrorBody>)> {
    let background_only = state.config.max_concurrency > 1;
    let cdp = match preconnected_cdp {
        Some(existing) => existing,
        None => {
            let Some(ws_url) = target.web_socket_debugger_url.as_deref() else {
                return Err(broker_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "cdp_unavailable",
                    "selected Chrome tab has no webSocketDebuggerUrl",
                    None,
                ));
            };
            if !background_only {
                let _ = activate_tab(cdp_port, &target.id, Duration::from_secs(2)).await;
            }
            CdpClient::connect(ws_url, Duration::from_secs(5))
                .await
                .map_err(|e| {
                    broker_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "cdp_unavailable",
                        format!("CDP connect failed: {e}"),
                        None,
                    )
                })?
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), cdp.set_focus_emulation(true)).await;
    if !background_only {
        let _ = tokio::time::timeout(Duration::from_secs(2), cdp.bring_to_front()).await;
    }

    // 4. Wait briefly for Gemini Web input readiness and check human/rate-limit blocks.
    let probe = wait_for_ready_or_block(&cdp, &state.selectors, Duration::from_secs(45))
        .await
        .map_err(|e| {
            broker_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "dom_error",
                format!("failed to probe Gemini Web page: {e}"),
                None,
            )
        })?;

    let session_id = generate_session_id();
    if let Some(blocked) = classify_block(&probe, state.config.novnc_url.as_deref()) {
        if blocked.kind == BlockedKind::RateLimited {
            let model = probe
                .web_model
                .as_deref()
                .or_else(|| effective_models.first().map(String::as_str))
                .unwrap_or("*");
            state.record_cooldown(
                model,
                blocked.retry_after_sec.unwrap_or(600),
                Some(blocked.reason.clone()),
            );
        } else {
            state.maybe_notify_block(
                &session_id,
                &req.client_id,
                req.mention.as_deref(),
                &blocked,
            );
        }
        // Keep the tab open on ApprovalCard so the operator can approve in Chrome/noVNC.
        if blocked.kind == BlockedKind::ApprovalCard {
            tab_guard.disarm();
        }
        return Ok(SetupOutcome::Blocked(AcquireSessionResponse {
            session_id,
            target_id: target.id.clone(),
            chat_url: probe.url,
            opened_new_tab,
            ui_mode: probe.ui_mode,
            web_model: probe.web_model,
            baseline_replies: probe.reply_count,
            blocked: Some(blocked),
        }));
    }

    // 5. Apply optional UI mode & filtered web model gates, then verify pre-send.
    let mut active_ui_mode = probe.ui_mode.clone();
    if let Some(expected_mode) = req.ui_mode.as_deref() {
        let observed = ensure_ui_mode(&cdp, &state.selectors, expected_mode)
            .await
            .map_err(|e| {
                broker_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "gate_mismatch",
                    format!("ui_mode gate failed: {e}"),
                    None,
                )
            })?;
        active_ui_mode = Some(observed);
    }
    let mut active_model = probe.web_model.clone();
    if !effective_models.is_empty() {
        let observed = ensure_web_model_candidates(&cdp, &state.selectors, effective_models)
            .await
            .map_err(|e| {
                broker_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "gate_mismatch",
                    format!("web_model gate failed: {e}"),
                    None,
                )
            })?;
        active_model = Some(observed);
    }
    let mut baseline_replies = probe.reply_count;
    if req.ui_mode.is_some() || !effective_models.is_empty() {
        let verify = probe_unblocked_page(&cdp, &state.selectors)
            .await
            .map_err(|e| {
                broker_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "dom_error",
                    format!("pre-send gate verification probe failed: {e}"),
                    None,
                )
            })?;
        if let Some(expected_mode) = req.ui_mode.as_deref()
            && (!req.continue_chat || verify.ui_mode.is_some())
            && !ui_mode_matches(verify.ui_mode.as_deref(), expected_mode)
        {
            return Err(broker_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "gate_mismatch",
                format!(
                    "pre-send verification failed for ui_mode '{expected_mode}' (observed: {:?})",
                    verify.ui_mode
                ),
                None,
            ));
        }
        if !effective_models.is_empty()
            && !effective_models
                .iter()
                .any(|c| web_model_matches(verify.web_model.as_deref(), c))
        {
            return Err(broker_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "gate_mismatch",
                format!(
                    "pre-send verification failed for web_model {:?} (observed: {:?})",
                    effective_models, verify.web_model
                ),
                None,
            ));
        }
        if verify.ui_mode.is_some() {
            active_ui_mode = verify.ui_mode;
        }
        if verify.web_model.is_some() {
            active_model = verify.web_model;
        }
        baseline_replies = verify.reply_count;
    }

    // 5b. Activate optional specialized Gemini Web tool (Deep Research / Create image).
    if let Some(raw_tool) = req.web_tool.as_deref() {
        let Some(tool) = WebToolKind::parse(raw_tool) else {
            return Err(broker_err(
                StatusCode::BAD_REQUEST,
                "invalid_web_tool",
                format!("unsupported web_tool '{raw_tool}'"),
                None,
            ));
        };
        match activate_web_tool(&cdp, &state.selectors, tool).await {
            Ok(true) => {}
            Ok(false) => {
                if tool == WebToolKind::DeepResearch {
                    return Err(broker_err(
                        StatusCode::BAD_GATEWAY,
                        "web_tool_not_found",
                        "Deep Research tool control was not found in Gemini Web UI; ensure the account has Deep Research access and the Tools drawer is visible",
                        None,
                    ));
                }
                eprintln!(
                    "gemrelay broker WARNING: web_tool '{}' control not found in Gemini UI; continuing with prompt",
                    tool.as_str()
                );
            }
            Err(e) => {
                return Err(broker_err(
                    StatusCode::BAD_GATEWAY,
                    "dom_error",
                    format!("failed to activate web_tool '{}': {e}", tool.as_str()),
                    None,
                ));
            }
        }
    }

    // 6. Stage attachments (0600) -> attach via CDP -> automatically delete on scope exit.
    if !req.attachments.is_empty() {
        let staged =
            StagedAttachments::stage(&state.config.state_dir, &session_id, &req.attachments)?;
        attach_files(&cdp, &state.selectors, &staged.files)
            .await
            .map_err(|e| {
                broker_err(
                    StatusCode::BAD_GATEWAY,
                    "attachment_failed",
                    format!("CDP attach_files failed: {e}"),
                    None,
                )
            })?;
        // `staged` drops here and removes the temporary directory immediately.
    }

    // 7. Inject mention (skipped when continuing an existing specific chat) + trigger text.
    let skip_mention = req.continue_chat && is_specific_gemini_chat_url(&probe.url);
    let mention_to_use = if skip_mention {
        None
    } else {
        req.mention.as_deref()
    };
    send_prompt_with_mode(
        &cdp,
        &state.selectors,
        mention_to_use,
        &req.trigger_text,
        background_only,
    )
    .await
    .map_err(|e| {
        broker_err(
            StatusCode::BAD_GATEWAY,
            "send_failed",
            format!("failed to send prompt to Gemini Web: {e}"),
            None,
        )
    })?;

    let state_notify = Arc::new(Notify::new());
    let observer_guard =
        attach_dom_state_listener(&cdp, &state.selectors, state_notify.clone()).await;

    let ttl_sec = req.ttl_sec.clamp(30, 3600);
    let expires_at_unix = unix_now().saturating_add(ttl_sec);
    let response = AcquireSessionResponse {
        session_id,
        target_id: target.id.clone(),
        chat_url: probe.url,
        opened_new_tab,
        ui_mode: active_ui_mode,
        web_model: active_model,
        baseline_replies,
        blocked: None,
    };

    Ok(SetupOutcome::Ready {
        response,
        cdp,
        state_notify,
        observer_guard,
        ttl_sec,
        expires_at_unix,
    })
}

#[derive(Deserialize)]
struct ProbeQuery {
    #[serde(default)]
    include_reply: bool,
    #[serde(default)]
    deep_research: bool,
    #[serde(default)]
    wait_ms: u64,
}

async fn handle_probe_session(
    State(state): State<Arc<BrokerState>>,
    AxumPath(session_id): AxumPath<String>,
    Query(query): Query<ProbeQuery>,
) -> Result<Json<ProbeSessionResponse>, (StatusCode, Json<BrokerErrorBody>)> {
    let (cdp, state_notify, client_id, mention) = {
        let mut guard = state.sessions.lock().await;
        let Some(session) = guard.get_mut(&session_id) else {
            return Err(broker_err(
                StatusCode::NOT_FOUND,
                "session_not_found",
                format!("unknown or expired broker session '{session_id}'"),
                None,
            ));
        };
        session.expires_at_unix = unix_now().saturating_add(session.ttl_sec);
        (
            session.cdp.clone(),
            session.state_notify.clone(),
            session.client_id.clone(),
            session.mention.clone(),
        )
    };

    if query.wait_ms > 0 {
        let cap_ms = query.wait_ms.min(MAX_PROBE_WAIT_MS);
        let _ = tokio::time::timeout(Duration::from_millis(cap_ms), state_notify.notified()).await;
    }

    let cdp_guard = cdp.lock().await;
    let probe = probe_page(&cdp_guard, &state.selectors)
        .await
        .map_err(|e| {
            broker_err(
                StatusCode::BAD_GATEWAY,
                "probe_failed",
                format!("CDP probe failed: {e}"),
                None,
            )
        })?;
    let last_reply = if query.include_reply {
        if query.deep_research {
            read_deep_research_report(&cdp_guard, &state.selectors)
                .await
                .ok()
        } else {
            read_last_reply(&cdp_guard, &state.selectors).await.ok()
        }
    } else {
        None
    };
    let blocked = classify_block(&probe, state.config.novnc_url.as_deref());
    if let Some(info) = &blocked {
        if info.kind == BlockedKind::RateLimited {
            let model = probe.web_model.as_deref().unwrap_or("*");
            state.record_cooldown(
                model,
                info.retry_after_sec.unwrap_or(600),
                Some(info.reason.clone()),
            );
        } else {
            state.maybe_notify_block(&session_id, &client_id, mention.as_deref(), info);
        }
    }
    Ok(Json(ProbeSessionResponse {
        session_id,
        probe,
        last_reply,
        blocked,
    }))
}

async fn handle_nudge_session(
    State(state): State<Arc<BrokerState>>,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<NudgeSessionRequest>,
) -> Result<Json<NudgeSessionResponse>, (StatusCode, Json<BrokerErrorBody>)> {
    let cdp = {
        let mut guard = state.sessions.lock().await;
        let Some(session) = guard.get_mut(&session_id) else {
            return Err(broker_err(
                StatusCode::NOT_FOUND,
                "session_not_found",
                format!("unknown or expired broker session '{session_id}'"),
                None,
            ));
        };
        session.expires_at_unix = unix_now().saturating_add(session.ttl_sec);
        session.cdp.clone()
    };

    let cdp_guard = cdp.lock().await;
    send_follow_up_with_mode(
        &cdp_guard,
        &state.selectors,
        &req.text,
        state.config.max_concurrency > 1,
    )
    .await
    .map_err(|e| {
        broker_err(
            StatusCode::BAD_GATEWAY,
            "nudge_failed",
            format!("CDP follow-up send failed: {e}"),
            None,
        )
    })?;
    Ok(Json(NudgeSessionResponse { ok: true }))
}

async fn handle_confirm_research(
    State(state): State<Arc<BrokerState>>,
    AxumPath(session_id): AxumPath<String>,
) -> Result<Json<ConfirmResearchResponse>, (StatusCode, Json<BrokerErrorBody>)> {
    let cdp = {
        let mut guard = state.sessions.lock().await;
        let Some(session) = guard.get_mut(&session_id) else {
            return Err(broker_err(
                StatusCode::NOT_FOUND,
                "session_not_found",
                format!("unknown or expired broker session '{session_id}'"),
                None,
            ));
        };
        session.expires_at_unix = unix_now().saturating_add(session.ttl_sec);
        session.cdp.clone()
    };

    let cdp_guard = cdp.lock().await;
    let clicked = click_start_research_plan(&cdp_guard).await.map_err(|e| {
        broker_err(
            StatusCode::BAD_GATEWAY,
            "confirm_research_failed",
            format!("CDP confirm research failed: {e}"),
            None,
        )
    })?;
    Ok(Json(ConfirmResearchResponse { clicked }))
}

async fn handle_extract_images(
    State(state): State<Arc<BrokerState>>,
    AxumPath(session_id): AxumPath<String>,
) -> Result<Json<ExtractImagesResponse>, (StatusCode, Json<BrokerErrorBody>)> {
    let cdp = {
        let mut guard = state.sessions.lock().await;
        let Some(session) = guard.get_mut(&session_id) else {
            return Err(broker_err(
                StatusCode::NOT_FOUND,
                "session_not_found",
                format!("unknown or expired broker session '{session_id}'"),
                None,
            ));
        };
        session.expires_at_unix = unix_now().saturating_add(session.ttl_sec);
        session.cdp.clone()
    };

    let cdp_guard = cdp.lock().await;
    let images = extract_generated_images(&cdp_guard, 128)
        .await
        .map_err(|e| {
            broker_err(
                StatusCode::BAD_GATEWAY,
                "extract_images_failed",
                format!("CDP extract images failed: {e}"),
                None,
            )
        })?;
    Ok(Json(ExtractImagesResponse { session_id, images }))
}

#[derive(Deserialize)]
struct ReleaseQuery {
    #[serde(default)]
    close_tab: bool,
}

async fn handle_release_session(
    State(state): State<Arc<BrokerState>>,
    AxumPath(session_id): AxumPath<String>,
    Query(query): Query<ReleaseQuery>,
) -> Json<ReleaseSessionResponse> {
    let removed = state.sessions.lock().await.remove(&session_id);
    state.clear_notified_blocks(&session_id);
    match removed {
        Some(session) => {
            state.decrement_port_load(session.cdp_port);
            let should_close = query.close_tab && session.opened_new_tab;
            if should_close {
                let _ =
                    close_tab(session.cdp_port, &session.target_id, Duration::from_secs(2)).await;
            }
            if state.config.warm_pool_size > 0 {
                state.warm_notify.notify_one();
            }
            // Dropping `session` releases `_permit` immediately for the next queued workstation.
            Json(ReleaseSessionResponse {
                released: true,
                closed_tab: should_close,
            })
        }
        None => Json(ReleaseSessionResponse {
            released: false,
            closed_tab: false,
        }),
    }
}

fn spawn_orphan_reaper(state: Arc<BrokerState>, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(REAPER_INTERVAL_SEC));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = interval.tick() => {
                    let now = unix_now();
                    let expired: Vec<ActiveSession> = {
                        let mut guard = state.sessions.lock().await;
                        let ids: Vec<String> = guard
                            .iter()
                            .filter(|(_, s)| s.expires_at_unix <= now)
                            .map(|(k, _)| k.clone())
                            .collect();
                        ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
                    };
                    for session in expired {
                        state.decrement_port_load(session.cdp_port);
                        state.clear_notified_blocks(&session.session_id);
                        if session.opened_new_tab {
                            let _ = close_tab(
                                session.cdp_port,
                                &session.target_id,
                                Duration::from_secs(2),
                            )
                            .await;
                        }
                    }
                }
            }
        }
    });
}

fn spawn_warm_pool_maintainer(state: Arc<BrokerState>, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let target_size = state.config.warm_pool_size;
        let mut interval = tokio::time::interval(Duration::from_secs(WARM_POOL_REFRESH_SEC));
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = state.warm_notify.notified() => {}
                _ = interval.tick() => {}
            }
            if shutdown.is_cancelled() {
                break;
            }
            // Prune expired warm tabs first.
            let now = unix_now();
            let mut stale = Vec::new();
            let current_len = {
                let mut pool = state.warm_tabs.lock().await;
                let mut kept = VecDeque::with_capacity(pool.len());
                while let Some(tab) = pool.pop_front() {
                    if now.saturating_sub(tab.created_at_unix) <= WARM_TAB_MAX_AGE_SEC {
                        kept.push_back(tab);
                    } else {
                        stale.push((tab.cdp_port, tab.target.id));
                    }
                }
                *pool = kept;
                pool.len()
            };
            for (port, id) in stale {
                let _ = close_tab(port, &id, Duration::from_secs(2)).await;
            }
            if current_len >= target_size {
                continue;
            }
            let needed = target_size - current_len;
            for _ in 0..needed {
                if shutdown.is_cancelled() {
                    break;
                }
                let port = state.select_least_loaded_cdp_port();
                let Ok(target) = open_tab(port, GEMINI_APP_URL, Duration::from_secs(5)).await
                else {
                    break;
                };
                let Some(ws_url) = target.web_socket_debugger_url.as_deref() else {
                    let _ = close_tab(port, &target.id, Duration::from_secs(2)).await;
                    break;
                };
                let Ok(cdp) = CdpClient::connect(ws_url, Duration::from_secs(5)).await else {
                    let _ = close_tab(port, &target.id, Duration::from_secs(2)).await;
                    break;
                };
                let _ = tokio::time::timeout(Duration::from_secs(2), cdp.set_focus_emulation(true))
                    .await;
                let ready =
                    wait_for_ready_or_block(&cdp, &state.selectors, Duration::from_secs(25))
                        .await
                        .ok()
                        .is_some_and(|p| {
                            p.input_ready
                                && !p.login_redirect
                                && !p.captcha_required
                                && !p.approval_card_visible
                                && !p.rate_limited
                        });
                if !ready {
                    let _ = close_tab(port, &target.id, Duration::from_secs(2)).await;
                    break;
                }
                state.warm_tabs.lock().await.push_back(WarmTab {
                    cdp_port: port,
                    target,
                    cdp,
                    created_at_unix: unix_now(),
                });
            }
        }
        // Clean up any remaining warm tabs on graceful shutdown.
        let remaining: Vec<WarmTab> = state.warm_tabs.lock().await.drain(..).collect();
        for tab in remaining {
            let _ = close_tab(tab.cdp_port, &tab.target.id, Duration::from_secs(2)).await;
        }
    });
}

async fn wait_for_ready_or_block(
    cdp: &CdpClient,
    selectors: &DomSelectors,
    timeout: Duration,
) -> Result<PageProbe, crate::gemini_dom::DomError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let probe = probe_page(cdp, selectors).await?;
        if probe.approval_card_visible
            || probe.login_redirect
            || probe.captcha_required
            || probe.rate_limited
            || (probe.input_ready
                && (probe.ready_state.is_empty() || probe.ready_state == "complete"))
        {
            return Ok(probe);
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(probe);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
}

fn classify_block(probe: &PageProbe, novnc_url: Option<&str>) -> Option<BlockedInfo> {
    let novnc = novnc_url.map(str::to_owned);
    if probe.approval_card_visible {
        Some(BlockedInfo {
            kind: BlockedKind::ApprovalCard,
            reason: "Gemini Web is showing an Allow/Deny approval card on the Chrome host.".into(),
            retry_after_sec: None,
            novnc_url: novnc,
        })
    } else if probe.login_redirect {
        Some(BlockedInfo {
            kind: BlockedKind::Login,
            reason: "Chrome host redirected to Google login. Sign in and retry.".into(),
            retry_after_sec: None,
            novnc_url: novnc,
        })
    } else if probe.captcha_required {
        Some(BlockedInfo {
            kind: BlockedKind::Captcha,
            reason: "Gemini Web displayed a CAPTCHA on the Chrome host.".into(),
            retry_after_sec: None,
            novnc_url: novnc,
        })
    } else if probe.rate_limited {
        Some(BlockedInfo {
            kind: BlockedKind::RateLimited,
            reason: "Gemini Web reached the selected model's rate limit.".into(),
            retry_after_sec: Some(probe.retry_after_sec.unwrap_or(600)),
            novnc_url: None,
        })
    } else {
        None
    }
}

fn broker_err(
    status: StatusCode,
    error: &str,
    message: impl Into<String>,
    retry_after_sec: Option<u64>,
) -> (StatusCode, Json<BrokerErrorBody>) {
    (
        status,
        Json(BrokerErrorBody {
            error: error.to_owned(),
            message: message.into(),
            retry_after_sec,
        }),
    )
}

fn sanitize_filename(raw: &str, idx: usize) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() {
        format!("file_{idx}.bin")
    } else {
        format!("{idx}_{trimmed}")
    }
}

fn generate_session_id() -> String {
    let mut bytes = [0u8; 12];
    rand::fill(&mut bytes);
    format!("brk_{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn load_or_generate_token(path: &Path) -> io::Result<[u8; TOKEN_LENGTH]> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_file() {
            return Err(io::Error::other("broker token_file must be a regular file"));
        }
        let raw = fs::read_to_string(path)?;
        let text = raw.trim_end_matches(['\r', '\n']);
        if text.len() != TOKEN_LENGTH {
            return Err(io::Error::other(
                "broker token must be 43-char URL-safe base64",
            ));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| io::Error::other("invalid broker token encoding"))?;
        if bytes.len() != 32 {
            return Err(io::Error::other("broker token must decode to 32 bytes"));
        }
        return text
            .as_bytes()
            .try_into()
            .map_err(|_| io::Error::other("invalid broker token length"));
    }

    let mut random = [0u8; 32];
    rand::fill(&mut random);
    let encoded = URL_SAFE_NO_PAD.encode(random);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temp.write_all(encoded.as_bytes())?;
    temp.write_all(b"\n")?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(path).map_err(|e| e.error)?;
    encoded
        .as_bytes()
        .try_into()
        .map_err(|_| io::Error::other("generated token length mismatch"))
}

fn load_cooldowns(state_dir: &Path) -> BTreeMap<String, CooldownEntry> {
    let path = state_dir.join("cooldowns.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn persist_cooldowns(state_dir: &Path, map: &BTreeMap<String, CooldownEntry>) -> io::Result<()> {
    let path = state_dir.join("cooldowns.json");
    let mut temp = NamedTempFile::new_in(state_dir)?;
    serde_json::to_writer_pretty(temp.as_file_mut(), map).map_err(io::Error::other)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Best-effort HTTP/HTTPS POST JSON webhook (zero extra crates; uses pure-Rust TCP for
/// `http://` and system `curl` for `https://`).
async fn post_http_webhook(raw_url: &str, json_body: &str) -> io::Result<()> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "webhook URL is empty or contains control characters",
        ));
    }
    if trimmed.starts_with("https://") {
        let mut child = Command::new("curl")
            .arg("-sS")
            .arg("-X")
            .arg("POST")
            .arg("-H")
            .arg("Content-Type: application/json")
            .arg("--data-binary")
            .arg("@-")
            .arg("-w")
            .arg("\n%{http_code}")
            .arg("--max-time")
            .arg("5")
            .arg("--")
            .arg(trimmed)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(json_body.as_bytes()).await?;
            stdin.shutdown().await?;
        }
        let output = tokio::time::timeout(Duration::from_secs(7), child.wait_with_output())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "webhook curl timed out"))??;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "webhook curl failed ({:?}): {}",
                output.status.code(),
                stderr.trim()
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let status = stdout
            .rsplit_once('\n')
            .and_then(|(_, code)| code.trim().parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "webhook endpoint returned HTTP {status}"
            )));
        }
        return Ok(());
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "webhook URL must start with http:// or https://",
        ));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid webhook authority",
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(80)),
        None => (authority, 80),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
        json_body.len()
    );
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = TcpStream::connect((host, port)).await?;
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        let mut resp = [0u8; 256];
        let n = stream.read(&mut resp).await?;
        let head = String::from_utf8_lossy(&resp[..n]);
        let code = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok::<u16, io::Error>(code)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "webhook HTTP request timed out"))??;
    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "webhook endpoint returned HTTP {status}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::broker::{BrokerClient, BrokerClientError};
    use crate::delegate::{DelegateErrorKind, browser_backend::map_broker_error};

    fn test_broker_router(state_dir: &Path, token_file: &Path) -> (Router, String) {
        let (app, token_str, _hub_key) = test_broker_router_with_hub(state_dir, token_file);
        (app, token_str)
    }

    fn test_broker_router_with_hub(
        state_dir: &Path,
        token_file: &Path,
    ) -> (Router, String, String) {
        let token_bytes = load_or_generate_token(token_file).unwrap();
        let token_str = std::str::from_utf8(&token_bytes).unwrap().to_owned();
        let hub_key_file = state_dir.join("hub-mcp.key");
        let hub_key_bytes = load_or_generate_token(&hub_key_file).unwrap();
        let hub_key_str = std::str::from_utf8(&hub_key_bytes).unwrap().to_owned();
        let config = BrokerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            allow_cidrs: Vec::new(),
            trusted_proxies: Vec::new(),
            cdp_port: 1, // unreachable loopback port for unit tests
            cdp_ports: Vec::new(),
            warm_pool_size: 0,
            token_file: token_file.to_path_buf(),
            hub_mcp_key_file: hub_key_file,
            state_dir: state_dir.to_path_buf(),
            selectors_path: None,
            max_concurrency: 1,
            default_ttl_sec: 60,
            notify_webhook: None,
            novnc_url: None,
            lan_discovery_port: None,
        };
        let cdp_ports = config.effective_cdp_ports();
        let state = Arc::new(BrokerState {
            config,
            cdp_ports,
            port_load: Mutex::new(HashMap::new()),
            warm_tabs: AsyncMutex::new(VecDeque::new()),
            warm_notify: Arc::new(Notify::new()),
            token: token_bytes,
            hub_mcp_key: hub_key_bytes,
            selectors: DomSelectors::default(),
            slots: Arc::new(Semaphore::new(1)),
            waiting_count: Arc::new(AtomicUsize::new(0)),
            sessions: AsyncMutex::new(HashMap::new()),
            cooldowns: Mutex::new(BTreeMap::new()),
            notified_blocks: Mutex::new(HashSet::new()),
            auth_failures: Mutex::new(HashMap::new()),
            tunnel: Arc::new(AgentRegistry::new()),
        });
        let app = build_broker_router(state);
        (app, token_str, hub_key_str)
    }

    #[tokio::test]
    async fn bearer_auth_and_cooldown_rate_limit_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let (app, token) = test_broker_router(dir.path(), &token_file);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let bad_client = BrokerClient::new(&addr.to_string(), "wrong-token").unwrap();
        let err = bad_client.health(Duration::from_secs(3)).await.unwrap_err();
        assert!(matches!(
            err,
            BrokerClientError::HttpStatus { status: 401, .. }
        ));
        assert_eq!(map_broker_error(err).kind, DelegateErrorKind::LocalError);

        let good_client = BrokerClient::new(&addr.to_string(), token).unwrap();
        let health = good_client.health(Duration::from_secs(3)).await.unwrap();
        assert!(health.ok);
        assert_eq!(health.max_concurrency, 1);

        let cd = good_client
            .report_cooldown(
                &ReportCooldownRequest {
                    model: "Neon".into(),
                    retry_after_sec: 120,
                    reason: Some("test limit".into()),
                },
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        assert!(cd.cooldowns.contains_key("Neon"));

        let acquire_err = good_client
            .acquire_session(
                &AcquireSessionRequest {
                    client_id: "pc-test".into(),
                    task_id: "task-1".into(),
                    mention: Some("pc-test".into()),
                    trigger_text: "hello".into(),
                    continue_chat: false,
                    chat_url: None,
                    ui_mode: None,
                    web_tool: None,
                    web_model_candidates: vec!["Neon".into()],
                    attachments: Vec::new(),
                    queue_wait_sec: 5,
                    ttl_sec: 60,
                },
                Duration::from_secs(3),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            acquire_err,
            BrokerClientError::HttpStatus { status: 429, .. }
        ));
        let mapped = map_broker_error(acquire_err);
        assert_eq!(mapped.kind, DelegateErrorKind::RateLimited);
        assert!(mapped.retry_after_sec.is_some());

        server.abort();
    }

    #[test]
    fn staged_attachments_clean_up_on_drop_and_sanitize_filenames() {
        let dir = tempfile::tempdir().unwrap();
        let payload = AttachmentPayload {
            filename: "../../etc/passwd?.png".into(),
            content_base64: STANDARD.encode(b"hello-bytes"),
        };
        let staged_dir;
        {
            let staged = StagedAttachments::stage(dir.path(), "brk_test", &[payload]).unwrap();
            assert_eq!(staged.files.len(), 1);
            let fname = staged.files[0].file_name().unwrap().to_str().unwrap();
            assert_eq!(fname, "0_passwd_.png");
            assert_eq!(fs::read(&staged.files[0]).unwrap(), b"hello-bytes");
            staged_dir = staged.dir.clone();
            assert!(staged_dir.exists());
        }
        assert!(!staged_dir.exists());
    }

    #[test]
    fn broker_client_rejects_invalid_urls() {
        assert!(BrokerClient::new("", "tok").is_err());
        assert!(BrokerClient::new("user:pass@host:3007", "tok").is_err());
        assert!(BrokerClient::new("ftp://broker.internal:3007", "tok").is_err());
        assert!(BrokerClient::new("https://broker.example.com", "tok").is_ok());
        assert!(BrokerClient::new("https://broker.internal:3007", "tok").is_ok());
        assert!(BrokerClient::new("broker.internal:3007", "tok").is_ok());
    }

    #[tokio::test]
    async fn bearer_brute_force_triggers_temporary_429_ban() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let (app, token) = test_broker_router(dir.path(), &token_file);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let bad_client = BrokerClient::new(&addr.to_string(), "wrong-token").unwrap();
        for _ in 0..AUTH_FAIL_THRESHOLD {
            let err = bad_client.health(Duration::from_secs(3)).await.unwrap_err();
            assert!(matches!(
                err,
                BrokerClientError::HttpStatus { status: 401, .. }
            ));
        }
        // Subsequent attempt (even with valid token from same IP) is rate-limited with 429.
        let good_client = BrokerClient::new(&addr.to_string(), token).unwrap();
        let banned = good_client
            .health(Duration::from_secs(3))
            .await
            .unwrap_err();
        assert!(matches!(
            banned,
            BrokerClientError::HttpStatus { status: 429, .. }
        ));
        server.abort();
    }

    #[test]
    fn queue_wait_guard_always_decrements_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        {
            let _g1 = QueueWaitGuard::enter(counter.clone());
            let _g2 = QueueWaitGuard::enter(counter.clone());
            assert_eq!(counter.load(Ordering::Relaxed), 2);
        }
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn staged_attachments_cleans_up_dir_on_invalid_base64() {
        let dir = tempfile::tempdir().unwrap();
        let payloads = [
            AttachmentPayload {
                filename: "ok.txt".into(),
                content_base64: STANDARD.encode(b"valid"),
            },
            AttachmentPayload {
                filename: "bad.txt".into(),
                content_base64: "!!!not-base64!!!".into(),
            },
        ];
        let res = StagedAttachments::stage(dir.path(), "brk_bad", &payloads);
        assert!(res.is_err());
        assert!(!dir.path().join("attachments").join("brk_bad").exists());
    }

    #[tokio::test]
    async fn acquire_rejects_oversized_trigger_and_truncated_client_response() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let (app, token) = test_broker_router(dir.path(), &token_file);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = BrokerClient::new(&addr.to_string(), token).unwrap();
        let err = client
            .acquire_session(
                &AcquireSessionRequest {
                    client_id: "pc-test".into(),
                    task_id: "task-big".into(),
                    mention: None,
                    trigger_text: "x".repeat(MAX_TRIGGER_BYTES + 1),
                    continue_chat: false,
                    chat_url: None,
                    ui_mode: None,
                    web_tool: None,
                    web_model_candidates: Vec::new(),
                    attachments: Vec::new(),
                    queue_wait_sec: 5,
                    ttl_sec: 60,
                },
                Duration::from_secs(3),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            BrokerClientError::HttpStatus { status: 400, .. }
        ));
        server.abort();

        let trunc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trunc_addr = trunc_listener.local_addr().unwrap();
        let trunc_srv = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            if let Ok((mut s, _)) = trunc_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = s.read(&mut req_buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"ok\":true}")
                    .await;
                let _ = s.shutdown().await;
            }
        });
        let trunc_client = BrokerClient::new(&trunc_addr.to_string(), "tok").unwrap();
        let trunc_err = trunc_client
            .health(Duration::from_secs(3))
            .await
            .unwrap_err();
        assert!(matches!(trunc_err, BrokerClientError::Protocol(_)));
        let _ = trunc_srv.await;
    }

    #[tokio::test]
    async fn ready_endpoint_returns_503_when_cdp_is_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let (app, token) = test_broker_router(dir.path(), &token_file);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = BrokerClient::new(&addr.to_string(), token).unwrap();
        let err = client.ready(Duration::from_secs(3)).await.unwrap_err();
        assert!(matches!(
            err,
            BrokerClientError::HttpStatus { status: 503, .. }
        ));
        server.abort();
    }

    #[test]
    fn ip_cidr_parsing_and_peer_allowlist_matching() {
        let cidrs =
            crate::broker::parse_allow_cidrs(&["192.168.0.0/16, 10.20.30.40".into()]).unwrap();
        assert_eq!(cidrs.len(), 2);
        assert!(peer_ip_allowed(&cidrs, "127.0.0.1".parse().unwrap()));
        assert!(peer_ip_allowed(&cidrs, "::1".parse().unwrap()));
        assert!(peer_ip_allowed(&cidrs, "192.168.31.88".parse().unwrap()));
        assert!(peer_ip_allowed(
            &cidrs,
            "::ffff:192.168.31.88".parse().unwrap()
        ));
        assert!(peer_ip_allowed(&cidrs, "10.20.30.40".parse().unwrap()));
        assert!(!peer_ip_allowed(&cidrs, "10.20.30.41".parse().unwrap()));
        assert!(!peer_ip_allowed(&cidrs, "203.0.113.5".parse().unwrap()));

        assert!(crate::broker::IpCidr::parse("192.168.1.0/33").is_err());
        assert!(crate::broker::IpCidr::parse("not-an-ip/24").is_err());
    }

    #[test]
    fn extract_client_ip_only_trusts_forwarded_headers_from_trusted_proxies() {
        let build_req = |peer: SocketAddr, cf_ip: Option<&str>, xff: Option<&str>| {
            let mut builder = Request::builder().uri("/broker/v1/health");
            if let Some(v) = cf_ip {
                builder = builder.header("cf-connecting-ip", v);
            }
            if let Some(v) = xff {
                builder = builder.header("x-forwarded-for", v);
            }
            let mut req = builder.body(axum::body::Body::empty()).unwrap();
            req.extensions_mut().insert(ConnectInfo(peer));
            req
        };

        let loopback: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let lan_client: SocketAddr = "192.168.1.50:50001".parse().unwrap();
        let proxy_peer: SocketAddr = "10.0.0.10:50002".parse().unwrap();
        let trusted = crate::broker::parse_allow_cidrs(&["10.0.0.10/32".into()]).unwrap();

        // Loopback reverse proxy (e.g. local cloudflared/Caddy) is trusted.
        assert_eq!(
            extract_client_ip(&build_req(loopback, Some("203.0.113.9"), None), &[]),
            "203.0.113.9"
        );
        assert_eq!(
            extract_client_ip(
                &build_req(loopback, None, Some("198.51.100.7, 127.0.0.1")),
                &[]
            ),
            "198.51.100.7"
        );

        // Direct untrusted LAN client cannot spoof CF-Connecting-IP or X-Forwarded-For.
        assert_eq!(
            extract_client_ip(
                &build_req(lan_client, Some("203.0.113.99"), Some("198.51.100.88")),
                &trusted
            ),
            "192.168.1.50"
        );

        // Explicit trusted proxy CIDR is honored.
        assert_eq!(
            extract_client_ip(&build_req(proxy_peer, Some("203.0.113.42"), None), &trusted),
            "203.0.113.42"
        );
    }

    #[tokio::test]
    async fn resolve_reachable_broker_url_falls_back_when_primary_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let (app, token) = test_broker_router(dir.path(), &token_file);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        tokio::task::yield_now().await;

        let live_url = format!("http://{addr}");
        let dead_url = "http://127.0.0.1:1".to_owned();

        // Primary unreachable -> falls back to live fallback URL.
        let resolved = crate::broker::resolve_reachable_broker_url(
            Some(dead_url.clone()),
            Some(live_url.clone()),
            Some(&token),
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(resolved.as_deref(), Some(live_url.as_str()));

        // Primary reachable -> keeps primary URL.
        let direct = crate::broker::resolve_reachable_broker_url(
            Some(live_url.clone()),
            Some(dead_url),
            Some(&token),
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(direct.as_deref(), Some(live_url.as_str()));

        server.abort();
    }

    #[tokio::test]
    async fn reverse_mcp_hub_forwards_requests_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let (broker_app, token, hub_key) = test_broker_router_with_hub(dir.path(), &token_file);
        let broker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker_addr = broker_listener.local_addr().unwrap();
        let broker_srv = tokio::spawn(async move {
            let _ = axum::serve(
                broker_listener,
                broker_app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // Mock local MCP gateway on 127.0.0.1 accepting only `/mcp/local_test_key`.
        let mock_mcp = Router::new().route(
            "/mcp/{secret_key}",
            post(
                |AxumPath(secret_key): AxumPath<String>, body: axum::body::Bytes| async move {
                    assert_eq!(secret_key, "local_test_key");
                    let mut resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .header("mcp-session-id", "sess-e2e-1")
                        .body(axum::body::Body::from(format!(
                            "{{\"echo\":{}}}",
                            String::from_utf8_lossy(&body)
                        )))
                        .unwrap();
                    resp.headers_mut().insert(
                        HeaderName::from_static("x-mock-local"),
                        HeaderValue::from_static("ok"),
                    );
                    resp
                },
            ),
        );
        let mcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_port = mcp_listener.local_addr().unwrap().port();
        let mcp_srv = tokio::spawn(async move {
            let _ = axum::serve(mcp_listener, mock_mcp).await;
        });

        let shutdown = CancellationToken::new();
        let tunnel_shutdown = shutdown.clone();
        let tunnel_task = tokio::spawn(crate::broker::run_agent_tunnel(
            crate::broker::AgentTunnelConfig {
                broker_url: format!("http://{broker_addr}"),
                broker_fallback_url: None,
                broker_token: token.clone(),
                client_id: "pc-e2e".into(),
                mention: Some("pc-e2e".into()),
                workspace_hint: Some("demo".into()),
                local_port: mcp_port,
                local_mcp_key: "local_test_key".into(),
                max_inflight: 16,
            },
            tunnel_shutdown,
        ));

        // Wait until broker health reports pc-e2e connected.
        // Note: `handle_health` probes `cdp_port: 1` with a 2s timeout, which on Windows
        // takes ~2s to refuse, so the client timeout must exceed 2s.
        let client = BrokerClient::new(&broker_addr.to_string(), token).unwrap();
        let mut connected = false;
        for _ in 0..20 {
            if let Ok(h) = client.health(Duration::from_secs(5)).await
                && h.connected_agents.iter().any(|a| a.client_id == "pc-e2e")
            {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "agent tunnel failed to register with broker");

        let http = reqwest::Client::new();
        // Wrong hub key -> 404.
        let bad = http
            .post(format!("http://{broker_addr}/mcp/wrong_key"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::NOT_FOUND);

        // Mode A: `/mcp/{hub_key}` routes to single connected workstation & preserves headers.
        let ok_a = http
            .post(format!("http://{broker_addr}/mcp/{hub_key}"))
            .header("content-type", "application/json")
            .body("{\"jsonrpc\":\"2.0\",\"id\":1}")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_a.status(), StatusCode::OK);
        assert_eq!(
            ok_a.headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            Some("sess-e2e-1")
        );
        assert_eq!(
            ok_a.text().await.unwrap(),
            "{\"echo\":{\"jsonrpc\":\"2.0\",\"id\":1}}"
        );

        // Mode B: `/mcp/by-client/pc-e2e/{hub_key}` succeeds, unknown client returns 503.
        let ok_b = http
            .post(format!(
                "http://{broker_addr}/mcp/by-client/pc-e2e/{hub_key}"
            ))
            .header("content-type", "application/json")
            .body("{\"id\":2}")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_b.status(), StatusCode::OK);
        assert_eq!(ok_b.text().await.unwrap(), "{\"echo\":{\"id\":2}}");

        let offline = http
            .post(format!(
                "http://{broker_addr}/mcp/by-client/pc-offline/{hub_key}"
            ))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(offline.status(), StatusCode::SERVICE_UNAVAILABLE);

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), tunnel_task).await;
        mcp_srv.abort();
        broker_srv.abort();
    }

    #[test]
    fn multi_cdp_pool_selects_least_loaded_port() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let hub_key_file = dir.path().join("hub-mcp.key");
        let token_bytes = load_or_generate_token(&token_file).unwrap();
        let hub_key_bytes = load_or_generate_token(&hub_key_file).unwrap();
        let config = BrokerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            allow_cidrs: Vec::new(),
            trusted_proxies: Vec::new(),
            cdp_port: 9222,
            cdp_ports: vec![9222, 9223, 9224, 9223],
            warm_pool_size: 0,
            token_file,
            hub_mcp_key_file: hub_key_file,
            state_dir: dir.path().to_path_buf(),
            selectors_path: None,
            max_concurrency: 4,
            default_ttl_sec: 60,
            notify_webhook: None,
            novnc_url: None,
            lan_discovery_port: None,
        };
        let cdp_ports = config.effective_cdp_ports();
        assert_eq!(cdp_ports, vec![9222, 9223, 9224]);
        let state = BrokerState {
            config,
            cdp_ports,
            port_load: Mutex::new(HashMap::new()),
            warm_tabs: AsyncMutex::new(VecDeque::new()),
            warm_notify: Arc::new(Notify::new()),
            token: token_bytes,
            hub_mcp_key: hub_key_bytes,
            selectors: DomSelectors::default(),
            slots: Arc::new(Semaphore::new(4)),
            waiting_count: Arc::new(AtomicUsize::new(0)),
            sessions: AsyncMutex::new(HashMap::new()),
            cooldowns: Mutex::new(BTreeMap::new()),
            notified_blocks: Mutex::new(HashSet::new()),
            auth_failures: Mutex::new(HashMap::new()),
            tunnel: Arc::new(AgentRegistry::new()),
        };

        assert_eq!(state.select_least_loaded_cdp_port(), 9222);
        state.increment_port_load(9222);
        assert_eq!(state.select_least_loaded_cdp_port(), 9223);
        state.increment_port_load(9223);
        assert_eq!(state.select_least_loaded_cdp_port(), 9224);
        state.increment_port_load(9224);
        state.decrement_port_load(9223);
        assert_eq!(state.select_least_loaded_cdp_port(), 9223);
    }

    #[tokio::test]
    async fn reverse_mcp_hub_serves_complete_handshake_when_zero_agents_connected() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("broker.token");
        let (broker_app, broker_token, hub_key) =
            test_broker_router_with_hub(dir.path(), &token_file);
        let broker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker_addr = broker_listener.local_addr().unwrap();
        let broker_srv = tokio::spawn(async move {
            let _ = axum::serve(
                broker_listener,
                broker_app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let http = reqwest::Client::new();
        let mcp_url = format!("http://{broker_addr}/mcp/{hub_key}");

        let init_resp = http
            .post(&mcp_url)
            .header("content-type", "application/json")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gemini-web","version":"1.0"}}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), StatusCode::OK);
        let sid = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        assert!(sid.starts_with(super::super::mcp_fallback::HUB_FALLBACK_SESSION_PREFIX));
        let init_json: serde_json::Value =
            serde_json::from_str(&init_resp.text().await.unwrap()).unwrap();
        assert_eq!(init_json["result"]["serverInfo"]["name"], "gemrelay");

        let notif_resp = http
            .post(&mcp_url)
            .header("content-type", "application/json")
            .header("mcp-session-id", &sid)
            .body(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);

        let list_resp = http
            .post(&mcp_url)
            .header("content-type", "application/json")
            .header("mcp-session-id", &sid)
            .body(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: serde_json::Value =
            serde_json::from_str(&list_resp.text().await.unwrap()).unwrap();
        let tools = list_json["result"]["tools"].as_array().unwrap();
        assert!(tools.len() >= 15);
        assert!(tools.iter().any(|t| t["name"] == "workspace_snapshot"));
        assert!(tools.iter().any(|t| t["name"] == "get_pending_task"));

        let call_offline = http
            .post(&mcp_url)
            .header("content-type", "application/json")
            .header("mcp-session-id", &sid)
            .body(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"workspace_snapshot","arguments":{}}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(call_offline.status(), StatusCode::OK);
        let call_json: serde_json::Value =
            serde_json::from_str(&call_offline.text().await.unwrap()).unwrap();
        assert_eq!(call_json["result"]["isError"], true);

        let mcp_app = Router::new().route(
            "/mcp/{secret_key}",
            post(|body: axum::body::Bytes| async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .header("mcp-session-id", "sess-live-1")
                    .body(axum::body::Body::from(format!(
                        r#"{{"live":true,"len":{}}}"#,
                        body.len()
                    )))
                    .unwrap()
            }),
        );
        let mcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_port = mcp_listener.local_addr().unwrap().port();
        let mcp_srv = tokio::spawn(async move {
            let _ = axum::serve(mcp_listener, mcp_app).await;
        });

        let shutdown = CancellationToken::new();
        let tunnel_cfg = crate::broker::AgentTunnelConfig {
            broker_url: format!("http://{broker_addr}"),
            broker_fallback_url: None,
            broker_token: broker_token.clone(),
            client_id: "pc-late-join".to_owned(),
            mention: None,
            workspace_hint: Some("demo".to_owned()),
            local_port: mcp_port,
            local_mcp_key: "local_test_key".to_owned(),
            max_inflight: 8,
        };
        let tunnel_task = tokio::spawn(crate::broker::run_agent_tunnel(
            tunnel_cfg,
            shutdown.clone(),
        ));
        let client = BrokerClient::new(&format!("http://{broker_addr}"), &broker_token).unwrap();
        let mut connected = false;
        for _ in 0..40 {
            if let Ok(h) = client.health(Duration::from_secs(5)).await
                && h.connected_agents
                    .iter()
                    .any(|a| a.client_id == "pc-late-join")
            {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "workstation failed to connect");

        let stale_call = http
            .post(&mcp_url)
            .header("content-type", "application/json")
            .header("mcp-session-id", &sid)
            .body(r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"workspace_snapshot","arguments":{}}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(stale_call.status(), StatusCode::NOT_FOUND);

        let live_init = http
            .post(&mcp_url)
            .header("content-type", "application/json")
            .body(r#"{"jsonrpc":"2.0","id":5,"method":"initialize","params":{}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(live_init.status(), StatusCode::OK);
        assert_eq!(
            live_init
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            Some("sess-live-1")
        );

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), tunnel_task).await;
        mcp_srv.abort();
        broker_srv.abort();
    }
}
