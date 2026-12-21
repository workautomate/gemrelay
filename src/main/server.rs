use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use gemrelay::exec::AllowlistExecutor;
use gemrelay::runtime_state::RuntimeState;
use gemrelay::sandbox::{ReadRootSpec, strip_verbatim_prefix};
use gemrelay::task_bus::{CancelTaskRequest, FinalizeTaskRequest, SubmitTaskRequest, TaskBusError};
use gemrelay::tools::{AgentTools, McpServer, tool_definitions_with_options};
use rmcp::ServerHandler;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::MAX_MCP_BODY_BYTES;
use super::auth::{McpAuthState, PairingStore, SecretKey, authenticate_mcp, local_only};

#[derive(serde::Deserialize)]
struct WaitQuery {
    timeout_ms: Option<u64>,
    after_seq: Option<u64>,
}

pub(super) fn task_bus_status(error: &TaskBusError) -> StatusCode {
    match error {
        TaskBusError::Conflict(_) => StatusCode::CONFLICT,
        TaskBusError::NotFound(_) => StatusCode::NOT_FOUND,
        TaskBusError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

pub(super) fn resolve_git_head(root: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .current_dir(strip_verbatim_prefix(root))
        .args(["rev-parse", "--short", "HEAD"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let head = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if head.is_empty() { None } else { Some(head) }
}

#[derive(serde::Deserialize)]
struct SwitchWorkspaceRequest {
    root: String,
}

#[derive(serde::Deserialize)]
struct LocalLogLevelRequest {
    level: String,
}

#[derive(serde::Deserialize)]
struct MountReadRootRequest {
    path: String,
    #[serde(default)]
    alias: Option<String>,
}

pub(super) struct WorkspaceManager {
    pub(super) workspace_lock: std::sync::Mutex<
        std::collections::HashMap<PathBuf, gemrelay::runtime_state::WorkspaceLock>,
    >,
    pub(super) current: Arc<std::sync::RwLock<Arc<AgentTools>>>,
    pub(super) switch_lock: tokio::sync::Mutex<()>,
    pub(super) allowlist_path: PathBuf,
    pub(super) key_file_path: PathBuf,
    pub(super) allow_shell_exec: bool,
    pub(super) enable_delegate: bool,
    pub(super) allow_read_image: bool,
    pub(super) unrestricted_fs: bool,
    pub(super) protected_paths: Vec<PathBuf>,
    pub(super) cli_read_roots: Vec<ReadRootSpec>,
    pub(super) dynamic_read_roots: std::sync::Mutex<Vec<ReadRootSpec>>,
    pub(super) allow_broad_read_root: bool,
    pub(super) snapshot_retention_hours: u64,
    pub(super) no_redact: bool,
    pub(super) runtime: Option<Arc<RuntimeState>>,
    pub(super) redaction_key: Option<String>,
}

impl WorkspaceManager {
    pub(super) fn claim_workspace(&self, root: &Path) -> std::io::Result<()> {
        let root = std::fs::canonicalize(root)?;
        let mut locks = self
            .workspace_lock
            .lock()
            .map_err(|_| std::io::Error::other("workspace lock poisoned"))?;
        if let std::collections::hash_map::Entry::Vacant(entry) = locks.entry(root) {
            let lock = gemrelay::runtime_state::WorkspaceLock::acquire(entry.key())?;
            entry.insert(lock);
        }
        Ok(())
    }

    pub(super) fn current_tools(&self) -> Arc<AgentTools> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) fn replace_tools(&self, tools: AgentTools) {
        let mut slot = self.current.write().unwrap_or_else(|e| e.into_inner());
        slot.retire();
        *slot = Arc::new(tools);
    }

    pub(super) fn build_tools(&self, root: &Path) -> super::AppResult<AgentTools> {
        let dynamic = self
            .dynamic_read_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.build_tools_with_dynamic_read_roots(root, &dynamic)
    }

    fn build_tools_with_dynamic_read_roots(
        &self,
        root: &Path,
        dynamic_read_roots: &[ReadRootSpec],
    ) -> super::AppResult<AgentTools> {
        let mut combined_read_roots = self.cli_read_roots.clone();
        combined_read_roots.extend(dynamic_read_roots.iter().cloned());
        let tools = AgentTools::new_with_read_options(
            root,
            &self.allowlist_path,
            self.unrestricted_fs,
            self.protected_paths.clone(),
            combined_read_roots,
            self.allow_broad_read_root,
        )?
        .with_shell_exec(self.allow_shell_exec)
        .with_read_image(self.allow_read_image)
        .with_snapshot_retention_hours(self.snapshot_retention_hours)
        .with_redaction(self.no_redact, self.redaction_key.as_deref())?;
        if self.runtime.is_some()
            && let Some(bus) = self.current_tools().task_bus()
        {
            Ok(tools.with_task_bus(bus))
        } else {
            tools.with_delegate(self.enable_delegate)
        }
    }

    fn format_read_roots(tools: &AgentTools) -> Vec<Value> {
        tools
            .read_roots()
            .iter()
            .map(|rr| {
                json!({
                    "alias": rr.alias,
                    "root": strip_verbatim_prefix(&rr.root).display().to_string(),
                })
            })
            .collect()
    }

    pub(super) async fn add_read_root(
        &self,
        path: &str,
        alias: Option<String>,
    ) -> Result<Value, (StatusCode, Json<Value>)> {
        let _switch_guard = self.switch_lock.lock().await;
        let current = self.current_tools();
        if let Some(bus) = current.task_bus()
            && bus.in_flight_calls() > 0
        {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "workspace_busy",
                    "message": "cannot modify read-roots while MCP tool calls are in flight",
                })),
            ));
        }
        let Ok(_mutation_guard) = current.mutation_lock().try_lock() else {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "workspace_busy",
                    "message": "cannot modify read-roots while a tool operation is running",
                })),
            ));
        };
        let trimmed_path = path.trim();
        if trimmed_path.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_read_root",
                    "message": "path must not be empty",
                })),
            ));
        }
        let cleaned_alias = alias
            .map(|s| s.trim().trim_start_matches('@').to_owned())
            .filter(|s| !s.is_empty());
        let candidate_spec = ReadRootSpec {
            alias: cleaned_alias,
            path: PathBuf::from(trimmed_path),
        };
        let mut candidate_dynamic = self
            .dynamic_read_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        candidate_dynamic.push(candidate_spec.clone());
        let next_tools = self
            .build_tools_with_dynamic_read_roots(current.root(), &candidate_dynamic)
            .map_err(|error| {
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "invalid_read_root",
                        "message": error.to_string(),
                    })),
                )
            })?;
        // Resolve the effective alias assigned by SandboxPath so DELETE /local/read-roots/{alias}
        // can reliably identify this dynamic mount even when `alias` was omitted.
        let mounted_rr = next_tools.read_roots().last().cloned().ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": "read_root_mount_failed",
                    "message": "mounted read root missing from resolved sandbox",
                })),
            )
        })?;
        if let Some(last) = candidate_dynamic.last_mut() {
            last.alias = Some(mounted_rr.alias.clone());
            last.path = mounted_rr.root.clone();
        }
        *self
            .dynamic_read_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = candidate_dynamic;
        let read_roots_json = Self::format_read_roots(&next_tools);
        self.replace_tools(next_tools);
        Ok(json!({
            "status": "ok",
            "mounted": {
                "alias": mounted_rr.alias,
                "root": strip_verbatim_prefix(&mounted_rr.root).display().to_string(),
            },
            "read_roots": read_roots_json,
        }))
    }

    pub(super) async fn remove_read_root(
        &self,
        raw_alias: &str,
    ) -> Result<Value, (StatusCode, Json<Value>)> {
        let _switch_guard = self.switch_lock.lock().await;
        let current = self.current_tools();
        if let Some(bus) = current.task_bus()
            && bus.in_flight_calls() > 0
        {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "workspace_busy",
                    "message": "cannot modify read-roots while MCP tool calls are in flight",
                })),
            ));
        }
        let Ok(_mutation_guard) = current.mutation_lock().try_lock() else {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "workspace_busy",
                    "message": "cannot modify read-roots while a tool operation is running",
                })),
            ));
        };
        let target = raw_alias.trim().trim_start_matches('@');
        if target.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_alias",
                    "message": "alias must not be empty",
                })),
            ));
        }
        let mut candidate_dynamic = self
            .dynamic_read_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let before = candidate_dynamic.len();
        candidate_dynamic.retain(|spec| spec.alias.as_deref() != Some(target));
        if candidate_dynamic.len() == before {
            if current.read_roots().iter().any(|rr| rr.alias == target) {
                return Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "static_read_root",
                        "message": format!("read root '@{target}' is configured via CLI or allowlist and cannot be unmounted dynamically"),
                    })),
                ));
            }
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({
                    "error": "read_root_not_found",
                    "message": format!("dynamic read root '@{target}' not found"),
                })),
            ));
        }
        let next_tools = self
            .build_tools_with_dynamic_read_roots(current.root(), &candidate_dynamic)
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({
                        "error": "read_root_unmount_failed",
                        "message": error.to_string(),
                    })),
                )
            })?;
        *self
            .dynamic_read_roots
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = candidate_dynamic;
        let read_roots_json = Self::format_read_roots(&next_tools);
        self.replace_tools(next_tools);
        Ok(json!({
            "status": "ok",
            "removed_alias": target,
            "read_roots": read_roots_json,
        }))
    }

    pub(super) async fn switch_root(
        &self,
        new_root: &Path,
    ) -> Result<Value, (StatusCode, Json<Value>)> {
        let _switch_guard = self.switch_lock.lock().await;
        if let Some(lease) = self.managed_lease()? {
            return Err(super::managed::workspace_conflict(format!(
                "workspace is leased to task {}",
                lease.task_id
            )));
        }
        let current = self.current_tools();
        if let Some(bus) = current.task_bus() {
            if let Some(active_id) = bus.active_task_id() {
                return Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "workspace_busy",
                        "message": format!("cannot switch workspace while task {active_id} is active"),
                        "active_task_id": active_id,
                    })),
                ));
            }
            if bus.in_flight_calls() > 0 {
                return Err((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "workspace_busy",
                        "message": "cannot switch workspace while MCP tool calls are in flight",
                        "active_task_id": Value::Null,
                    })),
                ));
            }
        }
        let Ok(_mutation_guard) = current.mutation_lock().try_lock() else {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "workspace_busy",
                    "message": "cannot switch workspace while a tool operation is running",
                    "active_task_id": current.task_bus().and_then(|b| b.active_task_id()),
                })),
            ));
        };

        if new_root.as_os_str().is_empty() || !new_root.is_dir() {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "invalid_root",
                    "message": "root must be a non-empty existing directory",
                })),
            ));
        }
        if !self.unrestricted_fs {
            if let Err(error) =
                AllowlistExecutor::ensure_outside_root(new_root, &self.allowlist_path)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "allowlist_inside_root",
                        "message": error.to_string(),
                    })),
                ));
            }
            if self.key_file_path.exists()
                && let Err(error) =
                    AllowlistExecutor::ensure_outside_root(new_root, &self.key_file_path)
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "key_file_inside_root",
                        "message": format!("secret.key cannot reside inside --root in sandbox mode: {error}"),
                    })),
                ));
            }
        }

        self.claim_workspace(new_root)
            .map_err(|error| super::managed::workspace_conflict(error.to_string()))?;
        let previous_root = strip_verbatim_prefix(current.root()).display().to_string();
        let next_tools = self.build_tools(new_root).map_err(|error| {
            // A failed switch must not reserve the candidate workspace. Keep
            // the current root protected while releasing the temporary claim.
            self.workspace_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|root, _| root == current.root());
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "workspace_init_failed", "message": error.to_string() })),
            )
        })?;
        let new_display = strip_verbatim_prefix(next_tools.root())
            .display()
            .to_string();
        self.replace_tools(next_tools);
        self.workspace_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|root, _| root == self.current_tools().root());
        let fs_mode = if self.unrestricted_fs {
            "unrestricted"
        } else {
            "sandbox"
        };
        Ok(json!({
            "status": "ok",
            "previous_root": previous_root,
            "root": new_display,
            "fs_mode": fs_mode,
            "unrestricted_fs": self.unrestricted_fs,
        }))
    }
}

#[derive(Clone)]
pub(super) struct LocalAppState {
    pub(super) server: McpServer,
    pub(super) manager: Arc<WorkspaceManager>,
    pub(super) pairing: Arc<PairingStore>,
}

#[derive(serde::Deserialize)]
struct PairExchangeRequest {
    code: String,
}

async fn log_http_request(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !gemrelay::logging::enabled(gemrelay::logging::LogLevel::Debug) {
        return next.run(request).await;
    }
    let method = request.method().clone();
    let redacted_path = gemrelay::logging::redact_http_path(request.uri().path());
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16();
    let elapsed_ms = started.elapsed().as_millis();
    if status >= 400 {
        gemrelay::log_warn!(
            target: "gemrelay::http",
            "{method} {redacted_path} -> {status} ({elapsed_ms} ms)"
        );
    } else {
        gemrelay::log_debug!(
            target: "gemrelay::http",
            "{method} {redacted_path} -> {status} ({elapsed_ms} ms)"
        );
    }
    response
}

pub(super) fn app(
    server: McpServer,
    manager: Arc<WorkspaceManager>,
    key: SecretKey,
    port: u16,
    shutdown: CancellationToken,
) -> Router {
    app_with_max_mcp_body(server, manager, key, port, shutdown, MAX_MCP_BODY_BYTES)
}

async fn sse_safe_headers(
    request: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let client_accepts_gzip = gemrelay::compression::accepts_gzip(request.headers());
    let mut response = next.run(request).await;
    let is_sse = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));
    if is_sse {
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-cache, no-transform"),
        );
        response.headers_mut().insert(
            axum::http::HeaderName::from_static("x-accel-buffering"),
            axum::http::HeaderValue::from_static("no"),
        );
        return response;
    }
    response.headers_mut().insert(
        axum::http::header::VARY,
        axum::http::HeaderValue::from_static("Accept-Encoding"),
    );
    gemrelay::compression::maybe_gzip_json_response(
        client_accepts_gzip,
        response,
        MAX_MCP_BODY_BYTES,
    )
    .await
}

async fn modern_mcp_compat(
    State(server): State<McpServer>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    let header_is_modern = request
        .headers()
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == gemrelay::broker::mcp_fallback::MCP_MODERN_PROTOCOL_VERSION);
    let header_is_discover = request
        .headers()
        .get("mcp-method")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "server/discover");

    let (mut parts, body) = request.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_MCP_BODY_BYTES).await else {
        return axum::response::Response::builder()
            .status(StatusCode::PAYLOAD_TOO_LARGE)
            .body(axum::body::Body::empty())
            .expect("valid 413 response");
    };

    let body_mentions_modern = header_is_modern
        || header_is_discover
        || bytes
            .windows(b"server/discover".len())
            .any(|w| w == b"server/discover")
        || bytes
            .windows(b"2026-07-28".len())
            .any(|w| w == b"2026-07-28");

    if !body_mentions_modern {
        let req = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
        return next.run(req).await;
    }

    let mut parsed: Option<Value> = serde_json::from_slice(&bytes).ok();
    let rpc_method = parsed
        .as_ref()
        .and_then(|v| v.get("method"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let meta_is_modern = parsed
        .as_ref()
        .and_then(|v| v.get("params"))
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str)
        .is_some_and(|v| v == gemrelay::broker::mcp_fallback::MCP_MODERN_PROTOCOL_VERSION);
    let is_modern = header_is_modern || meta_is_modern || rpc_method == "server/discover";

    if !is_modern {
        let req = axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes));
        return next.run(req).await;
    }

    if rpc_method == "server/discover" {
        let id = parsed
            .as_ref()
            .and_then(|v| v.get("id"))
            .cloned()
            .unwrap_or(Value::Null);
        let instructions = server.get_info().instructions.unwrap_or_default();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "supportedVersions": gemrelay::broker::mcp_fallback::MCP_SUPPORTED_VERSIONS,
                "capabilities": { "tools": {} },
                "instructions": instructions,
                "resultType": "complete",
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": {
                        "name": "gemrelay",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }
        });
        let raw = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
        return axum::response::Response::builder()
            .status(StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header(axum::http::header::CACHE_CONTROL, "no-store")
            .body(axum::body::Body::from(raw))
            .expect("valid discover JSON response");
    }

    // Rewrite modern header and `_meta` protocol tags to `2025-11-25` so downstream rmcp
    // validates header/body consistency cleanly, then enrich the JSON-RPC result with
    // `2026-07-28` required fields.
    if header_is_modern {
        parts.headers.insert(
            axum::http::HeaderName::from_static("mcp-protocol-version"),
            axum::http::HeaderValue::from_static("2025-11-25"),
        );
    }
    parts.headers.remove("mcp-method");
    parts.headers.remove("mcp-name");
    let forwarded_bytes = if let Some(val) = parsed.as_mut()
        && let Some(meta) = val
            .get_mut("params")
            .and_then(|p| p.get_mut("_meta"))
            .and_then(Value::as_object_mut)
    {
        meta.remove("io.modelcontextprotocol/protocolVersion");
        meta.remove("io.modelcontextprotocol/clientCapabilities");
        let rewritten = serde_json::to_vec(val).unwrap_or_else(|_| bytes.to_vec());
        parts.headers.insert(
            axum::http::header::CONTENT_LENGTH,
            axum::http::HeaderValue::from(rewritten.len()),
        );
        axum::body::Bytes::from(rewritten)
    } else {
        bytes
    };
    let req = axum::extract::Request::from_parts(parts, axum::body::Body::from(forwarded_bytes));
    let response = next.run(req).await;
    let is_json = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
    if !is_json || !response.status().is_success() {
        return response;
    }
    let (mut resp_parts, resp_body) = response.into_parts();
    let Ok(resp_bytes) = axum::body::to_bytes(resp_body, MAX_MCP_BODY_BYTES).await else {
        return axum::response::Response::from_parts(resp_parts, axum::body::Body::empty());
    };
    let Ok(mut resp_json) = serde_json::from_slice::<Value>(&resp_bytes) else {
        return axum::response::Response::from_parts(
            resp_parts,
            axum::body::Body::from(resp_bytes),
        );
    };
    if let Some(result_obj) = resp_json.get_mut("result").and_then(Value::as_object_mut) {
        result_obj.insert("resultType".into(), Value::String("complete".into()));
        if rpc_method == "tools/list" {
            result_obj
                .entry("ttlMs".to_owned())
                .or_insert_with(|| json!(0));
            result_obj
                .entry("cacheScope".to_owned())
                .or_insert_with(|| Value::String("private".into()));
        }
        let meta = result_obj
            .entry("_meta".to_owned())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(meta_obj) = meta.as_object_mut() {
            meta_obj.insert(
                "io.modelcontextprotocol/serverInfo".into(),
                json!({
                    "name": "gemrelay",
                    "version": env!("CARGO_PKG_VERSION")
                }),
            );
        }
        let updated = serde_json::to_vec(&resp_json).unwrap_or_else(|_| resp_bytes.to_vec());
        resp_parts
            .headers
            .remove(axum::http::header::CONTENT_LENGTH);
        return axum::response::Response::from_parts(resp_parts, axum::body::Body::from(updated));
    }
    axum::response::Response::from_parts(resp_parts, axum::body::Body::from(resp_bytes))
}

pub(super) fn app_with_max_mcp_body(
    server: McpServer,
    manager: Arc<WorkspaceManager>,
    key: SecretKey,
    port: u16,
    shutdown: CancellationToken,
    max_body_bytes: usize,
) -> Router {
    let allow_shell_exec = server.allow_shell_exec();
    let enable_delegate = server.enable_delegate();
    let allow_read_image = server.allow_read_image();
    let tool_count = tool_definitions_with_options(server.tool_options()).len();
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(Some(Duration::from_secs(15)))
        .with_cancellation_token(shutdown)
        .disable_allowed_hosts()
        .with_allowed_origins([
            "https://gemini.google.com:443".to_owned(),
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
        ])
        .enforce_origin_validation();
    let guard = server.execution_guard();
    let pairing = Arc::new(PairingStore::default());
    let key = Arc::new(key);
    let local_state = LocalAppState {
        server: server.clone(),
        manager,
        pairing: pairing.clone(),
    };
    let modern_server = server.clone();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let mcp = Router::new()
        .route_service("/mcp/{secret_key}", service)
        .route_layer(middleware::from_fn_with_state(
            modern_server,
            modern_mcp_compat,
        ))
        .route_layer(middleware::from_fn(sse_safe_headers))
        .route_layer(middleware::from_fn_with_state(
            McpAuthState {
                key: key.clone(),
                max_body_bytes,
            },
            authenticate_mcp,
        ));
    let pair_exchange = Router::new().route(
        "/pair/exchange",
        post(move |Json(req): Json<PairExchangeRequest>| {
            let pairing = pairing.clone();
            let key = key.clone();
            async move {
                if pairing.consume(&req.code) {
                    Ok(Json(json!({
                        "status": "paired",
                        "mcp_path": format!("/mcp/{}", key.as_str()),
                    })))
                } else {
                    Err((
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": "invalid_or_expired_pairing_code" })),
                    ))
                }
            }
        }),
    );
    let local = Router::new()
        .route(
            "/health",
            get(move |State(state): State<LocalAppState>| async move {
                let tools = state.manager.current_tools();
                let bus = tools.task_bus();
                let root_display = strip_verbatim_prefix(tools.root()).display().to_string();
                let unrestricted_fs = tools.is_unrestricted();
                let fs_mode = if unrestricted_fs {
                    "unrestricted"
                } else {
                    "sandbox"
                };
                Json(json!({
                    "status": "ok",
                    "version": env!("CARGO_PKG_VERSION"),
                    "tools": tool_count,
                    "shell_exec": allow_shell_exec,
                    "delegate": enable_delegate,
                    "read_image": allow_read_image,
                    "redaction": tools.redactor().is_enabled(),
                    "snapshot_recovery": tools.recovery_status(),
                    "managed_recovery": state.manager.runtime.as_ref().map(|runtime| match runtime.recovery_diagnostic() {
                        Ok(value) => json!(value), Err(error) => json!({"status": "blocked", "reason": error.to_string()})
                    }),
                    "lease_error": state.manager.managed_lease().err().map(|(_, body)| body.0),
                    "isolation_lease": state.manager.managed_lease().ok().flatten().and_then(|lease| {
                        lease.isolation.map(|isolation| json!({"task_id": lease.task_id, "branch": isolation.branch, "expires_at": lease.expires_at.to_rfc3339()}))
                    }),
                    "extra_read_roots_count": tools.read_roots().len(),
                    "root": root_display,
                    "fs_mode": fs_mode,
                    "unrestricted_fs": unrestricted_fs,
                    "active_task_id": bus.as_ref().and_then(|b| b.active_task_id()),
                    "in_flight_calls": bus.as_ref().map_or(0, |b| b.in_flight_calls()),
                    "write_paused": state.server.is_write_paused(),
                    "log_level": gemrelay::logging::max_level().as_str().to_ascii_lowercase(),
                }))
            }),
        )
        .route(
            "/local/log-level",
            post(|Json(req): Json<LocalLogLevelRequest>| async move {
                match gemrelay::logging::LogLevel::parse(&req.level) {
                    Ok(parsed) => {
                        gemrelay::logging::set_level(parsed);
                        let lvl = parsed.as_str().to_ascii_lowercase();
                        gemrelay::log_info!(
                            target: "gemrelay::server",
                            "runtime log level updated to '{lvl}'"
                        );
                        Ok(Json(json!({ "ok": true, "log_level": lvl })))
                    }
                    Err(msg) => Err((StatusCode::BAD_REQUEST, Json(json!({ "error": msg })))),
                }
            }),
        )
        .route(
            "/ui",
            get(|| async { axum::response::Html(super::ui::render_console_html()) }),
        )
        .route(
            "/local/pause",
            post(|State(state): State<LocalAppState>| async move {
                state.server.set_write_paused(true);
                (
                    StatusCode::LOCKED,
                    Json(json!({ "status": "paused", "write_paused": true })),
                )
            }),
        )
        .route(
            "/local/resume",
            post(|State(state): State<LocalAppState>| async move {
                state.server.set_write_paused(false);
                Json(json!({ "status": "active", "write_paused": false }))
            }),
        )
        .route(
            "/local/workspace",
            get(|State(state): State<LocalAppState>| async move {
                let tools = state.manager.current_tools();
                let root_display = strip_verbatim_prefix(tools.root()).display().to_string();
                let unrestricted_fs = tools.is_unrestricted();
                let fs_mode = if unrestricted_fs {
                    "unrestricted"
                } else {
                    "sandbox"
                };
                let read_roots: Vec<Value> = tools
                    .read_roots()
                    .iter()
                    .map(|rr| {
                        json!({
                            "alias": rr.alias,
                            "root": strip_verbatim_prefix(&rr.root).display().to_string(),
                        })
                    })
                    .collect();
                let protected_paths: Vec<String> = tools
                    .protected_paths()
                    .iter()
                    .map(|p| strip_verbatim_prefix(p).display().to_string())
                    .collect();
                Json(json!({
                    "root": root_display,
                    "fs_mode": fs_mode,
                    "unrestricted_fs": unrestricted_fs,
                    "read_roots": read_roots,
                    "protected_paths": protected_paths,
                    "snapshot_retention_hours": tools.snapshot_retention_hours(),
                    "redaction": tools.redaction_config(),
                    "redaction_key_file": state.manager.redaction_key.as_ref().map(|_| &state.manager.key_file_path),
                }))
            })
            .post(
                |State(state): State<LocalAppState>, Json(req): Json<SwitchWorkspaceRequest>| async move {
                    match state.manager.switch_root(Path::new(&req.root)).await {
                        Ok(payload) => Ok(Json(payload)),
                        Err(err) => Err(err),
                    }
                },
            ),
        )
        .route(
            "/local/read-roots",
            get(|State(state): State<LocalAppState>| async move {
                let tools = state.manager.current_tools();
                Json(json!({
                    "read_roots": WorkspaceManager::format_read_roots(&tools),
                }))
            })
            .post(
                |State(state): State<LocalAppState>, Json(req): Json<MountReadRootRequest>| async move {
                    state
                        .manager
                        .add_read_root(&req.path, req.alias)
                        .await
                        .map(Json)
                },
            ),
        )
        .route(
            "/local/read-roots/{alias}",
            delete(
                |State(state): State<LocalAppState>, AxumPath(alias): AxumPath<String>| async move {
                    state.manager.remove_read_root(&alias).await.map(Json)
                },
            ),
        )
        .route(
            "/local/pair",
            post(|State(state): State<LocalAppState>| async move {
                let code = state.pairing.issue();
                Json(json!({
                    "code": code,
                    "expires_in_sec": PairingStore::TTL_SECS,
                }))
            }),
        )
        .route(
            "/abort",
            post(move || {
                let guard = guard.clone();
                async move { Json(json!({"cancelled": guard.cancel_all()})) }
            }),
        )
        .route(
            "/local/tasks",
            post(|State(state): State<LocalAppState>, Json(req): Json<SubmitTaskRequest>| async move {
                state.manager.submit_task(req).await.map(Json)
            })
            .get(|State(state): State<LocalAppState>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "delegate mode is disabled; restart with --enable-delegate" }))));
                };
                Ok(Json(json!({
                    "active_task_id": bus.active_task_id(),
                    "in_flight_calls": bus.in_flight_calls(),
                    "latest": bus.latest_task().map(|snapshot| bus.public_snapshot(snapshot)),
                    "ledger_summary": srv.ledger_summary(),
                })))
            }),
        )
        .route(
            "/local/tasks/{id}",
            get(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "delegate mode is disabled; restart with --enable-delegate" }))));
                };
                match bus.get_task(&id) {
                    Ok(snapshot) => state.manager.task_response(bus.public_snapshot(snapshot), srv.ledger_summary()).map(Json),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .route(
            "/local/tasks/{id}/wait",
            get(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, Query(query): Query<WaitQuery>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "delegate mode is disabled; restart with --enable-delegate" }))));
                };
                let timeout_ms = query.timeout_ms.unwrap_or(25_000).min(30_000);
                let after_seq = query.after_seq.unwrap_or(0);
                match bus.wait_for_change(&id, after_seq, Duration::from_millis(timeout_ms)).await {
                    Ok(snapshot) => state.manager.task_response(bus.public_snapshot(snapshot), srv.ledger_summary()).map(Json),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .route(
            "/local/tasks/{id}/cancel",
            post(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, body: Option<Json<CancelTaskRequest>>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "delegate mode is disabled; restart with --enable-delegate" }))));
                };
                let req = body.map(|Json(v)| v).unwrap_or_default();
                let aborted = if req.abort_inflight { srv.execution_guard().cancel_all() } else { 0 };
                match bus.cancel_task(&id) {
                    Ok(record) => Ok(Json(json!({
                        "task_id": record.task_id,
                        "status": record.status,
                        "aborted_inflight": aborted,
                    }))),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .route(
            "/local/tasks/{id}/finalize",
            post(|State(state): State<LocalAppState>, AxumPath(id): AxumPath<String>, Json(req): Json<FinalizeTaskRequest>| async move {
                let srv = &state.server;
                let Some(bus) = srv.task_bus() else {
                    return Err((StatusCode::FORBIDDEN, Json(json!({ "error": "delegate mode is disabled; restart with --enable-delegate" }))));
                };
                let aborted = if req.abort_inflight { srv.execution_guard().cancel_all() } else { 0 };
                match bus.finalize_task(&id, req) {
                    Ok(record) => Ok(Json(json!({
                        "task_id": record.task_id,
                        "status": record.status,
                        "aborted_inflight": aborted,
                    }))),
                    Err(error) => Err((task_bus_status(&error), Json(json!({ "error": error.to_string() })))),
                }
            }),
        )
        .merge(super::managed::routes())
        .with_state(local_state)
        .route_layer(middleware::from_fn(local_only));
    Router::new()
        .merge(mcp)
        .merge(pair_exchange)
        .merge(local)
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(middleware::from_fn(log_http_request))
}
