//! Broker-side MCP Streamable HTTP fallback handler for Mode A (`/mcp/{hub_key}`).
//!
//! Allows MCP clients (such as Gemini Web) to register, complete the `initialize` /
//! `notifications/initialized` / `tools/list` / `ping` handshake, and discover the complete
//! `gemrelay` tool catalog even when zero workstations are currently connected (or when multiple
//! workstations are idle without an active Chrome Broker session lease).
//!
//! Actual tool executions (`tools/call`) still require a connected workstation; while offline,
//! `tools/call` returns a structured MCP `isError: true` response instead of an HTTP 503 transport
//! error, and once a workstation comes online any stale `hub-fallback-*` session receives HTTP 404
//! per the MCP Streamable HTTP specification so the client re-initializes against the live agent.

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::tools::{
    DELEGATE_INSTRUCTIONS, SERVER_INSTRUCTIONS, ToolOptions, tool_definitions_with_options,
};

use super::protocol::BrokerErrorBody;

/// Prefix for synthetic `Mcp-Session-Id` headers issued by the broker fallback handler.
pub const HUB_FALLBACK_SESSION_PREFIX: &str = "hub-fallback-";
/// Modern MCP protocol version supported alongside classic versions.
pub const MCP_MODERN_PROTOCOL_VERSION: &str = "2026-07-28";
/// Ordered list of supported MCP protocol versions.
pub const MCP_SUPPORTED_VERSIONS: [&str; 4] = [
    MCP_MODERN_PROTOCOL_VERSION,
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
];

fn is_modern_mcp_request(headers: &HeaderMap, req: &Value) -> bool {
    if headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == MCP_MODERN_PROTOCOL_VERSION)
    {
        return true;
    }
    if req.get("method").and_then(Value::as_str) == Some("server/discover") {
        return true;
    }
    req.get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str)
        .is_some_and(|v| v == MCP_MODERN_PROTOCOL_VERSION)
}

fn server_info_meta() -> Value {
    json!({
        "name": "gemrelay",
        "version": env!("CARGO_PKG_VERSION")
    })
}

fn enrich_modern_result(result: &mut Value, rpc_method: &str) {
    let Some(obj) = result.as_object_mut() else {
        return;
    };
    obj.insert("resultType".into(), Value::String("complete".into()));
    if rpc_method == "tools/list" {
        obj.entry("ttlMs".to_owned()).or_insert_with(|| json!(0));
        obj.entry("cacheScope".to_owned())
            .or_insert_with(|| Value::String("private".into()));
    }
    let meta = obj
        .entry("_meta".to_owned())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if let Some(meta_obj) = meta.as_object_mut() {
        meta_obj.insert(
            "io.modelcontextprotocol/serverInfo".into(),
            server_info_meta(),
        );
    }
}

/// Returns `true` if the incoming request carries a broker-issued fallback `Mcp-Session-Id`.
pub fn is_fallback_session(headers: &HeaderMap) -> bool {
    headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|s| s.starts_with(HUB_FALLBACK_SESSION_PREFIX))
}

/// Returns `true` if a tunnel routing error is eligible for Mode A broker MCP fallback.
pub fn is_fallback_eligible_error(err: &BrokerErrorBody) -> bool {
    matches!(
        err.error.as_str(),
        "no_agent_connected" | "ambiguous_agent_target" | "agent_offline"
    )
}

/// Returns `true` if the HTTP request is a JSON-RPC 2.0 `tools/call` request.
pub fn is_tools_call_request(method: &str, body: &Bytes) -> bool {
    if !method.eq_ignore_ascii_case("POST") || body.is_empty() {
        return false;
    }
    serde_json::from_slice::<Value>(body).ok().is_some_and(|v| {
        v.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
            && v.get("method").and_then(Value::as_str) == Some("tools/call")
    })
}

/// Standard MCP Streamable HTTP 404 response signaling that a synthetic fallback session
/// has expired (e.g. a workstation is now online) and the client must re-initialize.
pub fn expired_fallback_session_response() -> Response {
    json_response(
        StatusCode::NOT_FOUND,
        &json!({
            "jsonrpc": "2.0",
            "error": {
                "code": -32001,
                "message": "Broker fallback MCP session expired because a workstation is now connected; please re-initialize."
            }
        }),
        None,
    )
}

/// Attempt to handle an MCP Streamable HTTP request directly on the broker when no single
/// workstation target is available. Returns `None` for non-JSON-RPC payloads so callers can
/// preserve the underlying HTTP error.
pub fn try_handle_fallback(
    method: &str,
    headers: &HeaderMap,
    body: &Bytes,
    fallback_reason: Option<&BrokerErrorBody>,
) -> Option<Response> {
    if method.eq_ignore_ascii_case("DELETE") {
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header("cache-control", "no-store");
        if let Some(sid) = incoming_session_id(headers)
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            builder = builder.header("mcp-session-id", val);
        }
        return builder.body(Body::empty()).ok();
    }

    if method.eq_ignore_ascii_case("GET") {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "POST, DELETE")
            .header("cache-control", "no-store")
            .body(Body::empty())
            .ok();
    }

    if !method.eq_ignore_ascii_case("POST") {
        return None;
    }

    let req: Value = serde_json::from_slice(body).ok()?;
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    let rpc_method = req.get("method").and_then(Value::as_str)?;
    let id = req.get("id").cloned();
    let modern = is_modern_mcp_request(headers, &req);

    if rpc_method == "server/discover" {
        let instructions =
            format!("{SERVER_INSTRUCTIONS} [full mode: shell_exec enabled]{DELEGATE_INSTRUCTIONS}");
        let mut result = json!({
            "supportedVersions": MCP_SUPPORTED_VERSIONS,
            "capabilities": {
                "tools": {}
            },
            "instructions": instructions
        });
        enrich_modern_result(&mut result, rpc_method);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": result
        });
        return Some(json_response_with_encoding(
            StatusCode::OK,
            &payload,
            incoming_session_id(headers),
            crate::compression::accepts_gzip(headers),
        ));
    }

    if rpc_method == "initialize" {
        let requested_version = req
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);
        let protocol_version = match requested_version {
            Some("2026-07-28") => "2026-07-28",
            Some("2025-06-18") => "2025-06-18",
            Some("2025-03-26") => "2025-03-26",
            _ => "2025-11-25",
        };
        let instructions =
            format!("{SERVER_INSTRUCTIONS} [full mode: shell_exec enabled]{DELEGATE_INSTRUCTIONS}");
        let session_id = generate_fallback_session_id();
        let mut result = json!({
            "protocolVersion": protocol_version,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": server_info_meta(),
            "instructions": instructions
        });
        if modern || protocol_version == MCP_MODERN_PROTOCOL_VERSION {
            enrich_modern_result(&mut result, rpc_method);
        }
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id.unwrap_or(Value::Null),
            "result": result
        });
        return Some(json_response_with_encoding(
            StatusCode::OK,
            &payload,
            Some(&session_id),
            crate::compression::accepts_gzip(headers),
        ));
    }

    let session_id = incoming_session_id(headers);

    if id.is_none() || rpc_method.starts_with("notifications/") {
        let mut builder = Response::builder()
            .status(StatusCode::ACCEPTED)
            .header("cache-control", "no-store");
        if let Some(sid) = session_id
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            builder = builder.header("mcp-session-id", val);
        }
        return builder.body(Body::empty()).ok();
    }

    let req_id = id.unwrap_or(Value::Null);

    let mut payload = match rpc_method {
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }),
        "tools/list" => {
            let tools = tool_definitions_with_options(ToolOptions {
                allow_shell_exec: true,
                enable_delegate: true,
                allow_read_image: true,
            });
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": tools
                }
            })
        }
        "resources/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "resources": []
            }
        }),
        "prompts/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "prompts": []
            }
        }),
        "tools/call" => {
            let msg = format_offline_tool_call_message(fallback_reason);
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": msg
                    }],
                    "isError": true
                }
            })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {rpc_method}")
            }
        }),
    };

    if modern && let Some(result) = payload.get_mut("result") {
        enrich_modern_result(result, rpc_method);
    }

    Some(json_response_with_encoding(
        StatusCode::OK,
        &payload,
        session_id,
        crate::compression::accepts_gzip(headers),
    ))
}

fn format_offline_tool_call_message(reason: Option<&BrokerErrorBody>) -> String {
    match reason.map(|r| (r.error.as_str(), r.message.as_str())) {
        Some(("no_agent_connected", _)) => {
            "No workstation is currently connected to the gemrelay broker reverse tunnel. Start gemrelay with --connect-broker (or connect_broker = true) on your workstation and retry.".to_owned()
        }
        Some(("ambiguous_agent_target", msg)) => format!(
            "{msg}. Start a delegated task from the target workstation or use its dedicated /mcp/by-client/<client_id>/<hub_key> endpoint."
        ),
        Some((_, msg)) => format!(
            "Workstation unavailable: {msg}. Ensure gemrelay is running with --connect-broker on your workstation and retry."
        ),
        None => {
            "No workstation is currently connected to the gemrelay broker reverse tunnel. Start gemrelay with --connect-broker on your workstation and retry.".to_owned()
        }
    }
}

fn incoming_session_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn generate_fallback_session_id() -> String {
    let mut bytes = [0u8; 12];
    rand::fill(&mut bytes);
    format!(
        "{HUB_FALLBACK_SESSION_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn json_response(status: StatusCode, payload: &Value, session_id: Option<&str>) -> Response {
    json_response_with_encoding(status, payload, session_id, false)
}

fn json_response_with_encoding(
    status: StatusCode,
    payload: &Value,
    session_id: Option<&str>,
    accept_gzip: bool,
) -> Response {
    let raw = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .header("vary", "Accept-Encoding");
    if let Some(sid) = session_id
        && let Ok(val) = HeaderValue::from_str(sid)
    {
        builder = builder.header("mcp-session-id", val);
    }
    if accept_gzip && let Some(compressed) = crate::compression::gzip_bytes_if_smaller(&raw) {
        builder = builder
            .header("content-encoding", "gzip")
            .header("content-length", compressed.len());
        return builder
            .body(Body::from(compressed))
            .expect("valid gzipped JSON response");
    }
    builder
        .header("content-length", raw.len())
        .body(Body::from(raw))
        .expect("valid JSON response")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_err() -> BrokerErrorBody {
        BrokerErrorBody {
            error: "no_agent_connected".into(),
            message: "no workstation is currently connected".into(),
            retry_after_sec: None,
        }
    }

    #[tokio::test]
    async fn offline_initialize_and_tools_list_return_complete_catalog() {
        let headers = HeaderMap::new();
        let init_body = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"gemini-web","version":"1.0"}}}"#,
        );
        let init_resp =
            try_handle_fallback("POST", &headers, &init_body, Some(&offline_err())).unwrap();
        assert_eq!(init_resp.status(), StatusCode::OK);
        let sid = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        assert!(sid.starts_with(HUB_FALLBACK_SESSION_PREFIX));
        let init_bytes = axum::body::to_bytes(init_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let init_json: Value = serde_json::from_slice(&init_bytes).unwrap();
        assert_eq!(init_json["id"], 1);
        assert_eq!(init_json["result"]["protocolVersion"], "2025-11-25");
        assert_eq!(init_json["result"]["serverInfo"]["name"], "gemrelay");
        assert!(init_json["result"]["capabilities"]["tools"].is_object());

        let mut session_headers = HeaderMap::new();
        session_headers.insert("mcp-session-id", HeaderValue::from_str(&sid).unwrap());
        assert!(is_fallback_session(&session_headers));

        let notif_body =
            Bytes::from_static(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        let notif_resp =
            try_handle_fallback("POST", &session_headers, &notif_body, Some(&offline_err()))
                .unwrap();
        assert_eq!(notif_resp.status(), StatusCode::ACCEPTED);

        let list_body =
            Bytes::from_static(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
        let list_resp =
            try_handle_fallback("POST", &session_headers, &list_body, Some(&offline_err()))
                .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_bytes = axum::body::to_bytes(list_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let list_json: Value = serde_json::from_slice(&list_bytes).unwrap();
        let tools = list_json["result"]["tools"].as_array().unwrap();
        let expected_tools = tool_definitions_with_options(ToolOptions {
            allow_shell_exec: true,
            enable_delegate: true,
            allow_read_image: true,
        });
        assert_eq!(tools.len(), expected_tools.len());
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"workspace_snapshot"));
        assert!(names.contains(&"safe_patch"));
        assert!(names.contains(&"shell_exec"));
        assert!(names.contains(&"get_pending_task"));
        assert!(names.contains(&"report_task_done"));
        assert!(names.contains(&"read_image"));
    }

    #[tokio::test]
    async fn offline_tools_call_returns_structured_mcp_error_and_non_rpc_returns_none() {
        let headers = HeaderMap::new();
        let call_body = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"workspace_snapshot","arguments":{}}}"#,
        );
        let resp = try_handle_fallback("POST", &headers, &call_body, Some(&offline_err())).unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["id"], 3);
        assert_eq!(json["result"]["isError"], true);
        let text = json["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("--connect-broker"));

        let non_rpc = Bytes::from_static(b"{}");
        assert!(try_handle_fallback("POST", &headers, &non_rpc, Some(&offline_err())).is_none());
    }

    #[tokio::test]
    async fn offline_tools_list_gzips_when_client_accepts_gzip() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let mut headers = HeaderMap::new();
        headers.insert("accept-encoding", HeaderValue::from_static("gzip, br"));
        let list_body =
            Bytes::from_static(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
        let resp = try_handle_fallback("POST", &headers, &list_body, Some(&offline_err())).unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let gz_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let mut decoder = GzDecoder::new(&gz_bytes[..]);
        let mut plain = String::new();
        decoder.read_to_string(&mut plain).unwrap();
        let parsed: Value = serde_json::from_str(&plain).unwrap();
        assert!(parsed["result"]["tools"].as_array().unwrap().len() >= 15);
    }

    #[tokio::test]
    async fn offline_modern_2026_07_28_discover_and_tools_list_return_required_fields() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "mcp-protocol-version",
            HeaderValue::from_static(MCP_MODERN_PROTOCOL_VERSION),
        );
        let discover_body = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":10,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        );
        let disc_resp =
            try_handle_fallback("POST", &headers, &discover_body, Some(&offline_err())).unwrap();
        assert_eq!(disc_resp.status(), StatusCode::OK);
        let disc_bytes = axum::body::to_bytes(disc_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let disc_json: Value = serde_json::from_slice(&disc_bytes).unwrap();
        assert_eq!(disc_json["result"]["resultType"], "complete");
        assert!(
            disc_json["result"]["supportedVersions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "2026-07-28")
        );
        assert_eq!(
            disc_json["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "gemrelay"
        );

        let list_body = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
        );
        let list_resp =
            try_handle_fallback("POST", &headers, &list_body, Some(&offline_err())).unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_bytes = axum::body::to_bytes(list_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let list_json: Value = serde_json::from_slice(&list_bytes).unwrap();
        assert_eq!(list_json["result"]["ttlMs"], 0);
        assert_eq!(list_json["result"]["cacheScope"], "private");
        assert_eq!(list_json["result"]["resultType"], "complete");
        assert_eq!(
            list_json["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "gemrelay"
        );
    }
}
