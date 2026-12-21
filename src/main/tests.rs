use super::*;
use axum::http::{HeaderMap, header::HOST};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use tempfile::tempdir;

#[tokio::test]
async fn explicit_empty_root_reaches_exit_one_validation() {
    let cli = Cli::try_parse_from(["gemrelay", "--root", ""]).unwrap();
    assert!(cli.root.as_ref().unwrap().as_os_str().is_empty());
    assert!(run(cli).await.is_err());
}

#[test]
fn key_is_256_bit_canonical_persistent_and_rotatable() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("secret.key");
    let first = load_key(&path, false).unwrap();
    let saved = fs::read_to_string(&path).unwrap();
    assert_eq!(saved.trim().len(), 43);
    assert_eq!(URL_SAFE_NO_PAD.decode(saved.trim()).unwrap().len(), 32);
    assert!(load_key(&path, false).unwrap().matches(saved.trim()));
    assert!(!first.matches("wrong-key"));
    assert!(!first.matches(&format!("{}extra", saved.trim())));
    for index in 0..KEY_LENGTH {
        let mut different = first.0;
        different[index] = if different[index] == b'A' { b'B' } else { b'A' };
        assert!(!first.matches(std::str::from_utf8(&different).unwrap()));
    }
    let rotated = load_key(&path, true).unwrap();
    assert!(!rotated.matches(saved.trim()));
    assert!(
        load_key(&path, false)
            .unwrap()
            .matches(fs::read_to_string(&path).unwrap().trim())
    );
}

#[test]
fn invalid_keys_fail_closed_without_overwriting() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("secret.key");
    for bad in [
        "",
        "password",
        &"!".repeat(43),
        &"A".repeat(44),
        &format!("{}B", "A".repeat(42)),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(load_key(&path, false).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), bad);
    }
    assert!(load_key(directory.path(), false).is_err());
}

#[test]
fn local_ops_reject_even_empty_forwarding_headers_and_public_host() {
    let mut headers = HeaderMap::new();
    headers.insert(HOST, "127.0.0.1:3007".parse().unwrap());
    assert!(local_headers(&headers));
    for name in [
        "CF-Connecting-IP",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Real-IP",
        "True-Client-IP",
        "Via",
        "Forwarded",
        "Origin",
    ] {
        let mut forwarded = headers.clone();
        forwarded.insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            "".parse().unwrap(),
        );
        assert!(!local_headers(&forwarded));
    }
    let mut cross_site = headers.clone();
    cross_site.insert("sec-fetch-site", "cross-site".parse().unwrap());
    assert!(!local_headers(&cross_site));
    let mut same_origin = headers.clone();
    same_origin.insert("sec-fetch-site", "same-origin".parse().unwrap());
    assert!(local_headers(&same_origin));
    headers.insert(HOST, "tunnel.example".parse().unwrap());
    assert!(!local_headers(&headers));
}

#[test]
fn version_flag_outputs_package_version() {
    for flag in ["--version", "-V"] {
        let err = Cli::try_parse_from(["gemrelay", flag]).err().unwrap();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        let text = err.to_string();
        assert!(
            text.contains(env!("CARGO_PKG_VERSION")),
            "unexpected version output for {flag}: {text}"
        );
    }
}

#[test]
fn task_reasoning_selects_task_mode_models_and_conflicts_with_web_model() {
    let cli = Cli::try_parse_from([
        "gemrelay",
        "delegate",
        "--prompt",
        "task",
        "--task-reasoning",
        "deep",
    ])
    .unwrap();
    let Some(Commands::Delegate(args)) = cli.command else {
        panic!("expected delegate command");
    };
    let reasoning = args.task_reasoning.unwrap();
    assert_eq!(reasoning, gemrelay::delegate::TaskReasoning::Deep);
    assert_eq!(reasoning.web_model(), "Neon");
    assert_eq!(
        gemrelay::delegate::TaskReasoning::Everyday.web_model(),
        "Hydrogen"
    );

    let conflict = Cli::try_parse_from([
        "gemrelay",
        "delegate",
        "--prompt",
        "task",
        "--task-reasoning",
        "everyday",
        "--web-model",
        "Hydrogen",
    ]);
    assert!(conflict.is_err());
}

async fn send_raw_http(addr: SocketAddr, request: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn http_auth_body_limit_and_local_isolation_enforce_policies() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("root");
    fs::create_dir(&root).unwrap();
    let allowlist = dir.path().join("allowlist.toml");
    fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
    let key_file = dir.path().join("secret.key");
    let key = load_key(&key_file, false).unwrap();
    let key_str = std::str::from_utf8(&key.0).unwrap().to_owned();
    let protected = vec![allowlist.clone(), key_file.clone()];

    let tools = AgentTools::new_with_options(&root, &allowlist, false, protected.clone())
        .unwrap()
        .with_shell_exec(false)
        .with_delegate(false)
        .unwrap();
    let guard = ExecutionGuard::new();
    let shared = Arc::new(std::sync::RwLock::new(Arc::new(tools)));
    let manager = Arc::new(WorkspaceManager {
        workspace_lock: std::sync::Mutex::new(std::collections::HashMap::new()),
        current: shared.clone(),
        switch_lock: tokio::sync::Mutex::new(()),
        allowlist_path: allowlist,
        key_file_path: key_file,
        allow_shell_exec: false,
        enable_delegate: false,
        allow_read_image: false,
        unrestricted_fs: false,
        protected_paths: protected,
        cli_read_roots: Vec::new(),
        dynamic_read_roots: std::sync::Mutex::new(Vec::new()),
        allow_broad_read_root: false,
        snapshot_retention_hours: gemrelay::snapshot::DEFAULT_SNAPSHOT_RETENTION_HOURS,
        no_redact: false,
        redaction_key: None,
        runtime: None,
    });
    let server = McpServer::from_shared(shared, guard, ToolOptions::default());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let router = app_with_max_mcp_body(server, manager, key, addr.port(), shutdown.clone(), 2048);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let port = addr.port();

    // 1. POST /mcp/wrong-key -> 404
    let resp1 = send_raw_http(
            addr,
            &format!(
                "POST /mcp/wrong-key HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
    assert!(resp1.starts_with("HTTP/1.1 404"), "resp1: {resp1}");

    // 2. GET / and GET /mcp -> 404
    let resp2a = send_raw_http(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(resp2a.starts_with("HTTP/1.1 404"), "resp2a: {resp2a}");
    let resp2b = send_raw_http(
        addr,
        &format!("GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(resp2b.starts_with("HTTP/1.1 404"), "resp2b: {resp2b}");

    // 3. Valid key + invalid MCP-Protocol-Version -> 400
    let resp3 = send_raw_http(
            addr,
            &format!(
                "POST /mcp/{key_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nMCP-Protocol-Version: 1999-01-01\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
    assert!(resp3.starts_with("HTTP/1.1 400"), "resp3: {resp3}");

    // 4a. Valid key + oversized Content-Length -> 413
    let oversized = "a".repeat(3000);
    let resp4a = send_raw_http(
            addr,
            &format!(
                "POST /mcp/{key_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\n\r\n{oversized}",
                oversized.len()
            ),
        )
        .await;
    assert!(resp4a.starts_with("HTTP/1.1 413"), "resp4a: {resp4a}");

    // 4b. Valid key + oversized chunked body -> 413
    let chunk_hex = format!("{:x}", oversized.len());
    let resp4b = send_raw_http(
            addr,
            &format!(
                "POST /mcp/{key_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nMCP-Protocol-Version: 2025-11-25\r\nTransfer-Encoding: chunked\r\n\r\n{chunk_hex}\r\n{oversized}\r\n0\r\n\r\n"
            ),
        )
        .await;
    assert!(resp4b.starts_with("HTTP/1.1 413"), "resp4b: {resp4b}");

    // 5. Valid key + valid initialize -> 200
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#;
    let resp5 = send_raw_http(
            addr,
            &format!(
                "POST /mcp/{key_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\n\r\n{init_body}",
                init_body.len()
            ),
        )
        .await;
    assert!(resp5.starts_with("HTTP/1.1 200"), "resp5: {resp5}");

    // 5b. Valid key + MCP 2026-07-28 server/discover & tools/list -> 200 with modern fields
    let discover_body = r#"{"jsonrpc":"2.0","id":10,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let resp5b = send_raw_http(
        addr,
        &format!(
            "POST /mcp/{key_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\n\r\n{discover_body}",
            discover_body.len()
        ),
    )
    .await;
    assert!(resp5b.starts_with("HTTP/1.1 200"), "resp5b: {resp5b}");
    assert!(resp5b.contains("\"supportedVersions\""), "resp5b: {resp5b}");
    assert!(
        resp5b.contains("\"resultType\":\"complete\""),
        "resp5b: {resp5b}"
    );

    let modern_list_body = r#"{"jsonrpc":"2.0","id":11,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let resp5c = send_raw_http(
        addr,
        &format!(
            "POST /mcp/{key_str} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2026-07-28\r\nContent-Length: {}\r\n\r\n{modern_list_body}",
            modern_list_body.len()
        ),
    )
    .await;
    assert!(resp5c.starts_with("HTTP/1.1 200"), "resp5c: {resp5c}");
    assert!(resp5c.contains("\"ttlMs\":0"), "resp5c: {resp5c}");
    assert!(
        resp5c.contains("\"cacheScope\":\"private\""),
        "resp5c: {resp5c}"
    );
    assert!(
        resp5c.contains("\"resultType\":\"complete\""),
        "resp5c: {resp5c}"
    );

    // 6. GET /health isolation checks
    let resp6a = send_raw_http(
            addr,
            &format!(
                "GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
    assert!(resp6a.starts_with("HTTP/1.1 403"), "resp6a: {resp6a}");

    let resp6b = send_raw_http(
        addr,
        "GET /health HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp6b.starts_with("HTTP/1.1 403"), "resp6b: {resp6b}");

    let resp6c = send_raw_http(
        addr,
        &format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(resp6c.starts_with("HTTP/1.1 200"), "resp6c: {resp6c}");
    assert!(
        resp6c.contains("\"read_image\":false") && resp6c.contains("\"extra_read_roots_count\":0"),
        "expected read_image and extra_read_roots_count in health: {resp6c}"
    );

    shutdown.cancel();
    server_task.abort();
}

#[test]
fn cli_parses_read_image_and_repeatable_read_roots() {
    let cli = Cli::try_parse_from([
        "gemrelay",
        "--root",
        ".",
        "--enable-read-image",
        "--allow-broad-read-root",
        "--read-root",
        r"D:\Shots",
        "--read-root",
        r"refs=E:\Refs\UI",
    ])
    .unwrap();
    assert!(cli.enable_read_image);
    assert!(cli.allow_broad_read_root);
    assert_eq!(cli.read_roots, vec![r"D:\Shots", r"refs=E:\Refs\UI"]);
    assert_eq!(
        parse_read_root_arg(&cli.read_roots[0]).unwrap(),
        gemrelay::sandbox::ReadRootSpec {
            alias: None,
            path: PathBuf::from(r"D:\Shots"),
        }
    );
    assert_eq!(
        parse_read_root_arg(&cli.read_roots[1]).unwrap(),
        gemrelay::sandbox::ReadRootSpec {
            alias: Some("refs".into()),
            path: PathBuf::from(r"E:\Refs\UI"),
        }
    );
}

#[tokio::test]
async fn workspace_hot_switch_preserves_cli_read_roots_and_read_image_flags() {
    let dir = tempdir().unwrap();
    let root1 = dir.path().join("root1");
    let root2 = dir.path().join("root2");
    let shots = dir.path().join("shots");
    fs::create_dir_all(&root1).unwrap();
    fs::create_dir_all(&root2).unwrap();
    fs::create_dir_all(&shots).unwrap();
    let allowlist = dir.path().join("allowlist.toml");
    fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
    let key_file = dir.path().join("secret.key");
    let protected = vec![allowlist.clone(), key_file.clone()];
    let cli_read_roots = vec![gemrelay::sandbox::ReadRootSpec {
        alias: Some("shots".into()),
        path: shots,
    }];

    let tools = AgentTools::new_with_read_options(
        &root1,
        &allowlist,
        false,
        protected.clone(),
        cli_read_roots.clone(),
        false,
    )
    .unwrap()
    .with_read_image(true);
    assert_eq!(tools.read_root_aliases(), vec!["@shots"]);
    assert!(tools.allow_read_image());

    let shared = Arc::new(std::sync::RwLock::new(Arc::new(tools)));
    let manager = WorkspaceManager {
        workspace_lock: std::sync::Mutex::new(std::collections::HashMap::new()),
        current: shared,
        switch_lock: tokio::sync::Mutex::new(()),
        allowlist_path: allowlist,
        key_file_path: key_file,
        allow_shell_exec: false,
        enable_delegate: false,
        allow_read_image: true,
        unrestricted_fs: false,
        protected_paths: protected,
        cli_read_roots,
        dynamic_read_roots: std::sync::Mutex::new(Vec::new()),
        allow_broad_read_root: false,
        snapshot_retention_hours: gemrelay::snapshot::DEFAULT_SNAPSHOT_RETENTION_HOURS,
        no_redact: false,
        redaction_key: None,
        runtime: None,
    };

    manager.switch_root(&root2).await.unwrap();
    let switched = manager.current_tools();
    assert!(switched.allow_read_image());
    assert_eq!(switched.read_root_aliases(), vec!["@shots"]);
}

#[tokio::test]
async fn dynamic_read_roots_mount_and_unmount_work_and_reject_invalid_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("workspace");
    let extra_dir = temp.path().join("refs");
    let static_dir = temp.path().join("static_shots");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&extra_dir).unwrap();
    fs::create_dir_all(&static_dir).unwrap();
    let allowlist = temp.path().join("allowlist.toml");
    let key_file = temp.path().join("secret.key");
    fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
    fs::write(&key_file, "dummy\n").unwrap();
    let protected = vec![allowlist.clone(), key_file.clone()];
    let cli_read_roots = vec![gemrelay::sandbox::ReadRootSpec {
        alias: Some("shots".to_owned()),
        path: static_dir,
    }];
    let tools = AgentTools::new_with_read_options(
        &root,
        &allowlist,
        false,
        protected.clone(),
        cli_read_roots.clone(),
        false,
    )
    .unwrap()
    .with_read_image(true);
    let shared = Arc::new(std::sync::RwLock::new(Arc::new(tools)));
    let manager = WorkspaceManager {
        workspace_lock: std::sync::Mutex::new(std::collections::HashMap::new()),
        current: shared,
        switch_lock: tokio::sync::Mutex::new(()),
        allowlist_path: allowlist,
        key_file_path: key_file,
        allow_shell_exec: false,
        enable_delegate: false,
        allow_read_image: true,
        unrestricted_fs: false,
        protected_paths: protected,
        cli_read_roots,
        dynamic_read_roots: std::sync::Mutex::new(Vec::new()),
        allow_broad_read_root: false,
        snapshot_retention_hours: gemrelay::snapshot::DEFAULT_SNAPSHOT_RETENTION_HOURS,
        no_redact: false,
        redaction_key: None,
        runtime: None,
    };

    // Mounting a nonexistent directory fails closed with 400.
    let err = manager
        .add_read_root(
            temp.path().join("missing").to_str().unwrap(),
            Some("bad".into()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.0, axum::http::StatusCode::BAD_REQUEST);

    // Mounting a valid directory succeeds and becomes visible in read_roots.
    let mounted = manager
        .add_read_root(extra_dir.to_str().unwrap(), Some("docs".into()))
        .await
        .unwrap();
    assert_eq!(mounted["mounted"]["alias"], "docs");
    assert_eq!(
        manager.current_tools().read_root_aliases(),
        vec!["@shots", "@docs"]
    );

    // Static CLI root cannot be unmounted dynamically (409 Conflict).
    let static_err = manager.remove_read_root("shots").await.unwrap_err();
    assert_eq!(static_err.0, axum::http::StatusCode::CONFLICT);

    // Dynamic root can be unmounted cleanly.
    let removed = manager.remove_read_root("docs").await.unwrap();
    assert_eq!(removed["removed_alias"], "docs");
    assert_eq!(manager.current_tools().read_root_aliases(), vec!["@shots"]);
}
