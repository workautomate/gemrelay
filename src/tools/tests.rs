#[cfg(test)]
mod mcp_tests {
    use crate::guard::{ExecutionGuard, HARD_TIMEOUT_MS};
    use crate::task_bus::{SubmitTaskRequest, TaskBus, TaskTemplate};
    use crate::tools::{
        AgentTools, CodeSearchArgs, McpServer, acceptance_guard_timeout_ms, tool_definitions,
    };
    use rmcp::ServerHandler;
    use rmcp::model::*;
    use std::fs;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    use tempfile::{TempDir, tempdir};
    use tokio_util::sync::CancellationToken;

    fn server() -> (TempDir, McpServer) {
        let directory = tempdir().unwrap();
        // The allowlist must live outside --root; the sandbox root is a subdirectory.
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new(&root, allowlist).unwrap();
        (directory, McpServer::new(core, ExecutionGuard::new()))
    }

    fn server_with_shell() -> (TempDir, McpServer) {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_shell_exec(true);
        (directory, McpServer::new(core, ExecutionGuard::new()))
    }

    #[tokio::test]
    async fn non_isolated_readonly_task_blocks_mutation_tools_but_keeps_reads_available() {
        use crate::task_bus::{FinalizeTaskRequest, TaskStatus};
        use crate::tools::{
            PatchEdit, RollbackLastArgs, SafePatchArgs, ScopedExecArgs, ShellExecArgs,
        };

        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("note.txt"), "Inspect this read-only content").unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let bus = std::sync::Arc::new(TaskBus::load(&root).unwrap());
        let core = AgentTools::new(&root, allowlist)
            .unwrap()
            .with_shell_exec(true)
            .with_task_bus(bus.clone());
        let cancel = CancellationToken::new();

        for (template, label) in [
            (TaskTemplate::Recon, "recon"),
            (TaskTemplate::Review, "review"),
        ] {
            let mut request: SubmitTaskRequest = serde_json::from_value(serde_json::json!({
                "prompt": "Inspect only",
                "template": label
            }))
            .unwrap();
            request.template = Some(template);
            let task = bus.submit_task(request).unwrap();

            assert!(core.check_mutation().is_err());

            let patch_err = core
                .safe_patch(
                    SafePatchArgs {
                        edits: vec![
                            PatchEdit {
                                path: "note.txt".into(),
                                old_str: "Inspect".into(),
                                new_str: "Mutated".into(),
                                expect: None,
                                expected_sha256: None,
                                create: false,
                            },
                            PatchEdit {
                                path: "new.txt".into(),
                                old_str: String::new(),
                                new_str: "created".into(),
                                expect: None,
                                expected_sha256: None,
                                create: true,
                            },
                        ],
                        verify: None,
                        rollback_on_fail: false,
                    },
                    cancel.clone(),
                )
                .await;
            assert!(patch_err.starts_with("[ERROR]"), "{patch_err}");
            assert_eq!(
                fs::read_to_string(root.join("note.txt")).unwrap(),
                "Inspect this read-only content"
            );
            assert!(!root.join("new.txt").exists());

            let rollback_err = core.rollback_last(RollbackLastArgs::default()).await;
            assert!(rollback_err.starts_with("[ERROR]"), "{rollback_err}");

            let scoped_err = core
                .scoped_exec(
                    ScopedExecArgs {
                        preset: "cargo_check".into(),
                        args: None,
                        timeout_ms: None,
                        compact: false,
                        max_compact_chars: None,
                    },
                    cancel.clone(),
                )
                .await;
            assert!(scoped_err.starts_with("[ERROR]"), "{scoped_err}");

            let shell_err = core
                .shell_exec(
                    ShellExecArgs {
                        command: "echo should_not_run > ran.txt".into(),
                        subpath: None,
                        shell: None,
                        timeout_ms: None,
                        compact: false,
                        max_compact_chars: None,
                    },
                    cancel.clone(),
                )
                .await;
            let shell_json: serde_json::Value = serde_json::from_str(&shell_err).unwrap();
            assert!(shell_json["error"].as_str().is_some(), "{shell_err}");
            assert!(!root.join("ran.txt").exists());

            assert!(
                core.code_search(CodeSearchArgs {
                    pattern: "Inspect".into(),
                    subpath: None,
                    glob: None,
                    context: Some(0),
                    max_hits: Some(1),
                })
                .contains("Inspect")
            );

            bus.finalize_task(
                &task.task_id,
                FinalizeTaskRequest {
                    status: TaskStatus::Completed,
                    summary: None,
                    changed_files: vec![],
                    verification: None,
                    blockers: vec![],
                    questions: vec![],
                    risk_points: vec![],
                    abort_inflight: false,
                    approval_card: false,
                },
            )
            .unwrap();
        }

        let after_done = core
            .safe_patch(
                SafePatchArgs {
                    edits: vec![PatchEdit {
                        path: "note.txt".into(),
                        old_str: "Inspect".into(),
                        new_str: "Updated".into(),
                        expect: None,
                        expected_sha256: None,
                        create: false,
                    }],
                    verify: None,
                    rollback_on_fail: false,
                },
                cancel,
            )
            .await;
        assert!(after_done.starts_with("[SNAPSHOT]"), "{after_done}");
    }

    #[test]
    fn safe_mode_hides_shell_exec_and_full_mode_exposes_it() {
        let (_directory, safe) = server();
        assert!(!safe.allow_shell_exec());
        let safe_info = safe.get_info();
        assert_eq!(safe_info.protocol_version, ProtocolVersion::V_2025_11_25);
        assert!(
            safe_info
                .instructions
                .as_deref()
                .unwrap()
                .contains("safe mode")
        );
        assert_eq!(safe.supported_protocol_versions().len(), 2);
        let safe_defs = tool_definitions(false);
        assert_eq!(safe_defs.len(), 13);
        assert_eq!(
            safe_defs
                .iter()
                .map(|t| t.name.as_ref())
                .collect::<Vec<_>>(),
            [
                "workspace_snapshot",
                "code_outline",
                "code_search",
                "batch_read",
                "batch_query",
                "git_diff",
                "safe_patch",
                "scoped_exec",
                "rollback_last",
                "job_submit",
                "job_status",
                "job_list",
                "job_cancel",
            ]
        );
        assert!(safe.get_tool("shell_exec").is_none());

        let (_directory, full) = server_with_shell();
        assert!(full.allow_shell_exec());
        assert!(
            full.get_info()
                .instructions
                .as_deref()
                .unwrap()
                .contains("full mode")
        );
        let full_defs = tool_definitions(true);
        assert_eq!(full_defs.len(), 14);
        assert_eq!(
            full_defs
                .iter()
                .map(|t| t.name.as_ref())
                .collect::<Vec<_>>(),
            [
                "workspace_snapshot",
                "code_outline",
                "code_search",
                "batch_read",
                "batch_query",
                "git_diff",
                "safe_patch",
                "scoped_exec",
                "shell_exec",
                "rollback_last",
                "job_submit",
                "job_status",
                "job_list",
                "job_cancel",
            ]
        );
        assert!(full.get_tool("shell_exec").is_some());

        for tool in &full_defs {
            let wire = serde_json::to_value(tool).unwrap();
            let is_ro = matches!(
                tool.name.as_ref(),
                "workspace_snapshot"
                    | "code_outline"
                    | "code_search"
                    | "batch_read"
                    | "batch_query"
                    | "git_diff"
                    | "job_status"
                    | "job_list"
            );
            assert_eq!(wire["annotations"]["readOnlyHint"], is_ro);
            assert_eq!(wire["annotations"]["destructiveHint"], !is_ro);
            assert_eq!(wire["inputSchema"]["type"], "object");
            assert_eq!(wire["inputSchema"]["additionalProperties"], false);
        }
    }

    #[tokio::test]
    async fn safe_mode_rejects_direct_shell_exec_without_executing() {
        let (_directory, server) = server();
        let request = CallToolRequestParams::new("shell_exec");
        let error = server
            .guarded_call(request, CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::METHOD_NOT_FOUND);
        assert!(
            error.message.contains("shell_exec is disabled"),
            "{error:?}"
        );
        assert_eq!(server.guard.cancel_all(), 0);
    }

    #[tokio::test]
    async fn abort_cancels_guarded_calls_and_cleans_registry() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let running = server.clone();
        let call = tokio::spawn(async move {
            running
                .guarded_call(
                    CallToolRequestParams::new("workspace_snapshot"),
                    CancellationToken::new(),
                )
                .await
        });
        while server.guard.cancel_all() == 0 {
            tokio::task::yield_now().await;
        }
        let output =
            serde_json::to_value(ServerResult::from(call.await.unwrap().unwrap())).unwrap();
        assert_eq!(output["isError"], true);
        assert!(
            output["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("cancelled")
        );
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[tokio::test]
    async fn dropped_handler_does_not_leak_guard_registration() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let running = server.clone();
        let call = tokio::spawn(async move {
            running
                .guarded_call(
                    CallToolRequestParams::new("workspace_snapshot"),
                    CancellationToken::new(),
                )
                .await
        });
        while server.next_call.load(Ordering::Relaxed) == 1 {
            tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn shell_mcp_call_can_run_longer_than_the_ordinary_twenty_second_guard() {
        let (_directory, server) = server_with_shell();
        let mut request = CallToolRequestParams::new("shell_exec");
        request.arguments = Some(
            serde_json::from_value(serde_json::json!({
                "command": "Start-Sleep -Seconds 21; [Console]::Write('completed after 20s')",
                // Keep execution above the ordinary 20s guard, with enough
                // allowance for PowerShell startup on a loaded Windows runner.
                "timeout_ms": 60_000,
            }))
            .unwrap(),
        );
        let result = server
            .guarded_call(request, CancellationToken::new())
            .await
            .unwrap();
        let wire = serde_json::to_value(ServerResult::from(result)).unwrap();
        assert_ne!(wire["isError"], true, "{wire}");
        let text = wire["content"][0]["text"].as_str().unwrap();
        let result: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(result["timed_out"], false, "{text}");
        assert_eq!(result["exit_code"], 0, "{text}");
        assert!(
            result["stdout"]
                .as_str()
                .unwrap()
                .contains("completed after 20s")
        );
        assert_eq!(server.guard.cancel_all(), 0);
    }

    #[tokio::test]
    async fn queued_tool_really_times_out_at_twenty_seconds() {
        let (_directory, server) = server();
        let core = server.core();
        let lock = core.mutation.lock().await;
        let start = Instant::now();
        let output = tokio::time::timeout(
            Duration::from_secs(25),
            server.guarded_call(
                CallToolRequestParams::new("workspace_snapshot"),
                CancellationToken::new(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(HARD_TIMEOUT_MS));
        let wire = serde_json::to_value(ServerResult::from(output)).unwrap();
        assert_eq!(wire["isError"], true);
        assert!(
            wire["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("20000")
        );
        assert_eq!(server.guard.cancel_all(), 0);
        drop(lock);
    }

    #[test]
    fn acceptance_guard_timeout_scales_across_multiple_commands_up_to_one_hour() {
        assert_eq!(acceptance_guard_timeout_ms(180, 1), 210_000);
        assert_eq!(acceptance_guard_timeout_ms(300, 3), 930_000);
        assert_eq!(acceptance_guard_timeout_ms(600, 10), 3_600_000);
    }

    #[test]
    fn code_search_unrestricted_applies_relative_glob_outside_sandbox_root() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        let external = directory.path().join("external");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(external.join("nested")).unwrap();
        fs::write(
            external.join("nested/hit.rs"),
            "const TARGET_TOKEN: i32 = 42;\n",
        )
        .unwrap();
        fs::write(
            external.join("nested/skip.txt"),
            "const TARGET_TOKEN: i32 = 99;\n",
        )
        .unwrap();

        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();
        let core = AgentTools::new_with_options(&root, allowlist, true, Vec::new()).unwrap();

        let output = core.code_search(CodeSearchArgs {
            pattern: "TARGET_TOKEN".into(),
            subpath: Some(external.to_string_lossy().into_owned()),
            glob: Some("*.rs".into()),
            context: Some(0),
            max_hits: Some(10),
        });
        assert!(output.contains("hit.rs"), "expected hit.rs in: {output}");
        assert!(
            !output.contains("skip.txt"),
            "unexpected skip.txt in: {output}"
        );
    }

    fn minimal_png(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::from(*b"\x89PNG\r\n\x1a\n");
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&[8, 2, 0, 0, 0]);
        out.extend_from_slice(&[0; 4]);
        out
    }

    fn minimal_jpeg(sof_marker: u8, width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x00, 0x00];
        out.extend_from_slice(&[0xFF, sof_marker, 0x00, 0x0B, 0x08]);
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9]);
        out
    }

    fn minimal_webp_vp8(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0u8; 30];
        out[0..4].copy_from_slice(b"RIFF");
        out[8..12].copy_from_slice(b"WEBP");
        out[12..16].copy_from_slice(b"VP8 ");
        out[23..26].copy_from_slice(&[0x9D, 0x01, 0x2A]);
        out[26..28].copy_from_slice(&(width & 0x3FFF).to_le_bytes());
        out[28..30].copy_from_slice(&(height & 0x3FFF).to_le_bytes());
        out
    }

    fn minimal_webp_vp8l(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0u8; 25];
        out[0..4].copy_from_slice(b"RIFF");
        out[8..12].copy_from_slice(b"WEBP");
        out[12..16].copy_from_slice(b"VP8L");
        out[20] = 0x2F;
        let bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14);
        out[21..25].copy_from_slice(&bits.to_le_bytes());
        out
    }

    fn minimal_webp_vp8x(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0u8; 30];
        out[0..4].copy_from_slice(b"RIFF");
        out[8..12].copy_from_slice(b"WEBP");
        out[12..16].copy_from_slice(b"VP8X");
        let w = width - 1;
        let h = height - 1;
        out[24] = (w & 0xFF) as u8;
        out[25] = ((w >> 8) & 0xFF) as u8;
        out[26] = ((w >> 16) & 0xFF) as u8;
        out[27] = (h & 0xFF) as u8;
        out[28] = ((h >> 8) & 0xFF) as u8;
        out[29] = ((h >> 16) & 0xFF) as u8;
        out
    }

    fn minimal_gif89a(width: u16, height: u16) -> Vec<u8> {
        let mut out = Vec::from(*b"GIF89a");
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0]);
        out
    }

    #[tokio::test]
    async fn read_image_gating_formats_limits_and_isolation() {
        use crate::sandbox::ReadRootSpec;
        use crate::tools::{
            ReadImageArgs, SafePatchArgs, ToolOptions, WorkspaceSnapshotArgs,
            tool_definitions_with_options,
        };
        use base64::{Engine, engine::general_purpose::STANDARD};

        let directory = tempdir().unwrap();
        let root = directory.path().join("root");
        let shots = directory.path().join("shots");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&shots).unwrap();
        let allowlist = directory.path().join("allowlist.toml");
        fs::write(&allowlist, include_str!("../../allowlist.toml")).unwrap();

        // Disabled by default -> omitted from list_tools and rejected with -32601
        assert!(
            tool_definitions_with_options(ToolOptions::default())
                .iter()
                .all(|t| t.name != "read_image")
        );
        let (_dir_safe, safe_server) = server();
        let err = safe_server
            .guarded_call(
                CallToolRequestParams::new("read_image"),
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::METHOD_NOT_FOUND);

        // Enabled -> listed with readOnlyHint: true
        let enabled_defs = tool_definitions_with_options(ToolOptions {
            allow_shell_exec: false,
            enable_delegate: false,
            allow_read_image: true,
        });
        let read_image_def = enabled_defs
            .iter()
            .find(|t| t.name == "read_image")
            .unwrap();
        let wire = serde_json::to_value(read_image_def).unwrap();
        assert_eq!(wire["annotations"]["readOnlyHint"], true);

        let core = AgentTools::new_with_read_options(
            &root,
            &allowlist,
            false,
            vec![allowlist.clone()],
            vec![ReadRootSpec {
                alias: Some("shots".into()),
                path: shots.clone(),
            }],
            false,
        )
        .unwrap()
        .with_read_image(true);

        // Write valid images in both root and @shots
        let png_bytes = minimal_png(320, 240);
        let jpg_sof0 = minimal_jpeg(0xC0, 640, 480);
        let jpg_sof2 = minimal_jpeg(0xC2, 800, 600);
        let webp_vp8 = minimal_webp_vp8(100, 50);
        let webp_vp8l = minimal_webp_vp8l(120, 90);
        let webp_vp8x = minimal_webp_vp8x(1920, 1080);
        let gif_bytes = minimal_gif89a(64, 32);

        fs::write(shots.join("ui.png"), &png_bytes).unwrap();
        fs::write(root.join("base.jpg"), &jpg_sof0).unwrap();
        fs::write(root.join("prog.jpg"), &jpg_sof2).unwrap();
        fs::write(root.join("vp8.webp"), &webp_vp8).unwrap();
        fs::write(root.join("vp8l.webp"), &webp_vp8l).unwrap();
        fs::write(root.join("vp8x.webp"), &webp_vp8x).unwrap();
        fs::write(root.join("anim.gif"), &gif_bytes).unwrap();

        // Large PNG (> 96 KiB base64) to prove bypass of max_response_bytes
        let mut big_png = minimal_png(1024, 1024);
        big_png.resize(120 * 1024, 0xAA);
        fs::write(root.join("big.png"), &big_png).unwrap();

        // Disguised & sensitive files
        fs::write(
            root.join("fake.png"),
            b"<svg xmlns='http://www.w3.org/2000/svg'></svg>",
        )
        .unwrap();
        fs::write(root.join("fake.jpg"), b"<html><body>nope</body></html>").unwrap();
        fs::write(root.join("bmp.bmp"), b"BM\x00\x00\x00\x00").unwrap();
        fs::write(root.join("heic.heic"), b"\x00\x00\x00\x18ftypheic").unwrap();
        fs::write(root.join("plain.txt"), b"hello world").unwrap();
        fs::write(root.join("trunc.png"), b"\x89PNG\r\n\x1a\n").unwrap();
        for sens in [
            ".env",
            ".env.local",
            "id_rsa",
            "cert.pem",
            "secret.key",
            "bundle.p12",
        ] {
            fs::write(shots.join(sens), &png_bytes).unwrap();
        }

        // Verify valid images via MCP server call_tool
        let mcp = McpServer::new(core, ExecutionGuard::new());
        let mut args_map = serde_json::Map::new();
        args_map.insert(
            "path".into(),
            serde_json::Value::String("@shots/ui.png".into()),
        );
        let res = mcp
            .guarded_call(
                CallToolRequestParams::new("read_image").with_arguments(args_map),
                CancellationToken::new(),
            )
            .await
            .unwrap();
        let wire_res = serde_json::to_value(ServerResult::from(res)).unwrap();
        assert_eq!(wire_res["isError"], false);
        let content_arr = wire_res["content"].as_array().unwrap();
        assert_eq!(content_arr.len(), 2);
        let meta_text = content_arr[0]["text"].as_str().unwrap();
        assert!(meta_text.contains("@shots/ui.png"), "{meta_text}");
        assert!(meta_text.contains("320x240"), "{meta_text}");
        assert!(meta_text.contains("image/png"), "{meta_text}");
        assert_eq!(content_arr[1]["type"], "image");
        assert_eq!(content_arr[1]["mimeType"], "image/png");
        let b64_data = content_arr[1]["data"].as_str().unwrap();
        assert_eq!(STANDARD.decode(b64_data).unwrap(), png_bytes);

        let cancel = CancellationToken::new();
        let c = mcp.core();
        for (file, expected_mime, expected_dims) in [
            ("base.jpg", "image/jpeg", "640x480"),
            ("prog.jpg", "image/jpeg", "800x600"),
            ("vp8.webp", "image/webp", "100x50"),
            ("vp8l.webp", "image/webp", "120x90"),
            ("vp8x.webp", "image/webp", "1920x1080"),
            ("anim.gif", "image/gif", "64x32"),
            ("big.png", "image/png", "1024x1024"),
        ] {
            let blocks = c
                .read_image_inner(
                    ReadImageArgs {
                        path: file.into(),
                        max_bytes: None,
                    },
                    &cancel,
                )
                .unwrap();
            assert_eq!(blocks.len(), 2);
            let meta_val = serde_json::to_value(&blocks[0]).unwrap();
            let meta = meta_val["text"].as_str().unwrap();
            assert!(meta.contains(expected_mime), "{file}: {meta}");
            assert!(meta.contains(expected_dims), "{file}: {meta}");
        }

        // Reject disguised, unsupported, truncated, and sensitive files
        for bad in [
            "fake.png",
            "fake.jpg",
            "bmp.bmp",
            "heic.heic",
            "plain.txt",
            "trunc.png",
            "@shots/.env",
            "@shots/.env.local",
            "@shots/id_rsa",
            "@shots/cert.pem",
            "@shots/secret.key",
            "@shots/bundle.p12",
        ] {
            assert!(
                c.read_image_inner(
                    ReadImageArgs {
                        path: bad.into(),
                        max_bytes: None,
                    },
                    &cancel,
                )
                .is_err(),
                "expected error for {bad}"
            );
        }

        // max_bytes checks
        assert!(
            c.read_image_inner(
                ReadImageArgs {
                    path: "base.jpg".into(),
                    max_bytes: Some(0),
                },
                &cancel,
            )
            .is_err()
        );
        assert!(
            c.read_image_inner(
                ReadImageArgs {
                    path: "base.jpg".into(),
                    max_bytes: Some(8 * 1024 * 1024 + 1),
                },
                &cancel,
            )
            .is_err()
        );
        assert!(
            c.read_image_inner(
                ReadImageArgs {
                    path: "big.png".into(),
                    max_bytes: Some(1024),
                },
                &cancel,
            )
            .is_err()
        );

        // Security isolation: shell_exec cwd, safe_patch, workspace_snapshot, get_info
        assert!(
            crate::shell::resolve_cwd_with_sandbox(
                &crate::sandbox::SandboxPath::new(&root)
                    .unwrap()
                    .with_read_roots(vec![ReadRootSpec {
                        alias: Some("shots".into()),
                        path: shots.clone(),
                    }])
                    .unwrap(),
                Some("@shots"),
            )
            .is_err()
        );
        let patch_out = c
            .safe_patch(
                SafePatchArgs {
                    edits: vec![crate::tools::PatchEdit {
                        path: "@shots/new.txt".into(),
                        old_str: String::new(),
                        new_str: "bad".into(),
                        expect: None,
                        expected_sha256: None,
                        create: true,
                    }],
                    verify: None,
                    rollback_on_fail: false,
                },
                cancel.clone(),
            )
            .await;
        assert!(patch_out.starts_with("[ERROR]"), "{patch_out}");

        let snap = c.workspace_snapshot(WorkspaceSnapshotArgs::default()).await;
        assert!(snap.contains("@shots"), "{snap}");
        assert!(
            !snap.contains(&shots.to_string_lossy().to_string()),
            "workspace_snapshot leaked raw host path: {snap}"
        );
        let info = mcp.get_info();
        let instr = info.instructions.as_deref().unwrap();
        assert!(instr.contains("@shots"), "{instr}");
        assert!(
            !instr.contains(&shots.to_string_lossy().to_string()),
            "SERVER_INSTRUCTIONS leaked raw host path: {instr}"
        );
    }

    #[test]
    fn verify_spec_accepts_single_string_or_array() {
        let single: crate::tools::VerifySpec = serde_json::from_str("\"cargo_check\"").unwrap();
        assert_eq!(single.presets(), vec!["cargo_check"]);
        let multi: crate::tools::VerifySpec =
            serde_json::from_str("[\"cargo_check\", \"rust_version\"]").unwrap();
        assert_eq!(multi.presets(), vec!["cargo_check", "rust_version"]);
    }

    #[test]
    fn tool_definitions_strip_dollar_schema_and_stay_compact() {
        let defs = tool_definitions(true);
        let serialized = serde_json::to_string(&defs).unwrap();
        assert!(!serialized.contains("\"$schema\""));
        assert!(
            serialized.len() < 16_000,
            "slimmed tool manifest unexpectedly large: {} bytes",
            serialized.len()
        );
    }

    #[test]
    fn tool_definitions_have_deterministic_order_and_stable_budget() {
        let full = crate::tools::ToolOptions {
            allow_shell_exec: true,
            enable_delegate: true,
            allow_read_image: true,
        };
        let first = crate::tools::tool_definitions_with_options(full);
        let second = crate::tools::tool_definitions_with_options(full);
        let first_json = serde_json::to_string(&first).unwrap();
        let second_json = serde_json::to_string(&second).unwrap();
        assert_eq!(first_json, second_json);
        assert!(!first_json.contains("\"$schema\""));
        assert!(
            first_json.len() < 20_000,
            "full tool manifest unexpectedly large: {} bytes",
            first_json.len()
        );
        let names: Vec<&str> = first.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(
            names,
            vec![
                "workspace_snapshot",
                "code_outline",
                "code_search",
                "batch_read",
                "batch_query",
                "git_diff",
                "safe_patch",
                "scoped_exec",
                "shell_exec",
                "rollback_last",
                "job_submit",
                "job_status",
                "job_list",
                "job_cancel",
                "get_pending_task",
                "report_task_done",
                "read_image",
            ]
        );
    }

    #[test]
    fn tool_output_json_compacts_pretty_payload_and_preserves_error_flag() {
        let ok = crate::tools::ToolOutput::json(
            "{\n  \"status\": \"ok\",\n  \"count\": 2\n}".to_owned(),
        );
        assert!(!ok.is_error);
        let text = ok.content[0].as_text().unwrap().text.as_str();
        assert_eq!(text, "{\"count\":2,\"status\":\"ok\"}");

        let err = crate::tools::ToolOutput::json("{\n  \"error\": \"boom\"\n}".to_owned());
        assert!(err.is_error);
    }
}
