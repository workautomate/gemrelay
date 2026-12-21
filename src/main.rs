use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use clap::Parser;
use gemrelay::delegate::{
    BatchCliOptions, DelegateError, DelegateErrorKind, DelegateOptions, DoctorFormat,
    DoctorOptions, OutputFormat, TaskSubmitOptions, emit_error_json, parse_web_model_candidates,
    run_delegate, run_delegate_batch, run_delegate_worker, run_doctor, run_probe_cdp,
    run_task_cancel, run_task_status, run_task_submit, run_wait, run_workspace_get,
    run_workspace_set,
};
use gemrelay::guard::ExecutionGuard;
use gemrelay::install_rule::{InstallRuleOptions, run_install_rule};
use gemrelay::tools::{AgentTools, McpServer, ToolOptions, tool_definitions_with_options};
use tokio_util::sync::CancellationToken;

#[path = "main/auth.rs"]
mod auth;
#[path = "main/cli.rs"]
mod cli;
#[path = "main/managed.rs"]
mod managed;
#[path = "main/server.rs"]
mod server;
#[path = "main/setup_ui.rs"]
mod setup_ui;
#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;
#[path = "main/ui.rs"]
mod ui;

use auth::*;
use cli::*;
use server::*;

type AppResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const KEY_LENGTH: usize = 43;
const MAX_MCP_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Optional workstation defaults loaded from `~/.config/gemrelay/config.toml`
/// (precedence: CLI flags > environment variables > config.toml).
#[derive(Default, serde::Deserialize, serde::Serialize)]
struct UserConfig {
    mention: Option<String>,
    ui_mode: Option<String>,
    web_model: Option<String>,
    broker_url: Option<String>,
    broker_fallback_url: Option<String>,
    broker_token: Option<String>,
    broker_token_file: Option<std::path::PathBuf>,
    cf_access_client_id: Option<String>,
    cf_access_client_secret: Option<String>,
    client_id: Option<String>,
    connect_broker: Option<bool>,
    log_level: Option<String>,
    log_file: Option<std::path::PathBuf>,
    log_max_mb: Option<u64>,
}

fn user_home_dir() -> Option<std::path::PathBuf> {
    let vars = if cfg!(windows) {
        ["USERPROFILE", "HOME"]
    } else {
        ["HOME", "USERPROFILE"]
    };
    vars.into_iter()
        .filter_map(std::env::var_os)
        .find(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
}

fn expand_env_vars_in_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };

    let mut out = String::with_capacity(unquoted.len());
    let mut rest = unquoted;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var_name = &after[..end];
            if !var_name.is_empty()
                && var_name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'(' || b == b')')
                && let Some(val) = std::env::var_os(var_name).filter(|v| !v.is_empty())
            {
                out.push_str(&val.to_string_lossy());
                rest = &after[end + 1..];
                continue;
            }
        }
        out.push('%');
        rest = after;
    }
    out.push_str(rest);

    if let Some(home) = user_home_dir() {
        let home_str = home.to_string_lossy();
        if let Some(tail) = out
            .strip_prefix("${HOME}")
            .or_else(|| out.strip_prefix("$HOME"))
            && (tail.is_empty() || tail.starts_with('/') || tail.starts_with('\\'))
        {
            return format!("{home_str}{tail}");
        }
    }
    out
}

fn expand_tilde(path: &std::path::Path) -> std::path::PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    let expanded = expand_env_vars_in_path(raw);
    if let Some(home) = user_home_dir() {
        if expanded == "~" {
            return home;
        }
        if let Some(rest) = expanded
            .strip_prefix("~/")
            .or_else(|| expanded.strip_prefix("~\\"))
        {
            return home.join(rest);
        }
    }
    std::path::PathBuf::from(expanded)
}

fn load_user_config() -> UserConfig {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| user_home_dir().map(|h| h.join(".config")));
    let Some(path) = base.map(|b| b.join("gemrelay").join("config.toml")) else {
        return UserConfig::default();
    };
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return UserConfig::default(),
        Err(err) => {
            eprintln!(
                "gemrelay: warning: failed to read {}: {err}",
                path.display()
            );
            return UserConfig::default();
        }
    };
    match toml::from_str::<UserConfig>(&raw) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!(
                "gemrelay: warning: failed to parse {}: {err}",
                path.display()
            );
            UserConfig::default()
        }
    }
}

fn read_token_file(path: &std::path::Path) -> Option<String> {
    let resolved = expand_tilde(path);
    std::fs::read_to_string(resolved)
        .ok()
        .map(|raw| raw.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn resolve_broker_token(
    cli_token: Option<String>,
    cli_token_file: Option<std::path::PathBuf>,
    cfg: &UserConfig,
) -> Option<String> {
    let resolved = cli_token
        .or_else(|| cli_token_file.as_deref().and_then(read_token_file))
        .or_else(|| std::env::var("GEMRELAY_BROKER_TOKEN").ok())
        .or_else(|| {
            std::env::var_os("GEMRELAY_BROKER_TOKEN_FILE")
                .filter(|v| !v.is_empty())
                .and_then(|p| read_token_file(std::path::Path::new(&p)))
        })
        .or_else(|| cfg.broker_token.clone())
        .or_else(|| cfg.broker_token_file.as_deref().and_then(read_token_file))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if let Some(tok) = &resolved {
        gemrelay::logging::register_secret(tok);
    }
    resolved
}

fn resolve_broker_file_config(cli: &Cli) -> Option<gemrelay::broker::BrokerFileConfig> {
    let Commands::Broker(args) = cli.command.as_ref()? else {
        return None;
    };
    let path = args.config.clone().or_else(|| {
        std::env::var_os("GEMRELAY_BROKER_CONFIG")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
    })?;
    let expanded = expand_tilde(&path);
    match gemrelay::broker::load_broker_file_config(&expanded) {
        Ok(cfg) => Some(cfg),
        Err(err) => {
            eprintln!("gemrelay broker: {err}");
            std::process::exit(1);
        }
    }
}

fn init_logging(
    cli: &Cli,
    cfg: &UserConfig,
    broker_file_cfg: Option<&gemrelay::broker::BrokerFileConfig>,
) {
    let default_level = match &cli.command {
        None
        | Some(Commands::Broker(_))
        | Some(Commands::Setup(_))
        | Some(Commands::DelegateWorker { .. }) => gemrelay::logging::LogLevel::Info,
        Some(_) => gemrelay::logging::LogLevel::Warn,
    };
    let cfg_log_level = broker_file_cfg
        .and_then(|b| b.log_level.as_deref())
        .or(cfg.log_level.as_deref());
    let level = if let Some(cli_level) = cli.log_level {
        cli_level.to_log_level()
    } else if let Ok(raw) = std::env::var("GEMRELAY_LOG")
        && !raw.trim().is_empty()
    {
        match gemrelay::logging::LogLevel::parse(&raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                eprintln!("gemrelay: warning: {err}; using default level");
                default_level
            }
        }
    } else if let Some(raw) = cfg_log_level
        && !raw.trim().is_empty()
    {
        match gemrelay::logging::LogLevel::parse(raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                eprintln!("gemrelay: warning: config log_level: {err}; using default level");
                default_level
            }
        }
    } else {
        default_level
    };

    let file = cli
        .log_file
        .clone()
        .or_else(|| {
            std::env::var_os("GEMRELAY_LOG_FILE")
                .filter(|v| !v.is_empty())
                .map(std::path::PathBuf::from)
        })
        .or_else(|| broker_file_cfg.and_then(|b| b.log_file.clone()))
        .or_else(|| cfg.log_file.clone())
        .map(|p| expand_tilde(&p));

    let max_mb = cli
        .log_max_mb
        .or_else(|| {
            std::env::var("GEMRELAY_LOG_MAX_MB")
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .or_else(|| broker_file_cfg.and_then(|b| b.log_max_mb))
        .or(cfg.log_max_mb)
        .unwrap_or(gemrelay::logging::DEFAULT_LOG_MAX_MB);

    let log_cfg = gemrelay::logging::LogConfig {
        level,
        file: file.clone(),
        max_file_bytes: max_mb.saturating_mul(1024 * 1024),
        max_backups: gemrelay::logging::DEFAULT_LOG_BACKUPS,
        stderr: true,
    };
    if let Err(err) = gemrelay::logging::init(log_cfg) {
        eprintln!("gemrelay: warning: failed to initialize log file: {err}");
    }
    gemrelay::log_debug!(
        target: "gemrelay::init",
        "logging initialized: level={} file={} max_mb={}",
        level.as_str(),
        file.as_ref()
            .map_or_else(|| "<stderr-only>".to_owned(), |p| p.display().to_string()),
        max_mb
    );
}

async fn resolve_effective_broker_url(
    cli_url: Option<String>,
    cli_fallback: Option<String>,
    cfg: &UserConfig,
    token: Option<&str>,
) -> Option<String> {
    let primary = cli_url
        .or_else(|| std::env::var("GEMRELAY_BROKER_URL").ok())
        .or_else(|| cfg.broker_url.clone())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let fallback = cli_fallback
        .or_else(|| std::env::var("GEMRELAY_BROKER_FALLBACK_URL").ok())
        .or_else(|| cfg.broker_fallback_url.clone())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    gemrelay::broker::resolve_reachable_broker_url(
        primary,
        fallback,
        token,
        std::time::Duration::from_secs(2),
    )
    .await
}

async fn run(cli: Cli) -> AppResult<()> {
    let root = match cli.root {
        Some(path) => {
            if path.as_os_str().is_empty() || !path.is_dir() {
                return Err(
                    io::Error::other("--root must be a non-empty existing directory").into(),
                );
            }
            path
        }
        None if cli.unrestricted_fs => std::env::current_dir()?,
        None => {
            return Err(io::Error::other("--root must be a non-empty existing directory").into());
        }
    };
    if !matches!(cli.host.as_str(), "127.0.0.1" | "localhost") {
        return Err(io::Error::other("--host must be exactly 127.0.0.1 or localhost").into());
    }
    let exe_dir = std::env::current_exe()?
        .parent()
        .ok_or_else(|| io::Error::other("executable has no parent directory"))?
        .to_path_buf();
    let allowlist = std::fs::canonicalize(match cli.allowlist {
        Some(path) => path,
        None => exe_dir.join("allowlist.toml"),
    })?;
    let key_file = std::path::absolute(match cli.key_file {
        Some(path) => path,
        None => exe_dir.join("secret.key"),
    })?;
    let cli_read_roots = cli
        .read_roots
        .iter()
        .map(|raw| parse_read_root_arg(raw))
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let mut protected_paths = vec![allowlist.clone(), key_file.clone()];
    for base in [&allowlist, &key_file] {
        if let Some(parent) = base.parent() {
            protected_paths.push(parent.join("current-mcp-url.txt"));
            protected_paths.push(parent.join(".runtime"));
        }
    }
    // Safe-by-default: shell_exec, delegate, read_image, and unrestricted_fs are on only when allowlist or CLI opts in.
    let tools = AgentTools::new_with_read_options(
        &root,
        &allowlist,
        cli.unrestricted_fs,
        protected_paths.clone(),
        cli_read_roots.clone(),
        cli.allow_broad_read_root,
    )?;
    let unrestricted_fs = tools.is_unrestricted();
    let allow_shell_exec = tools.allow_shell_exec() || cli.enable_shell_exec;
    let enable_delegate = tools.enable_delegate() || cli.enable_delegate;
    let allow_read_image = tools.allow_read_image() || cli.enable_read_image;
    let tools = tools
        .with_shell_exec(allow_shell_exec)
        .with_read_image(allow_read_image)
        .with_snapshot_retention_hours(cli.snapshot_retention_hours)
        .with_delegate(enable_delegate)?;
    let tool_options = ToolOptions {
        allow_shell_exec,
        enable_delegate,
        allow_read_image,
    };
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, cli.port)).await?;
    let address = listener.local_addr()?;
    let key = load_key(&key_file, cli.rotate_key)?;
    gemrelay::logging::register_secret(key.as_str());
    let tools = tools.with_redaction(cli.no_redact, Some(key.as_str()))?;
    let runtime = if enable_delegate {
        let parent = allowlist.parent().expect("absolute allowlist path");
        Some(Arc::new(gemrelay::runtime_state::RuntimeState::open(
            parent,
            address.port(),
        )?))
    } else {
        None
    };
    let tools = if let Some(runtime) = &runtime {
        tools.with_global_task_store(runtime.tasks_path())?
    } else {
        tools
    };
    let shutdown = CancellationToken::new();
    let guard = ExecutionGuard::new();
    let shared_tools = Arc::new(std::sync::RwLock::new(Arc::new(tools)));
    let workspace_lock = gemrelay::runtime_state::WorkspaceLock::acquire(
        shared_tools.read().expect("tools").root(),
    )?;
    let manager = Arc::new(WorkspaceManager {
        workspace_lock: std::sync::Mutex::new(std::collections::HashMap::from([(
            shared_tools.read().expect("tools").root().to_path_buf(),
            workspace_lock,
        )])),
        current: shared_tools.clone(),
        switch_lock: tokio::sync::Mutex::new(()),
        allowlist_path: allowlist,
        key_file_path: key_file,
        allow_shell_exec,
        enable_delegate,
        allow_read_image,
        unrestricted_fs,
        protected_paths,
        cli_read_roots,
        dynamic_read_roots: std::sync::Mutex::new(Vec::new()),
        allow_broad_read_root: cli.allow_broad_read_root,
        snapshot_retention_hours: cli.snapshot_retention_hours,
        no_redact: cli.no_redact,
        redaction_key: Some(key.as_str().to_owned()),
        runtime,
    });
    let server = McpServer::from_shared(shared_tools, guard.clone(), tool_options);
    manager.resume_managed_workspace().await?;
    manager.monitor_managed_tasks(guard.clone(), shutdown.clone());
    let local_mcp_key = key.as_str().to_owned();
    let router = app(server, manager, key, address.port(), shutdown.clone());
    let user_cfg = load_user_config();
    let connect_broker = cli.connect_broker || user_cfg.connect_broker.unwrap_or(false);
    let (reverse_tunnel_summary, _client_id_lock) = if connect_broker {
        let broker_token =
            resolve_broker_token(cli.broker_token, cli.broker_token_file, &user_cfg).ok_or_else(
                || {
                    io::Error::other(
                        "--connect-broker requires --broker-token, --broker-token-file, GEMRELAY_BROKER_TOKEN, or config.toml broker_token",
                    )
                },
            )?;
        let broker_url = cli
            .broker_url
            .or_else(|| std::env::var("GEMRELAY_BROKER_URL").ok())
            .or_else(|| user_cfg.broker_url.clone())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                io::Error::other(
                    "--connect-broker requires --broker-url, GEMRELAY_BROKER_URL, or config.toml broker_url",
                )
            })?;
        let broker_fallback_url = cli
            .broker_fallback_url
            .or_else(|| std::env::var("GEMRELAY_BROKER_FALLBACK_URL").ok())
            .or_else(|| user_cfg.broker_fallback_url.clone())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let client_id = cli
            .client_id
            .or_else(|| std::env::var("GEMRELAY_CLIENT_ID").ok())
            .or_else(|| user_cfg.client_id.clone())
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .or_else(|| std::env::var("HOSTNAME").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "workstation".to_owned());
        let client_id_lock = gemrelay::runtime_state::ClientIdLock::acquire(&client_id)?;
        let mention = cli
            .mention
            .or_else(|| std::env::var("GEMRELAY_MENTION").ok())
            .or_else(|| user_cfg.mention.clone())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let workspace_hint = root.file_name().and_then(|s| s.to_str()).map(str::to_owned);
        let tunnel_cfg = gemrelay::broker::AgentTunnelConfig {
            broker_url: broker_url.clone(),
            broker_fallback_url,
            broker_token,
            client_id: client_id.clone(),
            mention,
            workspace_hint,
            local_port: address.port(),
            local_mcp_key,
            max_inflight: gemrelay::broker::tunnel::DEFAULT_MAX_INFLIGHT,
        };
        tokio::spawn(gemrelay::broker::run_agent_tunnel(
            tunnel_cfg,
            shutdown.clone(),
        ));
        (Some((client_id, broker_url)), Some(client_id_lock))
    } else {
        (None, None)
    };
    if unrestricted_fs {
        eprintln!(
            "WARNING: gemrelay --unrestricted-fs is ENABLED (absolute/cross-directory filesystem access; allowlist.toml and secret.key remain protected)"
        );
    }
    eprintln!(
        "gemrelay listening on {address}; tools={}; shell_exec={}; delegate={}; fs_mode={}; stateless Streamable HTTP; private path redacted",
        tool_definitions_with_options(tool_options).len(),
        if allow_shell_exec {
            "enabled"
        } else {
            "disabled"
        },
        if enable_delegate {
            "enabled"
        } else {
            "disabled"
        },
        if unrestricted_fs {
            "unrestricted"
        } else {
            "sandbox"
        },
    );
    if let Some((client_id, broker_url)) = reverse_tunnel_summary {
        eprintln!(
            "gemrelay reverse MCP tunnel enabled: client_id={client_id}; broker={broker_url}"
        );
    }
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = tokio::signal::ctrl_c().await;
        guard.cancel_all();
        shutdown.cancel();
    })
    .await?;
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let startup_cfg = load_user_config();
    gemrelay::broker::set_default_cf_access(
        startup_cfg.cf_access_client_id.as_deref(),
        startup_cfg.cf_access_client_secret.as_deref(),
    );
    let broker_file_cfg = resolve_broker_file_config(&cli);
    init_logging(&cli, &startup_cfg, broker_file_cfg.as_ref());
    match cli.command {
        Some(Commands::Wait {
            task_id,
            port,
            timeout,
            format,
        }) => {
            let format = match format {
                CliFormat::Json => OutputFormat::Json,
                CliFormat::Markdown => OutputFormat::Markdown,
            };
            std::process::exit(run_wait(port, &task_id, timeout, format).await);
        }
        Some(Commands::DelegateWorker { task_id }) => {
            std::process::exit(Box::pin(run_delegate_worker(&task_id)).await)
        }
        Some(Commands::Delegate(args)) => {
            let args = *args;
            let format = match args.format {
                CliFormat::Json => OutputFormat::Json,
                CliFormat::Markdown => OutputFormat::Markdown,
            };
            let prompt = match resolve_prompt(args.task_file, args.prompt) {
                Ok(p) => p,
                Err(error) => {
                    let err = DelegateError::new(DelegateErrorKind::LocalError, error.to_string());
                    eprintln!("gemrelay delegate: {}", err.message);
                    if format == OutputFormat::Json {
                        println!("{}", emit_error_json(&err));
                    }
                    std::process::exit(1);
                }
            };
            let user_cfg = load_user_config();
            let mention = args
                .mention
                .or_else(|| std::env::var("GEMRELAY_MENTION").ok())
                .or_else(|| user_cfg.mention.clone());
            let ui_mode = args
                .ui_mode
                .or_else(|| std::env::var("GEMRELAY_UI_MODE").ok())
                .or_else(|| user_cfg.ui_mode.clone())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let web_model_candidates = if !args.web_models.is_empty() {
                parse_web_model_candidates(&args.web_models)
            } else if let Ok(env_val) = std::env::var("GEMRELAY_WEB_MODEL") {
                parse_web_model_candidates(&[env_val])
            } else if let Some(cfg_val) = user_cfg.web_model.clone() {
                parse_web_model_candidates(&[cfg_val])
            } else {
                Vec::new()
            };
            let web_model_candidates = args
                .task_reasoning
                .filter(|reasoning| *reasoning != gemrelay::delegate::TaskReasoning::Auto)
                .map(|reasoning| vec![reasoning.web_model().to_owned()])
                .unwrap_or(web_model_candidates);
            let ui_mode = if args.task_reasoning.is_some() {
                Some("task".to_owned())
            } else {
                ui_mode
            };
            let review_model_candidates = parse_web_model_candidates(&args.review_models);
            if args.isolate {
                eprintln!(
                    "gemrelay isolate: the checkout uses {}; it excludes uncommitted workspace changes.",
                    args.base_ref.as_deref().unwrap_or("HEAD")
                );
            }
            let managed = (args.isolate || args.detach).then(|| {
                gemrelay::runtime_state::ManagedTaskRequest {
                    isolate: args.isolate,
                    base_ref: args.base_ref,
                    export_patch_only: args.export_patch_only,
                    share_cargo_target: args.share_cargo_target,
                    timeout_sec: args
                        .timeout_sec
                        .saturating_add(if args.cross_review {
                            args.review_timeout_sec
                        } else {
                            0
                        })
                        .saturating_add(60),
                    worker_pid: (!args.detach).then(std::process::id),
                }
            });
            let broker_token =
                resolve_broker_token(args.broker_token, args.broker_token_file, &user_cfg);
            let broker_url = resolve_effective_broker_url(
                args.broker_url,
                args.broker_fallback_url,
                &user_cfg,
                broker_token.as_deref(),
            )
            .await;
            let client_id = args
                .client_id
                .or_else(|| std::env::var("GEMRELAY_CLIENT_ID").ok())
                .or_else(|| user_cfg.client_id.clone())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let code = Box::pin(run_delegate(DelegateOptions {
                prompt,
                constraints: args.constraints,
                acceptance_criteria: args.acceptance_criteria,
                acceptance_commands: args.acceptance_commands,
                acceptance_cwd: args.acceptance_cwd,
                acceptance_timeout_sec: args.acceptance_timeout_sec,
                max_acceptance_retries: args.max_acceptance_retries,
                template: args.template,
                context_files: args.context_files,
                attachments: args.attachments,
                attach_any: args.attach_any,
                review_feedback: args.review_feedback,
                port: args.port,
                cdp_port: args.cdp_port,
                mention,
                ui_mode,
                task_reasoning: args.task_reasoning,
                web_model_candidates,
                continue_chat: args.continue_chat,
                force: args.force,
                timeout_sec: args.timeout_sec,
                approval_timeout_sec: args.approval_timeout_sec,
                nudge_once: !args.no_nudge,
                allow_text_sentinel: args.allow_text_sentinel,
                format,
                selectors_path: args.selectors,
                workspace: args.workspace,
                report_path: args.report_path,
                max_stdout_bytes: args.max_stdout_bytes,
                cross_review: args.cross_review,
                review_model_candidates,
                review_timeout_sec: args.review_timeout_sec,
                fail_on_review_blocker: args.fail_on_review_blocker,
                persist_session: true,
                batch_id: None,
                batch_index: None,
                managed,
                detach: args.detach,
                broker_url,
                broker_token,
                client_id,
                allowed_write_globs: args.allowed_write_globs,
                forbidden_paths: args.forbidden_paths,
                lease_owner: None,
            }))
            .await;
            std::process::exit(code);
        }
        Some(Commands::DelegateBatch(args)) => {
            let format = match args.format {
                CliFormat::Json => OutputFormat::Json,
                CliFormat::Markdown => OutputFormat::Markdown,
            };
            let user_cfg = load_user_config();
            let mention = args
                .mention
                .or_else(|| std::env::var("GEMRELAY_MENTION").ok())
                .or_else(|| user_cfg.mention.clone());
            let ui_mode = args
                .ui_mode
                .or_else(|| std::env::var("GEMRELAY_UI_MODE").ok())
                .or_else(|| user_cfg.ui_mode.clone())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let web_model_candidates = if !args.web_models.is_empty() {
                parse_web_model_candidates(&args.web_models)
            } else if let Ok(env_val) = std::env::var("GEMRELAY_WEB_MODEL") {
                parse_web_model_candidates(&[env_val])
            } else if let Some(cfg_val) = user_cfg.web_model.clone() {
                parse_web_model_candidates(&[cfg_val])
            } else {
                Vec::new()
            };
            let web_model_candidates = args
                .task_reasoning
                .filter(|reasoning| *reasoning != gemrelay::delegate::TaskReasoning::Auto)
                .map(|reasoning| vec![reasoning.web_model().to_owned()])
                .unwrap_or(web_model_candidates);
            let ui_mode = if args.task_reasoning.is_some() {
                Some("task".to_owned())
            } else {
                ui_mode
            };
            let broker_token =
                resolve_broker_token(args.broker_token, args.broker_token_file, &user_cfg);
            let broker_url = resolve_effective_broker_url(
                args.broker_url,
                args.broker_fallback_url,
                &user_cfg,
                broker_token.as_deref(),
            )
            .await;
            let client_id = args
                .client_id
                .or_else(|| std::env::var("GEMRELAY_CLIENT_ID").ok())
                .or_else(|| user_cfg.client_id.clone())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let code = Box::pin(run_delegate_batch(BatchCliOptions {
                batch_file: args.batch_file,
                port: args.port,
                cdp_port: args.cdp_port,
                mention,
                ui_mode,
                task_reasoning: args.task_reasoning,
                web_model_candidates,
                stop_on_error: args.stop_on_error,
                max_stdout_bytes: args.max_stdout_bytes,
                report_path: args.report_path,
                format,
                selectors_path: args.selectors,
                broker_url,
                broker_token,
                client_id,
            }))
            .await;
            std::process::exit(code);
        }
        Some(Commands::Workspace { action }) => {
            let code = match action {
                WorkspaceAction::Get { port } => run_workspace_get(port).await,
                WorkspaceAction::Set { path, port } => run_workspace_set(port, &path).await,
            };
            std::process::exit(code);
        }
        Some(Commands::Doctor(args)) => {
            let format = match args.format {
                DoctorCliFormat::Text => DoctorFormat::Text,
                DoctorCliFormat::Json => DoctorFormat::Json,
            };
            let user_cfg = load_user_config();
            let broker_token =
                resolve_broker_token(args.broker_token, args.broker_token_file, &user_cfg);
            let broker_url = resolve_effective_broker_url(
                args.broker_url,
                args.broker_fallback_url,
                &user_cfg,
                broker_token.as_deref(),
            )
            .await;
            let code = Box::pin(run_doctor(DoctorOptions {
                port: args.port,
                cdp_port: args.cdp_port,
                selectors_path: args.selectors,
                format,
                skip_cdp: args.skip_cdp,
                broker_url,
                broker_token,
            }))
            .await;
            std::process::exit(code);
        }
        Some(Commands::InstallRule(args)) => {
            let code = run_install_rule(InstallRuleOptions {
                agent: args.agent,
                mention: args.mention,
                lang: args.lang,
                scope: args.scope,
                project_dir: args.project_dir,
                dispatch_script: args.dispatch_script,
                ui_mode: args.ui_mode,
                web_model: args.web_model,
                broker_url: args.broker_url,
                broker_token_file: args.broker_token_file,
                output: args.output,
                dry_run: args.dry_run,
                force: args.force,
            });
            std::process::exit(code);
        }
        Some(Commands::Broker(args)) => {
            let file_cfg = broker_file_cfg.unwrap_or_default();
            let bind: SocketAddr = if let Some(addr) = args.bind {
                addr
            } else if let Some(raw) = file_cfg.bind.as_deref() {
                match raw.trim().parse::<SocketAddr>() {
                    Ok(addr) => addr,
                    Err(error) => {
                        eprintln!("gemrelay broker: invalid bind in broker.toml '{raw}': {error}");
                        std::process::exit(1);
                    }
                }
            } else {
                SocketAddr::from((Ipv4Addr::LOCALHOST, 3007))
            };
            let raw_cidrs = if !args.allow_cidrs.is_empty() {
                args.allow_cidrs
            } else if let Ok(env_val) = std::env::var("GEMRELAY_BROKER_ALLOW_CIDRS")
                && !env_val.trim().is_empty()
            {
                vec![env_val]
            } else {
                file_cfg.allow_cidrs.unwrap_or_default()
            };
            let allow_cidrs = match gemrelay::broker::parse_allow_cidrs(&raw_cidrs) {
                Ok(cidrs) => cidrs,
                Err(error) => {
                    eprintln!("gemrelay broker: invalid --allow-cidrs: {error}");
                    std::process::exit(1);
                }
            };
            let raw_trusted_proxies = if !args.trusted_proxies.is_empty() {
                args.trusted_proxies
            } else if let Ok(env_val) = std::env::var("GEMRELAY_BROKER_TRUSTED_PROXIES")
                && !env_val.trim().is_empty()
            {
                vec![env_val]
            } else {
                file_cfg.trusted_proxies.unwrap_or_default()
            };
            let trusted_proxies = match gemrelay::broker::parse_allow_cidrs(&raw_trusted_proxies) {
                Ok(cidrs) => cidrs,
                Err(error) => {
                    eprintln!("gemrelay broker: invalid --trusted-proxies: {error}");
                    std::process::exit(1);
                }
            };
            let token_file = expand_tilde(
                &args
                    .token_file
                    .or(file_cfg.token_file)
                    .unwrap_or_else(|| std::path::PathBuf::from(".runtime/broker.token")),
            );
            let hub_mcp_key_file = expand_tilde(
                &args
                    .hub_mcp_key_file
                    .or(file_cfg.hub_mcp_key_file)
                    .unwrap_or_else(|| {
                        token_file
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .map_or_else(
                                || std::path::PathBuf::from(".runtime/hub-mcp.key"),
                                |p| p.join("hub-mcp.key"),
                            )
                    }),
            );
            let state_dir = expand_tilde(
                &args
                    .state_dir
                    .or(file_cfg.state_dir)
                    .unwrap_or_else(|| std::path::PathBuf::from(".runtime/broker")),
            );
            let selectors_path = args
                .selectors
                .or(file_cfg.selectors)
                .map(|p| expand_tilde(&p));
            let cdp_port = args.cdp_port.or(file_cfg.cdp_port).unwrap_or(9222);
            let cdp_ports = if !args.cdp_ports.is_empty() {
                args.cdp_ports
            } else if let Ok(env_val) = std::env::var("GEMRELAY_BROKER_CDP_PORTS")
                && !env_val.trim().is_empty()
            {
                env_val
                    .split(',')
                    .filter_map(|p| p.trim().parse::<u16>().ok())
                    .collect()
            } else {
                file_cfg.cdp_ports.unwrap_or_default()
            };
            let warm_pool_size = args
                .warm_pool_size
                .or_else(|| {
                    std::env::var("GEMRELAY_BROKER_WARM_POOL")
                        .ok()
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .or(file_cfg.warm_pool_size)
                .unwrap_or(1);
            let config = gemrelay::broker::BrokerConfig {
                bind,
                allow_cidrs,
                trusted_proxies,
                cdp_port,
                cdp_ports,
                warm_pool_size,
                token_file,
                hub_mcp_key_file,
                state_dir,
                selectors_path,
                max_concurrency: args
                    .max_concurrency
                    .or(file_cfg.max_concurrency)
                    .unwrap_or(1),
                default_ttl_sec: args
                    .default_ttl_sec
                    .or(file_cfg.default_ttl_sec)
                    .unwrap_or(600),
                notify_webhook: args.notify_webhook.or(file_cfg.notify_webhook),
                novnc_url: args.novnc_url.or(file_cfg.novnc_url),
                lan_discovery_port: args
                    .lan_discovery_port
                    .or_else(|| {
                        std::env::var("GEMRELAY_BROKER_LAN_DISCOVERY_PORT")
                            .ok()
                            .and_then(|v| v.trim().parse::<u16>().ok())
                    })
                    .or(file_cfg.lan_discovery_port),
            };
            if let Err(error) = gemrelay::broker::run_broker_server(config).await {
                eprintln!("gemrelay broker: {error}");
                std::process::exit(1);
            }
        }
        Some(Commands::Setup(args)) => {
            let res = setup_ui::run_setup_ui(args.port, args.no_open, args.output_dir).await;
            if let Err(error) = res {
                eprintln!("gemrelay setup: {error}");
                std::process::exit(1);
            }
        }
        Some(Commands::Research(args)) => {
            let prompt = match (args.prompt, args.prompt_file) {
                (Some(text), None) if !text.trim().is_empty() => text,
                (None, Some(path)) => match std::fs::read_to_string(&path) {
                    Ok(content) if !content.trim().is_empty() => content,
                    Ok(_) => {
                        eprintln!("gemrelay research: prompt file is empty");
                        std::process::exit(1);
                    }
                    Err(err) => {
                        eprintln!(
                            "gemrelay research: failed to read {}: {err}",
                            path.display()
                        );
                        std::process::exit(1);
                    }
                },
                _ => {
                    eprintln!("gemrelay research: provide --prompt <TEXT> or --prompt-file <PATH>");
                    std::process::exit(1);
                }
            };
            let user_cfg = load_user_config();
            let web_model_candidates = if !args.web_models.is_empty() {
                parse_web_model_candidates(&args.web_models)
            } else {
                Vec::new()
            };
            let broker_token =
                resolve_broker_token(args.broker_token, args.broker_token_file, &user_cfg);
            let broker_url = resolve_effective_broker_url(
                args.broker_url,
                args.broker_fallback_url,
                &user_cfg,
                broker_token.as_deref(),
            )
            .await;
            let client_id = args
                .client_id
                .or_else(|| std::env::var("GEMRELAY_CLIENT_ID").ok())
                .or_else(|| user_cfg.client_id.clone())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let format = match args.format {
                CliFormat::Json => gemrelay::web_tools::WebToolOutputFormat::Json,
                CliFormat::Markdown => gemrelay::web_tools::WebToolOutputFormat::Text,
            };
            let code = gemrelay::web_tools::run_research(gemrelay::web_tools::ResearchOptions {
                prompt,
                output: args.output,
                attachments: args.attachments,
                web_model_candidates,
                timeout_sec: args.timeout_sec,
                auto_confirm: !args.no_auto_confirm,
                keep_tab: args.keep_tab,
                format,
                cdp_port: args.cdp_port,
                selectors_path: args.selectors,
                broker_url,
                broker_token,
                client_id,
            })
            .await;
            std::process::exit(code);
        }
        Some(Commands::Imagine(args)) => {
            let prompt = match (args.prompt, args.prompt_file) {
                (Some(text), None) if !text.trim().is_empty() => text,
                (None, Some(path)) => match std::fs::read_to_string(&path) {
                    Ok(content) if !content.trim().is_empty() => content,
                    Ok(_) => {
                        eprintln!("gemrelay imagine: prompt file is empty");
                        std::process::exit(1);
                    }
                    Err(err) => {
                        eprintln!("gemrelay imagine: failed to read {}: {err}", path.display());
                        std::process::exit(1);
                    }
                },
                _ => {
                    eprintln!("gemrelay imagine: provide --prompt <TEXT> or --prompt-file <PATH>");
                    std::process::exit(1);
                }
            };
            let user_cfg = load_user_config();
            let web_model_candidates = if !args.web_models.is_empty() {
                parse_web_model_candidates(&args.web_models)
            } else {
                Vec::new()
            };
            let broker_token =
                resolve_broker_token(args.broker_token, args.broker_token_file, &user_cfg);
            let broker_url = resolve_effective_broker_url(
                args.broker_url,
                args.broker_fallback_url,
                &user_cfg,
                broker_token.as_deref(),
            )
            .await;
            let client_id = args
                .client_id
                .or_else(|| std::env::var("GEMRELAY_CLIENT_ID").ok())
                .or_else(|| user_cfg.client_id.clone())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let format = match args.format {
                CliFormat::Json => gemrelay::web_tools::WebToolOutputFormat::Json,
                CliFormat::Markdown => gemrelay::web_tools::WebToolOutputFormat::Text,
            };
            let code = gemrelay::web_tools::run_imagine(gemrelay::web_tools::ImagineOptions {
                prompt,
                output: args.output,
                output_dir: args.output_dir,
                attachments: args.attachments,
                web_model_candidates,
                timeout_sec: args.timeout_sec,
                keep_tab: args.keep_tab,
                format,
                cdp_port: args.cdp_port,
                selectors_path: args.selectors,
                broker_url,
                broker_token,
                client_id,
            })
            .await;
            std::process::exit(code);
        }
        Some(Commands::Config { action }) => match action {
            ConfigAction::Import { bundle, client_id } => {
                if let Err(error) = setup_ui::run_config_import(&bundle, client_id) {
                    eprintln!("gemrelay config import: {error}");
                    std::process::exit(1);
                }
            }
        },
        Some(Commands::Chrome { action }) => match action {
            ChromeAction::Profiles {
                profile_dir,
                format,
            } => {
                let json_output = matches!(format, DoctorCliFormat::Json);
                if let Err(error) = setup_ui::run_chrome_profiles(profile_dir, json_output) {
                    eprintln!("gemrelay chrome profiles: {error}");
                    std::process::exit(1);
                }
            }
            ChromeAction::Start {
                cdp_port,
                profile_dir,
                profile,
                pick,
                no_prompt,
                url,
                chrome_path,
            } => {
                if let Err(error) = setup_ui::run_chrome_start(
                    cdp_port,
                    profile_dir,
                    profile,
                    pick,
                    no_prompt,
                    url,
                    chrome_path,
                ) {
                    eprintln!("gemrelay chrome start: {error}");
                    std::process::exit(1);
                }
            }
        },
        Some(Commands::Task { action }) => {
            let code = match action {
                TaskAction::ProbeCdp {
                    cdp_port,
                    selectors,
                } => run_probe_cdp(cdp_port, selectors.as_deref()).await,
                TaskAction::Status { port, task_id } => {
                    run_task_status(port, task_id.as_deref()).await
                }
                TaskAction::Cancel {
                    port,
                    task_id,
                    abort_inflight,
                } => run_task_cancel(port, &task_id, abort_inflight).await,
                TaskAction::Submit {
                    port,
                    task_file,
                    prompt,
                    constraints,
                    acceptance_commands,
                    acceptance_criteria,
                    acceptance_cwd,
                    acceptance_timeout_sec,
                    max_acceptance_retries,
                    template,
                    context_files,
                    review_feedback,
                    force,
                } => match resolve_prompt(task_file, prompt) {
                    Ok(p) => {
                        run_task_submit(
                            port,
                            TaskSubmitOptions {
                                prompt: p,
                                constraints,
                                acceptance_criteria,
                                acceptance_commands,
                                acceptance_cwd,
                                acceptance_timeout_sec,
                                max_acceptance_retries,
                                template,
                                context_files,
                                review_feedback,
                                force,
                            },
                        )
                        .await
                    }
                    Err(error) => {
                        eprintln!("gemrelay task submit: {error}");
                        1
                    }
                },
            };
            std::process::exit(code);
        }
        None => {
            if let Err(error) = run(cli).await {
                eprintln!("gemrelay: {error}");
                std::process::exit(1);
            }
        }
    }
}
