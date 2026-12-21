use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use gemrelay::delegate::MAX_COMPACT_REPORT_BYTES;
use gemrelay::delegate::TaskReasoning;
use gemrelay::install_rule::{RuleAgent, RuleLanguage, RuleScope};
use gemrelay::task_bus::{
    DEFAULT_ACCEPTANCE_TIMEOUT_SEC, DEFAULT_MAX_ACCEPTANCE_RETRIES, TaskTemplate,
};

use super::AppResult;

#[derive(Parser)]
#[command(
    about = "Turn Gemini Web into a local Coding Agent & Antigravity Subagent — loopback-only Streamable HTTP MCP gateway & delegate CLI",
    version,
    subcommand_negates_reqs = true
)]
pub(super) struct Cli {
    #[command(subcommand)]
    pub(super) command: Option<Commands>,
    #[arg(long, value_parser = parse_root)]
    pub(super) root: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1")]
    pub(super) host: String,
    #[arg(long, default_value_t = 3006)]
    pub(super) port: u16,
    /// Defaults to allowlist.toml alongside the executable, not in the workspace.
    #[arg(long)]
    pub(super) allowlist: Option<PathBuf>,
    /// Defaults to secret.key alongside the executable, not in the workspace.
    /// Required to be passed explicitly by local launch scripts.
    #[arg(long)]
    pub(super) key_file: Option<PathBuf>,
    /// Opt into unrestricted shell_exec. Off by default (safe-by-default).
    #[arg(long)]
    pub(super) enable_shell_exec: bool,
    /// Opt into delegation task bus tools (get_pending_task, report_task_done).
    #[arg(long)]
    pub(super) enable_delegate: bool,
    /// Opt into unrestricted filesystem mode (cross-directory/absolute access;
    /// allowlist.toml and secret.key remain protected). Off by default.
    #[arg(long)]
    pub(super) unrestricted_fs: bool,
    /// Opt into the `read_image` MCP tool for inspecting PNG/JPEG/WebP/GIF images. Off by default.
    #[arg(long)]
    pub(super) enable_read_image: bool,
    /// Repeatable extra read-only root directory for `read_image` (`DIR` or `alias=DIR`).
    #[arg(long = "read-root", value_name = "DIR_OR_ALIAS_EQ_DIR")]
    pub(super) read_roots: Vec<String>,
    /// Allow broad `extra_read_roots` (filesystem/drive/UNC roots or `$HOME`). Off by default.
    #[arg(long)]
    pub(super) allow_broad_read_root: bool,
    /// Age-based retention window in hours for pre-write snapshots (default 72; 0 disables TTL pruning).
    #[arg(long, default_value_t = gemrelay::snapshot::DEFAULT_SNAPSHOT_RETENTION_HOURS)]
    pub(super) snapshot_retention_hours: u64,
    /// Disable pattern-based text redaction for this gateway invocation.
    #[arg(long)]
    pub(super) no_redact: bool,
    #[arg(long)]
    pub(super) rotate_key: bool,
    /// Establish an outbound reverse WebSocket MCP tunnel to a remote `gemrelay broker`
    /// so Gemini Web can reach this gateway via the broker's `/mcp/<hub_key>` URL without a per-workstation cloudflared tunnel.
    #[arg(long)]
    pub(super) connect_broker: bool,
    /// Remote Chrome Broker URL for `--connect-broker` (or GEMRELAY_BROKER_URL env / config.toml).
    #[arg(long)]
    pub(super) broker_url: Option<String>,
    /// Optional fallback remote Chrome Broker URL for `--connect-broker` (or GEMRELAY_BROKER_FALLBACK_URL env / config.toml).
    #[arg(long)]
    pub(super) broker_fallback_url: Option<String>,
    /// Bearer token for `--connect-broker` (or GEMRELAY_BROKER_TOKEN env / config.toml).
    #[arg(long)]
    pub(super) broker_token: Option<String>,
    /// Path to a file containing the remote Chrome Broker Bearer token for `--connect-broker`.
    #[arg(long)]
    pub(super) broker_token_file: Option<PathBuf>,
    /// Logical workstation identifier announced to the broker reverse tunnel (or GEMRELAY_CLIENT_ID env / config.toml).
    #[arg(long)]
    pub(super) client_id: Option<String>,
    /// Optional Gemini Web `@mention` name associated with this workstation (or GEMRELAY_MENTION env / config.toml).
    #[arg(long)]
    pub(super) mention: Option<String>,
    /// Structured log level: off, error, warn, info, debug, trace (env: GEMRELAY_LOG).
    #[arg(long, global = true, value_enum)]
    pub(super) log_level: Option<CliLogLevel>,
    /// Optional rotating log file path (env: GEMRELAY_LOG_FILE).
    #[arg(long, global = true, value_name = "PATH")]
    pub(super) log_file: Option<PathBuf>,
    /// Max size in MiB before rotating --log-file (default 10; 0 disables rotation; env: GEMRELAY_LOG_MAX_MB).
    #[arg(long, global = true, value_name = "MB")]
    pub(super) log_max_mb: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum CliLogLevel {
    Off,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl CliLogLevel {
    pub(super) const fn to_log_level(self) -> gemrelay::logging::LogLevel {
        match self {
            Self::Off => gemrelay::logging::LogLevel::Off,
            Self::Error => gemrelay::logging::LogLevel::Error,
            Self::Warn => gemrelay::logging::LogLevel::Warn,
            Self::Info => gemrelay::logging::LogLevel::Info,
            Self::Debug => gemrelay::logging::LogLevel::Debug,
            Self::Trace => gemrelay::logging::LogLevel::Trace,
        }
    }
}

pub(super) fn parse_read_root_arg(raw: &str) -> Result<gemrelay::sandbox::ReadRootSpec, String> {
    if raw.is_empty() {
        return Err("--read-root value cannot be empty".into());
    }
    let eq_pos = raw.find('=');
    let sep_pos = raw.find(['/', '\\']);
    if let Some(eq) = eq_pos
        && sep_pos.is_none_or(|sep| eq < sep)
    {
        let alias = &raw[..eq];
        let dir = &raw[eq + 1..];
        if alias.is_empty() || dir.is_empty() {
            return Err(format!("invalid --read-root '{raw}': expected alias=DIR"));
        }
        return Ok(gemrelay::sandbox::ReadRootSpec {
            alias: Some(alias.to_owned()),
            path: PathBuf::from(dir),
        });
    }
    Ok(gemrelay::sandbox::ReadRootSpec {
        alias: None,
        path: PathBuf::from(raw),
    })
}

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Delegate a task to Gemini Web via local Chrome CDP and block until completion.
    Delegate(Box<DelegateArgs>),
    /// Wait for a delegated task and print its compact report.
    Wait {
        task_id: String,
        #[arg(long, default_value_t = 3006)]
        port: u16,
        #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(1..=86400))]
        timeout: u64,
        #[arg(long, value_enum, default_value_t = CliFormat::Json)]
        format: CliFormat,
    },
    #[command(hide = true)]
    DelegateWorker {
        #[arg(long)]
        task_id: String,
    },
    /// Execute a sequential batch queue of delegated tasks from a JSON manifest.
    DelegateBatch(DelegateBatchArgs),
    /// Manage delegated tasks or probe Chrome CDP connectivity.
    Task {
        #[command(subcommand)]
        action: TaskAction,
    },
    /// Inspect or hot-switch the active workspace root on a running local gateway.
    Workspace {
        #[command(subcommand)]
        action: WorkspaceAction,
    },
    /// Diagnose the local gateway, public tunnel, Chrome CDP, and Gemini Web readiness.
    Doctor(DoctorArgs),
    /// Install a GemRelay delegation rule for Antigravity, Claude Code, or Cursor.
    InstallRule(InstallRuleArgs),
    /// Run a dedicated remote Chrome CDP broker on the Chrome host.
    Broker(BrokerArgs),
    /// Run Gemini Web Deep Research (auto-confirms the Research Plan and saves/prints the report).
    Research(ResearchArgs),
    /// Generate images via Gemini Web ("Create image" / Imagen) and download them locally.
    Imagine(ImagineArgs),
    /// Launch the loopback-only Web Configuration UI (Windows & Linux, Cloudflare-first).
    Setup(SetupArgs),
    /// Manage workstation configuration (e.g. import a pairing bundle from `gemrelay setup`).
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Scan profiles inside a dedicated Chrome `--user-data-dir` or launch Chrome CDP with profile selection.
    Chrome {
        #[command(subcommand)]
        action: ChromeAction,
    },
}

#[derive(Subcommand)]
pub(super) enum ChromeAction {
    /// Scan and list Chrome profiles inside a dedicated `--user-data-dir`.
    Profiles {
        /// Dedicated Chrome `--user-data-dir` path (defaults to the platform GemRelay profile dir).
        #[arg(long)]
        profile_dir: Option<PathBuf>,
        /// Output format: text or json.
        #[arg(long, value_enum, default_value_t = DoctorCliFormat::Text)]
        format: DoctorCliFormat,
    },
    /// Launch dedicated Chrome with loopback CDP, optionally scanning and letting you pick a profile.
    Start {
        /// Loopback Chrome CDP port (default 9222).
        #[arg(long, default_value_t = 9222)]
        cdp_port: u16,
        /// Dedicated Chrome `--user-data-dir` path (defaults to the platform GemRelay profile dir).
        #[arg(long)]
        profile_dir: Option<PathBuf>,
        /// Chrome `--profile-directory` name inside `--user-data-dir` (e.g. `Default`, `Profile 1`).
        #[arg(long)]
        profile: Option<String>,
        /// Always scan and prompt interactively to pick a profile before launching Chrome.
        #[arg(long)]
        pick: bool,
        /// Never prompt interactively even when multiple profiles exist in a TTY.
        #[arg(long)]
        no_prompt: bool,
        /// Initial URL to open (default `https://gemini.google.com/app`).
        #[arg(long, default_value = "https://gemini.google.com/app")]
        url: String,
        /// Optional path to the Chrome/Chromium binary.
        #[arg(long)]
        chrome_path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub(super) enum ConfigAction {
    /// Import a `gemrelay1:...` pairing bundle into `~/.config/gemrelay/config.toml` and `broker.token`.
    Import {
        /// Pairing bundle string (`gemrelay1:<base64url>`).
        bundle: String,
        /// Optional workstation client_id override (defaults to existing value or hostname).
        #[arg(long)]
        client_id: Option<String>,
    },
}

#[derive(Args)]
pub(super) struct SetupArgs {
    /// Loopback port for the local setup web UI (default 3008).
    #[arg(long, default_value_t = 3008)]
    pub(super) port: u16,
    /// Do not automatically open the browser when starting the setup UI.
    #[arg(long)]
    pub(super) no_open: bool,
    /// Optional default output directory for saving generated host scripts and configs.
    #[arg(long)]
    pub(super) output_dir: Option<PathBuf>,
}

#[derive(Args)]
pub(super) struct BrokerArgs {
    /// Optional declarative broker.toml configuration file (env: GEMRELAY_BROKER_CONFIG).
    /// CLI flags and environment variables override values from this file.
    #[arg(long, value_name = "PATH")]
    pub(super) config: Option<PathBuf>,
    /// Listen address for the broker (default 127.0.0.1:3007; use 0.0.0.0:3007 with --allow-cidrs for LAN + local tunnel).
    #[arg(long)]
    pub(super) bind: Option<SocketAddr>,
    /// Allowed client IP/CIDR blocks for non-loopback direct connections (e.g. 192.168.0.0/16,10.0.0.0/8; or GEMRELAY_BROKER_ALLOW_CIDRS env). Loopback is always allowed.
    #[arg(long = "allow-cidrs", value_delimiter = ',')]
    pub(super) allow_cidrs: Vec<String>,
    /// Trusted reverse-proxy IP/CIDR blocks whose `CF-Connecting-IP` / `X-Forwarded-For` headers are honored (env: GEMRELAY_BROKER_TRUSTED_PROXIES). Loopback is always trusted.
    #[arg(long = "trusted-proxies", value_delimiter = ',')]
    pub(super) trusted_proxies: Vec<String>,
    /// Loopback Chrome DevTools Protocol (CDP) port on this Chrome host (default 9222).
    #[arg(long)]
    pub(super) cdp_port: Option<u16>,
    /// Comma-separated list of loopback Chrome CDP ports for multi-instance pooling (e.g. 9222,9223; or GEMRELAY_BROKER_CDP_PORTS env).
    #[arg(long = "cdp-ports", value_delimiter = ',')]
    pub(super) cdp_ports: Vec<u16>,
    /// Number of pre-warmed gemini.google.com/app tabs kept ready in the background (default 1; 0 disables; or GEMRELAY_BROKER_WARM_POOL env).
    #[arg(long = "warm-pool")]
    pub(super) warm_pool_size: Option<usize>,
    /// Path to the 43-char 256-bit Bearer token file (auto-created with 0600 if missing; default .runtime/broker.token).
    #[arg(long)]
    pub(super) token_file: Option<PathBuf>,
    /// Path to the 43-char 256-bit Reverse MCP Hub path key (auto-created with 0600 if missing; default .runtime/hub-mcp.key).
    #[arg(long)]
    pub(super) hub_mcp_key_file: Option<PathBuf>,
    /// Directory for persisted cooldowns and ephemeral attachment staging (default .runtime/broker).
    #[arg(long)]
    pub(super) state_dir: Option<PathBuf>,
    /// Optional TOML file overriding built-in Gemini Web DOM selectors.
    #[arg(long)]
    pub(super) selectors: Option<PathBuf>,
    /// Maximum concurrent browser sessions (default 1).
    #[arg(long)]
    pub(super) max_concurrency: Option<usize>,
    /// Default session lease TTL in seconds before orphan reclamation (default 600).
    #[arg(long)]
    pub(super) default_ttl_sec: Option<u64>,
    /// Optional webhook URL notified when human intervention is required.
    #[arg(long)]
    pub(super) notify_webhook: Option<String>,
    /// Optional operator noVNC/RDP URL included in human-intervention alerts.
    #[arg(long)]
    pub(super) novnc_url: Option<String>,
    /// Optional UDP port for encrypted LAN broker discovery (default 41828 on non-loopback binds; 0 disables; env: GEMRELAY_BROKER_LAN_DISCOVERY_PORT).
    #[arg(long = "lan-discovery-port")]
    pub(super) lan_discovery_port: Option<u16>,
}

#[derive(Args)]
pub(super) struct ResearchArgs {
    /// Inline research topic or question.
    #[arg(long, conflicts_with = "prompt_file")]
    pub(super) prompt: Option<String>,
    /// Path to a markdown/text file containing the research topic.
    #[arg(long, conflicts_with = "prompt")]
    pub(super) prompt_file: Option<PathBuf>,
    /// Optional output file path to write the final Markdown report.
    #[arg(short, long)]
    pub(super) output: Option<PathBuf>,
    /// Repeatable file to attach natively to Gemini Web.
    #[arg(long = "attach", value_name = "FILE")]
    pub(super) attachments: Vec<PathBuf>,
    /// Optional candidate Gemini Web model(s), comma-separated or repeatable.
    #[arg(long = "web-model")]
    pub(super) web_models: Vec<String>,
    /// Overall timeout in seconds (default 1200 = 20 minutes).
    #[arg(long, default_value_t = 1200)]
    pub(super) timeout_sec: u64,
    /// Disable automatic clicking of the Deep Research "Start research" confirmation button.
    #[arg(long)]
    pub(super) no_auto_confirm: bool,
    /// Keep the Gemini browser tab open after completion.
    #[arg(long)]
    pub(super) keep_tab: bool,
    /// Output format on stdout (json or markdown).
    #[arg(long, value_enum, default_value_t = CliFormat::Json)]
    pub(super) format: CliFormat,
    /// Local Chrome DevTools Protocol (CDP) port (used when no broker URL is set).
    #[arg(long, default_value_t = 9222)]
    pub(super) cdp_port: u16,
    /// Optional TOML file overriding built-in Gemini Web DOM selectors.
    #[arg(long)]
    pub(super) selectors: Option<PathBuf>,
    /// Optional remote Chrome Broker URL (or GEMRELAY_BROKER_URL env).
    #[arg(long)]
    pub(super) broker_url: Option<String>,
    /// Optional fallback remote Chrome Broker URL when --broker-url is unreachable.
    #[arg(long)]
    pub(super) broker_fallback_url: Option<String>,
    /// Bearer token for the remote Chrome Broker (or GEMRELAY_BROKER_TOKEN env).
    #[arg(long)]
    pub(super) broker_token: Option<String>,
    /// Path to a file containing the remote Chrome Broker Bearer token.
    #[arg(long)]
    pub(super) broker_token_file: Option<PathBuf>,
    /// Logical workstation identifier sent to the remote Chrome Broker.
    #[arg(long)]
    pub(super) client_id: Option<String>,
}

#[derive(Args)]
pub(super) struct ImagineArgs {
    /// Inline image generation prompt.
    #[arg(long, conflicts_with = "prompt_file")]
    pub(super) prompt: Option<String>,
    /// Path to a text file containing the image generation prompt.
    #[arg(long, conflicts_with = "prompt")]
    pub(super) prompt_file: Option<PathBuf>,
    /// Exact output file path for a single generated image (e.g. ./hero.png).
    #[arg(short, long)]
    pub(super) output: Option<PathBuf>,
    /// Output directory for generated images when --output is omitted (default current dir).
    #[arg(long, default_value = ".")]
    pub(super) output_dir: PathBuf,
    /// Repeatable reference image/file to attach natively to Gemini Web.
    #[arg(long = "attach", value_name = "FILE")]
    pub(super) attachments: Vec<PathBuf>,
    /// Optional candidate Gemini Web model(s), comma-separated or repeatable.
    #[arg(long = "web-model")]
    pub(super) web_models: Vec<String>,
    /// Overall timeout in seconds (default 180).
    #[arg(long, default_value_t = 180)]
    pub(super) timeout_sec: u64,
    /// Keep the Gemini browser tab open after completion.
    #[arg(long)]
    pub(super) keep_tab: bool,
    /// Output format on stdout (json or markdown/text).
    #[arg(long, value_enum, default_value_t = CliFormat::Json)]
    pub(super) format: CliFormat,
    /// Local Chrome DevTools Protocol (CDP) port (used when no broker URL is set).
    #[arg(long, default_value_t = 9222)]
    pub(super) cdp_port: u16,
    /// Optional TOML file overriding built-in Gemini Web DOM selectors.
    #[arg(long)]
    pub(super) selectors: Option<PathBuf>,
    /// Optional remote Chrome Broker URL (or GEMRELAY_BROKER_URL env).
    #[arg(long)]
    pub(super) broker_url: Option<String>,
    /// Optional fallback remote Chrome Broker URL when --broker-url is unreachable.
    #[arg(long)]
    pub(super) broker_fallback_url: Option<String>,
    /// Bearer token for the remote Chrome Broker (or GEMRELAY_BROKER_TOKEN env).
    #[arg(long)]
    pub(super) broker_token: Option<String>,
    /// Path to a file containing the remote Chrome Broker Bearer token.
    #[arg(long)]
    pub(super) broker_token_file: Option<PathBuf>,
    /// Logical workstation identifier sent to the remote Chrome Broker.
    #[arg(long)]
    pub(super) client_id: Option<String>,
}

#[derive(Args)]
pub(super) struct InstallRuleArgs {
    #[arg(long, value_enum)]
    pub(super) agent: RuleAgent,
    /// Gemini Web tool mention, with or without a leading @.
    #[arg(long, default_value = "gemrelay")]
    pub(super) mention: String,
    #[arg(long, value_enum, default_value = "zh")]
    pub(super) lang: RuleLanguage,
    /// Defaults to global for Antigravity and Claude Code, project for Cursor.
    #[arg(long, value_enum)]
    pub(super) scope: Option<RuleScope>,
    /// Project directory for project scope (defaults to the working directory).
    #[arg(long)]
    pub(super) project_dir: Option<PathBuf>,
    /// Path to the dispatch script (auto-detected alongside the executable or in the source tree).
    #[arg(long)]
    pub(super) dispatch_script: Option<PathBuf>,
    #[arg(long)]
    pub(super) ui_mode: Option<String>,
    #[arg(long)]
    pub(super) web_model: Option<String>,
    /// Optional remote Chrome Broker URL embedded in generated dispatch commands.
    #[arg(long)]
    pub(super) broker_url: Option<String>,
    /// Optional remote Chrome Broker Bearer token file path embedded in generated dispatch commands.
    #[arg(long)]
    pub(super) broker_token_file: Option<PathBuf>,
    /// Override the destination file.
    #[arg(long)]
    pub(super) output: Option<PathBuf>,
    /// Print the destination and rendered rule without writing.
    #[arg(long)]
    pub(super) dry_run: bool,
    /// Overwrite an existing Antigravity or Cursor rule.
    #[arg(long)]
    pub(super) force: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum DoctorCliFormat {
    Text,
    Json,
}

#[derive(Args)]
pub(super) struct DoctorArgs {
    /// Local gemrelay gateway port.
    #[arg(long, default_value_t = 3006)]
    pub(super) port: u16,
    /// Local Chrome DevTools Protocol (CDP) port.
    #[arg(long, default_value_t = 9222)]
    pub(super) cdp_port: u16,
    /// Optional TOML file overriding built-in Gemini Web DOM selectors.
    #[arg(long)]
    pub(super) selectors: Option<PathBuf>,
    /// Output format on stdout.
    #[arg(long, value_enum, default_value_t = DoctorCliFormat::Text)]
    pub(super) format: DoctorCliFormat,
    /// Skip delegate and Chrome CDP checks (verify the Mode 1 gateway and tunnel).
    #[arg(long)]
    pub(super) skip_cdp: bool,
    /// Optional remote Chrome Broker URL (or GEMRELAY_BROKER_URL env).
    #[arg(long)]
    pub(super) broker_url: Option<String>,
    /// Optional fallback remote Chrome Broker URL when --broker-url is unreachable (or GEMRELAY_BROKER_FALLBACK_URL env).
    #[arg(long)]
    pub(super) broker_fallback_url: Option<String>,
    /// Bearer token for the remote Chrome Broker (or GEMRELAY_BROKER_TOKEN env).
    #[arg(long)]
    pub(super) broker_token: Option<String>,
    /// Path to a file containing the remote Chrome Broker Bearer token.
    #[arg(long)]
    pub(super) broker_token_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(super) enum WorkspaceAction {
    /// Show the current gateway workspace root and filesystem mode.
    Get {
        #[arg(long, default_value_t = 3006)]
        port: u16,
    },
    /// Hot-switch the gateway workspace root when no task or write is active.
    Set {
        path: PathBuf,
        #[arg(long, default_value_t = 3006)]
        port: u16,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum CliFormat {
    Json,
    Markdown,
}

#[derive(Args)]
pub(super) struct DelegateArgs {
    /// Path to a markdown/text task specification file.
    #[arg(long, conflicts_with = "prompt")]
    pub(super) task_file: Option<PathBuf>,
    /// Inline task prompt.
    #[arg(long, conflicts_with = "task_file")]
    pub(super) prompt: Option<String>,
    /// Repeatable task constraint.
    #[arg(long = "constraint")]
    pub(super) constraints: Vec<String>,
    /// Repeatable server-side acceptance command (executed on report_task_done; supports preset:<name>).
    #[arg(long = "acceptance")]
    pub(super) acceptance_commands: Vec<String>,
    /// Repeatable plain-text acceptance note (passed to Web as acceptance_criteria).
    #[arg(long = "acceptance-note")]
    pub(super) acceptance_criteria: Vec<String>,
    /// Working directory for acceptance commands (relative to workspace root, or absolute in unrestricted mode).
    #[arg(long)]
    pub(super) acceptance_cwd: Option<String>,
    /// Per-command timeout in seconds for acceptance commands (default 180, max 600).
    #[arg(long, default_value_t = DEFAULT_ACCEPTANCE_TIMEOUT_SEC)]
    pub(super) acceptance_timeout_sec: u64,
    /// Maximum report_task_done attempts before acceptance gate marks task failed (default 3, range 1..=10).
    #[arg(long, default_value_t = DEFAULT_MAX_ACCEPTANCE_RETRIES)]
    pub(super) max_acceptance_retries: u32,
    /// Task template injecting standardized instructions into get_pending_task.
    #[arg(long, value_enum)]
    pub(super) template: Option<TaskTemplate>,
    /// Repeatable workspace-relative context file hint.
    #[arg(long = "context-file")]
    pub(super) context_files: Vec<String>,
    /// Repeatable file to attach natively to Gemini Web via CDP.
    #[arg(long = "attach", value_name = "FILE")]
    pub(super) attachments: Vec<String>,
    /// Allow attaching files outside workspace/read-roots or sensitive filenames (protected control files remain blocked).
    #[arg(long)]
    pub(super) attach_any: bool,
    /// Create a clean, repository-external worktree from HEAD (or --base-ref).
    /// Local uncommitted changes are absent from this checkout.
    #[arg(long)]
    pub(super) isolate: bool,
    /// Commit or reference from which to create the isolated worktree.
    #[arg(long, requires = "isolate")]
    pub(super) base_ref: Option<String>,
    /// Export the isolated changes as a patch instead of committing them.
    #[arg(long, requires = "isolate")]
    pub(super) export_patch_only: bool,
    /// Let isolated verification commands share the original Cargo target directory.
    #[arg(long, requires = "isolate")]
    pub(super) share_cargo_target: bool,
    /// Run the complete delegation in a background worker and return its ID.
    #[arg(long)]
    pub(super) detach: bool,
    /// Repeatable allowed workspace-relative safe_patch glob for this task.
    #[arg(long = "allow-write")]
    pub(super) allowed_write_globs: Vec<String>,
    /// Repeatable forbidden workspace-relative safe_patch glob for this task.
    #[arg(long = "forbid-write")]
    pub(super) forbidden_paths: Vec<String>,
    /// Optional review feedback for --continue rework rounds.
    #[arg(long)]
    pub(super) review_feedback: Option<String>,
    /// Local gemrelay gateway port.
    #[arg(long, default_value_t = 3006)]
    pub(super) port: u16,
    /// Local Chrome DevTools Protocol (CDP) port.
    #[arg(long, default_value_t = 9222)]
    pub(super) cdp_port: u16,
    /// Optional remote Chrome Broker URL (or GEMRELAY_BROKER_URL env).
    #[arg(long)]
    pub(super) broker_url: Option<String>,
    /// Optional fallback remote Chrome Broker URL when --broker-url is unreachable (or GEMRELAY_BROKER_FALLBACK_URL env).
    #[arg(long)]
    pub(super) broker_fallback_url: Option<String>,
    /// Bearer token for the remote Chrome Broker (or GEMRELAY_BROKER_TOKEN env).
    #[arg(long)]
    pub(super) broker_token: Option<String>,
    /// Path to a file containing the remote Chrome Broker Bearer token.
    #[arg(long)]
    pub(super) broker_token_file: Option<PathBuf>,
    /// Logical workstation identifier sent to the remote Chrome Broker.
    #[arg(long)]
    pub(super) client_id: Option<String>,
    /// Custom MCP App name to @-mention in a new Gemini Web chat (or GEMRELAY_MENTION env).
    #[arg(long)]
    pub(super) mention: Option<String>,
    /// Required Gemini Web UI mode (e.g. "task" or "chat"; or GEMRELAY_UI_MODE env). Fails closed if unmet.
    #[arg(long)]
    pub(super) ui_mode: Option<String>,
    /// Required Gemini Web model name(s), comma-separated or repeatable (e.g. "Hydrogen,Pro"; or GEMRELAY_WEB_MODEL env). Fails closed if none match.
    #[arg(long = "web-model")]
    pub(super) web_models: Vec<String>,
    /// Reasoning level for Gemini Web Task mode (auto, everyday=Hydrogen, deep=Neon).
    #[arg(long = "task-reasoning", value_enum, conflicts_with = "web_models")]
    pub(super) task_reasoning: Option<TaskReasoning>,
    /// Start a fresh Gemini Web chat (default).
    #[arg(long, conflicts_with = "continue_chat")]
    pub(super) new_chat: bool,
    /// Reuse the previous Gemini Web chat tab and skip @-mention.
    #[arg(long = "continue", conflicts_with = "new_chat")]
    pub(super) continue_chat: bool,
    /// Cancel any currently active task before submitting this one.
    #[arg(long)]
    pub(super) force: bool,
    /// Overall delegation timeout in seconds.
    #[arg(long, default_value_t = 600)]
    pub(super) timeout_sec: u64,
    /// Retained for compatibility. An Allow/Deny card always triggers an immediate exit.
    #[arg(long, default_value_t = 180)]
    pub(super) approval_timeout_sec: u64,
    /// Disable the one-time report_task_done reminder for write tasks.
    #[arg(long)]
    pub(super) no_nudge: bool,
    /// Opt into parsing a matching-task_id GEMRELAY_DONE text sentinel as fallback (blocked when acceptance_commands are configured).
    #[arg(long)]
    pub(super) allow_text_sentinel: bool,
    /// Output format on stdout.
    #[arg(long, value_enum, default_value_t = CliFormat::Json)]
    pub(super) format: CliFormat,
    /// Optional TOML file overriding built-in Gemini Web DOM selectors.
    #[arg(long)]
    pub(super) selectors: Option<PathBuf>,
    /// Optional target workspace directory; auto-switches gateway before delegating if different.
    #[arg(long)]
    pub(super) workspace: Option<PathBuf>,
    /// Optional path overriding full report JSON output (defaults to .mcp-trash/reports/<task_id>.json).
    #[arg(long)]
    pub(super) report_path: Option<PathBuf>,
    /// Maximum UTF-8 bytes for compact stdout report (default 3072).
    #[arg(long, default_value_t = MAX_COMPACT_REPORT_BYTES)]
    pub(super) max_stdout_bytes: usize,
    /// Run a second independent read-only Gemini Web session to cross-review changes.
    #[arg(long)]
    pub(super) cross_review: bool,
    /// Candidate model(s) for cross-review session (defaults to --web-model).
    #[arg(long = "review-model")]
    pub(super) review_models: Vec<String>,
    /// Timeout in seconds for cross-review session (default 300).
    #[arg(long, default_value_t = 300)]
    pub(super) review_timeout_sec: u64,
    /// Exit with code 14 if cross-review finds BLOCKER or CHANGES_REQUESTED.
    #[arg(long)]
    pub(super) fail_on_review_blocker: bool,
}

#[derive(Args)]
pub(super) struct DelegateBatchArgs {
    /// Path to JSON batch manifest file.
    #[arg(long)]
    pub(super) batch_file: PathBuf,
    /// Local gemrelay gateway port.
    #[arg(long, default_value_t = 3006)]
    pub(super) port: u16,
    /// Local Chrome DevTools Protocol (CDP) port.
    #[arg(long, default_value_t = 9222)]
    pub(super) cdp_port: u16,
    /// Optional remote Chrome Broker URL (or GEMRELAY_BROKER_URL env).
    #[arg(long)]
    pub(super) broker_url: Option<String>,
    /// Optional fallback remote Chrome Broker URL when --broker-url is unreachable (or GEMRELAY_BROKER_FALLBACK_URL env).
    #[arg(long)]
    pub(super) broker_fallback_url: Option<String>,
    /// Bearer token for the remote Chrome Broker (or GEMRELAY_BROKER_TOKEN env).
    #[arg(long)]
    pub(super) broker_token: Option<String>,
    /// Path to a file containing the remote Chrome Broker Bearer token.
    #[arg(long)]
    pub(super) broker_token_file: Option<PathBuf>,
    /// Logical workstation identifier sent to the remote Chrome Broker.
    #[arg(long)]
    pub(super) client_id: Option<String>,
    /// Custom MCP App name to @-mention in a new Gemini Web chat (or GEMRELAY_MENTION env).
    #[arg(long)]
    pub(super) mention: Option<String>,
    /// Default Gemini Web UI mode (or GEMRELAY_UI_MODE env).
    #[arg(long)]
    pub(super) ui_mode: Option<String>,
    /// Default candidate Gemini Web model(s), comma-separated or repeatable (or GEMRELAY_WEB_MODEL env).
    #[arg(long = "web-model")]
    pub(super) web_models: Vec<String>,
    /// Default reasoning level for Gemini Web Task mode (auto, everyday=Hydrogen, deep=Neon).
    #[arg(long = "task-reasoning", value_enum, conflicts_with = "web_models")]
    pub(super) task_reasoning: Option<TaskReasoning>,
    /// Stop queue on general task failure (blocking errors always abort).
    #[arg(long)]
    pub(super) stop_on_error: bool,
    /// Maximum UTF-8 bytes for compact stdout report (default 3072).
    #[arg(long, default_value_t = MAX_COMPACT_REPORT_BYTES)]
    pub(super) max_stdout_bytes: usize,
    /// Optional path overriding full batch report JSON output.
    #[arg(long)]
    pub(super) report_path: Option<PathBuf>,
    /// Output format on stdout.
    #[arg(long, value_enum, default_value_t = CliFormat::Json)]
    pub(super) format: CliFormat,
    /// Optional TOML file overriding built-in Gemini Web DOM selectors.
    #[arg(long)]
    pub(super) selectors: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(super) enum TaskAction {
    /// Probe Chrome CDP connection, Gemini tab, login status and DOM selectors.
    ProbeCdp {
        #[arg(long, default_value_t = 9222)]
        cdp_port: u16,
        #[arg(long)]
        selectors: Option<PathBuf>,
    },
    /// Inspect status and MCP heartbeat for a task (or the latest task).
    Status {
        #[arg(long, default_value_t = 3006)]
        port: u16,
        task_id: Option<String>,
    },
    /// Cancel an active task.
    Cancel {
        #[arg(long, default_value_t = 3006)]
        port: u16,
        task_id: String,
        #[arg(long)]
        abort_inflight: bool,
    },
    /// Submit a task directly to the local task bus without driving Chrome.
    Submit {
        #[arg(long, default_value_t = 3006)]
        port: u16,
        #[arg(long, conflicts_with = "prompt")]
        task_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "task_file")]
        prompt: Option<String>,
        #[arg(long = "constraint")]
        constraints: Vec<String>,
        #[arg(long = "acceptance")]
        acceptance_commands: Vec<String>,
        #[arg(long = "acceptance-note")]
        acceptance_criteria: Vec<String>,
        #[arg(long)]
        acceptance_cwd: Option<String>,
        #[arg(long, default_value_t = DEFAULT_ACCEPTANCE_TIMEOUT_SEC)]
        acceptance_timeout_sec: u64,
        #[arg(long, default_value_t = DEFAULT_MAX_ACCEPTANCE_RETRIES)]
        max_acceptance_retries: u32,
        #[arg(long, value_enum)]
        template: Option<TaskTemplate>,
        #[arg(long = "context-file")]
        context_files: Vec<String>,
        #[arg(long)]
        review_feedback: Option<String>,
        #[arg(long)]
        force: bool,
    },
}

// Let an explicitly empty root reach run(), which reports it with exit(1)
// instead of clap's default PathBuf parser rejecting it with exit(2).
fn parse_root(value: &str) -> Result<PathBuf, std::convert::Infallible> {
    Ok(PathBuf::from(value))
}

pub(super) fn resolve_prompt(
    task_file: Option<PathBuf>,
    prompt: Option<String>,
) -> AppResult<String> {
    if let Some(path) = task_file {
        return Ok(fs::read_to_string(path)?);
    }
    if let Some(text) = prompt {
        return Ok(text);
    }
    Err(io::Error::other("either --task-file or --prompt must be provided").into())
}
