//! Remote Chrome CDP Broker: decouples the Chrome host from AI coding-agent workstations.
//!
//! Security invariants:
//! - Chrome CDP stays strictly loopback-only (`127.0.0.1:<cdp_port>`) on the Chrome host.
//! - The broker never accesses workstation source trees or git repositories.
//! - All remote control endpoints require constant-time Bearer token authentication.

pub mod agent_tunnel;
pub mod client;
pub mod lan_discovery;
pub mod mcp_fallback;
pub mod protocol;
pub mod server;
pub mod tunnel;

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub use agent_tunnel::{AgentTunnelConfig, run_agent_tunnel};
pub use client::{
    BrokerClient, BrokerClientError, resolve_reachable_broker_url, retry_backoff_with_jitter,
    set_default_cf_access,
};
pub use protocol::*;
pub use server::run_broker_server;

/// IPv4 or IPv6 CIDR block (e.g. `192.168.0.0/16` or `10.0.0.1`) used to
/// restrict non-loopback direct LAN connections to the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty CIDR entry".to_owned());
        }
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid IP address in CIDR '{trimmed}'"))?;
        let network = normalize_ip(ip);
        let max_bits: u8 = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = match prefix_opt {
            Some(p) => {
                let parsed: u8 = p
                    .parse()
                    .map_err(|_| format!("invalid prefix length in CIDR '{trimmed}'"))?;
                if parsed > max_bits {
                    return Err(format!(
                        "CIDR prefix length /{parsed} exceeds /{max_bits} in '{trimmed}'"
                    ));
                }
                parsed
            }
            None => max_bits,
        };
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let candidate = normalize_ip(ip);
        match (self.network, candidate) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(addr) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(addr) & mask)
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Parse one or more comma-separated IP/CIDR entries.
pub fn parse_allow_cidrs(values: &[String]) -> Result<Vec<IpCidr>, String> {
    let mut out = Vec::new();
    for raw in values {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            out.push(IpCidr::parse(trimmed)?);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct BrokerConfig {
    /// Address the broker listens on (default `127.0.0.1:3007`, or `0.0.0.0:3007` with `--allow-cidrs` for LAN + local tunnel).
    pub bind: SocketAddr,
    /// Optional IP/CIDR allowlist restricting non-loopback direct TCP peers (loopback is always allowed).
    pub allow_cidrs: Vec<IpCidr>,
    /// Optional IP/CIDR allowlist of trusted reverse proxies whose `CF-Connecting-IP` / `X-Forwarded-For` headers are honored (loopback is always trusted).
    pub trusted_proxies: Vec<IpCidr>,
    /// Primary loopback Chrome CDP port on the Chrome host.
    pub cdp_port: u16,
    /// Optional multi-Chrome CDP port pool (defaults to `[cdp_port]` when empty).
    pub cdp_ports: Vec<u16>,
    /// Number of pre-warmed `gemini.google.com/app` tabs kept ready in the background (0 disables).
    pub warm_pool_size: usize,
    /// Path to the 43-char URL-safe base64 256-bit Bearer token file (auto-created with 0600 if missing).
    pub token_file: PathBuf,
    /// Path to the 43-char URL-safe base64 256-bit Reverse MCP Hub path key (auto-created with 0600 if missing).
    pub hub_mcp_key_file: PathBuf,
    /// Directory for persisted cooldowns and ephemeral attachment staging (0700).
    pub state_dir: PathBuf,
    /// Optional TOML file overriding Gemini Web DOM selectors.
    pub selectors_path: Option<PathBuf>,
    /// Maximum concurrent active browser sessions (default 1 to prevent tab focus contention).
    pub max_concurrency: usize,
    /// Default session lease TTL in seconds before orphan reclamation.
    pub default_ttl_sec: u64,
    /// Optional webhook URL notified when human intervention (login/captcha/approval) is required.
    pub notify_webhook: Option<String>,
    /// Optional operator remote-desktop/noVNC URL included in human-intervention alerts.
    pub novnc_url: Option<String>,
    /// Optional UDP port for encrypted LAN broker discovery (`None` auto-enables on non-loopback binds; `Some(0)` disables).
    pub lan_discovery_port: Option<u16>,
}

impl BrokerConfig {
    /// Return the deduplicated, non-empty list of loopback Chrome CDP ports for this broker.
    pub fn effective_cdp_ports(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for &p in &self.cdp_ports {
            if p > 0 && !out.contains(&p) {
                out.push(p);
            }
        }
        if out.is_empty() {
            out.push(self.cdp_port);
        }
        out
    }
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct BrokerFileConfig {
    pub bind: Option<String>,
    pub allow_cidrs: Option<Vec<String>>,
    pub trusted_proxies: Option<Vec<String>>,
    pub cdp_port: Option<u16>,
    pub cdp_ports: Option<Vec<u16>>,
    pub warm_pool_size: Option<usize>,
    pub token_file: Option<PathBuf>,
    pub hub_mcp_key_file: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub selectors: Option<PathBuf>,
    pub max_concurrency: Option<usize>,
    pub default_ttl_sec: Option<u64>,
    pub notify_webhook: Option<String>,
    pub novnc_url: Option<String>,
    pub lan_discovery_port: Option<u16>,
    pub log_level: Option<String>,
    pub log_file: Option<PathBuf>,
    pub log_max_mb: Option<u64>,
}

/// Load a declarative `broker.toml` configuration file for `gemrelay broker`.
pub fn load_broker_file_config(path: &Path) -> Result<BrokerFileConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    toml::from_str::<BrokerFileConfig>(&raw)
        .map_err(|e| format!("failed to parse {}: {e}", path.display()))
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct RemoteBrokerConfig {
    /// Base URL of the remote Chrome Broker, e.g. `broker.internal:3007`.
    pub url: String,
    /// Bearer token matching the broker's token file.
    pub token: String,
    /// Logical identifier of this workstation (used in queue diagnostics and human alerts).
    pub client_id: String,
}
