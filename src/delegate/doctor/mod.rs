mod checks;

use std::env;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::uri::Authority;
use serde::{Deserialize, Serialize};

use crate::broker::{BrokerClient, BrokerHealthResponse};
use crate::local_http::get_json;

use super::session::HealthResponse;
use super::{CdpProbeResult, probe_cdp_status};
use checks::{NetworkProxyEnv, TunnelProbe, build_doctor_report_with_proxy};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoctorFormat {
    Text,
    Json,
}

#[derive(Clone, Debug)]
pub struct DoctorOptions {
    pub port: u16,
    pub cdp_port: u16,
    pub selectors_path: Option<PathBuf>,
    pub format: DoctorFormat,
    pub skip_cdp: bool,
    pub broker_url: Option<String>,
    pub broker_token: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
}

impl DoctorCheckStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Skip => "SKIP",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: DoctorCheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct DoctorReport {
    ok: bool,
    port: u16,
    cdp_port: u16,
    skip_cdp: bool,
    gateway: Option<HealthResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel: Option<TunnelProbe>,
    cdp: Option<CdpProbeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    broker: Option<BrokerHealthResponse>,
    checks: Vec<DoctorCheck>,
    next_steps: Vec<String>,
}

#[derive(Deserialize)]
struct NgrokResponse {
    tunnels: Vec<NgrokTunnel>,
}

#[derive(Deserialize)]
struct NgrokTunnel {
    public_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RuntimeState {
    tunnel: Option<RuntimeTunnel>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RuntimeTunnel {
    id: u32,
    provider: Option<String>,
    domain: Option<String>,
}

fn https_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let raw_authority = rest.split(['/', '?', '#']).next()?;
    if raw_authority.contains(['@', '\\', '%']) {
        return None;
    }
    let authority: Authority = raw_authority.parse().ok()?;
    if authority.host().is_empty()
        || (authority.as_str() != authority.host() && authority.port_u16().is_none())
    {
        return None;
    }
    Some(format!("https://{authority}"))
}

async fn probe_ngrok(port: u16) -> Option<TunnelProbe> {
    let response: NgrokResponse = get_json(port, "/api/tunnels", Duration::from_millis(500))
        .await
        .ok()?;
    let origin = response
        .tunnels
        .iter()
        .filter_map(|tunnel| tunnel.public_url.as_deref())
        .find_map(https_origin)?;
    Some(TunnelProbe {
        active: true,
        provider: Some("ngrok".into()),
        public_origin: Some(origin),
        source: Some("ngrok_api".into()),
    })
}

#[cfg(unix)]
fn process_alive(id: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(id) else {
        return false;
    };
    // Signal zero queries the process without delivering a signal.
    (unsafe { libc::kill(pid, 0) }) == 0
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
fn process_alive(id: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // The handle remains valid until closed, and exit_code is writable for the query.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id);
        if handle.is_null() {
            return false;
        }
        let mut exit_code = 0;
        let queried = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        queried != 0 && exit_code == STILL_ACTIVE as u32
    }
}

#[cfg(not(any(unix, windows)))]
fn process_alive(_id: u32) -> bool {
    true
}

async fn read_runtime_tunnel(base: &Path) -> Option<TunnelProbe> {
    let path = base.join(".runtime").join("processes.json");
    if !tokio::fs::symlink_metadata(&path).await.ok()?.is_file() {
        return None;
    }
    let bytes = tokio::fs::read(path).await.ok()?;
    let tunnel = serde_json::from_slice::<RuntimeState>(&bytes)
        .ok()?
        .tunnel?;
    let provider = tunnel
        .provider
        .map(|provider| provider.trim().to_owned())
        .filter(|provider| {
            !provider.is_empty()
                && provider
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
        });
    let public_origin = tunnel.domain.as_deref().and_then(|domain| {
        let domain = domain.trim();
        if domain.contains("://") {
            https_origin(domain)
        } else {
            https_origin(&format!("https://{domain}"))
        }
    });
    if (provider.is_none() && public_origin.is_none())
        || tunnel.id == 0
        || !process_alive(tunnel.id)
    {
        return None;
    }
    Some(TunnelProbe {
        active: true,
        provider,
        public_origin,
        source: Some("runtime_state".into()),
    })
}

async fn probe_local_tunnel(gateway_ok: bool) -> Option<TunnelProbe> {
    if let Some(tunnel) = probe_ngrok(4040).await {
        return Some(tunnel);
    }
    if !gateway_ok {
        return None;
    }
    if let Ok(cwd) = env::current_dir()
        && let Some(tunnel) = read_runtime_tunnel(&cwd).await
    {
        return Some(tunnel);
    }
    let exe = env::current_exe().ok()?;
    read_runtime_tunnel(exe.parent()?).await
}

fn read_env_nonempty(keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| env::var(key).ok())
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
}

#[cfg(any(target_os = "linux", test))]
fn is_known_proxy_tun_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    ["mihomo", "clash", "meta", "sing-box", "singbox", "wintun"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn detect_proxy_tun_interfaces() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
            return Vec::new();
        };
        let mut found: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| is_known_proxy_tun_name(name))
            .collect();
        found.sort();
        found
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

fn probe_network_proxy_env() -> NetworkProxyEnv {
    NetworkProxyEnv {
        http_proxy: read_env_nonempty(&["HTTP_PROXY", "http_proxy"]),
        https_proxy: read_env_nonempty(&["HTTPS_PROXY", "https_proxy"]),
        all_proxy: read_env_nonempty(&["ALL_PROXY", "all_proxy"]),
        no_proxy: read_env_nonempty(&["NO_PROXY", "no_proxy"]),
        tun_interfaces: detect_proxy_tun_interfaces(),
    }
}

pub async fn run_doctor(opts: DoctorOptions) -> i32 {
    let health_res = get_json::<HealthResponse>(opts.port, "/health", Duration::from_secs(2))
        .await
        .map_err(|e| e.to_string());
    let gateway_ok = health_res
        .as_ref()
        .is_ok_and(|health| health.status == "ok");
    let (tunnel_res, cdp_res, broker_res) = tokio::join!(
        probe_local_tunnel(gateway_ok),
        async {
            if opts.skip_cdp || opts.broker_url.is_some() {
                None
            } else {
                Some(probe_cdp_status(opts.cdp_port, opts.selectors_path.as_deref()).await)
            }
        },
        async {
            if opts.skip_cdp {
                return None;
            }
            let url = opts.broker_url.as_deref()?;
            let Some(token) = opts.broker_token.as_deref() else {
                return Some(Err(
                    "missing --broker-token (or GEMRELAY_BROKER_TOKEN / --broker-token-file)"
                        .into(),
                ));
            };
            let client = match BrokerClient::new(url, token) {
                Ok(c) => c,
                Err(err) => return Some(Err(err.to_string())),
            };
            Some(
                client
                    .health(Duration::from_secs(5))
                    .await
                    .map_err(|err| err.to_string()),
            )
        }
    );
    let proxy_env = probe_network_proxy_env();
    let report = build_doctor_report_with_proxy(
        &opts,
        health_res,
        tunnel_res,
        cdp_res,
        broker_res,
        Some(proxy_env),
    );

    match opts.format {
        DoctorFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
        }
        DoctorFormat::Text => print_text_report(&report),
    }

    if report.ok { 0 } else { 1 }
}

fn print_text_report(report: &DoctorReport) {
    for check in &report.checks {
        println!(
            "[{}] {}: {}",
            check.status.label(),
            check.name,
            check.detail
        );
        if let Some(hint) = &check.hint {
            println!("  Hint: {hint}");
        }
    }
    if report.ok {
        let warnings = report
            .checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Warn)
            .count();
        let ports = format!(
            "port={}, cdp_port={}, skip_cdp={}",
            report.port, report.cdp_port, report.skip_cdp
        );
        if warnings == 0 {
            println!("Summary: all active checks passed ({ports}).");
        } else {
            println!("Summary: all required checks passed ({ports}, warnings={warnings}).");
        }
    } else {
        let failures = report
            .checks
            .iter()
            .filter(|c| c.status == DoctorCheckStatus::Fail)
            .count();
        println!(
            "Summary: {failures} check(s) failed; resolve the Hint(s) above and re-run `gemrelay doctor`."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn ngrok_probe_uses_loopback_and_keeps_only_the_https_origin() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut request = String::new();
            reader.read_line(&mut request).await.unwrap();
            assert_eq!(request, "GET /api/tunnels HTTP/1.1\r\n");
            loop {
                request.clear();
                assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
                if request == "\r\n" {
                    break;
                }
            }
            let body = r#"{"tunnels":[{"public_url":"http://insecure.example"},{"public_url":"https://account@invalid.example/"},{"public_url":"https://public.example:8443/some/path?tag=private#fragment"}]}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        let tunnel = probe_ngrok(port).await.unwrap();
        assert!(tunnel.active);
        assert_eq!(tunnel.provider.as_deref(), Some("ngrok"));
        assert_eq!(
            tunnel.public_origin.as_deref(),
            Some("https://public.example:8443")
        );
        assert_eq!(tunnel.source.as_deref(), Some("ngrok_api"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn runtime_tunnel_uses_live_metadata_and_rejects_invalid_state() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_runtime_tunnel(dir.path()).await.is_none());
        let runtime = dir.path().join(".runtime");
        std::fs::create_dir(&runtime).unwrap();
        let state = runtime.join("processes.json");
        let id = std::process::id();
        let metadata = serde_json::json!({
            "Tunnel": { "Id": id, "Provider": "cloudflared", "Domain": "HTTPS://public.example/path?query" }
        });
        std::fs::write(&state, metadata.to_string()).unwrap();
        let tunnel = read_runtime_tunnel(dir.path()).await.unwrap();
        assert!(tunnel.active);
        assert_eq!(tunnel.provider.as_deref(), Some("cloudflared"));
        assert_eq!(
            tunnel.public_origin.as_deref(),
            Some("https://public.example")
        );
        assert_eq!(tunnel.source.as_deref(), Some("runtime_state"));

        for metadata in [
            serde_json::json!({"Tunnel": null}),
            serde_json::json!({"Tunnel": {"Id": 0, "Provider": "cloudflared"}}),
            serde_json::json!({"Tunnel": {"Id": id, "Provider": " ", "Domain": ""}}),
        ] {
            std::fs::write(&state, metadata.to_string()).unwrap();
            assert!(read_runtime_tunnel(dir.path()).await.is_none());
        }
    }

    #[test]
    fn proxy_tun_name_matcher_recognizes_common_proxy_adapters() {
        assert!(is_known_proxy_tun_name("mihomo"));
        assert!(is_known_proxy_tun_name("Clash-TUN"));
        assert!(is_known_proxy_tun_name("sing-box"));
        assert!(is_known_proxy_tun_name("wintun0"));
        assert!(!is_known_proxy_tun_name("eth0"));
        assert!(!is_known_proxy_tun_name("docker0"));
    }
}
