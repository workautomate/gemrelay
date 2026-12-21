use serde::Serialize;

use crate::broker::{BrokerHealthResponse, ConnectedAgentSummary};
use crate::gemini_dom::PageProbe;

use super::{
    CdpProbeResult, DoctorCheck, DoctorCheckStatus, DoctorOptions, DoctorReport, HealthResponse,
};
use DoctorCheckStatus::{Fail, Pass, Skip, Warn};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct NetworkProxyEnv {
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub all_proxy: Option<String>,
    pub no_proxy: Option<String>,
    pub tun_interfaces: Vec<String>,
}

impl NetworkProxyEnv {
    pub(super) fn active_proxy_vars(&self) -> Vec<&'static str> {
        let mut vars = Vec::new();
        if self.http_proxy.is_some() {
            vars.push("HTTP_PROXY");
        }
        if self.https_proxy.is_some() {
            vars.push("HTTPS_PROXY");
        }
        if self.all_proxy.is_some() {
            vars.push("ALL_PROXY");
        }
        vars
    }
}

pub(super) fn missing_loopback_no_proxy(no_proxy: Option<&str>) -> Vec<&'static str> {
    let entries: Vec<String> = no_proxy
        .unwrap_or("")
        .split(',')
        .map(|item| item.trim().to_ascii_lowercase())
        .filter(|item| !item.is_empty())
        .collect();
    let has = |needle: &str| {
        entries
            .iter()
            .any(|e| e == needle || e == "*" || (needle == "::1" && e == "[::1]"))
    };
    let mut missing = Vec::new();
    for required in ["127.0.0.1", "localhost", "::1"] {
        if !has(required) {
            missing.push(required);
        }
    }
    missing
}

pub(super) fn network_proxy_check(env: &NetworkProxyEnv) -> Option<DoctorCheck> {
    let proxy_vars = env.active_proxy_vars();
    let has_proxy = !proxy_vars.is_empty();
    let has_tun = !env.tun_interfaces.is_empty();
    if !has_proxy && !has_tun {
        return None;
    }

    if has_proxy && has_tun {
        let missing = missing_loopback_no_proxy(env.no_proxy.as_deref());
        let missing_note = if missing.is_empty() {
            String::new()
        } else {
            format!("; NO_PROXY missing {}", missing.join(","))
        };
        return Some(check(
            "network_proxy",
            Warn,
            format!(
                "both proxy env ({}) and TUN adapter ({}) are active{missing_note}",
                proxy_vars.join(", "),
                env.tun_interfaces.join(", ")
            ),
            Some(
                "Avoid mixing TUN mode with HTTP_PROXY/HTTPS_PROXY/ALL_PROXY, and set NO_PROXY=127.0.0.1,localhost,::1 so loopback gateway, Chrome CDP, and LAN broker connections are not hijacked."
                    .into(),
            ),
        ));
    }

    if has_proxy {
        let missing = missing_loopback_no_proxy(env.no_proxy.as_deref());
        if !missing.is_empty() {
            return Some(check(
                "network_proxy",
                Warn,
                format!(
                    "proxy env ({}) is set but NO_PROXY is missing {}",
                    proxy_vars.join(", "),
                    missing.join(", ")
                ),
                Some(
                    "Set NO_PROXY=127.0.0.1,localhost,::1 (plus your LAN broker subnet if used) so loopback gateway/CDP and direct LAN broker traffic bypass the proxy."
                        .into(),
                ),
            ));
        }
        return Some(check(
            "network_proxy",
            Pass,
            format!(
                "proxy env ({}) configured with loopback NO_PROXY exclusions",
                proxy_vars.join(", ")
            ),
            None,
        ));
    }

    Some(check(
        "network_proxy",
        Pass,
        format!(
            "TUN interface detected ({}); no conflicting HTTP_PROXY/HTTPS_PROXY env vars",
            env.tun_interfaces.join(", ")
        ),
        None,
    ))
}

const CDP_CHECKS: [&str; 4] = [
    "gemini_tab",
    "gemini_language",
    "gemini_login",
    "gemini_input",
];

#[derive(Clone, Debug, Serialize)]
pub(super) struct TunnelProbe {
    pub active: bool,
    pub provider: Option<String>,
    pub public_origin: Option<String>,
    pub source: Option<String>,
}

#[cfg(test)]
pub(super) fn build_doctor_report(
    opts: &DoctorOptions,
    health_res: Result<HealthResponse, String>,
    tunnel_res: Option<TunnelProbe>,
    cdp_res: Option<Result<CdpProbeResult, String>>,
    broker_res: Option<Result<BrokerHealthResponse, String>>,
) -> DoctorReport {
    build_doctor_report_with_proxy(opts, health_res, tunnel_res, cdp_res, broker_res, None)
}

pub(super) fn build_doctor_report_with_proxy(
    opts: &DoctorOptions,
    health_res: Result<HealthResponse, String>,
    tunnel_res: Option<TunnelProbe>,
    cdp_res: Option<Result<CdpProbeResult, String>>,
    broker_res: Option<Result<BrokerHealthResponse, String>>,
    proxy_env: Option<NetworkProxyEnv>,
) -> DoctorReport {
    let effective_tunnel = tunnel_res
        .filter(|t| t.active)
        .or_else(|| reverse_hub_tunnel_probe(opts, broker_res.as_ref()));
    let gateway = gateway_check(opts.port, &health_res);
    let delegate = delegate_mode_check(
        opts.skip_cdp,
        gateway.status == Pass,
        health_res.as_ref().ok(),
    );
    let mut checks = vec![
        gateway,
        tunnel_check(
            effective_tunnel.as_ref(),
            opts,
            health_res.as_ref().ok(),
            broker_res.as_ref(),
        ),
        delegate,
    ];
    if let Ok(health) = &health_res {
        let pending = health.snapshot_recovery.as_ref().is_some_and(|v| {
            v.get("error").is_some()
                || v.get("pending")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|a| !a.is_empty())
        });
        if pending
            || health
                .managed_recovery
                .as_ref()
                .is_some_and(|v| !v.is_null())
            || health.lease_error.is_some()
        {
            checks.push(check("recovery", Fail, format!("managed={:?}; snapshots={:?}; lease={:?}", health.managed_recovery, health.snapshot_recovery, health.lease_error),
                Some("Inspect /health recovery records. Retry rollback_last with the recorded snapshot ID; for retained worktrees preserve the raw artifacts and stop the identified worker before retrying recovery.".into())));
        }
    }
    if opts.broker_url.is_some() && !opts.skip_cdp {
        append_broker_checks(&mut checks, opts, broker_res.as_ref());
    } else {
        append_cdp_checks(&mut checks, opts, cdp_res.as_ref());
    }
    if let Some(proxy_check) = proxy_env.as_ref().and_then(network_proxy_check) {
        checks.push(proxy_check);
    }
    let ok = !checks.iter().any(|c| c.status == Fail);
    let next_steps = checks
        .iter()
        .filter(|c| matches!(c.status, Fail | Warn))
        .filter_map(|c| c.hint.clone())
        .collect();

    DoctorReport {
        ok,
        port: opts.port,
        cdp_port: opts.cdp_port,
        skip_cdp: opts.skip_cdp,
        gateway: health_res.ok(),
        tunnel: effective_tunnel,
        cdp: cdp_res.and_then(Result::ok),
        broker: broker_res.and_then(Result::ok),
        checks,
        next_steps,
    }
}

fn check(
    name: &str,
    status: DoctorCheckStatus,
    detail: impl Into<String>,
    hint: Option<String>,
) -> DoctorCheck {
    DoctorCheck {
        name: name.into(),
        status,
        detail: detail.into(),
        hint,
    }
}

fn gateway_check(port: u16, health: &Result<HealthResponse, String>) -> DoctorCheck {
    match health {
        Ok(h) if h.status == "ok" => {
            let ver = h.version.as_deref().unwrap_or("unknown");
            let root = h.root.as_deref().unwrap_or("unknown");
            let fs_mode = h.fs_mode.as_deref().unwrap_or("unknown");
            let tools = h
                .tools
                .map_or_else(|| "unknown".to_owned(), |t| t.to_string());
            check(
                "gateway",
                Pass,
                format!(
                    "reachable on 127.0.0.1:{port} (version={ver}, tools={tools}, fs_mode={fs_mode}, root={root})"
                ),
                None,
            )
        }
        Ok(h) => check(
            "gateway",
            Fail,
            format!("gateway returned status='{}' on 127.0.0.1:{port}", h.status),
            Some(format!(
                "Restart gemrelay gateway on port {port} (e.g. .\\scripts\\start.ps1 -Workspace <dir> -EnableDelegate)."
            )),
        ),
        Err(err) => check(
            "gateway",
            Fail,
            format!("unreachable on 127.0.0.1:{port}: {err}"),
            Some(format!(
                "Start the gateway first: .\\scripts\\start.ps1 -Workspace <dir> -EnableDelegate (or gemrelay --root <dir> --port {port} --enable-delegate)."
            )),
        ),
    }
}

fn workspace_leaf_name(root: &str) -> Option<&str> {
    root.rsplit(['/', '\\']).find(|seg| !seg.is_empty())
}

fn reverse_hub_tunnel_probe(
    opts: &DoctorOptions,
    broker: Option<&Result<BrokerHealthResponse, String>>,
) -> Option<TunnelProbe> {
    let broker_ok = broker.and_then(|res| res.as_ref().ok())?;
    if broker_ok.connected_agents.is_empty() {
        return None;
    }
    Some(TunnelProbe {
        active: true,
        provider: Some("reverse_mcp_hub".into()),
        public_origin: opts.broker_url.clone(),
        source: Some("broker_health".into()),
    })
}

fn tunnel_check(
    tunnel: Option<&TunnelProbe>,
    opts: &DoctorOptions,
    health: Option<&HealthResponse>,
    broker: Option<&Result<BrokerHealthResponse, String>>,
) -> DoctorCheck {
    if let Some(t) = tunnel.filter(|t| t.active) {
        let provider = t.provider.as_deref().unwrap_or("unknown provider");
        if provider == "reverse_mcp_hub" {
            let agents: &[ConnectedAgentSummary] = broker
                .and_then(|res| res.as_ref().ok())
                .map_or(&[], |h| h.connected_agents.as_slice());
            let matched_client = health
                .and_then(|h| h.root.as_deref())
                .and_then(workspace_leaf_name)
                .and_then(|leaf| {
                    agents.iter().find(|a| {
                        a.workspace_hint
                            .as_deref()
                            .is_some_and(|w| w.eq_ignore_ascii_case(leaf))
                    })
                })
                .map(|a| a.client_id.as_str());
            let origin = t.public_origin.as_deref().unwrap_or("<remote broker>");
            let detail = match matched_client {
                Some(client_id) => format!(
                    "active (reverse_mcp_hub via {origin}, client={client_id}, agents={})",
                    agents.len()
                ),
                None => format!(
                    "active (reverse_mcp_hub via {origin}, agents={})",
                    agents.len()
                ),
            };
            return check("tunnel", Pass, detail, None);
        }
        let detail = match &t.public_origin {
            Some(origin) => format!("active ({provider}, {origin})"),
            None => format!("active ({provider})"),
        };
        return check("tunnel", Pass, detail, None);
    }

    if opts.broker_url.is_some() {
        return match broker {
            Some(Ok(_)) => check(
                "tunnel",
                Warn,
                "no local public HTTPS tunnel or reverse MCP hub agent detected",
                Some(
                    "Gemini Web requires either a Reverse MCP Hub connection (start gateway with --connect-broker / connect_broker = true) or a local public HTTPS tunnel (.\\scripts\\start.ps1, ngrok, or cloudflared)."
                        .into(),
                ),
            ),
            _ => check(
                "tunnel",
                Warn,
                "no local public HTTPS tunnel detected (reverse MCP hub status unknown because remote broker was not reached)",
                Some(
                    "Fix the remote broker connection to verify Reverse MCP Hub (--connect-broker), or start a local public HTTPS tunnel (ngrok / cloudflared)."
                        .into(),
                ),
            ),
        };
    }

    check(
        "tunnel",
        Warn,
        "no local public HTTPS tunnel detected",
        Some("Gemini Web requires a public HTTPS tunnel (localhost is not accepted). Run .\\scripts\\start.ps1 (Windows) or start ngrok http 127.0.0.1:<port> / cloudflared tunnel --url http://127.0.0.1:<port>.".into()),
    )
}

fn delegate_mode_check(
    skip_cdp: bool,
    gateway_ok: bool,
    health: Option<&HealthResponse>,
) -> DoctorCheck {
    if skip_cdp {
        check("delegate_mode", Skip, "skipped (--skip-cdp)", None)
    } else if !gateway_ok {
        check(
            "delegate_mode",
            Skip,
            "skipped because gateway check failed",
            None,
        )
    } else if health.and_then(|h| h.delegate) == Some(true) {
        check(
            "delegate_mode",
            Pass,
            "enable_delegate=true (get_pending_task & report_task_done active)",
            None,
        )
    } else {
        check(
            "delegate_mode",
            Fail,
            "delegate mode is disabled on the running gateway",
            Some("Restart the gateway with --enable-delegate (or set enable_delegate = true in allowlist.toml), or pass --skip-cdp to check Mode 1 only.".into()),
        )
    }
}

fn cdp_launch_hint(cdp_port: u16) -> String {
    format!(
        "On Windows, run .\\scripts\\start-chrome.ps1 -CdpPort {cdp_port}. Chrome 136+ requires a dedicated --user-data-dir. Manual PowerShell launch: \
$chrome = @(\"$env:ProgramFiles\\Google\\Chrome\\Application\\chrome.exe\", \"${{env:ProgramFiles(x86)}}\\Google\\Chrome\\Application\\chrome.exe\", \"$env:LOCALAPPDATA\\Google\\Chrome\\Application\\chrome.exe\") | Where-Object {{ Test-Path $_ }} | Select-Object -First 1; & $chrome --remote-debugging-port={cdp_port} --user-data-dir=\"$env:LOCALAPPDATA\\gemrelay-chrome-profile\" (macOS: open -na \"Google Chrome\" --args --remote-debugging-port={cdp_port} --user-data-dir=\"$HOME/.gemrelay-chrome-profile\"; Linux: google-chrome --remote-debugging-port={cdp_port} --user-data-dir=\"$HOME/.gemrelay-chrome-profile\")"
    )
}

fn cdp_connection_check(
    opts: &DoctorOptions,
    cdp: Option<&Result<CdpProbeResult, String>>,
) -> DoctorCheck {
    let port = opts.cdp_port;
    let (status, detail) = match cdp.filter(|_| !opts.skip_cdp) {
        Some(Ok(cdp)) if cdp.error.is_none() || cdp.page_tabs > 0 || cdp.gemini_tab_found => (
            Pass,
            format!(
                "connected to 127.0.0.1:{port} ({} page tab(s))",
                cdp.page_tabs
            ),
        ),
        Some(Ok(cdp)) => (
            Fail,
            format!(
                "cannot connect to 127.0.0.1:{port}: {}",
                cdp.error.as_deref().unwrap_or("CDP unavailable")
            ),
        ),
        Some(Err(err)) => (Fail, format!("CDP probe failed: {err}")),
        None if opts.skip_cdp => (Skip, "skipped (--skip-cdp)".into()),
        None => (Skip, "CDP connection was not probed".into()),
    };
    check(
        "cdp_connection",
        status,
        detail,
        (status == Fail).then(|| cdp_launch_hint(port)),
    )
}

fn gemini_tab_check(cdp: &CdpProbeResult) -> DoctorCheck {
    if cdp.gemini_tab_found {
        let detail = cdp.gemini_tab.as_ref().map_or_else(
            || "found".to_owned(),
            |tab| format!("found '{}' ({})", tab.title, tab.url),
        );
        check("gemini_tab", Pass, detail, None)
    } else {
        check(
            "gemini_tab",
            Fail,
            "no gemini.google.com page tab found",
            Some("Open https://gemini.google.com/app in the debug Chrome window.".into()),
        )
    }
}

fn gemini_language_check(probe: &PageProbe) -> DoctorCheck {
    let Some(lang) = probe.page_lang.as_deref().filter(|lang| !lang.is_empty()) else {
        return check(
            "gemini_language",
            Skip,
            "page lang attribute not reported",
            None,
        );
    };
    let lower = lang.to_ascii_lowercase();
    if lower == "en" || lower.starts_with("en-") {
        check(
            "gemini_language",
            Pass,
            format!("page lang='{lang}' (English UI)"),
            None,
        )
    } else {
        check(
            "gemini_language",
            Warn,
            format!("page lang='{lang}' (non-English UI)"),
            Some("Google hides '</> Developer Mode' unless Google Account / Gemini UI language is set to English (United States). Switch language at myaccount.google.com/language and reload Gemini.".into()),
        )
    }
}

fn gemini_login_check(probe: &PageProbe) -> DoctorCheck {
    if probe.rate_limited {
        check(
            "gemini_login",
            Warn,
            "Gemini Web model limit detected",
            Some(format!(
                "Retry after {} seconds.",
                probe
                    .retry_after_sec
                    .unwrap_or(crate::runtime_state::DEFAULT_RETRY_AFTER_SEC)
            )),
        )
    } else if probe.captcha_required {
        check(
            "gemini_login",
            Fail,
            "CAPTCHA prompt detected",
            Some(
                "Complete the verification challenge in the debug Chrome window and retry.".into(),
            ),
        )
    } else if probe.logged_in && !probe.login_redirect {
        check(
            "gemini_login",
            Pass,
            format!("logged in (ready_state={})", probe.ready_state),
            None,
        )
    } else {
        check(
            "gemini_login",
            Fail,
            format!("not signed in (logged_in={}, login_redirect={})", probe.logged_in, probe.login_redirect),
            Some("Sign in to your personal Google account at https://gemini.google.com/app in the debug Chrome profile.".into()),
        )
    }
}

fn gemini_input_check(probe: &PageProbe, login_ok: bool) -> DoctorCheck {
    if !login_ok {
        check(
            "gemini_input",
            Skip,
            "skipped because Gemini login check failed",
            None,
        )
    } else if probe.input_ready {
        let ui_mode = probe.ui_mode.as_deref().unwrap_or("unknown");
        let web_model = probe.web_model.as_deref().unwrap_or("unknown");
        check(
            "gemini_input",
            Pass,
            format!(
                "input_ready=true, ui_mode={ui_mode}, web_model={web_model}, url={}",
                probe.url
            ),
            None,
        )
    } else {
        check(
            "gemini_input",
            Fail,
            format!("input box not ready at {}", probe.url),
            Some("Refresh https://gemini.google.com/app or pass --selectors <path> if Gemini Web DOM changed.".into()),
        )
    }
}

fn append_broker_checks(
    checks: &mut Vec<DoctorCheck>,
    opts: &DoctorOptions,
    broker: Option<&Result<BrokerHealthResponse, String>>,
) {
    let url = opts.broker_url.as_deref().unwrap_or("<unknown>");
    match broker {
        Some(Ok(h)) => {
            checks.push(check(
                "remote_broker",
                Pass,
                format!(
                    "reachable at {url} (version={}, active={}/{}, queued={}, cooldowns={}, agents={})",
                    h.version,
                    h.active_sessions.len(),
                    h.max_concurrency,
                    h.queue_depth,
                    h.cooldowns.len(),
                    h.connected_agents.len()
                ),
                None,
            ));
            if h.cdp_reachable {
                checks.push(check(
                    "remote_cdp",
                    Pass,
                    format!(
                        "Chrome host loopback CDP 127.0.0.1:{} is reachable",
                        h.cdp_port
                    ),
                    None,
                ));
            } else {
                checks.push(check(
                    "remote_cdp",
                    Fail,
                    format!(
                        "Chrome host loopback CDP 127.0.0.1:{} is unreachable",
                        h.cdp_port
                    ),
                    Some(format!(
                        "Launch Chrome on the Chrome host with --remote-debugging-port={} and a dedicated --user-data-dir.",
                        h.cdp_port
                    )),
                ));
            }
        }
        Some(Err(err)) => {
            checks.push(check(
                "remote_broker",
                Fail,
                format!("cannot reach remote broker at {url}: {err}"),
                Some(
                    "Verify `gemrelay broker` is running on the Chrome host, network/Tailscale routing is active, and --broker-token matches broker.token."
                        .into(),
                ),
            ));
            checks.push(check(
                "remote_cdp",
                Skip,
                "skipped because remote broker check failed",
                None,
            ));
        }
        None => {
            checks.push(check(
                "remote_broker",
                Skip,
                "remote broker was not probed",
                None,
            ));
        }
    }
}

fn append_cdp_checks(
    checks: &mut Vec<DoctorCheck>,
    opts: &DoctorOptions,
    cdp: Option<&Result<CdpProbeResult, String>>,
) {
    let connection = cdp_connection_check(opts, cdp);
    let connected = connection.status == Pass;
    checks.push(connection);
    let Some(Ok(cdp)) = cdp.filter(|_| connected) else {
        let reason = if opts.skip_cdp {
            "skipped (--skip-cdp)"
        } else {
            "skipped because CDP connection is unavailable"
        };
        checks.extend(CDP_CHECKS.map(|name| check(name, Skip, reason, None)));
        return;
    };

    checks.push(gemini_tab_check(cdp));
    if !cdp.gemini_tab_found {
        checks.extend(CDP_CHECKS[1..].iter().map(|name| {
            check(
                name,
                Skip,
                "skipped because gemini.google.com tab was not found",
                None,
            )
        }));
        return;
    }

    match (&cdp.error, &cdp.probe) {
        (Some(err), _) => checks.extend([
            check(
                "gemini_language",
                Skip,
                "skipped because DOM probe failed",
                None,
            ),
            check(
                "gemini_login",
                Fail,
                format!("failed to probe Gemini tab: {err}"),
                Some("Reload https://gemini.google.com/app in Chrome and retry.".into()),
            ),
            check(
                "gemini_input",
                Skip,
                "skipped because DOM probe failed",
                None,
            ),
        ]),
        (None, Some(probe)) => {
            let login = gemini_login_check(probe);
            let input = gemini_input_check(probe, login.status == Pass);
            checks.extend([gemini_language_check(probe), login, input]);
        }
        (None, None) => checks.extend(
            CDP_CHECKS[1..]
                .iter()
                .map(|name| check(name, Skip, "Gemini DOM probe unavailable", None)),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegate::DoctorFormat;

    fn options(skip_cdp: bool) -> DoctorOptions {
        DoctorOptions {
            port: 3006,
            cdp_port: 9222,
            selectors_path: None,
            format: DoctorFormat::Json,
            skip_cdp,
            broker_url: None,
            broker_token: None,
        }
    }

    fn healthy_gateway(delegate: bool) -> Result<HealthResponse, String> {
        Ok(HealthResponse {
            managed_recovery: None,
            snapshot_recovery: None,
            lease_error: None,
            status: "ok".into(),
            version: Some("0.5.1".into()),
            tools: Some(10),
            delegate: Some(delegate),
            redaction: None,
            root: Some("D:\\repo".into()),
            fs_mode: Some("sandbox".into()),
        })
    }

    fn ready_cdp(lang: Option<&str>) -> CdpProbeResult {
        CdpProbeResult {
            ok: true,
            cdp_port: 9222,
            page_tabs: 1,
            gemini_tab_found: true,
            gemini_tab: None,
            probe: Some(PageProbe {
                url: "https://gemini.google.com/app/abc".into(),
                ready_state: "complete".into(),
                logged_in: true,
                input_ready: true,
                ui_mode: Some("task".into()),
                web_model: Some("Hydrogen".into()),
                page_lang: lang.map(str::to_owned),
                ..Default::default()
            }),
            error: None,
            hint: None,
        }
    }

    fn named_check<'a>(report: &'a DoctorReport, name: &str) -> &'a DoctorCheck {
        report.checks.iter().find(|c| c.name == name).unwrap()
    }

    #[test]
    fn recovery_records_fail_doctor_even_if_gateway_is_healthy() {
        for snapshot in [
            serde_json::json!({"pending": [{"snapshot_id": "20260101_000000_000"}]}),
            serde_json::json!({"error": "journal unreadable"}),
        ] {
            let mut health = healthy_gateway(false).unwrap();
            health.snapshot_recovery = Some(snapshot);
            let report = build_doctor_report(&options(true), Ok(health), None, None, None);
            assert!(!report.ok);
            assert_eq!(named_check(&report, "gateway").status, Pass);
            assert_eq!(named_check(&report, "recovery").status, Fail);
        }
        let mut health = healthy_gateway(false).unwrap();
        health.snapshot_recovery = Some(serde_json::json!({"pending": []}));
        assert!(build_doctor_report(&options(true), Ok(health), None, None, None).ok);
    }

    #[test]
    fn tunnel_absence_warns_without_failing_even_when_cdp_is_skipped() {
        let report = build_doctor_report(&options(true), healthy_gateway(false), None, None, None);
        assert!(report.ok);
        assert_eq!(named_check(&report, "gateway").status, Pass);
        let tunnel = named_check(&report, "tunnel");
        assert_eq!(tunnel.status, Warn);
        assert!(
            tunnel
                .hint
                .as_deref()
                .unwrap()
                .contains("public HTTPS tunnel")
        );
        assert!(report.checks[2..].iter().all(|check| check.status == Skip));
        assert_eq!(report.next_steps, [tunnel.hint.clone().unwrap()]);
        assert!(
            serde_json::to_value(report)
                .unwrap()
                .get("tunnel")
                .is_none()
        );
    }

    #[test]
    fn active_tunnel_passes_and_serializes_provider_origin_and_source() {
        let tunnel = TunnelProbe {
            active: true,
            provider: Some("ngrok".into()),
            public_origin: Some("https://test.ngrok-free.app".into()),
            source: Some("ngrok_api".into()),
        };
        let report = build_doctor_report(
            &options(true),
            healthy_gateway(false),
            Some(tunnel),
            None,
            None,
        );
        assert!(report.ok);
        let check = named_check(&report, "tunnel");
        assert_eq!(check.status, Pass);
        assert!(check.detail.contains("ngrok"));
        assert!(check.detail.contains("https://test.ngrok-free.app"));
        assert!(report.next_steps.is_empty());
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["tunnel"]["active"], true);
        assert_eq!(json["tunnel"]["provider"], "ngrok");
        assert_eq!(
            json["tunnel"]["public_origin"],
            "https://test.ngrok-free.app"
        );
        assert_eq!(json["tunnel"]["source"], "ngrok_api");
    }

    #[test]
    fn detects_language_without_making_non_english_ui_a_failure() {
        for (lang, expected) in [
            (Some("en-US"), Pass),
            (Some("EN"), Pass),
            (Some("zh-CN"), Warn),
            (Some("english"), Warn),
            (Some(""), Skip),
            (None, Skip),
        ] {
            let report = build_doctor_report(
                &options(false),
                healthy_gateway(true),
                None,
                Some(Ok(ready_cdp(lang))),
                None,
            );
            assert!(report.ok);
            let language = named_check(&report, "gemini_language");
            assert_eq!(language.status, expected, "{lang:?}");
            if expected == Warn {
                assert!(
                    language
                        .hint
                        .as_deref()
                        .unwrap()
                        .contains("myaccount.google.com/language")
                );
            }
            let input = named_check(&report, "gemini_input");
            assert_eq!(input.status, Pass);
            assert!(input.detail.contains("ui_mode=task"));
            assert!(input.detail.contains("web_model=Hydrogen"));
        }
    }

    #[test]
    fn skips_language_when_cdp_tab_or_dom_probe_is_unavailable() {
        let mut unreachable = ready_cdp(None);
        unreachable.page_tabs = 0;
        unreachable.gemini_tab_found = false;
        unreachable.probe = None;
        unreachable.error = Some("connection refused".into());
        unreachable.hint = Some("generic launch hint".into());
        let report = build_doctor_report(
            &options(false),
            healthy_gateway(true),
            None,
            Some(Ok(unreachable)),
            None,
        );
        assert!(!report.ok);
        assert_eq!(named_check(&report, "gemini_language").status, Skip);
        let connection = named_check(&report, "cdp_connection");
        assert_eq!(connection.status, Fail);
        let hint = connection.hint.as_deref().unwrap();
        assert!(hint.starts_with("On Windows, run .\\scripts\\start-chrome.ps1 -CdpPort 9222."));
        assert!(hint.contains("--remote-debugging-port=9222"));
        assert!(hint.contains("--user-data-dir"));
        assert!(hint.contains("open -na \"Google Chrome\""));
        assert!(hint.contains("google-chrome --remote-debugging-port"));

        let mut tab_missing = ready_cdp(None);
        tab_missing.gemini_tab_found = false;
        tab_missing.probe = None;
        let mut dom_error = ready_cdp(None);
        dom_error.probe = None;
        dom_error.error = Some("DOM error".into());
        for cdp in [Ok(tab_missing), Ok(dom_error), Err("CDP error".into())] {
            let report = build_doctor_report(
                &options(false),
                healthy_gateway(true),
                None,
                Some(cdp),
                None,
            );
            assert!(!report.ok);
            assert_eq!(named_check(&report, "gemini_language").status, Skip);
        }
    }

    #[test]
    fn remote_broker_doctor_checks_pass_and_fail_properly() {
        let mut opts = options(false);
        opts.broker_url = Some("broker.internal:3007".into());
        opts.broker_token = Some("dummy-token".into());

        let healthy_broker = BrokerHealthResponse {
            ok: true,
            version: "0.6.7".into(),
            cdp_port: 9222,
            cdp_reachable: true,
            max_concurrency: 1,
            active_sessions: Vec::new(),
            queue_depth: 0,
            cooldowns: std::collections::BTreeMap::new(),
            log_level: None,
            connected_agents: Vec::new(),
            cdp_ports: Vec::new(),
            warm_tabs_ready: 0,
        };
        let report = build_doctor_report(
            &opts,
            healthy_gateway(true),
            None,
            None,
            Some(Ok(healthy_broker)),
        );
        assert!(report.ok);
        assert_eq!(named_check(&report, "remote_broker").status, Pass);
        assert_eq!(named_check(&report, "remote_cdp").status, Pass);
        let tunnel_no_agent = named_check(&report, "tunnel");
        assert_eq!(tunnel_no_agent.status, Warn);
        assert!(
            tunnel_no_agent
                .hint
                .as_deref()
                .unwrap()
                .contains("--connect-broker")
        );

        let report_err = build_doctor_report(
            &opts,
            healthy_gateway(true),
            None,
            None,
            Some(Err("connection refused".into())),
        );
        assert!(!report_err.ok);
        assert_eq!(named_check(&report_err, "remote_broker").status, Fail);
        assert_eq!(named_check(&report_err, "remote_cdp").status, Skip);
        let tunnel_broker_err = named_check(&report_err, "tunnel");
        assert_eq!(tunnel_broker_err.status, Warn);
        assert!(
            tunnel_broker_err
                .detail
                .contains("remote broker was not reached")
        );
    }

    #[test]
    fn reverse_mcp_hub_satisfies_tunnel_check_without_local_tunnel() {
        let mut opts = options(false);
        opts.broker_url = Some("https://broker.example.org".into());
        opts.broker_token = Some("dummy-token".into());

        let broker_with_agent = BrokerHealthResponse {
            ok: true,
            version: "0.10.1".into(),
            cdp_port: 9222,
            cdp_reachable: true,
            max_concurrency: 1,
            active_sessions: Vec::new(),
            queue_depth: 0,
            cooldowns: std::collections::BTreeMap::new(),
            log_level: None,
            connected_agents: vec![ConnectedAgentSummary {
                client_id: "dev-win".into(),
                mention: Some("@Gembridge".into()),
                workspace_hint: Some("repo".into()),
                version: Some("0.10.1".into()),
                connected_at_unix: 1_700_000_000,
                inflight_requests: 0,
            }],
            cdp_ports: Vec::new(),
            warm_tabs_ready: 0,
        };
        let report = build_doctor_report(
            &opts,
            healthy_gateway(true),
            None,
            None,
            Some(Ok(broker_with_agent)),
        );
        assert!(report.ok);
        assert!(report.next_steps.is_empty());
        let tunnel = named_check(&report, "tunnel");
        assert_eq!(tunnel.status, Pass);
        assert!(tunnel.hint.is_none());
        assert!(tunnel.detail.contains("reverse_mcp_hub"));
        assert!(tunnel.detail.contains("https://broker.example.org"));
        assert!(tunnel.detail.contains("client=dev-win"));
        assert!(tunnel.detail.contains("agents=1"));
        assert!(
            named_check(&report, "remote_broker")
                .detail
                .contains("agents=1")
        );
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["tunnel"]["active"], true);
        assert_eq!(json["tunnel"]["provider"], "reverse_mcp_hub");
        assert_eq!(
            json["tunnel"]["public_origin"],
            "https://broker.example.org"
        );
        assert_eq!(json["tunnel"]["source"], "broker_health");
    }

    #[test]
    fn network_proxy_check_warns_on_missing_no_proxy_and_tun_conflicts() {
        assert!(network_proxy_check(&NetworkProxyEnv::default()).is_none());

        let missing_no_proxy = NetworkProxyEnv {
            https_proxy: Some("http://127.0.0.1:7890".into()),
            ..Default::default()
        };
        let warn = network_proxy_check(&missing_no_proxy).unwrap();
        assert_eq!(warn.name, "network_proxy");
        assert_eq!(warn.status, Warn);
        assert!(warn.detail.contains("HTTPS_PROXY"));
        assert!(warn.detail.contains("127.0.0.1"));
        assert!(warn.hint.as_deref().unwrap().contains("NO_PROXY"));

        let clean_proxy = NetworkProxyEnv {
            http_proxy: Some("http://127.0.0.1:7890".into()),
            no_proxy: Some("127.0.0.1, localhost, [::1]".into()),
            ..Default::default()
        };
        let ok = network_proxy_check(&clean_proxy).unwrap();
        assert_eq!(ok.status, Pass);
        assert!(ok.hint.is_none());

        let tun_conflict = NetworkProxyEnv {
            https_proxy: Some("http://127.0.0.1:7890".into()),
            no_proxy: Some("127.0.0.1,localhost,::1".into()),
            tun_interfaces: vec!["mihomo".into()],
            ..Default::default()
        };
        let conflict = network_proxy_check(&tun_conflict).unwrap();
        assert_eq!(conflict.status, Warn);
        assert!(conflict.detail.contains("mihomo"));
        assert!(conflict.hint.as_deref().unwrap().contains("TUN"));

        let tun_only = NetworkProxyEnv {
            tun_interfaces: vec!["sing-box".into()],
            ..Default::default()
        };
        let tun_ok = network_proxy_check(&tun_only).unwrap();
        assert_eq!(tun_ok.status, Pass);
    }
}
