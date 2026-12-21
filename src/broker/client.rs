//! Native Rust pooled HTTP/HTTPS client (`reqwest` + `rustls` + HTTP/2 + Keep-Alive)
//! for talking to a remote `gemrelay broker` (e.g. behind Cloudflare Tunnel / Access,
//! or over a private Tailscale / WireGuard / LAN link) with Bearer token auth.
//!
//! Deliberately separate from `crate::local_http` so the loopback-only invariant
//! for local gateway control & local Chrome CDP remains untouched.

use std::io;
use std::sync::{LazyLock, RwLock};
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

use super::protocol::*;

const MAX_RESPONSE_BODY: usize = 16 * 1024 * 1024;

static DEFAULT_CF_ACCESS: LazyLock<RwLock<(Option<String>, Option<String>)>> =
    LazyLock::new(|| RwLock::new((None, None)));

static SHARED_HTTP_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(4)
        .tcp_keepalive(Duration::from_secs(30))
        .tcp_nodelay(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("gemrelay/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("reqwest rustls HTTP client must initialize")
});

/// Configure process-wide Cloudflare Access Service Token headers attached to
/// outgoing remote Broker requests (`CF-Access-Client-Id` & `CF-Access-Client-Secret`).
pub fn set_default_cf_access(client_id: Option<&str>, client_secret: Option<&str>) {
    let id = client_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let secret = client_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(s) = &secret {
        crate::logging::register_secret(s);
    }
    let mut guard = DEFAULT_CF_ACCESS.write().unwrap_or_else(|e| e.into_inner());
    *guard = (id, secret);
}

fn current_default_cf_access() -> (Option<String>, Option<String>) {
    let env_id = std::env::var("GEMRELAY_CF_ACCESS_CLIENT_ID")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_secret = std::env::var("GEMRELAY_CF_ACCESS_CLIENT_SECRET")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if env_id.is_some() && env_secret.is_some() {
        if let Some(s) = &env_secret {
            crate::logging::register_secret(s);
        }
        return (env_id, env_secret);
    }
    DEFAULT_CF_ACCESS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[derive(Debug, Error)]
pub enum BrokerClientError {
    #[error(
        "invalid broker url '{0}': expected host:port, http://host[:port], or https://host[:port]"
    )]
    InvalidUrl(String),
    #[error("broker I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("broker request timed out after {0} ms")]
    Timeout(u64),
    #[error("malformed HTTP response from broker: {0}")]
    Protocol(String),
    #[error("broker HTTP {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
}

impl BrokerClientError {
    /// Returns true for transient transport, timeout, or reverse-proxy errors
    /// (`cloudflared` / `Caddy` HTTP 502/503/504/520..=524) safe to retry for
    /// idempotent requests.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Io(_) | Self::Timeout(_) => true,
            Self::HttpStatus { status, .. } => matches!(*status, 502 | 503 | 504 | 520..=524),
            _ => false,
        }
    }
}

/// Compute exponential backoff (`min(cap_ms, base_ms * 2^attempt)`) with ±30%
/// random jitter to smooth reconnect bursts across reverse proxies.
pub fn retry_backoff_with_jitter(attempt: usize, base_ms: u64, cap_ms: u64) -> Duration {
    let shift = attempt.min(10) as u32;
    let exp = base_ms.saturating_mul(1u64 << shift).min(cap_ms.max(1));
    let spread = (exp * 30) / 100;
    if spread == 0 {
        return Duration::from_millis(exp.max(1));
    }
    let mut bytes = [0u8; 8];
    rand::fill(&mut bytes);
    let span = spread.saturating_mul(2).saturating_add(1);
    let offset = u64::from_le_bytes(bytes) % span;
    let jittered = exp.saturating_sub(spread).saturating_add(offset);
    Duration::from_millis(jittered.max(1))
}

#[derive(Clone, Debug)]
pub struct BrokerClient {
    use_tls: bool,
    host: String,
    port: u16,
    base_path: String,
    token: String,
    cf_access_client_id: Option<String>,
    cf_access_client_secret: Option<String>,
}

impl BrokerClient {
    /// Parse a broker endpoint such as `https://broker.example.com`, `http://broker.internal:3007`,
    /// or `broker.internal:3007`.
    pub fn new(raw_url: &str, token: impl Into<String>) -> Result<Self, BrokerClientError> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(BrokerClientError::InvalidUrl(raw_url.to_owned()));
        }
        let token_str = token.into();
        if token_str.chars().any(|c| c.is_control()) {
            return Err(BrokerClientError::Protocol(
                "broker token must not contain control characters".into(),
            ));
        }

        let (use_tls, default_port, without_scheme) =
            if let Some(rest) = trimmed.strip_prefix("https://") {
                (true, Some(443), rest)
            } else if let Some(rest) = trimmed.strip_prefix("http://") {
                (false, Some(80), rest)
            } else if trimmed.contains("://") {
                return Err(BrokerClientError::InvalidUrl(raw_url.to_owned()));
            } else {
                (false, None, trimmed)
            };

        let (authority, base_path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], without_scheme[idx..].to_owned()),
            None => (without_scheme, String::new()),
        };
        if authority.contains('@') {
            return Err(BrokerClientError::InvalidUrl(raw_url.to_owned()));
        }
        let (host, port) = parse_host_port(authority, default_port)
            .ok_or_else(|| BrokerClientError::InvalidUrl(raw_url.to_owned()))?;
        crate::logging::register_secret(&token_str);
        let (cf_access_client_id, cf_access_client_secret) = current_default_cf_access();
        Ok(Self {
            use_tls,
            host,
            port,
            base_path,
            token: token_str,
            cf_access_client_id,
            cf_access_client_secret,
        })
    }

    /// Override Cloudflare Access Service Token headers for this client instance.
    pub fn with_cf_access(
        mut self,
        client_id: Option<String>,
        client_secret: Option<String>,
    ) -> Self {
        let id = client_id
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let secret = client_secret
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(s) = &secret {
            crate::logging::register_secret(s);
        }
        self.cf_access_client_id = id;
        self.cf_access_client_secret = secret;
        self
    }

    pub(crate) fn endpoint_url(&self, path: &str) -> Result<String, BrokerClientError> {
        let full_path = format!("{}{}", self.base_path, path);
        if full_path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(BrokerClientError::Protocol(
                "broker request path contains invalid characters".into(),
            ));
        }
        let scheme = if self.use_tls { "https" } else { "http" };
        let default_port = if self.use_tls { 443 } else { 80 };
        let authority = match (self.host.contains(':'), self.port == default_port) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => format!("[{}]:{}", self.host, self.port),
            (false, true) => self.host.clone(),
            (false, false) => format!("{}:{}", self.host, self.port),
        };
        Ok(format!("{scheme}://{authority}{full_path}"))
    }

    pub(crate) fn ws_endpoint_url(&self, path: &str) -> Result<String, BrokerClientError> {
        let http_url = self.endpoint_url(path)?;
        if let Some(rest) = http_url.strip_prefix("https://") {
            Ok(format!("wss://{rest}"))
        } else if let Some(rest) = http_url.strip_prefix("http://") {
            Ok(format!("ws://{rest}"))
        } else {
            Err(BrokerClientError::InvalidUrl(http_url))
        }
    }

    pub(crate) fn auth_headers(
        &self,
        accept: &'static str,
    ) -> Result<HeaderMap, BrokerClientError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(accept));
        let auth_val = HeaderValue::from_str(&format!("Bearer {}", self.token)).map_err(|_| {
            BrokerClientError::Protocol("broker token contains invalid header characters".into())
        })?;
        headers.insert(AUTHORIZATION, auth_val);
        if let (Some(id), Some(secret)) = (&self.cf_access_client_id, &self.cf_access_client_secret)
        {
            let id_val = HeaderValue::from_str(id).map_err(|_| {
                BrokerClientError::Protocol(
                    "CF-Access-Client-Id contains invalid header characters".into(),
                )
            })?;
            let secret_val = HeaderValue::from_str(secret).map_err(|_| {
                BrokerClientError::Protocol(
                    "CF-Access-Client-Secret contains invalid header characters".into(),
                )
            })?;
            headers.insert("CF-Access-Client-Id", id_val);
            headers.insert("CF-Access-Client-Secret", secret_val);
        }
        Ok(headers)
    }

    pub async fn set_log_level(
        &self,
        level: &str,
        timeout: Duration,
    ) -> Result<SetLogLevelResponse, BrokerClientError> {
        self.request_json(
            "POST",
            "/broker/v1/log-level",
            Some(&SetLogLevelRequest {
                level: level.to_owned(),
            }),
            timeout,
        )
        .await
    }

    pub async fn health(
        &self,
        timeout: Duration,
    ) -> Result<BrokerHealthResponse, BrokerClientError> {
        self.request_json("GET", "/broker/v1/health", Option::<&()>::None, timeout)
            .await
    }

    pub async fn ready(
        &self,
        timeout: Duration,
    ) -> Result<BrokerHealthResponse, BrokerClientError> {
        self.request_json("GET", "/broker/v1/ready", Option::<&()>::None, timeout)
            .await
    }

    pub async fn cooldowns(
        &self,
        timeout: Duration,
    ) -> Result<CooldownsResponse, BrokerClientError> {
        self.request_json("GET", "/broker/v1/cooldowns", Option::<&()>::None, timeout)
            .await
    }

    pub async fn report_cooldown(
        &self,
        req: &ReportCooldownRequest,
        timeout: Duration,
    ) -> Result<CooldownsResponse, BrokerClientError> {
        self.request_json("POST", "/broker/v1/cooldowns", Some(req), timeout)
            .await
    }

    pub async fn acquire_session(
        &self,
        req: &AcquireSessionRequest,
        timeout: Duration,
    ) -> Result<AcquireSessionResponse, BrokerClientError> {
        self.request_json("POST", "/broker/v1/sessions", Some(req), timeout)
            .await
    }

    pub async fn probe_session(
        &self,
        session_id: &str,
        include_reply: bool,
        timeout: Duration,
    ) -> Result<ProbeSessionResponse, BrokerClientError> {
        self.probe_session_with_options(session_id, include_reply, false, timeout)
            .await
    }

    pub async fn probe_session_with_options(
        &self,
        session_id: &str,
        include_reply: bool,
        deep_research: bool,
        timeout: Duration,
    ) -> Result<ProbeSessionResponse, BrokerClientError> {
        self.probe_session_wait(session_id, include_reply, deep_research, 0, timeout)
            .await
    }

    pub async fn probe_session_wait(
        &self,
        session_id: &str,
        include_reply: bool,
        deep_research: bool,
        wait_ms: u64,
        timeout: Duration,
    ) -> Result<ProbeSessionResponse, BrokerClientError> {
        validate_session_id(session_id)?;
        let mut path = format!(
            "/broker/v1/sessions/{session_id}/probe?include_reply={}&deep_research={}",
            if include_reply { "true" } else { "false" },
            if deep_research { "true" } else { "false" }
        );
        if wait_ms > 0 {
            path.push_str(&format!("&wait_ms={}", wait_ms.min(10_000)));
        }
        self.request_json("GET", &path, Option::<&()>::None, timeout)
            .await
    }

    pub async fn confirm_research(
        &self,
        session_id: &str,
        timeout: Duration,
    ) -> Result<ConfirmResearchResponse, BrokerClientError> {
        validate_session_id(session_id)?;
        let path = format!("/broker/v1/sessions/{session_id}/confirm-research");
        self.request_json("POST", &path, Option::<&()>::None, timeout)
            .await
    }

    pub async fn extract_images(
        &self,
        session_id: &str,
        timeout: Duration,
    ) -> Result<ExtractImagesResponse, BrokerClientError> {
        validate_session_id(session_id)?;
        let path = format!("/broker/v1/sessions/{session_id}/images");
        self.request_json("GET", &path, Option::<&()>::None, timeout)
            .await
    }

    pub async fn nudge_session(
        &self,
        session_id: &str,
        text: &str,
        timeout: Duration,
    ) -> Result<NudgeSessionResponse, BrokerClientError> {
        validate_session_id(session_id)?;
        let path = format!("/broker/v1/sessions/{session_id}/nudge");
        self.request_json(
            "POST",
            &path,
            Some(&NudgeSessionRequest {
                text: text.to_owned(),
            }),
            timeout,
        )
        .await
    }

    pub async fn release_session(
        &self,
        session_id: &str,
        close_tab: bool,
        timeout: Duration,
    ) -> Result<ReleaseSessionResponse, BrokerClientError> {
        validate_session_id(session_id)?;
        let path = format!(
            "/broker/v1/sessions/{session_id}?close_tab={}",
            if close_tab { "true" } else { "false" }
        );
        self.request_json("DELETE", &path, Option::<&()>::None, timeout)
            .await
    }

    async fn request_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
        timeout: Duration,
    ) -> Result<R, BrokerClientError> {
        let encoded = match body {
            Some(val) => Some(serde_json::to_string(val)?),
            None => None,
        };
        let full_path = format!("{}{}", self.base_path, path);
        let transport = if self.use_tls { "https" } else { "http" };
        let started = std::time::Instant::now();
        crate::log_debug!(
            target: "gemrelay::broker::client",
            "-> {method} {transport}://{}:{}{full_path} (timeout={}ms)",
            self.host,
            self.port,
            timeout.as_millis()
        );
        let (status, resp_body) = match self
            .request_raw(method, &full_path, encoded.as_deref(), timeout)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                crate::log_warn!(
                    target: "gemrelay::broker::client",
                    "<- {method} {transport}://{}:{}{full_path} failed after {}ms: {err}",
                    self.host,
                    self.port,
                    started.elapsed().as_millis()
                );
                return Err(err);
            }
        };
        crate::log_debug!(
            target: "gemrelay::broker::client",
            "<- {method} {transport}://{}:{}{full_path} status={status} bytes={} ({}ms)",
            self.host,
            self.port,
            resp_body.len(),
            started.elapsed().as_millis()
        );
        if !(200..300).contains(&status) {
            return Err(BrokerClientError::HttpStatus {
                status,
                body: resp_body,
            });
        }
        Ok(serde_json::from_str(&resp_body)?)
    }

    async fn request_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<(u16, String), BrokerClientError> {
        if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(BrokerClientError::Protocol(
                "broker request path contains invalid characters".into(),
            ));
        }
        let timeout_ms = timeout.as_millis() as u64;
        let scheme = if self.use_tls { "https" } else { "http" };
        let default_port = if self.use_tls { 443 } else { 80 };
        let authority = match (self.host.contains(':'), self.port == default_port) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => format!("[{}]:{}", self.host, self.port),
            (false, true) => self.host.clone(),
            (false, false) => format!("{}:{}", self.host, self.port),
        };
        let url = format!("{scheme}://{authority}{path}");
        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|_| BrokerClientError::Protocol(format!("invalid HTTP method '{method}'")))?;

        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let auth_val = HeaderValue::from_str(&format!("Bearer {}", self.token)).map_err(|_| {
            BrokerClientError::Protocol("broker token contains invalid header characters".into())
        })?;
        headers.insert(AUTHORIZATION, auth_val);
        if let (Some(id), Some(secret)) = (&self.cf_access_client_id, &self.cf_access_client_secret)
        {
            let id_val = HeaderValue::from_str(id).map_err(|_| {
                BrokerClientError::Protocol(
                    "CF-Access-Client-Id contains invalid header characters".into(),
                )
            })?;
            let secret_val = HeaderValue::from_str(secret).map_err(|_| {
                BrokerClientError::Protocol(
                    "CF-Access-Client-Secret contains invalid header characters".into(),
                )
            })?;
            headers.insert("CF-Access-Client-Id", id_val);
            headers.insert("CF-Access-Client-Secret", secret_val);
        }

        let mut req = SHARED_HTTP_CLIENT
            .request(req_method, &url)
            .headers(headers)
            .timeout(timeout);
        if let Some(payload) = body {
            req = req
                .header(CONTENT_TYPE, "application/json")
                .body(payload.to_owned());
        }

        let mut resp = req.send().await.map_err(|err| {
            if err.is_timeout() {
                BrokerClientError::Timeout(timeout_ms)
            } else {
                BrokerClientError::Io(io::Error::other(err.to_string()))
            }
        })?;

        let status = resp.status().as_u16();
        let expected_len = resp.content_length();
        if expected_len.is_some_and(|len| len > MAX_RESPONSE_BODY as u64) {
            return Err(BrokerClientError::Protocol(
                "response exceeds 16 MiB".into(),
            ));
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            if err.is_timeout() {
                BrokerClientError::Timeout(timeout_ms)
            } else if err.is_body() || err.is_decode() {
                BrokerClientError::Protocol(format!("truncated or malformed response body: {err}"))
            } else {
                BrokerClientError::Io(io::Error::other(err.to_string()))
            }
        })? {
            if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY {
                return Err(BrokerClientError::Protocol(
                    "response exceeds 16 MiB".into(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        if let Some(expected) = expected_len
            && buf.len() as u64 != expected
        {
            return Err(BrokerClientError::Protocol(format!(
                "truncated response body: expected {expected} bytes, got {}",
                buf.len()
            )));
        }
        Ok((status, String::from_utf8_lossy(&buf).into_owned()))
    }
}

fn validate_session_id(session_id: &str) -> Result<(), BrokerClientError> {
    if session_id.is_empty()
        || session_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#'))
    {
        return Err(BrokerClientError::Protocol(format!(
            "invalid broker session_id '{session_id}'"
        )));
    }
    Ok(())
}

fn parse_host_port(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() {
            return None;
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host.to_owned(), default_port?));
        }
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_owned(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_owned(), port));
    }
    Some((authority.to_owned(), default_port?))
}

/// Choose between a preferred primary broker URL (typically a fast LAN address)
/// and an optional fallback URL (typically a public Cloudflare Tunnel / Caddy
/// HTTPS endpoint). Probes the primary `/broker/v1/health` with a short timeout;
/// falls back seamlessly when the primary is unreachable.
pub async fn resolve_reachable_broker_url(
    primary: Option<String>,
    fallback: Option<String>,
    token: Option<&str>,
    probe_timeout: Duration,
) -> Option<String> {
    let primary = primary
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let fallback = fallback
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let Some(primary_url) = primary else {
        return fallback;
    };
    let Some(fallback_url) = fallback else {
        return Some(primary_url);
    };
    if primary_url == fallback_url {
        return Some(primary_url);
    }
    let Some(tok) = token.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(primary_url);
    };
    match BrokerClient::new(&primary_url, tok) {
        Ok(client) => match client.health(probe_timeout).await {
            Ok(_) => {
                crate::log_debug!(
                    target: "gemrelay::broker::client",
                    "primary broker {primary_url} is reachable"
                );
                Some(primary_url)
            }
            Err(err) => {
                if super::lan_discovery::is_lan_broker_url(&primary_url)
                    && std::env::var("GEMRELAY_LAN_DISCOVERY").as_deref() != Ok("0")
                {
                    let udp_port = std::env::var("GEMRELAY_BROKER_LAN_DISCOVERY_PORT")
                        .ok()
                        .and_then(|v| v.trim().parse::<u16>().ok())
                        .unwrap_or(super::lan_discovery::DEFAULT_LAN_DISCOVERY_PORT);
                    let disc_timeout = probe_timeout.min(Duration::from_millis(450));
                    if let Some(discovered) =
                        super::lan_discovery::discover_lan_broker(tok, udp_port, disc_timeout).await
                        && discovered != primary_url
                        && let Ok(disc_client) = BrokerClient::new(&discovered, tok)
                        && disc_client.health(probe_timeout).await.is_ok()
                    {
                        crate::log_info!(
                            target: "gemrelay::broker::client",
                            "primary LAN broker {primary_url} unreachable ({err}); auto-discovered live LAN broker at {discovered}"
                        );
                        return Some(discovered);
                    }
                }
                crate::log_warn!(
                    target: "gemrelay::broker::client",
                    "primary broker {primary_url} unreachable ({err}); falling back to {fallback_url}"
                );
                Some(fallback_url)
            }
        },
        Err(err) => {
            crate::log_warn!(
                target: "gemrelay::broker::client",
                "primary broker {primary_url} invalid ({err}); falling back to {fallback_url}"
            );
            Some(fallback_url)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_parsing_and_header_injection_guards() {
        let c1 = BrokerClient::new("https://broker.example.com", "tok").unwrap();
        assert!(c1.use_tls);
        assert_eq!(c1.host, "broker.example.com");
        assert_eq!(c1.port, 443);

        let c2 = BrokerClient::new("https://broker.example.com:8443/prefix/", "tok").unwrap();
        assert!(c2.use_tls);
        assert_eq!(c2.port, 8443);
        assert_eq!(c2.base_path, "/prefix");

        let c3 = BrokerClient::new("http://127.0.0.1", "tok").unwrap();
        assert!(!c3.use_tls);
        assert_eq!(c3.port, 80);

        assert!(BrokerClient::new("ftp://broker.example.com:3007", "tok").is_err());
        assert!(
            BrokerClient::new("http://broker.example.com:3007", "tok\r\nX-Injected: 1").is_err()
        );
        assert!(validate_session_id("brk_abc123").is_ok());
        assert!(validate_session_id("brk_abc\r\n").is_err());
        assert!(validate_session_id("../evil").is_err());
    }

    #[test]
    fn retry_classification_and_jitter_bounds() {
        assert!(BrokerClientError::Timeout(1000).is_retryable());
        assert!(BrokerClientError::Io(io::Error::other("reset")).is_retryable());
        for status in [502, 503, 504, 520, 522, 524] {
            assert!(
                BrokerClientError::HttpStatus {
                    status,
                    body: String::new(),
                }
                .is_retryable()
            );
        }
        for status in [400, 401, 404, 409, 422, 429, 500] {
            assert!(
                !BrokerClientError::HttpStatus {
                    status,
                    body: String::new(),
                }
                .is_retryable()
            );
        }
        for _ in 0..32 {
            let d = retry_backoff_with_jitter(1, 500, 4000);
            assert!(d >= Duration::from_millis(700) && d <= Duration::from_millis(1300));
        }
    }
}
