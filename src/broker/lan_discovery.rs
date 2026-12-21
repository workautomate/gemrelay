//! Encrypted UDP LAN Broker discovery (`GRD1` protocol).
//!
//! Allows workstations to automatically re-discover a LAN `gemrelay broker` when
//! its DHCP IPv4 address changes, without exposing any plaintext host metadata to
//! unauthorized LAN peers:
//! - Requests carry only a 16-byte random nonce and an HMAC-SHA256 digest bound to `broker_token`.
//! - Invalid or unauthenticated packets are silently ignored (zero amplification/probing oracle).
//! - Responses echo the nonce, advertise the broker's HTTP port, and carry an HMAC-SHA256 tag.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use super::IpCidr;

/// Default UDP port for encrypted LAN broker discovery.
pub const DEFAULT_LAN_DISCOVERY_PORT: u16 = 41828;

const MAGIC: [u8; 4] = *b"GRD1";
const TYPE_REQ: u8 = 0x01;
const TYPE_RES: u8 = 0x02;
const NONCE_LEN: usize = 16;
const MAC_LEN: usize = 32;
const REQ_LEN: usize = 4 + 1 + NONCE_LEN + MAC_LEN; // 53 bytes
const RES_LEN: usize = 4 + 1 + 2 + NONCE_LEN + 2 + MAC_LEN; // 57 bytes

const REQ_DOMAIN: &[u8] = b"gemrelay-lan-discover-req-v1:";
const RES_DOMAIN: &[u8] = b"gemrelay-lan-discover-res-v1:";

/// Standard RFC 2104 HMAC-SHA256 using the existing `sha2` crate (zero extra dependencies).
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; BLOCK_LEN];
    let mut outer_pad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        inner_pad[i] ^= key_block[i];
        outer_pad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Encode an HMAC-authenticated LAN discovery query packet.
pub fn encode_query(token: &[u8], nonce: &[u8; NONCE_LEN]) -> [u8; REQ_LEN] {
    let mac = hmac_sha256(token, &[REQ_DOMAIN, nonce]);
    let mut buf = [0u8; REQ_LEN];
    buf[0..4].copy_from_slice(&MAGIC);
    buf[4] = TYPE_REQ;
    buf[5..21].copy_from_slice(nonce);
    buf[21..53].copy_from_slice(&mac);
    buf
}

/// Verify an incoming discovery query packet and return its 16-byte nonce on success.
pub fn verify_query(token: &[u8], packet: &[u8]) -> Option<[u8; NONCE_LEN]> {
    if packet.len() != REQ_LEN || packet[0..4] != MAGIC || packet[4] != TYPE_REQ {
        return None;
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&packet[5..21]);
    let expected = hmac_sha256(token, &[REQ_DOMAIN, &nonce]);
    if bool::from(packet[21..53].ct_eq(&expected)) {
        Some(nonce)
    } else {
        None
    }
}

/// Encode an HMAC-authenticated LAN discovery response advertising `broker_port`.
pub fn encode_response(
    token: &[u8],
    nonce: &[u8; NONCE_LEN],
    broker_port: u16,
    use_tls: bool,
) -> [u8; RES_LEN] {
    let port_be = broker_port.to_be_bytes();
    let flags_be = u16::from(use_tls).to_be_bytes();
    let mac = hmac_sha256(token, &[RES_DOMAIN, nonce, &port_be, &flags_be]);
    let mut buf = [0u8; RES_LEN];
    buf[0..4].copy_from_slice(&MAGIC);
    buf[4] = TYPE_RES;
    buf[5..7].copy_from_slice(&port_be);
    buf[7..23].copy_from_slice(nonce);
    buf[23..25].copy_from_slice(&flags_be);
    buf[25..57].copy_from_slice(&mac);
    buf
}

/// Verify an incoming discovery response bound to `expected_nonce`.
/// Returns `(broker_port, use_tls)` if authentic.
pub fn verify_response(
    token: &[u8],
    expected_nonce: &[u8; NONCE_LEN],
    packet: &[u8],
) -> Option<(u16, bool)> {
    if packet.len() != RES_LEN || packet[0..4] != MAGIC || packet[4] != TYPE_RES {
        return None;
    }
    if !bool::from(packet[7..23].ct_eq(expected_nonce)) {
        return None;
    }
    let port_be = [packet[5], packet[6]];
    let flags_be = [packet[23], packet[24]];
    let expected = hmac_sha256(token, &[RES_DOMAIN, expected_nonce, &port_be, &flags_be]);
    if !bool::from(packet[25..57].ct_eq(&expected)) {
        return None;
    }
    let port = u16::from_be_bytes(port_be);
    if port == 0 {
        return None;
    }
    let flags = u16::from_be_bytes(flags_be);
    Some((port, (flags & 1) != 0))
}

/// Returns `true` for RFC 1918 private LAN IPv4 addresses (`10/8`, `172.16/12`, `192.168/16`).
pub fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Returns `true` when `raw_url` targets an RFC 1918 LAN IPv4 host (candidate for DHCP re-discovery).
pub fn is_lan_broker_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host = match authority.rsplit_once(':') {
        Some((h, _)) if !h.contains(':') => h,
        _ => authority,
    };
    host.parse::<Ipv4Addr>().is_ok_and(is_private_lan_ipv4)
}

fn lan_peer_allowed(allow_cidrs: &[IpCidr], peer_ip: IpAddr) -> bool {
    if allow_cidrs.is_empty() {
        return true;
    }
    let normalized = match peer_ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    if normalized.is_loopback() {
        return true;
    }
    allow_cidrs.iter().any(|cidr| cidr.contains(normalized))
}

/// Bind and spawn the encrypted UDP LAN discovery responder on `bind_addr`.
pub async fn spawn_lan_discovery_responder(
    bind_addr: SocketAddr,
    broker_http_port: u16,
    token: Vec<u8>,
    allow_cidrs: Vec<IpCidr>,
    shutdown: CancellationToken,
) -> io::Result<SocketAddr> {
    let socket = UdpSocket::bind(bind_addr).await?;
    let local_addr = socket.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0u8; 256];
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                recv = socket.recv_from(&mut buf) => {
                    let Ok((len, peer)) = recv else {
                        continue;
                    };
                    if !lan_peer_allowed(&allow_cidrs, peer.ip()) {
                        continue;
                    }
                    let Some(nonce) = verify_query(&token, &buf[..len]) else {
                        continue;
                    };
                    let reply = encode_response(&token, &nonce, broker_http_port, false);
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        }
    });
    Ok(local_addr)
}

/// Probe a specific UDP target (broadcast or unicast) for an authenticated LAN broker.
pub async fn discover_lan_broker_at(
    token: &str,
    target: SocketAddr,
    timeout: Duration,
) -> Option<String> {
    let token_bytes = token.as_bytes();
    if token_bytes.is_empty() {
        return None;
    }
    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().ok()?
    } else {
        "0.0.0.0:0".parse().ok()?
    };
    let socket = UdpSocket::bind(bind_addr).await.ok()?;
    if matches!(target.ip(), IpAddr::V4(ip) if ip.is_broadcast()) {
        let _ = socket.set_broadcast(true);
    }

    let mut nonce = [0u8; NONCE_LEN];
    rand::fill(&mut nonce);
    let query = encode_query(token_bytes, &nonce);
    socket.send_to(&query, target).await.ok()?;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 256];
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let Ok(Ok((len, peer))) = tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await
        else {
            return None;
        };
        if let Some((port, use_tls)) = verify_response(token_bytes, &nonce, &buf[..len]) {
            let scheme = if use_tls { "https" } else { "http" };
            let host = match peer.ip() {
                IpAddr::V6(v6) => format!("[{v6}]"),
                IpAddr::V4(v4) => v4.to_string(),
            };
            return Some(format!("{scheme}://{host}:{port}"));
        }
    }
}

/// Broadcast an encrypted LAN discovery query on `255.255.255.255:<udp_port>`.
pub async fn discover_lan_broker(
    token: &str,
    udp_port: u16,
    timeout: Duration,
) -> Option<String> {
    if udp_port == 0 {
        return None;
    }
    let broadcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), udp_port);
    discover_lan_broker_at(token, broadcast, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_vector_2() {
        let mac = hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"]);
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn codec_roundtrip_and_tamper_rejection() {
        let token = b"super-secret-broker-token-for-unit-testing";
        let nonce = [0x42u8; NONCE_LEN];
        let query = encode_query(token, &nonce);
        assert_eq!(verify_query(token, &query), Some(nonce));
        assert_eq!(verify_query(b"wrong-token", &query), None);

        let mut tampered_query = query;
        tampered_query[25] ^= 0xff;
        assert_eq!(verify_query(token, &tampered_query), None);

        let reply = encode_response(token, &nonce, 3007, false);
        assert_eq!(verify_response(token, &nonce, &reply), Some((3007, false)));
        assert_eq!(verify_response(b"wrong-token", &nonce, &reply), None);
        assert_eq!(verify_response(token, &[0x99u8; NONCE_LEN], &reply), None);

        let mut tampered_reply = reply;
        tampered_reply[6] ^= 0x01;
        assert_eq!(verify_response(token, &nonce, &tampered_reply), None);
    }

    #[test]
    fn lan_broker_url_detection_matches_only_rfc1918_ipv4() {
        assert!(is_lan_broker_url("http://192.168.1.100:3007"));
        assert!(is_lan_broker_url("10.0.0.5:3007"));
        assert!(is_lan_broker_url("http://172.16.4.8:3007/prefix"));
        assert!(!is_lan_broker_url("http://127.0.0.1:3007"));
        assert!(!is_lan_broker_url("https://broker.example.com"));
        assert!(!is_lan_broker_url("http://172.32.0.1:3007"));
    }

    #[tokio::test]
    async fn udp_discovery_responder_authenticates_and_ignores_wrong_token() {
        let token = "test_lan_discovery_token_1234567890abcdef";
        let shutdown = CancellationToken::new();
        let udp_addr = spawn_lan_discovery_responder(
            "127.0.0.1:0".parse().unwrap(),
            3007,
            token.as_bytes().to_vec(),
            Vec::new(),
            shutdown.clone(),
        )
        .await
        .unwrap();

        let found = discover_lan_broker_at(token, udp_addr, Duration::from_millis(500)).await;
        assert_eq!(found.as_deref(), Some("http://127.0.0.1:3007"));

        let wrong =
            discover_lan_broker_at("wrong_token", udp_addr, Duration::from_millis(120)).await;
        assert!(wrong.is_none());

        shutdown.cancel();
    }
}
