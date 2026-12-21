//! Lightweight conditional Gzip compression for JSON MCP responses (`>= 4 KiB`).
//!
//! SSE (`text/event-stream`) and already-encoded or small payloads pass through untouched.

use std::io::Write;

use axum::body::Body;
use axum::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use flate2::Compression;
use flate2::write::GzEncoder;

/// Minimum JSON response payload size before applying Gzip compression (4 KiB).
pub const GZIP_MIN_BYTES: usize = 4096;

/// Returns `true` when the request's `Accept-Encoding` header allows `gzip` (q > 0).
pub fn accepts_gzip(headers: &HeaderMap) -> bool {
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for entry in raw.split(',') {
            let mut parts = entry.split(';');
            let Some(coding) = parts.next().map(str::trim) else {
                continue;
            };
            if !coding.eq_ignore_ascii_case("gzip") {
                continue;
            }
            let mut allowed = true;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                    && let Ok(q) = v.trim().parse::<f32>()
                    && q <= 0.0
                {
                    allowed = false;
                }
            }
            if allowed {
                return true;
            }
        }
    }
    false
}

/// Compress `raw` with Gzip level 4 when `raw.len() >= GZIP_MIN_BYTES` and compression shrinks it.
pub fn gzip_bytes_if_smaller(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < GZIP_MIN_BYTES {
        return None;
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(4));
    encoder.write_all(raw).ok()?;
    let compressed = encoder.finish().ok()?;
    (compressed.len() < raw.len()).then_some(compressed)
}

/// Conditionally Gzip-compress an `application/json` response when the client accepts `gzip`
/// and the payload is at least [`GZIP_MIN_BYTES`]. SSE and non-JSON responses pass through as-is.
pub async fn maybe_gzip_json_response(
    client_accepts_gzip: bool,
    response: Response,
    max_bytes: usize,
) -> Response {
    if !client_accepts_gzip || !response.status().is_success() {
        return response;
    }
    if response.headers().contains_key(CONTENT_ENCODING) {
        return response;
    }
    let is_json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));
    if !is_json {
        return response;
    }
    if let Some(len) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok())
        && (len < GZIP_MIN_BYTES || len > max_bytes)
    {
        return response;
    }

    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, max_bytes).await else {
        return Response::from_parts(parts, Body::empty());
    };
    if let Some(compressed) = gzip_bytes_if_smaller(&bytes) {
        parts
            .headers
            .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        parts
            .headers
            .insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        parts
            .headers
            .insert(CONTENT_LENGTH, HeaderValue::from(compressed.len()));
        Response::from_parts(parts, Body::from(compressed))
    } else {
        parts
            .headers
            .insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
        Response::from_parts(parts, Body::from(bytes))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use axum::http::StatusCode;
    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn accepts_gzip_parses_quality_and_lists() {
        let mut h = HeaderMap::new();
        assert!(!accepts_gzip(&h));

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("deflate, br"));
        assert!(!accepts_gzip(&h));

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip;q=0, br"));
        assert!(!accepts_gzip(&h));

        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip, deflate"),
        );
        assert!(accepts_gzip(&h));

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("GZIP; q=0.8"));
        assert!(accepts_gzip(&h));
    }

    #[test]
    fn gzip_bytes_respects_threshold_and_roundtrips() {
        let small = vec![b'a'; GZIP_MIN_BYTES - 1];
        assert!(gzip_bytes_if_smaller(&small).is_none());

        let large = format!("{{\"data\":\"{}\"}}", "gemrelay-payload-".repeat(400));
        assert!(large.len() >= GZIP_MIN_BYTES);
        let compressed = gzip_bytes_if_smaller(large.as_bytes()).expect("compressed");
        assert!(compressed.len() < large.len());

        let mut decoder = GzDecoder::new(&compressed[..]);
        let mut decoded = String::new();
        decoder.read_to_string(&mut decoded).unwrap();
        assert_eq!(decoded, large);
    }

    #[tokio::test]
    async fn maybe_gzip_json_response_compresses_large_json_and_skips_sse_and_small() {
        let big_json = format!("{{\"tools\":\"{}\"}}", "schema-entry-".repeat(500));
        let json_resp = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(big_json.clone()))
            .unwrap();
        let compressed_resp = maybe_gzip_json_response(true, json_resp, 1024 * 1024).await;
        assert_eq!(
            compressed_resp
                .headers()
                .get(CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let body = axum::body::to_bytes(compressed_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        assert!(body.len() < big_json.len());
        let mut dec = GzDecoder::new(&body[..]);
        let mut plain = String::new();
        dec.read_to_string(&mut plain).unwrap();
        assert_eq!(plain, big_json);

        let sse_resp = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/event-stream")
            .body(Body::from(big_json.clone()))
            .unwrap();
        let untouched_sse = maybe_gzip_json_response(true, sse_resp, 1024 * 1024).await;
        assert!(untouched_sse.headers().get(CONTENT_ENCODING).is_none());

        let small_resp = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("{\"ok\":true}"))
            .unwrap();
        let untouched_small = maybe_gzip_json_response(true, small_resp, 1024 * 1024).await;
        assert!(untouched_small.headers().get(CONTENT_ENCODING).is_none());
    }
}
