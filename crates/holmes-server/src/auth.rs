//! Constant-time operator authentication and hardened HTTP security headers.

use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::AppState;

/// Generate a 256-bit cryptographically random operator bearer token (64 hex chars).
pub fn generate_operator_token() -> String {
    let mut bytes = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let a = uuid::Uuid::new_v4();
    let b = uuid::Uuid::new_v4();
    format!("{}{}", a.simple(), b.simple())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

pub async fn require_operator_auth(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let supplied = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    match supplied {
        Some(tok) if constant_time_eq(tok.as_bytes(), state.operator_token.as_bytes()) => {
            next.run(req).await
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"Holmes v4\"")],
            "Unauthorized: valid operator Bearer token required",
        )
            .into_response(),
    }
}

pub fn parse_host_header(raw: &str) -> Option<(&str, Option<u16>)> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'/' || b == b'@')
    {
        return None;
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &raw[..=end + 1];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    match raw.split_once(':') {
        None => Some((raw, None)),
        Some((host, port_str)) => {
            if port_str.contains(':') {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some((host, Some(port)))
        }
    }
}

/// `Host` header allowlist blocking DNS Rebinding attacks on loopback binds while permitting
/// explicit operator non-loopback binds (`--host 0.0.0.0` or interface IP) on the bound port.
pub async fn verify_host_header(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let valid = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_host_header)
        .is_some_and(|(host, port)| {
            let is_loopback =
                host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]";
            let host_allowed = match state.bound_host {
                Some(bind_ip) if bind_ip.is_unspecified() => !host.is_empty(),
                Some(bind_ip) if !bind_ip.is_loopback() => {
                    let unbracketed = host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(host);
                    is_loopback || unbracketed.parse::<std::net::IpAddr>().ok() == Some(bind_ip)
                }
                _ => is_loopback,
            };
            if !host_allowed {
                return false;
            }
            match state.bound_port {
                Some(80) => matches!(port, None | Some(80)),
                Some(expected) => port == Some(expected),
                None => true,
            }
        });

    if valid {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            "Forbidden: invalid Host header (loopback DNS rebinding protection)",
        )
            .into_response()
    }
}

pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    resp
}
