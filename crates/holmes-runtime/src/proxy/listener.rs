//! Client socket handler, proxy authentication, rate pacing, and HTTP forward-proxy relay.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use holmes_kernel::{
    ActorRole, CaseOperationalState, DenialKind, EndpointSignal, ExecutionRecord, ExecutionStatus,
    RiskActionClass,
};
use reqwest::Method;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use uuid::Uuid;

use super::capture::{
    authorize_proxy_action, is_proxy_sensitive_auth_header, proxy_observation,
    read_chunked_request_body, record_proxy_execution_async, refuse_proxy_request,
    stamp_proxy_execution_attempt_with_hint, truncate_utf8_bytes, write_proxy_blocked_response,
    write_simple_response,
};
use super::mitm_tls::{
    connect_via_upstream_proxy, is_plaintext_only_http_scope_target, relay_tls_only_tunnel,
};
use super::{
    BODY_READ_TIMEOUT, HEADER_READ_TIMEOUT, MAX_PROXY_BODY_BYTES, MAX_PROXY_HEADER_BYTES,
    MAX_PROXY_RESPONSE_BYTES, ProxyState, UPSTREAM_CONNECT_TIMEOUT,
};
use crate::{Result, RuntimeEvent, now_ms};

fn check_proxy_auth_header(expected_token: &str, raw_header: Option<&str>) -> bool {
    let Some(hdr) = raw_header else {
        return false;
    };
    let Some(b64) = hdr
        .trim()
        .strip_prefix("Basic ")
        .or_else(|| hdr.trim().strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(creds) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let expected = format!("holmes:{expected_token}");
    creds == expected
}

/// Default maximum outbound request rate (requests/sec per remote origin) enforced on non-loopback
/// sandbox traffic traversing `EgressProxy` (`HOLMES_PROXY_MAX_RPS`, `0` = unlimited).
pub const DEFAULT_PROXY_MAX_RPS: u64 = 25;

/// True when `host` refers to a loopback address or `localhost` (`127.0.0.0/8`, `localhost`, `*.localhost`, `[::1]`).
/// Loopback targets are exempt from default outbound flood sleep pacing so local tests and synthetic
/// benchmarks execute at 0ms latency.
pub fn is_loopback_proxy_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }
    clean == "localhost"
        || clean.ends_with(".localhost")
        || clean == "127.0.0.1"
        || clean == "::1"
        || clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn configured_proxy_max_rps() -> Option<u64> {
    match std::env::var("HOLMES_PROXY_MAX_RPS") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Some(DEFAULT_PROXY_MAX_RPS);
            }
            if matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "0" | "off" | "none" | "false" | "unlimited"
            ) {
                return None;
            }
            match trimmed.parse::<u64>() {
                Ok(0) => None,
                Ok(v) => Some(v.clamp(1, 10_000)),
                Err(_) => Some(DEFAULT_PROXY_MAX_RPS),
            }
        }
        Err(_) => Some(DEFAULT_PROXY_MAX_RPS),
    }
}

/// Compute the effective minimum inter-request pacing duration for a remote origin in `EgressProxy`.
/// Loopback hosts (`127.0.0.1`, `localhost`, `[::1]`) skip default `max_rps` flood pacing, while
/// still honoring an explicit operator-configured `BoundaryPolicy.rate_limit_ms` (e.g. SSH tunnels).
pub fn compute_proxy_pacing_interval(
    host: &str,
    policy_rate_limit_ms: Option<u64>,
    max_rps: Option<u64>,
) -> Option<Duration> {
    let policy_dur = policy_rate_limit_ms
        .filter(|&m| m > 0)
        .map(Duration::from_millis);
    if is_loopback_proxy_host(host) {
        return policy_dur;
    }
    let flood_dur = max_rps
        .filter(|&r| r > 0)
        .map(|rps| Duration::from_micros((1_000_000 / rps.clamp(1, 10_000)).max(1)));
    match (policy_dur, flood_dur) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

async fn enforce_proxy_rate_limit(
    host_last_req: &Mutex<HashMap<String, Instant>>,
    origin_key: &str,
    host: &str,
    min_interval_ms: Option<u64>,
) {
    let Some(min_dur) =
        compute_proxy_pacing_interval(host, min_interval_ms, configured_proxy_max_rps())
    else {
        return;
    };
    let sleep_for = {
        let mut map = host_last_req.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(last) = map.get(origin_key) {
            let elapsed = now.saturating_duration_since(*last);
            if elapsed < min_dur {
                let wait = min_dur - elapsed;
                map.insert(origin_key.to_string(), now + wait);
                Some(wait)
            } else {
                map.insert(origin_key.to_string(), now);
                None
            }
        } else {
            map.insert(origin_key.to_string(), now);
            None
        }
    };
    if let Some(wait) = sleep_for {
        tokio::time::sleep(wait).await;
    }
}

async fn ensure_case_proxy_runnable(
    state: &ProxyState,
) -> std::result::Result<Arc<holmes_kernel::CaseState>, String> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        if !store.ledger_path().is_file() {
            return Err("Case ledger no longer exists".into());
        }
        let case = store
            .read_arc()
            .map_err(|e| format!("Case ledger unreadable: {e}"))?;
        if case.operational_state != CaseOperationalState::Active {
            return Err(format!(
                "Case '{}' is {:?}; execution blocked",
                case.case_id, case.operational_state
            ));
        }
        if let Some(max) = case.policy.max_executions
            && case.executions.len() as u64 >= max
        {
            return Err(format!(
                "Case execution budget ({max}) exhausted; execution blocked"
            ));
        }
        Ok(case)
    })
    .await
    .map_err(|e| format!("Case ledger check cancelled: {e}"))?
}

pub(super) async fn handle_client(
    conn_id: u64,
    mut client_stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<ProxyState>,
    pre_permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let header_end = match tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<Option<usize>, std::io::Error>(Some(pos + 4));
            }
            if buf.len() >= MAX_PROXY_HEADER_BYTES {
                return Ok(None);
            }
            let mut chunk = [0u8; 2048];
            let n = client_stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(Some(0));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    {
        Ok(Ok(Some(0))) => return Ok(()),
        Ok(Ok(Some(end))) => end,
        Ok(Ok(None)) => {
            write_simple_response(
                &mut client_stream,
                "431 Request Header Fields Too Large",
                "headers too large",
            )
            .await;
            return Ok(());
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            write_simple_response(
                &mut client_stream,
                "408 Request Timeout",
                "header read timed out",
            )
            .await;
            return Ok(());
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(());
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method_str), Some(target_raw)) = (parts.next(), parts.next()) else {
        write_simple_response(
            &mut client_stream,
            "400 Bad Request",
            "malformed request line",
        )
        .await;
        return Ok(());
    };

    let mut req_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            req_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let find_header = |name: &str| -> Option<&str> {
        req_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };

    // Enforce per-Case proxy token BEFORE acquiring one of the 64 tunnel slots (`#70.3`).
    if !peer_addr.ip().is_loopback()
        && let Some(ref tok) = state.auth_token
        && !check_proxy_auth_header(tok, find_header("proxy-authorization"))
    {
        let body = "proxy authentication required";
        let resp = format!(
            "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"holmes-egress\"\r\nX-Holmes-Proxy-Error: 1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = client_stream.write_all(resp.as_bytes()).await;
        return Ok(());
    }

    let Ok(_permit) = Arc::clone(&state.conn_sem).try_acquire_owned() else {
        write_simple_response(
            &mut client_stream,
            "503 Service Unavailable",
            "egress proxy connection limit reached",
        )
        .await;
        return Ok(());
    };
    drop(pre_permit);

    let case = match ensure_case_proxy_runnable(&state).await {
        Ok(c) => c,
        Err(_msg) => {
            write_proxy_blocked_response(&mut client_stream).await;
            return Ok(());
        }
    };

    // 1. HTTPS CONNECT tunnel handling.
    if method_str.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = if let Some(rest) = target_raw.strip_prefix('[')
            && let Some((ipv6, after)) = rest.split_once(']')
        {
            let p = after
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(443);
            (ipv6, p)
        } else {
            match target_raw.rsplit_once(':') {
                Some((h, p)) => (h.trim_matches(['[', ']']), p.parse::<u16>().unwrap_or(443)),
                None => (target_raw, 443),
            }
        };
        if let Ok(mut g) = state.active_conns.lock()
            && let Some(entry) = g.get_mut(&conn_id)
        {
            entry.0 = Some(host.to_ascii_lowercase());
        }
        if let Some(rule) = case.policy.denies_host(host) {
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "proxy_connect",
                format!("{host}:{port}"),
                format!("CONNECT {host}:{port}"),
                now_ms(),
                &format!("blocked by operator ban `{}`", rule.label),
                None,
                DenialKind::HardDenyRule,
            )
            .await;
            return Ok(());
        }
        if let Some(hold) = case.policy.holds_host(host) {
            let err = crate::broker::pending_chat_hold_error(hold);
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "proxy_connect",
                format!("{host}:{port}"),
                format!("CONNECT {host}:{port}"),
                now_ms(),
                &err.to_string(),
                None,
                DenialKind::PendingChatHold,
            )
            .await;
            return Ok(());
        }
        let in_scope = case.is_network_in_scope(host, Some(port));
        // Block raw `CONNECT` tunnels to targets authorized exclusively as plaintext `http://`
        // (`#73`): sandboxed scripts must use HTTP forward-proxy requests so path-level operator
        // bans, SMS flood guards, and mutating-method approvals are enforced on every request.
        if in_scope && is_plaintext_only_http_scope_target(&case, host, port) {
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
                "proxy_connect",
                format!("{host}:{port}"),
                format!("CONNECT {host}:{port}"),
                now_ms(),
                "CONNECT tunnel denied for plaintext http:// target; send HTTP proxy requests instead",
                None,
                DenialKind::RiskGateDenied,
            )
            .await;
            return Ok(());
        }
        let class = if in_scope {
            RiskActionClass::NetworkRead
        } else if case.policy.is_osint_host(host) {
            RiskActionClass::OsintQuery
        } else {
            RiskActionClass::OutOfScopeEgress
        };
        let pattern = format!("CONNECT {host}:{port}");
        let tier = case.evaluate_risk(class, Some(&pattern));
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let started_at_ms = now_ms();

        if !authorize_proxy_action(
            &state,
            &exec_id,
            class,
            Some(format!("{host}:{port}")),
            &pattern,
            tier,
        )
        .await
        {
            let kind = if class == RiskActionClass::OutOfScopeEgress {
                DenialKind::OutOfScope
            } else {
                DenialKind::RiskGateDenied
            };
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &exec_id,
                "proxy_connect",
                format!("{host}:{port}"),
                pattern,
                started_at_ms,
                "blocked by boundary policy",
                None,
                kind,
            )
            .await;
            return Ok(());
        }

        // Re-read fresh Case state after approval wait (#53.6).
        let case = match ensure_case_proxy_runnable(&state).await {
            Ok(c) => c,
            Err(_) => {
                write_proxy_blocked_response(&mut client_stream).await;
                return Ok(());
            }
        };
        if let Some(rule) = case.policy.denies_host(host) {
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &exec_id,
                "proxy_connect",
                format!("{host}:{port}"),
                pattern,
                started_at_ms,
                &format!("blocked by operator ban `{}`", rule.label),
                None,
                DenialKind::HardDenyRule,
            )
            .await;
            return Ok(());
        }
        if let Some(hold) = case.policy.holds_host(host) {
            let err = crate::broker::pending_chat_hold_error(hold);
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &exec_id,
                "proxy_connect",
                format!("{host}:{port}"),
                pattern,
                started_at_ms,
                &err.to_string(),
                None,
                DenialKind::PendingChatHold,
            )
            .await;
            return Ok(());
        }
        if !case.is_network_in_scope(host, Some(port)) && !case.policy.is_osint_host(host) {
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &exec_id,
                "proxy_connect",
                format!("{host}:{port}"),
                pattern,
                started_at_ms,
                "target removed from scope while awaiting approval",
                None,
                DenialKind::OutOfScope,
            )
            .await;
            return Ok(());
        }

        let upstream_cfg_opt =
            match crate::broker::RuntimeBroker::resolve_upstream_proxy_config_checked(
                &case,
                Some(&state.global_proxy),
            ) {
                Ok(cfg_opt) => cfg_opt.filter(|cfg| !cfg.should_bypass_host(host)),
                Err(err) => {
                    write_simple_response(
                        &mut client_stream,
                        "502 Bad Gateway",
                        &format!("upstream proxy invalid: {err}"),
                    )
                    .await;
                    return Ok(());
                }
            };

        let pinned_addrs = match crate::broker::resolve_and_validate_target_addrs_with_proxy(
            &case,
            host,
            port,
            &state.dns_overrides,
            upstream_cfg_opt.as_ref(),
        )
        .await
        {
            Ok(addrs) => addrs,
            Err(crate::RuntimeError::Denied(msg)) => {
                refuse_proxy_request(
                    &state,
                    &mut client_stream,
                    &exec_id,
                    "proxy_connect",
                    format!("{host}:{port}"),
                    pattern,
                    started_at_ms,
                    &msg,
                    None,
                    DenialKind::RiskGateDenied,
                )
                .await;
                return Ok(());
            }
            Err(err) => {
                write_simple_response(&mut client_stream, "502 Bad Gateway", &err.to_string())
                    .await;
                return Ok(());
            }
        };

        let connect_origin_key = format!("https://{}:{port}", host.trim().to_ascii_lowercase());
        enforce_proxy_rate_limit(
            &state.host_last_req,
            &connect_origin_key,
            host,
            case.policy.rate_limit_ms,
        )
        .await;

        if let Some(ref up_cfg) = upstream_cfg_opt {
            if let Err(err_msg) = connect_via_upstream_proxy(
                &state,
                &exec_id,
                started_at_ms,
                &mut client_stream,
                up_cfg,
                host,
                port,
                &pinned_addrs,
            )
            .await
            {
                write_simple_response(&mut client_stream, "502 Bad Gateway", &err_msg).await;
            }
            return Ok(());
        }

        let connect_res = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            TcpStream::connect(&pinned_addrs[..]),
        )
        .await;
        match connect_res {
            Ok(Ok(mut upstream)) => {
                client_stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let _ = relay_tls_only_tunnel(
                    &state,
                    &exec_id,
                    host,
                    port,
                    started_at_ms,
                    &mut client_stream,
                    &mut upstream,
                )
                .await;
            }
            Ok(Err(err)) => {
                write_simple_response(&mut client_stream, "502 Bad Gateway", &err.to_string())
                    .await;
            }
            Err(_) => {
                write_simple_response(
                    &mut client_stream,
                    "504 Gateway Timeout",
                    "upstream connect timed out",
                )
                .await;
            }
        }
        return Ok(());
    }

    // 2. Plain HTTP forward proxy request (supports Content-Length and Transfer-Encoding: chunked).
    let is_chunked = req_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let req_body = if is_chunked {
        match tokio::time::timeout(
            BODY_READ_TIMEOUT,
            read_chunked_request_body(&mut client_stream, &mut buf, header_end),
        )
        .await
        {
            Ok(Ok(Some(decoded))) => decoded,
            Ok(Ok(None)) => {
                write_simple_response(
                    &mut client_stream,
                    "413 Payload Too Large",
                    "chunked body too large",
                )
                .await;
                return Ok(());
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                write_simple_response(
                    &mut client_stream,
                    "408 Request Timeout",
                    "chunked body read timed out",
                )
                .await;
                return Ok(());
            }
        }
    } else {
        let content_length: usize = find_header("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if content_length > MAX_PROXY_BODY_BYTES {
            write_simple_response(
                &mut client_stream,
                "413 Payload Too Large",
                "body too large",
            )
            .await;
            return Ok(());
        }
        if buf.len() - header_end < content_length {
            let read_more = tokio::time::timeout(BODY_READ_TIMEOUT, async {
                while buf.len() - header_end < content_length {
                    let mut chunk = [0u8; 4096];
                    let n = client_stream.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Ok::<(), std::io::Error>(())
            })
            .await;
            match read_more {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => {
                    write_simple_response(
                        &mut client_stream,
                        "408 Request Timeout",
                        "request body read timed out",
                    )
                    .await;
                    return Ok(());
                }
            }
        }
        let body_end = (header_end + content_length).min(buf.len());
        buf[header_end..body_end].to_vec()
    };

    let url_str = if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
        target_raw.to_string()
    } else if let Some(host) = find_header("host") {
        format!("http://{host}{target_raw}")
    } else {
        write_simple_response(&mut client_stream, "400 Bad Request", "missing host").await;
        return Ok(());
    };

    let Ok(parsed) = Url::parse(&url_str) else {
        write_simple_response(&mut client_stream, "400 Bad Request", "invalid URL").await;
        return Ok(());
    };
    let Some(host_str) = parsed.host_str() else {
        write_simple_response(&mut client_stream, "400 Bad Request", "missing host").await;
        return Ok(());
    };
    let host = host_str.to_string();
    let port = parsed.port_or_known_default();
    let canonical_url = parsed.as_str().to_string();
    let method_upper = method_str.to_ascii_uppercase();
    let pattern_key = format!("{method_upper} {canonical_url}");
    let body_text_preview = String::from_utf8_lossy(&req_body);
    let req_body_preview_16k: Option<String> =
        (!req_body.is_empty()).then(|| truncate_utf8_bytes(&req_body, 16 * 1024));

    // Operator bans & pending holds bind on proxied traffic exactly like on native `http_request`.
    if let Some(rule) = case.policy.denied_by(&host, parsed.path()) {
        let refused_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &refused_id,
            "proxy_http",
            host,
            pattern_key,
            now_ms(),
            &format!("blocked by operator ban `{}`", rule.label),
            proxy_observation(
                Some(&case),
                &refused_id,
                &method_upper,
                &parsed,
                &req_headers,
                req_body_preview_16k.as_deref(),
                None,
                EndpointSignal::Denied,
                None,
                0,
                &[],
                None,
                false,
            ),
            DenialKind::HardDenyRule,
        )
        .await;
        return Ok(());
    }
    if let Some(hold) = case.policy.held_by(&host, parsed.path()) {
        let refused_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let err = crate::broker::pending_chat_hold_error(hold);
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &refused_id,
            "proxy_http",
            host,
            pattern_key,
            now_ms(),
            &err.to_string(),
            proxy_observation(
                Some(&case),
                &refused_id,
                &method_upper,
                &parsed,
                &req_headers,
                req_body_preview_16k.as_deref(),
                None,
                EndpointSignal::Denied,
                None,
                0,
                &[],
                None,
                false,
            ),
            DenialKind::PendingChatHold,
        )
        .await;
        return Ok(());
    }

    let (in_scope, _is_osint, is_sms_endpoint, class) = crate::broker::classify_http_action(
        &case,
        &host,
        port,
        parsed.path(),
        parsed.query().unwrap_or(""),
        &method_upper,
    );

    // Real-phone SMS flood guard check BEFORE risk gate (#38.1, #39).
    let pending_sms_key = match crate::broker::check_sms_flood_guard(
        state.store.directory(),
        &state.sms_dispatches,
        in_scope,
        is_sms_endpoint,
        &parsed,
        Some(body_text_preview.as_ref()),
    ) {
        Ok(k) => k,
        Err(err) => {
            let refused_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &refused_id,
                "proxy_http",
                host,
                pattern_key,
                now_ms(),
                &err.to_string(),
                proxy_observation(
                    Some(&case),
                    &refused_id,
                    &method_upper,
                    &parsed,
                    &req_headers,
                    req_body_preview_16k.as_deref(),
                    None,
                    EndpointSignal::Denied,
                    None,
                    0,
                    &[],
                    None,
                    false,
                ),
                DenialKind::RiskGateDenied,
            )
            .await;
            return Ok(());
        }
    };

    let tier = case.evaluate_risk(class, Some(&pattern_key));
    let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let started_at_ms = now_ms();

    if !authorize_proxy_action(
        &state,
        &exec_id,
        class,
        Some(host.clone()),
        &pattern_key,
        tier,
    )
    .await
    {
        let kind = if class == RiskActionClass::OutOfScopeEgress {
            DenialKind::OutOfScope
        } else {
            DenialKind::RiskGateDenied
        };
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &exec_id,
            "proxy_http",
            host,
            pattern_key,
            started_at_ms,
            "blocked by boundary policy",
            proxy_observation(
                Some(&case),
                &exec_id,
                &method_upper,
                &parsed,
                &req_headers,
                req_body_preview_16k.as_deref(),
                None,
                EndpointSignal::Denied,
                None,
                0,
                &[],
                None,
                false,
            ),
            kind,
        )
        .await;
        return Ok(());
    }

    // Re-read fresh Case state after approval wait (#53.6).
    let case = match ensure_case_proxy_runnable(&state).await {
        Ok(c) => c,
        Err(msg) => {
            let kind = if msg.contains("execution budget") {
                DenialKind::RiskGateDenied
            } else {
                DenialKind::CaseNotRunnable
            };
            let fallback_case = state.store.read_arc().ok();
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &exec_id,
                "proxy_http",
                host,
                pattern_key,
                started_at_ms,
                &msg,
                proxy_observation(
                    fallback_case.as_deref(),
                    &exec_id,
                    &method_upper,
                    &parsed,
                    &req_headers,
                    req_body_preview_16k.as_deref(),
                    None,
                    EndpointSignal::Denied,
                    None,
                    0,
                    &[],
                    None,
                    false,
                ),
                kind,
            )
            .await;
            return Ok(());
        }
    };
    if let Some(rule) = case.policy.denied_by(&host, parsed.path()) {
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &exec_id,
            "proxy_http",
            host,
            pattern_key,
            started_at_ms,
            &format!("blocked by operator ban `{}`", rule.label),
            proxy_observation(
                Some(&case),
                &exec_id,
                &method_upper,
                &parsed,
                &req_headers,
                req_body_preview_16k.as_deref(),
                None,
                EndpointSignal::Denied,
                None,
                0,
                &[],
                None,
                false,
            ),
            DenialKind::HardDenyRule,
        )
        .await;
        return Ok(());
    }
    if let Some(hold) = case.policy.held_by(&host, parsed.path()) {
        let err = crate::broker::pending_chat_hold_error(hold);
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &exec_id,
            "proxy_http",
            host,
            pattern_key,
            started_at_ms,
            &err.to_string(),
            proxy_observation(
                Some(&case),
                &exec_id,
                &method_upper,
                &parsed,
                &req_headers,
                req_body_preview_16k.as_deref(),
                None,
                EndpointSignal::Denied,
                None,
                0,
                &[],
                None,
                false,
            ),
            DenialKind::PendingChatHold,
        )
        .await;
        return Ok(());
    }
    if !case.is_network_in_scope(&host, port) && !case.policy.is_osint_host(&host) {
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &exec_id,
            "proxy_http",
            host,
            pattern_key,
            started_at_ms,
            "target removed from scope while awaiting approval",
            proxy_observation(
                Some(&case),
                &exec_id,
                &method_upper,
                &parsed,
                &req_headers,
                req_body_preview_16k.as_deref(),
                None,
                EndpointSignal::Denied,
                None,
                0,
                &[],
                None,
                false,
            ),
            DenialKind::OutOfScope,
        )
        .await;
        return Ok(());
    }

    let Ok(method) = Method::from_bytes(method_upper.as_bytes()) else {
        write_simple_response(&mut client_stream, "400 Bad Request", "invalid method").await;
        return Ok(());
    };
    let up_cfg_opt = match crate::broker::RuntimeBroker::resolve_upstream_proxy_config_checked(
        &case,
        Some(&state.global_proxy),
    ) {
        Ok(cfg_opt) => cfg_opt.filter(|cfg| !cfg.should_bypass_host(&host)),
        Err(err) => {
            write_simple_response(
                &mut client_stream,
                "502 Bad Gateway",
                &format!("upstream proxy invalid: {err}"),
            )
            .await;
            return Ok(());
        }
    };

    let target_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let pinned_addrs = match crate::broker::resolve_and_validate_target_addrs_with_proxy(
        &case,
        &host,
        target_port,
        &state.dns_overrides,
        up_cfg_opt.as_ref(),
    )
    .await
    {
        Ok(addrs) => addrs,
        Err(crate::RuntimeError::Denied(msg)) => {
            refuse_proxy_request(
                &state,
                &mut client_stream,
                &exec_id,
                "proxy_http",
                host,
                pattern_key,
                started_at_ms,
                &msg,
                proxy_observation(
                    Some(&case),
                    &exec_id,
                    &method_upper,
                    &parsed,
                    &req_headers,
                    req_body_preview_16k.as_deref(),
                    None,
                    EndpointSignal::Denied,
                    None,
                    0,
                    &[],
                    None,
                    false,
                ),
                DenialKind::RiskGateDenied,
            )
            .await;
            return Ok(());
        }
        Err(err) => {
            write_simple_response(&mut client_stream, "502 Bad Gateway", &err.to_string()).await;
            return Ok(());
        }
    };

    let forward_client = if let Some(ref up_cfg) = up_cfg_opt {
        let cache_key = format!(
            "{:?}|{}",
            up_cfg.to_proxy_url(),
            serde_json::to_string(up_cfg).unwrap_or_default()
        );
        let cached = state
            .upstream_clients
            .lock()
            .ok()
            .and_then(|g| g.get(&cache_key).cloned());
        if let Some(c) = cached {
            c
        } else {
            let px = match crate::broker::RuntimeBroker::build_reqwest_proxy_from_config(up_cfg) {
                Ok(p) => p,
                Err(err) => {
                    write_simple_response(
                        &mut client_stream,
                        "502 Bad Gateway",
                        &format!("upstream proxy build error: {err}"),
                    )
                    .await;
                    return Ok(());
                }
            };
            match reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(up_cfg.tls_insecure)
                .proxy(px)
                .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
                .timeout(Duration::from_secs(30))
                .build()
            {
                Ok(c) => {
                    if let Ok(mut g) = state.upstream_clients.lock() {
                        g.insert(cache_key, c.clone());
                    }
                    c
                }
                Err(err) => {
                    write_simple_response(
                        &mut client_stream,
                        "502 Bad Gateway",
                        &format!("upstream proxy client error: {err}"),
                    )
                    .await;
                    return Ok(());
                }
            }
        }
    } else if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok() || pinned_addrs.is_empty() {
        state.client.clone()
    } else {
        match reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .resolve_to_addrs(host.trim_matches(['[', ']']), &pinned_addrs)
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .timeout(Duration::from_secs(30))
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                write_simple_response(
                    &mut client_stream,
                    "502 Bad Gateway",
                    &format!("pinned client build error: {err}"),
                )
                .await;
                return Ok(());
            }
        }
    };

    // Commit SMS quota ONLY after all risk/scope/DNS gates pass (#39).
    if let Some(ref sms_key) = pending_sms_key
        && let Err(err) = crate::broker::commit_sms_dispatch(
            state.store.directory(),
            &state.sms_dispatches,
            sms_key,
            parsed.path(),
        )
    {
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &exec_id,
            "proxy_http",
            host,
            pattern_key,
            started_at_ms,
            &err.to_string(),
            proxy_observation(
                Some(&case),
                &exec_id,
                &method_upper,
                &parsed,
                &req_headers,
                req_body_preview_16k.as_deref(),
                None,
                EndpointSignal::Denied,
                None,
                0,
                &[],
                None,
                false,
            ),
            DenialKind::RiskGateDenied,
        )
        .await;
        return Ok(());
    }

    // Plaintext HTTP forwarding (`v4.6.3` `BP4`): share `AmbientWirePipeline` with `RuntimeBroker`
    // (normalizes missing/default CLI `User-Agent`, preserves explicit custom and empty `User-Agent: ""`,
    // and layers only safe `AmbientPerimeter` contracts and `OriginTransportProfile` settings).
    // Note: `HTTPS CONNECT` tunnels (`mitm_tls.rs`) and raw TCP remain opaque passthrough.
    let (ambient_pacing_ms, pending_proxy_receipts) =
        crate::broker::ambient_wire::apply_ambient_layer_to_proxy_headers(
            &case,
            &parsed,
            &mut req_headers,
        );

    let http_origin_key = parsed.origin().ascii_serialization();
    enforce_proxy_rate_limit(
        &state.host_last_req,
        &http_origin_key,
        &host,
        ambient_pacing_ms.or(case.policy.rate_limit_ms),
    )
    .await;

    let mut outbound = forward_client.request(method, canonical_url.clone());
    for (k, v) in &req_headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-connection"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "keep-alive"
                | "proxy-authorization"
        ) {
            continue;
        }
        outbound = outbound.header(k.as_str(), v.as_str());
    }
    if !req_body.is_empty() {
        outbound = outbound.body(req_body.clone());
    }

    match outbound.send().await {
        Ok(resp) => {
            let status = resp.status();
            let resp_headers_list: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            let set_cookies: Vec<String> = resp_headers_list
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.clone())
                .collect();
            let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in &resp_headers_list {
                resp_headers
                    .entry(k.clone())
                    .and_modify(|existing| {
                        existing.push('\n');
                        existing.push_str(v);
                    })
                    .or_insert_with(|| v.clone());
            }
            let (resp_bytes, total_body_len, _truncated) =
                match crate::broker::read_bounded_response_body(resp, MAX_PROXY_RESPONSE_BYTES)
                    .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        record_proxy_execution_async(
                            &state.store,
                            ExecutionRecord {
                                id: exec_id.clone(),
                                actor: ActorRole::Runtime,
                                actor_id: "egress-proxy".into(),
                                tool: "proxy_http".into(),
                                target: Some(host),
                                args_preview: pattern_key,
                                status: ExecutionStatus::Failed,
                                exit_code: None,
                                artifact_hashes: BTreeSet::new(),
                                started_at_ms,
                                finished_at_ms: Some(now_ms()),
                                intent_id: None,
                                error: Some(format!("upstream response body error: {err}")),
                                endpoint: proxy_observation(
                                    Some(&case),
                                    &exec_id,
                                    &method_upper,
                                    &parsed,
                                    &req_headers,
                                    req_body_preview_16k.as_deref(),
                                    None,
                                    EndpointSignal::TransportError,
                                    None,
                                    0,
                                    &[],
                                    None,
                                    true,
                                ),
                                intel_usage: None,
                                denial_kind: None,
                                attempt_id: None,
                                capability_receipts: Vec::new(),
                            },
                        )
                        .await;
                        write_simple_response(
                            &mut client_stream,
                            "502 Bad Gateway",
                            &format!("upstream response body error: {err}"),
                        )
                        .await;
                        return Ok(());
                    }
                };

            if !state.store.directory().join("events.jsonl").is_file() {
                return Ok(());
            }

            let mut req_headers_map: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in &req_headers {
                let lc = k.trim().to_ascii_lowercase();
                if lc.is_empty() || lc == "proxy-connection" {
                    continue;
                }
                if is_proxy_sensitive_auth_header(&lc) {
                    req_headers_map.insert(lc, "<redacted>".into());
                } else {
                    req_headers_map
                        .entry(lc)
                        .and_modify(|existing| {
                            existing.push('\n');
                            existing.push_str(v);
                        })
                        .or_insert_with(|| v.clone());
                }
            }
            let req_body_json = if req_body.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::String(truncate_utf8_bytes(&req_body, 65_536))
            };
            let is_binary_resp = crate::broker::detect_binary_response(&resp_headers, &resp_bytes);
            let resp_body_full = if is_binary_resp {
                format!(
                    "[BINARY RESPONSE: {} bytes, content-type={}; raw bytes preserved in artifact — use shell_exec/curl to download to workspace for binary analysis]",
                    total_body_len,
                    resp_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.as_str())
                        .unwrap_or("unknown")
                )
            } else {
                let clean_bytes = resp_bytes
                    .strip_prefix(&[0xEF, 0xBB, 0xBF])
                    .unwrap_or(&resp_bytes);
                String::from_utf8_lossy(&clean_bytes[..clean_bytes.len().min(262_144)]).into_owned()
            };
            let capture = serde_json::json!({
                "request": {
                    "method": method_upper,
                    "url": canonical_url,
                    "headers": req_headers_map,
                    "body": req_body_json,
                },
                "response": {
                    "status": status.as_u16(),
                    "headers": resp_headers,
                    "set_cookies": set_cookies,
                    "is_binary": is_binary_resp,
                    "body_len": total_body_len,
                    "body": resp_body_full,
                }
            });
            let cap_bytes = serde_json::to_vec_pretty(&capture).unwrap_or_default();
            let store_for_cap = state.store.clone();
            let events_for_cap = state.events.clone();
            let case_id_for_cap = case.case_id.clone();
            let exec_id_for_cap = exec_id.clone();
            let method_for_cap = method_upper.clone();
            let url_for_cap = canonical_url.clone();
            let parsed_for_cap = parsed.clone();
            let req_headers_for_cap = req_headers.clone();
            let req_body_preview_for_cap = req_body_preview_16k.clone();
            let resp_headers_for_cap = resp_headers.clone();
            let set_cookies_for_cap = set_cookies.clone();
            let preview_slice: String = resp_body_full.chars().take(16_000).collect();
            let resp_bytes_for_cap = resp_bytes.clone();
            let status_u16 = status.as_u16();
            let task_attempt_hint = crate::broker::current_active_attempt_id();
            let pending_proxy_receipts_for_cap = pending_proxy_receipts.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if !store_for_cap.directory().join("events.jsonl").is_file() {
                    return;
                }
                let mut art_hashes = BTreeSet::new();
                let mut telemetry = crate::telemetry::HttpTelemetryOutcome::default();
                let mut cap_hash: Option<String> = None;
                if let Ok(meta) = store_for_cap.store_artifact(
                    ActorRole::Runtime,
                    "egress-proxy",
                    "application/vnd.holmes.http+json",
                    format!("{method_for_cap} {}", parsed_for_cap.path()),
                    &cap_bytes,
                ) {
                    telemetry = crate::telemetry::harvest_http_telemetry(
                        &store_for_cap,
                        ActorRole::Runtime,
                        "egress-proxy",
                        &method_for_cap,
                        &url_for_cap,
                        status_u16,
                        &resp_headers_for_cap,
                        &set_cookies_for_cap,
                        &preview_slice,
                        Some(&meta.hash),
                    );
                    art_hashes.insert(meta.hash.clone());
                    cap_hash = Some(meta.hash.clone());
                    let _ = events_for_cap.send(RuntimeEvent::TrafficCaptured {
                        case_id: case_id_for_cap,
                        execution_id: exec_id_for_cap.clone(),
                        method: method_for_cap.clone(),
                        url: url_for_cap,
                        status: status_u16,
                        artifact_hash: meta.hash,
                    });
                }
                let latest_state = store_for_cap.read_arc().ok();
                let hard_soft_404 = !is_binary_resp
                    && latest_state.as_ref().is_some_and(|st| {
                        let orig = holmes_kernel::normalize_web_origin_url(parsed_for_cap.as_str())
                            .unwrap_or_else(|| parsed_for_cap.origin().ascii_serialization());
                        crate::telemetry::is_calibrated_hard_spa_soft_404(
                            st,
                            &orig,
                            status_u16,
                            parsed_for_cap.path(),
                            &resp_headers_for_cap,
                            &resp_bytes_for_cap,
                        )
                    });
                let proxy_signal = EndpointSignal::classify(
                    Some(status_u16),
                    telemetry.waf_warning.is_some(),
                    hard_soft_404,
                );
                let proxy_explicit_ban = crate::broker::ambient_wire::detect_explicit_ban_signature(
                    Some(status_u16),
                    &resp_headers_for_cap,
                    if is_binary_resp {
                        &[]
                    } else {
                        &resp_bytes_for_cap
                    },
                );
                let mut proxy_ep = proxy_observation(
                    latest_state.as_deref(),
                    &exec_id_for_cap,
                    &method_for_cap,
                    &parsed_for_cap,
                    &req_headers_for_cap,
                    req_body_preview_for_cap.as_deref(),
                    Some(status_u16),
                    proxy_signal,
                    resp_headers_for_cap
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.chars().take(128).collect()),
                    total_body_len as u64,
                    if is_binary_resp {
                        &[]
                    } else {
                        &resp_bytes_for_cap
                    },
                    cap_hash,
                    true,
                );
                if let Some(ref mut ep) = proxy_ep {
                    ep.explicit_ban_signature = proxy_explicit_ban;
                }
                let mut rec = ExecutionRecord {
                    id: exec_id_for_cap.clone(),
                    actor: ActorRole::Runtime,
                    actor_id: "egress-proxy".into(),
                    tool: "proxy_http".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Succeeded,
                    exit_code: Some(status_u16 as i32),
                    artifact_hashes: art_hashes,
                    started_at_ms,
                    finished_at_ms: Some(now_ms()),
                    intent_id: None,
                    error: None,
                    endpoint: proxy_ep,
                    intel_usage: None,
                    denial_kind: None,
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                };
                stamp_proxy_execution_attempt_with_hint(
                    &store_for_cap,
                    task_attempt_hint,
                    &mut rec,
                );
                rec.capability_receipts = crate::broker::ambient_wire::finalize_capability_receipts(
                    &pending_proxy_receipts_for_cap,
                    &exec_id_for_cap,
                    rec.attempt_id.as_deref(),
                    crate::broker::ambient_wire::ReceiptExecOutcome::Response {
                        status: status_u16,
                        signal: proxy_signal,
                        explicit_ban: proxy_explicit_ban,
                    },
                );
                let _ = store_for_cap.record_execution(rec);
            })
            .await;

            let no_body = matches!(status.as_u16(), 204 | 304) || method_upper == "HEAD";
            let mut raw_resp = if no_body {
                format!(
                    "HTTP/1.1 {} {}\r\nConnection: close\r\n",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("OK"),
                )
            } else {
                format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    status.as_u16(),
                    status.canonical_reason().unwrap_or("OK"),
                    resp_bytes.len()
                )
            };
            for (k, v) in &resp_headers_list {
                let lower = k.to_ascii_lowercase();
                if matches!(lower.as_str(), "transfer-encoding" | "connection")
                    || (!no_body && lower == "content-length")
                {
                    continue;
                }
                raw_resp.push_str(&format!("{k}: {v}\r\n"));
            }
            raw_resp.push_str("\r\n");
            let _ = client_stream.write_all(raw_resp.as_bytes()).await;
            if !no_body {
                let _ = client_stream.write_all(&resp_bytes).await;
            }
        }
        Err(err) => {
            record_proxy_execution_async(
                &state.store,
                ExecutionRecord {
                    id: exec_id.clone(),
                    actor: ActorRole::Runtime,
                    actor_id: "egress-proxy".into(),
                    tool: "proxy_http".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Failed,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms,
                    finished_at_ms: Some(now_ms()),
                    intent_id: None,
                    error: Some(err.to_string()),
                    endpoint: proxy_observation(
                        Some(&case),
                        &exec_id,
                        &method_upper,
                        &parsed,
                        &req_headers,
                        req_body_preview_16k.as_deref(),
                        None,
                        EndpointSignal::TransportError,
                        None,
                        0,
                        &[],
                        None,
                        false,
                    ),
                    intel_usage: None,
                    denial_kind: None,
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                },
            )
            .await;
            write_simple_response(&mut client_stream, "502 Bad Gateway", &err.to_string()).await;
        }
    }
    Ok(())
}
