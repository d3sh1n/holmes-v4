//! Transparent per-Case loopback HTTP & HTTPS-CONNECT Egress Proxy.
//!
//! Enforces `BoundaryPolicy` at the network boundary for any tool or script
//! running inside the Case sandbox (`HTTP_PROXY` / `HTTPS_PROXY`):
//! - Out-of-scope hosts are blocked immediately with `403 Forbidden` and logged.
//! - Mutating methods (`POST/PUT/PATCH/DELETE`) hit `ApprovalHub` when policy
//!   requires `Approve`, pausing the live connection until resolved.
//! - Every plain HTTP exchange is captured as an immutable BLAKE3 artifact
//!   (`application/vnd.holmes.http+json`) and pushed over `RuntimeEvent::TrafficCaptured`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use holmes_kernel::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, CaseStore, EndpointObservation,
    EndpointSignal, ExecutionRecord, ExecutionStatus, RiskActionClass, RiskTier,
    endpoint_path_template, endpoint_vector,
};
use reqwest::Method;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;

use crate::approval::ApprovalHub;
use crate::{Result, RuntimeEvent, now_ms};

const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
const MAX_PROXY_BODY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);

pub struct EgressProxy {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl EgressProxy {
    pub async fn start(
        store: CaseStore,
        approvals: ApprovalHub,
        events: broadcast::Sender<RuntimeEvent>,
    ) -> Result<Self> {
        Self::start_with_bind(store, approvals, events, false).await
    }

    /// Start the transparent egress proxy. When `allow_docker_bridge` is true (used ONLY for
    /// `SandboxMode::Docker { network_enabled: true }`), binds on `0.0.0.0:0` so Linux containers
    /// reaching `host.docker.internal:<port>` over the Docker bridge can connect; otherwise binds
    /// strictly to loopback `127.0.0.1:0`. Every connection still passes full `BoundaryPolicy` gating.
    pub async fn start_with_bind(
        store: CaseStore,
        approvals: ApprovalHub,
        events: broadcast::Sender<RuntimeEvent>,
        allow_docker_bridge: bool,
    ) -> Result<Self> {
        let bind_addr = if allow_docker_bridge {
            "0.0.0.0:0"
        } else {
            "127.0.0.1:0"
        };
        let listener = TcpListener::bind(bind_addr).await?;
        let mut addr = listener.local_addr()?;
        if addr.ip().is_unspecified() {
            addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .build()?;
        let shared = Arc::new(ProxyState {
            store,
            approvals,
            events,
            client,
        });
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&shared);
                tokio::spawn(async move {
                    let _ = handle_client(stream, st).await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct ProxyState {
    store: CaseStore,
    approvals: ApprovalHub,
    events: broadcast::Sender<RuntimeEvent>,
    client: reqwest::Client,
}

async fn handle_client(mut client_stream: TcpStream, state: Arc<ProxyState>) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_PROXY_HEADER_BYTES {
            write_simple_response(
                &mut client_stream,
                "431 Request Header Fields Too Large",
                "headers too large",
            )
            .await;
            return Ok(());
        }
        let mut chunk = [0u8; 2048];
        let n = client_stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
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

    // 1. HTTPS CONNECT tunnel handling.
    if method_str.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match target_raw.rsplit_once(':') {
            Some((h, p)) => (h.trim_matches(['[', ']']), p.parse::<u16>().unwrap_or(443)),
            None => (target_raw, 443),
        };
        let case = state.store.read_arc()?;
        // A tunnel hides its paths, but an operator host-wide ban is still enforced here.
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
            )
            .await;
            return Ok(());
        }
        let in_scope = case.is_network_in_scope(host, Some(port));
        let class = if in_scope {
            RiskActionClass::NetworkRead
        } else if case.policy.is_osint_host(host) {
            RiskActionClass::OsintQuery
        } else {
            RiskActionClass::OutOfScopeEgress
        };
        let pattern = format!("CONNECT {host}:{port}");
        let tier = case.policy.evaluate_risk(class, Some(&pattern));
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
            let _ = state.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor: ActorRole::Runtime,
                actor_id: "egress-proxy".into(),
                tool: "proxy_connect".into(),
                target: Some(format!("{host}:{port}")),
                args_preview: pattern,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms,
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some("blocked by boundary policy".into()),
                endpoint: None,
            });
            write_proxy_blocked_response(&mut client_stream).await;
            return Ok(());
        }

        let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
        let upstream_opt = if is_loopback {
            None
        } else {
            crate::broker::RuntimeBroker::effective_upstream_proxy(&case)
        };

        if let Some(ref up_raw) = upstream_opt
            && let Ok(up_url) = Url::parse(up_raw)
            && matches!(up_url.scheme(), "http" | "https")
            && let Some(up_host) = up_url.host_str()
        {
            let up_port = up_url.port_or_known_default().unwrap_or(8080);
            match TcpStream::connect((up_host, up_port)).await {
                Ok(mut upstream) => {
                    let connect_req = format!(
                        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
                    );
                    if upstream.write_all(connect_req.as_bytes()).await.is_ok() {
                        let mut resp_buf = Vec::with_capacity(512);
                        let mut tmp = [0u8; 512];
                        let mut header_done = None;
                        while resp_buf.len() < 8192 {
                            let Ok(n) = upstream.read(&mut tmp).await else {
                                break;
                            };
                            if n == 0 {
                                break;
                            }
                            resp_buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_done = Some(pos + 4);
                                break;
                            }
                        }
                        if let Some(hdr_end) = header_done {
                            let status_line = String::from_utf8_lossy(&resp_buf[..hdr_end]);
                            if status_line
                                .lines()
                                .next()
                                .is_some_and(|l| l.contains(" 200"))
                            {
                                client_stream
                                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                    .await?;
                                if hdr_end < resp_buf.len() {
                                    client_stream.write_all(&resp_buf[hdr_end..]).await?;
                                }
                                let _ = tokio::io::copy_bidirectional(
                                    &mut client_stream,
                                    &mut upstream,
                                )
                                .await;
                                return Ok(());
                            }
                        }
                    }
                    write_simple_response(
                        &mut client_stream,
                        "502 Bad Gateway",
                        "upstream proxy CONNECT rejected",
                    )
                    .await;
                    return Ok(());
                }
                Err(err) => {
                    write_simple_response(
                        &mut client_stream,
                        "502 Bad Gateway",
                        &format!("upstream proxy connect error: {err}"),
                    )
                    .await;
                    return Ok(());
                }
            }
        }

        match TcpStream::connect((host, port)).await {
            Ok(mut upstream) => {
                client_stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
            }
            Err(err) => {
                write_simple_response(&mut client_stream, "502 Bad Gateway", &err.to_string())
                    .await;
            }
        }
        return Ok(());
    }

    // 2. Plain HTTP forward proxy request (supports both Content-Length and Transfer-Encoding: chunked).
    let is_chunked = req_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let req_body = if is_chunked {
        match read_chunked_request_body(&mut client_stream, &mut buf, header_end).await? {
            Some(decoded) => decoded,
            None => {
                write_simple_response(
                    &mut client_stream,
                    "413 Payload Too Large",
                    "chunked body too large",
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
        while buf.len() - header_end < content_length {
            let mut chunk = [0u8; 4096];
            let n = client_stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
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
    let Some(host) = parsed.host_str() else {
        write_simple_response(&mut client_stream, "400 Bad Request", "missing host").await;
        return Ok(());
    };
    let port = parsed.port_or_known_default();
    let method_upper = method_str.to_ascii_uppercase();
    let case = state.store.read_arc()?;
    // Operator bans bind on proxied traffic exactly like on native `http_request`.
    if let Some(rule) = case.policy.denied_by(host, parsed.path()) {
        let pattern_key = format!("{method_upper} {url_str}");
        let refused_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        refuse_proxy_request(
            &state,
            &mut client_stream,
            &refused_id,
            "proxy_http",
            host.to_string(),
            pattern_key,
            now_ms(),
            &format!("blocked by operator ban `{}`", rule.label),
            proxy_observation(
                &refused_id,
                &method_upper,
                &parsed,
                None,
                EndpointSignal::Denied,
                None,
                0,
                None,
            ),
        )
        .await;
        return Ok(());
    }
    let in_scope = case.is_network_in_scope(host, port);
    let class = if in_scope {
        if matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS") {
            RiskActionClass::NetworkRead
        } else {
            RiskActionClass::NetworkWrite
        }
    } else if case.policy.is_osint_host(host) {
        RiskActionClass::OsintQuery
    } else {
        RiskActionClass::OutOfScopeEgress
    };
    let pattern_key = format!("{method_upper} {url_str}");
    let tier = case.policy.evaluate_risk(class, Some(&pattern_key));
    let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let started_at_ms = now_ms();

    if !authorize_proxy_action(
        &state,
        &exec_id,
        class,
        Some(host.to_string()),
        &pattern_key,
        tier,
    )
    .await
    {
        let _ = state.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor: ActorRole::Runtime,
            actor_id: "egress-proxy".into(),
            tool: "proxy_http".into(),
            target: Some(host.to_string()),
            args_preview: pattern_key,
            status: ExecutionStatus::Denied,
            exit_code: None,
            artifact_hashes: BTreeSet::new(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: None,
            error: Some("blocked by boundary policy".into()),
            endpoint: proxy_observation(
                &exec_id,
                &method_upper,
                &parsed,
                None,
                EndpointSignal::Denied,
                None,
                0,
                None,
            ),
        });
        write_simple_response(
            &mut client_stream,
            "403 Forbidden",
            "blocked by Holmes boundary policy",
        )
        .await;
        return Ok(());
    }

    let Ok(method) = Method::from_bytes(method_upper.as_bytes()) else {
        write_simple_response(&mut client_stream, "400 Bad Request", "invalid method").await;
        return Ok(());
    };
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
    let forward_client = if !is_loopback
        && let Some(up_proxy) = crate::broker::RuntimeBroker::effective_upstream_proxy(&case)
        && let Ok(px) = reqwest::Proxy::all(&up_proxy)
        && let Ok(c) = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .proxy(px)
            .timeout(Duration::from_secs(30))
            .build()
    {
        c
    } else {
        state.client.clone()
    };
    let mut outbound = forward_client.request(method, url_str.clone());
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
        // Preserve custom client Host headers (needed for VHost fuzzing / Host header injection)
        // as well as repeated headers (e.g. multiple Cookie / X-Forwarded-For headers).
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
            let resp_bytes = resp.bytes().await.unwrap_or_default().to_vec();

            // Capture complete exchange into immutable BLAKE3 artifact.
            let mut req_headers_map: BTreeMap<String, String> = BTreeMap::new();
            for (k, v) in &req_headers {
                req_headers_map
                    .entry(k.to_ascii_lowercase())
                    .and_modify(|existing| {
                        existing.push('\n');
                        existing.push_str(v);
                    })
                    .or_insert_with(|| v.clone());
            }
            let capture = serde_json::json!({
                "request": {
                    "method": method_upper,
                    "url": url_str,
                    "headers": req_headers_map,
                    "body_preview": String::from_utf8_lossy(&req_body[..req_body.len().min(65536)]),
                },
                "response": {
                    "status": status.as_u16(),
                    "headers": resp_headers,
                    "set_cookies": set_cookies,
                    "body_len": resp_bytes.len(),
                    "body_preview": String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(262144)]),
                }
            });
            let cap_bytes = serde_json::to_vec_pretty(&capture).unwrap_or_default();
            let mut art_hashes = BTreeSet::new();
            let mut telemetry = crate::telemetry::HttpTelemetryOutcome::default();
            let mut cap_hash: Option<String> = None;
            if let Ok(meta) = state.store.store_artifact(
                ActorRole::Runtime,
                "egress-proxy",
                "application/vnd.holmes.http+json",
                format!("{method_upper} {}", parsed.path()),
                &cap_bytes,
            ) {
                let preview_slice =
                    String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(16384)]);
                telemetry = crate::telemetry::harvest_http_telemetry(
                    &state.store,
                    ActorRole::Runtime,
                    "egress-proxy",
                    &method_upper,
                    &url_str,
                    status.as_u16(),
                    &resp_headers,
                    &set_cookies,
                    &preview_slice,
                    Some(&meta.hash),
                );
                art_hashes.insert(meta.hash.clone());
                cap_hash = Some(meta.hash.clone());
                let _ = state.events.send(RuntimeEvent::TrafficCaptured {
                    case_id: case.case_id.clone(),
                    execution_id: exec_id.clone(),
                    method: method_upper.clone(),
                    url: url_str.clone(),
                    status: status.as_u16(),
                    artifact_hash: meta.hash,
                });
            }
            let _ = state.store.record_execution(ExecutionRecord {
                id: exec_id.clone(),
                actor: ActorRole::Runtime,
                actor_id: "egress-proxy".into(),
                tool: "proxy_http".into(),
                target: Some(host.to_string()),
                args_preview: pattern_key,
                status: ExecutionStatus::Succeeded,
                exit_code: Some(status.as_u16() as i32),
                artifact_hashes: art_hashes,
                started_at_ms,
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: None,
                endpoint: proxy_observation(
                    &exec_id,
                    &method_upper,
                    &parsed,
                    Some(status.as_u16()),
                    EndpointSignal::classify(
                        Some(status.as_u16()),
                        telemetry.waf_warning.is_some(),
                        telemetry.soft_404_hint.is_some(),
                    ),
                    resp_headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.chars().take(128).collect()),
                    resp_bytes.len() as u64,
                    cap_hash.clone(),
                ),
            });

            // Forward exact status, headers, and bytes to sandbox client.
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
            write_simple_response(&mut client_stream, "502 Bad Gateway", &err.to_string()).await;
        }
    }
    Ok(())
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` request body up to `MAX_PROXY_BODY_BYTES`.
async fn read_chunked_request_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    mut pos: usize,
) -> Result<Option<Vec<u8>>> {
    let mut decoded = Vec::new();
    loop {
        // Ensure we have the chunk-size line ending in `\r\n`.
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if buf.len().saturating_sub(pos) > MAX_PROXY_HEADER_BYTES {
                return Ok(None);
            }
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(Some(decoded));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = String::from_utf8_lossy(&buf[pos..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
            return Ok(Some(decoded));
        };
        pos = line_end + 2;
        if chunk_size == 0 {
            break;
        }
        if decoded.len().saturating_add(chunk_size) > MAX_PROXY_BODY_BYTES {
            return Ok(None);
        }
        let needed = pos + chunk_size + 2;
        while buf.len() < needed {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let take_end = (pos + chunk_size).min(buf.len());
        decoded.extend_from_slice(&buf[pos..take_end]);
        pos = (pos + chunk_size + 2).min(buf.len());
    }
    Ok(Some(decoded))
}

async fn authorize_proxy_action(
    state: &ProxyState,
    exec_id: &str,
    class: RiskActionClass,
    target: Option<String>,
    summary: &str,
    tier: RiskTier,
) -> bool {
    match tier {
        RiskTier::Auto => true,
        RiskTier::Deny => false,
        RiskTier::Approve => {
            let req = ApprovalRequest {
                id: format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                execution_id: exec_id.to_string(),
                actor: ActorRole::Runtime,
                actor_id: "egress-proxy".into(),
                action_class: class,
                target,
                summary: summary.to_string(),
                details_artifact_hash: None,
                requested_at_ms: now_ms(),
                status: ApprovalStatus::Pending,
                resolved_at_ms: None,
                operator_note: None,
            };
            matches!(
                state
                    .approvals
                    .request_and_wait(&state.store, &state.events, req, DEFAULT_APPROVAL_TIMEOUT)
                    .await,
                Ok(ApprovalDecision::ApprovedOnce | ApprovalDecision::ApprovedPattern { .. })
            )
        }
    }
}

/// Observation for a proxied request. The proxy cannot see which identity a script
/// used, so the role is always `proxy`; `None` when it cannot be represented.
#[allow(clippy::too_many_arguments)]
fn proxy_observation(
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    status: Option<u16>,
    signal: EndpointSignal,
    content_type: Option<String>,
    body_len: u64,
    artifact_hash: Option<String>,
) -> Option<EndpointObservation> {
    let observation = EndpointObservation {
        method: method_upper.to_string(),
        origin: parsed.origin().ascii_serialization(),
        path: parsed.path().to_string(),
        path_template: endpoint_path_template(parsed.path()),
        role: "proxy".into(),
        vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), None),
        status,
        signal,
        content_type,
        body_len,
        actor: ActorRole::Runtime,
        execution_id: Some(exec_id.to_string()),
        artifact_hash,
        intent_id: None,
        on_wire: true,
        observed_at_ms: now_ms(),
    };
    observation.validate().ok()?;
    Some(observation)
}

/// Record a request the runtime refused and answer `403` (operator ban or boundary policy).
#[allow(clippy::too_many_arguments)]
async fn refuse_proxy_request(
    state: &ProxyState,
    client_stream: &mut TcpStream,
    exec_id: &str,
    tool: &str,
    target: String,
    pattern_key: String,
    started_at_ms: u64,
    error: &str,
    endpoint: Option<EndpointObservation>,
) {
    let _ = state.store.record_execution(ExecutionRecord {
        id: exec_id.to_string(),
        actor: ActorRole::Runtime,
        actor_id: "egress-proxy".into(),
        tool: tool.into(),
        target: Some(target),
        args_preview: pattern_key,
        status: ExecutionStatus::Denied,
        exit_code: None,
        artifact_hashes: BTreeSet::new(),
        started_at_ms,
        finished_at_ms: Some(now_ms()),
        intent_id: None,
        error: Some(error.to_string()),
        endpoint,
    });
    write_proxy_blocked_response(client_stream).await;
}

async fn write_proxy_blocked_response(stream: &mut TcpStream) {
    let body = "blocked by Holmes boundary policy";
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nX-Holmes-Proxy-Blocked: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn write_simple_response(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}
