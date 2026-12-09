//! Transparent per-Case loopback HTTP & HTTPS-CONNECT Egress Proxy.
//!
//! Enforces `BoundaryPolicy` at the network boundary for any tool or script
//! running inside the Case sandbox (`HTTP_PROXY` / `HTTPS_PROXY`):
//! - Case `operational_state` (`Active`), `max_executions` budget, host/port Scope,
//!   DNS/private-IP SSRF checks, operator `deny_rules`, `rate_limit_ms`, and real-phone
//!   SMS flood protection are enforced before forwarding.
//! - Plain `http://` exchanges inspect method/path/body, trigger `ApprovalHub` on
//!   mutating methods when policy requires `Approve`, stream bounded response bodies
//!   (never reading unbounded GB streams into memory), and capture immutable BLAKE3
//!   artifacts (`application/vnd.holmes.http+json`).
//! - `HTTPS CONNECT` tunnels gate host/port Scope, DNS/private-IP SSRF, host-level
//!   operator bans, and `NetworkRead` risk tiers; because the inner TLS stream is
//!   end-to-end encrypted without MITM interception, inner HTTP methods/paths/bodies
//!   inside a `CONNECT` tunnel are opaque to `EgressProxy`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use holmes_kernel::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, CaseOperationalState, CaseStore,
    EndpointObservation, EndpointSignal, ExecutionRecord, ExecutionStatus, RiskActionClass,
    RiskTier, endpoint_path_template, endpoint_vector,
};
use reqwest::Method;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast};
use tokio::task::{AbortHandle, JoinHandle};
use url::Url;
use uuid::Uuid;

use crate::approval::ApprovalHub;
use crate::{Result, RuntimeEvent, now_ms};

const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
const MAX_PROXY_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ACTIVE_PROXY_CONNECTIONS: usize = 64;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);

type ActiveProxyConns = Arc<Mutex<HashMap<u64, (Option<String>, AbortHandle)>>>;

pub struct EgressProxy {
    addr: SocketAddr,
    auth_token: Option<String>,
    task: JoinHandle<()>,
    active_conns: ActiveProxyConns,
    shared_state: Arc<ProxyState>,
}

impl EgressProxy {
    pub async fn start(
        store: CaseStore,
        approvals: ApprovalHub,
        events: broadcast::Sender<RuntimeEvent>,
    ) -> Result<Self> {
        Self::start_with_shared(
            store,
            approvals,
            events,
            false,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashSet::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(std::sync::RwLock::new(None)),
        )
        .await
    }

    pub async fn start_with_bind(
        store: CaseStore,
        approvals: ApprovalHub,
        events: broadcast::Sender<RuntimeEvent>,
        allow_docker_bridge: bool,
    ) -> Result<Self> {
        Self::start_with_shared(
            store,
            approvals,
            events,
            allow_docker_bridge,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashSet::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(std::sync::RwLock::new(None)),
        )
        .await
    }

    /// Start the transparent egress proxy sharing rate-limit, SMS guard, and DNS override state
    /// with `RuntimeBroker`. When `allow_docker_bridge` is true (`SandboxMode::Docker { network_enabled: true }`),
    /// prefers `HOLMES_DOCKER_PROXY_BIND` (or loopback on macOS Docker Desktop) and requires a
    /// random per-Case `Proxy-Authorization` token on any non-loopback peer connection when bound
    /// beyond `127.0.0.1`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_with_shared(
        store: CaseStore,
        approvals: ApprovalHub,
        events: broadcast::Sender<RuntimeEvent>,
        allow_docker_bridge: bool,
        host_last_req: Arc<Mutex<HashMap<String, Instant>>>,
        sms_dispatches: Arc<Mutex<HashSet<String>>>,
        dns_overrides: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
        global_proxy: crate::broker::SharedGlobalProxy,
    ) -> Result<Self> {
        let (bind_addr, auth_token) = if allow_docker_bridge {
            let custom_bind = std::env::var("HOLMES_DOCKER_PROXY_BIND")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let bind = if let Some(b) = custom_bind {
                if b.contains(':') { b } else { format!("{b}:0") }
            } else if cfg!(target_os = "macos") {
                // On macOS Docker Desktop, `host.docker.internal` routes directly to host loopback.
                "127.0.0.1:0".to_string()
            } else {
                "0.0.0.0:0".to_string()
            };
            let tok = format!("px-{}", Uuid::new_v4().simple());
            (bind, Some(tok))
        } else {
            ("127.0.0.1:0".to_string(), None)
        };
        let listener = TcpListener::bind(&bind_addr).await?;
        let mut addr = listener.local_addr()?;
        if addr.ip().is_unspecified() {
            addr.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .timeout(Duration::from_secs(30))
            .build()?;
        let active_conns: ActiveProxyConns = Arc::new(Mutex::new(HashMap::new()));
        let conn_sem = Arc::new(Semaphore::new(MAX_ACTIVE_PROXY_CONNECTIONS));
        let pre_auth_sem = Arc::new(Semaphore::new(MAX_ACTIVE_PROXY_CONNECTIONS * 2));
        let shared = Arc::new(ProxyState {
            store,
            approvals,
            events,
            client,
            upstream_clients: Mutex::new(HashMap::new()),
            auth_token: auth_token.clone(),
            conn_sem: Arc::clone(&conn_sem),
            active_conns: Arc::clone(&active_conns),
            host_last_req,
            sms_dispatches,
            dns_overrides,
            global_proxy,
        });
        let shared_for_struct = Arc::clone(&shared);
        let conns_for_loop = Arc::clone(&active_conns);
        let task = tokio::spawn(async move {
            let mut seq: u64 = 0;
            loop {
                let (mut stream, peer_addr) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                // Bound pre-header idle sockets right at `accept()` (`#78.1`) while keeping the
                // 64 authenticated tunnel slots in `conn_sem` isolated from unauthenticated noise.
                let Ok(pre_permit) = Arc::clone(&pre_auth_sem).try_acquire_owned() else {
                    write_simple_response(
                        &mut stream,
                        "503 Service Unavailable",
                        "egress proxy pre-auth connection limit reached",
                    )
                    .await;
                    continue;
                };
                seq = seq.wrapping_add(1);
                let conn_id = seq;
                let st = Arc::clone(&shared);
                let conns_inner = Arc::clone(&conns_for_loop);
                let jh = tokio::spawn(async move {
                    let _ = handle_client(conn_id, stream, peer_addr, st, pre_permit).await;
                    if let Ok(mut g) = conns_inner.lock() {
                        g.remove(&conn_id);
                    }
                });
                if let Ok(mut g) = conns_for_loop.lock() {
                    g.insert(conn_id, (None, jh.abort_handle()));
                }
            }
        });
        Ok(Self {
            addr,
            auth_token,
            task,
            active_conns,
            shared_state: shared_for_struct,
        })
    }

    pub fn clear_upstream_clients(&self) {
        if let Ok(mut g) = self.shared_state.upstream_clients.lock() {
            g.clear();
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn is_alive(&self) -> bool {
        !self.task.is_finished()
    }

    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_deref()
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn abort_active_connections(&self) {
        if let Ok(mut g) = self.active_conns.lock() {
            for (_, (_, handle)) in g.drain() {
                handle.abort();
            }
        }
    }

    /// Immediately terminate open tunnels matching a newly added `DenyRule` (`#70.1`).
    pub fn abort_connections_matching_ban(&self, rule: &holmes_kernel::DenyRule) {
        if !rule.active {
            return;
        }
        if let Ok(mut g) = self.active_conns.lock() {
            match &rule.host {
                None => {
                    for (_, (_, handle)) in g.drain() {
                        handle.abort();
                    }
                }
                Some(rule_host) => {
                    let rh = rule_host.trim().to_ascii_lowercase();
                    g.retain(|_, (conn_host, handle)| {
                        let hit = conn_host.as_deref().is_some_and(|ch| {
                            ch.eq_ignore_ascii_case(&rh)
                                || holmes_kernel::model::host_matches_domain_rule(ch, &rh)
                        });
                        if hit {
                            handle.abort();
                        }
                        !hit
                    });
                }
            }
        }
    }

    pub fn shutdown(self) {
        self.task.abort();
        self.abort_active_connections();
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.task.abort();
        self.abort_active_connections();
    }
}

struct ProxyState {
    store: CaseStore,
    approvals: ApprovalHub,
    events: broadcast::Sender<RuntimeEvent>,
    client: reqwest::Client,
    upstream_clients: Mutex<HashMap<String, reqwest::Client>>,
    auth_token: Option<String>,
    conn_sem: Arc<Semaphore>,
    active_conns: ActiveProxyConns,
    host_last_req: Arc<Mutex<HashMap<String, Instant>>>,
    sms_dispatches: Arc<Mutex<HashSet<String>>>,
    dns_overrides: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    global_proxy: crate::broker::SharedGlobalProxy,
}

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

async fn record_proxy_execution_async(store: &CaseStore, record: ExecutionRecord) {
    let store = store.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if store.directory().join("events.jsonl").is_file() {
            let _ = store.record_execution(record);
        }
    })
    .await;
}

async fn handle_client(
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

    // Operator bans bind on proxied traffic exactly like on native `http_request`.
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
                &refused_id,
                &method_upper,
                &parsed,
                None,
                EndpointSignal::Denied,
                None,
                0,
                None,
                false,
            ),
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
                    &refused_id,
                    &method_upper,
                    &parsed,
                    None,
                    EndpointSignal::Denied,
                    None,
                    0,
                    None,
                    false,
                ),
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
                &exec_id,
                &method_upper,
                &parsed,
                None,
                EndpointSignal::Denied,
                None,
                0,
                None,
                false,
            ),
        )
        .await;
        return Ok(());
    }

    // Re-read fresh Case state after approval wait (#53.6).
    let case = match ensure_case_proxy_runnable(&state).await {
        Ok(c) => c,
        Err(msg) => {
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
                    &exec_id,
                    &method_upper,
                    &parsed,
                    None,
                    EndpointSignal::Denied,
                    None,
                    0,
                    None,
                    false,
                ),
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
                &exec_id,
                &method_upper,
                &parsed,
                None,
                EndpointSignal::Denied,
                None,
                0,
                None,
                false,
            ),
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
                &exec_id,
                &method_upper,
                &parsed,
                None,
                EndpointSignal::Denied,
                None,
                0,
                None,
                false,
            ),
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
                    &exec_id,
                    &method_upper,
                    &parsed,
                    None,
                    EndpointSignal::Denied,
                    None,
                    0,
                    None,
                    false,
                ),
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
                &exec_id,
                &method_upper,
                &parsed,
                None,
                EndpointSignal::Denied,
                None,
                0,
                None,
                false,
            ),
        )
        .await;
        return Ok(());
    }

    let http_origin_key = parsed.origin().ascii_serialization();
    enforce_proxy_rate_limit(
        &state.host_last_req,
        &http_origin_key,
        &host,
        case.policy.rate_limit_ms,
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
                                    &exec_id,
                                    &method_upper,
                                    &parsed,
                                    None,
                                    EndpointSignal::TransportError,
                                    None,
                                    0,
                                    None,
                                    true,
                                ),
                                intel_usage: None,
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
                if k.eq_ignore_ascii_case("proxy-authorization") {
                    continue;
                }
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
                    "url": canonical_url,
                    "headers": req_headers_map,
                    "body_preview": String::from_utf8_lossy(&req_body[..req_body.len().min(65536)]),
                },
                "response": {
                    "status": status.as_u16(),
                    "headers": resp_headers,
                    "set_cookies": set_cookies,
                    "body_len": total_body_len,
                    "body_preview": String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(262144)]),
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
            let resp_headers_for_cap = resp_headers.clone();
            let set_cookies_for_cap = set_cookies.clone();
            let preview_slice =
                String::from_utf8_lossy(&resp_bytes[..resp_bytes.len().min(16384)]).into_owned();
            let status_u16 = status.as_u16();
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
                let _ = store_for_cap.record_execution(ExecutionRecord {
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
                    endpoint: proxy_observation(
                        &exec_id_for_cap,
                        &method_for_cap,
                        &parsed_for_cap,
                        Some(status_u16),
                        EndpointSignal::classify(
                            Some(status_u16),
                            telemetry.waf_warning.is_some(),
                            telemetry.soft_404_hint.is_some(),
                        ),
                        resp_headers_for_cap
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.chars().take(128).collect()),
                        total_body_len as u64,
                        cap_hash,
                        true,
                    ),
                    intel_usage: None,
                });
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
                        &exec_id,
                        &method_upper,
                        &parsed,
                        None,
                        EndpointSignal::TransportError,
                        None,
                        0,
                        None,
                        false,
                    ),
                    intel_usage: None,
                },
            )
            .await;
            write_simple_response(&mut client_stream, "502 Bad Gateway", &err.to_string()).await;
        }
    }
    Ok(())
}

/// Returns `true` when `(host, port)` is covered in `case.targets` exclusively by plaintext
/// `http://` targets (or non-TLS `HostPort` HTTP targets), meaning a raw `CONNECT` tunnel has no
/// legitimate TLS purpose and would bypass HTTP path-level guardrails (`#73`).
fn is_plaintext_only_http_scope_target(
    case: &holmes_kernel::CaseState,
    host: &str,
    port: u16,
) -> bool {
    let mut matched_plaintext = false;
    for t in case.targets.values() {
        if !t.matches_network(host, Some(port)) {
            continue;
        }
        match t {
            holmes_kernel::TargetSpec::WebOrigin { origin, .. } => {
                let lc = origin.trim().to_ascii_lowercase();
                if lc.starts_with("https://") {
                    return false;
                }
                if lc.starts_with("http://") {
                    matched_plaintext = true;
                } else {
                    return false;
                }
            }
            holmes_kernel::TargetSpec::HostPort {
                protocol: Some(proto),
                ..
            } => {
                let lc = proto.trim().to_ascii_lowercase();
                if lc == "http" {
                    matched_plaintext = true;
                } else {
                    return false;
                }
            }
            _ => {
                return false;
            }
        }
    }
    matched_plaintext
}

/// Inspect the very first client byte entering an established `CONNECT` tunnel (`#73`):
/// genuine TLS 1.0–1.3 handshakes ALWAYS begin with `ContentType::Handshake` (`0x16`).
/// If a sandboxed script attempts to smuggle plaintext HTTP (`GET `, `POST`, `DELETE`, `PRI *`)
/// over `CONNECT` on a `HostPort` / wildcard / CIDR target, abort BEFORE forwarding a single byte
/// to `upstream` and record a `Denied` execution on the ledger.
async fn relay_tls_only_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    state: &Arc<ProxyState>,
    exec_id: &str,
    host: &str,
    port: u16,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    upstream: &mut S,
) -> std::io::Result<()> {
    let mut first_buf = [0u8; 4096];
    let first_read =
        tokio::time::timeout(HEADER_READ_TIMEOUT, client_stream.read(&mut first_buf)).await;
    let n = match first_read {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(()),
    };
    if first_buf[0] != 0x16 {
        let store = state.store.clone();
        let events = state.events.clone();
        let eid = exec_id.to_string();
        let tgt = format!("{host}:{port}");
        let preview = format!("CONNECT {host}:{port}");
        let _ = tokio::task::spawn_blocking(move || {
            if !store.directory().join("events.jsonl").is_file() {
                return;
            }
            let rec = ExecutionRecord {
                id: eid,
                actor: ActorRole::Worker,
                actor_id: "egress-proxy".into(),
                tool: "proxy_connect".into(),
                target: Some(tgt),
                args_preview: preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: std::collections::BTreeSet::new(),
                started_at_ms,
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(
                    "non-TLS plaintext payload rejected inside CONNECT tunnel (expected TLS ClientHello 0x16)"
                        .into(),
                ),
                endpoint: None,
                intel_usage: None,
            };
            if let Ok(updated) = store.record_execution(rec) {
                let _ = events.send(RuntimeEvent::CaseUpdated {
                    case_id: updated.case_id.clone(),
                    revision: updated.revision,
                });
            }
        })
        .await;
        if first_buf[0].is_ascii_alphabetic() {
            let body = "plaintext HTTP inside CONNECT tunnel is forbidden; use HTTP proxy requests";
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nX-Holmes-Proxy-Blocked: 1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = client_stream.write_all(resp.as_bytes()).await;
        }
        return Ok(());
    }
    upstream.write_all(&first_buf[..n]).await?;
    upstream.flush().await?;
    let _ = tokio::io::copy_bidirectional(client_stream, upstream).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn connect_via_upstream_proxy(
    state: &Arc<ProxyState>,
    exec_id: &str,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    up_cfg: &holmes_kernel::UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    pinned_addrs: &[SocketAddr],
) -> std::result::Result<(), String> {
    let up_host = up_cfg.clean_host();
    if up_host.is_empty() {
        return Err("upstream proxy missing host".into());
    }
    let up_port = up_cfg.port;
    let sch = up_cfg.normalized_scheme();

    let tcp = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((up_host.as_str(), up_port)),
    )
    .await
    .map_err(|_| "upstream proxy TCP connect timed out".to_string())?
    .map_err(|e| format!("upstream proxy connect error: {e}"))?;

    let proxy_auth_hdr = match up_cfg.auth_mode {
        holmes_kernel::UpstreamProxyAuthMode::None => None,
        holmes_kernel::UpstreamProxyAuthMode::Basic => {
            let u = up_cfg.username.as_deref().unwrap_or("");
            let p = up_cfg.password.as_deref().unwrap_or("");
            if !u.is_empty() || !p.is_empty() {
                let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                Some(format!("Basic {b64}"))
            } else {
                None
            }
        }
        holmes_kernel::UpstreamProxyAuthMode::CustomHeader => up_cfg
            .custom_auth_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
            .map(ToOwned::to_owned),
    };

    match sch.as_str() {
        "http" => {
            let mut stream = tcp;
            http_connect_tunnel(
                state,
                exec_id,
                started_at_ms,
                client_stream,
                &mut stream,
                target_host,
                target_port,
                proxy_auth_hdr.as_deref(),
            )
            .await
        }
        "https" => {
            let tls_connector = build_upstream_tls_connector(up_cfg.tls_insecure)?;
            let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(up_host)
                .map_err(|e| format!("invalid upstream TLS server name: {e}"))?;
            let mut tls_stream = tokio::time::timeout(
                UPSTREAM_CONNECT_TIMEOUT,
                tls_connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| "upstream proxy TLS handshake timed out".to_string())?
            .map_err(|e| format!("upstream proxy TLS handshake failed: {e}"))?;
            http_connect_tunnel(
                state,
                exec_id,
                started_at_ms,
                client_stream,
                &mut tls_stream,
                target_host,
                target_port,
                proxy_auth_hdr.as_deref(),
            )
            .await
        }
        "socks5" | "socks5h" => {
            let mut stream = tcp;
            let socks_target_ip = if sch == "socks5" && !up_cfg.trust_proxy_dns {
                pinned_addrs.first().map(SocketAddr::ip)
            } else {
                None
            };
            let socks_creds = if up_cfg.auth_mode == holmes_kernel::UpstreamProxyAuthMode::Basic {
                let u = up_cfg.username.as_deref().unwrap_or("");
                let p = up_cfg.password.as_deref().unwrap_or("");
                (!u.is_empty() || !p.is_empty()).then_some((u, p))
            } else {
                None
            };
            socks5_connect_tunnel(
                state,
                exec_id,
                started_at_ms,
                client_stream,
                &mut stream,
                target_host,
                target_port,
                socks_target_ip,
                socks_creds,
            )
            .await
        }
        other => Err(format!("unsupported upstream proxy scheme '{other}'")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn http_connect_tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    state: &Arc<ProxyState>,
    exec_id: &str,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    upstream: &mut S,
    host: &str,
    port: u16,
    proxy_auth_header_val: Option<&str>,
) -> std::result::Result<(), String> {
    let host_authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut connect_req = format!(
        "CONNECT {host_authority} HTTP/1.1\r\nHost: {host_authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth_val) = proxy_auth_header_val {
        connect_req.push_str(&format!("Proxy-Authorization: {auth_val}\r\n"));
    }
    connect_req.push_str("\r\n");

    upstream
        .write_all(connect_req.as_bytes())
        .await
        .map_err(|e| format!("upstream proxy CONNECT write failed: {e}"))?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_done = tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        while resp_buf.len() < 8192 {
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<Option<usize>, std::io::Error>(Some(pos + 4));
            }
        }
        Ok(None)
    })
    .await
    .map_err(|_| "upstream proxy CONNECT response timed out".to_string())?
    .map_err(|e| format!("upstream proxy CONNECT read failed: {e}"))?;

    let Some(hdr_end) = header_done else {
        return Err("upstream proxy closed connection before CONNECT response".into());
    };
    let status_line = String::from_utf8_lossy(&resp_buf[..hdr_end]);
    if !status_line
        .lines()
        .next()
        .is_some_and(|l| l.contains(" 200"))
    {
        return Err(format!(
            "upstream proxy CONNECT rejected: {}",
            status_line.lines().next().unwrap_or("non-200")
        ));
    }
    client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    if hdr_end < resp_buf.len() {
        client_stream
            .write_all(&resp_buf[hdr_end..])
            .await
            .map_err(|e| e.to_string())?;
    }
    let _ = relay_tls_only_tunnel(
        state,
        exec_id,
        host,
        port,
        started_at_ms,
        client_stream,
        upstream,
    )
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn socks5_connect_tunnel(
    state: &Arc<ProxyState>,
    exec_id: &str,
    started_at_ms: u64,
    client_stream: &mut TcpStream,
    upstream: &mut TcpStream,
    host: &str,
    port: u16,
    pinned_ip: Option<IpAddr>,
    creds: Option<(&str, &str)>,
) -> std::result::Result<(), String> {
    tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, async {
        if creds.is_some() {
            upstream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            upstream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut method_reply = [0u8; 2];
        upstream.read_exact(&mut method_reply).await?;
        if method_reply[0] != 0x05 || method_reply[1] == 0xff {
            return Err(std::io::Error::other(
                "SOCKS5 proxy rejected authentication methods",
            ));
        }
        if method_reply[1] == 0x02 {
            let Some((u, p)) = creds else {
                return Err(std::io::Error::other(
                    "SOCKS5 proxy requires username/password authentication",
                ));
            };
            if u.len() > 255 || p.len() > 255 {
                return Err(std::io::Error::other("SOCKS5 credentials exceed 255 bytes"));
            }
            let mut auth_pkt = Vec::with_capacity(3 + u.len() + p.len());
            auth_pkt.push(0x01);
            auth_pkt.push(u.len() as u8);
            auth_pkt.extend_from_slice(u.as_bytes());
            auth_pkt.push(p.len() as u8);
            auth_pkt.extend_from_slice(p.as_bytes());
            upstream.write_all(&auth_pkt).await?;
            let mut auth_reply = [0u8; 2];
            upstream.read_exact(&mut auth_reply).await?;
            if auth_reply[1] != 0x00 {
                return Err(std::io::Error::other("SOCKS5 authentication failed"));
            }
        } else if method_reply[1] != 0x00 {
            return Err(std::io::Error::other(format!(
                "unsupported SOCKS5 auth method 0x{:02x}",
                method_reply[1]
            )));
        }

        let clean_host = host.trim_matches(['[', ']']);
        let mut req = vec![0x05, 0x01, 0x00];
        if let Some(IpAddr::V4(v4)) = pinned_ip {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        } else if let Some(IpAddr::V6(v6)) = pinned_ip {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        } else if let Ok(v4) = clean_host.parse::<Ipv4Addr>() {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        } else if let Ok(v6) = clean_host.parse::<std::net::Ipv6Addr>() {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        } else {
            if clean_host.len() > 255 {
                return Err(std::io::Error::other("SOCKS5 domain exceeds 255 bytes"));
            }
            req.push(0x03);
            req.push(clean_host.len() as u8);
            req.extend_from_slice(clean_host.as_bytes());
        }
        req.extend_from_slice(&port.to_be_bytes());
        upstream.write_all(&req).await?;

        let mut head = [0u8; 4];
        upstream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(std::io::Error::other(format!(
                "SOCKS5 CONNECT failed with reply code 0x{:02x}",
                head[1]
            )));
        }
        match head[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                upstream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                upstream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                upstream.read_exact(&mut dlen).await?;
                let mut skip = vec![0u8; dlen[0] as usize + 2];
                upstream.read_exact(&mut skip).await?;
            }
            other => {
                return Err(std::io::Error::other(format!(
                    "SOCKS5 unknown ATYP 0x{other:02x}"
                )));
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| "SOCKS5 handshake timed out".to_string())?
    .map_err(|e| e.to_string())?;

    client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let _ = relay_tls_only_tunnel(
        state,
        exec_id,
        host,
        port,
        started_at_ms,
        client_stream,
        upstream,
    )
    .await;
    Ok(())
}

#[derive(Debug)]
struct InsecureUpstreamCertVerifier(Arc<tokio_rustls::rustls::crypto::CryptoProvider>);

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for InsecureUpstreamCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::ServerCertVerified,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn load_pem_certs_from_file(
    path: &str,
) -> Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>> {
    let Ok(pem_text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut certs = Vec::new();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    let mut rest = pem_text.as_str();
    while let Some(s_idx) = rest.find(begin) {
        let after_begin = &rest[s_idx + begin.len()..];
        let Some(e_idx) = after_begin.find(end) else {
            break;
        };
        let b64_clean: String = after_begin[..e_idx]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&b64_clean) {
            certs.push(tokio_rustls::rustls::pki_types::CertificateDer::from(der));
        }
        rest = &after_begin[e_idx + end.len()..];
    }
    certs
}

fn build_upstream_tls_connector(
    cfg_tls_insecure: bool,
) -> std::result::Result<tokio_rustls::TlsConnector, String> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let insecure = cfg_tls_insecure
        || std::env::var("HOLMES_UPSTREAM_TLS_INSECURE")
            .ok()
            .is_some_and(|v| {
                matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
            });
    if insecure {
        let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureUpstreamCertVerifier(provider)))
            .with_no_client_auth();
        return Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)));
    }
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(ca_path) = std::env::var("HOLMES_UPSTREAM_CA_BUNDLE")
        && !ca_path.trim().is_empty()
    {
        for cert in load_pem_certs_from_file(ca_path.trim()) {
            let _ = roots.add(cert);
        }
    }
    let cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` request body up to `MAX_PROXY_BODY_BYTES`.
async fn read_chunked_request_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    mut pos: usize,
) -> Result<Option<Vec<u8>>> {
    let mut decoded = Vec::new();
    loop {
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
                pattern_key: summary.to_string(),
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
    on_wire: bool,
) -> Option<EndpointObservation> {
    let observation = EndpointObservation {
        method: method_upper.to_string(),
        origin: parsed.origin().ascii_serialization(),
        path: parsed.path().to_string(),
        path_template: endpoint_path_template(parsed.path()),
        operation: EndpointObservation::extract_operation(method_upper, parsed.as_str(), None),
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
        on_wire,
        observed_at_ms: now_ms(),
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
    };
    observation.validate().ok()?;
    Some(observation)
}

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
    record_proxy_execution_async(
        &state.store,
        ExecutionRecord {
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
            intel_usage: None,
        },
    )
    .await;
    write_proxy_blocked_response(client_stream).await;
}

async fn write_proxy_blocked_response(stream: &mut TcpStream) {
    let body = "blocked by Holmes boundary policy";
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nX-Holmes-Proxy-Blocked: 1\r\nX-Holmes-Proxy-Error: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

async fn write_simple_response(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Holmes-Proxy-Error: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}
