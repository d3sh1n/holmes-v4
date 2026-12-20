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

pub mod capture;
pub mod listener;
pub mod mitm_tls;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holmes_kernel::CaseStore;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, broadcast};
use tokio::task::{AbortHandle, JoinHandle};
use uuid::Uuid;

use crate::approval::ApprovalHub;
use crate::{Result, RuntimeEvent};

use capture::write_simple_response;
use listener::handle_client;
pub use listener::{
    DEFAULT_PROXY_MAX_RPS, compute_proxy_pacing_interval, configured_proxy_max_rps,
    is_loopback_proxy_host,
};

pub(super) const MAX_PROXY_HEADER_BYTES: usize = 32 * 1024;
pub(super) const MAX_PROXY_BODY_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_PROXY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_ACTIVE_PROXY_CONNECTIONS: usize = 64;
pub(super) const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);

pub(super) type ActiveProxyConns = Arc<Mutex<HashMap<u64, (Option<String>, AbortHandle)>>>;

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
            telemetry_denial_logged: Mutex::new(HashSet::new()),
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

pub(super) struct ProxyState {
    pub(super) store: CaseStore,
    pub(super) approvals: ApprovalHub,
    pub(super) events: broadcast::Sender<RuntimeEvent>,
    pub(super) client: reqwest::Client,
    pub(super) upstream_clients: Mutex<HashMap<String, reqwest::Client>>,
    pub(super) auth_token: Option<String>,
    pub(super) conn_sem: Arc<Semaphore>,
    pub(super) active_conns: ActiveProxyConns,
    pub(super) host_last_req: Arc<Mutex<HashMap<String, Instant>>>,
    pub(super) sms_dispatches: Arc<Mutex<HashSet<String>>>,
    pub(super) dns_overrides: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    pub(super) global_proxy: crate::broker::SharedGlobalProxy,
    pub(super) telemetry_denial_logged: Mutex<HashSet<String>>,
}
