//! `WP9` `B2b`: Persistent Causal Out-of-Band (OOB) Callback Daemon & 3-Layer Anti-Self-Ping (`14.4`).
//!
//! Architecture & Safety Invariants:
//! 1. **Isolated Dedicated Listener**: Binds an independent TCP HTTP callback port separate from the
//!    Holmes Web console/API port, persisting `{ host, port, pid }` to
//!    `<platform_root>/platform/oob/listener.json`, rebinding the persisted port on restart, and
//!    falling back to `:0` on `AddrInUse` unless `require_exact_port` is `true`.
//! 2. **Minimal Locked Routing Table**: Maintains `<platform_root>/platform/oob/routes.json` under an
//!    `fs2` exclusive file lock + atomic temp-file rename, storing ONLY
//!    `token -> { case_id, expires_at_ms }`.
//! 3. **Safe Bounded HTTP Responses**: Enforces a `16 KiB` read cap, `3s` read timeout, per-token
//!    cap (`<= 16` hits per valid token), and unknown-noise IP rate bucket (`30/min/IP`); serves
//!    `.js` -> `/*ok*/`, `.gif` -> 1x1 transparent GIF, and all other paths -> `204 No Content` with
//!    `Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`,
//!    `Access-Control-Allow-Origin: *`, and `Cache-Control: no-store`.
//! 4. **3-Layer `Anti-Self-Ping Guard`**:
//!    - **Layer 1 (Outbound Egress Block)**: Registers all active OOB listener ports, local/Docker
//!      gateway `SocketAddr`s, and optional `oob_public_url` host/IPs in process-wide
//!      [`forbidden_self_oob_endpoints`] enforced by `risk_gate.rs`, `EgressProxy`, and browser gates.
//!    - **Layer 2 (Inbound Peer IP Filter)**: Drops loopback / local-host callbacks when the Case
//!      has neither an authorized loopback/local target nor `TargetSpec::ContainerLab` / container
//!      CIDR, while allowing Docker bridge container callbacks through to Layer 3 when `ContainerLab`
//!      is authorized.
//!    - **Layer 3 (Causal Delivery Proof)**: Scans `CaseState.executions` for an execution on
//!      `case_id` (`started_at_ms <= hit_ts_ms`) targeting an in-scope non-OOB endpoint whose
//!      outbound request artifact (or `args_preview`) contains the exact `token` string, recording
//!      `OobCallbackHit` via [`OobDaemonCapability`], `EvidenceLink`s, and async wakeup notifications.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use fs2::FileExt;
use holmes_kernel::{
    ActorRole, CaseOperationalState, CaseState, CaseStore, EvidenceLink, EvidenceRelation,
    EvidenceSubject, ExecutionStatus, FindingStatus, OOB_LISTENER_ACTOR_ID, OobCanaryRecord,
    OobDaemonCapability, OobHitSummary, TargetSpec, VerificationSpec, valid_oob_token,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

use crate::broker::{
    RuntimeBroker, current_active_attempt_id, resolve_effective_attempt_id_in_state,
};
use crate::{Result, RuntimeError, now_ms};

pub const OOB_DEFAULT_TTL_SECS: u64 = 86_400;
pub const OOB_MAX_TTL_SECS: u64 = 7 * 86_400;
pub const OOB_MAX_READ_BYTES: usize = 16 * 1024;
pub const OOB_READ_TIMEOUT: Duration = Duration::from_secs(3);
pub const OOB_MAX_HITS_PER_TOKEN: usize = 16;
pub const OOB_UNKNOWN_NOISE_PER_MIN_PER_IP: u32 = 30;

const TRANSPARENT_GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

// ---------------------------------------------------------------------------
// Layer 1: Process-Wide Self-OOB Registry
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct RegisteredSelfOobDaemon {
    port: u16,
    endpoints: BTreeSet<SocketAddr>,
    host_ports: BTreeSet<(String, u16)>,
}

static NEXT_DAEMON_REG_ID: AtomicU64 = AtomicU64::new(1);

fn self_oob_registry() -> &'static RwLock<BTreeMap<u64, RegisteredSelfOobDaemon>> {
    static REG: OnceLock<RwLock<BTreeMap<u64, RegisteredSelfOobDaemon>>> = OnceLock::new();
    REG.get_or_init(|| RwLock::new(BTreeMap::new()))
}

pub(crate) fn is_valid_kernel_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

pub(crate) fn normalize_ip_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

/// Enumerate the local machine's own IPv4/IPv6 network interface addresses.
pub(crate) fn detect_local_interface_ips() -> BTreeSet<IpAddr> {
    let mut ips = BTreeSet::from([
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    ]);
    #[cfg(unix)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 && !ifap.is_null() {
            let mut cur = ifap;
            while !cur.is_null() {
                let addr_ptr = (*cur).ifa_addr;
                if !addr_ptr.is_null() {
                    let fam = i32::from((*addr_ptr).sa_family);
                    if fam == libc::AF_INET {
                        let sin = &*(addr_ptr as *const libc::sockaddr_in);
                        let v4 = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                        ips.insert(IpAddr::V4(v4));
                    } else if fam == libc::AF_INET6 {
                        let sin6 = &*(addr_ptr as *const libc::sockaddr_in6);
                        let v6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        ips.insert(normalize_ip_addr(IpAddr::V6(v6)));
                    }
                }
                cur = (*cur).ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    ips
}

fn build_self_oob_entry(
    port: u16,
    public_host_port: Option<&(String, u16)>,
    public_resolved_ips: &[IpAddr],
) -> RegisteredSelfOobDaemon {
    let mut endpoints = BTreeSet::new();
    for ip in detect_local_interface_ips() {
        endpoints.insert(SocketAddr::new(ip, port));
    }
    // Common Docker bridge / host-gateway addresses on Linux & macOS/Windows Docker Desktop.
    for gw in [
        Ipv4Addr::new(172, 17, 0, 1),
        Ipv4Addr::new(172, 18, 0, 1),
        Ipv4Addr::new(192, 168, 65, 1),
        Ipv4Addr::new(192, 168, 65, 254),
    ] {
        endpoints.insert(SocketAddr::new(IpAddr::V4(gw), port));
    }

    let mut host_ports = BTreeSet::from([
        ("localhost".to_string(), port),
        ("127.0.0.1".to_string(), port),
        ("::1".to_string(), port),
        ("0.0.0.0".to_string(), port),
        ("::".to_string(), port),
        ("host.docker.internal".to_string(), port),
        ("gateway.docker.internal".to_string(), port),
    ]);

    if let Some((pub_host, pub_port)) = public_host_port {
        let h_lc = pub_host
            .trim()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !h_lc.is_empty() {
            host_ports.insert((h_lc.clone(), *pub_port));
            if let Ok(ip) = h_lc.parse::<IpAddr>() {
                endpoints.insert(SocketAddr::new(normalize_ip_addr(ip), *pub_port));
            }
        }
        for &ip in public_resolved_ips {
            endpoints.insert(SocketAddr::new(normalize_ip_addr(ip), *pub_port));
        }
    }

    RegisteredSelfOobDaemon {
        port,
        endpoints,
        host_ports,
    }
}

/// Snapshot all active process-wide forbidden self-OOB `SocketAddr`s (`14.4` Layer 1).
pub fn forbidden_self_oob_endpoints() -> BTreeSet<SocketAddr> {
    let Ok(guard) = self_oob_registry().read() else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for entry in guard.values() {
        out.extend(entry.endpoints.iter().copied());
    }
    out
}

/// Snapshot all active process-wide forbidden self-OOB `(host_lowercase, port)` pairs.
pub fn forbidden_self_oob_host_ports() -> BTreeSet<(String, u16)> {
    let Ok(guard) = self_oob_registry().read() else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for entry in guard.values() {
        out.extend(entry.host_ports.iter().cloned());
    }
    out
}

pub fn is_forbidden_self_oob_port(port: u16) -> bool {
    self_oob_registry()
        .read()
        .ok()
        .is_some_and(|g| g.values().any(|e| e.port == port))
}

/// Layer 1 outbound guard enforced by `risk_gate.rs`, `EgressProxy`, and browser gates:
/// rejects requests targeting Holmes's own OOB callback listener by `(host, port)` OR by any
/// resolved `SocketAddr` (even when `resolved_addrs` is empty under upstream proxy remote-DNS).
pub fn check_not_self_oob_target(
    host: &str,
    port: u16,
    resolved_addrs: &[SocketAddr],
) -> Result<()> {
    let clean_host_lc = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let Ok(guard) = self_oob_registry().read() else {
        return Ok(());
    };
    if guard.is_empty() {
        return Ok(());
    }
    for entry in guard.values() {
        if entry.host_ports.contains(&(clean_host_lc.clone(), port)) {
            return Err(RuntimeError::Denied(format!(
                "Anti-Self-Ping Layer 1: outbound access to Holmes OOB callback listener '{clean_host_lc}:{port}' is strictly forbidden"
            )));
        }
        if let Ok(ip) = clean_host_lc.parse::<IpAddr>() {
            let norm_addr = SocketAddr::new(normalize_ip_addr(ip), port);
            if entry.endpoints.contains(&norm_addr)
                || (port == entry.port && (ip.is_loopback() || ip.is_unspecified()))
            {
                return Err(RuntimeError::Denied(format!(
                    "Anti-Self-Ping Layer 1: outbound access to Holmes OOB callback endpoint '{norm_addr}' is strictly forbidden"
                )));
            }
        }
        for addr in resolved_addrs {
            let norm_addr = SocketAddr::new(normalize_ip_addr(addr.ip()), addr.port());
            if entry.endpoints.contains(&norm_addr)
                || (norm_addr.port() == entry.port
                    && (norm_addr.ip().is_loopback() || norm_addr.ip().is_unspecified()))
            {
                return Err(RuntimeError::Denied(format!(
                    "Anti-Self-Ping Layer 1: '{clean_host_lc}:{port}' resolved to Holmes OOB callback endpoint '{norm_addr}', which is strictly forbidden"
                )));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Configuration, Metadata & Causal Proof Types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct PersistentOobConfig {
    pub platform_root: PathBuf,
    pub bind_host: String,
    pub preferred_port: Option<u16>,
    pub require_exact_port: bool,
    pub oob_public_url: Option<String>,
}

impl PersistentOobConfig {
    pub fn new(platform_root: impl Into<PathBuf>) -> Self {
        Self {
            platform_root: platform_root.into(),
            bind_host: "127.0.0.1".into(),
            preferred_port: None,
            require_exact_port: false,
            oob_public_url: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OobListenerMetadata {
    pub host: String,
    pub port: u16,
    pub pid: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OobRouteEntry {
    pub case_id: String,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug)]
pub struct MintOobCanaryRequest {
    pub case_id: String,
    pub actor: ActorRole,
    pub actor_id: String,
    pub intent_id: Option<String>,
    pub hypothesis_id: Option<String>,
    pub finding_id: Option<String>,
    pub target_surface: Option<String>,
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OobCausalHitProof {
    pub causal_verified: bool,
    pub delivery_execution_id: Option<String>,
    pub delivery_artifact_hash: Option<String>,
    pub attempt_id: Option<String>,
}

#[derive(Clone, Debug)]
pub struct OobWakeupNotification {
    pub case_id: String,
    pub token: String,
    pub hit_id: String,
    pub finding_id: Option<String>,
    pub hypothesis_id: Option<String>,
    pub delivery_execution_id: Option<String>,
    pub delivery_artifact_hash: Option<String>,
    pub callback_artifact_hash: String,
}

pub type AsyncOobWakeupHook =
    Arc<dyn Fn(OobWakeupNotification) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

#[derive(Clone)]
struct RegisteredCaseHandle {
    store: CaseStore,
    weak_broker: Option<Weak<RuntimeBroker>>,
}

struct OobDaemonSharedState {
    oob_dir: PathBuf,
    bind_addr: SocketAddr,
    public_base_url: Option<String>,
    reg_id: u64,
    cases: RwLock<HashMap<String, RegisteredCaseHandle>>,
    wakeup_hook: RwLock<Option<AsyncOobWakeupHook>>,
    valid_token_hits: Mutex<HashMap<String, usize>>,
    per_token_ip_hits: Mutex<HashMap<(String, IpAddr), usize>>,
    unknown_ip_buckets: Mutex<HashMap<IpAddr, (u64, u32)>>,
    alive: AtomicBool,
}

pub struct PersistentOobDaemon {
    shared: Arc<OobDaemonSharedState>,
    shutdown_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    join_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for PersistentOobDaemon {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl PersistentOobDaemon {
    pub async fn start(config: PersistentOobConfig) -> Result<Arc<Self>> {
        let oob_dir = resolve_oob_storage_dir(&config.platform_root);
        fs::create_dir_all(&oob_dir)?;
        let listener_json_path = oob_dir.join("listener.json");

        let persisted_port = fs::read(&listener_json_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<OobListenerMetadata>(&b).ok())
            .map(|m| m.port)
            .filter(|&p| p > 0);
        let desired_port = config.preferred_port.or(persisted_port).unwrap_or(0);
        let bind_host = if config.bind_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            config.bind_host.trim()
        };

        let listener = match TcpListener::bind((bind_host, desired_port)).await {
            Ok(l) => l,
            Err(err)
                if desired_port != 0
                    && !config.require_exact_port
                    && err.kind() == std::io::ErrorKind::AddrInUse =>
            {
                TcpListener::bind((bind_host, 0)).await?
            }
            Err(err) => return Err(RuntimeError::Io(err)),
        };

        let bind_addr = listener.local_addr()?;
        let meta = OobListenerMetadata {
            host: bind_addr.ip().to_string(),
            port: bind_addr.port(),
            pid: std::process::id(),
        };
        write_json_atomic(&listener_json_path, &meta)?;

        // Ensure `routes.json` exists and prune any expired routes on startup.
        let _ = modify_routes_locked(&oob_dir, |_routes| {})?;

        let (public_base_url, public_host_port, public_ips) =
            resolve_optional_public_oob_url(config.oob_public_url.as_deref()).await?;

        let reg_id = NEXT_DAEMON_REG_ID.fetch_add(1, Ordering::Relaxed);
        let self_entry =
            build_self_oob_entry(bind_addr.port(), public_host_port.as_ref(), &public_ips);
        if let Ok(mut guard) = self_oob_registry().write() {
            guard.insert(reg_id, self_entry);
        }

        let shared = Arc::new(OobDaemonSharedState {
            oob_dir,
            bind_addr,
            public_base_url,
            reg_id,
            cases: RwLock::new(HashMap::new()),
            wakeup_hook: RwLock::new(None),
            valid_token_hits: Mutex::new(HashMap::new()),
            per_token_ip_hits: Mutex::new(HashMap::new()),
            unknown_ip_buckets: Mutex::new(HashMap::new()),
            alive: AtomicBool::new(true),
        });

        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let shared_for_loop = Arc::clone(&shared);
        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    acc = listener.accept() => {
                        let Ok((mut stream, peer_addr)) = acc else {
                            continue;
                        };
                        let st = Arc::clone(&shared_for_loop);
                        tokio::spawn(async move {
                            let _ = handle_oob_tcp_connection(&st, &mut stream, peer_addr).await;
                        });
                    }
                }
            }
            shared_for_loop.alive.store(false, Ordering::Release);
        });

        Ok(Arc::new(Self {
            shared,
            shutdown_tx: Mutex::new(Some(shutdown_tx)),
            join_handle: Mutex::new(Some(join_handle)),
        }))
    }

    pub fn addr(&self) -> SocketAddr {
        self.shared.bind_addr
    }

    pub fn port(&self) -> u16 {
        self.shared.bind_addr.port()
    }

    pub fn oob_dir(&self) -> &Path {
        &self.shared.oob_dir
    }

    pub fn is_alive(&self) -> bool {
        self.shared.alive.load(Ordering::Acquire)
    }

    pub fn shutdown(&self) {
        self.shared.alive.store(false, Ordering::Release);
        if let Ok(mut guard) = self_oob_registry().write() {
            guard.remove(&self.shared.reg_id);
        }
        if let Ok(mut tx_opt) = self.shutdown_tx.lock()
            && let Some(tx) = tx_opt.take()
        {
            let _ = tx.send(());
        }
        if let Ok(mut jh_opt) = self.join_handle.lock()
            && let Some(jh) = jh_opt.take()
        {
            jh.abort();
        }
    }

    /// Register a Case's `Weak<RuntimeBroker>` for live callback attribution and background wakeup.
    pub fn register_case_broker(&self, case_id: &str, broker: Weak<RuntimeBroker>) {
        if let Some(strong) = broker.upgrade()
            && let Ok(mut guard) = self.shared.cases.write()
        {
            guard.insert(
                case_id.trim().to_string(),
                RegisteredCaseHandle {
                    store: strong.store().clone(),
                    weak_broker: Some(broker),
                },
            );
        }
    }

    /// Register a Case's `CaseStore` directly (useful when holding a cloned `RuntimeBroker` or `CaseStore`).
    pub fn register_case_store(&self, case_id: &str, store: CaseStore) {
        if let Ok(mut guard) = self.shared.cases.write() {
            let weak_existing = guard
                .get(case_id.trim())
                .and_then(|h| h.weak_broker.clone());
            guard.insert(
                case_id.trim().to_string(),
                RegisteredCaseHandle {
                    store,
                    weak_broker: weak_existing,
                },
            );
        }
    }

    pub fn set_async_wakeup_hook(&self, hook: Option<AsyncOobWakeupHook>) {
        if let Ok(mut guard) = self.shared.wakeup_hook.write() {
            *guard = hook;
        }
    }

    pub fn has_async_wakeup_hook(&self) -> bool {
        self.shared
            .wakeup_hook
            .read()
            .ok()
            .is_some_and(|g| g.is_some())
    }

    pub fn callback_url_for(&self, token: &str, suffix: &str) -> String {
        let clean_suffix = if suffix.is_empty() {
            String::new()
        } else if suffix.starts_with('/') || suffix.starts_with('.') {
            suffix.to_string()
        } else {
            format!("/{suffix}")
        };
        if let Some(ref base) = self.shared.public_base_url {
            format!("{}/{token}{clean_suffix}", base.trim_end_matches('/'))
        } else {
            let host = if self.shared.bind_addr.ip().is_unspecified() {
                "127.0.0.1".to_string()
            } else {
                self.shared.bind_addr.ip().to_string()
            };
            format!("http://{host}:{}/{token}{clean_suffix}", self.port())
        }
    }

    /// Mint a fresh `oob-<24hex>` canary token (default TTL `86_400s`, max `7d`), persist its
    /// minimal routing entry into `routes.json`, and register `OobCanaryRecord` on `CaseStore`.
    pub fn mint_canary(&self, req: MintOobCanaryRequest) -> Result<OobCanaryRecord> {
        let case_id = req.case_id.trim().to_string();
        if case_id.is_empty() {
            return Err(RuntimeError::Denied("mint_canary requires case_id".into()));
        }
        let handle = self
            .shared
            .cases
            .read()
            .ok()
            .and_then(|g| g.get(&case_id).cloned())
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "Case '{case_id}' is not registered with PersistentOobDaemon"
                ))
            })?;

        let state = handle.store.read_arc()?;
        let ttl_secs = req
            .ttl_secs
            .unwrap_or(OOB_DEFAULT_TTL_SECS)
            .clamp(1, OOB_MAX_TTL_SECS);
        let registered_at_ms = now_ms();
        let expires_at_ms = registered_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));

        let hex_a = Uuid::new_v4().simple().to_string();
        let hex_b = Uuid::new_v4().simple().to_string();
        let token = format!("oob-{}{}", &hex_a[..12], &hex_b[..12]);

        let attempt_id = current_active_attempt_id()
            .or_else(|| resolve_effective_attempt_id_in_state(&state, req.intent_id.as_deref()));

        let canary = OobCanaryRecord {
            token: token.clone(),
            attempt_id,
            intent_id: req.intent_id,
            execution_id: None,
            delivery_artifact_hash: None,
            hypothesis_id: req.hypothesis_id,
            finding_id: req.finding_id,
            target_surface: req.target_surface,
            registered_at_ms,
            expires_at_ms: Some(expires_at_ms),
            hits: Vec::new(),
            updated_at_revision: 0,
        };
        canary.validate()?;

        modify_routes_locked(&self.shared.oob_dir, |routes| {
            routes.insert(
                token.clone(),
                OobRouteEntry {
                    case_id: case_id.clone(),
                    expires_at_ms,
                },
            );
        })?;

        let updated = handle
            .store
            .register_oob_canary(req.actor, req.actor_id, canary)?;
        updated
            .oob_canaries
            .get(&token)
            .cloned()
            .ok_or_else(|| RuntimeError::Denied("failed to read registered OOB canary".into()))
    }

    /// Process a raw inbound HTTP callback payload with explicit `peer_addr` (used both by live
    /// TCP accept sockets and deterministic unit tests exercising `ContainerLab` bridge peer IPs).
    pub async fn process_inbound_http_bytes(
        &self,
        peer_addr: SocketAddr,
        raw_req: &[u8],
    ) -> Vec<u8> {
        process_oob_http_payload(&self.shared, peer_addr, raw_req).await
    }
}

// ---------------------------------------------------------------------------
// File Locking & Persistence Helpers (`routes.json` & `listener.json`)
// ---------------------------------------------------------------------------

fn resolve_oob_storage_dir(platform_root: &Path) -> PathBuf {
    if platform_root.ends_with("platform/oob") {
        platform_root.to_path_buf()
    } else {
        platform_root.join("platform").join("oob")
    }
}

fn write_json_atomic<T: Serialize>(target: &Path, val: &T) -> Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(val)?;
    let tmp_name = format!(
        ".tmp.{}.{}.json",
        target.file_name().and_then(|s| s.to_str()).unwrap_or("oob"),
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let tmp_path = target.with_file_name(tmp_name);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, target)?;
    Ok(())
}

fn modify_routes_locked<F>(oob_dir: &Path, mutate: F) -> Result<BTreeMap<String, OobRouteEntry>>
where
    F: FnOnce(&mut BTreeMap<String, OobRouteEntry>),
{
    fs::create_dir_all(oob_dir)?;
    let lock_path = oob_dir.join("routes.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    lock_file.lock_exclusive()?;

    let routes_path = oob_dir.join("routes.json");
    let now = now_ms();
    let mut routes: BTreeMap<String, OobRouteEntry> = if routes_path.is_file() {
        fs::read(&routes_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    routes.retain(|tok, entry| valid_oob_token(tok) && entry.expires_at_ms > now);
    mutate(&mut routes);
    write_json_atomic(&routes_path, &routes)?;
    let _ = lock_file.unlock();
    Ok(routes)
}

fn lookup_route_locked(oob_dir: &Path, token: &str) -> Option<OobRouteEntry> {
    if !valid_oob_token(token) {
        return None;
    }
    let routes_path = oob_dir.join("routes.json");
    let lock_path = oob_dir.join("routes.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .ok()?;
    let _ = lock_file.lock_shared();
    let bytes = fs::read(&routes_path).ok()?;
    let _ = lock_file.unlock();
    let routes: BTreeMap<String, OobRouteEntry> = serde_json::from_slice(&bytes).ok()?;
    let entry = routes.get(token)?.clone();
    (entry.expires_at_ms > now_ms()).then_some(entry)
}

async fn resolve_optional_public_oob_url(
    raw_opt: Option<&str>,
) -> Result<(Option<String>, Option<(String, u16)>, Vec<IpAddr>)> {
    let Some(raw) = raw_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None, Vec::new()));
    };
    let parsed = Url::parse(raw)
        .map_err(|e| RuntimeError::Denied(format!("invalid oob_public_url '{raw}': {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(RuntimeError::Denied(
            "oob_public_url must use http or https".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| RuntimeError::Denied("oob_public_url is missing host".into()))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let clean_host = host.trim_matches(['[', ']']).to_string();
    let mut resolved_ips = Vec::new();
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        resolved_ips.push(normalize_ip_addr(ip));
    } else if let Ok(Ok(iter)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((clean_host.as_str(), port)),
    )
    .await
    {
        for sa in iter {
            let nip = normalize_ip_addr(sa.ip());
            if !resolved_ips.contains(&nip) {
                resolved_ips.push(nip);
            }
        }
    }
    Ok((
        Some(raw.trim_end_matches('/').to_string()),
        Some((clean_host, port)),
        resolved_ips,
    ))
}

// ---------------------------------------------------------------------------
// Inbound HTTP Parsing, Rate Buckets, Layer 2 & Layer 3 Causal Verification
// ---------------------------------------------------------------------------

async fn handle_oob_tcp_connection(
    shared: &Arc<OobDaemonSharedState>,
    stream: &mut tokio::net::TcpStream,
    peer_addr: SocketAddr,
) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let _ = tokio::time::timeout(OOB_READ_TIMEOUT, async {
        let mut chunk = [0u8; 4096];
        loop {
            if buf.len() >= OOB_MAX_READ_BYTES {
                break;
            }
            let max_take = (OOB_MAX_READ_BYTES - buf.len()).min(chunk.len());
            let Ok(n) = stream.read(&mut chunk[..max_take]).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(hdr_pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let body_start = hdr_pos + 4;
                let hdr_text = String::from_utf8_lossy(&buf[..hdr_pos]);
                let content_len = hdr_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0)
                    .min(OOB_MAX_READ_BYTES.saturating_sub(body_start));
                if buf.len() >= body_start + content_len {
                    break;
                }
            }
        }
    })
    .await;

    if buf.is_empty() {
        return Ok(());
    }
    let resp_bytes = process_oob_http_payload(shared, peer_addr, &buf).await;
    if !resp_bytes.is_empty() {
        let _ = stream.write_all(&resp_bytes).await;
        let _ = stream.shutdown().await;
    }
    Ok(())
}

fn build_safe_oob_http_response(clean_path: &str) -> Vec<u8> {
    let path_lc = clean_path.to_ascii_lowercase();
    let sec_headers = "Content-Security-Policy: sandbox\r\n\
                       X-Content-Type-Options: nosniff\r\n\
                       Access-Control-Allow-Origin: *\r\n\
                       Cache-Control: no-store\r\n\
                       Connection: close\r\n";
    if path_lc.ends_with(".js") {
        let body = b"/*ok*/";
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nContent-Length: {}\r\n{sec_headers}\r\n",
            body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        out
    } else if path_lc.ends_with(".gif") {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: {}\r\n{sec_headers}\r\n",
            TRANSPARENT_GIF_1X1.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(TRANSPARENT_GIF_1X1);
        out
    } else {
        format!("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n{sec_headers}\r\n").into_bytes()
    }
}

fn extract_oob_token_candidate(
    raw_target: &str,
    headers: &BTreeMap<String, String>,
) -> Option<String> {
    static OOB_RE: OnceLock<Regex> = OnceLock::new();
    let re = OOB_RE
        .get_or_init(|| Regex::new(r"\boob-[0-9a-fA-F]{24}\b").expect("valid oob-<24hex> regex"));
    if let Some(m) = re.find(raw_target) {
        return Some(m.as_str().to_ascii_lowercase());
    }
    if let Some(host_hdr) = headers.get("host")
        && let Some(m) = re.find(host_hdr)
    {
        return Some(m.as_str().to_ascii_lowercase());
    }
    let clean_path = raw_target.split('?').next().unwrap_or(raw_target);
    for seg in clean_path.split('/') {
        let candidate = seg.trim().trim_end_matches(".js").trim_end_matches(".gif");
        if candidate.starts_with("oob-") && valid_oob_token(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

fn check_unknown_noise_rate_limit(shared: &OobDaemonSharedState, peer_ip: IpAddr) -> bool {
    let now_min = now_ms() / 60_000;
    let mut guard = shared
        .unknown_ip_buckets
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.len() >= 4096 {
        guard.retain(|_, (win, _)| *win == now_min);
    }
    let entry = guard.entry(peer_ip).or_insert((now_min, 0));
    if entry.0 != now_min {
        *entry = (now_min, 0);
    }
    if entry.1 >= OOB_UNKNOWN_NOISE_PER_MIN_PER_IP {
        false
    } else {
        entry.1 += 1;
        true
    }
}

fn reserve_valid_token_hit_slot(
    shared: &OobDaemonSharedState,
    token: &str,
    peer_ip: IpAddr,
) -> bool {
    let mut tok_guard = shared
        .valid_token_hits
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let total = tok_guard.entry(token.to_string()).or_insert(0);
    if *total >= OOB_MAX_HITS_PER_TOKEN {
        return false;
    }
    *total += 1;
    drop(tok_guard);

    if let Ok(mut ip_guard) = shared.per_token_ip_hits.lock() {
        let per_pair = ip_guard.entry((token.to_string(), peer_ip)).or_insert(0);
        *per_pair += 1;
    }
    true
}

fn is_container_or_private_bridge_ip(ip: IpAddr) -> bool {
    match normalize_ip_addr(ip) {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn case_authorizes_loopback_or_local_host(state: &CaseState, local_ips: &BTreeSet<IpAddr>) -> bool {
    for target in state.targets.values() {
        match target {
            TargetSpec::WebOrigin { origin, .. } => {
                if let Ok(u) = Url::parse(origin)
                    && let Some(h) = u.host_str()
                {
                    let clean = h.trim_matches(['[', ']']);
                    if clean.eq_ignore_ascii_case("localhost") {
                        return true;
                    }
                    if let Ok(ip) = clean.parse::<IpAddr>() {
                        let nip = normalize_ip_addr(ip);
                        if nip.is_loopback() || local_ips.contains(&nip) {
                            return true;
                        }
                    }
                }
            }
            TargetSpec::HostPort { host, .. } => {
                let clean = host.trim().trim_matches(['[', ']']);
                if clean.eq_ignore_ascii_case("localhost") {
                    return true;
                }
                if let Ok(ip) = clean.parse::<IpAddr>() {
                    let nip = normalize_ip_addr(ip);
                    if nip.is_loopback() || local_ips.contains(&nip) {
                        return true;
                    }
                }
            }
            TargetSpec::Cidr { .. } => {
                if target.matches_network("127.0.0.1", None)
                    || target.matches_network("::1", None)
                    || local_ips
                        .iter()
                        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
                        .any(|ip| target.matches_network(&ip.to_string(), None))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn case_authorizes_container_lab_or_private_cidr(state: &CaseState) -> bool {
    for target in state.targets.values() {
        match target {
            TargetSpec::ContainerLab { .. } => return true,
            TargetSpec::Cidr { cidr, .. } => {
                let head = cidr.split('/').next().unwrap_or("").trim();
                if let Ok(ip) = head.parse::<IpAddr>()
                    && is_container_or_private_bridge_ip(ip)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Layer 2 inbound peer IP check (`14.4`):
/// - When Case has NO authorized loopback/host-local target AND NO `ContainerLab` / private
///   container CIDR target, drops callbacks from loopback or local host interface IPs.
/// - When `ContainerLab` / private container CIDR IS authorized (without loopback target), allows
///   Docker/container bridge private IPs (`172.17.x.x`, `10.x.x.x`, etc., excluding host loopback
///   and the host's own interface IPs) through to Layer 3.
fn passes_layer2_inbound_peer_filter(state: &CaseState, peer_ip: IpAddr) -> bool {
    let norm_peer = normalize_ip_addr(peer_ip);
    let local_ips = detect_local_interface_ips();
    let has_local_target = case_authorizes_loopback_or_local_host(state, &local_ips);
    if has_local_target {
        return true;
    }
    let has_container_target = case_authorizes_container_lab_or_private_cidr(state);
    let is_loopback_or_unspec = norm_peer.is_loopback() || norm_peer.is_unspecified();
    let is_host_own_ip = local_ips.contains(&norm_peer);

    if is_loopback_or_unspec || is_host_own_ip {
        return false;
    }
    if !has_container_target && is_container_or_private_bridge_ip(norm_peer) {
        // Without ContainerLab/private CIDR or local target, reject local private subnet self-pings.
        return false;
    }
    true
}

fn execution_targets_in_scope_non_oob(
    state: &CaseState,
    exec: &holmes_kernel::ExecutionRecord,
    oob_port: u16,
    req_url_from_artifact: Option<&str>,
) -> bool {
    let check_url = |raw_u: &str| -> Option<bool> {
        let parsed = Url::parse(raw_u).ok()?;
        let host = parsed.host_str()?;
        let opt_port = parsed.port_or_known_default();
        let eff_port = opt_port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        if eff_port == oob_port || check_not_self_oob_target(host, eff_port, &[]).is_err() {
            return Some(false);
        }
        Some(state.is_network_in_scope(host, opt_port))
    };

    if let Some(u) = req_url_from_artifact
        && let Some(verdict) = check_url(u)
    {
        return verdict;
    }
    if let Some(ref ep) = exec.endpoint {
        let full = format!("{}{}", ep.origin.trim_end_matches('/'), ep.path);
        if let Some(verdict) = check_url(&full) {
            return verdict;
        }
    }
    if let Some(ref tgt) = exec.target {
        let trimmed = tgt.trim();
        if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            && let Some(verdict) = check_url(trimmed)
        {
            return verdict;
        }
        let (h, p_opt) = if let Some((lhs, rhs)) = trimmed.rsplit_once(':')
            && !lhs.contains(':')
            && let Ok(p) = rhs.parse::<u16>()
        {
            (lhs, Some(p))
        } else {
            (trimmed, None)
        };
        if p_opt == Some(oob_port) {
            return false;
        }
        if let Some(p) = p_opt
            && check_not_self_oob_target(h, p, &[]).is_err()
        {
            return false;
        }
        if !h.is_empty() && state.is_network_in_scope(h, p_opt) {
            return true;
        }
    }
    false
}

/// Layer 3 Causal Delivery Proof (`14.4 lines 773-792`):
/// Scans `CaseState.executions` for an execution on `case_id` with `started_at_ms <= hit_ts_ms`
/// whose target is in-scope and NOT the OOB port, and whose request artifact (or `args_preview`)
/// contains the exact `token` string.
fn verify_layer3_causal_delivery(
    store: &CaseStore,
    state: &CaseState,
    canary: &OobCanaryRecord,
    token: &str,
    hit_ts_ms: u64,
    oob_port: u16,
) -> OobCausalHitProof {
    let mut candidates: Vec<&holmes_kernel::ExecutionRecord> = state
        .executions
        .values()
        .filter(|ex| ex.status != ExecutionStatus::Denied && ex.started_at_ms <= hit_ts_ms)
        .collect();
    // Prefer most recent delivery execution before or at `hit_ts_ms` (deterministic tie-break by id).
    candidates.sort_by(|a, b| {
        b.started_at_ms
            .cmp(&a.started_at_ms)
            .then_with(|| b.id.cmp(&a.id))
    });

    for exec in candidates {
        let mut matched_art_hash: Option<String> = None;
        let mut req_url_in_art: Option<String> = None;

        for hash in &exec.artifact_hashes {
            let Ok(bytes) = store.read_artifact(hash) else {
                continue;
            };
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                if let Some(req_sec) = val.get("request") {
                    req_url_in_art = req_sec
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned);
                    let req_serialized = req_sec.to_string();
                    if req_serialized.contains(token) {
                        matched_art_hash = Some(hash.clone());
                        break;
                    }
                } else {
                    // Shell / script receipt artifact: inspect command/args/stdin (never arbitrary response echo).
                    let mut outbound_text = String::new();
                    for key in ["command", "args", "stdin"] {
                        if let Some(v) = val.get(key) {
                            outbound_text.push_str(&v.to_string());
                            outbound_text.push('\n');
                        }
                    }
                    if outbound_text.contains(token) {
                        matched_art_hash = Some(hash.clone());
                        break;
                    }
                }
            } else if String::from_utf8_lossy(&bytes).contains(token) {
                matched_art_hash = Some(hash.clone());
                break;
            }
        }

        let in_args_preview = exec.args_preview.contains(token);
        if matched_art_hash.is_none() && !in_args_preview {
            continue;
        }
        if !execution_targets_in_scope_non_oob(state, exec, oob_port, req_url_in_art.as_deref()) {
            continue;
        }

        let delivery_artifact_hash = matched_art_hash
            .or_else(|| exec.artifact_hashes.iter().next().cloned())
            .or_else(|| canary.delivery_artifact_hash.clone());
        let attempt_id = exec
            .attempt_id
            .clone()
            .or_else(|| canary.attempt_id.clone());

        return OobCausalHitProof {
            causal_verified: true,
            delivery_execution_id: Some(exec.id.clone()),
            delivery_artifact_hash,
            attempt_id,
        };
    }

    OobCausalHitProof {
        causal_verified: false,
        delivery_execution_id: None,
        delivery_artifact_hash: None,
        attempt_id: canary.attempt_id.clone(),
    }
}

/// Extract the persisted [`OobCausalHitProof`] from a callback artifact recorded by
/// [`PersistentOobDaemon`] (falling back to explicit `OobCanaryRecord` delivery anchors when
/// `callback_artifact_hash` was seeded directly in non-daemon tests).
pub fn parse_oob_callback_causal_proof(
    store: &CaseStore,
    state: &CaseState,
    canary: &OobCanaryRecord,
    hit: &OobHitSummary,
) -> OobCausalHitProof {
    if let Ok(bytes) = store.read_artifact(&hit.callback_artifact_hash)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(cv) = val
            .get("causal_verified")
            .and_then(serde_json::Value::as_bool)
    {
        let delivery_execution_id = val
            .get("delivery_execution_id")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let delivery_artifact_hash = val
            .get("delivery_artifact_hash")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let attempt_id = val
            .get("attempt_id")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .or_else(|| canary.attempt_id.clone());
        let anchors_exist = delivery_artifact_hash
            .as_deref()
            .is_some_and(|h| state.artifacts.contains_key(h))
            && delivery_execution_id
                .as_deref()
                .is_some_and(|eid| state.executions.contains_key(eid));
        return OobCausalHitProof {
            causal_verified: cv && anchors_exist,
            delivery_execution_id,
            delivery_artifact_hash,
            attempt_id,
        };
    }

    // Fallback for direct ledger unit tests where `OobCanaryRecord` explicitly anchored
    // `execution_id` + `delivery_artifact_hash`.
    let anchors_valid = canary
        .delivery_artifact_hash
        .as_deref()
        .is_some_and(|h| state.artifacts.contains_key(h))
        && canary
            .execution_id
            .as_deref()
            .is_some_and(|eid| state.executions.contains_key(eid));
    OobCausalHitProof {
        causal_verified: anchors_valid,
        delivery_execution_id: canary.execution_id.clone(),
        delivery_artifact_hash: canary.delivery_artifact_hash.clone(),
        attempt_id: canary.attempt_id.clone(),
    }
}

async fn process_oob_http_payload(
    shared: &Arc<OobDaemonSharedState>,
    peer_addr: SocketAddr,
    raw_req: &[u8],
) -> Vec<u8> {
    let bounded = &raw_req[..raw_req.len().min(OOB_MAX_READ_BYTES)];
    let hdr_end = bounded
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(bounded.len());
    let head_str = String::from_utf8_lossy(&bounded[..hdr_end]);
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let raw_target = parts.next().unwrap_or("/");
    let clean_path = raw_target.split('?').next().unwrap_or("/");
    let safe_resp = build_safe_oob_http_response(clean_path);

    let mut req_headers = BTreeMap::new();
    for line in lines.take(64) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            if !kl.is_empty() && kl.len() <= 128 {
                let val_str = if crate::redaction::is_sensitive_header_name(&kl) {
                    "<redacted>".to_string()
                } else {
                    v.trim().chars().take(512).collect()
                };
                req_headers.insert(kl, val_str);
            }
        }
    }

    let peer_ip = normalize_ip_addr(peer_addr.ip());
    let Some(token) = extract_oob_token_candidate(raw_target, &req_headers) else {
        let _ = check_unknown_noise_rate_limit(shared, peer_ip);
        return safe_resp;
    };

    let Some(route) = lookup_route_locked(&shared.oob_dir, &token) else {
        let _ = check_unknown_noise_rate_limit(shared, peer_ip);
        return safe_resp;
    };

    let Some(case_handle) = shared
        .cases
        .read()
        .ok()
        .and_then(|g| g.get(&route.case_id).cloned())
    else {
        return safe_resp;
    };

    let Ok(state) = case_handle.store.read_arc() else {
        return safe_resp;
    };
    let Some(canary) = state.oob_canaries.get(&token).cloned() else {
        return safe_resp;
    };
    if canary.expires_at_ms.is_some_and(|exp| now_ms() >= exp) {
        return safe_resp;
    }

    // Layer 2: Inbound Peer IP Source Filter (`14.4`).
    if !passes_layer2_inbound_peer_filter(&state, peer_ip) {
        return safe_resp;
    }

    // Preserve first `16` valid hits per token.
    if !reserve_valid_token_hit_slot(shared, &token, peer_ip) {
        return safe_resp;
    }

    let hit_ts_ms = now_ms();
    let hit_id = format!("oobhit-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let body_slice = if hdr_end + 4 <= bounded.len() {
        &bounded[hdr_end + 4..]
    } else {
        &[]
    };
    let body_preview = String::from_utf8_lossy(body_slice).into_owned();

    // Layer 3: Causal Delivery Proof (`14.4`).
    let proof = verify_layer3_causal_delivery(
        &case_handle.store,
        &state,
        &canary,
        &token,
        hit_ts_ms,
        shared.bind_addr.port(),
    );

    let callback_doc = serde_json::json!({
        "token": token,
        "hit_id": hit_id,
        "protocol": "http",
        "source_ip": peer_ip.to_string(),
        "observed_at_ms": hit_ts_ms,
        "method": method,
        "path": raw_target.chars().take(512).collect::<String>(),
        "headers": req_headers,
        "body_preview": body_preview,
        "causal_verified": proof.causal_verified,
        "delivery_execution_id": proof.delivery_execution_id,
        "delivery_artifact_hash": proof.delivery_artifact_hash,
        "attempt_id": proof.attempt_id,
    });
    let Ok(cb_bytes) = serde_json::to_vec_pretty(&callback_doc) else {
        return safe_resp;
    };
    let Ok(cb_meta) = case_handle.store.store_artifact(
        ActorRole::Runtime,
        OOB_LISTENER_ACTOR_ID,
        "application/vnd.holmes.oob-callback+json",
        format!(
            "OOB {method} {}",
            clean_path.chars().take(120).collect::<String>()
        ),
        &cb_bytes,
    ) else {
        return safe_resp;
    };

    if proof.causal_verified
        && (canary.execution_id.is_none() || canary.delivery_artifact_hash.is_none())
    {
        let mut anchored = canary.clone();
        if anchored.execution_id.is_none() {
            anchored.execution_id = proof.delivery_execution_id.clone();
        }
        if anchored.delivery_artifact_hash.is_none() {
            anchored.delivery_artifact_hash = proof.delivery_artifact_hash.clone();
        }
        if anchored.attempt_id.is_none() {
            anchored.attempt_id = proof.attempt_id.clone();
        }
        let _ = case_handle.store.register_oob_canary(
            ActorRole::Runtime,
            OOB_LISTENER_ACTOR_ID,
            anchored,
        );
    }

    let summary_text = format!(
        "HTTP {method} {} from {peer_ip} [causal_verified={}, delivery_exec={}, attempt={}]",
        clean_path.chars().take(120).collect::<String>(),
        proof.causal_verified,
        proof.delivery_execution_id.as_deref().unwrap_or("none"),
        proof.attempt_id.as_deref().unwrap_or("none"),
    )
    .chars()
    .take(500)
    .collect::<String>();

    let hit_summary = OobHitSummary {
        hit_id: hit_id.clone(),
        protocol: "http".into(),
        source_ip: peer_ip.to_string(),
        observed_at_ms: hit_ts_ms,
        callback_artifact_hash: cb_meta.hash.clone(),
        summary: Some(summary_text),
    };
    #[allow(clippy::disallowed_methods)]
    let cap = OobDaemonCapability::mint_internal_runtime_only();
    let _ = case_handle
        .store
        .record_verified_oob_hit(&cap, &token, hit_summary);

    if let Ok(cur_st) = case_handle.store.read_arc() {
        let prim_id = format!("prim-{token}");
        let needs_record = match cur_st.primitives.get(&prim_id) {
            None => true,
            Some(existing) => !existing.verified && proof.causal_verified,
        };
        if needs_record {
            let _ = case_handle.store.record_primitive(
                ActorRole::Runtime,
                OOB_LISTENER_ACTOR_ID,
                holmes_kernel::Primitive {
                    id: prim_id,
                    kind: "ssrf_pivot".into(),
                    target: canary
                        .target_surface
                        .clone()
                        .unwrap_or_else(|| "*".into()),
                    summary: format!(
                        "Out-of-Band HTTP callback `{method} {}` from `{peer_ip}` (causal_verified={})",
                        clean_path.chars().take(120).collect::<String>(),
                        proof.causal_verified
                    ),
                    conditions: Vec::new(),
                    artifact_hashes: [cb_meta.hash.clone()].into(),
                    reusable_tool_id: None,
                    verified: proof.causal_verified,
                    recorded_at_revision: 0,
                    ..holmes_kernel::Primitive::default()
                },
            );
        }
    }

    if proof.causal_verified {
        let subject = if let Some(ref fid) = canary.finding_id
            && is_valid_kernel_id(fid)
        {
            EvidenceSubject::Finding { id: fid.clone() }
        } else if let Some(ref hid) = canary.hypothesis_id
            && is_valid_kernel_id(hid)
        {
            EvidenceSubject::Hypothesis { id: hid.clone() }
        } else if let Some(ref iid) = canary.intent_id
            && is_valid_kernel_id(iid)
        {
            EvidenceSubject::CoverageCell {
                key: format!("intent:{iid}"),
            }
        } else {
            EvidenceSubject::CoverageCell {
                key: canary
                    .target_surface
                    .clone()
                    .unwrap_or_else(|| format!("oob:{token}")),
            }
        };

        if let Some(ref deliv_exec_id) = proof.delivery_execution_id
            && is_valid_kernel_id(deliv_exec_id)
        {
            let eff_att = proof
                .attempt_id
                .clone()
                .filter(|id| is_valid_kernel_id(id))
                .unwrap_or_else(|| format!("att-oob-{deliv_exec_id}"));
            let mut links = Vec::with_capacity(2);
            if let Some(ref deliv_hash) = proof.delivery_artifact_hash {
                links.push(EvidenceLink {
                    attempt_id: eff_att.clone(),
                    execution_id: deliv_exec_id.clone(),
                    artifact_hash: deliv_hash.clone(),
                    relation: EvidenceRelation::Attack,
                    subject: subject.clone(),
                    note: Some(format!("causal OOB delivery for {token}")),
                });
            }
            links.push(EvidenceLink {
                attempt_id: eff_att,
                execution_id: deliv_exec_id.clone(),
                artifact_hash: cb_meta.hash.clone(),
                relation: EvidenceRelation::Supporting,
                subject,
                note: Some(format!("verified OOB callback {hit_id} for {token}")),
            });
            let _ =
                case_handle
                    .store
                    .link_evidence(ActorRole::Runtime, OOB_LISTENER_ACTOR_ID, links);
        }

        let mut target_finding_ids: Vec<Option<String>> = Vec::new();
        if let Some(ref fid) = canary.finding_id {
            target_finding_ids.push(Some(fid.clone()));
        }
        if let Ok(cur_st) = case_handle.store.read_arc() {
            for f in cur_st.findings.values() {
                if f.status == FindingStatus::Candidate
                    && let VerificationSpec::AsyncOob {
                        token: ref spec_token,
                        min_hits,
                        ..
                    } = f.verification
                    && spec_token == &token
                {
                    let ready = cur_st
                        .oob_canaries
                        .get(&token)
                        .map(|cur_c| {
                            cur_c
                                .hits
                                .iter()
                                .filter(|h| {
                                    parse_oob_callback_causal_proof(
                                        &case_handle.store,
                                        &cur_st,
                                        cur_c,
                                        h,
                                    )
                                    .causal_verified
                                })
                                .count()
                                >= min_hits.max(1) as usize
                        })
                        .unwrap_or(true);
                    if ready && !target_finding_ids.iter().any(|x| x.as_ref() == Some(&f.id)) {
                        target_finding_ids.push(Some(f.id.clone()));
                    }
                }
            }
        }
        if target_finding_ids.is_empty() {
            target_finding_ids.push(None);
        }

        let hook_opt = shared.wakeup_hook.read().ok().and_then(|g| g.clone());
        if let Some(hook) = hook_opt {
            // `v4.5` Wave 0 `G-01`: When `GraphReactor` / server `AsyncOobWakeupHook` is attached,
            // dispatch `OobWakeupNotification` exclusively to `hook` and NEVER spawn raw
            // `broker.run_background_verification` bypassing `MAX_CONCURRENT_VERIFIERS` & `Attempt`!
            let base_case_id = route.case_id.clone();
            let base_tok = token.clone();
            let base_hit_id = hit_id;
            let base_hyp_id = canary.hypothesis_id.clone();
            let base_deliv_exec = proof.delivery_execution_id;
            let base_deliv_hash = proof.delivery_artifact_hash;
            let base_cb_hash = cb_meta.hash;
            tokio::spawn(async move {
                for fid in target_finding_ids {
                    let notification = OobWakeupNotification {
                        case_id: base_case_id.clone(),
                        token: base_tok.clone(),
                        hit_id: base_hit_id.clone(),
                        finding_id: fid,
                        hypothesis_id: base_hyp_id.clone(),
                        delivery_execution_id: base_deliv_exec.clone(),
                        delivery_artifact_hash: base_deliv_hash.clone(),
                        callback_artifact_hash: base_cb_hash.clone(),
                    };
                    (hook)(notification).await;
                }
            });
        } else if let Some(ref weak_broker) = case_handle.weak_broker
            && let Some(broker) = weak_broker.upgrade()
        {
            // Standalone `holmes-runtime` fallback ONLY when no reactor `wakeup_hook` is installed.
            let tok_for_bg = token.clone();
            tokio::spawn(async move {
                let _ = broker
                    .trigger_background_oob_verification_on_wakeup(&tok_for_bg)
                    .await;
            });
        }
    }

    safe_resp
}

impl RuntimeBroker {
    /// Wakeup handler invoked when a causally verified OOB hit arrives (`14.4`):
    /// runs `verify_finding` ONLY when `state.operational_state == CaseOperationalState::Active`,
    /// `finding.status == FindingStatus::Candidate`, and enough causal hits have already arrived so
    /// zero live `trigger_spec` replay packets are emitted on callback wakeup!
    pub async fn trigger_background_oob_verification_on_wakeup(&self, token: &str) -> Result<bool> {
        let state = self.store().read_arc()?;
        if state.operational_state != CaseOperationalState::Active {
            return Ok(false);
        }
        let Some(canary) = state.oob_canaries.get(token) else {
            return Ok(false);
        };
        let mut candidate_ids: Vec<String> = Vec::new();
        if let Some(ref fid) = canary.finding_id {
            candidate_ids.push(fid.clone());
        }
        for f in state.findings.values() {
            if f.status == FindingStatus::Candidate
                && let VerificationSpec::AsyncOob {
                    token: ref spec_token,
                    min_hits,
                    ..
                } = f.verification
                && spec_token == token
            {
                let causal_hits = canary
                    .hits
                    .iter()
                    .filter(|h| {
                        parse_oob_callback_causal_proof(self.store(), &state, canary, h)
                            .causal_verified
                    })
                    .count();
                if causal_hits >= min_hits.max(1) as usize && !candidate_ids.contains(&f.id) {
                    candidate_ids.push(f.id.clone());
                }
            }
        }

        let mut triggered = false;
        for fid in candidate_ids {
            let fresh = self.store().read_arc()?;
            if fresh.operational_state != CaseOperationalState::Active {
                break;
            }
            let Some(finding) = fresh.findings.get(&fid) else {
                continue;
            };
            if finding.status != FindingStatus::Candidate {
                continue;
            }
            let VerificationSpec::AsyncOob {
                token: ref spec_token,
                min_hits,
                ..
            } = finding.verification
            else {
                continue;
            };
            if spec_token != token {
                continue;
            }
            let Some(cur_canary) = fresh.oob_canaries.get(token) else {
                continue;
            };
            let causal_hits = cur_canary
                .hits
                .iter()
                .filter(|h| {
                    parse_oob_callback_causal_proof(self.store(), &fresh, cur_canary, h)
                        .causal_verified
                })
                .count();
            // Never trigger live `trigger_spec` on wakeup: only enter verification once
            // `causal_hits >= min_hits` so Tier-1 `AsyncOob` performs zero outbound trigger requests.
            if causal_hits < min_hits.max(1) as usize {
                continue;
            }
            let _ = self
                .run_background_verification(OOB_LISTENER_ACTOR_ID, None, &fid)
                .await?;
            triggered = true;
        }
        Ok(triggered)
    }
}
