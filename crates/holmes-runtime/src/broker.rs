//! Unified `RuntimeBroker`: the single execution gateway used by `holmes-agent`
//! and `holmes-server`. Automatically captures immutable BLAKE3 artifacts,
//! enforces Risk Gate #1 (`BoundaryPolicy` + `ApprovalHub`), serializes
//! stateful target slots, enforces per-host rate limits, supports Gen-4 tool
//! crystallization, and runs multi-domain Truth Gate #2 verifications.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use holmes_kernel::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, ArtifactMeta,
    CaseOperationalState, CaseState, CaseStore, CrystallizedTool, EndpointObservation,
    EndpointSignal, Event, ExecutionRecord, ExecutionStatus, FindingStatus, RiskActionClass,
    RiskTier, SandboxMode, TargetSpec, VerificationOutcome, VerificationReceipt, VerificationSpec,
    endpoint_path_template, endpoint_vector,
};
use regex::Regex;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use url::Url;
use uuid::Uuid;

use crate::approval::ApprovalHub;
use crate::proxy::EgressProxy;
use crate::sandbox::{
    CommandSpec, DockerSandbox, LocalWorkspaceSandbox, open_nofollow_read, resolve_jailed_path,
    write_nofollow_file,
};
use crate::web_fetch::CachedWebFetch;
use crate::web_intel::{IntelGuard, IntelGuardCacheKey};
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_READ_BYTES: usize = 512 * 1024;
const MAX_HTTP_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
/// Bounded streaming capture allowance for `GET *.js`/`*.mjs` frontend bundles so modern
/// Webpack/Next.js dev bundles (where `node_modules/` precedes app modules) are not truncated
/// right before `./pages/` and `./utils/` (`#86`, `#87`, `#89`), while all other HTTP responses stay at 2 MiB.
const MAX_JS_BUNDLE_CAPTURE_BYTES: usize = 5 * 1024 * 1024;
const MAX_SEARCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_SEARCH_HITS_PER_LINE: usize = 6;
const SEARCH_SNIPPET_RADIUS_CHARS: usize = 120;
/// Requests one `http_batch` call may carry, and how many may be in flight at once.
pub const MAX_HTTP_BATCH_ITEMS: usize = 64;
pub const MAX_HTTP_BATCH_CONCURRENCY: usize = 8;
/// Receipt lines one script execution may contribute to the endpoint ledger.
const MAX_SCRIPT_RECEIPTS_PER_EXEC: usize = 500;
/// Bytes of one script's receipt file read per harvest.
const MAX_SCRIPT_RECEIPT_BYTES: u64 = 1024 * 1024;
/// Workspace file `tools/holmes_http.py` appends one JSON line per request to.
pub const SCRIPT_RECEIPTS_ENV: &str = "HOLMES_HTTP_RECEIPTS";
/// Media type of harvested script receipts: self-reported evidence, never proof.
pub const SCRIPT_RECEIPT_MEDIA_TYPE: &str = "application/vnd.holmes.script-receipt+jsonl";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShellExecRequest {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin: Option<String>,
    #[serde(default = "default_shell_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_shell_risk")]
    pub action_class: RiskActionClass,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub session_slot: Option<String>,
}

fn default_shell_timeout() -> u64 {
    60
}

fn default_shell_risk() -> RiskActionClass {
    RiskActionClass::LocalAnalysis
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShellExecResponse {
    pub execution_id: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout_preview: String,
    pub stderr_preview: String,
    pub artifact_hash: String,
    pub duration_ms: u64,
    /// Requests a script self-reported through `tools/holmes_http.py` that the broker
    /// folded into the endpoint ledger as self-reported evidence.
    #[serde(default)]
    pub receipts_harvested: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HttpProbeRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub intent_id: Option<String>,
    #[serde(default)]
    pub session_slot: Option<String>,
    /// When true, safely follow up to 5 HTTP 3xx redirects while re-checking Case
    /// network scope on EVERY hop (blocks out-of-scope redirect escapes).
    #[serde(default)]
    pub follow_redirects: bool,
    /// Identity the request runs as, for the endpoint coverage ledger: a credential-vault
    /// profile (`user_a`, ...), `none`, or `verifier`. Purely descriptive: credentials
    /// still come from `headers`.
    #[serde(default)]
    pub auth_role: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpProbeResponse {
    pub execution_id: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_location: Option<String>,
    pub headers: BTreeMap<String, String>,
    /// All `Set-Cookie` headers preserved verbatim in order (never collapsed by map keys).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_cookies: Vec<String>,
    #[serde(default)]
    pub is_binary: bool,
    pub body_preview: String,
    pub body_len: usize,
    pub artifact_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_404_hint: Option<String>,
}

/// One request's outcome inside an `http_batch`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpBatchItemOutcome {
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub method: String,
    pub url: String,
    pub role: String,
    pub status: Option<u16>,
    pub signal: EndpointSignal,
    pub body_len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpBatchResponse {
    /// In request order.
    pub outcomes: Vec<HttpBatchItemOutcome>,
    pub sent: usize,
    /// Set when the batch stopped early (WAF / rate limit); later items were not sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_early: Option<String>,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileSearchHit {
    pub path: String,
    pub line: usize,
    pub text: String,
}

/// Verdict returned by the Tier 2 narrative-blind semantic judge (`#88`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BlindJudgeVerdict {
    Verified,
    Falsified,
    NeedsRepair,
}

/// Structured decision emitted by [`SemanticTruthJudge`] (`#88`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlindJudgeDecision {
    pub verdict: BlindJudgeVerdict,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_hint: Option<String>,
}

/// Strictly narrative-blind evidence bundle passed to [`SemanticTruthJudge`] (`#88`).
///
/// Anti-Sycophancy invariant: structurally omits Worker-authored `title`, `summary`,
/// `impact`, `remediation`, `instance.symptom`, and chat history.
#[derive(Clone, Debug, Serialize)]
pub struct BlindJudgePacket {
    pub finding_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    pub class: holmes_kernel::FindingClass,
    pub severity_candidate: holmes_kernel::SeverityCandidate,
    pub target: String,
    pub spec_kind: String,
    pub tier1_passed: bool,
    pub tier1_summary: String,
    /// Desensitized role -> observed identity fingerprints (`userId`, `orgId`, `email`, etc.; NEVER raw tokens).
    pub role_identity_anchors: BTreeMap<String, BTreeSet<String>>,
    /// Fresh wire exchanges captured during Tier 1 deterministic replay.
    pub tier1_wire_evidence: Vec<serde_json::Value>,
    /// Original on-wire HTTP/DOM/shell captures cited by the proposal (`finding.artifact_hashes`),
    /// populated when `tier1_passed == false` for single-use / full-table FN rescue triage.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub original_wire_artifacts: Vec<serde_json::Value>,
    /// For `CommandPoC`: full PoC script source + `EgressProxy` wire exchanges observed during replay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_poc_audit: Option<serde_json::Value>,
    /// Calibrated or auto-clustered uniform fault baselines (`OriginResponseBaseline`, `#94` Item 9)
    /// for the replay origin(s), plus count of distinct `Soft500`/`ServerError` paths on each origin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin_fault_baselines: Vec<serde_json::Value>,
}

/// Pluggable Tier 2 narrative-blind semantic judge implemented by `holmes-agent` (`#88`).
pub trait SemanticTruthJudge: Send + Sync {
    fn judge_model_label(&self) -> String;
    fn judge<'a>(
        &'a self,
        packet: &'a BlindJudgePacket,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<BlindJudgeDecision>> + Send + 'a>>;
}

#[derive(Clone, Debug, Default)]
struct ExactWireDedupCache {
    origin_mutation_epoch: HashMap<String, u64>,
    entries: HashMap<String, HttpProbeResponse>,
    dedup_probe_timestamps: Vec<(String, u64)>,
}

#[derive(Clone)]
pub struct RuntimeBroker {
    store: CaseStore,
    approvals: ApprovalHub,
    events: broadcast::Sender<RuntimeEvent>,
    revision_tx: tokio::sync::watch::Sender<u64>,
    _revision_sub: Arc<holmes_kernel::RevisionSubscription>,
    verify_singleflight: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    http_client: reqwest::Client,
    host_last_req: Arc<Mutex<HashMap<String, Instant>>>,
    slot_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    slot_cookies: Arc<Mutex<HashMap<String, BTreeMap<String, String>>>>,
    sms_real_phone_dispatches: Arc<Mutex<HashSet<String>>>,
    dns_overrides: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    osint_circuit_breaker: Arc<Mutex<crate::dns::OsintCircuitBreaker>>,
    traffic_index_lock: Arc<Mutex<()>>,
    fs_write_lock: Arc<Mutex<()>>,
    proxy: Arc<tokio::sync::Mutex<Option<EgressProxy>>>,
    browser_manager: Arc<crate::browser::BrowserManager>,
    semantic_judge: Arc<std::sync::RwLock<Option<Arc<dyn SemanticTruthJudge>>>>,
    approval_timeout: Duration,
    /// `#90` outbound guard terms, rebuilt only when the Case data feeding them changes.
    intel_guard_cache: Arc<Mutex<Option<(IntelGuardCacheKey, IntelGuard)>>>,
    /// `#90` `web_fetch` page cache (Case-scoped, TTL-bounded).
    web_fetch_cache: Arc<tokio::sync::Mutex<Vec<CachedWebFetch>>>,
    /// `#90` in-flight `(searches, fetches)` reservations so concurrent Swarm Workers cannot
    /// overshoot `max_searches_per_case` / `max_fetches_per_case` while network I/O is pending.
    intel_inflight: Arc<Mutex<(u32, u32)>>,
    /// `#83` Operator-curated platform evolution store (`<platform_root>/platform/evolution/`).
    evolution_store: Arc<std::sync::RwLock<Option<holmes_kernel::PlatformEvolutionStore>>>,
    /// `#101` Cross-Case Target Estate & Knowledge Graph (`<platform_root>/platform/estate/`).
    estate_graph: Arc<Mutex<Option<Arc<dyn holmes_kernel::EstateGraphStore>>>>,
    /// Shared platform-level global upstream proxy fallback (`<platform_root>/platform/proxy_settings.json`).
    global_proxy: Arc<Mutex<SharedGlobalProxy>>,
    /// Case-wide byte-exact peripheral rejection (`401/403/404/405`) cache invalidated on any
    /// origin state mutation (`2xx/3xx` write/cookie exchange), credential update, or primitive change.
    exact_wire_cache: Arc<Mutex<ExactWireDedupCache>>,
    /// `#83` Phase 0.2: disable `trace.jsonl` -> `trace.1.jsonl` overwrite rotation during
    /// `eval-ablation` benchmark runs so long evaluation traces are 100% lossless.
    disable_trace_rotation: Arc<std::sync::atomic::AtomicBool>,
    /// Compile-time test seams for the `#90` strict-public transport. They do not exist in
    /// release builds, so no runtime input can open a private-address or plain-HTTP path.
    #[cfg(any(test, feature = "test-hooks"))]
    web_intel_test_dns: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    #[cfg(any(test, feature = "test-hooks"))]
    web_intel_test_endpoints: Arc<Mutex<HashMap<String, Url>>>,
}

impl RuntimeBroker {
    pub fn new(
        store: CaseStore,
        approvals: ApprovalHub,
        events: broadcast::Sender<RuntimeEvent>,
    ) -> Result<Self> {
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .build()?;
        if store
            .workspace_dir()
            .parent()
            .is_some_and(|d| d.join("events.jsonl").is_file())
        {
            let _ = LocalWorkspaceSandbox::new(store.workspace_dir()).prepare();
            let _ = crate::vault::ensure_case_vault_synced(&store);
        }
        let persisted_sms = load_persisted_sms_dispatches(store.directory());
        let discovered_evo =
            holmes_kernel::PlatformEvolutionStore::discover_for_case_dir(store.directory());
        let browser_manager = Arc::new(crate::browser::BrowserManager::new(store.clone()));
        let initial_rev = store.current_revision();
        let (revision_tx, _revision_rx) = tokio::sync::watch::channel(initial_rev);
        let tx_for_cb = revision_tx.clone();
        let revision_sub = Arc::new(store.subscribe_revision_callback(Arc::new(move |rev| {
            let _ = tx_for_cb.send_if_modified(|cur| {
                if rev > *cur {
                    *cur = rev;
                    true
                } else {
                    false
                }
            });
        })));
        let post_sub_rev = store.current_revision();
        let _ = revision_tx.send_if_modified(|cur| {
            if post_sub_rev > *cur {
                *cur = post_sub_rev;
                true
            } else {
                false
            }
        });
        Ok(Self {
            store,
            approvals,
            events,
            revision_tx,
            _revision_sub: revision_sub,
            verify_singleflight: Arc::new(Mutex::new(HashMap::new())),
            http_client,
            host_last_req: Arc::new(Mutex::new(HashMap::new())),
            slot_locks: Arc::new(Mutex::new(HashMap::new())),
            slot_cookies: Arc::new(Mutex::new(HashMap::new())),
            sms_real_phone_dispatches: Arc::new(Mutex::new(persisted_sms)),
            dns_overrides: Arc::new(Mutex::new(HashMap::new())),
            osint_circuit_breaker: Arc::new(Mutex::new(crate::dns::OsintCircuitBreaker::default())),
            traffic_index_lock: Arc::new(Mutex::new(())),
            fs_write_lock: Arc::new(Mutex::new(())),
            proxy: Arc::new(tokio::sync::Mutex::new(None)),
            browser_manager,
            semantic_judge: Arc::new(std::sync::RwLock::new(None)),
            approval_timeout: DEFAULT_APPROVAL_TIMEOUT,
            intel_guard_cache: Arc::new(Mutex::new(None)),
            web_fetch_cache: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            intel_inflight: Arc::new(Mutex::new((0, 0))),
            evolution_store: Arc::new(std::sync::RwLock::new(discovered_evo)),
            estate_graph: Arc::new(Mutex::new(None)),
            global_proxy: Arc::new(Mutex::new(Arc::new(std::sync::RwLock::new(None)))),
            exact_wire_cache: Arc::new(Mutex::new(ExactWireDedupCache::default())),
            disable_trace_rotation: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(any(test, feature = "test-hooks"))]
            web_intel_test_dns: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(any(test, feature = "test-hooks"))]
            web_intel_test_endpoints: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Subscribe to monotonic store-level revision pulses without fixed-interval polling (`#101`).
    pub fn subscribe_revision(&self) -> tokio::sync::watch::Receiver<u64> {
        self.revision_tx.subscribe()
    }

    /// Attach or clear the Tier 2 narrative-blind semantic judge (`#88`).
    pub fn set_semantic_judge(&self, judge: Option<Arc<dyn SemanticTruthJudge>>) {
        if let Ok(mut guard) = self.semantic_judge.write() {
            *guard = judge;
        }
    }

    pub fn semantic_judge(&self) -> Option<Arc<dyn SemanticTruthJudge>> {
        self.semantic_judge
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub fn with_approval_timeout(mut self, timeout: Duration) -> Self {
        self.approval_timeout = timeout;
        self
    }

    pub fn set_evolution_store(&self, evo_store: Option<holmes_kernel::PlatformEvolutionStore>) {
        if let Ok(mut g) = self.evolution_store.write() {
            *g = evo_store;
        }
    }

    pub fn with_evolution_store(
        self,
        evo_store: Option<holmes_kernel::PlatformEvolutionStore>,
    ) -> Self {
        self.set_evolution_store(evo_store);
        self
    }

    pub fn evolution_store(&self) -> Option<holmes_kernel::PlatformEvolutionStore> {
        if let Some(existing) = self.evolution_store.read().ok().and_then(|g| g.clone()) {
            return Some(existing);
        }
        let discovered =
            holmes_kernel::PlatformEvolutionStore::discover_for_case_dir(self.store.directory());
        if discovered.is_some()
            && let Ok(mut g) = self.evolution_store.write()
        {
            *g = discovered.clone();
        }
        discovered
    }

    pub fn set_estate_graph(&self, graph: Option<Arc<dyn holmes_kernel::EstateGraphStore>>) {
        if let Ok(mut g) = self.estate_graph.lock() {
            *g = graph;
        }
    }

    pub fn with_estate_graph(
        self,
        graph: Option<Arc<dyn holmes_kernel::EstateGraphStore>>,
    ) -> Self {
        self.set_estate_graph(graph);
        self
    }

    pub fn estate_graph(&self) -> Option<Arc<dyn holmes_kernel::EstateGraphStore>> {
        self.estate_graph.lock().ok().and_then(|g| g.clone())
    }

    pub fn set_disable_trace_rotation(&self, disable: bool) {
        self.disable_trace_rotation
            .store(disable, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn trace_rotation_disabled(&self) -> bool {
        self.disable_trace_rotation
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Inject deterministic hostname -> IP resolution overrides (used by loopback security tests).
    pub fn set_dns_override(&self, host: &str, ips: Vec<IpAddr>) {
        if let Ok(mut g) = self.dns_overrides.lock() {
            g.insert(
                host.trim().trim_matches(['[', ']']).to_ascii_lowercase(),
                ips,
            );
        }
    }

    pub(crate) fn dns_override_ips(&self, host: &str) -> Option<Vec<IpAddr>> {
        self.dns_overrides.lock().ok().and_then(|g| {
            g.get(&host.trim().trim_matches(['[', ']']).to_ascii_lowercase())
                .cloned()
        })
    }

    pub fn set_osint_circuit_cooldown_ms(&self, cooldown_ms: u64) {
        if let Ok(mut g) = self.osint_circuit_breaker.lock() {
            g.cooldown_ms = cooldown_ms;
        }
    }

    pub fn reset_osint_circuit_breaker(&self) {
        if let Ok(mut g) = self.osint_circuit_breaker.lock() {
            g.hosts.clear();
        }
    }

    pub fn osint_circuit_state(&self, host: &str) -> Option<(u32, u64)> {
        self.osint_circuit_breaker
            .lock()
            .ok()
            .and_then(|g| g.inspect(host))
    }

    pub(crate) fn check_osint_circuit_open(&self, host: &str) -> Option<(u32, u64)> {
        self.osint_circuit_breaker
            .lock()
            .ok()
            .and_then(|mut g| g.check_open(host, now_ms()))
    }

    pub(crate) fn record_osint_circuit_failure(&self, host: &str) -> (u32, u64) {
        self.osint_circuit_breaker
            .lock()
            .map(|mut g| g.record_failure(host, now_ms()))
            .unwrap_or((1, 0))
    }

    pub(crate) fn record_osint_circuit_success(&self, host: &str) {
        if let Ok(mut g) = self.osint_circuit_breaker.lock() {
            g.record_success(host);
        }
    }

    pub(crate) fn traffic_index_lock(&self) -> &Arc<Mutex<()>> {
        &self.traffic_index_lock
    }

    pub(crate) async fn enforce_osint_dns_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        target: Option<String>,
        args_preview: &str,
    ) -> Result<()> {
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            None,
            RiskActionClass::OsintQuery,
            target,
            args_preview,
            args_preview,
            actor == ActorRole::Verifier,
        )
        .await
    }

    pub(crate) fn intel_guard_cache(
        &self,
    ) -> &Arc<Mutex<Option<(IntelGuardCacheKey, IntelGuard)>>> {
        &self.intel_guard_cache
    }

    pub(crate) fn web_fetch_cache(&self) -> &Arc<tokio::sync::Mutex<Vec<CachedWebFetch>>> {
        &self.web_fetch_cache
    }

    pub(crate) fn intel_inflight(&self) -> &Arc<Mutex<(u32, u32)>> {
        &self.intel_inflight
    }

    /// Test-only: the addresses the strict-public resolver answers for `host`. They still go
    /// through the public-address check; once it passes, the connection is made to a loopback
    /// stand-in on the same port (and the host may keep plain `http`). Not compiled into
    /// release builds.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_web_intel_test_dns(&self, host: &str, ips: Vec<IpAddr>) {
        self.web_intel_test_dns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                host.trim().trim_matches(['[', ']']).to_ascii_lowercase(),
                ips,
            );
    }

    /// Test-only: route `host` to a loopback endpoint (`scheme://host:port`), keeping the
    /// path and query of the original URL. Not compiled into release builds.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_web_intel_test_endpoint(&self, host: &str, base_url: &str) {
        if let Ok(url) = Url::parse(base_url.trim()) {
            self.web_intel_test_endpoints
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(
                    host.trim().trim_matches(['[', ']']).to_ascii_lowercase(),
                    url,
                );
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn web_intel_test_dns(&self) -> &Arc<Mutex<HashMap<String, Vec<IpAddr>>>> {
        &self.web_intel_test_dns
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn web_intel_test_endpoints(&self) -> &Arc<Mutex<HashMap<String, Url>>> {
        &self.web_intel_test_endpoints
    }

    /// Validate an effective HTTP/HTTPS URL against Case Scope, operator bans, and DNS/private-IP
    /// SSRF guards (used by MCP `browser_replay` preflight as well as native runtime gates).
    pub async fn validate_effective_url_target(
        &self,
        state: &CaseState,
        url_str: &str,
    ) -> Result<Url> {
        let parsed = Url::parse(url_str.trim())
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{url_str}': {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RuntimeError::Denied(
                "only http/https URLs are supported".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?;
        let port = parsed.port_or_known_default();
        if let Some(rule) = state.policy.denied_by(host, parsed.path()) {
            return Err(operator_ban_error(rule));
        }
        if !state.is_network_in_scope(host, port) {
            return Err(RuntimeError::Denied(format!(
                "target '{host}' is outside authorized Case Scope"
            )));
        }
        let up_cfg = self.effective_upstream_proxy_config_checked(state)?;
        let target_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let _ = resolve_and_validate_target_addrs_with_proxy(
            state,
            host,
            target_port,
            &self.dns_overrides,
            up_cfg.as_ref(),
        )
        .await?;
        Ok(parsed)
    }

    pub fn store(&self) -> &CaseStore {
        &self.store
    }

    pub fn approvals(&self) -> &ApprovalHub {
        &self.approvals
    }

    pub fn events(&self) -> &broadcast::Sender<RuntimeEvent> {
        &self.events
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.events.subscribe()
    }

    pub fn set_global_proxy_handle(&self, handle: SharedGlobalProxy) {
        if let Ok(mut g) = self.global_proxy.lock() {
            *g = handle;
        }
    }

    pub fn global_proxy_handle(&self) -> SharedGlobalProxy {
        self.global_proxy
            .lock()
            .map(|g| Arc::clone(&*g))
            .unwrap_or_else(|_| Arc::new(std::sync::RwLock::new(None)))
    }

    pub async fn refresh_upstream_proxy_cache(&self) {
        let guard = self.proxy.lock().await;
        if let Some(p) = guard.as_ref() {
            p.clear_upstream_clients();
            p.abort_active_connections();
        }
    }

    /// Build a `reqwest::Proxy` from structured `UpstreamProxyConfig` using explicit decoded
    /// `.basic_auth(u, p)` or `.custom_http_auth(HeaderValue)` so passwords containing `@`, `:`, `#`,
    /// `/`, or `%` work 100% reliably across HTTP, HTTPS, SOCKS5, and SOCKS5h.
    pub fn build_reqwest_proxy_from_config(
        cfg: &holmes_kernel::UpstreamProxyConfig,
    ) -> Result<reqwest::Proxy> {
        cfg.validate()
            .map_err(|e| RuntimeError::Denied(e.to_string()))?;
        let base = cfg.to_base_proxy_url_without_auth().ok_or_else(|| {
            RuntimeError::Denied("upstream proxy is disabled or missing host:port".into())
        })?;
        let mut px = reqwest::Proxy::all(&base).map_err(|e| {
            RuntimeError::Denied(format!(
                "upstream proxy '{base}' failed to initialize (fail-closed, refusing direct egress): {e}"
            ))
        })?;
        match cfg.auth_mode {
            holmes_kernel::UpstreamProxyAuthMode::None => {}
            holmes_kernel::UpstreamProxyAuthMode::Basic => {
                let u = cfg.username.as_deref().unwrap_or("");
                let p = cfg.password.as_deref().unwrap_or("");
                if !u.is_empty() || !p.is_empty() {
                    px = px.basic_auth(u, p);
                }
            }
            holmes_kernel::UpstreamProxyAuthMode::CustomHeader => {
                let hdr = cfg.custom_auth_header.as_deref().unwrap_or("").trim();
                let hv = reqwest::header::HeaderValue::from_str(hdr).map_err(|e| {
                    RuntimeError::Denied(format!("invalid Proxy-Authorization header value: {e}"))
                })?;
                px = px.custom_http_auth(hv);
            }
        }
        Ok(px)
    }

    /// Execute a bounded connectivity & authentication probe through `cfg` against `target_url`,
    /// returning a structured JSON payload classifying `200`, `407 Proxy Authentication Required`,
    /// SOCKS5 RFC 1929 auth failure, TLS self-signed cert rejection, and connection timeouts.
    pub async fn probe_upstream_proxy_connectivity(
        cfg: &holmes_kernel::UpstreamProxyConfig,
        target_url: &Url,
    ) -> Result<serde_json::Value> {
        fn format_err_chain(err: &dyn std::error::Error) -> String {
            let mut parts = vec![err.to_string()];
            let mut cur = err.source();
            while let Some(src) = cur {
                let s = src.to_string();
                if !parts.iter().any(|p| p.contains(&s)) {
                    parts.push(s);
                }
                cur = src.source();
            }
            parts.join(": ")
        }

        let via_proxy = cfg.to_masked_display_url().unwrap_or_else(|| {
            format!(
                "{}://{}:{}",
                cfg.normalized_scheme(),
                cfg.clean_host(),
                cfg.port
            )
        });
        let reqwest_proxy = Self::build_reqwest_proxy_from_config(cfg)?;
        let client = reqwest::Client::builder()
            .proxy(reqwest_proxy)
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(cfg.tls_insecure)
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(10))
            .user_agent("Holmes-Proxy-Probe/4.5")
            .build()
            .map_err(RuntimeError::from)?;

        let started = Instant::now();
        match client.get(target_url.as_str()).send().await {
            Ok(resp) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let status = resp.status().as_u16();
                if status == 407 {
                    let proxy_auth_hint = resp
                        .headers()
                        .get("proxy-authenticate")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("Basic");
                    Ok(serde_json::json!({
                        "ok": false,
                        "status": status,
                        "latency_ms": latency_ms,
                        "via_proxy": via_proxy,
                        "target_url": target_url.as_str(),
                        "error_kind": "proxy_auth_required",
                        "message": format!(
                            "上游代理返回 HTTP 407 Proxy Authentication Required（要求认证方式: {proxy_auth_hint}），请检查代理用户名、密码或认证头（{latency_ms} ms）"
                        ),
                    }))
                } else if status < 500 {
                    Ok(serde_json::json!({
                        "ok": true,
                        "status": status,
                        "latency_ms": latency_ms,
                        "via_proxy": via_proxy,
                        "target_url": target_url.as_str(),
                        "error_kind": serde_json::Value::Null,
                        "message": format!(
                            "代理连通且认证成功：经 {via_proxy} 访问目标返回 HTTP {status}（{latency_ms} ms）"
                        ),
                    }))
                } else {
                    Ok(serde_json::json!({
                        "ok": false,
                        "status": status,
                        "latency_ms": latency_ms,
                        "via_proxy": via_proxy,
                        "target_url": target_url.as_str(),
                        "error_kind": "upstream_gateway_error",
                        "message": format!(
                            "代理连接已建立，但上游代理网关或目标站点返回 HTTP {status}（{latency_ms} ms）"
                        ),
                    }))
                }
            }
            Err(err) => {
                let latency_ms = started.elapsed().as_millis() as u64;
                let detail = format_err_chain(&err);
                let detail_lc = detail.to_ascii_lowercase();
                let (error_kind, message) = if detail_lc.contains("407")
                    || detail_lc.contains("proxy authentication")
                    || (detail_lc.contains("socks")
                        && (detail_lc.contains("auth") || detail_lc.contains("password")))
                {
                    (
                        "proxy_auth_failed",
                        format!(
                            "代理身份认证被拒绝（407 / SOCKS5 认证失败），请核对用户名、密码或 Proxy-Authorization 头：{detail}"
                        ),
                    )
                } else if detail_lc.contains("certificate")
                    || detail_lc.contains("tls")
                    || detail_lc.contains("ssl")
                    || detail_lc.contains("unknown issuer")
                {
                    (
                        "tls_error",
                        format!(
                            "TLS 证书校验或握手失败（若上游为 Burp / mitmproxy / Yakit，请勾选「信任上游 MITM 自签名证书」）：{detail}"
                        ),
                    )
                } else if err.is_timeout() || detail_lc.contains("timed out") {
                    (
                        "timeout",
                        format!(
                            "连接上游代理 {via_proxy} 或目标站点超时（{latency_ms} ms）：{detail}"
                        ),
                    )
                } else if detail_lc.contains("connection refused") {
                    (
                        "connection_refused",
                        format!(
                            "无法连接到上游代理 {}:{}（Connection refused，请确认代理服务已启动且监听端口正确）",
                            cfg.clean_host(),
                            cfg.port
                        ),
                    )
                } else {
                    ("transport_error", format!("代理连通性测试失败：{detail}"))
                };
                Ok(serde_json::json!({
                    "ok": false,
                    "status": serde_json::Value::Null,
                    "latency_ms": latency_ms,
                    "via_proxy": via_proxy,
                    "target_url": target_url.as_str(),
                    "error_kind": error_kind,
                    "message": message,
                }))
            }
        }
    }

    pub fn resolve_upstream_proxy_config_checked(
        state: &CaseState,
        global: Option<&SharedGlobalProxy>,
    ) -> Result<Option<holmes_kernel::UpstreamProxyConfig>> {
        if state.policy.has_explicit_direct_proxy_override() {
            return Ok(None);
        }
        if let Some(ref cfg) = state.policy.upstream_proxy_config {
            cfg.validate()
                .map_err(|e| RuntimeError::Denied(e.to_string()))?;
            return Ok(cfg.enabled.then(|| cfg.clone()));
        }
        if let Some(raw) = state
            .policy
            .upstream_proxy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cfg = holmes_kernel::UpstreamProxyConfig::parse_smart(raw).map_err(|e| {
                RuntimeError::Denied(format!(
                    "invalid upstream proxy '{}' (fail-closed, refusing direct egress): {e}",
                    holmes_kernel::mask_proxy_url_credentials(raw)
                ))
            })?;
            return Ok(Some(cfg));
        }
        if let Some(g_handle) = global
            && let Ok(g_read) = g_handle.read()
            && let Some(ref g_cfg) = *g_read
            && g_cfg.enabled
            && !g_cfg.clean_host().is_empty()
        {
            g_cfg
                .validate()
                .map_err(|e| RuntimeError::Denied(e.to_string()))?;
            return Ok(Some(g_cfg.clone()));
        }
        if let Ok(env_raw) = std::env::var("HOLMES_UPSTREAM_PROXY") {
            let trimmed = env_raw.trim();
            if !trimmed.is_empty() {
                let cfg = holmes_kernel::UpstreamProxyConfig::parse_smart(trimmed).map_err(|e| {
                    RuntimeError::Denied(format!(
                        "invalid HOLMES_UPSTREAM_PROXY '{}' (fail-closed, refusing direct egress): {e}",
                        holmes_kernel::mask_proxy_url_credentials(trimmed)
                    ))
                })?;
                return Ok(Some(cfg));
            }
        }
        Ok(None)
    }

    pub fn effective_upstream_proxy_config_checked(
        &self,
        state: &CaseState,
    ) -> Result<Option<holmes_kernel::UpstreamProxyConfig>> {
        let gh = self.global_proxy_handle();
        Self::resolve_upstream_proxy_config_checked(state, Some(&gh))
    }

    pub fn effective_upstream_proxy_config_for(
        broker: &Self,
        state: &CaseState,
    ) -> Option<holmes_kernel::UpstreamProxyConfig> {
        broker
            .effective_upstream_proxy_config_checked(state)
            .ok()
            .flatten()
    }

    /// Fail-closed validation of `CaseState.policy.upstream_proxy` or `HOLMES_UPSTREAM_PROXY`.
    /// Never silently drops a malformed or unsupported proxy URL back to direct egress.
    pub fn effective_upstream_proxy_checked(state: &CaseState) -> Result<Option<String>> {
        Ok(
            Self::resolve_upstream_proxy_config_checked(state, None)?
                .and_then(|c| c.to_proxy_url()),
        )
    }

    /// Resolve effective upstream proxy (`CaseState.policy.upstream_proxy` or `HOLMES_UPSTREAM_PROXY` env).
    pub fn effective_upstream_proxy(state: &CaseState) -> Option<String> {
        Self::effective_upstream_proxy_checked(state).ok().flatten()
    }

    /// Ensure per-intent isolated directory `workspace/intents/<safe_intent_id>` exists on disk
    /// (ARTEX-style per-intent scratch isolation so concurrent workers never collide or touch `/tmp`).
    pub fn ensure_intent_workspace(&self, intent_id: &str) -> String {
        let safe_id: String = intent_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .take(64)
            .collect();
        let rel = format!(
            "intents/{}",
            if safe_id.is_empty() {
                "default"
            } else {
                &safe_id
            }
        );
        let full = self.store.workspace_dir().join(&rel);
        let _ = fs::create_dir_all(&full);
        rel
    }

    /// Start (or reuse) the Case's transparent `EgressProxy`.
    /// Uses loopback-only bind for `LocalWorkspace` and authenticated bridge bind for networked Docker sandboxes.
    pub async fn ensure_proxy(&self) -> Result<String> {
        let mut guard = self.proxy.lock().await;
        if let Some(existing) = guard.as_ref()
            && existing.is_alive()
        {
            return Ok(existing.proxy_url());
        }
        let allow_docker_bridge = self.store.read_arc().ok().is_some_and(|s| {
            matches!(
                s.policy.sandbox,
                SandboxMode::Docker {
                    network_enabled: true,
                    ..
                }
            )
        });
        let proxy = EgressProxy::start_with_shared(
            self.store.clone(),
            self.approvals.clone(),
            self.events.clone(),
            allow_docker_bridge,
            Arc::clone(&self.host_last_req),
            Arc::clone(&self.sms_real_phone_dispatches),
            Arc::clone(&self.dns_overrides),
            self.global_proxy_handle(),
        )
        .await?;
        let url = proxy.proxy_url();
        *guard = Some(proxy);
        Ok(url)
    }

    pub async fn proxy_info(&self) -> Option<(String, u16)> {
        let guard = self.proxy.lock().await;
        guard.as_ref().map(|p| (p.proxy_url(), p.addr().port()))
    }

    async fn proxy_full_info(&self) -> Option<(String, u16, Option<String>)> {
        let guard = self.proxy.lock().await;
        guard.as_ref().map(|p| {
            (
                p.proxy_url(),
                p.addr().port(),
                p.auth_token().map(ToOwned::to_owned),
            )
        })
    }

    /// Abort any in-flight EgressProxy client tunnels (e.g. on Pause or new host ban).
    pub async fn abort_proxy_connections(&self) {
        let guard = self.proxy.lock().await;
        if let Some(p) = guard.as_ref() {
            p.abort_active_connections();
        }
    }

    /// Abort active EgressProxy tunnels affected by a newly added `DenyRule` (`#70.1`).
    pub async fn abort_proxy_for_ban(&self, rule: &holmes_kernel::DenyRule) {
        let guard = self.proxy.lock().await;
        if let Some(p) = guard.as_ref() {
            p.abort_connections_matching_ban(rule);
        }
    }

    /// Shut down the Case `EgressProxy` listener and abort all active client/tunnel tasks
    /// (invoked on mission Stop and Case deletion so background tasks never recreate deleted ledgers).
    pub async fn shutdown_proxy(&self) {
        self.browser_manager.shutdown().await;
        let mut guard = self.proxy.lock().await;
        if let Some(p) = guard.take() {
            p.shutdown();
        }
    }

    pub fn browser_manager(&self) -> &Arc<crate::browser::BrowserManager> {
        &self.browser_manager
    }

    /// Deterministically tear down all Case browser contexts and child Chromium processes (`< 3s`).
    pub async fn shutdown_browser(&self) {
        self.browser_manager.shutdown().await;
    }

    /// Inject a loopback mock CDP WebSocket URL for deterministic unit/integration tests.
    pub fn set_test_cdp_endpoint(&self, ws_url: Option<String>) {
        self.browser_manager.set_test_cdp_endpoint(ws_url);
    }

    pub fn resolve_approval(
        &self,
        expected_revision: u64,
        request_id: &str,
        decision: ApprovalDecision,
        operator_note: Option<String>,
    ) -> Result<Arc<CaseState>> {
        self.approvals.resolve(
            &self.store,
            &self.events,
            expected_revision,
            request_id,
            decision,
            operator_note,
        )
    }

    /// Immediately auto-approve all live pending approval requests on this Case.
    pub fn approve_all_pending(&self, note: &str) -> usize {
        self.approvals
            .approve_all_pending(&self.store, &self.events, note)
    }

    // -----------------------------------------------------------------------
    // Guardrails: operational state, budget, slot lock, rate limit, risk gate
    // -----------------------------------------------------------------------

    pub(crate) fn ensure_runnable(&self, actor: ActorRole) -> Result<Arc<CaseState>> {
        let state = self.store.read_arc()?;
        let allowed_state =
            actor == ActorRole::Verifier || state.operational_state == CaseOperationalState::Active;
        if !allowed_state {
            return Err(RuntimeError::Denied(format!(
                "Case '{}' is {:?}; execution blocked",
                state.case_id, state.operational_state
            )));
        }
        if actor != ActorRole::Verifier
            && let Some(max) = state.policy.max_executions
            && state.executions.len() as u64 >= max
        {
            return Err(RuntimeError::Denied(format!(
                "Case execution budget ({max}) exhausted; ask operator to raise policy limit"
            )));
        }
        Ok(state)
    }

    fn slot_mutex(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.slot_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            guard
                .entry(key.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    async fn enforce_rate_limit(&self, host: &str, min_interval_ms: Option<u64>) {
        let Some(min_ms) = min_interval_ms.filter(|m| *m > 0) else {
            return;
        };
        let min_dur = Duration::from_millis(min_ms);
        let sleep_for = {
            let mut map = self.host_last_req.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if let Some(last) = map.get(host) {
                let elapsed = now.saturating_duration_since(*last);
                if elapsed < min_dur {
                    let wait = min_dur - elapsed;
                    map.insert(host.to_string(), now + wait);
                    Some(wait)
                } else {
                    map.insert(host.to_string(), now);
                    None
                }
            } else {
                map.insert(host.to_string(), now);
                None
            }
        };
        if let Some(wait) = sleep_for {
            tokio::time::sleep(wait).await;
        }
    }

    /// Public Risk Gate #1 entry point for out-of-broker network/browser actions
    /// (such as `mcp:chrome-hook:browser_replay` after effective URL resolution).
    #[allow(clippy::too_many_arguments)]
    pub async fn enforce_external_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
    ) -> Result<()> {
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            None,
            action_class,
            target,
            pattern_key,
            summary,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn enforce_external_risk_gate_with_intent(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
    ) -> Result<()> {
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            intent_id,
            action_class,
            target,
            pattern_key,
            summary,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn enforce_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
        verifier_bypass_allowed: bool,
    ) -> Result<()> {
        match state.evaluate_risk_for(actor, actor_id, intent_id, action_class, Some(pattern_key)) {
            RiskTier::Auto => Ok(()),
            RiskTier::Deny => Err(RuntimeError::Denied(format!(
                "action [{action_class:?}] '{summary}' is denied by BoundaryPolicy"
            ))),
            // Independent Verifiers skip interactive approval for idempotent reads ONLY.
            // A verification spec is written by the same model that proposed the finding, so
            // letting it replay state-changing requests would make "verification" an
            // approval-free `DELETE`/`POST`. Non-idempotent replays go through the gate like
            // any other call: the operator sees an approval request, and a replay that nobody
            // approves is recorded as `Inconclusive` (never `Falsified`, never silent).
            RiskTier::Approve if actor == ActorRole::Verifier && verifier_bypass_allowed => Ok(()),
            RiskTier::Approve => {
                let req = ApprovalRequest {
                    id: format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                    execution_id: exec_id.to_string(),
                    actor,
                    actor_id: actor_id.to_string(),
                    action_class,
                    target,
                    pattern_key: pattern_key.to_string(),
                    summary: summary.to_string(),
                    details_artifact_hash: None,
                    requested_at_ms: now_ms(),
                    status: ApprovalStatus::Pending,
                    resolved_at_ms: None,
                    operator_note: None,
                };
                match self
                    .approvals
                    .request_and_wait(&self.store, &self.events, req, self.approval_timeout)
                    .await?
                {
                    ApprovalDecision::ApprovedOnce | ApprovalDecision::ApprovedPattern { .. } => {
                        Ok(())
                    }
                    ApprovalDecision::Denied { reason } => {
                        Err(RuntimeError::ApprovalRejected(reason))
                    }
                }
            }
        }
    }

    pub fn known_vault_test_roles(&self) -> BTreeSet<String> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        crate::vault::collect_known_vault_roles(&self.store)
    }

    /// True when an in-scope mutating HTTP request (`POST`, `PUT`, `PATCH`, `DELETE`) targets an
    /// active `DomainFixture` that is either `created_by_holmes == true` OR owned by one of the
    /// Case's configured `auth_profiles` test roles, and does NOT hit an account/org destruction
    /// endpoint, SMS dispatch endpoint, or out-of-scope target (`Risk Gate #1` Rule 6).
    #[allow(clippy::too_many_arguments)]
    pub fn is_mutating_http_preauthorized(
        &self,
        state: &CaseState,
        in_scope: bool,
        is_sms: bool,
        action_class: RiskActionClass,
        method_upper: &str,
        parsed: &Url,
        req_body: Option<&str>,
    ) -> bool {
        if !in_scope
            || is_sms
            || action_class == RiskActionClass::OutOfScopeEgress
            || !matches!(method_upper, "POST" | "PUT" | "PATCH" | "DELETE")
            || is_account_destruction_endpoint(parsed.path())
        {
            return false;
        }
        if state.fixture_bag.fixtures.is_empty() {
            return false;
        }
        let known_vault_roles = self.known_vault_test_roles();
        let path_with_query = match parsed.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", parsed.path()),
            _ => parsed.path().to_string(),
        };
        if state
            .fixture_bag
            .is_write_target_preauthorized(&path_with_query, &known_vault_roles)
        {
            return true;
        }
        if let Some(body_trimmed) = req_body.map(str::trim).filter(|s| s.starts_with('{'))
            && let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(body_trimmed)
        {
            for (k, v) in &map {
                let kl = k.trim().to_ascii_lowercase();
                let is_id_key = kl == "id"
                    || kl == "uuid"
                    || kl.ends_with("_id")
                    || k.trim().ends_with("Id")
                    || kl.ends_with("_uuid");
                if !is_id_key {
                    continue;
                }
                let scalar_opt = match v {
                    serde_json::Value::String(s) if !s.trim().is_empty() && s.len() <= 128 => {
                        Some(s.trim().to_string())
                    }
                    serde_json::Value::Number(n) => n
                        .as_u64()
                        .filter(|&u| u > 0)
                        .map(|u| u.to_string())
                        .or_else(|| n.as_i64().filter(|&i| i > 0).map(|i| i.to_string())),
                    _ => None,
                };
                if let Some(id_val) = scalar_opt {
                    let synthetic_path = format!("{}?id={id_val}", parsed.path());
                    if state
                        .fixture_bag
                        .is_write_target_preauthorized(&synthetic_path, &known_vault_roles)
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    async fn enforce_http_risk_gate(
        &self,
        state: &CaseState,
        exec_id: &str,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        action_class: RiskActionClass,
        target: Option<String>,
        pattern_key: &str,
        summary: &str,
        verifier_bypass_allowed: bool,
        preauthorized_write: bool,
    ) -> Result<()> {
        if preauthorized_write
            && actor != ActorRole::Verifier
            && state.evaluate_risk_for(actor, actor_id, intent_id, action_class, Some(pattern_key))
                == RiskTier::Approve
        {
            return Ok(());
        }
        self.enforce_risk_gate(
            state,
            exec_id,
            actor,
            actor_id,
            intent_id,
            action_class,
            target,
            pattern_key,
            summary,
            verifier_bypass_allowed,
        )
        .await
    }

    // -----------------------------------------------------------------------
    // 1. Sandbox Shell / Command Execution
    // -----------------------------------------------------------------------

    pub async fn exec_shell(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: ShellExecRequest,
    ) -> Result<ShellExecResponse> {
        self.exec_shell_with_author(actor, actor_id, None, req)
            .await
    }

    async fn exec_shell_with_author(
        &self,
        actor: ActorRole,
        actor_id: &str,
        author_actor_id: Option<&str>,
        req: ShellExecRequest,
    ) -> Result<ShellExecResponse> {
        let state = self.ensure_runnable(actor)?;
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let args_preview = format!("{} {}", req.command, req.args.join(" "))
            .trim()
            .chars()
            .take(400)
            .collect::<String>();
        let taint_subject_id = author_actor_id.unwrap_or(actor_id);

        // #90 / #94: after external intel has been ingested in this actor/intent context,
        // PoC-shaped code may be untrusted, so a sandbox that can reach the network stops running
        // it for tainted contexts while independent Swarm Workers remain unblocked (Operator exempt).
        if let Some(reason) = self.web_intel_exec_gate_reason_for(
            &state,
            actor,
            taint_subject_id,
            req.intent_id.as_deref(),
        ) {
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "shell_exec".into(),
                target: req.target.clone(),
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id.clone(),
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(RuntimeError::Denied(reason));
        }

        let _slot_guard = if let Some(slot) = &req.session_slot {
            let lock = self.slot_mutex(&format!(
                "{}:{slot}",
                req.target.as_deref().unwrap_or("local")
            ));
            Some(lock.lock_owned().await)
        } else {
            None
        };

        let full_command_text = format!("{} {}", req.command, req.args.join(" "));
        let full_cmd_lc = full_command_text.to_ascii_lowercase();
        if actor != ActorRole::Operator
            && (full_cmd_lc.contains("../vault")
                || full_cmd_lc.contains("/vault/auth_profiles")
                || full_cmd_lc.contains("vault/auth_profiles.json"))
        {
            let reason = "direct shell access to externalized credential vault (`vault/auth_profiles.json`) is forbidden; pass `auth_profile` to `http_request` / `http_batch` / `auth_diff_probe` instead".to_string();
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "shell_exec".into(),
                target: req.target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(RuntimeError::Denied(reason));
        }
        let norm_cwd = req
            .cwd
            .as_deref()
            .map(normalize_workspace_rel_path)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let (exec_cmd, exec_args) = normalize_shell_command_and_args(&req.command, &req.args);
        let effective_action_class = reclassify_shell_action_class(
            actor,
            req.action_class,
            self.store.workspace_dir().as_path(),
            norm_cwd.as_deref(),
            &exec_cmd,
            &exec_args,
            req.stdin.as_deref(),
        );
        // Operator bans: stop a banned path typed straight into a command (best effort for
        // free-form shell; proxy-honouring tools are additionally covered by `EgressProxy`).
        let gate_result = match state.policy.deny_rule_mentioned_in(&full_command_text) {
            Some(rule) => Err(operator_ban_error(rule)),
            None => {
                self.enforce_risk_gate(
                    &state,
                    &exec_id,
                    actor,
                    taint_subject_id,
                    req.intent_id.as_deref(),
                    effective_action_class,
                    req.target.clone(),
                    &args_preview,
                    &args_preview,
                    false,
                )
                .await
            }
        };
        if let Err(err) = gate_result {
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "shell_exec".into(),
                target: req.target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(err);
        }

        // Re-read fresh Case state after slot-lock and approval wait (#53.6).
        let state = match self.ensure_runnable(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.deny_rule_mentioned_in(&full_command_text) {
                Err(operator_ban_error(rule))
            } else if let Some(reason) = self.web_intel_exec_gate_reason_for(
                &fresh,
                actor,
                taint_subject_id,
                req.intent_id.as_deref(),
            ) {
                // Intel may have been ingested in this context while an approval was pending.
                Err(RuntimeError::Denied(reason))
            } else {
                Ok(fresh)
            }
        }) {
            Ok(fresh) => fresh,
            Err(err) => {
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "shell_exec".into(),
                    target: req.target,
                    args_preview,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                });
                return Err(err);
            }
        };

        // Ensure any legacy cleartext `workspace/auth_profiles.json` is migrated to `vault/` and
        // rewritten as a redacted projection before launching subprocesses in `workspace/`.
        let _ = self.ensure_vault_synced();

        let started_at_ms = now_ms();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "shell_exec".into(),
            target: req.target.clone(),
            args_preview: args_preview.clone(),
        });

        let mut cmd_spec = CommandSpec {
            command: exec_cmd,
            args: exec_args,
            cwd: norm_cwd.clone(),
            env: req.env.clone(),
            stdin: req.stdin.as_ref().map(|s| s.as_bytes().to_vec()),
            timeout_secs: req.timeout_secs,
        };
        let receipts_rel = req
            .intent_id
            .as_deref()
            .filter(|id| !id.is_empty() && id.len() <= 128)
            .map(intent_receipts_rel_path);
        let receipts_path = receipts_rel
            .as_deref()
            .map(|rel| self.store.workspace_dir().join(rel));
        if let Some(rel) = &receipts_rel {
            let env_receipts_path = match &state.policy.sandbox {
                SandboxMode::LocalWorkspace => self
                    .store
                    .workspace_dir()
                    .join(rel)
                    .to_string_lossy()
                    .into_owned(),
                SandboxMode::Docker { .. } => format!("/workspace/{rel}"),
            };
            cmd_spec
                .env
                .entry(SCRIPT_RECEIPTS_ENV.to_string())
                .or_insert(env_receipts_path);
        }
        let receipts_before = receipts_path
            .as_deref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.len())
            .unwrap_or(0);

        let mut proxy_full = self.proxy_full_info().await;
        if proxy_full.is_none() && matches!(actor, ActorRole::Operator | ActorRole::Verifier) {
            let _ = self.ensure_proxy().await;
            proxy_full = self.proxy_full_info().await;
        }
        let up_cfg_opt = self.effective_upstream_proxy_config_checked(&state)?;
        let upstream_proxy = up_cfg_opt.as_ref().and_then(|c| c.to_proxy_url());
        let up_tls_insecure = up_cfg_opt.as_ref().is_some_and(|c| c.tls_insecure);
        let output = match &state.policy.sandbox {
            SandboxMode::LocalWorkspace => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir())
                    .with_upstream_tls_insecure(up_tls_insecure)
                    .run(
                        &cmd_spec,
                        proxy_full.as_ref().map(|(u, _, _)| u.as_str()),
                        upstream_proxy.as_deref(),
                    )
                    .await?
            }
            SandboxMode::Docker {
                image,
                network_enabled,
            } => {
                let targets: Vec<TargetSpec> = state.targets.values().cloned().collect();
                let p_port = proxy_full.as_ref().map(|(_, port, _)| *port);
                let p_tok = proxy_full.as_ref().and_then(|(_, _, tok)| tok.as_deref());
                DockerSandbox::new(
                    &state.case_id,
                    self.store.workspace_dir(),
                    image,
                    *network_enabled,
                )
                .with_upstream_tls_insecure(up_tls_insecure)
                .run(
                    &exec_id,
                    &cmd_spec,
                    &targets,
                    p_port,
                    p_tok,
                    upstream_proxy.as_deref(),
                )
                .await?
            }
        };

        let stdout_text = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&output.stderr).into_owned();
        let envelope = serde_json::json!({
            "command": req.command,
            "args": req.args,
            "cwd": req.cwd,
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "duration_ms": output.duration_ms,
            "stdout": stdout_text,
            "stderr": stderr_text,
        });
        let art_bytes = serde_json::to_vec_pretty(&envelope)?;
        let receipts_harvested = match (receipts_path.as_deref(), req.intent_id.as_deref()) {
            (Some(path), Some(intent_id)) => self.harvest_script_receipts(
                actor,
                actor_id,
                &state,
                intent_id,
                path,
                receipts_before,
            ),
            _ => 0,
        };
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.shell+json",
            format!("shell: {}", req.command),
            &art_bytes,
        )?;

        let status = if output.timed_out || output.exit_code != Some(0) {
            ExecutionStatus::Failed
        } else {
            ExecutionStatus::Succeeded
        };
        let updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "shell_exec".into(),
            target: req.target,
            args_preview,
            status,
            exit_code: output.exit_code,
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: req.intent_id,
            error: output.timed_out.then(|| "command timed out".to_string()),
            endpoint: None,
            intel_usage: None,
        })?;

        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status,
            exit_code: output.exit_code,
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: output.duration_ms,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        Ok(ShellExecResponse {
            execution_id: exec_id,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            stdout_preview: stdout_text.chars().take(8000).collect(),
            stderr_preview: stderr_text.chars().take(4000).collect(),
            artifact_hash: meta.hash,
            duration_ms: output.duration_ms,
            receipts_harvested,
        })
    }

    // -----------------------------------------------------------------------
    // 2. Structured HTTP Probe (with Scope, Rate Limit, Slot Lock & Risk Gate)
    // -----------------------------------------------------------------------

    pub async fn http_request(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: HttpProbeRequest,
    ) -> Result<HttpProbeResponse> {
        let state = self.ensure_runnable(actor)?;
        let parsed = Url::parse(&req.url)
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{}': {e}", req.url)))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RuntimeError::Denied(
                "only http/https URLs are supported".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?
            .to_string();
        let port = parsed.port_or_known_default();
        let method_upper = req.method.to_ascii_uppercase();
        let method = Method::from_bytes(method_upper.as_bytes())
            .map_err(|_| RuntimeError::Denied(format!("invalid HTTP method '{}'", req.method)))?;
        let canonical_req_url = parsed.as_str().to_string();
        let pattern_key = format!("{method_upper} {canonical_req_url}");

        // Operator bans come before scope and risk tiers and bind on every actor, so a
        // `Verifier` replay or the operator's own repeater cannot reach a banned endpoint.
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            let err = operator_ban_error(rule);
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation(
                &denied_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.store.record_execution(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
            });
            return Err(err);
        }

        // #95 Step 1: Validate Origin-Pinned vault credential injection BEFORE Risk Gate or network I/O!
        let mut vault_injected_headers = req.headers.clone();
        if let Some(ref auth_role) = req.auth_role
            && let Err(err) = self.inject_optional_vault_role_headers_for_url(
                auth_role,
                &canonical_req_url,
                &state,
                &mut vault_injected_headers,
            )
        {
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation(
                &denied_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.store.record_execution(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
            });
            return Err(err);
        }

        let (in_scope, is_osint, is_sms_endpoint, action_class) = classify_http_action(
            &state,
            &host,
            port,
            parsed.path(),
            parsed.query().unwrap_or(""),
            &method_upper,
        );

        // Real-phone SMS/OTP flood guard: check BEFORE risk gate, commit AFTER risk gate + DNS check,
        // binding on ALL actors (including Verifier) and persisted per Case (#39).
        let pending_sms_key = check_sms_flood_guard(
            self.store.directory(),
            &self.sms_real_phone_dispatches,
            in_scope,
            is_sms_endpoint,
            &parsed,
            req.body.as_deref(),
        )?;

        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);

        let _slot_guard = if let Some(slot) = &req.session_slot {
            let lock = self.slot_mutex(&format!("{host}:{slot}"));
            Some(lock.lock_owned().await)
        } else {
            None
        };

        // Only idempotent non-SMS reads may skip interactive approval when replayed by a Verifier.
        let verifier_bypass_allowed =
            matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS") && !is_sms_endpoint;
        let gate_summary = if actor == ActorRole::Verifier {
            format!("verification replay {pattern_key}")
        } else {
            pattern_key.clone()
        };
        let preauthorized_write = self.is_mutating_http_preauthorized(
            &state,
            in_scope,
            is_sms_endpoint,
            action_class,
            &method_upper,
            &parsed,
            req.body.as_deref(),
        );
        if let Err(err) = self
            .enforce_http_risk_gate(
                &state,
                &exec_id,
                actor,
                actor_id,
                req.intent_id.as_deref(),
                action_class,
                Some(host.clone()),
                &pattern_key,
                &gate_summary,
                verifier_bypass_allowed,
                preauthorized_write,
            )
            .await
        {
            let endpoint = denied_observation(
                &exec_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
            });
            return Err(err);
        }

        // Re-read fresh Case state after slot-lock and approval wait (#53.6).
        let state = match self.ensure_runnable(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.denied_by(&host, parsed.path()) {
                return Err(operator_ban_error(rule));
            }
            if !fresh.is_network_in_scope(&host, port) && !fresh.policy.is_osint_host(&host) {
                return Err(RuntimeError::Denied(format!(
                    "target '{host}' is no longer in Case Scope"
                )));
            }
            Ok(fresh)
        }) {
            Ok(fresh) => fresh,
            Err(err) => {
                let endpoint = denied_observation(
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                    intel_usage: None,
                });
                return Err(err);
            }
        };

        let is_loopback_literal =
            matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");

        // #94 Item 2: External OSINT Host Transport Circuit Breaker — fail fast (< 5ms, 0 sockets)
        // when an external passive OSINT host has repeatedly timed out / reset.
        if !in_scope
            && is_osint
            && !is_loopback_literal
            && let Some((failures, remaining_ms)) = self.check_osint_circuit_open(&host)
        {
            let msg = format!(
                "OSINT host '{host}' is temporarily circuit-broken after {failures} consecutive transport timeouts/resets (cooldown remaining: {remaining_ms}ms); use native `dns_lookup` or reachable OSINT alternatives instead of retrying '{host}'"
            );
            let now = now_ms();
            let endpoint = transport_error_observation(
                &exec_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Failed,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now,
                finished_at_ms: Some(now),
                intent_id: req.intent_id,
                error: Some(msg.clone()),
                endpoint,
                intel_usage: None,
            });
            return Err(RuntimeError::Http(msg));
        }

        let up_cfg_opt = if is_loopback_literal {
            None
        } else {
            self.effective_upstream_proxy_config_checked(&state)?
        };

        let initial_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let mut current_pinned_addrs = match resolve_and_validate_target_addrs_with_proxy(
            &state,
            &host,
            initial_port,
            &self.dns_overrides,
            up_cfg_opt.as_ref(),
        )
        .await
        {
            Ok(addrs) => addrs,
            Err(RuntimeError::Denied(msg)) => {
                let err = RuntimeError::Denied(msg);
                let endpoint = denied_observation(
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                    intel_usage: None,
                });
                return Err(err);
            }
            Err(err) => {
                if !in_scope && is_osint && !is_loopback_literal {
                    self.record_osint_circuit_failure(&host);
                }
                let endpoint = transport_error_observation(
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Failed,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                    intel_usage: None,
                });
                return Err(err);
            }
        };

        if let Some(ref sms_key) = pending_sms_key {
            commit_sms_dispatch(
                self.store.directory(),
                &self.sms_real_phone_dispatches,
                sms_key,
                parsed.path(),
            )?;
        }

        self.enforce_rate_limit(&host, state.policy.rate_limit_ms)
            .await;

        let started_at_ms = now_ms();
        let started_instant = Instant::now();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "http_request".into(),
            target: Some(host.clone()),
            args_preview: pattern_key.clone(),
        });

        let mut current_url = parsed.clone();
        let mut current_method = method;
        let initial_sent_headers = vault_injected_headers.clone();
        let mut current_headers = vault_injected_headers;
        let mut current_body = req.body.clone();
        let mut hops = 0usize;

        let proxied_client_opt = if let Some(ref up_cfg) = up_cfg_opt {
            let px = Self::build_reqwest_proxy_from_config(up_cfg)?;
            let c = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(up_cfg.tls_insecure)
                .proxy(px)
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| {
                    RuntimeError::Denied(format!(
                        "upstream proxy client build failed (fail-closed): {e}"
                    ))
                })?;
            Some(c)
        } else {
            None
        };

        let (
            status_code,
            resp_headers,
            set_cookies,
            resp_bytes,
            total_body_len,
            redirect_location,
            final_url,
        ) = loop {
            let cur_host_str = current_url.host_str().unwrap_or(&host).to_string();
            let cur_is_loopback = matches!(
                cur_host_str.as_str(),
                "127.0.0.1" | "localhost" | "::1" | "[::1]"
            );
            if let Some(ref slot) = req.session_slot {
                self.inject_slot_cookies(&cur_host_str, slot, &mut current_headers);
            }

            let cur_bypassed = up_cfg_opt
                .as_ref()
                .is_none_or(|cfg| cfg.should_bypass_host(&cur_host_str));
            let hop_client = if !cur_bypassed && let Some(ref pc) = proxied_client_opt {
                let use_remote_dns = up_cfg_opt
                    .as_ref()
                    .is_some_and(|cfg| cfg.trust_proxy_dns || cfg.normalized_scheme() == "socks5h");
                if !use_remote_dns
                    && cur_host_str
                        .trim_matches(['[', ']'])
                        .parse::<IpAddr>()
                        .is_err()
                    && !current_pinned_addrs.is_empty()
                    && let Some(ref up_cfg) = up_cfg_opt
                    && let Ok(px) = Self::build_reqwest_proxy_from_config(up_cfg)
                {
                    reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .danger_accept_invalid_certs(up_cfg.tls_insecure)
                        .proxy(px)
                        .resolve_to_addrs(
                            cur_host_str.trim_matches(['[', ']']),
                            &current_pinned_addrs,
                        )
                        .connect_timeout(Duration::from_secs(15))
                        .timeout(Duration::from_secs(30))
                        .build()
                        .map_err(RuntimeError::from)?
                } else {
                    pc.clone()
                }
            } else if cur_host_str
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok()
                || current_pinned_addrs.is_empty()
            {
                self.http_client.clone()
            } else {
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .danger_accept_invalid_certs(true)
                    .no_proxy()
                    .resolve_to_addrs(cur_host_str.trim_matches(['[', ']']), &current_pinned_addrs)
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(30))
                    .build()
                    .map_err(RuntimeError::from)?
            };

            let mut builder = hop_client.request(current_method.clone(), current_url.as_str());
            if let Some(secs) = req.timeout_secs {
                builder = builder.timeout(Duration::from_secs(secs.clamp(1, 120)));
            }
            for (k, v) in &current_headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if let Some(body) = &current_body {
                builder = builder.body(body.clone());
            }

            let resp = match builder.send().await {
                Ok(r) => {
                    if !in_scope && is_osint && !cur_is_loopback {
                        self.record_osint_circuit_success(&cur_host_str);
                    }
                    r
                }
                Err(e) => {
                    if !in_scope && is_osint && !cur_is_loopback {
                        self.record_osint_circuit_failure(&cur_host_str);
                    }
                    let err_msg = e.to_string();
                    let endpoint = transport_error_observation(
                        &exec_id,
                        current_method.as_str(),
                        &current_url,
                        req.auth_role.as_deref(),
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                    );
                    let _ = self.store.record_execution(ExecutionRecord {
                        id: exec_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "http_request".into(),
                        target: Some(cur_host_str),
                        args_preview: pattern_key,
                        status: ExecutionStatus::Failed,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms,
                        finished_at_ms: Some(now_ms()),
                        intent_id: req.intent_id,
                        error: Some(err_msg.clone()),
                        endpoint,
                        intel_usage: None,
                    });
                    return Err(RuntimeError::Http(err_msg));
                }
            };
            let status_code = resp.status().as_u16();
            let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
            let mut set_cookies: Vec<String> = Vec::new();
            let mut location: Option<String> = None;
            for (k, v) in resp.headers().iter() {
                let name = k.as_str().to_string();
                let val = v.to_str().unwrap_or("").to_string();
                if name.eq_ignore_ascii_case("set-cookie") {
                    set_cookies.push(val.clone());
                } else if name.eq_ignore_ascii_case("location") && location.is_none() {
                    location = Some(val.clone());
                }
                resp_headers
                    .entry(name)
                    .and_modify(|existing| {
                        existing.push('\n');
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }

            if let Some(ref slot) = req.session_slot
                && !set_cookies.is_empty()
            {
                self.store_slot_cookies(&cur_host_str, slot, &set_cookies);
            }

            // Follow redirects only when explicitly requested AND every hop passes full gates (#1, #8).
            if req.follow_redirects
                && matches!(status_code, 301 | 302 | 303 | 307 | 308)
                && hops < MAX_REDIRECT_HOPS
                && let Some(ref loc) = location
                && let Ok(next_url) = current_url.join(loc)
                && matches!(next_url.scheme(), "http" | "https")
                && let Some(next_host_ref) = next_url.host_str()
            {
                let next_host = next_host_ref.to_string();
                let next_port = next_url.port_or_known_default();
                let fresh_state = self.ensure_runnable(actor)?;

                if let Some(rule) = fresh_state.policy.denied_by(&next_host, next_url.path()) {
                    let err = operator_ban_error(rule);
                    let hop_denied_id =
                        format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                    let endpoint = denied_observation(
                        &hop_denied_id,
                        current_method.as_str(),
                        &next_url,
                        req.auth_role.as_deref(),
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                    );
                    let _ = self.store.record_execution(ExecutionRecord {
                        id: hop_denied_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "http_request".into(),
                        target: Some(next_host),
                        args_preview: format!("{} {}", current_method.as_str(), next_url.as_str()),
                        status: ExecutionStatus::Denied,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms: now_ms(),
                        finished_at_ms: Some(now_ms()),
                        intent_id: req.intent_id,
                        error: Some(err.to_string()),
                        endpoint,
                        intel_usage: None,
                    });
                    return Err(err);
                }

                let mut next_method = current_method.clone();
                let mut next_body = current_body.clone();
                if matches!(status_code, 301..=303)
                    && next_method != Method::GET
                    && next_method != Method::HEAD
                {
                    next_method = Method::GET;
                    next_body = None;
                }
                let same_origin = next_url.scheme() == current_url.scheme()
                    && next_url.host_str() == current_url.host_str()
                    && next_url.port_or_known_default() == current_url.port_or_known_default();
                if !same_origin {
                    next_body = None;
                }
                let next_method_upper = next_method.as_str().to_ascii_uppercase();
                let (next_in_scope, next_is_osint, next_is_sms, next_action_class) =
                    classify_http_action(
                        &fresh_state,
                        &next_host,
                        next_port,
                        next_url.path(),
                        next_url.query().unwrap_or(""),
                        &next_method_upper,
                    );

                // Out-of-scope hostname redirects stop cleanly at the 3xx response.
                if next_in_scope || (is_osint && next_is_osint) {
                    // Record intermediate redirect hop observation before advancing (#8).
                    if let Some(hop_obs) = wire_observation(
                        &exec_id,
                        current_method.as_str(),
                        &current_url,
                        req.auth_role.as_deref(),
                        &current_headers,
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                        Some(status_code),
                        EndpointSignal::classify(Some(status_code), false, false),
                        resp_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.chars().take(128).collect()),
                        0,
                        &[],
                        None,
                    ) {
                        let _ = self.store.append_latest(
                            ActorRole::Runtime,
                            "runtime-broker",
                            Event::EndpointsObserved {
                                observations: vec![hop_obs],
                                source: "redirect-hop".into(),
                            },
                        );
                    }

                    // Drop redirect response stream immediately without buffering unbounded body (#7).
                    drop(resp);

                    let record_hop_denied = |err_msg: String| {
                        let endpoint = denied_observation(
                            &exec_id,
                            &next_method_upper,
                            &next_url,
                            req.auth_role.as_deref(),
                            next_body.as_deref(),
                            req.intent_id.clone(),
                            actor,
                        );
                        let _ = self.store.record_execution(ExecutionRecord {
                            id: exec_id.clone(),
                            actor,
                            actor_id: actor_id.to_string(),
                            tool: "http_request".into(),
                            target: Some(next_host.clone()),
                            args_preview: format!("{next_method_upper} {}", next_url.as_str()),
                            status: ExecutionStatus::Denied,
                            exit_code: None,
                            artifact_hashes: BTreeSet::new(),
                            started_at_ms,
                            finished_at_ms: Some(now_ms()),
                            intent_id: req.intent_id.clone(),
                            error: Some(err_msg),
                            endpoint,
                            intel_usage: None,
                        });
                    };

                    let hop_sms_key = match check_sms_flood_guard(
                        self.store.directory(),
                        &self.sms_real_phone_dispatches,
                        next_in_scope,
                        next_is_sms,
                        &next_url,
                        next_body.as_deref(),
                    ) {
                        Ok(k) => k,
                        Err(err) => {
                            record_hop_denied(err.to_string());
                            return Err(err);
                        }
                    };

                    let hop_pattern_key = format!("{next_method_upper} {}", next_url.as_str());
                    let hop_verifier_bypass =
                        matches!(next_method_upper.as_str(), "GET" | "HEAD" | "OPTIONS")
                            && !next_is_sms;
                    let hop_summary = format!("redirect hop {hop_pattern_key}");
                    let hop_preauthorized_write = self.is_mutating_http_preauthorized(
                        &fresh_state,
                        next_in_scope,
                        next_is_sms,
                        next_action_class,
                        &next_method_upper,
                        &next_url,
                        next_body.as_deref(),
                    );
                    if let Err(err) = self
                        .enforce_http_risk_gate(
                            &fresh_state,
                            &exec_id,
                            actor,
                            actor_id,
                            req.intent_id.as_deref(),
                            next_action_class,
                            Some(next_host.clone()),
                            &hop_pattern_key,
                            &hop_summary,
                            hop_verifier_bypass,
                            hop_preauthorized_write,
                        )
                        .await
                    {
                        record_hop_denied(err.to_string());
                        return Err(err);
                    }

                    let hop_target_port = next_port.unwrap_or(if next_url.scheme() == "https" {
                        443
                    } else {
                        80
                    });
                    let hop_is_loopback = matches!(
                        next_host.as_str(),
                        "127.0.0.1" | "localhost" | "::1" | "[::1]"
                    );
                    let hop_up_cfg = up_cfg_opt
                        .as_ref()
                        .filter(|cfg| !hop_is_loopback && !cfg.should_bypass_host(&next_host));
                    current_pinned_addrs = match resolve_and_validate_target_addrs_with_proxy(
                        &fresh_state,
                        &next_host,
                        hop_target_port,
                        &self.dns_overrides,
                        hop_up_cfg,
                    )
                    .await
                    {
                        Ok(addrs) => addrs,
                        Err(err) => {
                            record_hop_denied(err.to_string());
                            return Err(err);
                        }
                    };

                    if let Some(ref sk) = hop_sms_key
                        && let Err(err) = commit_sms_dispatch(
                            self.store.directory(),
                            &self.sms_real_phone_dispatches,
                            sk,
                            next_url.path(),
                        )
                    {
                        record_hop_denied(err.to_string());
                        return Err(err);
                    }

                    if !same_origin {
                        // Use a strict safe-header allowlist on cross-origin redirects so custom
                        // credentials (`X-Access-Key`, `X-App-Key`, `X-Password`, `Host`, etc.)
                        // are never leaked across origins (`#69.2`).
                        current_headers.retain(|k, _| is_safe_cross_origin_redirect_header(k));
                    }
                    if next_body.is_none() {
                        current_headers.retain(|k, _| {
                            !k.eq_ignore_ascii_case("content-length")
                                && !k.eq_ignore_ascii_case("content-type")
                        });
                    }
                    self.enforce_rate_limit(&next_host, fresh_state.policy.rate_limit_ms)
                        .await;
                    current_method = next_method;
                    current_body = next_body;
                    current_url = next_url;
                    hops += 1;
                    continue;
                }
            }

            let is_js_bundle = current_method == "GET"
                && {
                    let path_lc = current_url.path().to_ascii_lowercase();
                    path_lc.ends_with(".js") || path_lc.ends_with(".mjs")
                }
                && resp_headers.iter().any(|(k, v)| {
                    if !k.eq_ignore_ascii_case("content-type") {
                        return false;
                    }
                    let ct = v.to_ascii_lowercase();
                    ct.contains("javascript")
                        || ct.contains("ecmascript")
                        || ct.starts_with("text/plain")
                });
            let capture_limit = if is_js_bundle {
                MAX_JS_BUNDLE_CAPTURE_BYTES
            } else {
                MAX_HTTP_CAPTURE_BYTES
            };
            let (resp_bytes, total_body_len, _truncated) =
                match read_bounded_response_body(resp, capture_limit).await {
                    Ok(res) => res,
                    Err(e) => {
                        let endpoint = transport_error_observation(
                            &exec_id,
                            current_method.as_str(),
                            &current_url,
                            req.auth_role.as_deref(),
                            current_body.as_deref(),
                            req.intent_id.clone(),
                            actor,
                        );
                        let _ = self.store.record_execution(ExecutionRecord {
                            id: exec_id,
                            actor,
                            actor_id: actor_id.to_string(),
                            tool: "http_request".into(),
                            target: Some(cur_host_str),
                            args_preview: pattern_key,
                            status: ExecutionStatus::Failed,
                            exit_code: None,
                            artifact_hashes: BTreeSet::new(),
                            started_at_ms,
                            finished_at_ms: Some(now_ms()),
                            intent_id: req.intent_id,
                            error: Some(e.to_string()),
                            endpoint,
                            intel_usage: None,
                        });
                        return Err(RuntimeError::Http(e.to_string()));
                    }
                };
            let redir = if (300..400).contains(&status_code) {
                location
            } else {
                None
            };
            let final_u = if hops > 0 {
                Some(current_url.to_string())
            } else {
                None
            };
            break (
                status_code,
                resp_headers,
                set_cookies,
                resp_bytes,
                total_body_len,
                redir,
                final_u,
            );
        };

        let body_len = total_body_len;
        let is_binary = detect_binary_response(&resp_headers, &resp_bytes);
        let body_full = if is_binary {
            format!(
                "[BINARY RESPONSE: {} bytes, content-type={}; raw bytes preserved in artifact — use shell_exec/curl to download to workspace for binary analysis]",
                body_len,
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
            String::from_utf8_lossy(
                &clean_bytes[..clean_bytes.len().min(MAX_JS_BUNDLE_CAPTURE_BYTES)],
            )
            .into_owned()
        };

        let capture = serde_json::json!({
            "request": {
                "method": method_upper,
                "url": req.url,
                "headers": initial_sent_headers,
                "body": req.body,
                "follow_redirects": req.follow_redirects,
            },
            "response": {
                "status": status_code,
                "final_url": final_url,
                "redirect_location": redirect_location,
                "headers": resp_headers,
                "set_cookies": set_cookies,
                "is_binary": is_binary,
                "body_len": body_len,
                "body": body_full,
            }
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("{method_upper} {}", parsed.path()),
            &serde_json::to_vec_pretty(&capture)?,
        )?;

        let body_preview: String = body_full.chars().take(16_000).collect();
        let telemetry = crate::telemetry::harvest_http_telemetry(
            &self.store,
            actor,
            actor_id,
            &method_upper,
            final_url.as_deref().unwrap_or(parsed.as_str()),
            status_code,
            &resp_headers,
            &set_cookies,
            &body_preview,
            Some(&meta.hash),
        );

        // The structured observation rides on the execution record. A ledger append
        // already costs a state clone and an fsync; coverage is not worth a second one.
        let content_type = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.chars().take(128).collect::<String>());
        let endpoint = wire_observation(
            &exec_id,
            &method_upper,
            &parsed,
            req.auth_role.as_deref(),
            &current_headers,
            current_body.as_deref(),
            req.intent_id.clone(),
            actor,
            Some(status_code),
            EndpointSignal::classify(
                Some(status_code),
                telemetry.waf_warning.is_some(),
                telemetry.soft_404_hint.is_some(),
            ),
            content_type,
            body_len as u64,
            if is_binary { &[] } else { &resp_bytes },
            Some(meta.hash.clone()),
        );

        let recorded_obs = endpoint.clone();
        let mut updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "http_request".into(),
            target: Some(host),
            args_preview: pattern_key,
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: req.intent_id,
            error: None,
            endpoint,
            intel_usage: None,
        })?;

        if in_scope
            && let Some(ref obs) = recorded_obs
            && updated.is_obs_default_business_success(obs)
        {
            let eff_url = final_url
                .as_deref()
                .and_then(|u| Url::parse(u).ok())
                .unwrap_or_else(|| parsed.clone());
            if let Some(next_state) = self.harvest_passive_fixtures_and_login_session(
                &updated,
                obs,
                &eff_url,
                &method_upper,
                req.auth_role.as_deref(),
                &initial_sent_headers,
                req.body.as_deref(),
                status_code,
                &resp_headers,
                &set_cookies,
                if is_binary { "" } else { &body_full },
                &body_preview,
                &meta.hash,
            ) {
                updated = next_state;
            }
        }
        let _ = self.sync_traffic_index();

        let _ = self.events.send(RuntimeEvent::TrafficCaptured {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            method: method_upper.clone(),
            url: req.url,
            status: status_code,
            artifact_hash: meta.hash.clone(),
        });
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_instant.elapsed().as_millis() as u64,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        let probe_resp = HttpProbeResponse {
            execution_id: exec_id,
            status: status_code,
            final_url,
            redirect_location,
            headers: resp_headers,
            set_cookies,
            is_binary,
            body_preview,
            body_len,
            artifact_hash: meta.hash,
            waf_warning: telemetry.waf_warning,
            soft_404_hint: telemetry.soft_404_hint,
        };
        self.record_wire_exchange_for_exact_dedup(
            actor,
            &method_upper,
            &canonical_req_url,
            req.auth_role.as_deref(),
            &current_headers,
            req.body.as_deref(),
            req.follow_redirects,
            &updated,
            &probe_resp,
        );
        Ok(probe_resp)
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_exact_wire_dedup_key(
        method_upper: &str,
        canonical_url: &str,
        auth_role: Option<&str>,
        effective_headers: &BTreeMap<String, String>,
        body: Option<&str>,
        follow_redirects: bool,
        origin_mutation_epoch: u64,
        prim_epoch: u64,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-exact-wire-v1\0");
        hasher.update(method_upper.as_bytes());
        hasher.update(b"\0");
        hasher.update(canonical_url.as_bytes());
        hasher.update(b"\0");
        hasher.update(auth_role.unwrap_or("none").trim().as_bytes());
        hasher.update(b"\0");
        let mut norm_hdrs: Vec<(String, &str)> = effective_headers
            .iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.as_str()))
            .collect();
        norm_hdrs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        for (k, v) in norm_hdrs {
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update(v.as_bytes());
            hasher.update(b"\n");
        }
        hasher.update(b"\0");
        if let Some(b) = body {
            hasher.update(b.as_bytes());
        }
        hasher.update(b"\0");
        hasher.update(&[u8::from(follow_redirects)]);
        hasher.update(&origin_mutation_epoch.to_le_bytes());
        hasher.update(&prim_epoch.to_le_bytes());
        hasher.finalize().to_hex().to_string()
    }

    fn origin_primitive_epoch(state: &CaseState, norm_origin: &str) -> u64 {
        state
            .primitives
            .values()
            .filter(|p| p.target.eq_ignore_ascii_case(norm_origin))
            .map(|p| {
                p.recorded_at_revision
                    .wrapping_mul(131)
                    .wrapping_add(u64::from(p.verified) * 17)
                    .wrapping_add(u64::from(p.invalidated) * 31)
            })
            .fold(0u64, u64::wrapping_add)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_wire_exchange_for_exact_dedup(
        &self,
        actor: ActorRole,
        method_upper: &str,
        canonical_url: &str,
        auth_role: Option<&str>,
        effective_headers: &BTreeMap<String, String>,
        body: Option<&str>,
        follow_redirects: bool,
        state: &CaseState,
        resp: &HttpProbeResponse,
    ) {
        let Some(norm_origin) = holmes_kernel::normalize_web_origin_url(canonical_url) else {
            return;
        };
        let is_state_mutation = (matches!(method_upper, "POST" | "PUT" | "PATCH" | "DELETE")
            && resp.status < 400)
            || (!resp.set_cookies.is_empty() && (200..400).contains(&resp.status));
        let Ok(mut cache) = self.exact_wire_cache.lock() else {
            return;
        };
        if is_state_mutation {
            let epoch = cache.origin_mutation_epoch.entry(norm_origin).or_insert(0);
            *epoch = epoch.wrapping_add(1);
            return;
        }
        if matches!(actor, ActorRole::Verifier | ActorRole::Operator) {
            return;
        }
        if matches!(resp.status, 401 | 403 | 404 | 405) && resp.waf_warning.is_none() {
            let mut_epoch = cache
                .origin_mutation_epoch
                .get(&norm_origin)
                .copied()
                .unwrap_or(0);
            let prim_epoch = Self::origin_primitive_epoch(state, &norm_origin);
            let key = Self::compute_exact_wire_dedup_key(
                method_upper,
                canonical_url,
                auth_role,
                effective_headers,
                body,
                follow_redirects,
                mut_epoch,
                prim_epoch,
            );
            if cache.entries.len() >= 1024 && !cache.entries.contains_key(&key) {
                cache.entries.clear();
            }
            cache.entries.insert(key, resp.clone());
        }
    }

    /// Look up a byte-identical prior deterministic peripheral rejection (`401/403/404/405`)
    /// under the exact same URL (including concrete path IDs and query), effective credential +
    /// custom headers, request body, origin state-mutation epoch, and origin primitive epoch (`R2.5`).
    ///
    /// Never intercepts `Verifier` (`Truth Gate #2`) or `Operator` requests.
    pub fn lookup_exact_wire_dedup(
        &self,
        actor: ActorRole,
        req: &HttpProbeRequest,
    ) -> Option<HttpProbeResponse> {
        if matches!(actor, ActorRole::Verifier | ActorRole::Operator) {
            return None;
        }
        let state = self.store.read_arc().ok()?;
        let parsed = Url::parse(&req.url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        let host = parsed.host_str()?.to_string();
        if state.policy.denied_by(&host, parsed.path()).is_some() {
            return None;
        }
        let canonical_url = parsed.as_str().to_string();
        let norm_origin = holmes_kernel::normalize_web_origin_url(&canonical_url)?;
        let method_upper = if req.method.trim().is_empty() {
            "GET".to_string()
        } else {
            req.method.trim().to_ascii_uppercase()
        };
        let mut effective_headers = req.headers.clone();
        if let Some(ref auth_role) = req.auth_role
            && self
                .inject_optional_vault_role_headers_for_url(
                    auth_role,
                    &canonical_url,
                    &state,
                    &mut effective_headers,
                )
                .is_err()
        {
            return None;
        }
        if let Some(ref slot) = req.session_slot {
            self.inject_slot_cookies(&host, slot, &mut effective_headers);
        }
        let prim_epoch = Self::origin_primitive_epoch(&state, &norm_origin);
        let mut cache = self.exact_wire_cache.lock().ok()?;
        let mut_epoch = cache
            .origin_mutation_epoch
            .get(&norm_origin)
            .copied()
            .unwrap_or(0);
        let key = Self::compute_exact_wire_dedup_key(
            &method_upper,
            &canonical_url,
            req.auth_role.as_deref(),
            &effective_headers,
            req.body.as_deref(),
            req.follow_redirects,
            mut_epoch,
            prim_epoch,
        );
        let hit = cache.entries.get(&key).cloned()?;
        if let Some(ref iid) = req.intent_id {
            if cache.dedup_probe_timestamps.len() >= 4096 {
                cache.dedup_probe_timestamps.drain(..2048);
            }
            cache.dedup_probe_timestamps.push((iid.clone(), now_ms()));
        }
        Some(hit)
    }

    /// Return `(intent_id, timestamp_ms)` entries for deduplicated cached probes so `StallGuard`
    /// still counts repeated dead-line probe attempts even when wire sockets were saved.
    pub fn dedup_cached_probe_timestamps(&self) -> Vec<(String, u64)> {
        self.exact_wire_cache
            .lock()
            .map(|c| c.dedup_probe_timestamps.clone())
            .unwrap_or_default()
    }

    /// Run many `http_request`s with bounded concurrency. Every item goes through the
    /// same ban / scope / risk gate, artifact capture, and endpoint observation as a
    /// single `http_request`. Two things a batch will not do: wait on an interactive
    /// approval (a gated item rejects the whole batch up front, naming the item), and
    /// keep firing after the target shows a WAF or rate-limit response.
    pub async fn http_batch(
        &self,
        actor: ActorRole,
        actor_id: &str,
        items: Vec<(Option<String>, HttpProbeRequest)>,
        concurrency: usize,
        stop_on_block: bool,
    ) -> Result<HttpBatchResponse> {
        let started = Instant::now();
        if items.is_empty() {
            return Err(RuntimeError::Denied(
                "http_batch needs at least one request".into(),
            ));
        }
        if items.len() > MAX_HTTP_BATCH_ITEMS {
            return Err(RuntimeError::Denied(format!(
                "http_batch is limited to {MAX_HTTP_BATCH_ITEMS} requests per call (got {})",
                items.len()
            )));
        }
        let state = self.ensure_runnable(actor)?;

        // #94 Item 3: Partition items individually instead of aborting valid siblings when a
        // subset hits Scope, operator bans, Origin-Pinning, or RiskTier::Approve / RiskTier::Deny.
        let mut seen = BTreeSet::new();
        let mut planned = Vec::new();
        let mut partitioned_outcomes: Vec<HttpBatchItemOutcome> = Vec::new();
        let mut first_reject_err: Option<RuntimeError> = None;
        for (index, (label, mut item)) in items.into_iter().enumerate() {
            if item.method.trim().is_empty() {
                item.method = "GET".to_string();
            }
            let method_upper = item.method.trim().to_ascii_uppercase();
            item.method = method_upper.clone();
            let role = endpoint_role(item.auth_role.as_deref(), actor);

            let parsed = match Url::parse(&item.url) {
                Ok(u) => u,
                Err(e) => {
                    let reason = format!(
                        "http_batch request #{index}: invalid URL '{}': {e}",
                        item.url
                    );
                    first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                    partitioned_outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method: method_upper,
                        url: item.url,
                        role,
                        status: None,
                        signal: EndpointSignal::Denied,
                        body_len: 0,
                        artifact_hash: None,
                        execution_id: None,
                        error: Some(reason),
                    });
                    continue;
                }
            };
            if !matches!(parsed.scheme(), "http" | "https") {
                let reason =
                    format!("http_batch request #{index}: only http/https URLs are supported");
                first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    error: Some(reason),
                });
                continue;
            }
            let Some(host) = parsed.host_str() else {
                let reason = format!("http_batch request #{index}: URL is missing host");
                first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    error: Some(reason),
                });
                continue;
            };
            if Method::from_bytes(method_upper.as_bytes()).is_err() {
                let reason = format!(
                    "http_batch request #{index}: invalid HTTP method '{}'",
                    item.method
                );
                first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    error: Some(reason),
                });
                continue;
            }
            if let Some(rule) = state.policy.denied_by(host, parsed.path()) {
                let err = operator_ban_error(rule);
                let reason = err.to_string();
                let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                let endpoint = denied_observation(
                    &denied_id,
                    &method_upper,
                    &parsed,
                    item.auth_role.as_deref(),
                    item.body.as_deref(),
                    item.intent_id.clone(),
                    actor,
                );
                let _ = self.store.record_execution(ExecutionRecord {
                    id: denied_id.clone(),
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_batch".into(),
                    target: Some(host.to_string()),
                    args_preview: format!("{method_upper} {}", parsed.as_str()),
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: item.intent_id,
                    error: Some(reason.clone()),
                    endpoint,
                    intel_usage: None,
                });
                first_reject_err.get_or_insert(err);
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: Some(denied_id),
                    error: Some(reason),
                });
                continue;
            }
            let (_in_scope, _is_osint, _is_sms, class) = classify_http_action(
                &state,
                host,
                parsed.port_or_known_default(),
                parsed.path(),
                parsed.query().unwrap_or(""),
                &method_upper,
            );
            if let Some(ref auth_role) = item.auth_role {
                let mut probe_hdrs = BTreeMap::new();
                if let Err(e) = self.inject_optional_vault_role_headers_for_url(
                    auth_role,
                    parsed.as_str(),
                    &state,
                    &mut probe_hdrs,
                ) {
                    let reason = format!(
                        "http_batch request #{index} ({method_upper} {}): {e}",
                        parsed.as_str()
                    );
                    first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                    partitioned_outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method: method_upper,
                        url: item.url,
                        role,
                        status: None,
                        signal: EndpointSignal::Denied,
                        body_len: 0,
                        artifact_hash: None,
                        execution_id: None,
                        error: Some(reason),
                    });
                    continue;
                }
            }
            let pattern_key = format!("{method_upper} {}", parsed.as_str());
            match state.evaluate_risk_for(
                actor,
                actor_id,
                item.intent_id.as_deref(),
                class,
                Some(&pattern_key),
            ) {
                RiskTier::Auto => {}
                RiskTier::Deny => {
                    let reason = format!(
                        "http_batch request #{index} ({pattern_key}) is denied by BoundaryPolicy"
                    );
                    first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                    partitioned_outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method: method_upper,
                        url: item.url,
                        role,
                        status: None,
                        signal: EndpointSignal::Denied,
                        body_len: 0,
                        artifact_hash: None,
                        execution_id: None,
                        error: Some(reason),
                    });
                    continue;
                }
                RiskTier::Approve => {
                    if actor != ActorRole::Verifier
                        && self.is_mutating_http_preauthorized(
                            &state,
                            _in_scope,
                            _is_sms,
                            class,
                            &method_upper,
                            &parsed,
                            item.body.as_deref(),
                        )
                    {
                        // Pre-authorized test-role / Holmes-created fixture write probe.
                    } else {
                        let reason = format!(
                            "request #{index} ({pattern_key}) requires interactive approval; submit individually via http_request"
                        );
                        first_reject_err.get_or_insert_with(|| {
                            RuntimeError::Denied(format!("http_batch {reason}"))
                        });
                        partitioned_outcomes.push(HttpBatchItemOutcome {
                            index,
                            label,
                            method: method_upper,
                            url: item.url,
                            role,
                            status: None,
                            signal: EndpointSignal::NeedsApproval,
                            body_len: 0,
                            artifact_hash: None,
                            execution_id: None,
                            error: Some(reason),
                        });
                        continue;
                    }
                }
            }
            let dedup_key = format!(
                "{method_upper} {} {:?} {:?} {:?}",
                item.url, item.auth_role, item.headers, item.body
            );
            if !seen.insert(dedup_key) {
                continue;
            }
            planned.push((index, label, item, method_upper));
        }
        if planned.is_empty() {
            if let Some(err) = first_reject_err {
                return Err(err);
            }
            return Err(RuntimeError::Denied(
                "http_batch: every request was a duplicate".into(),
            ));
        }

        // Bounded concurrency without a semaphore: the in-flight futures are lazy (not
        // spawned), so they only progress while `in_flight` is polled. Refill up to the
        // bound, then always await one completion before refilling again.
        let concurrency = concurrency.clamp(1, MAX_HTTP_BATCH_CONCURRENCY);
        let total = planned.len();
        let mut queue = planned.into_iter();
        let mut in_flight = FuturesUnordered::new();
        let mut executed_outcomes = Vec::new();
        let mut stopped_early: Option<String> = None;
        loop {
            while stopped_early.is_none()
                && in_flight.len() < concurrency
                && let Some((index, label, item, method_upper)) = queue.next()
            {
                let role = endpoint_role(item.auth_role.as_deref(), actor);
                let url = item.url.clone();
                in_flight.push(async move {
                    let result = self.http_request(actor, actor_id, item).await;
                    (index, label, method_upper, url, role, result)
                });
            }
            let Some((index, label, method_upper, url, role, result)) = in_flight.next().await
            else {
                break;
            };
            let outcome = match result {
                Ok(resp) => HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url,
                    role,
                    status: Some(resp.status),
                    signal: EndpointSignal::classify(
                        Some(resp.status),
                        resp.waf_warning.is_some(),
                        resp.soft_404_hint.is_some(),
                    ),
                    body_len: resp.body_len,
                    artifact_hash: Some(resp.artifact_hash),
                    execution_id: Some(resp.execution_id),
                    error: None,
                },
                Err(err) => HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url,
                    role,
                    status: None,
                    signal: EndpointSignal::TransportError,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    error: Some(err.to_string()),
                },
            };
            let blocked = outcome.signal == EndpointSignal::WafBlock || outcome.status == Some(429);
            if stop_on_block && stopped_early.is_none() && blocked {
                stopped_early = Some(format!(
                    "request #{index} hit a WAF / rate-limit response (status {:?}); the remaining {} request(s) were not sent",
                    outcome.status,
                    total - executed_outcomes.len() - 1 - in_flight.len()
                ));
            }
            executed_outcomes.push(outcome);
        }
        let sent = executed_outcomes.len();
        let mut outcomes = partitioned_outcomes;
        outcomes.extend(executed_outcomes);
        outcomes.sort_by_key(|o| o.index);
        Ok(HttpBatchResponse {
            sent,
            outcomes,
            stopped_early,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    /// Fold the receipt lines a script execution appended into the endpoint ledger.
    ///
    /// A receipt is the script's own claim about what it sent, so it is stored as
    /// evidence under its own media type, marked `on_wire = false`, and never counts
    /// as proof of anything. Out-of-scope hosts and malformed lines are dropped.
    fn harvest_script_receipts(
        &self,
        actor: ActorRole,
        actor_id: &str,
        state: &CaseState,
        intent_id: &str,
        path: &Path,
        from_offset: u64,
    ) -> usize {
        let observations_and_lines = {
            let Ok(meta) = fs::metadata(path) else {
                return 0;
            };
            if meta.len() <= from_offset || meta.len() - from_offset > MAX_SCRIPT_RECEIPT_BYTES {
                return 0;
            }
            let Ok(mut file) = fs::File::open(path) else {
                return 0;
            };
            if file.seek(SeekFrom::Start(from_offset)).is_err() {
                return 0;
            }
            let mut buf = Vec::new();
            if file.read_to_end(&mut buf).is_err() {
                return 0;
            }
            let text = String::from_utf8_lossy(&buf);
            let mut kept = Vec::new();
            for line in text.lines().take(MAX_SCRIPT_RECEIPTS_PER_EXEC) {
                let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let (Some(method), Some(url), Some(status)) = (
                    value.get("method").and_then(|v| v.as_str()),
                    value.get("url").and_then(|v| v.as_str()),
                    value.get("status").and_then(|v| v.as_u64()),
                ) else {
                    continue;
                };
                let Ok(parsed) = Url::parse(url.trim()) else {
                    continue;
                };
                let Some(host) = parsed.host_str() else {
                    continue;
                };
                if !matches!(parsed.scheme(), "http" | "https")
                    || !state.is_network_in_scope(host, parsed.port_or_known_default())
                    || state.policy.denied_by(host, parsed.path()).is_some()
                    || value
                        .get("blocked_by_runtime")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    || status > 599
                {
                    continue;
                }
                let role = value
                    .get("role")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|r| !r.is_empty())
                    .unwrap_or("none");
                let observation = EndpointObservation {
                    method: method.trim().to_ascii_uppercase(),
                    origin: parsed.origin().ascii_serialization(),
                    path: parsed.path().to_string(),
                    path_template: endpoint_path_template(parsed.path()),
                    operation: EndpointObservation::extract_operation(
                        method,
                        parsed.as_str(),
                        None,
                    ),
                    role: role.chars().take(64).collect(),
                    vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), None),
                    status: Some(status as u16),
                    signal: EndpointSignal::classify(Some(status as u16), false, false),
                    content_type: value
                        .get("content_type")
                        .and_then(|v| v.as_str())
                        .map(|ct| ct.chars().take(128).collect()),
                    body_len: value.get("body_len").and_then(|v| v.as_u64()).unwrap_or(0),
                    actor,
                    execution_id: None,
                    artifact_hash: None,
                    intent_id: Some(intent_id.to_string()),
                    on_wire: false,
                    observed_at_ms: now_ms(),
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                };
                if observation.validate().is_err() {
                    continue;
                }
                kept.push((observation, line.to_string()));
            }
            kept
        };
        if observations_and_lines.is_empty() {
            return 0;
        }
        let receipt_bytes = observations_and_lines
            .iter()
            .map(|(_, line)| format!("{line}\n"))
            .collect::<String>()
            .into_bytes();
        let Ok(meta) = self.store.store_artifact(
            actor,
            actor_id,
            SCRIPT_RECEIPT_MEDIA_TYPE,
            format!("script-receipts:{intent_id}"),
            &receipt_bytes,
        ) else {
            return 0;
        };
        let harvested = observations_and_lines.len();
        let observations: Vec<EndpointObservation> = observations_and_lines
            .into_iter()
            .map(|(mut observation, _)| {
                observation.artifact_hash = Some(meta.hash.clone());
                observation
            })
            .collect();
        let _ = self.store.append_latest(
            actor,
            actor_id,
            Event::EndpointsObserved {
                observations,
                source: "script".into(),
            },
        );
        harvested
    }

    // -----------------------------------------------------------------------
    // 3. Workspace & Mounted Repo/Binary File Operations
    // -----------------------------------------------------------------------

    /// Resolve workspace-relative paths, `repo:<id>/<rel>`, `binary:<id>`, or
    /// `artifact:<blake3_hash>` / `artifacts/<blake3_hash>` (fail-closed validated).
    fn resolve_readable_path(&self, state: &CaseState, spec: &str) -> Result<PathBuf> {
        if let Some(raw_hash) = spec
            .strip_prefix("artifact:")
            .or_else(|| spec.strip_prefix("artifacts/"))
        {
            let clean = raw_hash
                .trim()
                .trim_end_matches('.')
                .trim_end_matches('…')
                .to_ascii_lowercase();
            if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(self.store.artifacts_dir().join(clean));
            }
            if (8..64).contains(&clean.len()) && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                let mut matches: Vec<&str> = state
                    .artifacts
                    .keys()
                    .filter(|h| h.starts_with(&clean))
                    .map(String::as_str)
                    .collect();
                if matches.len() == 1 {
                    return Ok(self.store.artifacts_dir().join(matches[0]));
                }
                if matches.len() > 1 {
                    return Err(RuntimeError::Denied(format!(
                        "ambiguous artifact hash prefix '{raw_hash}' ({} matches)",
                        matches.len()
                    )));
                }
                // Fallback scan on disk if an artifact was written moments ago.
                matches.clear();
                let mut disk_matches: Vec<String> = Vec::new();
                if let Ok(entries) = fs::read_dir(self.store.artifacts_dir()) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if name.len() == 64
                            && name.bytes().all(|b| b.is_ascii_hexdigit())
                            && name.starts_with(&clean)
                        {
                            disk_matches.push(name);
                        }
                    }
                }
                if disk_matches.len() == 1 {
                    return Ok(self.store.artifacts_dir().join(&disk_matches[0]));
                }
                if disk_matches.len() > 1 {
                    return Err(RuntimeError::Denied(format!(
                        "ambiguous artifact hash prefix '{raw_hash}' ({} matches)",
                        disk_matches.len()
                    )));
                }
                return Err(RuntimeError::Denied(format!(
                    "unknown artifact hash prefix '{raw_hash}'"
                )));
            }
            return Err(RuntimeError::Denied(format!(
                "invalid artifact hash '{raw_hash}'"
            )));
        }
        if let Some(rest) = spec.strip_prefix("repo:") {
            let (repo_id, rel) = rest.split_once('/').unwrap_or((rest, ""));
            let key = format!("repo:{repo_id}");
            let Some(TargetSpec::RepoPath { path, .. }) = state.targets.get(&key) else {
                return Err(RuntimeError::Denied(format!(
                    "unknown repo target '{repo_id}'"
                )));
            };
            let base = PathBuf::from(path);
            return if rel.is_empty() {
                Ok(base)
            } else {
                resolve_jailed_path(&base, rel, false)
            };
        }
        if let Some(bin_id) = spec.strip_prefix("binary:") {
            let key = format!("binary:{bin_id}");
            let Some(TargetSpec::BinaryFile { path, .. }) = state.targets.get(&key) else {
                return Err(RuntimeError::Denied(format!(
                    "unknown binary target '{bin_id}'"
                )));
            };
            return Ok(PathBuf::from(path));
        }
        let norm = normalize_workspace_rel_path(spec);
        if norm.is_empty() {
            LocalWorkspaceSandbox::new(self.store.workspace_dir()).prepare()?;
            return Ok(self.store.workspace_dir());
        }
        let primary = resolve_jailed_path(&self.store.workspace_dir(), norm, true)?;
        if !primary.exists() {
            // Backward-compatible fallback for legacy Cases that wrote into a real nested
            // `workspace/workspace/<norm>` directory before the self-symlink guard.
            let legacy_nested_root = self.store.workspace_dir().join("workspace");
            if fs::symlink_metadata(&legacy_nested_root)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                && let Ok(fallback) = resolve_jailed_path(&legacy_nested_root, norm, false)
                && fallback.exists()
            {
                return Ok(fallback);
            }
        }
        Ok(primary)
    }

    pub fn fs_read_bytes(&self, path_spec: &str) -> Result<Vec<u8>> {
        if !path_spec.starts_with("artifact:")
            && !path_spec.starts_with("artifacts/")
            && !path_spec.starts_with("repo:")
            && !path_spec.starts_with("binary:")
            && normalize_workspace_rel_path(path_spec).eq_ignore_ascii_case("auth_profiles.json")
        {
            let _ = self.ensure_vault_synced();
        }
        let state = self.store.read_arc()?;
        let path = self.resolve_readable_path(&state, path_spec)?;
        let file = open_nofollow_read(&path)?;
        let declared_len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
        if declared_len > 512 * 1024 {
            return Err(RuntimeError::Denied(format!(
                "script '{}' exceeds 512 KB crystallization limit ({declared_len} bytes)",
                path_spec
            )));
        }
        let mut bytes = Vec::with_capacity(declared_len.clamp(256, 512 * 1024 + 1));
        file.take(512 * 1024 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > 512 * 1024 {
            return Err(RuntimeError::Denied(format!(
                "script '{}' exceeds 512 KB crystallization limit",
                path_spec
            )));
        }
        Ok(bytes)
    }

    pub fn fs_read(
        &self,
        path_spec: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<String> {
        if !path_spec.starts_with("artifact:")
            && !path_spec.starts_with("artifacts/")
            && !path_spec.starts_with("repo:")
            && !path_spec.starts_with("binary:")
            && normalize_workspace_rel_path(path_spec).eq_ignore_ascii_case("auth_profiles.json")
        {
            let _ = self.ensure_vault_synced();
        }
        let state = self.store.read_arc()?;
        let path = self.resolve_readable_path(&state, path_spec)?;
        let file = open_nofollow_read(&path)?;
        let declared_len = file.metadata().map(|m| m.len() as usize).unwrap_or(0);
        let mut bytes = Vec::with_capacity(declared_len.clamp(256, MAX_READ_BYTES + 1));
        file.take(MAX_READ_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        let was_truncated = bytes.len() > MAX_READ_BYTES || declared_len > MAX_READ_BYTES;
        let total_bytes = declared_len.max(bytes.len());
        let slice = &bytes[..bytes.len().min(MAX_READ_BYTES)];
        let text = String::from_utf8_lossy(slice);
        if start_line.is_none() && end_line.is_none() {
            let mut out = text.into_owned();
            if was_truncated {
                out.push_str(&format!(
                    "\n[TRUNCATED: file is {total_bytes} bytes; read capped at {MAX_READ_BYTES} bytes — use fs_search or shell_exec to inspect later offsets]"
                ));
            }
            return Ok(out);
        }
        let start = start_line.unwrap_or(1).max(1);
        let end = end_line.unwrap_or(usize::MAX);
        let mut out: Vec<String> = text
            .lines()
            .enumerate()
            .filter_map(|(i, line)| {
                let ln = i + 1;
                (ln >= start && ln <= end).then(|| format!("{ln}: {line}"))
            })
            .collect();
        if was_truncated {
            let loaded_lines = text.lines().count();
            if out.is_empty() || end >= loaded_lines {
                out.push(format!(
                    "[TRUNCATED: file is {total_bytes} bytes (only first {MAX_READ_BYTES} bytes / {loaded_lines} lines loaded) — use fs_search or shell_exec for later lines]"
                ));
            }
        }
        Ok(out.join("\n"))
    }

    pub fn fs_write(
        &self,
        actor: ActorRole,
        actor_id: &str,
        rel_path: &str,
        content: &[u8],
    ) -> Result<ArtifactMeta> {
        let norm_rel_check = normalize_workspace_rel_path(rel_path);
        if norm_rel_check.eq_ignore_ascii_case("auth_profiles.json") {
            let raw_str = std::str::from_utf8(content).map_err(|_| {
                RuntimeError::Denied("auth_profiles.json must be valid UTF-8 JSON".into())
            })?;
            return self.write_vault_auth_profiles(actor, actor_id, raw_str, true);
        }
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let norm_rel = normalize_workspace_rel_path(rel_path);
        if norm_rel.is_empty() {
            return Err(RuntimeError::Denied(
                "cannot write directly to workspace root directory".into(),
            ));
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        // Re-verify jailed path after creating intermediate directories to prevent symlink race.
        let verified_dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        write_nofollow_file(&verified_dest, content)?;
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/octet-stream",
            format!("workspace:{norm_rel}"),
            content,
        )?;
        Ok(meta)
    }

    /// Concurrency-safe atomic append for shared workspace notes (e.g. `RECON_STATE.md`)
    /// so parallel Swarm Workers and Lead never overwrite each other's findings.
    pub fn fs_append(
        &self,
        actor: ActorRole,
        actor_id: &str,
        rel_path: &str,
        content: &[u8],
    ) -> Result<ArtifactMeta> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let norm_rel = normalize_workspace_rel_path(rel_path);
        if norm_rel.is_empty() {
            return Err(RuntimeError::Denied(
                "cannot append directly to workspace root directory".into(),
            ));
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let dest = resolve_jailed_path(sandbox.workspace_dir(), norm_rel, true)?;
        let is_recon_md = dest
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("RECON_STATE.md"));

        if is_recon_md {
            let existing = open_nofollow_read(&dest)
                .ok()
                .and_then(|mut f| {
                    let mut s = String::new();
                    f.read_to_string(&mut s).ok().map(|_| s)
                })
                .unwrap_or_default();
            let incoming = String::from_utf8_lossy(content);
            let merged = merge_dedup_recon_markdown(&existing, &incoming, 24_000);
            write_nofollow_file(&dest, merged.as_bytes())?;
        } else {
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                return Err(RuntimeError::Denied(format!(
                    "refusing to append to symlink '{}'",
                    dest.display()
                )));
            }
            let needs_leading_newline = fs::metadata(&dest).ok().is_some_and(|m| m.len() > 0)
                && !content.starts_with(b"\n");
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = opts.open(&dest)?;
            if needs_leading_newline {
                file.write_all(b"\n")?;
            }
            file.write_all(content)?;
            file.flush()?;
        }
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/octet-stream",
            format!("workspace-append:{norm_rel}"),
            content,
        )?;
        Ok(meta)
    }

    fn inject_slot_cookies(&self, host: &str, slot: &str, headers: &mut BTreeMap<String, String>) {
        let key = format!("{}:{slot}", host.to_ascii_lowercase());
        let jar = {
            let guard = self.slot_cookies.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&key).cloned()
        };
        let Some(mut merged) = jar.filter(|m| !m.is_empty()) else {
            return;
        };
        // Explicit caller cookies take precedence on key collisions while inheriting slot cookies.
        let existing_key = headers
            .keys()
            .find(|k| k.eq_ignore_ascii_case("cookie"))
            .cloned();
        if let Some(ref k) = existing_key
            && let Some(raw_existing) = headers.get(k)
        {
            for pair in raw_existing.split(';') {
                if let Some((ck, cv)) = pair.trim().split_once('=')
                    && !ck.trim().is_empty()
                {
                    merged.insert(ck.trim().to_string(), cv.trim().to_string());
                }
            }
            headers.remove(k);
        }
        let cookie_hdr = merged
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie_hdr.is_empty() {
            headers.insert("Cookie".into(), cookie_hdr);
        }
    }

    fn store_slot_cookies(&self, host: &str, slot: &str, set_cookies: &[String]) {
        let key = format!("{}:{slot}", host.to_ascii_lowercase());
        let mut guard = self.slot_cookies.lock().unwrap_or_else(|e| e.into_inner());
        let jar = guard.entry(key).or_default();
        for raw in set_cookies {
            let mut parts = raw.split(';');
            let Some(nv) = parts.next() else {
                continue;
            };
            let Some((ck, cv)) = nv.trim().split_once('=') else {
                continue;
            };
            let ck = ck.trim();
            let cv = cv.trim();
            if ck.is_empty() {
                continue;
            }
            let attrs_lc: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
            let expired = cv.is_empty()
                || attrs_lc
                    .iter()
                    .any(|a| a == "max-age=0" || a.starts_with("max-age=-"));
            if expired {
                jar.remove(ck);
            } else {
                jar.insert(ck.to_string(), cv.to_string());
            }
        }
    }

    pub fn fs_list(&self, dir_spec: Option<&str>) -> Result<Vec<String>> {
        let state = self.store.read_arc()?;
        let root = match dir_spec.filter(|s| !s.trim().is_empty()) {
            Some(spec) => self.resolve_readable_path(&state, spec)?,
            None => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir()).prepare()?;
                self.store.workspace_dir()
            }
        };
        let mut results = Vec::new();
        collect_paths(&root, &root, &mut results, 500);
        results.sort();
        Ok(results)
    }

    pub fn fs_search(
        &self,
        pattern: &str,
        scope_spec: Option<&str>,
        max_hits: usize,
    ) -> Result<Vec<FileSearchHit>> {
        let re = Regex::new(pattern)?;
        let state = self.store.read_arc()?;
        let root = match scope_spec.filter(|s| !s.trim().is_empty()) {
            Some(spec) => self.resolve_readable_path(&state, spec)?,
            None => self.store.workspace_dir(),
        };
        let cap = max_hits.clamp(1, 200);
        let mut files = Vec::new();
        collect_paths(&root, &root, &mut files, 2000);
        let mut hits = Vec::new();
        for rel in files {
            if hits.len() >= cap {
                break;
            }
            let full = root.join(&rel);
            let Ok(meta) = fs::metadata(&full) else {
                continue;
            };
            if !meta.is_file() || meta.len() > MAX_SEARCH_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = fs::read(&full) else {
                continue;
            };
            if bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            for (idx, line) in text.lines().enumerate() {
                for m in re.find_iter(line).take(MAX_SEARCH_HITS_PER_LINE) {
                    hits.push(FileSearchHit {
                        path: rel.clone(),
                        line: idx + 1,
                        text: extract_match_window(
                            line,
                            m.start(),
                            m.end(),
                            SEARCH_SNIPPET_RADIUS_CHARS,
                        ),
                    });
                    if hits.len() >= cap {
                        break;
                    }
                }
                if hits.len() >= cap {
                    break;
                }
            }
        }
        Ok(hits)
    }

    // -----------------------------------------------------------------------
    // 4. Gen-4 Tool Crystallization
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn crystallize_tool(
        &self,
        actor: ActorRole,
        actor_id: &str,
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        target: Option<String>,
        rel_entrypoint: &str,
        script_bytes: &[u8],
        usage: impl Into<String>,
    ) -> Result<CrystallizedTool> {
        self.crystallize_tool_with_intent(
            actor,
            actor_id,
            id,
            name,
            description,
            target,
            rel_entrypoint,
            script_bytes,
            usage,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn crystallize_tool_with_intent(
        &self,
        actor: ActorRole,
        actor_id: &str,
        id: impl Into<String>,
        name: impl Into<String>,
        description: impl Into<String>,
        target: Option<String>,
        rel_entrypoint: &str,
        script_bytes: &[u8],
        usage: impl Into<String>,
        source_intent_id: Option<String>,
    ) -> Result<CrystallizedTool> {
        let tool_name = name.into();
        // #90: a newly crystallized script runs through `exec_shell`, so it faces the same gate.
        let gate_state = self.store.read_arc()?;
        if let Some(reason) = self.web_intel_exec_gate_reason_for(
            &gate_state,
            actor,
            actor_id,
            source_intent_id.as_deref(),
        ) {
            let _ = self.store.record_execution(ExecutionRecord {
                id: format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
                actor,
                actor_id: actor_id.to_string(),
                tool: "crystallize_tool".into(),
                target: target.clone(),
                args_preview: tool_name.chars().take(400).collect(),
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: source_intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(RuntimeError::Denied(reason));
        }
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let ws_root = sandbox.workspace_dir();
        let tools_dir = crate::sandbox::ensure_real_dir_within_workspace(ws_root, "tools")?;
        let _ =
            crate::sandbox::resolve_jailed_path_within(ws_root, &tools_dir, rel_entrypoint, false)?;
        let jailed_rel = format!("tools/{}", rel_entrypoint.trim_start_matches('/'));
        let _dest =
            crate::sandbox::write_jailed_file_at(ws_root, &jailed_rel, script_bytes, 0o700, true)?;
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "text/plain",
            format!("tool:{rel_entrypoint}"),
            script_bytes,
        )?;
        let tool_id = id.into();
        let existing_tool = gate_state.crystallized_tools.get(&tool_id);
        let tool = CrystallizedTool {
            id: tool_id,
            name: tool_name,
            description: description.into(),
            target,
            entrypoint: rel_entrypoint.to_string(),
            content_hash: meta.hash,
            usage: usage.into(),
            created_by: actor_id.to_string(),
            created_at_ms: now_ms(),
            verified: false,
            source_intent_id: source_intent_id
                .or_else(|| existing_tool.and_then(|t| t.source_intent_id.clone())),
            usage_count: existing_tool.map(|t| t.usage_count).unwrap_or(0),
        };
        let state = self
            .store
            .register_crystallized_tool(actor, actor_id, tool.clone())?;
        let _ = self.events.send(RuntimeEvent::ToolCrystallized {
            case_id: state.case_id.clone(),
            tool: tool.clone(),
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: state.case_id.clone(),
            revision: state.revision,
        });
        Ok(tool)
    }

    /// Execute a registered `CrystallizedTool` from `workspace/tools/<entrypoint>` inside the
    /// Case sandbox, capturing stdout/stderr as immutable BLAKE3 artifacts without flooding
    /// the Case ledger with hundreds of individual HTTP requests.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_crystallized_tool(
        &self,
        actor: ActorRole,
        actor_id: &str,
        tool_id: &str,
        extra_args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: u64,
        action_class: RiskActionClass,
    ) -> Result<ShellExecResponse> {
        self.run_crystallized_tool_with_intent(
            actor,
            actor_id,
            tool_id,
            extra_args,
            stdin,
            timeout_secs,
            action_class,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_crystallized_tool_with_intent(
        &self,
        actor: ActorRole,
        actor_id: &str,
        tool_id: &str,
        extra_args: Vec<String>,
        stdin: Option<String>,
        timeout_secs: u64,
        action_class: RiskActionClass,
        intent_id: Option<String>,
    ) -> Result<ShellExecResponse> {
        let state = self.store.read_arc()?;
        let tool = state
            .crystallized_tools
            .get(tool_id)
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "unknown crystallized_tool '{tool_id}' — register it via crystallize_tool first"
                ))
            })?
            .clone();
        let entry_rel = format!("tools/{}", tool.entrypoint.trim_start_matches('/'));
        let lower = tool.entrypoint.to_ascii_lowercase();
        let (command, mut args) = if lower.ends_with(".py") {
            ("python3".to_string(), vec![entry_rel])
        } else if lower.ends_with(".sh") {
            ("bash".to_string(), vec![entry_rel])
        } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
            ("node".to_string(), vec![entry_rel])
        } else {
            (format!("./{entry_rel}"), Vec::new())
        };
        args.extend(extra_args);
        self.exec_shell(
            actor,
            actor_id,
            ShellExecRequest {
                command,
                args,
                cwd: None,
                env: BTreeMap::new(),
                stdin,
                timeout_secs: timeout_secs.clamp(5, 300),
                action_class,
                target: tool.target,
                intent_id,
                session_slot: None,
            },
        )
        .await
    }

    /// Execute an Operator-audited read-only global operator (`#83` Layer 1):
    /// - Rejects any caller-supplied `stdin` parameter (`Denied`).
    /// - Respects `web_intel_exec_gate_reason_for`.
    /// - Reads `operators/scripts/<id>.{py|sh}` ONCE into memory via `O_NOFOLLOW`, verifies
    ///   `blake3::hash(&bytes) == spec.blake3_hash` (`Denied` on even 1-byte tamper before spawning!),
    ///   and feeds `CommandSpec.stdin = Some(bytes)` to `python3 - <args>` or `bash -s -- <args>`
    ///   inside `LocalWorkspace` or `Docker` (`docker run -i`) under `spec.enforced_action_class`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_global_operator(
        &self,
        actor: ActorRole,
        actor_id: &str,
        operator_id: &str,
        extra_args: Vec<String>,
        caller_stdin: Option<String>,
        timeout_secs: u64,
        target: Option<String>,
        intent_id: Option<String>,
    ) -> Result<ShellExecResponse> {
        let state = self.ensure_runnable(actor)?;
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let args_preview = format!("global_operator:{operator_id} {}", extra_args.join(" "))
            .trim()
            .chars()
            .take(400)
            .collect::<String>();

        if caller_stdin.is_some() {
            let reason = "`run_global_operator` forbids caller-supplied `stdin`; stdin is strictly reserved for BLAKE3-verified operator script delivery".to_string();
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "run_global_operator".into(),
                target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(RuntimeError::Denied(reason));
        }

        if let Some(reason) =
            self.web_intel_exec_gate_reason_for(&state, actor, actor_id, intent_id.as_deref())
        {
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "run_global_operator".into(),
                target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id,
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(RuntimeError::Denied(reason));
        }

        let Some(evo_store) = self.evolution_store() else {
            let reason = "platform evolution store is not configured".to_string();
            return Err(RuntimeError::Denied(reason));
        };

        let (spec, verified_script_bytes) =
            match evo_store.read_verified_operator_script(operator_id) {
                Ok(pair) => pair,
                Err(err) => {
                    let reason = err.to_string();
                    let _ = self.store.record_execution(ExecutionRecord {
                        id: exec_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "run_global_operator".into(),
                        target,
                        args_preview,
                        status: ExecutionStatus::Denied,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms: now_ms(),
                        finished_at_ms: Some(now_ms()),
                        intent_id,
                        error: Some(reason.clone()),
                        endpoint: None,
                        intel_usage: None,
                    });
                    return Err(RuntimeError::Denied(reason));
                }
            };

        let gate_result = match state.policy.deny_rule_mentioned_in(&args_preview) {
            Some(rule) => Err(operator_ban_error(rule)),
            None => {
                self.enforce_risk_gate(
                    &state,
                    &exec_id,
                    actor,
                    actor_id,
                    intent_id.as_deref(),
                    spec.enforced_action_class,
                    target.clone(),
                    &args_preview,
                    &args_preview,
                    false,
                )
                .await
            }
        };
        if let Err(err) = gate_result {
            let _ = self.store.record_execution(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "run_global_operator".into(),
                target,
                args_preview,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id,
                error: Some(err.to_string()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(err);
        }

        let state = match self.ensure_runnable(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.deny_rule_mentioned_in(&args_preview) {
                Err(operator_ban_error(rule))
            } else if let Some(reason) =
                self.web_intel_exec_gate_reason_for(&fresh, actor, actor_id, intent_id.as_deref())
            {
                Err(RuntimeError::Denied(reason))
            } else {
                Ok(fresh)
            }
        }) {
            Ok(fresh) => fresh,
            Err(err) => {
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "run_global_operator".into(),
                    target,
                    args_preview,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                });
                return Err(err);
            }
        };

        let _ = self.ensure_vault_synced();
        let started_at_ms = now_ms();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "run_global_operator".into(),
            target: target.clone(),
            args_preview: args_preview.clone(),
        });

        let (exec_cmd, mut exec_args) = match spec.language {
            holmes_kernel::GlobalOperatorLanguage::Python => {
                ("python3".to_string(), vec!["-".to_string()])
            }
            holmes_kernel::GlobalOperatorLanguage::Bash => {
                ("bash".to_string(), vec!["-s".to_string(), "--".to_string()])
            }
        };
        exec_args.extend(extra_args.clone());

        let mut cmd_spec = CommandSpec {
            command: exec_cmd,
            args: exec_args,
            cwd: None,
            env: BTreeMap::new(),
            stdin: Some(verified_script_bytes),
            timeout_secs: timeout_secs.clamp(5, 300),
        };
        let receipts_rel = intent_id
            .as_deref()
            .filter(|id| !id.is_empty() && id.len() <= 128)
            .map(intent_receipts_rel_path);
        let receipts_path = receipts_rel
            .as_deref()
            .map(|rel| self.store.workspace_dir().join(rel));
        if let Some(rel) = &receipts_rel {
            let env_receipts_path = match &state.policy.sandbox {
                SandboxMode::LocalWorkspace => self
                    .store
                    .workspace_dir()
                    .join(rel)
                    .to_string_lossy()
                    .into_owned(),
                SandboxMode::Docker { .. } => format!("/workspace/{rel}"),
            };
            cmd_spec
                .env
                .entry(SCRIPT_RECEIPTS_ENV.to_string())
                .or_insert(env_receipts_path);
        }
        let receipts_before = receipts_path
            .as_deref()
            .and_then(|path| fs::metadata(path).ok())
            .map(|meta| meta.len())
            .unwrap_or(0);

        let proxy_full = self.proxy_full_info().await;
        let up_cfg_opt = self.effective_upstream_proxy_config_checked(&state)?;
        let upstream_proxy = up_cfg_opt.as_ref().and_then(|c| c.to_proxy_url());
        let up_tls_insecure = up_cfg_opt.as_ref().is_some_and(|c| c.tls_insecure);
        let output = match &state.policy.sandbox {
            SandboxMode::LocalWorkspace => {
                LocalWorkspaceSandbox::new(self.store.workspace_dir())
                    .with_upstream_tls_insecure(up_tls_insecure)
                    .run(
                        &cmd_spec,
                        proxy_full.as_ref().map(|(u, _, _)| u.as_str()),
                        upstream_proxy.as_deref(),
                    )
                    .await?
            }
            SandboxMode::Docker {
                image,
                network_enabled,
            } => {
                let targets: Vec<TargetSpec> = state.targets.values().cloned().collect();
                let p_port = proxy_full.as_ref().map(|(_, port, _)| *port);
                let p_tok = proxy_full.as_ref().and_then(|(_, _, tok)| tok.as_deref());
                DockerSandbox::new(
                    &state.case_id,
                    self.store.workspace_dir(),
                    image,
                    *network_enabled,
                )
                .with_upstream_tls_insecure(up_tls_insecure)
                .run(
                    &exec_id,
                    &cmd_spec,
                    &targets,
                    p_port,
                    p_tok,
                    upstream_proxy.as_deref(),
                )
                .await?
            }
        };

        let stdout_text = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr_text = String::from_utf8_lossy(&output.stderr).into_owned();
        let envelope = serde_json::json!({
            "global_operator": spec.id,
            "blake3_hash": spec.blake3_hash,
            "args": extra_args,
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "duration_ms": output.duration_ms,
            "stdout": stdout_text,
            "stderr": stderr_text,
        });
        let art_bytes = serde_json::to_vec_pretty(&envelope)?;
        let receipts_harvested = match (receipts_path.as_deref(), intent_id.as_deref()) {
            (Some(path), Some(iid)) => {
                self.harvest_script_receipts(actor, actor_id, &state, iid, path, receipts_before)
            }
            _ => 0,
        };
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.shell+json",
            format!("global_operator: {}", spec.id),
            &art_bytes,
        )?;
        let status = if output.timed_out || output.exit_code != Some(0) {
            ExecutionStatus::Failed
        } else {
            ExecutionStatus::Succeeded
        };
        let updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "run_global_operator".into(),
            target,
            args_preview,
            status,
            exit_code: output.exit_code,
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id,
            error: output.timed_out.then(|| "command timed out".to_string()),
            endpoint: None,
            intel_usage: None,
        })?;
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status,
            exit_code: output.exit_code,
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: output.duration_ms,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(ShellExecResponse {
            execution_id: exec_id,
            exit_code: output.exit_code,
            timed_out: output.timed_out,
            stdout_preview: stdout_text.chars().take(8_000).collect(),
            stderr_preview: stderr_text.chars().take(4_000).collect(),
            artifact_hash: meta.hash,
            duration_ms: output.duration_ms,
            receipts_harvested,
        })
    }

    // -----------------------------------------------------------------------
    // 5. Truth Gate #2: Multi-Domain Independent Verification Runner
    // -----------------------------------------------------------------------

    pub async fn run_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(verifier_id, verifier_model, finding_id, None, false)
            .await
    }

    pub async fn run_background_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(verifier_id, verifier_model, finding_id, None, true)
            .await
    }

    /// Independently replay and verify a child `FindingInstance` (`#84` Truth Gate #2),
    /// escalating parent `severity_candidate` monotonically ONLY if the instance passes
    /// verification and the parent finding is `Verified` (never `Candidate` or `Signed`).
    pub async fn run_instance_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
        instance_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(
            verifier_id,
            verifier_model,
            finding_id,
            Some(instance_id),
            false,
        )
        .await
    }

    pub async fn run_background_instance_verification(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        finding_id: &str,
        instance_id: &str,
    ) -> Result<VerificationReceipt> {
        self.run_verification_target(
            verifier_id,
            verifier_model,
            finding_id,
            Some(instance_id),
            true,
        )
        .await
    }

    async fn run_verification_target(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        raw_finding_id: &str,
        instance_id: Option<&str>,
        require_active_case: bool,
    ) -> Result<VerificationReceipt> {
        let (pre_wait_rev, pre_wait_receipts) = self
            .store
            .read_arc()
            .ok()
            .map(|st| {
                let count = st
                    .findings
                    .get(raw_finding_id)
                    .map(|f| match instance_id {
                        Some(iid) => f
                            .instances
                            .iter()
                            .find(|i| i.id == iid)
                            .map(|i| i.verifications.len())
                            .unwrap_or(0),
                        None => f.verifications.len(),
                    })
                    .unwrap_or(0);
                (st.revision, count)
            })
            .unwrap_or((0, 0));

        let sf_key = match instance_id {
            Some(iid) => format!("{raw_finding_id}#{iid}"),
            None => raw_finding_id.to_string(),
        };
        let target_mutex = {
            let mut guard = self
                .verify_singleflight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                guard
                    .entry(sf_key)
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let _sf_guard = target_mutex.lock().await;

        let state = self.store.read_arc()?;
        if require_active_case && state.operational_state != CaseOperationalState::Active {
            return Err(RuntimeError::Denied(format!(
                "Case '{}' is {:?}; background Verifier skipped without network traffic",
                state.case_id, state.operational_state
            )));
        }
        let finding = state
            .findings
            .get(raw_finding_id)
            .ok_or_else(|| RuntimeError::Denied(format!("unknown finding '{raw_finding_id}'")))?
            .clone();
        if instance_id.is_some() && finding.status == FindingStatus::Signed {
            return Err(RuntimeError::Denied(format!(
                "Operator-Signed finding '{raw_finding_id}' cannot be modified by instance verification"
            )));
        }
        let target_spec: VerificationSpec = match instance_id {
            Some(iid) => {
                let inst = finding
                    .instances
                    .iter()
                    .find(|i| i.id == iid)
                    .ok_or_else(|| {
                        RuntimeError::Denied(format!(
                            "unknown instance '{iid}' on finding '{raw_finding_id}'"
                        ))
                    })?;
                inst.verification.clone().ok_or_else(|| {
                    RuntimeError::Denied(format!(
                        "instance '{iid}' on finding '{raw_finding_id}' has no VerificationSpec"
                    ))
                })?
            }
            None => finding.verification.clone(),
        };
        let spec_author_id: &str = match instance_id {
            Some(iid) => finding
                .instances
                .iter()
                .find(|i| i.id == iid)
                .map(|i| i.proposed_by.as_str())
                .unwrap_or(finding.proposed_by.as_str()),
            None => finding.proposed_by.as_str(),
        };
        let spec_hash = target_spec.canonical_hash();
        let cur_verifications: &[VerificationReceipt] = match instance_id {
            Some(iid) => finding
                .instances
                .iter()
                .find(|i| i.id == iid)
                .map(|i| i.verifications.as_slice())
                .unwrap_or(&[]),
            None => finding.verifications.as_slice(),
        };
        if cur_verifications.len() > pre_wait_receipts
            && state.revision > pre_wait_rev
            && let Some(last_receipt) = cur_verifications.last()
            && last_receipt.verification_hash.as_deref() == Some(spec_hash.as_str())
        {
            return Ok(last_receipt.clone());
        }
        let finding_id: (&str, Option<&str>) = (raw_finding_id, instance_id);

        let (mut outcome, mut summary, mut raw_report) = match &target_spec {
            VerificationSpec::HttpReplay {
                method,
                url,
                headers,
                body,
                expect_status,
                expect_body_contains,
                expect_header_contains,
                negative_control_url,
                negative_control_method,
                negative_control_headers,
                negative_control_body,
                negative_control_must_not_contain,
                negative_control_must_not_contain_header,
                object_id_location,
                sentinel_object_id,
            } => {
                let mut pos = match self
                    .http_request(
                        ActorRole::Verifier,
                        verifier_id,
                        HttpProbeRequest {
                            method: method.clone(),
                            url: url.clone(),
                            headers: headers.clone(),
                            body: body.clone(),
                            timeout_secs: Some(30),
                            intent_id: None,
                            session_slot: None,
                            follow_redirects: false,
                            auth_role: None,
                        },
                    )
                    .await
                {
                    Ok(resp) => resp,
                    Err(RuntimeError::Http(e)) => {
                        let msg = format!(
                            "http_replay transport error for {url} (verify upstream_proxy if behind VPN/Burp): {e}"
                        );
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            msg.clone(),
                            serde_json::json!({
                                "kind": "http_replay",
                                "status": "inconclusive",
                                "error": msg,
                            }),
                        );
                    }
                    Err(RuntimeError::Io(e)) => {
                        let msg = format!("http_replay DNS/transport error for {url}: {e}");
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            msg.clone(),
                            serde_json::json!({
                                "kind": "http_replay",
                                "status": "inconclusive",
                                "error": msg,
                            }),
                        );
                    }
                    // A replay the runtime refused to send (operator ban, policy, or an
                    // approval nobody granted) proves nothing either way.
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("verification replay was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let mut pos_full_body = self
                    .load_captured_json_str(&pos.artifact_hash, "/response/body")
                    .unwrap_or_else(|| pos.body_preview.clone());

                let had_credential_headers = headers.keys().any(|k| is_credential_header_name(k));
                let mut hit_expired_auth_wall = is_expired_auth_wall_response(
                    pos.status,
                    &pos_full_body,
                    *expect_status,
                    expect_body_contains.as_deref(),
                    had_credential_headers,
                );
                let mut refreshed_profile_used: Option<String> = None;
                if hit_expired_auth_wall {
                    for (prof_name, prof_hdrs) in
                        self.load_vault_auth_profile_headers_for_url(url, &state)
                    {
                        let merged_hdrs = merge_refreshed_session_headers(headers, &prof_hdrs);
                        if merged_hdrs == *headers {
                            continue;
                        }
                        if let Ok(retry_resp) = self
                            .http_request(
                                ActorRole::Verifier,
                                verifier_id,
                                HttpProbeRequest {
                                    method: method.clone(),
                                    url: url.clone(),
                                    headers: merged_hdrs,
                                    body: body.clone(),
                                    timeout_secs: Some(30),
                                    intent_id: None,
                                    session_slot: None,
                                    follow_redirects: false,
                                    auth_role: None,
                                },
                            )
                            .await
                        {
                            let retry_body = self
                                .load_captured_json_str(&retry_resp.artifact_hash, "/response/body")
                                .unwrap_or_else(|| retry_resp.body_preview.clone());
                            let still_wall = is_expired_auth_wall_response(
                                retry_resp.status,
                                &retry_body,
                                *expect_status,
                                expect_body_contains.as_deref(),
                                true,
                            );
                            pos = retry_resp;
                            pos_full_body = retry_body;
                            hit_expired_auth_wall = still_wall;
                            if !still_wall {
                                refreshed_profile_used = Some(prof_name);
                                break;
                            }
                        }
                    }
                }

                let mut ok = true;
                let mut notes = vec![format!(
                    "positive status={} len={}{}",
                    pos.status,
                    pos.body_len,
                    refreshed_profile_used
                        .as_deref()
                        .map(|p| format!(" (refreshed via auth_profile '{p}')"))
                        .unwrap_or_default()
                )];
                if let Some(want) = expect_status
                    && pos.status != *want
                {
                    ok = false;
                    notes.push(format!("expected status {want}, got {}", pos.status));
                }
                if let Some(needle) = expect_body_contains
                    && !pos_full_body.contains(needle)
                {
                    ok = false;
                    notes.push(format!("positive body missing '{needle}'"));
                }
                if let Some(h_needle) = expect_header_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    && !response_headers_contain(&pos.headers, h_needle)
                {
                    ok = false;
                    notes.push(format!("positive headers missing '{h_needle}'"));
                }
                if !ok && hit_expired_auth_wall {
                    notes.push(
                        "authentication session expired during replay (got login/401/403 wall); refresh `workspace/auth_profiles.json` and re-verify"
                            .into(),
                    );
                    return self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model,
                        finding_id,
                        Some(spec_hash),
                        notes.join("; "),
                        serde_json::json!({
                            "kind": "http_replay",
                            "status": "inconclusive_auth_expired",
                            "notes": notes,
                            "artifact": pos.artifact_hash,
                        }),
                    );
                }
                let has_positive_needle = expect_body_contains
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || expect_header_contains
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());

                // #94 Item 9: Tier-1 Deterministic OriginResponseBaseline Guard — falsify 5xx
                // positive replays that match the target origin's uniform application fault baseline.
                if pos.status >= 500 && is_origin_baseline_guarded_class(finding.class) {
                    let cur_state = self.store.read_arc().unwrap_or_else(|_| Arc::clone(&state));
                    if let Some(sig) = match_origin_fault_baseline(
                        &cur_state,
                        url,
                        pos.status,
                        pos.body_len,
                        &pos_full_body,
                    ) {
                        ok = false;
                        notes.push(format!(
                            "falsified by OriginResponseBaseline guard: positive replay status={} len={} matches target origin '{}' uniform fault template (fingerprint='{}', sample_paths={}) across multiple routes rather than endpoint-specific data/authorization bypass",
                            pos.status,
                            pos.body_len,
                            sig.origin,
                            sig.body_fingerprint,
                            sig.sample_paths.len()
                        ));
                    }
                }
                let is_empty_2xx_with_neg = (pos.status == 204
                    || ((200..300).contains(&pos.status) && pos.body_len == 0))
                    && negative_control_url
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                let has_negative_diff = negative_control_url
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    && (negative_control_must_not_contain
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
                        || negative_control_must_not_contain_header
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty())
                        || is_empty_2xx_with_neg);
                if ok && !has_positive_needle && !has_negative_diff {
                    ok = false;
                    notes.push(
                        "falsified: vacuous status-only http_replay spec (must assert non-empty expect_body_contains, expect_header_contains, or negative_control differential)"
                            .into(),
                    );
                }

                // Truth Gate #2 (#85 / #87): Gate A for BrokenAccessControl / PrivilegeEscalation
                // when `pos.status >= 400`. Unqualified error responses (e.g. shared downstream SDK
                // 401/500 or router 404/405) are Falsified; error-differential auth-middleware
                // bypasses are allowed ONLY when `negative_control_url` is declared and ALL 4
                // differential assertions hold.
                let is_bac_or_pe = matches!(
                    finding.class,
                    holmes_kernel::FindingClass::BrokenAccessControl
                        | holmes_kernel::FindingClass::PrivilegeEscalation
                );
                let has_declared_neg_url = negative_control_url
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let is_error_diff_mode = is_bac_or_pe && pos.status >= 400;
                if ok && is_error_diff_mode {
                    if !has_declared_neg_url {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} (must prove 2xx/3xx unauthorized access or supply negative_control_url for business-4xx differential)",
                            finding.class, pos.status
                        ));
                    } else if !(400..500).contains(&pos.status)
                        || matches!(pos.status, 401 | 403 | 404 | 405 | 429)
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} (error-differential proof requires business-layer 4xx positive status excluding 401/403/404/405/429 and 5xx)",
                            finding.class, pos.status
                        ));
                    } else if !has_positive_needle {
                        ok = false;
                        notes.push(format!(
                            "falsified: {:?} http_replay returned error status {} without non-empty expect_body_contains business-error signature",
                            finding.class, pos.status
                        ));
                    }
                }

                // Reflected/HTTP CrossSiteScripting contract: JSON / plain-text responses and
                // HTML/Unicode-escaped reflections (`\u003c`, `&lt;`) are not executable XSS (#40).
                if ok && finding.class == holmes_kernel::FindingClass::CrossSiteScripting {
                    let resp_ct = pos
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        .map(|(_, v)| v.to_ascii_lowercase())
                        .unwrap_or_default();
                    let non_renderable_ct = resp_ct.contains("application/json")
                        || resp_ct.contains("problem+json")
                        || resp_ct.contains("text/plain")
                        || resp_ct.contains("text/csv")
                        || resp_ct.contains("application/octet-stream");
                    let has_unescaped_xss_sink = html_has_unescaped_executable_sink(&pos_full_body);
                    let needle_only_escaped = expect_body_contains.as_deref().is_some_and(|n| {
                        let n_lc = n.to_ascii_lowercase();
                        (n_lc.contains("\\u003c") || n_lc.contains("&lt;") || n_lc.contains("%3c"))
                            && !n_lc.contains('<')
                    });
                    let reflection_escaped_around_needle =
                        expect_body_contains.as_deref().is_some_and(|needle| {
                            !needle.trim().is_empty()
                                && !xss_needle_has_unescaped_reflection_context(
                                    &pos_full_body,
                                    needle,
                                )
                        });
                    if non_renderable_ct
                        || needle_only_escaped
                        || !has_unescaped_xss_sink
                        || reflection_escaped_around_needle
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified by CrossSiteScripting contract: content-type='{}', unescaped_sink={has_unescaped_xss_sink}, escaped_reflection={reflection_escaped_around_needle}",
                            if resp_ct.is_empty() { "(none)" } else { &resp_ct }
                        ));
                    }
                }

                let asserts_html = expect_body_contains.as_deref().is_some_and(|n| {
                    let lc = n.to_ascii_lowercase();
                    lc.contains("<script")
                        || lc.contains("onerror=")
                        || lc.contains("onload=")
                        || lc.contains("<svg")
                });
                if ok
                    && !asserts_html
                    && finding.class != holmes_kernel::FindingClass::CrossSiteScripting
                    && let Ok(parsed_pos_url) = Url::parse(url)
                    && let Some(s404) = crate::telemetry::detect_spa_soft_404(
                        pos.status,
                        parsed_pos_url.path(),
                        &pos.headers,
                        &pos_full_body,
                    )
                {
                    ok = false;
                    notes.push(format!("falsified by SPA Soft-404 guard: {s404}"));
                }

                if ok
                    && let Some(neg_url) = negative_control_url
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    let neg_method = negative_control_method
                        .clone()
                        .unwrap_or_else(|| method.clone());
                    let neg_body = negative_control_body
                        .clone()
                        .or_else(|| if neg_url == url { body.clone() } else { None });
                    let neg = match self
                        .execute_verification_control_probe(
                            verifier_id,
                            HttpProbeRequest {
                                method: neg_method.clone(),
                                url: neg_url.to_string(),
                                headers: negative_control_headers.clone(),
                                body: neg_body,
                                timeout_secs: Some(30),
                                intent_id: None,
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: None,
                            },
                        )
                        .await
                    {
                        Ok(resp) => resp,
                        Err(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("negative control was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "negative_control_status": "not_executed",
                                    "reason": why,
                                    "notes": notes,
                                }),
                            );
                        }
                    };
                    let neg_full_body = self
                        .load_captured_json_str(&neg.artifact_hash, "/response/body")
                        .unwrap_or_else(|| neg.body_preview.clone());
                    notes.push(format!(
                        "negative_control ({neg_method}) status={}",
                        neg.status
                    ));
                    if let Some(forbidden) = negative_control_must_not_contain
                        && neg_full_body.contains(forbidden)
                    {
                        ok = false;
                        notes.push(format!(
                            "negative control unexpectedly contained '{forbidden}'"
                        ));
                    }
                    if let Some(forbidden_hdr) = negative_control_must_not_contain_header
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        && response_headers_contain(&neg.headers, forbidden_hdr)
                    {
                        ok = false;
                        notes.push(format!(
                            "negative control headers unexpectedly contained '{forbidden_hdr}'"
                        ));
                    }
                    if ok
                        && is_empty_2xx_with_neg
                        && !has_positive_needle
                        && negative_control_must_not_contain
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty())
                        && negative_control_must_not_contain_header
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty())
                        && (neg.status < 400 || neg.status == pos.status)
                    {
                        ok = false;
                        notes.push(format!(
                            "falsified: empty-body {} status-differential requires negative_control error status >= 400 != {}, got {}",
                            pos.status, pos.status, neg.status
                        ));
                    }
                    if ok && is_error_diff_mode {
                        if !matches!(neg.status, 401 | 403) || neg.status == pos.status {
                            ok = false;
                            notes.push(format!(
                                "falsified: error-differential negative control must return auth-denial 401/403 != pos.status ({}), got neg.status={}",
                                pos.status, neg.status
                            ));
                        }
                        if let Some(needle) = expect_body_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            && neg_full_body.contains(needle)
                        {
                            ok = false;
                            notes.push(format!(
                                "falsified: negative control also contained positive business-error needle '{needle}'"
                            ));
                        }
                    }
                } else if ok
                    && is_bac_or_pe
                    && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
                    && headers.keys().any(|k| is_credential_header_name(k))
                {
                    let anon_headers: BTreeMap<String, String> = headers
                        .iter()
                        .filter(|(k, _)| !is_credential_header_name(k))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    let anon_resp = match self
                        .execute_verification_control_probe(
                            verifier_id,
                            HttpProbeRequest {
                                method: method.clone(),
                                url: url.clone(),
                                headers: anon_headers,
                                body: body.clone(),
                                timeout_secs: Some(20),
                                intent_id: None,
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: None,
                            },
                        )
                        .await
                    {
                        Ok(resp) => resp,
                        Err(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("unauthenticated baseline control was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "http_replay",
                                    "status": "inconclusive_not_executed",
                                    "anon_baseline_status": "not_executed",
                                    "reason": why,
                                    "notes": notes,
                                }),
                            );
                        }
                    };
                    let anon_body = self
                        .load_captured_json_str(&anon_resp.artifact_hash, "/response/body")
                        .unwrap_or_else(|| anon_resp.body_preview.clone());
                    let same_as_pos = if let Some(n) = expect_body_contains
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        anon_body.contains(n)
                    } else if let Some(hn) = expect_header_contains
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        response_headers_contain(&anon_resp.headers, hn)
                    } else {
                        anon_body == pos_full_body
                            && anon_body.len().abs_diff(pos_full_body.len()) <= 16
                    };
                    if (200..300).contains(&anon_resp.status) && same_as_pos {
                        ok = false;
                        notes.push(format!(
                            "falsified: unauthenticated baseline returned matching {} response (len={}; public resource, not BrokenAccessControl)",
                            anon_resp.status,
                            anon_body.len()
                        ));
                    }
                }
                // Truth Gate #2 (#85 / #87 / #89): Gate B ignored-object-ID sentinel control for
                // idempotent 2xx GET/HEAD BrokenAccessControl (and object-scoped PrivilegeEscalation)
                // claims. Note (#89.2): 4xx error-differential claims (`is_error_diff_mode`) already
                // exclude router misses via 401/403 negative control, and handlers that validate
                // request parameters before querying objects legitimately return the same 400 for
                // non-existent IDs — so Gate B runs strictly on 2xx positive responses.
                let has_declared_id_slot = object_id_location
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let gate_b_class_eligible = finding.class
                    == holmes_kernel::FindingClass::BrokenAccessControl
                    || (finding.class == holmes_kernel::FindingClass::PrivilegeEscalation
                        && has_declared_id_slot);
                let gate_b_status_eligible = (200..300).contains(&pos.status);
                if ok
                    && gate_b_class_eligible
                    && matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
                    && gate_b_status_eligible
                {
                    let entropy = *Uuid::new_v4().as_bytes();
                    let resolved_sentinel: Option<(String, String, &'static str)> = if let Some(
                        loc,
                    ) =
                        object_id_location
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    {
                        match holmes_kernel::resolve_url_object_id_slot(url, loc) {
                            Ok((slot, orig_id)) => {
                                let chosen_id = match sentinel_object_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    Some(explicit)
                                        if holmes_kernel::sentinel_matches_id_shape(
                                            &orig_id, explicit,
                                        ) =>
                                    {
                                        explicit.to_string()
                                    }
                                    Some(_) => {
                                        notes.push(
                                                "sentinel_object_id did not match original ID shape; substituted shape-preserving random sentinel"
                                                    .into(),
                                            );
                                        holmes_kernel::synthesize_sentinel_for_id(
                                            &orig_id, &entropy,
                                        )
                                    }
                                    None => holmes_kernel::synthesize_sentinel_for_id(
                                        &orig_id, &entropy,
                                    ),
                                };
                                let slot_label = match slot {
                                    holmes_kernel::ResolvedObjectIdSlot::PathSegment(_) => "path",
                                    holmes_kernel::ResolvedObjectIdSlot::QueryParam(_) => "query",
                                };
                                match holmes_kernel::rewrite_url_object_id(url, &slot, &chosen_id) {
                                    Some(u) => Some((u, chosen_id, slot_label)),
                                    None => {
                                        let msg = format!(
                                            "declared object_id_location '{loc}' could not rewrite URL '{url}'"
                                        );
                                        return self.record_inconclusive_receipt(
                                            verifier_id,
                                            verifier_model,
                                            finding_id,
                                            Some(spec_hash),
                                            msg.clone(),
                                            serde_json::json!({
                                                "kind": "http_replay",
                                                "status": "inconclusive_invalid_spec",
                                                "sentinel_status": "not_executed",
                                                "object_id_location": loc,
                                                "reason": msg,
                                                "notes": notes,
                                            }),
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                let msg =
                                    format!("invalid declared object_id_location '{loc}': {err}");
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    msg.clone(),
                                    serde_json::json!({
                                        "kind": "http_replay",
                                        "status": "inconclusive_invalid_spec",
                                        "sentinel_status": "not_executed",
                                        "object_id_location": loc,
                                        "reason": msg,
                                        "notes": notes,
                                    }),
                                );
                            }
                        }
                    } else {
                        holmes_kernel::substitute_fallback_random_sentinel_url(url, &entropy)
                            .map(|(u, sid)| (u, sid, "path"))
                    };

                    if ok
                        && let Some((sentinel_url, sentinel_id, slot_label)) = resolved_sentinel
                        && negative_control_url.as_deref() != Some(sentinel_url.as_str())
                    {
                        let sentinel_resp = match self
                            .execute_verification_control_probe(
                                verifier_id,
                                HttpProbeRequest {
                                    method: method.clone(),
                                    url: sentinel_url.clone(),
                                    headers: headers.clone(),
                                    body: body.clone(),
                                    timeout_secs: Some(20),
                                    intent_id: None,
                                    session_slot: None,
                                    follow_redirects: false,
                                    auth_role: None,
                                },
                            )
                            .await
                        {
                            Ok(resp) => resp,
                            Err(why) => {
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    format!("Gate B sentinel control was not executed: {why}"),
                                    serde_json::json!({
                                        "kind": "http_replay",
                                        "status": "inconclusive_not_executed",
                                        "sentinel_status": "not_executed",
                                        "sentinel_url": sentinel_url,
                                        "reason": why,
                                        "notes": notes,
                                    }),
                                );
                            }
                        };
                        let sentinel_body = self
                            .load_captured_json_str(&sentinel_resp.artifact_hash, "/response/body")
                            .unwrap_or_else(|| sentinel_resp.body_preview.clone());
                        notes.push(format!(
                            "sentinel_control ({slot_label}={sentinel_id}) status={}",
                            sentinel_resp.status
                        ));
                        if let Some(needle) = expect_body_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                        {
                            if sentinel_resp.status == pos.status && sentinel_body.contains(needle)
                            {
                                if holmes_kernel::is_weak_structural_bac_needle(needle)
                                    && sentinel_body != pos_full_body
                                {
                                    let msg = format!(
                                        "Gate B inconclusive: expect_body_contains '{needle}' is a generic structural token also present in sentinel {} skeleton (sentinel len={} vs positive len={}); update expect_body_contains to a victim-specific value",
                                        sentinel_resp.status,
                                        sentinel_body.len(),
                                        pos_full_body.len()
                                    );
                                    return self.record_inconclusive_receipt(
                                        verifier_id,
                                        verifier_model,
                                        finding_id,
                                        Some(spec_hash),
                                        msg.clone(),
                                        serde_json::json!({
                                            "kind": "http_replay",
                                            "status": "inconclusive_weak_needle",
                                            "sentinel_status": sentinel_resp.status,
                                            "sentinel_url": sentinel_url,
                                            "needle": needle,
                                            "reason": msg,
                                            "notes": notes,
                                        }),
                                    );
                                }
                                ok = false;
                                notes.push(format!(
                                    "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned {} response still containing declared needle, len={})",
                                    sentinel_resp.status,
                                    sentinel_body.len()
                                ));
                            }
                        } else if let Some(h_needle) = expect_header_contains
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                        {
                            if sentinel_resp.status == pos.status
                                && response_headers_contain(&sentinel_resp.headers, h_needle)
                            {
                                ok = false;
                                notes.push(format!(
                                    "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned {} response still containing declared header needle)",
                                    sentinel_resp.status
                                ));
                            }
                        } else {
                            notes.push(
                                "hint: declare a victim-specific expect_body_contains needle instead of relying on body-length fallback"
                                    .into(),
                            );
                            if sentinel_resp.status == pos.status
                                && sentinel_body == pos_full_body
                                && sentinel_body.len().abs_diff(pos_full_body.len()) <= 16
                            {
                                ok = false;
                                notes.push(format!(
                                    "falsified: handler ignored {slot_label} object identifier (non-existent sentinel '{sentinel_id}' returned identical {} response, len={})",
                                    sentinel_resp.status,
                                    sentinel_body.len()
                                ));
                            }
                        }
                    }
                }
                let verdict = if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({ "kind": "http_replay", "ok": ok, "notes": notes, "artifact": pos.artifact_hash }),
                )
            }

            VerificationSpec::HttpSequence { steps } => {
                match self
                    .run_http_sequence_verification(
                        verifier_id,
                        &verifier_model,
                        finding_id,
                        &spec_hash,
                        &finding,
                        steps,
                    )
                    .await?
                {
                    std::ops::ControlFlow::Break(inconc_receipt) => return Ok(inconc_receipt),
                    std::ops::ControlFlow::Continue(triple) => triple,
                }
            }

            VerificationSpec::CommandPoC {
                command,
                args,
                cwd,
                expect_exit_code,
                expect_stdout_contains,
                expect_stderr_contains,
                timeout_secs,
                ..
            } => {
                let (exec_cmd, exec_args) = normalize_shell_command_and_args(command, args);
                let norm_cwd = cwd
                    .as_deref()
                    .map(normalize_workspace_rel_path)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let cmd_action_class = verifier_command_action_class(
                    self.store.workspace_dir().as_path(),
                    command,
                    args,
                );
                let is_local_only_target = finding.target.starts_with("repo:")
                    || finding.target.starts_with("binary:")
                    || finding.target.starts_with("lab:");
                if !is_local_only_target {
                    let _ = self.ensure_proxy().await;
                }
                let poc_started_ms = now_ms();
                let res = match self
                    .exec_shell_with_author(
                        ActorRole::Verifier,
                        verifier_id,
                        Some(spec_author_id),
                        ShellExecRequest {
                            command: exec_cmd,
                            args: exec_args,
                            cwd: norm_cwd,
                            env: BTreeMap::new(),
                            stdin: None,
                            timeout_secs: *timeout_secs,
                            action_class: cmd_action_class,
                            target: Some(finding.target.clone()),
                            intent_id: None,
                            session_slot: None,
                        },
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("PoC was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "command_poc",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let full_stdout = self
                    .load_captured_json_str(&res.artifact_hash, "/stdout")
                    .unwrap_or_else(|| res.stdout_preview.clone());
                let full_stderr = self
                    .load_captured_json_str(&res.artifact_hash, "/stderr")
                    .unwrap_or_else(|| res.stderr_preview.clone());
                let script_invocation_broken = matches!(res.exit_code, Some(2 | 126 | 127))
                    && *expect_exit_code != res.exit_code
                    && (full_stderr.contains("No such file or directory")
                        || full_stderr.contains("can't open file")
                        || full_stderr.contains("SyntaxError")
                        || full_stderr.contains("ModuleNotFoundError")
                        || full_stderr.contains("ImportError")
                        || full_stderr.contains("command not found"));
                let mut ok = !res.timed_out && !script_invocation_broken;
                let mut notes = vec![format!(
                    "exit_code={:?} timed_out={}",
                    res.exit_code, res.timed_out
                )];
                if script_invocation_broken {
                    let err_line = full_stderr
                        .lines()
                        .rfind(|l| !l.trim().is_empty())
                        .unwrap_or("PoC script execution error");
                    notes.push(format!("script invocation error: {err_line}"));
                }
                let has_out_needle = expect_stdout_contains
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                    || expect_stderr_contains
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty());
                if ok && !has_out_needle {
                    ok = false;
                    notes.push(
                        "falsified: vacuous command_poc without non-empty expect_stdout_contains or expect_stderr_contains"
                            .into(),
                    );
                }
                let cmd_lc = command.trim().to_ascii_lowercase();
                let full_inline = collect_command_and_referenced_scripts(
                    self.store.workspace_dir().as_path(),
                    None,
                    command,
                    args,
                    None,
                );
                let observed_proxy_wire = self.store.read_arc().ok().is_some_and(|after| {
                    after.executions.values().any(|ex| {
                        ex.started_at_ms >= poc_started_ms
                            && matches!(ex.tool.as_str(), "proxy_http" | "proxy_connect")
                            && ex.status == ExecutionStatus::Succeeded
                    })
                });
                let inline_contains_needle = expect_stdout_contains
                    .as_deref()
                    .is_some_and(|n| !n.trim().is_empty() && full_inline.contains(n));
                let inline_prints_literal = {
                    let uncommented: String = full_inline
                        .lines()
                        .map(|l| l.split('#').next().unwrap_or(l))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .to_ascii_lowercase();
                    uncommented.contains("echo ")
                        || uncommented.contains("printf ")
                        || uncommented.contains("print(")
                        || uncommented.contains("sys.stdout.write")
                        || uncommented.contains("console.log(")
                };
                let is_inline_dash_c = args.iter().any(|a| a == "-c") || cmd_lc.contains(" -c ");
                let touches_local_target = (is_local_only_target && !is_inline_dash_c)
                    || ["/targets/", "repo:", "binary:"]
                        .iter()
                        .any(|kw| full_inline.contains(kw));
                let self_echoing = matches!(cmd_lc.as_str(), "echo" | "printf" | "true")
                    || (inline_contains_needle
                        && !observed_proxy_wire
                        && res.receipts_harvested == 0
                        && (!touches_local_target
                            || (!is_local_only_target && inline_prints_literal)));
                if ok && self_echoing {
                    ok = false;
                    notes.push(
                        "falsified: self-echoing command_poc prints its own expected marker without interacting with target"
                            .into(),
                    );
                }
                if let Some(want) = expect_exit_code
                    && res.exit_code != Some(*want)
                {
                    ok = false;
                    notes.push(format!("expected exit {want}, got {:?}", res.exit_code));
                }
                if let Some(needle) = expect_stdout_contains
                    && !full_stdout.contains(needle)
                {
                    ok = false;
                    notes.push(format!("stdout missing '{needle}'"));
                }
                if let Some(needle) = expect_stderr_contains
                    && !full_stderr.contains(needle)
                {
                    ok = false;
                    notes.push(format!("stderr missing '{needle}'"));
                }
                let proxy_wire_exchanges = self.collect_proxy_wire_summaries_since(poc_started_ms);
                let verdict = if res.timed_out || script_invocation_broken {
                    VerificationOutcome::Inconclusive
                } else if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({
                        "kind": "command_poc",
                        "ok": ok,
                        "notes": notes,
                        "artifact": res.artifact_hash,
                        "poc_script_source": clip_str_utf8(&full_inline, 6144),
                        "proxy_wire_exchanges": proxy_wire_exchanges,
                    }),
                )
            }

            VerificationSpec::StaticCodeProof {
                repo_target_id,
                file_path,
                start_line,
                end_line,
                harness_command,
                ..
            } => {
                let excerpt = match self.fs_read(
                    &format!("repo:{repo_target_id}/{file_path}"),
                    Some(*start_line as usize),
                    Some(*end_line as usize),
                ) {
                    Ok(s) => s,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("static_code_proof was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "static_code_proof",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let mut ok = !excerpt.trim().is_empty();
                let mut notes = vec![format!(
                    "verified source slice {file_path}:{start_line}-{end_line} ({} bytes)",
                    excerpt.len()
                )];
                if ok && let Some(cmd_str) = harness_command {
                    let harness_args = vec!["-c".to_string(), cmd_str.clone()];
                    let harness_class = verifier_command_action_class(
                        self.store.workspace_dir().as_path(),
                        "sh",
                        &harness_args,
                    );
                    let res = match self
                        .exec_shell(
                            ActorRole::Verifier,
                            verifier_id,
                            ShellExecRequest {
                                command: "sh".into(),
                                args: harness_args,
                                cwd: None,
                                env: BTreeMap::new(),
                                stdin: None,
                                timeout_secs: 60,
                                action_class: harness_class,
                                target: Some(finding.target.clone()),
                                intent_id: None,
                                session_slot: None,
                            },
                        )
                        .await
                    {
                        Ok(r) => r,
                        Err(err) => match verification_not_executed_reason(&err) {
                            Some(why) => {
                                return self.record_inconclusive_receipt(
                                    verifier_id,
                                    verifier_model,
                                    finding_id,
                                    Some(spec_hash),
                                    format!("static_code_proof harness was not executed: {why}"),
                                    serde_json::json!({
                                        "kind": "static_code_proof",
                                        "status": "inconclusive_not_executed",
                                        "reason": why,
                                    }),
                                );
                            }
                            None => return Err(err),
                        },
                    };
                    if res.exit_code != Some(0) {
                        ok = false;
                        notes.push(format!("harness failed exit={:?}", res.exit_code));
                    } else {
                        notes.push("harness exited 0".into());
                    }
                }
                let verdict = if ok {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    notes.join("; "),
                    serde_json::json!({ "kind": "static_code_proof", "ok": ok, "excerpt": excerpt }),
                )
            }

            VerificationSpec::CrashTrace {
                input_artifact_hash,
                runner_command,
                expected_signal_or_sanitizer,
                ..
            } => {
                let seed_bytes = self.store.read_artifact(input_artifact_hash)?;
                let rel_seed = format!("scratch/verify_{}.bin", &input_artifact_hash[..12]);
                if let Err(err) =
                    self.fs_write(ActorRole::Verifier, verifier_id, &rel_seed, &seed_bytes)
                {
                    if let Some(why) = verification_not_executed_reason(&err) {
                        return self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model,
                            finding_id,
                            Some(spec_hash),
                            format!("crash_trace setup was not executed: {why}"),
                            serde_json::json!({
                                "kind": "crash_trace",
                                "status": "inconclusive_not_executed",
                                "reason": why,
                            }),
                        );
                    }
                    return Err(err);
                }
                let cmd_line = runner_command.replace("{INPUT}", &rel_seed);
                let runner_args = vec!["-c".to_string(), cmd_line];
                let runner_class = verifier_command_action_class(
                    self.store.workspace_dir().as_path(),
                    "sh",
                    &runner_args,
                );
                let res = match self
                    .exec_shell(
                        ActorRole::Verifier,
                        verifier_id,
                        ShellExecRequest {
                            command: "sh".into(),
                            args: runner_args,
                            cwd: None,
                            env: BTreeMap::new(),
                            stdin: None,
                            timeout_secs: 60,
                            action_class: runner_class,
                            target: Some(finding.target.clone()),
                            intent_id: None,
                            session_slot: None,
                        },
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("crash_trace was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "crash_trace",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                let combined = format!("{}\n{}", res.stdout_preview, res.stderr_preview);
                let matched = combined.contains(expected_signal_or_sanitizer);
                let verdict = if matched {
                    VerificationOutcome::Verified
                } else {
                    VerificationOutcome::Falsified
                };
                (
                    verdict,
                    format!("crash trace match={matched} exit={:?}", res.exit_code),
                    serde_json::json!({ "kind": "crash_trace", "matched": matched, "artifact": res.artifact_hash }),
                )
            }

            VerificationSpec::BrowserCheck {
                start_url,
                steps,
                expect_dom_or_cookie,
                expect_cookie_contains,
                expect_dialog_contains,
                auth_profile,
                headers,
                ..
            } => {
                let merged_headers = match self.resolve_verifier_headers(
                    auth_profile.as_deref(),
                    start_url,
                    &state,
                    headers,
                ) {
                    Ok(h) => h,
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("browser_check was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "browser_check",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                };
                match self
                    .execute_browser_check_verification(
                        &state,
                        verifier_id,
                        start_url,
                        steps,
                        expect_dom_or_cookie,
                        expect_cookie_contains.as_deref(),
                        expect_dialog_contains.as_deref(),
                        &merged_headers,
                    )
                    .await
                {
                    Ok(res_tuple) => res_tuple,
                    Err(RuntimeError::Sandbox(msg))
                        if msg.contains("no headless browser binary") =>
                    {
                        (
                            VerificationOutcome::Inconclusive,
                            format!("headless browser binary not found on host for {start_url}"),
                            serde_json::json!({ "kind": "browser_check", "status": "inconclusive" }),
                        )
                    }
                    Err(err) => match verification_not_executed_reason(&err) {
                        Some(why) => {
                            return self.record_inconclusive_receipt(
                                verifier_id,
                                verifier_model,
                                finding_id,
                                Some(spec_hash),
                                format!("browser_check was not executed: {why}"),
                                serde_json::json!({
                                    "kind": "browser_check",
                                    "status": "inconclusive_not_executed",
                                    "reason": why,
                                }),
                            );
                        }
                        None => return Err(err),
                    },
                }
            }
        };

        // Tier 2 (#88): Narrative-Blind Semantic Judge & Single-Use / Full-Table FN Rescue.
        // Invariants:
        // 1. Input packet NEVER includes Worker-authored `title`, `summary`, `impact`, or `remediation`.
        // 2. Wire-First Axiom: when Tier 1 physical replay failed (`!tier1_passed`), Tier 2 can at
        //    most rescue genuine wire-captured evidence to `NeedsRepair` (never `Verified`).
        let (finding_id, instance_id) = finding_id;
        let mut verifier_model = verifier_model;
        let mut repair_hint: Option<String> = None;
        if outcome != VerificationOutcome::Inconclusive
            && let Some(judge) = self.semantic_judge()
        {
            let tier1_passed = outcome == VerificationOutcome::Verified;
            let packet = self.assemble_blind_judge_packet(
                &finding,
                instance_id,
                &target_spec,
                tier1_passed,
                &summary,
                &raw_report,
            );
            // Skip Tier 2 when Tier 1 failed and there are zero on-wire original captures to rescue.
            let should_invoke_tier2 = tier1_passed || !packet.original_wire_artifacts.is_empty();
            if should_invoke_tier2 {
                match judge.judge(&packet).await {
                    Ok(decision) => {
                        let judge_label = judge.judge_model_label();
                        if verifier_model.is_none() && !judge_label.is_empty() {
                            verifier_model = Some(judge_label.clone());
                        }
                        let mut clamped_from_verified = false;
                        match (tier1_passed, decision.verdict) {
                            (true, BlindJudgeVerdict::Verified) => {
                                outcome = VerificationOutcome::Verified;
                                summary.push_str(&format!(
                                    "; [tier2_blind_judge=verified] {}",
                                    clip_str_utf8(&decision.reason, 320)
                                ));
                            }
                            (_, BlindJudgeVerdict::Falsified) => {
                                outcome = VerificationOutcome::Falsified;
                                summary.push_str(&format!(
                                    "; [tier2_blind_judge=falsified] {}",
                                    clip_str_utf8(&decision.reason, 360)
                                ));
                            }
                            (true, BlindJudgeVerdict::NeedsRepair) => {
                                outcome = VerificationOutcome::NeedsRepair;
                                let hint = decision
                                    .repair_hint
                                    .clone()
                                    .filter(|h| !h.trim().is_empty())
                                    .unwrap_or_else(|| decision.reason.clone());
                                repair_hint = Some(clip_str_utf8(&hint, 512));
                                summary.push_str(&format!(
                                    "; [tier2_blind_judge=needs_repair] {}",
                                    clip_str_utf8(&decision.reason, 320)
                                ));
                            }
                            (
                                false,
                                BlindJudgeVerdict::NeedsRepair | BlindJudgeVerdict::Verified,
                            ) => {
                                // Enforce Wire-First Axiom: failed Tier 1 physical replay can NEVER
                                // become `Verified` directly; clamp to `NeedsRepair` for spec rewrite.
                                clamped_from_verified =
                                    decision.verdict == BlindJudgeVerdict::Verified;
                                outcome = VerificationOutcome::NeedsRepair;
                                let hint = decision
                                    .repair_hint
                                    .clone()
                                    .filter(|h| !h.trim().is_empty())
                                    .unwrap_or_else(|| decision.reason.clone());
                                repair_hint = Some(clip_str_utf8(&hint, 512));
                                summary.push_str(&format!(
                                    "; [tier2_blind_judge=needs_repair{}] {}",
                                    if clamped_from_verified {
                                        " (clamped: tier1 physical replay required before Verified)"
                                    } else {
                                        ""
                                    },
                                    clip_str_utf8(&decision.reason, 320)
                                ));
                            }
                        }
                        if let Some(obj) = raw_report.as_object_mut() {
                            obj.insert(
                                "tier2_blind_judge".into(),
                                serde_json::json!({
                                    "model": judge_label,
                                    "raw_verdict": decision.verdict,
                                    "clamped_from_verified": clamped_from_verified,
                                    "final_outcome": outcome,
                                    "reason": decision.reason,
                                    "repair_hint": repair_hint,
                                }),
                            );
                        }
                    }
                    Err(err) => {
                        outcome = VerificationOutcome::Inconclusive;
                        summary.push_str(&format!(
                            " [inconclusive: tier2_blind_judge error: {}]",
                            clip_str_utf8(&err.to_string(), 240)
                        ));
                    }
                }
            }
        }

        // Re-read current finding/instance spec before committing receipt (#47.1 race guard).
        if outcome != VerificationOutcome::Inconclusive
            && let Ok(latest) = self.store.read_arc()
            && let Some(cur_finding) = latest.findings.get(finding_id)
        {
            let latest_hash_matches = match instance_id {
                Some(iid) => cur_finding
                    .instances
                    .iter()
                    .find(|i| i.id == iid)
                    .and_then(|i| i.verification.as_ref())
                    .is_some_and(|s| s.canonical_hash() == spec_hash),
                None => cur_finding.verification.canonical_hash() == spec_hash,
            };
            if !latest_hash_matches {
                outcome = VerificationOutcome::Inconclusive;
                repair_hint = None;
                summary.push_str(" [inconclusive: verification spec changed concurrently]");
            }
        }

        let artifact_src = match instance_id {
            Some(iid) => format!("verify:{finding_id}:{iid}"),
            None => format!("verify:{finding_id}"),
        };
        let report_meta = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/json",
            artifact_src,
            &serde_json::to_vec_pretty(&raw_report)?,
        )?;
        let mut receipt_artifacts: BTreeSet<String> = [report_meta.hash].into();
        if let Some(step_arr) = raw_report.get("step_artifacts").and_then(|v| v.as_array()) {
            for h in step_arr.iter().filter_map(|v| v.as_str()) {
                if receipt_artifacts.len() < 16 {
                    receipt_artifacts.insert(h.to_string());
                }
            }
        }
        let receipt = VerificationReceipt {
            id: format!("ver-{}", &Uuid::new_v4().simple().to_string()[..12]),
            finding_id: finding_id.to_string(),
            verifier_id: verifier_id.to_string(),
            verifier_model,
            verification_hash: Some(spec_hash),
            outcome,
            summary,
            repair_hint,
            artifact_hashes: receipt_artifacts,
            verified_at_ms: now_ms(),
        };
        let updated = match instance_id {
            Some(iid) => {
                let mut st = self.store.verify_finding_instance(
                    ActorRole::Verifier,
                    verifier_id,
                    finding_id,
                    iid,
                    receipt.clone(),
                )?;
                if receipt.outcome == VerificationOutcome::Verified
                    && let Some(cur_f) = st.findings.get(finding_id)
                    && !matches!(
                        cur_f.status,
                        FindingStatus::Signed | FindingStatus::Candidate
                    )
                    && let Some(cur_inst) = cur_f.instances.iter().find(|i| i.id == iid)
                    && cur_inst.status == holmes_kernel::InstanceVerificationStatus::Verified
                    && let Some(inst_sev) = cur_inst.severity_candidate
                    && inst_sev.severity_rank() > cur_f.severity_candidate.severity_rank()
                {
                    let from_sev = cur_f.severity_candidate;
                    let base_sev = cur_f.base_severity_candidate.unwrap_or(from_sev);
                    let clamped_to = holmes_kernel::SeverityCandidate::from_rank(
                        inst_sev
                            .severity_rank()
                            .min(base_sev.severity_rank().saturating_add(1)),
                    );
                    if clamped_to.severity_rank() > from_sev.severity_rank() {
                        let esc_reason = format!(
                            "Escalated monotonically by independently verified instance '{iid}' at {}",
                            cur_inst.location
                        );
                        if let Ok(esc_st) = self.store.escalate_finding_severity(
                            ActorRole::Verifier,
                            verifier_id,
                            finding_id,
                            iid,
                            from_sev,
                            clamped_to,
                            esc_reason,
                        ) {
                            st = esc_st;
                        }
                    }
                }
                st
            }
            None => {
                let mut st =
                    self.store
                        .verify_finding(ActorRole::Verifier, verifier_id, receipt.clone())?;
                if receipt.outcome == VerificationOutcome::Verified
                    && let Some(cur_f) = st.findings.get(finding_id)
                    && cur_f.status == FindingStatus::Verified
                    && let Some((iid, loc, inst_sev)) = cur_f
                        .instances
                        .iter()
                        .filter(|i| i.status == holmes_kernel::InstanceVerificationStatus::Verified)
                        .filter_map(|i| {
                            i.severity_candidate
                                .map(|sev| (i.id.clone(), i.location.clone(), sev))
                        })
                        .max_by_key(|(_, _, sev)| sev.severity_rank())
                    && inst_sev.severity_rank() > cur_f.severity_candidate.severity_rank()
                {
                    let from_sev = cur_f.severity_candidate;
                    let base_sev = cur_f.base_severity_candidate.unwrap_or(from_sev);
                    let clamped_to = holmes_kernel::SeverityCandidate::from_rank(
                        inst_sev
                            .severity_rank()
                            .min(base_sev.severity_rank().saturating_add(1)),
                    );
                    if clamped_to.severity_rank() > from_sev.severity_rank() {
                        let esc_reason = format!(
                            "Escalated monotonically by independently verified instance '{iid}' at {loc}"
                        );
                        if let Ok(esc_st) = self.store.escalate_finding_severity(
                            ActorRole::Verifier,
                            verifier_id,
                            finding_id,
                            &iid,
                            from_sev,
                            clamped_to,
                            esc_reason,
                        ) {
                            st = esc_st;
                        }
                    }
                }
                st
            }
        };
        let new_status = updated
            .findings
            .get(finding_id)
            .map(|f| f.status)
            .unwrap_or(FindingStatus::Candidate);
        let _ = self.events.send(RuntimeEvent::FindingUpdated {
            case_id: updated.case_id.clone(),
            finding_id: finding_id.to_string(),
            status: new_status,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(receipt)
    }

    fn load_captured_json_str(&self, artifact_hash: &str, pointer: &str) -> Option<String> {
        let bytes = self.store.read_artifact(artifact_hash).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        val.pointer(pointer)
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
    }

    fn record_inconclusive_receipt(
        &self,
        verifier_id: &str,
        verifier_model: Option<String>,
        (finding_id, instance_id): (&str, Option<&str>),
        verification_hash: Option<String>,
        summary: String,
        report_json: serde_json::Value,
    ) -> Result<VerificationReceipt> {
        let artifact_src = match instance_id {
            Some(iid) => format!("verify:{finding_id}:{iid}"),
            None => format!("verify:{finding_id}"),
        };
        let report_meta = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/json",
            artifact_src,
            &serde_json::to_vec_pretty(&report_json)?,
        )?;
        let receipt = VerificationReceipt {
            id: format!("ver-{}", &Uuid::new_v4().simple().to_string()[..12]),
            finding_id: finding_id.to_string(),
            verifier_id: verifier_id.to_string(),
            verifier_model,
            verification_hash,
            outcome: VerificationOutcome::Inconclusive,
            summary,
            repair_hint: None,
            artifact_hashes: [report_meta.hash].into(),
            verified_at_ms: now_ms(),
        };
        let updated = match instance_id {
            Some(iid) => self.store.verify_finding_instance(
                ActorRole::Verifier,
                verifier_id,
                finding_id,
                iid,
                receipt.clone(),
            )?,
            None => self
                .store
                .verify_finding(ActorRole::Verifier, verifier_id, receipt.clone())?,
        };
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(receipt)
    }

    // -----------------------------------------------------------------------
    // Externalized Origin-Pinned Credential Vault API (`#95` Step 1)
    // -----------------------------------------------------------------------

    pub fn ensure_vault_synced(&self) -> Result<Vec<serde_json::Value>> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        crate::vault::ensure_case_vault_synced(&self.store)
    }

    pub fn read_vault_auth_profiles_raw(&self) -> Option<String> {
        let entries = self.ensure_vault_synced().ok()?;
        let vault_path = self.store.vault_auth_profiles_path();
        if entries.is_empty() && !vault_path.exists() {
            return None;
        }
        serde_json::to_string_pretty(&entries).ok()
    }

    pub fn write_vault_auth_profiles(
        &self,
        actor: ActorRole,
        actor_id: &str,
        raw_json: &str,
        replace: bool,
    ) -> Result<ArtifactMeta> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let (_vault_entries, projected_json) =
            crate::vault::persist_case_vault_and_projection(&self.store, raw_json, replace)?;
        // Store ONLY the redacted metadata projection in `artifacts/` so `artifact:<hash>` reads
        // never expose cleartext session material!
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/json",
            "workspace:auth_profiles.json",
            projected_json.as_bytes(),
        )?;
        Ok(meta)
    }

    pub fn save_vault_auth_profile(
        &self,
        actor: ActorRole,
        actor_id: &str,
        profile_entry: &serde_json::Value,
    ) -> Result<ArtifactMeta> {
        let payload = serde_json::to_string(&serde_json::json!([profile_entry]))?;
        self.write_vault_auth_profiles(actor, actor_id, &payload, false)
    }

    pub fn delete_vault_auth_profile_role(
        &self,
        actor: ActorRole,
        actor_id: &str,
        role: &str,
    ) -> Result<Option<ArtifactMeta>> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(projected_json) = crate::vault::delete_case_vault_role(&self.store, role)? else {
            return Ok(None);
        };
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/json",
            "workspace:auth_profiles.json",
            projected_json.as_bytes(),
        )?;
        Ok(Some(meta))
    }

    pub fn vault_secret_literals(&self) -> Vec<String> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        crate::vault::extract_vault_secret_literals(&self.store)
    }

    fn strip_all_auth_headers_for_unauth(&self, headers: &mut BTreeMap<String, String>) {
        let mut custom_auth_hdrs: Vec<String> = Vec::new();
        if let Ok(entries) = self.ensure_vault_synced() {
            for e in entries {
                if let Some(obj) = e.as_object()
                    && let Some(hn) = obj
                        .get("header_name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    custom_auth_hdrs.push(hn.to_string());
                }
            }
        }
        headers.retain(|k, _| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !k.eq_ignore_ascii_case("x-token")
                && !k.eq_ignore_ascii_case("x-access-token")
                && !k.eq_ignore_ascii_case("x-api-key")
                && !custom_auth_hdrs.iter().any(|ch| k.eq_ignore_ascii_case(ch))
        });
    }

    pub fn resolve_auth_profile_headers_for_url(
        &self,
        profile_name: &str,
        target_url: &str,
        state: &CaseState,
        headers: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let trimmed = profile_name.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("unauth")
            || trimmed.eq_ignore_ascii_case("anonymous")
        {
            self.strip_all_auth_headers_for_unauth(headers);
            return Ok(());
        }
        let entries = self.ensure_vault_synced()?;
        if entries.is_empty() && !self.store.vault_auth_profiles_path().exists() {
            return Err(RuntimeError::Denied(format!(
                "workspace/auth_profiles.json not found while resolving auth_profile '{trimmed}'"
            )));
        }
        let Some(profile) = crate::vault::find_vault_profile_by_name(&entries, trimmed) else {
            return Err(RuntimeError::Denied(format!(
                "auth_profile '{trimmed}' not found in workspace/auth_profiles.json"
            )));
        };
        crate::vault::profile_allows_target_origin(profile, target_url, state)
            .map_err(RuntimeError::Denied)?;
        let prof_hdrs = crate::vault::extract_profile_headers(profile);
        for (k, v) in prof_hdrs {
            headers.insert(k, v);
        }
        Ok(())
    }

    fn inject_optional_vault_role_headers_for_url(
        &self,
        role_or_profile: &str,
        target_url: &str,
        state: &CaseState,
        headers: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let trimmed = role_or_profile.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("unauth")
            || trimmed.eq_ignore_ascii_case("anonymous")
        {
            self.strip_all_auth_headers_for_unauth(headers);
            return Ok(());
        }
        let entries = self.ensure_vault_synced()?;
        let Some(profile) = crate::vault::find_vault_profile_by_name(&entries, trimmed) else {
            // `auth_role` may be an arbitrary endpoint telemetry label (e.g. `"operator"` or test
            // labels) when no matching vault profile exists.
            return Ok(());
        };
        crate::vault::profile_allows_target_origin(profile, target_url, state)
            .map_err(RuntimeError::Denied)?;
        let prof_hdrs = crate::vault::extract_profile_headers(profile);
        for (k, v) in prof_hdrs {
            if !headers.keys().any(|ek| ek.eq_ignore_ascii_case(&k)) {
                headers.insert(k, v);
            }
        }
        Ok(())
    }

    fn load_vault_auth_profile_headers_for_url(
        &self,
        target_url: &str,
        state: &CaseState,
    ) -> Vec<(String, BTreeMap<String, String>)> {
        let Ok(entries) = self.ensure_vault_synced() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in &entries {
            if crate::vault::profile_allows_target_origin(entry, target_url, state).is_err() {
                continue;
            }
            let name = entry
                .get("role")
                .or_else(|| entry.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            if name.is_empty() {
                continue;
            }
            let hdrs = crate::vault::extract_profile_headers(entry);
            if !hdrs.is_empty() {
                out.push((name.to_string(), hdrs));
            }
        }
        out.reverse();
        out
    }

    /// Render a scope-validated Web/SPA page via local headless Chromium/Chrome (`--headless=new --dump-dom`),
    /// routing all browser navigations & subresources through the Case `EgressProxy` (#29) and resolving
    /// the browser binary strictly from `<platform_root>` (never inside writable `workspace/`, #30).
    pub async fn browser_render(
        &self,
        actor: ActorRole,
        actor_id: &str,
        url_str: &str,
        wait_ms: u64,
    ) -> Result<HttpProbeResponse> {
        self.browser_render_with_headers(actor, actor_id, url_str, wait_ms, &BTreeMap::new())
            .await
    }

    /// Render a scope-validated Web/SPA page with optional origin-scoped request headers (`#88`
    /// authenticated `BrowserCheck`), injecting credentials strictly for `url_str`'s origin while
    /// routing every hop through the Case `EgressProxy`.
    pub async fn browser_render_with_headers(
        &self,
        actor: ActorRole,
        actor_id: &str,
        url_str: &str,
        wait_ms: u64,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<HttpProbeResponse> {
        let state = self.ensure_runnable(actor)?;
        let parsed = Url::parse(url_str)
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{url_str}': {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RuntimeError::Denied(
                "only http/https URLs are supported".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?
            .to_string();
        let port = parsed.port_or_known_default();
        let canonical_url = parsed.as_str().to_string();
        let pattern_key = format!("BROWSER_RENDER {canonical_url}");
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            let err = operator_ban_error(rule);
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation(&denied_id, "GET", &parsed, None, None, None, actor);
            let _ = self.store.record_execution(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "browser_render".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
            });
            return Err(err);
        }
        if !state.is_network_in_scope(&host, port) {
            return Err(RuntimeError::Denied(format!(
                "browser_render target '{host}' is out of Case Scope"
            )));
        }
        let up_cfg = self.effective_upstream_proxy_config_checked(&state)?;
        let target_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let initial_addrs = resolve_and_validate_target_addrs_with_proxy(
            &state,
            &host,
            target_port,
            &self.dns_overrides,
            up_cfg.as_ref(),
        )
        .await?;

        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        self.enforce_risk_gate(
            &state,
            &exec_id,
            actor,
            actor_id,
            None,
            RiskActionClass::NetworkRead,
            Some(host.clone()),
            &pattern_key,
            &pattern_key,
            true,
        )
        .await?;

        // Re-read fresh Case state after approval wait (#53.6).
        let state = self.ensure_runnable(actor)?;
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            return Err(operator_ban_error(rule));
        }
        if !state.is_network_in_scope(&host, port) {
            return Err(RuntimeError::Denied(format!(
                "browser_render target '{host}' is no longer in Case Scope"
            )));
        }

        let sanitized_extra: BTreeMap<String, String> = extra_headers
            .iter()
            .filter_map(|(k, v)| {
                let ck: String = k
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                let cv: String = v
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                (!ck.trim().is_empty() && !cv.trim().is_empty()).then_some((ck, cv))
            })
            .collect();

        // #94 Item 5: Pre-flight HTTP Content-Type fast-path BEFORE locating or spawning headless
        // Chrome! Non-HTML/XHTML/SVG endpoints (`application/json`, `text/plain`, binary, etc.)
        // short-circuit immediately (< 1s) even on hosts without Chromium installed, persisting a
        // target-measured `application/vnd.holmes.http+json` artifact.
        let started_at_ms = now_ms();
        let started_inst = Instant::now();
        if let Some(fast_resp) = self
            .try_browser_render_non_html_fast_path(
                &state,
                actor,
                actor_id,
                &exec_id,
                &parsed,
                &host,
                &canonical_url,
                &pattern_key,
                &initial_addrs,
                &sanitized_extra,
                started_at_ms,
                started_inst,
            )
            .await?
        {
            return Ok(fast_resp);
        }

        // Route headless Chromium through the Case `EgressProxy` (`<-loopback>` disables Chrome's
        // default loopback/link-local bypass) via `BrowserManager` ephemeral `BrowserContext` (#93):
        // `--use-mock-keychain` + `--password-store=basic` are always enforced, and `sanitized_extra`
        // headers are injected strictly onto `canonical_url`'s normalized Web Origin via CDP `Fetch` (#89).
        let egress_proxy_url = self.ensure_proxy().await?;
        let budget = wait_ms.clamp(250, 12_000);
        let mut origin_pinned_headers = BTreeMap::new();
        if !sanitized_extra.is_empty()
            && let Some(norm_orig) = crate::vault::normalize_origin_entry(&canonical_url)
        {
            origin_pinned_headers.insert(norm_orig, sanitized_extra.clone());
        }

        let slot = self
            .browser_manager
            .create_ephemeral_slot("render", &egress_proxy_url, origin_pinned_headers)
            .await?;

        let render_res: Result<(
            String,
            Option<String>,
            Vec<crate::browser::CapturedJsDialog>,
        )> = async {
            let nav = slot.navigate(&canonical_url, budget).await?;
            let final_u = nav
                .get("url")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let dom = slot.outer_html().await?;
            let dialogs = slot.dialogs();
            Ok((dom, final_u, dialogs))
        }
        .await;

        let _ = slot.close().await;

        let (dom, final_url, dialogs) = match render_res {
            Ok(v) => v,
            Err(RuntimeError::Denied(msg)) => {
                let err = RuntimeError::Denied(msg);
                let _ = self.store.record_execution(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "browser_render".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms,
                    finished_at_ms: Some(now_ms()),
                    intent_id: None,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                });
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        let dom_len = dom.len();
        let capture = serde_json::json!({
            "url": canonical_url,
            "final_url": final_url,
            "engine": "native-cdp-cft",
            "virtual_time_budget_ms": budget,
            "dialogs": dialogs,
            "rendered_dom": dom,
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.dom+json",
            format!("DOM {url_str}"),
            &serde_json::to_vec_pretty(&capture)?,
        )?;
        let updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "browser_render".into(),
            target: Some(host),
            args_preview: pattern_key,
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: None,
            error: None,
            endpoint: None,
            intel_usage: None,
        })?;
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_inst.elapsed().as_millis() as u64,
        });

        Ok(HttpProbeResponse {
            execution_id: exec_id,
            status: 200,
            final_url,
            redirect_location: None,
            headers: BTreeMap::from([("content-type".into(), "text/html".into())]),
            set_cookies: Vec::new(),
            is_binary: false,
            body_preview: dom.chars().take(16_000).collect(),
            body_len: dom_len,
            artifact_hash: meta.hash,
            waf_warning: None,
            soft_404_hint: None,
        })
    }

    /// Execute real multi-step `VerificationSpec::BrowserCheck` (`#93`) inside an isolated
    /// `BrowserContext` with `#89` Origin-Pinned headers, evaluating DOM, origin Cookies, and JS Dialogs.
    #[allow(clippy::too_many_arguments)]
    async fn execute_browser_check_verification(
        &self,
        state: &CaseState,
        verifier_id: &str,
        start_url: &str,
        steps: &[String],
        expect_dom_or_cookie: &str,
        expect_cookie_contains: Option<&str>,
        expect_dialog_contains: Option<&str>,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<(VerificationOutcome, String, serde_json::Value)> {
        let parsed_start = self.validate_effective_url_target(state, start_url).await?;
        let egress_proxy_url = self.ensure_proxy().await?;

        let mut origin_pinned = BTreeMap::new();
        if !extra_headers.is_empty()
            && let Some(norm_orig) = crate::vault::normalize_origin_entry(parsed_start.as_str())
        {
            origin_pinned.insert(norm_orig, extra_headers.clone());
        }

        let slot = self
            .browser_manager
            .create_ephemeral_slot(
                &format!("verify-{verifier_id}"),
                &egress_proxy_url,
                origin_pinned,
            )
            .await?;

        type BrowserCheckRunOutput = (
            String,
            String,
            Vec<serde_json::Value>,
            Vec<String>,
            Vec<crate::browser::CapturedJsDialog>,
        );
        let check_run: Result<BrowserCheckRunOutput> = async {
            let nav = slot.navigate(parsed_start.as_str(), 1_200).await?;
            let mut cur_url = nav
                .get("url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(parsed_start.as_str())
                .to_string();
            let mut step_log = Vec::with_capacity(steps.len());

            for raw_step in steps {
                let s = raw_step.trim();
                if s.is_empty()
                    || matches!(
                        s.to_ascii_lowercase().as_str(),
                        "navigate_and_dump_dom" | "dump_dom" | "noop"
                    )
                {
                    step_log.push(serde_json::json!({ "step": s, "status": "noop" }));
                    continue;
                }
                let outcome = self.run_single_browser_check_step(state, &slot, s).await?;
                if let Some(u) = outcome.get("url").and_then(serde_json::Value::as_str) {
                    cur_url = u.to_string();
                }
                step_log.push(outcome);
            }

            tokio::time::sleep(Duration::from_millis(120)).await;
            let dom = slot.outer_html().await?;
            let raw_cookies = slot.get_cookies().await.unwrap_or_default();
            let target_host_lc = parsed_start.host_str().unwrap_or("").to_ascii_lowercase();
            let mut origin_cookies = Vec::new();
            for c in &raw_cookies {
                let cname = c
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let cval = c
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let cdom = c
                    .get("domain")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
                if !cname.is_empty()
                    && (cdom.is_empty()
                        || cdom == target_host_lc
                        || target_host_lc.ends_with(&format!(".{cdom}")))
                {
                    origin_cookies.push(format!("{cname}={cval}"));
                }
            }
            let dialogs = slot.dialogs();
            Ok((dom, cur_url, step_log, origin_cookies, dialogs))
        }
        .await;

        let _ = slot.close().await;
        let (rendered_dom, final_url, step_log, origin_cookies, dialogs) = check_run?;

        let cookie_summary = origin_cookies.join("; ");
        let dialog_summary: String = dialogs
            .iter()
            .map(|d| format!("{}:{}", d.dialog_type, d.message))
            .collect::<Vec<_>>()
            .join(" | ");

        let has_dom_exp = !expect_dom_or_cookie.trim().is_empty();
        let has_cookie_exp = expect_cookie_contains.is_some_and(|s| !s.trim().is_empty());
        let has_dialog_exp = expect_dialog_contains.is_some_and(|s| !s.trim().is_empty());

        let dom_ok = if has_dom_exp {
            rendered_dom.contains(expect_dom_or_cookie)
                || cookie_summary.contains(expect_dom_or_cookie)
                || dialogs
                    .iter()
                    .any(|d| d.message.contains(expect_dom_or_cookie))
        } else {
            true
        };
        let cookie_ok = match expect_cookie_contains.filter(|s| !s.trim().is_empty()) {
            Some(exp_c) => cookie_summary.contains(exp_c),
            None => true,
        };
        let dialog_ok = match expect_dialog_contains.filter(|s| !s.trim().is_empty()) {
            Some(exp_d) => dialogs
                .iter()
                .any(|d| d.message.contains(exp_d) || d.dialog_type.contains(exp_d)),
            None => true,
        };

        let matched =
            (has_dom_exp || has_cookie_exp || has_dialog_exp) && dom_ok && cookie_ok && dialog_ok;

        let capture = serde_json::json!({
            "url": parsed_start.as_str(),
            "final_url": final_url,
            "steps_executed": step_log,
            "cookies": origin_cookies,
            "dialogs": dialogs,
            "rendered_dom": rendered_dom,
        });
        let art = self.store.store_artifact(
            ActorRole::Verifier,
            verifier_id,
            "application/vnd.holmes.dom+json",
            format!("BrowserCheck {start_url}"),
            &serde_json::to_vec_pretty(&capture)?,
        )?;

        let verdict = if matched {
            VerificationOutcome::Verified
        } else {
            VerificationOutcome::Falsified
        };
        let summary = format!(
            "native CDP BrowserCheck matched={matched} (dom_ok={dom_ok}, cookie_ok={cookie_ok}, dialog_ok={dialog_ok}, dom_bytes={}, cookies={}, dialogs={}, dialog_preview='{}')",
            rendered_dom.len(),
            origin_cookies.len(),
            dialogs.len(),
            dialog_summary.chars().take(120).collect::<String>(),
        );
        let receipt = serde_json::json!({
            "kind": "browser_check",
            "matched": matched,
            "dom_ok": dom_ok,
            "cookie_ok": cookie_ok,
            "dialog_ok": dialog_ok,
            "steps_count": step_log.len(),
            "cookies_count": origin_cookies.len(),
            "dialogs_count": dialogs.len(),
            "artifact": art.hash,
        });
        Ok((verdict, summary, receipt))
    }

    async fn run_single_browser_check_step(
        &self,
        state: &CaseState,
        slot: &crate::browser::BrowserSlot,
        step: &str,
    ) -> Result<serde_json::Value> {
        let trimmed = step.trim();
        // 1. Structured JSON step object: `{"kind":"click","selector":"#btn"}` / `{"goto":"..."}` / `{"eval":"..."}`.
        if trimmed.starts_with('{')
            && let Ok(obj) = serde_json::from_str::<serde_json::Value>(trimmed)
        {
            if let Some(u) = obj
                .get("goto")
                .or_else(|| obj.get("url"))
                .and_then(serde_json::Value::as_str)
            {
                let validated = self.validate_effective_url_target(state, u).await?;
                return slot.navigate(validated.as_str(), 900).await;
            }
            if let Some(expr) = obj
                .get("eval")
                .or_else(|| obj.get("js"))
                .or_else(|| obj.get("expression"))
                .and_then(serde_json::Value::as_str)
            {
                return slot.eval_js(Some(expr), false).await;
            }
            if let Some(ms) = obj
                .get("wait")
                .or_else(|| obj.get("wait_ms"))
                .and_then(serde_json::Value::as_u64)
            {
                tokio::time::sleep(Duration::from_millis(ms.clamp(10, 5_000))).await;
                return Ok(serde_json::json!({ "step": trimmed, "status": "waited", "ms": ms }));
            }
            let kind = obj
                .get("kind")
                .or_else(|| obj.get("action"))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let req = crate::browser::BrowserActionRequest {
                action_id: obj
                    .get("action_id")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                kind,
                selector: obj
                    .get("selector")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                text: obj
                    .get("text")
                    .or_else(|| obj.get("value"))
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                key: obj
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                url: None,
                x: obj.get("x").and_then(serde_json::Value::as_f64),
                y: obj.get("y").and_then(serde_json::Value::as_f64),
                submit: obj
                    .get("submit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                observe: false,
                wait_ms: obj.get("wait_ms").and_then(serde_json::Value::as_u64),
            };
            return slot.perform_action(req).await;
        }

        // 2. Concise imperative step DSL: `goto <url>`, `wait <ms>`, `click <sel>`, `fill <sel> <val>`, `type <sel> <val>`, `press <key>`, `eval <js>`.
        let (verb_raw, rest_raw) = match trimmed.split_once(|c: char| c.is_whitespace() || c == ':')
        {
            Some((v, r)) => (v.trim(), r.trim()),
            None => (trimmed, ""),
        };
        let verb = verb_raw.to_ascii_lowercase();
        match verb.as_str() {
            "goto" | "navigate"
                if rest_raw.starts_with("http://")
                    || rest_raw.starts_with("https://")
                    || rest_raw.starts_with("//") =>
            {
                // Note: if `split_once(':')` split `goto:http://...`, `rest_raw` is `http://...`; if `goto http://...`, `rest_raw` is `http://...`.
                let validated = self.validate_effective_url_target(state, rest_raw).await?;
                slot.navigate(validated.as_str(), 900).await
            }
            "wait" | "sleep" => {
                let ms = rest_raw
                    .trim_end_matches("ms")
                    .trim()
                    .parse::<u64>()
                    .unwrap_or(300)
                    .clamp(10, 5_000);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(serde_json::json!({ "step": trimmed, "status": "waited", "ms": ms }))
            }
            "click" if !rest_raw.is_empty() => {
                let is_jev_id = rest_raw.starts_with('e')
                    && rest_raw.len() <= 5
                    && rest_raw[1..].bytes().all(|b| b.is_ascii_digit());
                let req = crate::browser::BrowserActionRequest {
                    action_id: is_jev_id.then(|| rest_raw.to_string()),
                    kind: Some("click".into()),
                    selector: (!is_jev_id).then(|| rest_raw.to_string()),
                    observe: false,
                    ..Default::default()
                };
                slot.perform_action(req).await
            }
            "fill" | "type" if !rest_raw.is_empty() => {
                if let Some((sel, val)) = split_selector_and_value(rest_raw) {
                    let req = crate::browser::BrowserActionRequest {
                        kind: Some("fill".into()),
                        selector: Some(sel),
                        text: Some(val),
                        observe: false,
                        ..Default::default()
                    };
                    slot.perform_action(req).await
                } else {
                    let req = crate::browser::BrowserActionRequest {
                        kind: Some("type".into()),
                        text: Some(rest_raw.trim_matches(['"', '\'']).to_string()),
                        observe: false,
                        ..Default::default()
                    };
                    slot.perform_action(req).await
                }
            }
            "press" | "key" if !rest_raw.is_empty() => {
                let req = crate::browser::BrowserActionRequest {
                    kind: Some("press".into()),
                    key: Some(rest_raw.trim_matches(['"', '\'']).to_string()),
                    observe: false,
                    ..Default::default()
                };
                slot.perform_action(req).await
            }
            "eval" | "js" if !rest_raw.is_empty() => slot.eval_js(Some(rest_raw), false).await,
            _ => {
                // Free-text narrative step description: allow brief settle without failing.
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(serde_json::json!({ "step": trimmed, "status": "narrative_noop" }))
            }
        }
    }

    /// Native `browser_replay` execution inside `RuntimeBroker`: resolves captured event from `slot`,
    /// merges live origin-scoped cookies, and executes through `http_request` (enforcing Case Scope,
    /// `denied_by`, DNS SSRF, and `Risk Gate #1` `NetworkRead`/`NetworkWrite`).
    pub async fn browser_replay(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        slot_name: &str,
        event_id: &str,
        overrides: crate::browser::ReplayOverrides,
    ) -> Result<serde_json::Value> {
        let state = self.ensure_runnable(actor)?;
        let slot = self
            .browser_manager
            .get_slot(slot_name)
            .await
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "browser slot '{slot_name}' is not active — call `browser_launch` first"
                ))
            })?;

        let resolved = slot.resolve_replay(event_id, &overrides)?;
        let validated_url = self
            .validate_effective_url_target(&state, &resolved.url)
            .await?;

        let mut headers = resolved.headers;
        if !headers.keys().any(|k| k.eq_ignore_ascii_case("cookie")) {
            let cookies = extract_slot_origin_cookies(&slot, &validated_url).await;
            if !cookies.is_empty() {
                headers.insert("Cookie".into(), cookies);
            }
        }

        let probe = self
            .http_request(
                actor,
                actor_id,
                HttpProbeRequest {
                    method: resolved.method.clone(),
                    url: validated_url.as_str().to_string(),
                    headers,
                    body: resolved.body,
                    timeout_secs: Some(30),
                    intent_id,
                    session_slot: Some(format!("browser:{slot_name}")),
                    follow_redirects: false,
                    auth_role: Some(format!(
                        "browser_{}",
                        crate::browser::sanitize_slot_name(slot_name)
                    )),
                },
            )
            .await?;

        Ok(serde_json::json!({
            "ok": true,
            "slot": slot_name,
            "source_event": resolved.resolved_event_id,
            "method": resolved.method,
            "url": validated_url.as_str(),
            "status": probe.status,
            "headers": probe.headers,
            "body_preview": probe.body_preview,
            "body_len": probe.body_len,
            "artifact_hash": probe.artifact_hash,
            "execution_id": probe.execution_id,
        }))
    }

    /// Native `browser_request_dual` execution inside `RuntimeBroker`: compares the same HTTP request
    /// across `slot_a` and `slot_b` (or `"anon"`), enforcing Case Scope, `denied_by`, and `Risk Gate #1`.
    #[allow(clippy::too_many_arguments)]
    pub async fn browser_request_dual(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        slot_a_name: &str,
        slot_b_name: &str,
        method: &str,
        url_str: &str,
        extra_headers: BTreeMap<String, String>,
        body: Option<String>,
    ) -> Result<serde_json::Value> {
        let state = self.ensure_runnable(actor)?;
        let validated_url = self.validate_effective_url_target(&state, url_str).await?;
        let method_upper = method.trim().to_ascii_uppercase();

        let slot_a = self
            .browser_manager
            .get_slot(slot_a_name)
            .await
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "browser `slot_a` '{slot_a_name}' is not active — call `browser_launch` first"
                ))
            })?;
        let hdrs_a = build_slot_request_headers(&slot_a, &validated_url, &extra_headers).await;

        let is_b_anon = matches!(
            slot_b_name.trim().to_ascii_lowercase().as_str(),
            "anon" | "anonymous" | "none" | "unauth"
        );
        let hdrs_b = if is_b_anon {
            let mut stripped = extra_headers.clone();
            stripped.retain(|k, _| {
                !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "cookie" | "authorization" | "x-api-key" | "x-auth-token"
                )
            });
            stripped
        } else if let Some(slot_b) = self.browser_manager.get_slot(slot_b_name).await {
            build_slot_request_headers(&slot_b, &validated_url, &extra_headers).await
        } else {
            return Err(RuntimeError::Denied(format!(
                "browser `slot_b` '{slot_b_name}' is not active (pass `slot_b=\"anon\"` for unauthenticated comparison or launch `{slot_b_name}` first)"
            )));
        };

        let resp_a = self
            .http_request(
                actor,
                actor_id,
                HttpProbeRequest {
                    method: method_upper.clone(),
                    url: validated_url.as_str().to_string(),
                    headers: hdrs_a,
                    body: body.clone(),
                    timeout_secs: Some(30),
                    intent_id: intent_id.clone(),
                    session_slot: Some(format!("browser:{slot_a_name}")),
                    follow_redirects: false,
                    auth_role: Some(format!(
                        "browser_{}",
                        crate::browser::sanitize_slot_name(slot_a_name)
                    )),
                },
            )
            .await?;

        let resp_b = self
            .http_request(
                actor,
                actor_id,
                HttpProbeRequest {
                    method: method_upper.clone(),
                    url: validated_url.as_str().to_string(),
                    headers: hdrs_b,
                    body,
                    timeout_secs: Some(30),
                    intent_id,
                    session_slot: Some(format!("browser:{slot_b_name}")),
                    follow_redirects: false,
                    auth_role: Some(if is_b_anon {
                        "anon".into()
                    } else {
                        format!(
                            "browser_{}",
                            crate::browser::sanitize_slot_name(slot_b_name)
                        )
                    }),
                },
            )
            .await?;

        Ok(serde_json::json!({
            "ok": true,
            "method": method_upper,
            "url": validated_url.as_str(),
            "slot_a": {
                "slot": slot_a_name,
                "status": resp_a.status,
                "body_len": resp_a.body_len,
                "body_preview": resp_a.body_preview,
                "artifact_hash": resp_a.artifact_hash,
            },
            "slot_b": {
                "slot": slot_b_name,
                "status": resp_b.status,
                "body_len": resp_b.body_len,
                "body_preview": resp_b.body_preview,
                "artifact_hash": resp_b.artifact_hash,
            },
            "diff": {
                "same_status": resp_a.status == resp_b.status,
                "len_delta": resp_a.body_len as isize - resp_b.body_len as isize,
                "identical_preview": resp_a.body_preview == resp_b.body_preview,
            }
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_browser_render_non_html_fast_path(
        &self,
        state: &CaseState,
        actor: ActorRole,
        actor_id: &str,
        exec_id: &str,
        parsed: &Url,
        host: &str,
        canonical_url: &str,
        pattern_key: &str,
        initial_addrs: &[SocketAddr],
        sanitized_extra: &BTreeMap<String, String>,
        started_at_ms: u64,
        started_inst: Instant,
    ) -> Result<Option<HttpProbeResponse>> {
        let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
        let up_cfg_opt = if is_loopback {
            None
        } else {
            self.effective_upstream_proxy_config_checked(state)?
                .filter(|cfg| !cfg.should_bypass_host(host))
        };
        let tls_insecure = up_cfg_opt.as_ref().is_none_or(|c| c.tls_insecure);
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(tls_insecure)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(8));
        if let Some(ref cfg) = up_cfg_opt {
            let px = Self::build_reqwest_proxy_from_config(cfg)?;
            builder = builder.proxy(px);
        } else {
            builder = builder.no_proxy();
        }
        if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() && !initial_addrs.is_empty() {
            builder = builder.resolve_to_addrs(host.trim_matches(['[', ']']), initial_addrs);
        }
        let Ok(client) = builder.build() else {
            return Ok(None);
        };
        let mut req_builder = client.get(canonical_url);
        for (k, v) in sanitized_extra {
            req_builder = req_builder.header(k.as_str(), v.as_str());
        }
        let Ok(resp) = req_builder.send().await else {
            return Ok(None);
        };
        let status_code = resp.status().as_u16();
        // Do not short-circuit 3xx redirects; let Chrome + EgressProxy follow/gate navigation.
        if (300..400).contains(&status_code) {
            return Ok(None);
        }
        let ct_opt = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(ref ct_raw) = ct_opt else {
            return Ok(None);
        };
        let ct_lc = ct_raw.to_ascii_lowercase();
        if ct_lc.contains("text/html")
            || ct_lc.contains("application/xhtml")
            || ct_lc.contains("image/svg")
        {
            return Ok(None);
        }

        let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
        let mut set_cookies: Vec<String> = Vec::new();
        for (k, v) in resp.headers().iter() {
            let name = k.as_str().to_string();
            let val = v.to_str().unwrap_or("").to_string();
            if name.eq_ignore_ascii_case("set-cookie") {
                set_cookies.push(val.clone());
            }
            resp_headers
                .entry(name)
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
        let Ok((resp_bytes, total_body_len, _)) =
            read_bounded_response_body(resp, MAX_HTTP_CAPTURE_BYTES).await
        else {
            return Ok(None);
        };
        let is_binary = detect_binary_response(&resp_headers, &resp_bytes);
        let body_full = if is_binary {
            format!(
                "[BINARY RESPONSE: {} bytes, content-type={}; raw bytes preserved in artifact — use shell_exec/curl to download to workspace for binary analysis]",
                total_body_len, ct_raw
            )
        } else {
            let clean_bytes = resp_bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(&resp_bytes);
            String::from_utf8_lossy(&clean_bytes[..clean_bytes.len().min(MAX_HTTP_CAPTURE_BYTES)])
                .into_owned()
        };
        let capture = serde_json::json!({
            "request": {
                "method": "GET",
                "url": canonical_url,
                "headers": sanitized_extra,
                "body": serde_json::Value::Null,
                "follow_redirects": false,
            },
            "response": {
                "status": status_code,
                "final_url": serde_json::Value::Null,
                "redirect_location": serde_json::Value::Null,
                "headers": resp_headers,
                "set_cookies": set_cookies,
                "is_binary": is_binary,
                "body_len": total_body_len,
                "body": body_full,
            }
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("GET {}", parsed.path()),
            &serde_json::to_vec_pretty(&capture)?,
        )?;
        let body_preview: String = body_full.chars().take(16_000).collect();
        let telemetry = crate::telemetry::harvest_http_telemetry(
            &self.store,
            actor,
            actor_id,
            "GET",
            canonical_url,
            status_code,
            &resp_headers,
            &set_cookies,
            &body_preview,
            Some(&meta.hash),
        );
        let content_type = Some(ct_raw.chars().take(128).collect::<String>());
        let endpoint = wire_observation(
            exec_id,
            "GET",
            parsed,
            None,
            sanitized_extra,
            None,
            None,
            actor,
            Some(status_code),
            EndpointSignal::classify(
                Some(status_code),
                telemetry.waf_warning.is_some(),
                telemetry.soft_404_hint.is_some(),
            ),
            content_type,
            total_body_len as u64,
            if is_binary { &[] } else { &resp_bytes },
            Some(meta.hash.clone()),
        );
        let updated = self.store.record_execution(ExecutionRecord {
            id: exec_id.to_string(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "browser_render".into(),
            target: Some(host.to_string()),
            args_preview: pattern_key.to_string(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: None,
            error: None,
            endpoint,
            intel_usage: None,
        })?;
        let _ = self.sync_traffic_index();
        let _ = self.events.send(RuntimeEvent::TrafficCaptured {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.to_string(),
            method: "GET".into(),
            url: canonical_url.to_string(),
            status: status_code,
            artifact_hash: meta.hash.clone(),
        });
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.to_string(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_inst.elapsed().as_millis() as u64,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(Some(HttpProbeResponse {
            execution_id: exec_id.to_string(),
            status: status_code,
            final_url: None,
            redirect_location: None,
            headers: resp_headers,
            set_cookies,
            is_binary,
            body_preview,
            body_len: total_body_len,
            artifact_hash: meta.hash,
            waf_warning: telemetry.waf_warning,
            soft_404_hint: telemetry.soft_404_hint,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn harvest_passive_fixtures_and_login_session(
        &self,
        state: &Arc<CaseState>,
        obs: &EndpointObservation,
        eff_url: &Url,
        method_upper: &str,
        auth_role: Option<&str>,
        sent_headers: &BTreeMap<String, String>,
        req_body: Option<&str>,
        status_code: u16,
        resp_headers: &BTreeMap<String, String>,
        set_cookies: &[String],
        resp_body_full: &str,
        resp_body_preview: &str,
        artifact_hash: &str,
    ) -> Option<Arc<CaseState>> {
        let mut latest_state: Option<Arc<CaseState>> = None;

        let eff_path_with_query = match eff_url.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", eff_url.path()),
            _ => eff_url.path().to_string(),
        };

        // 1. Passive `DomainFixtureBag` & internal target candidate harvesting.
        {
            let snap = latest_state
                .as_ref()
                .cloned()
                .unwrap_or_else(|| Arc::clone(state));
            let mut bag = snap.fixture_bag.clone();
            if method_upper == "DELETE" {
                let tombstoned = bag.mark_deleted_on_path(&eff_path_with_query);
                if tombstoned > 0 {
                    let delta_fixtures: Vec<holmes_kernel::DomainFixture> = bag
                        .fixtures
                        .into_iter()
                        .filter(|f| !snap.fixture_bag.fixtures.contains(f))
                        .collect();
                    if !delta_fixtures.is_empty()
                        && let Ok(next) = self.store.update_domain_fixtures(
                            ActorRole::Runtime,
                            "runtime-broker",
                            delta_fixtures,
                            BTreeSet::new(),
                        )
                    {
                        latest_state = Some(next);
                    }
                }
            } else {
                let is_write_creation = matches!(method_upper, "POST" | "PUT");
                let trimmed = resp_body_full.trim();
                let json_input = if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    trimmed
                } else {
                    ""
                };
                let _ = bag.harvest_from_json_response(
                    &obs.origin,
                    &eff_path_with_query,
                    method_upper,
                    &obs.role,
                    is_write_creation,
                    json_input,
                    snap.credential_epoch,
                );
                let path_lc = eff_url.path().to_ascii_lowercase();
                if json_input.is_empty()
                    && !trimmed.is_empty()
                    && (path_lc.ends_with(".js") || path_lc.ends_with(".mjs"))
                {
                    harvest_js_bundle_internal_urls(
                        &obs.origin,
                        trimmed,
                        &mut bag.internal_target_candidates,
                    );
                }
                let delta_fixtures: Vec<holmes_kernel::DomainFixture> = bag
                    .fixtures
                    .into_iter()
                    .filter(|f| !snap.fixture_bag.fixtures.contains(f))
                    .collect();
                let delta_internal: BTreeSet<String> = bag
                    .internal_target_candidates
                    .difference(&snap.fixture_bag.internal_target_candidates)
                    .cloned()
                    .collect();
                if (!delta_fixtures.is_empty() || !delta_internal.is_empty())
                    && let Ok(next) = self.store.update_domain_fixtures(
                        ActorRole::Runtime,
                        "runtime-broker",
                        delta_fixtures,
                        delta_internal,
                    )
                {
                    latest_state = Some(next);
                }
            }
        }

        // 2. Login `2xx` session auto-persistence into Case vault + verified `auth_session` Primitive.
        let snap = latest_state
            .as_ref()
            .cloned()
            .unwrap_or_else(|| Arc::clone(state));
        if let Some(next) = self.maybe_auto_persist_login_session(
            &snap,
            eff_url,
            method_upper,
            auth_role,
            sent_headers,
            req_body,
            status_code,
            resp_headers,
            set_cookies,
            resp_body_full,
            resp_body_preview,
            artifact_hash,
        ) {
            latest_state = Some(next);
        }

        latest_state
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_auto_persist_login_session(
        &self,
        state: &CaseState,
        eff_url: &Url,
        method_upper: &str,
        auth_role: Option<&str>,
        sent_headers: &BTreeMap<String, String>,
        req_body: Option<&str>,
        status_code: u16,
        resp_headers: &BTreeMap<String, String>,
        set_cookies: &[String],
        resp_body_full: &str,
        resp_body_preview: &str,
        artifact_hash: &str,
    ) -> Option<Arc<CaseState>> {
        if !(200..300).contains(&status_code)
            || artifact_hash.len() != 64
            || !is_auth_issuance_endpoint(eff_url.path())
            || crate::telemetry::is_anonymous_or_failed_auth_response(
                status_code,
                resp_headers,
                resp_body_preview,
            )
        {
            return None;
        }

        let query_lc = eff_url.query().unwrap_or("").to_ascii_lowercase();
        let is_sso_callback_get = matches!(method_upper, "GET" | "HEAD")
            && ["code=", "ticket=", "id_token=", "token=", "samlresponse="]
                .iter()
                .any(|kw| query_lc.contains(kw));
        let is_mutating_method = !matches!(method_upper, "GET" | "HEAD" | "OPTIONS");

        let had_auth_hdr = sent_headers.keys().any(|k| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "authorization" | "cookie" | "x-auth-token" | "x-access-token" | "x-api-key"
            )
        });
        let was_unauth_role = auth_role.is_none_or(|r| holmes_kernel::is_synthetic_role(r.trim()));
        let req_has_login_fields = req_body.is_some_and(|b| {
            let lc = b.to_ascii_lowercase();
            [
                "password",
                "passwd",
                "pwd",
                "username",
                "grant_type",
                "client_secret",
                "refresh_token",
                "otp",
                "passcode",
            ]
            .iter()
            .any(|kw| lc.contains(kw))
        });
        if !(was_unauth_role || !had_auth_hdr || req_has_login_fields) {
            return None;
        }

        let auth_cookies = extract_auth_cookies_for_vault(set_cookies, is_mutating_method);
        let (bearer_token, resp_user_hint) = extract_json_auth_token_and_hint(resp_body_full);

        // Plain `GET /login` without SSO callback query or JSON token issuance must never mint a vault profile.
        if !is_mutating_method && !is_sso_callback_get && bearer_token.is_none() {
            return None;
        }
        if auth_cookies.is_empty() && bearer_token.is_none() {
            return None;
        }

        let origin = holmes_kernel::normalize_web_origin_url(eff_url.as_str())
            .unwrap_or_else(|| eff_url.origin().ascii_serialization());
        let cookie_str = (!auth_cookies.is_empty()).then(|| auth_cookies.join("; "));

        let mut hdr_map = serde_json::Map::new();
        if let Some(ref cs) = cookie_str {
            hdr_map.insert("Cookie".into(), serde_json::Value::String(cs.clone()));
        }
        if let Some(ref bt) = bearer_token {
            hdr_map.insert(
                "Authorization".into(),
                serde_json::Value::String(format!("Bearer {bt}")),
            );
        }

        let mut probe_obj = serde_json::Map::new();
        if let Some(ref cs) = cookie_str {
            probe_obj.insert("cookies".into(), serde_json::Value::String(cs.clone()));
        }
        if let Some(ref bt) = bearer_token {
            probe_obj.insert("bearer".into(), serde_json::Value::String(bt.clone()));
        }
        probe_obj.insert("headers".into(), serde_json::Value::Object(hdr_map.clone()));

        let short_fp = crate::vault::compute_vault_entry_secret_fingerprint(&probe_obj);
        if short_fp.is_empty() {
            return None;
        }

        let role_hint = auth_role
            .map(str::trim)
            .filter(|r| !r.is_empty() && !holmes_kernel::is_synthetic_role(r))
            .and_then(sanitize_auto_session_hint)
            .or_else(|| extract_req_login_user_hint(req_body))
            .or_else(|| {
                resp_user_hint
                    .as_deref()
                    .and_then(sanitize_auto_session_hint)
            });

        let profile_id = match role_hint {
            Some(ref hint) if !hint.is_empty() => {
                format!("auto_session_{hint}_{}", &short_fp[..6.min(short_fp.len())])
            }
            _ => format!("auto_session_{short_fp}"),
        };

        {
            let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let existing = crate::vault::ensure_case_vault_synced(&self.store).ok()?;
            if crate::vault::vault_contains_session_secret(
                &existing,
                &probe_obj,
                &auth_cookies,
                bearer_token.as_deref(),
            ) {
                return None;
            }
            // Deduplicate passive login-enumeration churn (`v4.1.1`): if an active `auto_login_2xx`
            // profile already exists for the same principal `role_hint` on `origin`, or `>= 4`
            // distinct `auto_login_2xx` principals are already persisted for `origin`, skip minting
            // throwaway auto-profiles (explicit `save_auth_profile` calls remain unrestricted).
            let same_origin_auto_count = existing
                .iter()
                .filter(|item| {
                    item.get("source").and_then(|v| v.as_str()) == Some("auto_login_2xx")
                        && item
                            .get("allowed_origins")
                            .and_then(|v| v.as_array())
                            .is_some_and(|arr| {
                                arr.iter().any(|o| {
                                    o.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&origin))
                                })
                            })
                })
                .count();
            if same_origin_auto_count >= 4 {
                return None;
            }
            if let Some(ref hint) = role_hint
                && !hint.is_empty()
            {
                let prefix = format!("auto_session_{hint}_");
                let same_principal_exists = existing.iter().any(|item| {
                    item.get("source").and_then(|v| v.as_str()) == Some("auto_login_2xx")
                        && item
                            .get("role")
                            .or_else(|| item.get("id"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|r| r.starts_with(&prefix))
                });
                if same_principal_exists {
                    return None;
                }
            }
            let entry_json = serde_json::json!({
                "id": profile_id,
                "role": profile_id,
                "allowed_origins": [origin],
                "cookies": cookie_str,
                "bearer": bearer_token,
                "headers": hdr_map,
                "login_url": eff_url.as_str(),
                "source": "auto_login_2xx",
                "status": "active",
                "verified": true,
                "notes": format!("Auto-persisted from {} {}", method_upper, eff_url.path()),
            });
            let raw_arr = serde_json::to_string(&serde_json::json!([entry_json])).ok()?;
            crate::vault::persist_case_vault_and_projection(&self.store, &raw_arr, false).ok()?;
        }

        let prim_id = format!("prim-auto-session-{short_fp}");
        if state.primitives.contains_key(&prim_id) {
            return None;
        }
        self.store
            .record_primitive(
                ActorRole::Runtime,
                "runtime-broker",
                holmes_kernel::Primitive {
                    id: prim_id,
                    kind: "auth_session".into(),
                    target: origin,
                    summary: format!(
                        "Verified login session auto-persisted into Vault profile `{profile_id}` via {} {}",
                        method_upper,
                        eff_url.path()
                    ),
                    conditions: Vec::new(),
                    artifact_hashes: [artifact_hash.to_string()].into(),
                    reusable_tool_id: None,
                    verified: true,
                    invalidated: false,
                    invalidated_reason: None,
                    recorded_at_revision: 0,
                },
            )
            .ok()
    }
}

#[allow(dead_code)]
fn locate_headless_browser_binary(hint_dir: Option<&Path>) -> Option<String> {
    crate::browser_bundle::locate_best_browser_binary(hint_dir)
}

fn split_selector_and_value(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if let Some((lhs, rhs)) = trimmed.split_once(char::is_whitespace) {
        let sel = lhs.trim();
        let val = rhs.trim().trim_matches(['"', '\'']);
        if !sel.is_empty() {
            return Some((sel.to_string(), val.to_string()));
        }
    }
    if let Some((lhs, rhs)) = trimmed.split_once('=')
        && !lhs.contains('[')
        && !lhs.trim().is_empty()
    {
        return Some((
            lhs.trim().to_string(),
            rhs.trim().trim_matches(['"', '\'']).to_string(),
        ));
    }
    None
}

async fn extract_slot_origin_cookies(
    slot: &crate::browser::BrowserSlot,
    target_url: &Url,
) -> String {
    let Ok(cookies) = slot.get_cookies().await else {
        return String::new();
    };
    let host_lc = target_url.host_str().unwrap_or("").to_ascii_lowercase();
    let mut pairs = Vec::new();
    for c in &cookies {
        let Some(name) = c
            .get("name")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(val) = c.get("value").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let dom = c
            .get("domain")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if dom.is_empty() || dom == host_lc || host_lc.ends_with(&format!(".{dom}")) {
            pairs.push(format!("{name}={val}"));
        }
    }
    pairs.join("; ")
}

async fn build_slot_request_headers(
    slot: &crate::browser::BrowserSlot,
    target_url: &Url,
    extra: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = extra.clone();
    if !out.keys().any(|k| k.eq_ignore_ascii_case("cookie")) {
        let cookie_str = extract_slot_origin_cookies(slot, target_url).await;
        if !cookie_str.is_empty() {
            out.insert("Cookie".into(), cookie_str);
        }
    }
    if !out.keys().any(|k| k.eq_ignore_ascii_case("authorization"))
        && let Ok(res) = slot
            .eval_js(
                Some(
                    "(() => { try { for (const k of ['jwt','token','access_token','id_token','authorization']) { const v = localStorage.getItem(k); if (v) return v; } } catch (_) {} return null; })()",
                ),
                false,
            )
            .await
        && let Some(tok) = res
            .get("result")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let auth_v = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
            tok.to_string()
        } else {
            format!("Bearer {tok}")
        };
        out.insert("Authorization".into(), auth_v);
    }
    out
}

pub(crate) fn detect_binary_response(headers: &BTreeMap<String, String>, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let ct_lower = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, ct)| ct.to_ascii_lowercase())
        .unwrap_or_default();
    let media = ct_lower.split(';').next().unwrap_or(&ct_lower).trim();

    let raw_sample = &bytes[..bytes.len().min(8192)];
    let has_binary_magic = bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || (bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
        || (bytes.starts_with(b"BM") && media.starts_with("image/"))
        || bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
        || bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(&[0x1F, 0x8B])
        || bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || bytes.starts_with(b"\x00asm")
        || bytes.starts_with(b"\x7FELF")
        || (bytes.len() >= 4
            && matches!(
                &bytes[..4],
                [0xFE, 0xED, 0xFA, 0xCE]
                    | [0xFE, 0xED, 0xFA, 0xCF]
                    | [0xCE, 0xFA, 0xED, 0xFE]
                    | [0xCF, 0xFA, 0xED, 0xFE]
                    | [0xCA, 0xFE, 0xBA, 0xBE]
            ))
        || bytes.starts_with(b"SQLite format 3\0")
        || bytes.starts_with(b"wOFF")
        || bytes.starts_with(b"wOF2")
        || bytes.starts_with(b"OTTO")
        || raw_sample.contains(&0);

    if has_binary_magic {
        return true;
    }

    // #100 Item 3: Magic-bytes-first printable UTF-8 check BEFORE trusting `Content-Type`, so
    // SSRF / error / misconfigured responses served as `image/jpeg`, `application/pdf`, or
    // `application/octet-stream` preserve full cleartext!
    let sample = raw_sample
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_sample);
    if sample.is_empty() {
        return false;
    }
    let valid_utf8 = match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(err) => {
            bytes.len() > 8192
                && err.error_len().is_none()
                && sample.len().saturating_sub(err.valid_up_to()) <= 3
        }
    };
    if valid_utf8 {
        let ctrl_bytes = sample
            .iter()
            .filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
            .count();
        if ctrl_bytes <= sample.len() / 50 {
            return false;
        }
    }

    if media.starts_with("text/")
        || ct_lower.contains("json")
        || ct_lower.contains("xml")
        || ct_lower.contains("javascript")
        || ct_lower.contains("html")
        || ct_lower.contains("svg")
    {
        return false;
    }
    true
}

/// Extract a UTF-8 safe snippet centered around byte span `[match_start..match_end]`,
/// ensuring single-line minified JS bundles reveal the actual matched route/token.
fn extract_match_window(
    line: &str,
    match_start: usize,
    match_end: usize,
    radius_chars: usize,
) -> String {
    let before = &line[..match_start.min(line.len())];
    let matched = &line[match_start.min(line.len())..match_end.min(line.len())];
    let after = &line[match_end.min(line.len())..];

    let before_chars: Vec<char> = before.chars().collect();
    let clipped_left = before_chars.len() > radius_chars;
    let left_start = before_chars.len().saturating_sub(radius_chars);
    let left_str: String = before_chars[left_start..].iter().collect();

    let matched_clipped: String = matched.chars().take(radius_chars * 2).collect();

    let mut right_iter = after.chars();
    let right_str: String = right_iter.by_ref().take(radius_chars).collect();
    let clipped_right = right_iter.next().is_some();

    let mut out = String::new();
    if clipped_left {
        out.push('…');
    }
    out.push_str(&left_str);
    out.push_str(&matched_clipped);
    out.push_str(&right_str);
    if clipped_right {
        out.push('…');
    }
    out
}

fn collect_paths(base: &Path, dir: &Path, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git"
            || name == "target"
            || name == "node_modules"
            || name == "Library"
            || name == "__pycache__"
            || name == ".pytest_cache"
            || name == ".DS_Store"
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_paths(base, &path, out, limit);
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(base)
        {
            out.push(rel.to_string_lossy().into_owned());
        }
    }
}

/// Deduplicates repeated bullet/content lines when concurrent Swarm workers append to
/// `RECON_STATE.md`, while bounding total file size (`max_bytes`) by preserving top headers
/// plus the most recent unique intelligence entries.
fn merge_dedup_recon_markdown(existing: &str, incoming: &str, max_bytes: usize) -> String {
    let mut seen_norm = std::collections::HashSet::<String>::new();
    let mut lines_out = Vec::<String>::new();

    for line in existing.lines().chain(incoming.lines()) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if lines_out.last().is_some_and(|prev| !prev.trim().is_empty()) {
                lines_out.push(String::new());
            }
            continue;
        }
        if trimmed.starts_with('#') {
            if lines_out.last().map(|s| s.trim()) != Some(trimmed) {
                lines_out.push(line.to_string());
            }
            continue;
        }
        let norm = trimmed.to_ascii_lowercase();
        if seen_norm.insert(norm) {
            lines_out.push(line.to_string());
        }
    }

    let mut joined = lines_out.join("\n");
    if !joined.ends_with('\n') {
        joined.push('\n');
    }
    if joined.len() <= max_bytes {
        return joined;
    }

    let head_count = 16.min(lines_out.len());
    let head_part = lines_out[..head_count].join("\n");
    let budget_tail = max_bytes.saturating_sub(head_part.len() + 64).max(512);
    let mut tail_lines = Vec::new();
    let mut acc = 0usize;
    for l in lines_out[head_count..].iter().rev() {
        if acc + l.len() + 1 > budget_tail {
            break;
        }
        acc += l.len() + 1;
        tail_lines.push(l.as_str());
    }
    tail_lines.reverse();
    format!(
        "{head_part}\n... [compacted older recon lines] ...\n{}\n",
        tail_lines.join("\n")
    )
}

/// Uniform error text for a request/command blocked by an operator deny rule.
/// Identity label used in the endpoint ledger for a request.
pub fn endpoint_role(auth_role: Option<&str>, actor: ActorRole) -> String {
    let explicit = auth_role.map(str::trim).filter(|r| !r.is_empty());
    match explicit {
        Some(role)
            if !matches!(
                role.to_ascii_lowercase().as_str(),
                "none" | "unauth" | "anonymous"
            ) =>
        {
            role.chars().take(64).collect()
        }
        Some(_) => "none".into(),
        None if actor == ActorRole::Verifier => "verifier".into(),
        None => "none".into(),
    }
}

/// Build an on-wire observation. `None` when the result could not be represented
/// (exotic method, over-long path): coverage must never fail the request itself.
#[allow(clippy::too_many_arguments)]
fn wire_observation(
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    req_headers: &BTreeMap<String, String>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
    status: Option<u16>,
    signal: EndpointSignal,
    content_type: Option<String>,
    body_len: u64,
    resp_body_bytes: &[u8],
    artifact_hash: Option<String>,
) -> Option<EndpointObservation> {
    let req_header_names: BTreeSet<String> = req_headers
        .keys()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty() && k.len() <= 128)
        .take(64)
        .collect();
    let req_body_keys = EndpointObservation::extract_json_body_keys(body);
    let response_envelope_deny_hint = status.is_some_and(|st| {
        EndpointObservation::detect_response_envelope_deny_hint(
            st,
            content_type.as_deref(),
            resp_body_bytes,
        )
    });
    let observation = EndpointObservation {
        method: method_upper.to_string(),
        origin: parsed.origin().ascii_serialization(),
        path: parsed.path().to_string(),
        path_template: endpoint_path_template(parsed.path()),
        operation: EndpointObservation::extract_operation(method_upper, parsed.as_str(), body),
        role: endpoint_role(auth_role, actor),
        vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), body),
        status,
        signal,
        content_type,
        body_len,
        actor,
        execution_id: Some(exec_id.to_string()),
        artifact_hash,
        intent_id,
        on_wire: true,
        observed_at_ms: now_ms(),
        req_header_names,
        req_body_keys,
        response_envelope_deny_hint,
    };
    observation.validate().ok()?;
    Some(observation)
}

fn denied_observation(
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
) -> Option<EndpointObservation> {
    let empty_headers = BTreeMap::new();
    let mut obs = wire_observation(
        exec_id,
        method_upper,
        parsed,
        auth_role,
        &empty_headers,
        body,
        intent_id,
        actor,
        None,
        EndpointSignal::Denied,
        None,
        0,
        &[],
        None,
    )?;
    obs.on_wire = false;
    Some(obs)
}

fn transport_error_observation(
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
) -> Option<EndpointObservation> {
    let empty_headers = BTreeMap::new();
    let mut obs = wire_observation(
        exec_id,
        method_upper,
        parsed,
        auth_role,
        &empty_headers,
        body,
        intent_id,
        actor,
        None,
        EndpointSignal::TransportError,
        None,
        0,
        &[],
        None,
    )?;
    obs.on_wire = false;
    Some(obs)
}

/// Workspace-relative receipt file an intent's scripts append to.
fn intent_receipts_rel_path(intent_id: &str) -> String {
    let safe_id: String = intent_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    format!("intents/{safe_id}/.holmes_http_receipts.jsonl")
}

fn operator_ban_error(rule: &holmes_kernel::DenyRule) -> RuntimeError {
    RuntimeError::Denied(format!(
        "blocked by operator ban `{}` ({})",
        rule.label, rule.reason
    ))
}

fn verification_not_executed_reason(err: &RuntimeError) -> Option<String> {
    match err {
        RuntimeError::Denied(msg) => Some(format!("denied by runtime policy: {msg}")),
        RuntimeError::ApprovalRejected(reason) => {
            Some(format!("operator rejected the approval ({reason})"))
        }
        RuntimeError::ApprovalTimedOut(_) => {
            Some("no operator approval arrived before the timeout".to_string())
        }
        _ => None,
    }
}

fn is_compound_shell_command(cmd: &str) -> bool {
    cmd.trim().chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '|' | '&' | ';' | '>' | '<' | '$' | '`' | '*' | '?' | '(' | ')' | '\'' | '"'
            )
    })
}

const OFFLINE_READONLY_ALLOWLIST: &[&str] = &[
    "ls",
    "cat",
    "head",
    "tail",
    "grep",
    "rg",
    "jq",
    "file",
    "strings",
    "objdump",
    "wc",
    "sort",
    "uniq",
    "cut",
    "tr",
    "sha256sum",
];

fn is_system_readonly_binary(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.starts_with("./") || trimmed.starts_with("../") {
        return false;
    }
    let basename = if let Some((dir, base)) = trimmed.rsplit_once('/') {
        if !matches!(
            dir,
            "/bin" | "/usr/bin" | "/usr/local/bin" | "/opt/homebrew/bin"
        ) {
            return false;
        }
        base
    } else {
        trimmed
    };
    OFFLINE_READONLY_ALLOWLIST.contains(&basename)
}

/// Parse a simple POSIX single-command string into literal `argv` tokens ONLY when there are
/// ZERO unquoted shell metacharacters (`|`, `&`, `;`, `<`, `>`, `(`, `)`, `$`, `` ` ``, `*`, `?`,
/// `~`, `#`, `\n`, `\r`), balanced quotes, no variable/command expansion inside `"..."`, and
/// `argv[0]` is a system binary in `OFFLINE_READONLY_ALLOWLIST`.
///
/// This lets single-string read-only invocations like `grep 'a|b' file` or `jq . a.json` execute
/// directly via `execve` without spawning `sh -c`, while any real pipeline (`grep a | sh`) or
/// expansion (`curl -X"$M"`) falls back to shell handling and escalates cleanly.
pub fn try_split_readonly_offline_argv(raw: &str) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return None;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut mode = 0u8; // 0 = unquoted, 1 = single-quoted, 2 = double-quoted
    for ch in trimmed.chars() {
        match mode {
            0 => {
                if ch.is_ascii_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if ch == '\'' {
                    mode = 1;
                    in_token = true;
                } else if ch == '"' {
                    mode = 2;
                    in_token = true;
                } else if matches!(
                    ch,
                    '|' | '&'
                        | ';'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '$'
                        | '`'
                        | '*'
                        | '?'
                        | '~'
                        | '#'
                        | '\\'
                ) {
                    return None;
                } else {
                    cur.push(ch);
                    in_token = true;
                }
            }
            1 => {
                if ch == '\'' {
                    mode = 0;
                } else {
                    cur.push(ch);
                }
            }
            2 => {
                if ch == '"' {
                    mode = 0;
                } else if matches!(ch, '$' | '`' | '\\') {
                    return None;
                } else {
                    cur.push(ch);
                }
            }
            _ => unreachable!(),
        }
    }
    if mode != 0 {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    let first = tokens.first()?;
    if first.contains('=') || !is_system_readonly_binary(first) {
        return None;
    }
    let cmd = tokens.remove(0);
    Some((cmd, tokens))
}

fn normalize_shell_command_and_args(command: &str, args: &[String]) -> (String, Vec<String>) {
    if args.is_empty()
        && let Some((bin, parsed_args)) = try_split_readonly_offline_argv(command)
    {
        return (bin, parsed_args);
    }
    if is_compound_shell_command(command) {
        if args.is_empty() {
            (
                "sh".to_string(),
                vec!["-c".to_string(), command.to_string()],
            )
        } else {
            let escaped_args: Vec<String> = args
                .iter()
                .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                .collect();
            (
                "sh".to_string(),
                vec![
                    "-c".to_string(),
                    format!("{command} {}", escaped_args.join(" ")),
                ],
            )
        }
    } else {
        (command.to_string(), args.to_vec())
    }
}

fn percent_decode_multi(raw: &str) -> String {
    let mut cur = raw.replace('\0', "");
    for _ in 0..3 {
        let bytes = cur.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 5 < bytes.len()
                && matches!(bytes[i + 1], b'u' | b'U')
                && let (Some(d0), Some(d1), Some(d2), Some(d3)) = (
                    (bytes[i + 2] as char).to_digit(16),
                    (bytes[i + 3] as char).to_digit(16),
                    (bytes[i + 4] as char).to_digit(16),
                    (bytes[i + 5] as char).to_digit(16),
                )
            {
                let cp = (d0 << 12) | (d1 << 8) | (d2 << 4) | d3;
                if cp != 0
                    && let Some(ch) = char::from_u32(cp)
                {
                    let mut ubuf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut ubuf).as_bytes());
                }
                i += 6;
            } else if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                )
            {
                let b = ((hi << 4) | lo) as u8;
                if b != 0 {
                    out.push(b);
                }
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let next = String::from_utf8_lossy(&out).into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

pub fn classify_http_action(
    state: &CaseState,
    host: &str,
    port: Option<u16>,
    path: &str,
    query: &str,
    method_upper: &str,
) -> (bool, bool, bool, RiskActionClass) {
    let in_scope = state.is_network_in_scope(host, port);
    let is_osint = !in_scope && state.policy.is_osint_host(host);
    let is_sms = is_sms_dispatch_path(path, query);
    let class = if in_scope {
        if method_upper == "DELETE" {
            RiskActionClass::ExploitDelivery
        } else if is_sms || !matches!(method_upper, "GET" | "HEAD" | "OPTIONS") {
            RiskActionClass::NetworkWrite
        } else {
            RiskActionClass::NetworkRead
        }
    } else if is_osint {
        RiskActionClass::OsintQuery
    } else {
        RiskActionClass::OutOfScopeEgress
    };
    (in_scope, is_osint, is_sms, class)
}

pub(crate) fn is_sms_dispatch_path(path: &str, query: &str) -> bool {
    let decoded_path = holmes_kernel::model::normalize_rule_path(path).to_ascii_lowercase();
    let decoded_query = percent_decode_multi(query).to_ascii_lowercase();
    let direct = [
        "sendcheckcode",
        "loginsendcheckcode",
        "sendsms",
        "sendotp",
        "sendcode",
        "sendverifycode",
        "getverifycode",
        "sendverificationcode",
        "getverificationcode",
        "verificationcode",
        "verify_code",
        "send_sms",
        "send_code",
        "send_otp",
        "smscode",
        "mobilecode",
        "phonecode",
        "/sms/send",
        "/sms/push",
        "/otp/send",
        "/captcha/send",
        "/verify/send",
    ]
    .iter()
    .any(|kw| decoded_path.contains(kw) || decoded_query.contains(kw));
    if direct {
        return true;
    }
    let has_channel = ["sms", "otp", "vcode", "checkcode", "captcha", "verify"]
        .iter()
        .any(|k| decoded_path.contains(k) || decoded_query.contains(k));
    let has_verb = ["send", "dispatch", "request", "trigger", "push"]
        .iter()
        .any(|k| decoded_path.contains(k) || decoded_query.contains(k));
    has_channel && has_verb
}

fn is_synthetic_mobile_number(cand: &str) -> bool {
    matches!(
        cand,
        "13800138000"
            | "13800000000"
            | "13000000000"
            | "13900000000"
            | "11111111111"
            | "12345678901"
            | "10000000000"
    ) || cand.ends_with("00000000")
}

pub(crate) fn extract_real_mobile_number(blob: &str) -> Option<String> {
    let decoded = percent_decode_multi(blob);
    let bytes = decoded.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'1' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'3'..=b'9') {
            // Allow bare boundary OR explicit `+86` / `0086` / `86-` / `86 ` prefix (#39).
            let valid_left_boundary = (i == 0 || !bytes[i - 1].is_ascii_digit())
                || (i >= 3 && (&bytes[i - 3..i] == b"+86" || &bytes[i - 3..i] == b" 86"))
                || (i >= 2
                    && &bytes[i - 2..i] == b"86"
                    && (i == 2 || !bytes[i - 3].is_ascii_digit()))
                || (i >= 4
                    && &bytes[i - 4..i] == b"0086"
                    && (i == 4 || !bytes[i - 5].is_ascii_digit()));
            if valid_left_boundary {
                let mut digits = String::with_capacity(11);
                let mut j = i;
                while j < bytes.len() && digits.len() < 11 {
                    let b = bytes[j];
                    if b.is_ascii_digit() {
                        digits.push(b as char);
                        j += 1;
                    } else if matches!(b, b'-' | b' ')
                        && matches!(digits.len(), 3 | 7)
                        && j + 1 < bytes.len()
                        && bytes[j + 1].is_ascii_digit()
                    {
                        j += 1;
                    } else {
                        break;
                    }
                }
                let valid_right_boundary =
                    digits.len() == 11 && (j == bytes.len() || !bytes[j].is_ascii_digit());
                if valid_right_boundary {
                    if !is_synthetic_mobile_number(&digits) {
                        return Some(digits);
                    }
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

fn load_persisted_sms_dispatches(case_dir: &Path) -> HashSet<String> {
    let path = case_dir.join("sms_guard.json");
    fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
        .map(|v| v.into_iter().collect())
        .unwrap_or_default()
}

fn canonical_sms_path_key(raw_path: &str) -> String {
    let mut canon = holmes_kernel::model::normalize_rule_path(raw_path);
    loop {
        let mut stripped_any = false;
        for ext in [
            ".json", ".xml", ".html", ".htm", ".do", ".action", ".php", ".jsp", ".aspx",
        ] {
            if let Some(stripped) = canon.strip_suffix(ext)
                && !stripped.is_empty()
            {
                canon = stripped.to_string();
                stripped_any = true;
                break;
            }
        }
        if !stripped_any {
            break;
        }
    }
    endpoint_path_template(&canon).to_ascii_lowercase()
}

pub(crate) fn check_sms_flood_guard(
    case_dir: &Path,
    mem_set: &Mutex<HashSet<String>>,
    in_scope: bool,
    is_sms_endpoint: bool,
    parsed: &Url,
    body: Option<&str>,
) -> Result<Option<String>> {
    if !in_scope || !is_sms_endpoint {
        return Ok(None);
    }
    let inspect_blob = format!(
        "{} {} {}",
        parsed.path(),
        parsed.query().unwrap_or(""),
        body.unwrap_or("")
    );
    let Some(real_phone) = extract_real_mobile_number(&inspect_blob) else {
        return Ok(None);
    };
    let origin_lc = parsed.origin().ascii_serialization().to_ascii_lowercase();
    let path_tpl = canonical_sms_path_key(parsed.path());
    let key = format!("{origin_lc}|{path_tpl}|{real_phone}");
    let already = {
        let mut g = mem_set.lock().unwrap_or_else(|e| e.into_inner());
        for k in load_persisted_sms_dispatches(case_dir) {
            g.insert(k);
        }
        g.contains(&key)
    };
    if already {
        return Err(RuntimeError::Denied(format!(
            "SMS flood guard: real mobile number '{real_phone}' was already contacted on '{}'. Use synthetic non-routable test numbers (e.g. '10000000000' or '13800138000') for rate-limit / branch differential probes so the operator's account/phone is never flooded.",
            parsed.path()
        )));
    }
    Ok(Some(key))
}

pub(crate) fn commit_sms_dispatch(
    case_dir: &Path,
    mem_set: &Mutex<HashSet<String>>,
    key: &str,
    raw_path: &str,
) -> Result<()> {
    let all_keys: Vec<String> = {
        let mut g = mem_set.lock().unwrap_or_else(|e| e.into_inner());
        for k in load_persisted_sms_dispatches(case_dir) {
            g.insert(k);
        }
        if !g.insert(key.to_string()) {
            let phone = key.rsplit('|').next().unwrap_or("unknown");
            return Err(RuntimeError::Denied(format!(
                "SMS flood guard: real mobile number '{phone}' was already contacted on '{raw_path}'."
            )));
        }
        let mut sorted: Vec<String> = g.iter().cloned().collect();
        sorted.sort();
        sorted
    };
    if case_dir.is_dir()
        && let Ok(bytes) = serde_json::to_vec(&all_keys)
    {
        let tmp = case_dir.join(format!(
            ".tmp.sms_guard.{}.json",
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        if fs::write(&tmp, &bytes).is_ok() {
            let _ = fs::rename(&tmp, case_dir.join("sms_guard.json"));
        } else {
            let _ = fs::remove_file(&tmp);
        }
    }
    Ok(())
}

/// Returns `true` when `ip` is loopback, RFC1918 private, link-local (including cloud metadata
/// `169.254.169.254`), CGNAT (`100.64.0.0/10`, including `100.100.100.200`), unspecified,
/// multicast/broadcast, benchmarking/reserved, IPv6 ULA/link-local/loopback, or an IPv4-mapped
/// / NAT64 form of any of those ranges (#1).
pub fn is_forbidden_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            let segs = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embeds IPv4 in the final 32 bits.
            if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6].iter().all(|&s| s == 0) {
                let v4 = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    segs[6] as u8,
                    (segs[7] >> 8) as u8,
                    segs[7] as u8,
                );
                return is_forbidden_v4(v4);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (segs[0] == 0x2001 && segs[1] == 0x0db8) // documentation
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || oct[0] == 0
        || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Aliyun metadata
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0) // 192.0.0.0/24 IETF protocol assignments & Oracle 192.0.0.192 metadata
        || (oct[0] == 198 && matches!(oct[1], 18 | 19)) // 198.18.0.0/15 benchmarking
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2)
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
        || oct[0] >= 240
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn is_non_public_ip_explicitly_authorized(
    state: &CaseState,
    requested_host: &str,
    port: u16,
    resolved_ip: IpAddr,
) -> bool {
    let norm_ip = normalize_ip(resolved_ip);
    let ip_str = norm_ip.to_string();
    let req_host_lc = requested_host
        .trim()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    for target in state.targets.values() {
        match target {
            TargetSpec::Cidr { .. } => {
                if target.matches_network(&ip_str, Some(port)) {
                    return true;
                }
            }
            TargetSpec::WebOrigin { origin, .. } => {
                if let Ok(u) = Url::parse(origin)
                    && let Some(th) = u.host_str()
                {
                    let th_clean = th.trim_matches(['[', ']']);
                    if th_clean.eq_ignore_ascii_case("localhost")
                        && req_host_lc == "localhost"
                        && norm_ip.is_loopback()
                        && target.matches_network("localhost", Some(port))
                    {
                        return true;
                    }
                    if let Ok(declared_ip) = th_clean.parse::<IpAddr>()
                        && req_host_lc == th_clean.to_ascii_lowercase()
                        && normalize_ip(declared_ip) == norm_ip
                        && target.matches_network(th_clean, Some(port))
                    {
                        return true;
                    }
                }
            }
            TargetSpec::HostPort { host: th, .. } => {
                let th_clean = th.trim().trim_matches(['[', ']']);
                if th_clean.eq_ignore_ascii_case("localhost")
                    && req_host_lc == "localhost"
                    && norm_ip.is_loopback()
                    && target.matches_network("localhost", Some(port))
                {
                    return true;
                }
                if let Ok(declared_ip) = th_clean.parse::<IpAddr>()
                    && normalize_ip(declared_ip) == norm_ip
                    && target.matches_network(th_clean, Some(port))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub type SharedGlobalProxy = Arc<std::sync::RwLock<Option<holmes_kernel::UpstreamProxyConfig>>>;

fn is_hard_loopback_or_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.octets() == [100, 100, 100, 200]
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_loopback()
                        || v4.is_unspecified()
                        || v4.is_link_local()
                        || v4.octets() == [100, 100, 100, 200]
                })
        }
    }
}

pub(crate) async fn resolve_and_validate_target_addrs_with_proxy(
    state: &CaseState,
    host: &str,
    port: u16,
    dns_overrides: &Mutex<HashMap<String, Vec<IpAddr>>>,
    proxy_cfg: Option<&holmes_kernel::UpstreamProxyConfig>,
) -> Result<Vec<SocketAddr>> {
    let clean_host = host.trim().trim_matches(['[', ']']);
    let active_proxy = proxy_cfg.filter(|c| c.enabled && !c.should_bypass_host(clean_host));
    let has_upstream_proxy = active_proxy.is_some();
    let trust_proxy_dns = active_proxy
        .is_some_and(|c| c.trust_proxy_dns || c.normalized_scheme() == "socks5h")
        || (has_upstream_proxy
            && std::env::var("HOLMES_TRUST_UPSTREAM_PROXY_DNS")
                .ok()
                .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes")));

    let override_ips = dns_overrides
        .lock()
        .ok()
        .and_then(|g| g.get(&clean_host.to_ascii_lowercase()).cloned());

    if let Some(ips) = override_ips {
        if ips.is_empty() {
            return Err(RuntimeError::Denied(format!(
                "DNS override for '{clean_host}' resolved to zero addresses"
            )));
        }
        for &ip in &ips {
            if is_forbidden_non_public_ip(ip)
                && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
            {
                return Err(RuntimeError::Denied(format!(
                    "DNS SSRF guard: '{clean_host}' resolved to private/loopback/metadata IP {ip}, which is not explicitly authorized in Case Scope"
                )));
            }
        }
        return Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_forbidden_non_public_ip(ip)
            && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
        {
            return Err(RuntimeError::Denied(format!(
                "SSRF guard: non-public IP '{ip}' is not explicitly authorized in Case Scope"
            )));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if clean_host.eq_ignore_ascii_case("localhost") {
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        if !is_non_public_ip_explicitly_authorized(state, clean_host, port, lo) {
            return Err(RuntimeError::Denied(
                "SSRF guard: 'localhost' loopback is not explicitly authorized in Case Scope"
                    .into(),
            ));
        }
        return Ok(vec![SocketAddr::new(lo, port)]);
    }

    let host_lc = clean_host.to_ascii_lowercase();
    let allow_proxy_only_dns = has_upstream_proxy
        && (trust_proxy_dns
            || [
                ".test",
                ".corp",
                ".internal",
                ".local",
                ".lan",
                ".intranet",
                ".svc",
                ".cluster.local",
            ]
            .iter()
            .any(|sfx| host_lc.ends_with(sfx)));
    let lookup_timeout = if has_upstream_proxy {
        Duration::from_secs(3)
    } else {
        Duration::from_secs(8)
    };
    match tokio::time::timeout(lookup_timeout, tokio::net::lookup_host((clean_host, port))).await {
        Ok(Ok(iter)) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            if addrs.is_empty() {
                if allow_proxy_only_dns {
                    return Ok(Vec::new());
                }
                return Err(RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("DNS resolution returned no addresses for '{clean_host}'"),
                )));
            }
            let mut has_fake_or_split_private = false;
            for addr in &addrs {
                let ip = addr.ip();
                if is_forbidden_non_public_ip(ip)
                    && !is_non_public_ip_explicitly_authorized(state, clean_host, port, ip)
                {
                    let is_fake_ip_v4 = matches!(
                        normalize_ip(ip),
                        IpAddr::V4(v4) if v4.octets()[0] == 198 && matches!(v4.octets()[1], 18 | 19)
                    );
                    if (allow_proxy_only_dns || (has_upstream_proxy && is_fake_ip_v4))
                        && !is_hard_loopback_or_cloud_metadata_ip(ip)
                    {
                        has_fake_or_split_private = true;
                        continue;
                    }
                    return Err(RuntimeError::Denied(format!(
                        "DNS SSRF guard: '{clean_host}' resolved to private/loopback/metadata IP {ip}, which is not explicitly authorized in Case Scope"
                    )));
                }
            }
            if has_fake_or_split_private || trust_proxy_dns {
                // Delegate domain resolution to the remote upstream proxy rather than pinning a local Fake-IP.
                Ok(Vec::new())
            } else {
                Ok(addrs)
            }
        }
        Ok(Err(e)) => {
            if allow_proxy_only_dns {
                Ok(Vec::new())
            } else {
                Err(RuntimeError::Io(e))
            }
        }
        Err(_) => {
            if allow_proxy_only_dns {
                Ok(Vec::new())
            } else {
                Err(RuntimeError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("DNS lookup timed out for '{clean_host}'"),
                )))
            }
        }
    }
}

pub(crate) async fn read_bounded_response_body(
    resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<(Vec<u8>, usize, bool), reqwest::Error> {
    let declared_len = resp.content_length().map(|n| n as usize);
    let init_cap = declared_len.unwrap_or(4096).min(max_bytes).min(65_536);
    let mut buf = Vec::with_capacity(init_cap);
    let mut seen_bytes = 0usize;
    let mut truncated = false;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        seen_bytes = seen_bytes.saturating_add(chunk.len());
        let rem = max_bytes.saturating_sub(buf.len());
        if rem > 0 {
            let take = rem.min(chunk.len());
            buf.extend_from_slice(&chunk[..take]);
        }
        if buf.len() >= max_bytes {
            truncated = true;
            break;
        }
    }
    let total_len = declared_len
        .map(|d| d.max(seen_bytes))
        .unwrap_or(seen_bytes);
    Ok((buf, total_len, truncated))
}

fn is_credential_header_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "cookie2"
    ) || lc.contains("token")
        || lc.contains("secret")
        || lc.contains("apikey")
        || lc.contains("api-key")
        || lc.contains("api_key")
        || lc.contains("auth")
        || lc.contains("session")
        || lc.contains("jwt")
}

pub(crate) fn is_safe_cross_origin_redirect_header(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    if lc.is_empty()
        || matches!(
            lc.as_str(),
            "host"
                | "cookie"
                | "cookie2"
                | "authorization"
                | "proxy-authorization"
                | "origin"
                | "referer"
        )
    {
        return false;
    }
    if matches!(
        lc.as_str(),
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "pragma"
            | "sec-fetch-dest"
            | "sec-fetch-mode"
            | "sec-fetch-site"
            | "sec-fetch-user"
            | "upgrade-insecure-requests"
            | "user-agent"
    ) {
        return true;
    }
    // Preserve custom business/AJAX headers (`X-Tenant-Id`, `X-Requested-With`, `X-Request-Id`, `#76.5`)
    // while stripping any header carrying credential/key/signature tokens (`#69.2`).
    ![
        "key", "token", "secret", "auth", "cookie", "sig", "pass", "pwd", "cred", "session", "jwt",
        "bearer", "csrf", "xsrf",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

fn tag_slice_has_executable_sink(raw_tag_lc: &str) -> bool {
    if raw_tag_lc.starts_with("<script")
        || raw_tag_lc.starts_with("<iframe")
        || raw_tag_lc.starts_with("<object")
        || raw_tag_lc.starts_with("<embed")
        || raw_tag_lc.starts_with("<applet")
        || raw_tag_lc.starts_with("<base")
        || raw_tag_lc.contains("javascript:")
        || raw_tag_lc.contains("vbscript:")
        || raw_tag_lc.contains("srcdoc=")
        || (raw_tag_lc.starts_with("<meta")
            && raw_tag_lc.contains("http-equiv")
            && raw_tag_lc.contains("refresh"))
    {
        return true;
    }
    // Match ANY inline DOM event handler `[\s/"']on[a-z]{2,32}\s*=` inside a real raw `<...>` tag (`#64`).
    let bytes = raw_tag_lc.as_bytes();
    let mut i = 1usize;
    while i + 4 < bytes.len() {
        let prev = bytes[i - 1];
        if matches!(prev, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'"' | b'\'')
            && bytes[i] == b'o'
            && bytes[i + 1] == b'n'
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_lowercase() && (j - (i + 2)) <= 32 {
                j += 1;
            }
            if j >= i + 4 {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn html_has_unescaped_executable_sink(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') {
        let lt = i + rel;
        if lt + 1 >= bytes.len() {
            break;
        }
        let next = bytes[lt + 1];
        if next.is_ascii_alphabetic() {
            let end_bound = (lt + 8192).min(bytes.len());
            let mut end = bytes[lt..end_bound]
                .iter()
                .position(|&b| b == b'>')
                .map(|p| lt + p + 1)
                .unwrap_or(end_bound);
            while end < bytes.len() && !body.is_char_boundary(end) {
                end += 1;
            }
            let tag_lc = body[lt..end].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&tag_lc) {
                return true;
            }
        }
        i = lt + 1;
    }
    false
}

fn xss_needle_has_unescaped_reflection_context(body: &str, needle: &str) -> bool {
    for (idx, _) in body.match_indices(needle) {
        let mut left = idx.saturating_sub(8192);
        while left > 0 && !body.is_char_boundary(left) {
            left -= 1;
        }
        let mut right = (idx + needle.len() + 8192).min(body.len());
        while right < body.len() && !body.is_char_boundary(right) {
            right += 1;
        }
        let before = &body[left..idx];
        let before_lc = before.to_ascii_lowercase();
        let last_raw_lt = before_lc.rfind('<');
        let last_raw_gt = before_lc.rfind('>');
        let last_esc_lt = ["&lt;", "\\u003c", "%3c"]
            .iter()
            .filter_map(|esc| before_lc.rfind(esc))
            .max();
        let last_esc_gt = ["&gt;", "\\u003e", "%3e"]
            .iter()
            .filter_map(|esc| before_lc.rfind(esc))
            .max();

        // Reject any occurrence sitting inside an HTML-escaped pseudo-tag (`&lt;img src=x onerror=...&gt;`),
        // even when `needle` itself contains `onerror=` without `<` (`#64A`)!
        if let Some(esc_lt) = last_esc_lt {
            let closed_escaped = last_esc_gt.is_some_and(|eg| eg > esc_lt);
            let reopened_raw = last_raw_lt.is_some_and(|rl| rl > esc_lt);
            if !closed_escaped && !reopened_raw {
                continue;
            }
        }

        // Case 1: `needle` contains a raw `<` tag opening directly in `body`.
        if let Some(rel_lt) = needle.find('<') {
            let abs_lt = idx + rel_lt;
            let tag_end_rel = body[abs_lt..right]
                .find('>')
                .map(|p| abs_lt + p + 1)
                .unwrap_or(right);
            let tag_lc = body[abs_lt..tag_end_rel].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&tag_lc) {
                return true;
            }
        }

        // Case 2: `idx` sits inside an open raw `<script...>` block before `</script>`.
        if let Some(sc_pos) = before_lc.rfind("<script") {
            let closed_before = before_lc[sc_pos..].contains("</script");
            if !closed_before {
                return true;
            }
        }

        // Case 3: `idx` sits inside an unclosed raw `<tag ...>` whose full tag carries an executable sink
        // (supports `oninput=`, `<form action=javascript:...>`, and >180-char attribute distances, `#64B`).
        if let Some(raw_lt_rel) = last_raw_lt
            && last_raw_gt.is_none_or(|gt| raw_lt_rel > gt)
        {
            let abs_tag_start = left + raw_lt_rel;
            let after_idx = idx + needle.len();
            let abs_tag_end = body[after_idx..right]
                .find('>')
                .map(|p| after_idx + p + 1)
                .unwrap_or(right);
            let enclosing_tag_lc = body[abs_tag_start..abs_tag_end].to_ascii_lowercase();
            if tag_slice_has_executable_sink(&enclosing_tag_lc) {
                return true;
            }
        }

        // Case 4 (`#76.4`): marker-only `needle` breaks out of an attribute or sits immediately
        // before an injected raw `<tag ...>` carrying an executable sink (e.g.
        // `<input value="xssmark97"><svg onload=alert(1)>` or `MARK<img src=x onerror=...>`).
        let after_idx = idx + needle.len();
        let after_window_end = (after_idx + 256).min(right);
        let after_window = &body[after_idx..after_window_end];
        if let Some(next_lt_rel) = after_window.find('<')
            && next_lt_rel <= 64
        {
            let between_lc = after_window[..next_lt_rel].to_ascii_lowercase();
            if !between_lc.contains("&lt;") && !between_lc.contains("&gt;") {
                let abs_lt = after_idx + next_lt_rel;
                let tag_end = body[abs_lt..right]
                    .find('>')
                    .map(|p| abs_lt + p + 1)
                    .unwrap_or(right);
                let next_tag_lc = body[abs_lt..tag_end].to_ascii_lowercase();
                if tag_slice_has_executable_sink(&next_tag_lc) {
                    return true;
                }
            }
        }

        // Case 5 (`#76.4`): `needle` sits as text inside an unclosed raw container element whose
        // opening tag carries an executable sink (e.g. `<a href="javascript:alert(1)">xssmark</a>`).
        for anc in [
            "<a", "<form", "<svg", "<math", "<details", "<button", "<iframe",
        ] {
            if let Some(anc_rel) = before_lc.rfind(anc) {
                let after_anc = &before_lc[anc_rel + anc.len()..];
                let valid_tag_boundary = after_anc
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
                let close_pat = format!("</{}", &anc[1..]);
                if valid_tag_boundary && !after_anc.contains(&close_pat) {
                    let abs_anc = left + anc_rel;
                    let anc_tag_end = body[abs_anc..right]
                        .find('>')
                        .map(|p| abs_anc + p + 1)
                        .unwrap_or(right);
                    let anc_tag_lc = body[abs_anc..anc_tag_end].to_ascii_lowercase();
                    if tag_slice_has_executable_sink(&anc_tag_lc) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn collect_command_and_referenced_scripts(
    workspace_dir: &Path,
    cwd: Option<&str>,
    command: &str,
    args: &[String],
    stdin: Option<&str>,
) -> String {
    let mut inspect = format!("{command} {}", args.join(" "));
    if let Some(s) = stdin.filter(|s| !s.is_empty()) {
        inspect.push('\n');
        inspect.push_str(s);
    }
    let norm_cwd = cwd
        .map(normalize_workspace_rel_path)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    for tok in std::iter::once(command).chain(args.iter().map(String::as_str)) {
        for cand in tok.split_whitespace() {
            let trimmed = cand.trim_matches(['\'', '"', ';', ')', '(', ',']);
            let norm_rel = normalize_workspace_rel_path(trimmed);
            if norm_rel.is_empty() || norm_rel.starts_with('-') {
                continue;
            }
            let looks_script = norm_rel.ends_with(".py")
                || norm_rel.ends_with(".sh")
                || norm_rel.ends_with(".js")
                || norm_rel.ends_with(".mjs")
                || norm_rel.ends_with(".rb")
                || norm_rel.ends_with(".pl")
                || norm_rel.ends_with(".php")
                || norm_rel.contains("tools/")
                || norm_rel.contains("intents/")
                || norm_rel.contains("scratch/");
            if !looks_script {
                continue;
            }
            let mut candidate_rels = Vec::with_capacity(2);
            if let Some(ref c) = norm_cwd {
                candidate_rels.push(format!("{c}/{norm_rel}"));
            }
            candidate_rels.push(norm_rel.to_string());
            for rel in candidate_rels {
                if let Ok(p) = crate::sandbox::resolve_jailed_path_within(
                    workspace_dir,
                    workspace_dir,
                    &rel,
                    true,
                ) && let Ok(f) = open_nofollow_read(&p)
                {
                    let mut buf = Vec::with_capacity(4096);
                    if f.take(65_536).read_to_end(&mut buf).is_ok() {
                        inspect.push('\n');
                        inspect.push_str(&String::from_utf8_lossy(&buf));
                        break;
                    }
                }
            }
        }
    }
    inspect
}

fn risk_action_rank(class: RiskActionClass) -> u8 {
    match class {
        RiskActionClass::LocalAnalysis => 0,
        RiskActionClass::OsintQuery => 1,
        RiskActionClass::NetworkRead => 2,
        RiskActionClass::CredentialUse => 3,
        RiskActionClass::NetworkWrite => 4,
        RiskActionClass::ExploitDelivery => 5,
        RiskActionClass::OutOfScopeEgress => 6,
        RiskActionClass::DestructiveOp => 7,
    }
}

pub fn max_risk_action_class(a: RiskActionClass, b: RiskActionClass) -> RiskActionClass {
    if risk_action_rank(b) > risk_action_rank(a) {
        b
    } else {
        a
    }
}

/// `#83` v6 Phase 0.1 default-inverted command risk classifier for non-Operator actors:
/// - Grants `LocalAnalysis` ONLY when `argv[0]` is a system binary in `OFFLINE_READONLY_ALLOWLIST`
///   AND no argument contains `--compress-program` (`sort`), `--pre` (`rg`), or `://` URL literals
///   (does NOT escalate `|` / `` ` `` / `$(` / `-exec` on `grep 'a|b' file`).
/// - Classifies everything else (including `awk`, `sed`, `python3`, `node`, `sh`, `bash`, `perl`,
///   `ruby`, `php`) at least `NetworkRead`.
/// - Escalates inline commands AND workspace scripts (read via `open_nofollow_read`) containing
///   dynamic or mutating HTTP verbs (`curl -X"$M"`, `wget --method=DELETE`, `fetch(url,{method:'DELETE'})`,
///   `r.request(M,...)`, `requests.post(...)`, etc.) to `NetworkWrite`.
pub fn classify_non_operator_command(
    workspace_dir: &Path,
    cwd: Option<&str>,
    command: &str,
    args: &[String],
    stdin: Option<&str>,
) -> RiskActionClass {
    let (norm_cmd, norm_args) = normalize_shell_command_and_args(command, args);
    if is_system_readonly_binary(&norm_cmd) {
        let disallowed_arg = norm_args.iter().any(|arg| {
            let trimmed = arg.trim();
            trimmed == "--compress-program"
                || trimmed.starts_with("--compress-program=")
                || trimmed == "--pre"
                || trimmed.starts_with("--pre=")
                || trimmed.contains("://")
        });
        if !disallowed_arg {
            return RiskActionClass::LocalAnalysis;
        }
    }

    let inspect =
        collect_command_and_referenced_scripts(workspace_dir, cwd, &norm_cmd, &norm_args, stdin);
    if holmes_kernel::script_contains_mutating_or_dynamic_http(&inspect) {
        return RiskActionClass::NetworkWrite;
    }
    RiskActionClass::NetworkRead
}

/// Exempts `ActorRole::Operator` (`run_shell`), otherwise applies `max_risk(declared, classified)`.
pub fn reclassify_shell_action_class(
    actor: ActorRole,
    declared: RiskActionClass,
    workspace_dir: &Path,
    cwd: Option<&str>,
    command: &str,
    args: &[String],
    stdin: Option<&str>,
) -> RiskActionClass {
    if actor == ActorRole::Operator {
        return declared;
    }
    let classified = classify_non_operator_command(workspace_dir, cwd, command, args, stdin);
    max_risk_action_class(declared, classified)
}

pub(crate) fn verifier_command_action_class(
    workspace_dir: &Path,
    command: &str,
    args: &[String],
) -> RiskActionClass {
    let inspect = collect_command_and_referenced_scripts(workspace_dir, None, command, args, None);
    let lc = inspect.to_ascii_lowercase();
    let delete_or_opaque = lc.contains(".delete")
        || lc.contains("getattr(")
        || lc.contains("__getattribute__")
        || lc.contains("eval(")
        || lc.contains("exec(")
        || lc.contains("base64 -d")
        || lc.contains("base64 --decode")
        || lc.contains("| sh")
        || lc.contains("| bash")
        || lc.contains("| zsh")
        || lc.contains("| python")
        || regex::Regex::new(
            r#"(?:-[A-Za-z0-9]*X\s*(?:['"]?(?:DELETE|delete)\b|['"]?\$)|(?i)--(?:request|method)(?:\s+|=)(?:['"]?delete\b|['"]?\$)|(?i)\.request\s*\(\s*(?:['"]delete\b|[a-z_][a-z0-9_]*\s*,)|(?i)\bmethod\s*[:=]\s*(?:['"]delete\b|[a-z_][a-z0-9_]*\b)|(?i)\.open\s*\(\s*['"]delete\b)"#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&inspect));
    if delete_or_opaque {
        return RiskActionClass::ExploitDelivery;
    }
    let has_mutating_http = lc.contains(" --data")
        || lc.contains(" -d ")
        || lc.contains(" -f ")
        || lc.contains(".post")
        || lc.contains(".put")
        || lc.contains(".patch")
        || lc.contains("holmes_post")
        || lc.contains("nc ")
        || lc.contains("ncat ")
        || lc.contains("socat ")
        || lc.contains("socket.")
        || regex::Regex::new(
            r#"(?:-[A-Za-z0-9]*X\s*['"]?(?:POST|PUT|PATCH|post|put|patch)\b|(?i)--(?:request|method)(?:\s+|=)['"]?(?:post|put|patch)\b|(?i)\.request\s*\(\s*['"](?:post|put|patch)\b|(?i)\bmethod\s*[:=]\s*['"](?:post|put|patch)\b|(?i)\.open\s*\(\s*['"](?:post|put|patch)\b)"#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&inspect));
    if has_mutating_http {
        return RiskActionClass::NetworkWrite;
    }
    let has_network_read = lc.contains("http://")
        || lc.contains("https://")
        || lc.contains("curl ")
        || lc.contains("wget ")
        || lc.contains("urllib")
        || lc.contains("requests.")
        || lc.contains("httpx.")
        || lc.contains("holmes_http")
        || lc.contains("holmes_get");
    if has_network_read {
        RiskActionClass::NetworkRead
    } else {
        RiskActionClass::LocalAnalysis
    }
}

fn is_expired_auth_wall_response(
    status: u16,
    body: &str,
    expect_status: Option<u16>,
    expect_body_contains: Option<&str>,
    had_credential_headers: bool,
) -> bool {
    if matches!(expect_status, Some(401 | 403)) {
        return false;
    }
    if let Some(exp) = expect_body_contains
        && (exp.contains("未登录")
            || exp.contains("401")
            || exp.contains("403")
            || exp.to_ascii_lowercase().contains("unauthorized")
            || exp.to_ascii_lowercase().contains("forbidden"))
    {
        return false;
    }
    if status == 401 {
        return true;
    }
    let lc = body
        .chars()
        .take(16_384)
        .collect::<String>()
        .to_ascii_lowercase();
    let has_login_or_expiry_marker = body.contains("用户未登录")
        || body.contains("请先登录")
        || body.contains("登录已过期")
        || body.contains("会话已过期")
        || lc.contains("\"code\":401")
        || lc.contains("\"code\":\"401\"")
        || lc.contains("token expired")
        || lc.contains("invalid token")
        || lc.contains("session expired")
        || lc.contains("please sign in")
        || lc.contains("please log in")
        || (lc.contains("<form") && (lc.contains("password") || lc.contains("login")));
    let _ = had_credential_headers;
    if status == 403 && has_login_or_expiry_marker {
        return true;
    }
    if body.len() <= 512 && has_login_or_expiry_marker {
        return true;
    }
    false
}

fn merge_refreshed_session_headers(
    orig: &BTreeMap<String, String>,
    prof: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = orig.clone();
    let mut cookie_sso_sid: Option<String> = None;
    for (pk, pv) in prof {
        if pk.eq_ignore_ascii_case("cookie") {
            for part in pv.split(';') {
                if let Some((ck, cv)) = part.trim().split_once('=')
                    && ck.trim().eq_ignore_ascii_case("ssosessionid")
                    && !cv.trim().is_empty()
                {
                    cookie_sso_sid = Some(cv.trim().to_string());
                }
            }
        }
        if let Some(existing_key) = out.keys().find(|k| k.eq_ignore_ascii_case(pk)).cloned() {
            out.insert(existing_key, pv.clone());
        } else {
            out.insert(pk.clone(), pv.clone());
        }
    }
    if let Some(sid) = cookie_sso_sid
        && let Some(existing_sid_key) = out
            .keys()
            .find(|k| k.eq_ignore_ascii_case("ssosessionid"))
            .cloned()
    {
        out.insert(existing_sid_key, sid);
    }
    out
}

/// Canonical workspace-relative path stripper shared by `RuntimeBroker` and `ToolExecutor`:
/// iteratively peels leading `./` and `workspace/` prefixes so `workspace/./auth_profiles.json`
/// and `./workspace/auth_profiles.json` normalize identically to `auth_profiles.json` (#54.16).
pub fn normalize_workspace_rel_path(spec: &str) -> &str {
    let mut s = spec.trim();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest.trim_start_matches('/');
            continue;
        }
        if let Some(rest) = s.strip_prefix("/workspace/") {
            s = rest.trim_start_matches('/');
            continue;
        }
        if s == "."
            || s == "workspace"
            || s == "workspace/"
            || s == "/workspace"
            || s == "/workspace/"
        {
            return "";
        }
        if let Some(rest) = s.strip_prefix("workspace/") {
            s = rest.trim_start_matches('/');
            continue;
        }
        break;
    }
    loop {
        if let Some(rest) = s.strip_suffix("/.") {
            s = rest;
            continue;
        }
        if let Some(rest) = s.strip_suffix('/') {
            s = rest;
            continue;
        }
        break;
    }
    if s == "." { "" } else { s }
}

impl RuntimeBroker {
    /// Execute a Truth Gate #2 control probe (`negative_control`, unauthenticated baseline, or
    /// Gate B sentinel) with 1 retry on transient transport errors and zero silent fail-open (`#87`).
    async fn execute_verification_control_probe(
        &self,
        verifier_id: &str,
        req: HttpProbeRequest,
    ) -> std::result::Result<HttpProbeResponse, String> {
        match self
            .http_request(ActorRole::Verifier, verifier_id, req.clone())
            .await
        {
            Ok(resp) => Ok(resp),
            Err(RuntimeError::Http(_)) | Err(RuntimeError::Io(_)) => {
                match self
                    .http_request(ActorRole::Verifier, verifier_id, req)
                    .await
                {
                    Ok(resp) => Ok(resp),
                    Err(err) => Err(verification_not_executed_reason(&err)
                        .unwrap_or_else(|| format!("transport error after 1 retry: {err}"))),
                }
            }
            Err(err) => {
                Err(verification_not_executed_reason(&err).unwrap_or_else(|| err.to_string()))
            }
        }
    }

    fn resolve_verifier_headers(
        &self,
        auth_profile: Option<&str>,
        target_url: &str,
        state: &CaseState,
        explicit_headers: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>> {
        let mut merged = explicit_headers.clone();
        if let Some(prof) = auth_profile.map(str::trim).filter(|s| !s.is_empty()) {
            if prof.eq_ignore_ascii_case("none")
                || prof.eq_ignore_ascii_case("unauth")
                || prof.eq_ignore_ascii_case("anonymous")
            {
                merged.retain(|k, _| {
                    !k.eq_ignore_ascii_case("cookie")
                        && !k.eq_ignore_ascii_case("authorization")
                        && !k.eq_ignore_ascii_case("x-token")
                        && !k.eq_ignore_ascii_case("x-access-token")
                });
                return Ok(merged);
            }
            let mut prof_hdrs = BTreeMap::new();
            self.resolve_auth_profile_headers_for_url(prof, target_url, state, &mut prof_hdrs)?;
            if merged.is_empty() {
                merged = prof_hdrs;
            } else {
                merged = merge_refreshed_session_headers(&merged, &prof_hdrs);
            }
        }
        Ok(merged)
    }

    async fn run_http_sequence_verification(
        &self,
        verifier_id: &str,
        verifier_model: &Option<String>,
        finding_id: (&str, Option<&str>),
        spec_hash: &str,
        finding: &holmes_kernel::Finding,
        steps: &[holmes_kernel::HttpSequenceStep],
    ) -> Result<
        std::ops::ControlFlow<
            VerificationReceipt,
            (VerificationOutcome, String, serde_json::Value),
        >,
    > {
        let mut vars: BTreeMap<String, String> = BTreeMap::new();
        let mut notes: Vec<String> = Vec::new();
        let mut step_reports: Vec<serde_json::Value> = Vec::new();
        let mut step_artifacts: Vec<String> = Vec::new();
        let mut observed_statuses: Vec<u16> = Vec::new();
        let mut has_strong_assertion = false;
        let mut ok = true;

        for (idx, step) in steps.iter().enumerate() {
            let step_url = match interpolate_sequence_vars(&step.url, &vars) {
                Ok(u) => u,
                Err(missing) => {
                    ok = false;
                    notes.push(format!(
                        "step {idx}: unresolved template variable '{{{{{missing}}}}}' in url"
                    ));
                    break;
                }
            };
            let step_body = match step.body.as_deref() {
                Some(b) => match interpolate_sequence_vars(b, &vars) {
                    Ok(s) => Some(s),
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in body"
                        ));
                        break;
                    }
                },
                None => None,
            };
            let mut interpolated_hdrs = BTreeMap::new();
            let mut hdr_err = None;
            for (hk, hv) in &step.headers {
                match interpolate_sequence_vars(hv, &vars) {
                    Ok(sv) => {
                        interpolated_hdrs.insert(hk.clone(), sv);
                    }
                    Err(missing) => {
                        hdr_err = Some(missing);
                        break;
                    }
                }
            }
            if let Some(missing) = hdr_err {
                ok = false;
                notes.push(format!(
                    "step {idx}: unresolved template variable '{{{{{missing}}}}}' in headers"
                ));
                break;
            }
            let step_state = self.store.read_arc()?;
            let merged_headers = match self.resolve_verifier_headers(
                step.auth_profile.as_deref(),
                &step_url,
                &step_state,
                &interpolated_hdrs,
            ) {
                Ok(h) => h,
                Err(err) => {
                    let why =
                        verification_not_executed_reason(&err).unwrap_or_else(|| err.to_string());
                    let receipt = self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model.clone(),
                        finding_id,
                        Some(spec_hash.to_string()),
                        format!("http_sequence step {idx} was not executed: {why}"),
                        serde_json::json!({
                            "kind": "http_sequence",
                            "status": "inconclusive_not_executed",
                            "step": idx,
                            "reason": why,
                        }),
                    )?;
                    return Ok(std::ops::ControlFlow::Break(receipt));
                }
            };

            let resp = match self
                .http_request(
                    ActorRole::Verifier,
                    verifier_id,
                    HttpProbeRequest {
                        method: step.method.clone(),
                        url: step_url.clone(),
                        headers: merged_headers,
                        body: step_body,
                        timeout_secs: Some(30),
                        intent_id: None,
                        session_slot: None,
                        follow_redirects: false,
                        auth_role: step.auth_profile.clone(),
                    },
                )
                .await
            {
                Ok(r) => r,
                Err(RuntimeError::Http(e)) => {
                    let msg =
                        format!("http_sequence step {idx} transport error for {step_url}: {e}");
                    let rec = self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model.clone(),
                        finding_id,
                        Some(spec_hash.to_string()),
                        msg.clone(),
                        serde_json::json!({
                            "kind": "http_sequence",
                            "status": "inconclusive",
                            "failed_step": idx,
                            "error": msg,
                            "step_artifacts": step_artifacts,
                        }),
                    )?;
                    return Ok(std::ops::ControlFlow::Break(rec));
                }
                Err(RuntimeError::Io(e)) => {
                    let msg =
                        format!("http_sequence step {idx} DNS/transport error for {step_url}: {e}");
                    let rec = self.record_inconclusive_receipt(
                        verifier_id,
                        verifier_model.clone(),
                        finding_id,
                        Some(spec_hash.to_string()),
                        msg.clone(),
                        serde_json::json!({
                            "kind": "http_sequence",
                            "status": "inconclusive",
                            "failed_step": idx,
                            "error": msg,
                            "step_artifacts": step_artifacts,
                        }),
                    )?;
                    return Ok(std::ops::ControlFlow::Break(rec));
                }
                Err(err) => match verification_not_executed_reason(&err) {
                    Some(why) => {
                        let rec = self.record_inconclusive_receipt(
                            verifier_id,
                            verifier_model.clone(),
                            finding_id,
                            Some(spec_hash.to_string()),
                            format!("http_sequence step {idx} was not executed: {why}"),
                            serde_json::json!({
                                "kind": "http_sequence",
                                "status": "inconclusive_not_executed",
                                "failed_step": idx,
                                "reason": why,
                                "step_artifacts": step_artifacts,
                            }),
                        )?;
                        return Ok(std::ops::ControlFlow::Break(rec));
                    }
                    None => return Err(err),
                },
            };

            let full_body = self
                .load_captured_json_str(&resp.artifact_hash, "/response/body")
                .unwrap_or_else(|| resp.body_preview.clone());
            step_artifacts.push(resp.artifact_hash.clone());
            observed_statuses.push(resp.status);
            notes.push(format!(
                "step[{idx}] {} status={} len={}",
                step.method, resp.status, resp.body_len
            ));

            if let Some(want) = step.expect_status
                && resp.status != want
            {
                ok = false;
                notes.push(format!(
                    "step {idx}: expected status {want}, got {}",
                    resp.status
                ));
            }
            if ok
                && let Some(raw_needle) = step
                    .expect_body_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            {
                has_strong_assertion = true;
                match interpolate_sequence_vars(raw_needle, &vars) {
                    Ok(needle) => {
                        if !full_body.contains(&needle) {
                            ok = false;
                            notes.push(format!("step {idx}: body missing '{needle}'"));
                        }
                    }
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in expect_body_contains"
                        ));
                    }
                }
            }
            if ok
                && let Some(raw_not) = step
                    .expect_body_not_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            {
                has_strong_assertion = true;
                match interpolate_sequence_vars(raw_not, &vars) {
                    Ok(forbidden) => {
                        if full_body.contains(&forbidden) {
                            ok = false;
                            notes.push(format!(
                                "step {idx}: body unexpectedly contained '{forbidden}'"
                            ));
                        }
                    }
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in expect_body_not_contains"
                        ));
                    }
                }
            }
            if ok
                && let Some(raw_hdr) = step
                    .expect_header_contains
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            {
                has_strong_assertion = true;
                match interpolate_sequence_vars(raw_hdr, &vars) {
                    Ok(h_needle) => {
                        if !response_headers_contain(&resp.headers, &h_needle) {
                            ok = false;
                            notes.push(format!("step {idx}: headers missing '{h_needle}'"));
                        }
                    }
                    Err(missing) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: unresolved template variable '{{{{{missing}}}}}' in expect_header_contains"
                        ));
                    }
                }
            }

            // #94 Item 9: Tier-1 Deterministic OriginResponseBaseline Guard on final step.
            if idx + 1 == steps.len()
                && resp.status >= 500
                && is_origin_baseline_guarded_class(finding.class)
                && let Ok(cur_state) = self.store.read_arc()
                && let Some(sig) = match_origin_fault_baseline(
                    &cur_state,
                    &step_url,
                    resp.status,
                    resp.body_len,
                    &full_body,
                )
            {
                ok = false;
                notes.push(format!(
                    "step {idx}: falsified by OriginResponseBaseline guard: status={} len={} matches target origin '{}' uniform fault template (fingerprint='{}', sample_paths={}) across multiple routes rather than endpoint-specific data/authorization bypass",
                    resp.status,
                    resp.body_len,
                    sig.origin,
                    sig.body_fingerprint,
                    sig.sample_paths.len()
                ));
            }

            // Guard against SPA Soft-404 catch-all on 2xx final step.
            if ok
                && idx + 1 == steps.len()
                && (200..300).contains(&resp.status)
                && finding.class != holmes_kernel::FindingClass::CrossSiteScripting
                && let Ok(parsed_u) = Url::parse(&step_url)
                && let Some(s404) = crate::telemetry::detect_spa_soft_404(
                    resp.status,
                    parsed_u.path(),
                    &resp.headers,
                    &full_body,
                )
            {
                ok = false;
                notes.push(format!(
                    "step {idx}: falsified by SPA Soft-404 guard: {s404}"
                ));
            }

            if ok && !step.extract_json_pointers.is_empty() {
                match serde_json::from_str::<serde_json::Value>(&full_body) {
                    Ok(jval) => {
                        for (var_name, raw_ptr) in &step.extract_json_pointers {
                            if let Some(extracted) = extract_json_scalar_by_pointer(&jval, raw_ptr)
                            {
                                vars.insert(var_name.clone(), extracted.clone());
                                vars.insert(format!("step{idx}.{var_name}"), extracted);
                            } else {
                                ok = false;
                                notes.push(format!(
                                    "step {idx}: JSON pointer '{raw_ptr}' missing or non-scalar in response"
                                ));
                                break;
                            }
                        }
                    }
                    Err(_) => {
                        ok = false;
                        notes.push(format!(
                            "step {idx}: expected JSON response for extract_json_pointers"
                        ));
                    }
                }
            }

            step_reports.push(serde_json::json!({
                "step": idx,
                "method": step.method,
                "url": step_url,
                "auth_profile": step.auth_profile,
                "status": resp.status,
                "body_len": resp.body_len,
                "artifact": resp.artifact_hash,
                "ok": ok,
            }));
            if !ok {
                break;
            }
        }

        // Anti-vacuous guard: if no content/header needle was asserted across any step, require
        // a genuine state/role status differential across steps (e.g. `200 -> 204 -> 404` or
        // `user_b 204` vs `user_a 404`), rejecting identical status-only GET repeats.
        let has_distinct_statuses = observed_statuses
            .first()
            .is_some_and(|first| observed_statuses.iter().any(|s| s != first));
        if ok && !has_strong_assertion && !has_distinct_statuses {
            ok = false;
            notes.push(
                "falsified: vacuous status-only http_sequence without body/header assertion or cross-step status differential"
                    .into(),
            );
        }

        let verdict = if ok {
            VerificationOutcome::Verified
        } else {
            VerificationOutcome::Falsified
        };
        let primary_artifact = step_artifacts.last().cloned().unwrap_or_default();
        Ok(std::ops::ControlFlow::Continue((
            verdict,
            notes.join("; "),
            serde_json::json!({
                "kind": "http_sequence",
                "ok": ok,
                "notes": notes,
                "steps": step_reports,
                "step_artifacts": step_artifacts,
                "artifact": primary_artifact,
            }),
        )))
    }

    fn collect_proxy_wire_summaries_since(&self, since_ms: u64) -> Vec<serde_json::Value> {
        let Ok(st) = self.store.read_arc() else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for ex in st.executions.values() {
            if ex.started_at_ms < since_ms
                || !matches!(ex.tool.as_str(), "proxy_http" | "proxy_connect")
            {
                continue;
            }
            let mut entry = serde_json::json!({
                "tool": ex.tool,
                "status": ex.status,
                "target": ex.target,
                "args_preview": ex.args_preview,
            });
            if let Some(h) = ex.artifact_hashes.iter().next()
                && let Ok(raw) = self.store.read_artifact(h)
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
                && let Some(obj) = entry.as_object_mut()
            {
                if let Some(req_url) = val.pointer("/request/url").and_then(|v| v.as_str()) {
                    obj.insert("url".into(), serde_json::json!(req_url));
                }
                if let Some(req_m) = val.pointer("/request/method").and_then(|v| v.as_str()) {
                    obj.insert("method".into(), serde_json::json!(req_m));
                }
                if let Some(code) = val.pointer("/response/status").and_then(|v| v.as_u64()) {
                    obj.insert("http_status".into(), serde_json::json!(code));
                }
                if let Some(body) = val.pointer("/response/body").and_then(|v| v.as_str()) {
                    obj.insert(
                        "response_body_excerpt".into(),
                        serde_json::json!(clip_str_utf8(body, 1500)),
                    );
                }
            }
            items.push(entry);
            if items.len() >= 6 {
                break;
            }
        }
        items
    }

    /// Build desensitized role -> identity fingerprint anchors (`userId`, `orgId`, `email`, etc.)
    /// from `workspace/auth_profiles.json` metadata and JWT payload claims WITHOUT exposing raw
    /// tokens, cookies, or passwords (`#88`).
    pub fn build_sanitized_role_identity_anchors(&self) -> BTreeMap<String, BTreeSet<String>> {
        fn inspect_profile_entry(
            anchors: &mut BTreeMap<String, BTreeSet<String>>,
            role_name: &str,
            obj: &serde_json::Map<String, serde_json::Value>,
        ) {
            let set = anchors.entry(role_name.to_string()).or_default();
            for safe_key in [
                "email",
                "username",
                "account",
                "user_id",
                "userId",
                "org_id",
                "orgId",
                "tenant_id",
                "tenantId",
                "name",
            ] {
                if let Some(v) = obj.get(safe_key).and_then(|x| x.as_str())
                    && !v.trim().is_empty()
                    && set.len() < 12
                {
                    set.insert(format!("{safe_key}={}", clip_str_utf8(v.trim(), 96)));
                }
            }
            for (_, v) in obj {
                if let Some(s) = v.as_str() {
                    extract_jwt_identity_claims(s, set);
                } else if let Some(sub) = v.as_object() {
                    for (_, sv) in sub {
                        if let Some(s) = sv.as_str() {
                            extract_jwt_identity_claims(s, set);
                        }
                    }
                }
            }
        }

        let mut anchors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if let Ok(entries) = self.ensure_vault_synced() {
            for item in &entries {
                if let Some(obj) = item.as_object() {
                    let role = obj
                        .get("role")
                        .or_else(|| obj.get("id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if !role.is_empty() {
                        inspect_profile_entry(&mut anchors, role, obj);
                    }
                }
            }
        }
        anchors
    }

    fn summarize_wire_artifact_for_judge(
        &self,
        hash: &str,
        needles: &[String],
    ) -> Option<serde_json::Value> {
        let st = self.store.read_arc().ok()?;
        let meta = st.artifacts.get(hash)?;
        let mt = meta.media_type.as_str();
        // Only surface runtime-captured wire/DOM/shell artifacts — NEVER self-authored plain-text notes!
        if !matches!(
            mt,
            "application/vnd.holmes.http+json"
                | "application/vnd.holmes.dom+json"
                | "application/vnd.holmes.shell+json"
        ) {
            return None;
        }
        let raw = self.store.read_artifact(hash).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        match mt {
            "application/vnd.holmes.http+json" => {
                let mut req_hdrs = serde_json::Map::new();
                if let Some(hmap) = val.pointer("/request/headers").and_then(|v| v.as_object()) {
                    let vault_lits = self.vault_secret_literals();
                    for (k, v) in hmap {
                        if is_credential_header_name(k) {
                            let mut claims = BTreeSet::new();
                            let mut crypto_tags: Vec<&'static str> = Vec::new();
                            if let Some(s) = v.as_str() {
                                extract_jwt_identity_claims(s, &mut claims);
                                let in_vault = vault_lits
                                    .iter()
                                    .any(|lit| lit.len() >= 12 && s.contains(lit.as_str()));
                                if !in_vault && s.contains("eyJ") {
                                    crypto_tags.push("in_vault=false");
                                }
                                let (is_alg_none, is_empty_hs256) =
                                    detect_unkeyed_or_empty_secret_jwt(s);
                                if is_alg_none {
                                    crypto_tags.push("alg_none_unsigned=true");
                                }
                                if is_empty_hs256 {
                                    crypto_tags.push("empty_secret_hs256_forged=true");
                                }
                            }
                            let tag_prefix = if crypto_tags.is_empty() {
                                String::new()
                            } else {
                                format!(" {}", crypto_tags.join(" "))
                            };
                            let redacted = if claims.is_empty() {
                                format!("[REDACTED_CREDENTIAL{tag_prefix}]")
                            } else {
                                format!(
                                    "[REDACTED_CREDENTIAL{tag_prefix} claims={}]",
                                    claims.into_iter().collect::<Vec<_>>().join(",")
                                )
                            };
                            req_hdrs.insert(k.clone(), serde_json::json!(redacted));
                        } else {
                            req_hdrs.insert(k.clone(), v.clone());
                        }
                    }
                }
                Some(serde_json::json!({
                    "artifact_hash": hash,
                    "media_type": mt,
                    "request": {
                        "method": val.pointer("/request/method"),
                        "url": val.pointer("/request/url"),
                        "headers": req_hdrs,
                        "body": val.pointer("/request/body").and_then(|v| v.as_str()).map(|s| clip_str_utf8(s, 1200)),
                    },
                    "response": {
                        "status": val.pointer("/response/status"),
                        "headers": val.pointer("/response/headers"),
                        "body": val.pointer("/response/body").and_then(|v| v.as_str()).map(|s| slice_evidence_body_with_needles(s, 1600, needles)),
                    }
                }))
            }
            "application/vnd.holmes.dom+json" => Some(serde_json::json!({
                "artifact_hash": hash,
                "media_type": mt,
                "url": val.get("url"),
                "rendered_dom": val.get("rendered_dom").and_then(|v| v.as_str()).map(|s| slice_evidence_body_with_needles(s, 1600, needles)),
            })),
            "application/vnd.holmes.shell+json" => Some(serde_json::json!({
                "artifact_hash": hash,
                "media_type": mt,
                "command": val.get("command"),
                "args": val.get("args"),
                "exit_code": val.get("exit_code"),
                "stdout": val.get("stdout").and_then(|v| v.as_str()).map(|s| slice_evidence_body_with_needles(s, 1600, needles)),
                "stderr": val.get("stderr").and_then(|v| v.as_str()).map(|s| clip_str_utf8(s, 1000)),
            })),
            _ => None,
        }
    }

    /// Assemble the strictly narrative-blind [`BlindJudgePacket`] (`#88` / `#100` Item 2).
    ///
    /// Note: intentionally NEVER reads `finding.title`, `finding.summary`, `finding.impact`,
    /// `finding.remediation`, or `instance.symptom`.
    pub fn assemble_blind_judge_packet(
        &self,
        finding: &holmes_kernel::Finding,
        instance_id: Option<&str>,
        target_spec: &VerificationSpec,
        tier1_passed: bool,
        tier1_summary: &str,
        raw_report: &serde_json::Value,
    ) -> BlindJudgePacket {
        let needles = extract_verification_needles(target_spec);
        let spec_kind = match target_spec {
            VerificationSpec::HttpReplay { .. } => "http_replay",
            VerificationSpec::HttpSequence { .. } => "http_sequence",
            VerificationSpec::CommandPoC { .. } => "command_poc",
            VerificationSpec::BrowserCheck { .. } => "browser_check",
            VerificationSpec::StaticCodeProof { .. } => "static_code_proof",
            VerificationSpec::CrashTrace { .. } => "crash_trace",
        }
        .to_string();

        let mut tier1_wire_evidence = Vec::new();
        let mut seen_hashes = BTreeSet::new();
        if let Some(step_arr) = raw_report.get("step_artifacts").and_then(|v| v.as_array()) {
            for h in step_arr.iter().filter_map(|v| v.as_str()) {
                if seen_hashes.insert(h.to_string())
                    && let Some(ev) = self.summarize_wire_artifact_for_judge(h, &needles)
                {
                    tier1_wire_evidence.push(ev);
                }
            }
        }
        if let Some(h) = raw_report.get("artifact").and_then(|v| v.as_str())
            && !h.is_empty()
            && seen_hashes.insert(h.to_string())
            && let Some(ev) = self.summarize_wire_artifact_for_judge(h, &needles)
        {
            tier1_wire_evidence.push(ev);
        }

        // #100 Item 2: Unconditionally populate up to 4 deduplicated supporting wire artifacts
        // regardless of `tier1_passed` so multi-endpoint evidence (e.g. `/quiz/search` PII
        // alongside a `/quiz/sources` `HttpReplay`) is ALWAYS visible to the Blind Judge while
        // plain-text Worker notes remain strictly excluded!
        let mut original_wire_artifacts = Vec::new();
        let mut source_hashes: Vec<&String> = Vec::new();
        if let Some(inst) =
            instance_id.and_then(|iid| finding.instances.iter().find(|i| i.id == iid))
        {
            source_hashes.extend(inst.artifact_hashes.iter());
            for fh in &finding.artifact_hashes {
                if !inst.artifact_hashes.contains(fh) {
                    source_hashes.push(fh);
                }
            }
        } else {
            source_hashes.extend(finding.artifact_hashes.iter());
        }
        for h in source_hashes {
            if original_wire_artifacts.len() >= 4 {
                break;
            }
            if !seen_hashes.insert(h.clone()) {
                continue;
            }
            if let Some(ev) = self.summarize_wire_artifact_for_judge(h, &needles) {
                original_wire_artifacts.push(ev);
            }
        }

        let command_poc_audit = (spec_kind == "command_poc").then(|| {
            serde_json::json!({
                "poc_script_source": raw_report.get("poc_script_source"),
                "proxy_wire_exchanges": raw_report.get("proxy_wire_exchanges"),
            })
        });

        let eff_sev = instance_id
            .and_then(|iid| finding.instances.iter().find(|i| i.id == iid))
            .and_then(|i| i.severity_candidate)
            .unwrap_or(finding.severity_candidate);
        let eff_target = instance_id
            .and_then(|iid| finding.instances.iter().find(|i| i.id == iid))
            .map(|i| i.location.clone())
            .unwrap_or_else(|| finding.target.clone());

        let origin_fault_baselines =
            self.collect_origin_fault_baselines_for_judge(finding, target_spec, &eff_target);

        BlindJudgePacket {
            finding_id: finding.id.clone(),
            instance_id: instance_id.map(ToOwned::to_owned),
            class: finding.class,
            severity_candidate: eff_sev,
            target: eff_target,
            spec_kind,
            tier1_passed,
            tier1_summary: clip_str_utf8(tier1_summary, 800),
            role_identity_anchors: self.build_sanitized_role_identity_anchors(),
            tier1_wire_evidence,
            original_wire_artifacts,
            command_poc_audit,
            origin_fault_baselines,
        }
    }

    fn collect_origin_fault_baselines_for_judge(
        &self,
        finding: &holmes_kernel::Finding,
        target_spec: &VerificationSpec,
        eff_target: &str,
    ) -> Vec<serde_json::Value> {
        let Ok(st) = self.store.read_arc() else {
            return Vec::new();
        };
        let mut origins: BTreeSet<String> = holmes_kernel::extract_finding_origins(finding);
        if let Some(o) = holmes_kernel::normalize_web_origin_url(eff_target) {
            origins.insert(o);
        }
        match target_spec {
            VerificationSpec::HttpReplay { url, .. } => {
                if let Some(o) = holmes_kernel::normalize_web_origin_url(url) {
                    origins.insert(o);
                }
            }
            VerificationSpec::HttpSequence { steps } => {
                for s in steps {
                    if let Some(o) = holmes_kernel::normalize_web_origin_url(&s.url) {
                        origins.insert(o);
                    }
                }
            }
            VerificationSpec::BrowserCheck { start_url, .. } => {
                if let Some(o) = holmes_kernel::normalize_web_origin_url(start_url) {
                    origins.insert(o);
                }
            }
            _ => {}
        }
        let mut out = Vec::new();
        for origin in origins {
            let sigs = st
                .origin_fault_baselines
                .get(&origin)
                .cloned()
                .unwrap_or_default();
            let distinct_5xx_paths = st
                .endpoints
                .values()
                .filter(|node| {
                    node.origin == origin
                        && node.methods.values().any(|mc| {
                            mc.vectors.values().any(|vc| {
                                vc.roles.values().any(|ro| {
                                    matches!(
                                        ro.signal,
                                        EndpointSignal::Soft500 | EndpointSignal::ServerError
                                    )
                                })
                            })
                        })
                })
                .count();
            if !sigs.is_empty() || distinct_5xx_paths > 0 {
                out.push(serde_json::json!({
                    "origin": origin,
                    "signatures": sigs,
                    "distinct_5xx_paths": distinct_5xx_paths,
                }));
            }
        }
        out
    }
}

fn is_origin_baseline_guarded_class(class: holmes_kernel::FindingClass) -> bool {
    matches!(
        class,
        holmes_kernel::FindingClass::BrokenAccessControl
            | holmes_kernel::FindingClass::PrivilegeEscalation
            | holmes_kernel::FindingClass::AuthenticationBypass
            | holmes_kernel::FindingClass::SensitiveDataExposure
            | holmes_kernel::FindingClass::Injection
            | holmes_kernel::FindingClass::ServerSideRequestForgery
            | holmes_kernel::FindingClass::BusinessLogicFlaw
    )
}

fn match_origin_fault_baseline<'a>(
    state: &'a CaseState,
    url_str: &str,
    status: u16,
    body_len: usize,
    body_text: &str,
) -> Option<&'a holmes_kernel::OriginFaultSignature> {
    let norm_origin = holmes_kernel::normalize_web_origin_url(url_str)?;
    if !state.matches_origin_fault_baseline(&norm_origin, status, body_len as u64) {
        return None;
    }
    let sigs = state.origin_fault_baselines.get(&norm_origin)?;
    sigs.iter().find(|sig| {
        if sig.status != status || (sig.body_len != 0 && sig.body_len != body_len as u64) {
            return false;
        }
        let fp = sig.body_fingerprint.trim();
        if !fp.is_empty() && !fp.starts_with("auto:") && !fp.starts_with("calibrated:") {
            return body_text.contains(fp);
        }
        true
    })
}

fn clip_str_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &raw[..end])
}

pub(crate) fn response_headers_contain(headers: &BTreeMap<String, String>, needle: &str) -> bool {
    let trimmed = needle.trim();
    if trimmed.is_empty() {
        return true;
    }
    let needle_lc = trimmed.to_ascii_lowercase();
    for (k, v) in headers {
        let k_lc = k.to_ascii_lowercase();
        for line in v.lines() {
            let formatted = format!("{k_lc}: {}", line.to_ascii_lowercase());
            if formatted.contains(&needle_lc) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn interpolate_sequence_vars(
    raw: &str,
    vars: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            return Err("unclosed_placeholder".into());
        };
        let key = after[..close].trim();
        let Some(val) = vars.get(key) else {
            return Err(key.to_string());
        };
        out.push_str(val);
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn extract_json_scalar_by_pointer(val: &serde_json::Value, raw_ptr: &str) -> Option<String> {
    let trimmed = raw_ptr.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ptr = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let target = val.pointer(&ptr)?;
    match target {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn decode_b64url_bytes(segment: &str) -> Option<Vec<u8>> {
    if segment.len() > 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(segment.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in segment.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn hmac_sha256_empty_key(msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut inner = Sha256::new();
    inner.update([0x36u8; 64]);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update([0x5cu8; 64]);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn detect_unkeyed_or_empty_secret_jwt(raw: &str) -> (bool, bool) {
    let mut alg_none = false;
    let mut empty_hs256 = false;
    for tok in raw.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '=' | '"')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && let Some(hdr_bytes) = decode_b64url_bytes(parts[0])
            && let Ok(hdr_json) = serde_json::from_slice::<serde_json::Value>(&hdr_bytes)
        {
            let alg = hdr_json
                .get("alg")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if alg.eq_ignore_ascii_case("none") || parts[2].is_empty() {
                alg_none = true;
            } else if alg.eq_ignore_ascii_case("HS256")
                && let Some(sig_bytes) = decode_b64url_bytes(parts[2])
            {
                let signing_input = format!("{}.{}", parts[0], parts[1]);
                if sig_bytes.as_slice() == hmac_sha256_empty_key(signing_input.as_bytes()) {
                    empty_hs256 = true;
                }
            }
        }
    }
    (alg_none, empty_hs256)
}

fn extract_jwt_identity_claims(raw: &str, out: &mut BTreeSet<String>) {
    for tok in raw.split(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '=' | '"')) {
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3
            && parts[0].starts_with("eyJ")
            && let Some(decoded) = decode_b64url_bytes(parts[1])
            && let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&decoded)
            && let Some(obj) = claims.as_object()
        {
            for claim_key in [
                "sub",
                "id",
                "userId",
                "user_id",
                "orgId",
                "org_id",
                "tenantId",
                "tenant_id",
                "email",
                "username",
                "role",
            ] {
                if out.len() >= 12 {
                    break;
                }
                if let Some(val) = obj.get(claim_key) {
                    let rendered = match val {
                        serde_json::Value::String(s) if !s.trim().is_empty() => {
                            Some(clip_str_utf8(s.trim(), 96))
                        }
                        serde_json::Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    };
                    if let Some(r) = rendered {
                        out.insert(format!("{claim_key}={r}"));
                    }
                }
            }
        }
    }
}

/// Spawn an ephemeral loopback HTTP proxy wrapping `egress_proxy_url` that injects `extra_headers`
/// ONLY onto plaintext HTTP requests targeting `target_url`'s exact `(host, port)`, while forwarding
/// all cross-origin and `CONNECT` traffic untouched through `EgressProxy` (`#88`).
#[allow(dead_code)]
pub(crate) async fn spawn_ephemeral_origin_header_proxy(
    target_url: &Url,
    extra_headers: BTreeMap<String, String>,
    egress_proxy_url: &str,
) -> std::io::Result<(String, tokio::task::JoinHandle<()>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream_parsed = Url::parse(egress_proxy_url)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let upstream_addr = format!(
        "{}:{}",
        upstream_parsed.host_str().unwrap_or("127.0.0.1"),
        upstream_parsed.port().unwrap_or(8080)
    );
    let target_host = target_url.host_str().unwrap_or("").to_ascii_lowercase();
    let target_port = target_url.port_or_known_default();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let listen_addr = listener.local_addr()?;
    let proxy_url = format!("http://127.0.0.1:{}", listen_addr.port());

    let handle = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let upstream_addr = upstream_addr.clone();
            let target_host = target_host.clone();
            let extra = extra_headers.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    if buf.len() > 64 * 1024 {
                        return;
                    }
                    let Ok(n) = client.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };

                let Ok(mut upstream) = tokio::net::TcpStream::connect(&upstream_addr).await else {
                    return;
                };

                let head_str = String::from_utf8_lossy(&buf[..header_end - 4]);
                let mut lines = head_str.split("\r\n");
                let first_line = lines.next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let req_target = parts.next().unwrap_or("");

                let matches_origin = !method.eq_ignore_ascii_case("CONNECT")
                    && Url::parse(req_target).ok().is_some_and(|u| {
                        u.scheme() == "http"
                            && u.host_str()
                                .is_some_and(|h| h.eq_ignore_ascii_case(&target_host))
                            && u.port_or_known_default() == target_port
                    });

                if matches_origin {
                    let existing_lc: HashSet<String> =
                        extra.keys().map(|k| k.to_ascii_lowercase()).collect();
                    let mut rewritten = String::with_capacity(head_str.len() + 256);
                    rewritten.push_str(first_line);
                    rewritten.push_str("\r\n");
                    for hdr_line in lines {
                        if let Some((hk, _)) = hdr_line.split_once(':')
                            && existing_lc.contains(&hk.trim().to_ascii_lowercase())
                        {
                            continue;
                        }
                        rewritten.push_str(hdr_line);
                        rewritten.push_str("\r\n");
                    }
                    for (ek, ev) in &extra {
                        rewritten.push_str(ek);
                        rewritten.push_str(": ");
                        rewritten.push_str(ev);
                        rewritten.push_str("\r\n");
                    }
                    rewritten.push_str("\r\n");
                    if upstream.write_all(rewritten.as_bytes()).await.is_err() {
                        return;
                    }
                    if header_end < buf.len()
                        && upstream.write_all(&buf[header_end..]).await.is_err()
                    {
                        return;
                    }
                } else if upstream.write_all(&buf).await.is_err() {
                    return;
                }

                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    Ok((proxy_url, handle))
}

#[allow(dead_code)]
pub(crate) fn write_ephemeral_mv3_header_extension(
    profile_dir: &Path,
    target_url: &Url,
    extra_headers: &BTreeMap<String, String>,
) -> std::io::Result<std::path::PathBuf> {
    let ext_dir = profile_dir.join("holmes_auth_ext");
    fs::create_dir_all(&ext_dir)?;
    let host = target_url.host_str().unwrap_or("");
    let origin_pattern = match target_url.port() {
        Some(p) => format!("{}://{host}:{p}/*", target_url.scheme()),
        None => format!("{}://{host}/*", target_url.scheme()),
    };
    let manifest = serde_json::json!({
        "manifest_version": 3,
        "name": "Holmes Verifier Auth Scope",
        "version": "1.0",
        "permissions": ["declarativeNetRequest"],
        "host_permissions": [origin_pattern],
        "declarative_net_request": {
            "rule_resources": [{
                "id": "auth_rules",
                "enabled": true,
                "path": "rules.json"
            }]
        }
    });
    let req_headers: Vec<serde_json::Value> = extra_headers
        .iter()
        .map(|(k, v)| {
            serde_json::json!({
                "header": k,
                "operation": "set",
                "value": v
            })
        })
        .collect();
    let url_filter = match target_url.port() {
        Some(p) => format!("{}://{host}:{p}/", target_url.scheme()),
        None => format!("{}://{host}/", target_url.scheme()),
    };
    let rules = serde_json::json!([{
        "id": 1,
        "priority": 1,
        "action": {
            "type": "modifyHeaders",
            "requestHeaders": req_headers
        },
        "condition": {
            "urlFilter": url_filter,
            "resourceTypes": ["main_frame", "sub_frame", "xmlhttprequest", "other"]
        }
    }]);
    fs::write(
        ext_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    fs::write(
        ext_dir.join("rules.json"),
        serde_json::to_vec_pretty(&rules)?,
    )?;
    Ok(ext_dir)
}

pub(crate) fn extract_verification_needles(target_spec: &VerificationSpec) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_clean = |opt: Option<&str>| {
        if let Some(s) = opt.map(str::trim).filter(|s| !s.is_empty())
            && !out.iter().any(|existing: &String| existing == s)
        {
            out.push(s.to_string());
        }
    };
    match target_spec {
        VerificationSpec::HttpReplay {
            expect_body_contains,
            expect_header_contains,
            ..
        } => {
            push_clean(expect_body_contains.as_deref());
            push_clean(expect_header_contains.as_deref());
        }
        VerificationSpec::HttpSequence { steps } => {
            for step in steps {
                push_clean(step.expect_body_contains.as_deref());
                push_clean(step.expect_header_contains.as_deref());
            }
        }
        VerificationSpec::CommandPoC {
            expect_stdout_contains,
            expect_stderr_contains,
            ..
        } => {
            push_clean(expect_stdout_contains.as_deref());
            push_clean(expect_stderr_contains.as_deref());
        }
        VerificationSpec::BrowserCheck {
            expect_dom_or_cookie,
            expect_cookie_contains,
            expect_dialog_contains,
            ..
        } => {
            push_clean(Some(expect_dom_or_cookie.as_str()));
            push_clean(expect_cookie_contains.as_deref());
            push_clean(expect_dialog_contains.as_deref());
        }
        VerificationSpec::CrashTrace {
            expected_signal_or_sanitizer,
            ..
        } => {
            push_clean(Some(expected_signal_or_sanitizer.as_str()));
        }
        VerificationSpec::StaticCodeProof { .. } => {}
    }
    out
}

fn floor_utf8_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    while pos > 0 && !s.is_char_boundary(pos) {
        pos -= 1;
    }
    pos
}

fn ceil_utf8_boundary(s: &str, idx: usize) -> usize {
    let mut pos = idx.min(s.len());
    while pos < s.len() && !s.is_char_boundary(pos) {
        pos += 1;
    }
    pos
}

fn find_needle_past_offset(
    haystack: &str,
    needle: &str,
    min_offset: usize,
) -> Option<(usize, usize)> {
    if needle.is_empty() || min_offset >= haystack.len() {
        return None;
    }
    let start_pos = ceil_utf8_boundary(haystack, min_offset);
    if start_pos >= haystack.len() {
        return None;
    }
    let sub = &haystack[start_pos..];
    if let Some(rel) = sub.find(needle) {
        let abs = start_pos + rel;
        return Some((abs, abs + needle.len()));
    }
    // Case-insensitive fallback with exact byte-offset mapping back to `haystack`.
    if needle.is_ascii() {
        let n_bytes = needle.as_bytes();
        let h_bytes = sub.as_bytes();
        if n_bytes.len() <= h_bytes.len() {
            for i in 0..=(h_bytes.len() - n_bytes.len()) {
                if h_bytes[i..i + n_bytes.len()].eq_ignore_ascii_case(n_bytes)
                    && sub.is_char_boundary(i)
                    && sub.is_char_boundary(i + n_bytes.len())
                {
                    let abs = start_pos + i;
                    return Some((abs, abs + n_bytes.len()));
                }
            }
        }
        return None;
    }
    let needle_lc = needle.to_lowercase();
    let mut lc_buf = String::with_capacity(sub.len());
    let mut lc_to_orig: Vec<(usize, usize)> = Vec::new();
    for (orig_rel, ch) in sub.char_indices() {
        let orig_end = orig_rel + ch.len_utf8();
        for lc_ch in ch.to_lowercase() {
            let lc_len = lc_ch.len_utf8();
            lc_buf.push(lc_ch);
            for _ in 0..lc_len {
                lc_to_orig.push((orig_rel, orig_end));
            }
        }
    }
    if let Some(lc_pos) = lc_buf.find(&needle_lc) {
        let lc_end = lc_pos + needle_lc.len();
        if lc_end > 0
            && let (Some(&(orig_s, _)), Some(&(_, orig_e))) =
                (lc_to_orig.get(lc_pos), lc_to_orig.get(lc_end - 1))
        {
            return Some((start_pos + orig_s, start_pos + orig_e));
        }
    }
    None
}

/// Needle-centered UTF-8 evidence body slicer for the Tier-2 Blind Judge (`#100` Item 2):
/// - Bodies `<= 3600` bytes are returned verbatim.
/// - Larger bodies keep the head prefix (`max_head` UTF-8 safe bytes, default `1600`) AND up to
///   `3` `±900B` match windows for assertion needles occurring past byte `1400` (or a `800B`
///   `[TAIL]` window when no needle matches past `1400`).
pub(crate) fn slice_evidence_body_with_needles(
    s: &str,
    max_head: usize,
    needles: &[String],
) -> String {
    let total_len = s.len();
    if total_len <= 3600 {
        return s.to_string();
    }
    let head_end = floor_utf8_boundary(s, max_head);
    let mut out = String::with_capacity(max_head + 6000);
    out.push_str(&s[..head_end]);

    let mut windows: Vec<(usize, usize)> = Vec::new();
    for needle in needles {
        if windows.len() >= 3 {
            break;
        }
        let n = needle.trim();
        if n.is_empty() {
            continue;
        }
        if let Some((m_start, m_end)) = find_needle_past_offset(s, n, 1400) {
            let win_start = floor_utf8_boundary(s, m_start.saturating_sub(900));
            let win_end = ceil_utf8_boundary(s, (m_end + 900).min(total_len));
            if windows
                .iter()
                .any(|&(es, ee)| win_start >= es && win_end <= ee)
            {
                continue;
            }
            windows.push((win_start, win_end));
        }
    }

    if !windows.is_empty() {
        for (win_start, win_end) in windows {
            out.push_str(&format!(
                "\n\n--- [MATCH WINDOW @ byte offset {win_start}..{win_end} of {total_len}] ---\n{}",
                &s[win_start..win_end]
            ));
        }
    } else {
        let tail_start = floor_utf8_boundary(s, total_len.saturating_sub(800)).max(head_end);
        if tail_start < total_len {
            out.push_str(&format!(
                "\n\n--- [TAIL @ byte offset {tail_start}..{total_len} of {total_len}] ---\n{}",
                &s[tail_start..]
            ));
        }
    }
    out
}

pub fn is_account_destruction_endpoint(path: &str) -> bool {
    let norm = holmes_kernel::model::normalize_rule_path(path).to_ascii_lowercase();
    [
        "delete-account",
        "delete_account",
        "close-account",
        "close_account",
        "cancel-account",
        "destroy-account",
        "destroy_account",
        "deactivate-account",
        "purge-account",
        "remove-account",
        "unregister",
        "destroy-org",
        "destroy_org",
        "delete-org",
        "delete_org",
        "destroy-tenant",
        "destroy_tenant",
        "delete-tenant",
        "delete_tenant",
        "drop-database",
        "factory-reset",
        "wipe-account",
        "/account/delete",
        "/account/destroy",
        "/account/close",
        "/org/destroy",
        "/org/delete",
        "/tenant/destroy",
        "/tenant/delete",
    ]
    .iter()
    .any(|kw| norm.contains(kw))
}

fn is_auth_issuance_endpoint(path: &str) -> bool {
    let norm = holmes_kernel::model::normalize_rule_path(path).to_ascii_lowercase();
    for raw_seg in norm.split('/').filter(|s| !s.is_empty()) {
        let seg = raw_seg
            .rsplit_once('.')
            .map(|(stem, _)| stem)
            .unwrap_or(raw_seg);
        if matches!(
            seg,
            "login"
                | "signin"
                | "sign-in"
                | "sign_in"
                | "auth"
                | "authenticate"
                | "token"
                | "tokens"
                | "accesstoken"
                | "access_token"
                | "access-token"
                | "oauth"
                | "oauth2"
                | "session"
                | "sessions"
                | "jwt"
                | "sso"
                | "cas"
                | "saml"
                | "callback"
        ) || seg.ends_with("login")
            || seg.ends_with("signin")
            || seg.ends_with("accesstoken")
        {
            return true;
        }
    }
    false
}

fn extract_auth_cookies_for_vault(set_cookies: &[String], is_mutating_method: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw in set_cookies {
        let mut parts = raw.split(';');
        let Some(first_pair) = parts.next().map(str::trim) else {
            continue;
        };
        let Some((name_raw, val_raw)) = first_pair.split_once('=') else {
            continue;
        };
        let name = name_raw.trim();
        let val = val_raw.trim().trim_matches('"');
        if name.is_empty()
            || val.len() < 4
            || matches!(
                val.to_ascii_lowercase().as_str(),
                "deleted" | "null" | "none" | "false" | "0" | "expired" | "empty"
            )
            || crate::vault::is_masked_secret_placeholder(val)
        {
            continue;
        }
        let lc = name.to_ascii_lowercase();
        if [
            "csrf",
            "xsrf",
            "_ga",
            "_gid",
            "locale",
            "lang",
            "theme",
            "pref",
            "anon",
            "guest",
            "visitor",
            "track",
            "uuid",
            "device",
            "trace",
            "captcha",
            "remember_username",
        ]
        .iter()
        .any(|noise| lc.contains(noise))
        {
            continue;
        }
        let is_jwt = crate::telemetry::is_genuine_auth_jwt(val);
        // Reject Flask `itsdangerous` `eyJ...` signed CSRF blobs that are not genuine auth JWTs.
        if val.starts_with("eyJ") && !is_jwt {
            continue;
        }
        let has_httponly = parts.any(|attr| attr.trim().eq_ignore_ascii_case("httponly"));
        let has_auth_name = [
            "sess", "sid", "token", "jwt", "sso", "auth", "ticket", "cred", "login", "user", "key",
        ]
        .iter()
        .any(|kw| lc.contains(kw));
        if is_jwt || has_auth_name || (is_mutating_method && has_httponly && val.len() >= 12) {
            let pair = format!("{name}={val}");
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
    }
    out
}

fn sanitize_auto_session_hint(raw: &str) -> Option<String> {
    let local = raw.trim().split('@').next().unwrap_or("").trim();
    let cleaned: String = local
        .chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() {
                Some(c.to_ascii_lowercase())
            } else if matches!(c, '_' | '-') {
                Some(c)
            } else {
                None
            }
        })
        .take(20)
        .collect();
    let trimmed = cleaned.trim_matches(['_', '-']).to_string();
    (!trimmed.is_empty() && !holmes_kernel::is_synthetic_role(&trimmed)).then_some(trimmed)
}

fn extract_req_login_user_hint(req_body: Option<&str>) -> Option<String> {
    let raw = req_body?.trim();
    if raw.starts_with('{')
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw)
    {
        for key in ["username", "user", "email", "account", "login", "role"] {
            if let Some(val) = map.get(key).and_then(serde_json::Value::as_str)
                && let Some(h) = sanitize_auto_session_hint(val)
            {
                return Some(h);
            }
        }
    }
    None
}

fn extract_json_auth_token_and_hint(resp_body: &str) -> (Option<String>, Option<String>) {
    let trimmed = resp_body.trim();
    if !trimmed.starts_with('{') || trimmed.len() > 256 * 1024 {
        return (None, None);
    }
    let Ok(root) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return (None, None);
    };

    fn walk(
        val: &serde_json::Value,
        depth: usize,
        found_tok: &mut Option<String>,
        found_hint: &mut Option<String>,
    ) {
        if depth > 3 {
            return;
        }
        let Some(map) = val.as_object() else {
            return;
        };
        for (k, v) in map {
            let kl = k.trim().to_ascii_lowercase().replace('-', "_");
            if found_tok.is_none()
                && matches!(
                    kl.as_str(),
                    "access_token"
                        | "accesstoken"
                        | "token"
                        | "jwt"
                        | "id_token"
                        | "idtoken"
                        | "auth_token"
                        | "authtoken"
                        | "bearer_token"
                        | "bearer"
                        | "session_token"
                )
                && let Some(raw_s) = v.as_str()
            {
                let clean = raw_s
                    .trim()
                    .strip_prefix("Bearer ")
                    .or_else(|| raw_s.trim().strip_prefix("bearer "))
                    .unwrap_or(raw_s.trim())
                    .trim();
                let lc_val = clean.to_ascii_lowercase();
                if clean.len() >= 8
                    && clean.len() <= 4096
                    && !clean.chars().any(char::is_whitespace)
                    && !crate::vault::is_masked_secret_placeholder(clean)
                    && !matches!(
                        lc_val.as_str(),
                        "undefined" | "null" | "none" | "false" | "true"
                    )
                {
                    *found_tok = Some(clean.to_string());
                }
            }
            if found_hint.is_none()
                && matches!(kl.as_str(), "role" | "username" | "user" | "account")
                && let Some(s) = v.as_str()
                && let Some(h) = sanitize_auto_session_hint(s)
            {
                *found_hint = Some(h);
            }
        }
        for container in [
            "data", "result", "payload", "auth", "session", "tokens", "user",
        ] {
            if let Some(sub) = map.get(container)
                && sub.is_object()
            {
                walk(sub, depth + 1, found_tok, found_hint);
            }
        }
    }

    let mut tok = None;
    let mut hint = None;
    walk(&root, 0, &mut tok, &mut hint);
    (tok, hint)
}

fn harvest_js_bundle_internal_urls(origin: &str, js_text: &str, candidates: &mut BTreeSet<String>) {
    if candidates.len() >= 64 {
        return;
    }
    let origin_hp = Url::parse(origin).ok().map(|u| {
        (
            u.host_str().unwrap_or("").to_ascii_lowercase(),
            u.port_or_known_default(),
        )
    });
    let slice = &js_text[..js_text.floor_char_boundary(js_text.len().min(512 * 1024))];
    for prefix in ["http://", "https://"] {
        let mut search_from = 0usize;
        while let Some(rel) = slice[search_from..].find(prefix) {
            if candidates.len() >= 64 {
                return;
            }
            let start = search_from + rel;
            let rest = &slice[start..];
            let end_offset = rest
                .find(|c: char| {
                    c.is_whitespace()
                        || c.is_control()
                        || matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | '<' | '>' | ';')
                })
                .unwrap_or(rest.len())
                .min(256);
            let url_cand = rest[..end_offset].trim_end_matches([',', '.']);
            if let Ok(u) = Url::parse(url_cand)
                && let Some(h) = u.host_str()
            {
                let same_origin = origin_hp.as_ref().is_some_and(|(oh, op)| {
                    oh.eq_ignore_ascii_case(h) && *op == u.port_or_known_default()
                });
                let h_clean = h.trim_matches(['[', ']']).to_ascii_lowercase();
                let is_internal = h_clean == "localhost"
                    || h_clean.ends_with(".localhost")
                    || h_clean.ends_with(".internal")
                    || h_clean.ends_with(".local")
                    || h_clean.ends_with(".svc")
                    || h_clean.ends_with(".cluster.local")
                    || h_clean.ends_with(".intranet")
                    || h_clean.ends_with(".corp")
                    || h_clean.ends_with(".lan")
                    || h_clean.parse::<IpAddr>().is_ok_and(|ip| match ip {
                        IpAddr::V4(v4) => {
                            v4.is_loopback()
                                || v4.is_private()
                                || v4.is_link_local()
                                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
                        }
                        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
                    });
                if !same_origin && is_internal {
                    candidates.insert(url_cand.to_string());
                }
            }
            search_from = start + prefix.len();
        }
    }
}
