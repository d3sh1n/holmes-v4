//! Unified `RuntimeBroker`: the single execution gateway used by `holmes-agent`
//! and `holmes-server`. Automatically captures immutable BLAKE3 artifacts,
//! enforces Risk Gate #1 (`BoundaryPolicy` + `ApprovalHub`), serializes
//! stateful target slots, enforces per-host rate limits, supports Gen-4 tool
//! crystallization, and runs multi-domain Truth Gate #2 verifications.

pub mod browser_slots;
pub mod http_client;
pub mod operators;
pub mod passive_harvest;
pub mod risk_gate;
pub mod upstream_proxy;
pub mod verifier;
pub mod workspace_fs;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, ApprovalDecision, CaseState, CaseStore, EndpointSignal, RiskActionClass, SandboxMode,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use url::Url;

use crate::approval::ApprovalHub;
use crate::proxy::EgressProxy;
use crate::sandbox::LocalWorkspaceSandbox;
use crate::web_fetch::CachedWebFetch;
use crate::web_intel::{IntelGuard, IntelGuardCacheKey};
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

pub use http_client::endpoint_role;
#[cfg(test)]
pub(crate) use http_client::is_safe_cross_origin_redirect_header;
pub(crate) use http_client::{detect_binary_response, read_bounded_response_body};
#[cfg(test)]
pub(crate) use risk_gate::verifier_command_action_class;
pub(crate) use risk_gate::{
    check_sms_flood_guard, commit_sms_dispatch, is_case_not_runnable_error,
    load_persisted_sms_dispatches, operator_ban_error, pending_chat_hold_error,
    resolve_and_validate_target_addrs_with_proxy,
};
pub use risk_gate::{
    classify_http_action, classify_non_operator_command, is_account_destruction_endpoint,
    is_forbidden_non_public_ip, max_risk_action_class, reclassify_shell_action_class,
    try_split_readonly_offline_argv,
};
pub use verifier::{
    JwtCryptoFacts, detect_unkeyed_or_empty_secret_jwt, extract_jwt_identity_claims,
    inspect_credential_header_crypto_facts,
};
#[cfg(test)]
pub(crate) use verifier::{
    spawn_ephemeral_origin_header_proxy, write_ephemeral_mv3_header_extension,
};
pub use workspace_fs::normalize_workspace_rel_path;

pub(crate) const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const MAX_READ_BYTES: usize = 512 * 1024;
pub(crate) const MAX_HTTP_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
/// Bounded streaming capture allowance for `GET *.js`/`*.mjs` frontend bundles so modern
/// Webpack/Next.js dev bundles (where `node_modules/` precedes app modules) are not truncated
/// right before `./pages/` and `./utils/` (`#86`, `#87`, `#89`), while all other HTTP responses stay at 2 MiB.
pub(crate) const MAX_JS_BUNDLE_CAPTURE_BYTES: usize = 5 * 1024 * 1024;
pub(crate) const MAX_SEARCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const MAX_REDIRECT_HOPS: usize = 5;
pub(crate) const MAX_SEARCH_HITS_PER_LINE: usize = 6;
pub(crate) const SEARCH_SNIPPET_RADIUS_CHARS: usize = 120;
/// Requests one `http_batch` call may carry, and how many may be in flight at once.
pub const MAX_HTTP_BATCH_ITEMS: usize = 64;
pub const MAX_HTTP_BATCH_CONCURRENCY: usize = 8;
/// Receipt lines one script execution may contribute to the endpoint ledger.
pub(crate) const MAX_SCRIPT_RECEIPTS_PER_EXEC: usize = 500;
/// Bytes of one script's receipt file read per harvest.
pub(crate) const MAX_SCRIPT_RECEIPT_BYTES: u64 = 1024 * 1024;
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

/// Physical verification signature $\sigma_{\text{phys}}$ (`v4.2` Stage 4) bounding redundant
/// `BlindJudge` LLM calls across N sibling endpoints returning the same structural response shape.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PhysicalVerifySig {
    pub origin: String,
    pub class: holmes_kernel::FindingClass,
    pub status: u16,
    pub skeleton_hash: String,
    pub oracle_sig: String,
}

#[derive(Clone, Debug)]
pub(crate) struct SigmaJudgeEntry {
    pub finding_id: String,
    pub path_template: String,
    pub verdict: BlindJudgeVerdict,
    pub judge_model: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SigmaJudgeState {
    pub distinct_judged_findings: BTreeSet<String>,
    pub entries: Vec<SigmaJudgeEntry>,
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
    blind_judge_sigma_ledger:
        Arc<Mutex<HashMap<PhysicalVerifySig, Arc<tokio::sync::Mutex<SigmaJudgeState>>>>>,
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

pub type SharedGlobalProxy = Arc<std::sync::RwLock<Option<holmes_kernel::UpstreamProxyConfig>>>;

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
            blind_judge_sigma_ledger: Arc::new(Mutex::new(HashMap::new())),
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
        if let Some(hold) = state.policy.held_by(host, parsed.path()) {
            return Err(pending_chat_hold_error(hold));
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

    pub(crate) async fn proxy_full_info(&self) -> Option<(String, u16, Option<String>)> {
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
}
