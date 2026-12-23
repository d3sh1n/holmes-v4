//! Unified `RuntimeBroker`: the single execution gateway used by `holmes-agent`
//! and `holmes-server`. Automatically captures immutable BLAKE3 artifacts,
//! enforces Risk Gate #1 (`BoundaryPolicy` + `ApprovalHub`), serializes
//! stateful target slots, enforces per-host rate limits, supports Gen-4 tool
//! crystallization, and runs multi-domain Truth Gate #2 verifications.

pub mod ambient_wire;
pub mod browser_slots;
pub mod concurrency_cohort;
pub mod ephemeral_poc;
pub mod http_client;
pub mod operators;
pub mod passive_harvest;
pub mod perimeter_reflex;
pub mod raw_race_transport;
pub mod recon_archive;
pub mod risk_gate;
pub mod upstream_proxy;
pub mod verifier;
pub mod wire_plan;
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

pub use concurrency_cohort::{
    HttpCohortOptions, HttpCohortResponse, HttpCohortTelemetry, MAX_CONCURRENCY_COHORT_STREAMS,
    MAX_WORKER_MUTATING_COHORT_STREAMS,
};
pub use ephemeral_poc::{
    DEFAULT_EPHEMERAL_POC_TTL, EphemeralPocGrant, EphemeralPocRegistry, MAX_EPHEMERAL_POC_BYTES,
    validate_browser_navigation_url_zero_trust,
};
#[cfg(test)]
pub(crate) use http_client::is_safe_cross_origin_redirect_header;
pub use http_client::{
    RAW_WIRE_BYTES_B64_PREFIX, encode_multipart_form_data_raw, endpoint_role,
    non_auth_request_headers_map, strict_physical_envelope_calibration,
};
pub(crate) use http_client::{detect_binary_response, read_bounded_response_body};
pub use recon_archive::{
    MAX_SHADOW_RECON_HARVEST_BYTES, RECON_ARCHIVE_MAX_SHARDS, RECON_ARCHIVE_SHARD_MAX_BYTES,
};
#[cfg(test)]
pub(crate) use risk_gate::verifier_command_action_class;
pub(crate) use risk_gate::{
    check_sms_flood_guard, commit_sms_dispatch, load_persisted_sms_dispatches, operator_ban_error,
    pending_chat_hold_error, resolve_and_validate_target_addrs_with_proxy,
};
pub use risk_gate::{
    classify_http_action, classify_non_operator_command, is_account_destruction_endpoint,
    is_forbidden_non_public_ip, max_risk_action_class, reclassify_shell_action_class,
    try_split_readonly_offline_argv,
};
pub use verifier::{
    JwtCryptoFacts, MINIMAL_VALID_1X1_PNG_BASE64, detect_unkeyed_or_empty_secret_jwt,
    expand_run_scoped_macros_in_multipart_parts, extract_jwt_identity_claims,
    generate_fresh_public_test_ipv4, inspect_credential_header_crypto_facts,
};
#[cfg(test)]
pub(crate) use verifier::{
    spawn_ephemeral_origin_header_proxy, write_ephemeral_mv3_header_extension,
};
pub use wire_plan::WirePlanRunOutcome;
pub use workspace_fs::normalize_workspace_rel_path;

tokio::task_local! {
    static ACTIVE_ATTEMPT_ID: String;
}

/// Bind `attempt_id` onto the current async task scope so every `ExecutionRecord` and
/// `EndpointObservation` recorded inside `fut` is automatically attributed (`WP2`, zero LLM spoofing).
pub async fn with_active_attempt_id<F: std::future::Future>(
    attempt_id: String,
    fut: F,
) -> F::Output {
    ACTIVE_ATTEMPT_ID.scope(attempt_id, fut).await
}

/// Read the active `attempt_id` bound via [`with_active_attempt_id`], returning `None` if unset or blank.
pub fn current_active_attempt_id() -> Option<String> {
    ACTIVE_ATTEMPT_ID
        .try_with(|id| {
            let trimmed = id.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .ok()
        .flatten()
}

/// Pure `CaseState` fallback for out-of-task attribution (e.g. `EgressProxy` traffic from a
/// `shell_exec` subprocess over `HOLMES_PROXY`): resolves `intent_id -> active_attempt_id`, or if
/// `intent_id` is `None` and exactly one `Claimed` intent has an `active_attempt_id`, returns it
/// (`None` when ambiguous).
pub fn resolve_effective_attempt_id_in_state(
    state: &CaseState,
    intent_id: Option<&str>,
) -> Option<String> {
    if let Some(iid) = intent_id.map(str::trim).filter(|s| !s.is_empty()) {
        return state
            .intents
            .get(iid)
            .and_then(|i| i.active_attempt_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }
    let mut unique_claimed: Option<&str> = None;
    for intent in state.intents.values() {
        if intent.status == holmes_kernel::IntentStatus::Claimed
            && let Some(aid) = intent
                .active_attempt_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            match unique_claimed {
                None => unique_claimed = Some(aid),
                Some(prev) if prev == aid => {}
                Some(_) => return None,
            }
        }
    }
    unique_claimed.map(ToOwned::to_owned)
}

pub(crate) const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);
/// Default desktop Chromium User-Agent applied across raw HTTP, preflight canary, race transport,
/// and Verifier requests unless overridden by explicit caller `User-Agent`, `OriginTransportProfile`,
/// or pinned `BrowserSlot` session affinity (`v4.6.1` `VC3`).
pub const DEFAULT_BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub(crate) const MAX_READ_BYTES: usize = 512 * 1024;
/// Maximum byte span `fs_read_with_options` may inspect for windowed `byte_offset` / `around_match`
/// reads (`5 MiB`, matching `MAX_JS_BUNDLE_CAPTURE_BYTES`).
pub const MAX_WINDOWED_READ_BYTES: usize = 5 * 1024 * 1024;
/// Maximum character span returned in a single windowed/auto-sliced `fs_read_with_options` call
/// (`9,200` chars, leaving ~2,800 chars headroom for JSON envelope & quote escaping below `12,000`).
pub const DEFAULT_FS_READ_WINDOW_CHARS: usize = 9_200;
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
    /// Lowercase header names suppressed from automatic injection by `AmbientWirePipeline`
    /// (used by `Verifier` negative controls and `E7.4` reflex probes to avoid backfilling tested headers).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub suppress_ambient_headers: BTreeSet<String>,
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

/// Options for `RuntimeBroker::fs_read_with_options` (`5 MiB` windowed & match-centered reading).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FsReadOptions {
    pub start_line: Option<usize>,
    pub end_line: Option<usize>,
    pub byte_offset: Option<usize>,
    pub max_chars: Option<usize>,
    pub around_match: Option<String>,
    /// Optional calling actor ID used to track per-actor recent repo reads for `v4.6.8`
    /// automatic `application/vnd.holmes.code-slice+json` artifact materialization.
    pub actor_id: Option<String>,
}

/// Cumulative micro-peek accumulator for `v4.6.8` white-box read-depth gating.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct WhiteboxPartialRead {
    pub cumulative_bytes: usize,
    pub cumulative_lines: usize,
    pub total_bytes: usize,
}

/// Recent authorized repository slice read by an actor (`v4.6.8`), used as fallback anchor
/// when auto-materializing `code-slice+json` evidence artifacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentRepoRead {
    pub repo_id: String,
    pub rel_path: String,
    pub start_line: u32,
    pub end_line: u32,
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
    pub body_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_location: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<holmes_kernel::SeverityCandidate>,
    /// `v4.6.4`: When `true` on a static-only verification, marks `VerificationAssurance::StaticConditional`.
    #[serde(default)]
    pub conditional: bool,
}

/// Strictly narrative-blind evidence bundle passed to [`SemanticTruthJudge`] (`#88`).
///
/// Anti-Sycophancy invariant: structurally omits Worker-authored `title`, `summary`,
/// `impact`, `remediation`, `instance.symptom`, and chat history.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlindJudgePacket {
    pub finding_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    pub class: holmes_kernel::FindingClass,
    pub severity_candidate: holmes_kernel::SeverityCandidate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_kind: Option<holmes_kernel::FindingClaimKind>,
    pub target: String,
    pub spec_kind: String,
    pub tier1_passed: bool,
    pub tier1_summary: String,
    /// Desensitized role -> observed identity fingerprints (`userId`, `orgId`, `email`, etc.; NEVER raw tokens).
    #[serde(default)]
    pub role_identity_anchors: BTreeMap<String, BTreeSet<String>>,
    /// Fresh wire exchanges captured during Tier 1 deterministic replay.
    #[serde(default)]
    pub tier1_wire_evidence: Vec<serde_json::Value>,
    /// Original on-wire HTTP/DOM/shell captures cited by the proposal (`finding.artifact_hashes`),
    /// populated when `tier1_passed == false` for single-use / full-table FN rescue triage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub original_wire_artifacts: Vec<serde_json::Value>,
    /// For `CommandPoC`: full PoC script source + `EgressProxy` wire exchanges observed during replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_poc_audit: Option<serde_json::Value>,
    /// Calibrated or auto-clustered uniform fault baselines (`OriginResponseBaseline`, `#94` Item 9)
    /// for the replay origin(s), plus count of distinct `Soft5xx`/`ServerError` paths on each origin.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin_fault_baselines: Vec<serde_json::Value>,
    /// Deterministic Stage-1 witness & sentinel audit (`v4.2.3` `P0.3` / `P2.9`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier1_witness_audit: Option<serde_json::Value>,
    /// Origin-wide authentication transport evidence (`v4.2.3` `P0.4`: cookie vs proven cookie-free header auth).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_auth_transport: Option<serde_json::Value>,
    /// For `StaticCodeProof` (`v4.6.4`): bounded primary + `trace_spans` source slices (sanitized
    /// and tagged), `dataflow_summary` (labeled as unverified claim), `preconditions`, and optional
    /// local `harness` execution evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_code_audit: Option<serde_json::Value>,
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
    pub max_severity: Option<holmes_kernel::SeverityCandidate>,
    pub conditional: bool,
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
    finding_commit_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    blind_judge_semaphore: Arc<tokio::sync::Semaphore>,
    blind_judge_sigma_ledger:
        Arc<Mutex<HashMap<PhysicalVerifySig, Arc<tokio::sync::Mutex<SigmaJudgeState>>>>>,
    http_client: reqwest::Client,
    host_last_req: Arc<Mutex<HashMap<String, Instant>>>,
    slot_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    auth_refresh_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    attempt_fresh_ipv4s: Arc<Mutex<HashMap<String, String>>>,
    session_bus: Arc<crate::session_bus::OriginSessionBus>,
    sms_real_phone_dispatches: Arc<Mutex<HashSet<String>>>,
    dns_overrides: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    osint_circuit_breaker: Arc<Mutex<crate::dns::OsintCircuitBreaker>>,
    traffic_index_lock: Arc<Mutex<()>>,
    fs_write_lock: Arc<Mutex<()>>,
    proxy: Arc<tokio::sync::Mutex<Option<EgressProxy>>>,
    browser_manager: Arc<crate::browser::BrowserManager>,
    ephemeral_poc: Arc<EphemeralPocRegistry>,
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
    /// `WP9` `B2b` Optional persistent causal OOB callback daemon (`<platform_root>/platform/oob/`).
    oob_daemon: Arc<std::sync::RwLock<Option<Arc<crate::oob_daemon::PersistentOobDaemon>>>>,
    /// Shared platform-level global upstream proxy fallback (`<platform_root>/platform/proxy_settings.json`).
    global_proxy: Arc<Mutex<SharedGlobalProxy>>,
    /// Case-wide byte-exact peripheral rejection (`401/403/404/405`) cache invalidated on any
    /// origin state mutation (`2xx/3xx` write/cookie exchange), credential update, or primitive change.
    exact_wire_cache: Arc<Mutex<ExactWireDedupCache>>,
    /// Configurable per-step HTTP timeout (`1..=120` secs, default `30`) for `execute_wire_plan`.
    wire_plan_step_timeout_secs: Arc<std::sync::atomic::AtomicU64>,
    /// `#83` Phase 0.2: disable `trace.jsonl` -> `trace.1.jsonl` overwrite rotation during
    /// `eval-ablation` benchmark runs so long evaluation traces are 100% lossless.
    disable_trace_rotation: Arc<std::sync::atomic::AtomicBool>,
    /// `v4.6.4`: Deduplicated set of repository-relative files inspected via `fs_read` per
    /// `repo_id` (flushed to `<case_dir>/index/whitebox_coverage.json` at intent boundaries,
    /// avoiding `events.jsonl` write amplification).
    pub(crate) whitebox_read_files: Arc<Mutex<BTreeMap<String, BTreeSet<String>>>>,
    /// `v4.6.4`: Timestamps (`unix_millis`) when a previously unread `(repo_id, rel_path)` file
    /// was first read via `fs_read`, used by `StallGuard` to measure per-attempt read progress.
    pub(crate) whitebox_new_read_ts: Arc<Mutex<Vec<u64>>>,
    /// `v4.6.8`: Accumulates micro-peek reads (`<40 lines && <1,200 bytes` on files `>= 2,400 bytes`)
    /// until cumulative read depth crosses threshold, preventing header-only peeks from inflating coverage.
    pub(crate) whitebox_partial_reads: Arc<Mutex<BTreeMap<(String, String), WhiteboxPartialRead>>>,
    /// `v4.6.8`: Ring buffer of recent authorized repo slices read per `actor_id` (and `"*"` fallback),
    /// used to auto-materialize `application/vnd.holmes.code-slice+json` artifacts for whitebox tools.
    pub(crate) recent_repo_reads: Arc<Mutex<HashMap<String, Vec<RecentRepoRead>>>>,
    /// `v4.6.8`: Host sandbox runtime availability snapshot (`python3`, `node`, `php`, `ruby`, `perl`)
    /// probed once from `PATH` at startup with zero child processes.
    host_runtimes: Arc<BTreeMap<String, bool>>,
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
        let persisted_wb_reads = crate::whitebox_seed::load_persisted_read_files(store.directory());
        let discovered_evo =
            holmes_kernel::PlatformEvolutionStore::discover_for_case_dir(store.directory());
        let ephemeral_poc = Arc::new(EphemeralPocRegistry::new());
        let browser_manager = Arc::new(crate::browser::BrowserManager::new(store.clone()));
        browser_manager.set_ephemeral_poc_registry(Arc::clone(&ephemeral_poc));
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
            finding_commit_locks: Arc::new(Mutex::new(HashMap::new())),
            blind_judge_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
            blind_judge_sigma_ledger: Arc::new(Mutex::new(HashMap::new())),
            http_client,
            host_last_req: Arc::new(Mutex::new(HashMap::new())),
            slot_locks: Arc::new(Mutex::new(HashMap::new())),
            auth_refresh_locks: Arc::new(Mutex::new(HashMap::new())),
            attempt_fresh_ipv4s: Arc::new(Mutex::new(HashMap::new())),
            session_bus: Arc::new(crate::session_bus::OriginSessionBus::new()),
            sms_real_phone_dispatches: Arc::new(Mutex::new(persisted_sms)),
            dns_overrides: Arc::new(Mutex::new(HashMap::new())),
            osint_circuit_breaker: Arc::new(Mutex::new(crate::dns::OsintCircuitBreaker::default())),
            traffic_index_lock: Arc::new(Mutex::new(())),
            fs_write_lock: Arc::new(Mutex::new(())),
            proxy: Arc::new(tokio::sync::Mutex::new(None)),
            browser_manager,
            ephemeral_poc,
            semantic_judge: Arc::new(std::sync::RwLock::new(None)),
            approval_timeout: DEFAULT_APPROVAL_TIMEOUT,
            intel_guard_cache: Arc::new(Mutex::new(None)),
            web_fetch_cache: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            intel_inflight: Arc::new(Mutex::new((0, 0))),
            evolution_store: Arc::new(std::sync::RwLock::new(discovered_evo)),
            estate_graph: Arc::new(Mutex::new(None)),
            oob_daemon: Arc::new(std::sync::RwLock::new(None)),
            global_proxy: Arc::new(Mutex::new(Arc::new(std::sync::RwLock::new(None)))),
            exact_wire_cache: Arc::new(Mutex::new(ExactWireDedupCache::default())),
            wire_plan_step_timeout_secs: Arc::new(std::sync::atomic::AtomicU64::new(30)),
            disable_trace_rotation: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            whitebox_read_files: Arc::new(Mutex::new(persisted_wb_reads)),
            whitebox_new_read_ts: Arc::new(Mutex::new(Vec::new())),
            whitebox_partial_reads: Arc::new(Mutex::new(BTreeMap::new())),
            recent_repo_reads: Arc::new(Mutex::new(HashMap::new())),
            host_runtimes: Arc::new(probe_host_runtimes()),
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

    pub fn ephemeral_poc_registry(&self) -> &Arc<EphemeralPocRegistry> {
        &self.ephemeral_poc
    }

    pub fn session_bus(&self) -> &Arc<crate::session_bus::OriginSessionBus> {
        &self.session_bus
    }

    pub fn wire_plan_step_timeout_secs(&self) -> u64 {
        self.wire_plan_step_timeout_secs
            .load(std::sync::atomic::Ordering::Relaxed)
            .clamp(1, 120)
    }

    pub fn set_wire_plan_step_timeout_secs(&self, secs: u64) {
        self.wire_plan_step_timeout_secs
            .store(secs.clamp(1, 120), std::sync::atomic::Ordering::Relaxed);
    }

    /// `v4.6.8`: Check whether a host CLI runtime (`python3`, `node`, `php`, `ruby`, `perl`, etc.)
    /// is executable in the broker's `PATH`. Returns `None` if `bin` is empty/invalid.
    pub fn is_host_runtime_available(&self, bin: &str) -> Option<bool> {
        let clean = bin
            .trim()
            .rsplit('/')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        if let Some(&avail) = self.host_runtimes.get(&clean) {
            return Some(avail);
        }
        Some(find_executable_in_path(&clean))
    }

    /// `v4.6.8`: Render a deterministic one-line host runtime availability summary for User Context.
    pub fn render_host_runtimes_summary(&self) -> String {
        let mut avail = Vec::new();
        let mut missing = Vec::new();
        for (name, &present) in self.host_runtimes.iter() {
            if present {
                avail.push(name.as_str());
            } else {
                missing.push(name.as_str());
            }
        }
        format!(
            "[Host Sandbox Runtimes] available=[{}] | unavailable=[{}] (NEVER specify unavailable binaries in StaticCodeProof.harness_command or shell_exec)",
            if avail.is_empty() {
                "none".to_string()
            } else {
                avail.join(", ")
            },
            if missing.is_empty() {
                "none".to_string()
            } else {
                missing.join(", ")
            }
        )
    }

    /// `v4.6.8`: Return recent authorized repository slices read by `actor_id` (falling back to global `"*"`).
    pub fn recent_repo_reads_for_actor(&self, actor_id: &str) -> Vec<RecentRepoRead> {
        let guard = self
            .recent_repo_reads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = actor_id.trim();
        if !key.is_empty()
            && let Some(v) = guard.get(key)
            && !v.is_empty()
        {
            return v.clone();
        }
        guard.get("*").cloned().unwrap_or_default()
    }

    /// Synchronize `Set-Cookie` and ephemeral CSRF/nonce response headers (`X-CSRF-Token`, etc.)
    /// into `OriginSessionBus` under `slot_id` (`v4.5` Review §4.6).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sync_exchange_headers_to_session_bus(
        &self,
        origin_or_host: &str,
        slot_id: &str,
        principal: Option<&str>,
        credential_epoch: u64,
        set_cookies: &[String],
        resp_headers: &std::collections::BTreeMap<String, String>,
        execution_id: Option<&str>,
    ) -> Vec<holmes_kernel::SecretMaterialRef> {
        let clean_slot = slot_id.trim();
        if clean_slot.is_empty() {
            return Vec::new();
        }
        let mut refs = if !set_cookies.is_empty() {
            self.session_bus.store_set_cookies(
                origin_or_host,
                clean_slot,
                principal,
                credential_epoch,
                set_cookies,
                execution_id,
            )
        } else {
            Vec::new()
        };
        let eff_principal = principal
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("browser");
        for (hk, hv) in resp_headers {
            if crate::session_bus::is_csrf_or_nonce_name(hk) && !hv.trim().is_empty() {
                refs.push(self.session_bus.store_ephemeral_secret(
                    origin_or_host,
                    clean_slot,
                    eff_principal,
                    credential_epoch,
                    hk,
                    hv.trim(),
                    execution_id,
                ));
            }
        }
        refs
    }

    pub fn fork_session_slot_cow(
        &self,
        origin_or_host: &str,
        base_slot: &str,
        child_slot: &str,
    ) -> crate::session_bus::ServerSessionScopeWarning {
        self.session_bus
            .fork_slot_cow(origin_or_host, base_slot, child_slot)
    }

    /// Per-finding commit mutex (`v4.5` Wave 1B) preventing concurrent primary + instance
    /// verification commits on the same `finding_id` from racing on CAS appends.
    pub async fn acquire_finding_commit_lock(
        &self,
        finding_id: &str,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut map = self
                .finding_commit_locks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Arc::clone(
                map.entry(finding_id.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        lock.lock_owned().await
    }

    /// Independent Tier-2 `BlindJudge` LLM concurrency semaphore (`v4.5` Wave 1B) so fast
    /// deterministic Tier-1 replays never queue behind slow Tier-2 LLM judgements.
    pub fn blind_judge_semaphore(&self) -> &Arc<tokio::sync::Semaphore> {
        &self.blind_judge_semaphore
    }

    pub async fn mount_ephemeral_workspace_poc(&self, rel_path: &str) -> Result<String> {
        if let Some(ref p) = *self.proxy.lock().await {
            self.ephemeral_poc.register_forbidden_port(p.addr().port());
        }
        self.ephemeral_poc
            .mount_workspace_file(
                self.store.workspace_dir().as_path(),
                rel_path,
                DEFAULT_EPHEMERAL_POC_TTL,
            )
            .await
    }

    pub fn validate_browser_navigation_url(
        &self,
        raw_url: &str,
        has_native_cdp_fetch_interception: bool,
    ) -> Result<Url> {
        let state = self.store.read_arc()?;
        validate_browser_navigation_url_zero_trust(
            raw_url,
            &state,
            Some(&self.ephemeral_poc),
            has_native_cdp_fetch_interception,
        )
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

    pub fn set_oob_daemon(&self, daemon: Option<Arc<crate::oob_daemon::PersistentOobDaemon>>) {
        if let Some(ref d) = daemon
            && let Ok(st) = self.store.read_arc()
            && !st.case_id.trim().is_empty()
        {
            d.register_case_store(&st.case_id, self.store.clone());
        }
        if let Ok(mut g) = self.oob_daemon.write() {
            *g = daemon;
        }
    }

    pub fn with_oob_daemon(
        self,
        daemon: Option<Arc<crate::oob_daemon::PersistentOobDaemon>>,
    ) -> Self {
        self.set_oob_daemon(daemon);
        self
    }

    pub fn oob_daemon(&self) -> Option<Arc<crate::oob_daemon::PersistentOobDaemon>> {
        self.oob_daemon.read().ok().and_then(|g| g.clone())
    }

    pub async fn trigger_async_oob_wakeup(&self, token: &str) -> Result<bool> {
        self.trigger_background_oob_verification_on_wakeup(token)
            .await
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
}

/// Context metadata for unified attributed wire exchange ingestion (`v4.5` `G-04`).
#[derive(Clone, Debug)]
pub struct AttributedWireIngestContext {
    pub actor: ActorRole,
    pub actor_id: String,
    pub active_intent_id: Option<String>,
    pub active_auth_profile: Option<String>,
    pub source: String,
    pub observed_at_ms: u64,
}

/// Summary returned by [`RuntimeBroker::ingest_attributed_wire_exchanges`] (`v4.5` `G-04`).
#[derive(Clone, Debug, Default)]
pub struct AttributedWireIngestResult {
    pub ingested_wire_count: usize,
    pub ingested_wire_summaries: Vec<serde_json::Value>,
    pub minted_wire_hashes: std::collections::BTreeSet<String>,
}

fn sanitize_wire_observation_role(raw: Option<&str>) -> String {
    let Some(r) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "browser".into();
    };
    let cleaned: String = r
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "browser".into()
    } else {
        cleaned
    }
}

fn resolve_in_scope_wire_origin(state: &CaseState, parsed: &url::Url) -> Option<String> {
    if !matches!(parsed.scheme(), "http" | "https") || parsed.path().starts_with("/__holmes_poc/") {
        return None;
    }
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default();
    if state.policy.denied_by(host, parsed.path()).is_some() {
        return None;
    }
    let cand = holmes_kernel::normalize_web_origin_url(parsed.as_str())
        .unwrap_or_else(|| parsed.origin().ascii_serialization());
    let is_loopback = |h: &str| {
        matches!(
            h.trim()
                .trim_matches(['[', ']'])
                .to_ascii_lowercase()
                .as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
    };
    for t in state.targets.values() {
        if let holmes_kernel::TargetSpec::WebOrigin { origin, .. } = t {
            let norm_t = holmes_kernel::normalize_web_origin_url(origin)
                .unwrap_or_else(|| origin.trim_end_matches('/').to_string());
            if norm_t.eq_ignore_ascii_case(&cand) {
                return Some(norm_t);
            }
            if is_loopback(host)
                && let Ok(tu) = url::Url::parse(&norm_t)
                && let Some(th) = tu.host_str()
                && is_loopback(th)
                && tu.scheme().eq_ignore_ascii_case(parsed.scheme())
                && tu.port_or_known_default() == port
            {
                return Some(norm_t);
            }
        }
    }
    state.is_network_in_scope(host, port).then_some(cand)
}

impl RuntimeBroker {
    /// Unified single-exchange attributed wire ingestion entry point (`v4.5` `G-04`).
    pub fn ingest_attributed_wire_exchange(
        &self,
        ctx: &AttributedWireIngestContext,
        exchange: crate::browser::CapturedNetworkExchange,
        should_register_artifact: bool,
    ) -> AttributedWireIngestResult {
        self.ingest_attributed_wire_exchanges(ctx, vec![(exchange, should_register_artifact)])
    }

    /// Unified attributed wire ingestion pipeline (`v4.5` `G-04`):
    /// stamps `attempt_id`, stores content-addressed HTTP wire artifacts, runs spec-aware
    /// `extract_operation_with_spec` and `classify_envelope_with_spec`, harvests passive
    /// fixtures & login sessions, and synchronizes `traffic_index.jsonl`.
    pub fn ingest_attributed_wire_exchanges(
        &self,
        ctx: &AttributedWireIngestContext,
        wire_ready: Vec<(crate::browser::CapturedNetworkExchange, bool)>,
    ) -> AttributedWireIngestResult {
        struct StagedWireHarvest {
            obs: holmes_kernel::EndpointObservation,
            parsed_url: url::Url,
            method_upper: String,
            request_headers: std::collections::BTreeMap<String, String>,
            request_body: Option<String>,
            status: u16,
            response_headers: std::collections::BTreeMap<String, String>,
            set_cookies: Vec<String>,
            response_body: String,
            artifact_hash: Option<String>,
        }

        if wire_ready.is_empty() {
            return AttributedWireIngestResult::default();
        }
        let Ok(state) = self.store.read_arc() else {
            return AttributedWireIngestResult::default();
        };
        let eff_attempt = self.resolve_effective_attempt_id(ctx.active_intent_id.as_deref());
        let role = sanitize_wire_observation_role(ctx.active_auth_profile.as_deref());
        let source_label = if ctx.source.trim().is_empty() {
            "browser-cdp".to_string()
        } else {
            ctx.source.trim().to_string()
        };

        let mut minted_wire_hashes = std::collections::BTreeSet::new();
        let mut wire_observations = Vec::new();
        let mut staged_harvests: Vec<StagedWireHarvest> = Vec::new();
        let mut ingested_wire_summaries = Vec::new();
        let mut seen_wire: std::collections::BTreeSet<(String, String, u16, String)> =
            std::collections::BTreeSet::new();

        for (ex, should_register_artifact) in wire_ready {
            if wire_observations.len() >= 64 {
                break;
            }
            let Some(st) = ex.status else {
                continue;
            };
            let Ok(parsed) = url::Url::parse(&ex.url) else {
                continue;
            };
            let Some(canon_origin) = resolve_in_scope_wire_origin(&state, &parsed) else {
                continue;
            };
            if !seen_wire.insert((ex.method.clone(), ex.url.clone(), st, role.clone())) {
                continue;
            }
            let resp_body_str = ex.response_body.as_deref().unwrap_or("");
            let resp_body_bytes = resp_body_str.as_bytes();
            let set_cookies: Vec<String> = ex
                .response_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .flat_map(|(_, v)| {
                    v.lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                })
                .collect();
            if source_label.starts_with("browser-cdp")
                || !set_cookies.is_empty()
                || ex
                    .response_headers
                    .keys()
                    .any(|hk| crate::session_bus::is_csrf_or_nonce_name(hk))
            {
                let browser_slot_key = format!(
                    "browser:{}",
                    crate::browser::sanitize_slot_name(&ctx.actor_id)
                );
                let _ = self.sync_exchange_headers_to_session_bus(
                    &canon_origin,
                    &browser_slot_key,
                    Some(&role),
                    state.credential_epoch,
                    &set_cookies,
                    &ex.response_headers,
                    None,
                );
                if let Some(prof) = ctx
                    .active_auth_profile
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != browser_slot_key)
                {
                    let _ = self.sync_exchange_headers_to_session_bus(
                        &canon_origin,
                        prof,
                        Some(&role),
                        state.credential_epoch,
                        &set_cookies,
                        &ex.response_headers,
                        None,
                    );
                }
                if (200..300).contains(&st) {
                    let _ = self.session_bus.record_protected_endpoint_2xx(
                        &canon_origin,
                        &browser_slot_key,
                        parsed.path(),
                    );
                }
            }
            let artifact_hash = if should_register_artifact {
                let redirect_location = (300..400)
                    .contains(&st)
                    .then(|| {
                        ex.response_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                            .map(|(_, v)| v.clone())
                    })
                    .flatten();
                let capture = serde_json::json!({
                    "request": {
                        "method": ex.method,
                        "url": ex.url,
                        "headers": ex.request_headers,
                        "body": ex.request_body,
                        "follow_redirects": false,
                    },
                    "response": {
                        "status": st,
                        "final_url": serde_json::Value::Null,
                        "redirect_location": redirect_location,
                        "headers": ex.response_headers,
                        "set_cookies": set_cookies,
                        "is_binary": false,
                        "body_len": resp_body_bytes.len(),
                        "body": resp_body_str,
                    }
                });
                serde_json::to_vec_pretty(&capture)
                    .ok()
                    .and_then(|bytes| {
                        self.store
                            .store_artifact(
                                ActorRole::Runtime,
                                source_label.clone(),
                                "application/vnd.holmes.http+json",
                                format!("{} {}", ex.method, parsed.path()),
                                &bytes,
                            )
                            .ok()
                    })
                    .map(|meta| {
                        minted_wire_hashes.insert(meta.hash.clone());
                        meta.hash
                    })
            } else {
                None
            };

            let content_type = ex
                .response_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .or_else(|| ex.mime_type.clone())
                .map(|v| v.chars().take(128).collect::<String>());
            let req_header_names: std::collections::BTreeSet<String> = ex
                .request_headers
                .keys()
                .map(|k| k.trim().to_ascii_lowercase())
                .filter(|k| !k.is_empty() && k.len() <= 128)
                .take(64)
                .collect();
            let non_auth_headers = non_auth_request_headers_map(&ex.request_headers);
            let proto_spec = state.origin_protocol_extractors.get(&canon_origin);
            let strict_cal = strict_physical_envelope_calibration(Some(&state), &canon_origin);
            let req_body_keys = holmes_kernel::EndpointObservation::extract_json_body_keys(
                ex.request_body.as_deref(),
            );
            let (envelope_verdict, business_code) = if (200..300).contains(&st) {
                let (v, code) = holmes_kernel::EndpointObservation::classify_envelope_with_spec(
                    st,
                    content_type.as_deref(),
                    resp_body_bytes,
                    proto_spec,
                    strict_cal.as_ref(),
                );
                (Some(v), code)
            } else {
                (None, None)
            };
            let response_envelope_deny_hint = envelope_verdict
                == Some(holmes_kernel::EnvelopeVerdict::BusinessDenied)
                || holmes_kernel::EndpointObservation::detect_response_envelope_deny_hint(
                    st,
                    content_type.as_deref(),
                    resp_body_bytes,
                );
            let path_str = parsed.path().to_string();
            let tmpl = holmes_kernel::endpoint_path_template(&path_str);
            let method_upper = ex.method.trim().to_ascii_uppercase();
            let obs = holmes_kernel::EndpointObservation {
                method: ex.method.clone(),
                origin: canon_origin.clone(),
                path: path_str.clone(),
                path_template: tmpl,
                operation: holmes_kernel::EndpointObservation::extract_operation_with_spec(
                    &ex.method,
                    parsed.as_str(),
                    Some(&non_auth_headers),
                    ex.request_body.as_deref(),
                    proto_spec,
                ),
                role: role.clone(),
                vector: holmes_kernel::endpoint_vector(
                    &path_str,
                    parsed.query().unwrap_or(""),
                    ex.request_body.as_deref(),
                ),
                status: Some(st),
                signal: holmes_kernel::EndpointSignal::classify(Some(st), false, false),
                content_type,
                body_len: resp_body_bytes.len() as u64,
                actor: ctx.actor,
                execution_id: None,
                artifact_hash: artifact_hash.clone(),
                intent_id: ctx.active_intent_id.clone(),
                on_wire: true,
                observed_at_ms: ctx.observed_at_ms,
                req_header_names,
                req_body_keys,
                response_envelope_deny_hint,
                envelope_verdict,
                business_code,
                attempt_id: eff_attempt.clone(),
                explicit_ban_signature: false,
            };
            if obs.validate().is_ok() {
                if ingested_wire_summaries.len() < 16 {
                    ingested_wire_summaries.push(serde_json::json!({
                        "method": obs.method,
                        "origin": obs.origin,
                        "path": obs.path,
                        "status": st,
                        "artifact_hash": artifact_hash,
                    }));
                }
                if should_register_artifact || method_upper == "DELETE" {
                    staged_harvests.push(StagedWireHarvest {
                        obs: obs.clone(),
                        parsed_url: parsed,
                        method_upper,
                        request_headers: ex.request_headers,
                        request_body: ex.request_body,
                        status: st,
                        response_headers: ex.response_headers,
                        set_cookies,
                        response_body: resp_body_str.to_string(),
                        artifact_hash,
                    });
                }
                wire_observations.push(obs);
            }
        }

        let ingested_wire_count = wire_observations.len();
        if !wire_observations.is_empty() {
            let mut cur_state = self
                .store
                .append_latest(
                    ActorRole::Runtime,
                    source_label.clone(),
                    holmes_kernel::Event::EndpointsObserved {
                        observations: wire_observations,
                        source: source_label,
                    },
                )
                .ok()
                .unwrap_or(state);
            for item in &staged_harvests {
                if cur_state.is_obs_default_business_success(&item.obs) {
                    let body_preview: String = item.response_body.chars().take(16_000).collect();
                    if let Some(next_st) = self.harvest_passive_fixtures_and_login_session(
                        &cur_state,
                        &item.obs,
                        &item.parsed_url,
                        &item.method_upper,
                        ctx.active_auth_profile.as_deref(),
                        &item.request_headers,
                        item.request_body.as_deref(),
                        item.status,
                        &item.response_headers,
                        &item.set_cookies,
                        &item.response_body,
                        &body_preview,
                        item.artifact_hash.as_deref().unwrap_or(""),
                    ) {
                        cur_state = next_st;
                    }
                }
            }
            let _ = self.sync_traffic_index();
        }

        AttributedWireIngestResult {
            ingested_wire_count,
            ingested_wire_summaries,
            minted_wire_hashes,
        }
    }
}

impl RuntimeBroker {
    /// `resolve_effective_attempt_id_in_state` when out-of-task.
    pub fn resolve_effective_attempt_id(&self, intent_id: Option<&str>) -> Option<String> {
        if let Some(active) = current_active_attempt_id() {
            return Some(active);
        }
        let state = self.store.read_arc().ok()?;
        resolve_effective_attempt_id_in_state(&state, intent_id)
    }

    /// Stamp `attempt_id` automatically on `ExecutionRecord` and its embedded `EndpointObservation`
    /// (overwriting any caller-supplied `attempt_id` to prevent spoofing) and append to `CaseStore`.
    pub fn record_execution_attributed(
        &self,
        mut record: holmes_kernel::ExecutionRecord,
    ) -> holmes_kernel::Result<Arc<CaseState>> {
        let eff_attempt = self.resolve_effective_attempt_id(record.intent_id.as_deref());
        record.attempt_id = eff_attempt.clone();
        if let Some(ref mut ep) = record.endpoint {
            ep.attempt_id = eff_attempt;
        }
        self.store.record_execution(record)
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

fn find_executable_in_path(bin: &str) -> bool {
    if bin.is_empty() || bin.contains('/') || bin.contains('\\') || bin.contains('\0') {
        return false;
    }
    let Some(path_os) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_os) {
        let candidate = dir.join(bin);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 != 0 {
                    return true;
                }
            }
            #[cfg(not(unix))]
            {
                return true;
            }
        }
    }
    false
}

fn probe_host_runtimes() -> BTreeMap<String, bool> {
    let mut map = BTreeMap::new();
    for bin in ["python3", "node", "php", "ruby", "perl"] {
        map.insert(bin.to_string(), find_executable_in_path(bin));
    }
    map
}
