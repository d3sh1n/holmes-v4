//! Holmes v4 execution runtime & transparent Risk Gate #1 broker.
//!
//! Core components:
//! - [`sandbox`]: `LocalWorkspaceSandbox` (default isolated workspace jail with
//!   process-group cleanup) and optional `DockerSandbox` (isolated container
//!   execution with label-based orphan cleanup).
//! - [`approval`]: `ApprovalHub` allowing risky runtime actions to pause
//!   in-place via async `oneshot` channels until resolved by an operator.
//! - [`proxy`]: `EgressProxy`, a per-Case loopback HTTP / HTTPS-CONNECT proxy
//!   enforcing `BoundaryPolicy` at the network layer and capturing every
//!   exchange into immutable BLAKE3 artifacts.
//! - [`broker`]: `RuntimeBroker`, the unified execution surface for
//!   `holmes-agent` and `holmes-server` covering shell, HTTP, workspace/repo
//!   files, tool crystallization, and multi-domain `VerificationSpec` runners.

pub mod approval;
pub mod archive;
pub mod broker;
pub mod browser;
pub mod browser_bundle;
pub mod code_graph;
pub mod discovery;
pub mod discovery_external;
pub mod discovery_pipeline;
pub mod dns;
pub mod fuzz_runner;
pub mod oob_daemon;
pub mod proxy;
pub mod redaction;
pub mod sandbox;
pub mod session_bus;
pub mod telemetry;
pub mod toolchain;
pub mod traffic;
pub mod vault;
pub mod vault_structure;
pub mod web_fetch;
pub mod web_greybox;
pub mod web_intel;
pub mod whitebox_seed;
pub mod wire_telemetry;
pub use wire_telemetry as footprint;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

pub use approval::ApprovalHub;
pub use archive::{
    DEFAULT_MAX_UPLOAD_COMPRESSION_RATIO, DEFAULT_MAX_UPLOAD_ENTRIES,
    DEFAULT_MAX_UPLOAD_RATIO_FLOOR_BYTES, DEFAULT_MAX_UPLOAD_SINGLE_FILE_BYTES,
    DEFAULT_MAX_UPLOAD_UNPACK_BYTES, DEFAULT_MAX_UPLOAD_ZIP_BYTES, SourceZipExtractLimits,
    SourceZipExtractReport, extract_source_zip_safely, extract_source_zip_safely_with_password,
};
pub use broker::{
    AttributedWireIngestContext, AttributedWireIngestResult, BlindJudgeDecision, BlindJudgePacket,
    BlindJudgeVerdict, DEFAULT_BROWSER_USER_AGENT, DEFAULT_EPHEMERAL_POC_TTL,
    DEFAULT_FS_READ_WINDOW_CHARS, EphemeralPocRegistry, FileSearchHit, FsReadOptions,
    HttpBatchItemOutcome, HttpBatchResponse, HttpCohortOptions, HttpCohortResponse,
    HttpCohortTelemetry, HttpProbeRequest, HttpProbeResponse, JwtCryptoFacts,
    MAX_CONCURRENCY_COHORT_STREAMS, MAX_EPHEMERAL_POC_BYTES, MAX_HTTP_BATCH_ITEMS,
    MAX_SHADOW_RECON_HARVEST_BYTES, MAX_WINDOWED_READ_BYTES, MAX_WORKER_MUTATING_COHORT_STREAMS,
    MINIMAL_VALID_1X1_PNG_BASE64, RAW_WIRE_BYTES_B64_PREFIX, RECON_ARCHIVE_MAX_SHARDS,
    RECON_ARCHIVE_SHARD_MAX_BYTES, RecentRepoRead, RuntimeBroker, SCRIPT_RECEIPT_MEDIA_TYPE,
    SCRIPT_RECEIPTS_ENV,
    SemanticTruthJudge, SharedGlobalProxy, ShellExecRequest, ShellExecResponse, WirePlanRunOutcome,
    classify_http_action, classify_non_operator_command, current_active_attempt_id,
    detect_unkeyed_or_empty_secret_jwt, encode_multipart_form_data_raw, endpoint_role,
    expand_run_scoped_macros_in_multipart_parts, extract_jwt_identity_claims,
    generate_fresh_public_test_ipv4, inspect_credential_header_crypto_facts,
    is_account_destruction_endpoint, is_forbidden_non_public_ip, max_risk_action_class,
    non_auth_request_headers_map, normalize_workspace_rel_path, reclassify_shell_action_class,
    resolve_effective_attempt_id_in_state, strict_physical_envelope_calibration,
    try_split_readonly_offline_argv, validate_browser_navigation_url_zero_trust,
    with_active_attempt_id,
};
pub use browser::{
    BROWSER_BODY_WAIT_TIMEOUT_MS, BoundedSeqCursor, BrowserActionRequest, BrowserDoctorCheck,
    BrowserDoctorReport, BrowserInstallOptions, BrowserLauncher, BrowserManager, BrowserPlatform,
    BrowserRuntimeStatus, BrowserScreenshotPayload, BrowserSlot, BrowserSlotSummary,
    CapturedJsDialog, CapturedNetworkExchange, CdpClient, CdpEvent, DEFAULT_CFT_MIRROR,
    MAX_SLOT_NETWORK_EXCHANGES, NetworkCaptureRing, PINNED_CFT_VERSION, ReplayOverrides,
    ResolvedReplaySpec, Sha256Receipt, ZERO_KEYRING_MANDATORY_FLAGS, browser_doctor,
    browser_install, browser_status, extract_zip_safely, is_inside_case_workspace,
    is_pure_static_browser_asset_exchange, locate_managed_or_system_browser_binary,
    sanitize_slot_name,
};
pub use browser_bundle::{
    BundledBrowserRuntime, discover_driver_python, ensure_bundled_browser_runtime,
    locate_best_browser_binary, seed_workspace_browser_tools,
};
pub use code_graph::{
    CachedCodeGraph, CodeGraphQueryRequest, CodeSymbolNode, ExternalSarifFlow,
    MAX_CODE_GRAPH_FILES, MAX_CODE_GRAPH_OUTPUT_BYTES, SinkClass, SinkOccurrence,
    sanitize_untrusted_repo_slice,
};
pub use discovery::{
    BatchDnsItem, BatchHttpProbeItem, RdapOrgInfo, SubdomainEnumResult, discovery_ct_search,
    discovery_ct_search_with_proxy, discovery_dns_lookup, discovery_dns_lookup_batch,
    discovery_doh_records, discovery_http_probe, discovery_http_probe_batch,
    discovery_http_probe_with_proxy, discovery_ip_is_public, discovery_rdap_lookup,
    discovery_rdap_lookup_with_proxy, discovery_seeds_allow_host, discovery_subdomain_enum,
    is_reserved_test_domain, normalize_discovery_host, url_asset_host,
};
pub use discovery_external::{
    ExternalIntelImportReport, ScopeSentryStatusView, ScopeSentrySyncReport, SpaHarvestSiteResult,
    extract_js_api_endpoints_and_routes, fofa_search_assets, harvest_spa_static_endpoints,
    hunter_search_assets, import_external_intel_into_program, parse_spa_chunk_urls,
    scopesentry_list_projects, scopesentry_list_tasks, scopesentry_sync_into_program,
    scopesentry_test_status,
};
pub use discovery_pipeline::{
    CrossDomainLead, LocalPipelineReport, LocalPipelineRequest, approximate_root_domain,
    detect_wildcard_dns_ips, is_shared_cdn_certificate, run_local_discovery_pipeline,
    sync_observation_parts_into_store,
};
pub use dns::{
    DEFAULT_OSINT_CIRCUIT_COOLDOWN_MS, DanglingCnameHint, DnsLookupRequest, DnsLookupResponse,
    DnsNameResolution, DnsRecord, MAX_DNS_LOOKUP_NAMES, OSINT_CIRCUIT_FAILURE_THRESHOLD,
    SUPPORTED_DNS_RECORD_TYPES,
};
pub use footprint::{
    DetectedErrorOracle, ExercisedWireAxis, SessionWireFootprint, VerifiedCoverageCandidate,
    detect_error_oracle_signature,
};
pub use fuzz_runner::{
    FuzzCampaignRequest, FuzzCampaignStatus, MAX_FUZZ_CAMPAIGN_DURATION_SECS, MAX_FUZZ_SEED_BYTES,
    MAX_FUZZ_SEEDS_PER_CALL,
};
pub use oob_daemon::{
    AsyncOobWakeupHook, MintOobCanaryRequest, OOB_DEFAULT_TTL_SECS, OOB_MAX_HITS_PER_TOKEN,
    OOB_MAX_READ_BYTES, OOB_MAX_TTL_SECS, OobCausalHitProof, OobListenerMetadata, OobRouteEntry,
    OobWakeupNotification, PersistentOobConfig, PersistentOobDaemon, check_not_self_oob_target,
    forbidden_self_oob_endpoints, forbidden_self_oob_host_ports, is_forbidden_self_oob_port,
    parse_oob_callback_causal_proof,
};
pub use proxy::{
    DEFAULT_PROXY_MAX_RPS, EgressProxy, compute_proxy_pacing_interval, configured_proxy_max_rps,
    is_loopback_proxy_host,
};
pub use sandbox::{
    CommandOutput, CommandSpec, DockerSandbox, HOLMES_HTTP_PY, LocalWorkspaceSandbox,
    resolve_jailed_path, rewrite_tmp_paths_for_workspace,
};
pub use session_bus::{
    HybridLoginVerdict, OriginSessionBus, OriginSessionSlotState, ServerSessionScopeWarning,
    classify_hybrid_login_exchange, is_csrf_or_nonce_name, is_principal_wide_revocation_path,
};
pub use telemetry::{
    HttpTelemetryOutcome, detect_spa_soft_404, detect_waf_or_ratelimit, harvest_http_telemetry,
    is_anonymous_or_failed_auth_response, is_calibrated_hard_spa_soft_404,
};
pub use toolchain::{
    ALL_MANAGED_DISCOVERY_TOOLS, CORE_DISCOVERY_TOOLS, DeclaredShellToolStatus,
    EXTENDED_DISCOVERY_TOOLS, LocalToolchainStatus, ManagedToolStatus, ManagedWordlistStatus,
    PINNED_TOOL_SPECS, PinnedToolSpec, ToolArchiveKind, ToolFingerprintKind, ToolResolutionState,
    ToolchainDoctorCheck, ToolchainDoctorReport, ensure_local_resolvers_file,
    ensure_wordlist_for_tier, find_pinned_tool_spec, fingerprint_gau_binary,
    fingerprint_projectdiscovery_binary, fingerprint_tool_binary, inspect_declared_shell_tools,
    inspect_tool_status, install_managed_tool, install_tool_from_url_with_expected_sha256,
    local_toolchain_doctor, local_toolchain_status, resolve_managed_or_path_tool, resolvers_path,
    runtime_configs_dir, runtime_tools_bin_dir, runtime_tools_dir, runtime_wordlists_dir,
    sanitize_dns_wordlist, sync_managed_wordlist, sync_wordlist_from_urls, wordlist_download_urls,
    wordlist_filename, wordlist_path,
};
pub use traffic::{
    DEFAULT_TRAFFIC_SEARCH_LIMIT, MAX_BODY_SEARCH_TEXT_BYTES, MAX_HAR_ENTRY_BYTES,
    MAX_HAR_IMPORT_ENTRIES, MAX_TRAFFIC_SEARCH_LIMIT, MAX_TRAFFIC_SNIPPET_BYTES,
    TRAFFIC_INDEX_SCHEMA_VERSION, TrafficImportReport, TrafficIndexEntry, TrafficIndexHeader,
    TrafficSearchHit, TrafficSearchQuery, TrafficSearchResult,
};
pub use vault::{
    apply_query_params_to_url, build_redacted_projection_array, collect_known_vault_roles,
    compute_vault_entry_secret_fingerprint, delete_case_vault_role, ensure_case_vault_synced,
    extract_profile_headers, extract_profile_query_params, extract_vault_secret_literals,
    find_vault_profile_by_name, infer_role_tier, is_masked_secret_placeholder,
    json_contains_unmasked_auth_secrets, merge_vault_profiles, normalize_cookie_domain,
    normalize_origin_entry, normalize_origin_or_wildcard_entry, normalize_vault_profiles_json,
    persist_case_vault_and_projection, profile_allows_target_origin, read_vault_file_raw,
    vault_contains_session_secret, write_vault_file_atomic,
};
pub use vault_structure::{
    KNOWN_SAFE_COOKIE_NAMES, KNOWN_SAFE_JOSE_ALGS, KNOWN_SAFE_JWE_ENCS, KNOWN_SAFE_JWT_CLAIM_KEYS,
    MAX_CREDENTIAL_INSPECT_INPUT_BYTES, MAX_CREDENTIAL_INSPECT_TOKENS,
    MAX_CREDENTIAL_JSON_PAYLOAD_BYTES, MAX_CREDENTIAL_STRUCTURE_CHARS,
    describe_credential_structure, describe_vault_entry_structure,
    format_vault_envelope_provenance, try_pair_companion_api_origin_for_vault,
};
pub use web_fetch::{
    CrossHostRedirect, WebFetchRequest, WebFetchResponse, html_to_markdown, normalize_intel_url,
};
pub use web_greybox::{
    GreyboxAuthHint, GreyboxCandidateRoute, GreyboxRepoScanBudget, GreyboxRepoScanReport,
};
pub use web_intel::{IntelBudgetLease, IntelGuard, IntelRoute, StructuredIntelQuery, cve_id_in};
pub use whitebox_seed::{
    WhiteboxCaseCoverage, WhiteboxDependency, WhiteboxGuardAnomaly, WhiteboxLanguageStat,
    WhiteboxRepoCoverage, WhiteboxRepoProfile, WhiteboxSeverityRow, WhiteboxSinkCluster,
};

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("kernel error: {0}")]
    Kernel(#[from] holmes_kernel::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("regex error: {0}")]
    Regex(#[from] regex::Error),
    #[error("policy denied: {0}")]
    Denied(String),
    #[error("approval rejected: {0}")]
    ApprovalRejected(String),
    #[error("approval timed out for request {0}")]
    ApprovalTimedOut(String),
    #[error("sandbox error: {0}")]
    Sandbox(String),
}

impl From<reqwest::Error> for RuntimeError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, RuntimeError>;

/// Real-time telemetry events broadcast to SSE/WebSocket clients in `holmes-server`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RuntimeEvent {
    ExecutionStarted {
        case_id: String,
        execution_id: String,
        actor_id: String,
        tool: String,
        target: Option<String>,
        args_preview: String,
    },
    ExecutionFinished {
        case_id: String,
        execution_id: String,
        status: holmes_kernel::ExecutionStatus,
        exit_code: Option<i32>,
        artifact_hashes: Vec<String>,
        duration_ms: u64,
    },
    TrafficCaptured {
        case_id: String,
        execution_id: String,
        method: String,
        url: String,
        status: u16,
        artifact_hash: String,
    },
    ApprovalPending {
        case_id: String,
        request: holmes_kernel::ApprovalRequest,
    },
    ApprovalDecided {
        case_id: String,
        request_id: String,
        decision: holmes_kernel::ApprovalDecision,
    },
    ToolCrystallized {
        case_id: String,
        tool: holmes_kernel::CrystallizedTool,
    },
    FindingUpdated {
        case_id: String,
        finding_id: String,
        status: holmes_kernel::FindingStatus,
    },
    ChatMessage {
        case_id: String,
        message: holmes_kernel::ChatMessage,
    },
    /// Incremental token chunk streamed live from the LLM while generating a reply.
    ChatDelta {
        case_id: String,
        actor_id: String,
        delta: String,
    },
    /// Emitted immediately before an agent invokes a tool so the UI reflects live progress.
    ToolCallStarted {
        case_id: String,
        actor_id: String,
        tool_name: String,
        args_preview: String,
    },
    /// Cumulative token consumption update for the active mission.
    TokenUsageUpdated {
        case_id: String,
        input_tokens: u64,
        output_tokens: u64,
        #[serde(default)]
        cached_input_tokens: u64,
        llm_calls: u64,
    },
    AgentProgress {
        case_id: String,
        actor: holmes_kernel::ActorRole,
        actor_id: String,
        phase: String,
        detail: String,
    },
    CaseUpdated {
        case_id: String,
        revision: u64,
    },
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
