//! Holmes v4 — AI-native comprehensive security research kernel.
//!
//! Design pillars:
//! 1. **Append-only hash-chained ledger (`events.jsonl`)** as the sole source of
//!    truth, paired with content-addressed immutable evidence (`artifacts/`),
//!    optimistic CAS revisions, and a true-LRU incremental tail-replay cache.
//! 2. **Zero exploration bureaucracy**: runtime brokers auto-capture every tool
//!    execution and artifact; cognitive modeling objects (`ProductModel`,
//!    `Invariant`, `ImplementationAssumption`, `Hypothesis`) are optional,
//!    versioned aids that flag stale downstream reasoning automatically without
//!    blocking tool calls.
//! 3. **Dual-frequency & bidirectional blackboard**: shared `Intent` frontier
//!    with stateless/sticky affinity, `Primitive ⇄ Gap` bidirectional chaining,
//!    dead-end fingerprinting, crystallized workspace tools, and per-worker
//!    `ScopedContextLens` projections.
//! 4. **Dual hard gates only**:
//!    - *Risk boundary*: operator-only resolution of `ApprovalRequest`s and
//!      policy/scope enforcement.
//!    - *Truth boundary*: multi-domain `VerificationSpec` + independent
//!      `Verifier` re-execution before any `Finding` can be `Verified` or
//!      operator-`Signed`.

pub mod attempt;
mod cache;
pub mod capability;
pub mod cognition;
pub mod dataflow;
pub mod discovery;
pub mod discovery_gate;
pub mod estate;
pub mod events;
pub mod evolution;
pub mod experience_telemetry;
pub mod mind_palace;
pub mod model;
pub mod operator_action;
pub mod program;
pub mod projection;
pub mod projection_sqlite;
pub mod recon_memory;
pub mod redact;
pub mod state;
pub mod store;
pub mod wire_plan;
pub mod workflow_state;

pub use state::backward_subgoals::BackwardMissingSubgoal;

#[cfg(test)]
mod tests;

pub use attempt::{
    Attempt, AttemptOutcome, AttemptStatus, AttemptTokenUsage, AttributionConfidence,
    CoverageEvidenceLevel, EvidenceLink, EvidenceRelation, EvidenceSubject,
};
pub use cache::{RevisionCallback, RevisionSubscription};
pub use capability::{
    BypassLayer, BypassProofSpec, CapabilityConsumptionReceipt, CapabilityContract,
    CapabilityFamily, CapabilityMaterialRef, CapabilityPredicate, CapabilityProofKind,
    CapabilityVerificationStage, CapabilityYieldSpec, CompositionConflict, ConsumptionOutcome,
    CrossOriginTrustEdge, FindingCapabilityYield, LegacyTokenCompatibilityContract,
    PathRewriteMode, PrerequisiteSet, TargetScope, WireTransformMaterial, WireTransformOp,
    check_primitive_composition_compatibility, compute_capability_context_fingerprint,
    compute_wire_transform_hash, contains_reserved_or_private_ip_literal, extract_scope_origins,
    is_client_ip_header_name, is_routing_or_override_header_name,
    origin_authorized_by_case_targets, validate_trust_edge_within_case_scope,
};
pub use cognition::{
    AnomalyLead, AnomalyLeadKind, BlockedEdge, CognitionNote, CognitiveBasis, DeadEnd, Gap,
    GapStatus, Goal, GoalStatus, Hypothesis, HypothesisStatus, ImplementationAssumption, Intent,
    IntentAffinity, IntentKind, IntentStatus, Invariant, NoteKind, OpaqueBlockerKind, Primitive,
    ProductModel, ProductModelEntry, ProductModelEntryKind, RequirementSource, SettlementVerdict,
    StaleReference, SurfaceProfile, System1IntentOrigin, TacticalPhase, VersionedObject,
    VersionedObjectRef, capability_matches, is_target_scoped_capability,
};
pub use dataflow::{
    DataflowEdge, JsonSchemaSkeleton, MAX_TYPED_DATAFLOW_SLICE_BYTES, ParameterDataflowGraph,
    ParameterValueKind, SecretMaterialRef, TypedDataflowSlice, is_secret_or_ephemeral_param_name,
    sanitize_non_sensitive_entity_preview,
};
pub use discovery::{
    AssetInventory, AssetKind, AssetLifecycle, AssetRecord, AssetReviewEvent, AssetSource,
    AttributionEvidence, BatchUpsertOutcome, DiscoveryAiMode, DiscoveryCrossDomainLead,
    DiscoveryPolicy, DiscoveryRun, DiscoveryRunDiff, DiscoveryRunProfile, DiscoveryRunStatus,
    DiscoverySchedule, DiscoveryStore, DiscoveryToolLogEntry, DiscoveryTriageReport, DnsFacts,
    InventoryPage, InventoryQuery, LivenessFacts, MAX_ASSET_DISCOVERED_ENDPOINTS,
    MAX_ASSET_REVIEW_HISTORY, MAX_ASSET_TLS_SANS, MAX_DISCOVERY_ASSETS, MAX_DISCOVERY_DEAD_LEADS,
    MAX_DISCOVERY_SCHEDULES, MAX_DISCOVERY_TOOL_LOG, NormalizedObservation, OverlapPolicy,
    PipelineStageStatus, ReviewFlag, TriageCampaignRecommendation, TriageExpansionLead,
    TriageNoiseExclusion, TriageShadowEnvPair, TriageSurfaceCluster, UpsertAssetOutcome,
    WordlistTier, asset_priority_score, canonical_asset_id, is_cloud_storage_bucket,
    is_deterministic_attribution_kind, is_discovery_seed_target, is_http_status_alive,
    is_known_takeover_cname_target, is_multi_tenant_cloud_lb_host, is_non_prod_env_host,
    is_wildcard_provider_bucket_host, new_asset_record, new_discovery_run_id,
    new_discovery_schedule_id, new_discovery_triage_id, normalize_and_cap_discovered_endpoints,
    normalize_asset_value, normalize_discovered_endpoint_path, putative_prod_counterpart_host,
    rank_discovered_endpoint_priority, target_spec_for_approved_asset, target_spec_for_asset,
    target_spec_for_asset_with_options,
};
pub use discovery_gate::{
    AssetGateAction, AssetGateConfig, AssetGateDecision, AssetGateRule, AssetGateRuleKind,
    DeclaredShellTool, DeclaredShellToolsConfig, ExternalDiscoverySourcesConfig,
    ExternalDiscoverySourcesView, FofaConfig, HunterConfig, MAX_ASSET_GATE_RULES,
    MAX_DECLARED_SHELL_TOOLS, ScopeSentryConfig, declared_shell_tools_path,
    default_builtin_asset_gate_rules, evaluate_asset_gate, external_sources_config_path,
    format_declared_shell_tools_prompt, global_asset_gate_path, load_asset_gate_config,
    load_declared_shell_tools, load_external_sources_config, new_asset_gate_rule_id,
    save_asset_gate_config, save_declared_shell_tools, save_external_sources_config,
};
pub use estate::{
    ESTATE_PRIOR_BANNER, EmbeddedEstateGraph, EstateEdgeKind, EstateEdgeRecord, EstateGraphStats,
    EstateGraphStore, EstateNodeKind, EstateNodeRecord, EstatePathHit, EstateScopeFilter,
    EstateSearchHit, EstateSubgraphView,
};
pub use events::{AttemptSettlementCommit, Event, LedgerEntry};
pub use evolution::{
    AssetExperienceStats, AttemptLifecycleJoinedRecord, BANDIT_EPSILON_HOLDOUT,
    BANDIT_MATURE_MIN_CLUSTERS, BANDIT_MATURE_MIN_TREATED, BANDIT_QUARANTINE_MIN_CLUSTERS,
    BANDIT_QUARANTINE_MIN_CONTROL, BANDIT_QUARANTINE_MIN_TREATED, BANDIT_RECOVERY_CANARY_PROB,
    BANDIT_SUTVA_SE_INFLATION, BASELINE_UNEXPOSED_ASSET_ID, ChallengerGenerationSpec,
    DEFAULT_CHALLENGER_HOLDOUT_RATIO, DEFAULT_CHAMPION_GENERATION, DEFAULT_DR_MATURITY_WINDOW_MS,
    DEFAULT_HTTP_BATCH_PREVIEW_BYTES, DEFAULT_MAX_MOUNTED_PLAYBOOKS, DEFAULT_MAX_TOOL_OUTPUT_CHARS,
    DoublyRobustAssetEstimate, DoublyRobustEvaluationReport, EXPERIENCE_TELEMETRY_FILENAME,
    EvolutionAuditEntry, EvolutionManifest, EvolutionSnapshot, EvolutionTuning,
    ExperienceTelemetry, ExperienceTelemetryStore, ExperienceTelemetrySummary,
    GENESIS_EVOLUTION_AUDIT_HASH, GlobalOperatorLanguage, GlobalOperatorNomination,
    GlobalOperatorSpec, MAX_EXPERIENCE_TELEMETRY_RING, MAX_HTTP_BATCH_PREVIEW_BYTES,
    MAX_MOUNTED_PLAYBOOKS, MAX_OPERATOR_DESC_BYTES, MAX_OPERATOR_SCRIPT_BYTES, MAX_PLAYBOOK_BYTES,
    MountedAssetExposure, PlatformEvolutionStore, PlaybookBanditEntry, PlaybookBanditSelection,
    PlaybookBanditSnapshot, SurfaceDifficultyStrata, TacticalPlaybookSpec, TuningOverrides,
    audit_global_operator_script, builtin_seed_playbooks, compute_operators_digest,
    compute_plain_text_diff, compute_playbooks_digest, compute_single_playbook_digest,
    escape_plain_text_for_review, estimate_doubly_robust_asset_utility,
    format_enabled_global_operators_block, is_readonly_operator_action_class,
    join_attempt_lifecycle_records, route_case_evolution_generation,
    script_contains_mutating_or_dynamic_http, select_playbooks_for_attempt_with_bandit,
    select_playbooks_for_haystack, select_playbooks_for_haystack_with_meta, sort_playbooks,
    strip_ansi_and_control_chars, summarize_experience_telemetry, valid_evolution_slug,
    valid_generation_id,
};
pub use mind_palace::{
    EpisodicCard, MechanismTemplate, MindPalaceEntry, MindPalaceHit, MindPalaceKind,
    MindPalaceSearchQuery, MindPalaceSearchResult, MindPalaceStore,
};
pub use model::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, ArtifactMeta, AssetConfidence,
    AssetPromotionStatus, BoundaryPolicy, CHAIN_PREREQ_STEP_ID_PREFIX,
    COMPLETION_GATE_SETTLED_NOTE_ID, CRITIC_INCONCLUSIVE_NOTE_ID, CalibrationSource,
    CaseExecutionPhase, CaseOperationalState, ChatMessage, ChatRole, CodeProofSpan, CodeSpanRole,
    CrystallizedTool, DeferralKind, DeferredDirection, DenialKind, DenyRule, DiscoveredAsset,
    DomainFixture, DomainFixtureBag, EndpointCoverageNode, EndpointMethodCoverage,
    EndpointObservation, EndpointRoleOutcome, EndpointSignal, EndpointVectorCoverage,
    EnvelopeVerdict, ErrorOracleClassification, ErrorOracleTier, ExecutionRecord, ExecutionStatus,
    Finding, FindingClaimKind, FindingClass, FindingCurationPatch, FindingGranularity,
    FindingInstance, FindingSignoff, FindingStatus, FiveDimOperationKey, HttpRaceMode,
    HttpSequenceStep, ImportedTrafficSummary, InstanceVerificationStatus, IpHeaderRotationMode,
    MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE, MAX_ENDPOINT_NODES, MAX_ENDPOINT_OBSERVATIONS_PER_EVENT,
    MAX_FINDING_INSTANCES, MAX_IMPORTED_TRAFFIC_ENTRIES, MAX_INSTANCE_ARTIFACTS,
    MAX_OPERATION_VECTORS_PER_METHOD, MAX_RISK_COVERAGE_ENTRIES, MAX_ROOT_CAUSE_KEY_BYTES,
    MAX_STATIC_CODE_PRECONDITIONS, MAX_STATIC_CODE_PROOF_SPANS, MissionMode, MultipartPartSpec,
    OPERATION_VECTOR_OVERFLOW_KEY, OobCanaryRecord, OobDaemonCapability, OobHitSummary,
    OperationExtractorRule, OperationPenetrationRecord, OriginEnvelopeCalibration,
    OriginFaultSignature, OriginPerimeterState, OriginProtocolExtractors, OriginTransportProfile,
    OuterGateEquivalenceClass, PARTIAL_COMPLETION_GATE_NOTE_ID, PendingChatHold, PenetrationDepth,
    RequiredAxis, ResolvedObjectIdSlot, RiskActionClass, RiskCoverageEntry, RiskCoverageOutcome,
    RiskTier, SandboxMode, SeverityCandidate, SurfaceBlockRecord, SurfaceGateKind, TargetSpec,
    UpstreamProxyAuthMode, UpstreamProxyConfig, VerificationAssurance, VerificationOutcome,
    VerificationReceipt, VerificationSpec, WebIntelPolicy, WebIntelUsage,
    can_auto_append_to_primary, can_auto_append_to_primary_in_state, canonical_origin_dedup_key,
    classify_error_oracle, compute_request_shape_hash, default_intel_fetch_allowed_hosts,
    default_osint_allowed_hosts, derive_physical_required_axes, derive_required_axes,
    derive_suggested_axes, endpoint_path_template, endpoint_vector, expand_cidr_or_ip_range_spec,
    expand_target_specs, extract_finding_code_location, extract_finding_origins,
    extract_single_finding_origin, extract_single_finding_repo_id, extract_target_web_origins,
    finding_classes_compatible_for_consolidation, is_generic_framework_code_path, graphql_root_field,
    hosts_belong_to_same_app_family, ipv4_range_to_minimal_cidrs, ipv6_range_to_minimal_cidrs,
    is_broad_root_ban_prefix, is_non_concrete_origin_target, is_self_scoped_operation,
    is_static_asset_path, is_synthetic_role, is_weak_structural_bac_needle,
    mask_proxy_url_credentials, matches_same_root_cause, matches_same_root_cause_in_state,
    normalize_deny_rule, normalize_pending_chat_hold, normalize_risk_area,
    normalize_web_origin_url, resolve_url_object_id_slot, rewrite_url_object_id,
    sanitize_sequence_template_url, sentinel_matches_id_shape,
    substitute_fallback_random_sentinel_url, synthesize_sentinel_for_id,
    upsert_target_deduping_origin, url_has_explicit_non_empty_path, valid_oob_token,
    validate_bounded_json_pointer, validate_root_cause_key, wildcard_matches,
};
pub use operator_action::{
    MAX_ACTIVE_OPERATOR_ACTIONS_PER_CASE, MAX_OPERATOR_ACTION_DEDUP_KEY_BYTES,
    MAX_OPERATOR_ACTION_INSTRUCTIONS, MAX_OPERATOR_ACTION_VERIFY_HISTORY,
    MAX_OPERATOR_CONTEXT_ANSWER_BYTES, MAX_OPERATOR_NOTE_BYTES, OperatorActionItem,
    OperatorActionKind, OperatorActionPriority, OperatorActionStatus, OperatorActionSubmission,
    OperatorActionVerificationAttempt, OperatorActionVerifySpec, canonical_operator_action_id,
    canonicalize_operator_action_dedup_key,
};
pub use program::{
    AssetProgram, AssetProgramOverview, AssetProgramStore, DEDICATED_ISOLATED_PROGRAM_PREFIX,
    derive_isolated_program_id, derive_program_seed_from_case, is_dedicated_isolated_program_id,
    is_dedicated_isolated_program_prefix, sanitize_slug,
};
pub use projection::{
    AnchorView, AttackGraphEdge, AttackGraphNode, AttackGraphView, BlackboardView,
    CaseCompletionAudit, CaseOverview, CompletionAudit, EndpointCoverageFilter,
    EndpointCoverageView, EventQuery, EventQueryPage, EventRecordView, ScopedContextLens,
};
pub use projection_sqlite::{
    PROJECTION_SQLITE_FILENAME, PROJECTION_SQLITE_SCHEMA_VERSION, ProjectionFindingsSummary,
    ProjectionSqliteCounts, ProjectionSqliteIndex, ProjectionSyncStats,
};
pub use recon_memory::*;
pub use redact::{
    extract_auth_profiles_secret_literals, harvest_case_vault_secret_literals,
    is_non_secret_cookie_pair,
    is_sensitive_header_name, is_sensitive_json_key_name, json_secret_kv_regex,
    looks_like_inline_auth_token, mask_header_value, mask_token_atom,
    redact_inline_credentials_in_text, redact_secrets_in_text, redact_with_extra_secrets,
    scrub_extra_secrets, scrub_extra_secrets_in_value,
};
pub use state::{
    CaseDomainProfile, CaseState, clamp_campaign_role_intent_priority, is_session_mutating_intent,
};
pub use store::CaseStore;
pub use wire_plan::{
    AttemptWireReceipt, DifferentialExperiment, DifferentialExperimentRecord, ExperimentVerdict,
    MAX_WIRE_PLAN_STEPS, MicroCriticStatus, OpenSeamSpec, PendingMicroCritic, PerturbationDelta,
    ReadbackVerificationArm, StepAssertion, StepGuard, TerminalCohortSpec, WireExtractor,
    WirePlanExecution, WirePlanExecutionStatus, WirePlanSpec, WirePlanStep, WirePlanStepReceipt,
    WireRequestTemplate, extract_cookie_from_headers, extract_header_value_case_insensitive,
    extract_html_csrf_token,
};
pub use workflow_state::{
    CompareOp, CrossEndpointInvariant, EntityLifecycleNode, MAX_OBSERVED_ENTITY_STATE_SNAPSHOTS,
    MAX_WORKFLOW_STATE_GRAPHS, MAX_WORKFLOW_TRANSITION_COVERAGE_ENTRIES,
    ObservedEntityStateSnapshot, TransitionCoverageStatus, TransitionPerturbationClass,
    WorkflowEntityStateKey, WorkflowStateGraph, WorkflowTransitionCoverageEntry,
    WorkflowTransitionEdge, infer_entity_family_from_path, is_workflow_handle_param_name,
    op_matches_observation, path_has_lifecycle_transition_verb,
    should_activate_tier1_workflow_graph,
};

/// Maximum size of a single content-addressed artifact (16 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of targets per Case.
pub const MAX_CASE_TARGETS: usize = 256;
/// Maximum number of findings per Case.
pub const MAX_CASE_FINDINGS: usize = 512;
/// Maximum length of a standard identifier.
pub const MAX_ID_BYTES: usize = 128;
/// Maximum length of bounded prose fields.
pub const MAX_TEXT_BYTES: usize = 4096;
/// Maximum length of concise summary fields.
pub const MAX_SUMMARY_BYTES: usize = 512;
/// Maximum artifact hash references per single object.
pub const MAX_ARTIFACT_REFS: usize = 64;

/// Artifact media type of a `web_search` result (`#90`). External intel is reference data only:
/// it can never be the sole evidence of a finding (see `CaseState::ensure_target_measured_evidence`).
pub const WEB_INTEL_SEARCH_MEDIA_TYPE: &str = "application/vnd.holmes.web-search+json";
/// Artifact media type of a `web_fetch` page (`#90`).
pub const WEB_INTEL_FETCH_MEDIA_TYPE: &str = "application/vnd.holmes.web-fetch+markdown";
/// Artifact media type of a native `dns_lookup` response (`#94` Item 2).
pub const DNS_LOOKUP_MEDIA_TYPE: &str = "application/vnd.holmes.dns+json";
/// Artifact media type of an operator-imported HAR/HTTP exchange (`#95` Step 3).
pub const IMPORTED_HAR_MEDIA_TYPE: &str = "application/vnd.holmes.imported-http+json";
/// Label prefix of the `web_surface_probe` summary artifact (followed by the probed origin).
pub const WEB_SURFACE_PROBE_LABEL_PREFIX: &str = "web_surface_probe ";
/// `captured_by` of out-of-band hit artifacts written by the runtime OOB listener.
pub const OOB_LISTENER_ACTOR_ID: &str = "oob-listener";
/// `tool` name recorded for `web_search` executions.
pub const WEB_SEARCH_TOOL: &str = "web_search";
/// `tool` name recorded for `web_fetch` executions.
pub const WEB_FETCH_TOOL: &str = "web_fetch";
/// Maximum number of citation / redirect URLs folded into `allowed_intel_fetch_urls` per execution.
pub const MAX_INTEL_ALLOWED_URLS_PER_EXECUTION: usize = 64;
/// Maximum length of one URL in `allowed_intel_fetch_urls`.
pub const MAX_INTEL_URL_BYTES: usize = 2048;

/// Canonical spelling of an intel URL as the ledger folds it: trimmed, `http` upgraded to
/// `https` (its default port dropped), fragment removed. `None` for anything but a plain
/// http(s) URL without embedded credentials, so such an entry never becomes a permission.
pub fn canonical_intel_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_INTEL_URL_BYTES {
        return None;
    }
    let mut url = url::Url::parse(trimmed).ok()?;
    match url.scheme() {
        "https" => {}
        "http" => {
            if url.port() == Some(80) {
                let _ = url.set_port(None);
            }
            url.set_scheme("https").ok()?;
        }
        _ => return None,
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.host_str().is_none_or(str::is_empty)
    {
        return None;
    }
    url.set_fragment(None);
    Some(url.to_string())
}

/// True for the two external-intel artifact media types (`#90`).
pub fn is_external_intel_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        WEB_INTEL_SEARCH_MEDIA_TYPE | WEB_INTEL_FETCH_MEDIA_TYPE
    )
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("case I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("case JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("case has not been opened")]
    NotInitialized,
    #[error("case revision conflict: expected {expected}, actual {actual}")]
    Conflict { expected: u64, actual: u64 },
    #[error("case log is corrupt at line {line}: {reason}")]
    Corrupt { line: usize, reason: String },
    #[error("case transition denied: {0}")]
    Denied(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn ensure(condition: bool, reason: impl Into<String>) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Denied(reason.into()))
    }
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_BYTES
        && !id.bytes().all(|b| b == b'.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub(crate) fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn valid_text(value: &str, max: usize) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && value.len() <= max
}

pub fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Open a regular private append-only file (`O_APPEND`, `0600` + `O_NOFOLLOW` on Unix) (`#100` Item 6).
pub fn open_private_append_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}
