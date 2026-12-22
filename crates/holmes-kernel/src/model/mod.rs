//! Core domain models for Holmes v4: multi-domain targets, boundary policies,
//! automatic runtime execution receipts, risk approvals, crystallized tools,
//! and multi-domain verifiable security findings.

pub mod endpoint;
pub mod execution;
pub mod finding;
pub mod fixtures;
pub mod hypergraph;
pub mod policy;
pub mod target;

pub use crate::attempt::{
    Attempt, AttemptOutcome, AttemptStatus, AttemptTokenUsage, AttributionConfidence,
    CoverageEvidenceLevel, EvidenceLink, EvidenceRelation, EvidenceSubject,
};
pub use endpoint::{
    CalibrationSource, EndpointCoverageNode, EndpointMethodCoverage, EndpointObservation,
    EndpointRoleOutcome, EndpointSignal, EndpointVectorCoverage, EnvelopeVerdict,
    MAX_ENDPOINT_NODES, MAX_ENDPOINT_OBSERVATIONS_PER_EVENT, MAX_OPERATION_VECTORS_PER_METHOD,
    MAX_SELF_REPORTED_ENDPOINT_NODES, OPERATION_VECTOR_OVERFLOW_KEY, OperationExtractorRule,
    OriginEnvelopeCalibration, OriginProtocolExtractors, endpoint_path_template, endpoint_vector,
    graphql_root_field, is_static_asset_path, is_synthetic_role, validate_bounded_json_pointer,
};
pub(crate) use endpoint::{
    MAX_ENDPOINT_INTENTS, MAX_ENDPOINT_ROLES_PER_VECTOR, MAX_ENDPOINT_STATUSES,
    MAX_ENDPOINT_VECTORS_PER_METHOD,
};
pub use execution::{
    ApprovalDecision, ApprovalRequest, ApprovalStatus, ArtifactMeta, ChatMessage, ChatRole,
    CrystallizedTool, DenialKind, ExecutionRecord, ExecutionStatus, ImportedTrafficSummary,
    MAX_IMPORTED_TRAFFIC_ENTRIES, MAX_RISK_COVERAGE_ENTRIES, OobCanaryRecord, OobDaemonCapability,
    OobHitSummary, OriginFaultSignature, RiskCoverageEntry, RiskCoverageOutcome, WebIntelUsage,
    normalize_risk_area, valid_oob_token,
};
pub use finding::{
    CHAIN_PREREQ_STEP_ID_PREFIX, CodeProofSpan, CodeSpanRole, DeferralKind, DeferredDirection,
    ErrorOracleClassification, ErrorOracleTier, Finding, FindingClaimKind, FindingClass,
    FindingCurationPatch, FindingGranularity, FindingInstance, FindingSignoff, FindingStatus,
    HttpRaceMode, HttpSequenceStep, InstanceVerificationStatus, MAX_FINDING_INSTANCES,
    MAX_INSTANCE_ARTIFACTS, MAX_ROOT_CAUSE_KEY_BYTES, MAX_STATIC_CODE_PRECONDITIONS,
    MAX_STATIC_CODE_PROOF_SPANS, MultipartPartSpec, ResolvedObjectIdSlot, SeverityCandidate,
    VerificationAssurance, VerificationOutcome, VerificationReceipt, VerificationSpec,
    can_auto_append_to_primary, can_auto_append_to_primary_in_state, classify_error_oracle,
    extract_finding_code_location, extract_finding_origins, extract_single_finding_origin,
    extract_single_finding_repo_id, extract_target_web_origins,
    finding_classes_compatible_for_consolidation, is_generic_framework_code_path, hosts_belong_to_same_app_family,
    is_non_concrete_origin_target, is_weak_structural_bac_needle, matches_same_root_cause,
    matches_same_root_cause_in_state, normalize_web_origin_url, resolve_url_object_id_slot,
    rewrite_url_object_id, sanitize_sequence_template_url, sentinel_matches_id_shape,
    substitute_fallback_random_sentinel_url, synthesize_sentinel_for_id,
    url_authority_contains_random_ipv4_macro, url_has_explicit_non_empty_path,
    validate_root_cause_key,
};
pub use fixtures::{DomainFixture, DomainFixtureBag, MAX_ACTIVE_FIXTURES_PER_ENTITY_ROLE};
pub use hypergraph::{
    FiveDimOperationKey, OperationPenetrationRecord, OuterGateEquivalenceClass, PenetrationDepth,
    RequiredAxis, compute_request_shape_hash, derive_physical_required_axes, derive_required_axes,
    derive_suggested_axes, is_self_scoped_operation,
};
pub use policy::{
    BoundaryPolicy, DenyRule, MissionMode, PendingChatHold, RiskActionClass, RiskTier, SandboxMode,
    UpstreamProxyAuthMode, UpstreamProxyConfig, WebIntelPolicy, canonical_path_variants,
    default_intel_fetch_allowed_hosts, default_osint_allowed_hosts, default_risk_rules,
    is_broad_root_ban_prefix, is_valid_http_approval_pattern, mask_proxy_url_credentials,
    normalize_deny_rule, normalize_pending_chat_hold, normalize_rule_path, wildcard_matches,
};
pub(crate) use policy::{
    normalize_rule_host, normalized_mention_haystacks, path_pattern_matches,
    validate_single_deny_rule, validate_single_pending_chat_hold,
};
pub use target::{
    ActorRole, AssetConfidence, AssetPromotionStatus, COMPLETION_GATE_SETTLED_NOTE_ID,
    CRITIC_INCONCLUSIVE_NOTE_ID, CaseExecutionPhase, CaseOperationalState, DiscoveredAsset,
    IpHeaderRotationMode, OriginPerimeterState, OriginTransportProfile,
    PARTIAL_COMPLETION_GATE_NOTE_ID, SurfaceBlockRecord, SurfaceGateKind, TargetSpec,
    canonical_origin_dedup_key, expand_cidr_or_ip_range_spec, expand_target_specs,
    host_matches_domain_rule, ipv4_range_to_minimal_cidrs, ipv6_range_to_minimal_cidrs,
    upsert_target_deduping_origin,
};
