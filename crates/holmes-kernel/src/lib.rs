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

mod cache;
pub mod cognition;
pub mod events;
pub mod mind_palace;
pub mod model;
pub mod program;
pub mod projection;
pub mod state;
pub mod store;

#[cfg(test)]
mod tests;

pub use cognition::{
    CognitionNote, CognitiveBasis, DeadEnd, Gap, GapStatus, Goal, GoalStatus, Hypothesis,
    HypothesisStatus, ImplementationAssumption, Intent, IntentAffinity, IntentKind, IntentStatus,
    Invariant, NoteKind, Primitive, ProductModel, ProductModelEntry, ProductModelEntryKind,
    RequirementSource, StaleReference, VersionedObject, VersionedObjectRef, capability_matches,
};
pub use events::{Event, LedgerEntry};
pub use mind_palace::{
    EpisodicCard, MindPalaceEntry, MindPalaceHit, MindPalaceKind, MindPalaceSearchQuery,
    MindPalaceSearchResult, MindPalaceStore,
};
pub use model::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, ArtifactMeta, AssetConfidence,
    AssetPromotionStatus, BoundaryPolicy, CaseOperationalState, ChatMessage, ChatRole,
    CrystallizedTool, DenyRule, DiscoveredAsset, EndpointCoverageNode, EndpointMethodCoverage,
    EndpointObservation, EndpointRoleOutcome, EndpointSignal, EndpointVectorCoverage,
    ExecutionRecord, ExecutionStatus, Finding, FindingClass, FindingCurationPatch,
    FindingGranularity, FindingInstance, FindingSignoff, FindingStatus, HttpSequenceStep,
    InstanceVerificationStatus, MAX_ENDPOINT_NODES, MAX_ENDPOINT_OBSERVATIONS_PER_EVENT,
    MAX_FINDING_INSTANCES, MAX_INSTANCE_ARTIFACTS, MAX_ROOT_CAUSE_KEY_BYTES, ResolvedObjectIdSlot,
    RiskActionClass, RiskTier, SandboxMode, SeverityCandidate, TargetSpec, VerificationOutcome,
    VerificationReceipt, VerificationSpec, can_auto_append_to_primary, default_osint_allowed_hosts,
    endpoint_path_template, endpoint_vector, extract_finding_origins,
    extract_single_finding_origin, extract_target_web_origins,
    finding_classes_compatible_for_consolidation, graphql_root_field,
    is_non_concrete_origin_target, is_static_asset_path, is_synthetic_role,
    is_weak_structural_bac_needle, matches_same_root_cause, normalize_deny_rule,
    normalize_web_origin_url, resolve_url_object_id_slot, rewrite_url_object_id,
    sanitize_sequence_template_url, sentinel_matches_id_shape,
    substitute_fallback_random_sentinel_url, synthesize_sentinel_for_id, validate_root_cause_key,
};
pub use program::{
    AssetProgram, AssetProgramOverview, AssetProgramStore, derive_program_seed_from_case,
    sanitize_slug,
};
pub use projection::{
    AnchorView, AttackGraphEdge, AttackGraphNode, AttackGraphView, BlackboardView, CaseOverview,
    EndpointCoverageFilter, EndpointCoverageView, EventQuery, EventQueryPage, EventRecordView,
    ScopedContextLens,
};
pub use state::CaseState;
pub use store::CaseStore;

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

pub(crate) fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
