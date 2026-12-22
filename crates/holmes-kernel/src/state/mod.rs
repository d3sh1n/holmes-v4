//! Deterministic pure state fold (`CaseState::apply`) for Holmes v4.
//!
//! Enforces integrity and ONLY the two hard boundaries:
//! 1. **Risk Gate #1**: operator-only boundary/policy mutations & approval resolutions.
//! 2. **Truth Gate #2**: artifact-grounded `FindingProposed` -> independent
//!    `Verifier` `FindingVerified` -> operator-only `FindingSigned`.
//!
//! Exploration events (`ExecutionRecorded`, `ProductModelUpserted`, `IntentUpserted`,
//! `PrimitiveRecorded`, `GapUpserted`, `DeadEndRecorded`, `ToolCrystallized`, etc.)
//! are validated for structural integrity only and never impose bureaucratic ceremony.

mod apply;
pub mod backward_subgoals;
mod clock;
mod leads;
mod penetration;
mod scheduler;
mod scope_risk;
mod settlement;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::attempt::{
    Attempt, AttemptOutcome, AttemptStatus, AttributionConfidence, CoverageEvidenceLevel,
    EvidenceLink, EvidenceRelation, EvidenceSubject,
};
use crate::capability::{
    CapabilityContract, CrossOriginTrustEdge, FindingCapabilityYield, PrerequisiteSet,
};
use crate::cognition::{
    AnomalyLead, BlockedEdge, CognitionNote, DeadEnd, Gap, Goal, Hypothesis,
    ImplementationAssumption, Intent, IntentStatus, Invariant, Primitive, ProductModel,
    SettlementVerdict, VersionedObject,
};
use crate::dataflow::ParameterDataflowGraph;
use crate::events::LedgerEntry;
use crate::mind_palace::EpisodicCard;
use crate::model::{
    ApprovalRequest, ArtifactMeta, BoundaryPolicy, CaseOperationalState, ChatMessage,
    CrystallizedTool, DiscoveredAsset, DomainFixtureBag, EndpointCoverageNode, EndpointObservation,
    EndpointSignal, ExecutionRecord, Finding, FindingStatus, FiveDimOperationKey, OobCanaryRecord,
    OperationPenetrationRecord, OriginEnvelopeCalibration, OriginFaultSignature,
    OriginPerimeterState, OriginProtocolExtractors, OriginTransportProfile,
    OuterGateEquivalenceClass, PenetrationDepth, RequiredAxis, RiskCoverageEntry,
    RiskCoverageOutcome, SurfaceBlockRecord, TargetSpec, VerificationOutcome,
    endpoint_path_template, is_static_asset_path, normalize_web_origin_url,
};
use crate::wire_plan::{
    DifferentialExperimentRecord, PendingMicroCritic, WirePlanExecution, WirePlanSpec,
};
use crate::workflow_state::{
    ObservedEntityStateSnapshot, WorkflowStateGraph, WorkflowTransitionCoverageEntry,
};

pub use clock::{MAX_SUSPENDED_INTERVALS, RuntimeActiveClock};
pub use scheduler::{clamp_campaign_role_intent_priority, is_session_mutating_intent};
pub use settlement::dead_end_matches_intent;

/// Program display names kept on one Case. A program renamed more often than this keeps only
/// its most recent names.
pub const MAX_CASE_PROGRAM_NAMES: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseState {
    pub initialized: bool,
    pub case_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_id: Option<String>,
    /// Display names the linked `AssetProgram` has carried on this Case (`#90`). A rename
    /// adds the new name and keeps the old one: the web-intel leak guard refuses all of them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub program_names: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus_targets: Vec<String>,
    pub objective: String,
    pub revision: u64,
    pub head_hash: String,
    pub operational_state: CaseOperationalState,
    pub targets: BTreeMap<String, TargetSpec>,
    /// Target keys explicitly removed or rejected by the Operator on this Case so parent
    /// `AssetProgram` background syncs never silently re-import them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub suppressed_target_keys: BTreeSet<String>,
    #[serde(default)]
    pub discovered_assets: BTreeMap<String, DiscoveredAsset>,
    pub policy: BoundaryPolicy,

    // --- Runtime auto-captured evidence & executions ---
    pub artifacts: BTreeMap<String, ArtifactMeta>,
    pub executions: BTreeMap<String, ExecutionRecord>,
    pub crystallized_tools: BTreeMap<String, CrystallizedTool>,

    // --- Structured endpoint coverage: origin + path_template -> per-role outcomes ---
    /// Left out of the serialized Case payload on purpose: it can hold thousands of
    /// nodes, so the console reads it through the paged `endpoint_coverage_view`.
    #[serde(default, skip_serializing)]
    pub endpoints: BTreeMap<String, EndpointCoverageNode>,
    /// Count of endpoint observations dropped after reaching node caps.
    #[serde(default, skip_serializing)]
    pub endpoint_nodes_dropped: u64,
    /// O(1) index of wire/recorded endpoint observations keyed by artifact BLAKE3 hash (`#106`).
    #[serde(default, skip_serializing)]
    pub obs_by_artifact: BTreeMap<String, EndpointObservation>,
    /// O(1) bounded wire observation index keyed by `(origin, path_template, method_upper)` (`#106`).
    #[serde(default, skip_serializing)]
    pub method_wire_index: BTreeMap<(String, String, String), Vec<EndpointObservation>>,

    // --- External vulnerability intel (#90), folded from `ExecutionRecorded` events ---
    /// Successful `web_search` executions recorded on this Case.
    #[serde(default)]
    pub web_searches_used: u32,
    /// Successful `web_fetch` executions recorded on this Case.
    #[serde(default)]
    pub web_fetches_used: u32,
    /// A `web_search` / `web_fetch` has succeeded on this Case. Everything the agents read
    /// since is untrusted third-party input, so evidence provenance and the host-side
    /// execution gate stay in force for the rest of the Case.
    #[serde(default)]
    pub has_ingested_external_intel: bool,
    /// Intents that directly executed or consumed external web intelligence (`#94` Item 1).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub intel_tainted_intents: BTreeSet<String>,
    /// Actor IDs that directly executed or consumed external web intelligence (`#94` Item 1).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub intel_tainted_actors: BTreeSet<String>,
    /// Operator-approved action patterns explicitly granted AFTER external web intelligence
    /// was ingested on this Case (`#100` Item 1).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub post_intel_approved_patterns: BTreeSet<String>,
    /// Artifacts produced by in-scope target measurement (folded at `ExecutionRecorded`).
    #[serde(default, skip_serializing)]
    pub target_measured_artifacts: BTreeSet<String>,
    /// URLs `web_fetch` may retrieve: search citations plus validated cross-host redirect targets.
    #[serde(default)]
    pub allowed_intel_fetch_urls: BTreeSet<String>,
    /// Subset of `allowed_intel_fetch_urls` granted by a redirect. These never grant another hop.
    #[serde(default)]
    pub derived_intel_fetch_urls: BTreeSet<String>,

    // --- #94 Item 9: Origin Fault / Soft-500 Baseline ---
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_fault_baselines: BTreeMap<String, Vec<OriginFaultSignature>>,
    #[serde(default, skip_serializing)]
    pub origin_5xx_clusters: BTreeMap<(String, u16, u64), BTreeSet<String>>,

    // --- #95 Step 2: 2D Empirical Risk Coverage Ledger ---
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub risk_coverage: BTreeMap<String, RiskCoverageEntry>,

    // --- Risk Gate #1 ---
    pub approvals: BTreeMap<String, ApprovalRequest>,

    // --- Interactive dialogue & mid-run steering ---
    pub chat_messages: Vec<ChatMessage>,

    // --- Lightweight business-logic cognition (versioned + stale-ref tracked) ---
    pub product_models: BTreeMap<String, VersionedObject<ProductModel>>,
    pub invariants: BTreeMap<String, VersionedObject<Invariant>>,
    pub assumptions: BTreeMap<String, VersionedObject<ImplementationAssumption>>,
    pub hypotheses: BTreeMap<String, Hypothesis>,
    pub notes: BTreeMap<String, CognitionNote>,

    // --- Dual-frequency & Gen-4 bidirectional blackboard ---
    pub goals: BTreeMap<String, Goal>,
    pub intents: BTreeMap<String, Intent>,
    pub primitives: BTreeMap<String, Primitive>,
    pub gaps: BTreeMap<String, Gap>,
    pub dead_ends: BTreeMap<String, DeadEnd>,

    // --- Truth Gate #2 ---
    pub findings: BTreeMap<String, Finding>,

    // --- Cross-Case Prior Memory ---
    pub mind_palace_directory: Option<String>,
    pub imported_cards: BTreeMap<String, EpisodicCard>,

    // --- #83 Layer 3: Last Mission Run Tuning Digest ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_mission_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tuning_digest: Option<String>,

    // --- #99: Deferred / Deprioritized / Stalled Workstream Ledger & Activity Clocks ---
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deferred_directions: BTreeMap<String, crate::model::DeferredDirection>,
    /// Persistent Human-in-the-Loop Operator Action Inbox (`v4.6.7`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operator_actions: BTreeMap<String, crate::operator_action::OperatorActionItem>,
    #[serde(default, skip_serializing)]
    pub operator_action_by_dedup: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub declined_operator_action_dedups: BTreeMap<String, String>,
    #[serde(default, skip_serializing)]
    pub intent_activity_ms: BTreeMap<String, (u64, u64)>,
    #[serde(default, skip_serializing)]
    pub finding_proposed_at_ms: BTreeMap<String, u64>,

    // --- Holmes v4.1: 5-D Penetration Hypergraph, Outer-Gate Classes, Fixtures & Leads ---
    #[serde(default, skip_serializing)]
    pub penetration_ledger: BTreeMap<FiveDimOperationKey, OperationPenetrationRecord>,
    #[serde(default, skip_serializing)]
    pub outer_gate_classes: BTreeMap<String, OuterGateEquivalenceClass>,
    #[serde(default, skip_serializing_if = "DomainFixtureBag::is_empty")]
    pub fixture_bag: DomainFixtureBag,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub anomaly_leads: BTreeMap<String, AnomalyLead>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub blocked_edges: BTreeMap<String, BlockedEdge>,
    #[serde(default)]
    pub credential_epoch: u64,
    #[serde(default, skip_serializing)]
    pub last_operator_action_revision: u64,
    /// Monotonic revision watermark updated ONLY when `A7` structured recon state changes
    /// (`CognitionNoteRecorded`, `CognitionNotesBatchRecorded`, or wire expiration of a live `note-env-*`).
    #[serde(default, skip_serializing)]
    pub last_recon_mutated_revision: u64,
    #[serde(default, skip_serializing)]
    pub unauth_gate_candidates: BTreeMap<(String, u16, String), BTreeSet<FiveDimOperationKey>>,
    #[serde(default, skip_serializing)]
    pub origin_5xx_skeletons: BTreeMap<(String, String), BTreeSet<String>>,

    // --- Holmes v4.2 Stage 2: Per-Origin Business-Code Envelope Calibration ---
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_envelope_calibrations: BTreeMap<String, OriginEnvelopeCalibration>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_protocol_extractors: BTreeMap<String, OriginProtocolExtractors>,
    #[serde(default, skip_serializing)]
    pub pending_login_codes: BTreeMap<String, BTreeSet<String>>,

    // --- Cognitive Architecture Optimization (`WP1`, `WP5`, `WP6`, `WP9` B2b) ---
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attempts: BTreeMap<String, Attempt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_links: Vec<EvidenceLink>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub oob_canaries: BTreeMap<String, OobCanaryRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wire_plan_executions: BTreeMap<String, WirePlanExecution>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub crystallized_wire_plans: BTreeMap<String, WirePlanSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub differential_experiments: BTreeMap<String, DifferentialExperimentRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_micro_critics: BTreeMap<String, PendingMicroCritic>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub finding_preflight_receipts: BTreeMap<String, Vec<crate::model::VerificationReceipt>>,
    #[serde(default)]
    pub parameter_dataflow: ParameterDataflowGraph,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workflow_state_graphs: BTreeMap<String, WorkflowStateGraph>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workflow_transition_coverage: BTreeMap<String, WorkflowTransitionCoverageEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entity_state_snapshots: BTreeMap<String, ObservedEntityStateSnapshot>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capability_contracts: BTreeMap<String, CapabilityContract>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub gap_prerequisites: BTreeMap<String, PrerequisiteSet>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub surface_prerequisites: BTreeMap<String, PrerequisiteSet>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cross_origin_trust_edges: BTreeMap<String, CrossOriginTrustEdge>,
    // --- Compositional Chaining & Perimeter Resilience (`v4.6.1` `VC1`–`VC3`) ---
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub finding_capability_yields: BTreeMap<String, FindingCapabilityYield>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub finding_chained_from: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_transport_profiles: BTreeMap<String, OriginTransportProfile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_perimeter_states: BTreeMap<String, OriginPerimeterState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub surface_block_records: BTreeMap<String, SurfaceBlockRecord>,

    // --- Deterministic In-Memory Secondary Indices (Symmetric #[serde(skip)]) ---
    #[serde(skip)]
    pub executions_by_attempt: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub attempts_by_intent: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub evidence_by_subject: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub evidence_by_artifact: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    pub origin_prior_working_paths: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip)]
    pub origin_recent_block_window: BTreeMap<String, Vec<(String, u16, Option<String>)>>,
    #[serde(skip)]
    pub origin_consecutive_live_responses: BTreeMap<String, u32>,
    #[serde(skip)]
    pub origin_provisional_clean_reads: BTreeMap<String, u32>,
    #[serde(skip)]
    pub origin_ban_roles_by_path: BTreeMap<(String, String), BTreeSet<String>>,
    #[serde(skip)]
    pub capability_consecutive_blocked: BTreeMap<String, u32>,
    #[serde(skip)]
    pub capability_failed_targets: BTreeSet<(String, String)>,
    #[serde(skip)]
    pub capability_unlocked_reverify_findings: BTreeMap<String, u64>,

    // --- Holmes v4.2.2 P3.3: Effective Active Elapsed Clock (Symmetric #[serde(skip)]) ---
    #[serde(skip)]
    pub active_clock: RuntimeActiveClock,
}

impl Default for CaseState {
    fn default() -> Self {
        Self {
            initialized: false,
            case_id: String::new(),
            program_id: None,
            program_names: BTreeSet::new(),
            focus_targets: Vec::new(),
            objective: String::new(),
            revision: 0,
            head_hash: LedgerEntry::GENESIS_PREV_HASH.to_string(),
            operational_state: CaseOperationalState::Active,
            targets: BTreeMap::new(),
            suppressed_target_keys: BTreeSet::new(),
            discovered_assets: BTreeMap::new(),
            policy: BoundaryPolicy::default(),
            artifacts: BTreeMap::new(),
            executions: BTreeMap::new(),
            crystallized_tools: BTreeMap::new(),
            endpoints: BTreeMap::new(),
            endpoint_nodes_dropped: 0,
            obs_by_artifact: BTreeMap::new(),
            method_wire_index: BTreeMap::new(),
            web_searches_used: 0,
            web_fetches_used: 0,
            has_ingested_external_intel: false,
            intel_tainted_intents: BTreeSet::new(),
            intel_tainted_actors: BTreeSet::new(),
            post_intel_approved_patterns: BTreeSet::new(),
            target_measured_artifacts: BTreeSet::new(),
            allowed_intel_fetch_urls: BTreeSet::new(),
            derived_intel_fetch_urls: BTreeSet::new(),
            origin_fault_baselines: BTreeMap::new(),
            origin_5xx_clusters: BTreeMap::new(),
            risk_coverage: BTreeMap::new(),
            approvals: BTreeMap::new(),
            chat_messages: Vec::new(),
            product_models: BTreeMap::new(),
            invariants: BTreeMap::new(),
            assumptions: BTreeMap::new(),
            hypotheses: BTreeMap::new(),
            notes: BTreeMap::new(),
            goals: BTreeMap::new(),
            intents: BTreeMap::new(),
            primitives: BTreeMap::new(),
            gaps: BTreeMap::new(),
            dead_ends: BTreeMap::new(),
            findings: BTreeMap::new(),
            mind_palace_directory: None,
            imported_cards: BTreeMap::new(),
            last_mission_run_id: None,
            active_tuning_digest: None,
            deferred_directions: BTreeMap::new(),
            operator_actions: BTreeMap::new(),
            operator_action_by_dedup: BTreeMap::new(),
            declined_operator_action_dedups: BTreeMap::new(),
            intent_activity_ms: BTreeMap::new(),
            finding_proposed_at_ms: BTreeMap::new(),
            penetration_ledger: BTreeMap::new(),
            outer_gate_classes: BTreeMap::new(),
            fixture_bag: DomainFixtureBag::default(),
            anomaly_leads: BTreeMap::new(),
            blocked_edges: BTreeMap::new(),
            credential_epoch: 0,
            last_operator_action_revision: 0,
            last_recon_mutated_revision: 0,
            unauth_gate_candidates: BTreeMap::new(),
            origin_5xx_skeletons: BTreeMap::new(),
            origin_envelope_calibrations: BTreeMap::new(),
            origin_protocol_extractors: BTreeMap::new(),
            pending_login_codes: BTreeMap::new(),
            attempts: BTreeMap::new(),
            evidence_links: Vec::new(),
            oob_canaries: BTreeMap::new(),
            wire_plan_executions: BTreeMap::new(),
            crystallized_wire_plans: BTreeMap::new(),
            differential_experiments: BTreeMap::new(),
            pending_micro_critics: BTreeMap::new(),
            finding_preflight_receipts: BTreeMap::new(),
            parameter_dataflow: ParameterDataflowGraph::default(),
            workflow_state_graphs: BTreeMap::new(),
            workflow_transition_coverage: BTreeMap::new(),
            entity_state_snapshots: BTreeMap::new(),
            capability_contracts: BTreeMap::new(),
            gap_prerequisites: BTreeMap::new(),
            surface_prerequisites: BTreeMap::new(),
            cross_origin_trust_edges: BTreeMap::new(),
            finding_capability_yields: BTreeMap::new(),
            finding_chained_from: BTreeMap::new(),
            origin_transport_profiles: BTreeMap::new(),
            origin_perimeter_states: BTreeMap::new(),
            surface_block_records: BTreeMap::new(),
            executions_by_attempt: BTreeMap::new(),
            attempts_by_intent: BTreeMap::new(),
            evidence_by_subject: BTreeMap::new(),
            evidence_by_artifact: BTreeMap::new(),
            origin_prior_working_paths: BTreeMap::new(),
            origin_recent_block_window: BTreeMap::new(),
            origin_consecutive_live_responses: BTreeMap::new(),
            origin_provisional_clean_reads: BTreeMap::new(),
            origin_ban_roles_by_path: BTreeMap::new(),
            capability_consecutive_blocked: BTreeMap::new(),
            capability_failed_targets: BTreeSet::new(),
            capability_unlocked_reverify_findings: BTreeMap::new(),
            active_clock: RuntimeActiveClock::default(),
        }
    }
}

/// Derived Case execution domain profile (`v4.6.4`), computed purely from `CaseState.targets`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseDomainProfile {
    /// Only local source repository targets (plus optional `BinaryFile`), no network/web origins.
    PureWhitebox,
    /// Combines at least one `RepoPath` with at least one network/web/container target.
    Greybox,
    /// Network/web/binary/container targets with no `RepoPath` (0-byte delta vs legacy black-box).
    BlackboxNetwork,
}

impl CaseState {
    pub fn has_repo_target(&self) -> bool {
        self.targets
            .values()
            .any(|t| matches!(t, TargetSpec::RepoPath { .. }))
    }

    pub fn has_network_target(&self) -> bool {
        self.targets.values().any(|t| {
            matches!(
                t,
                TargetSpec::Organization { .. }
                    | TargetSpec::DomainWildcard { .. }
                    | TargetSpec::WebOrigin { .. }
                    | TargetSpec::HostPort { .. }
                    | TargetSpec::Cidr { .. }
                    | TargetSpec::ContainerLab { .. }
            )
        })
    }

    pub fn domain_profile(&self) -> CaseDomainProfile {
        match (self.has_repo_target(), self.has_network_target()) {
            (true, false) => CaseDomainProfile::PureWhitebox,
            (true, true) => CaseDomainProfile::Greybox,
            (false, _) => CaseDomainProfile::BlackboxNetwork,
        }
    }

    pub fn is_pure_whitebox(&self) -> bool {
        self.domain_profile() == CaseDomainProfile::PureWhitebox
    }

    /// Apply one verified `LedgerEntry` deterministically, validating security
    /// and integrity invariants before mutating state.
    pub fn apply(&mut self, entry: &LedgerEntry) -> Result<()> {
        self.apply_inner(entry, false, None)
    }

    /// Replay a hash-verified historical `LedgerEntry` already committed on disk (`#57`):
    /// normalizes legacy host/port/bracket syntax and relaxes newly introduced stricter
    /// write-time guards so existing Cases never break across upgrades.
    pub fn apply_replay(&mut self, entry: &LedgerEntry) -> Result<()> {
        self.apply_inner(entry, true, None)
    }

    /// Replay a hash-verified historical `LedgerEntry` together with its raw JSON line (`#74.2`)
    /// so schema-migration heuristics only trigger when a field was genuinely absent on disk.
    pub fn apply_replay_with_raw(
        &mut self,
        entry: &LedgerEntry,
        raw_line: Option<&str>,
    ) -> Result<()> {
        self.apply_inner(entry, true, raw_line)
    }

    /// Return recorded `Attempt`s for `intent_id` plus a deterministic synthesized
    /// `legacy-attempt-<intent_id>-1` (`attribution_confidence = Inferred`) whenever legacy
    /// `attempt_id == None` executions exist for that intent (`10.1 #1-#2`).
    pub fn effective_attempts_for_intent(&self, intent_id: &str) -> Vec<Attempt> {
        let mut out: Vec<Attempt> = Vec::new();
        let legacy_execs: Vec<&ExecutionRecord> = self
            .executions
            .values()
            .filter(|rec| rec.intent_id.as_deref() == Some(intent_id) && rec.attempt_id.is_none())
            .collect();
        if !legacy_execs.is_empty() {
            let first = legacy_execs[0];
            let started_at_ms = legacy_execs
                .iter()
                .map(|r| r.started_at_ms)
                .min()
                .unwrap_or(0);
            let max_finish = legacy_execs
                .iter()
                .map(|r| r.finished_at_ms.unwrap_or(r.started_at_ms))
                .max()
                .unwrap_or(started_at_ms);
            let intent_opt = self.intents.get(intent_id);
            let (status, outcome, finished_at_ms) = match intent_opt.map(|i| i.status) {
                Some(IntentStatus::Completed | IntentStatus::Merged) => (
                    AttemptStatus::Succeeded,
                    Some(AttemptOutcome::Completed),
                    Some(max_finish),
                ),
                Some(IntentStatus::Parked) => (
                    AttemptStatus::Succeeded,
                    Some(AttemptOutcome::Parked),
                    Some(max_finish),
                ),
                Some(IntentStatus::Exhausted) => (
                    AttemptStatus::Succeeded,
                    Some(AttemptOutcome::Exhausted),
                    Some(max_finish),
                ),
                Some(IntentStatus::Claimed) => (AttemptStatus::Running, None, None),
                _ => (
                    AttemptStatus::OutcomeUnknown,
                    Some(AttemptOutcome::OutcomeUnknown),
                    Some(max_finish),
                ),
            };
            let worker_id = if !first.actor_id.trim().is_empty() {
                first.actor_id.clone()
            } else {
                intent_opt
                    .and_then(|i| i.claimed_by.clone())
                    .unwrap_or_else(|| "legacy".to_string())
            };
            out.push(Attempt {
                id: format!("legacy-attempt-{intent_id}-1"),
                intent_id: intent_id.to_string(),
                hypothesis_id: intent_opt.and_then(|i| i.hypothesis_id.clone()),
                parent_attempt_id: None,
                worker_id,
                actor: first.actor,
                model_route: "legacy".to_string(),
                provider_id: None,
                prompt_snapshot_hash: None,
                tool_snapshot_hash: None,
                started_at_ms,
                finished_at_ms,
                status,
                turn_budget: 0,
                token_budget: None,
                tokens_used: Default::default(),
                tool_call_count: legacy_execs.len() as u32,
                lineage_capsule_hash: None,
                outcome,
                mounted_card_ids: BTreeSet::new(),
                explicitly_cited_card_ids: BTreeSet::new(),
                attribution_confidence: AttributionConfidence::Inferred,
                updated_at_revision: intent_opt
                    .map(|i| i.updated_at_revision)
                    .unwrap_or(self.revision),
            });
        }

        if let Some(ids) = self.attempts_by_intent.get(intent_id) {
            for aid in ids {
                if let Some(att) = self.attempts.get(aid) {
                    out.push(att.clone());
                }
            }
        } else {
            let mut recorded: Vec<Attempt> = self
                .attempts
                .values()
                .filter(|a| a.intent_id == intent_id)
                .cloned()
                .collect();
            recorded.sort_by(|a, b| {
                a.started_at_ms
                    .cmp(&b.started_at_ms)
                    .then_with(|| a.id.cmp(&b.id))
            });
            out.extend(recorded);
        }
        out
    }

    /// Pre-indexed view of `findings`, `risk_coverage`, settled `intents`, and `CoverageCell`
    /// `evidence_links` keyed by `(normalized_origin_lc, path)` so batch `completion_audit()`
    /// evaluates all audited surfaces in `O(S + F + R + I + L)` instead of `O(S * (F + R + I + L))`.
    pub(crate) fn build_surface_coverage_preindex(&self) -> SurfaceCoveragePreindex<'_> {
        let mut idx = SurfaceCoveragePreindex::default();
        for f in self.findings.values() {
            if f.status == FindingStatus::Rejected {
                continue;
            }
            let pos = idx.findings.len();
            idx.findings.push(f);
            for s in f.covered_concrete_operation_surfaces() {
                idx.insert_finding(&s, pos);
            }
            idx.insert_finding(&f.target, pos);
        }
        for entry in self.risk_coverage.values() {
            let pos = idx.risk_coverage.len();
            idx.risk_coverage.push(entry);
            idx.insert_risk_coverage(&entry.surface_key, pos);
        }
        for intent in self.intents.values() {
            if !matches!(
                intent.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged
            ) {
                continue;
            }
            let pos = idx.settled_intents.len();
            idx.settled_intents.push(intent);
            if let Some(ref t) = intent.target {
                idx.insert_intent_surface(t, pos);
            }
            if let Some(ref dc) = intent.domain_cell {
                idx.insert_intent_surface(dc, pos);
            }
            match &intent.settlement_verdict {
                Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes,
                    ..
                }) => {
                    for h in guard_evidence_hashes {
                        if let Some(obs) = self.resolve_observation_by_artifact(h) {
                            let oo = normalize_web_origin_url(&obs.origin)
                                .unwrap_or_else(|| obs.origin.trim().to_string())
                                .to_ascii_lowercase();
                            idx.insert_intent_origin_path(oo, obs.path_template, pos);
                        }
                    }
                }
                Some(SettlementVerdict::Opaque { raw_hashes, .. }) => {
                    for h in raw_hashes {
                        if let Some(obs) = self.resolve_observation_by_artifact(h) {
                            let oo = normalize_web_origin_url(&obs.origin)
                                .unwrap_or_else(|| obs.origin.trim().to_string())
                                .to_ascii_lowercase();
                            idx.insert_intent_origin_path(oo, obs.path_template, pos);
                        }
                    }
                }
                _ => {}
            }
        }
        for link in &self.evidence_links {
            if let EvidenceSubject::CoverageCell { key } = &link.subject {
                let cell_surface = key.split('#').next().unwrap_or(key);
                let pos = idx.evidence_links.len();
                idx.evidence_links.push(link);
                idx.insert_link(cell_surface, pos);
            }
        }
        idx
    }

    /// Unified deterministic query over `endpoints`, `penetration_ledger`, `risk_coverage`,
    /// `findings`, `intents`, and `evidence_links` (`8.3`, `13.2 #3`).
    pub fn evaluate_surface_coverage_level(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
        operation: &str,
        risk_area: Option<&str>,
    ) -> CoverageEvidenceLevel {
        self.evaluate_surface_coverage_level_with_preindex(
            origin,
            path_template,
            method,
            operation,
            risk_area,
            None,
        )
    }

    pub(crate) fn evaluate_surface_coverage_level_with_preindex(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
        operation: &str,
        risk_area: Option<&str>,
        preindex: Option<&SurfaceCoveragePreindex<'_>>,
    ) -> CoverageEvidenceLevel {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let norm_origin_lc = norm_origin.to_ascii_lowercase();
        let pt_trimmed = path_template.trim();
        let pt_owned = if pt_trimmed.is_empty() {
            "/".to_string()
        } else if pt_trimmed.contains('{') {
            pt_trimmed.to_string()
        } else {
            endpoint_path_template(pt_trimmed)
        };
        let pt = pt_owned.as_str();
        let m_up = method.trim().to_ascii_uppercase();
        let norm_op = if EndpointObservation::is_default_operation(operation) {
            EndpointObservation::DEFAULT_OPERATION.to_string()
        } else {
            operation.trim().to_string()
        };
        let norm_area = risk_area.and_then(|ra| {
            let t = ra.trim();
            if t.is_empty() {
                None
            } else {
                Some(
                    crate::model::normalize_risk_area(t)
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| t.to_ascii_lowercase()),
                )
            }
        });

        if is_static_asset_path(pt)
            && matches!(m_up.as_str(), "GET" | "HEAD" | "OPTIONS" | "*" | "")
        {
            return CoverageEvidenceLevel::NotApplicable;
        }

        let surface_matches = |raw_sk: &str| -> bool {
            let trimmed = raw_sk.trim();
            if trimmed.is_empty() {
                return false;
            }
            let (without_op, sk_op) = if let Some(rest) = trimmed.strip_suffix(']')
                && let Some((head, op_part)) = rest.rsplit_once(" [")
            {
                (head.trim(), Some(op_part.trim()))
            } else {
                (trimmed, None)
            };
            if let Some(op_s) = sk_op
                && norm_op != EndpointObservation::DEFAULT_OPERATION
                && !op_s.eq_ignore_ascii_case(&norm_op)
            {
                return false;
            }
            let (sk_method, url_or_path) = match without_op.split_once(' ') {
                Some((m_tok, rest))
                    if matches!(
                        m_tok.trim().to_ascii_uppercase().as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "*"
                    ) =>
                {
                    (Some(m_tok.trim().to_ascii_uppercase()), rest.trim())
                }
                _ => (None, without_op),
            };
            if let Some(ref sm) = sk_method
                && sm != "*"
                && !m_up.is_empty()
                && m_up != "*"
                && sm != &m_up
            {
                return false;
            }
            if url_or_path.starts_with("http://") || url_or_path.starts_with("https://") {
                let Some((sk_orig, parsed)) = parse_normalized_origin_and_url(url_or_path) else {
                    return false;
                };
                if !sk_orig.eq_ignore_ascii_case(&norm_origin) {
                    return false;
                }
                let sk_pt = endpoint_path_template(parsed.path());
                let sk_pt = if sk_pt.is_empty() {
                    "/"
                } else {
                    sk_pt.as_str()
                };
                sk_pt == pt || parsed.path() == pt
            } else if url_or_path.starts_with('/') {
                let before_q = url_or_path.split('?').next().unwrap_or(url_or_path);
                endpoint_path_template(before_q) == pt || before_q == pt
            } else {
                false
            }
        };

        let area_matches = |cand_area: &str| -> bool {
            let Some(ref want) = norm_area else {
                return true;
            };
            let norm_cand = crate::model::normalize_risk_area(cand_area)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| cand_area.trim().to_ascii_lowercase());
            &norm_cand == want
        };

        let mut saw_not_applicable = false;
        let mut saw_needs_follow_up = false;
        let mut has_valid_ruled_out = false;
        let mut has_differentiated = false;
        let mut baseline_withdrawn = false;

        // 1. Inspect active Findings covering this surface.
        let mut check_finding = |f: &Finding| -> Option<CoverageEvidenceLevel> {
            if f.status == FindingStatus::Rejected {
                return None;
            }
            if let Some(ref want) = norm_area
                && !f.class.matches_risk_area(want)
            {
                return None;
            }
            let covers_surface = f
                .covered_concrete_operation_surfaces()
                .iter()
                .any(|s| surface_matches(s))
                || surface_matches(&f.target);
            if !covers_surface {
                return None;
            }
            if f.status == FindingStatus::Candidate
                && let Some(last) = f.verifications.last()
                && f.receipt_matches_current_contract(last)
                && last.outcome == VerificationOutcome::PendingAsyncOob
            {
                return Some(CoverageEvidenceLevel::Inconclusive);
            }
            has_differentiated = true;
            None
        };
        if let Some(idx) = preindex {
            for f in idx.candidate_findings(&norm_origin_lc, pt) {
                if let Some(lvl) = check_finding(f) {
                    return lvl;
                }
            }
        } else {
            for f in self.findings.values() {
                if let Some(lvl) = check_finding(f) {
                    return lvl;
                }
            }
        }

        // 2. Inspect `risk_coverage` entries for `(surface, risk_area)`.
        let mut check_risk_cov = |entry: &RiskCoverageEntry| -> Option<CoverageEvidenceLevel> {
            if !surface_matches(&entry.surface_key) || !area_matches(&entry.risk_area) {
                return None;
            }
            match entry.outcome {
                RiskCoverageOutcome::NotApplicable => {
                    saw_not_applicable = true;
                }
                RiskCoverageOutcome::NeedsFollowUp => {
                    saw_needs_follow_up = true;
                }
                RiskCoverageOutcome::Reported => {
                    if let Some(ref fid) = entry.finding_id
                        && let Some(f) = self.findings.get(fid)
                        && f.status != FindingStatus::Rejected
                    {
                        if f.status == FindingStatus::Candidate
                            && f.verifications.last().is_some_and(|last| {
                                f.receipt_matches_current_contract(last)
                                    && last.outcome == VerificationOutcome::PendingAsyncOob
                            })
                        {
                            return Some(CoverageEvidenceLevel::Inconclusive);
                        }
                        has_differentiated = true;
                    }
                }
                RiskCoverageOutcome::RuledOut | RiskCoverageOutcome::NoIssueObserved => {
                    let mut owner_ok = true;
                    if let Some(ref oh) = entry.owner_control_artifact_hash
                        && let Some(obs) = self.resolve_observation_by_artifact(oh)
                        && !self.is_obs_strict_physical_business_success(&obs)
                    {
                        owner_ok = false;
                        baseline_withdrawn = true;
                    }
                    if owner_ok && !entry.artifact_hashes.is_empty() {
                        let any_valid_wire = entry.artifact_hashes.iter().any(|h| {
                            self.resolve_observation_by_artifact(h).is_some_and(|obs| {
                                obs.on_wire
                                    && !self.is_obs_default_outer_gate_block(&obs)
                                    && (obs.status.is_some_and(|s| !(200..300).contains(&s))
                                        || self.is_obs_default_business_success(&obs)
                                        || entry.owner_control_artifact_hash.is_some())
                            })
                        });
                        if !any_valid_wire
                            && entry.artifact_hashes.iter().any(|h| {
                                self.resolve_observation_by_artifact(h).is_some_and(|obs| {
                                    obs.on_wire
                                        && obs.status.is_some_and(|s| (200..300).contains(&s))
                                        && !self.is_obs_default_business_success(&obs)
                                })
                            })
                        {
                            owner_ok = false;
                            baseline_withdrawn = true;
                        }
                    }
                    if owner_ok {
                        if entry.outcome == RiskCoverageOutcome::RuledOut
                            || entry.owner_control_artifact_hash.is_some()
                        {
                            has_valid_ruled_out = true;
                        } else {
                            has_differentiated = true;
                        }
                    }
                }
            }
            None
        };
        if let Some(idx) = preindex {
            for entry in idx.candidate_risk_coverage(&norm_origin_lc, pt) {
                if let Some(lvl) = check_risk_cov(entry) {
                    return lvl;
                }
            }
        } else {
            for entry in self.risk_coverage.values() {
                if let Some(lvl) = check_risk_cov(entry) {
                    return lvl;
                }
            }
        }

        if saw_needs_follow_up {
            return CoverageEvidenceLevel::Inconclusive;
        }
        if saw_not_applicable && !has_valid_ruled_out && !has_differentiated {
            return CoverageEvidenceLevel::NotApplicable;
        }

        // 3. Inspect `SettlementVerdict` on settled intents targeting this surface.
        let mut latest_opaque_rev: Option<u64> = None;
        let mut latest_settled_rev: Option<u64> = None;
        let mut check_intent = |intent: &Intent| {
            if !matches!(
                intent.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged
            ) {
                return;
            }
            if norm_area.is_some()
                && let Some(ref ira) = intent.risk_area
                && !area_matches(ira)
            {
                return;
            }
            let target_matches = intent.target.as_deref().is_some_and(&surface_matches)
                || intent.domain_cell.as_deref().is_some_and(&surface_matches);
            match &intent.settlement_verdict {
                Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes,
                    owner_control_artifact_hash,
                    ..
                }) => {
                    let hash_matches = guard_evidence_hashes.iter().any(|h| {
                        self.resolve_observation_by_artifact(h).is_some_and(|obs| {
                            let oo = normalize_web_origin_url(&obs.origin)
                                .unwrap_or_else(|| obs.origin.trim().to_string());
                            oo.eq_ignore_ascii_case(&norm_origin)
                                && obs.path_template == pt
                                && (m_up == "*" || obs.method.eq_ignore_ascii_case(&m_up))
                                && (norm_op == "*"
                                    || obs.effective_operation().eq_ignore_ascii_case(&norm_op))
                        })
                    });
                    if target_matches || hash_matches {
                        let owner_valid = owner_control_artifact_hash.as_ref().is_none_or(|oh| {
                            self.resolve_observation_by_artifact(oh).is_none_or(|obs| {
                                self.is_obs_strict_physical_business_success(&obs)
                            })
                        });
                        if owner_valid {
                            if norm_area.is_none()
                                || intent.risk_area.as_deref().is_some_and(&area_matches)
                            {
                                has_valid_ruled_out = true;
                            } else {
                                has_differentiated = true;
                            }
                            latest_settled_rev =
                                Some(latest_settled_rev.map_or(intent.updated_at_revision, |r| {
                                    r.max(intent.updated_at_revision)
                                }));
                        } else {
                            baseline_withdrawn = true;
                        }
                    }
                }
                Some(SettlementVerdict::Broken { .. }) if target_matches => {
                    has_differentiated = true;
                    latest_settled_rev =
                        Some(latest_settled_rev.map_or(intent.updated_at_revision, |r| {
                            r.max(intent.updated_at_revision)
                        }));
                }
                Some(SettlementVerdict::Opaque { raw_hashes, .. }) => {
                    let hash_matches = raw_hashes.iter().any(|h| {
                        self.resolve_observation_by_artifact(h).is_some_and(|obs| {
                            let oo = normalize_web_origin_url(&obs.origin)
                                .unwrap_or_else(|| obs.origin.trim().to_string());
                            oo.eq_ignore_ascii_case(&norm_origin)
                                && obs.path_template == pt
                                && (m_up == "*" || obs.method.eq_ignore_ascii_case(&m_up))
                                && (norm_op == "*"
                                    || obs.effective_operation().eq_ignore_ascii_case(&norm_op))
                        })
                    });
                    if target_matches || hash_matches {
                        latest_opaque_rev =
                            Some(latest_opaque_rev.map_or(intent.updated_at_revision, |r| {
                                r.max(intent.updated_at_revision)
                            }));
                    }
                }
                _ => {}
            }
        };
        if let Some(idx) = preindex {
            for intent in idx.candidate_intents(&norm_origin_lc, pt) {
                check_intent(intent);
            }
        } else {
            for intent in self.intents.values() {
                check_intent(intent);
            }
        }

        // 4. Inspect `EvidenceLink`s referencing `CoverageCell` on this surface.
        let mut cell_relations: BTreeSet<EvidenceRelation> = BTreeSet::new();
        let mut check_link = |link: &EvidenceLink| {
            if let EvidenceSubject::CoverageCell { key } = &link.subject {
                let cell_surface = key.split('#').next().unwrap_or(key);
                let cell_area = key.split_once('#').map(|(_, a)| a);
                if surface_matches(cell_surface) && cell_area.is_none_or(&area_matches) {
                    if link.relation == EvidenceRelation::OwnerBaseline
                        && let Some(obs) = self.resolve_observation_by_artifact(&link.artifact_hash)
                        && !self.is_obs_default_business_success(&obs)
                    {
                        baseline_withdrawn = true;
                        return;
                    }
                    cell_relations.insert(link.relation);
                }
            }
        };
        if let Some(idx) = preindex {
            for link in idx.candidate_links(&norm_origin_lc, pt) {
                check_link(link);
            }
        } else {
            for link in &self.evidence_links {
                check_link(link);
            }
        }
        if cell_relations.contains(&EvidenceRelation::OwnerBaseline)
            && cell_relations.iter().any(|r| {
                matches!(
                    r,
                    EvidenceRelation::Attacker
                        | EvidenceRelation::Anonymous
                        | EvidenceRelation::NegativeControl
                        | EvidenceRelation::Attack
                )
            })
        {
            has_differentiated = true;
        }

        if baseline_withdrawn {
            return CoverageEvidenceLevel::Inconclusive;
        }
        if has_valid_ruled_out {
            return CoverageEvidenceLevel::RuledOut;
        }
        if has_differentiated {
            return CoverageEvidenceLevel::Differentiated;
        }
        if let Some(op_rev) = latest_opaque_rev
            && latest_settled_rev.is_none_or(|sr| sr < op_rev)
        {
            return CoverageEvidenceLevel::Inconclusive;
        }

        // 5. Inspect `endpoints` and `penetration_ledger` for dynamic wire state.
        let ep_key = format!("{norm_origin}{pt}");
        let ep_node = self.endpoints.get(&ep_key);
        let mut dynamic_biz_2xx_roles: BTreeSet<String> = BTreeSet::new();
        let mut wire_probed_roles: BTreeSet<String> = BTreeSet::new();
        let mut saw_any_request = false;
        let mut saw_only_inconclusive_blocks = true;
        let mut saw_handler_status_on_wire = false;

        if let Some(node) = ep_node {
            for (m, cov) in &node.methods {
                if m == EndpointCoverageNode::DISCOVERED_METHOD {
                    continue;
                }
                if !m_up.is_empty() && m_up != "*" && !m.eq_ignore_ascii_case(&m_up) {
                    continue;
                }
                let want_op_vec = (norm_op != EndpointObservation::DEFAULT_OPERATION)
                    .then(|| format!("op:{norm_op}"));
                let has_exact_op_vec = want_op_vec
                    .as_ref()
                    .is_some_and(|wv| cov.vectors.contains_key(wv));
                for (v_key, vc) in &cov.vectors {
                    if has_exact_op_vec && want_op_vec.as_deref() != Some(v_key.as_str()) {
                        continue;
                    }
                    for (role, outcome) in &vc.roles {
                        if matches!(
                            outcome.signal,
                            EndpointSignal::Denied
                                | EndpointSignal::NeedsApproval
                                | EndpointSignal::Discovered
                        ) || outcome.request_count == 0
                        {
                            continue;
                        }
                        saw_any_request = true;
                        if outcome.on_wire {
                            wire_probed_roles.insert(role.to_ascii_lowercase());
                        }
                        if self.is_role_outcome_business_2xx(&norm_origin, outcome) {
                            saw_only_inconclusive_blocks = false;
                            dynamic_biz_2xx_roles.insert(role.to_ascii_lowercase());
                            saw_handler_status_on_wire = true;
                        } else if matches!(
                            outcome.signal,
                            EndpointSignal::WafBlock
                                | EndpointSignal::AuthWall
                                | EndpointSignal::TransportError
                                | EndpointSignal::Soft404
                                | EndpointSignal::Soft500
                        ) || (outcome.on_wire
                            && outcome.status.is_some_and(|s| (200..300).contains(&s)))
                        {
                            // Soft-denied 2xx (calibrated `denied_codes` or physical deny envelope)
                            // or WAF/AuthWall/Timeout/Soft404/Soft500.
                        } else {
                            saw_only_inconclusive_blocks = false;
                            if outcome.on_wire
                                && outcome
                                    .status
                                    .is_some_and(|s| s == 409 || (500..600).contains(&s))
                                && !outcome.status.is_some_and(|st| {
                                    self.matches_origin_fault_baseline(
                                        &norm_origin,
                                        st,
                                        outcome.last_body_len,
                                    )
                                })
                            {
                                saw_handler_status_on_wire = true;
                            }
                        }
                    }
                }
            }
        }

        // Also inspect `method_wire_index` in O(log N) via exact `get` (concrete method) or
        // `BTreeMap::range` (wildcard method) instead of scanning the entire map per surface.
        let mut inspect_wire_bucket = |bucket: &[EndpointObservation]| {
            for obs in bucket {
                if norm_op != EndpointObservation::DEFAULT_OPERATION
                    && !obs.effective_operation().eq_ignore_ascii_case(&norm_op)
                {
                    continue;
                }
                if !obs.on_wire {
                    continue;
                }
                saw_any_request = true;
                wire_probed_roles.insert(obs.role.to_ascii_lowercase());
                if self.is_obs_default_business_success(obs) {
                    saw_only_inconclusive_blocks = false;
                    dynamic_biz_2xx_roles.insert(obs.role.to_ascii_lowercase());
                    saw_handler_status_on_wire = true;
                } else if !self.is_obs_default_outer_gate_block(obs)
                    && !obs.status.is_some_and(|s| (200..300).contains(&s))
                {
                    saw_only_inconclusive_blocks = false;
                    if obs.status.is_some_and(|s| matches!(s, 403 | 409)) {
                        saw_handler_status_on_wire = true;
                    }
                }
            }
        };
        if !m_up.is_empty() && m_up != "*" {
            let key = (norm_origin.clone(), pt.to_string(), m_up.clone());
            if let Some(bucket) = self.method_wire_index.get(&key) {
                inspect_wire_bucket(bucket);
            }
        } else {
            let start = (norm_origin.clone(), pt.to_string(), String::new());
            for ((orig, idx_pt, _), bucket) in self.method_wire_index.range(start..) {
                if orig != &norm_origin || idx_pt != pt {
                    break;
                }
                inspect_wire_bucket(bucket);
            }
        }

        let matching_pen_records: Vec<&OperationPenetrationRecord> = if !m_up.is_empty()
            && m_up != "*"
        {
            let key =
                FiveDimOperationKey::new(&norm_origin, pt, &m_up, &norm_op, self.credential_epoch);
            self.penetration_ledger.get(&key).into_iter().collect()
        } else {
            self.penetration_ledger
                .values()
                .filter(|r| {
                    r.key.credential_epoch == self.credential_epoch
                        && r.key.origin.eq_ignore_ascii_case(&norm_origin)
                        && r.key.path_template == pt
                        && (norm_op == "*" || r.key.operation.eq_ignore_ascii_case(&norm_op))
                })
                .collect()
        };

        let max_pen_depth = matching_pen_records
            .iter()
            .map(|r| r.depth)
            .max()
            .unwrap_or(PenetrationDepth::Unprobed);
        let any_pen_wire = matching_pen_records.iter().any(|r| r.wire_attempts > 0);

        if max_pen_depth >= PenetrationDepth::HandlerReached {
            // Verify the handler reach did not rely solely on a 200 OK that was later calibrated as denied!
            if !dynamic_biz_2xx_roles.is_empty() || saw_handler_status_on_wire {
                let authz_axis_done = matching_pen_records
                    .iter()
                    .any(|r| r.evaluated_axes.contains(&RequiredAxis::AuthzCrossRole));
                if (max_pen_depth == PenetrationDepth::Evaluated
                    && (norm_area.is_none()
                        || (norm_area.as_deref() == Some("idor_bac") && authz_axis_done)))
                    || (wire_probed_roles.len() >= 2 && !dynamic_biz_2xx_roles.is_empty())
                {
                    return CoverageEvidenceLevel::Differentiated;
                }
                return CoverageEvidenceLevel::Reached;
            }
            return CoverageEvidenceLevel::Inconclusive;
        }

        if !dynamic_biz_2xx_roles.is_empty() || saw_handler_status_on_wire {
            if wire_probed_roles.len() >= 2 && !dynamic_biz_2xx_roles.is_empty() {
                return CoverageEvidenceLevel::Differentiated;
            }
            return CoverageEvidenceLevel::Reached;
        }

        if max_pen_depth == PenetrationDepth::SchemaRejected {
            return CoverageEvidenceLevel::Requested;
        }

        if saw_any_request || any_pen_wire {
            if saw_only_inconclusive_blocks {
                return CoverageEvidenceLevel::Inconclusive;
            }
            return CoverageEvidenceLevel::Requested;
        }

        let has_outcome_unknown_attempt = self.attempts.values().any(|att| {
            att.status == AttemptStatus::OutcomeUnknown
                && self
                    .intents
                    .get(&att.intent_id)
                    .and_then(|i| i.target.as_deref())
                    .is_some_and(&surface_matches)
        });
        if has_outcome_unknown_attempt {
            return CoverageEvidenceLevel::Inconclusive;
        }

        CoverageEvidenceLevel::Discovered
    }

    /// True iff `source_origin` and `target_origin` are either identical or explicitly authorized
    /// in `BoundaryPolicy.origin_session_peers` AND both satisfy Scope, Focus, and Target checks (`WP8` `B1-Session`).
    pub fn are_origins_session_peers(&self, source_origin: &str, target_origin: &str) -> bool {
        let (Some(norm_src), Some(norm_dst)) = (
            normalize_web_origin_url(source_origin),
            normalize_web_origin_url(target_origin),
        ) else {
            return false;
        };
        if norm_src == norm_dst {
            return true;
        }
        if !self.is_web_origin_in_scope_and_focus(&norm_src)
            || !self.is_web_origin_in_scope_and_focus(&norm_dst)
        {
            return false;
        }
        self.policy
            .origin_session_peers
            .get(&norm_src)
            .is_some_and(|peers| peers.contains(&norm_dst))
    }

    pub(crate) fn is_web_origin_in_scope_and_focus(&self, norm_origin: &str) -> bool {
        let Ok(parsed) = url::Url::parse(norm_origin) else {
            return false;
        };
        let Some(host) = parsed.host_str() else {
            return false;
        };
        let port = parsed.port_or_known_default();
        self.is_network_in_scope(host, port) && self.matches_focus_targets(norm_origin)
    }

    pub(crate) fn validate_origin_session_peers(&self, policy: &BoundaryPolicy) -> Result<()> {
        for (src, peers) in &policy.origin_session_peers {
            crate::ensure(
                self.is_web_origin_in_scope_and_focus(src),
                format!(
                    "origin_session_peers source origin '{src}' is outside active Case Targets or Focus"
                ),
            )?;
            for peer in peers {
                crate::ensure(
                    self.is_web_origin_in_scope_and_focus(peer),
                    format!(
                        "origin_session_peers target origin '{peer}' is outside active Case Targets or Focus"
                    ),
                )?;
            }
        }
        Ok(())
    }

    pub(crate) fn prune_out_of_scope_origin_session_peers(&mut self) {
        if self.policy.origin_session_peers.is_empty() {
            return;
        }
        let valid_origins: BTreeSet<String> = self
            .policy
            .origin_session_peers
            .keys()
            .chain(
                self.policy
                    .origin_session_peers
                    .values()
                    .flat_map(|s| s.iter()),
            )
            .filter(|orig| self.is_web_origin_in_scope_and_focus(orig))
            .cloned()
            .collect();
        self.policy
            .origin_session_peers
            .retain(|src, _| valid_origins.contains(src));
        for peers in self.policy.origin_session_peers.values_mut() {
            peers.retain(|p| valid_origins.contains(p));
        }
        self.policy
            .origin_session_peers
            .retain(|_, peers| !peers.is_empty());
    }
}

fn parse_normalized_origin_and_url(raw: &str) -> Option<(String, url::Url)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed.contains(',')
        || trimmed.contains(';')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() || host.contains('*') {
        return None;
    }
    let origin = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Some((origin, parsed))
}

enum ParsedSurfaceIndexKey {
    OriginPath {
        origin_lc: String,
        pt: String,
        raw_path: Option<String>,
    },
    PathOnly {
        pt: String,
        raw_path: Option<String>,
    },
}

fn parse_surface_index_key(raw_sk: &str) -> Option<ParsedSurfaceIndexKey> {
    let trimmed = raw_sk.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_op = if let Some(rest) = trimmed.strip_suffix(']')
        && let Some((head, _)) = rest.rsplit_once(" [")
    {
        head.trim()
    } else {
        trimmed
    };
    let url_or_path = match without_op.split_once(' ') {
        Some((m_tok, rest))
            if matches!(
                m_tok.trim().to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "*"
            ) =>
        {
            rest.trim()
        }
        _ => without_op,
    };
    if url_or_path.starts_with("http://") || url_or_path.starts_with("https://") {
        let (sk_orig, parsed) = parse_normalized_origin_and_url(url_or_path)?;
        let raw_p = parsed.path();
        let sk_pt_raw = endpoint_path_template(raw_p);
        let pt = if sk_pt_raw.is_empty() {
            "/".to_string()
        } else {
            sk_pt_raw
        };
        let raw_path = (raw_p != pt).then(|| raw_p.to_string());
        Some(ParsedSurfaceIndexKey::OriginPath {
            origin_lc: sk_orig.to_ascii_lowercase(),
            pt,
            raw_path,
        })
    } else if url_or_path.starts_with('/') {
        let before_q = url_or_path.split('?').next().unwrap_or(url_or_path);
        let pt = endpoint_path_template(before_q);
        let raw_path = (before_q != pt).then(|| before_q.to_string());
        Some(ParsedSurfaceIndexKey::PathOnly { pt, raw_path })
    } else {
        None
    }
}

#[derive(Default)]
pub(crate) struct SurfaceCoveragePreindex<'a> {
    findings: Vec<&'a Finding>,
    findings_by_origin: HashMap<String, HashMap<String, Vec<usize>>>,
    findings_path_only: HashMap<String, Vec<usize>>,

    risk_coverage: Vec<&'a RiskCoverageEntry>,
    risk_by_origin: HashMap<String, HashMap<String, Vec<usize>>>,
    risk_path_only: HashMap<String, Vec<usize>>,

    settled_intents: Vec<&'a Intent>,
    intents_by_origin: HashMap<String, HashMap<String, Vec<usize>>>,
    intents_path_only: HashMap<String, Vec<usize>>,

    evidence_links: Vec<&'a EvidenceLink>,
    links_by_origin: HashMap<String, HashMap<String, Vec<usize>>>,
    links_path_only: HashMap<String, Vec<usize>>,
}

impl<'a> SurfaceCoveragePreindex<'a> {
    fn push_dedup(vec: &mut Vec<usize>, pos: usize) {
        if vec.last() != Some(&pos) && !vec.contains(&pos) {
            vec.push(pos);
        }
    }

    fn insert_into(
        by_origin: &mut HashMap<String, HashMap<String, Vec<usize>>>,
        path_only: &mut HashMap<String, Vec<usize>>,
        raw_sk: &str,
        pos: usize,
    ) {
        match parse_surface_index_key(raw_sk) {
            Some(ParsedSurfaceIndexKey::OriginPath {
                origin_lc,
                pt,
                raw_path,
            }) => {
                let inner = by_origin.entry(origin_lc).or_default();
                Self::push_dedup(inner.entry(pt).or_default(), pos);
                if let Some(rp) = raw_path {
                    Self::push_dedup(inner.entry(rp).or_default(), pos);
                }
            }
            Some(ParsedSurfaceIndexKey::PathOnly { pt, raw_path }) => {
                Self::push_dedup(path_only.entry(pt).or_default(), pos);
                if let Some(rp) = raw_path {
                    Self::push_dedup(path_only.entry(rp).or_default(), pos);
                }
            }
            None => {}
        }
    }

    fn insert_finding(&mut self, raw_sk: &str, pos: usize) {
        Self::insert_into(
            &mut self.findings_by_origin,
            &mut self.findings_path_only,
            raw_sk,
            pos,
        );
    }

    fn insert_risk_coverage(&mut self, raw_sk: &str, pos: usize) {
        Self::insert_into(
            &mut self.risk_by_origin,
            &mut self.risk_path_only,
            raw_sk,
            pos,
        );
    }

    fn insert_intent_surface(&mut self, raw_sk: &str, pos: usize) {
        Self::insert_into(
            &mut self.intents_by_origin,
            &mut self.intents_path_only,
            raw_sk,
            pos,
        );
    }

    fn insert_intent_origin_path(&mut self, origin_lc: String, pt: String, pos: usize) {
        let inner = self.intents_by_origin.entry(origin_lc).or_default();
        Self::push_dedup(inner.entry(pt).or_default(), pos);
    }

    fn insert_link(&mut self, raw_sk: &str, pos: usize) {
        Self::insert_into(
            &mut self.links_by_origin,
            &mut self.links_path_only,
            raw_sk,
            pos,
        );
    }

    fn candidates<'b, T>(
        items: &'b [&'a T],
        by_origin: &'b HashMap<String, HashMap<String, Vec<usize>>>,
        path_only: &'b HashMap<String, Vec<usize>>,
        origin_lc: &str,
        pt: &str,
    ) -> impl Iterator<Item = &'a T> + 'b {
        let orig_slice = by_origin
            .get(origin_lc)
            .and_then(|m| m.get(pt))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let path_slice = path_only.get(pt).map(Vec::as_slice).unwrap_or(&[]);
        orig_slice
            .iter()
            .chain(path_slice.iter())
            .map(move |&idx| items[idx])
    }

    fn candidate_findings<'b>(
        &'b self,
        origin_lc: &str,
        pt: &str,
    ) -> impl Iterator<Item = &'a Finding> + 'b {
        Self::candidates(
            &self.findings,
            &self.findings_by_origin,
            &self.findings_path_only,
            origin_lc,
            pt,
        )
    }

    fn candidate_risk_coverage<'b>(
        &'b self,
        origin_lc: &str,
        pt: &str,
    ) -> impl Iterator<Item = &'a RiskCoverageEntry> + 'b {
        Self::candidates(
            &self.risk_coverage,
            &self.risk_by_origin,
            &self.risk_path_only,
            origin_lc,
            pt,
        )
    }

    fn candidate_intents<'b>(
        &'b self,
        origin_lc: &str,
        pt: &str,
    ) -> impl Iterator<Item = &'a Intent> + 'b {
        Self::candidates(
            &self.settled_intents,
            &self.intents_by_origin,
            &self.intents_path_only,
            origin_lc,
            pt,
        )
    }

    fn candidate_links<'b>(
        &'b self,
        origin_lc: &str,
        pt: &str,
    ) -> impl Iterator<Item = &'a EvidenceLink> + 'b {
        Self::candidates(
            &self.evidence_links,
            &self.links_by_origin,
            &self.links_path_only,
            origin_lc,
            pt,
        )
    }
}
