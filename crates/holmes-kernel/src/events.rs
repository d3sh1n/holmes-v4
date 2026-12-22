//! Compact, high-cohesion event set and hash-chained ledger framing for Holmes v4.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::attempt::{Attempt, AttemptOutcome, AttemptTokenUsage, EvidenceLink};
use crate::capability::{
    CapabilityContract, CrossOriginTrustEdge, FindingCapabilityYield, PrerequisiteSet,
};
use crate::cognition::{
    AnomalyLead, BlockedEdge, CognitionNote, DeadEnd, Gap, Goal, Hypothesis,
    ImplementationAssumption, Intent, Invariant, Primitive, ProductModel,
};
use crate::dataflow::SecretMaterialRef;
use crate::mind_palace::EpisodicCard;
use crate::model::{
    ActorRole, ApprovalDecision, ApprovalRequest, ArtifactMeta, BoundaryPolicy, CalibrationSource,
    ChatMessage, CrystallizedTool, DeferredDirection, DenyRule, DiscoveredAsset, DomainFixture,
    EndpointObservation, EnvelopeVerdict, ExecutionRecord, Finding, FindingCurationPatch,
    FiveDimOperationKey, ImportedTrafficSummary, OobCanaryRecord, OobHitSummary,
    OriginPerimeterState, OriginProtocolExtractors, OriginTransportProfile, PendingChatHold,
    RequiredAxis, RiskCoverageEntry, TargetSpec, VerificationReceipt,
};
use crate::operator_action::{
    OperatorActionItem, OperatorActionStatus, OperatorActionSubmission,
};
use crate::wire_plan::{
    DifferentialExperimentRecord, PendingMicroCritic, WirePlanExecution, WirePlanSpec,
};
use crate::workflow_state::{WorkflowStateGraph, WorkflowTransitionCoverageEntry};

/// Single-event atomic worker attempt settlement payload (`WP4` `6.1`).
/// Bundles lease-fenced `Intent` transition, `AttemptOutcome`, token/tool accounting,
/// `RiskCoverageEntry` updates, 5-D `RequiredAxis` evaluations, `DeadEnd`s, `Gap`s,
/// `DeferredDirection`s, `BlockedEdge`s, `AnomalyLead`s, `CognitionNote`s, and `EvidenceLink`s
/// so a fenced-out zombie worker produces zero partial coverage or lead mutations.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct AttemptSettlementCommit {
    pub attempt_id: String,
    pub intent_id: String,
    pub lease_owner: String,
    pub intent_after: Intent,
    pub attempt_outcome: AttemptOutcome,
    #[serde(default)]
    pub usage: AttemptTokenUsage,
    #[serde(default)]
    pub tool_call_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capsule_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_coverage: Vec<RiskCoverageEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub axes_evaluated: Vec<(
        FiveDimOperationKey,
        BTreeSet<RequiredAxis>,
        BTreeSet<String>,
    )>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dead_ends: Vec<DeadEnd>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<Gap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred_directions: Vec<DeferredDirection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_edges: Vec<BlockedEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anomaly_leads: Vec<AnomalyLead>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recon_notes: Vec<CognitionNote>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_links: Vec<EvidenceLink>,
}

/// One tamper-evident line in `events.jsonl`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerEntry {
    pub revision: u64,
    pub timestamp_ms: u64,
    pub prev_hash: String,
    pub hash: String,
    pub actor: ActorRole,
    pub actor_id: String,
    pub event: Event,
}

impl LedgerEntry {
    pub const GENESIS_PREV_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    /// Deterministic BLAKE3 digest binding revision, clock, actor, previous hash, and payload.
    pub fn compute_hash(
        revision: u64,
        timestamp_ms: u64,
        prev_hash: &str,
        actor: ActorRole,
        actor_id: &str,
        event: &Event,
    ) -> crate::Result<String> {
        let payload =
            serde_json::to_vec(&(revision, timestamp_ms, prev_hash, actor, actor_id, event))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-ledger-entry\0");
        hasher.update(&payload);
        Ok(hasher.finalize().to_hex().to_string())
    }

    pub fn verify_hash(&self) -> crate::Result<bool> {
        let expected = Self::compute_hash(
            self.revision,
            self.timestamp_ms,
            &self.prev_hash,
            self.actor,
            &self.actor_id,
            &self.event,
        )?;
        Ok(self.hash == expected)
    }

    /// Forward-compatible tamper verification against the exact raw JSON `"event"` bytes
    /// stored on disk. Prevents schema evolution (adding `#[serde(default)]` fields to
    /// `BoundaryPolicy`, `TargetSpec`, `Finding`, etc.) from invalidating historical ledgers
    /// while still detecting any single-byte modification in `events.jsonl`.
    pub fn verify_raw_line(line: &str) -> crate::Result<bool> {
        #[derive(Deserialize)]
        struct RawLedgerLine<'a> {
            revision: u64,
            timestamp_ms: u64,
            prev_hash: &'a str,
            hash: &'a str,
            actor: ActorRole,
            actor_id: &'a str,
            #[serde(borrow)]
            event: &'a serde_json::value::RawValue,
        }
        let raw: RawLedgerLine<'_> = serde_json::from_str(line)?;
        let payload = serde_json::to_vec(&(
            raw.revision,
            raw.timestamp_ms,
            raw.prev_hash,
            raw.actor,
            raw.actor_id,
            raw.event,
        ))?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-v4-ledger-entry\0");
        hasher.update(&payload);
        let expected = hasher.finalize().to_hex().to_string();
        Ok(raw.hash == expected)
    }
}

/// Complete Holmes v4 event vocabulary (~24 high-cohesion events replacing v3's 80+ bureaucratic events).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    // --- Lifecycle & Boundary ---
    CaseOpened {
        case_id: String,
        objective: String,
        targets: Vec<TargetSpec>,
        policy: BoundaryPolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        program_id: Option<String>,
        /// Display name of the AssetProgram at opening time (`#90`: the web-intel leak guard
        /// refuses it, so it has to travel with the Case, not only with the program store).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        program_name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        focus_targets: Vec<String>,
    },
    ProgramLinked {
        program_id: String,
        /// Current display name of the AssetProgram; a rename is re-linked under the same id.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        program_name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        focus_targets: Vec<String>,
    },
    FocusTargetsUpdated {
        #[serde(default)]
        focus_targets: Vec<String>,
        #[serde(default)]
        reason: String,
    },
    TargetsUpdated {
        add: Vec<TargetSpec>,
        remove_keys: Vec<String>,
        reason: String,
    },
    AssetDiscovered {
        asset: DiscoveredAsset,
    },
    AssetDecisionRecorded {
        asset_id: String,
        approve: bool,
        reason: String,
    },
    PolicyUpdated {
        policy: BoundaryPolicy,
        reason: String,
    },
    CasePaused {
        reason: String,
    },
    CaseResumed {
        reason: String,
    },
    CaseStopped {
        reason: String,
    },
    CaseReopened {
        reason: String,
    },

    // --- Automatic Runtime Capture & Risk Gate #1 ---
    ArtifactRegistered {
        meta: ArtifactMeta,
    },
    ExecutionRecorded {
        record: ExecutionRecord,
    },
    /// Batched endpoint observations that are not tied to a single execution:
    /// script self-receipts (`source = "script"`) and routes learned from a bundle or
    /// route list without being requested (`source = "discovered"`). On-wire requests
    /// ride on `ExecutionRecorded` instead, so they cost no extra append.
    EndpointsObserved {
        observations: Vec<EndpointObservation>,
        source: String,
    },
    ApprovalRequested {
        request: ApprovalRequest,
    },
    ApprovalResolved {
        request_id: String,
        decision: ApprovalDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operator_note: Option<String>,
    },
    ToolCrystallized {
        tool: CrystallizedTool,
    },

    // --- Interactive Chat & Steering ---
    ChatMessageRecorded {
        message: ChatMessage,
    },

    // --- Lightweight Business-Logic Cognition & Stale-Ref Chain ---
    ProductModelUpserted {
        model: ProductModel,
    },
    InvariantUpserted {
        invariant: Invariant,
    },
    AssumptionUpserted {
        assumption: ImplementationAssumption,
    },
    HypothesisUpserted {
        hypothesis: Hypothesis,
    },
    CognitionNoteRecorded {
        note: CognitionNote,
    },
    CognitionNotesBatchRecorded {
        notes: Vec<CognitionNote>,
    },

    // --- Dual-Frequency & Gen-4 Bidirectional Blackboard ---
    GoalUpserted {
        goal: Goal,
    },
    IntentUpserted {
        intent: Intent,
    },
    IntentClaimed {
        intent_id: String,
        worker_id: String,
        lease_expires_at_ms: u64,
    },
    PrimitiveRecorded {
        primitive: Primitive,
    },
    PrimitiveInvalidated {
        primitive_id: String,
        reason: String,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        artifact_hashes: BTreeSet<String>,
    },
    GapUpserted {
        gap: Gap,
    },
    DeadEndRecorded {
        dead_end: DeadEnd,
    },

    // --- Truth Gate #2: Multi-Domain Verifiable Findings ---
    FindingProposed {
        finding: Finding,
    },
    FindingCurated {
        patch: FindingCurationPatch,
    },
    FindingVerified {
        receipt: VerificationReceipt,
    },
    FindingSigned {
        finding_id: String,
        approved: bool,
        reason: String,
    },
    FindingInstanceAppended {
        finding_id: String,
        instance: crate::model::FindingInstance,
    },
    FindingInstanceVerified {
        finding_id: String,
        instance_id: String,
        receipt: VerificationReceipt,
    },
    FindingSeverityEscalated {
        finding_id: String,
        instance_id: String,
        from: crate::model::SeverityCandidate,
        to: crate::model::SeverityCandidate,
        reason: String,
    },
    FindingInstanceDetached {
        finding_id: String,
        instance_id: String,
        new_finding_id: String,
        reason: String,
    },

    // --- Cross-Case Prior Memory ---
    MindPalaceLinked {
        directory: String,
    },
    EpisodicCardImported {
        card: EpisodicCard,
    },

    // --- #94 & #95 Taint, Baseline Calibration, Risk Coverage & Traffic Import ---
    IntelTaintPropagated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        actor_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intent_id: Option<String>,
        reason: String,
    },
    OriginBaselineCalibrated {
        origin: String,
        status: u16,
        body_len: u64,
        #[serde(
            default,
            alias = "fault_fingerprint",
            skip_serializing_if = "Option::is_none"
        )]
        body_contains: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol_extractors: Option<OriginProtocolExtractors>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        evidence_hashes: BTreeSet<String>,
    },
    RiskCoverageRecorded {
        entry: RiskCoverageEntry,
    },
    TrafficImported {
        entries: Vec<ImportedTrafficSummary>,
    },

    // --- #83 Layer 3: Mission Run Tuning Snapshot & Replay-Only Forward-Compat Unknown ---
    MissionStarted {
        run_id: String,
        tuning_digest: String,
        #[serde(default)]
        tuning_snapshot: serde_json::Value,
    },
    // --- #99: Proactive Deferral & Stalled Workstream Ledger ---
    DirectionDeferred {
        deferral: DeferredDirection,
    },
    // --- Holmes v4.1: Causal Hypergraph Leads, Domain Fixtures & Blocked Edges ---
    AnomalyLeadRecorded {
        lead: AnomalyLead,
    },
    DomainFixturesUpdated {
        #[serde(default)]
        fixtures: Vec<DomainFixture>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        internal_candidates: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        anonymous_public_callsites: BTreeSet<String>,
    },
    BlockedEdgeUpserted {
        edge: BlockedEdge,
    },
    OperationAxesEvaluated {
        operation: FiveDimOperationKey,
        axes: BTreeSet<RequiredAxis>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        evidence_hashes: BTreeSet<String>,
    },
    // --- Holmes v4.2 Stage 2: Pending Chat Holds & Per-Origin Envelope Calibration ---
    PendingChatHoldUpserted {
        hold: PendingChatHold,
    },
    PendingChatHoldConfirmed {
        hold_id: String,
        rule: DenyRule,
        reason: String,
    },
    PendingChatHoldReleased {
        path_pattern: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        msg_blake3: String,
        checked_at_revision: u64,
        tier: String,
        confidence: String,
    },
    OriginEnvelopeCalibrated {
        origin: String,
        business_code: String,
        verdict: EnvelopeVerdict,
        source: CalibrationSource,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        evidence_hashes: BTreeSet<String>,
    },
    // --- Cognitive Architecture Optimization (`WP1`, `WP4`, `WP5`, `WP9` B2b) ---
    AttemptStarted {
        attempt: Attempt,
    },
    AttemptFinished {
        attempt_id: String,
        outcome: AttemptOutcome,
        #[serde(default)]
        usage: AttemptTokenUsage,
        #[serde(default)]
        tool_call_count: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capsule_hash: Option<String>,
    },
    EvidenceLinked {
        links: Vec<EvidenceLink>,
    },
    AttemptSettlementCommitted {
        commit: Box<AttemptSettlementCommit>,
    },
    OobCanaryRegistered {
        canary: OobCanaryRecord,
    },
    OobCallbackHit {
        token: String,
        hit: OobHitSummary,
    },
    // --- Workflow & Execution Architecture (`v4.5` Wave 1A & Wave 1B) ---
    WirePlanExecuted {
        execution: Box<WirePlanExecution>,
    },
    WirePlanCrystallized {
        plan: Box<WirePlanSpec>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        source_execution_ids: Vec<String>,
    },
    DifferentialExperimentRecorded {
        record: Box<DifferentialExperimentRecord>,
    },
    PendingMicroCriticUpserted {
        record: Box<PendingMicroCritic>,
    },
    FindingPreflightRecorded {
        finding_id: String,
        receipt: Box<VerificationReceipt>,
    },
    ParameterDataflowObserved {
        execution_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        resp_body_keys: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        secret_refs: Vec<SecretMaterialRef>,
    },
    WorkflowStateGraphUpserted {
        graph: Box<WorkflowStateGraph>,
    },
    WorkflowTransitionCoverageRecorded {
        entry: Box<WorkflowTransitionCoverageEntry>,
    },
    CapabilityContractBound {
        primitive_id: String,
        contract: Box<CapabilityContract>,
    },
    PrerequisiteSetBound {
        subject_kind: String,
        subject_id: String,
        prerequisites: PrerequisiteSet,
    },
    CrossOriginTrustEdgeUpserted {
        edge_id: String,
        edge: Box<CrossOriginTrustEdge>,
    },
    // --- Compositional Chaining & Perimeter Resilience (`v4.6.1` `VC1`–`VC3`) ---
    FindingChainBound {
        finding_id: String,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        chained_from_finding_ids: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        yields_capability: Option<Box<FindingCapabilityYield>>,
    },
    OriginTransportProfileUpserted {
        profile: Box<OriginTransportProfile>,
    },
    OriginPerimeterStateUpdated {
        origin: String,
        state: OriginPerimeterState,
    },
    // --- Operator Action Inbox (`v4.6.7`) ---
    OperatorActionUpserted {
        item: Box<OperatorActionItem>,
    },
    OperatorActionSubmitted {
        action_id: String,
        submission: Box<OperatorActionSubmission>,
    },
    OperatorActionVerifyStarted {
        action_id: String,
        started_at_ms: u64,
    },
    OperatorActionVerifyResult {
        action_id: String,
        passed: bool,
        summary: String,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        artifact_hashes: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        produced_primitive_ids: BTreeSet<String>,
        verified_at_ms: u64,
    },
    OperatorActionClosed {
        action_id: String,
        status: OperatorActionStatus,
        reason: String,
        closed_at_ms: u64,
    },
    OperatorActionReopened {
        action_id: String,
        reason: String,
        reopened_at_ms: u64,
    },
    /// Replay-only forward-compatibility catch-all (`#83`): strictly rejected with `Error::Denied`
    /// on live `CaseState::apply`, tolerated cleanly during cold replay (`apply_replay`).
    #[serde(other)]
    Unknown,
}

impl Event {
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::CaseOpened { .. } => "case_opened",
            Self::ProgramLinked { .. } => "program_linked",
            Self::FocusTargetsUpdated { .. } => "focus_targets_updated",
            Self::TargetsUpdated { .. } => "targets_updated",
            Self::AssetDiscovered { .. } => "asset_discovered",
            Self::AssetDecisionRecorded { .. } => "asset_decision_recorded",
            Self::PolicyUpdated { .. } => "policy_updated",
            Self::CasePaused { .. } => "case_paused",
            Self::CaseResumed { .. } => "case_resumed",
            Self::CaseStopped { .. } => "case_stopped",
            Self::CaseReopened { .. } => "case_reopened",
            Self::ArtifactRegistered { .. } => "artifact_registered",
            Self::ExecutionRecorded { .. } => "execution_recorded",
            Self::EndpointsObserved { .. } => "endpoints_observed",
            Self::ApprovalRequested { .. } => "approval_requested",
            Self::ApprovalResolved { .. } => "approval_resolved",
            Self::ToolCrystallized { .. } => "tool_crystallized",
            Self::ChatMessageRecorded { .. } => "chat_message_recorded",
            Self::ProductModelUpserted { .. } => "product_model_upserted",
            Self::InvariantUpserted { .. } => "invariant_upserted",
            Self::AssumptionUpserted { .. } => "assumption_upserted",
            Self::HypothesisUpserted { .. } => "hypothesis_upserted",
            Self::CognitionNoteRecorded { .. } => "cognition_note_recorded",
            Self::CognitionNotesBatchRecorded { .. } => "cognition_notes_batch_recorded",
            Self::GoalUpserted { .. } => "goal_upserted",
            Self::IntentUpserted { .. } => "intent_upserted",
            Self::IntentClaimed { .. } => "intent_claimed",
            Self::PrimitiveRecorded { .. } => "primitive_recorded",
            Self::PrimitiveInvalidated { .. } => "primitive_invalidated",
            Self::GapUpserted { .. } => "gap_upserted",
            Self::DeadEndRecorded { .. } => "dead_end_recorded",
            Self::FindingProposed { .. } => "finding_proposed",
            Self::FindingCurated { .. } => "finding_curated",
            Self::FindingVerified { .. } => "finding_verified",
            Self::FindingSigned { .. } => "finding_signed",
            Self::FindingInstanceAppended { .. } => "finding_instance_appended",
            Self::FindingInstanceVerified { .. } => "finding_instance_verified",
            Self::FindingSeverityEscalated { .. } => "finding_severity_escalated",
            Self::FindingInstanceDetached { .. } => "finding_instance_detached",
            Self::MindPalaceLinked { .. } => "mind_palace_linked",
            Self::EpisodicCardImported { .. } => "episodic_card_imported",
            Self::IntelTaintPropagated { .. } => "intel_taint_propagated",
            Self::OriginBaselineCalibrated { .. } => "origin_baseline_calibrated",
            Self::RiskCoverageRecorded { .. } => "risk_coverage_recorded",
            Self::TrafficImported { .. } => "traffic_imported",
            Self::MissionStarted { .. } => "mission_started",
            Self::DirectionDeferred { .. } => "direction_deferred",
            Self::AnomalyLeadRecorded { .. } => "anomaly_lead_recorded",
            Self::DomainFixturesUpdated { .. } => "domain_fixtures_updated",
            Self::BlockedEdgeUpserted { .. } => "blocked_edge_upserted",
            Self::OperationAxesEvaluated { .. } => "operation_axes_evaluated",
            Self::PendingChatHoldUpserted { .. } => "pending_chat_hold_upserted",
            Self::PendingChatHoldConfirmed { .. } => "pending_chat_hold_confirmed",
            Self::PendingChatHoldReleased { .. } => "pending_chat_hold_released",
            Self::OriginEnvelopeCalibrated { .. } => "origin_envelope_calibrated",
            Self::AttemptStarted { .. } => "attempt_started",
            Self::AttemptFinished { .. } => "attempt_finished",
            Self::EvidenceLinked { .. } => "evidence_linked",
            Self::AttemptSettlementCommitted { .. } => "attempt_settlement_committed",
            Self::OobCanaryRegistered { .. } => "oob_canary_registered",
            Self::OobCallbackHit { .. } => "oob_callback_hit",
            Self::WirePlanExecuted { .. } => "wire_plan_executed",
            Self::WirePlanCrystallized { .. } => "wire_plan_crystallized",
            Self::DifferentialExperimentRecorded { .. } => "differential_experiment_recorded",
            Self::PendingMicroCriticUpserted { .. } => "pending_micro_critic_upserted",
            Self::FindingPreflightRecorded { .. } => "finding_preflight_recorded",
            Self::ParameterDataflowObserved { .. } => "parameter_dataflow_observed",
            Self::WorkflowStateGraphUpserted { .. } => "workflow_state_graph_upserted",
            Self::WorkflowTransitionCoverageRecorded { .. } => {
                "workflow_transition_coverage_recorded"
            }
            Self::CapabilityContractBound { .. } => "capability_contract_bound",
            Self::PrerequisiteSetBound { .. } => "prerequisite_set_bound",
            Self::CrossOriginTrustEdgeUpserted { .. } => "cross_origin_trust_edge_upserted",
            Self::FindingChainBound { .. } => "finding_chain_bound",
            Self::OriginTransportProfileUpserted { .. } => "origin_transport_profile_upserted",
            Self::OriginPerimeterStateUpdated { .. } => "origin_perimeter_state_updated",
            Self::OperatorActionUpserted { .. } => "operator_action_upserted",
            Self::OperatorActionSubmitted { .. } => "operator_action_submitted",
            Self::OperatorActionVerifyStarted { .. } => "operator_action_verify_started",
            Self::OperatorActionVerifyResult { .. } => "operator_action_verify_result",
            Self::OperatorActionClosed { .. } => "operator_action_closed",
            Self::OperatorActionReopened { .. } => "operator_action_reopened",
            Self::Unknown => "unknown",
        }
    }
}
