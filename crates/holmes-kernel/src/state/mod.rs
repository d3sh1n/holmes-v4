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
mod leads;
mod penetration;
mod scheduler;
mod scope_risk;
mod settlement;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::cognition::{
    AnomalyLead, BlockedEdge, CognitionNote, DeadEnd, Gap, Goal, Hypothesis,
    ImplementationAssumption, Intent, Invariant, Primitive, ProductModel, VersionedObject,
};
use crate::events::LedgerEntry;
use crate::mind_palace::EpisodicCard;
use crate::model::{
    ApprovalRequest, ArtifactMeta, BoundaryPolicy, CaseOperationalState, ChatMessage,
    CrystallizedTool, DiscoveredAsset, DomainFixtureBag, EndpointCoverageNode, EndpointObservation,
    ExecutionRecord, Finding, FiveDimOperationKey, OperationPenetrationRecord,
    OriginEnvelopeCalibration, OriginFaultSignature, OuterGateEquivalenceClass, RiskCoverageEntry,
    TargetSpec,
};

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
    #[serde(default, skip_serializing)]
    pub unauth_gate_candidates: BTreeMap<(String, u16, String), BTreeSet<FiveDimOperationKey>>,
    #[serde(default, skip_serializing)]
    pub origin_5xx_skeletons: BTreeMap<(String, String), BTreeSet<String>>,

    // --- Holmes v4.2 Stage 2: Per-Origin Business-Code Envelope Calibration ---
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_envelope_calibrations: BTreeMap<String, OriginEnvelopeCalibration>,
    #[serde(default, skip_serializing)]
    pub pending_login_codes: BTreeMap<String, BTreeSet<String>>,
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
            intent_activity_ms: BTreeMap::new(),
            finding_proposed_at_ms: BTreeMap::new(),
            penetration_ledger: BTreeMap::new(),
            outer_gate_classes: BTreeMap::new(),
            fixture_bag: DomainFixtureBag::default(),
            anomaly_leads: BTreeMap::new(),
            blocked_edges: BTreeMap::new(),
            credential_epoch: 0,
            last_operator_action_revision: 0,
            unauth_gate_candidates: BTreeMap::new(),
            origin_5xx_skeletons: BTreeMap::new(),
            origin_envelope_calibrations: BTreeMap::new(),
            pending_login_codes: BTreeMap::new(),
        }
    }
}

impl CaseState {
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
}
