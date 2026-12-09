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

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::cognition::{
    AnomalyLead, AnomalyLeadKind, BlockedEdge, CognitionNote, DeadEnd, Gap, GapStatus, Goal,
    GoalStatus, Hypothesis, HypothesisStatus, ImplementationAssumption, Intent, IntentAffinity,
    IntentKind, IntentStatus, Invariant, NoteKind, OpaqueBlockerKind, Primitive, ProductModel,
    RequirementSource, SettlementVerdict, StaleReference, SurfaceProfile, TacticalPhase,
    VersionedObject, capability_matches,
};
use crate::events::{Event, LedgerEntry};
use crate::mind_palace::EpisodicCard;
use crate::model::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, ArtifactMeta, AssetConfidence,
    AssetPromotionStatus, BoundaryPolicy, CaseOperationalState, ChatMessage, CrystallizedTool,
    DiscoveredAsset, DomainFixtureBag, EndpointCoverageNode, EndpointObservation, EndpointSignal,
    ExecutionRecord, ExecutionStatus, Finding, FindingGranularity, FindingInstance, FindingSignoff,
    FindingStatus, FiveDimOperationKey, InstanceVerificationStatus, MAX_ENDPOINT_NODES,
    MAX_ENDPOINT_OBSERVATIONS_PER_EVENT, MAX_FINDING_INSTANCES, MAX_IMPORTED_TRAFFIC_ENTRIES,
    MAX_INSTANCE_ARTIFACTS, MAX_RISK_COVERAGE_ENTRIES, OperationPenetrationRecord,
    OriginFaultSignature, OuterGateEquivalenceClass, PenetrationDepth, RequiredAxis,
    RiskActionClass, RiskCoverageEntry, RiskCoverageOutcome, RiskTier, SandboxMode,
    SeverityCandidate, TargetSpec, VerificationOutcome, VerificationSpec,
    canonical_origin_dedup_key, compute_request_shape_hash, derive_required_axes,
    endpoint_path_template, extract_single_finding_origin, host_matches_domain_rule,
    is_non_concrete_origin_target, is_static_asset_path, is_synthetic_role,
    is_valid_http_approval_pattern, normalize_web_origin_url, upsert_target_deduping_origin,
    validate_root_cause_key,
};
use crate::{
    Error, MAX_CASE_FINDINGS, MAX_CASE_TARGETS, MAX_SUMMARY_BYTES, MAX_TEXT_BYTES, Result, ensure,
    valid_hash, valid_id, valid_text,
};

/// Tools whose successful, in-scope executions produce target-measured evidence (`#90`).
/// Proxied script traffic counts: it is on the wire too, under its own label.
fn is_target_measurement_tool(tool: &str, actor: ActorRole) -> bool {
    actor == ActorRole::Verifier
        || matches!(tool, "http_request" | "http_batch" | "browser_render")
        || tool.starts_with("proxy")
}

/// Program display names kept on one Case. A program renamed more often than this keeps only
/// its most recent names.
pub const MAX_CASE_PROGRAM_NAMES: usize = 16;

/// Program display names recorded when a Case is opened (`#90`): the name travels with the id.
fn program_names_from(
    program_id: Option<&str>,
    program_name: Option<&str>,
) -> Result<BTreeSet<String>> {
    match (program_id, program_name) {
        (Some(_), Some(name)) => {
            ensure(valid_text(name, MAX_TEXT_BYTES), "program_name is invalid")?;
            Ok([name.trim().to_string()].into())
        }
        (None, Some(_)) => Err(Error::Denied("program_name requires program_id".into())),
        _ => Ok(BTreeSet::new()),
    }
}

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
    pub unauth_gate_candidates: BTreeMap<(String, u16, String), BTreeSet<FiveDimOperationKey>>,
    #[serde(default, skip_serializing)]
    pub origin_5xx_skeletons: BTreeMap<(String, String), BTreeSet<String>>,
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
            unauth_gate_candidates: BTreeMap::new(),
            origin_5xx_skeletons: BTreeMap::new(),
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

    fn apply_inner(
        &mut self,
        entry: &LedgerEntry,
        is_replay: bool,
        raw_line: Option<&str>,
    ) -> Result<()> {
        ensure(
            entry.revision == self.revision + 1,
            format!(
                "non-monotonic revision: expected {}, got {}",
                self.revision + 1,
                entry.revision
            ),
        )?;
        ensure(
            entry.prev_hash == self.head_hash,
            "ledger hash chain mismatch",
        )?;

        if !is_replay && matches!(entry.event, Event::Unknown) {
            return Err(Error::Denied(
                "Event::Unknown is strictly forbidden on live CaseState::apply; allowed only during historical ledger replay".into(),
            ));
        }

        if !self.initialized {
            match &entry.event {
                Event::CaseOpened { .. } => {}
                _ => return Err(Error::NotInitialized),
            }
        } else {
            if matches!(entry.event, Event::CaseOpened { .. }) {
                return Err(Error::Denied("Case has already been opened".into()));
            }
            let operator_admin_on_stopped = entry.actor == ActorRole::Operator
                && matches!(
                    entry.event,
                    Event::CaseReopened { .. }
                        | Event::FocusTargetsUpdated { .. }
                        | Event::TargetsUpdated { .. }
                        | Event::AssetDecisionRecorded { .. }
                        | Event::PolicyUpdated { .. }
                        | Event::FindingSigned { .. }
                        | Event::FindingCurated { .. }
                        | Event::FindingInstanceDetached { .. }
                        | Event::RiskCoverageRecorded { .. }
                        | Event::TrafficImported { .. }
                        | Event::OriginBaselineCalibrated { .. }
                        | Event::DirectionDeferred { .. }
                        | Event::AnomalyLeadRecorded { .. }
                        | Event::DomainFixturesUpdated { .. }
                        | Event::BlockedEdgeUpserted { .. }
                );
            // A program rename reaches stopped Cases as well: its name is leak-guard data.
            let program_relink_on_stopped =
                matches!(entry.actor, ActorRole::Operator | ActorRole::Runtime)
                    && matches!(entry.event, Event::ProgramLinked { .. });
            if self.operational_state == CaseOperationalState::Stopped
                && !operator_admin_on_stopped
                && !program_relink_on_stopped
                && !is_replay
            {
                return Err(Error::Denied(
                    "Case is stopped; reopen before recording new events".into(),
                ));
            }
        }

        match &entry.event {
            Event::CaseOpened {
                case_id,
                objective,
                targets,
                policy,
                program_id,
                program_name,
                focus_targets,
            } => {
                ensure(valid_id(case_id), "case_id is invalid")?;
                if let Some(pid) = program_id {
                    ensure(valid_id(pid), "program_id is invalid")?;
                }
                ensure(
                    valid_text(objective, MAX_TEXT_BYTES),
                    "objective is invalid",
                )?;
                ensure(
                    !targets.is_empty() && targets.len() <= MAX_CASE_TARGETS,
                    "Case requires between 1 and 256 targets",
                )?;
                let opening_names =
                    program_names_from(program_id.as_deref(), program_name.as_deref())?;
                let effective_policy = if is_replay {
                    policy.normalize_for_replay()
                } else {
                    policy.validate()?;
                    policy.clone()
                };
                let mut map = BTreeMap::new();
                for raw_target in targets {
                    let target = if is_replay {
                        raw_target.normalize_for_replay()
                    } else {
                        raw_target.validate()?;
                        raw_target.clone()
                    };
                    upsert_target_deduping_origin(&mut map, target);
                }
                self.initialized = true;
                self.case_id = case_id.clone();
                self.program_id = program_id.clone();
                self.program_names = opening_names;
                self.focus_targets = focus_targets.clone();
                self.objective = objective.clone();
                self.targets = map;
                self.policy = effective_policy;
                self.operational_state = CaseOperationalState::Active;
            }

            Event::ProgramLinked {
                program_id,
                program_name,
                focus_targets,
            } => {
                ensure(
                    matches!(entry.actor, ActorRole::Operator | ActorRole::Runtime),
                    "only Operator or Runtime may bind Case to an AssetProgram",
                )?;
                ensure(valid_id(program_id), "program_id is invalid")?;
                if let Some(name) = program_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                {
                    ensure(valid_text(name, MAX_TEXT_BYTES), "program_name is invalid")?;
                    if self.program_names.len() >= MAX_CASE_PROGRAM_NAMES {
                        self.program_names.clear();
                    }
                    self.program_names.insert(name.to_string());
                }
                self.program_id = Some(program_id.clone());
                if !focus_targets.is_empty() {
                    self.focus_targets = focus_targets.clone();
                }
            }

            Event::FocusTargetsUpdated {
                focus_targets,
                reason,
            } => {
                ensure(
                    matches!(entry.actor, ActorRole::Operator | ActorRole::Lead),
                    "only Operator or Lead may update Case focus_targets",
                )?;
                if !is_replay {
                    ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                    ensure(
                        focus_targets.len() <= MAX_CASE_TARGETS,
                        "focus_targets exceeds 256 limit",
                    )?;
                }
                let mut cleaned = Vec::new();
                let mut seen_lc = BTreeSet::new();
                for raw_ft in focus_targets {
                    let ft = raw_ft.trim();
                    if ft.is_empty() {
                        continue;
                    }
                    if !is_replay {
                        ensure(valid_text(ft, 512), "focus_targets entry is invalid")?;
                        ensure(
                            self.is_focus_target_within_scope(ft),
                            format!(
                                "focus target '{ft}' is outside authorized Case Scope (set_focus_targets can only narrow within existing Case targets)"
                            ),
                        )?;
                    }
                    if seen_lc.insert(ft.to_ascii_lowercase()) {
                        cleaned.push(ft.to_string());
                    }
                }
                self.focus_targets = cleaned;
            }

            Event::TargetsUpdated {
                add,
                remove_keys,
                reason,
            } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may modify Case target scope",
                )?;
                let (next, next_suppressed) =
                    self.compute_targets_update(add, remove_keys, reason, is_replay)?;
                self.targets = next;
                self.suppressed_target_keys = next_suppressed;
            }

            Event::AssetDiscovered { asset } => {
                let mut stored = asset.clone();
                if is_replay {
                    stored.target = stored.target.normalize_for_replay();
                } else {
                    asset.validate()?;
                }
                if let Some(dedup_orig) = canonical_origin_dedup_key(&stored.target)
                    && matches!(stored.target, TargetSpec::HostPort { .. })
                    && let Some(eq_web) = self
                        .targets
                        .values()
                        .find(|ex| {
                            matches!(ex, TargetSpec::WebOrigin { .. })
                                && canonical_origin_dedup_key(ex).as_deref()
                                    == Some(dedup_orig.as_str())
                        })
                        .cloned()
                {
                    stored.target = eq_web;
                }
                stored.discovered_by = entry.actor_id.clone();
                stored.discovered_at_revision = entry.revision;
                let key = stored.target.canonical_key();
                let suppressed = self.suppressed_target_keys.contains(&key)
                    || canonical_origin_dedup_key(&stored.target)
                        .is_some_and(|dk| self.suppressed_target_keys.contains(&dk));
                let excluded = self.is_target_excluded(&stored.target);
                let covered_by_wildcard = stored.target.primary_host().is_some_and(|h| {
                    self.targets.values().any(|t| {
                        matches!(t, TargetSpec::DomainWildcard { .. })
                            && t.matches_network(&h, None)
                    })
                });
                let has_equiv_target = self.targets.contains_key(&key)
                    || canonical_origin_dedup_key(&stored.target).is_some_and(|dk| {
                        self.targets
                            .values()
                            .any(|ex| canonical_origin_dedup_key(ex).as_deref() == Some(&dk))
                    });
                let can_insert = has_equiv_target || self.targets.len() < MAX_CASE_TARGETS;

                if excluded {
                    stored.status = AssetPromotionStatus::Rejected;
                    stored.decision_reason = Some(
                        "blocked by declared DomainWildcard out-of-scope exclusion list".into(),
                    );
                } else if stored.target.is_network_target()
                    && can_insert
                    && !suppressed
                    && (covered_by_wildcard
                        || (self.policy.auto_promote_high_confidence_assets
                            && stored.confidence == AssetConfidence::High))
                {
                    stored.status = AssetPromotionStatus::Promoted;
                    stored.decision_reason = Some(if covered_by_wildcard {
                        "auto-promoted: matched declared wildcard domain scope".into()
                    } else {
                        "auto-promoted: high-confidence OSINT attribution".into()
                    });
                    let (_, eff_target) =
                        upsert_target_deduping_origin(&mut self.targets, stored.target.clone());
                    stored.target = eff_target;
                } else {
                    stored.status = AssetPromotionStatus::Pending;
                    stored.decision_reason = None;
                }
                self.discovered_assets.insert(stored.id.clone(), stored);
            }

            Event::AssetDecisionRecorded {
                asset_id,
                approve,
                reason,
            } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may approve or reject discovered OSINT assets",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                let existing = self.discovered_assets.get_mut(asset_id).ok_or_else(|| {
                    Error::Denied(format!("unknown discovered asset '{asset_id}'"))
                })?;
                if is_replay {
                    existing.target = existing.target.normalize_for_replay();
                }
                let key = existing.target.canonical_key();
                if *approve {
                    if !is_replay {
                        existing.target.validate()?;
                    }
                    let has_equiv = self.targets.contains_key(&key)
                        || canonical_origin_dedup_key(&existing.target).is_some_and(|dk| {
                            self.targets
                                .values()
                                .any(|ex| canonical_origin_dedup_key(ex).as_deref() == Some(&dk))
                        });
                    ensure(
                        has_equiv || self.targets.len() < MAX_CASE_TARGETS,
                        "Case target limit (256) reached",
                    )?;
                    self.suppressed_target_keys.remove(&key);
                    let (eff_key, eff_target) =
                        upsert_target_deduping_origin(&mut self.targets, existing.target.clone());
                    self.suppressed_target_keys.remove(&eff_key);
                    existing.target = eff_target;
                    existing.status = AssetPromotionStatus::Promoted;
                    existing.decision_reason = Some(reason.clone());
                } else {
                    existing.status = AssetPromotionStatus::Rejected;
                    existing.decision_reason = Some(reason.clone());
                    self.suppressed_target_keys.insert(key.clone());
                    if self.targets.len() > 1 {
                        self.targets.remove(&key);
                    }
                }
            }

            Event::PolicyUpdated { policy, reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may update BoundaryPolicy",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                let prev_approved = self.policy.approved_patterns.clone();
                if is_replay {
                    self.policy = policy.normalize_for_replay();
                } else {
                    policy.validate()?;
                    self.policy = policy.clone();
                }
                self.post_intel_approved_patterns
                    .retain(|p| self.policy.approved_patterns.contains(p));
                if self.has_ingested_external_intel {
                    for p in self.policy.approved_patterns.difference(&prev_approved) {
                        if !self.post_intel_approved_patterns.contains(p)
                            && self.post_intel_approved_patterns.len() >= 256
                            && let Some(evict) =
                                self.post_intel_approved_patterns.iter().next().cloned()
                        {
                            self.post_intel_approved_patterns.remove(&evict);
                        }
                        self.post_intel_approved_patterns.insert(p.clone());
                    }
                }
            }

            Event::CasePaused { reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may pause a Case",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                self.operational_state = CaseOperationalState::Paused;
            }

            Event::CaseResumed { reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may resume a Case",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                ensure(
                    self.operational_state == CaseOperationalState::Paused,
                    "only a Paused Case can be resumed",
                )?;
                self.operational_state = CaseOperationalState::Active;
            }

            Event::CaseStopped { reason } => {
                ensure(
                    matches!(entry.actor, ActorRole::Operator | ActorRole::Lead),
                    "only Operator or Lead may stop a Case",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                self.operational_state = CaseOperationalState::Stopped;
            }

            Event::CaseReopened { reason } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may reopen a Stopped Case",
                )?;
                ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
                ensure(
                    self.operational_state == CaseOperationalState::Stopped,
                    "Case is not stopped",
                )?;
                self.operational_state = CaseOperationalState::Active;
            }

            Event::ArtifactRegistered { meta } => {
                ensure(valid_hash(&meta.hash), "artifact hash must be 64 hex chars")?;
                ensure(
                    valid_text(&meta.media_type, 128),
                    "artifact media_type is invalid",
                )?;
                ensure(valid_text(&meta.label, 256), "artifact label is invalid")?;
                self.artifacts.insert(meta.hash.clone(), meta.clone());
            }

            Event::ExecutionRecorded { record } => {
                ensure(valid_id(&record.id), "execution id is invalid")?;
                ensure(valid_text(&record.tool, 128), "execution tool is invalid")?;
                ensure(
                    record.args_preview.len() <= MAX_TEXT_BYTES,
                    "execution args_preview exceeds limit",
                )?;
                for h in &record.artifact_hashes {
                    ensure(valid_hash(h), "execution artifact hash is malformed")?;
                }
                if let Some(observation) = &record.endpoint {
                    observation.validate()?;
                }
                if let Some(usage) = &record.intel_usage {
                    usage.validate()?;
                }
                self.executions.insert(record.id.clone(), record.clone());
                self.fold_intel_execution(record, entry.actor);
                if record.status == ExecutionStatus::Succeeded {
                    // #91 Item 8: fold cross-Intent reuse count (`usage_count`) on crystallized tools.
                    for tool in self.crystallized_tools.values_mut() {
                        let rel = format!("tools/{}", tool.entrypoint.trim_start_matches('/'));
                        if record.args_preview.contains(&rel) {
                            let is_cross_intent = match (&record.intent_id, &tool.source_intent_id)
                            {
                                (Some(exec_int), Some(src_int)) => exec_int != src_int,
                                _ => true,
                            };
                            if is_cross_intent {
                                tool.usage_count = tool.usage_count.saturating_add(1);
                            }
                        }
                    }
                }
                if let Some(observation) = &record.endpoint {
                    // Proxied script traffic is on the wire too, but under its own label.
                    let provenance = if record.tool.starts_with("proxy") {
                        "proxy"
                    } else {
                        "runtime"
                    };
                    let classified_obs = self.classify_and_cluster_origin_fault(observation);
                    self.index_endpoint_observation(&classified_obs, &record.artifact_hashes);
                    self.fold_endpoint_observation(&classified_obs, entry.revision, provenance);
                }
            }

            Event::EndpointsObserved {
                observations,
                source,
            } => {
                ensure(
                    valid_text(source, 32),
                    "endpoints_observed source is required",
                )?;
                ensure(
                    !observations.is_empty()
                        && observations.len() <= MAX_ENDPOINT_OBSERVATIONS_PER_EVENT,
                    "endpoints_observed must carry between 1 and 500 observations",
                )?;
                for observation in observations {
                    observation.validate()?;
                }
                let empty_hashes = BTreeSet::new();
                for observation in observations {
                    let classified = self.classify_and_cluster_origin_fault(observation);
                    self.index_endpoint_observation(&classified, &empty_hashes);
                    self.fold_endpoint_observation(&classified, entry.revision, source);
                }
            }

            Event::ApprovalRequested { request } => {
                ensure(valid_id(&request.id), "approval request id is invalid")?;
                ensure(
                    !self.approvals.contains_key(&request.id),
                    "approval request id already exists",
                )?;
                ensure(
                    valid_text(&request.summary, MAX_TEXT_BYTES),
                    "approval request summary is invalid",
                )?;
                ensure(
                    matches!(request.status, ApprovalStatus::Pending),
                    "new approval request must start Pending",
                )?;
                if let Some(h) = &request.details_artifact_hash {
                    ensure(valid_hash(h), "approval details artifact hash is malformed")?;
                }
                self.approvals.insert(request.id.clone(), request.clone());
            }

            Event::ApprovalResolved {
                request_id,
                decision,
                operator_note,
            } => {
                // Hard Risk Gate #1: ONLY human Operator may approve a risk ApprovalRequest.
                // `ActorRole::Runtime` is permitted strictly to record fail-closed `Denied`
                // resolutions on approval timeout or mission shutdown so zombie pending badges
                // never linger on the ledger.
                let runtime_fail_closed_deny = entry.actor == ActorRole::Runtime
                    && matches!(decision, ApprovalDecision::Denied { .. });
                ensure(
                    entry.actor == ActorRole::Operator || runtime_fail_closed_deny,
                    "only Operator may approve a risk ApprovalRequest",
                )?;
                let req = self.approvals.get_mut(request_id).ok_or_else(|| {
                    Error::Denied(format!("unknown approval request '{request_id}'"))
                })?;
                ensure(
                    matches!(req.status, ApprovalStatus::Pending),
                    "approval request is already resolved",
                )?;
                if let ApprovalDecision::ApprovedPattern { pattern } = decision {
                    ensure(valid_text(pattern, 256), "approval pattern is invalid")?;
                    if is_valid_http_approval_pattern(pattern) {
                        if !self.policy.approved_patterns.contains(pattern)
                            && self.policy.approved_patterns.len() >= 256
                            && let Some(evict) =
                                self.policy.approved_patterns.iter().next().cloned()
                        {
                            self.policy.approved_patterns.remove(&evict);
                            self.post_intel_approved_patterns.remove(&evict);
                        }
                        self.policy.approved_patterns.insert(pattern.clone());
                        if self.has_ingested_external_intel {
                            if !self.post_intel_approved_patterns.contains(pattern)
                                && self.post_intel_approved_patterns.len() >= 256
                                && let Some(evict) =
                                    self.post_intel_approved_patterns.iter().next().cloned()
                            {
                                self.post_intel_approved_patterns.remove(&evict);
                            }
                            self.post_intel_approved_patterns.insert(pattern.clone());
                        }
                    } else if !is_replay {
                        return Err(Error::Denied(
                            "approved pattern must be '<METHOD> http(s)://host[:port]/path[*]'"
                                .into(),
                        ));
                    }
                }
                if let ApprovalDecision::Denied { reason } = decision {
                    ensure(
                        valid_text(reason, MAX_SUMMARY_BYTES),
                        "denial reason is required",
                    )?;
                }
                req.status = ApprovalStatus::Resolved {
                    decision: decision.clone(),
                };
                req.resolved_at_ms = Some(entry.timestamp_ms);
                req.operator_note = operator_note.clone();
            }

            Event::ToolCrystallized { tool } => {
                tool.validate()?;
                ensure(
                    self.artifacts.contains_key(&tool.content_hash),
                    "crystallized tool content_hash must be a registered artifact",
                )?;
                let mut stored = tool.clone();
                if let Some(prev) = self.crystallized_tools.get(&stored.id) {
                    stored.usage_count = stored.usage_count.max(prev.usage_count);
                    if stored.source_intent_id.is_none() {
                        stored.source_intent_id = prev.source_intent_id.clone();
                    }
                }
                self.crystallized_tools.insert(stored.id.clone(), stored);
            }

            Event::ChatMessageRecorded { message } => {
                ensure(valid_id(&message.id), "chat message id is invalid")?;
                if message.role == crate::model::ChatRole::Operator {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "only Operator may record ChatRole::Operator messages",
                    )?;
                }
                ensure(
                    !message.content.trim().is_empty() && message.content.len() <= 64 * 1024,
                    "chat message content is empty or exceeds 64 KiB",
                )?;
                for h in &message.artifact_hashes {
                    ensure(valid_hash(h), "chat artifact hash is malformed")?;
                }
                self.chat_messages.push(message.clone());
            }

            Event::ProductModelUpserted { model } => {
                model.validate()?;
                let mut stored = model.clone();
                stored.updated_at_revision = entry.revision;
                match self.product_models.get_mut(&stored.id) {
                    Some(chain) => {
                        ensure(
                            stored.version == chain.current_version + 1,
                            format!(
                                "product model '{}' revision must be v{}",
                                stored.id,
                                chain.current_version + 1
                            ),
                        )?;
                        ensure(
                            stored.target == chain.target,
                            "product model revision cannot change target",
                        )?;
                        chain.current_version = stored.version;
                        chain.versions.insert(stored.version, stored);
                    }
                    None => {
                        ensure(
                            stored.version == 1,
                            "new product model must start at version 1",
                        )?;
                        let id = stored.id.clone();
                        let target = stored.target.clone();
                        self.product_models.insert(
                            id.clone(),
                            VersionedObject {
                                id,
                                target,
                                current_version: 1,
                                versions: [(1, stored)].into(),
                            },
                        );
                    }
                }
            }

            Event::InvariantUpserted { invariant } => {
                invariant.validate()?;
                let pm = self
                    .product_models
                    .get(&invariant.product_model_ref.object_id)
                    .ok_or_else(|| {
                        Error::Denied("invariant references unknown product model".into())
                    })?;
                ensure(
                    pm.versions
                        .contains_key(&invariant.product_model_ref.version),
                    "invariant references unknown product model version",
                )?;
                if let RequirementSource::CalibratedExpectation { note_id } =
                    &invariant.requirement_source
                {
                    let note = self.notes.get(note_id).ok_or_else(|| {
                        Error::Denied("calibrated expectation references unknown note_id".into())
                    })?;
                    ensure(
                        note.calibrated_confirmed == Some(true),
                        "calibrated expectation requires an operator-confirmed IntentCalibration note",
                    )?;
                }
                let mut stored = invariant.clone();
                stored.updated_at_revision = entry.revision;
                match self.invariants.get_mut(&stored.id) {
                    Some(chain) => {
                        ensure(
                            stored.version == chain.current_version + 1,
                            format!(
                                "invariant '{}' revision must be v{}",
                                stored.id,
                                chain.current_version + 1
                            ),
                        )?;
                        chain.current_version = stored.version;
                        chain.versions.insert(stored.version, stored);
                    }
                    None => {
                        ensure(stored.version == 1, "new invariant must start at version 1")?;
                        let id = stored.id.clone();
                        let target = stored.target.clone();
                        self.invariants.insert(
                            id.clone(),
                            VersionedObject {
                                id,
                                target,
                                current_version: 1,
                                versions: [(1, stored)].into(),
                            },
                        );
                    }
                }
            }

            Event::AssumptionUpserted { assumption } => {
                assumption.validate()?;
                let inv = self
                    .invariants
                    .get(&assumption.invariant_ref.object_id)
                    .ok_or_else(|| {
                        Error::Denied("assumption references unknown invariant".into())
                    })?;
                ensure(
                    inv.versions.contains_key(&assumption.invariant_ref.version),
                    "assumption references unknown invariant version",
                )?;
                let mut stored = assumption.clone();
                stored.updated_at_revision = entry.revision;
                match self.assumptions.get_mut(&stored.id) {
                    Some(chain) => {
                        ensure(
                            stored.version == chain.current_version + 1,
                            format!(
                                "assumption '{}' revision must be v{}",
                                stored.id,
                                chain.current_version + 1
                            ),
                        )?;
                        chain.current_version = stored.version;
                        chain.versions.insert(stored.version, stored);
                    }
                    None => {
                        ensure(
                            stored.version == 1,
                            "new assumption must start at version 1",
                        )?;
                        let id = stored.id.clone();
                        let target = stored.target.clone();
                        self.assumptions.insert(
                            id.clone(),
                            VersionedObject {
                                id,
                                target,
                                current_version: 1,
                                versions: [(1, stored)].into(),
                            },
                        );
                    }
                }
            }

            Event::HypothesisUpserted { hypothesis } => {
                hypothesis.validate()?;
                let mut stored = hypothesis.clone();
                stored.updated_at_revision = entry.revision;
                self.hypotheses.insert(stored.id.clone(), stored);
            }

            Event::CognitionNoteRecorded { note } => {
                ensure(valid_id(&note.id), "note id is invalid")?;
                ensure(
                    valid_text(&note.content, MAX_TEXT_BYTES),
                    "note content is invalid",
                )?;
                if note.kind == NoteKind::OperatorHint || note.calibrated_confirmed.is_some() {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "only Operator may record OperatorHint or calibration confirmation",
                    )?;
                }
                if !is_replay
                    && let Some(existing) = self.notes.get(&note.id)
                    && (existing.kind == NoteKind::OperatorHint
                        || existing.calibrated_confirmed.is_some())
                {
                    ensure(
                        entry.actor == ActorRole::Operator,
                        "non-Operator cannot overwrite an existing OperatorHint or calibrated note",
                    )?;
                }
                let mut stored = note.clone();
                stored.recorded_at_revision = entry.revision;
                self.notes.insert(stored.id.clone(), stored);
            }

            Event::GoalUpserted { goal } => {
                ensure(valid_id(&goal.id), "goal id is invalid")?;
                ensure(valid_text(&goal.title, 256), "goal title is invalid")?;
                let mut stored = goal.clone();
                if stored.created_by_role.is_none() {
                    stored.created_by_role = self
                        .goals
                        .get(&stored.id)
                        .and_then(|prev| prev.created_by_role)
                        .or(Some(entry.actor));
                }
                stored.updated_at_revision = entry.revision;
                self.goals.insert(stored.id.clone(), stored);
            }

            Event::IntentUpserted { intent } => {
                intent.validate()?;
                let mut stored = intent.clone();
                if let Some(ref area) = stored.risk_area {
                    stored.risk_area = Some(
                        crate::model::normalize_risk_area(area)
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| area.trim().to_ascii_lowercase()),
                    );
                }
                stored.updated_at_revision = entry.revision;
                if stored.status != IntentStatus::Parked {
                    stored.parked_by_guard = false;
                }
                let was_already_settled_verdict = self.intents.get(&stored.id).is_some_and(|p| {
                    matches!(p.status, IntentStatus::Completed | IntentStatus::Exhausted)
                        && p.settlement_verdict.is_some()
                });
                if let Some(prev) = self.intents.get(&stored.id) {
                    if stored.outcome_summary.is_none() {
                        stored.outcome_summary = prev.outcome_summary.clone();
                    }
                    // Lineage outlives the intents that carry it: an upsert that does not
                    // mention it keeps what the ledger already knows.
                    if stored.parent_intent_id.is_none() {
                        stored.parent_intent_id = prev.parent_intent_id.clone();
                    }
                    if stored.lineage_capsule_hash.is_none() {
                        stored.lineage_capsule_hash = prev.lineage_capsule_hash.clone();
                    }
                    if stored.attempt_count == 0 {
                        stored.attempt_count = prev.attempt_count;
                    }
                    if stored.evidence_artifact_hashes.is_empty() {
                        stored.evidence_artifact_hashes = prev.evidence_artifact_hashes.clone();
                    }
                    if stored.escalation_tier == 0 {
                        stored.escalation_tier = prev.escalation_tier;
                    }
                    if stored.domain_cell.is_none() {
                        stored.domain_cell = prev.domain_cell.clone();
                    }
                    if stored.risk_area.is_none() {
                        stored.risk_area = prev.risk_area.clone();
                    }
                    if stored.settlement_verdict.is_none() {
                        stored.settlement_verdict = prev.settlement_verdict.clone();
                    }
                    if !stored.fast_settlement_only {
                        stored.fast_settlement_only = prev.fast_settlement_only;
                    }
                    if stored.seam_depth == 0 {
                        stored.seam_depth = prev.seam_depth;
                    }
                    if stored.setup_chain.is_empty() && !prev.setup_chain.is_empty() {
                        stored.setup_chain = prev.setup_chain.clone();
                    }
                    if stored.surface_profile == SurfaceProfile::HttpCore
                        && prev.surface_profile != SurfaceProfile::HttpCore
                        && raw_line.is_some_and(|l| !l.contains("\"surface_profile\""))
                    {
                        stored.surface_profile = prev.surface_profile;
                    }
                    if stored.created_at_ms == 0 {
                        stored.created_at_ms = prev.created_at_ms;
                    }
                    // Protect active Worker leases (`#42.4`, `#74.1`): a planner (`Lead` / `Strategist`)
                    // reprioritizing an in-flight intent with default `status = Open` must NOT
                    // silently revoke an unexpired lease held by a Worker — both live and on replay!
                    let active_foreign_lease = prev.status == IntentStatus::Claimed
                        && prev
                            .lease_expires_at_ms
                            .is_some_and(|exp| exp > entry.timestamp_ms)
                        && prev.claimed_by.as_deref() != Some(entry.actor_id.as_str())
                        && entry.actor != ActorRole::Operator;
                    if active_foreign_lease && stored.status == IntentStatus::Open {
                        stored.status = IntentStatus::Claimed;
                        stored.claimed_by = prev.claimed_by.clone();
                        stored.lease_expires_at_ms = prev.lease_expires_at_ms;
                    } else {
                        match stored.status {
                            IntentStatus::Claimed => {
                                if stored.claimed_by.is_none() {
                                    stored.claimed_by = prev.claimed_by.clone();
                                }
                                if stored.lease_expires_at_ms.is_none() {
                                    stored.lease_expires_at_ms = prev.lease_expires_at_ms;
                                }
                            }
                            IntentStatus::Open | IntentStatus::Parked | IntentStatus::Exhausted => {
                                stored.claimed_by = None;
                                stored.lease_expires_at_ms = None;
                            }
                            _ => {}
                        }
                    }
                }
                if stored.created_at_ms == 0 {
                    stored.created_at_ms = entry.timestamp_ms;
                }
                if let Some(ref pid) = stored.parent_intent_id
                    && let Some(parent) = self.intents.get(pid)
                {
                    stored.seam_depth = parent.seam_depth.saturating_add(1);
                }
                if !(entry.actor == ActorRole::Operator
                    && intent.tactical_phase != TacticalPhase::default())
                {
                    stored.tactical_phase = self.derive_tactical_phase(&stored);
                }
                if !is_replay
                    && intent.settlement_verdict.is_some()
                    && let Some(ref verdict) = stored.settlement_verdict
                {
                    self.validate_settlement_verdict(entry.actor, &stored, verdict, 8)?;
                }
                // Migrate genuine pre-`parked_by_guard` ledgers (`#74.2`) AFTER `outcome_summary`
                // inheritance, and ONLY when the raw JSON event omitted `"parked_by_guard"`.
                let missing_parked_by_guard_field =
                    raw_line.is_some_and(|l| !l.contains("\"parked_by_guard\""));
                if is_replay
                    && missing_parked_by_guard_field
                    && stored.status == IntentStatus::Parked
                    && !stored.parked_by_guard
                    && stored
                        .outcome_summary
                        .as_deref()
                        .is_some_and(|s| s.starts_with("[STALLGUARD]"))
                {
                    stored.parked_by_guard = true;
                }
                let entry_ts = entry.timestamp_ms;
                self.intent_activity_ms
                    .entry(stored.id.clone())
                    .and_modify(|(_, last)| *last = (*last).max(entry_ts))
                    .or_insert((entry_ts, entry_ts));
                if stored.status == IntentStatus::Completed {
                    for def in self.deferred_directions.values_mut() {
                        if !def.resolved && def.related_intent_ids.contains(&stored.id) {
                            def.resolved = true;
                            def.updated_at_ms = entry_ts;
                        }
                    }
                    let evaluated_conclusion = !matches!(
                        stored.settlement_verdict,
                        Some(
                            SettlementVerdict::Opaque { .. }
                                | SettlementVerdict::GateBlocked { .. }
                        )
                    );
                    if evaluated_conclusion {
                        for gid in &stored.fills_gap_ids {
                            if let Some(gap) = self.gaps.get_mut(gid)
                                && gap.status == GapStatus::Bridged
                            {
                                gap.status = GapStatus::Closed;
                                gap.updated_at_revision = entry.revision;
                            }
                        }
                    }
                }
                if !was_already_settled_verdict
                    && matches!(
                        stored.status,
                        IntentStatus::Completed | IntentStatus::Exhausted
                    )
                {
                    self.fold_completed_intent_outer_gate_defended(&stored);
                }
                self.intents.insert(stored.id.clone(), stored);
            }

            Event::IntentClaimed {
                intent_id,
                worker_id,
                lease_expires_at_ms,
            } => {
                ensure(valid_id(worker_id), "worker_id is invalid")?;
                ensure(
                    *lease_expires_at_ms > entry.timestamp_ms,
                    "intent lease expiration must be in the future",
                )?;
                // Replay compatibility: historical ledgers recorded before `autochain` dedup
                // tightened may contain `IntentClaimed` events for older synthesized chain IDs.
                if !self.intents.contains_key(intent_id) && intent_id.starts_with("int-autochain-")
                {
                    self.intents.insert(
                        intent_id.clone(),
                        Intent {
                            id: intent_id.clone(),
                            title: intent_id.clone(),
                            kind: IntentKind::Chain,
                            status: IntentStatus::Open,
                            updated_at_revision: entry.revision,
                            ..Intent::default()
                        },
                    );
                }
                let target_intent = self
                    .intents
                    .get(intent_id)
                    .ok_or_else(|| Error::Denied(format!("unknown intent '{intent_id}'")))?;
                if !is_replay {
                    ensure(
                        matches!(
                            target_intent.status,
                            IntentStatus::Open | IntentStatus::Claimed
                        ),
                        "cannot claim a Parked, Completed, Pruned, or Merged intent",
                    )?;
                    ensure(
                        self.is_intent_dag_ready(target_intent),
                        format!(
                            "intent '{intent_id}' has unmet DAG dependencies or required capabilities"
                        ),
                    )?;
                }
                let intent = self.intents.get_mut(intent_id).unwrap();
                if !is_replay
                    && let IntentAffinity::Sticky {
                        worker_id: sticky_owner,
                    } = &intent.affinity
                {
                    ensure(
                        sticky_owner == worker_id,
                        format!("intent '{intent_id}' is sticky-bound to worker '{sticky_owner}'"),
                    )?;
                }
                if !is_replay && intent.status == IntentStatus::Claimed {
                    let same_worker = intent.claimed_by.as_deref() == Some(worker_id.as_str());
                    let lease_expired = intent
                        .lease_expires_at_ms
                        .is_none_or(|exp| exp <= entry.timestamp_ms);
                    ensure(
                        same_worker || lease_expired,
                        format!("intent '{intent_id}' is currently leased by another worker"),
                    )?;
                }
                intent.status = IntentStatus::Claimed;
                intent.claimed_by = Some(worker_id.clone());
                intent.lease_expires_at_ms = Some(*lease_expires_at_ms);
                intent.parked_by_guard = false;
                intent.updated_at_revision = entry.revision;
                let entry_ts = entry.timestamp_ms;
                self.intent_activity_ms
                    .entry(intent_id.clone())
                    .and_modify(|(_, last)| *last = (*last).max(entry_ts))
                    .or_insert((entry_ts, entry_ts));
            }

            Event::PrimitiveRecorded { primitive } => {
                primitive.validate()?;
                for h in &primitive.artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("primitive cites unregistered artifact '{h}'"),
                    )?;
                }
                let prim_id = primitive.id.clone();
                let prim_kind = primitive.kind.clone();
                let prim_summary = primitive.summary.clone();
                let prim_target = primitive.target.clone();
                let prim_tool = primitive.reusable_tool_id.clone();
                let prim_short_arts: Vec<String> = primitive
                    .artifact_hashes
                    .iter()
                    .take(3)
                    .map(|h| h.chars().take(12).collect())
                    .collect();
                let mut stored = primitive.clone();
                stored.recorded_at_revision = entry.revision;
                if stored.invalidated {
                    stored.verified = false;
                }
                let was_already_verified = self
                    .primitives
                    .get(&prim_id)
                    .is_some_and(|prev| !prev.invalidated && prev.verified);
                let is_invalidated = stored.invalidated;
                let is_verified = stored.verified;
                self.primitives.insert(prim_id.clone(), stored);
                if is_invalidated {
                    return Ok(());
                }
                if is_verified && !was_already_verified {
                    self.unlock_blocked_edges_for_capability(&prim_kind);
                    if capability_matches(&prim_kind, "auth_session") {
                        self.bump_credential_epoch(entry.revision);
                    }
                }

                // --- REACTIVE GRAPH PROPAGATION (Gated Forward Message Passing) ---
                // 1. Auto-bridge ONLY genuinely `Open` Gaps whose `required_capability` causally matches
                //    `prim_kind` AND (for session/privilege/signer or unverified primitives) whose
                //    target matches `prim_target` (`#91` Item 2).
                let allow_summary_match =
                    matches!(prim_kind.as_str(), "custom" | "capability" | "general");
                let consolidated = self.consolidated_host_set();
                let mut newly_bridged_gaps: Vec<Gap> = Vec::new();
                for gap in self.gaps.values_mut() {
                    let matched = capability_matches(&prim_kind, &gap.required_capability)
                        || (allow_summary_match
                            && capability_matches(&prim_summary, &gap.required_capability));
                    if !matched {
                        continue;
                    }
                    let requires_target_match =
                        crate::cognition::is_target_scoped_capability(&prim_kind)
                            || crate::cognition::is_target_scoped_capability(
                                &gap.required_capability,
                            )
                            || !is_verified;
                    if requires_target_match
                        && !crate::projection::primitive_matches_intent_target(
                            &prim_target,
                            &gap.target,
                            &self.targets,
                            &consolidated,
                        )
                    {
                        continue;
                    }
                    if gap.status == GapStatus::Open {
                        gap.bridged_by_primitive_ids.insert(prim_id.clone());
                        gap.status = GapStatus::Bridged;
                        gap.updated_at_revision = entry.revision;
                        newly_bridged_gaps.push(gap.clone());
                    } else if gap.status == GapStatus::Bridged {
                        // Record supplemental primitive lineage silently without re-spawning `int-autochain-*`!
                        gap.bridged_by_primitive_ids.insert(prim_id.clone());
                    }
                }
                let bridged_ids: BTreeSet<String> =
                    newly_bridged_gaps.iter().map(|g| g.id.clone()).collect();

                // 2. Wake any Parked Intent (except StallGuard-parked intents, `#44.3`) whose
                //    `required_capabilities` or `fills_gap_ids` just unlocked on a compatible target (`#47.2`)!
                for intent in self.intents.values_mut() {
                    let target_ok = intent.target.as_deref().is_none_or(|it| {
                        crate::projection::primitive_matches_intent_target(
                            &prim_target,
                            it,
                            &self.targets,
                            &consolidated,
                        )
                    });
                    let cap_match = target_ok
                        && intent.required_capabilities.iter().any(|rc| {
                            capability_matches(&prim_kind, rc)
                                || (allow_summary_match && capability_matches(&prim_summary, rc))
                        });
                    let gap_match = intent
                        .fills_gap_ids
                        .iter()
                        .any(|gid| bridged_ids.contains(gid));
                    if cap_match || gap_match {
                        intent.source_primitive_ids.insert(prim_id.clone());
                        if intent.status == IntentStatus::Parked && !intent.parked_by_guard {
                            intent.status = IntentStatus::Open;
                            intent.claimed_by = None;
                            intent.lease_expires_at_ms = None;
                            intent.priority = intent.priority.max(85);
                            intent.escalation_tier = intent.escalation_tier.max(1);
                            intent.updated_at_revision = entry.revision;
                        }
                    }
                }

                // 3. For newly bridged Gaps (`Open -> Bridged` transition ONLY) that have NO existing
                //    non-pruned Intent targeting them and no blocking DeadEnd, coalesce by
                //    `(target, required_capability)` so N pre-auth gaps on one origin synthesize at
                //    most ONE `IntentKind::Chain` node carrying all bridged `fills_gap_ids`.
                let mut grouped_bridged: BTreeMap<(String, String), Vec<Gap>> = BTreeMap::new();
                for gap in newly_bridged_gaps {
                    if gap.status == GapStatus::Closed {
                        continue;
                    }
                    let covered = self.intents.values().any(|i| {
                        !matches!(i.status, IntentStatus::Pruned)
                            && i.fills_gap_ids.contains(&gap.id)
                    });
                    let blocked_by_dead_end = self.dead_ends.values().any(|de| {
                        de.target.eq_ignore_ascii_case(&gap.target)
                            && (de
                                .fingerprint
                                .to_ascii_lowercase()
                                .contains(&gap.id.to_ascii_lowercase())
                                || de
                                    .fingerprint
                                    .to_ascii_lowercase()
                                    .starts_with("waf-block:"))
                    });
                    if !covered && !blocked_by_dead_end {
                        grouped_bridged
                            .entry((
                                gap.target.trim().to_ascii_lowercase(),
                                gap.required_capability.trim().to_ascii_lowercase(),
                            ))
                            .or_default()
                            .push(gap);
                    }
                }
                for (_bucket_key, bucket_gaps) in grouped_bridged {
                    if self.intents.len() >= 512 {
                        break;
                    }
                    let gap = &bucket_gaps[0];
                    let all_gap_ids: BTreeSet<String> =
                        bucket_gaps.iter().map(|g| g.id.clone()).collect();
                    let slug: String = gap
                        .id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .take(28)
                        .collect();
                    let chain_id = format!("int-autochain-{slug}-r{}", entry.revision);
                    if valid_id(&chain_id) && !self.intents.contains_key(&chain_id) {
                        let tool_note = prim_tool
                            .as_deref()
                            .map(str::trim)
                            .filter(|t| !t.is_empty())
                            .map(|t| format!(", tool='{t}'"))
                            .unwrap_or_default();
                        let art_note = if prim_short_arts.is_empty() {
                            String::new()
                        } else {
                            let refs: Vec<String> = prim_short_arts
                                .iter()
                                .map(|h| format!("artifact:{h}"))
                                .collect();
                            format!(", evidence=[{}]", refs.join(", "))
                        };
                        let prim_summary_clipped = clip_utf8_state(&prim_summary, 280);
                        let gap_desc_clipped = clip_utf8_state(&gap.description, 320);
                        let extra_gaps_note = if bucket_gaps.len() > 1 {
                            format!(" (+{} coalesced sibling gap(s))", bucket_gaps.len() - 1)
                        } else {
                            String::new()
                        };
                        let handoff_desc = clip_utf8_state(
                            &format!(
                                "[Known Facts & Tool/Session] primitive='{prim_id}' ({prim_kind}{tool_note}{art_note}): {prim_summary_clipped} | [Single Mandate] Bridge gap '{}'{} ({}: {gap_desc_clipped}) via non-destructive validation | [Scope] {} | [Deliverable] Measured target artifact + propose_finding or falsified hypothesis",
                                gap.id, extra_gaps_note, gap.required_capability, gap.target
                            ),
                            MAX_TEXT_BYTES,
                        );
                        self.intents.insert(
                            chain_id.clone(),
                            Intent {
                                id: chain_id,
                                title: format!(
                                    "Chain '{}' -> bridge gap '{}' on {}",
                                    prim_id, gap.id, gap.target
                                ),
                                description: handoff_desc,
                                kind: IntentKind::Chain,
                                affinity: IntentAffinity::Stateless,
                                target: Some(gap.target.clone()),
                                priority: 88,
                                status: IntentStatus::Open,
                                source_primitive_ids: [prim_id.clone()].into(),
                                fills_gap_ids: all_gap_ids,
                                escalation_tier: 2,
                                updated_at_revision: entry.revision,
                                ..Intent::default()
                            },
                        );
                    }
                }
            }

            Event::PrimitiveInvalidated {
                primitive_id,
                reason,
                artifact_hashes,
            } => {
                ensure(valid_id(primitive_id), "primitive_id is invalid")?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "invalidation reason is invalid",
                )?;
                if !is_replay {
                    ensure(
                        !artifact_hashes.is_empty()
                            && artifact_hashes.len() <= crate::MAX_ARTIFACT_REFS,
                        "invalidate_primitive requires at least 1 evidence artifact_hash",
                    )?;
                    for h in artifact_hashes {
                        ensure(valid_hash(h), "invalidation artifact hash is malformed")?;
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("invalidation cites unregistered artifact '{h}'"),
                        )?;
                    }
                    ensure(
                        self.primitives.contains_key(primitive_id),
                        format!("unknown primitive '{primitive_id}'"),
                    )?;
                }
                if let Some(prim) = self.primitives.get_mut(primitive_id) {
                    prim.invalidated = true;
                    prim.verified = false;
                    prim.invalidated_reason = Some(reason.clone());
                }
                // Reverse Unbridging (#91 Item 3): detach `primitive_id` from every Gap; if a
                // Bridged Gap has no remaining valid (`!invalidated`) primitive, reopen it!
                let valid_prims: BTreeSet<String> = self
                    .primitives
                    .iter()
                    .filter(|(_, p)| !p.invalidated)
                    .map(|(id, _)| id.clone())
                    .collect();
                for gap in self.gaps.values_mut() {
                    if gap.bridged_by_primitive_ids.remove(primitive_id) {
                        let still_supported = gap
                            .bridged_by_primitive_ids
                            .iter()
                            .any(|pid| valid_prims.contains(pid));
                        if !still_supported && gap.status == GapStatus::Bridged {
                            gap.status = GapStatus::Open;
                            gap.updated_at_revision = entry.revision;
                        }
                    }
                }
                // Auto-prune still-Open `int-autochain-*` intents synthesized solely from this
                // invalidated primitive so Swarm Workers never burn tokens chasing ghosts.
                for intent in self.intents.values_mut() {
                    if intent.id.starts_with("int-autochain-")
                        && intent.status == IntentStatus::Open
                        && intent.source_primitive_ids.contains(primitive_id)
                        && !intent
                            .source_primitive_ids
                            .iter()
                            .any(|pid| pid != primitive_id && valid_prims.contains(pid))
                    {
                        intent.status = IntentStatus::Pruned;
                        intent.prune_reason = Some(clip_utf8_state(
                            &format!(
                                "Auto-pruned: source primitive '{primitive_id}' invalidated ({reason})"
                            ),
                            MAX_SUMMARY_BYTES,
                        ));
                        intent.updated_at_revision = entry.revision;
                    }
                }
            }

            Event::GapUpserted { gap } => {
                gap.validate()?;
                let mut stored = gap.clone();
                stored.updated_at_revision = entry.revision;
                self.gaps.insert(stored.id.clone(), stored);
            }

            Event::DeadEndRecorded { dead_end } => {
                dead_end.validate()?;
                let mut stored = dead_end.clone();
                stored.recorded_at_revision = entry.revision;
                self.dead_ends.insert(stored.fingerprint.clone(), stored);
            }

            // --- Hard Truth Gate #2 ---
            Event::FindingProposed { finding } => {
                if !is_replay {
                    finding.validate_proposal()?;
                    if let Some(ref parent_id) = finding.appends_to {
                        ensure(
                            self.findings.contains_key(parent_id),
                            format!("finding appends_to references unknown finding '{parent_id}'"),
                        )?;
                    }
                } else {
                    ensure(valid_id(&finding.id), "finding id is invalid")?;
                    ensure(
                        !finding.artifact_hashes.is_empty()
                            && finding.artifact_hashes.len() <= crate::MAX_ARTIFACT_REFS,
                        "finding must cite between 1 and 64 captured artifact hashes",
                    )?;
                }
                ensure(
                    self.findings.len() < MAX_CASE_FINDINGS,
                    "Case finding limit reached",
                )?;
                ensure(
                    !self.findings.contains_key(&finding.id),
                    format!("finding '{}' already exists", finding.id),
                )?;
                for h in &finding.artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("finding cites unregistered artifact '{h}'"),
                    )?;
                }
                for inst in &finding.instances {
                    for h in &inst.artifact_hashes {
                        ensure(
                            self.artifacts.contains_key(h),
                            format!("finding instance cites unregistered artifact '{h}'"),
                        )?;
                    }
                }
                // Evidence provenance (#90): external intel is reference data, never proof.
                if self.provenance_guard_applies(&finding.artifact_hashes) {
                    self.ensure_target_measured_evidence(
                        &finding.artifact_hashes,
                        "finding proposal",
                    )?;
                }
                for inst in &finding.instances {
                    if self.provenance_guard_applies(&inst.artifact_hashes) {
                        self.ensure_target_measured_evidence(
                            &inst.artifact_hashes,
                            "finding instance",
                        )?;
                    }
                }
                let mut stored = finding.clone();
                // Proposals always enter as unverified Candidates regardless of input fields.
                stored.status = FindingStatus::Candidate;
                stored.proposed_at_revision = entry.revision;
                stored.verifications.clear();
                stored.signoff = None;
                stored.base_severity_candidate = Some(stored.severity_candidate);
                for inst in &mut stored.instances {
                    inst.status = InstanceVerificationStatus::Unverified;
                    inst.verifications.clear();
                    if inst.proposed_at_revision == 0 {
                        inst.proposed_at_revision = entry.revision;
                    }
                    if inst.proposed_at_ms == 0 {
                        inst.proposed_at_ms = entry.timestamp_ms;
                    }
                }
                self.finding_proposed_at_ms
                    .insert(stored.id.clone(), entry.timestamp_ms);
                self.auto_record_finding_risk_coverage(&stored, &entry.actor_id, entry.revision);
                self.findings.insert(stored.id.clone(), stored);
            }

            Event::FindingCurated { patch } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Curator | ActorRole::Lead | ActorRole::Operator
                    ),
                    "only Curator, Lead, or Operator may curate findings",
                )?;
                ensure(valid_id(&patch.finding_id), "finding_id is invalid")?;
                for h in &patch.add_artifact_hashes {
                    ensure(valid_hash(h), "finding artifact hash is malformed")?;
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("finding curation cites unregistered artifact '{h}'"),
                    )?;
                }
                if let Some(ref spec) = patch.verification {
                    spec.validate()?;
                }
                let existing = self
                    .findings
                    .get(&patch.finding_id)
                    .ok_or_else(|| {
                        Error::Denied(format!("unknown finding '{}'", patch.finding_id))
                    })?
                    .clone();
                if !is_replay
                    && existing.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings cannot be modified by an agent".into(),
                    ));
                }
                // Evidence provenance (#90): attaching artifacts (e.g. a fetched advisory)
                // must not leave the finding resting on intel alone.
                if !patch.add_artifact_hashes.is_empty() {
                    let mut effective = existing.artifact_hashes.clone();
                    effective.extend(patch.add_artifact_hashes.iter().cloned());
                    if self.provenance_guard_applies(&effective) {
                        self.ensure_target_measured_evidence(&effective, "finding curation")?;
                    }
                }

                // 1. Duplicate consolidation (`merged_into = Some(primary_id)`): transfer evidence
                //    hashes & primitive links onto the primary finding, preserve the merged item
                //    as a child `FindingInstance` (keeping its own verification state), and archive!
                if let Some(ref primary_id) = patch.merged_into {
                    ensure(
                        primary_id != &patch.finding_id,
                        "finding cannot be merged into itself",
                    )?;
                    let primary_snapshot = self
                        .findings
                        .get(primary_id)
                        .ok_or_else(|| {
                            Error::Denied(format!(
                                "merge target finding '{primary_id}' does not exist"
                            ))
                        })?
                        .clone();
                    let primary_status = primary_snapshot.status;
                    ensure(
                        primary_status != FindingStatus::Rejected,
                        format!("merge target finding '{primary_id}' is already Rejected"),
                    )?;
                    if !is_replay
                        && primary_status == FindingStatus::Signed
                        && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(format!(
                            "cannot merge into Operator-Signed finding '{primary_id}' without Operator confirmation; use `appends_to` instead"
                        )));
                    }
                    if !is_replay
                        && entry.actor != ActorRole::Operator
                        && matches!(
                            existing.status,
                            FindingStatus::Verified | FindingStatus::Signed
                        )
                        && primary_status == FindingStatus::Candidate
                    {
                        return Err(Error::Denied(format!(
                            "cannot merge independently Verified finding '{}' into unverified Candidate '{primary_id}'",
                            patch.finding_id
                        )));
                    }
                    let dup_hashes = existing.artifact_hashes.clone();
                    let dup_prims = existing.primitive_ids.clone();
                    let inst_hashes: BTreeSet<String> = existing
                        .artifact_hashes
                        .iter()
                        .chain(patch.add_artifact_hashes.iter())
                        .take(MAX_INSTANCE_ARTIFACTS)
                        .cloned()
                        .collect();
                    let merged_inst = (!inst_hashes.is_empty()).then(|| FindingInstance {
                        id: existing.id.clone(),
                        location: clip_utf8_state(&existing.target, 256),
                        symptom: clip_utf8_state(
                            &format!("{}: {}", existing.title, existing.summary),
                            MAX_SUMMARY_BYTES,
                        ),
                        artifact_hashes: inst_hashes,
                        verification: Some(existing.verification.clone()),
                        status: if matches!(
                            existing.status,
                            FindingStatus::Verified | FindingStatus::Signed
                        ) {
                            InstanceVerificationStatus::Verified
                        } else {
                            InstanceVerificationStatus::Unverified
                        },
                        severity_candidate: Some(existing.severity_candidate),
                        proposed_by: existing.proposed_by.clone(),
                        proposed_at_revision: existing.proposed_at_revision,
                        proposed_at_ms: self
                            .finding_proposed_at_ms
                            .get(&existing.id)
                            .copied()
                            .unwrap_or(entry.timestamp_ms),
                        verifications: existing.verifications.clone(),
                    });

                    // #84 Review #3: Preserve BOTH `merged_inst` AND all child `existing.instances`,
                    // and reject merges that would exceed `MAX_FINDING_INSTANCES` (64) instead of dropping!
                    let mut seen_ids: BTreeSet<String> = primary_snapshot
                        .instances
                        .iter()
                        .map(|i| i.id.clone())
                        .collect();
                    let mut to_append: Vec<FindingInstance> = Vec::new();
                    if let Some(inst) = merged_inst
                        && seen_ids.insert(inst.id.clone())
                    {
                        to_append.push(inst);
                    }
                    for child_inst in &existing.instances {
                        if seen_ids.insert(child_inst.id.clone()) {
                            to_append.push(child_inst.clone());
                        }
                    }
                    if !is_replay {
                        ensure(
                            primary_snapshot.instances.len() + to_append.len()
                                <= MAX_FINDING_INSTANCES,
                            "merging would exceed maximum limit of 64 finding instances",
                        )?;
                    }

                    let reason = patch
                        .archive_reason
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| format!("Consolidated duplicate into `{primary_id}`"));
                    ensure(
                        valid_text(&reason, MAX_SUMMARY_BYTES),
                        "archive_reason is invalid",
                    )?;

                    if let Some(primary) = self.findings.get_mut(primary_id) {
                        for h in dup_hashes
                            .into_iter()
                            .chain(patch.add_artifact_hashes.iter().cloned())
                            .chain(
                                existing
                                    .instances
                                    .iter()
                                    .flat_map(|i| i.artifact_hashes.iter().cloned()),
                            )
                        {
                            if primary.artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                                primary.artifact_hashes.insert(h);
                            }
                        }
                        primary.primitive_ids.extend(dup_prims);
                        primary
                            .primitive_ids
                            .extend(patch.add_primitive_ids.iter().cloned());
                        for inst in to_append {
                            if primary.instances.len() < MAX_FINDING_INSTANCES {
                                primary.instances.push(inst);
                            }
                        }
                    }
                    if let Some(dup) = self.findings.get_mut(&patch.finding_id) {
                        dup.status = FindingStatus::Rejected;
                        dup.appends_to = None;
                        dup.signoff = Some(FindingSignoff {
                            approved: false,
                            reason,
                            signed_at_revision: entry.revision,
                            signed_at_ms: entry.timestamp_ms,
                            merged_into: Some(primary_id.clone()),
                        });
                    }
                } else if let Some(ref reason) = patch.archive_reason
                    && !reason.trim().is_empty()
                {
                    if existing.status == FindingStatus::Verified
                        && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(
                            "an independently Verified finding cannot be archived without `merged_into` unless rejected by Operator".into(),
                        ));
                    }
                    ensure(
                        valid_text(reason, MAX_SUMMARY_BYTES),
                        "archive_reason is invalid",
                    )?;
                    if let Some(f) = self.findings.get_mut(&patch.finding_id) {
                        f.status = FindingStatus::Rejected;
                        f.signoff = Some(FindingSignoff {
                            approved: false,
                            reason: reason.clone(),
                            signed_at_revision: entry.revision,
                            signed_at_ms: entry.timestamp_ms,
                            merged_into: None,
                        });
                    }
                } else {
                    if let Some(ref t) = patch.title {
                        ensure(valid_text(t, 256), "finding title is invalid")?;
                    }
                    if let Some(ref tgt) = patch.target {
                        ensure(valid_text(tgt, 256), "finding target is invalid")?;
                    }
                    if let Some(ref s) = patch.summary {
                        ensure(valid_text(s, MAX_TEXT_BYTES), "finding summary is invalid")?;
                    }
                    if let Some(ref imp) = patch.impact {
                        ensure(valid_text(imp, MAX_TEXT_BYTES), "finding impact is invalid")?;
                    }
                    if let Some(ref rem) = patch.remediation {
                        ensure(
                            valid_text(rem, MAX_TEXT_BYTES),
                            "finding remediation is invalid",
                        )?;
                    }
                    if !is_replay && let Some(ref parent_id) = patch.appends_to {
                        ensure(
                            valid_id(parent_id)
                                && parent_id != &patch.finding_id
                                && self.findings.contains_key(parent_id),
                            format!("appends_to target '{parent_id}' is invalid or does not exist"),
                        )?;
                    }
                    if !is_replay && let Some(ref key) = patch.root_cause_key {
                        let next_gran = patch.granularity.unwrap_or(existing.granularity);
                        let mut probe_f = existing.clone();
                        if let Some(ref tgt) = patch.target {
                            probe_f.target = tgt.clone();
                        }
                        if let Some(ref ver) = patch.verification {
                            probe_f.verification = ver.clone();
                        }
                        let single_orig = extract_single_finding_origin(&probe_f);
                        if next_gran != FindingGranularity::EndpointLogic {
                            ensure(
                                single_orig.is_some(),
                                "root_cause_key requires a single concrete Web Origin target",
                            )?;
                        }
                        validate_root_cause_key(key, Some(next_gran), single_orig.as_deref())?;
                    }
                    // #84 Review #5: On a `Verified` finding, non-Operator actors may fill in a
                    // missing `None -> Some` `root_cause_key` (with compatible `granularity`), but
                    // can NEVER overwrite an existing `root_cause_key` or alter `granularity`!
                    if !is_replay
                        && entry.actor != ActorRole::Operator
                        && existing.status == FindingStatus::Verified
                    {
                        if existing.root_cause_key.is_some() {
                            if let Some(new_gran) = patch.granularity {
                                ensure(
                                    new_gran == existing.granularity,
                                    "cannot overwrite granularity of an independently Verified finding with an established root_cause_key",
                                )?;
                            }
                            if let Some(ref new_rck) = patch.root_cause_key {
                                ensure(
                                    Some(new_rck.as_str()) == existing.root_cause_key.as_deref(),
                                    "cannot overwrite root_cause_key of an independently Verified finding",
                                )?;
                            }
                        } else if let Some(new_gran) = patch.granularity
                            && new_gran != existing.granularity
                        {
                            ensure(
                                existing.granularity == FindingGranularity::EndpointLogic
                                    && patch.root_cause_key.is_some(),
                                "cannot alter granularity of an independently Verified finding unless filling in its initial root_cause_key",
                            )?;
                        }
                        if let Some(new_sev) = patch.severity_candidate {
                            ensure(
                                new_sev == existing.severity_candidate,
                                "cannot directly alter severity_candidate of an independently Verified finding via FindingCurated; escalate via FindingSeverityEscalated from a Verified instance or Operator review",
                            )?;
                        }
                    }
                    if let Some(f) = self.findings.get_mut(&patch.finding_id) {
                        if let Some(ref t) = patch.title {
                            f.title = t.clone();
                        }
                        if let Some(c) = patch.class {
                            f.class = c;
                        }
                        if let Some(sev) = patch.severity_candidate {
                            f.severity_candidate = sev;
                            f.base_severity_candidate = Some(sev);
                        }
                        if let Some(ref cwe) = patch.cwe {
                            f.cwe = Some(cwe.clone());
                        }
                        if let Some(ref tgt) = patch.target {
                            f.target = tgt.clone();
                        }
                        if let Some(ref s) = patch.summary {
                            f.summary = s.clone();
                        }
                        if let Some(ref imp) = patch.impact {
                            f.impact = imp.clone();
                        }
                        if let Some(ref rem) = patch.remediation {
                            f.remediation = Some(rem.clone());
                        }
                        if let Some(gran) = patch.granularity {
                            f.granularity = gran;
                        }
                        if let Some(ref rck) = patch.root_cause_key {
                            f.root_cause_key = Some(rck.clone());
                        }
                        if let Some(ref app) = patch.appends_to {
                            f.appends_to = Some(app.clone());
                        }
                        for h in &patch.add_artifact_hashes {
                            if f.artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                                f.artifact_hashes.insert(h.clone());
                            }
                        }
                        f.primitive_ids
                            .extend(patch.add_primitive_ids.iter().cloned());
                        if let Some(ref new_ver) = patch.verification
                            && new_ver != &f.verification
                        {
                            f.verification = new_ver.clone();
                            if f.status == FindingStatus::Verified {
                                f.status = FindingStatus::Candidate;
                            }
                        }
                    }
                }
            }

            Event::FindingVerified { receipt } => {
                ensure(
                    matches!(entry.actor, ActorRole::Verifier | ActorRole::Operator),
                    "only an independent Verifier or Operator may record FindingVerified",
                )?;
                ensure(valid_id(&receipt.id), "verification receipt id is invalid")?;
                ensure(
                    valid_text(&receipt.summary, MAX_TEXT_BYTES),
                    "verification summary is invalid",
                )?;
                ensure(
                    !receipt.artifact_hashes.is_empty(),
                    "verification receipt must cite at least one fresh verification artifact",
                )?;
                for h in &receipt.artifact_hashes {
                    ensure(valid_hash(h), "verification artifact hash is malformed")?;
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("verification receipt cites unregistered artifact '{h}'"),
                    )?;
                }
                let finding = self.findings.get_mut(&receipt.finding_id).ok_or_else(|| {
                    Error::Denied(format!("unknown finding '{}'", receipt.finding_id))
                })?;
                // Prevent self-verification if an agent tries to reuse proposer identity.
                if entry.actor == ActorRole::Verifier {
                    ensure(
                        receipt.verifier_id != finding.proposed_by,
                        "Verifier identity must be distinct from the finding proposer",
                    )?;
                }
                let contract_matches = receipt
                    .verification_hash
                    .as_deref()
                    .is_none_or(|vh| vh == finding.verification.canonical_hash());
                finding.verifications.push(receipt.clone());
                if contract_matches {
                    match receipt.outcome {
                        VerificationOutcome::Verified => {
                            if finding.status == FindingStatus::Candidate {
                                finding.status = FindingStatus::Verified;
                            }
                        }
                        VerificationOutcome::Falsified | VerificationOutcome::NeedsRepair => {
                            if finding.status == FindingStatus::Verified {
                                finding.status = FindingStatus::Candidate;
                            }
                        }
                        VerificationOutcome::Inconclusive => {}
                    }
                }
                let finding_snap = finding.clone();
                if matches!(
                    finding_snap.status,
                    FindingStatus::Verified | FindingStatus::Signed
                ) {
                    self.auto_record_finding_risk_coverage(
                        &finding_snap,
                        &entry.actor_id,
                        entry.revision,
                    );
                }
            }

            Event::FindingSigned {
                finding_id,
                approved,
                reason,
            } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may sign or reject a Finding",
                )?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "signoff reason is required",
                )?;
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                if *approved {
                    ensure(
                        finding.status == FindingStatus::Verified,
                        "only an independently Verified finding may be Signed",
                    )?;
                    finding.status = FindingStatus::Signed;
                } else {
                    finding.status = FindingStatus::Rejected;
                }
                finding.signoff = Some(FindingSignoff {
                    approved: *approved,
                    reason: reason.clone(),
                    signed_at_revision: entry.revision,
                    signed_at_ms: entry.timestamp_ms,
                    merged_into: None,
                });
            }

            Event::FindingInstanceAppended {
                finding_id,
                instance,
            } => {
                ensure(
                    !matches!(entry.actor, ActorRole::Verifier),
                    "Verifier cannot append finding instances",
                )?;
                if !is_replay {
                    instance.validate()?;
                } else {
                    ensure(valid_id(&instance.id), "finding instance id is invalid")?;
                }
                for h in &instance.artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("finding instance cites unregistered artifact '{h}'"),
                    )?;
                }
                if self.provenance_guard_applies(&instance.artifact_hashes) {
                    self.ensure_target_measured_evidence(
                        &instance.artifact_hashes,
                        "finding instance",
                    )?;
                }
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                ensure(
                    finding.status != FindingStatus::Rejected,
                    format!("cannot append instance onto Rejected finding '{finding_id}'"),
                )?;
                if !is_replay
                    && finding.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings cannot be modified by an agent; propose with `appends_to` instead"
                            .into(),
                    ));
                }
                if !is_replay {
                    ensure(
                        finding.instances.len() < MAX_FINDING_INSTANCES,
                        "finding instances exceed maximum limit of 64",
                    )?;
                }
                ensure(
                    !finding.instances.iter().any(|i| i.id == instance.id),
                    format!(
                        "instance '{}' already exists on finding '{finding_id}'",
                        instance.id
                    ),
                )?;
                let mut stored = instance.clone();
                if entry.actor != ActorRole::Operator {
                    stored.status = InstanceVerificationStatus::Unverified;
                    stored.verifications.clear();
                }
                stored.proposed_at_revision = entry.revision;
                if stored.proposed_at_ms == 0 {
                    stored.proposed_at_ms = entry.timestamp_ms;
                }
                finding.instances.push(stored);
            }

            Event::FindingInstanceVerified {
                finding_id,
                instance_id,
                receipt,
            } => {
                ensure(
                    matches!(entry.actor, ActorRole::Verifier | ActorRole::Operator),
                    "only an independent Verifier or Operator may record FindingInstanceVerified",
                )?;
                ensure(valid_id(&receipt.id), "verification receipt id is invalid")?;
                ensure(
                    valid_text(&receipt.summary, MAX_TEXT_BYTES),
                    "verification summary is invalid",
                )?;
                ensure(
                    !receipt.artifact_hashes.is_empty(),
                    "verification receipt must cite at least one fresh verification artifact",
                )?;
                for h in &receipt.artifact_hashes {
                    ensure(valid_hash(h), "verification artifact hash is malformed")?;
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("verification receipt cites unregistered artifact '{h}'"),
                    )?;
                }
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                if !is_replay
                    && finding.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings cannot be modified by an agent".into(),
                    ));
                }
                let inst = finding
                    .instances
                    .iter_mut()
                    .find(|i| &i.id == instance_id)
                    .ok_or_else(|| {
                        Error::Denied(format!(
                            "unknown instance '{instance_id}' on finding '{finding_id}'"
                        ))
                    })?;
                if entry.actor == ActorRole::Verifier {
                    ensure(
                        receipt.verifier_id != inst.proposed_by,
                        "Verifier identity must be distinct from the instance proposer",
                    )?;
                }
                let contract_matches = match (&receipt.verification_hash, &inst.verification) {
                    (Some(vh), Some(spec)) => vh == &spec.canonical_hash(),
                    (None, Some(_)) => true,
                    (_, None) => entry.actor == ActorRole::Operator,
                };
                inst.verifications.push(receipt.clone());
                if contract_matches {
                    match receipt.outcome {
                        VerificationOutcome::Verified => {
                            inst.status = InstanceVerificationStatus::Verified;
                        }
                        VerificationOutcome::Falsified => {
                            inst.status = InstanceVerificationStatus::Falsified;
                        }
                        VerificationOutcome::NeedsRepair => {
                            inst.status = InstanceVerificationStatus::NeedsRepair;
                        }
                        VerificationOutcome::Inconclusive => {}
                    }
                }
            }

            Event::FindingSeverityEscalated {
                finding_id,
                instance_id,
                from,
                to,
                reason,
            } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Verifier | ActorRole::Curator | ActorRole::Operator
                    ),
                    "only an independent Verifier, Curator, or Operator may escalate finding severity",
                )?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "severity escalation reason is invalid",
                )?;
                let finding = self
                    .findings
                    .get_mut(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                if !is_replay
                    && finding.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings require Operator confirmation to escalate severity"
                            .into(),
                    ));
                }
                if !is_replay {
                    if finding.status == FindingStatus::Candidate
                        && entry.actor != ActorRole::Operator
                    {
                        return Err(Error::Denied(
                            "Candidate parent finding cannot be escalated by an instance before parent itself is Verified"
                                .into(),
                        ));
                    }
                    ensure(
                        finding.severity_candidate == *from,
                        format!(
                            "severity escalation base mismatch: expected {:?}, got {:?}",
                            finding.severity_candidate, from
                        ),
                    )?;
                    ensure(
                        to.severity_rank() > finding.severity_candidate.severity_rank(),
                        "severity_candidate escalation must be strictly monotonic (only increase severity)",
                    )?;
                    if entry.actor == ActorRole::Verifier {
                        let base_sev = finding
                            .base_severity_candidate
                            .unwrap_or(finding.severity_candidate);
                        ensure(
                            to.severity_rank() <= base_sev.severity_rank().saturating_add(1),
                            "Verifier severity escalation is capped at +1 severity rank above base parent severity",
                        )?;
                    }
                    let inst = finding
                        .instances
                        .iter()
                        .find(|i| &i.id == instance_id)
                        .ok_or_else(|| {
                            Error::Denied(format!(
                                "unknown instance '{instance_id}' on finding '{finding_id}'"
                            ))
                        })?;
                    ensure(
                        inst.status == InstanceVerificationStatus::Verified,
                        "only an independently Verified instance may escalate parent finding severity",
                    )?;
                }
                if finding.base_severity_candidate.is_none() {
                    finding.base_severity_candidate = Some(*from);
                }
                finding.severity_candidate = *to;
            }

            Event::FindingInstanceDetached {
                finding_id,
                instance_id,
                new_finding_id,
                reason,
            } => {
                ensure(
                    matches!(
                        entry.actor,
                        ActorRole::Operator | ActorRole::Curator | ActorRole::Lead
                    ),
                    "only Operator, Curator, or Lead may detach a finding instance",
                )?;
                ensure(valid_id(new_finding_id), "new_finding_id is invalid")?;
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "detach reason is invalid",
                )?;
                ensure(
                    !self.findings.contains_key(new_finding_id),
                    format!("finding '{new_finding_id}' already exists"),
                )?;
                ensure(
                    self.findings.len() < MAX_CASE_FINDINGS,
                    "Case finding limit reached",
                )?;
                let parent_snapshot = self
                    .findings
                    .get(finding_id)
                    .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?
                    .clone();
                if !is_replay
                    && parent_snapshot.status == FindingStatus::Signed
                    && entry.actor != ActorRole::Operator
                {
                    return Err(Error::Denied(
                        "Operator-Signed findings cannot be modified by an agent".into(),
                    ));
                }
                let inst = {
                    let parent = self
                        .findings
                        .get_mut(finding_id)
                        .ok_or_else(|| Error::Denied(format!("unknown finding '{finding_id}'")))?;
                    let idx = parent
                        .instances
                        .iter()
                        .position(|i| &i.id == instance_id)
                        .ok_or_else(|| {
                            Error::Denied(format!(
                                "unknown instance '{instance_id}' on finding '{finding_id}'"
                            ))
                        })?;
                    let removed = parent.instances.remove(idx);
                    // #84 Review #8: If parent's `severity_candidate` had been escalated above
                    // `base_severity_candidate`, recompute from `base` + remaining `Verified` instances!
                    if let Some(base_sev) = parent.base_severity_candidate
                        && parent.severity_candidate.severity_rank() > base_sev.severity_rank()
                    {
                        let max_rem_verified_rank = if parent.status == FindingStatus::Candidate {
                            0
                        } else {
                            parent
                                .instances
                                .iter()
                                .filter(|i| i.status == InstanceVerificationStatus::Verified)
                                .filter_map(|i| {
                                    i.severity_candidate.map(SeverityCandidate::severity_rank)
                                })
                                .max()
                                .unwrap_or(0)
                        };
                        let next_rank = base_sev
                            .severity_rank()
                            .max(max_rem_verified_rank)
                            .min(parent.severity_candidate.severity_rank());
                        parent.severity_candidate = SeverityCandidate::from_rank(next_rank);
                    }
                    removed
                };
                let detached_status = if inst.status == InstanceVerificationStatus::Verified
                    && !inst.verifications.is_empty()
                {
                    FindingStatus::Verified
                } else {
                    FindingStatus::Candidate
                };
                let detached_sev = inst.severity_candidate.unwrap_or_else(|| {
                    parent_snapshot
                        .base_severity_candidate
                        .unwrap_or(parent_snapshot.severity_candidate)
                });
                let detached = Finding {
                    id: new_finding_id.clone(),
                    title: clip_utf8_state(
                        &format!("{} ({})", parent_snapshot.title, inst.location),
                        256,
                    ),
                    class: parent_snapshot.class,
                    severity_candidate: detached_sev,
                    cwe: parent_snapshot.cwe.clone(),
                    target: inst.location,
                    summary: inst.symptom,
                    impact: parent_snapshot.impact,
                    remediation: parent_snapshot.remediation,
                    hypothesis_id: parent_snapshot.hypothesis_id,
                    primitive_ids: parent_snapshot.primitive_ids,
                    artifact_hashes: inst.artifact_hashes,
                    verification: inst.verification.unwrap_or(parent_snapshot.verification),
                    status: detached_status,
                    proposed_by: inst.proposed_by,
                    proposed_at_revision: entry.revision,
                    verifications: inst.verifications,
                    signoff: None,
                    granularity: FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    instances: Vec::new(),
                    base_severity_candidate: Some(detached_sev),
                };
                self.findings.insert(detached.id.clone(), detached);
            }

            Event::MindPalaceLinked { directory } => {
                ensure(
                    entry.actor == ActorRole::Operator,
                    "only Operator may link a Mind Palace directory",
                )?;
                ensure(
                    valid_text(directory, 1024),
                    "Mind Palace directory path is invalid",
                )?;
                self.mind_palace_directory = Some(directory.clone());
            }

            Event::EpisodicCardImported { card } => {
                card.validate()?;
                self.imported_cards.insert(card.id.clone(), card.clone());
            }

            Event::IntelTaintPropagated {
                actor_id,
                intent_id,
                reason,
            } => {
                ensure(
                    valid_text(reason, MAX_SUMMARY_BYTES),
                    "intel taint reason is invalid",
                )?;
                self.has_ingested_external_intel = true;
                if let Some(aid) = actor_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    ensure(valid_id(aid), "intel_tainted actor_id is invalid")?;
                    self.intel_tainted_actors.insert(aid.to_string());
                }
                if let Some(iid) = intent_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    ensure(valid_id(iid), "intel_tainted intent_id is invalid")?;
                    self.intel_tainted_intents.insert(iid.to_string());
                }
            }

            Event::OriginBaselineCalibrated {
                origin,
                status,
                body_len,
                body_contains,
                note,
            } => {
                let norm_origin = match normalize_web_origin_url(origin) {
                    Some(o) => o,
                    None if is_replay => origin.trim().to_string(),
                    None => {
                        return Err(Error::Denied(
                            "origin_baseline_calibrated requires a valid bare http(s) origin"
                                .into(),
                        ));
                    }
                };
                let raw_fp = body_contains.as_deref().map(str::trim).unwrap_or("");
                if !is_replay {
                    ensure(
                        (200..=599).contains(status),
                        "origin_baseline_calibrated status must be in 200..=599",
                    )?;
                    if (200..300).contains(status) {
                        ensure(
                            !raw_fp.is_empty(),
                            "origin_baseline_calibrated 2xx soft-error baseline requires a non-empty fault fingerprint",
                        )?;
                    }
                    if let Some(bc) = body_contains {
                        ensure(
                            bc.len() <= MAX_SUMMARY_BYTES,
                            "origin_baseline_calibrated body_contains exceeds 512 bytes",
                        )?;
                    }
                    if let Some(n) = note {
                        ensure(
                            n.len() <= MAX_SUMMARY_BYTES,
                            "origin_baseline_calibrated note exceeds 512 bytes",
                        )?;
                    }
                }
                let fp = if !raw_fp.is_empty() {
                    raw_fp.to_owned()
                } else {
                    format!("calibrated:{status}:{body_len}")
                };
                let sigs = self
                    .origin_fault_baselines
                    .entry(norm_origin.clone())
                    .or_default();
                if let Some(existing) = sigs
                    .iter_mut()
                    .find(|s| s.status == *status && s.body_len == *body_len)
                {
                    existing.body_fingerprint = fp;
                    existing.calibrated_by_ai = entry.actor != ActorRole::Operator;
                    if note.is_some() {
                        existing.note = note.clone();
                    }
                } else if sigs.len() < 32 {
                    sigs.push(OriginFaultSignature {
                        origin: norm_origin,
                        status: *status,
                        body_len: *body_len,
                        body_fingerprint: fp,
                        sample_paths: BTreeSet::new(),
                        calibrated_by_ai: entry.actor != ActorRole::Operator,
                        note: note.clone(),
                    });
                }
            }

            Event::RiskCoverageRecorded { entry: cov } => {
                if !is_replay {
                    cov.validate()?;
                } else {
                    ensure(
                        !cov.surface_key.trim().is_empty() && !cov.risk_area.trim().is_empty(),
                        "risk_coverage surface_key and risk_area are required",
                    )?;
                }
                for h in &cov.artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h),
                        format!("risk_coverage cites unregistered artifact '{h}'"),
                    )?;
                }
                if !is_replay
                    && entry.actor != ActorRole::Operator
                    && matches!(
                        cov.outcome,
                        RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
                    )
                {
                    ensure(
                        !cov.reason.trim().is_empty(),
                        "NoIssueObserved and RuledOut require a non-empty reason",
                    )?;
                    ensure(
                        cov.artifact_hashes
                            .iter()
                            .any(|h| self.is_target_measured_artifact(h)),
                        "NoIssueObserved and RuledOut require at least one target-measured artifact_hash",
                    )?;
                }
                let key = cov.canonical_key();
                if !is_replay && !self.risk_coverage.contains_key(&key) {
                    ensure(
                        self.risk_coverage.len() < MAX_RISK_COVERAGE_ENTRIES,
                        "Case risk_coverage limit (2048) reached",
                    )?;
                }
                let mut stored = cov.clone();
                stored.surface_key = stored.surface_key.trim().to_string();
                stored.risk_area = stored.risk_area.trim().to_ascii_lowercase();
                if stored.recorded_by.trim().is_empty() {
                    stored.recorded_by = entry.actor_id.clone();
                }
                stored.updated_at_revision = entry.revision;
                self.fold_risk_coverage_into_penetration_axes(&stored);
                self.risk_coverage.insert(key, stored);
            }

            Event::TrafficImported { entries } => {
                ensure(
                    !entries.is_empty() && entries.len() <= MAX_IMPORTED_TRAFFIC_ENTRIES,
                    "traffic_imported must carry between 1 and 500 entries",
                )?;
                if !is_replay {
                    for item in entries {
                        item.validate()?;
                    }
                }
                for item in entries {
                    let obs = item.to_endpoint_observation(entry.actor, entry.timestamp_ms);
                    if obs.validate().is_ok() {
                        self.fold_endpoint_observation(&obs, entry.revision, "traffic_import");
                    }
                }
            }

            Event::MissionStarted {
                run_id,
                tuning_digest,
                tuning_snapshot,
            } => {
                if !is_replay {
                    ensure(valid_id(run_id), "mission_started run_id is invalid")?;
                    ensure(
                        valid_text(tuning_digest, 128),
                        "mission_started tuning_digest is invalid",
                    )?;
                    let snap_len = serde_json::to_vec(tuning_snapshot)
                        .map(|b| b.len())
                        .unwrap_or(0);
                    ensure(
                        snap_len <= 16_384,
                        "mission_started tuning_snapshot exceeds 16 KiB limit",
                    )?;
                }
                self.last_mission_run_id = Some(run_id.clone());
                self.active_tuning_digest = Some(tuning_digest.clone());
            }

            Event::DirectionDeferred { deferral } => {
                if !is_replay {
                    deferral.validate()?;
                } else {
                    ensure(valid_id(&deferral.id), "deferred direction id is invalid")?;
                }
                let mut next = deferral.clone();
                if let Some(prev) = self.deferred_directions.get(&next.id) {
                    if next.created_at_ms == 0 {
                        next.created_at_ms = prev.created_at_ms;
                    }
                } else if next.created_at_ms == 0 {
                    next.created_at_ms = entry.timestamp_ms;
                }
                if next.updated_at_ms == 0 {
                    next.updated_at_ms = entry.timestamp_ms;
                }
                self.deferred_directions.insert(next.id.clone(), next);
            }

            Event::AnomalyLeadRecorded { lead } => {
                if !is_replay {
                    lead.validate()?;
                    for h in &lead.evidence_artifact_hashes {
                        ensure(
                            self.artifacts.contains_key(h)
                                || self.resolve_observation_by_artifact(h).is_some(),
                            format!("anomaly_lead cites unregistered artifact '{h}'"),
                        )?;
                    }
                } else {
                    ensure(valid_id(&lead.id), "anomaly lead id is invalid")?;
                }
                self.upsert_anomaly_lead(lead.clone(), entry.revision);
            }

            Event::DomainFixturesUpdated {
                fixtures,
                internal_candidates,
                anonymous_public_callsites,
            } => {
                if !is_replay {
                    ensure(
                        fixtures.len() <= 256
                            && internal_candidates.len() <= 64
                            && anonymous_public_callsites.len() <= 256,
                        "domain_fixtures_updated exceeds per-event bounds",
                    )?;
                    for f in fixtures {
                        f.validate()?;
                    }
                }
                for f in fixtures {
                    self.fixture_bag.upsert_fixture(f.clone());
                }
                for cand in internal_candidates {
                    let trimmed = cand.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 512
                        && self.fixture_bag.internal_target_candidates.len() < 64
                    {
                        self.fixture_bag
                            .internal_target_candidates
                            .insert(trimmed.to_string());
                    }
                }
                for path in anonymous_public_callsites {
                    let trimmed = path.trim();
                    if trimmed.len() <= 512 {
                        self.fixture_bag.record_js_callsite(trimmed, false);
                    }
                }
            }

            Event::BlockedEdgeUpserted { edge } => {
                if !is_replay {
                    edge.validate()?;
                } else {
                    ensure(
                        !edge.surface_key.trim().is_empty(),
                        "blocked_edge surface_key is required",
                    )?;
                }
                let key = edge.surface_key.trim().to_string();
                if self.blocked_edges.contains_key(&key) || self.blocked_edges.len() < 1024 {
                    let mut stored = edge.clone();
                    stored.surface_key = key.clone();
                    self.blocked_edges.insert(key, stored);
                }
            }

            Event::Unknown => {
                if !is_replay {
                    return Err(Error::Denied(
                        "Event::Unknown is strictly forbidden on live CaseState::apply; allowed only during historical ledger replay".into(),
                    ));
                }
            }
        }

        self.revision = entry.revision;
        self.head_hash = entry.hash.clone();
        Ok(())
    }

    /// Fold one observation into the endpoint coverage ledger. Same key upserts, so
    /// replays and duplicates only refresh counts; self-reported script receipts have a
    /// bounded sub-quota (`MAX_SELF_REPORTED_ENDPOINT_NODES`) so directory brute-forcing
    /// can never starve real on-wire observations (`#55.3`).
    pub(crate) fn fold_endpoint_observation(
        &mut self,
        obs: &EndpointObservation,
        revision: u64,
        provenance: &str,
    ) {
        if is_static_asset_path(&obs.path) {
            return;
        }
        self.fold_penetration_observation(obs, None, false, None, revision);
        let key = format!("{}{}", obs.origin, obs.path_template);
        if !self.endpoints.contains_key(&key) {
            if !obs.on_wire {
                let self_reported_count = self
                    .endpoints
                    .values()
                    .filter(|n| n.self_reported_only())
                    .count();
                if self_reported_count >= crate::model::MAX_SELF_REPORTED_ENDPOINT_NODES {
                    self.endpoint_nodes_dropped = self.endpoint_nodes_dropped.saturating_add(1);
                    return;
                }
            }
            if self.endpoints.len() >= MAX_ENDPOINT_NODES {
                // Evict one self-reported-only node if needed to make room for real wire traffic.
                if obs.on_wire
                    && let Some(evict_key) = self
                        .endpoints
                        .iter()
                        .find(|(_, n)| n.self_reported_only())
                        .map(|(k, _)| k.clone())
                {
                    self.endpoints.remove(&evict_key);
                    self.endpoint_nodes_dropped = self.endpoint_nodes_dropped.saturating_add(1);
                } else {
                    self.endpoint_nodes_dropped = self.endpoint_nodes_dropped.saturating_add(1);
                    return;
                }
            }
            self.endpoints.insert(
                key.clone(),
                EndpointCoverageNode {
                    key: key.clone(),
                    origin: obs.origin.clone(),
                    origins: vec![obs.origin.clone()],
                    path_template: obs.path_template.clone(),
                    first_seen_revision: revision,
                    last_seen_revision: revision,
                    methods: BTreeMap::new(),
                    provenance: BTreeSet::new(),
                    intent_ids: BTreeSet::new(),
                    discovery_revisions: BTreeSet::new(),
                    denied_attempts: 0,
                },
            );
        }
        let denied = obs.signal == EndpointSignal::Denied;
        let needs_approval = obs.signal == EndpointSignal::NeedsApproval;
        let not_sent = denied || needs_approval;
        let discovered = obs.signal == EndpointSignal::Discovered;
        let Some(node) = self.endpoints.get_mut(&key) else {
            return;
        };
        node.last_seen_revision = revision;
        node.provenance.insert(provenance.to_string());
        if discovered && node.discovery_revisions.len() < 16 {
            node.discovery_revisions.insert(revision);
        }
        if let Some(intent) = obs.intent_id.as_deref()
            && node.intent_ids.len() < crate::model::MAX_ENDPOINT_INTENTS
        {
            node.intent_ids.insert(intent.to_string());
        }
        if denied {
            node.denied_attempts = node.denied_attempts.saturating_add(1);
        }
        let method = node.methods.entry(obs.method.clone()).or_default();
        if !not_sent && !discovered {
            method.request_count = method.request_count.saturating_add(1);
            method.last_status = obs.status;
        } else if method.request_count == 0 && method.last_status.is_none() {
            method.last_status = None;
        }
        if let Some(status) = obs.status
            && !method.statuses.contains(&status)
            && method.statuses.len() < crate::model::MAX_ENDPOINT_STATUSES
        {
            method.statuses.push(status);
        }
        if method.vectors.len() >= crate::model::MAX_ENDPOINT_VECTORS_PER_METHOD
            && !method.vectors.contains_key(&obs.vector)
        {
            return;
        }
        let vector = method.vectors.entry(obs.vector.clone()).or_default();
        if vector.roles.len() >= crate::model::MAX_ENDPOINT_ROLES_PER_VECTOR
            && !vector.roles.contains_key(&obs.role)
        {
            return;
        }
        let outcome = vector.roles.entry(obs.role.clone()).or_default();
        // A later static discovery must NEVER overwrite an already-probed or denied outcome.
        if discovered {
            if outcome.request_count > 0 || outcome.last_seen_revision > 0 {
                return;
            }
            outcome.status = None;
            outcome.signal = EndpointSignal::Discovered;
            outcome.on_wire = false;
            outcome.request_count = 0;
            outcome.first_seen_revision = 0;
            outcome.last_seen_revision = revision;
            outcome.last_seen_at_ms = obs.observed_at_ms;
            return;
        }
        // A later Denied / NeedsApproval attempt must NEVER clobber a previously recorded real probe outcome (`#55.4`).
        if not_sent
            && outcome.request_count > 0
            && !matches!(
                outcome.signal,
                EndpointSignal::Denied | EndpointSignal::NeedsApproval | EndpointSignal::Discovered
            )
        {
            outcome.last_seen_revision = revision;
            outcome.last_seen_at_ms = obs.observed_at_ms;
            return;
        }
        let prev_count = outcome.request_count;
        let same_status_and_size = prev_count > 0
            && outcome.status == obs.status
            && outcome.last_body_len.abs_diff(obs.body_len) <= 4;
        outcome.request_count = outcome.request_count.saturating_add(1);
        outcome.status = obs.status;
        outcome.signal = obs.signal;
        if !not_sent {
            outcome.on_wire |= obs.on_wire;
        }
        outcome.artifact_hash = obs.artifact_hash.clone();
        if outcome.first_seen_revision == 0 {
            outcome.first_seen_revision = revision;
        }
        outcome.last_seen_revision = revision;
        outcome.last_seen_at_ms = obs.observed_at_ms;
        outcome.last_body_len = obs.body_len;
        outcome.same_outcome_streak = if same_status_and_size {
            outcome.same_outcome_streak.saturating_add(1)
        } else {
            0
        };
    }

    /// True if any declared `DomainWildcard` target explicitly excludes `host`.
    pub fn is_host_excluded(&self, host: &str) -> bool {
        self.targets
            .values()
            .any(|target| target.excludes_host(host))
    }

    /// True if a candidate target's primary host is explicitly excluded by out-of-scope rules.
    pub fn is_target_excluded(&self, target: &TargetSpec) -> bool {
        target
            .primary_host()
            .is_some_and(|h| self.is_host_excluded(&h))
    }

    /// Check whether `(host, port)` matches any declared network target in scope
    /// and is not blocked by an explicit exclusion rule.
    pub fn is_network_in_scope(&self, host: &str, port: Option<u16>) -> bool {
        !self.is_host_excluded(host)
            && self
                .targets
                .values()
                .any(|target| target.matches_network(host, port))
    }

    /// Pure helper computing `(next_targets, next_suppressed_target_keys)` for `TargetsUpdated`
    /// so `CaseStore::update_targets` / `update_targets_latest` can short-circuit idempotent
    /// `[ProgramSync]` / duplicate updates without appending redundant ledger events (`#100` Item 5).
    pub(crate) fn compute_targets_update(
        &self,
        add: &[TargetSpec],
        remove_keys: &[String],
        reason: &str,
        is_replay: bool,
    ) -> Result<(BTreeMap<String, TargetSpec>, BTreeSet<String>)> {
        ensure(valid_text(reason, MAX_SUMMARY_BYTES), "reason is required")?;
        ensure(
            !add.is_empty() || !remove_keys.is_empty(),
            "targets_updated must add or remove at least one target",
        )?;
        let mut next = self.targets.clone();
        let mut next_suppressed = self.suppressed_target_keys.clone();
        let is_program_sync = reason.starts_with("[ProgramSync]");
        for key in remove_keys {
            next.remove(key);
            next_suppressed.insert(key.clone());
            // Also normalize legacy bracketed IPv6 HostPort keys (`[::1]:8080` -> `::1:8080`, `#74.3`).
            let norm_key = if let Some(rest) = key.strip_prefix('[')
                && let Some((ipv6, after)) = rest.split_once(']')
            {
                format!("{}{}", ipv6.to_ascii_lowercase(), after)
            } else {
                key.trim().to_ascii_lowercase()
            };
            if norm_key != *key {
                next.remove(&norm_key);
                next_suppressed.insert(norm_key);
            }
        }
        for raw_target in add {
            let target = if is_replay {
                raw_target.normalize_for_replay()
            } else {
                let norm = raw_target.clone().normalize_user_input();
                norm.validate()?;
                norm
            };
            let raw_key = target.canonical_key();
            let (eff_key, _) = upsert_target_deduping_origin(&mut next, target);
            if !is_program_sync {
                next_suppressed.remove(&raw_key);
                next_suppressed.remove(&eff_key);
            }
        }
        ensure(
            (is_replay || !next.is_empty()) && next.len() <= MAX_CASE_TARGETS,
            "Case must keep between 1 and 256 targets",
        )?;
        Ok((next, next_suppressed))
    }

    /// True when `raw_focus` narrows or selects within already-authorized `CaseState.targets`
    /// (`#100` Item 5: `set_focus_targets` can NEVER expand Case Scope).
    pub fn is_focus_target_within_scope(&self, raw_focus: &str) -> bool {
        let ft = raw_focus.trim();
        if ft.is_empty() {
            return false;
        }
        if self.targets.iter().any(|(k, t)| {
            k.eq_ignore_ascii_case(ft)
                || t.display_label().eq_ignore_ascii_case(ft)
                || match t {
                    TargetSpec::Organization { id, name, .. } => {
                        id.eq_ignore_ascii_case(ft) || name.eq_ignore_ascii_case(ft)
                    }
                    TargetSpec::RepoPath { id, .. }
                    | TargetSpec::BinaryFile { id, .. }
                    | TargetSpec::ContainerLab { id, .. } => id.eq_ignore_ascii_case(ft),
                    _ => false,
                }
        }) {
            return true;
        }
        let stripped = ft
            .strip_prefix("domain:")
            .or_else(|| ft.strip_prefix("web:"))
            .or_else(|| ft.strip_prefix("host:"))
            .unwrap_or(ft)
            .trim();
        if let Some(suffix) = stripped.to_ascii_lowercase().strip_prefix("*.") {
            if suffix.is_empty() {
                return false;
            }
            return self.targets.values().any(|t| match t {
                TargetSpec::DomainWildcard {
                    pattern,
                    exclude_hosts,
                    ..
                } => {
                    host_matches_domain_rule(suffix, pattern)
                        && !exclude_hosts
                            .iter()
                            .any(|ex| host_matches_domain_rule(suffix, ex))
                }
                _ => false,
            });
        }
        if let Some((host, explicit_port, default_port)) = parse_focus_network_endpoint(stripped) {
            return self.is_network_in_scope(&host, explicit_port.or(default_port));
        }
        false
    }

    /// True when `candidate_target` matches at least one entry in `self.focus_targets`
    /// (or when `self.focus_targets` is empty).
    fn matches_single_focus_target_atom(&self, candidate_atom: &str) -> bool {
        let cand = crate::projection::normalize_target_spec_atom(candidate_atom);
        if cand.is_empty() {
            return false;
        }
        let cand_stripped = cand
            .strip_prefix("domain:")
            .or_else(|| cand.strip_prefix("web:"))
            .or_else(|| cand.strip_prefix("host:"))
            .or_else(|| cand.strip_prefix("origin:"))
            .unwrap_or(cand)
            .trim()
            .trim_end_matches('/');
        let cand_endpoint = parse_focus_network_endpoint(cand_stripped);

        for raw_ft in &self.focus_targets {
            let ft = crate::projection::normalize_target_spec_atom(raw_ft);
            if ft.is_empty() {
                continue;
            }
            if ft.eq_ignore_ascii_case(cand) || ft.eq_ignore_ascii_case(cand_stripped) {
                return true;
            }
            let ft_stripped = ft
                .strip_prefix("domain:")
                .or_else(|| ft.strip_prefix("web:"))
                .or_else(|| ft.strip_prefix("host:"))
                .or_else(|| ft.strip_prefix("origin:"))
                .unwrap_or(ft)
                .trim()
                .trim_end_matches('/');
            if ft_stripped.eq_ignore_ascii_case(cand_stripped) {
                return true;
            }
            let ft_lc = ft_stripped.to_ascii_lowercase();
            if ft_lc.starts_with("*.") {
                if let Some(cand_suffix) = cand_stripped.to_ascii_lowercase().strip_prefix("*.") {
                    if host_matches_domain_rule(cand_suffix, &ft_lc) {
                        return true;
                    }
                } else if let Some((ref ch, _, _)) = cand_endpoint
                    && host_matches_domain_rule(ch, &ft_lc)
                {
                    return true;
                }
                continue;
            }
            if let (Some((fh, f_exp_port, _)), Some((ch, c_exp_port, _))) = (
                parse_focus_network_endpoint(ft_stripped),
                cand_endpoint.as_ref(),
            ) && &fh == ch
                && match (f_exp_port, *c_exp_port) {
                    (Some(fp), Some(cp)) => fp == cp,
                    _ => true,
                }
            {
                return true;
            }
        }
        false
    }

    pub fn matches_focus_targets(&self, candidate_target: &str) -> bool {
        if self.focus_targets.is_empty() {
            return true;
        }
        let atoms = crate::projection::split_target_spec_atoms(candidate_target);
        if atoms.is_empty() {
            return false;
        }
        atoms
            .into_iter()
            .any(|atom| self.matches_single_focus_target_atom(atom))
    }

    /// True when `spec` belongs to `self.focus_targets` (used by `ProgramSync` so focused Cases
    /// do not auto-import unfocused sibling targets from their parent `AssetProgram`).
    pub fn is_target_spec_in_focus(&self, spec: &TargetSpec) -> bool {
        if self.focus_targets.is_empty() {
            return true;
        }
        self.matches_focus_targets(&spec.canonical_key())
            || self.matches_focus_targets(&spec.display_label())
            || spec
                .primary_host()
                .is_some_and(|h| self.matches_focus_targets(&h))
    }

    /// True when `self.focus_targets` is non-empty AND `intent` carries a concrete target
    /// (`host` / `origin` / specific asset) that falls outside `self.focus_targets` (`#100` Item 5).
    pub fn is_intent_out_of_focus(&self, intent: &Intent) -> bool {
        if self.focus_targets.is_empty() {
            return false;
        }
        let Some(raw_t) = intent
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        if self.matches_focus_targets(raw_t) {
            return false;
        }
        let atoms = crate::projection::split_target_spec_atoms(raw_t);
        if atoms.is_empty() {
            return false;
        }
        let any_broad_in_focus = atoms.into_iter().any(|atom| {
            let norm = crate::projection::normalize_target_spec_atom(atom);
            let lc = norm.to_ascii_lowercase();
            if lc.is_empty() || lc == "*" || lc.starts_with("org:") {
                return true;
            }
            let stripped_wc = lc.strip_prefix("domain:").unwrap_or(&lc);
            if stripped_wc.starts_with("*.") {
                // A broad parent wildcard (e.g. `*.example.com`) that covers at least one focus target
                // is non-concrete rather than an out-of-focus sibling; an unrelated wildcard (`*.other.com`)
                // is out-of-focus.
                return self.focus_targets.iter().any(|ft| {
                    let ft_s = crate::projection::normalize_target_spec_atom(ft);
                    let ft_s = ft_s
                        .strip_prefix("domain:")
                        .or_else(|| ft_s.strip_prefix("web:"))
                        .or_else(|| ft_s.strip_prefix("host:"))
                        .or_else(|| ft_s.strip_prefix("origin:"))
                        .unwrap_or(ft_s);
                    if let Some(sub) = ft_s.to_ascii_lowercase().strip_prefix("*.") {
                        host_matches_domain_rule(sub, stripped_wc)
                    } else if let Some((fh, _, _)) = parse_focus_network_endpoint(ft_s) {
                        host_matches_domain_rule(&fh, stripped_wc)
                    } else {
                        false
                    }
                });
            }
            false
        });
        !any_broad_in_focus
    }

    /// True when `intent` explicitly targets one of `self.focus_targets`.
    pub fn is_intent_in_primary_focus(&self, intent: &Intent) -> bool {
        if self.focus_targets.is_empty() {
            return true;
        }
        intent
            .target
            .as_deref()
            .map(str::trim)
            .is_some_and(|t| !t.is_empty() && self.matches_focus_targets(t))
    }

    /// Effective Risk Gate #1 tier with the `#90` / `#100` intel-ingestion fallback: after external
    /// intel has been read on this Case, mutating requests and credential use need Operator
    /// approval again unless the Operator accepted that risk explicitly OR approved a matching
    /// pattern AFTER external intel was ingested (`post_intel_approved_patterns`).
    pub fn evaluate_risk(&self, class: RiskActionClass, pattern_key: Option<&str>) -> RiskTier {
        let tier = self.policy.evaluate_risk(class, pattern_key);
        if self.policy.ignore_risk_approvals {
            return tier;
        }
        let post_intel_pattern_approved = pattern_key.is_some_and(|key| {
            BoundaryPolicy::matches_pattern_set(&self.post_intel_approved_patterns, key)
        });
        if tier == RiskTier::Auto
            && self.has_ingested_external_intel
            && !self.policy.web_intel.allow_auto_write_after_intel
            && !post_intel_pattern_approved
            && matches!(
                class,
                RiskActionClass::NetworkWrite | RiskActionClass::CredentialUse
            )
        {
            RiskTier::Approve
        } else {
            tier
        }
    }

    /// True when `(actor_id, intent_id)` has directly ingested or been tainted by external web intel
    /// (`#94` Item 1 / `#100` Item 1), falling back to `has_ingested_external_intel` ONLY for pre-`#94`
    /// ledgers where both taint sets are empty.
    pub fn is_actor_or_intent_intel_tainted(
        &self,
        actor_id: &str,
        intent_id: Option<&str>,
    ) -> bool {
        self.is_context_intel_tainted(actor_id, intent_id)
    }

    /// Scoped Risk Gate #1 evaluation (`#100` Item 1):
    /// - `Operator` or `ignore_risk_approvals` -> `self.policy.evaluate_risk(class, pattern_key)`
    /// - Untainted `(actor_id, intent_id)` -> `self.policy.evaluate_risk(class, pattern_key)` directly
    ///   (parallel Workers on untainted intents suffer zero collateral damage!)
    /// - Tainted `(actor_id, intent_id)` -> applies `#90` `NetworkWrite | CredentialUse` fallback ONLY
    ///   when `!allow_auto_write_after_intel` AND `pattern_key` does NOT match `post_intel_approved_patterns`!
    pub fn evaluate_risk_for(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
        class: RiskActionClass,
        pattern_key: Option<&str>,
    ) -> RiskTier {
        let tier = self.policy.evaluate_risk(class, pattern_key);
        if actor == ActorRole::Operator || self.policy.ignore_risk_approvals {
            return tier;
        }
        let tainted = self.is_actor_intent_context_tainted(actor, actor_id, intent_id);
        if !tainted {
            return tier;
        }
        let post_intel_pattern_approved = pattern_key.is_some_and(|k| {
            BoundaryPolicy::matches_pattern_set(&self.post_intel_approved_patterns, k)
        });
        if tier == RiskTier::Auto
            && !self.policy.web_intel.allow_auto_write_after_intel
            && !post_intel_pattern_approved
            && matches!(
                class,
                RiskActionClass::NetworkWrite | RiskActionClass::CredentialUse
            )
        {
            RiskTier::Approve
        } else {
            tier
        }
    }

    /// True when `(actor_id, intent_id)` has directly ingested or been tainted by external web intel (`#94` Item 1).
    pub fn is_context_intel_tainted(&self, actor_id: &str, intent_id: Option<&str>) -> bool {
        let actor_hit =
            !actor_id.trim().is_empty() && self.intel_tainted_actors.contains(actor_id.trim());
        let intent_hit = intent_id
            .map(str::trim)
            .is_some_and(|iid| !iid.is_empty() && self.intel_tainted_intents.contains(iid));
        if actor_hit || intent_hit {
            return true;
        }
        // Fallback when `has_ingested_external_intel` was set synthetically without per-actor tracking.
        self.has_ingested_external_intel
            && self.intel_tainted_actors.is_empty()
            && self.intel_tainted_intents.is_empty()
    }

    /// Role-aware `#102` context taint check:
    /// - Swarm `ActorRole::Worker` starts every `Intent` with a brand-new blank LLM context window,
    ///   so when a non-empty `intent_id` is supplied, taint is scoped strictly to that `intent_id`
    ///   (plus the legacy synthetic fallback when both taint sets are empty) rather than permanently
    ///   blocking a reused `worker-*` slot across future untainted intents.
    /// - Persistent-session roles (e.g. `ActorRole::Lead`) or calls with `None`/empty `intent_id`
    ///   continue checking `is_context_intel_tainted(actor_id, intent_id)`.
    pub fn is_actor_intent_context_tainted(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
    ) -> bool {
        if actor == ActorRole::Worker
            && let Some(iid) = intent_id.map(str::trim).filter(|s| !s.is_empty())
        {
            if self.intel_tainted_intents.contains(iid) {
                return true;
            }
            return self.has_ingested_external_intel
                && self.intel_tainted_actors.is_empty()
                && self.intel_tainted_intents.is_empty();
        }
        self.is_context_intel_tainted(actor_id, intent_id)
    }

    /// Scoped `#90` / `#94` / `#102` host-side execution gate: blocks `shell_exec` / `crystallize_tool`
    /// ONLY for contexts tainted by external web intel, leaving Swarm Workers on untainted intents
    /// (including reused `worker-*` slots from earlier intents) unblocked!
    pub fn web_intel_exec_gate_active_for(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<&str>,
    ) -> bool {
        if actor == ActorRole::Operator
            || self.policy.web_intel.allow_local_exec_after_intel
            || self.policy.ignore_risk_approvals
            || !self.is_actor_intent_context_tainted(actor, actor_id, intent_id)
        {
            return false;
        }
        match self.policy.sandbox {
            SandboxMode::LocalWorkspace => true,
            SandboxMode::Docker {
                network_enabled, ..
            } => network_enabled,
        }
    }

    /// True while the `#90` host-side execution gate is in force: external intel has been
    /// ingested and the sandbox can reach the network from the Operator's own machine (a
    /// `LocalWorkspace`, or a Docker sandbox with networking on), so untrusted PoC code must
    /// not run there without an explicit risk acceptance.
    pub fn web_intel_exec_gate_active(&self) -> bool {
        if !self.has_ingested_external_intel
            || self.policy.web_intel.allow_local_exec_after_intel
            || self.policy.ignore_risk_approvals
        {
            return false;
        }
        match self.policy.sandbox {
            SandboxMode::LocalWorkspace => true,
            SandboxMode::Docker {
                network_enabled, ..
            } => network_enabled,
        }
    }

    /// True when a URL is a cross-host redirect target granted earlier by `web_fetch`.
    pub fn is_derived_intel_url(&self, url: &str) -> bool {
        crate::canonical_intel_url(url)
            .is_some_and(|key| self.derived_intel_fetch_urls.contains(&key))
    }

    /// True when `(origin, status, body_len)` hits a calibrated or auto-clustered uniform fault
    /// signature (`OriginResponseBaseline` / `Soft500`, `#94` Item 9, widened for v4.1 soft-`200`).
    pub fn matches_origin_fault_baseline(&self, origin: &str, status: u16, body_len: u64) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        self.origin_fault_baselines
            .get(&norm_origin)
            .is_some_and(|sigs| {
                sigs.iter().any(|s| {
                    if s.status != status {
                        return false;
                    }
                    if (200..300).contains(&status) {
                        // Soft-200 baselines require an exact body_len match (when > 0) when
                        // evaluated without body content, so arbitrary healthy 200 responses
                        // are never poisoned by a `body_len == 0` fingerprint-only baseline.
                        s.body_len > 0 && s.body_len == body_len
                    } else {
                        s.body_len == 0 || s.body_len == body_len
                    }
                })
            })
    }

    pub fn matches_origin_fault_baseline_with_body(
        &self,
        origin: &str,
        status: u16,
        body_len: u64,
        body_preview: Option<&str>,
    ) -> bool {
        if self.matches_origin_fault_baseline(origin, status, body_len) {
            return true;
        }
        let Some(body) = body_preview.filter(|b| !b.is_empty()) else {
            return false;
        };
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        self.origin_fault_baselines
            .get(&norm_origin)
            .is_some_and(|sigs| {
                sigs.iter().any(|s| {
                    s.status == status
                        && !s.body_fingerprint.is_empty()
                        && !s.body_fingerprint.starts_with("calibrated:")
                        && !s.body_fingerprint.starts_with("auto:")
                        && body.contains(&s.body_fingerprint)
                })
            })
    }

    fn classify_and_cluster_origin_fault(
        &mut self,
        obs: &EndpointObservation,
    ) -> EndpointObservation {
        let Some(status) = obs.status else {
            return obs.clone();
        };
        if status < 500 {
            return obs.clone();
        }
        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        if obs.on_wire && obs.body_len > 0 {
            let cluster_key = (norm_origin.clone(), status, obs.body_len);
            if self.origin_5xx_clusters.contains_key(&cluster_key)
                || self.origin_5xx_clusters.len() < 512
            {
                let paths = self.origin_5xx_clusters.entry(cluster_key).or_default();
                if paths.len() < 16 {
                    paths.insert(obs.path.clone());
                }
                if paths.len() >= 3 {
                    let sample_copy = paths.clone();
                    let sigs = self
                        .origin_fault_baselines
                        .entry(norm_origin.clone())
                        .or_default();
                    if let Some(existing_sig) = sigs
                        .iter_mut()
                        .find(|s| s.status == status && s.body_len == obs.body_len)
                    {
                        for sp in sample_copy {
                            if existing_sig.sample_paths.len() < 16 {
                                existing_sig.sample_paths.insert(sp);
                            }
                        }
                    } else if sigs.len() < 32 {
                        sigs.push(OriginFaultSignature {
                            origin: norm_origin.clone(),
                            status,
                            body_len: obs.body_len,
                            body_fingerprint: format!("auto:{status}:{}", obs.body_len),
                            sample_paths: sample_copy,
                            calibrated_by_ai: false,
                            note: Some(format!(
                                "Auto-clustered uniform HTTP {status} ({}B) across >=3 distinct paths",
                                obs.body_len
                            )),
                        });
                    }
                    // Retroactively upgrade matching `ServerError` observations on the same origin.
                    for node in self.endpoints.values_mut() {
                        if node.origin == norm_origin {
                            for mc in node.methods.values_mut() {
                                for vc in mc.vectors.values_mut() {
                                    for ro in vc.roles.values_mut() {
                                        if ro.status == Some(status)
                                            && ro.last_body_len == obs.body_len
                                            && ro.signal == EndpointSignal::ServerError
                                        {
                                            ro.signal = EndpointSignal::Soft500;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if self.matches_origin_fault_baseline(&norm_origin, status, obs.body_len)
            && !matches!(
                obs.signal,
                EndpointSignal::Denied | EndpointSignal::WafBlock
            )
        {
            let mut next = obs.clone();
            next.signal = EndpointSignal::Soft500;
            return next;
        }
        obs.clone()
    }

    fn auto_record_finding_risk_coverage(
        &mut self,
        finding: &Finding,
        actor_id: &str,
        revision: u64,
    ) {
        if is_non_concrete_origin_target(&finding.target) {
            return;
        }
        let surface_opt: Option<String> = if finding.granularity
            != FindingGranularity::EndpointLogic
            && let Some(ref rck) = finding.root_cause_key
            && let Some((url_part, _)) = rck.split_once('#')
        {
            Some(url_part.to_string())
        } else if let VerificationSpec::HttpReplay { method, url, .. } = &finding.verification
            && let Ok(parsed) = url::Url::parse(url)
            && let Some(orig) = normalize_web_origin_url(url)
        {
            Some(format!(
                "{} {orig}{}",
                method.trim().to_ascii_uppercase(),
                endpoint_path_template(parsed.path())
            ))
        } else {
            extract_single_finding_origin(finding)
        };
        let Some(surface_key) = surface_opt.filter(|s| valid_text(s, 256) && !s.contains('#'))
        else {
            return;
        };
        let risk_area = serde_json::to_value(finding.class)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "custom".into());
        let cov = RiskCoverageEntry {
            surface_key,
            risk_area,
            outcome: RiskCoverageOutcome::Reported,
            reason: clip_utf8_state(&finding.title, MAX_SUMMARY_BYTES),
            artifact_hashes: finding.artifact_hashes.iter().take(8).cloned().collect(),
            finding_id: Some(finding.id.clone()),
            owner_control_artifact_hash: None,
            readback_artifact_hash: None,
            inferred_guard_mechanism: None,
            recorded_by: actor_id.to_string(),
            updated_at_revision: revision,
        };
        let key = cov.canonical_key();
        if self.risk_coverage.contains_key(&key)
            || self.risk_coverage.len() < MAX_RISK_COVERAGE_ENTRIES
        {
            self.risk_coverage.insert(key, cov);
        }
    }

    /// Fold the `#90` / `#94` intel counters, scoped taint sets, proxy-correlated target-evidence
    /// index, and fetch permissions carried by one execution record.
    fn fold_intel_execution(&mut self, record: &ExecutionRecord, actor: ActorRole) {
        let is_intel_tool = matches!(
            record.tool.as_str(),
            crate::WEB_SEARCH_TOOL | crate::WEB_FETCH_TOOL
        );
        if record.status == ExecutionStatus::Succeeded {
            match record.tool.as_str() {
                crate::WEB_SEARCH_TOOL => {
                    self.web_searches_used = self.web_searches_used.saturating_add(1);
                }
                crate::WEB_FETCH_TOOL => {
                    self.web_fetches_used = self.web_fetches_used.saturating_add(1);
                }
                _ => {}
            }
            if is_intel_tool {
                self.has_ingested_external_intel = true;
                let aid = record.actor_id.trim();
                if !aid.is_empty() {
                    self.intel_tainted_actors.insert(aid.to_string());
                }
                if let Some(iid) = record
                    .intent_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    self.intel_tainted_intents.insert(iid.to_string());
                }
            }
            let in_scope = record
                .target
                .as_deref()
                .is_some_and(|t| self.execution_target_in_scope(t))
                || record
                    .endpoint
                    .as_ref()
                    .and_then(|obs| url::Url::parse(&obs.origin).ok())
                    .and_then(|u| {
                        u.host_str().map(|h| {
                            (
                                h.trim_matches(['[', ']']).to_string(),
                                u.port_or_known_default(),
                            )
                        })
                    })
                    .is_some_and(|(h, p)| self.is_network_in_scope(&h, p));
            if in_scope && is_target_measurement_tool(&record.tool, actor) {
                self.target_measured_artifacts
                    .extend(record.artifact_hashes.iter().cloned());
                // If a `proxy_http` / `proxy_connect` record arrives during or right after an
                // active `shell_exec` / `run_crystallized_tool`, correlate its artifacts cleanly!
                if matches!(record.tool.as_str(), "proxy_http" | "proxy_connect") {
                    let p_start = record.started_at_ms;
                    let p_end = record.finished_at_ms.unwrap_or(record.started_at_ms);
                    let correlated_hashes: Vec<String> = self
                        .executions
                        .values()
                        .filter(|ex| {
                            ex.id != record.id
                                && ex.status == ExecutionStatus::Succeeded
                                && matches!(
                                    ex.tool.as_str(),
                                    "shell_exec" | "run_crystallized_tool"
                                )
                                && {
                                    let win_s = ex.started_at_ms.saturating_sub(500);
                                    let win_e = ex
                                        .finished_at_ms
                                        .unwrap_or(ex.started_at_ms)
                                        .saturating_add(500);
                                    p_start <= win_e && p_end >= win_s
                                }
                        })
                        .flat_map(|ex| ex.artifact_hashes.iter().cloned())
                        .collect();
                    self.target_measured_artifacts.extend(correlated_hashes);
                }
            } else if matches!(record.tool.as_str(), "shell_exec" | "run_crystallized_tool") {
                let win_start = record.started_at_ms.saturating_sub(500);
                let win_end = record
                    .finished_at_ms
                    .unwrap_or(record.started_at_ms)
                    .saturating_add(500);
                let has_proxy_correlation = self.executions.values().any(|ex| {
                    ex.id != record.id
                        && ex.status == ExecutionStatus::Succeeded
                        && matches!(ex.tool.as_str(), "proxy_http" | "proxy_connect")
                        && ex
                            .target
                            .as_deref()
                            .is_some_and(|t| self.execution_target_in_scope(t))
                        && {
                            let p_start = ex.started_at_ms;
                            let p_end = ex.finished_at_ms.unwrap_or(ex.started_at_ms);
                            p_start <= win_end && p_end >= win_start
                        }
                });
                if (in_scope
                    && !self.is_actor_intent_context_tainted(
                        record.actor,
                        &record.actor_id,
                        record.intent_id.as_deref(),
                    ))
                    || has_proxy_correlation
                {
                    self.target_measured_artifacts
                        .extend(record.artifact_hashes.iter().cloned());
                }
            }
            if let Some(usage) = &record.intel_usage {
                for url in &usage.derived_allowed_urls {
                    let Some(key) = crate::canonical_intel_url(url) else {
                        continue;
                    };
                    self.allowed_intel_fetch_urls.insert(key.clone());
                    if record.tool == crate::WEB_FETCH_TOOL {
                        self.derived_intel_fetch_urls.insert(key);
                    }
                }
            }
        } else if record.status == ExecutionStatus::Failed
            && record.tool == crate::WEB_SEARCH_TOOL
            && record
                .intel_usage
                .as_ref()
                .is_some_and(|u| u.search_calls > 0 || u.completion_tokens > 0)
        {
            // Upstream executed a billed search (e.g. status="incomplete" at max_output_tokens),
            // so count it against the per-Case search budget to stop retry loops burning quota.
            self.web_searches_used = self.web_searches_used.saturating_add(1);
        }
    }

    /// Scope check for the free-form `ExecutionRecord.target` (bare host, `host:port`, or URL).
    fn execution_target_in_scope(&self, target: &str) -> bool {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return false;
        }
        let unbracket = |h: &str| h.trim_matches(['[', ']']).to_string();
        // `host:port` must not be mistaken for a URL: `app.test:443` is a valid "scheme:path"
        // for the URL parser, so only an explicit `://` counts as a URL.
        let as_url = if trimmed.contains("://") {
            url::Url::parse(trimmed).ok()
        } else {
            None
        };
        let host = if let Some(parsed) = as_url {
            parsed.host_str().map(unbracket).unwrap_or_default()
        } else if trimmed.parse::<std::net::IpAddr>().is_ok() {
            unbracket(trimmed)
        } else {
            match trimmed.rsplit_once(':') {
                Some((host, port))
                    if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) =>
                {
                    unbracket(host)
                }
                _ => unbracket(trimmed),
            }
        };
        !host.is_empty() && self.is_network_in_scope(&host, None)
    }

    fn has_whitebox_targets(&self) -> bool {
        self.targets.values().any(|target| {
            matches!(
                target,
                TargetSpec::RepoPath { .. } | TargetSpec::BinaryFile { .. }
            )
        })
    }

    /// True when `hash` is runtime-captured evidence about an authorized target. External
    /// intel never qualifies; for white-box Cases local static/sandbox analysis does.
    pub fn is_target_measured_artifact(&self, hash: &str) -> bool {
        if self.target_measured_artifacts.contains(hash) {
            return true;
        }
        let Some(meta) = self.artifacts.get(hash) else {
            return false;
        };
        if crate::is_external_intel_media_type(&meta.media_type)
            || meta.media_type == crate::IMPORTED_HAR_MEDIA_TYPE
            || meta.label.starts_with("imported-har:")
        {
            return false;
        }
        if let Some(origin) = meta
            .label
            .strip_prefix(crate::WEB_SURFACE_PROBE_LABEL_PREFIX)
        {
            return url::Url::parse(origin.trim())
                .ok()
                .and_then(|parsed| {
                    parsed
                        .host_str()
                        .map(|h| h.trim_matches(['[', ']']).to_string())
                })
                .is_some_and(|host| self.is_network_in_scope(&host, None));
        }
        if meta.captured_by == crate::OOB_LISTENER_ACTOR_ID {
            return true;
        }
        self.has_whitebox_targets()
    }

    /// The `#90` / `#95` provenance guard applies once external intel is in play on this Case, or
    /// as soon as the cited set itself contains an external-intel or imported-HAR artifact.
    pub fn provenance_guard_applies(&self, hashes: &BTreeSet<String>) -> bool {
        self.has_ingested_external_intel
            || hashes.iter().any(|h| {
                self.artifacts.get(h).is_some_and(|m| {
                    crate::is_external_intel_media_type(&m.media_type)
                        || m.media_type == crate::IMPORTED_HAR_MEDIA_TYPE
                        || m.label.starts_with("imported-har:")
                })
            })
    }

    /// Evidence provenance guard (`#90`): a finding may not rest on external intel, MCP
    /// output, workspace notes, or target-less shell output alone.
    pub fn ensure_target_measured_evidence(
        &self,
        hashes: &BTreeSet<String>,
        what: &str,
    ) -> Result<()> {
        ensure(
            hashes.iter().any(|h| self.is_target_measured_artifact(h)),
            format!(
                "{what} must cite at least one target-measured artifact (in-scope http/proxy/browser evidence, an in-scope web_surface_probe summary, an OOB hit, or, for white-box Cases, local analysis); external intel, MCP output, workspace notes and target-less shell output do not count"
            ),
        )
    }

    pub fn pending_assets_count(&self) -> usize {
        self.discovered_assets
            .values()
            .filter(|a| a.status == AssetPromotionStatus::Pending)
            .count()
    }

    /// Detect every downstream `Invariant`, `ImplementationAssumption`, and active
    /// `Hypothesis` still anchored to an outdated version of its upstream model.
    pub fn stale_references(&self) -> Vec<StaleReference> {
        let mut stale = Vec::new();
        for chain in self.invariants.values() {
            if let Some(inv) = chain.current()
                && let Some(pm) = self.product_models.get(&inv.product_model_ref.object_id)
                && inv.product_model_ref.version < pm.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "invariant".into(),
                    owner_id: inv.id.clone(),
                    referenced_kind: "product_model".into(),
                    referenced_id: pm.id.clone(),
                    referenced_version: inv.product_model_ref.version,
                    current_version: pm.current_version,
                });
            }
        }
        for chain in self.assumptions.values() {
            if let Some(asm) = chain.current()
                && let Some(inv) = self.invariants.get(&asm.invariant_ref.object_id)
                && asm.invariant_ref.version < inv.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "assumption".into(),
                    owner_id: asm.id.clone(),
                    referenced_kind: "invariant".into(),
                    referenced_id: inv.id.clone(),
                    referenced_version: asm.invariant_ref.version,
                    current_version: inv.current_version,
                });
            }
        }
        for hyp in self.hypotheses.values() {
            if matches!(
                hyp.status,
                HypothesisStatus::Refuted | HypothesisStatus::DeadEnd
            ) {
                continue;
            }
            if let Some(r) = &hyp.product_model_ref
                && let Some(pm) = self.product_models.get(&r.object_id)
                && r.version < pm.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "hypothesis".into(),
                    owner_id: hyp.id.clone(),
                    referenced_kind: "product_model".into(),
                    referenced_id: pm.id.clone(),
                    referenced_version: r.version,
                    current_version: pm.current_version,
                });
            }
            if let Some(r) = &hyp.invariant_ref
                && let Some(inv) = self.invariants.get(&r.object_id)
                && r.version < inv.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "hypothesis".into(),
                    owner_id: hyp.id.clone(),
                    referenced_kind: "invariant".into(),
                    referenced_id: inv.id.clone(),
                    referenced_version: r.version,
                    current_version: inv.current_version,
                });
            }
            if let Some(r) = &hyp.assumption_ref
                && let Some(asm) = self.assumptions.get(&r.object_id)
                && r.version < asm.current_version
            {
                stale.push(StaleReference {
                    owner_kind: "hypothesis".into(),
                    owner_id: hyp.id.clone(),
                    referenced_kind: "assumption".into(),
                    referenced_id: asm.id.clone(),
                    referenced_version: r.version,
                    current_version: asm.current_version,
                });
            }
        }
        stale
    }

    /// True iff all topological `depends_on_intent_ids` are satisfied AND all
    /// `required_capabilities` are satisfied by at least one recorded `Primitive`.
    /// Note: when an upstream intent terminates at `Exhausted` (budget reached + settled) AND
    /// this downstream intent declares explicit `required_capabilities` (which are verified right
    /// below), we allow the chain to advance once those capabilities have genuinely been acquired
    /// rather than deadlocking the entire downstream graph!
    fn has_satisfied_capability_for_target(
        &self,
        intent_target: Option<&str>,
        req_cap: &str,
        consolidated: &BTreeSet<String>,
    ) -> bool {
        self.primitives.values().any(|p| {
            if p.invalidated {
                return false;
            }
            let allow_summary = matches!(p.kind.as_str(), "custom" | "capability" | "general");
            let target_ok = intent_target.is_none_or(|it| {
                crate::projection::primitive_matches_intent_target(
                    &p.target,
                    it,
                    &self.targets,
                    consolidated,
                )
            });
            target_ok
                && (capability_matches(&p.kind, req_cap)
                    || (allow_summary && capability_matches(&p.summary, req_cap)))
        })
    }

    pub fn is_intent_dag_ready(&self, intent: &Intent) -> bool {
        let consolidated = self.consolidated_host_set();
        for dep_id in &intent.depends_on_intent_ids {
            match self.intents.get(dep_id) {
                Some(dep)
                    if matches!(
                        dep.status,
                        IntentStatus::Completed | IntentStatus::Merged | IntentStatus::Pruned
                    ) => {}
                // Topological ordering vs capability gating:
                // `Exhausted` is a terminal settled state of `dep`. It only continues blocking a
                // successor when `dep` explicitly settled as `GateBlocked` and neither `dep`'s
                // `blocker_capability` nor explicit `intent.required_capabilities` has been satisfied.
                Some(dep) if dep.status == IntentStatus::Exhausted => {
                    if let Some(SettlementVerdict::GateBlocked {
                        ref blocker_capability,
                        ..
                    }) = dep.settlement_verdict
                        && intent.required_capabilities.is_empty()
                    {
                        let cap_unlocked = blocker_capability.as_deref().is_some_and(|cap| {
                            self.has_satisfied_capability_for_target(
                                intent.target.as_deref(),
                                cap,
                                &consolidated,
                            )
                        });
                        if !cap_unlocked {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
        for req_cap in &intent.required_capabilities {
            if !self.has_satisfied_capability_for_target(
                intent.target.as_deref(),
                req_cap,
                &consolidated,
            ) {
                return false;
            }
        }
        true
    }

    /// True when `intent` is `Open`, within active `focus_targets`, and DAG-ready to be claimed.
    pub fn is_intent_claimable_open(&self, intent: &Intent) -> bool {
        intent.status == IntentStatus::Open
            && !self.is_intent_out_of_focus(intent)
            && self.is_intent_dag_ready(intent)
    }

    /// Gated Message-Passing Best-First Search scorer for candidate `Intent` nodes:
    /// combines base priority, upstream `Primitive` activation, downstream `Gap -> Invariant`
    /// pull, stale-reference Forget-Gate decay, `DeadEnd` negative back-propagation, and
    /// attempt exploration decay.
    pub fn intent_search_score(&self, intent: &Intent) -> i64 {
        let mut score = intent.priority as i64;

        // 1. Forward Capability Message Passing from upstream Primitives.
        for pid in &intent.source_primitive_ids {
            if let Some(prim) = self.primitives.get(pid)
                && !prim.invalidated
            {
                score += if prim.verified { 24 } else { 14 };
            }
        }

        // 2. Backward Goal / Invariant Pull from Gaps being bridged.
        for gid in &intent.fills_gap_ids {
            if let Some(gap) = self.gaps.get(gid) {
                score += 22;
                if gap.target_invariant_id.is_some() {
                    score += 12;
                }
            }
        }

        // 3. Kind & Escalation bonus.
        if matches!(
            intent.kind,
            IntentKind::Chain | IntentKind::ProbeSynthesis | IntentKind::DeepStrike
        ) {
            score += 15;
        }
        if intent.escalation_tier >= 2 {
            score += 8;
        }

        // 4. Forget-Gate Decay when linked Hypothesis has stale upstream ProductModel/Invariant.
        if let Some(hid) = &intent.hypothesis_id {
            let is_stale = self
                .stale_references()
                .iter()
                .any(|s| s.owner_kind == "hypothesis" && &s.owner_id == hid);
            if is_stale {
                score -= 20;
            }
        }

        // 5. Negative Potential Back-Propagation from matching target DeadEnds.
        let title_lc = intent.title.to_ascii_lowercase();
        let desc_lc = intent.description.to_ascii_lowercase();
        for de in self.dead_ends.values() {
            let same_target = intent
                .target
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(&de.target));
            if same_target && dead_end_matches_intent(&de.fingerprint, &title_lc, &desc_lc) {
                score -= 28;
            }
        }

        // 6. Exploration Retry Decay (prevents hammering stalled branches).
        score -= (intent.attempt_count as i64) * 16;

        // 7. Intra-phase Target Sensitivity Bonus (`#106`: Tier-S +25, Tier-A +10, Tier-B +0).
        let target_lc = intent.target.as_deref().unwrap_or("").to_ascii_lowercase();
        let cell_lc = intent
            .domain_cell
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let has_tier_s = [
            "admin",
            "role",
            "permission",
            "wallet",
            "transfer",
            "withdraw",
            "refund",
            "pay",
            "order",
            "account",
            "token",
            "key",
            "sso",
            "oauth",
            "webhook",
            "upload",
            "import",
            "export",
            "exec",
            "graphql",
            "internal",
        ]
        .iter()
        .any(|kw| {
            title_lc.contains(kw)
                || desc_lc.contains(kw)
                || target_lc.contains(kw)
                || cell_lc.contains(kw)
        }) || [
            "管理", "权限", "提现", "转账", "退款", "支付", "订单", "密钥",
        ]
        .iter()
        .any(|kw| {
            intent.title.contains(kw)
                || intent.description.contains(kw)
                || intent.target.as_deref().is_some_and(|t| t.contains(kw))
                || intent
                    .domain_cell
                    .as_deref()
                    .is_some_and(|c| c.contains(kw))
        });
        if has_tier_s {
            score += 25;
        } else if [
            "/api/",
            "/rpc/",
            "/rest/",
            "gateway",
            "action=",
            "bizcontent",
        ]
        .iter()
        .any(|kw| {
            title_lc.contains(kw)
                || desc_lc.contains(kw)
                || target_lc.contains(kw)
                || cell_lc.contains(kw)
        }) {
            score += 10;
        }

        // 8. Queue-Aging Anti-Starvation Boost: unattempted Open intents accumulate bounded
        //    revision-age priority after 24 revisions so newly minted Strategist intents cannot
        //    indefinitely starve older queued business intents.
        if intent.status == IntentStatus::Open
            && intent.attempt_count == 0
            && intent.updated_at_revision > 0
        {
            let age_revs = self.revision.saturating_sub(intent.updated_at_revision);
            if age_revs >= 24 {
                score += (((age_revs - 24) / 16 + 1) as i64 * 6).min(96);
            }
        }

        // 9. Bounded JIT Frontier Information-Directed Sampling (`ids_frontier_score`, `-35..=+65`):
        //    decays high-`evaluated_defended_count` outer-gate siblings, boosts `breakthrough_observed`
        //    siblings and high-`omega_unlock` capability-unlock intents.
        score += self.intent_ids_frontier_delta(intent);

        score
    }

    pub fn intent_wait_age_ms(&self, intent: &Intent, now_ms: u64) -> u64 {
        let created_ms = if intent.created_at_ms > 0 {
            intent.created_at_ms
        } else {
            self.intent_activity_ms
                .get(&intent.id)
                .map(|(created, _)| *created)
                .unwrap_or(0)
        };
        if created_ms > 0 {
            now_ms.saturating_sub(created_ms)
        } else {
            0
        }
    }

    pub fn is_p0_command_or_verified_goal(&self, intent: &Intent) -> bool {
        intent.priority >= 400
            || (intent.priority >= 300
                && intent
                    .goal_id
                    .as_deref()
                    .is_some_and(|gid| self.is_operator_or_lead_goal(gid)))
    }

    pub fn is_bridged_chain_intent(&self, intent: &Intent) -> bool {
        intent.id.starts_with("int-autochain-")
            || (intent.kind == IntentKind::Chain
                && !intent.source_primitive_ids.is_empty()
                && intent.source_primitive_ids.iter().all(|pid| {
                    self.primitives
                        .get(pid)
                        .is_some_and(|p| p.verified && !p.invalidated)
                }))
    }

    pub fn effective_tactical_phase(&self, intent: &Intent, now_ms: u64) -> TacticalPhase {
        let derived = self.derive_tactical_phase(intent);
        let base = if derived == TacticalPhase::Phase2CoreImpact
            && intent.tactical_phase != TacticalPhase::Phase2CoreImpact
        {
            intent.tactical_phase
        } else {
            derived
        };
        if base == TacticalPhase::Phase3PerimeterHygiene {
            let created_ms = if intent.created_at_ms > 0 {
                intent.created_at_ms
            } else {
                self.intent_activity_ms
                    .get(&intent.id)
                    .map(|(created, _)| *created)
                    .unwrap_or(0)
            };
            if created_ms > 0 && now_ms.saturating_sub(created_ms) >= 900_000 {
                return TacticalPhase::Phase2CoreImpact;
            }
        }
        base
    }

    /// Return highest-scoring DAG-ready claimable intents for `worker_id` (respecting
    /// topological `depends_on`, capability gates, sticky affinity, and lease expiry).
    pub fn next_claimable_intents(
        &self,
        worker_id: &str,
        now_ms: u64,
        limit: usize,
    ) -> Vec<&Intent> {
        let mut candidates: Vec<&Intent> = self
            .intents
            .values()
            .filter(|intent| match intent.status {
                IntentStatus::Open => true,
                IntentStatus::Claimed => {
                    intent.claimed_by.as_deref() == Some(worker_id)
                        || intent.lease_expires_at_ms.is_none_or(|exp| exp <= now_ms)
                }
                IntentStatus::Parked
                | IntentStatus::Exhausted
                | IntentStatus::Completed
                | IntentStatus::Pruned
                | IntentStatus::Merged => false,
            })
            .filter(|intent| !self.is_intent_out_of_focus(intent))
            .filter(|intent| self.is_intent_dag_ready(intent))
            .filter(|intent| match &intent.affinity {
                IntentAffinity::Stateless => true,
                IntentAffinity::Sticky { worker_id: owner } => owner == worker_id,
            })
            .collect();

        let has_starved_business = candidates.iter().any(|c| {
            c.kind != IntentKind::Verify
                && c.status == IntentStatus::Open
                && c.attempt_count == 0
                && ((c.updated_at_revision > 0
                    && self.revision.saturating_sub(c.updated_at_revision) >= 120)
                    || self.intent_wait_age_ms(c, now_ms) >= 300_000)
        });

        candidates.sort_by(|a, b| {
            let focus_a = self.is_intent_in_primary_focus(a);
            let focus_b = self.is_intent_in_primary_focus(b);
            let p0_a = self.is_p0_command_or_verified_goal(a);
            let p0_b = self.is_p0_command_or_verified_goal(b);
            let chain_a = self.is_bridged_chain_intent(a);
            let chain_b = self.is_bridged_chain_intent(b);
            let verify_deprioritized_a =
                has_starved_business && a.kind == IntentKind::Verify && !p0_a;
            let verify_deprioritized_b =
                has_starved_business && b.kind == IntentKind::Verify && !p0_b;
            let phase_a = self.effective_tactical_phase(a, now_ms);
            let phase_b = self.effective_tactical_phase(b, now_ms);
            let sticky_a =
                matches!(&a.affinity, IntentAffinity::Sticky { worker_id: w } if w == worker_id);
            let sticky_b =
                matches!(&b.affinity, IntentAffinity::Sticky { worker_id: w } if w == worker_id);
            let score_a = self.intent_search_score(a);
            let score_b = self.intent_search_score(b);
            focus_b
                .cmp(&focus_a)
                .then_with(|| p0_b.cmp(&p0_a))
                .then_with(|| verify_deprioritized_a.cmp(&verify_deprioritized_b))
                .then_with(|| chain_b.cmp(&chain_a))
                .then_with(|| phase_a.cmp(&phase_b))
                .then_with(|| sticky_b.cmp(&sticky_a))
                .then_with(|| score_b.cmp(&score_a))
                .then_with(|| a.id.cmp(&b.id))
        });
        candidates.truncate(limit);
        candidates
    }

    pub fn pending_approvals_count(&self) -> usize {
        self.approvals
            .values()
            .filter(|a| matches!(a.status, ApprovalStatus::Pending))
            .count()
    }

    pub fn open_intents_count(&self) -> usize {
        self.intents
            .values()
            .filter(|i| matches!(i.status, IntentStatus::Open | IntentStatus::Claimed))
            .count()
    }

    pub fn active_dead_end_fingerprints(&self, target: Option<&str>) -> BTreeSet<String> {
        self.dead_ends
            .values()
            .filter(|d| target.is_none_or(|t| d.target == t))
            .map(|d| d.fingerprint.clone())
            .collect()
    }

    // -----------------------------------------------------------------------
    // #106 v4.5 Wire Evidence Gates, Settlement Verdicts & Phase Scheduling
    // -----------------------------------------------------------------------

    pub(crate) fn index_endpoint_observation(
        &mut self,
        obs: &EndpointObservation,
        fallback_hashes: &BTreeSet<String>,
    ) {
        if let Some(ref h) = obs.artifact_hash
            && (obs.on_wire || !self.obs_by_artifact.contains_key(h))
        {
            self.obs_by_artifact.insert(h.clone(), obs.clone());
        }
        for h in fallback_hashes {
            self.obs_by_artifact
                .entry(h.clone())
                .or_insert_with(|| obs.clone());
        }
        if obs.on_wire && obs.method != EndpointCoverageNode::DISCOVERED_METHOD {
            let norm_origin = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            let key = (
                norm_origin,
                obs.path_template.clone(),
                obs.method.trim().to_ascii_uppercase(),
            );
            let bucket = self.method_wire_index.entry(key).or_default();
            if let Some(existing) = bucket.iter_mut().find(|o| {
                o.role == obs.role
                    && o.effective_operation() == obs.effective_operation()
                    && o.status == obs.status
                    && o.signal == obs.signal
                    && o.response_envelope_deny_hint == obs.response_envelope_deny_hint
            }) {
                *existing = obs.clone();
            } else if bucket.len() < 32 {
                bucket.push(obs.clone());
            }
        }
    }

    pub fn resolve_observation_by_artifact(&self, hash: &str) -> Option<EndpointObservation> {
        let trimmed = hash.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(obs) = self.obs_by_artifact.get(trimmed) {
            return Some(obs.clone());
        }
        for rec in self.executions.values().rev() {
            if let Some(ref obs) = rec.endpoint
                && (obs.artifact_hash.as_deref() == Some(trimmed)
                    || rec.artifact_hashes.contains(trimmed))
            {
                return Some(obs.clone());
            }
        }
        None
    }

    pub fn is_obs_origin_fault(&self, obs: &EndpointObservation) -> bool {
        if obs.signal == EndpointSignal::Soft500 {
            return true;
        }
        let Some(st) = obs.status else {
            return false;
        };
        if self.matches_origin_fault_baseline(&obs.origin, st, obs.body_len) {
            return true;
        }
        if (200..300).contains(&st) && obs.response_envelope_deny_hint {
            let norm_origin = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            return self
                .origin_fault_baselines
                .get(&norm_origin)
                .is_some_and(|sigs| sigs.iter().any(|s| s.status == st && s.body_len == 0));
        }
        false
    }

    pub fn is_obs_default_business_success(&self, obs: &EndpointObservation) -> bool {
        obs.on_wire
            && obs.status.is_some_and(|s| (200..300).contains(&s))
            && !matches!(
                obs.signal,
                EndpointSignal::Soft404
                    | EndpointSignal::Soft500
                    | EndpointSignal::WafBlock
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::TransportError
                    | EndpointSignal::Discovered
            )
            && !self.is_obs_origin_fault(obs)
            && !obs.response_envelope_deny_hint
    }

    pub fn is_obs_default_outer_gate_block(&self, obs: &EndpointObservation) -> bool {
        !obs.on_wire
            || obs.status.is_none()
            || obs
                .status
                .is_some_and(|s| s == 401 || s == 429 || (300..400).contains(&s) || s >= 500)
            || matches!(
                obs.signal,
                EndpointSignal::WafBlock
                    | EndpointSignal::Soft404
                    | EndpointSignal::Soft500
                    | EndpointSignal::TransportError
                    | EndpointSignal::Denied
                    | EndpointSignal::NeedsApproval
                    | EndpointSignal::Discovered
            )
            || self.is_obs_origin_fault(obs)
    }

    pub fn has_positive_baseline_for_method(
        &self,
        origin: &str,
        path_template: &str,
        method: &str,
    ) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let m_up = method.trim().to_ascii_uppercase();
        let key = (norm_origin.clone(), path_template.to_string(), m_up.clone());
        if let Some(bucket) = self.method_wire_index.get(&key) {
            return bucket
                .iter()
                .any(|obs| self.is_obs_default_business_success(obs));
        }
        // Snapshot fallback when transient `method_wire_index` was not populated:
        for rec in self.executions.values() {
            if let Some(ref obs) = rec.endpoint {
                let rec_orig = normalize_web_origin_url(&obs.origin)
                    .unwrap_or_else(|| obs.origin.trim().to_string());
                if rec_orig == norm_origin
                    && obs.path_template == path_template
                    && obs.method.eq_ignore_ascii_case(&m_up)
                {
                    if self.is_obs_default_business_success(obs) {
                        return true;
                    }
                    if obs.on_wire && obs.response_envelope_deny_hint {
                        return false;
                    }
                }
            }
        }
        let ep_key = format!("{norm_origin}{path_template}");
        self.endpoints.get(&ep_key).is_some_and(|node| {
            node.methods.get(&m_up).is_some_and(|cov| {
                cov.vectors.values().any(|vc| {
                    vc.roles.values().any(|outcome| {
                        outcome.on_wire
                            && outcome.status.is_some_and(|s| (200..300).contains(&s))
                            && !matches!(
                                outcome.signal,
                                EndpointSignal::Soft404
                                    | EndpointSignal::Soft500
                                    | EndpointSignal::WafBlock
                                    | EndpointSignal::Denied
                                    | EndpointSignal::NeedsApproval
                                    | EndpointSignal::TransportError
                                    | EndpointSignal::Discovered
                            )
                            && !outcome.status.is_some_and(|st| {
                                self.matches_origin_fault_baseline(
                                    &norm_origin,
                                    st,
                                    outcome.last_body_len,
                                )
                            })
                    })
                })
            })
        })
    }

    pub fn live_2xx_auth_roles(&self) -> BTreeSet<String> {
        let mut roles = BTreeSet::new();
        for bucket in self.method_wire_index.values() {
            for obs in bucket {
                if crate::projection::is_authenticated_role_name(&obs.role)
                    && self.is_obs_default_business_success(obs)
                {
                    roles.insert(obs.role.trim().to_ascii_lowercase());
                }
            }
        }
        if roles.is_empty() && self.method_wire_index.is_empty() {
            for node in self.endpoints.values() {
                for (method, cov) in &node.methods {
                    if method == EndpointCoverageNode::DISCOVERED_METHOD {
                        continue;
                    }
                    for vc in cov.vectors.values() {
                        for (role, outcome) in &vc.roles {
                            if crate::projection::is_authenticated_role_name(role)
                                && outcome.on_wire
                                && outcome.signal != EndpointSignal::Soft404
                                && outcome.signal != EndpointSignal::Soft500
                                && outcome.status.is_some_and(|s| (200..300).contains(&s))
                            {
                                roles.insert(role.trim().to_ascii_lowercase());
                            }
                        }
                    }
                }
            }
        }
        roles
    }

    fn verify_idor_bac_parity(
        &self,
        owner_obs: &EndpointObservation,
        guard_obs: &EndpointObservation,
    ) -> Result<()> {
        let owner_origin = normalize_web_origin_url(&owner_obs.origin)
            .unwrap_or_else(|| owner_obs.origin.trim().to_string());
        let guard_origin = normalize_web_origin_url(&guard_obs.origin)
            .unwrap_or_else(|| guard_obs.origin.trim().to_string());
        let guard_method = guard_obs.method.trim().to_ascii_uppercase();

        ensure(
            !owner_obs.role.eq_ignore_ascii_case(&guard_obs.role),
            format!(
                "idor_bac Narrowed requires distinct roles between owner_control ('{}') and guard probe ('{}')",
                owner_obs.role, guard_obs.role
            ),
        )?;
        ensure(
            owner_origin == guard_origin
                && owner_obs.method.eq_ignore_ascii_case(&guard_method)
                && owner_obs.path_template == guard_obs.path_template,
            "idor_bac Narrowed requires owner_control and guard probe to share exact (origin, path_template, method)",
        )?;

        let owner_hdrs_lc: BTreeSet<String> = owner_obs
            .req_header_names
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let guard_hdrs_lc: BTreeSet<String> = guard_obs
            .req_header_names
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        let is_write_or_body = !owner_obs.req_body_keys.is_empty()
            || !guard_obs.req_body_keys.is_empty()
            || matches!(guard_method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        if is_write_or_body
            && owner_hdrs_lc.contains("content-type")
            && !guard_hdrs_lc.contains("content-type")
        {
            return Err(Error::Denied(
                "idor_bac Narrowed rejected: guard probe omitted Content-Type header present on owner control"
                    .into(),
            ));
        }

        let missing_headers: Vec<String> = owner_obs
            .non_credential_custom_headers()
            .difference(&guard_hdrs_lc)
            .cloned()
            .collect();
        if !missing_headers.is_empty() {
            return Err(Error::Denied(format!(
                "idor_bac Narrowed rejected: guard probe omitted custom/anti-CSRF request headers present on owner control: {:?}. Replay guard probe with matching headers before concluding Narrowed.",
                missing_headers
            )));
        }

        let missing_keys: Vec<String> = owner_obs
            .req_body_keys
            .difference(&guard_obs.req_body_keys)
            .cloned()
            .collect();
        if !missing_keys.is_empty() {
            return Err(Error::Denied(format!(
                "idor_bac Narrowed rejected: guard probe omitted top-level JSON body keys present on owner control: {:?}. Replay guard probe with matching body keys before concluding Narrowed.",
                missing_keys
            )));
        }
        Ok(())
    }

    pub fn validate_settlement_verdict(
        &self,
        actor: ActorRole,
        intent: &Intent,
        verdict: &SettlementVerdict,
        max_open_seams: usize,
    ) -> Result<Vec<(String, String, String)>> {
        verdict.validate()?;
        let push_dedup = |out: &mut Vec<(String, String, String)>, obs: &EndpointObservation| {
            let orig = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            let tup = (
                orig,
                obs.path_template.clone(),
                obs.method.trim().to_ascii_uppercase(),
            );
            if !out.contains(&tup) {
                out.push(tup);
            }
        };

        match verdict {
            SettlementVerdict::ReconMapped {
                surface_artifact_hashes,
                ..
            } => {
                ensure(
                    matches!(intent.kind, IntentKind::Explore | IntentKind::ModuleMap),
                    "ReconMapped verdict is restricted to Explore or ModuleMap reconnaissance intents",
                )?;
                for h in surface_artifact_hashes {
                    ensure(
                        self.artifacts.contains_key(h)
                            || self.resolve_observation_by_artifact(h).is_some(),
                        format!("ReconMapped cites unknown surface artifact '{h}'"),
                    )?;
                }
                Ok(Vec::new())
            }

            SettlementVerdict::Broken {
                finding_ids,
                evidence_hashes,
            } => {
                for fid in finding_ids {
                    let f = self.findings.get(fid).ok_or_else(|| {
                        Error::Denied(format!("Broken verdict cites unknown finding '{fid}'"))
                    })?;
                    let is_active_or_consolidated = if f.status != FindingStatus::Rejected {
                        true
                    } else {
                        // A duplicate finding consolidated by Curator (`merged_into = Some(primary)`)
                        // has `status == Rejected` for deduplication, NOT falsification (#108).
                        let mut cur_opt = f.signoff.as_ref().and_then(|s| s.merged_into.as_deref());
                        let mut valid_primary = false;
                        for _ in 0..4 {
                            let Some(pid) = cur_opt else {
                                break;
                            };
                            let Some(pf) = self.findings.get(pid) else {
                                break;
                            };
                            if pf.status != FindingStatus::Rejected {
                                valid_primary = true;
                                break;
                            }
                            cur_opt = pf.signoff.as_ref().and_then(|s| s.merged_into.as_deref());
                        }
                        valid_primary
                    };
                    ensure(
                        is_active_or_consolidated,
                        format!("Broken verdict cannot cite Rejected finding '{fid}'"),
                    )?;
                }
                let mut resolved_tuples = Vec::new();
                let mut has_valid_evidence = false;
                for eh in evidence_hashes {
                    let obs_opt = self.resolve_observation_by_artifact(eh);
                    ensure(
                        self.artifacts.contains_key(eh)
                            || obs_opt.is_some()
                            || self.target_measured_artifacts.contains(eh),
                        format!("Broken verdict cites unknown evidence artifact '{eh}'"),
                    )?;
                    if self.artifacts.contains_key(eh)
                        || self.target_measured_artifacts.contains(eh)
                        || obs_opt.as_ref().is_some_and(|o| o.on_wire)
                    {
                        has_valid_evidence = true;
                    }
                    if let Some(obs) = obs_opt {
                        push_dedup(&mut resolved_tuples, &obs);
                    }
                }
                ensure(
                    has_valid_evidence,
                    "Broken verdict requires at least one registered or on-wire evidence artifact",
                )?;
                Ok(resolved_tuples)
            }

            SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                canary_artifact_hash,
                readback_artifact_hash,
                inferred_guard_mechanism: _,
                open_seams,
                ..
            } => {
                ensure(
                    open_seams.len() <= max_open_seams,
                    "Narrowed open_seams exceeds max_open_seams_per_verdict",
                )?;
                let is_idor_bac = intent
                    .risk_area
                    .as_deref()
                    .and_then(crate::model::normalize_risk_area)
                    == Some("idor_bac");

                let owner_obs = if let Some(oh) = owner_control_artifact_hash {
                    let obs = self.resolve_observation_by_artifact(oh).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed owner_control_artifact_hash '{oh}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        self.is_obs_default_business_success(&obs),
                        format!(
                            "Narrowed owner_control_artifact_hash '{oh}' must be an on-wire 2xx BusinessSuccess without deny envelope or Soft404/Soft500"
                        ),
                    )?;
                    Some(obs)
                } else {
                    None
                };

                if is_idor_bac && owner_obs.is_none() {
                    return Err(Error::Denied(
                        "idor_bac Narrowed requires owner_control_artifact_hash; use GateBlocked if owner role is unavailable"
                            .into(),
                    ));
                }

                let canary_obs = if let Some(ch) = canary_artifact_hash {
                    let obs = self.resolve_observation_by_artifact(ch).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed canary_artifact_hash '{ch}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        self.is_obs_default_business_success(&obs),
                        "Narrowed canary_artifact_hash must resolve to an on-wire 2xx BusinessSuccess observation",
                    )?;
                    Some(obs)
                } else {
                    None
                };

                if let Some(rbh) = readback_artifact_hash {
                    let rb_obs = self.resolve_observation_by_artifact(rbh).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed readback_artifact_hash '{rbh}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        rb_obs.on_wire,
                        "Narrowed readback_artifact_hash must resolve to an on-wire observation",
                    )?;
                }

                let mut resolved_tuples = Vec::new();
                for gh in guard_evidence_hashes {
                    let guard_obs = self.resolve_observation_by_artifact(gh).ok_or_else(|| {
                        Error::Denied(format!(
                            "Narrowed guard_evidence_hash '{gh}' does not resolve to an HTTP observation"
                        ))
                    })?;
                    ensure(
                        guard_obs.on_wire,
                        format!("Narrowed guard_evidence_hash '{gh}' must be captured on_wire"),
                    )?;
                    ensure(
                        !self.is_obs_default_outer_gate_block(&guard_obs),
                        format!(
                            "Narrowed guard_evidence_hash '{gh}' hit an outer gate block (status={:?}, signal={:?}); classify as Opaque instead of Narrowed",
                            guard_obs.status, guard_obs.signal
                        ),
                    )?;

                    if is_idor_bac {
                        let owner = owner_obs.as_ref().expect("checked above");
                        self.verify_idor_bac_parity(owner, &guard_obs)?;
                    }

                    let guard_origin = normalize_web_origin_url(&guard_obs.origin)
                        .unwrap_or_else(|| guard_obs.origin.trim().to_string());
                    let guard_method = guard_obs.method.trim().to_ascii_uppercase();
                    let owner_same_route = owner_obs.as_ref().is_some_and(|oo| {
                        let oo_orig = normalize_web_origin_url(&oo.origin)
                            .unwrap_or_else(|| oo.origin.trim().to_string());
                        oo_orig == guard_origin
                            && oo.path_template == guard_obs.path_template
                            && oo.method.eq_ignore_ascii_case(&guard_method)
                    });
                    let has_pos_baseline = self.has_positive_baseline_for_method(
                        &guard_origin,
                        &guard_obs.path_template,
                        &guard_method,
                    );
                    let canary_same_role_ok = canary_obs.as_ref().is_some_and(|co| {
                        co.role.eq_ignore_ascii_case(&guard_obs.role)
                            && self.is_obs_default_business_success(co)
                    });

                    match guard_obs.status {
                        Some(405) => {}
                        Some(403) => {
                            ensure(
                                owner_same_route
                                    || (!is_idor_bac && (has_pos_baseline || canary_same_role_ok)),
                                "Narrowed 403 rejected: requires owner_control on same route (or positive baseline / same-role canary for non-IDOR) to distinguish BusinessDeny from outer gateway/WAF block; classify as Opaque",
                            )?;
                        }
                        Some(404) => {
                            let same_concrete_object = owner_obs.as_ref().is_some_and(|oo| {
                                let oo_orig = normalize_web_origin_url(&oo.origin)
                                    .unwrap_or_else(|| oo.origin.trim().to_string());
                                oo_orig == guard_origin
                                    && oo.method.eq_ignore_ascii_case(&guard_method)
                                    && oo.path == guard_obs.path
                                    && oo.vector == guard_obs.vector
                            });
                            ensure(
                                same_concrete_object,
                                format!(
                                    "Narrowed 404 rejected: 404 requires owner_control_artifact_hash on the exact same concrete path '{}' and vector '{}' proving the object exists; otherwise classify as Opaque",
                                    guard_obs.path, guard_obs.vector
                                ),
                            )?;
                        }
                        Some(400 | 409 | 422) => {
                            ensure(
                                owner_same_route || has_pos_baseline,
                                "Narrowed 400/409/422 rejected: requires owner_control or positive 2xx baseline on same (origin, path_template, method) proving schema/dialect validity; otherwise classify as Opaque",
                            )?;
                        }
                        Some(s)
                            if (200..300).contains(&s) && guard_obs.response_envelope_deny_hint =>
                        {
                            ensure(
                                owner_same_route || has_pos_baseline,
                                "Narrowed 2xx deny-envelope rejected: requires paired clean 2xx BusinessSuccess owner_control or positive baseline on same (origin, path_template, method); otherwise classify as Opaque",
                            )?;
                        }
                        Some(s) if (200..300).contains(&s) => {
                            ensure(
                                !is_idor_bac,
                                "idor_bac Narrowed rejected: guard probe returned 2xx without an application deny envelope; verify whether cross-role access succeeded (Broken) instead of marking Narrowed",
                            )?;
                        }
                        other => {
                            return Err(Error::Denied(format!(
                                "Narrowed rejected: status {other:?} is Opaque or missing positive control"
                            )));
                        }
                    }

                    push_dedup(&mut resolved_tuples, &guard_obs);
                }
                Ok(resolved_tuples)
            }

            SettlementVerdict::Opaque { raw_hashes, .. } => {
                let mut resolved_tuples = Vec::new();
                for rh in raw_hashes {
                    let obs_opt = self.resolve_observation_by_artifact(rh);
                    ensure(
                        self.artifacts.contains_key(rh) || obs_opt.is_some(),
                        format!("Opaque verdict cites unknown artifact '{rh}'"),
                    )?;
                    if let Some(obs) = obs_opt {
                        push_dedup(&mut resolved_tuples, &obs);
                    }
                }
                Ok(resolved_tuples)
            }

            SettlementVerdict::GateBlocked {
                blocker_capability, ..
            } => {
                if actor != ActorRole::Operator
                    && let Some(cap) = blocker_capability
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    let consolidated = self.consolidated_host_set();
                    let satisfied_by_prim = self.primitives.values().any(|p| {
                        if !p.verified || p.invalidated {
                            return false;
                        }
                        let target_ok = intent.target.as_deref().is_none_or(|it| {
                            crate::projection::primitive_matches_intent_target(
                                &p.target,
                                it,
                                &self.targets,
                                &consolidated,
                            )
                        });
                        target_ok
                            && (p.id.eq_ignore_ascii_case(cap)
                                || p.id
                                    .strip_prefix("prim-auth-")
                                    .is_some_and(|r| r.eq_ignore_ascii_case(cap))
                                || capability_matches(&p.kind, cap))
                    });
                    let live_roles = self.live_2xx_auth_roles();
                    let satisfied_by_role = live_roles.contains(&cap.to_ascii_lowercase());
                    ensure(
                        !satisfied_by_prim && !satisfied_by_role,
                        "blocker_capability is already satisfied by an available credential",
                    )?;
                }
                Ok(Vec::new())
            }
        }
    }

    pub fn validate_dead_end_wire_evidence(
        &self,
        artifact_hashes: &BTreeSet<String>,
    ) -> Vec<(String, String, String, String)> {
        if artifact_hashes.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for h in artifact_hashes {
            if let Some(obs) = self.resolve_observation_by_artifact(h)
                && obs.on_wire
                && !self.is_obs_default_outer_gate_block(&obs)
            {
                let orig = normalize_web_origin_url(&obs.origin)
                    .unwrap_or_else(|| obs.origin.trim().to_string());
                let tup = (
                    orig,
                    obs.path_template.clone(),
                    obs.method.trim().to_ascii_uppercase(),
                    obs.role.clone(),
                );
                if !out.contains(&tup) {
                    out.push(tup);
                }
            }
        }
        out
    }

    pub fn validate_risk_coverage_wire_evidence(&self, entry: &RiskCoverageEntry) -> Result<()> {
        if !matches!(
            entry.outcome,
            RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
        ) {
            return Ok(());
        }
        ensure(
            !entry.artifact_hashes.is_empty(),
            "NoIssueObserved and RuledOut require non-empty artifact_hashes",
        )?;
        let valid_obs: Vec<EndpointObservation> = entry
            .artifact_hashes
            .iter()
            .filter_map(|h| self.resolve_observation_by_artifact(h))
            .filter(|obs| obs.on_wire && !self.is_obs_default_outer_gate_block(obs))
            .collect();
        ensure(
            !valid_obs.is_empty(),
            "NoIssueObserved and RuledOut require at least one on-wire HTTP observation that is not an outer gate block",
        )?;

        if let Some(ref rbh) = entry.readback_artifact_hash {
            let rb = self.resolve_observation_by_artifact(rbh).ok_or_else(|| {
                Error::Denied(
                    "readback_artifact_hash does not resolve to an HTTP observation".into(),
                )
            })?;
            ensure(
                rb.on_wire,
                "readback_artifact_hash must resolve to an on-wire HTTP observation",
            )?;
        }

        if crate::model::normalize_risk_area(&entry.risk_area) == Some("idor_bac")
            && (self.live_2xx_auth_roles().len() >= 2
                || entry.owner_control_artifact_hash.is_some())
        {
            let is_idor_deny = |obs: &EndpointObservation,
                                owner: &EndpointObservation|
             -> Result<()> {
                self.verify_idor_bac_parity(owner, obs)?;
                match obs.status {
                    Some(403 | 405 | 400 | 409 | 422) => Ok(()),
                    Some(404) => {
                        ensure(
                            owner.path == obs.path && owner.vector == obs.vector,
                            "idor_bac 404 evidence requires owner_control on exact same concrete path and vector",
                        )
                    }
                    Some(s) if (200..300).contains(&s) && obs.response_envelope_deny_hint => Ok(()),
                    _ => Err(Error::Denied(
                        "idor_bac guard observation must be a BusinessDeny (403/404-same-path/405/4xx or 2xx deny envelope), not clean 2xx"
                            .into(),
                    )),
                }
            };

            if let Some(ref oh) = entry.owner_control_artifact_hash {
                let owner_obs = self.resolve_observation_by_artifact(oh).ok_or_else(|| {
                    Error::Denied(format!(
                        "owner_control_artifact_hash '{oh}' does not resolve to an HTTP observation"
                    ))
                })?;
                ensure(
                    self.is_obs_default_business_success(&owner_obs),
                    "owner_control_artifact_hash must resolve to a 2xx BusinessSuccess observation",
                )?;
                let mut last_err = None;
                let mut matched = false;
                for g_obs in &valid_obs {
                    if g_obs.artifact_hash.as_deref() == Some(oh.as_str()) {
                        continue;
                    }
                    match is_idor_deny(g_obs, &owner_obs) {
                        Ok(()) => {
                            matched = true;
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                if !matched {
                    return Err(last_err.unwrap_or_else(|| {
                        Error::Denied(
                            "idor_bac risk coverage requires a cross-role guard observation paired with owner_control_artifact_hash"
                                .into(),
                        )
                    }));
                }
            } else {
                let auth_obs: Vec<&EndpointObservation> = valid_obs
                    .iter()
                    .filter(|o| crate::projection::is_authenticated_role_name(&o.role))
                    .collect();
                let distinct_roles: BTreeSet<String> = auth_obs
                    .iter()
                    .map(|o| o.role.trim().to_ascii_lowercase())
                    .collect();
                ensure(
                    distinct_roles.len() >= 2,
                    "idor_bac NoIssueObserved/RuledOut requires owner_control_artifact_hash or >=2 distinct authenticated roles in artifact_hashes",
                )?;
                let mut last_err = None;
                let mut matched = false;
                'outer: for owner_cand in &auth_obs {
                    if !self.is_obs_default_business_success(owner_cand) {
                        continue;
                    }
                    for guard_cand in &auth_obs {
                        if owner_cand.role.eq_ignore_ascii_case(&guard_cand.role) {
                            continue;
                        }
                        match is_idor_deny(guard_cand, owner_cand) {
                            Ok(()) => {
                                matched = true;
                                break 'outer;
                            }
                            Err(e) => last_err = Some(e),
                        }
                    }
                }
                if !matched {
                    return Err(last_err.unwrap_or_else(|| {
                        Error::Denied(
                            "idor_bac risk coverage requires one authenticated BusinessSuccess owner control and one distinct-role BusinessDeny with matching custom headers and JSON body keys"
                                .into(),
                        )
                    }));
                }
            }
        }
        Ok(())
    }

    pub fn opaque_pivot_count_for_surface(&self, surface_key: &str) -> u32 {
        let sk_trimmed = surface_key.trim();
        if sk_trimmed.is_empty() {
            return 0;
        }
        fn strip_method(raw: &str) -> &str {
            match raw.split_once(' ') {
                Some((m, rest))
                    if matches!(
                        m.trim().to_ascii_uppercase().as_str(),
                        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                    ) =>
                {
                    rest.trim()
                }
                _ => raw.trim(),
            }
        }
        let sk_clean = strip_method(sk_trimmed);
        let sk_parsed = if sk_clean.starts_with("http://") || sk_clean.starts_with("https://") {
            Url::parse(sk_clean).ok().map(|u| {
                (
                    normalize_web_origin_url(sk_clean)
                        .unwrap_or_else(|| u.origin().ascii_serialization()),
                    endpoint_path_template(u.path()),
                )
            })
        } else {
            None
        };

        let obs_matches = |obs: &EndpointObservation| -> bool {
            let orig = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            let full = format!("{orig}{}", obs.path_template);
            if sk_clean.eq_ignore_ascii_case(&full)
                || sk_clean.eq_ignore_ascii_case(&obs.path_template)
                || sk_clean.eq_ignore_ascii_case(&obs.path)
            {
                return true;
            }
            if let Some((ref po, ref pt)) = sk_parsed {
                return orig.eq_ignore_ascii_case(po) && &obs.path_template == pt;
            }
            false
        };

        let mut count = 0u32;
        for intent in self.intents.values() {
            if !matches!(
                intent.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Merged
            ) {
                continue;
            }
            let Some(SettlementVerdict::Opaque {
                blocker,
                raw_hashes,
                ..
            }) = &intent.settlement_verdict
            else {
                continue;
            };
            if blocker.is_transient() {
                continue;
            }
            let matched = if !raw_hashes.is_empty() {
                raw_hashes
                    .iter()
                    .filter_map(|h| self.resolve_observation_by_artifact(h))
                    .any(|obs| obs_matches(&obs))
            } else {
                intent
                    .domain_cell
                    .as_deref()
                    .or(intent.target.as_deref())
                    .is_some_and(|t| {
                        let tc = strip_method(t);
                        if tc.eq_ignore_ascii_case(sk_clean) {
                            return true;
                        }
                        if (tc.starts_with("http://") || tc.starts_with("https://"))
                            && let Ok(u) = Url::parse(tc)
                        {
                            let orig = normalize_web_origin_url(tc)
                                .unwrap_or_else(|| u.origin().ascii_serialization());
                            let pt = endpoint_path_template(u.path());
                            let full = format!("{orig}{pt}");
                            return sk_clean.eq_ignore_ascii_case(&full)
                                || sk_clean.eq_ignore_ascii_case(&pt)
                                || sk_parsed.as_ref().is_some_and(|(po, ppt)| {
                                    orig.eq_ignore_ascii_case(po) && &pt == ppt
                                });
                        }
                        false
                    })
            };
            if matched {
                count = count.saturating_add(1);
            }
        }
        count
    }

    pub fn is_operator_or_lead_goal(&self, goal_id: &str) -> bool {
        self.goals.get(goal_id).is_some_and(|g| {
            matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                && matches!(
                    g.created_by_role,
                    Some(ActorRole::Operator | ActorRole::Lead)
                )
        })
    }

    pub fn is_active_campaign_goal(&self, goal_id: &str) -> bool {
        self.goals.get(goal_id).is_some_and(|g| {
            matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                && matches!(
                    g.created_by_role,
                    Some(ActorRole::Operator | ActorRole::Lead | ActorRole::Strategist) | None
                )
        })
    }

    /// Active campaign `Goal`s across `Operator`, `Lead`, and `Strategist` (`Milestone Semantic Architect`),
    /// ordered deterministically (`Operator`/`Lead` goals first, then priority desc, then id asc).
    pub fn active_campaign_goals(&self) -> Vec<&Goal> {
        let mut active: Vec<&Goal> = self
            .goals
            .values()
            .filter(|g| {
                matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
                    && matches!(
                        g.created_by_role,
                        Some(ActorRole::Operator | ActorRole::Lead | ActorRole::Strategist) | None
                    )
            })
            .collect();
        active.sort_by(|a, b| {
            let op_a = matches!(
                a.created_by_role,
                Some(ActorRole::Operator | ActorRole::Lead)
            );
            let op_b = matches!(
                b.created_by_role,
                Some(ActorRole::Operator | ActorRole::Lead)
            );
            op_b.cmp(&op_a)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.id.cmp(&b.id))
        });
        active
    }

    /// Clamp non-Operator/non-Lead intent priority so `Phase3PerimeterHygiene` stays `<= 110` even
    /// when linked to a `Strategist`-authored campaign `Goal`.
    pub fn clamp_campaign_intent_priority(&self, actor: ActorRole, intent: &Intent) -> i32 {
        if matches!(actor, ActorRole::Operator | ActorRole::Lead)
            || self.is_p0_command_or_verified_goal(intent)
        {
            return intent.priority;
        }
        if self.derive_tactical_phase(intent) == TacticalPhase::Phase3PerimeterHygiene {
            return intent.priority.clamp(40, 110);
        }
        if intent
            .goal_id
            .as_deref()
            .is_some_and(|gid| self.is_active_campaign_goal(gid))
        {
            return intent.priority.clamp(40, 180);
        }
        intent.priority.clamp(40, 110)
    }

    pub fn derive_tactical_phase(&self, intent: &Intent) -> TacticalPhase {
        if intent.id.starts_with("int-seed-recon-") || intent.id.starts_with("int-origin-baseline-")
        {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }
        let norm_area = intent
            .risk_area
            .as_deref()
            .and_then(crate::model::normalize_risk_area);
        let title_lc = intent.title.to_ascii_lowercase();
        let desc_lc = intent.description.to_ascii_lowercase();
        let target_lc = intent.target.as_deref().unwrap_or("").to_ascii_lowercase();

        if norm_area == Some("authn_session") {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }
        if norm_area == Some("info_leak")
            && [
                ".env",
                "config",
                "actuator",
                "swagger",
                "openapi",
                "sourcemap",
                ".js.map",
                "bundle",
                "secret",
                "key",
                "crypto",
                "encrypt",
                "jwt",
                "credential",
                "token",
            ]
            .iter()
            .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw) || target_lc.contains(kw))
        {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }
        if matches!(intent.kind, IntentKind::Explore | IntentKind::ModuleMap)
            && ["web_surface_probe", "recon", "discover_asset", "subdomain"]
                .iter()
                .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw))
        {
            return TacticalPhase::Phase1ReconAndKeyUnlock;
        }

        if norm_area == Some("cors_misconfig") {
            return TacticalPhase::Phase3PerimeterHygiene;
        }
        if norm_area == Some("xss") {
            let is_reflected = title_lc.contains("reflected")
                || desc_lc.contains("reflected")
                || intent.title.contains("反射")
                || intent.description.contains("反射");
            let is_stored_or_dom = title_lc.contains("stored")
                || desc_lc.contains("stored")
                || intent.title.contains("存储")
                || intent.description.contains("存储")
                || title_lc.contains("dom")
                || desc_lc.contains("dom");
            if is_reflected && !is_stored_or_dom {
                return TacticalPhase::Phase3PerimeterHygiene;
            }
        }
        let is_passive_hygiene = [
            "security header",
            "response header",
            "server banner",
            "csp",
            "content-security-policy",
            "hsts",
            "strict-transport-security",
            "x-frame-options",
            "clickjacking",
            "open redirect",
            "open-redirect",
            "open_redirect",
            "cookie flag",
            "httponly",
            "samesite",
        ]
        .iter()
        .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw));
        let has_core_sink = [
            "ssrf",
            "sqli",
            "sql",
            "rce",
            "cmdi",
            "command",
            "traversal",
            "lfi",
            "idor",
            "bola",
            "upload",
            "deserializ",
            "ssti",
            "xxe",
        ]
        .iter()
        .any(|kw| title_lc.contains(kw) || desc_lc.contains(kw));
        if is_passive_hygiene
            && !has_core_sink
            && norm_area.is_none_or(|a| {
                !matches!(
                    a,
                    "ssrf"
                        | "sqli"
                        | "cmdi"
                        | "path_traversal"
                        | "idor_bac"
                        | "mass_assignment"
                        | "business_logic"
                        | "file_upload"
                        | "crypto_protocol"
                )
            })
        {
            return TacticalPhase::Phase3PerimeterHygiene;
        }

        TacticalPhase::Phase2CoreImpact
    }

    // -----------------------------------------------------------------------
    // Holmes v4.1: Causal Hypergraph State Folding, 0-Token Anomaly & Valves,
    // and JIT Frontier Information-Directed Sampling (`ids_frontier_score`)
    // -----------------------------------------------------------------------

    /// Advance `credential_epoch` when a newly verified `auth_session` primitive or credential
    /// profile enters the Case, re-opening previously `OuterGated`/`Unprobed` operations as
    /// `Unprobed` under the new epoch while preserving `SchemaRejected` / `HandlerReached` /
    /// `Evaluated` progress and accumulated multi-role `roles_2xx` parity (`v4.1.1`).
    pub fn bump_credential_epoch(&mut self, revision: u64) -> u64 {
        let prev_epoch = self.credential_epoch;
        let next_epoch = prev_epoch.saturating_add(1);
        self.credential_epoch = next_epoch;

        let auth_roles_count = self.known_auth_roles_count();
        let carry: Vec<OperationPenetrationRecord> = self
            .penetration_ledger
            .values()
            .filter(|rec| rec.key.credential_epoch == prev_epoch)
            .cloned()
            .collect();
        for old_rec in carry {
            let mut next_key = old_rec.key.clone();
            next_key.credential_epoch = next_epoch;
            self.penetration_ledger
                .entry(next_key.clone())
                .or_insert_with(|| {
                    let next_required = derive_required_axes(
                        &next_key.method,
                        &next_key.path_template,
                        &old_rec.param_names,
                        &old_rec.body_keys,
                        auth_roles_count,
                    );
                    match old_rec.depth {
                        PenetrationDepth::Unprobed | PenetrationDepth::OuterGated => {
                            OperationPenetrationRecord {
                                required_axes: next_required,
                                key: next_key,
                                depth: PenetrationDepth::Unprobed,
                                outer_gate_class_id: None,
                                param_names: old_rec.param_names,
                                body_keys: old_rec.body_keys,
                                req_shape_hashes: BTreeSet::new(),
                                evaluated_axes: BTreeSet::new(),
                                roles_probed: BTreeSet::new(),
                                roles_2xx: BTreeSet::new(),
                                saw_soft_404: false,
                                wire_attempts: 0,
                                last_updated_revision: revision,
                            }
                        }
                        PenetrationDepth::SchemaRejected
                        | PenetrationDepth::HandlerReached
                        | PenetrationDepth::Evaluated => {
                            let next_depth = if old_rec.depth == PenetrationDepth::Evaluated
                                && !next_required.is_subset(&old_rec.evaluated_axes)
                            {
                                PenetrationDepth::HandlerReached
                            } else {
                                old_rec.depth
                            };
                            OperationPenetrationRecord {
                                required_axes: next_required,
                                key: next_key,
                                depth: next_depth,
                                outer_gate_class_id: None,
                                param_names: old_rec.param_names,
                                body_keys: old_rec.body_keys,
                                req_shape_hashes: old_rec.req_shape_hashes,
                                evaluated_axes: old_rec.evaluated_axes,
                                roles_probed: old_rec.roles_probed,
                                roles_2xx: old_rec.roles_2xx,
                                saw_soft_404: old_rec.saw_soft_404,
                                wire_attempts: old_rec.wire_attempts,
                                last_updated_revision: revision,
                            }
                        }
                    }
                });
        }
        next_epoch
    }

    pub fn unlock_blocked_edges_for_capability(&mut self, capability: &str) -> usize {
        let mut unlocked = 0usize;
        for edge in self.blocked_edges.values_mut() {
            if !edge.waived && capability_matches(capability, &edge.required_capability) {
                edge.waived = true;
                unlocked += 1;
            }
        }
        unlocked
    }

    pub fn known_auth_roles_count(&self) -> usize {
        let mut roles = self.live_2xx_auth_roles();
        for f in self.fixture_bag.active_fixtures() {
            if !is_synthetic_role(&f.owner_role) {
                roles.insert(f.owner_role.trim().to_ascii_lowercase());
            }
        }
        let verified_auth_prims = self
            .primitives
            .values()
            .filter(|p| !p.invalidated && p.verified && capability_matches(&p.kind, "auth_session"))
            .count();
        roles.len().max(verified_auth_prims)
    }

    fn default_obs_skeleton_hash(obs: &EndpointObservation) -> String {
        let ct = obs
            .content_type
            .as_deref()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        format!(
            "st:{}:sig:{:?}:len:{}:ct:{}:deny:{}",
            obs.status.unwrap_or(0),
            obs.signal,
            obs.body_len,
            ct,
            obs.response_envelope_deny_hint
        )
    }

    fn is_obs_canary_match(&self, obs: &EndpointObservation) -> bool {
        if !obs.on_wire {
            return false;
        }
        let Some(status) = obs.status else {
            return false;
        };
        // Authenticated 403 is NEVER treated as an outer pre-routing Canary wall!
        if status == 403 && !is_synthetic_role(&obs.role) {
            return false;
        }
        self.is_obs_origin_fault(obs)
    }

    /// Record a wire or discovered endpoint observation into the 5-D penetration ledger and
    /// `OuterGateEquivalenceClass` table with optional explicit response skeleton / header hints.
    pub fn record_wire_observation_hypergraph(
        &mut self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
        has_www_authenticate: bool,
        matches_canary: Option<bool>,
        revision: u64,
    ) {
        if is_static_asset_path(&obs.path) {
            return;
        }
        self.fold_penetration_observation(
            obs,
            response_skeleton_hash,
            has_www_authenticate,
            matches_canary,
            revision,
        );
    }

    fn fold_penetration_observation(
        &mut self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
        has_www_authenticate: bool,
        matches_canary_override: Option<bool>,
        revision: u64,
    ) {
        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        let epoch = self.credential_epoch;
        if obs.method != EndpointCoverageNode::DISCOVERED_METHOD {
            let placeholder_key = FiveDimOperationKey::new(
                &norm_origin,
                &obs.path_template,
                EndpointCoverageNode::DISCOVERED_METHOD,
                EndpointObservation::DEFAULT_OPERATION,
                epoch,
            );
            self.penetration_ledger.remove(&placeholder_key);
        }

        let op_key = FiveDimOperationKey::from_observation(obs, epoch);
        if self.penetration_ledger.len() >= MAX_ENDPOINT_NODES * 2
            && !self.penetration_ledger.contains_key(&op_key)
        {
            return;
        }

        let mut obs_params = BTreeSet::new();
        if let Some(p) = obs.vector.trim().strip_prefix("param:")
            && !p.trim().is_empty()
        {
            obs_params.insert(p.trim().to_string());
        }
        if let Some((_, query)) = obs.path.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, _)) = pair.split_once('=')
                    && !k.trim().is_empty()
                    && k.len() <= 64
                {
                    obs_params.insert(k.trim().to_string());
                }
            }
        }

        let skel_hash = response_skeleton_hash
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| Self::default_obs_skeleton_hash(obs));

        let is_authenticated = !is_synthetic_role(&obs.role);
        let mut distinct_unauth_routes = 0usize;
        if obs.on_wire
            && obs.signal != EndpointSignal::Soft404
            && !is_authenticated
            && let Some(st) = obs.status
            && (st == 401 || ((200..300).contains(&st) && obs.response_envelope_deny_hint))
        {
            let cand_key = (norm_origin.clone(), st, skel_hash.clone());
            if self.unauth_gate_candidates.contains_key(&cand_key)
                || self.unauth_gate_candidates.len() < 512
            {
                let set = self.unauth_gate_candidates.entry(cand_key).or_default();
                if set.len() < 256 {
                    set.insert(op_key.clone());
                }
                let routes: BTreeSet<&str> = set.iter().map(|k| k.path_template.as_str()).collect();
                distinct_unauth_routes = routes.len();
            }
        }

        let matches_canary =
            matches_canary_override.unwrap_or_else(|| self.is_obs_canary_match(obs));
        let is_origin_fault = self.is_obs_origin_fault(obs);
        let obs_depth = obs.classify_penetration_depth(
            is_origin_fault,
            matches_canary,
            has_www_authenticate,
            distinct_unauth_routes >= 3,
        );

        let is_biz_2xx = self.is_obs_default_business_success(obs);
        let auth_roles_count = self.known_auth_roles_count();
        let surface_label = op_key.surface_label();

        let (final_depth, shape_count) = {
            let rec = self
                .penetration_ledger
                .entry(op_key.clone())
                .or_insert_with(|| OperationPenetrationRecord {
                    key: op_key.clone(),
                    ..OperationPenetrationRecord::default()
                });
            rec.param_names.extend(obs_params.iter().cloned());
            rec.body_keys.extend(obs.req_body_keys.iter().cloned());
            rec.required_axes = derive_required_axes(
                &op_key.method,
                &op_key.path_template,
                &rec.param_names,
                &rec.body_keys,
                auth_roles_count,
            );
            if obs.on_wire
                && !matches!(
                    obs.signal,
                    EndpointSignal::Discovered
                        | EndpointSignal::Denied
                        | EndpointSignal::NeedsApproval
                        | EndpointSignal::TransportError
                )
            {
                rec.wire_attempts = rec.wire_attempts.saturating_add(1);
                rec.roles_probed.insert(obs.role.clone());
                if obs.signal == EndpointSignal::Soft404 {
                    rec.saw_soft_404 = true;
                }
            }
            if obs_depth == PenetrationDepth::SchemaRejected {
                let shape_hash = compute_request_shape_hash(&obs_params, &obs.req_body_keys);
                rec.req_shape_hashes.insert(shape_hash);
            }
            if is_biz_2xx && is_authenticated {
                rec.roles_2xx.insert(obs.role.clone());
            }
            rec.depth = rec.depth.max(obs_depth);
            rec.last_updated_revision = revision;
            rec.refresh_evaluated_promotion();
            (rec.depth, rec.req_shape_hashes.len())
        };

        // Track 5xx skeleton clusters per origin for Valve 3 (`origin_degraded` >= 30% endpoints).
        if obs.on_wire && obs.status.is_some_and(|s| (500..600).contains(&s)) {
            let sk_key = (norm_origin.clone(), skel_hash.clone());
            if self.origin_5xx_skeletons.contains_key(&sk_key)
                || self.origin_5xx_skeletons.len() < 512
            {
                let eps = self.origin_5xx_skeletons.entry(sk_key).or_default();
                if eps.len() < 256 {
                    eps.insert(obs.path_template.clone());
                }
            }
        }

        // Safe Outer-Gate Equivalence Class (`OuterGateEquivalenceClass`) enrollment.
        // Strictly excludes authenticated `403` responses!
        if obs_depth == PenetrationDepth::OuterGated
            && OuterGateEquivalenceClass::can_cluster_observation(
                obs,
                matches_canary,
                has_www_authenticate,
                distinct_unauth_routes,
            )
            && let Some(st) = obs.status
        {
            let cred_class = if is_authenticated {
                format!("role:{}", obs.role.trim().to_ascii_lowercase())
            } else {
                "anon".to_string()
            };
            let class_id = format!("og:{norm_origin}:{cred_class}:{st}:{skel_hash}");
            let siblings_to_enroll: Vec<FiveDimOperationKey> = if distinct_unauth_routes >= 3 {
                self.unauth_gate_candidates
                    .get(&(norm_origin.clone(), st, skel_hash.clone()))
                    .map(|set| set.iter().cloned().collect())
                    .unwrap_or_else(|| vec![op_key.clone()])
            } else {
                vec![op_key.clone()]
            };

            if self.outer_gate_classes.contains_key(&class_id)
                || self.outer_gate_classes.len() < 256
            {
                let cls = self
                    .outer_gate_classes
                    .entry(class_id.clone())
                    .or_insert_with(|| OuterGateEquivalenceClass {
                        class_id: class_id.clone(),
                        origin: norm_origin.clone(),
                        credential_class: cred_class,
                        status: st,
                        response_skeleton_hash: skel_hash.clone(),
                        member_operations: BTreeSet::new(),
                        evaluated_defended_count: 0,
                        breakthrough_observed: false,
                    });
                for sib in &siblings_to_enroll {
                    cls.member_operations.insert(sib.clone());
                }
            }
            for sib in siblings_to_enroll {
                if let Some(sib_rec) = self.penetration_ledger.get_mut(&sib) {
                    sib_rec.outer_gate_class_id = Some(class_id.clone());
                    // Retroactively demote earlier `<3`-route unauth `200+deny_hint` siblings that
                    // had no real authenticated or 2xx handler penetration back to `OuterGated`.
                    if sib_rec.roles_2xx.is_empty()
                        && sib_rec.roles_probed.iter().all(|r| is_synthetic_role(r))
                        && sib_rec.depth == PenetrationDepth::HandlerReached
                    {
                        sib_rec.depth = PenetrationDepth::OuterGated;
                    }
                }
            }
        }

        // Breakthrough propagation & contract-blocker clearance once HandlerReached!
        if final_depth >= PenetrationDepth::HandlerReached {
            for cls in self.outer_gate_classes.values_mut() {
                if cls.origin == op_key.origin
                    && cls.member_operations.iter().any(|m| {
                        m.path_template == op_key.path_template
                            && m.method == op_key.method
                            && m.operation == op_key.operation
                    })
                {
                    cls.breakthrough_observed = true;
                }
            }
            if let Some(edge) = self.blocked_edges.get(&surface_label)
                && edge.required_capability == "missing_contract"
            {
                self.blocked_edges.remove(&surface_label);
            }
        } else if final_depth == PenetrationDepth::SchemaRejected && shape_count >= 3 {
            // Valve 1: SchemaRejected across >= 3 distinct request shapes transitions to BlockedEdge.
            self.blocked_edges.insert(
                surface_label.clone(),
                BlockedEdge {
                    surface_key: surface_label,
                    required_capability: "missing_contract".to_string(),
                    reason: format!(
                        "SchemaRejected (400/422) persisted across {shape_count} distinct request shapes"
                    ),
                    credential_epoch: epoch,
                    waived: false,
                },
            );
        }
    }

    pub fn mark_operation_axis_evaluated(&mut self, key: &FiveDimOperationKey, axis: RequiredAxis) {
        if let Some(rec) = self.penetration_ledger.get_mut(key) {
            rec.mark_axis_evaluated(axis);
        }
    }

    fn fold_risk_coverage_into_penetration_axes(&mut self, cov: &RiskCoverageEntry) {
        if !matches!(
            cov.outcome,
            RiskCoverageOutcome::NoIssueObserved
                | RiskCoverageOutcome::RuledOut
                | RiskCoverageOutcome::Reported
        ) {
            return;
        }
        let mut axes = BTreeSet::new();
        match crate::model::normalize_risk_area(&cov.risk_area) {
            Some("idor_bac") => {
                axes.insert(RequiredAxis::AuthzCrossRole);
            }
            Some("mass_assignment") => {
                axes.insert(RequiredAxis::MassAssignmentEcho);
            }
            Some("ssrf") => {
                axes.insert(RequiredAxis::OutboundUrlFetch);
            }
            Some("sqli" | "xss" | "cmdi" | "path_traversal" | "file_upload") => {
                axes.insert(RequiredAxis::InputInjectionOrTraversal);
            }
            Some("authn_session" | "crypto_protocol") => {
                axes.insert(RequiredAxis::TokenOrCryptoIntegrity);
            }
            Some("info_leak") => {
                axes.insert(RequiredAxis::ParamErrorOracle);
            }
            Some("business_logic") => {
                axes.insert(RequiredAxis::NumericSignBoundary);
            }
            _ => {}
        }
        if let Some(after) = cov.reason.split_once("axes:").map(|(_, r)| r) {
            let list_part = after.split([']', ' ']).next().unwrap_or("");
            for slug in list_part.split(',') {
                let axis_opt = match slug.trim() {
                    "authz_cross_role" => Some(RequiredAxis::AuthzCrossRole),
                    "param_error_oracle" => Some(RequiredAxis::ParamErrorOracle),
                    "input_injection_or_traversal" => Some(RequiredAxis::InputInjectionOrTraversal),
                    "outbound_url_fetch" => Some(RequiredAxis::OutboundUrlFetch),
                    "mass_assignment_echo" => Some(RequiredAxis::MassAssignmentEcho),
                    "numeric_sign_boundary" => Some(RequiredAxis::NumericSignBoundary),
                    "token_or_crypto_integrity" => Some(RequiredAxis::TokenOrCryptoIntegrity),
                    _ => None,
                };
                if let Some(ax) = axis_opt {
                    axes.insert(ax);
                }
            }
        }
        if axes.is_empty() {
            return;
        }
        let epoch = self.credential_epoch;
        let mut op_keys = BTreeSet::new();
        for h in &cov.artifact_hashes {
            if let Some(obs) = self.resolve_observation_by_artifact(h)
                && obs.on_wire
                && !self.is_obs_default_outer_gate_block(&obs)
            {
                op_keys.insert(FiveDimOperationKey::from_observation(&obs, epoch));
            }
        }
        let target_label = cov.surface_key.trim();
        if op_keys.is_empty() && !target_label.is_empty() {
            for k in self.penetration_ledger.keys() {
                if k.credential_epoch == epoch && k.surface_label() == target_label {
                    op_keys.insert(k.clone());
                }
            }
        }
        for op_key in op_keys {
            for &ax in &axes {
                self.mark_operation_axis_evaluated(&op_key, ax);
            }
        }
    }

    pub fn record_outer_gate_defended(&mut self, class_id: &str) {
        if let Some(cls) = self.outer_gate_classes.get_mut(class_id) {
            cls.evaluated_defended_count = cls.evaluated_defended_count.saturating_add(1);
        }
    }

    /// Parse `(normalized_origin, optional_path_template, optional_method, optional_operation)` from an `Intent`.
    fn parse_intent_surface_components(&self, intent: &Intent) -> Option<ParsedIntentSurface> {
        let raw_target = intent.target.as_deref()?.trim();
        if raw_target.is_empty() {
            return None;
        }
        let (without_op, explicit_op) = if let Some(rest) = raw_target.strip_suffix(']')
            && let Some((head, op_part)) = rest.rsplit_once(" [")
        {
            let op_trimmed = op_part.trim();
            (
                head.trim(),
                (!op_trimmed.is_empty()).then(|| op_trimmed.to_string()),
            )
        } else {
            (raw_target, None)
        };

        let (explicit_method, url_candidate) = if let Some((m, rest)) = without_op.split_once(' ')
            && matches!(
                m.trim().to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) {
            (Some(m.trim().to_ascii_uppercase()), rest.trim())
        } else {
            (None, without_op)
        };

        let first_atom = crate::projection::split_target_spec_atoms(url_candidate)
            .into_iter()
            .next()
            .unwrap_or(url_candidate);
        let parsed = if first_atom.starts_with("http://") || first_atom.starts_with("https://") {
            Url::parse(first_atom).ok()?
        } else {
            return None;
        };
        let norm_orig = normalize_web_origin_url(parsed.as_str())?;
        let raw_path = parsed.path();
        let extracted_url_op = EndpointObservation::extract_operation(
            explicit_method.as_deref().unwrap_or("GET"),
            first_atom,
            None,
        );
        let op_opt = explicit_op.or_else(|| {
            (!EndpointObservation::is_default_operation(&extracted_url_op))
                .then_some(extracted_url_op)
        });

        let mut path_opt = if raw_path.is_empty() || raw_path == "/" {
            None
        } else {
            Some(endpoint_path_template(raw_path))
        };

        if path_opt.is_none() {
            for text in [
                intent.domain_cell.as_deref().unwrap_or(""),
                intent.title.as_str(),
                intent.description.as_str(),
            ] {
                for tok in text.split(|c: char| {
                    c.is_whitespace()
                        || matches!(c, '"' | '\'' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
                }) {
                    let clean = tok.trim_end_matches(['.', ':', '?', '!']);
                    if clean.starts_with('/') && clean.len() > 1 && !clean.starts_with("//") {
                        let path_only = clean.split('?').next().unwrap_or(clean);
                        let cand_pt = endpoint_path_template(path_only);
                        let lo = FiveDimOperationKey {
                            origin: norm_orig.clone(),
                            path_template: cand_pt.clone(),
                            method: String::new(),
                            operation: String::new(),
                            credential_epoch: 0,
                        };
                        let exists = self
                            .penetration_ledger
                            .range(lo..)
                            .take_while(|(k, _)| {
                                k.origin == norm_orig && k.path_template == cand_pt
                            })
                            .any(|(k, _)| k.credential_epoch == self.credential_epoch)
                            || self.outer_gate_classes.values().any(|cls| {
                                cls.origin == norm_orig
                                    && cls
                                        .member_operations
                                        .iter()
                                        .any(|m| m.path_template == cand_pt)
                            });
                        if exists {
                            path_opt = Some(cand_pt);
                            break;
                        }
                    }
                }
                if path_opt.is_some() {
                    break;
                }
            }
        }

        Some(ParsedIntentSurface {
            origin: norm_orig,
            path_template: path_opt,
            method: explicit_method,
            operation: op_opt,
        })
    }

    fn resolve_intent_penetration_keys(&self, intent: &Intent) -> Vec<FiveDimOperationKey> {
        let Some(ParsedIntentSurface {
            origin: norm_orig,
            path_template: Some(pt),
            method: method_opt,
            operation: op_opt,
        }) = self.parse_intent_surface_components(intent)
        else {
            return Vec::new();
        };
        let epoch = self.credential_epoch;
        let lo = FiveDimOperationKey {
            origin: norm_orig.clone(),
            path_template: pt.clone(),
            method: String::new(),
            operation: String::new(),
            credential_epoch: 0,
        };
        let mut out: Vec<FiveDimOperationKey> = self
            .penetration_ledger
            .range(lo..)
            .take_while(|(k, _)| k.origin == norm_orig && k.path_template == pt)
            .filter(|(k, _)| {
                k.credential_epoch == epoch
                    && method_opt.as_deref().is_none_or(|m| k.method == m)
                    && op_opt.as_deref().is_none_or(|op| k.operation == op)
            })
            .map(|(k, _)| k.clone())
            .collect();
        if out.is_empty() {
            for cls in self.outer_gate_classes.values() {
                if cls.origin == norm_orig {
                    for m in &cls.member_operations {
                        if m.credential_epoch == epoch
                            && m.path_template == pt
                            && method_opt.as_deref().is_none_or(|meth| m.method == meth)
                            && op_opt.as_deref().is_none_or(|op| m.operation == op)
                            && !out.contains(m)
                        {
                            out.push(m.clone());
                        }
                    }
                }
            }
        }
        out
    }

    fn fold_completed_intent_outer_gate_defended(&mut self, intent: &Intent) {
        let mut verdict_hashes: BTreeSet<String> = intent.evidence_artifact_hashes.clone();
        match &intent.settlement_verdict {
            Some(SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                canary_artifact_hash,
                readback_artifact_hash,
                ..
            }) => {
                verdict_hashes.extend(guard_evidence_hashes.iter().cloned());
                if let Some(h) = owner_control_artifact_hash {
                    verdict_hashes.insert(h.clone());
                }
                if let Some(h) = canary_artifact_hash {
                    verdict_hashes.insert(h.clone());
                }
                if let Some(h) = readback_artifact_hash {
                    verdict_hashes.insert(h.clone());
                }
            }
            Some(SettlementVerdict::Opaque {
                blocker:
                    OpaqueBlockerKind::Auth401Expired
                    | OpaqueBlockerKind::Redirect3xxLogin
                    | OpaqueBlockerKind::WafOrRateLimit,
                raw_hashes,
                ..
            }) => {
                verdict_hashes.extend(raw_hashes.iter().cloned());
            }
            _ => return,
        }

        if !verdict_hashes.is_empty() {
            let has_finding_breakthrough = self.findings.values().any(|f| {
                f.status != FindingStatus::Rejected
                    && (f.artifact_hashes.iter().any(|h| verdict_hashes.contains(h))
                        || f.instances.iter().any(|inst| {
                            inst.artifact_hashes
                                .iter()
                                .any(|h| verdict_hashes.contains(h))
                        }))
            });
            let has_primitive_breakthrough = self.primitives.values().any(|p| {
                !p.invalidated && p.artifact_hashes.iter().any(|h| verdict_hashes.contains(h))
            });
            if has_finding_breakthrough || has_primitive_breakthrough {
                return;
            }
        }

        let epoch = self.credential_epoch;
        let mut class_ids: BTreeSet<String> = BTreeSet::new();
        for h in &verdict_hashes {
            if let Some(obs) = self.resolve_observation_by_artifact(h) {
                let op_key = FiveDimOperationKey::from_observation(&obs, epoch);
                if let Some(cid) = self
                    .penetration_ledger
                    .get(&op_key)
                    .and_then(|r| r.outer_gate_class_id.as_ref())
                {
                    class_ids.insert(cid.clone());
                }
                for cls in self.outer_gate_classes.values() {
                    if cls.member_operations.contains(&op_key) {
                        class_ids.insert(cls.class_id.clone());
                    }
                }
            }
        }

        for op_key in self.resolve_intent_penetration_keys(intent) {
            if let Some(cid) = self
                .penetration_ledger
                .get(&op_key)
                .and_then(|r| r.outer_gate_class_id.as_ref())
            {
                class_ids.insert(cid.clone());
            }
            for cls in self.outer_gate_classes.values() {
                if cls.member_operations.contains(&op_key) {
                    class_ids.insert(cls.class_id.clone());
                }
            }
        }

        let eligible: Vec<String> = class_ids
            .into_iter()
            .filter(|cid| {
                self.outer_gate_classes
                    .get(cid)
                    .is_some_and(|cls| !cls.breakthrough_observed)
            })
            .collect();
        for cid in eligible {
            self.record_outer_gate_defended(&cid);
        }
    }

    fn intent_ids_frontier_delta(&self, intent: &Intent) -> i64 {
        if self.penetration_ledger.is_empty()
            && self.outer_gate_classes.is_empty()
            && self.blocked_edges.is_empty()
            && self.gaps.is_empty()
        {
            return 0;
        }
        let unlocks_cap: Option<&str> = intent
            .fills_gap_ids
            .iter()
            .find_map(|gid| {
                self.gaps
                    .get(gid)
                    .filter(|g| g.status != GapStatus::Closed)
                    .map(|g| g.required_capability.as_str())
            })
            .or_else(|| {
                (intent.risk_area.as_deref() == Some("authn_session")).then_some("auth_session")
            });

        let has_active_unlock_demand = (!self.blocked_edges.is_empty() || !self.gaps.is_empty())
            && unlocks_cap
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some_and(|cap| {
                    self.blocked_edges
                        .values()
                        .any(|e| !e.waived && capability_matches(cap, &e.required_capability))
                        || self.gaps.values().any(|g| {
                            g.status == GapStatus::Open
                                && capability_matches(cap, &g.required_capability)
                        })
                });
        if self.penetration_ledger.is_empty()
            && self.outer_gate_classes.is_empty()
            && !has_active_unlock_demand
        {
            return 0;
        }

        let mut candidate_keys = self.resolve_intent_penetration_keys(intent);
        if candidate_keys.is_empty()
            && has_active_unlock_demand
            && let Some(surf) = self.parse_intent_surface_components(intent)
        {
            candidate_keys.push(FiveDimOperationKey::new(
                surf.origin,
                surf.path_template
                    .unwrap_or_else(|| "/__unlock__".to_string()),
                surf.method.unwrap_or_else(|| "POST".to_string()),
                "*",
                self.credential_epoch,
            ));
        }
        if candidate_keys.is_empty() {
            return 0;
        }

        let total_steps = (self.executions.len() as f64).max(1.0);
        let neutral_ucb = 1.414 * (1.0 + total_steps).ln().sqrt();

        let mut best_delta: Option<i64> = None;
        for op_key in &candidate_keys {
            let has_lead = !intent.setup_chain.is_empty()
                || self.anomaly_leads.values().any(|l| {
                    !l.resolved
                        && l.surface_key.contains(&op_key.origin)
                        && l.surface_key.contains(&op_key.path_template)
                });
            let raw_ids = self.ids_frontier_score(
                op_key,
                intent.goal_id.as_deref(),
                unlocks_cap,
                has_lead,
                1.0,
            );

            let path_lc = op_key.path_template.to_ascii_lowercase();
            let op_lc = op_key.operation.to_ascii_lowercase();
            let is_tier_s = [
                "admin", "role", "wallet", "transfer", "withdraw", "refund", "pay", "order",
                "account", "token", "key", "sso", "oauth", "webhook", "upload", "import", "export",
                "graphql", "internal", "coupon", "checkout",
            ]
            .iter()
            .any(|kw| path_lc.contains(kw) || op_lc.contains(kw));
            let is_write = matches!(op_key.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let base_mu = if is_tier_s {
                1.5
            } else if is_write {
                1.2
            } else {
                1.0
            };
            let neutral_ids = base_mu + neutral_ucb;
            if neutral_ids <= f64::EPSILON {
                continue;
            }
            let ratio = raw_ids / neutral_ids;
            let delta = if ratio < 1.0 {
                ((ratio - 1.0) * 60.0).round() as i64
            } else {
                ((ratio - 1.0) * 36.0).round() as i64
            }
            .clamp(-35, 65);
            best_delta = Some(best_delta.map_or(delta, |prev| prev.max(delta)));
        }

        best_delta.unwrap_or(0)
    }

    /// Valve 2: Deduplicate `AnomalyLead` entries by `(response_skeleton_hash, root_cause_prefix)`.
    /// Returns `true` when inserted as a distinct lead, or `false` when coalesced into an existing lead.
    pub fn upsert_anomaly_lead(&mut self, mut incoming: AnomalyLead, revision: u64) -> bool {
        if incoming.recorded_at_revision == 0 {
            incoming.recorded_at_revision = revision;
        }
        if let Some(existing) = self.anomaly_leads.get_mut(&incoming.id) {
            for h in incoming.evidence_artifact_hashes {
                if existing.evidence_artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                    existing.evidence_artifact_hashes.insert(h);
                }
            }
            if existing.setup_chain.is_empty() && !incoming.setup_chain.is_empty() {
                existing.setup_chain = incoming.setup_chain;
            }
            existing.resolved = incoming.resolved;
            if !incoming.summary.trim().is_empty() {
                existing.summary = incoming.summary;
            }
            existing.recorded_at_revision = revision;
            return false;
        }

        if let Some(dedup_k) = incoming.dedup_key()
            && let Some(existing_id) = self
                .anomaly_leads
                .iter()
                .find(|(_, l)| !l.resolved && l.dedup_key() == Some(dedup_k.clone()))
                .map(|(id, _)| id.clone())
            && let Some(existing) = self.anomaly_leads.get_mut(&existing_id)
        {
            for h in incoming.evidence_artifact_hashes {
                if existing.evidence_artifact_hashes.len() < crate::MAX_ARTIFACT_REFS {
                    existing.evidence_artifact_hashes.insert(h);
                }
            }
            if existing.setup_chain.is_empty() && !incoming.setup_chain.is_empty() {
                existing.setup_chain = incoming.setup_chain;
            }
            return false;
        }

        if self.anomaly_leads.len() < 512 {
            self.anomaly_leads.insert(incoming.id.clone(), incoming);
            true
        } else {
            false
        }
    }

    /// Valve 3: True when `>= 30%` (and at least 2) of an origin's known endpoints share the same `5xx` skeleton.
    pub fn is_origin_degraded(&self, origin: &str) -> bool {
        self.is_module_degraded(origin, "")
    }

    /// Valve 3 (module-scoped): True when `>= 30%` (and at least 2) of an origin/module's known
    /// endpoints share the exact same `5xx` response skeleton.
    pub fn is_module_degraded(&self, origin: &str, module_prefix: &str) -> bool {
        let norm_origin =
            normalize_web_origin_url(origin).unwrap_or_else(|| origin.trim().to_string());
        let prefix = module_prefix.trim();
        let mut known_paths: BTreeSet<&str> = self
            .endpoints
            .values()
            .filter(|n| n.origin == norm_origin && n.path_template.starts_with(prefix))
            .map(|n| n.path_template.as_str())
            .collect();
        for key in self.penetration_ledger.keys() {
            if key.origin == norm_origin && key.path_template.starts_with(prefix) {
                known_paths.insert(key.path_template.as_str());
            }
        }
        let total = known_paths.len();
        if total < 2 {
            return false;
        }
        let max_shared = self
            .origin_5xx_skeletons
            .iter()
            .filter(|((orig, _), _)| orig == &norm_origin)
            .map(|(_, paths)| paths.iter().filter(|p| p.starts_with(prefix)).count())
            .max()
            .unwrap_or(0);
        max_shared >= 2 && max_shared * 100 >= total * 30
    }

    /// Valve 1: Residual re-dispatch gate for surfaces blocked by `SchemaRejected` 3-shape cap (`missing_contract`).
    /// Blocks re-dispatch unless a genuine state `delta` (new fixture, new contract keys, or higher `credential_epoch`) occurred.
    pub fn is_surface_blocked_without_delta(
        &self,
        surface_key: &str,
        has_new_fixture: bool,
        has_new_contract_keys: bool,
        last_try_epoch: u64,
    ) -> bool {
        let Some(edge) = self.blocked_edges.get(surface_key.trim()) else {
            return false;
        };
        if edge.waived {
            return false;
        }
        let epoch_advanced = self.credential_epoch > last_try_epoch.max(edge.credential_epoch);
        if edge.required_capability == "missing_contract" {
            !(has_new_fixture || has_new_contract_keys || epoch_advanced)
        } else {
            !epoch_advanced
        }
    }

    /// 0-Token Cross-Role & Auth-Differential Wire Anomaly Detector (`v4.1`).
    ///
    /// - Flags cross-role `2xx` non-deny data/mutation leaks (`CrossRoleBusinessLeak`) and
    ///   `auth 5xx vs anon 4xx` differentials (`Auth5xxVsAnon4xx`).
    /// - Explicitly DOES NOT flag "owner `200` + attacker clean `403` or `404`" (normal resource-hiding defense!).
    pub fn detect_wire_anomaly_lead(
        &self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
    ) -> Option<AnomalyLead> {
        if !obs.on_wire || is_static_asset_path(&obs.path) {
            return None;
        }
        let status = obs.status?;
        // Hard negative guard: clean 401/403/404/410, Soft404, or 2xx denial envelopes NEVER spawn an anomaly!
        if matches!(status, 401 | 403 | 404 | 410)
            || obs.signal == EndpointSignal::Soft404
            || obs.response_envelope_deny_hint
        {
            return None;
        }

        let norm_origin =
            normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string());
        let m_up = obs.method.trim().to_ascii_uppercase();
        let op = obs.effective_operation();
        let skel = response_skeleton_hash
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| Self::default_obs_skeleton_hash(obs));
        let op_key = FiveDimOperationKey::new(
            &norm_origin,
            &obs.path_template,
            &m_up,
            &op,
            self.credential_epoch,
        );
        let surface_key = op_key.surface_label();
        let is_authenticated = !is_synthetic_role(&obs.role);

        // 1. Cross-role `2xx` non-deny data/mutation leak (`CrossRoleBusinessLeak`).
        if self.is_obs_default_business_success(obs) && is_authenticated {
            if self
                .fixture_bag
                .anonymous_public_callsites
                .contains(&obs.path_template)
            {
                return None;
            }
            let wire_bucket = self.method_wire_index.get(&(
                norm_origin.clone(),
                obs.path_template.clone(),
                m_up.clone(),
            ));
            let anon_gets_same_public_2xx = wire_bucket.is_some_and(|b| {
                b.iter().any(|prior| {
                    is_synthetic_role(&prior.role)
                        && prior.path == obs.path
                        && prior.effective_operation() == op
                        && self.is_obs_default_business_success(prior)
                        && prior.body_len.abs_diff(obs.body_len) <= 4
                })
            });

            // Check (a): request path/query references an active fixture owned by a DIFFERENT role!
            let path_toks: Vec<&str> = obs
                .path
                .split(['/', '?', '&', '='])
                .filter(|s| !s.is_empty())
                .collect();
            let foreign_owner_fixture = self.fixture_bag.active_fixtures().find(|f| {
                !is_synthetic_role(&f.owner_role)
                    && !f.owner_role.eq_ignore_ascii_case(&obs.role)
                    && path_toks.iter().any(|tok| *tok == f.id_value)
            });

            // Check (b): another authenticated role already succeeded (`2xx`) on the exact same
            // object-bearing path, write mutation, or privileged sub-operation.
            let op_lc = op.to_ascii_lowercase();
            let is_self_scoped_op = op_lc == "gql:me"
                || op_lc.starts_with("gql:my")
                || op_lc == "act:me"
                || op_lc.starts_with("act:my");
            let is_sensitive_shared_surface = obs.path != obs.path_template
                || matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                || (op != EndpointObservation::DEFAULT_OPERATION && !is_self_scoped_op);
            let prior_other_role_2xx = is_sensitive_shared_surface
                && !anon_gets_same_public_2xx
                && wire_bucket.is_some_and(|b| {
                    b.iter().any(|prior| {
                        !is_synthetic_role(&prior.role)
                            && !prior.role.eq_ignore_ascii_case(&obs.role)
                            && prior.path == obs.path
                            && prior.effective_operation() == op
                            && self.is_obs_default_business_success(prior)
                    })
                });

            if let Some(fx) = foreign_owner_fixture {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let lead_id = format!(
                    "lead-bola-{}-r{}",
                    &blake3::hash(format!("{surface_key}:{}:{}", obs.role, fx.id_value).as_bytes())
                        .to_hex()
                        .as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::CrossRoleBusinessLeak,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Role '{}' received 2xx ({}B) accessing {} fixture '{}' owned by '{}'",
                        obs.role, obs.body_len, fx.entity_type, fx.id_value, fx.owner_role
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: skel,
                    root_cause_prefix: format!("{surface_key}#idor_bac"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    resolved: false,
                    recorded_at_revision: self.revision,
                });
            } else if prior_other_role_2xx {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let lead_id = format!(
                    "lead-xrole-{}-r{}",
                    &blake3::hash(format!("{surface_key}:{}:{}", obs.role, obs.path).as_bytes())
                        .to_hex()
                        .as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::CrossRoleBusinessLeak,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Cross-role 2xx ({}B) on '{}' under role '{}'",
                        obs.body_len, obs.path, obs.role
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: skel,
                    root_cause_prefix: format!("{surface_key}#idor_bac"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    resolved: false,
                    recorded_at_revision: self.revision,
                });
            }
        }

        // 2. Authenticated 5xx vs Anonymous 4xx differential (`Auth5xxVsAnon4xx`).
        if !self.is_origin_degraded(&norm_origin) {
            let wire_bucket = self.method_wire_index.get(&(
                norm_origin.clone(),
                obs.path_template.clone(),
                m_up.clone(),
            ));
            if is_authenticated
                && (500..600).contains(&status)
                && obs.signal != EndpointSignal::Soft500
                && !self.is_obs_origin_fault(obs)
                && wire_bucket.is_some_and(|b| {
                    b.iter().any(|prior| {
                        is_synthetic_role(&prior.role)
                            && prior.effective_operation() == op
                            && prior.status.is_some_and(|st| (400..500).contains(&st))
                    })
                })
            {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let lead_id = format!(
                    "lead-auth5xx-{}-r{}",
                    &blake3::hash(surface_key.as_bytes()).to_hex().as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::Auth5xxVsAnon4xx,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Authenticated role '{}' triggered HTTP {status} while anonymous requests returned 4xx on {surface_key}",
                        obs.role
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: skel,
                    root_cause_prefix: format!("{surface_key}#auth_5xx"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    resolved: false,
                    recorded_at_revision: self.revision,
                });
            } else if !is_authenticated
                && (400..500).contains(&status)
                && let Some(auth_5xx_obs) = wire_bucket.and_then(|b| {
                    b.iter().find(|prior| {
                        !is_synthetic_role(&prior.role)
                            && prior.effective_operation() == op
                            && prior.status.is_some_and(|st| (500..600).contains(&st))
                            && prior.signal != EndpointSignal::Soft500
                            && !self.is_obs_origin_fault(prior)
                    })
                })
            {
                let mut evidence = BTreeSet::new();
                if let Some(ref h) = auth_5xx_obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                if let Some(ref h) = obs.artifact_hash {
                    evidence.insert(h.clone());
                }
                let auth_skel = Self::default_obs_skeleton_hash(auth_5xx_obs);
                let lead_id = format!(
                    "lead-auth5xx-{}-r{}",
                    &blake3::hash(surface_key.as_bytes()).to_hex().as_str()[..10],
                    self.revision
                );
                return Some(AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::Auth5xxVsAnon4xx,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "Authenticated role '{}' triggered HTTP {} while anonymous request returned HTTP {status} on {surface_key}",
                        auth_5xx_obs.role,
                        auth_5xx_obs.status.unwrap_or(500)
                    ),
                    setup_chain: Vec::new(),
                    active_role: Some(auth_5xx_obs.role.clone()),
                    evidence_artifact_hashes: evidence,
                    response_skeleton_hash: auth_skel,
                    root_cause_prefix: format!("{surface_key}#auth_5xx"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    resolved: false,
                    recorded_at_revision: self.revision,
                });
            }
        }

        None
    }

    /// Detect and insert (deduplicated by `(response_skeleton_hash, root_cause_prefix)`) a wire anomaly lead.
    pub fn evaluate_and_record_wire_anomaly(
        &mut self,
        obs: &EndpointObservation,
        response_skeleton_hash: Option<&str>,
    ) -> Option<AnomalyLead> {
        let lead = self.detect_wire_anomaly_lead(obs, response_skeleton_hash)?;
        if self.upsert_anomaly_lead(lead.clone(), self.revision) {
            Some(lead)
        } else {
            None
        }
    }

    /// JIT Frontier Information-Directed Sampling (`IDS_Score`, Blueprint §3.1.4):
    ///
    /// Incorporates:
    /// - `\omega_{goal}`: active Operator/Lead (`2.5x`) or Strategist campaign (`1.5x`) goal boost;
    /// - `\omega_{unlock} = 1.0 + ln(1 + blocked_count)`: capability unlock multiplier;
    /// - `\rho_{real}`: real-handler reliability factor (**NEVER penalizing `401/403` outer walls!**,
    ///   boosting `breakthrough_observed` outer-gate siblings by `2.5x`, and discounting `Soft404` / `origin_degraded`);
    /// - `n_{eff}(C_k, \alpha)`: effective evaluation count across `OuterGateEquivalenceClass` `C_k`.
    pub fn ids_frontier_score(
        &self,
        key: &FiveDimOperationKey,
        goal_id: Option<&str>,
        unlocks_capability: Option<&str>,
        has_lead_or_dataflow: bool,
        expected_cost: f64,
    ) -> f64 {
        let omega_goal = match goal_id {
            Some(gid) if self.is_operator_or_lead_goal(gid) => 2.5,
            Some(gid) if self.is_active_campaign_goal(gid) => 1.5,
            _ => 1.0,
        };

        let blocked_count = match unlocks_capability.map(str::trim).filter(|s| !s.is_empty()) {
            Some(cap) => {
                let blocked_edges_n = self
                    .blocked_edges
                    .values()
                    .filter(|e| !e.waived && capability_matches(cap, &e.required_capability))
                    .count();
                let open_gaps_n = self
                    .gaps
                    .values()
                    .filter(|g| {
                        g.status == GapStatus::Open
                            && capability_matches(cap, &g.required_capability)
                    })
                    .count();
                blocked_edges_n + open_gaps_n
            }
            None => 0,
        };
        let omega_unlock = 1.0 + ((1 + blocked_count) as f64).ln();

        let rec_opt = self.penetration_ledger.get(key);
        let cls_opt = rec_opt
            .and_then(|r| r.outer_gate_class_id.as_deref())
            .and_then(|cid| self.outer_gate_classes.get(cid));

        // \rho_{real}: NEVER penalize 401/403 outer walls! Only discount SPA Soft404 shells and
        // uniform 5xx degraded origins, while multiplying siblings of a broken outer gate.
        let mut rho_real = if is_static_asset_path(&key.path_template) {
            0.05
        } else if rec_opt.is_some_and(|r| {
            r.saw_soft_404 && r.depth <= PenetrationDepth::OuterGated && cls_opt.is_none()
        }) {
            0.15
        } else {
            1.0
        };
        if self.is_origin_degraded(&key.origin) {
            rho_real *= 0.35;
        }
        if cls_opt.is_some_and(|cls| cls.breakthrough_observed) {
            rho_real *= 2.5;
        }

        // n_eff(C_k, \alpha): accumulate defended outer-gate evaluations across equivalence class C_k.
        let own_attempts = rec_opt.map(|r| r.wire_attempts).unwrap_or(0);
        let class_defended = cls_opt
            .filter(|cls| !cls.breakthrough_observed)
            .map(|cls| cls.evaluated_defended_count)
            .unwrap_or(0);
        let n_eff = own_attempts.saturating_add(class_defended);

        let path_lc = key.path_template.to_ascii_lowercase();
        let op_lc = key.operation.to_ascii_lowercase();
        let is_tier_s = [
            "admin", "role", "wallet", "transfer", "withdraw", "refund", "pay", "order", "account",
            "token", "key", "sso", "oauth", "webhook", "upload", "import", "export", "graphql",
            "internal", "coupon", "checkout",
        ]
        .iter()
        .any(|kw| path_lc.contains(kw) || op_lc.contains(kw));
        let is_write = matches!(key.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

        let mu_impact = if rec_opt.is_some_and(|r| r.depth == PenetrationDepth::Evaluated) {
            0.05
        } else if is_tier_s {
            1.5
        } else if is_write {
            1.2
        } else {
            1.0
        };

        let total_steps = (self.executions.len() as f64).max(1.0);
        let ucb_explore = 1.414 * ((1.0 + total_steps).ln() / (1.0 + n_eff as f64)).sqrt();
        let phi_lead = if has_lead_or_dataflow { 1.25 } else { 0.0 };
        let denom = expected_cost.max(0.25);

        (omega_goal * omega_unlock * rho_real * (mu_impact + ucb_explore + phi_lead)) / denom
    }
}

struct ParsedIntentSurface {
    origin: String,
    path_template: Option<String>,
    method: Option<String>,
    operation: Option<String>,
}

fn parse_focus_network_endpoint(raw: &str) -> Option<(String, Option<u16>, Option<u16>)> {
    let trimmed = crate::projection::normalize_target_spec_atom(raw);
    if trimmed.is_empty() || trimmed.starts_with("*.") {
        return None;
    }
    if let Some(parsed) = crate::projection::parse_http_url_host_port(trimmed) {
        return Some(parsed);
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.contains(char::is_whitespace)
    {
        return None;
    }
    let host_part = trimmed.split('/').next().unwrap_or(trimmed);
    if let Some(rest) = host_part.strip_prefix('[')
        && let Some((ipv6, after)) = rest.split_once(']')
    {
        let exp_port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p > 0);
        if after.is_empty() || exp_port.is_some() {
            return Some((ipv6.to_ascii_lowercase(), exp_port, exp_port));
        }
        return None;
    }
    if host_part.parse::<std::net::IpAddr>().is_ok() {
        return Some((host_part.to_ascii_lowercase(), None, None));
    }
    if let Some((h, p_str)) = host_part.rsplit_once(':')
        && !h.contains(':')
        && !h.is_empty()
        && let Ok(p) = p_str.parse::<u16>()
        && p > 0
    {
        return Some((
            h.trim_end_matches('.').to_ascii_lowercase(),
            Some(p),
            Some(p),
        ));
    }
    if !host_part.contains(':')
        && !host_part.contains('*')
        && (host_part.contains('.') || host_part.eq_ignore_ascii_case("localhost"))
    {
        return Some((
            host_part.trim_end_matches('.').to_ascii_lowercase(),
            None,
            None,
        ));
    }
    None
}

pub fn dead_end_matches_intent(fingerprint: &str, title_lc: &str, desc_lc: &str) -> bool {
    let fp_lc = fingerprint.trim().to_ascii_lowercase();
    if fp_lc.is_empty() {
        return false;
    }
    if title_lc.contains(&fp_lc) || desc_lc.contains(&fp_lc) {
        return true;
    }

    for raw_part in fp_lc.split([' ', '|', ';', ',', '?', '#', '(', ')', '[', ']', '\'', '"']) {
        let without_origin = if let Some(rest) = raw_part
            .strip_prefix("https://")
            .or_else(|| raw_part.strip_prefix("http://"))
        {
            match rest.find('/') {
                Some(idx) => &rest[idx..],
                None => continue,
            }
        } else {
            raw_part
        };
        for chunk in without_origin.split(':') {
            let trimmed_path = chunk.trim_matches('/');
            if trimmed_path.len() >= 7
                && trimmed_path.contains('/')
                && trimmed_path.split('/').all(|seg| !seg.is_empty())
                && (title_lc.contains(trimmed_path) || desc_lc.contains(trimmed_path))
            {
                return true;
            }
        }
    }

    for tok in fp_lc.split([':', '/', '-', '_', '.', ' ']) {
        if tok.len() < 6 {
            continue;
        }
        if tok.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if matches!(
            tok,
            "users"
                | "orders"
                | "admin"
                | "login"
                | "logout"
                | "signin"
                | "signup"
                | "account"
                | "accounts"
                | "profile"
                | "profiles"
                | "config"
                | "status"
                | "health"
                | "public"
                | "common"
                | "search"
                | "export"
                | "import"
                | "upload"
                | "probed"
                | "filtered"
                | "timeout"
                | "intent"
                | "graphql"
                | "tenant"
                | "tenants"
                | "member"
                | "members"
                | "system"
                | "portal"
                | "service"
                | "gateway"
        ) {
            continue;
        }
        if title_lc.contains(tok) || desc_lc.contains(tok) {
            return true;
        }
    }
    false
}

fn clip_utf8_state(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}
