//! Pure declarative `E0..E8` edge trigger predicates for `GraphReactor` (`#101` Slice 3 & Slice 6, `#105`).
//!
//! Zero LLM calls, zero I/O, deterministic functions over `&CaseState`, `&TopologyInflight`,
//! and `&GraphCursors`.

mod architect;
mod completion_triage;
mod seed_lead;
pub(crate) mod verify_curate;
mod worker_claim;

pub use architect::{
    MAX_E75_CHAIN_INTENTS_PER_CASE, MAX_E75_MECH_INTENTS_PER_CASE, PlannerCapacitySnapshot,
    collect_recon_fanout_triggers, compute_planner_capacity_snapshot,
    detect_active_architect_milestone, evaluate_e5_strategist_schedule,
    evaluate_e5_strategist_wakeup, evaluate_e7_estate_delta_project,
    evaluate_e7_projection_delta_sync, has_actionable_breakthrough, has_projection_sqlite_delta,
    has_semantic_estate_delta, is_architect_capability_unlock_ready,
    is_architect_capability_unlock_ready_at, is_architect_module_batch_drained,
    is_information_scarcity_pivot_ready, is_initial_phase1_recon_intent,
    is_projection_sqlite_event, is_recon_intent_settled, is_semantic_estate_event,
    plan_e75_estate_chain_synthesis, run_e75_estate_chain_synthesizer, settled_module_map_count,
    should_suppress_strategist_wakeup,
};
pub(crate) use completion_triage::infer_lead_risk_area;
pub use completion_triage::{
    evaluate_e8_completion_gate, evaluate_e8_completion_gate_with_options,
    plan_post_worker_anomaly_triage,
};
pub use seed_lead::{
    check_autonomous_lead_wakeup, evaluate_e0_origin_baseline_seed,
    evaluate_e0_origin_baseline_seed_with_options, evaluate_e1_lead_checkpoint_wakeup,
};
pub use verify_curate::{
    ACTIVE_VERIFIED_MERGE_COOLDOWN_MS, MAX_PENDING_REVIEW_RECOVERY_RETRIES,
    MAX_SPEC_REPAIR_BATCH_TARGETS, MAX_SPEC_REPAIR_CONSECUTIVE_ERRORS,
    SPEC_REPAIR_ERROR_BACKOFF_MS, UrgentCuratorTargets, VERIFIER_PENDING_REVIEW_RECOVERY_BACKOFF_MS,
    VERIFIER_TRANSPORT_CIRCUIT_BREAKER_THRESHOLD, collect_urgent_micro_curator_targets,
    collect_urgent_spec_repair_targets, consecutive_transport_inconclusive_count_for_spec,
    evaluate_e3_pending_verification, evaluate_e4_urgent_micro_curator,
    evaluate_e6_active_verified_merge_curator, evaluate_e6_drain_auto_curator,
    finding_has_urgent_needs_repair_with_hint, inconclusive_receipt_count_for_spec,
    is_transport_inconclusive_summary, max_case_finding_or_instance_rev,
    pending_review_judge_error_count_for_spec, pending_review_recoverable_for_spec,
    should_auto_archive_falsified_candidate, should_trigger_auto_curator,
    total_finding_verification_receipts, verifier_dispatch_token,
};
pub use worker_claim::{
    SESSION_LEASE_MAX_STARVATION_MS, TacticalConcurrencyLane, VoiConcurrencyCaps,
    classify_intent_concurrency_lane, compute_voi_concurrency_caps, evaluate_e2_swarm_claims,
    evaluate_e2_worker_claims, evaluate_e2_worker_intent_claim, extract_intent_lease_origins,
    has_starved_claimable_intent, is_session_mutating_intent, max_concurrent_deep_strikes,
};

use holmes_kernel::Intent;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const MAX_AUTO_CURATOR_RUNS_PER_MISSION: usize = 6;
pub const MAX_AUTO_REPAIRS_PER_FINDING: u8 = 2;
pub const MAX_CONCURRENT_VERIFIERS: usize = 4;
pub const VERIFIER_INCONCLUSIVE_RETRY_BACKOFF_MS: u64 = 250;
pub const LEAD_AUTO_WAKEUP_COOLDOWN: Duration = Duration::from_millis(1600);
pub const ESTATE_PROJECTION_DEBOUNCE: Duration = Duration::from_secs(3);
pub const MAX_AUTO_DEEP_STRIKES_PER_CASE: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchitectMilestone {
    /// Milestone 1 (`E5:recon_fanout`): Initial Phase-1 recon settled -> group discovered routes by
    /// cohesive business module into `IntentKind::ModuleMap` (`6-10` ops, `HttpCore`) and seed
    /// `2..=5` falsifiable Business Campaign `Goals`.
    ReconFanout,
    /// Milestone 2 (`E5:capability_or_internal_asset_unlock`): `credential_epoch` advanced or
    /// `fixture_bag.internal_target_candidates` grew -> synthesize `Read -> Fetch/Auth Sink` (`G7`)
    /// chains and newly unlocked authenticated `ModuleMap` intents.
    CapabilityOrInternalAssetUnlock,
    /// Milestone 3 (`E5:module_batch_drained`): All Stage-1 `ModuleMap` intents drained -> synthesize
    /// bidirectional `Write -> Render` & `Read -> Fetch` second-order `DeepStrike` chains +
    /// multi-step transaction state-machine `DeepStrike`s (`setup_chain`, `G9`) and close `Goals`.
    ModuleBatchDrained,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriageSynthesisPlan {
    pub intents_to_upsert: Vec<Intent>,
    pub blocked_edges_to_upsert: Vec<holmes_kernel::BlockedEdge>,
    pub resolved_leads: Vec<holmes_kernel::AnomalyLead>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TopologyInflight {
    pub lead_busy: bool,
    pub strategist_busy: bool,
    pub curator_busy: bool,
    pub critic_busy: bool,
    pub estate_busy: bool,
    pub busy_workers: BTreeSet<String>,
    pub active_worker_intents: BTreeMap<String, String>,
    pub active_verifiers: BTreeSet<String>,
}

impl TopologyInflight {
    pub fn all_idle(&self) -> bool {
        !self.lead_busy
            && !self.strategist_busy
            && !self.curator_busy
            && !self.critic_busy
            && self.busy_workers.is_empty()
            && self.active_verifiers.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierTarget {
    pub key: String,
    pub spec_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrgentCuratorPlan {
    pub target_ids: BTreeSet<String>,
    pub repair_triggers: Vec<(String, usize)>,
    pub triggered_origins: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeadWakeupDecision {
    WaitCooldown(Duration),
    Fire {
        prompt: String,
        next_blocked_sig: usize,
        next_breakthrough_sig: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrategistDecision {
    IdleAdvanceRev(u64),
    WaitCooldown(Duration),
    FireNow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletionGateDecision {
    /// Materialize open `AnomalyLead`s (under the `DeepStrike` quota cap & anti-storm valves)
    /// before evaluating final Case closure.
    MaterializeAnomalyLeads,
    /// Coverage audit found concrete unprobed write planes, multi-role auth diff gaps, or
    /// `needs_follow_up` 2D risk cells before allowing the Case to settle.
    SeedCoverageSweep {
        target: Option<String>,
        title: String,
        description: String,
    },
    /// Stratified `FalsificationCritic` audit over settled `Narrowed | Opaque | GateBlocked` verdicts.
    RunFalsificationCritic { intent_ids: Vec<String> },
    /// All active work, verifications, critic checks, and coverage sweeps have settled; mark Case completed.
    MarkCompleted { summary_banner: String },
    /// Queue drained with residual coverage debt, `ExplicitBlockedEdges`, `Opaque` surfaces, `GateBlocked` prerequisites, or `critic_inconclusive`.
    MarkPartialConvergence { summary_banner: String },
}
