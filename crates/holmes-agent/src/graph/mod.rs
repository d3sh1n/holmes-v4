//! Declarative Event-Driven Execution Graph (`GraphReactor` + `E0..E8` Triggers + `GraphCursors`) (`#101` Slice 3..6, `#105`).

pub mod cursors;
pub mod nodes;
pub mod reactor;
pub mod triggers;

#[cfg(test)]
mod tests;

pub use cursors::{
    CuratorWatermark, GraphCursors, compute_lead_signatures, load_curator_watermark,
    load_graph_cursors, load_or_init_graph_cursors, save_curator_progress, save_curator_watermark,
    save_graph_cursors,
};
pub use nodes::{
    CuratorJobStatus, CuratorRunSummary, LlmSemanticTruthJudge, RESUME_SIGNAL_TOKEN,
    ensure_origin_baseline_intents, get_curator_status, record_lead_reply_with_sitrep,
    record_system_reply, run_curator_pass, run_curator_pass_tracked, try_claim_curator_job,
};
#[cfg(test)]
pub(crate) use nodes::{run_curator_pass_internal, run_tier0_seed, run_tier0_seed_with_options};
pub use reactor::{GraphCommand, GraphReactor, GraphReactorInit, LaunchedGraphMission};
pub use triggers::{
    CompletionGateDecision, LEAD_AUTO_WAKEUP_COOLDOWN, LeadWakeupDecision,
    MAX_AUTO_CURATOR_RUNS_PER_MISSION, MAX_AUTO_REPAIRS_PER_FINDING, MAX_CONCURRENT_VERIFIERS,
    StrategistDecision, TopologyInflight, UrgentCuratorPlan, UrgentCuratorTargets, VerifierTarget,
    check_autonomous_lead_wakeup, collect_urgent_micro_curator_targets,
    evaluate_e0_origin_baseline_seed, evaluate_e0_origin_baseline_seed_with_options,
    evaluate_e1_lead_checkpoint_wakeup, evaluate_e2_worker_intent_claim,
    evaluate_e3_pending_verification, evaluate_e4_urgent_micro_curator,
    evaluate_e5_strategist_schedule, evaluate_e5_strategist_wakeup, evaluate_e6_drain_auto_curator,
    evaluate_e7_estate_delta_project, evaluate_e8_completion_gate,
    evaluate_e8_completion_gate_with_options, finding_has_urgent_needs_repair_with_hint,
    has_actionable_breakthrough, is_information_scarcity_pivot_ready,
    max_case_finding_or_instance_rev, should_suppress_strategist_wakeup,
    should_trigger_auto_curator, total_finding_verification_receipts,
};
