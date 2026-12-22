//! Graph execution nodes (`Tier0`, `Lead`, `Worker`, `Strategist`, `Curator`, `Verifier`) (`#101`).

pub mod curator;
pub mod lead;
pub mod operator_action_verifier;
pub mod spec_repair;
pub mod strategist;
pub mod tier0;
pub mod verifier;
pub mod worker;

#[cfg(test)]
pub(crate) use curator::run_curator_pass_internal;
pub use curator::{
    CuratorJobStatus, CuratorPassMode, CuratorRunSummary, get_curator_status,
    get_spec_repair_status, run_curator_pass, run_curator_pass_tracked, try_claim_curator_job,
    try_claim_spec_repair_job,
};
pub(crate) use curator::{
    abort_claimed_curator_job, abort_claimed_spec_repair_job, run_curator_pass_scoped_with_mode,
};
pub use lead::{
    LeadRunOutcome, LeadSession, RESUME_SIGNAL_TOKEN, SharedLeadRx, UncommittedLeadChat,
    execute_lead_invocation, execute_lead_invocation_tracked, record_lead_reply_with_sitrep,
    record_system_reply,
};
pub(crate) use spec_repair::run_spec_repair_pass;
pub use strategist::{
    StrategistRunOutcome, execute_strategist_invocation,
    execute_strategist_invocation_with_options, execute_strategist_milestone_invocation,
};
#[allow(unused_imports)]
pub(crate) use tier0::{
    clear_stale_sticky_affinities, ensure_directed_epoch_surface_recon_intents,
    ensure_directed_origin_baseline_intents, now_ms, reopen_claimed_intents_for_workers,
    run_tier0_seed, run_tier0_seed_with_options,
};
pub use tier0::{ensure_epoch_surface_recon_intents, ensure_origin_baseline_intents};
pub use verifier::{
    LlmSemanticTruthJudge, collect_ready_oob_wakeup_finding_ids, execute_verifier_node,
    is_oob_finding_wakeup_ready, run_standalone_oob_verification,
};
pub use operator_action_verifier::verify_operator_action_once;
pub use worker::{WorkerAttemptOutcome, execute_worker_attempt};
