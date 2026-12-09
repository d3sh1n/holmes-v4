//! Graph execution nodes (`Tier0`, `Lead`, `Worker`, `Strategist`, `Curator`, `Verifier`) (`#101`).

pub mod curator;
pub mod lead;
pub mod strategist;
pub mod tier0;
pub mod verifier;
pub mod worker;

#[cfg(test)]
pub(crate) use curator::run_curator_pass_internal;
pub use curator::{
    CuratorJobStatus, CuratorRunSummary, get_curator_status, run_curator_pass,
    run_curator_pass_tracked, try_claim_curator_job,
};
pub(crate) use curator::{abort_claimed_curator_job, run_curator_pass_scoped};
pub use lead::{
    LeadRunOutcome, LeadSession, RESUME_SIGNAL_TOKEN, execute_lead_invocation,
    record_lead_reply_with_sitrep, record_system_reply,
};
pub use strategist::{
    StrategistRunOutcome, execute_strategist_invocation,
    execute_strategist_invocation_with_options, execute_strategist_milestone_invocation,
};
pub use tier0::ensure_origin_baseline_intents;
#[allow(unused_imports)]
pub(crate) use tier0::{
    clear_stale_sticky_affinities, ensure_directed_origin_baseline_intents, now_ms,
    reopen_claimed_intents_for_workers, run_tier0_seed, run_tier0_seed_with_options,
};
pub use verifier::{LlmSemanticTruthJudge, execute_verifier_node};
pub use worker::{WorkerAttemptOutcome, execute_worker_attempt};
