//! Unified parameterized two-phase bounded loop engine (`#101` Slice 2).
//!
//! Consolidates streaming idle-chunk watchdogs, VIP priority lanes, RAII worker lease
//! heartbeats, token escalation policies, and the `TurnRunner` execution state machine
//! shared across `Lead`, `Worker`, `Strategist`, `Curator`, and `BlindJudge`.

pub mod lease;
pub mod policy;
pub mod runner;
pub mod watchdog;

pub use lease::{
    IntentLeaseGuard, WORKER_INTENT_LEASE_MS, WORKER_LEASE_RENEW_INTERVAL_SECS,
    WorkerCleanupOnAbort,
};
pub use policy::{
    EmptyRetryPrompt, LoopOutcome, LoopPhase, MAX_CASE_PORTFOLIO_TOKENS, ModelRoute,
    OperationalGate, PORTFOLIO_SLICE_EXTENSION_TOKENS, PORTFOLIO_SLICE_EXTENSION_TURNS, PhaseSpec,
    PhaseStopReason, PortfolioBudgetController, PriorityLane, RateLimitRetryPolicy, SettlementSpec,
    SliceExtensionGrant, TokenEscalationPolicy, ToolChoicePolicy,
};
pub use runner::{
    AfterBatchAction, AfterToolAction, BeforeTurnContext, BeforeTurnFlow, CompactionSnapshot,
    NoToolCallsDecision, SingleShotSpec, TurnHooks, TurnRunner, TurnRunnerConfig, TurnToolContext,
    UNTRUSTED_TARGET_DATA_MARKER, spotlight_and_fold_tool_output, spotlight_untrusted_tool_output,
};
pub use watchdog::{
    BACKOFF_SLEEP_TOTAL_CAP_SECS, BLIND_JUDGE_MAX_WALL_SECS, BLIND_JUDGE_OUTER_BUDGET_SECS,
    CURATOR_FAST_FALLBACK_MAX_WALL_SECS, CURATOR_MAX_WALL_SECS, DEFAULT_PRE_FIRST_DELTA_TTFT_SECS,
    GLOBAL_VIP_INFLIGHT, IDLE_CHUNK_TIMEOUT_SECS, InFlightGuard, LEAD_MAX_WALL_SECS,
    LEAD_SETTLEMENT_MAX_WALL_SECS, LLM_QUEUE_WAIT_TIMEOUT_MARKER, QUEUE_WAIT_TOTAL_CAP_SECS,
    STRATEGIST_MAX_WALL_SECS, VipInflightGuard, WORKER_MAX_WALL_SECS,
    complete_streaming_with_idle_watchdog, complete_streaming_with_idle_watchdog_tracked,
    configured_ttft_timeout_secs, effective_curator_max_wall, effective_lead_max_wall,
    effective_max_wall, effective_strategist_max_wall, effective_stream_idle_timeout,
    effective_worker_max_wall, is_headless_retryable_stream, is_llm_queue_wait_timeout_error,
    notify_aborted_stream_retry, notify_llm_backoff_entered, notify_llm_permit_acquired,
    notify_llm_queue_wait_entered, yield_to_active_lead,
};

#[cfg(test)]
pub(crate) use watchdog::{
    current_test_stream_watchdog_overrides_ms, with_test_stream_watchdog_overrides_ms,
    with_test_watchdog_queue_and_backoff_caps_ms,
};
