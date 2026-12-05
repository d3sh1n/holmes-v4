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
    EmptyRetryPrompt, LoopOutcome, LoopPhase, ModelRoute, OperationalGate, PhaseSpec,
    PhaseStopReason, PriorityLane, RateLimitRetryPolicy, SettlementSpec, TokenEscalationPolicy,
    ToolChoicePolicy,
};
pub use runner::{
    AfterBatchAction, AfterToolAction, BeforeTurnContext, BeforeTurnFlow, CompactionSnapshot,
    NoToolCallsDecision, SingleShotSpec, TurnHooks, TurnRunner, TurnRunnerConfig, TurnToolContext,
    spotlight_untrusted_tool_output,
};
pub use watchdog::{
    BLIND_JUDGE_MAX_WALL_SECS, CURATOR_FAST_FALLBACK_MAX_WALL_SECS, CURATOR_MAX_WALL_SECS,
    GLOBAL_VIP_INFLIGHT, IDLE_CHUNK_TIMEOUT_SECS, InFlightGuard, LEAD_MAX_WALL_SECS,
    LEAD_SETTLEMENT_MAX_WALL_SECS, STRATEGIST_MAX_WALL_SECS, VipInflightGuard,
    WORKER_MAX_WALL_SECS, complete_streaming_with_idle_watchdog, effective_curator_max_wall,
    effective_lead_max_wall, effective_max_wall, effective_strategist_max_wall,
    effective_stream_idle_timeout, effective_worker_max_wall, yield_to_active_lead,
};

#[cfg(test)]
pub(crate) use watchdog::{
    current_test_stream_watchdog_overrides_ms, set_test_stream_watchdog_overrides_ms,
    with_test_stream_watchdog_overrides_ms,
};
