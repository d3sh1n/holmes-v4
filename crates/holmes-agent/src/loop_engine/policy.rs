//! Parameterized policies, routing, priority lanes, and phase specifications for
//! `TurnRunner` (`#101` Slice 2).

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use holmes_kernel::CaseOperationalState;

pub use crate::provider::ToolChoicePolicy;
use crate::provider::{DeltaCallback, LlmProvider};

/// Execution phase within a bounded `TurnRunner` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopPhase {
    Active,
    Settlement,
}

/// Concurrency & priority lane governing how an actor contends for provider permits.
#[derive(Clone)]
pub enum PriorityLane {
    /// Foreground interactive / curation lane (`VipInflightGuard` + `with_vip_llm_priority`).
    VipForeground,
    /// Background lane courteously yielding while `lead_inflight > 0 || GLOBAL_VIP_INFLIGHT > 0`.
    BackgroundYielding { lead_inflight: Arc<AtomicUsize> },
    /// Direct lane without foreground guard or background yield (e.g. `BlindJudge`).
    Standard,
}

/// Provider & model routing strategy for an agent phase.
#[derive(Clone)]
pub enum ModelRoute {
    Single {
        provider: Arc<dyn LlmProvider>,
        model: String,
    },
    WithFastFallback {
        primary_provider: Arc<dyn LlmProvider>,
        primary_model: String,
        fallback_provider: Arc<dyn LlmProvider>,
        fallback_model: String,
        fallback_max_wall: Duration,
    },
}

impl ModelRoute {
    pub fn primary_model(&self) -> &str {
        match self {
            Self::Single { model, .. } => model,
            Self::WithFastFallback { primary_model, .. } => primary_model,
        }
    }
}

/// How `TurnRunner` reacts to `CaseOperationalState` (`Active` / `Paused` / `Stopped`) before each turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationalGate {
    /// Swarm Worker: sleep cleanly while `Paused` (keeping lease alive), exit if `Stopped`.
    WaitWhilePaused,
    /// Auto-Lead & Auto-Curator: exit phase immediately whenever `operational_state != Active`.
    RequireActive,
    /// Explicit Operator-initiated Lead invocation (`S5.H-A` `A4`): continues across `Active <-> Paused`
    /// (with target I/O blocked at `RuntimeBroker`), exits only when `Stopped`.
    ActiveOrPaused,
    /// Manual Curator, Strategist 2-turn commit burst, BlindJudge: only `cancel_rx` applies.
    IgnoreState,
}

/// `[SYSTEM]` recovery prompt injected when an LLM turn produces empty text and zero tool calls.
#[derive(Clone, Debug)]
pub enum EmptyRetryPrompt {
    Static(&'static str),
    ReasoningAware {
        when_reasoning_exhausted: &'static str,
        when_generic_empty: &'static str,
    },
}

impl EmptyRetryPrompt {
    pub fn resolve(&self, reasoning_exhausted: bool) -> &'static str {
        match self {
            Self::Static(s) => s,
            Self::ReasoningAware {
                when_reasoning_exhausted,
                when_generic_empty,
            } => {
                if reasoning_exhausted {
                    when_reasoning_exhausted
                } else {
                    when_generic_empty
                }
            }
        }
    }
}

/// Per-phase output token budget & empty-response / `reasoning_exhausted` escalation policy.
#[derive(Clone, Debug)]
pub struct TokenEscalationPolicy {
    pub initial_max_tokens: u32,
    pub escalated_max_tokens: u32,
    pub max_empty_retries: usize,
    pub retry_prompt: EmptyRetryPrompt,
}

impl TokenEscalationPolicy {
    pub const fn worker_active() -> Self {
        Self {
            initial_max_tokens: 16_384,
            escalated_max_tokens: 32_768,
            max_empty_retries: 2,
            retry_prompt: EmptyRetryPrompt::ReasoningAware {
                when_reasoning_exhausted: "[SYSTEM] Your previous response exhausted its output/reasoning budget without emitting an action. Keep internal reasoning brief (<= 500 words) and emit your concrete tool call or concise summary immediately.",
                when_generic_empty: "[SYSTEM] Your previous response was empty (reasoning budget likely exhausted). Keep internal reasoning brief (<= 500 words) and emit your concrete tool call or concise summary immediately.",
            },
        }
    }

    pub const fn worker_settlement() -> Self {
        Self {
            initial_max_tokens: 16_384,
            escalated_max_tokens: 24_576,
            max_empty_retries: 1,
            retry_prompt: EmptyRetryPrompt::Static(
                "[SYSTEM] Your settlement response was empty (reasoning budget exhausted). Keep internal reasoning brief (<= 500 words) and emit your concrete settlement tool calls (`propose_finding` / `fs_write`) or 1-sentence checkpoint summary immediately.",
            ),
        }
    }

    pub const fn strategist() -> Self {
        Self {
            initial_max_tokens: 16_384,
            escalated_max_tokens: 24_576,
            max_empty_retries: 1,
            retry_prompt: EmptyRetryPrompt::Static(
                "[SYSTEM] Your previous planning response was empty (internal reasoning budget exhausted). Keep internal reasoning brief (<= 500 words) and emit your concrete planning tool calls or 1-sentence status immediately.",
            ),
        }
    }

    pub const fn curator() -> Self {
        Self {
            initial_max_tokens: 16_384,
            escalated_max_tokens: 24_576,
            max_empty_retries: 1,
            retry_prompt: EmptyRetryPrompt::Static(
                "[CURATOR COMMIT RETRY] 上一轮因内部思考过长耗尽预算而未返回工具调用。请保持内部思考简短（<= 300 字），立即直接调用 `curate_findings` 提交本批去重合并与中文精修补丁。",
            ),
        }
    }

    pub const fn lead_active() -> Self {
        Self {
            initial_max_tokens: 16_384,
            escalated_max_tokens: 16_384,
            max_empty_retries: 2,
            retry_prompt: EmptyRetryPrompt::Static(
                "[SYSTEM] Your previous response produced empty content and no tool calls (reasoning token budget likely exhausted). Emit a concrete tool call or concise conclusion directly.",
            ),
        }
    }

    pub const fn lead_settlement() -> Self {
        Self {
            initial_max_tokens: 8_192,
            escalated_max_tokens: 8_192,
            max_empty_retries: 0,
            retry_prompt: EmptyRetryPrompt::Static(""),
        }
    }

    pub const fn blind_judge() -> Self {
        Self {
            initial_max_tokens: 600,
            escalated_max_tokens: 600,
            max_empty_retries: 0,
            retry_prompt: EmptyRetryPrompt::Static(""),
        }
    }
}

/// Optional rate-limit (`429` / `Too Many Requests` / `1305`) retry policy without consuming turn budget.
#[derive(Clone, Copy, Debug)]
pub struct RateLimitRetryPolicy {
    pub max_retries: usize,
    pub base_backoff_secs: u64,
}

impl RateLimitRetryPolicy {
    pub const fn lead_default() -> Self {
        Self {
            max_retries: 2,
            base_backoff_secs: 4,
        }
    }
}

/// Specification for the primary `Active` phase of `TurnRunner`.
#[derive(Clone)]
pub struct PhaseSpec {
    pub initial_turn_budget: usize,
    pub temperature: Option<f32>,
    pub token_policy: TokenEscalationPolicy,
    pub rate_limit_retry: Option<RateLimitRetryPolicy>,
    pub idle_timeout: Duration,
    pub max_wall: Duration,
    pub enable_sliding_compaction: bool,
    pub user_delta_cb: Option<DeltaCallback>,
}

/// Specification for the optional bounded `Settlement` phase of `TurnRunner`.
#[derive(Clone)]
pub struct SettlementSpec {
    pub turn_budget: usize,
    pub temperature: Option<f32>,
    pub token_policy: TokenEscalationPolicy,
    pub idle_timeout: Duration,
    pub max_wall: Duration,
    pub trace_phase_label: Option<&'static str>,
}

/// Reason a single phase (`Active` or `Settlement`) exited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PhaseStopReason {
    /// Model emitted a non-empty final reply with zero tool calls.
    CompletedNoTools,
    /// Hook requested clean early completion after a tool batch (e.g. Curator fast-path or Worker `complete_intent`).
    FinishedByBatchHook,
    /// Hook aborted probing mid-batch to transition into settlement (e.g. Worker `StallGuard`).
    StoppedEarlyByToolHook,
    /// Hook aborted phase before starting the next turn (e.g. Worker operator mid-run ban).
    AbortedByBeforeTurnHook,
    /// Reached `turn_budget` while still calling tools (or commit continuation).
    BudgetExhausted,
    /// Exhausted `max_empty_retries` consecutive empty / reasoning-exhausted responses.
    EmptyRetriesExhausted,
    /// Unrecovered LLM / watchdog error.
    LlmError(String),
    /// Mission cancellation signal (`cancel_rx`) fired.
    Cancelled,
    /// Worker lease was lost externally.
    LeaseLost,
    /// Case `operational_state` transitioned away from `Active` (`Paused` or `Stopped`).
    OperationalNotActive(CaseOperationalState),
}

/// Outcome returned by `TurnRunner::run(...)` across `ActivePhase -> optional SettlementPhase`.
#[derive(Clone, Debug)]
pub struct LoopOutcome {
    pub active_stop: PhaseStopReason,
    pub active_turns_completed: usize,
    pub final_active_turn_budget: usize,
    pub settlement_ran: bool,
    pub settlement_stop: Option<PhaseStopReason>,
    pub settlement_turns_completed: usize,
}
