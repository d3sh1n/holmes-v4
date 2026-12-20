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
            initial_max_tokens: 2_048,
            escalated_max_tokens: 4_096,
            max_empty_retries: 1,
            retry_prompt: EmptyRetryPrompt::Static(
                "[BLIND JUDGE RETRY] Previous response exhausted reasoning or emitted incomplete JSON. Keep internal reasoning brief (<= 150 words) and output ONLY the final JSON verdict object immediately.",
            ),
        }
    }

    pub const fn spec_repair() -> Self {
        Self {
            initial_max_tokens: 8_192,
            escalated_max_tokens: 16_384,
            max_empty_retries: 1,
            retry_prompt: EmptyRetryPrompt::Static(
                "[SPEC-REPAIR RETRY] Keep internal reasoning under 120 words and immediately call `curate_findings` patching `finding_id` plus `verification`, downward `severity_candidate`, narrowed `claim`, or `archive_reason`.",
            ),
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
    pub token_budget: Option<u64>,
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

pub const PORTFOLIO_SLICE_EXTENSION_TURNS: usize = 4;
pub const PORTFOLIO_SLICE_EXTENSION_TOKENS: u64 = 32_000;
pub const MAX_CASE_PORTFOLIO_TOKENS: u64 = 2_000_000;

/// In-place slice budget extension granted by [`PortfolioBudgetController`] at a slice boundary (`v4.5` Wave 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SliceExtensionGrant {
    pub extra_turns: usize,
    pub extra_tokens: u64,
    pub slice_delta_y: u32,
}

/// Wire-grounded per-Attempt marginal cognitive yield & slice extension controller
/// (`v4.5` Wave 3 `Review §4.8 & §8.5`).
///
/// Tracks strictly ledger/wire-grounded cognitive yield (`delta_Y`: new Findings, verified
/// Primitives / bridged Gaps, evidence-backed Hypothesis shifts, non-Untested
/// `WorkflowTransitionCoverageEntry` updates, or new 5-D endpoint wire skeletons — never
/// unverified LLM self-reports), granting `+4` turns / `+32,000` tokens in-place at slice
/// boundaries up to `max_turn_cap` and `max_case_tokens = 2_000_000` while zero non-idempotent
/// denied/hazard thresholds have tripped.
#[derive(Clone, Debug)]
pub struct PortfolioBudgetController {
    pub max_turn_cap: usize,
    pub max_case_tokens: u64,
    pub slice_delta_y: u32,
    pub total_delta_y: u32,
    pub extensions_granted: u32,
    pub non_idempotent_hazard_tripped: bool,
}

impl PortfolioBudgetController {
    pub const fn new(max_turn_cap: usize) -> Self {
        Self {
            max_turn_cap,
            max_case_tokens: MAX_CASE_PORTFOLIO_TOKENS,
            slice_delta_y: 0,
            total_delta_y: 0,
            extensions_granted: 0,
            non_idempotent_hazard_tripped: false,
        }
    }

    pub fn with_max_case_tokens(mut self, max_case_tokens: u64) -> Self {
        self.max_case_tokens = max_case_tokens;
        self
    }

    pub fn record_wire_yield(&mut self, delta: u32) {
        if delta > 0 {
            self.slice_delta_y = self.slice_delta_y.saturating_add(delta);
            self.total_delta_y = self.total_delta_y.saturating_add(delta);
        }
    }

    pub fn trip_hazard(&mut self) {
        self.non_idempotent_hazard_tripped = true;
    }

    /// Evaluate whether the current active slice qualifies for an in-place `+4` turn / `+32,000`
    /// token extension at a slice boundary (`turn_index >= current_turn_budget` or token ceiling).
    pub fn evaluate_slice_boundary(
        &mut self,
        current_turn_budget: usize,
        case_tokens_used: u64,
    ) -> Option<SliceExtensionGrant> {
        if self.non_idempotent_hazard_tripped || self.slice_delta_y == 0 {
            return None;
        }
        if current_turn_budget >= self.max_turn_cap {
            return None;
        }
        if case_tokens_used.saturating_add(PORTFOLIO_SLICE_EXTENSION_TOKENS) > self.max_case_tokens
        {
            return None;
        }
        let extra_turns =
            PORTFOLIO_SLICE_EXTENSION_TURNS.min(self.max_turn_cap - current_turn_budget);
        if extra_turns == 0 {
            return None;
        }
        let dy = self.slice_delta_y;
        self.slice_delta_y = 0;
        self.extensions_granted = self.extensions_granted.saturating_add(1);
        Some(SliceExtensionGrant {
            extra_turns,
            extra_tokens: PORTFOLIO_SLICE_EXTENSION_TOKENS,
            slice_delta_y: dy,
        })
    }
}
