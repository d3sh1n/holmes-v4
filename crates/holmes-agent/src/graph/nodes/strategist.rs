//! Single-pass `StrategistNode` (`#101` Slice 3).

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use async_trait::async_trait;
use holmes_kernel::{ActorRole, CaseState};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use tokio::sync::watch;

use crate::context::{
    CompiledStrategistContext, ContextCompiler, active_primitive_count, operator_chat_cursor,
    strategist_cognitive_signature,
};
use crate::engine::{AblationSwitches, MissionConfig};
use crate::loop_engine::{
    InFlightGuard, LoopPhase, ModelRoute, NoToolCallsDecision, OperationalGate, PhaseSpec,
    PriorityLane, TokenEscalationPolicy, TurnHooks, TurnRunner, TurnRunnerConfig, TurnToolContext,
    effective_strategist_max_wall, effective_stream_idle_timeout,
};
use crate::provider::{LlmMessage, LlmResponse, ToolCall, ToolDefinition};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use crate::trace::{TraceRecorder, UsageTracker, preview_chars};

pub struct StrategistRunOutcome {
    pub call_succeeded: bool,
    pub last_err: Option<String>,
    pub post_rev: u64,
    pub post_prim_count: usize,
    pub post_op_msgs: usize,
    pub post_cog_sig: u64,
    pub post_recon_len: usize,
}

struct StrategistTurnHooks {
    broker: RuntimeBroker,
    executor: ToolExecutor,
    ctx: ToolContext,
    ablation: AblationSwitches,
    fallback_state: Arc<CaseState>,
    emitted_graph_mutation: bool,
    commit_prompt_pushed: bool,
    call_succeeded: bool,
    last_err: Option<String>,
}

#[async_trait]
impl TurnHooks for StrategistTurnHooks {
    async fn prepare_turn_tools(
        &mut self,
        tctx: TurnToolContext,
        messages: &mut Vec<LlmMessage>,
    ) -> Vec<ToolDefinition> {
        let cur_tools_state = self
            .broker
            .store()
            .read_arc()
            .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
        let mut turn_tools =
            self.executor
                .definitions_for_context(&self.ctx, &cur_tools_state, self.ablation);
        if tctx.turn_index >= 1 {
            turn_tools.retain(|t| t.name != "fs_read");
            if !self.emitted_graph_mutation && !self.commit_prompt_pushed {
                self.commit_prompt_pushed = true;
                messages.push(LlmMessage::User {
                    content: "[PLANNING COMMIT TURN — ZERO PROSE, READ TOOLS DISABLED] Immediately emit 1..=3 concise `upsert_intent` / `upsert_gap` / `upsert_goal` tool calls now (description <= 480 chars each), or output a 1-sentence status if zero changes are needed.".into(),
                });
            }
        }
        turn_tools
    }

    fn on_llm_success(
        &mut self,
        _phase: LoopPhase,
        _turn_index: usize,
        _resp: &LlmResponse,
        _used_model: &str,
    ) {
        self.call_succeeded = true;
    }

    fn on_llm_error(&mut self, _phase: LoopPhase, _turn_index: usize, err: &str) {
        self.last_err = Some(err.to_string());
    }

    fn on_no_tool_calls(
        &mut self,
        _phase: LoopPhase,
        turn_index: usize,
        resp: &LlmResponse,
        messages: &mut Vec<LlmMessage>,
    ) -> NoToolCallsDecision {
        if turn_index == 0 && (resp.usage.output_tokens >= 6000 || resp.reasoning_exhausted) {
            if !resp.text.trim().is_empty() {
                messages.push(LlmMessage::Assistant {
                    text: preview_chars(resp.text.trim(), 600),
                    tool_calls: Vec::new(),
                });
            }
            return NoToolCallsDecision::ContinueNextTurn;
        }
        NoToolCallsDecision::FinishPhase
    }

    async fn execute_tool(&mut self, _phase: LoopPhase, tc: &ToolCall) -> ToolExecutionOutput {
        if tc.name != "fs_read" {
            self.emitted_graph_mutation = true;
        }
        self.executor
            .execute(&self.ctx, &tc.name, tc.arguments.clone())
            .await
    }
}

/// Execute ONE 2-turn Async Strategist planning synthesis pass inside `GraphReactor`'s `JoinSet`.
pub async fn execute_strategist_invocation(
    executor: ToolExecutor,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    pre_acquired_inflight: bool,
) -> StrategistRunOutcome {
    let _strat_guard = if pre_acquired_inflight {
        InFlightGuard::from_acquired(strategist_inflight)
    } else {
        InFlightGuard::acquire(&strategist_inflight)
    };
    let broker = executor.broker().clone();
    let state = broker.store().read_arc().unwrap_or_default();
    let cur_recon_len = broker
        .fs_read("RECON_STATE.md", None, None)
        .map(|s| s.len())
        .unwrap_or(0);

    let ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
    };
    let strat_trace = TraceRecorder::new(broker.clone(), "strategist", ctx.actor_id.clone());

    let _ = executor.mcp().all_tools().await;
    let _ = broker.events().send(RuntimeEvent::AgentProgress {
        case_id: state.case_id.clone(),
        actor: ActorRole::Strategist,
        actor_id: ctx.actor_id.clone(),
        phase: format!("strategist_r{}", state.revision),
        detail: format!(
            "synthesizing {} primitives, {} gaps",
            state.primitives.len(),
            state.gaps.len()
        ),
    });

    let CompiledStrategistContext {
        system: strategist_system,
        initial_messages: mut strat_messages,
    } = ContextCompiler::compile_strategist_turn(
        &state,
        &broker,
        config.ablation,
        config.system_prompt_appendix.as_deref(),
    );
    let strat_max_out = executor
        .effective_tuning()
        .resolve_for_model(&config.models.strong_model)
        .max_tool_output_chars;

    let mut hooks = StrategistTurnHooks {
        broker: broker.clone(),
        executor,
        ctx: ctx.clone(),
        ablation: config.ablation,
        fallback_state: Arc::clone(&state),
        emitted_graph_mutation: false,
        commit_prompt_pushed: false,
        call_succeeded: false,
        last_err: None,
    };
    let runner_cfg = TurnRunnerConfig {
        broker: broker.clone(),
        usage: Some(usage),
        actor_role: ActorRole::Strategist,
        actor_id: ctx.actor_id,
        system: strategist_system,
        priority_lane: PriorityLane::BackgroundYielding { lead_inflight },
        model_route: ModelRoute::Single {
            provider: Arc::clone(&config.models.strong_provider),
            model: config.models.strong_model,
        },
        operational_gate: OperationalGate::IgnoreState,
        trace: strat_trace,
        fallback_trace: None,
        lease_lost: None,
        max_tool_output_chars: strat_max_out,
        batch_cancel_error_json: "{\"error\":\"mission stopped before tool execution\"}",
        active_phase: PhaseSpec {
            initial_turn_budget: 2,
            temperature: Some(0.2),
            token_policy: TokenEscalationPolicy::strategist(),
            rate_limit_retry: None,
            idle_timeout: effective_stream_idle_timeout(),
            max_wall: effective_strategist_max_wall(),
            enable_sliding_compaction: false,
            user_delta_cb: None,
        },
        settlement_phase: None,
    };

    let _ = TurnRunner::run(runner_cfg, &mut strat_messages, &mut cancel_rx, &mut hooks).await;
    let post_state = broker.store().read_arc().unwrap_or(state);
    let post_recon_len = broker
        .fs_read("RECON_STATE.md", None, None)
        .map(|s| s.len())
        .unwrap_or(cur_recon_len);

    StrategistRunOutcome {
        call_succeeded: hooks.call_succeeded,
        last_err: hooks.last_err,
        post_rev: post_state.revision,
        post_prim_count: active_primitive_count(&post_state),
        post_op_msgs: operator_chat_cursor(&post_state),
        post_cog_sig: strategist_cognitive_signature(&post_state),
        post_recon_len,
    }
}
