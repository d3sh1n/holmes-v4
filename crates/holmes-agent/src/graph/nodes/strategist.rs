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
use crate::graph::triggers::{ArchitectMilestone, settled_module_map_count};
use crate::loop_engine::{
    BeforeTurnContext, BeforeTurnFlow, InFlightGuard, LoopPhase, ModelRoute, NoToolCallsDecision,
    OperationalGate, PhaseSpec, PriorityLane, TokenEscalationPolicy, TurnHooks, TurnRunner,
    TurnRunnerConfig, TurnToolContext, effective_strategist_max_wall,
    effective_stream_idle_timeout,
};
use crate::provider::{LlmMessage, LlmResponse, ToolCall, ToolChoicePolicy, ToolDefinition};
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
    pub compiled_credential_epoch: u64,
    pub compiled_internal_candidates_count: usize,
    pub compiled_settled_module_maps: usize,
    pub post_credential_epoch: u64,
    pub post_internal_candidates_count: usize,
    pub post_settled_module_maps: usize,
}

struct StrategistTurnHooks {
    broker: RuntimeBroker,
    executor: ToolExecutor,
    ctx: ToolContext,
    ablation: AblationSwitches,
    fallback_state: Arc<CaseState>,
    turn_budget: usize,
    max_ops_per_intent: usize,
    metacognitive_pivot_streak: Option<usize>,
    milestone: Option<ArchitectMilestone>,
    pivot_directive_pushed: bool,
    current_turn_index: usize,
    emitted_graph_mutation: bool,
    emitted_intent_commit: bool,
    commit_prompt_pushed: bool,
    backlog_drain_notified: bool,
    call_succeeded: bool,
    last_err: Option<String>,
    control_nonce: String,
}

#[async_trait]
impl TurnHooks for StrategistTurnHooks {
    fn on_control_nonce(&mut self, nonce: &str) {
        self.control_nonce = nonce.to_string();
    }

    async fn before_turn(
        &mut self,
        bt: &mut BeforeTurnContext,
        messages: &mut Vec<LlmMessage>,
    ) -> BeforeTurnFlow {
        if bt.phase == LoopPhase::Active && bt.turn_index == 0 && !self.pivot_directive_pushed {
            if let Some(streak) = self.metacognitive_pivot_streak {
                self.pivot_directive_pushed = true;
                if let Some(LlmMessage::User { content }) = messages.first_mut() {
                    content.push_str(&build_metacognitive_pivot_directive(
                        &self.control_nonce,
                        streak,
                    ));
                }
            } else if let Some(ms) = self.milestone {
                self.pivot_directive_pushed = true;
                if let Some(LlmMessage::User { content }) = messages.first_mut() {
                    content.push_str(&build_architect_milestone_directive(
                        &self.control_nonce,
                        ms,
                        &self.fallback_state,
                        self.max_ops_per_intent,
                    ));
                }
            }
        }
        BeforeTurnFlow::Continue
    }

    async fn initial_tools(&mut self) -> Vec<ToolDefinition> {
        let cur_tools_state = self
            .broker
            .store()
            .read_arc()
            .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
        self.executor
            .definitions_for_context(&self.ctx, &cur_tools_state, self.ablation)
    }

    async fn prepare_turn(
        &mut self,
        tctx: TurnToolContext,
        messages: &mut Vec<LlmMessage>,
    ) -> ToolChoicePolicy {
        self.current_turn_index = tctx.turn_index;
        let on_final_commit_turn = tctx.turn_index + 1 >= self.turn_budget;
        let is_pivot = self.metacognitive_pivot_streak.is_some();
        let needs_commit_nudge = if is_pivot {
            !self.emitted_intent_commit
        } else {
            !self.emitted_graph_mutation
        };
        if on_final_commit_turn && needs_commit_nudge && !self.commit_prompt_pushed {
            self.commit_prompt_pushed = true;
            let cur_state = self
                .broker
                .store()
                .read_arc()
                .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
            let cap = crate::graph::triggers::compute_planner_capacity_snapshot(&cur_state);
            let zero_addressable_open_surfaces = !cur_state.endpoints.is_empty()
                && cur_state
                    .effective_endpoint_nodes(None)
                    .iter()
                    .all(|n| !n.unprobed() && n.unprobed_methods().is_empty())
                && !cur_state
                    .risk_coverage
                    .values()
                    .any(|rc| rc.outcome == holmes_kernel::RiskCoverageOutcome::NeedsFollowUp)
                && !cur_state.deferred_directions.values().any(|d| !d.resolved);

            if cap.remaining_new_intent_slots == 0 {
                self.backlog_drain_notified = true;
                let content = format!(
                    "[HOLMES-CTRL:{}] [BACKLOG DRAIN MODE — read tools disabled; 0 new intent slots] Claimable queue is full (`open_ready={}`); ONLY reprioritize/merge/prune existing intents via `govern_existing_intent` or return a 1-sentence status with 0 new intents.",
                    self.control_nonce, cap.open_ready_count
                );
                messages.push(LlmMessage::User { content });
            } else if is_pivot {
                let content = format!(
                    "[HOLMES-CTRL:{}] [PLANNING COMMIT TURN — read tools disabled] Emit 1..=2 `escalation_tier=2` (`priority = 160`) `deep_dive` or `chain` `upsert_intent` calls testing your lateral hypotheses, or return a 1-sentence status with 0 intents if all plausible angles are exhausted.",
                    self.control_nonce
                );
                messages.push(LlmMessage::User { content });
            } else if !zero_addressable_open_surfaces {
                let max_emit = if self.milestone == Some(ArchitectMilestone::ReconFanout) {
                    8
                } else {
                    3
                }
                .min(cap.remaining_new_intent_slots.max(1));
                let content = format!(
                    "[HOLMES-CTRL:{}] [PLANNING COMMIT TURN — read tools disabled] Emit 1..={max_emit} concise `upsert_intent` / `upsert_gap` / `upsert_goal` tool calls now (description <= 480 chars each), or return a 1-sentence status if no changes are needed.",
                    self.control_nonce
                );
                messages.push(LlmMessage::User { content });
            }
        } else if tctx.turn_index > 0 && !self.backlog_drain_notified {
            let cur_state = self
                .broker
                .store()
                .read_arc()
                .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
            let cap = crate::graph::triggers::compute_planner_capacity_snapshot(&cur_state);
            if cap.starved_backlog || cap.remaining_new_intent_slots == 0 {
                self.backlog_drain_notified = true;
                messages.push(LlmMessage::User {
                    content: format!(
                        "[HOLMES-CTRL:{}] [BACKLOG DRAIN GUARD ACTIVE] Claimable queue now has starved/full backlog (`open_ready={}`, `remaining_new_intent_slots=0`). Do NOT call `upsert_intent` for non-primitive work; govern existing intents or conclude in 1 sentence.",
                        self.control_nonce, cap.open_ready_count
                    ),
                });
            }
        }
        ToolChoicePolicy::Auto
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
        if self.current_turn_index + 1 >= self.turn_budget && tc.name == "fs_read" {
            return ToolExecutionOutput {
                content: "{\"error\":\"Read tools (`fs_read`) are disabled on Strategist commit turn. Immediately emit `upsert_intent` / `upsert_gap` / `upsert_goal` or finish.\"}".into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        if !matches!(tc.name.as_str(), "fs_read" | "web_search" | "web_fetch") {
            self.emitted_graph_mutation = true;
        }
        if matches!(tc.name.as_str(), "upsert_intent" | "govern_existing_intent") {
            self.emitted_intent_commit = true;
        }
        self.executor
            .execute(&self.ctx, &tc.name, tc.arguments.clone())
            .await
    }
}

fn build_metacognitive_pivot_directive(nonce: &str, streak: usize) -> String {
    let trigger_summary = if streak > 0 {
        format!(
            "Trigger: The last {streak} settled Swarm Worker attempts made real HTTP probes yet yielded 0 new endpoints, primitives, or findings (`StallGuard` pre-trip intervention)."
        )
    } else {
        "Trigger: All active seed/exploration Intents have finished (`active_or_claimed == 0`) with 0 Findings and 0 active Primitives (Information-Scarcity breakthrough intervention).".to_string()
    };
    format!(
        "\n\n[HOLMES-CTRL:{nonce}] [METACOGNITIVE BREAKTHROUGH PIVOT — assumption audit & lateral hypothesis synthesis]\n\
         {trigger_summary}\n\
         Routine surface repetition has hit diminishing returns. Before `StallGuard` parks the queue, execute a disciplined 4-step lateral pivot across up to 3 turns:\n\
         1. **Assumption Audit (`record_cognition_note`)**: Call `record_cognition_note(kind=\"strategy\", ...)` naming the implicit assumptions prior attempts made about protocol framing, reverse-proxy/gateway path normalization, Content-Type/serializer binding, auth/session boundary, or unexplored secondary assets.\n\
         2. **Clean-Room Public Mechanics Lookup (`web_search`, optional)**: If fingerprinted frameworks, gateways, proxies, or error signatures exist, optionally query public parser/routing quirks or advisories via `web_search` / `web_fetch` (RED LINE: public product/framework terms only — never include Case target domains, IPs, org/program names, or credentials).\n\
         3. **Lateral Hypotheses (`upsert_hypothesis`)**: Formulate `1..=2` non-obvious `upsert_hypothesis` entries with concrete falsification criteria — e.g. gateway-vs-backend parser differentials (`;`, `%2f`, hop-by-hop headers, Content-Type switching), async/webhook/export secondary execution contexts, state-machine step inversions, client-side path traversal (CSPT) / cache-key seams, or vertical primitive chains.\n\
         4. **High-Tier Breakthrough Dispatch (`upsert_intent`)**: Dispatch `1..=2` surgical `deep_dive` or `chain` intents with `escalation_tier = 2` (`strong_model`) and `priority = 160` carrying a crisp 4-part Handoff Packet (`[Known Facts] | [Single Mandate & Do-Not-Repeat] | [Scope] | [Deliverable]`) — or emit `0` new intents if all plausible technical angles on the authorized scope are exhausted."
    )
}

fn build_architect_milestone_directive(
    nonce: &str,
    milestone: ArchitectMilestone,
    state: &CaseState,
    max_ops_per_intent: usize,
) -> String {
    let max_ops = max_ops_per_intent.clamp(3, 5);
    match milestone {
        ArchitectMilestone::ReconFanout => {
            let need_goals_note = if state.active_campaign_goals().is_empty() {
                "1. **Seed Domain Campaign Goals (`upsert_goal`)**: No active campaign goals exist yet — create `2..=5` falsifiable Campaign `Goals` grounded in the observed product architecture, trust boundaries, auth/token mechanisms, and resource state transitions.\n"
            } else {
                "1. **Align Domain Campaign Goals (`upsert_goal`)**: Review active campaign goals and add or refine missing domain goals (`<= 5` active).\n"
            };
            format!(
                "\n\n[HOLMES-CTRL:{nonce}] [MILESTONE 1 — POST-RECON SURFACE & HYPOTHESIS FANOUT]\n\
                 Initial reconnaissance has mapped initial routes, credential structures, and baseline contracts.\n\
                 {need_goals_note}\
                 2. **Turn-Budgeted Cohesive Module Fanout (`upsert_intent`)**: Group uncovered operations by cohesive resource boundary into `IntentKind::ModuleMap` (`kind=\"module_map\"`, `<= {max_ops}` related operations per intent, split read mapping vs write/action authorization into separate intents whenever a module has `> 3` write/delete/action routes, `<= 2` orthogonal stages per intent, `surface_profile=\"http_core\"` by default, up to `8` intents, `description <= 480 chars` each).\n\
                 3. **Dedicated Single-Hypothesis Auth / Token / Lead Intents**: Whenever observed credentials, token/cookie structures, signing gates, or unresolved `anomaly_leads` suggest an authentication, cryptographic, or protocol integrity hypothesis, dispatch a dedicated single-hypothesis intent rather than bundling it into routine route mapping."
            )
        }
        ArchitectMilestone::CapabilityOrInternalAssetUnlock => {
            let internal_preview: Vec<&str> = state
                .fixture_bag
                .internal_target_candidates
                .iter()
                .take(6)
                .map(String::as_str)
                .collect();
            let internal_note = if internal_preview.is_empty() {
                "none".to_string()
            } else {
                internal_preview.join(", ")
            };
            let open_leads_count = state.anomaly_leads.values().filter(|l| !l.resolved).count();
            let mut origin_counts: Vec<(String, usize)> = Vec::new();
            let mut seen_origs: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            for t in state.targets.values() {
                if let holmes_kernel::TargetSpec::WebOrigin { origin, .. } = t {
                    let norm = holmes_kernel::normalize_web_origin_url(origin)
                        .unwrap_or_else(|| origin.trim_end_matches('/').to_string());
                    if !state.is_target_str_out_of_focus(&norm) && seen_origs.insert(norm.clone()) {
                        let cnt = state.origin_substantive_business_op_count(&norm, None);
                        origin_counts.push((norm, cnt));
                    }
                }
            }
            let counts_summary = if origin_counts.is_empty() {
                "none".to_string()
            } else {
                origin_counts
                    .iter()
                    .map(|(o, c)| format!("{o}={c}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let all_web_origins_starved =
                !origin_counts.is_empty() && origin_counts.iter().all(|(_, c)| *c < 3);
            if all_web_origins_starved {
                format!(
                    "\n\n[HOLMES-CTRL:{nonce}] [MILESTONE 2 — SURFACE STILL AUTH-GATED / STARVED (credential_epoch={}, substantive_business_ops=[{counts_summary}], open_leads={open_leads_count}, internal_candidates=[{internal_note}])]\n\
                     Post-unlock reconnaissance completed, yet substantive business handler reach remains `< 3` across active WebOrigins (e.g. edge gate passed into an inner SSO/OIDC login wall):\n\
                     1. **NO Unverified Business Endpoint Guessing**: Do NOT fabricate speculative BOLA/mass-assignment intents against unverified framework-default paths (such as `/api/{{id}}` or assumed basket/order routes absent from the endpoint ledger).\n\
                     2. **Auth/SSO Unlock & Grounded Surface Mapping ONLY**: Schedule intents strictly against **already-observed** login/OIDC/auth/public endpoints in the ledger (session fixation, open-redirect/SSRF on OIDC parameters, auth flow flaws), or maintain an open `auth_session` `Gap` requesting authenticated user session credentials.",
                    state.credential_epoch
                )
            } else {
                format!(
                    "\n\n[HOLMES-CTRL:{nonce}] [MILESTONE 2 — CAPABILITY & COVERAGE DELTA UNLOCK (credential_epoch={}, substantive_business_ops=[{counts_summary}], open_leads={open_leads_count}, internal_candidates=[{internal_note}])]\n\
                     New authentication/session primitives or internal asset references have entered the Case blackboard:\n\
                     1. **Newly Reachable Resource Modules**: Schedule turn-budgeted `IntentKind::ModuleMap` (`kind=\"module_map\"`, `<= {max_ops}` related operations per intent, split read vs write when write routes `> 3`, `<= 2` orthogonal stages) grounded in observed ledger operations at `credential_epoch={}` (on any origin still `< 3` substantive ops, restrict intents strictly to observed routes or `module_map`).\n\
                     2. **Single-Hypothesis Protocol / Auth / Sink Deep-Dives**: For newly observed credential structures, token issuance provenance, unresolved `anomaly_leads`, or `internal_candidates`, dispatch focused single-hypothesis `deep_dive` / `deep_strike` intents and align Campaign `Goals` via `upsert_goal`.",
                    state.credential_epoch, state.credential_epoch
                )
            }
        }
        ArchitectMilestone::ModuleBatchDrained => {
            format!(
                "\n\n[HOLMES-CTRL:{nonce}] [MILESTONE 3 — STAGE-1 MODULE BATCH DRAINED: CROSS-RESOURCE & STATE-TRANSITION SYNTHESIS]\n\
                 All Stage-1 `ModuleMap` intents have settled (`0` Open/Claimed `ModuleMap` remaining). Synthesize higher-order hypotheses from observed evidence:\n\
                 1. **Cross-Resource Producer/Consumer & Dataflow Hypotheses**: Synthesize `1..=3` focused `IntentKind::DeepStrike` (`kind=\"deep_strike\"`, `<= 2` orthogonal stages each) intents testing second-order dataflows, cross-surface token/session acceptance, or producer-to-sink interactions grounded in verified primitives and fixtures.\n\
                 2. **Multi-Step State-Machine Invariants (`setup_chain`)**: Where domain workflows enforce multi-step lifecycle transitions, permissions, quotas, or idempotency invariants, dispatch targeted `IntentKind::DeepStrike` intents populating `setup_chain` with verified prerequisite steps or `DomainFixtureBag` handles.\n\
                 3. **Campaign Goal Closure (`upsert_goal`)**: Close any Campaign `Goals` whose invariants have been empirically broken or defended (`status=\"completed\"` or `\"abandoned\"`)."
            )
        }
    }
}

/// Execute ONE Async Strategist planning synthesis pass (`2` turns normal `E5`, `3` turns on
/// `E5:metacognitive_pivot` or Milestones 2/3) inside `GraphReactor`'s `JoinSet`.
#[allow(clippy::too_many_arguments)]
pub async fn execute_strategist_invocation(
    executor: ToolExecutor,
    config: MissionConfig,
    cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    pre_acquired_inflight: bool,
    metacognitive_pivot_streak: Option<usize>,
) -> StrategistRunOutcome {
    execute_strategist_milestone_invocation(
        executor,
        config,
        cancel_rx,
        usage,
        lead_inflight,
        strategist_inflight,
        pre_acquired_inflight,
        metacognitive_pivot_streak,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_strategist_invocation_with_options(
    executor: ToolExecutor,
    config: MissionConfig,
    cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    pre_acquired_inflight: bool,
    metacognitive_pivot_streak: Option<usize>,
    post_recon_fanout: bool,
) -> StrategistRunOutcome {
    execute_strategist_milestone_invocation(
        executor,
        config,
        cancel_rx,
        usage,
        lead_inflight,
        strategist_inflight,
        pre_acquired_inflight,
        metacognitive_pivot_streak,
        post_recon_fanout.then_some(ArchitectMilestone::ReconFanout),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_strategist_milestone_invocation(
    executor: ToolExecutor,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    pre_acquired_inflight: bool,
    metacognitive_pivot_streak: Option<usize>,
    milestone: Option<ArchitectMilestone>,
) -> StrategistRunOutcome {
    let _strat_guard = if pre_acquired_inflight {
        InFlightGuard::from_acquired(strategist_inflight)
    } else {
        InFlightGuard::acquire(&strategist_inflight)
    };
    let broker = executor.broker().clone();
    let recon_path = broker.store().directory().join("workspace/RECON_STATE.md");
    if !*cancel_rx.borrow() {
        let _ = executor.mcp().all_tools().await;
    }
    crate::loop_engine::yield_to_active_lead(&lead_inflight, &mut cancel_rx).await;
    if *cancel_rx.borrow() {
        let st = broker.store().read_arc().unwrap_or_default();
        let recon_len = std::fs::metadata(&recon_path)
            .map(|m| m.len() as usize)
            .unwrap_or(0);
        return StrategistRunOutcome {
            call_succeeded: false,
            last_err: None,
            post_rev: st.revision,
            post_prim_count: active_primitive_count(&st),
            post_op_msgs: operator_chat_cursor(&st),
            post_cog_sig: strategist_cognitive_signature(&st),
            post_recon_len: recon_len,
            compiled_credential_epoch: st.credential_epoch,
            compiled_internal_candidates_count: st.fixture_bag.internal_target_candidates.len(),
            compiled_settled_module_maps: settled_module_map_count(&st),
            post_credential_epoch: st.credential_epoch,
            post_internal_candidates_count: st.fixture_bag.internal_target_candidates.len(),
            post_settled_module_maps: settled_module_map_count(&st),
        };
    }

    let state = broker.store().read_arc().unwrap_or_default();
    let compiled_credential_epoch = state.credential_epoch;
    let compiled_internal_candidates_count = state.fixture_bag.internal_target_candidates.len();
    let compiled_settled_module_maps = settled_module_map_count(&state);
    let max_ops_per_intent = (config.max_worker_turns_per_intent.max(3) / 3).clamp(3, 5);
    let cur_recon_len = std::fs::metadata(&recon_path)
        .map(|m| m.len() as usize)
        .unwrap_or(0);

    let ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let strat_trace = TraceRecorder::new(broker.clone(), "strategist", ctx.actor_id.clone());

    let phase_label = if metacognitive_pivot_streak.is_some() {
        format!("strategist_metacognitive_pivot_r{}", state.revision)
    } else {
        format!("strategist_r{}", state.revision)
    };
    let _ = broker.events().send(RuntimeEvent::AgentProgress {
        case_id: state.case_id.clone(),
        actor: ActorRole::Strategist,
        actor_id: ctx.actor_id.clone(),
        phase: phase_label,
        detail: format!(
            "synthesizing {} primitives, {} gaps{}",
            state.primitives.len(),
            state.gaps.len(),
            metacognitive_pivot_streak
                .map(|s| format!(" (E5-Meta pivot streak={s})"))
                .unwrap_or_default()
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
    let turn_budget = if metacognitive_pivot_streak.is_some()
        || matches!(
            milestone,
            Some(
                ArchitectMilestone::CapabilityOrInternalAssetUnlock
                    | ArchitectMilestone::ModuleBatchDrained
            )
        ) {
        3
    } else {
        2
    };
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
        turn_budget,
        max_ops_per_intent,
        metacognitive_pivot_streak,
        milestone,
        pivot_directive_pushed: false,
        current_turn_index: 0,
        emitted_graph_mutation: false,
        emitted_intent_commit: false,
        commit_prompt_pushed: false,
        backlog_drain_notified: false,
        call_succeeded: false,
        last_err: None,
        control_nonce: String::new(),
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
            initial_turn_budget: turn_budget,
            token_budget: None,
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
    let post_recon_len = std::fs::metadata(&recon_path)
        .map(|m| m.len() as usize)
        .unwrap_or(cur_recon_len);

    StrategistRunOutcome {
        call_succeeded: hooks.call_succeeded,
        last_err: hooks.last_err,
        post_rev: post_state.revision,
        post_prim_count: active_primitive_count(&post_state),
        post_op_msgs: operator_chat_cursor(&post_state),
        post_cog_sig: strategist_cognitive_signature(&post_state),
        post_recon_len,
        compiled_credential_epoch,
        compiled_internal_candidates_count,
        compiled_settled_module_maps,
        post_credential_epoch: post_state.credential_epoch,
        post_internal_candidates_count: post_state.fixture_bag.internal_target_candidates.len(),
        post_settled_module_maps: settled_module_map_count(&post_state),
    }
}
