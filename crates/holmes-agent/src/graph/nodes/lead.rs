//! Stateful `LeadSession` and single-invocation `LeadNode` (`#101` Slice 3).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use holmes_kernel::{ActorRole, CaseOperationalState, ChatMessage, ChatRole, IntentStatus};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde_json::json;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use super::curator::try_claim_curator_job;
use super::tier0::now_ms;
use crate::context::{build_lead_incremental_delta_snapshot, load_shared_workspace_snapshot};
use crate::engine::MissionConfig;
use crate::graph::reactor::GraphCommand;
use crate::loop_engine::{
    AfterToolAction, BeforeTurnContext, BeforeTurnFlow, CompactionSnapshot, InFlightGuard,
    LEAD_SETTLEMENT_MAX_WALL_SECS, LoopPhase, ModelRoute, NoToolCallsDecision, OperationalGate,
    PhaseSpec, PhaseStopReason, PriorityLane, RateLimitRetryPolicy, SettlementSpec,
    TokenEscalationPolicy, TurnHooks, TurnRunner, TurnRunnerConfig, TurnToolContext,
    effective_lead_max_wall, effective_max_wall, effective_stream_idle_timeout,
};
use crate::prompts::{build_lead_system_prompt, render_deferred_directions_sitrep_section};
use crate::provider::{
    DeltaCallback, LlmMessage, LlmResponse, ToolCall, ToolChoicePolicy, ToolDefinition,
};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use crate::trace::{MAX_LEDGER_CHAT_BYTES, TraceRecorder, UsageTracker, clip_chat_for_ledger};

pub const RESUME_SIGNAL_TOKEN: &str = "\x00__HOLMES_CASE_RESUMED__";

pub fn record_lead_reply_with_sitrep(
    broker: &RuntimeBroker,
    text: String,
    force_sitrep_section: bool,
) {
    let final_text = if let Ok(st) = broker.store().read_arc() {
        let has_unresolved = st.deferred_directions.values().any(|d| !d.resolved)
            || st
                .intents
                .values()
                .any(|i| i.status == IntentStatus::Parked);
        let already_mentioned =
            text.contains("被搁置方向") || text.to_ascii_lowercase().contains("deferred direction");
        if !already_mentioned && (force_sitrep_section || has_unresolved) {
            format!(
                "{}\n\n{}",
                text.trim_end(),
                render_deferred_directions_sitrep_section(&st)
            )
        } else {
            text
        }
    } else {
        text
    };
    let msg = ChatMessage {
        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::Lead,
        content: clip_chat_for_ledger(&final_text, MAX_LEDGER_CHAT_BYTES),
        steering: false,
        timestamp_ms: now_ms(),
        artifact_hashes: BTreeSet::new(),
    };
    if let Ok(state) = broker
        .store()
        .record_chat(ActorRole::Lead, "lead-1", msg.clone())
    {
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: state.case_id.clone(),
            message: msg,
        });
    }
}

pub fn record_system_reply(broker: &RuntimeBroker, text: String) {
    let msg = ChatMessage {
        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::System,
        content: clip_chat_for_ledger(&text, MAX_LEDGER_CHAT_BYTES),
        steering: false,
        timestamp_ms: now_ms(),
        artifact_hashes: BTreeSet::new(),
    };
    if let Ok(state) = broker
        .store()
        .record_chat(ActorRole::Runtime, "runtime-broker", msg.clone())
    {
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: state.case_id.clone(),
            message: msg,
        });
    }
}

pub(crate) async fn record_operator_chat_with_bans(
    broker: &RuntimeBroker,
    content: &str,
    steering: bool,
) -> crate::Result<ChatMessage> {
    let msg = ChatMessage {
        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::Operator,
        content: clip_chat_for_ledger(content, MAX_LEDGER_CHAT_BYTES),
        steering,
        timestamp_ms: now_ms(),
        artifact_hashes: BTreeSet::new(),
    };
    let st = broker
        .store()
        .record_chat(ActorRole::Operator, "operator", msg.clone())?;
    let _ = broker.events().send(RuntimeEvent::ChatMessage {
        case_id: st.case_id.clone(),
        message: msg.clone(),
    });
    crate::tools::enforce_hygiene_and_operator_bans_on_open_queue(broker);
    if let Ok(cur) = broker.store().read_arc() {
        if cur.operational_state == holmes_kernel::CaseOperationalState::Paused {
            broker.abort_proxy_connections().await;
        }
        for hold in &cur.policy.pending_chat_holds {
            if hold.active {
                let proxy_rule = holmes_kernel::DenyRule {
                    id: hold.id.clone(),
                    label: hold.label.clone(),
                    host: hold.host.clone(),
                    path_pattern: hold.path_pattern.clone(),
                    reason: hold.reason.clone(),
                    source: "chat_hold".into(),
                    created_at_ms: hold.created_at_ms,
                    active: true,
                };
                broker.abort_proxy_for_ban(&proxy_rule).await;
            }
        }
    }
    Ok(msg)
}

/// Persistent Lead Investigator conversational state across reactive `GraphReactor` turns.
pub struct LeadSession {
    pub history: Vec<LlmMessage>,
    pub system: String,
    pub last_web_intel_channel: Option<&'static str>,
    pub last_injected_recon: String,
    pub last_injected_revision: u64,
    pub last_injected_recon_len: usize,
    pub has_engaged: bool,
    pub paused_inbox: Vec<String>,
    pub chat_rx: mpsc::Receiver<String>,
    pub steer_rx: mpsc::Receiver<String>,
}

impl LeadSession {
    pub fn new(
        broker: &RuntimeBroker,
        executor: &ToolExecutor,
        config: &MissionConfig,
        chat_rx: mpsc::Receiver<String>,
        steer_rx: mpsc::Receiver<String>,
    ) -> Self {
        let history: Vec<LlmMessage> = broker
            .store()
            .read_arc()
            .map(|s| {
                let last_lead_idx = s
                    .chat_messages
                    .iter()
                    .rposition(|m| m.role == ChatRole::Lead);
                let slice = match last_lead_idx {
                    Some(idx) => &s.chat_messages[..=idx],
                    None => &[],
                };
                let filtered: Vec<LlmMessage> = slice
                    .iter()
                    .filter_map(|m| match m.role {
                        ChatRole::Operator => Some(LlmMessage::User {
                            content: m.content.clone(),
                        }),
                        ChatRole::Lead => Some(LlmMessage::Assistant {
                            text: m.content.clone(),
                            tool_calls: Vec::new(),
                        }),
                        ChatRole::System => None,
                    })
                    .collect();
                let start = filtered.len().saturating_sub(16);
                let mut tail: Vec<LlmMessage> = filtered[start..].to_vec();
                while matches!(tail.first(), Some(LlmMessage::Assistant { .. })) {
                    tail.remove(0);
                }
                tail
            })
            .unwrap_or_default();
        let has_engaged = !history.is_empty();
        let web_intel_channel = config
            .ablation
            .web_intel
            .then(|| executor.web_intel_channel())
            .flatten();
        let system = build_lead_system_prompt(
            broker,
            config.enable_swarm,
            config.system_prompt_appendix.as_deref(),
            web_intel_channel,
        );
        Self {
            history,
            system,
            last_web_intel_channel: web_intel_channel,
            last_injected_recon: String::new(),
            last_injected_revision: 0,
            last_injected_recon_len: 0,
            has_engaged,
            paused_inbox: Vec::new(),
            chat_rx,
            steer_rx,
        }
    }
}

pub struct LeadRunOutcome {
    pub session: LeadSession,
    pub reset_auto_wakeups: bool,
    pub ran_llm_turn: bool,
}

struct LeadTurnHooks<'a> {
    broker: &'a RuntimeBroker,
    executor: &'a ToolExecutor,
    config: &'a MissionConfig,
    ctx: &'a ToolContext,
    lead_inflight: &'a Arc<AtomicUsize>,
    resume_pending: &'a Arc<AtomicBool>,
    cmd_tx: &'a mpsc::UnboundedSender<GraphCommand>,
    steer_rx: &'a mut mpsc::Receiver<String>,
    chat_rx: &'a mut mpsc::Receiver<String>,
    paused_inbox: &'a mut Vec<String>,
    last_injected_recon: &'a mut String,
    last_injected_revision: &'a mut u64,
    last_injected_recon_len: &'a mut usize,
    is_periodic_sitrep_turn: bool,
    reset_auto_wakeups: bool,
    absorbed_chat_guards: Vec<InFlightGuard>,
    lead_replied_or_aborted: bool,
    settled_with_summary: bool,
    control_nonce: String,
    last_web_intel_enabled: bool,
}

#[async_trait]
impl TurnHooks for LeadTurnHooks<'_> {
    fn on_control_nonce(&mut self, nonce: &str) {
        self.control_nonce = nonce.to_string();
    }

    async fn before_turn(
        &mut self,
        bt: &mut BeforeTurnContext,
        messages: &mut Vec<LlmMessage>,
    ) -> BeforeTurnFlow {
        if bt.phase == LoopPhase::Active {
            while let Ok(steer) = self.steer_rx.try_recv() {
                self.reset_auto_wakeups = true;
                messages.push(LlmMessage::User {
                    content: format!("[MID-RUN OPERATOR STEERING] {steer}"),
                });
            }
            while let Ok(chat_mid) = self.chat_rx.try_recv() {
                self.absorbed_chat_guards
                    .push(InFlightGuard::from_acquired(Arc::clone(self.lead_inflight)));
                if chat_mid == RESUME_SIGNAL_TOKEN {
                    self.resume_pending.store(false, Ordering::SeqCst);
                    continue;
                }
                self.reset_auto_wakeups = true;
                bt.turn_budget = bt.turn_budget.max((bt.turn_index + 1).saturating_add(8));
                messages.push(LlmMessage::User {
                    content: format!("[LIVE OPERATOR MESSAGE] {chat_mid}"),
                });
            }
        }
        BeforeTurnFlow::Continue
    }

    fn compaction_snapshot(&mut self, phase: LoopPhase) -> Option<CompactionSnapshot> {
        if phase != LoopPhase::Active {
            return None;
        }
        let bb = self.broker.store().blackboard().ok()?;
        let anchor = self
            .broker
            .store()
            .anchor()
            .and_then(|a| Ok(serde_json::to_string(&a)?))
            .unwrap_or_default();
        let compact = serde_json::to_string(&bb).unwrap_or_default();
        let shared_recon = load_shared_workspace_snapshot(self.broker);
        *self.last_injected_recon = shared_recon.clone();
        if let Ok(st) = self.broker.store().read_arc() {
            *self.last_injected_revision = st.revision;
        }
        *self.last_injected_recon_len = self
            .broker
            .fs_read("RECON_STATE.md", None, None)
            .map(|s| s.len())
            .unwrap_or(0);
        Some(CompactionSnapshot {
            anchor_json: anchor,
            state_digest_json: compact,
            shared_recon,
        })
    }

    fn progress_event(&self, phase: LoopPhase, turn_index: usize) -> Option<(String, String)> {
        (phase == LoopPhase::Active)
            .then(|| (format!("lead_turn_{}", turn_index + 1), "reasoning".into()))
    }

    async fn initial_tools(&mut self) -> Vec<ToolDefinition> {
        let cur_tools_state = self.broker.store().read_arc().unwrap_or_default();
        self.last_web_intel_enabled = cur_tools_state.policy.web_intel.enabled;
        if self.config.enable_swarm {
            self.executor.definitions_for_swarm_supervisor_context(
                self.ctx,
                &cur_tools_state,
                self.config.ablation,
            )
        } else {
            self.executor
                .definitions_for_context(self.ctx, &cur_tools_state, self.config.ablation)
        }
    }

    async fn refresh_tools(&mut self, tctx: TurnToolContext) -> Option<Vec<ToolDefinition>> {
        if tctx.phase != LoopPhase::Active || !self.config.ablation.web_intel {
            return None;
        }
        let cur_tools_state = self.broker.store().read_arc().ok()?;
        if cur_tools_state.policy.web_intel.enabled == self.last_web_intel_enabled {
            return None;
        }
        self.last_web_intel_enabled = cur_tools_state.policy.web_intel.enabled;
        Some(if self.config.enable_swarm {
            self.executor.definitions_for_swarm_supervisor_context(
                self.ctx,
                &cur_tools_state,
                self.config.ablation,
            )
        } else {
            self.executor
                .definitions_for_context(self.ctx, &cur_tools_state, self.config.ablation)
        })
    }

    async fn prepare_turn(
        &mut self,
        tctx: TurnToolContext,
        _messages: &mut Vec<LlmMessage>,
    ) -> ToolChoicePolicy {
        if tctx.phase == LoopPhase::Settlement {
            ToolChoicePolicy::None
        } else {
            ToolChoicePolicy::Auto
        }
    }

    fn on_operational_not_active(
        &mut self,
        phase: LoopPhase,
        state: CaseOperationalState,
        _messages: &mut Vec<LlmMessage>,
    ) {
        if phase == LoopPhase::Active {
            if state == CaseOperationalState::Paused {
                self.paused_inbox.push(
                    "Continue from the previous interrupted Lead turn and incorporate any new Attack Graph / RECON_STATE.md updates."
                        .into(),
                );
                record_system_reply(
                    self.broker,
                    "Case paused mid-run — Lead yielded cleanly between steps and will resume automatically when you click Resume."
                        .into(),
                );
            }
            self.lead_replied_or_aborted = true;
        }
    }

    fn on_llm_error(&mut self, phase: LoopPhase, _turn_index: usize, err: &str) {
        if phase == LoopPhase::Active {
            record_system_reply(self.broker, format!("Lead LLM error: {err}"));
            self.lead_replied_or_aborted = true;
        }
    }

    fn on_empty_exhausted(&mut self, phase: LoopPhase, _messages: &mut Vec<LlmMessage>) {
        if phase == LoopPhase::Active {
            record_system_reply(
                self.broker,
                "Lead LLM returned empty content across 3 attempts (provider filter or reasoning token exhaustion). Please retry or adjust model settings."
                    .into(),
            );
            self.lead_replied_or_aborted = true;
        }
    }

    fn on_no_tool_calls(
        &mut self,
        phase: LoopPhase,
        _turn_index: usize,
        resp: &LlmResponse,
        messages: &mut Vec<LlmMessage>,
    ) -> NoToolCallsDecision {
        match phase {
            LoopPhase::Active => {
                messages.push(LlmMessage::Assistant {
                    text: resp.text.clone(),
                    tool_calls: Vec::new(),
                });
                record_lead_reply_with_sitrep(
                    self.broker,
                    resp.text.clone(),
                    self.is_periodic_sitrep_turn,
                );
                self.lead_replied_or_aborted = true;
            }
            LoopPhase::Settlement => {
                let txt = resp.text.trim().to_string();
                if !txt.is_empty() {
                    messages.push(LlmMessage::Assistant {
                        text: txt.clone(),
                        tool_calls: Vec::new(),
                    });
                    record_lead_reply_with_sitrep(self.broker, txt, true);
                    self.settled_with_summary = true;
                }
            }
        }
        NoToolCallsDecision::FinishPhase
    }

    async fn execute_tool(&mut self, phase: LoopPhase, tc: &ToolCall) -> ToolExecutionOutput {
        if phase == LoopPhase::Settlement {
            return ToolExecutionOutput {
                content: json!({
                    "error": format!(
                        "Tool `{}` is disabled during Supervisor Mandatory Settlement. Reply directly to the Operator in text.",
                        tc.name
                    )
                })
                .to_string(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        if tc.name == "dispatch_curator" {
            let focus = tc
                .arguments
                .get("focus")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let case_id_now = self
                .broker
                .store()
                .read_arc()
                .map(|s| s.case_id.clone())
                .unwrap_or_default();
            if !case_id_now.is_empty()
                && !try_claim_curator_job(
                    &case_id_now,
                    "Lead 已唤醒漏洞编审官 Curator，准备启动归并润色…",
                )
            {
                ToolExecutionOutput {
                    content: json!({
                        "dispatched": false,
                        "already_running": true,
                        "actor": "curator-1",
                        "note": "Curator is already running in the background for this Case; wait for its completion banner."
                    })
                    .to_string(),
                    is_error: false,
                    proposed_finding_id: None,
                }
            } else {
                let already_claimed = !case_id_now.is_empty();
                let _ = self.cmd_tx.send(GraphCommand::DispatchCurator {
                    focus,
                    already_claimed,
                });
                ToolExecutionOutput {
                    content: json!({
                        "dispatched": true,
                        "actor": "curator-1",
                        "note": "Curator (`ActorRole::Curator`) has been launched asynchronously on the VIP priority lane to deduplicate, consolidate, repair verification specs, and polish all findings. You may reply concisely to the Operator immediately."
                    })
                    .to_string(),
                    is_error: false,
                    proposed_finding_id: None,
                }
            }
        } else if self.config.enable_swarm {
            self.executor
                .execute_swarm_supervisor_only(self.ctx, &tc.name, tc.arguments.clone())
                .await
        } else {
            self.executor
                .execute(self.ctx, &tc.name, tc.arguments.clone())
                .await
        }
    }

    fn after_tool_call(
        &mut self,
        _phase: LoopPhase,
        _tc: &ToolCall,
        _out: &ToolExecutionOutput,
        _duration_ms: u64,
    ) -> AfterToolAction {
        // Reactive verification of proposed findings is handled declaratively by `GraphReactor` `E3`.
        AfterToolAction::Continue
    }

    async fn prepare_settlement(
        &mut self,
        active_stop: &PhaseStopReason,
        final_turn_budget: usize,
        messages: &mut Vec<LlmMessage>,
    ) -> bool {
        if matches!(active_stop, PhaseStopReason::Cancelled) {
            self.lead_replied_or_aborted = true;
            return false;
        }
        if self.lead_replied_or_aborted || final_turn_budget < 4 {
            return false;
        }
        messages.push(LlmMessage::User {
            content: format!(
                "[HOLMES-CTRL:{}] [SUPERVISOR MANDATORY SETTLEMENT] 本轮编排步数已达上限，工具调用已收起。请直接用简明中文向操作员汇报：(1) 当前关键进展与已确认发现；(2) 已置顶派发给后台 Swarm Worker 接力执行的任务清单；(3) `### 被搁置方向`（列出当前被降级、暂缓或停摆的测试方向及原因，若无则明确写无）。",
                self.control_nonce
            ),
        });
        true
    }
}

/// Execute ONE Lead Investigator turn batch inside `GraphReactor`'s `JoinSet`.
#[allow(clippy::too_many_arguments)]
pub async fn execute_lead_invocation(
    mut session: LeadSession,
    incoming: String,
    is_auto_checkpoint: bool,
    executor: ToolExecutor,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    resume_pending: Arc<AtomicBool>,
    cmd_tx: mpsc::UnboundedSender<GraphCommand>,
) -> LeadRunOutcome {
    session.has_engaged = true;
    let _inflight_guard = InFlightGuard::from_acquired(Arc::clone(&lead_inflight));
    let broker = executor.broker().clone();
    let mut reset_auto_wakeups = !is_auto_checkpoint;

    if let Ok(state) = broker.store().read_arc()
        && state.operational_state != CaseOperationalState::Active
    {
        if state.operational_state == CaseOperationalState::Paused
            && incoming != RESUME_SIGNAL_TOKEN
        {
            session.paused_inbox.push(incoming);
            if session.paused_inbox.len() == 1 {
                record_system_reply(
                    &broker,
                    "Case is currently paused — your directive is queued and will execute automatically as soon as you click Resume."
                        .into(),
                );
            }
        }
        return LeadRunOutcome {
            session,
            reset_auto_wakeups,
            ran_llm_turn: false,
        };
    }

    let incoming = if incoming == RESUME_SIGNAL_TOKEN {
        reset_auto_wakeups = true;
        if session.paused_inbox.is_empty() {
            "[CASE RESUMED] Case resumed by operator. Inspect `[LIVE ATTACK GRAPH WAR-BOARD]` and `RECON_STATE.md`, summarize live progress (including `### 被搁置方向`) for the operator, register any confirmed defects not yet in `findings`, and continue full-spectrum assessment."
                .to_string()
        } else {
            let queued = std::mem::take(&mut session.paused_inbox).join("\n\n");
            format!("[CASE RESUMED — QUEUED OPERATOR DIRECTIVES]\n{queued}")
        }
    } else if !session.paused_inbox.is_empty() {
        let mut all = std::mem::take(&mut session.paused_inbox);
        all.push(incoming);
        format!(
            "[CASE RESUMED — QUEUED OPERATOR DIRECTIVES]\n{}",
            all.join("\n\n")
        )
    } else {
        incoming
    };

    let is_periodic_sitrep_turn = is_auto_checkpoint
        || incoming.starts_with("[CASE RESUMED]")
        || incoming.starts_with("[AUTONOMOUS CHECKPOINT")
        || incoming.contains("战报")
        || incoming.contains("进展")
        || incoming.to_ascii_lowercase().contains("sitrep")
        || incoming.to_ascii_lowercase().contains("status");

    crate::tools::enforce_hygiene_and_operator_bans_on_open_queue(&broker);

    let mut injected_initial_snapshot = false;
    let turn_msg = if session.last_injected_revision == 0 {
        let recon_now = load_shared_workspace_snapshot(&broker);
        let cur_rev = broker.store().read_arc().map(|s| s.revision).unwrap_or(0);
        let cur_recon_len = broker
            .fs_read("RECON_STATE.md", None, None)
            .map(|s| s.len())
            .unwrap_or(0);
        session.last_injected_revision = cur_rev;
        session.last_injected_recon_len = cur_recon_len;
        if !recon_now.is_empty() {
            injected_initial_snapshot = true;
            session.last_injected_recon = recon_now.clone();
            format!("{incoming}\n\n[SHARED WORKSPACE SNAPSHOT]\n{recon_now}")
        } else {
            incoming
        }
    } else {
        let prev_rev = session.last_injected_revision;
        if let Some((new_rev, new_len, delta)) = build_lead_incremental_delta_snapshot(
            &broker,
            prev_rev,
            session.last_injected_recon_len,
        ) {
            session.last_injected_revision = new_rev;
            session.last_injected_recon_len = new_len;
            if !delta.trim().is_empty() {
                format!("{incoming}\n\n[WORKSPACE DELTA SINCE r{prev_rev}]\n{delta}")
            } else {
                incoming
            }
        } else {
            incoming
        }
    };
    session.history.push(LlmMessage::User { content: turn_msg });

    let _ = executor.mcp().all_tools().await;
    let cur_web_intel_channel = config
        .ablation
        .web_intel
        .then(|| executor.web_intel_channel())
        .flatten();
    if cur_web_intel_channel != session.last_web_intel_channel {
        session.system = build_lead_system_prompt(
            &broker,
            config.enable_swarm,
            config.system_prompt_appendix.as_deref(),
            cur_web_intel_channel,
        );
        session.last_web_intel_channel = cur_web_intel_channel;
    }
    let initial_turn_budget = if config.enable_swarm && config.max_lead_turns_per_message > 8 {
        8
    } else {
        config.max_lead_turns_per_message
    };
    let lead_max_out = executor
        .effective_tuning()
        .resolve_for_model(&config.models.strong_model)
        .max_tool_output_chars;
    let case_id_for_delta = broker
        .store()
        .read_arc()
        .map(|s| s.case_id.clone())
        .unwrap_or_default();
    let ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let lead_trace = TraceRecorder::new(broker.clone(), "lead", ctx.actor_id.clone());
    let delta_cb: DeltaCallback = {
        let events = broker.events().clone();
        let cid = case_id_for_delta;
        let aid = ctx.actor_id.clone();
        Arc::new(move |chunk: &str| {
            if !cid.is_empty() && !chunk.is_empty() {
                let _ = events.send(RuntimeEvent::ChatDelta {
                    case_id: cid.clone(),
                    actor_id: aid.clone(),
                    delta: chunk.to_string(),
                });
            }
        })
    };

    let mut hooks = LeadTurnHooks {
        broker: &broker,
        executor: &executor,
        config: &config,
        ctx: &ctx,
        lead_inflight: &lead_inflight,
        resume_pending: &resume_pending,
        cmd_tx: &cmd_tx,
        steer_rx: &mut session.steer_rx,
        chat_rx: &mut session.chat_rx,
        paused_inbox: &mut session.paused_inbox,
        last_injected_recon: &mut session.last_injected_recon,
        last_injected_revision: &mut session.last_injected_revision,
        last_injected_recon_len: &mut session.last_injected_recon_len,
        is_periodic_sitrep_turn,
        reset_auto_wakeups,
        absorbed_chat_guards: Vec::new(),
        lead_replied_or_aborted: false,
        settled_with_summary: false,
        control_nonce: String::new(),
        last_web_intel_enabled: false,
    };
    let runner_cfg = TurnRunnerConfig {
        broker: broker.clone(),
        usage: Some(usage),
        actor_role: ActorRole::Lead,
        actor_id: ctx.actor_id.clone(),
        system: session.system.clone(),
        priority_lane: PriorityLane::VipForeground,
        model_route: ModelRoute::Single {
            provider: Arc::clone(&config.models.strong_provider),
            model: config.models.strong_model.clone(),
        },
        operational_gate: OperationalGate::RequireActive,
        trace: lead_trace,
        fallback_trace: None,
        lease_lost: None,
        max_tool_output_chars: lead_max_out,
        batch_cancel_error_json: "{\"error\":\"mission stopped before tool execution\"}",
        active_phase: PhaseSpec {
            initial_turn_budget,
            temperature: Some(0.2),
            token_policy: TokenEscalationPolicy::lead_active(),
            rate_limit_retry: Some(RateLimitRetryPolicy::lead_default()),
            idle_timeout: effective_stream_idle_timeout(),
            max_wall: effective_lead_max_wall(),
            enable_sliding_compaction: true,
            user_delta_cb: Some(delta_cb),
        },
        settlement_phase: Some(SettlementSpec {
            turn_budget: 1,
            temperature: Some(0.2),
            token_policy: TokenEscalationPolicy::lead_settlement(),
            idle_timeout: effective_stream_idle_timeout(),
            max_wall: effective_max_wall(LEAD_SETTLEMENT_MAX_WALL_SECS),
            trace_phase_label: Some("settlement"),
        }),
    };

    let outcome =
        TurnRunner::run(runner_cfg, &mut session.history, &mut cancel_rx, &mut hooks).await;
    if matches!(outcome.active_stop, PhaseStopReason::Cancelled) {
        hooks.lead_replied_or_aborted = true;
    }
    if !hooks.lead_replied_or_aborted && !hooks.settled_with_summary {
        record_lead_reply_with_sitrep(
            &broker,
            format!(
                "已完成本轮 {} 步主控调度与证据落盘，后台 Swarm Worker 正继续并发推进任务队列（如需补充指令或追问某条链路可随时发送消息）。",
                outcome.final_active_turn_budget
            ),
            true,
        );
    }
    let final_reset = hooks.reset_auto_wakeups;
    drop(hooks);
    if injected_initial_snapshot && session.last_injected_revision == 0 {
        session.last_injected_revision = broker
            .store()
            .read_arc()
            .map(|s| s.revision)
            .unwrap_or(1)
            .max(1);
    }

    LeadRunOutcome {
        session,
        reset_auto_wakeups: final_reset,
        ran_llm_turn: true,
    }
}
