//! Single-attempt `WorkerNode` (`#101` Slice 3).
//!
//! Executes ONE claimed `Intent` attempt (Active, Settlement, CAS finalize, `LineageCapsule`,
//! and `StickyBranchState` update) and returns `WorkerAttemptOutcome` to `GraphReactor`.
//! Reactive verification of proposed findings is handled declaratively by `GraphReactor` `E3`.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, CaseState, Event, FindingGranularity, FindingStatus, Intent, IntentKind,
    IntentStatus, Primitive, TargetSpec,
};
use holmes_runtime::RuntimeBroker;
use tokio::sync::watch;

use super::lead::record_system_reply;
use super::tier0::now_ms;
use crate::context::{
    CompiledWorkerContext, ContextCompiler, StickyBranchState, WorkerCompileParams,
    is_sticky_continuation, load_shared_workspace_snapshot,
};
use crate::engine::{AblationSwitches, MissionConfig};
use crate::loop_engine::{
    AfterBatchAction, AfterToolAction, BeforeTurnContext, BeforeTurnFlow, CompactionSnapshot,
    InFlightGuard, IntentLeaseGuard, LoopPhase, ModelRoute, NoToolCallsDecision, OperationalGate,
    PhaseSpec, PhaseStopReason, PriorityLane, SettlementSpec, TokenEscalationPolicy, TurnHooks,
    TurnRunner, TurnRunnerConfig, TurnToolContext, WORKER_INTENT_LEASE_MS, WorkerCleanupOnAbort,
    effective_stream_idle_timeout, effective_worker_max_wall,
};
use crate::provider::{LlmMessage, LlmResponse, ToolCall, ToolChoicePolicy, ToolDefinition};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use crate::trace::{TraceRecorder, UsageTracker, preview_chars};

pub struct WorkerAttemptOutcome {
    pub worker_id: String,
    pub sticky_branch: Option<StickyBranchState>,
    pub consecutive_errors: u32,
    pub backoff: Option<Duration>,
}

fn is_active_auth_session_primitive(prim: &Primitive) -> bool {
    !prim.invalidated && prim.kind.eq_ignore_ascii_case("auth_session")
}

fn extract_intent_target_origins(state: &CaseState, intent: &Intent) -> BTreeSet<String> {
    let mut target_origins = BTreeSet::new();
    if let Some(ref tgt_key) = intent.target
        && tgt_key.trim() != "*"
    {
        target_origins.extend(holmes_kernel::extract_target_web_origins(tgt_key));
        if let Some(TargetSpec::WebOrigin { origin, .. }) = state.targets.get(tgt_key)
            && let Some(norm) = holmes_kernel::normalize_web_origin_url(origin)
        {
            target_origins.insert(norm);
        }
        if let Some(spec) = state.targets.get(tgt_key)
            && let Some(orig) = holmes_kernel::canonical_origin_dedup_key(spec)
        {
            target_origins.insert(orig);
        }
    }
    target_origins
}

fn finding_granularity_label(granularity: FindingGranularity) -> &'static str {
    match granularity {
        FindingGranularity::OriginConfig => "origin_config",
        FindingGranularity::NamespacePolicy => "namespace_policy",
        FindingGranularity::SharedAsset => "shared_asset",
        FindingGranularity::EndpointLogic => "endpoint_logic",
    }
}

struct WorkerTurnHooks<'a> {
    broker: &'a RuntimeBroker,
    executor: &'a ToolExecutor,
    ctx: &'a ToolContext,
    intent: &'a Intent,
    lens_json: &'a str,
    ablation: AblationSwitches,
    consecutive_errors: &'a mut u32,
    intent_failures: &'a Arc<std::sync::Mutex<HashMap<String, u32>>>,
    aborted_by_error: bool,
    stopped_externally_flag: bool,
    last_llm_error: Option<String>,
    final_worker_text: String,
    settlement_summary: Option<String>,
    worker_finished_cleanly: bool,
    escalated_early: bool,
    aborted_by_ban: Option<String>,
    seen_auth_prims: BTreeSet<String>,
    target_origins: BTreeSet<String>,
    seen_origin_findings: BTreeSet<String>,
    self_recorded_prims: BTreeSet<String>,
    attempt_proposed_finding_ids: BTreeSet<String>,
    attempt_trace: crate::lineage::AttemptTrace,
    attempt_stall: crate::stall_guard::AttemptStall,
    stall_break: Option<String>,
    control_nonce: String,
    last_web_intel_enabled: bool,
}

#[async_trait]
impl TurnHooks for WorkerTurnHooks<'_> {
    fn on_control_nonce(&mut self, nonce: &str) {
        self.control_nonce = nonce.to_string();
    }

    async fn before_turn(
        &mut self,
        bt: &mut BeforeTurnContext,
        messages: &mut Vec<LlmMessage>,
    ) -> BeforeTurnFlow {
        if bt.phase == LoopPhase::Active
            && let Ok(st_now) = self.broker.store().read_arc()
        {
            if let Some(reason) = crate::tools::operator_ban_reason_for_intent(&st_now, self.intent)
            {
                self.aborted_by_ban = Some(reason);
                return BeforeTurnFlow::AbortPhase;
            }
            if bt.turn_index > 0 {
                let mut new_auth_items: Vec<String> = Vec::new();
                for (pid, prim) in &st_now.primitives {
                    if is_active_auth_session_primitive(prim)
                        && self.seen_auth_prims.insert(pid.clone())
                    {
                        if let Some(role) = pid.strip_prefix("prim-auth-") {
                            new_auth_items.push(format!(
                                "`{role}` (`{pid}` on `{}`, verified={})",
                                prim.target, prim.verified
                            ));
                        } else {
                            new_auth_items.push(format!(
                                "`{pid}` (`{}`, verified={}: {})",
                                prim.target,
                                prim.verified,
                                preview_chars(&prim.summary, 64)
                            ));
                        }
                    }
                }
                let mut new_finding_items: Vec<String> = Vec::new();
                if !self.target_origins.is_empty() {
                    for (fid, f) in &st_now.findings {
                        if f.status != FindingStatus::Rejected
                            && !self.seen_origin_findings.contains(fid)
                            && holmes_kernel::extract_finding_origins(f)
                                .iter()
                                .any(|o| self.target_origins.contains(o))
                        {
                            self.seen_origin_findings.insert(fid.clone());
                            let gran = finding_granularity_label(f.granularity);
                            let rck = f.root_cause_key.as_deref().unwrap_or("-");
                            new_finding_items.push(format!(
                                "`{}` | {} | {} | {}",
                                f.id,
                                gran,
                                rck,
                                preview_chars(&f.title, 72)
                            ));
                        }
                    }
                }
                if !new_auth_items.is_empty() || !new_finding_items.is_empty() {
                    let mut lines = vec![format!(
                        "[HOLMES-CTRL:{}] [LIVE SIBLING UPDATE]",
                        self.control_nonce
                    )];
                    if !new_auth_items.is_empty() {
                        let shown: Vec<&str> =
                            new_auth_items.iter().take(4).map(String::as_str).collect();
                        lines.push(format!(
                            "- Unlocked `auth_profiles.json` role(s): {} — pass `auth_role` on HTTP tools or inspect `fs_read(\"auth_profiles.json\")`.",
                            shown.join(", ")
                        ));
                    }
                    if !new_finding_items.is_empty() {
                        let shown: Vec<&str> = new_finding_items
                            .iter()
                            .take(3)
                            .map(String::as_str)
                            .collect();
                        lines.push(format!(
                            "- Newly registered same-origin finding(s): {} (consolidate matching `granularity` + `root_cause_key`; skip duplicate root causes).",
                            shown.join("; ")
                        ));
                    }
                    messages.push(LlmMessage::User {
                        content: lines.join("\n"),
                    });
                }
            }
        }
        BeforeTurnFlow::Continue
    }

    fn compaction_snapshot(&mut self, phase: LoopPhase) -> Option<CompactionSnapshot> {
        (phase == LoopPhase::Active).then(|| CompactionSnapshot {
            anchor_json: format!(
                "{{\"intent_id\":\"{}\",\"title\":\"{}\"}}",
                self.intent.id, self.intent.title
            ),
            state_digest_json: self.lens_json.to_string(),
            shared_recon: load_shared_workspace_snapshot(self.broker),
        })
    }

    fn progress_event(&self, phase: LoopPhase, turn_index: usize) -> Option<(String, String)> {
        match phase {
            LoopPhase::Active => Some((
                format!("intent:{}:turn_{}", self.intent.id, turn_index + 1),
                self.intent.title.clone(),
            )),
            LoopPhase::Settlement => Some((
                format!("intent:{}:settlement_{}", self.intent.id, turn_index + 1),
                format!("Mandatory settlement write-back for {}", self.intent.title),
            )),
        }
    }

    async fn initial_tools(&mut self) -> Vec<ToolDefinition> {
        let cur_tools_state = self.broker.store().read_arc().unwrap_or_default();
        self.last_web_intel_enabled = cur_tools_state.policy.web_intel.enabled;
        self.executor
            .definitions_for_context(self.ctx, &cur_tools_state, self.ablation)
    }

    async fn refresh_tools(&mut self, tctx: TurnToolContext) -> Option<Vec<ToolDefinition>> {
        if tctx.phase != LoopPhase::Active || !self.ablation.web_intel {
            return None;
        }
        let cur_tools_state = self.broker.store().read_arc().ok()?;
        if cur_tools_state.policy.web_intel.enabled == self.last_web_intel_enabled {
            return None;
        }
        self.last_web_intel_enabled = cur_tools_state.policy.web_intel.enabled;
        Some(
            self.executor
                .definitions_for_context(self.ctx, &cur_tools_state, self.ablation),
        )
    }

    async fn prepare_turn(
        &mut self,
        tctx: TurnToolContext,
        messages: &mut Vec<LlmMessage>,
    ) -> ToolChoicePolicy {
        if tctx.phase == LoopPhase::Active
            && tctx.empty_retries == 0
            && tctx.turn_budget >= 4
            && tctx.turn_index + 2 == tctx.turn_budget
        {
            messages.push(LlmMessage::User {
                content: format!(
                    "[HOLMES-CTRL:{}] [SYSTEM WRAP-UP NOTICE: 2 turns remaining in this intent budget] Consolidate current findings via `propose_finding` (including reproducible Critical/High/Medium/Low/Info issues), append concise takeaways to `RECON_STATE.md`, and close with `complete_intent`.",
                    self.control_nonce
                ),
            });
        }
        ToolChoicePolicy::Auto
    }

    fn on_llm_success(
        &mut self,
        phase: LoopPhase,
        _turn_index: usize,
        _resp: &LlmResponse,
        _used_model: &str,
    ) {
        if phase == LoopPhase::Active {
            *self.consecutive_errors = 0;
            if let Ok(mut g) = self.intent_failures.lock() {
                g.remove(&self.intent.id);
            }
        }
    }

    fn on_llm_error(&mut self, phase: LoopPhase, _turn_index: usize, err: &str) {
        match phase {
            LoopPhase::Active => {
                self.last_llm_error = Some(err.to_string());
                self.aborted_by_error = true;
            }
            LoopPhase::Settlement => {
                tracing::warn!(
                    worker = %self.ctx.actor_id,
                    intent_id = %self.intent.id,
                    error = %err,
                    "Worker settlement LLM call failed"
                );
            }
        }
    }

    fn on_non_empty_turn(&mut self, phase: LoopPhase, _turn_index: usize, _resp: &LlmResponse) {
        if phase == LoopPhase::Active {
            self.attempt_trace.turns += 1;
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
                self.final_worker_text = resp.text.trim().to_string();
                let still_claimed_by_self = self
                    .broker
                    .store()
                    .read_arc()
                    .ok()
                    .and_then(|st| st.intents.get(&self.intent.id).cloned())
                    .is_some_and(|ci| {
                        ci.status == IntentStatus::Claimed
                            && ci.claimed_by.as_deref() == Some(self.ctx.actor_id.as_str())
                    });
                if !self.ablation.falsification_gate || !still_claimed_by_self {
                    self.worker_finished_cleanly = true;
                }
            }
            LoopPhase::Settlement => {
                if !resp.text.trim().is_empty() {
                    self.settlement_summary = Some(resp.text.clone());
                    self.final_worker_text = resp.text.clone();
                }
            }
        }
        NoToolCallsDecision::FinishPhase
    }

    fn on_assistant_tool_turn(&mut self, phase: LoopPhase, _turn_index: usize, resp: &LlmResponse) {
        if phase == LoopPhase::Settlement && !resp.text.trim().is_empty() {
            self.settlement_summary = Some(resp.text.clone());
            self.final_worker_text = resp.text.clone();
        }
    }

    async fn execute_tool(&mut self, phase: LoopPhase, tc: &ToolCall) -> ToolExecutionOutput {
        match phase {
            LoopPhase::Active => {
                self.executor
                    .execute(self.ctx, &tc.name, tc.arguments.clone())
                    .await
            }
            LoopPhase::Settlement => {
                self.executor
                    .execute_settlement_only(self.ctx, &tc.name, tc.arguments.clone())
                    .await
            }
        }
    }

    fn after_tool_call(
        &mut self,
        phase: LoopPhase,
        tc: &ToolCall,
        out: &ToolExecutionOutput,
        duration_ms: u64,
    ) -> AfterToolAction {
        self.attempt_trace.record(
            &tc.name,
            &tc.arguments,
            &out.content,
            out.is_error,
            duration_ms,
        );
        if !out.is_error {
            if tc.name == "complete_intent"
                && tc.arguments.get("outcome").and_then(|v| v.as_str()) == Some("escalate")
            {
                self.escalated_early = true;
                self.worker_finished_cleanly = true;
            }
            if tc.name == "propose_finding" {
                if let Some(ref fid) = out.proposed_finding_id {
                    let base_id = fid.split('#').next().unwrap_or(fid).to_string();
                    self.seen_origin_findings.insert(base_id.clone());
                    self.attempt_proposed_finding_ids.insert(base_id);
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
                    && let Some(fid) = val.get("finding_id").and_then(|v| v.as_str())
                {
                    let base_id = fid.split('#').next().unwrap_or(fid).to_string();
                    self.seen_origin_findings.insert(base_id.clone());
                    self.attempt_proposed_finding_ids.insert(base_id);
                }
            } else if tc.name == "save_auth_profile" {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
                    && let Some(role) = val.get("saved_role").and_then(|v| v.as_str())
                {
                    let pid = format!("prim-auth-{role}");
                    self.seen_auth_prims.insert(pid.clone());
                    self.self_recorded_prims.insert(pid);
                }
            } else if tc.name == "record_primitive" {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
                    && let Some(rev) = val.get("revision").and_then(|v| v.as_u64())
                    && let Ok(st_cur) = self.broker.store().read_arc()
                {
                    for (pid, prim) in &st_cur.primitives {
                        if prim.recorded_at_revision == rev {
                            self.self_recorded_prims.insert(pid.clone());
                            if is_active_auth_session_primitive(prim) {
                                self.seen_auth_prims.insert(pid.clone());
                            }
                        }
                    }
                }
            } else if (tc.name.starts_with("browser_") || tc.name.starts_with("mcp__chrome-hook__"))
                && let Ok(st_cur) = self.broker.store().read_arc()
            {
                for (pid, prim) in &st_cur.primitives {
                    if is_active_auth_session_primitive(prim)
                        && pid.contains(self.ctx.actor_id.as_str())
                    {
                        self.seen_auth_prims.insert(pid.clone());
                    }
                }
            }
        }
        if phase == LoopPhase::Settlement {
            if tc.name == "complete_intent" && !out.is_error {
                self.worker_finished_cleanly = true;
            }
            return AfterToolAction::Continue;
        }
        if self.ablation.stall_guard
            && let Some(reason) = crate::stall_guard::note_tool_result(
                Some(self.broker),
                &tc.name,
                &out.content,
                out.is_error,
                &mut self.attempt_stall,
            )
        {
            let prompt = format!(
                "[STALLGUARD] {reason} Do not repeat this line: move to something different or wrap up."
            );
            self.stall_break = Some(reason);
            return AfterToolAction::AbortBatchAndPhase {
                skipped_tool_error_json: "{\"error\":\"skipped: StallGuard tripped earlier in batch\"}",
                trailing_user_message: Some(prompt),
            };
        }
        AfterToolAction::Continue
    }

    fn after_tool_batch(&mut self, phase: LoopPhase, _turn_index: usize) -> AfterBatchAction {
        if self.escalated_early {
            return AfterBatchAction::FinishPhase;
        }
        if phase == LoopPhase::Settlement {
            let transitioned = self
                .broker
                .store()
                .read_arc()
                .ok()
                .and_then(|st| st.intents.get(&self.intent.id).cloned())
                .is_some_and(|ci| ci.status != IntentStatus::Claimed);
            if transitioned {
                self.worker_finished_cleanly = true;
                return AfterBatchAction::FinishPhase;
            }
        }
        AfterBatchAction::Continue
    }

    async fn prepare_settlement(
        &mut self,
        active_stop: &PhaseStopReason,
        _final_turn_budget: usize,
        messages: &mut Vec<LlmMessage>,
    ) -> bool {
        if matches!(
            active_stop,
            PhaseStopReason::Cancelled | PhaseStopReason::OperationalNotActive(_)
        ) {
            self.stopped_externally_flag = true;
            return false;
        }
        let still_claimed_by_self = self
            .broker
            .store()
            .read_arc()
            .ok()
            .and_then(|st| st.intents.get(&self.intent.id).cloned())
            .is_some_and(|ci| {
                ci.status == IntentStatus::Claimed
                    && ci.claimed_by.as_deref() == Some(self.ctx.actor_id.as_str())
            });
        if self.worker_finished_cleanly
            || self.aborted_by_error
            || self.aborted_by_ban.is_some()
            || !still_claimed_by_self
        {
            return false;
        }
        let stall_prefix = self
            .stall_break
            .as_deref()
            .map(|reason| format!("[STALLGUARD] Probing was stopped early: {reason}\n"))
            .unwrap_or_default();
        let settlement_content = if self.ablation.falsification_gate {
            format!(
                "[HOLMES-CTRL:{}] {}[MANDATORY SETTLEMENT PHASE — execution and network tools disabled]\n\
                 Active probing has ended for this attempt. Use the settlement write-back tools (`propose_finding`, `record_primitive`, `invalidate_primitive`, `discover_asset`, `record_dead_end`, `calibrate_origin_baseline`, `record_risk_coverage`, `upsert_hypothesis`, `record_cognition_note`, `fs_write`, `fs_read`, `complete_intent`) to persist verified results:\n\
                 1. Call `propose_finding` for each reproducible security defect confirmed so far that is not yet logged.\n\
                 2. Call `discover_asset`, `record_primitive`, `upsert_hypothesis`, or `record_cognition_note` for verified assets, capabilities, hypotheses, or behavioral notes.\n\
                 3. Append concise `[OBSERVED]`, `[INFERRED]`, or `[LEAD-FOR-PLANNER]` takeaways to `RECON_STATE.md` (`mode=\"append\"`).\n\
                 4. Settle your intent via `complete_intent` with a valid 5-state `verdict` (`kind` = `recon_mapped | broken | narrowed | opaque | gate_blocked`) grounded in on-wire `artifact_hashes` (if `complete_intent` returns an error on turn 1, repair the cited hashes or switch `verdict.kind` to `opaque` / `gate_blocked` on turn 2).",
                self.control_nonce, stall_prefix
            )
        } else {
            format!(
                "[HOLMES-CTRL:{}] {}[MANDATORY SETTLEMENT PHASE — execution and network tools disabled]\n\
                 Active probing has ended for this attempt. Use the settlement write-back tools (`propose_finding`, `record_primitive`, `invalidate_primitive`, `discover_asset`, `record_dead_end`, `calibrate_origin_baseline`, `record_risk_coverage`, `fs_write`, `fs_read`, `complete_intent`) to persist verified results:\n\
                 1. Call `propose_finding` for each reproducible security defect confirmed so far that is not yet logged.\n\
                 2. Call `discover_asset` or `record_primitive` for newly verified assets or capabilities.\n\
                 3. Append concise `[OBSERVED]`, `[INFERRED]`, or `[LEAD-FOR-PLANNER]` takeaways to `RECON_STATE.md` (`mode=\"append\"`).\n\
                 4. Call `complete_intent` if verification for this intent is finished; otherwise return a 1-sentence checkpoint summary of coverage and remaining work.",
                self.control_nonce, stall_prefix
            )
        };
        messages.push(LlmMessage::User {
            content: settlement_content,
        });
        true
    }
}

/// Execute ONE already-claimed `Intent` attempt inside `GraphReactor`'s `JoinSet`.
#[allow(clippy::too_many_arguments)]
pub async fn execute_worker_attempt(
    worker_id: String,
    intent: Intent,
    mut sticky_branch: Option<StickyBranchState>,
    mut consecutive_errors: u32,
    executor: ToolExecutor,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    intent_failures: Arc<std::sync::Mutex<HashMap<String, u32>>>,
    lead_inflight: Arc<AtomicUsize>,
    worker_inflight: Arc<AtomicUsize>,
    pre_acquired_inflight: bool,
) -> WorkerAttemptOutcome {
    let broker = executor.broker().clone();
    let _worker_busy_guard = if pre_acquired_inflight {
        InFlightGuard::from_acquired(worker_inflight)
    } else {
        InFlightGuard::acquire(&worker_inflight)
    };
    let mut abort_cleanup_guard = WorkerCleanupOnAbort::new(
        broker.clone(),
        executor.mcp().clone(),
        worker_id.clone(),
        intent.id.clone(),
    );
    let lease_guard = IntentLeaseGuard::spawn(
        broker.store().clone(),
        intent.id.clone(),
        worker_id.clone(),
        WORKER_INTENT_LEASE_MS,
    );

    let use_strong = matches!(
        intent.kind,
        IntentKind::DeepDive | IntentKind::Chain | IntentKind::ProbeSynthesis
    ) || intent.escalation_tier >= 2
        || !intent.source_primitive_ids.is_empty();
    let (provider, model) = if use_strong {
        (
            Arc::clone(&config.models.strong_provider),
            config.models.strong_model.clone(),
        )
    } else {
        (
            Arc::clone(&config.models.fast_provider),
            config.models.fast_model.clone(),
        )
    };

    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: worker_id.clone(),
        active_intent_id: Some(intent.id.clone()),
    };
    let intent_ws_rel = broker.ensure_intent_workspace(&intent.id);
    let _ = executor.mcp().all_tools().await;
    let frozen_evo = executor.effective_evolution_snapshot();
    let worker_tuning = frozen_evo.tuning.resolve_for_model(&model);
    let state_r = broker.store().read_arc().unwrap_or_default();
    let attempt_start_rev = state_r.revision;
    let seen_auth_prims: BTreeSet<String> = state_r
        .primitives
        .iter()
        .filter(|(_, prim)| is_active_auth_session_primitive(prim))
        .map(|(pid, _)| pid.clone())
        .collect();
    let target_origins = extract_intent_target_origins(&state_r, &intent);
    let seen_origin_findings: BTreeSet<String> = if target_origins.is_empty() {
        BTreeSet::new()
    } else {
        state_r
            .findings
            .iter()
            .filter(|(_, f)| {
                f.status != FindingStatus::Rejected
                    && holmes_kernel::extract_finding_origins(f)
                        .iter()
                        .any(|o| target_origins.contains(o))
            })
            .map(|(fid, _)| fid.clone())
            .collect()
    };
    let CompiledWorkerContext {
        system,
        initial_messages: mut messages,
        lens_json,
    } = ContextCompiler::compile_worker_turn(
        &state_r,
        &broker,
        WorkerCompileParams {
            worker_id: &worker_id,
            intent: &intent,
            intent_ws_rel: &intent_ws_rel,
            evolution: &frozen_evo,
            max_mounted_playbooks: worker_tuning.max_mounted_playbooks,
            ablation: config.ablation,
            appendix: config.system_prompt_appendix.as_deref(),
            sticky_branch: sticky_branch.as_ref(),
        },
    );
    drop(state_r);
    let worker_trace =
        TraceRecorder::new(broker.clone(), "worker", worker_id.clone()).with_intent_id(&intent.id);

    let mut hooks = WorkerTurnHooks {
        broker: &broker,
        executor: &executor,
        ctx: &ctx,
        intent: &intent,
        lens_json: &lens_json,
        ablation: config.ablation,
        consecutive_errors: &mut consecutive_errors,
        intent_failures: &intent_failures,
        aborted_by_error: false,
        stopped_externally_flag: false,
        last_llm_error: None,
        final_worker_text: String::new(),
        settlement_summary: None,
        worker_finished_cleanly: false,
        escalated_early: false,
        aborted_by_ban: None,
        seen_auth_prims,
        target_origins,
        seen_origin_findings,
        self_recorded_prims: BTreeSet::new(),
        attempt_proposed_finding_ids: BTreeSet::new(),
        attempt_trace: crate::lineage::AttemptTrace::start(now_ms()),
        attempt_stall: crate::stall_guard::AttemptStall::default(),
        stall_break: None,
        control_nonce: String::new(),
        last_web_intel_enabled: false,
    };
    let active_turn_budget = if intent.fast_settlement_only {
        2
    } else if intent.id.starts_with("int-seed-recon-") {
        config
            .max_worker_turns_per_intent
            .min(frozen_evo.tuning.recon_seed_turn_budget.max(1))
    } else {
        config.max_worker_turns_per_intent
    };
    let runner_cfg = TurnRunnerConfig {
        broker: broker.clone(),
        usage: Some(usage),
        actor_role: ActorRole::Worker,
        actor_id: worker_id.clone(),
        system,
        priority_lane: PriorityLane::BackgroundYielding { lead_inflight },
        model_route: ModelRoute::Single { provider, model },
        operational_gate: OperationalGate::WaitWhilePaused,
        trace: worker_trace,
        fallback_trace: None,
        lease_lost: Some(lease_guard.lease_lost_flag()),
        max_tool_output_chars: worker_tuning.max_tool_output_chars,
        batch_cancel_error_json: "{\"error\":\"skipped: mission stopped or lease lost\"}",
        active_phase: PhaseSpec {
            initial_turn_budget: active_turn_budget,
            temperature: Some(0.2),
            token_policy: TokenEscalationPolicy::worker_active(),
            rate_limit_retry: None,
            idle_timeout: effective_stream_idle_timeout(),
            max_wall: effective_worker_max_wall(),
            enable_sliding_compaction: true,
            user_delta_cb: None,
        },
        settlement_phase: (worker_tuning.enable_two_stage_settlement
            || config.ablation.falsification_gate)
            .then(|| SettlementSpec {
                turn_budget: 2,
                temperature: Some(0.1),
                token_policy: TokenEscalationPolicy::worker_settlement(),
                idle_timeout: effective_stream_idle_timeout(),
                max_wall: effective_worker_max_wall(),
                trace_phase_label: Some("settlement"),
            }),
    };
    let outcome = TurnRunner::run(runner_cfg, &mut messages, &mut cancel_rx, &mut hooks).await;
    if matches!(
        outcome.active_stop,
        PhaseStopReason::Cancelled | PhaseStopReason::OperationalNotActive(_)
    ) || matches!(
        outcome.settlement_stop,
        Some(PhaseStopReason::Cancelled | PhaseStopReason::OperationalNotActive(_))
    ) {
        hooks.stopped_externally_flag = true;
    }

    let aborted_by_error = hooks.aborted_by_error;
    let stopped_externally_flag = hooks.stopped_externally_flag;
    let last_llm_error = hooks.last_llm_error;
    let final_worker_text = hooks.final_worker_text;
    let settlement_summary = hooks.settlement_summary;
    let worker_finished_cleanly = hooks.worker_finished_cleanly;
    let escalated_early = hooks.escalated_early;
    let aborted_by_ban = hooks.aborted_by_ban;
    let self_recorded_prims = hooks.self_recorded_prims;
    let attempt_proposed_finding_ids = hooks.attempt_proposed_finding_ids;
    let attempt_trace = hooks.attempt_trace;

    let attach_capsule = |target: &mut Intent, status: IntentStatus, summary: Option<&str>| {
        if config.ablation.lineage_capsule
            && let Some(hash) = crate::lineage::persist_capsule(
                &broker,
                &worker_id,
                target,
                &attempt_trace,
                status,
                &final_worker_text,
                summary,
                now_ms(),
            )
        {
            target.lineage_capsule_hash = Some(hash);
        }
    };
    let settle_with_cas = |mut build_next: Box<dyn FnMut(&Intent) -> Intent>| -> bool {
        matches!(
            broker
                .store()
                .settle_claimed_intent_cas(&worker_id, &intent.id, |ci| {
                    *ci = build_next(ci);
                }),
            Ok(Some(_))
        )
    };

    if let Some(ref reason) = aborted_by_ban
        && let Ok(cur_st) = broker.store().read_arc()
        && let Some(cur_int) = cur_st.intents.get(&intent.id)
        && cur_int.status == IntentStatus::Claimed
        && cur_int.claimed_by.as_deref() == Some(worker_id.as_str())
    {
        let mut probe_pruned = cur_int.clone();
        attach_capsule(&mut probe_pruned, IntentStatus::Pruned, None);
        let cap_hash = probe_pruned.lineage_capsule_hash.clone();
        let prune_note = preview_chars(reason, 240);
        if settle_with_cas(Box::new(move |ci| {
            let mut pruned = ci.clone();
            pruned.status = IntentStatus::Pruned;
            pruned.claimed_by = None;
            pruned.lease_expires_at_ms = None;
            pruned.parked_by_guard = false;
            pruned.prune_reason = Some(prune_note.clone());
            if cap_hash.is_some() {
                pruned.lineage_capsule_hash = cap_hash.clone();
            }
            pruned
        })) {
            record_system_reply(
                &broker,
                format!(
                    "🚫 Worker `{worker_id}` stopped intent `{}`: {reason}",
                    intent.id
                ),
            );
        }
    }

    abort_cleanup_guard.clear_active_intent();
    if *cancel_rx.borrow() || stopped_externally_flag {
        let _ = settle_with_cas(Box::new(|ci| {
            let mut reopened = ci.clone();
            reopened.status = IntentStatus::Open;
            reopened.claimed_by = None;
            reopened.lease_expires_at_ms = None;
            reopened.parked_by_guard = false;
            reopened
        }));
        abort_cleanup_guard.disarm();
        return WorkerAttemptOutcome {
            worker_id,
            sticky_branch,
            consecutive_errors,
            backoff: None,
        };
    }

    let mut backoff = None;
    if aborted_by_error {
        consecutive_errors = consecutive_errors.saturating_add(1);
        let fail_count = {
            let mut g = intent_failures.lock().unwrap_or_else(|e| e.into_inner());
            let c = g.entry(intent.id.clone()).or_insert(0);
            *c = c.saturating_add(1);
            *c
        };
        if fail_count >= 3 {
            let err_msg = last_llm_error.unwrap_or_else(|| "LLM provider error".into());
            let mut probe_pruned = intent.clone();
            attach_capsule(&mut probe_pruned, IntentStatus::Pruned, None);
            let cap_hash = probe_pruned.lineage_capsule_hash.clone();
            let prune_note = preview_chars(
                &format!("Paused after {fail_count} consecutive LLM errors: {err_msg}"),
                240,
            );
            let settled_ok = settle_with_cas(Box::new(move |ci| {
                let mut pruned = ci.clone();
                pruned.status = IntentStatus::Pruned;
                pruned.claimed_by = None;
                pruned.lease_expires_at_ms = None;
                pruned.parked_by_guard = false;
                pruned.prune_reason = Some(prune_note.clone());
                if cap_hash.is_some() {
                    pruned.lineage_capsule_hash = cap_hash.clone();
                }
                pruned
            }));
            if settled_ok && fail_count == 3 {
                record_system_reply(
                    &broker,
                    format!(
                        "⚠ Swarm worker `{worker_id}` paused intent `{}` after 3 consecutive LLM errors ({err_msg}). Verify your LLM Provider API key, Base URL, and model names in System Settings.",
                        intent.id
                    ),
                );
            }
        } else {
            let _ = settle_with_cas(Box::new(|ci| {
                let mut reopened = ci.clone();
                reopened.status = IntentStatus::Open;
                reopened.claimed_by = None;
                reopened.lease_expires_at_ms = None;
                reopened.parked_by_guard = false;
                reopened
            }));
        }
        let backoff_ms = match consecutive_errors {
            1 => 2_000,
            2 => 5_000,
            3 => 12_000,
            _ => 30_000,
        };
        backoff = Some(Duration::from_millis(backoff_ms));
    } else if let Ok(cur_st) = broker.store().read_arc()
        && let Some(cur_int) = cur_st.intents.get(&intent.id)
        && cur_int.status == IntentStatus::Claimed
        && cur_int.claimed_by.as_deref() == Some(worker_id.as_str())
    {
        let executed_any_tool_in_run = !attempt_trace.is_empty();
        if config.ablation.falsification_gate {
            // Layer 1 (#108): If this worker attempt recorded or appended at least one live,
            // non-falsified on-chain Finding backed by registered artifacts, synthesize a
            // kernel-validated `SettlementVerdict::Broken` instead of mislabeling the productive
            // attempt `Exhausted` (which would trigger redundant Strategist continuation churn).
            let auto_broken = {
                let resolve_live_primary = |start_id: &str| -> Option<String> {
                    let mut cur = start_id;
                    for _ in 0..4 {
                        let f = cur_st.findings.get(cur)?;
                        if f.status != FindingStatus::Rejected {
                            return Some(f.id.clone());
                        }
                        cur = f.signoff.as_ref()?.merged_into.as_deref()?;
                    }
                    None
                };

                let mut matched_fids = BTreeSet::new();
                for raw_id in &attempt_proposed_finding_ids {
                    if let Some(live_id) = resolve_live_primary(raw_id) {
                        matched_fids.insert(live_id);
                    }
                }
                for f in cur_st.findings.values() {
                    let created_in_attempt =
                        f.proposed_at_revision > attempt_start_rev && f.proposed_by == worker_id;
                    let appended_in_attempt = f.instances.iter().any(|inst| {
                        inst.proposed_at_revision > attempt_start_rev
                            && inst.proposed_by == worker_id
                    });
                    if (created_in_attempt || appended_in_attempt)
                        && let Some(live_id) = resolve_live_primary(&f.id)
                    {
                        matched_fids.insert(live_id);
                    }
                }

                let mut valid_fids = BTreeSet::new();
                let mut ev_hashes = BTreeSet::new();
                let mut verified_prim_candidates = BTreeSet::new();
                let mut any_verified_finding = false;
                for fid in matched_fids {
                    let Some(f) = cur_st.findings.get(&fid) else {
                        continue;
                    };
                    if f.status == FindingStatus::Rejected {
                        continue;
                    }
                    let last_falsified = f.verifications.last().is_some_and(|r| {
                        r.outcome == holmes_kernel::VerificationOutcome::Falsified
                    });
                    if f.status == FindingStatus::Candidate && last_falsified {
                        continue;
                    }
                    if matches!(f.status, FindingStatus::Verified | FindingStatus::Signed) {
                        any_verified_finding = true;
                        verified_prim_candidates.extend(f.primitive_ids.iter().cloned());
                    }
                    for h in &f.artifact_hashes {
                        if ev_hashes.len() < 32 && cur_st.artifacts.contains_key(h) {
                            ev_hashes.insert(h.clone());
                        }
                    }
                    for inst in &f.instances {
                        if inst.proposed_at_revision > attempt_start_rev
                            && inst.proposed_by == worker_id
                        {
                            for h in &inst.artifact_hashes {
                                if ev_hashes.len() < 32 && cur_st.artifacts.contains_key(h) {
                                    ev_hashes.insert(h.clone());
                                }
                            }
                        }
                    }
                    valid_fids.insert(fid);
                }
                if any_verified_finding {
                    verified_prim_candidates.extend(self_recorded_prims.iter().cloned());
                }

                if !valid_fids.is_empty() && !ev_hashes.is_empty() {
                    let cand_verdict = holmes_kernel::SettlementVerdict::Broken {
                        finding_ids: valid_fids.clone(),
                        evidence_hashes: ev_hashes.clone(),
                    };
                    cur_st
                        .validate_settlement_verdict(
                            ActorRole::Worker,
                            cur_int,
                            &cand_verdict,
                            worker_tuning.max_open_seams_per_verdict,
                        )
                        .ok()
                        .map(|_| {
                            (
                                cand_verdict,
                                valid_fids,
                                ev_hashes,
                                verified_prim_candidates,
                            )
                        })
                } else {
                    None
                }
            };

            if let Some((auto_verdict, valid_fids, ev_hashes, prims_to_verify)) = auto_broken {
                for pid in prims_to_verify {
                    if let Some(existing_p) = cur_st.primitives.get(&pid)
                        && !existing_p.invalidated
                        && !existing_p.verified
                    {
                        let mut upgraded = existing_p.clone();
                        upgraded.verified = true;
                        let _ = broker.store().record_primitive(
                            ActorRole::Worker,
                            &worker_id,
                            upgraded,
                        );
                    }
                }
                let joined = valid_fids
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let auto_summary = match settlement_summary
                    .as_deref()
                    .or_else(|| {
                        (!final_worker_text.trim().is_empty()).then_some(final_worker_text.as_str())
                    })
                    .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                    .map(|l| preview_chars(l.trim(), 200))
                {
                    Some(cp) => format!(
                        "[AUTO-SETTLED Broken: {joined}] {cp} (residual surfaces tracked by EndpointCoverage)"
                    ),
                    None => format!(
                        "[AUTO-SETTLED Broken: {joined}] Confirmed on-chain finding(s); residual unprobed surfaces remain tracked by EndpointCoverage."
                    ),
                };
                let mut probe_done = cur_int.clone();
                attach_capsule(
                    &mut probe_done,
                    IntentStatus::Completed,
                    Some(&auto_summary),
                );
                let cap_hash = probe_done.lineage_capsule_hash.clone();
                let _ = settle_with_cas(Box::new(move |ci| {
                    let mut next = ci.clone();
                    next.status = IntentStatus::Completed;
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;
                    next.parked_by_guard = false;
                    next.fast_settlement_only = false;
                    next.attempt_count = ci.attempt_count.saturating_add(1);
                    next.settlement_verdict = Some(auto_verdict.clone());
                    next.evidence_artifact_hashes
                        .extend(ev_hashes.iter().cloned());
                    next.outcome_summary = Some(preview_chars(&auto_summary, 460));
                    if cap_hash.is_some() {
                        next.lineage_capsule_hash = cap_hash.clone();
                    }
                    next
                }));
            } else {
                let mut probe_next = cur_int.clone();
                let planned_status = if !use_strong && cur_int.escalation_tier < 2 {
                    IntentStatus::Open
                } else {
                    IntentStatus::Exhausted
                };
                attach_capsule(
                    &mut probe_next,
                    planned_status,
                    settlement_summary.as_deref(),
                );
                let cap_hash = probe_next.lineage_capsule_hash.clone();
                let settle_sum_cl = settlement_summary.clone();
                let final_txt_cl = final_worker_text.clone();
                let worker_id_cl = worker_id.clone();
                let budget_turns = active_turn_budget;
                let _ = settle_with_cas(Box::new(move |ci| {
                    let mut next = ci.clone();
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;
                    next.parked_by_guard = false;
                    if !use_strong && ci.escalation_tier < 2 {
                        next.status = IntentStatus::Open;
                        next.attempt_count = ci.attempt_count.saturating_add(1);
                        next.escalation_tier = 2;
                        next.fast_settlement_only = executed_any_tool_in_run;
                        let checkpoint = settle_sum_cl
                            .as_deref()
                            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                            .map(|l| preview_chars(l.trim(), 180));
                        next.outcome_summary = Some(match checkpoint {
                            Some(cp) => format!(
                                "Tier-1 worker `{worker_id_cl}` exited without valid SettlementVerdict after {budget_turns}-turn budget ({cp}); escalated to Tier-2 specialist."
                            ),
                            None => format!(
                                "Tier-1 worker `{worker_id_cl}` exited without valid SettlementVerdict; escalated to Tier-2 specialist."
                            ),
                        });
                    } else {
                        next.status = IntentStatus::Exhausted;
                        next.attempt_count = ci.attempt_count.saturating_add(1);
                        next.fast_settlement_only = false;
                        let checkpoint = settle_sum_cl
                            .as_deref()
                            .or_else(|| {
                                (!final_txt_cl.trim().is_empty()).then_some(final_txt_cl.as_str())
                            })
                            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                            .map(|l| preview_chars(l.trim(), 240));
                        next.outcome_summary = Some(match checkpoint {
                            Some(cp) => format!(
                                "[EXHAUSTED after {budget_turns} turns without valid SettlementVerdict] {cp}"
                            ),
                            None => {
                                "Worker exited without valid SettlementVerdict under falsification_gate"
                                    .into()
                            }
                        });
                    }
                    if cap_hash.is_some() {
                        next.lineage_capsule_hash = cap_hash.clone();
                    }
                    next
                }));
            }
        } else {
            let mut probe_next = cur_int.clone();
            let planned_status =
                if !worker_finished_cleanly && !use_strong && cur_int.escalation_tier < 2 {
                    IntentStatus::Open
                } else if !worker_finished_cleanly {
                    IntentStatus::Exhausted
                } else {
                    IntentStatus::Completed
                };
            attach_capsule(
                &mut probe_next,
                planned_status,
                settlement_summary.as_deref(),
            );
            let cap_hash = probe_next.lineage_capsule_hash.clone();
            let settle_sum_cl = settlement_summary.clone();
            let final_txt_cl = final_worker_text.clone();
            let worker_id_cl = worker_id.clone();
            let budget_turns = active_turn_budget;
            let _ = settle_with_cas(Box::new(move |ci| {
                let mut next = ci.clone();
                next.claimed_by = None;
                next.lease_expires_at_ms = None;
                next.parked_by_guard = false;
                if !worker_finished_cleanly && !use_strong && ci.escalation_tier < 2 {
                    next.status = IntentStatus::Open;
                    next.attempt_count = ci.attempt_count.saturating_add(1);
                    next.escalation_tier = 2;
                    let checkpoint = settle_sum_cl
                        .as_deref()
                        .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                        .map(|l| preview_chars(l.trim(), 180));
                    next.outcome_summary = Some(match checkpoint {
                        Some(cp) => format!(
                            "Tier-1 worker `{worker_id_cl}` exhausted {budget_turns}-turn budget ({cp}); escalated to Tier-2 General model."
                        ),
                        None => format!(
                            "Tier-1 worker `{worker_id_cl}` exhausted {budget_turns}-turn budget while actively probing; escalated to Tier-2 General model for continuation."
                        ),
                    });
                } else if !worker_finished_cleanly {
                    next.status = IntentStatus::Exhausted;
                    next.attempt_count = ci.attempt_count.saturating_add(1);
                    let checkpoint = settle_sum_cl
                        .as_deref()
                        .or_else(|| {
                            (!final_txt_cl.trim().is_empty()).then_some(final_txt_cl.as_str())
                        })
                        .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                        .map(|l| preview_chars(l.trim(), 240));
                    next.outcome_summary = Some(match checkpoint {
                        Some(cp) => format!("[EXHAUSTED after {budget_turns} turns] {cp}"),
                        None => format!(
                            "Exhausted {budget_turns}-turn worker budget before completion; inspect RECON_STATE.md & artifacts and dispatch continuation intent."
                        ),
                    });
                } else {
                    next.status = IntentStatus::Completed;
                    if next.outcome_summary.is_none() && !final_txt_cl.is_empty() {
                        let first_line = final_txt_cl
                            .lines()
                            .find(|l| !l.trim().is_empty())
                            .unwrap_or(&final_txt_cl);
                        next.outcome_summary = Some(preview_chars(first_line.trim(), 280));
                    }
                }
                if cap_hash.is_some() {
                    next.lineage_capsule_hash = cap_hash.clone();
                }
                next
            }));
        }
    }

    if config.ablation.lineage_capsule && !attempt_trace.is_empty() {
        let capsule_target = broker.store().read_arc().ok().and_then(|cur_st| {
            let cur_int = cur_st.intents.get(&intent.id)?;
            let untouched = cur_int.lineage_capsule_hash == intent.lineage_capsule_hash;
            let is_closed = !matches!(cur_int.status, IntentStatus::Open | IntentStatus::Claimed);
            let is_escalated_open = escalated_early
                && cur_int.status == IntentStatus::Open
                && cur_int.escalation_tier >= 2
                && cur_int.claimed_by.is_none();
            (untouched && (is_closed || is_escalated_open)).then(|| cur_int.clone())
        });
        if let Some(capsule_target) = capsule_target
            && let Some(hash) = crate::lineage::persist_capsule(
                &broker,
                &worker_id,
                &capsule_target,
                &attempt_trace,
                capsule_target.status,
                &final_worker_text,
                settlement_summary.as_deref(),
                now_ms(),
            )
        {
            for _ in 0..6 {
                let Ok(cur_st) = broker.store().read_arc() else {
                    break;
                };
                let Some(cur_int) = cur_st.intents.get(&intent.id) else {
                    break;
                };
                let is_closed =
                    !matches!(cur_int.status, IntentStatus::Open | IntentStatus::Claimed);
                let is_escalated_open = escalated_early
                    && cur_int.status == IntentStatus::Open
                    && cur_int.escalation_tier >= 2
                    && cur_int.claimed_by.is_none();
                if cur_int.lineage_capsule_hash != intent.lineage_capsule_hash
                    || !(is_closed || is_escalated_open)
                {
                    break;
                }
                let mut next = cur_int.clone();
                next.lineage_capsule_hash = Some(hash.clone());
                match broker.store().append_event(
                    cur_st.revision,
                    ActorRole::Runtime,
                    "lineage-capsule",
                    Event::IntentUpserted { intent: next },
                ) {
                    Ok(_) => break,
                    Err(holmes_kernel::Error::Conflict { .. }) => continue,
                    Err(_) => break,
                }
            }
        }
    }

    if let Ok(st_after) = broker.store().read_arc() {
        let made_prim_call = attempt_trace
            .calls()
            .iter()
            .any(|c| c.ok && matches!(c.tool.as_str(), "record_primitive" | "save_auth_profile"));
        let unlocked_prims = st_after
            .primitives
            .iter()
            .filter(|(pid, prim)| {
                !prim.invalidated
                    && (self_recorded_prims.contains(pid.as_str())
                        || (made_prim_call
                            && prim.recorded_at_revision > attempt_start_rev
                            && intent.target.as_deref().is_none_or(|it| {
                                prim.target == it
                                    || it == "*"
                                    || prim.target == "*"
                                    || prim
                                        .target
                                        .trim_end_matches('/')
                                        .eq_ignore_ascii_case(it.trim_end_matches('/'))
                            }))
                        || attempt_trace.calls().iter().any(|c| {
                            c.tool == "record_primitive"
                                && (c.args.contains(pid.as_str()) || c.gist.contains(pid.as_str()))
                        }))
            })
            .map(|(pid, _)| pid.clone())
            .collect();
        let recent_calls = attempt_trace
            .calls()
            .iter()
            .rev()
            .take(8)
            .rev()
            .map(|c| {
                format!(
                    "- #{}: {}({}) -> {}",
                    c.seq,
                    c.tool,
                    preview_chars(&c.args, 90),
                    preview_chars(&c.gist, 90)
                )
            })
            .collect();
        let takeaway = st_after
            .intents
            .get(&intent.id)
            .and_then(|i| i.outcome_summary.clone())
            .or_else(|| settlement_summary.clone())
            .unwrap_or_else(|| preview_chars(final_worker_text.trim(), 200));
        let next_sticky = StickyBranchState {
            intent_id: intent.id.clone(),
            intent_title: intent.title.clone(),
            target: intent.target.clone(),
            primitive_ids: unlocked_prims,
            takeaway,
            recent_calls,
        };
        let keep_browser_warm = config.ablation.lineage_capsule
            && next_sticky.target.is_some()
            && st_after
                .next_claimable_intents(&worker_id, now_ms(), 8)
                .iter()
                .any(|cand| {
                    cand.target == next_sticky.target && is_sticky_continuation(&next_sticky, cand)
                });
        sticky_branch = Some(next_sticky);
        if !keep_browser_warm {
            broker.browser_manager().close_actor_slots(&worker_id).await;
            executor
                .mcp()
                .close_actor_chrome_hook_slots(&st_after.case_id, &worker_id)
                .await;
        }
    }
    abort_cleanup_guard.disarm();

    WorkerAttemptOutcome {
        worker_id,
        sticky_branch,
        consecutive_errors,
        backoff,
    }
}
