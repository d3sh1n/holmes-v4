//! Lightweight `Spec-Repair` node for runtime `E4` (`v4.2.2` `P3.1`).
//!
//! Orthogonal separation from full-ledger `E6 Curator`:
//! - Targets at most `2` findings whose latest verification receipt is `NeedsRepair` (with a
//!   non-empty `repair_hint`) or exhausted `Inconclusive`.
//! - Patches **exclusively** `{ "finding_id", "verification" }` via `curate_findings`, dropping
//!   prose/merge/granularity fields so runtime repair completes in `< 1,500` output tokens without
//!   monopolizing the Curator slot or timing out at `180s`.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use holmes_kernel::{ActorRole, CaseOperationalState, CaseState, Finding, FindingStatus};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use tokio::sync::watch;

use super::curator::{
    CuratorJobGuard, CuratorRunSummary, spec_repair_status_slot, try_claim_spec_repair_job,
};
use crate::Result;
use crate::engine::AblationSwitches;
use crate::loop_engine::{
    AfterBatchAction, AfterToolAction, CURATOR_FAST_FALLBACK_MAX_WALL_SECS, LoopPhase, ModelRoute,
    NoToolCallsDecision, OperationalGate, PhaseSpec, PhaseStopReason, PriorityLane,
    TokenEscalationPolicy, TurnHooks, TurnRunner, TurnRunnerConfig, effective_curator_max_wall,
    effective_max_wall, effective_stream_idle_timeout,
};
use crate::mcp::McpRegistry;
use crate::provider::{LlmMessage, LlmProvider, LlmResponse, ToolCall, ToolDefinition};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use crate::trace::{TraceRecorder, UsageTracker};

pub const SPEC_REPAIR_SYSTEM_PROMPT: &str = "\
You are Holmes Spec-Repair (`ActorRole::Curator`), a focused runtime verification-spec repair specialist.\n\
Keep internal reasoning concise (<= 120 words).\n\
Your responsibility during runtime `E4` is resolving the `1..=2` target `NeedsRepair` finding(s) using their `last_verification_repair_hint`, verification summary, and cited HTTP artifacts (`fs_read` on `artifacts/<hash>` only when needed):\n\
- If the replay spec or assertion needs fixing, call `curate_findings` with `patches: [{\"finding_id\": \"...\", \"verification\": { ... }}]`.\n\
- If `last_verification_repair_hint` explicitly says the wire evidence proves only a lower-severity/hygiene anomaly (e.g. downgrade to `low`/`info` unless unavailable authenticated state-change is proven), downgrade `severity_candidate` and narrow `claim` to match the proven wire evidence (optionally alongside `verification`) instead of fabricating unauthenticated assertions that will fail 401; or supply `archive_reason` if the claim is fundamentally unprovable.\n\
- Omit `title`, `summary`, `impact`, `remediation`, `merged_into`, and `granularity` (full deduplication and report polishing run later during quiescent `E6`).";

struct SpecRepairHooks<'a> {
    broker: &'a RuntimeBroker,
    executor: &'a ToolExecutor,
    ctx: &'a ToolContext,
    ablation: AblationSwitches,
    fallback_state: Arc<CaseState>,
    allowed_ids: &'a BTreeSet<String>,
    job_guard: &'a CuratorJobGuard,
    summary: &'a mut CuratorRunSummary,
    reverify_set: &'a mut BTreeSet<String>,
    did_curate: bool,
    did_read: bool,
    curate_had_error: bool,
}

#[async_trait]
impl TurnHooks for SpecRepairHooks<'_> {
    async fn initial_tools(&mut self) -> Vec<ToolDefinition> {
        let st = self
            .broker
            .store()
            .read_arc()
            .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
        self.executor
            .definitions_for_context(self.ctx, &st, self.ablation)
            .into_iter()
            .filter(|d| matches!(d.name.as_str(), "curate_findings" | "fs_read"))
            .collect()
    }

    fn on_fallback_activated(
        &mut self,
        _phase: LoopPhase,
        _turn_index: usize,
        _primary_err: &str,
        fallback_model: &str,
    ) {
        let fm = fallback_model.to_string();
        self.job_guard.update(|st| {
            st.phase = format!("Spec-Repair 主模型繁忙，已切换高速模型 `{fm}` 修补复现规约…");
        });
    }

    fn on_no_tool_calls(
        &mut self,
        _phase: LoopPhase,
        turn_index: usize,
        resp: &LlmResponse,
        messages: &mut Vec<LlmMessage>,
    ) -> NoToolCallsDecision {
        if turn_index == 0 && (resp.usage.output_tokens >= 900 || resp.reasoning_exhausted) {
            messages.push(LlmMessage::User {
                content: "[SPEC-REPAIR COMMIT TURN] Immediately call `curate_findings` with `patches: [{\"finding_id\": \"...\", \"verification\": { ... }}]`."
                    .into(),
            });
            return NoToolCallsDecision::ContinueNextTurn;
        }
        NoToolCallsDecision::FinishPhase
    }

    fn on_assistant_tool_turn(
        &mut self,
        _phase: LoopPhase,
        _turn_index: usize,
        _resp: &LlmResponse,
    ) {
        self.did_curate = false;
        self.did_read = false;
        self.curate_had_error = false;
    }

    async fn execute_tool(&mut self, _phase: LoopPhase, tc: &ToolCall) -> ToolExecutionOutput {
        if tc.name == "curate_findings" {
            // Preserve provider-flagged malformed/truncated JSON calls so `ToolExecutor` reports
            // `__truncated_by_max_tokens` and `TurnRunner` escalates `max_tokens` on the next turn.
            if tc.arguments.get("__malformed_json_args").is_some() {
                return self
                    .executor
                    .execute(self.ctx, "curate_findings", tc.arguments.clone())
                    .await;
            }
            let cur_state = self
                .broker
                .store()
                .read_arc()
                .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
            let mut filtered_patches = Vec::new();
            if let Some(arr) = tc.arguments.get("patches").and_then(Value::as_array) {
                for item in arr {
                    let Some(fid) = item
                        .get("finding_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|id| self.allowed_ids.contains(*id))
                    else {
                        continue;
                    };
                    let mut patch_obj = serde_json::Map::new();
                    patch_obj.insert("finding_id".into(), Value::String(fid.to_string()));
                    let mut has_action = false;
                    if let Some(ver) = item.get("verification").filter(|v| !v.is_null()) {
                        patch_obj.insert("verification".into(), ver.clone());
                        has_action = true;
                    }
                    // Allow strictly downward `severity_candidate` recalibration when Blind Judge's
                    // `repair_hint` asks to downgrade an over-claimed Candidate (never upward).
                    if let Some(sev_val) = item.get("severity_candidate").filter(|v| !v.is_null())
                        && let Ok(next_sev) = serde_json::from_value::<
                            holmes_kernel::SeverityCandidate,
                        >(sev_val.clone())
                        && cur_state
                            .findings
                            .get(fid)
                            .is_some_and(|f| next_sev.severity_rank() < f.severity_candidate.severity_rank())
                    {
                        patch_obj.insert("severity_candidate".into(), sev_val.clone());
                        has_action = true;
                    }
                    if let Some(cl) = item
                        .get("claim")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        patch_obj.insert("claim".into(), Value::String(cl.to_string()));
                        has_action = true;
                    }
                    if let Some(ar) = item
                        .get("archive_reason")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        patch_obj.insert("archive_reason".into(), Value::String(ar.to_string()));
                        has_action = true;
                    }
                    if has_action {
                        filtered_patches.push(Value::Object(patch_obj));
                    }
                }
            }
            if filtered_patches.is_empty() {
                return ToolExecutionOutput {
                    content: "{\"error\":\"Spec-Repair accepts only `patches` containing `finding_id` plus `verification`, downward `severity_candidate`, narrowed `claim`, or `archive_reason` for the targeted NeedsRepair finding(s).\"}".into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
            return self
                .executor
                .execute(
                    self.ctx,
                    "curate_findings",
                    json!({ "patches": filtered_patches }),
                )
                .await;
        }
        if tc.name != "fs_read" {
            return ToolExecutionOutput {
                content: "{\"error\":\"Only `fs_read` and `curate_findings` are available during runtime Spec-Repair.\"}".into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        self.executor
            .execute(self.ctx, &tc.name, tc.arguments.clone())
            .await
    }

    fn after_tool_call(
        &mut self,
        _phase: LoopPhase,
        tc: &ToolCall,
        out: &ToolExecutionOutput,
        _duration_ms: u64,
    ) -> AfterToolAction {
        if tc.name == "fs_read" {
            self.did_read = true;
        }
        if tc.name == "curate_findings" {
            self.did_curate = true;
            if out.is_error {
                self.curate_had_error = true;
            } else if let Ok(val) = serde_json::from_str::<Value>(&out.content) {
                self.summary.updated_count += val
                    .get("updated")
                    .and_then(Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0);
                self.summary.archived_count += val
                    .get("archived")
                    .and_then(Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0);
                if val
                    .get("errors")
                    .and_then(Value::as_array)
                    .is_some_and(|e| !e.is_empty())
                {
                    self.curate_had_error = true;
                }
                if let Some(arr) = val.get("reverify_queued").and_then(Value::as_array) {
                    for id_val in arr {
                        if let Some(s) = id_val.as_str() {
                            self.reverify_set.insert(s.to_string());
                        }
                    }
                }
                let u_cnt = self.summary.updated_count;
                self.job_guard.update(|st| {
                    st.updated_count = u_cnt;
                });
            }
        }
        AfterToolAction::Continue
    }

    fn after_tool_batch(&mut self, _phase: LoopPhase, turn_index: usize) -> AfterBatchAction {
        if !self.curate_had_error && ((self.did_curate && !self.did_read) || turn_index >= 2) {
            AfterBatchAction::FinishPhase
        } else {
            AfterBatchAction::Continue
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_spec_repair_pass(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    usage_tracker: Option<Arc<UsageTracker>>,
    already_claimed: bool,
    claimed_case_id: Option<String>,
    target_finding_ids: BTreeSet<String>,
    ablation: AblationSwitches,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<CuratorRunSummary> {
    let fallback_case_id = claimed_case_id.or_else(|| {
        broker
            .store()
            .directory()
            .file_name()
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned)
    });
    let mut pre_guard = if already_claimed {
        fallback_case_id.as_deref().map(|cid| CuratorJobGuard {
            case_id: cid.to_string(),
            slot: spec_repair_status_slot(cid),
            finalized: false,
        })
    } else {
        None
    };

    let state0 = broker.store().read_arc()?;
    let case_id = state0.case_id.clone();
    if !already_claimed
        && !try_claim_spec_repair_job(&case_id, "正在启动单洞 Spec-Repair 修补复现规约…")
    {
        return Err(crate::AgentError::Tool(
            "Spec-Repair / Curator 正在后台运行中".into(),
        ));
    }
    if let Some(mut g) = pre_guard.take() {
        g.finalized = true;
    }
    let mut job_guard = CuratorJobGuard {
        case_id: case_id.clone(),
        slot: spec_repair_status_slot(&case_id),
        finalized: false,
    };

    if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow())
        || state0.operational_state != CaseOperationalState::Active
    {
        let aborted = CuratorRunSummary {
            aborted_by_pause_or_cancel: true,
            ..CuratorRunSummary::default()
        };
        job_guard.finish_err("案件已暂停或停止，已中止 Spec-Repair".into());
        return Ok(aborted);
    }

    let mut active_ids: Vec<String> = state0
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected && target_finding_ids.contains(&f.id))
        .take(2)
        .map(|f: &Finding| f.id.clone())
        .collect();
    active_ids.sort();
    if active_ids.is_empty() {
        let empty = CuratorRunSummary::default();
        job_guard.finish_ok(&empty, None);
        return Ok(empty);
    }

    job_guard.update(|st| {
        st.batches_total = 1;
        st.phase = format!(
            "Spec-Repair：正在按验证提示单点修补 {} 条候选漏洞的 `verification` 规约…",
            active_ids.len()
        );
    });

    let base_exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(ablation)
        .with_deferred_curator_reverify(true)
        .with_reactor_managed_verifiers(true);
    let frozen_evo = Arc::new(base_exec.effective_evolution_snapshot());
    let max_out = frozen_evo.tuning.max_tool_output_chars;
    let executor = base_exec.with_evolution_snapshot(Some(frozen_evo));
    let ctx = ToolContext {
        actor: ActorRole::Curator,
        actor_id: "spec-repair-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    let mut summary = CuratorRunSummary::default();
    let mut reverify_set = BTreeSet::new();

    // `v4.2.3` `P1.6` Step 0: 0-Token deterministic original-artifact replay extraction!
    let mut llm_needed_ids: Vec<String> = Vec::new();
    for fid in &active_ids {
        let mut repaired_step0 = false;
        if let Some(finding) = state0.findings.get(fid)
            && let Some(step0_spec) = crate::tools::try_extract_step0_original_artifact_replay(
                broker.store(),
                &state0,
                finding,
            )
        {
            let out = executor
                .execute(
                    &ctx,
                    "curate_findings",
                    json!({
                        "patches": [{
                            "finding_id": fid,
                            "verification": step0_spec,
                        }]
                    }),
                )
                .await;
            if !out.is_error
                && let Ok(val) = serde_json::from_str::<Value>(&out.content)
            {
                let u = val
                    .get("updated")
                    .and_then(Value::as_array)
                    .map(|a| a.len())
                    .unwrap_or(0);
                if u > 0 {
                    summary.updated_count += u;
                    if let Some(arr) = val.get("reverify_queued").and_then(Value::as_array) {
                        for id_val in arr {
                            if let Some(s) = id_val.as_str() {
                                reverify_set.insert(s.to_string());
                            }
                        }
                    } else {
                        reverify_set.insert(fid.clone());
                    }
                    repaired_step0 = true;
                }
            }
        }
        if !repaired_step0 {
            llm_needed_ids.push(fid.clone());
        }
    }

    if llm_needed_ids.is_empty() {
        let final_st = broker.store().read_arc()?;
        summary.active_findings_after = final_st
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .count();
        summary.reverify_triggered = reverify_set.into_iter().collect();
        summary.curator_summary = format!(
            "Spec-Repair Step 0（0-Token 工件直提）完成：修补复现规约 `{}` 条。",
            summary.updated_count
        );
        job_guard.finish_ok(&summary, None);
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: final_st.case_id.clone(),
            revision: final_st.revision,
        });
        return Ok(summary);
    }

    let state_step1 = broker
        .store()
        .read_arc()
        .unwrap_or_else(|_| Arc::clone(&state0));
    let allowed_step1: BTreeSet<String> = llm_needed_ids.iter().cloned().collect();
    let batch_val = crate::tools::build_compact_findings_batch_json(&state_step1, &llm_needed_ids);
    let current_only = batch_val
        .get("current_batch_findings")
        .cloned()
        .unwrap_or(batch_val);
    let payload_json = serde_json::to_string_pretty(&current_only).unwrap_or_default();

    let mut messages = vec![LlmMessage::User {
        content: format!(
            "Target NeedsRepair finding(s) ({}):\n{payload_json}\n\nInspect `last_verification_repair_hint` and `last_verification_summary` (plus `fs_read` on `artifacts/<hash>` only if exact wire bytes are needed), then call `curate_findings` patching `finding_id` plus `verification`, downward `severity_candidate` + narrowed `claim`, or `archive_reason`.",
            llm_needed_ids.join(", ")
        ),
    }];

    let trace = TraceRecorder::new(broker.clone(), "spec_repair", ctx.actor_id.clone());
    let fallback_trace =
        TraceRecorder::new(broker.clone(), "spec_repair_fallback", ctx.actor_id.clone());
    let model_route = match fast_fallback {
        Some((ref fast_prov, ref fast_mod)) => ModelRoute::WithFastFallback {
            primary_provider: Arc::clone(&provider),
            primary_model: model,
            fallback_provider: Arc::clone(fast_prov),
            fallback_model: fast_mod.clone(),
            fallback_max_wall: effective_max_wall(CURATOR_FAST_FALLBACK_MAX_WALL_SECS),
        },
        None => ModelRoute::Single { provider, model },
    };

    let (_inert_tx, inert_rx) = watch::channel(false);
    let mut run_cancel_rx = cancel_rx.unwrap_or(inert_rx);
    let mut hooks = SpecRepairHooks {
        broker: &broker,
        executor: &executor,
        ctx: &ctx,
        ablation,
        fallback_state: Arc::clone(&state_step1),
        allowed_ids: &allowed_step1,
        job_guard: &job_guard,
        summary: &mut summary,
        reverify_set: &mut reverify_set,
        did_curate: false,
        did_read: false,
        curate_had_error: false,
    };

    let mut spec_repair_system = SPEC_REPAIR_SYSTEM_PROMPT.to_string();
    if broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|s| s.is_pure_whitebox())
    {
        spec_repair_system.push_str(crate::prompts::CURATOR_WHITEBOX_ADDENDUM);
    }
    let runner_cfg = TurnRunnerConfig {
        broker: broker.clone(),
        usage: usage_tracker,
        actor_role: ActorRole::Curator,
        actor_id: ctx.actor_id.clone(),
        system: spec_repair_system,
        priority_lane: PriorityLane::VipForeground,
        model_route,
        operational_gate: OperationalGate::RequireActive,
        trace,
        fallback_trace: Some(fallback_trace),
        lease_lost: None,
        max_tool_output_chars: max_out,
        batch_cancel_error_json: "{\"error\":\"spec-repair cancelled\"}",
        active_phase: PhaseSpec {
            // `v4.2.3` `P1.6`: 3 standard turns + 1 error-recovery turn when `curate_findings`
            // fails validation (`after_tool_batch` exits at `turn_index == 2` unless `curate_had_error`).
            initial_turn_budget: 4,
            token_budget: None,
            temperature: Some(0.1),
            token_policy: TokenEscalationPolicy::spec_repair(),
            rate_limit_retry: None,
            idle_timeout: effective_stream_idle_timeout(),
            max_wall: effective_curator_max_wall(),
            enable_sliding_compaction: false,
            user_delta_cb: None,
        },
        settlement_phase: None,
    };

    let outcome = TurnRunner::run(runner_cfg, &mut messages, &mut run_cancel_rx, &mut hooks).await;
    let curate_had_error = hooks.curate_had_error;
    let did_curate = hooks.did_curate;

    match outcome.active_stop {
        PhaseStopReason::Cancelled | PhaseStopReason::OperationalNotActive(_) => {
            summary.aborted_by_pause_or_cancel = true;
            job_guard.finish_err("案件暂停或停止，已中止 Spec-Repair".into());
            return Ok(summary);
        }
        PhaseStopReason::LlmError(err_msg) => {
            summary.had_batch_errors = true;
            job_guard.finish_err(format!("Spec-Repair 失败: {err_msg}"));
            return Err(crate::AgentError::Provider(err_msg));
        }
        _ => {}
    }

    if (curate_had_error || !did_curate) && summary.updated_count == 0 {
        summary.had_batch_errors = true;
    }
    let final_st = broker.store().read_arc()?;
    summary.active_findings_after = final_st
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .count();
    summary.reverify_triggered = reverify_set.into_iter().collect();
    summary.curator_summary = format!(
        "Spec-Repair 完成：修补复现规约 `{}` 条。",
        summary.updated_count
    );
    let warn = summary
        .had_batch_errors
        .then(|| "Spec-Repair 未生成有效复现规约补丁".to_string());
    job_guard.finish_ok(&summary, warn);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: final_st.case_id.clone(),
        revision: final_st.revision,
    });
    Ok(summary)
}
