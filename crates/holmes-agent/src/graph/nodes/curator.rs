//! `CuratorNode` batch deduplication, spec repair, and job status tracking (`#101` Slice 3).

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use holmes_kernel::{ActorRole, CaseOperationalState, CaseState, Finding, FindingStatus};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::lead::record_system_reply;
use super::tier0::now_ms;
use super::verifier::spawn_standalone_verifier;
use crate::Result;
use crate::engine::AblationSwitches;
use crate::loop_engine::{
    AfterBatchAction, AfterToolAction, CURATOR_FAST_FALLBACK_MAX_WALL_SECS, LoopPhase, ModelRoute,
    NoToolCallsDecision, OperationalGate, PhaseSpec, PhaseStopReason, PriorityLane,
    TokenEscalationPolicy, TurnHooks, TurnRunner, TurnRunnerConfig, effective_curator_max_wall,
    effective_max_wall, effective_stream_idle_timeout,
};
use crate::mcp::McpRegistry;
use crate::prompts::build_curator_system_prompt;
use crate::provider::{LlmMessage, LlmProvider, LlmResponse, ToolCall, ToolDefinition};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use crate::trace::{TraceRecorder, UsageTracker};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CuratorRunSummary {
    pub updated_count: usize,
    pub merged_count: usize,
    pub archived_count: usize,
    pub reverify_triggered: Vec<String>,
    pub active_findings_after: usize,
    pub curator_summary: String,
    #[serde(default)]
    pub had_batch_errors: bool,
    #[serde(default)]
    pub aborted_by_pause_or_cancel: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CuratorJobStatus {
    pub running: bool,
    pub phase: String,
    pub batches_done: usize,
    pub batches_total: usize,
    pub merged_count: usize,
    pub updated_count: usize,
    pub archived_count: usize,
    pub active_findings_after: usize,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CuratorPassMode {
    #[default]
    FullQuiescent,
    ActiveVerifiedMergeOnly,
}

fn curation_job_mutex_slot(case_id: &str) -> Arc<AtomicBool> {
    static MUTEX_MAP: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();
    let map = MUTEX_MAP.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(case_id.to_string())
            .or_insert_with(|| Arc::new(AtomicBool::new(false))),
    )
}

pub(crate) fn try_claim_curation_mutex(case_id: &str) -> bool {
    curation_job_mutex_slot(case_id)
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

pub(crate) fn release_curation_mutex(case_id: &str) {
    curation_job_mutex_slot(case_id).store(false, Ordering::SeqCst);
}

pub(crate) fn curator_status_slot(case_id: &str) -> Arc<Mutex<CuratorJobStatus>> {
    static STATUS_MAP: OnceLock<Mutex<HashMap<String, Arc<Mutex<CuratorJobStatus>>>>> =
        OnceLock::new();
    let map = STATUS_MAP.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(case_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(CuratorJobStatus::default()))),
    )
}

pub(crate) fn spec_repair_status_slot(case_id: &str) -> Arc<Mutex<CuratorJobStatus>> {
    static REPAIR_STATUS_MAP: OnceLock<Mutex<HashMap<String, Arc<Mutex<CuratorJobStatus>>>>> =
        OnceLock::new();
    let map = REPAIR_STATUS_MAP.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(case_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(CuratorJobStatus::default()))),
    )
}

/// Snapshot the live or most recent `Curator` job status for `case_id`.
pub fn get_curator_status(case_id: &str) -> CuratorJobStatus {
    let slot = curator_status_slot(case_id);
    let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    guard.clone()
}

/// Snapshot the live or most recent `Spec-Repair` job status for `case_id` (`v4.2.3` `P1.6`).
pub fn get_spec_repair_status(case_id: &str) -> CuratorJobStatus {
    let slot = spec_repair_status_slot(case_id);
    let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    guard.clone()
}

/// Atomically claim a `Curator` run for `case_id` (acquiring the shared curation mutex while
/// writing ONLY to `curator_status_slot`). Returns `false` if Curator or Spec-Repair is running.
pub fn try_claim_curator_job(case_id: &str, initial_phase: impl Into<String>) -> bool {
    if !try_claim_curation_mutex(case_id) {
        return false;
    }
    let slot = curator_status_slot(case_id);
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.running {
        release_curation_mutex(case_id);
        return false;
    }
    *guard = CuratorJobStatus {
        running: true,
        phase: initial_phase.into(),
        updated_at_ms: now_ms(),
        ..CuratorJobStatus::default()
    };
    true
}

/// Atomically claim a `Spec-Repair` run for `case_id` (acquiring the shared curation mutex while
/// writing ONLY to `spec_repair_status_slot`). Returns `false` if Curator or Spec-Repair is running.
pub fn try_claim_spec_repair_job(case_id: &str, initial_phase: impl Into<String>) -> bool {
    if !try_claim_curation_mutex(case_id) {
        return false;
    }
    let slot = spec_repair_status_slot(case_id);
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.running {
        release_curation_mutex(case_id);
        return false;
    }
    *guard = CuratorJobStatus {
        running: true,
        phase: initial_phase.into(),
        updated_at_ms: now_ms(),
        ..CuratorJobStatus::default()
    };
    true
}

pub(crate) fn abort_claimed_curator_job(case_id: &str, phase: impl Into<String>) {
    let slot = curator_status_slot(case_id);
    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
    g.running = false;
    g.phase = phase.into();
    g.updated_at_ms = now_ms();
    release_curation_mutex(case_id);
}

pub(crate) fn abort_claimed_spec_repair_job(case_id: &str, phase: impl Into<String>) {
    let slot = spec_repair_status_slot(case_id);
    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
    g.running = false;
    g.phase = phase.into();
    g.updated_at_ms = now_ms();
    release_curation_mutex(case_id);
}

pub(super) struct CuratorJobGuard {
    pub(super) case_id: String,
    pub(super) slot: Arc<Mutex<CuratorJobStatus>>,
    pub(super) finalized: bool,
}

impl CuratorJobGuard {
    pub(super) fn update<F: FnOnce(&mut CuratorJobStatus)>(&self, f: F) {
        let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g);
        g.updated_at_ms = now_ms();
    }

    pub(super) fn finish_ok(&mut self, summary: &CuratorRunSummary, warning: Option<String>) {
        let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        g.running = false;
        g.batches_done = g.batches_total;
        g.merged_count = summary.merged_count;
        g.updated_count = summary.updated_count;
        g.archived_count = summary.archived_count;
        g.active_findings_after = summary.active_findings_after;
        g.phase = format!(
            "编审完成：归并重复 {} 条 · 修订润色 {} 条 · 当前有效漏洞 {} 条",
            summary.merged_count, summary.updated_count, summary.active_findings_after
        );
        g.last_error = warning;
        g.updated_at_ms = now_ms();
        release_curation_mutex(&self.case_id);
        self.finalized = true;
    }

    pub(super) fn finish_err(&mut self, err_msg: String) {
        let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        g.running = false;
        g.phase = "编审执行中断".into();
        g.last_error = Some(err_msg);
        g.updated_at_ms = now_ms();
        release_curation_mutex(&self.case_id);
        self.finalized = true;
    }
}

impl Drop for CuratorJobGuard {
    fn drop(&mut self) {
        if !self.finalized {
            let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            g.running = false;
            if g.last_error.is_none() {
                g.last_error = Some("Curator 任务被中止".into());
            }
            g.updated_at_ms = now_ms();
            release_curation_mutex(&self.case_id);
        }
    }
}

const CURATOR_BATCH_SIZE: usize = 8;

struct CuratorBatchHooks<'a> {
    broker: &'a RuntimeBroker,
    executor: &'a ToolExecutor,
    ctx: &'a ToolContext,
    ablation: AblationSwitches,
    pass_mode: CuratorPassMode,
    fallback_state: Arc<CaseState>,
    batch_num: usize,
    batches_total: usize,
    job_guard: &'a CuratorJobGuard,
    summary: &'a mut CuratorRunSummary,
    reverify_set: &'a mut BTreeSet<String>,
    batch_notes: &'a mut Vec<String>,
    did_curate: bool,
    did_read: bool,
    curate_had_error: bool,
}

#[async_trait]
impl TurnHooks for CuratorBatchHooks<'_> {
    async fn initial_tools(&mut self) -> Vec<ToolDefinition> {
        let cur_turn_state = self
            .broker
            .store()
            .read_arc()
            .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
        self.executor
            .definitions_for_context(self.ctx, &cur_turn_state, self.ablation)
    }

    fn on_fallback_activated(
        &mut self,
        _phase: LoopPhase,
        _turn_index: usize,
        _primary_err: &str,
        fallback_model: &str,
    ) {
        let b_num = self.batch_num;
        let b_tot = self.batches_total;
        let fm = fallback_model.to_string();
        self.job_guard.update(|st| {
            st.phase = format!(
                "主模型响应超时/繁忙，第 {b_num}/{b_tot} 批已自动切换高速模型 `{fm}` 继续编审…"
            );
        });
    }

    fn on_non_empty_turn(&mut self, _phase: LoopPhase, _turn_index: usize, resp: &LlmResponse) {
        if !resp.text.trim().is_empty() {
            self.batch_notes.push(resp.text.trim().to_string());
        }
    }

    fn on_no_tool_calls(
        &mut self,
        _phase: LoopPhase,
        turn_index: usize,
        resp: &LlmResponse,
        messages: &mut Vec<LlmMessage>,
    ) -> NoToolCallsDecision {
        if turn_index == 0 && (resp.usage.output_tokens >= 3000 || resp.reasoning_exhausted) {
            messages.push(LlmMessage::User {
                content:
                    "[CURATOR COMMIT TURN] 请立即直接调用 `curate_findings` 提交本批去重合并与中文精修补丁。"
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
        if self.pass_mode == CuratorPassMode::ActiveVerifiedMergeOnly
            && tc.name == "curate_findings"
        {
            let cur_st = self
                .broker
                .store()
                .read_arc()
                .unwrap_or_else(|_| Arc::clone(&self.fallback_state));
            let mut sanitized_patches = Vec::new();
            if let Some(arr) = tc
                .arguments
                .get("patches")
                .and_then(serde_json::Value::as_array)
            {
                for item in arr {
                    let Some(mut obj) = item.as_object().cloned() else {
                        continue;
                    };
                    let Some(fid) = obj
                        .get("finding_id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|id| {
                            cur_st
                                .findings
                                .get(*id)
                                .is_some_and(|f| f.status == FindingStatus::Verified)
                        })
                    else {
                        continue;
                    };
                    let _ = fid;
                    if let Some(target_id) = obj
                        .get("merged_into")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && !cur_st.findings.get(target_id).is_some_and(|tf| {
                            matches!(tf.status, FindingStatus::Verified | FindingStatus::Signed)
                        })
                    {
                        continue;
                    }
                    // ActiveVerifiedMergeOnly strictly forbids modifying verification specs
                    // or rejecting/mutating status during active mission execution (`P1.7`).
                    obj.remove("verification");
                    obj.remove("status");
                    obj.remove("reject_reason");
                    sanitized_patches.push(serde_json::Value::Object(obj));
                }
            }
            if sanitized_patches.is_empty() {
                return ToolExecutionOutput {
                    content: "{\"error\":\"ActiveVerifiedMergeOnly accepts only deduplication/merge/prose patches on `Verified` findings (cannot modify `Candidate` findings, `verification`, or `reject_reason`).\"}".into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
            return self
                .executor
                .execute(
                    self.ctx,
                    "curate_findings",
                    serde_json::json!({ "patches": sanitized_patches }),
                )
                .await;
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
        if tc.name == "fs_read" || tc.name == "list_findings_detail" {
            self.did_read = true;
        }
        if tc.name == "curate_findings" {
            self.did_curate = true;
            if out.is_error {
                self.curate_had_error = true;
            } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content) {
                self.summary.updated_count += val
                    .get("updated")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                self.summary.merged_count += val
                    .get("merged")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                self.summary.archived_count += val
                    .get("archived")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                if val
                    .get("errors")
                    .and_then(|v| v.as_array())
                    .is_some_and(|e| !e.is_empty())
                {
                    self.curate_had_error = true;
                }
                if let Some(arr) = val.get("reverify_queued").and_then(|v| v.as_array()) {
                    for id_val in arr {
                        if let Some(s) = id_val.as_str() {
                            self.reverify_set.insert(s.to_string());
                        }
                    }
                }
                let m_cnt = self.summary.merged_count;
                let u_cnt = self.summary.updated_count;
                let a_cnt = self.summary.archived_count;
                self.job_guard.update(|st| {
                    st.merged_count = m_cnt;
                    st.updated_count = u_cnt;
                    st.archived_count = a_cnt;
                });
            }
        }
        AfterToolAction::Continue
    }

    fn after_tool_batch(&mut self, _phase: LoopPhase, _turn_index: usize) -> AfterBatchAction {
        if self.did_curate && !self.did_read && !self.curate_had_error {
            AfterBatchAction::FinishPhase
        } else {
            AfterBatchAction::Continue
        }
    }
}

/// On-demand, isolated-context Finding Triage & SRC Report Curator (`ActorRole::Curator`).
pub async fn run_curator_pass(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
) -> Result<CuratorRunSummary> {
    run_curator_pass_internal(
        broker,
        provider,
        model,
        None,
        verifier_model_label,
        focus_instructions,
        None,
        false,
        None,
        false,
        None,
    )
    .await
}

/// Tracked variant supporting an optional `fast_fallback` and `already_claimed` flag.
pub async fn run_curator_pass_tracked(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
    already_claimed: bool,
) -> Result<CuratorRunSummary> {
    run_curator_pass_internal(
        broker,
        provider,
        model,
        fast_fallback,
        verifier_model_label,
        focus_instructions,
        None,
        already_claimed,
        None,
        false,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_curator_pass_internal(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
    usage_tracker: Option<Arc<UsageTracker>>,
    already_claimed: bool,
    claimed_case_id: Option<String>,
    is_auto: bool,
    verifier_inflight: Option<Arc<AtomicUsize>>,
) -> Result<CuratorRunSummary> {
    run_curator_pass_scoped(
        broker,
        provider,
        model,
        fast_fallback,
        verifier_model_label,
        focus_instructions,
        usage_tracker,
        already_claimed,
        claimed_case_id,
        is_auto,
        verifier_inflight,
        None,
        AblationSwitches::all_on(),
        false,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_curator_pass_scoped(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
    usage_tracker: Option<Arc<UsageTracker>>,
    already_claimed: bool,
    claimed_case_id: Option<String>,
    is_auto: bool,
    verifier_inflight: Option<Arc<AtomicUsize>>,
    only_finding_ids: Option<BTreeSet<String>>,
    ablation: AblationSwitches,
    managed_by_reactor: bool,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<CuratorRunSummary> {
    run_curator_pass_scoped_with_mode(
        broker,
        provider,
        model,
        fast_fallback,
        verifier_model_label,
        focus_instructions,
        usage_tracker,
        already_claimed,
        claimed_case_id,
        is_auto,
        verifier_inflight,
        only_finding_ids,
        ablation,
        managed_by_reactor,
        CuratorPassMode::FullQuiescent,
        cancel_rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_curator_pass_scoped_with_mode(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
    usage_tracker: Option<Arc<UsageTracker>>,
    already_claimed: bool,
    claimed_case_id: Option<String>,
    is_auto: bool,
    verifier_inflight: Option<Arc<AtomicUsize>>,
    only_finding_ids: Option<BTreeSet<String>>,
    ablation: AblationSwitches,
    managed_by_reactor: bool,
    pass_mode: CuratorPassMode,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<CuratorRunSummary> {
    let _ = verifier_model_label;
    let _ = verifier_inflight;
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
            slot: curator_status_slot(cid),
            finalized: false,
        })
    } else {
        None
    };

    let state0 = broker.store().read_arc()?;
    let case_id = state0.case_id.clone();

    if !already_claimed && !try_claim_curator_job(&case_id, "正在启动漏洞编审官 Curator…")
    {
        return Err(crate::AgentError::Tool(
            "漏洞编审官 Curator 正在后台运行中，请等待当前批次完成".into(),
        ));
    }
    if let Some(mut g) = pre_guard.take() {
        g.finalized = true;
    }
    let mut job_guard = CuratorJobGuard {
        case_id: case_id.clone(),
        slot: curator_status_slot(&case_id),
        finalized: false,
    };

    let active_before = state0
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .count();
    if active_before == 0 {
        let empty = CuratorRunSummary {
            curator_summary: "当前案件暂无待整理的活跃漏洞记录。".into(),
            ..CuratorRunSummary::default()
        };
        job_guard.finish_ok(&empty, None);
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id,
            revision: state0.revision,
        });
        return Ok(empty);
    }

    let mut summary = CuratorRunSummary::default();
    let mut reverify_set = BTreeSet::new();

    job_guard.update(|st| {
        st.phase = format!("阶段 1/2：正在对 {active_before} 条漏洞执行毫秒级同源规则预去重…");
    });
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: case_id.clone(),
        revision: state0.revision,
    });

    let pre_merged = crate::tools::auto_merge_duplicate_findings_in_ledger(&broker);
    summary.merged_count += pre_merged;
    // Stage 1b (`v4.6.9`): Deterministic 0-token archival of substantively falsified Candidates
    // (Tier-2 blind-judge falsified without repair_hint or >= 2 failed verifications) on full
    // consolidation passes so zombie `Falsified` Candidates never clutter the findings list even
    // if downstream Curator LLM calls time out.
    if pass_mode == CuratorPassMode::FullQuiescent
        && only_finding_ids.is_none()
        && let Ok(st_gc) = broker.store().read_arc()
    {
        let to_archive: Vec<(String, String)> = st_gc
            .findings
            .values()
            .filter_map(|f| {
                crate::graph::triggers::should_auto_archive_falsified_candidate(f)
                    .map(|reason| (f.id.clone(), reason))
            })
            .collect();
        for (fid, reason) in to_archive {
            if let Ok(cur_st) = broker.store().read_arc() {
                let patch = holmes_kernel::FindingCurationPatch {
                    finding_id: fid,
                    archive_reason: Some(reason),
                    ..Default::default()
                };
                if let Ok(next_st) = broker.store().curate_finding_cas(
                    cur_st.revision,
                    ActorRole::Curator,
                    "curator-falsified-gc",
                    patch,
                ) {
                    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: next_st.case_id.clone(),
                        revision: next_st.revision,
                    });
                }
            }
        }
    }
    job_guard.update(|st| {
        st.merged_count = summary.merged_count;
    });

    let state_after_pre = broker.store().read_arc()?;
    let mut remaining_findings: Vec<Finding> = state_after_pre
        .findings
        .values()
        .filter(|f| {
            let status_ok = if pass_mode == CuratorPassMode::ActiveVerifiedMergeOnly {
                f.status == FindingStatus::Verified
            } else {
                f.status != FindingStatus::Rejected
            };
            status_ok
                && only_finding_ids
                    .as_ref()
                    .is_none_or(|subset| subset.contains(&f.id))
        })
        .cloned()
        .collect();
    remaining_findings.sort_by(|a, b| a.target.cmp(&b.target).then_with(|| a.id.cmp(&b.id)));
    let remaining_ids: Vec<String> = remaining_findings.into_iter().map(|f| f.id).collect();

    if remaining_ids.is_empty() {
        job_guard.finish_ok(&summary, None);
        return Ok(summary);
    }

    // Adaptive batch sizing (`v4.6.9`): keep `CURATOR_BATCH_SIZE` (`8`) for normal cases (`<= 16`
    // active findings), while halving to `4` on large cases (`> 16` active findings) to prevent
    // 90s Curator LLM wall timeouts or `max_tokens` truncation on huge JSON patches.
    let eff_batch_size = if remaining_ids.len() > CURATOR_BATCH_SIZE * 2 {
        4
    } else {
        CURATOR_BATCH_SIZE
    };
    let batches: Vec<Vec<String>> = remaining_ids
        .chunks(eff_batch_size)
        .map(|c| c.to_vec())
        .collect();
    let batches_total = batches.len();
    job_guard.update(|st| {
        st.batches_total = batches_total;
        st.active_findings_after = remaining_ids.len();
        st.phase = format!(
            "阶段 2/2：规则预归并 {pre_merged} 条完成，准备分 {batches_total} 批精修剩余 {} 条漏洞…",
            remaining_ids.len()
        );
    });

    let base_exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(ablation)
        .with_deferred_curator_reverify(true)
        .with_reactor_managed_verifiers(managed_by_reactor);
    let frozen_evo = Arc::new(base_exec.effective_evolution_snapshot());
    let curator_max_out = frozen_evo.tuning.max_tool_output_chars;
    let executor = base_exec.with_evolution_snapshot(Some(frozen_evo));
    let _ = executor.mcp().all_tools().await;
    let ctx = ToolContext {
        actor: ActorRole::Curator,
        actor_id: "curator-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    let fallback_raw_recon = broker
        .fs_read("RECON_STATE.md", None, None)
        .ok()
        .filter(|r| !r.starts_with(holmes_kernel::RECON_VIEW_WATERMARK_PREFIX));
    let mut curator_system = build_curator_system_prompt();
    if broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|s| s.is_pure_whitebox())
    {
        curator_system.push_str(crate::prompts::CURATOR_WHITEBOX_ADDENDUM);
    }
    let focus_block = focus_instructions
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|f| format!("操作员附加编审指令：{f}\n\n"))
        .unwrap_or_default();

    let mut batch_notes: Vec<String> = Vec::new();
    let mut batch_errors: Vec<String> = Vec::new();
    let mut aborted_by_pause_or_stop = false;
    let mut cancelled_by_reactor = false;
    let (_inert_tx, inert_rx) = watch::channel(false);

    for (batch_idx, raw_batch_ids) in batches.iter().enumerate() {
        if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            cancelled_by_reactor = true;
            break;
        }
        let cur_state = broker.store().read_arc()?;
        if is_auto && cur_state.operational_state != CaseOperationalState::Active {
            aborted_by_pause_or_stop = true;
            break;
        }
        let active_batch_ids: Vec<String> = raw_batch_ids
            .iter()
            .filter(|id| {
                cur_state.findings.get(*id).is_some_and(|f| {
                    if pass_mode == CuratorPassMode::ActiveVerifiedMergeOnly {
                        f.status == FindingStatus::Verified
                    } else {
                        f.status != FindingStatus::Rejected
                    }
                })
            })
            .cloned()
            .collect();

        if active_batch_ids.is_empty() {
            job_guard.update(|st| {
                st.batches_done = batch_idx + 1;
            });
            continue;
        }

        let phase_msg = format!(
            "正在编审第 {}/{} 批（本批 {} 条 · 已归并 {} / 润色 {}）…",
            batch_idx + 1,
            batches_total,
            active_batch_ids.len(),
            summary.merged_count,
            summary.updated_count
        );
        job_guard.update(|st| {
            st.phase = phase_msg.clone();
        });
        let _ = broker.events().send(RuntimeEvent::AgentProgress {
            case_id: case_id.clone(),
            actor: ActorRole::Curator,
            actor_id: ctx.actor_id.clone(),
            phase: "curating_findings".into(),
            detail: phase_msg,
        });
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: case_id.clone(),
            revision: cur_state.revision,
        });

        let mut batch_val =
            crate::tools::build_compact_findings_batch_json(&cur_state, &active_batch_ids);
        if pass_mode == CuratorPassMode::ActiveVerifiedMergeOnly
            && let Some(idx_arr) = batch_val
                .get_mut("all_active_index")
                .and_then(serde_json::Value::as_array_mut)
        {
            idx_arr.retain(|entry| {
                entry
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|id| cur_state.findings.get(id))
                    .is_some_and(|f| f.status == FindingStatus::Verified)
            });
        }
        let batch_json = serde_json::to_string_pretty(&batch_val).unwrap_or_default();
        let recon_excerpt = build_curator_targeted_recon_context(
            &cur_state,
            &active_batch_ids,
            fallback_raw_recon.as_deref(),
        );

        let mut messages = vec![LlmMessage::User {
            content: format!(
                "{focus_block}案件目标：{}\n当前批次：{}/{batches_total}（仅需针对 `current_batch_findings` 中的 {} 条漏洞调用 `curate_findings` 提交去重合并、复现修补与中文精修补丁；可跨批合并至 `all_active_index` 中的主漏洞 ID）。\n\n--- 分批漏洞清单与全局索引 ---\n{batch_json}\n\n--- RECON_STATE.md 关键摘录 ---\n{recon_excerpt}",
                cur_state.objective,
                batch_idx + 1,
                active_batch_ids.len()
            ),
        }];

        let batch_trace = TraceRecorder::new(broker.clone(), "curator", ctx.actor_id.clone())
            .with_batch(batch_idx + 1);
        let fallback_trace =
            TraceRecorder::new(broker.clone(), "curator_fallback", ctx.actor_id.clone())
                .with_batch(batch_idx + 1);
        let model_route = match fast_fallback {
            Some((ref fast_prov, ref fast_mod)) => ModelRoute::WithFastFallback {
                primary_provider: Arc::clone(&provider),
                primary_model: model.clone(),
                fallback_provider: Arc::clone(fast_prov),
                fallback_model: fast_mod.clone(),
                fallback_max_wall: effective_max_wall(CURATOR_FAST_FALLBACK_MAX_WALL_SECS),
            },
            None => ModelRoute::Single {
                provider: Arc::clone(&provider),
                model: model.clone(),
            },
        };
        let mut batch_cancel_rx = cancel_rx.clone().unwrap_or_else(|| inert_rx.clone());
        let mut hooks = CuratorBatchHooks {
            broker: &broker,
            executor: &executor,
            ctx: &ctx,
            ablation,
            pass_mode,
            fallback_state: Arc::clone(&cur_state),
            batch_num: batch_idx + 1,
            batches_total,
            job_guard: &job_guard,
            summary: &mut summary,
            reverify_set: &mut reverify_set,
            batch_notes: &mut batch_notes,
            did_curate: false,
            did_read: false,
            curate_had_error: false,
        };
        let runner_cfg = TurnRunnerConfig {
            broker: broker.clone(),
            usage: usage_tracker.clone(),
            actor_role: ActorRole::Curator,
            actor_id: ctx.actor_id.clone(),
            system: curator_system.clone(),
            priority_lane: PriorityLane::VipForeground,
            model_route,
            operational_gate: if is_auto {
                OperationalGate::RequireActive
            } else {
                OperationalGate::IgnoreState
            },
            trace: batch_trace,
            fallback_trace: Some(fallback_trace),
            lease_lost: None,
            max_tool_output_chars: curator_max_out,
            batch_cancel_error_json: "{\"error\":\"curator batch cancelled\"}",
            active_phase: PhaseSpec {
                initial_turn_budget: 3,
                token_budget: None,
                temperature: Some(0.2),
                token_policy: TokenEscalationPolicy::curator(),
                rate_limit_retry: None,
                idle_timeout: effective_stream_idle_timeout(),
                max_wall: effective_curator_max_wall(),
                enable_sliding_compaction: false,
                user_delta_cb: None,
            },
            settlement_phase: None,
        };
        let outcome =
            TurnRunner::run(runner_cfg, &mut messages, &mut batch_cancel_rx, &mut hooks).await;
        if hooks.curate_had_error {
            batch_errors.push(format!("第 {} 批存在补丁错误", batch_idx + 1));
        }
        match outcome.active_stop {
            PhaseStopReason::Cancelled => {
                cancelled_by_reactor = true;
            }
            PhaseStopReason::OperationalNotActive(_) => {
                aborted_by_pause_or_stop = true;
            }
            PhaseStopReason::LlmError(err_msg) => {
                batch_errors.push(format!("第 {} 批失败: {err_msg}", batch_idx + 1));
            }
            _ => {}
        }

        let after_batch_rev = broker.store().read_arc().map(|s| s.revision).unwrap_or(0);
        job_guard.update(|st| {
            st.batches_done = batch_idx + 1;
            st.merged_count = summary.merged_count;
            st.updated_count = summary.updated_count;
            st.archived_count = summary.archived_count;
            st.phase = format!(
                "已完成第 {}/{} 批编审（累计归并 {} 条 · 润色 {} 条）",
                batch_idx + 1,
                batches_total,
                summary.merged_count,
                summary.updated_count
            );
        });
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: case_id.clone(),
            revision: after_batch_rev,
        });
        if aborted_by_pause_or_stop || cancelled_by_reactor {
            break;
        }
    }

    if cancelled_by_reactor {
        job_guard.finish_err("任务停止，已取消编审".into());
        return Err(crate::AgentError::Tool(
            "Curator cancelled on mission stop".into(),
        ));
    }
    if aborted_by_pause_or_stop {
        job_guard.finish_err("案件已暂停或停止，已中止自动编审".into());
        return Err(crate::AgentError::Tool(
            "Auto-Curator aborted because Case operational_state is no longer Active".into(),
        ));
    }

    if !batch_errors.is_empty()
        && batch_errors.len() >= batches_total
        && summary.merged_count == 0
        && summary.updated_count == 0
        && summary.archived_count == 0
    {
        let joined = batch_errors.join("；");
        job_guard.finish_err(joined.clone());
        if let Ok(st) = broker.store().read_arc() {
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
        }
        return Err(crate::AgentError::Provider(joined));
    }

    let final_st = broker.store().read_arc()?;
    summary.active_findings_after = final_st
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .count();
    summary.reverify_triggered = reverify_set.into_iter().collect();
    // When managed inside `GraphReactor`, `E3` dispatches `VerifierNode`s into the unified `JoinSet`;
    // standalone `run_curator_pass` (HTTP `/curate` when no Mission is running) spawns directly.
    if !managed_by_reactor && final_st.operational_state == CaseOperationalState::Active {
        for fid in &summary.reverify_triggered {
            spawn_standalone_verifier(
                broker.clone(),
                verifier_model_label.clone(),
                fid.clone(),
                verifier_inflight.clone(),
            );
        }
    }

    summary.curator_summary = format!(
        "已完成全部 {batches_total} 批漏洞账本归纳整理：合并重复 `{}` 条、归档 `{}` 条、润色/修补 `{}` 条，当前有效漏洞共 `{}` 条。{}",
        summary.merged_count,
        summary.archived_count,
        summary.updated_count,
        summary.active_findings_after,
        if batch_notes.is_empty() {
            String::new()
        } else {
            format!("\n\n{}", batch_notes.last().cloned().unwrap_or_default())
        }
    );

    summary.had_batch_errors = !batch_errors.is_empty();
    let partial_warn = (!batch_errors.is_empty()).then(|| batch_errors.join("；"));
    job_guard.finish_ok(&summary, partial_warn);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: final_st.case_id.clone(),
        revision: final_st.revision,
    });

    record_system_reply(
        &broker,
        format!(
            "✨ **[漏洞编审官 Curator 归纳完成]**（合并重复 `{}` 条 · 修订润色 `{}` 条 · 当前有效漏洞 `{}` 条）\n\n{}",
            summary.merged_count,
            summary.updated_count,
            summary.active_findings_after,
            summary.curator_summary
        ),
    );
    Ok(summary)
}

/// Target-filtered `<= 2_400`-char recon context for `Curator` batches (`A7` B5):
/// injects only `note-op-recon` (`<= 1_000` Unicode chars) + `note-contract-*` matching the active
/// batch's target origins (`<= 1_400` Unicode chars), omitting raw surface takeaways and live env
/// transients; falls back to `compile_scoped_recon_excerpt` only for legacy unwatermarked files
/// before any structured `note-op-recon` / `note-contract-*` ledger notes exist.
pub(crate) fn build_curator_targeted_recon_context(
    state: &CaseState,
    batch_finding_ids: &[String],
    fallback_unwatermarked_recon: Option<&str>,
) -> String {
    let tombstones = state.active_recon_tombstones(&BTreeSet::new());
    let mut batch_origins: BTreeSet<String> = BTreeSet::new();
    let mut batch_targets_lc: Vec<String> = Vec::new();
    for fid in batch_finding_ids {
        if let Some(f) = state.findings.get(fid) {
            for orig in holmes_kernel::extract_finding_origins(f) {
                batch_origins.insert(orig.to_ascii_lowercase());
            }
            let trimmed = f.target.trim();
            if !trimmed.is_empty() {
                if let Some(norm) = holmes_kernel::normalize_web_origin_url(trimmed) {
                    batch_origins.insert(norm.to_ascii_lowercase());
                }
                batch_targets_lc.push(trimmed.to_ascii_lowercase());
            }
        }
    }

    let mut has_structured_recon = false;
    let mut sections: Vec<String> = Vec::new();

    if let Some(op_note) = state
        .notes
        .get(holmes_kernel::OPERATOR_RECON_NOTE_ID)
        .filter(|n| {
            !n.taint_carrying && !tombstones.contains(&n.id) && !n.content.trim().is_empty()
        })
    {
        has_structured_recon = true;
        let filtered_lines: Vec<&str> = op_note
            .content
            .lines()
            .map(str::trim)
            .filter(|l| {
                !l.is_empty()
                    && !tombstones.contains(&holmes_kernel::operator_line_tombstone_key(l))
            })
            .collect();
        if !filtered_lines.is_empty() {
            let joined = filtered_lines.join("\n");
            sections.push(format!(
                "[Operator Pinned Recon]\n{}",
                holmes_kernel::clip_unicode_chars(&joined, 1_000)
            ));
        }
    }

    let mut contracts: Vec<&holmes_kernel::CognitionNote> = state
        .notes
        .values()
        .filter(|n| {
            n.id.starts_with("note-contract-")
                && !n.taint_carrying
                && !tombstones.contains(&n.id)
                && !n.content.trim().is_empty()
        })
        .collect();
    if !contracts.is_empty() {
        has_structured_recon = true;
    }
    contracts.sort_by(|a, b| {
        b.recorded_at_revision
            .cmp(&a.recorded_at_revision)
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut contract_lines: Vec<String> = Vec::new();
    let mut contract_chars = 0usize;
    for note in &contracts {
        let matches_batch = if batch_origins.is_empty() && batch_targets_lc.is_empty() {
            true
        } else if let Some(ref nt) = note.target {
            let nt_lc = nt.trim().to_ascii_lowercase();
            let nt_orig =
                holmes_kernel::normalize_web_origin_url(nt.trim()).map(|o| o.to_ascii_lowercase());
            nt_orig.as_ref().is_some_and(|o| batch_origins.contains(o))
                || batch_origins.contains(&nt_lc)
                || batch_targets_lc
                    .iter()
                    .any(|bt| bt.contains(&nt_lc) || nt_lc.contains(bt))
        } else {
            true
        };
        if !matches_batch {
            continue;
        }
        let line = match note.target.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(t) => format!("- [{t}] {}", note.content.trim()),
            None => format!("- {}", note.content.trim()),
        };
        let clipped = holmes_kernel::clip_unicode_chars(&line, 360);
        let add_chars = clipped.chars().count() + 1;
        if contract_chars + add_chars > 1_400 {
            break;
        }
        contract_chars += add_chars;
        contract_lines.push(clipped);
    }
    if !contract_lines.is_empty() {
        sections.push(format!(
            "[Target Architecture & Verification Contracts]\n{}",
            contract_lines.join("\n")
        ));
    }

    if !sections.is_empty() {
        return holmes_kernel::clip_unicode_chars(&sections.join("\n\n"), 2_400);
    }
    if !has_structured_recon
        && let Some(raw) = fallback_unwatermarked_recon
        && !raw.trim().is_empty()
    {
        return crate::context::compaction::compile_scoped_recon_excerpt(
            raw,
            &state.focus_targets,
            2_400,
        );
    }
    "（暂无匹配的架构/鉴权契约摘录）".to_string()
}
