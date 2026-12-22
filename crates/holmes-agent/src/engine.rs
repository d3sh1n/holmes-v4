//! Mission Engine Facade (`#101` Slice 3) — delegates lifecycle & scheduling to [`crate::graph::GraphReactor`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use holmes_kernel::{ActorRole, ChatMessage, CognitionNote, NoteKind, VerificationReceipt};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::Result;
pub use crate::context::*;
pub(crate) use crate::graph::nodes::lead::record_operator_chat_with_bans;
pub use crate::graph::{
    CuratorJobStatus, CuratorPassMode, CuratorRunSummary, CuratorWatermark, GraphCommand,
    GraphCursors, GraphReactor, GraphReactorInit, LlmSemanticTruthJudge,
    collect_urgent_micro_curator_targets, ensure_origin_baseline_intents, get_curator_status,
    get_spec_repair_status, load_curator_watermark, max_case_finding_or_instance_rev,
    run_curator_pass, run_curator_pass_tracked, save_curator_watermark,
    should_suppress_strategist_wakeup, should_trigger_auto_curator, try_claim_curator_job,
    try_claim_spec_repair_job,
};
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use crate::graph::{
    run_curator_pass_internal, run_tier0_seed, run_tier0_seed_with_options,
};
#[cfg(test)]
pub(crate) use crate::loop_engine::with_test_stream_watchdog_overrides_ms;
pub use crate::loop_engine::*;
use crate::mcp::McpRegistry;
pub use crate::prompts::*;
use crate::provider::{HolmesSystem1Engine, LlmProvider, System1StatusSnapshot};
use crate::tools::ExtraToolHandler;
pub use crate::trace::*;

#[derive(Clone)]
pub struct TieredModels {
    pub strong_provider: Arc<dyn LlmProvider>,
    pub strong_model: String,
    pub fast_provider: Arc<dyn LlmProvider>,
    pub fast_model: String,
    pub verifier_model_label: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AblationSwitches {
    pub endpoint_ledger: bool,
    pub http_batch: bool,
    pub lineage_capsule: bool,
    pub stall_guard: bool,
    pub auto_curator: bool,
    pub blind_truth_gate: bool,
    pub web_intel: bool,
    pub risk_coverage_ledger: bool,
    pub traffic_search: bool,
    pub falsification_gate: bool,
    pub falsification_critic: bool,
    pub tactical_priority: bool,
}

impl AblationSwitches {
    pub fn all_on() -> Self {
        Self {
            endpoint_ledger: true,
            http_batch: true,
            lineage_capsule: true,
            stall_guard: true,
            auto_curator: true,
            blind_truth_gate: true,
            web_intel: true,
            risk_coverage_ledger: true,
            traffic_search: true,
            falsification_gate: true,
            falsification_critic: true,
            tactical_priority: true,
        }
    }

    pub fn v4_baseline() -> Self {
        Self {
            endpoint_ledger: true,
            http_batch: true,
            lineage_capsule: true,
            stall_guard: true,
            auto_curator: true,
            blind_truth_gate: true,
            web_intel: true,
            risk_coverage_ledger: true,
            traffic_search: true,
            falsification_gate: false,
            falsification_critic: false,
            tactical_priority: false,
        }
    }

    pub fn all_enabled() -> Self {
        Self::all_on()
    }

    pub fn all_off() -> Self {
        Self::default()
    }
}

#[derive(Clone)]
pub struct MissionConfig {
    pub models: TieredModels,
    pub mission_mode: Option<holmes_kernel::MissionMode>,
    pub enable_swarm: bool,
    pub enable_strategist: bool,
    pub enable_proxy: bool,
    pub strategist_cadence_revisions: u64,
    pub max_lead_turns_per_message: usize,
    pub max_worker_turns_per_intent: usize,
    pub auto_verify_findings: bool,
    pub initial_prompt: Option<String>,
    pub system_prompt_appendix: Option<String>,
    pub extra_tools: Vec<Arc<dyn ExtraToolHandler>>,
    pub ablation: AblationSwitches,
    pub web_intel: Option<Arc<dyn crate::web_intel::WebIntelBackend>>,
    pub disable_trace_rotation: bool,
    pub workstream_stall_notify_ms: u64,
}

impl MissionConfig {
    pub fn with_single_provider(provider: Arc<dyn LlmProvider>, model: impl Into<String>) -> Self {
        let model = model.into();
        Self {
            models: TieredModels {
                strong_provider: Arc::clone(&provider),
                strong_model: model.clone(),
                fast_provider: provider,
                fast_model: model.clone(),
                verifier_model_label: Some(model),
            },
            mission_mode: None,
            enable_swarm: true,
            enable_strategist: true,
            enable_proxy: false,
            strategist_cadence_revisions: 36,
            max_lead_turns_per_message: 40,
            max_worker_turns_per_intent: 20,
            auto_verify_findings: true,
            initial_prompt: None,
            system_prompt_appendix: None,
            extra_tools: Vec::new(),
            ablation: AblationSwitches::v4_baseline(),
            web_intel: None,
            disable_trace_rotation: false,
            workstream_stall_notify_ms: crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
        }
    }

    pub fn normalize_mission_mode(&mut self) {
        if let Some(mode) = self.mission_mode {
            self.enable_swarm = mode.enables_swarm();
            self.enable_strategist = mode.enables_strategist();
        }
    }
}

struct CancelOnDrop(watch::Sender<bool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Live control handle owned by `holmes-server` or tests for a running Case mission.
#[derive(Clone)]
pub struct MissionHandle {
    broker: RuntimeBroker,
    mcp: McpRegistry,
    cmd_tx: mpsc::UnboundedSender<GraphCommand>,
    cancel_guard: Arc<CancelOnDrop>,
    verifier_model_label: Option<String>,
    usage: Arc<UsageTracker>,
    system1: Arc<HolmesSystem1Engine>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    worker_inflight: Arc<AtomicUsize>,
    verifier_inflight: Arc<AtomicUsize>,
    curator_busy: Arc<AtomicBool>,
    auto_repair_counts: Arc<Mutex<BTreeMap<String, u8>>>,
    worker_ids: Arc<Mutex<Vec<String>>>,
    resume_pending: Arc<AtomicBool>,
    reactor_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl MissionHandle {
    fn dec_lead_inflight(&self) {
        let _ = self
            .lead_inflight
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub async fn send_chat(&self, content: impl Into<String>) -> Result<ChatMessage> {
        let content = content.into();
        let msg = record_operator_chat_with_bans(&self.broker, &content, false).await?;
        self.lead_inflight.fetch_add(1, Ordering::SeqCst);
        if self.cmd_tx.send(GraphCommand::SendChat(content)).is_err() {
            self.dec_lead_inflight();
        }
        Ok(msg)
    }

    pub async fn dispatch_unrecorded(&self, content: impl Into<String>) {
        self.lead_inflight.fetch_add(1, Ordering::SeqCst);
        if self
            .cmd_tx
            .send(GraphCommand::DispatchUnrecorded(content.into()))
            .is_err()
        {
            self.dec_lead_inflight();
        }
    }

    pub async fn notify_resumed(&self) {
        if !self.resume_pending.swap(true, Ordering::SeqCst) {
            self.lead_inflight.fetch_add(1, Ordering::SeqCst);
            if self.cmd_tx.send(GraphCommand::NotifyResumed).is_err() {
                self.resume_pending.store(false, Ordering::SeqCst);
                self.dec_lead_inflight();
            }
        }
    }

    pub async fn steer(&self, content: impl Into<String>) -> Result<ChatMessage> {
        let content = content.into();
        let msg = record_operator_chat_with_bans(&self.broker, &content, true).await?;
        let _ = self.cmd_tx.send(GraphCommand::Steer(content));
        Ok(msg)
    }

    pub fn inject_hint(&self, target: Option<String>, content: impl Into<String>) -> Result<()> {
        let note = CognitionNote {
            id: format!("hint-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: NoteKind::OperatorHint,
            target,
            content: content.into(),
            artifact_hashes: BTreeSet::new(),
            calibrated_confirmed: None,
            taint_carrying: false,
            recorded_at_revision: 0,
        };
        let st = self
            .broker
            .store()
            .record_note(ActorRole::Operator, "operator", note)?;
        let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: st.case_id.clone(),
            revision: st.revision,
        });
        Ok(())
    }

    pub async fn verify_finding(&self, finding_id: &str) -> Result<VerificationReceipt> {
        let _guard = InFlightGuard::acquire(&self.verifier_inflight);
        let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
        Ok(self
            .broker
            .run_verification(&verifier_id, self.verifier_model_label.clone(), finding_id)
            .await?)
    }

    /// Enqueue an asynchronous OOB callback wakeup verification inside `GraphReactor`
    /// (respecting `MAX_CONCURRENT_VERIFIERS` and `VerifierNode` `Attempt` lifecycle, `G-01`).
    /// Returns `true` if delivered to the live reactor command channel.
    pub fn wake_oob_verification(&self, finding_id: String) -> bool {
        if self.is_stopped() {
            return false;
        }
        self.cmd_tx
            .send(GraphCommand::WakeOobVerification { finding_id })
            .is_ok()
    }

    pub fn verify_operator_action(&self, action_id: impl Into<String>) -> bool {
        if self.is_stopped() {
            return false;
        }
        self.cmd_tx
            .send(GraphCommand::VerifyOperatorAction(action_id.into()))
            .is_ok()
    }

    pub fn resize_worker_pool(&self, target_workers: usize) -> Result<()> {
        let clamped = target_workers.clamp(1, 16);
        self.cmd_tx
            .send(GraphCommand::ResizeWorkerPool {
                target_workers: clamped,
            })
            .map_err(|_| {
                crate::AgentError::Runtime(holmes_runtime::RuntimeError::Denied(
                    "mission reactor is already stopped".into(),
                ))
            })
    }

    pub fn active_worker_ids(&self) -> Vec<String> {
        self.worker_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn stop(&self) {
        let _ = self.cancel_guard.0.send(true);
        let _ = self.cmd_tx.send(GraphCommand::Stop);
    }

    pub async fn stop_and_wait(&self, timeout: Duration) {
        self.stop();
        let maybe_handle = self
            .reactor_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(mut h) = maybe_handle
            && (timeout.is_zero() || tokio::time::timeout(timeout, &mut h).await.is_err())
        {
            h.abort();
            let _ = h.await;
        }
        let snapshot_worker_ids = self.active_worker_ids();
        GraphReactor::cleanup_stopped_mission(&self.broker, &self.mcp, &snapshot_worker_ids).await;
    }

    pub fn is_stopped(&self) -> bool {
        *self.cancel_guard.0.borrow()
    }
    pub fn usage(&self) -> UsageSnapshot {
        self.usage.snapshot()
    }
    pub fn system1_status(&self) -> System1StatusSnapshot {
        self.system1.status_snapshot()
    }
    pub fn is_lead_busy(&self) -> bool {
        self.lead_inflight.load(Ordering::SeqCst) > 0
    }
    pub fn is_strategist_busy(&self) -> bool {
        self.strategist_inflight.load(Ordering::SeqCst) > 0
    }
    pub fn is_any_actor_busy(&self) -> bool {
        self.is_lead_busy()
            || self.is_strategist_busy()
            || self.worker_inflight.load(Ordering::SeqCst) > 0
            || self.verifier_inflight.load(Ordering::SeqCst) > 0
            || self.curator_busy.load(Ordering::SeqCst)
            || self.broker.store().read_arc().ok().is_some_and(|s| {
                get_curator_status(&s.case_id).running || get_spec_repair_status(&s.case_id).running
            })
    }
    pub fn auto_repair_counts(&self) -> BTreeMap<String, u8> {
        self.auto_repair_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

pub struct MissionEngine;

impl MissionEngine {
    pub async fn start(
        broker: RuntimeBroker,
        mcp: McpRegistry,
        config: MissionConfig,
    ) -> Result<MissionHandle> {
        let initial_prompt = config
            .initial_prompt
            .clone()
            .filter(|p| !p.trim().is_empty());
        let verifier_model_label = config.models.verifier_model_label.clone();
        let launched = GraphReactor::launch(broker.clone(), mcp.clone(), config).await?;
        let handle = MissionHandle {
            broker,
            mcp,
            cmd_tx: launched.cmd_tx,
            cancel_guard: Arc::new(CancelOnDrop(launched.cancel_tx)),
            verifier_model_label,
            usage: launched.usage,
            system1: launched.system1,
            lead_inflight: launched.lead_inflight,
            strategist_inflight: launched.strategist_inflight,
            worker_inflight: launched.worker_inflight,
            verifier_inflight: launched.verifier_inflight,
            curator_busy: launched.curator_busy,
            auto_repair_counts: launched.auto_repair_counts,
            worker_ids: launched.worker_ids,
            resume_pending: launched.resume_pending,
            reactor_task: Arc::new(Mutex::new(Some(launched.reactor_join))),
        };
        if let Some(daemon) = handle.broker.oob_daemon()
            && !daemon.has_async_wakeup_hook()
        {
            let hook_broker = handle.broker.clone();
            let hook_case_id = hook_broker
                .store()
                .read_arc()
                .map(|s| s.case_id.clone())
                .unwrap_or_default();
            let hook_cmd_tx = handle.cmd_tx.clone();
            let hook_ver_model = handle.verifier_model_label.clone();
            daemon.set_async_wakeup_hook(Some(Arc::new(move |notif| {
                let broker = hook_broker.clone();
                let case_id = hook_case_id.clone();
                let cmd_tx = hook_cmd_tx.clone();
                let ver_model = hook_ver_model.clone();
                Box::pin(async move {
                    if !case_id.is_empty() && notif.case_id != case_id {
                        let _ = broker
                            .trigger_background_oob_verification_on_wakeup(&notif.token)
                            .await;
                        return;
                    }
                    let ready_fids =
                        crate::graph::nodes::verifier::collect_ready_oob_wakeup_finding_ids(
                            &broker,
                            &notif.token,
                            notif.finding_id.as_deref(),
                        );
                    for fid in ready_fids {
                        if cmd_tx
                            .send(GraphCommand::WakeOobVerification {
                                finding_id: fid.clone(),
                            })
                            .is_err()
                        {
                            crate::graph::nodes::verifier::run_standalone_oob_verification(
                                broker.clone(),
                                ver_model.clone(),
                                fid,
                            )
                            .await;
                        }
                    }
                    if let Ok(post_st) = broker.store().read_arc() {
                        let _ = broker
                            .events()
                            .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                                case_id: post_st.case_id.clone(),
                                revision: post_st.revision,
                            });
                    }
                })
            })));
        }
        if let Some(prompt) = initial_prompt
            && let Err(err) = handle.send_chat(prompt).await
        {
            tracing::warn!(error = %err, "Failed to dispatch initial Lead prompt");
        }
        Ok(handle)
    }
}
