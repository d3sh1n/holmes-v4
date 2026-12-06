//! Event-driven `GraphReactor` orchestrating all Case actors in a single `JoinSet` (`#101` Slice 3).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holmes_kernel::{CaseOperationalState, IntentStatus};
use holmes_runtime::RuntimeBroker;
use serde_json::json;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use super::cursors::{
    GraphCursors, compute_lead_signatures, load_or_init_graph_cursors, save_curator_progress,
    save_graph_cursors,
};
use super::nodes::{
    CuratorRunSummary, LeadRunOutcome, LeadSession, LlmSemanticTruthJudge, RESUME_SIGNAL_TOKEN,
    StrategistRunOutcome, WorkerAttemptOutcome, abort_claimed_curator_job,
    clear_stale_sticky_affinities, ensure_origin_baseline_intents, execute_lead_invocation,
    execute_strategist_invocation, execute_verifier_node, execute_worker_attempt, now_ms,
    record_system_reply, reopen_claimed_intents_for_workers, run_curator_pass_scoped,
    run_tier0_seed, try_claim_curator_job,
};
use super::triggers::{
    CompletionGateDecision, LeadWakeupDecision, StrategistDecision, TopologyInflight,
    evaluate_e0_origin_baseline_seed, evaluate_e1_lead_checkpoint_wakeup,
    evaluate_e2_worker_intent_claim, evaluate_e3_pending_verification,
    evaluate_e4_urgent_micro_curator, evaluate_e5_strategist_schedule,
    evaluate_e6_drain_auto_curator, evaluate_e7_estate_delta_project, evaluate_e8_completion_gate,
    is_information_scarcity_pivot_ready, max_case_finding_or_instance_rev,
};
use crate::Result;
use crate::context::{StickyBranchState, operator_chat_cursor, strategist_cognitive_signature};
use crate::engine::MissionConfig;
use crate::loop_engine::{InFlightGuard, WORKER_INTENT_LEASE_MS};
use crate::stall_guard::{GuardAction, GuardCache, detect_and_notify_stalled_workstreams};
use crate::tools::{ToolExecutor, enforce_hygiene_and_operator_bans_on_open_queue};
use crate::trace::{UsageTracker, append_case_trace};

#[derive(Debug)]
pub enum GraphCommand {
    SendChat(String),
    DispatchUnrecorded(String),
    Steer(String),
    NotifyResumed,
    VerifyFinding(String),
    DispatchCurator {
        focus: Option<String>,
        already_claimed: bool,
    },
    Stop,
}

enum CuratorMode {
    UrgentMicro,
    DrainAuto { trigger_rev: u64 },
    Manual,
}

enum GraphTaskOutcome {
    Lead(LeadRunOutcome),
    Worker(WorkerAttemptOutcome),
    Strategist(StrategistRunOutcome),
    Verifier {
        key: String,
    },
    Curator {
        res: Result<CuratorRunSummary>,
        mode: CuratorMode,
    },
    EstateProjected {
        projected_rev: Option<u64>,
    },
}

type NodeCompletion = GraphTaskOutcome;

struct CuratorBusyFlagGuard(Arc<AtomicBool>);
impl Drop for CuratorBusyFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

pub struct GraphReactorInit {
    pub broker: RuntimeBroker,
    pub executor: ToolExecutor,
    pub config: MissionConfig,
    pub mission_case_id: String,
    pub worker_ids: Vec<String>,
    pub cmd_tx: mpsc::UnboundedSender<GraphCommand>,
    pub cmd_rx: mpsc::UnboundedReceiver<GraphCommand>,
    pub cancel_rx: watch::Receiver<bool>,
    pub usage: Arc<UsageTracker>,
    pub lead_inflight: Arc<AtomicUsize>,
    pub strategist_inflight: Arc<AtomicUsize>,
    pub worker_inflight: Arc<AtomicUsize>,
    pub verifier_inflight: Arc<AtomicUsize>,
    pub curator_busy: Arc<AtomicBool>,
    pub auto_repair_counts: Arc<Mutex<BTreeMap<String, u8>>>,
    pub resume_pending: Arc<AtomicBool>,
    #[cfg(test)]
    pub watchdog_override: Option<(u64, u64)>,
}

pub struct GraphReactor {
    broker: RuntimeBroker,
    executor: ToolExecutor,
    config: MissionConfig,
    mission_case_id: String,
    logs_dir: PathBuf,
    worker_ids: Vec<String>,
    rev_rx: watch::Receiver<u64>,
    cmd_tx: mpsc::UnboundedSender<GraphCommand>,
    cmd_rx: mpsc::UnboundedReceiver<GraphCommand>,
    cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    worker_inflight: Arc<AtomicUsize>,
    verifier_inflight: Arc<AtomicUsize>,
    curator_busy_atomic: Arc<AtomicBool>,
    shared_auto_repair_counts: Arc<Mutex<BTreeMap<String, u8>>>,
    resume_pending: Arc<AtomicBool>,
    lead_session: Option<LeadSession>,
    lead_chat_tx: mpsc::Sender<String>,
    lead_steer_tx: mpsc::Sender<String>,
    lead_overflow_chats: VecDeque<String>,
    inflight: TopologyInflight,
    cursors: GraphCursors,
    join_set: JoinSet<GraphTaskOutcome>,
    worker_sticky: HashMap<String, StickyBranchState>,
    worker_consecutive_errors: HashMap<String, u32>,
    worker_backoff_until: BTreeMap<String, tokio::time::Instant>,
    intent_failures: Arc<Mutex<HashMap<String, u32>>>,
    guard_cache: GuardCache,
    last_lead_turn_finished_at: Instant,
    lead_checkpoint_timer: Option<tokio::time::Instant>,
    last_strategist_run_at: Instant,
    consecutive_strat_errors: u32,
    strategist_cooldown_timer: Option<tokio::time::Instant>,
    strategist_error_backoff_until: Option<tokio::time::Instant>,
    pivot_pre_open_intents: Option<BTreeSet<String>>,
    last_completion_gate_op_cursor: usize,
    last_estate_dispatched_rev: u64,
    cached_recon_len: Option<(u64, usize)>,
    cursors_dirty: bool,
    curator_watermark_dirty: bool,
    cursors_flush_deadline: Option<tokio::time::Instant>,
    cursor_flush_seq: u64,
    cursor_flush_gate: Arc<Mutex<u64>>,
    #[cfg(test)]
    watchdog_override: Option<(u64, u64)>,
}

pub struct LaunchedGraphMission {
    pub cmd_tx: mpsc::UnboundedSender<GraphCommand>,
    pub cancel_tx: watch::Sender<bool>,
    pub usage: Arc<UsageTracker>,
    pub lead_inflight: Arc<AtomicUsize>,
    pub strategist_inflight: Arc<AtomicUsize>,
    pub worker_inflight: Arc<AtomicUsize>,
    pub verifier_inflight: Arc<AtomicUsize>,
    pub curator_busy: Arc<AtomicBool>,
    pub auto_repair_counts: Arc<Mutex<BTreeMap<String, u8>>>,
    pub worker_ids: Arc<Vec<String>>,
    pub resume_pending: Arc<AtomicBool>,
    pub reactor_join: tokio::task::JoinHandle<()>,
}

impl GraphReactor {
    pub async fn launch(
        broker: RuntimeBroker,
        mcp: crate::mcp::McpRegistry,
        config: MissionConfig,
    ) -> Result<LaunchedGraphMission> {
        broker.set_disable_trace_rotation(config.disable_trace_rotation);
        if config.enable_proxy {
            let _ = broker.ensure_proxy().await?;
        }
        run_tier0_seed(&broker)?;
        ensure_origin_baseline_intents(&broker);
        enforce_hygiene_and_operator_bans_on_open_queue(&broker);

        let frozen_evolution = Arc::new(
            broker
                .evolution_store()
                .and_then(|es| es.load_snapshot().ok())
                .unwrap_or_else(holmes_kernel::EvolutionSnapshot::default_seeded),
        );
        let executor = ToolExecutor::new(broker.clone(), mcp)
            .with_extra_tools(config.extra_tools.clone())
            .with_ablation(config.ablation)
            .with_web_intel(config.web_intel.clone())
            .with_reactor_managed_verifiers(true)
            .with_evolution_snapshot(Some(Arc::clone(&frozen_evolution)));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let usage = Arc::new(UsageTracker::default());
        let judge = (config.ablation.blind_truth_gate
            && config.models.strong_provider.supports_blind_truth_judge())
        .then(|| {
            Arc::new(LlmSemanticTruthJudge::new(
                broker.clone(),
                Arc::clone(&config.models.strong_provider),
                config.models.strong_model.clone(),
                Some(Arc::clone(&usage)),
            )) as Arc<dyn holmes_runtime::SemanticTruthJudge>
        });
        broker.set_semantic_judge(judge);

        let run_tag = uuid::Uuid::new_v4().simple().to_string()[..6].to_string();
        if broker
            .store()
            .read_arc()
            .is_ok_and(|st| st.operational_state != CaseOperationalState::Stopped)
        {
            let _ = broker.store().record_mission_started(
                holmes_kernel::ActorRole::Runtime,
                "mission-engine",
                format!("run-{run_tag}"),
                frozen_evolution.manifest.tuning_digest.clone(),
                serde_json::to_value(&frozen_evolution.tuning).unwrap_or(serde_json::Value::Null),
            );
        }
        let mission_case_id = broker
            .store()
            .read_arc()
            .map(|s| s.case_id.clone())
            .unwrap_or_else(|_| "holmes".into());
        let worker_ids: Vec<String> = if config.enable_swarm {
            let cnt = broker
                .store()
                .read_arc()
                .map(|s| s.policy.max_concurrent_workers.clamp(1, 16))
                .unwrap_or(2);
            (1..=cnt).map(|i| format!("worker-{run_tag}-{i}")).collect()
        } else {
            Vec::new()
        };
        clear_stale_sticky_affinities(&broker, &worker_ids);

        let lead_inflight = Arc::new(AtomicUsize::new(0));
        let strategist_inflight = Arc::new(AtomicUsize::new(0));
        let worker_inflight = Arc::new(AtomicUsize::new(0));
        let verifier_inflight = Arc::new(AtomicUsize::new(0));
        let curator_busy = Arc::new(AtomicBool::new(false));
        let auto_repair_counts = Arc::new(Mutex::new(BTreeMap::new()));
        let resume_pending = Arc::new(AtomicBool::new(false));

        let reactor = Self::new(GraphReactorInit {
            broker,
            executor,
            config,
            mission_case_id: mission_case_id.clone(),
            worker_ids: worker_ids.clone(),
            cmd_tx: cmd_tx.clone(),
            cmd_rx,
            cancel_rx,
            usage: Arc::clone(&usage),
            lead_inflight: Arc::clone(&lead_inflight),
            strategist_inflight: Arc::clone(&strategist_inflight),
            worker_inflight: Arc::clone(&worker_inflight),
            verifier_inflight: Arc::clone(&verifier_inflight),
            curator_busy: Arc::clone(&curator_busy),
            auto_repair_counts: Arc::clone(&auto_repair_counts),
            resume_pending: Arc::clone(&resume_pending),
            #[cfg(test)]
            watchdog_override: crate::loop_engine::current_test_stream_watchdog_overrides_ms(),
        });
        let reactor_join = tokio::spawn(crate::provider::with_llm_session_id(
            format!("{mission_case_id}:reactor"),
            reactor.run(),
        ));

        Ok(LaunchedGraphMission {
            cmd_tx,
            cancel_tx,
            usage,
            lead_inflight,
            strategist_inflight,
            worker_inflight,
            verifier_inflight,
            curator_busy,
            auto_repair_counts,
            worker_ids: Arc::new(worker_ids),
            resume_pending,
            reactor_join,
        })
    }

    pub async fn cleanup_stopped_mission(
        broker: &RuntimeBroker,
        mcp: &crate::mcp::McpRegistry,
        worker_ids: &[String],
    ) {
        reopen_claimed_intents_for_workers(broker, worker_ids);
        broker.approvals().cancel_all();
        let _ = broker.approvals().expire_stale_pending(broker.store());
        if let Ok(st) = broker.store().read_arc() {
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                for wid in worker_ids {
                    broker.browser_manager().close_actor_slots(wid).await;
                }
                broker.browser_manager().close_actor_slots("lead").await;
                mcp.close_case_chrome_hook_slots(&st.case_id, false).await;
            })
            .await;
        }
    }

    pub fn new(init: GraphReactorInit) -> Self {
        let rev_rx = init.broker.subscribe_revision();
        let logs_dir = init.broker.store().logs_dir();
        let init_state = init.broker.store().read_arc().unwrap_or_default();
        let recon_len = Self::stat_recon_len(&init.broker);
        let init_rev = init_state.revision;
        let cursors = load_or_init_graph_cursors(&logs_dir, &init_state, recon_len);
        let init_completion_op_cursor = cursors.strategist_seen_op_msgs;
        if let Ok(mut g) = init.auto_repair_counts.lock() {
            *g = cursors.auto_repair_counts.clone();
        }
        let (lead_chat_tx, lead_chat_rx) = mpsc::channel(64);
        let (lead_steer_tx, lead_steer_rx) = mpsc::channel(64);
        let lead_session = LeadSession::new(
            &init.broker,
            &init.executor,
            &init.config,
            lead_chat_rx,
            lead_steer_rx,
        );

        Self {
            broker: init.broker,
            executor: init.executor,
            config: init.config,
            mission_case_id: init.mission_case_id,
            logs_dir,
            worker_ids: init.worker_ids,
            rev_rx,
            cmd_tx: init.cmd_tx,
            cmd_rx: init.cmd_rx,
            cancel_rx: init.cancel_rx,
            usage: init.usage,
            lead_inflight: init.lead_inflight,
            strategist_inflight: init.strategist_inflight,
            worker_inflight: init.worker_inflight,
            verifier_inflight: init.verifier_inflight,
            curator_busy_atomic: init.curator_busy,
            shared_auto_repair_counts: init.auto_repair_counts,
            resume_pending: init.resume_pending,
            lead_session: Some(lead_session),
            lead_chat_tx,
            lead_steer_tx,
            lead_overflow_chats: VecDeque::new(),
            inflight: TopologyInflight::default(),
            cursors,
            join_set: JoinSet::new(),
            worker_sticky: HashMap::new(),
            worker_consecutive_errors: HashMap::new(),
            worker_backoff_until: BTreeMap::new(),
            intent_failures: Arc::new(Mutex::new(HashMap::new())),
            guard_cache: GuardCache::default(),
            last_lead_turn_finished_at: Instant::now(),
            lead_checkpoint_timer: None,
            last_strategist_run_at: Instant::now() - Duration::from_secs(60),
            consecutive_strat_errors: 0,
            strategist_cooldown_timer: None,
            strategist_error_backoff_until: None,
            pivot_pre_open_intents: None,
            last_completion_gate_op_cursor: init_completion_op_cursor,
            last_estate_dispatched_rev: 0,
            cached_recon_len: Some((init_rev, recon_len)),
            cursors_dirty: false,
            curator_watermark_dirty: false,
            cursors_flush_deadline: None,
            cursor_flush_seq: 0,
            cursor_flush_gate: Arc::new(Mutex::new(0)),
            #[cfg(test)]
            watchdog_override: init.watchdog_override,
        }
    }

    fn stat_recon_len(broker: &RuntimeBroker) -> usize {
        std::fs::metadata(broker.store().workspace_dir().join("RECON_STATE.md"))
            .map(|m| m.len() as usize)
            .unwrap_or(0)
    }

    fn current_recon_len(&mut self, current_rev: u64) -> usize {
        if let Some((cached_rev, cached_len)) = self.cached_recon_len
            && cached_rev == current_rev
        {
            return cached_len;
        }
        let len = Self::stat_recon_len(&self.broker);
        self.cached_recon_len = Some((current_rev, len));
        len
    }

    fn mark_cursors_dirty(&mut self) {
        self.cursors_dirty = true;
        self.cursors_flush_deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_millis(500));
    }

    fn flush_cursors_async(&mut self) {
        self.cursors_dirty = false;
        let sync_watermark = std::mem::replace(&mut self.curator_watermark_dirty, false);
        self.cursors_flush_deadline = None;
        self.cursor_flush_seq = self.cursor_flush_seq.saturating_add(1);
        let seq = self.cursor_flush_seq;
        let logs_dir = self.logs_dir.clone();
        let cursors = self.cursors.clone();
        let gate = Arc::clone(&self.cursor_flush_gate);
        tokio::task::spawn_blocking(move || {
            let mut guard = gate.lock().unwrap_or_else(|e| e.into_inner());
            if seq <= *guard {
                return;
            }
            *guard = seq;
            if sync_watermark {
                save_curator_progress(&logs_dir, &cursors);
            } else {
                save_graph_cursors(&logs_dir, &cursors);
            }
        });
    }

    fn spawn_node<F>(&mut self, session_suffix: &str, fut: F)
    where
        F: Future<Output = GraphTaskOutcome> + Send + 'static,
    {
        let session_id = format!("{}:{session_suffix}", self.mission_case_id);
        #[cfg(test)]
        {
            let wd = self.watchdog_override;
            self.join_set.spawn(crate::provider::with_llm_session_id(
                session_id,
                async move {
                    if let Some((idle_ms, max_wall_ms)) = wd {
                        return crate::loop_engine::with_test_stream_watchdog_overrides_ms(
                            idle_ms,
                            max_wall_ms,
                            fut,
                        )
                        .await;
                    }
                    fut.await
                },
            ));
        }
        #[cfg(not(test))]
        {
            self.join_set
                .spawn(crate::provider::with_llm_session_id(session_id, fut));
        }
    }

    fn emit_dispatch_trace(&self, edge: &str, node: &str, trigger_rev: u64) {
        append_case_trace(
            &self.broker,
            &json!({
                "ts_ms": now_ms(),
                "kind": "graph_dispatch",
                "edge": edge,
                "node": node,
                "trigger_rev": trigger_rev,
            }),
        );
    }

    pub async fn run(mut self) {
        self.evaluate_and_dispatch();
        loop {
            if *self.cancel_rx.borrow() {
                break;
            }
            let next_timer = self.compute_next_timer();
            tokio::select! {
                changed = self.cancel_rx.changed() => {
                    if changed.is_err() || *self.cancel_rx.borrow() {
                        break;
                    }
                }
                maybe_cmd = self.cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(GraphCommand::Stop) | None => break,
                        Some(cmd) => {
                            self.handle_command(cmd);
                            self.evaluate_and_dispatch();
                        }
                    }
                }
                rev_res = self.rev_rx.changed() => {
                    if rev_res.is_err() {
                        break;
                    }
                    let _ = *self.rev_rx.borrow_and_update();
                    self.evaluate_and_dispatch();
                }
                Some(joined) = self.join_set.join_next() => {
                    if let Ok(outcome) = joined {
                        self.handle_task_completed(outcome).await;
                    }
                    self.evaluate_and_dispatch();
                }
                _ = async {
                    match next_timer {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    self.evaluate_and_dispatch();
                }
            }
        }
        self.shutdown().await;
    }

    async fn shutdown(&mut self) {
        let had_curator_inflight = self.inflight.curator_busy;
        if self.inflight.estate_busy && self.inflight.all_idle() {
            let _ = tokio::time::timeout(Duration::from_millis(250), async {
                while let Some(joined) = self.join_set.join_next().await {
                    if let Ok(NodeCompletion::EstateProjected {
                        projected_rev: Some(rev),
                    }) = joined
                    {
                        self.inflight.estate_busy = false;
                        self.cursors.last_estate_projected_rev =
                            self.cursors.last_estate_projected_rev.max(rev);
                    }
                }
            })
            .await;
        }
        self.join_set.abort_all();
        while let Some(joined) = self.join_set.join_next().await {
            if let Ok(NodeCompletion::EstateProjected {
                projected_rev: Some(rev),
            }) = joined
            {
                self.cursors.last_estate_projected_rev =
                    self.cursors.last_estate_projected_rev.max(rev);
            }
        }
        self.inflight.estate_busy = false;
        if let Some(estate) = self.broker.estate_graph()
            && let Ok(st) = self.broker.store().read_arc()
            && let Some((prog_id, target_rev)) =
                evaluate_e7_estate_delta_project(&st, &self.cursors, true, false)
        {
            if target_rev > self.last_estate_dispatched_rev {
                self.last_estate_dispatched_rev = target_rev;
                self.emit_dispatch_trace("E7", "estate_projector", target_rev);
            }
            let prev_rev = self.cursors.last_estate_projected_rev;
            let store = self.broker.store().clone();
            if let Ok(Some(rev)) = tokio::task::spawn_blocking(move || -> Option<u64> {
                let latest = store.read_arc().ok()?;
                let entries = store.read_events_since(prev_rev).unwrap_or_default();
                let res = if prev_rev == 0 || entries.is_empty() {
                    estate.sync_case_state(&prog_id, &latest)
                } else {
                    estate.apply_case_delta(&prog_id, &latest, &entries)
                };
                res.ok().map(|_| latest.revision)
            })
            .await
            {
                self.cursors.last_estate_projected_rev =
                    self.cursors.last_estate_projected_rev.max(rev);
            }
        }
        let mut had_queued_claimed_curator = false;
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            if matches!(
                cmd,
                GraphCommand::DispatchCurator {
                    already_claimed: true,
                    ..
                }
            ) {
                had_queued_claimed_curator = true;
            }
        }
        self.lead_inflight.store(0, Ordering::SeqCst);
        self.strategist_inflight.store(0, Ordering::SeqCst);
        self.worker_inflight.store(0, Ordering::SeqCst);
        self.verifier_inflight.store(0, Ordering::SeqCst);
        self.curator_busy_atomic.store(false, Ordering::SeqCst);
        if had_curator_inflight || had_queued_claimed_curator {
            abort_claimed_curator_job(&self.mission_case_id, "任务停止，已取消编审");
        }
        self.cursors_dirty = false;
        let sync_watermark = std::mem::replace(&mut self.curator_watermark_dirty, false);
        self.cursors_flush_deadline = None;
        self.cursor_flush_seq = self.cursor_flush_seq.saturating_add(1);
        let seq = self.cursor_flush_seq;
        let mut guard = self
            .cursor_flush_gate
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = seq;
        if sync_watermark {
            save_curator_progress(&self.logs_dir, &self.cursors);
        } else {
            save_graph_cursors(&self.logs_dir, &self.cursors);
        }
    }

    fn dispatch_lead(&mut self, incoming: String, is_auto_checkpoint: bool, edge: &str, rev: u64) {
        let Some(session) = self.lead_session.take() else {
            return;
        };
        if !is_auto_checkpoint {
            self.cursors.lead_auto_wakeups_this_cycle = 0;
        }
        self.inflight.lead_busy = true;
        self.lead_checkpoint_timer = None;
        self.emit_dispatch_trace(edge, "lead-1", rev);
        let exec = self.executor.clone();
        let cfg = self.config.clone();
        let cancel = self.cancel_rx.clone();
        let usage = Arc::clone(&self.usage);
        let lead_inf = Arc::clone(&self.lead_inflight);
        let resume_pend = Arc::clone(&self.resume_pending);
        let cmd_tx = self.cmd_tx.clone();
        self.spawn_node("lead-1", async move {
            GraphTaskOutcome::Lead(
                execute_lead_invocation(
                    session,
                    incoming,
                    is_auto_checkpoint,
                    exec,
                    cfg,
                    cancel,
                    usage,
                    lead_inf,
                    resume_pend,
                    cmd_tx,
                )
                .await,
            )
        });
    }

    fn handle_command(&mut self, cmd: GraphCommand) {
        let cur_rev = self.broker.store().current_revision();
        match cmd {
            GraphCommand::SendChat(content) | GraphCommand::DispatchUnrecorded(content) => {
                if let Ok(st) = self.broker.store().read_arc() {
                    self.last_completion_gate_op_cursor = self
                        .last_completion_gate_op_cursor
                        .max(operator_chat_cursor(&st));
                }
                self.reset_completion_gate_cycle();
                if content == RESUME_SIGNAL_TOKEN {
                    self.resume_pending.store(false, Ordering::SeqCst);
                }
                if self.lead_session.is_some() {
                    self.dispatch_lead(content, false, "cmd:chat", cur_rev);
                } else if let Err(mpsc::error::TrySendError::Full(c)) =
                    self.lead_chat_tx.try_send(content)
                {
                    self.lead_overflow_chats.push_back(c);
                }
            }
            GraphCommand::NotifyResumed => {
                if let Ok(st) = self.broker.store().read_arc() {
                    self.last_completion_gate_op_cursor = self
                        .last_completion_gate_op_cursor
                        .max(operator_chat_cursor(&st));
                }
                self.reset_completion_gate_cycle();
                self.resume_pending.store(false, Ordering::SeqCst);
                if self.lead_session.is_some() {
                    self.dispatch_lead(
                        RESUME_SIGNAL_TOKEN.to_string(),
                        false,
                        "cmd:resume",
                        cur_rev,
                    );
                } else {
                    let _ = self.lead_chat_tx.try_send(RESUME_SIGNAL_TOKEN.to_string());
                }
            }
            GraphCommand::Steer(steer) => {
                if let Ok(st) = self.broker.store().read_arc() {
                    self.last_completion_gate_op_cursor = self
                        .last_completion_gate_op_cursor
                        .max(operator_chat_cursor(&st));
                }
                self.reset_completion_gate_cycle();
                if self.lead_session.is_some() {
                    self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                    self.dispatch_lead(
                        format!("[OPERATOR STEERING] {steer}"),
                        false,
                        "cmd:steer",
                        cur_rev,
                    );
                } else {
                    let _ = self.lead_steer_tx.try_send(steer);
                }
            }
            GraphCommand::VerifyFinding(key) => {
                if !self.inflight.active_verifiers.contains(&key) {
                    self.spawn_verifier_for_key(key, None, "cmd:verify_finding", cur_rev);
                }
            }
            GraphCommand::DispatchCurator {
                focus,
                already_claimed,
            } => {
                if !self.inflight.curator_busy {
                    let cid = self
                        .broker
                        .store()
                        .read_arc()
                        .ok()
                        .map(|s| s.case_id.clone())
                        .filter(|s| !s.is_empty());
                    self.spawn_curator_node(
                        focus,
                        already_claimed,
                        cid,
                        false,
                        None,
                        CuratorMode::Manual,
                        "cmd:dispatch_curator",
                        cur_rev,
                    );
                } else if already_claimed {
                    abort_claimed_curator_job(
                        &self.mission_case_id,
                        "上一轮 Curator 正在收尾，请稍后重试",
                    );
                }
            }
            GraphCommand::Stop => {}
        }
    }

    fn reset_metacognitive_pivot_cycle(&mut self) {
        if self.cursors.metacognitive_pivot_used_in_cycle
            || self.cursors.pivot_triggered_by_stall_streak
            || !self.cursors.pivot_spawned_intent_ids.is_empty()
        {
            self.cursors.metacognitive_pivot_used_in_cycle = false;
            self.cursors.pivot_triggered_by_stall_streak = false;
            self.cursors.pivot_spawned_intent_ids.clear();
            self.flush_cursors_async();
        }
    }

    fn reset_completion_gate_cycle(&mut self) {
        if self.cursors.completion_sweep_runs != 0 || self.cursors.completion_announced_in_cycle {
            self.cursors.completion_sweep_runs = 0;
            self.cursors.completion_announced_in_cycle = false;
            self.mark_cursors_dirty();
        }
    }

    fn spawn_strategist_node(
        &mut self,
        state: &holmes_kernel::CaseState,
        edge: &str,
        pivot_streak: Option<usize>,
    ) {
        self.strategist_cooldown_timer = None;
        self.inflight.strategist_busy = true;
        self.strategist_inflight.fetch_add(1, Ordering::SeqCst);
        self.last_strategist_run_at = Instant::now();
        if let Some(streak) = pivot_streak {
            self.cursors.metacognitive_pivot_used_in_cycle = true;
            self.cursors.pivot_triggered_by_stall_streak = streak > 0;
            self.cursors.last_metacognitive_pivot_rev = state.revision;
            self.cursors.pivot_spawned_intent_ids.clear();
            self.flush_cursors_async();
            let pre_open = state
                .intents
                .values()
                .filter(|i| matches!(i.status, IntentStatus::Open | IntentStatus::Claimed))
                .map(|i| i.id.clone())
                .collect();
            self.pivot_pre_open_intents = Some(pre_open);
        }
        self.emit_dispatch_trace(edge, "strategist-1", state.revision);
        let exec = self.executor.clone();
        let cfg = self.config.clone();
        let cancel = self.cancel_rx.clone();
        let usage = Arc::clone(&self.usage);
        let lead_inf = Arc::clone(&self.lead_inflight);
        let strat_inf = Arc::clone(&self.strategist_inflight);
        self.spawn_node("strategist-1", async move {
            GraphTaskOutcome::Strategist(
                execute_strategist_invocation(
                    exec,
                    cfg,
                    cancel,
                    usage,
                    lead_inf,
                    strat_inf,
                    true,
                    pivot_streak,
                )
                .await,
            )
        });
    }

    fn spawn_verifier_for_key(
        &mut self,
        key: String,
        spec_hash: Option<String>,
        edge: &str,
        rev: u64,
    ) {
        self.inflight.active_verifiers.insert(key.clone());
        if let Some(h) = spec_hash {
            self.cursors
                .dispatched_verifier_specs
                .insert(key.clone(), h);
        }
        self.verifier_inflight.fetch_add(1, Ordering::SeqCst);
        let ver_guard = InFlightGuard::from_acquired(Arc::clone(&self.verifier_inflight));
        let node_label = format!("verifier:{key}");
        self.emit_dispatch_trace(edge, &node_label, rev);
        let broker = self.broker.clone();
        let ver_model = self.config.models.verifier_model_label.clone();
        let key_ret = key.clone();
        self.spawn_node(&node_label, async move {
            let _g = ver_guard;
            execute_verifier_node(broker, ver_model, key, None).await;
            GraphTaskOutcome::Verifier { key: key_ret }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_curator_node(
        &mut self,
        focus: Option<String>,
        already_claimed: bool,
        claimed_case_id: Option<String>,
        is_auto: bool,
        only_finding_ids: Option<std::collections::BTreeSet<String>>,
        mode: CuratorMode,
        edge: &str,
        rev: u64,
    ) {
        self.inflight.curator_busy = true;
        self.curator_busy_atomic.store(true, Ordering::SeqCst);
        let busy_guard = CuratorBusyFlagGuard(Arc::clone(&self.curator_busy_atomic));
        self.emit_dispatch_trace(edge, "curator-1", rev);
        let broker = self.broker.clone();
        let prov = Arc::clone(&self.config.models.strong_provider);
        let model = self.config.models.strong_model.clone();
        let fast_fb = Some((
            Arc::clone(&self.config.models.fast_provider),
            self.config.models.fast_model.clone(),
        ));
        let ver_label = self.config.models.verifier_model_label.clone();
        let usage = Some(Arc::clone(&self.usage));
        let ablation = self.config.ablation;
        let cancel_rx = self.cancel_rx.clone();
        self.spawn_node("curator-1", async move {
            let _bg = busy_guard;
            let res = run_curator_pass_scoped(
                broker,
                prov,
                model,
                fast_fb,
                ver_label,
                focus,
                usage,
                already_claimed,
                claimed_case_id,
                is_auto,
                None,
                only_finding_ids,
                ablation,
                true,
                Some(cancel_rx),
            )
            .await;
            GraphTaskOutcome::Curator { res, mode }
        });
    }

    async fn handle_task_completed(&mut self, outcome: GraphTaskOutcome) {
        match outcome {
            GraphTaskOutcome::Lead(mut out) => {
                self.inflight.lead_busy = false;
                if out.reset_auto_wakeups {
                    self.cursors.lead_auto_wakeups_this_cycle = 0;
                }
                if out.ran_llm_turn {
                    self.last_lead_turn_finished_at = Instant::now();
                    if let Ok(st) = self.broker.store().read_arc() {
                        let (b, br) = compute_lead_signatures(&st);
                        self.cursors.lead_blocked_sig = b;
                        self.cursors.lead_breakthrough_sig = br;
                    }
                }
                self.flush_cursors_async();

                // Immediately drain any unconsumed chat/steer queued right as Lead finished!
                let next_queued = if let Ok(chat) = out.session.chat_rx.try_recv() {
                    if chat == RESUME_SIGNAL_TOKEN {
                        self.resume_pending.store(false, Ordering::SeqCst);
                    }
                    Some((chat, false))
                } else if let Some(overflow) = self.lead_overflow_chats.pop_front() {
                    Some((overflow, false))
                } else if let Ok(steer) = out.session.steer_rx.try_recv() {
                    self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                    Some((format!("[OPERATOR STEERING] {steer}"), false))
                } else {
                    None
                };
                self.lead_session = Some(out.session);
                if let Some((msg, is_auto)) = next_queued {
                    let rev = self.broker.store().current_revision();
                    self.dispatch_lead(msg, is_auto, "cmd:queued", rev);
                }
            }
            GraphTaskOutcome::Worker(out) => {
                self.inflight.busy_workers.remove(&out.worker_id);
                if let Some(sb) = out.sticky_branch {
                    self.worker_sticky.insert(out.worker_id.clone(), sb);
                } else {
                    self.worker_sticky.remove(&out.worker_id);
                }
                self.worker_consecutive_errors
                    .insert(out.worker_id.clone(), out.consecutive_errors);
                if let Some(backoff) = out.backoff {
                    self.worker_backoff_until
                        .insert(out.worker_id, tokio::time::Instant::now() + backoff);
                } else {
                    self.worker_backoff_until.remove(&out.worker_id);
                }
            }
            GraphTaskOutcome::Strategist(out) => {
                self.inflight.strategist_busy = false;
                let mut flush_needed = self.cursors_dirty;
                if let Some(pre_open) = self.pivot_pre_open_intents.take()
                    && let Ok(st) = self.broker.store().read_arc()
                {
                    let pre_rev = self.cursors.last_metacognitive_pivot_rev;
                    let spawned: BTreeSet<String> = st
                        .intents
                        .values()
                        .filter(|i| {
                            i.status == IntentStatus::Open
                                && (!pre_open.contains(&i.id)
                                    || (i.updated_at_revision > pre_rev
                                        && i.escalation_tier >= 2
                                        && matches!(
                                            i.kind,
                                            holmes_kernel::IntentKind::DeepDive
                                                | holmes_kernel::IntentKind::Chain
                                        )))
                        })
                        .map(|i| i.id.clone())
                        .collect();
                    self.cursors.pivot_spawned_intent_ids = spawned;
                    flush_needed = true;
                }
                if out.call_succeeded {
                    self.consecutive_strat_errors = 0;
                    self.strategist_error_backoff_until = None;
                    self.cached_recon_len = Some((out.post_rev, out.post_recon_len));
                    self.cursors.strategist_last_rev = out.post_rev;
                    self.cursors.strategist_last_goal_rev = out.post_rev;
                    self.cursors.strategist_last_prim_count = out.post_prim_count;
                    self.cursors.strategist_seen_op_msgs = out.post_op_msgs;
                    self.last_completion_gate_op_cursor =
                        self.last_completion_gate_op_cursor.max(out.post_op_msgs);
                    self.cursors.strategist_cog_sig = out.post_cog_sig;
                    self.cursors.strategist_recon_len = out.post_recon_len;
                    self.last_strategist_run_at = Instant::now();
                    flush_needed = true;
                } else if !*self.cancel_rx.borrow() {
                    self.consecutive_strat_errors = self.consecutive_strat_errors.saturating_add(1);
                    if self.consecutive_strat_errors == 2
                        && let Some(ref err_msg) = out.last_err
                    {
                        record_system_reply(
                            &self.broker,
                            format!(
                                "⚠ Async Strategist failed twice consecutively ({err_msg}); retrying with backoff."
                            ),
                        );
                    }
                    let backoff_secs = (4u64 << self.consecutive_strat_errors.min(4)).min(60);
                    self.strategist_error_backoff_until =
                        Some(tokio::time::Instant::now() + Duration::from_secs(backoff_secs));
                }
                if flush_needed {
                    self.flush_cursors_async();
                }
            }
            GraphTaskOutcome::Verifier { key } => {
                self.inflight.active_verifiers.remove(&key);
            }
            GraphTaskOutcome::Curator { res, mode } => {
                self.inflight.curator_busy = false;
                self.curator_busy_atomic.store(false, Ordering::SeqCst);
                if let CuratorMode::DrainAuto { trigger_rev } = mode
                    && res.is_ok()
                {
                    self.cursors.curator_runs_done += 1;
                    let post_max_rev = self
                        .broker
                        .store()
                        .read_arc()
                        .ok()
                        .map(|s| max_case_finding_or_instance_rev(&s))
                        .unwrap_or(trigger_rev);
                    self.cursors.last_curated_finding_rev = self
                        .cursors
                        .last_curated_finding_rev
                        .max(trigger_rev)
                        .max(post_max_rev);
                    self.curator_watermark_dirty = true;
                }
                self.flush_cursors_async();
            }
            NodeCompletion::EstateProjected { projected_rev } => {
                self.inflight.estate_busy = false;
                if let Some(rev) = projected_rev {
                    self.cursors.last_estate_projected_rev =
                        self.cursors.last_estate_projected_rev.max(rev);
                    self.flush_cursors_async();
                }
            }
        }
    }

    fn evaluate_and_dispatch(&mut self) {
        if *self.cancel_rx.borrow() {
            return;
        }
        let Ok(mut state) = self.broker.store().read_arc() else {
            return;
        };
        if state.operational_state == CaseOperationalState::Active {
            let _ = detect_and_notify_stalled_workstreams(
                &self.broker,
                now_ms(),
                self.config.workstream_stall_notify_ms,
            );
            if let Ok(s) = self.broker.store().read_arc() {
                state = s;
            }
        }

        // E0: Origin baseline & operator ban queue hygiene
        if evaluate_e0_origin_baseline_seed(&state) {
            ensure_origin_baseline_intents(&self.broker);
            enforce_hygiene_and_operator_bans_on_open_queue(&self.broker);
            if let Ok(s) = self.broker.store().read_arc() {
                state = s;
            }
        }

        // Reset per-cycle Metacognitive Pivot & Completion Gate budgets on new Operator directive or post-pivot breakthrough
        let cur_op_msgs = operator_chat_cursor(&state);
        if cur_op_msgs > self.last_completion_gate_op_cursor {
            self.last_completion_gate_op_cursor = cur_op_msgs;
            self.reset_completion_gate_cycle();
        }
        if cur_op_msgs > self.cursors.strategist_seen_op_msgs {
            self.reset_metacognitive_pivot_cycle();
        } else if self.cursors.metacognitive_pivot_used_in_cycle && !self.inflight.strategist_busy {
            let new_prim_or_finding = state
                .findings
                .values()
                .any(|f| f.proposed_at_revision > self.cursors.last_metacognitive_pivot_rev)
                || state.primitives.values().any(|p| {
                    !p.invalidated
                        && p.recorded_at_revision > self.cursors.last_metacognitive_pivot_rev
                });
            let stall_broken = self.cursors.pivot_triggered_by_stall_streak
                && (!self.config.ablation.stall_guard
                    || crate::stall_guard::pre_trip_stall_streak(&self.broker).is_none());
            if new_prim_or_finding || stall_broken {
                self.reset_metacognitive_pivot_cycle();
            }
        }

        // E2: Idle Swarm Worker intent claims (plus decoupled pre-trip E5-Meta stall-streak pivot)
        if self.config.enable_swarm && state.operational_state == CaseOperationalState::Active {
            if self.config.ablation.stall_guard
                && self.config.enable_strategist
                && !self.cursors.metacognitive_pivot_used_in_cycle
                && !self.inflight.strategist_busy
                && !self.inflight.lead_busy
                && let Some(streak) = crate::stall_guard::pre_trip_stall_streak(&self.broker)
            {
                self.spawn_strategist_node(&state, "E5:metacognitive_pivot", Some(streak));
            }
            let now_inst = tokio::time::Instant::now();
            self.worker_backoff_until
                .retain(|_, &mut until| until > now_inst);
            let wids = self.worker_ids.clone();
            for wid in wids {
                if self.inflight.busy_workers.contains(&wid)
                    || self.worker_backoff_until.contains_key(&wid)
                {
                    continue;
                }
                let Ok(mut cur_st) = self.broker.store().read_arc() else {
                    break;
                };
                let loop_op_msgs = operator_chat_cursor(&cur_st);
                if loop_op_msgs > self.last_completion_gate_op_cursor {
                    self.last_completion_gate_op_cursor = loop_op_msgs;
                    self.reset_completion_gate_cycle();
                }
                if loop_op_msgs > self.cursors.strategist_seen_op_msgs {
                    self.reset_metacognitive_pivot_cycle();
                }
                let mut claim = evaluate_e2_worker_intent_claim(
                    &cur_st,
                    &wid,
                    self.worker_sticky.get(&wid),
                    self.config.ablation.lineage_capsule,
                    now_ms(),
                );
                if claim.is_none()
                    && self.config.ablation.stall_guard
                    && matches!(
                        crate::stall_guard::guard_while_idle(&self.broker),
                        GuardAction::Released
                    )
                {
                    self.guard_cache = GuardCache::default();
                    self.reset_metacognitive_pivot_cycle();
                    if let Ok(s) = self.broker.store().read_arc() {
                        cur_st = s;
                        claim = evaluate_e2_worker_intent_claim(
                            &cur_st,
                            &wid,
                            self.worker_sticky.get(&wid),
                            self.config.ablation.lineage_capsule,
                            now_ms(),
                        );
                    }
                }
                let Some((mut intent, mut rev)) = claim else {
                    continue;
                };
                if self.config.ablation.stall_guard {
                    if self.inflight.strategist_busy && self.pivot_pre_open_intents.is_some() {
                        break;
                    }
                    if let Some(streak) = crate::stall_guard::pre_trip_stall_streak(&self.broker) {
                        if self.config.enable_strategist
                            && !self.cursors.metacognitive_pivot_used_in_cycle
                        {
                            if !self.inflight.strategist_busy && !self.inflight.lead_busy {
                                self.spawn_strategist_node(
                                    &cur_st,
                                    "E5:metacognitive_pivot",
                                    Some(streak),
                                );
                            }
                            break;
                        }
                        if self.inflight.strategist_busy && self.pivot_pre_open_intents.is_some() {
                            break;
                        }
                        let any_active_pivot = cur_st.intents.values().any(|i| {
                            self.cursors.pivot_spawned_intent_ids.contains(&i.id)
                                && (i.status == IntentStatus::Claimed
                                    || (i.status == IntentStatus::Open
                                        && cur_st.is_intent_dag_ready(i)))
                        });
                        if any_active_pivot {
                            if !self.cursors.pivot_spawned_intent_ids.contains(&intent.id) {
                                if let Some(piv) = cur_st
                                    .next_claimable_intents(&wid, now_ms(), 16)
                                    .into_iter()
                                    .find(|c| self.cursors.pivot_spawned_intent_ids.contains(&c.id))
                                {
                                    intent = piv.clone();
                                    rev = cur_st.revision;
                                } else {
                                    break;
                                }
                            }
                            // Bypass `guard_before_claim` for pivot breakthrough intents!
                        } else {
                            match crate::stall_guard::guard_before_claim(
                                &self.broker,
                                &mut self.guard_cache,
                            ) {
                                GuardAction::Proceed => {}
                                GuardAction::Released => {
                                    self.guard_cache = GuardCache::default();
                                    self.reset_metacognitive_pivot_cycle();
                                    break;
                                }
                                GuardAction::Tripped => break,
                            }
                        }
                    } else {
                        match crate::stall_guard::guard_before_claim(
                            &self.broker,
                            &mut self.guard_cache,
                        ) {
                            GuardAction::Proceed => {}
                            GuardAction::Released => {
                                self.guard_cache = GuardCache::default();
                                self.reset_metacognitive_pivot_cycle();
                                break;
                            }
                            GuardAction::Tripped => break,
                        }
                    }
                }
                match self.broker.store().claim_intent(
                    rev,
                    &intent.id,
                    &wid,
                    WORKER_INTENT_LEASE_MS,
                ) {
                    Ok(_) => {
                        self.inflight.busy_workers.insert(wid.clone());
                        self.worker_inflight.fetch_add(1, Ordering::SeqCst);
                        self.emit_dispatch_trace("E2", &wid, rev);
                        let sticky = self.worker_sticky.get(&wid).cloned();
                        let consec = self
                            .worker_consecutive_errors
                            .get(&wid)
                            .copied()
                            .unwrap_or(0);
                        let exec = self.executor.clone();
                        let cfg = self.config.clone();
                        let cancel = self.cancel_rx.clone();
                        let usage = Arc::clone(&self.usage);
                        let failures = Arc::clone(&self.intent_failures);
                        let lead_inf = Arc::clone(&self.lead_inflight);
                        let worker_inf = Arc::clone(&self.worker_inflight);
                        let wid_ses = wid.clone();
                        self.spawn_node(&wid_ses, async move {
                            GraphTaskOutcome::Worker(
                                execute_worker_attempt(
                                    wid, intent, sticky, consec, exec, cfg, cancel, usage,
                                    failures, lead_inf, worker_inf, true,
                                )
                                .await,
                            )
                        });
                    }
                    Err(holmes_kernel::Error::Conflict { .. }) => continue,
                    Err(err) => {
                        tracing::warn!(
                            worker = %wid,
                            intent_id = %intent.id,
                            error = %err,
                            "claim_intent storage error; backing off"
                        );
                        self.worker_backoff_until
                            .insert(wid, tokio::time::Instant::now() + Duration::from_secs(2));
                    }
                }
            }
            if let Ok(s) = self.broker.store().read_arc() {
                state = s;
            }
        }

        // E3: Reactive clean-context Verifier dispatch
        let ver_targets = evaluate_e3_pending_verification(
            &state,
            self.config.auto_verify_findings,
            &self.inflight,
            &self.cursors,
        );
        if !ver_targets.is_empty() {
            for vt in ver_targets {
                self.spawn_verifier_for_key(vt.key, Some(vt.spec_hash), "E3", state.revision);
            }
            self.flush_cursors_async();
        }

        // E4: Urgent Micro-Curator (fires immediately even while workers are busy)
        if let Some(plan) = evaluate_e4_urgent_micro_curator(
            &state,
            self.config.ablation.auto_curator,
            &self.inflight,
            &self.cursors,
        ) && try_claim_curator_job(
            &state.case_id,
            "事件驱动 Micro-Curator 已激活（实时修补 NeedsRepair 复现规约 / 同源候选归并）…",
        ) {
            let still_active = !*self.cancel_rx.borrow()
                && self
                    .broker
                    .store()
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
            if !still_active {
                abort_claimed_curator_job(&state.case_id, "案件已暂停或停止，跳过自动编审");
            } else {
                for (fid, ver_cnt) in &plan.repair_triggers {
                    let next = self
                        .cursors
                        .auto_repair_counts
                        .get(fid)
                        .copied()
                        .unwrap_or(0)
                        .saturating_add(1);
                    self.cursors.auto_repair_counts.insert(fid.clone(), next);
                    self.cursors
                        .last_repaired_ver_counts
                        .insert(fid.clone(), *ver_cnt);
                }
                if let Ok(mut g) = self.shared_auto_repair_counts.lock() {
                    *g = self.cursors.auto_repair_counts.clone();
                }
                for (orig, ids) in plan.triggered_origins {
                    self.cursors.last_urgent_origin_sets.insert(orig, ids);
                }
                self.flush_cursors_async();
                let focus_msg = "事件驱动增量 Micro-Curator：优先依据 `last_verification_repair_hint` 修补 `needs_repair` 候选漏洞的 `verification` 复现规约，并依据「一处修复准则」归并同 Origin 下 >= 3 条同根因候选漏洞。";
                self.spawn_curator_node(
                    Some(focus_msg.into()),
                    true,
                    Some(state.case_id.clone()),
                    true,
                    Some(plan.target_ids),
                    CuratorMode::UrgentMicro,
                    "E4",
                    state.revision,
                );
            }
        }

        // Lead paused_inbox auto-resume + E1 autonomous checkpoint wakeup
        if self
            .lead_session
            .as_ref()
            .is_some_and(|s| !s.paused_inbox.is_empty())
            && !self.resume_pending.load(Ordering::SeqCst)
            && state.operational_state == CaseOperationalState::Active
        {
            self.lead_inflight.fetch_add(1, Ordering::SeqCst);
            self.dispatch_lead(
                RESUME_SIGNAL_TOKEN.to_string(),
                false,
                "E1:resume_inbox",
                state.revision,
            );
        } else if self.lead_session.is_some() {
            let lead_has_engaged = self.lead_session.as_ref().is_some_and(|s| s.has_engaged);
            match evaluate_e1_lead_checkpoint_wakeup(
                &state,
                self.config.enable_swarm,
                lead_has_engaged,
                &self.inflight,
                &self.cursors,
                self.last_lead_turn_finished_at.elapsed(),
            ) {
                Some(LeadWakeupDecision::WaitCooldown(rem)) => {
                    self.lead_checkpoint_timer = Some(tokio::time::Instant::now() + rem);
                }
                Some(LeadWakeupDecision::Fire {
                    prompt,
                    next_blocked_sig,
                    next_breakthrough_sig,
                }) => {
                    self.cursors.lead_blocked_sig = next_blocked_sig;
                    self.cursors.lead_breakthrough_sig = next_breakthrough_sig;
                    self.cursors.lead_auto_wakeups_this_cycle += 1;
                    self.flush_cursors_async();
                    self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                    self.dispatch_lead(prompt, true, "E1", state.revision);
                }
                None => {
                    self.lead_checkpoint_timer = None;
                }
            }
        }

        // E5: Slow-frequency Async Strategist schedule (defers while Lead is busy)
        if self.config.enable_strategist && !self.inflight.strategist_busy {
            if self.inflight.lead_busy {
                self.strategist_cooldown_timer = None;
            } else {
                let now_inst = tokio::time::Instant::now();
                if self
                    .strategist_error_backoff_until
                    .is_none_or(|until| until <= now_inst)
                {
                    self.strategist_error_backoff_until = None;
                    let cur_recon_len = self.current_recon_len(state.revision);
                    match evaluate_e5_strategist_schedule(
                        &state,
                        self.config.enable_strategist,
                        self.config.ablation.stall_guard,
                        self.config.strategist_cadence_revisions,
                        &self.inflight,
                        &self.cursors,
                        cur_recon_len,
                        self.last_strategist_run_at.elapsed(),
                        now_ms(),
                    ) {
                        Some(StrategistDecision::IdleAdvanceRev(rev)) => {
                            self.strategist_cooldown_timer = None;
                            self.cursors.strategist_last_rev = rev;
                            self.cursors.strategist_cog_sig =
                                strategist_cognitive_signature(&state);
                            self.cursors.strategist_recon_len = cur_recon_len;
                            self.mark_cursors_dirty();
                        }
                        Some(StrategistDecision::WaitCooldown(rem)) => {
                            self.strategist_cooldown_timer =
                                Some(tokio::time::Instant::now() + rem);
                        }
                        Some(StrategistDecision::FireNow) => {
                            if is_information_scarcity_pivot_ready(&state, &self.cursors) {
                                self.spawn_strategist_node(
                                    &state,
                                    "E5:metacognitive_pivot",
                                    Some(0),
                                );
                            } else {
                                self.spawn_strategist_node(&state, "E5", None);
                            }
                        }
                        None => {
                            self.strategist_cooldown_timer = None;
                        }
                    }
                }
            }
        }

        // E7: Background Cross-Case Estate Graph delta projector (<5ms sidecar; does not block E6)
        if let Some(estate) = self.broker.estate_graph()
            && let Some((prog_id, target_rev)) = evaluate_e7_estate_delta_project(
                &state,
                &self.cursors,
                true,
                self.inflight.estate_busy,
            )
        {
            self.inflight.estate_busy = true;
            self.last_estate_dispatched_rev = target_rev;
            self.emit_dispatch_trace("E7", "estate_projector", target_rev);
            let prev_rev = self.cursors.last_estate_projected_rev;
            let store = self.broker.store().clone();
            self.spawn_node("estate_projector", async move {
                let projected_rev = tokio::task::spawn_blocking(move || -> Option<u64> {
                    let st = store.read_arc().ok()?;
                    let entries = store.read_events_since(prev_rev).unwrap_or_default();
                    let res = if prev_rev == 0 || entries.is_empty() {
                        estate.sync_case_state(&prog_id, &st)
                    } else {
                        estate.apply_case_delta(&prog_id, &st, &entries)
                    };
                    res.ok().map(|_| st.revision)
                })
                .await
                .ok()
                .flatten();
                NodeCompletion::EstateProjected { projected_rev }
            });
        }

        // E6: Queue-drain Auto-Curator (requires ALL actors idle)
        if let Some(trigger_rev) = evaluate_e6_drain_auto_curator(
            &state,
            self.config.ablation.auto_curator,
            &self.inflight,
            &self.cursors,
        ) && try_claim_curator_job(
            &state.case_id,
            "自动编审官 Curator 已激活（队列排空自动合并同根因漏洞与修复规约）…",
        ) {
            let still_active = !*self.cancel_rx.borrow()
                && self
                    .broker
                    .store()
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
            if !still_active {
                abort_claimed_curator_job(&state.case_id, "案件已暂停或停止，跳过自动编审");
            } else {
                let focus_msg = "依据「一处修复准则」归并同 Origin 下同根因症状拆单（如全域 CORS 或同一开发模式构建问题，优先保留 verified 条目；严禁直接改动 signed 条目，若命中 signed 则转为 appends_to），并修补 falsified 候选复现规约。";
                self.spawn_curator_node(
                    Some(focus_msg.into()),
                    true,
                    Some(state.case_id.clone()),
                    true,
                    None,
                    CuratorMode::DrainAuto { trigger_rev },
                    "E6",
                    state.revision,
                );
            }
        }

        // E8: Coverage-backed Completion Gate (defers while E6 Curator is consolidating findings)
        if !self.inflight.curator_busy {
            let has_pending_wakeup_timer = self.lead_checkpoint_timer.is_some()
                || self.strategist_cooldown_timer.is_some()
                || self.strategist_error_backoff_until.is_some();
            let endpoint_or_risk_ledger_enabled =
                self.config.ablation.endpoint_ledger || self.config.ablation.risk_coverage_ledger;
            if let Some(decision) = evaluate_e8_completion_gate(
                &state,
                self.config.enable_strategist,
                endpoint_or_risk_ledger_enabled,
                &self.inflight,
                &self.cursors,
                has_pending_wakeup_timer,
            ) {
                match decision {
                    CompletionGateDecision::SeedCoverageSweep {
                        target,
                        title,
                        description,
                    } => {
                        self.cursors.completion_sweep_runs =
                            self.cursors.completion_sweep_runs.saturating_add(1);
                        let mut sweep_idx = usize::from(self.cursors.completion_sweep_runs);
                        while state
                            .intents
                            .contains_key(&format!("int-completion-sweep-{sweep_idx}"))
                        {
                            sweep_idx += 1;
                        }
                        self.emit_dispatch_trace(
                            "E8:coverage_sweep",
                            "completion_gate",
                            state.revision,
                        );
                        let intent = holmes_kernel::Intent {
                            id: format!("int-completion-sweep-{sweep_idx}"),
                            title,
                            description,
                            kind: holmes_kernel::IntentKind::DeepDive,
                            target,
                            priority: 120,
                            status: IntentStatus::Open,
                            escalation_tier: 2,
                            ..Default::default()
                        };
                        if let Ok(st) = self.broker.store().upsert_intent(
                            holmes_kernel::ActorRole::Runtime,
                            "completion-gate",
                            intent,
                        ) {
                            let _ = self.broker.events().send(
                                holmes_runtime::RuntimeEvent::CaseUpdated {
                                    case_id: st.case_id.clone(),
                                    revision: st.revision,
                                },
                            );
                        }
                        self.flush_cursors_async();
                    }
                    CompletionGateDecision::MarkCompleted { summary_banner } => {
                        self.cursors.completion_announced_in_cycle = true;
                        self.emit_dispatch_trace("E8:completed", "completion_gate", state.revision);
                        let note = holmes_kernel::CognitionNote {
                            id: holmes_kernel::COMPLETION_GATE_SETTLED_NOTE_ID.into(),
                            kind: holmes_kernel::NoteKind::Strategy,
                            target: None,
                            content: "Coverage-backed completion gate satisfied; Case settled."
                                .into(),
                            artifact_hashes: Default::default(),
                            calibrated_confirmed: None,
                            recorded_at_revision: 0,
                        };
                        if let Ok(st) = self.broker.store().record_note(
                            holmes_kernel::ActorRole::Runtime,
                            "completion-gate",
                            note,
                        ) {
                            let _ = self.broker.events().send(
                                holmes_runtime::RuntimeEvent::CaseUpdated {
                                    case_id: st.case_id.clone(),
                                    revision: st.revision,
                                },
                            );
                        }
                        record_system_reply(&self.broker, summary_banner);
                        if let Ok(post_st) = self.broker.store().read_arc() {
                            self.cursors.strategist_last_rev = post_st.revision;
                            self.cursors.strategist_cog_sig =
                                strategist_cognitive_signature(&post_st);
                        }
                        self.flush_cursors_async();
                    }
                }
            }
        }

        if self.cursors_dirty
            && self
                .cursors_flush_deadline
                .is_some_and(|deadline| deadline <= tokio::time::Instant::now())
        {
            self.flush_cursors_async();
        }
    }

    fn compute_next_timer(&self) -> Option<tokio::time::Instant> {
        let mut earliest: Option<tokio::time::Instant> = None;
        let mut consider = |cand: tokio::time::Instant| {
            earliest = Some(earliest.map_or(cand, |cur| cur.min(cand)));
        };

        if let Some(t) = self.cursors_flush_deadline {
            consider(t);
        }
        if let Some(t) = self.lead_checkpoint_timer {
            consider(t);
        }
        if let Some(t) = self.strategist_cooldown_timer {
            consider(t);
        }
        if let Some(t) = self.strategist_error_backoff_until {
            consider(t);
        }
        for &until in self.worker_backoff_until.values() {
            consider(until);
        }

        if let Ok(state) = self.broker.store().read_arc()
            && state.operational_state == CaseOperationalState::Active
        {
            let now = now_ms();
            let now_inst = tokio::time::Instant::now();
            if self.config.enable_swarm {
                for i in state.intents.values() {
                    if i.status == IntentStatus::Claimed
                        && let Some(exp) = i.lease_expires_at_ms
                        && i.claimed_by
                            .as_deref()
                            .is_none_or(|owner| !self.inflight.busy_workers.contains(owner))
                    {
                        let wait_ms = exp.saturating_sub(now).max(10);
                        consider(now_inst + Duration::from_millis(wait_ms));
                    }
                }
            }
            if self.config.workstream_stall_notify_ms > 0
                && state
                    .intents
                    .values()
                    .any(|i| matches!(i.status, IntentStatus::Open | IntentStatus::Parked))
            {
                let check_ms = self.config.workstream_stall_notify_ms.clamp(100, 30_000);
                consider(now_inst + Duration::from_millis(check_ms));
            }
        }
        earliest
    }
}
