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
    clear_stale_sticky_affinities, ensure_directed_origin_baseline_intents,
    ensure_origin_baseline_intents, execute_lead_invocation,
    execute_strategist_milestone_invocation, execute_verifier_node, execute_worker_attempt, now_ms,
    record_system_reply, reopen_claimed_intents_for_workers, run_curator_pass_scoped,
    run_tier0_seed_with_options, try_claim_curator_job,
};
use super::triggers::{
    ArchitectMilestone, CompletionGateDecision, ESTATE_PROJECTION_DEBOUNCE, LeadWakeupDecision,
    StrategistDecision, TopologyInflight, TriageSynthesisPlan, collect_recon_fanout_triggers,
    detect_active_architect_milestone, evaluate_e0_origin_baseline_seed_with_options,
    evaluate_e1_lead_checkpoint_wakeup, evaluate_e2_worker_intent_claim,
    evaluate_e3_pending_verification, evaluate_e4_urgent_micro_curator,
    evaluate_e5_strategist_schedule, evaluate_e6_drain_auto_curator,
    evaluate_e7_estate_delta_project, evaluate_e8_completion_gate_with_options,
    has_semantic_estate_delta, is_information_scarcity_pivot_ready,
    max_case_finding_or_instance_rev, plan_post_worker_anomaly_triage,
};
use crate::Result;
use crate::context::{StickyBranchState, operator_chat_cursor, strategist_cognitive_signature};
use crate::engine::MissionConfig;
use crate::loop_engine::{InFlightGuard, WORKER_INTENT_LEASE_MS};
use crate::provider::{ChatRequest, LlmMessage, ToolChoicePolicy};
use crate::stall_guard::{GuardAction, GuardCache, detect_and_notify_stalled_workstreams};
use crate::tools::{ToolExecutor, enforce_hygiene_and_operator_bans_on_open_queue};
use crate::trace::{UsageTracker, append_case_trace, preview_chars};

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
    Critic,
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
    last_completion_gate_target_count: usize,
    last_completion_gate_credential_epoch: u64,
    last_estate_dispatched_rev: u64,
    estate_checked_rev: u64,
    estate_pending_from_rev: Option<u64>,
    estate_debounce_deadline: Option<tokio::time::Instant>,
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
        mut config: MissionConfig,
    ) -> Result<LaunchedGraphMission> {
        config.normalize_mission_mode();
        if let Some(mode) = config.mission_mode
            && let Ok(st) = broker.store().read_arc()
            && st.policy.mission_mode != mode
        {
            let mut next_pol = st.policy.clone();
            next_pol.mission_mode = mode;
            let _ = broker.store().update_policy(
                st.revision,
                next_pol,
                "Sync BoundaryPolicy.mission_mode with MissionConfig",
            );
        }
        broker.set_disable_trace_rotation(config.disable_trace_rotation);
        if config.enable_proxy {
            let _ = broker.ensure_proxy().await?;
        }
        match config.mission_mode {
            Some(holmes_kernel::MissionMode::Autonomous) | None => {
                run_tier0_seed_with_options(
                    &broker,
                    config.enable_strategist && config.ablation.tactical_priority,
                )?;
                ensure_origin_baseline_intents(&broker);
            }
            Some(holmes_kernel::MissionMode::Directed) => {
                ensure_directed_origin_baseline_intents(&broker);
            }
            Some(holmes_kernel::MissionMode::Solo) => {}
        }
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
        let init_target_count = init_state.targets.len();
        let init_cred_epoch = init_state.credential_epoch;
        let cursors = load_or_init_graph_cursors(&logs_dir, &init_state, recon_len);
        let init_completion_op_cursor = cursors.strategist_seen_op_msgs;
        let init_estate_checked_rev = cursors.last_estate_projected_rev;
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
            last_completion_gate_target_count: init_target_count,
            last_completion_gate_credential_epoch: init_cred_epoch,
            last_estate_dispatched_rev: 0,
            estate_checked_rev: init_estate_checked_rev,
            estate_pending_from_rev: None,
            estate_debounce_deadline: None,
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
        self.estate_debounce_deadline = None;
        if let Some(estate) = self.broker.estate_graph()
            && let Ok(st) = self.broker.store().read_arc()
            && let Some((prog_id, target_rev)) =
                evaluate_e7_estate_delta_project(&st, &self.cursors, true, false)
        {
            let prev_rev = self
                .estate_pending_from_rev
                .take()
                .unwrap_or(self.cursors.last_estate_projected_rev);
            let entries = self
                .broker
                .store()
                .read_events_since(prev_rev)
                .unwrap_or_default();
            if prev_rev == 0 || has_semantic_estate_delta(&entries) {
                if target_rev > self.last_estate_dispatched_rev {
                    self.last_estate_dispatched_rev = target_rev;
                    self.emit_dispatch_trace("E7", "estate_projector", target_rev);
                }
                let store = self.broker.store().clone();
                if let Ok(Some(rev)) = tokio::task::spawn_blocking(move || -> Option<u64> {
                    let latest = store.read_arc().ok()?;
                    let latest_entries = store.read_events_since(prev_rev).unwrap_or_default();
                    let res = if prev_rev == 0 || latest_entries.is_empty() {
                        estate.sync_case_state(&prog_id, &latest)
                    } else {
                        estate.apply_case_delta(&prog_id, &latest, &latest_entries)
                    };
                    res.ok().map(|_| latest.revision)
                })
                .await
                {
                    self.cursors.last_estate_projected_rev =
                        self.cursors.last_estate_projected_rev.max(rev);
                }
            } else {
                self.cursors.last_estate_projected_rev =
                    self.cursors.last_estate_projected_rev.max(target_rev);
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
        if self.cursors.completion_sweep_runs != 0
            || self.cursors.last_completion_sweep_epoch.is_some()
            || self.cursors.completion_announced_in_cycle
            || self.cursors.e8_critic_rounds_in_cycle != 0
        {
            self.cursors.completion_sweep_runs = 0;
            self.cursors.last_completion_sweep_epoch = None;
            self.cursors.completion_announced_in_cycle = false;
            self.cursors.e8_critic_rounds_in_cycle = 0;
            self.mark_cursors_dirty();
        }
    }

    fn apply_triage_plan(&self, plan: TriageSynthesisPlan) {
        let mut last_updated_state: Option<Arc<holmes_kernel::CaseState>> = None;
        for edge in plan.blocked_edges_to_upsert {
            if let Ok(st) = self.broker.store().upsert_blocked_edge(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                edge,
            ) {
                last_updated_state = Some(st);
            }
        }
        for lead in plan.resolved_leads {
            if let Ok(st) = self.broker.store().record_anomaly_lead(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                lead,
            ) {
                last_updated_state = Some(st);
            }
        }
        for intent in plan.intents_to_upsert {
            if let Ok(st) = self.broker.store().upsert_intent(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                intent,
            ) {
                last_updated_state = Some(st);
            }
        }
        if let Some(st) = last_updated_state {
            let _ = self
                .broker
                .events()
                .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                    case_id: st.case_id.clone(),
                    revision: st.revision,
                });
        }
    }

    fn run_post_worker_zero_token_triage(
        &self,
        intent_id: &str,
        intent_kind: holmes_kernel::IntentKind,
    ) {
        if matches!(
            intent_kind,
            holmes_kernel::IntentKind::ModuleMap | holmes_kernel::IntentKind::DeepStrike
        ) {
            let _ = self.broker.apply_session_wire_footprint(
                holmes_kernel::ActorRole::Runtime,
                "wire-footprint",
                intent_id,
            );
        }
        if !matches!(
            intent_kind,
            holmes_kernel::IntentKind::ModuleMap | holmes_kernel::IntentKind::Explore
        ) {
            return;
        }
        let footprint = self.broker.extract_session_wire_footprint(intent_id).ok();
        let Ok(cur_state) = self.broker.store().read_arc() else {
            return;
        };
        let plan = plan_post_worker_anomaly_triage(&cur_state, footprint.as_ref());
        if !plan.intents_to_upsert.is_empty()
            || !plan.blocked_edges_to_upsert.is_empty()
            || !plan.resolved_leads.is_empty()
        {
            self.apply_triage_plan(plan);
        }
    }

    fn spawn_strategist_node(
        &mut self,
        state: &holmes_kernel::CaseState,
        edge: &str,
        pivot_streak: Option<usize>,
    ) {
        self.spawn_strategist_milestone_node(state, edge, pivot_streak, None);
    }

    fn spawn_strategist_milestone_node(
        &mut self,
        state: &holmes_kernel::CaseState,
        edge: &str,
        pivot_streak: Option<usize>,
        milestone: Option<ArchitectMilestone>,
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
                execute_strategist_milestone_invocation(
                    exec,
                    cfg,
                    cancel,
                    usage,
                    lead_inf,
                    strat_inf,
                    true,
                    pivot_streak,
                    milestone,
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
                if !*self.cancel_rx.borrow()
                    && self.config.mission_mode != Some(holmes_kernel::MissionMode::Solo)
                {
                    self.run_post_worker_zero_token_triage(&out.intent_id, out.intent_kind);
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
                    self.cursors.last_architect_credential_epoch = self
                        .cursors
                        .last_architect_credential_epoch
                        .max(out.post_credential_epoch);
                    self.cursors.last_architect_internal_candidates_count = self
                        .cursors
                        .last_architect_internal_candidates_count
                        .max(out.post_internal_candidates_count);
                    self.cursors.last_module_batch_drained_count = self
                        .cursors
                        .last_module_batch_drained_count
                        .max(out.post_settled_module_maps);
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
            GraphTaskOutcome::Critic => {
                self.inflight.critic_busy = false;
            }
            NodeCompletion::EstateProjected { projected_rev } => {
                self.inflight.estate_busy = false;
                if let Some(rev) = projected_rev {
                    self.cursors.last_estate_projected_rev =
                        self.cursors.last_estate_projected_rev.max(rev);
                    self.estate_checked_rev = self.estate_checked_rev.max(rev);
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
        let allow_auto_origin_baseline = self
            .config
            .mission_mode
            .is_none_or(|m| m.enables_auto_tier0_seed());
        if evaluate_e0_origin_baseline_seed_with_options(&state, allow_auto_origin_baseline) {
            match self.config.mission_mode {
                Some(holmes_kernel::MissionMode::Autonomous) | None => {
                    ensure_origin_baseline_intents(&self.broker);
                }
                Some(holmes_kernel::MissionMode::Directed) => {
                    ensure_directed_origin_baseline_intents(&self.broker);
                }
                Some(holmes_kernel::MissionMode::Solo) => {}
            }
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
        if state.targets.len() > self.last_completion_gate_target_count {
            self.last_completion_gate_target_count = state.targets.len();
            self.reset_completion_gate_cycle();
        }
        if state.credential_epoch > self.last_completion_gate_credential_epoch {
            self.last_completion_gate_credential_epoch = state.credential_epoch;
            self.cursors.completion_announced_in_cycle = false;
            self.cursors.e8_critic_rounds_in_cycle = 0;
            self.mark_cursors_dirty();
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
                                    || cur_st.is_intent_claimable_open(i))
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

        // Coalesced 500ms E5 Semantic Architect wakeup on initial Phase-1 recon settlement
        if self.config.enable_strategist {
            let (newly_completed_recon, should_schedule_fanout) =
                collect_recon_fanout_triggers(&state, &self.cursors);
            if !newly_completed_recon.is_empty() || should_schedule_fanout {
                for id in newly_completed_recon {
                    self.cursors.recon_seen_completed_ids.insert(id);
                }
                self.cursors
                    .pending_recon_fanout_due_ms
                    .get_or_insert_with(|| now_ms().saturating_add(500));
                self.mark_cursors_dirty();
            }
        }

        // E5: Low-frequency 3-Milestone Semantic Architect & Async Strategist schedule (defers while Lead is busy)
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
                    let cur_now_ms = now_ms();
                    match evaluate_e5_strategist_schedule(
                        &state,
                        self.config.enable_strategist,
                        self.config.ablation.stall_guard,
                        self.config.strategist_cadence_revisions,
                        &self.inflight,
                        &self.cursors,
                        cur_recon_len,
                        self.last_strategist_run_at.elapsed(),
                        cur_now_ms,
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
                            match detect_active_architect_milestone(
                                &state,
                                &self.cursors,
                                cur_now_ms,
                            ) {
                                Some(ArchitectMilestone::ReconFanout) => {
                                    self.cursors.pending_recon_fanout_due_ms = None;
                                    let post_recon_fanout = !self.cursors.first_recon_fanout_done;
                                    self.cursors.first_recon_fanout_done = true;
                                    self.mark_cursors_dirty();
                                    self.spawn_strategist_milestone_node(
                                        &state,
                                        "E5:recon_fanout",
                                        None,
                                        post_recon_fanout
                                            .then_some(ArchitectMilestone::ReconFanout),
                                    );
                                }
                                Some(ArchitectMilestone::CapabilityOrInternalAssetUnlock) => {
                                    self.spawn_strategist_milestone_node(
                                        &state,
                                        "E5:capability_or_internal_asset_unlock",
                                        None,
                                        Some(ArchitectMilestone::CapabilityOrInternalAssetUnlock),
                                    );
                                }
                                Some(ArchitectMilestone::ModuleBatchDrained) => {
                                    self.spawn_strategist_milestone_node(
                                        &state,
                                        "E5:module_batch_drained",
                                        None,
                                        Some(ArchitectMilestone::ModuleBatchDrained),
                                    );
                                }
                                None if is_information_scarcity_pivot_ready(
                                    &state,
                                    &self.cursors,
                                ) =>
                                {
                                    self.spawn_strategist_node(
                                        &state,
                                        "E5:metacognitive_pivot",
                                        Some(0),
                                    );
                                }
                                None => {
                                    self.spawn_strategist_node(&state, "E5", None);
                                }
                            }
                        }
                        None => {
                            self.strategist_cooldown_timer = None;
                        }
                    }
                }
            }
        }

        // E7: Background Cross-Case Estate Graph semantic delta projector with 3s coalescing debounce
        // (advancing `last_estate_projected_rev` at 0 cost on pure note/claim/heartbeat revisions,
        // and flushing immediately without waiting 3s whenever `inflight.all_idle()` is true so E8 is never delayed)
        if let Some(estate) = self.broker.estate_graph()
            && let Some((prog_id, target_rev)) = evaluate_e7_estate_delta_project(
                &state,
                &self.cursors,
                true,
                self.inflight.estate_busy,
            )
        {
            if self.estate_pending_from_rev.is_none() && target_rev > self.estate_checked_rev {
                let check_from = self
                    .estate_checked_rev
                    .max(self.cursors.last_estate_projected_rev);
                let entries = self
                    .broker
                    .store()
                    .read_events_since(check_from)
                    .unwrap_or_default();
                self.estate_checked_rev = target_rev;
                if self.cursors.last_estate_projected_rev == 0
                    || has_semantic_estate_delta(&entries)
                {
                    self.estate_pending_from_rev = Some(self.cursors.last_estate_projected_rev);
                    self.estate_debounce_deadline.get_or_insert_with(|| {
                        tokio::time::Instant::now() + ESTATE_PROJECTION_DEBOUNCE
                    });
                } else {
                    self.cursors.last_estate_projected_rev = target_rev;
                    self.mark_cursors_dirty();
                }
            }
            let flush_due = self.estate_pending_from_rev.is_some()
                && (self.inflight.all_idle()
                    || self
                        .estate_debounce_deadline
                        .is_some_and(|dl| tokio::time::Instant::now() >= dl));
            if flush_due {
                let prev_rev = self
                    .estate_pending_from_rev
                    .take()
                    .unwrap_or(self.cursors.last_estate_projected_rev);
                self.estate_debounce_deadline = None;
                self.inflight.estate_busy = true;
                self.last_estate_dispatched_rev = target_rev;
                self.emit_dispatch_trace("E7", "estate_projector", target_rev);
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
        if !self.inflight.curator_busy && !self.inflight.critic_busy {
            let has_pending_wakeup_timer = self.lead_checkpoint_timer.is_some()
                || self.strategist_cooldown_timer.is_some()
                || self.strategist_error_backoff_until.is_some()
                || self.cursors.pending_recon_fanout_due_ms.is_some();
            let endpoint_or_risk_ledger_enabled =
                self.config.ablation.endpoint_ledger || self.config.ablation.risk_coverage_ledger;
            let tuning = self.executor.effective_tuning();
            let e8_enabled = match self.config.mission_mode {
                Some(m) => m.enables_e8_gate(),
                None => self.config.enable_strategist,
            };
            let directed_mode =
                self.config.mission_mode == Some(holmes_kernel::MissionMode::Directed);
            if let Some(decision) = evaluate_e8_completion_gate_with_options(
                &state,
                e8_enabled,
                directed_mode,
                endpoint_or_risk_ledger_enabled,
                self.config.ablation.falsification_gate,
                self.config.ablation.falsification_critic,
                &tuning,
                &self.inflight,
                &self.cursors,
                has_pending_wakeup_timer,
            ) {
                match decision {
                    CompletionGateDecision::MaterializeAnomalyLeads => {
                        self.emit_dispatch_trace(
                            "E8:materialize_leads",
                            "completion_gate",
                            state.revision,
                        );
                        let plan = plan_post_worker_anomaly_triage(&state, None);
                        self.apply_triage_plan(plan);
                    }
                    CompletionGateDecision::SeedCoverageSweep {
                        target,
                        title,
                        description,
                    } => {
                        self.cursors.completion_sweep_runs =
                            self.cursors.completion_sweep_runs.saturating_add(1);
                        self.cursors.last_completion_sweep_epoch = Some(state.credential_epoch);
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
                    CompletionGateDecision::RunFalsificationCritic { intent_ids } => {
                        self.cursors.e8_critic_rounds_in_cycle =
                            self.cursors.e8_critic_rounds_in_cycle.saturating_add(1);
                        self.inflight.critic_busy = true;
                        self.emit_dispatch_trace(
                            "E8:falsification_critic",
                            "falsification_critic",
                            state.revision,
                        );
                        self.flush_cursors_async();
                        let broker = self.broker.clone();
                        let cfg = self.config.clone();
                        let usage = Arc::clone(&self.usage);
                        let cancel_rx = self.cancel_rx.clone();
                        self.spawn_node("falsification-critic", async move {
                            run_falsification_critic_pass(
                                broker, cfg, usage, cancel_rx, intent_ids,
                            )
                            .await;
                            GraphTaskOutcome::Critic
                        });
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
                    CompletionGateDecision::MarkPartialConvergence { summary_banner } => {
                        self.cursors.completion_announced_in_cycle = true;
                        self.emit_dispatch_trace(
                            "E8:partial_convergence",
                            "completion_gate",
                            state.revision,
                        );
                        let note = holmes_kernel::CognitionNote {
                            id: holmes_kernel::PARTIAL_COMPLETION_GATE_NOTE_ID.into(),
                            kind: holmes_kernel::NoteKind::Strategy,
                            target: None,
                            content:
                                "Queue drained with residual coverage gaps, Opaque surfaces, GateBlocked prerequisites, or inconclusive critic audit."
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
        if let Some(t) = self.estate_debounce_deadline
            && !self.inflight.estate_busy
        {
            consider(t);
        }
        if let Some(due_ms) = self.cursors.pending_recon_fanout_due_ms
            && !self.inflight.lead_busy
            && !self.inflight.strategist_busy
        {
            let wait_ms = due_ms.saturating_sub(now_ms());
            consider(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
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

#[derive(Clone, Debug)]
struct ValidatedCriticRejection {
    intent_id: String,
    artifact_hash: String,
    reason: String,
    counter_probe: String,
}

fn middle_preserving_clip_utf8(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    if max_bytes < 96 {
        let mut end = max_bytes;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        return trimmed[..end].to_string();
    }
    let slice_budget = max_bytes.saturating_sub(32) / 3;
    let mut head_end = slice_budget.min(trimmed.len());
    while head_end > 0 && !trimmed.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mid_center = trimmed.len() / 2;
    let mut mid_start = mid_center.saturating_sub(slice_budget / 2);
    while mid_start < trimmed.len() && !trimmed.is_char_boundary(mid_start) {
        mid_start += 1;
    }
    let mut mid_end = (mid_start + slice_budget).min(trimmed.len());
    while mid_end > mid_start && !trimmed.is_char_boundary(mid_end) {
        mid_end -= 1;
    }
    let mut tail_start = trimmed.len().saturating_sub(slice_budget);
    while tail_start < trimmed.len() && !trimmed.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "{}\n...[HEAD->MID]...\n{}\n...[MID->TAIL]...\n{}",
        &trimmed[..head_end],
        &trimmed[mid_start..mid_end],
        &trimmed[tail_start..]
    )
}

fn read_redacted_artifact_snippet(
    store: &holmes_kernel::CaseStore,
    hash: &str,
    max_bytes: usize,
) -> String {
    let Ok(bytes) = store.read_artifact(hash) else {
        return String::new();
    };
    let text = if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
        val.pointer("/response/body")
            .or_else(|| val.pointer("/response/body_preview"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned())
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let sanitized = holmes_kernel::strip_ansi_and_control_chars(&text);
    let redacted = holmes_kernel::redact_with_extra_secrets(&sanitized, &[]);
    middle_preserving_clip_utf8(&redacted, max_bytes)
}

fn resolve_critic_packet_hash(valid_hashes: &BTreeSet<String>, raw: &str) -> Option<String> {
    let lc = raw.trim().to_ascii_lowercase();
    let stripped = lc
        .strip_prefix("artifact:")
        .or_else(|| lc.strip_prefix("artifacts/"))
        .or_else(|| lc.strip_prefix("blake3:"))
        .unwrap_or(&lc)
        .trim();
    if stripped.is_empty() {
        return None;
    }
    if valid_hashes.contains(stripped) {
        return Some(stripped.to_string());
    }
    if stripped.len() >= 12
        && stripped
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        let mut matches = valid_hashes.iter().filter(|h| h.starts_with(stripped));
        if let Some(first) = matches.next()
            && matches.next().is_none()
        {
            return Some(first.clone());
        }
    }
    None
}

fn parse_and_validate_critic_response(
    raw_text: &str,
    valid_intent_ids: &BTreeSet<String>,
    valid_packet_hashes: &BTreeSet<String>,
) -> std::result::Result<Vec<ValidatedCriticRejection>, String> {
    let trimmed = raw_text.trim();
    let unfenced = if let Some(after_open) = trimmed.strip_prefix("```") {
        let body = after_open
            .find('\n')
            .map(|idx| &after_open[idx + 1..])
            .unwrap_or(after_open);
        body.rsplit_once("```")
            .map(|(inner, _)| inner.trim())
            .unwrap_or(body.trim())
    } else {
        trimmed
    };
    let val: serde_json::Value =
        serde_json::from_str(unfenced).map_err(|e| format!("unparseable critic JSON: {e}"))?;
    let arr = val
        .get("rejections")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "critic JSON must contain array field `rejections`".to_string())?;

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw_iid = item
            .get("intent_id")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("rejection[{idx}] missing non-empty `intent_id`"))?;
        if !valid_intent_ids.contains(raw_iid) {
            return Err(format!(
                "rejection[{idx}] `intent_id` ('{raw_iid}') is not in sampled packet intents"
            ));
        }
        let raw_hash = item
            .get("artifact_hash")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("rejection[{idx}] missing non-empty `artifact_hash`"))?;
        let resolved_hash = resolve_critic_packet_hash(valid_packet_hashes, raw_hash)
            .ok_or_else(|| {
                format!(
                    "rejection[{idx}] `artifact_hash` ('{raw_hash}') is not present in the assembled critic packet"
                )
            })?;
        let counter_probe = item
            .get("counter_probe")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("rejection[{idx}] missing non-empty `counter_probe`"))?
            .to_string();
        let reason = item
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(counter_probe.as_str())
            .to_string();
        out.push(ValidatedCriticRejection {
            intent_id: raw_iid.to_string(),
            artifact_hash: resolved_hash,
            reason,
            counter_probe,
        });
    }
    Ok(out)
}

async fn run_falsification_critic_pass(
    broker: RuntimeBroker,
    config: MissionConfig,
    usage: Arc<UsageTracker>,
    cancel_rx: watch::Receiver<bool>,
    intent_ids: Vec<String>,
) {
    if *cancel_rx.borrow() || intent_ids.is_empty() {
        return;
    }
    let Ok(state) = broker.store().read_arc() else {
        return;
    };
    let mut valid_intent_ids = BTreeSet::new();
    let mut valid_packet_hashes = BTreeSet::new();
    let mut packet_entries = Vec::new();

    for iid in &intent_ids {
        let Some(intent) = state.intents.get(iid) else {
            continue;
        };
        let Some(ref sv) = intent.settlement_verdict else {
            continue;
        };
        valid_intent_ids.insert(intent.id.clone());

        let mut primary_hashes: Vec<String> = Vec::new();
        let mut owner_hash_opt: Option<String> = None;
        let mut readback_hash_opt: Option<String> = None;
        let verdict_kind_str = match sv {
            holmes_kernel::SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                readback_artifact_hash,
                ..
            } => {
                primary_hashes.extend(guard_evidence_hashes.iter().cloned());
                owner_hash_opt = owner_control_artifact_hash.clone();
                readback_hash_opt = readback_artifact_hash.clone();
                "narrowed"
            }
            holmes_kernel::SettlementVerdict::Opaque { raw_hashes, .. } => {
                primary_hashes.extend(raw_hashes.iter().cloned());
                "opaque"
            }
            holmes_kernel::SettlementVerdict::GateBlocked { .. } => "gate_blocked",
            _ => continue,
        };
        for eh in &intent.evidence_artifact_hashes {
            if !primary_hashes.contains(eh) {
                primary_hashes.push(eh.clone());
            }
        }
        primary_hashes.retain(|h| state.artifacts.contains_key(h));
        if let Some(ref oh) = owner_hash_opt
            && state.artifacts.contains_key(oh)
        {
            valid_packet_hashes.insert(oh.clone());
        }
        if let Some(ref rh) = readback_hash_opt
            && state.artifacts.contains_key(rh)
        {
            valid_packet_hashes.insert(rh.clone());
        }
        for h in primary_hashes.iter().take(4) {
            valid_packet_hashes.insert(h.clone());
        }

        let owner_obs = owner_hash_opt
            .as_deref()
            .and_then(|oh| state.resolve_observation_by_artifact(oh));
        let owner_summary = owner_hash_opt.as_deref().map(|oh| {
            let snippet = read_redacted_artifact_snippet(broker.store(), oh, 280);
            match owner_obs.as_ref() {
                Some(o) => json!({
                    "artifact_hash": oh,
                    "method": o.method,
                    "path": o.path,
                    "role": o.role,
                    "status": o.status,
                    "body_len": o.body_len,
                    "req_header_names": o.req_header_names,
                    "req_body_keys": o.req_body_keys,
                    "response_snippet": snippet,
                }),
                None => json!({
                    "artifact_hash": oh,
                    "response_snippet": snippet,
                }),
            }
        });

        let mut probes = Vec::new();
        for ph in primary_hashes.iter().take(4) {
            let snippet = read_redacted_artifact_snippet(broker.store(), ph, 320);
            if let Some(p_obs) = state.resolve_observation_by_artifact(ph) {
                let req_diff = owner_obs.as_ref().map(|o_obs| {
                    let missing_headers: Vec<&String> = o_obs
                        .req_header_names
                        .difference(&p_obs.req_header_names)
                        .collect();
                    let extra_headers: Vec<&String> = p_obs
                        .req_header_names
                        .difference(&o_obs.req_header_names)
                        .collect();
                    let missing_body_keys: Vec<&String> = o_obs
                        .req_body_keys
                        .difference(&p_obs.req_body_keys)
                        .collect();
                    let extra_body_keys: Vec<&String> = p_obs
                        .req_body_keys
                        .difference(&o_obs.req_body_keys)
                        .collect();
                    json!({
                        "missing_req_headers_vs_owner": missing_headers,
                        "extra_req_headers_vs_owner": extra_headers,
                        "missing_req_body_keys_vs_owner": missing_body_keys,
                        "extra_req_body_keys_vs_owner": extra_body_keys,
                        "owner_status": o_obs.status,
                        "probe_status": p_obs.status,
                        "owner_body_len": o_obs.body_len,
                        "probe_body_len": p_obs.body_len,
                    })
                });
                probes.push(json!({
                    "artifact_hash": ph,
                    "method": p_obs.method,
                    "path": p_obs.path,
                    "role": p_obs.role,
                    "status": p_obs.status,
                    "body_len": p_obs.body_len,
                    "response_envelope_deny_hint": p_obs.response_envelope_deny_hint,
                    "req_header_names": p_obs.req_header_names,
                    "req_body_keys": p_obs.req_body_keys,
                    "owner_control_diff": req_diff,
                    "response_snippet": snippet,
                }));
            } else {
                probes.push(json!({
                    "artifact_hash": ph,
                    "response_snippet": snippet,
                }));
            }
        }

        let raw_entry = json!({
            "intent_id": intent.id,
            "title": preview_chars(&intent.title, 140),
            "target": intent.target,
            "risk_area": intent.risk_area,
            "verdict_kind": verdict_kind_str,
            "verdict": sv,
            "owner_control": owner_summary,
            "readback_artifact_hash": readback_hash_opt,
            "probes": probes,
        });
        let entry_str = serde_json::to_string(&raw_entry).unwrap_or_default();
        packet_entries.push(middle_preserving_clip_utf8(&entry_str, 8_192));
    }

    if valid_intent_ids.is_empty() {
        return;
    }

    let critic_system = "You are Holmes v4.5 FalsificationCritic auditing settled `Narrowed`, `Opaque`, and `GateBlocked` verdicts against on-wire request/response evidence.\n\
        Inspect request-side `req_header_names` & `req_body_keys` parity vs `owner_control`, HTTP status codes, response envelope hints, and response snippets.\n\
        Reject a verdict ONLY when concrete packet evidence shows premature closure (e.g. missing required header/CSRF/body keys on probe vs owner control, outer 401/302/WAF/Soft-404 mislabeled as business guard, or untested obvious bypass seam).\n\
        Respond ONLY with strict JSON: {\"rejections\": [{\"intent_id\": \"...\", \"artifact_hash\": \"<exact 64-hex hash from packet>\", \"reason\": \"...\", \"counter_probe\": \"<specific follow-up HTTP probe>\"}]} (return {\"rejections\": []} when all verdicts hold)."
        .to_string();
    let user_packet = format!(
        "Audit the following {} settled intent evidence packet(s) and return strict JSON {{\"rejections\": [...]}}:\n\n{}",
        packet_entries.len(),
        packet_entries.join("\n\n")
    );

    let mut messages = vec![LlmMessage::User {
        content: user_packet,
    }];
    let mut validated_rejections: Option<Vec<ValidatedCriticRejection>> = None;
    let mut last_validation_err = String::new();

    for attempt in 0..2 {
        if *cancel_rx.borrow() {
            return;
        }
        let req = ChatRequest {
            model: config.models.strong_model.clone(),
            system: critic_system.clone(),
            messages: messages.clone(),
            tools: Vec::new(),
            tool_choice: ToolChoicePolicy::None,
            temperature: Some(0.0),
            max_tokens: Some(2048),
        };
        match config.models.strong_provider.complete(req).await {
            Ok(resp) => {
                usage.record(&resp.usage);
                match parse_and_validate_critic_response(
                    &resp.text,
                    &valid_intent_ids,
                    &valid_packet_hashes,
                ) {
                    Ok(rejs) => {
                        validated_rejections = Some(rejs);
                        break;
                    }
                    Err(err_msg) => {
                        last_validation_err = err_msg.clone();
                        if attempt == 0 {
                            messages.push(LlmMessage::Assistant {
                                text: resp.text,
                                tool_calls: Vec::new(),
                            });
                            let allowed_intents: Vec<&String> = valid_intent_ids.iter().collect();
                            let allowed_hashes: Vec<&String> = valid_packet_hashes.iter().collect();
                            messages.push(LlmMessage::User {
                                content: format!(
                                    "Validation error: {err_msg}. Retry once and output ONLY valid JSON {{\"rejections\": [...]}} where every item cites a valid `intent_id` from {allowed_intents:?}, a real `artifact_hash` from {allowed_hashes:?}, and a non-empty `counter_probe` (or {{\"rejections\": []}} if no valid rejection applies)."
                                ),
                            });
                        }
                    }
                }
            }
            Err(err) => {
                last_validation_err = format!("LLM call failed: {err}");
                if attempt == 0 {
                    messages.push(LlmMessage::User {
                        content: "Retry: output ONLY strict JSON {\"rejections\": [...]}.".into(),
                    });
                }
            }
        }
    }

    if *cancel_rx.borrow() {
        return;
    }

    match validated_rejections {
        Some(rejs) => {
            if rejs.is_empty() {
                return;
            }
            let Ok(cur_st) = broker.store().read_arc() else {
                return;
            };
            let mut next_idx = 1usize;
            for rej in rejs.into_iter().take(4) {
                while cur_st
                    .intents
                    .contains_key(&format!("int-critic-reprobe-{next_idx}"))
                {
                    next_idx += 1;
                }
                let reprobe_id = format!("int-critic-reprobe-{next_idx}");
                next_idx += 1;
                let parent = cur_st.intents.get(&rej.intent_id);
                let scope_str = parent
                    .and_then(|p| p.target.as_deref())
                    .unwrap_or("in-scope target surface");
                let desc = format!(
                    "[Known Facts] FalsificationCritic rejected verdict on `{}` (artifact `{}`): {}. | \
                     [Single Mandate] Execute counter-probe: {}. | \
                     [Scope] {}. | \
                     [Deliverable] Settle via `complete_intent` with a wire-grounded `verdict` (`broken | narrowed | opaque | gate_blocked`).",
                    rej.intent_id,
                    rej.artifact_hash,
                    preview_chars(&rej.reason, 220),
                    preview_chars(&rej.counter_probe, 260),
                    preview_chars(scope_str, 96),
                );
                let mut reprobe = holmes_kernel::Intent {
                    id: reprobe_id,
                    title: preview_chars(
                        &format!("Critic counter-probe for {}", rej.intent_id),
                        160,
                    ),
                    description: preview_chars(&desc, 900),
                    kind: holmes_kernel::IntentKind::DeepDive,
                    target: parent.and_then(|p| p.target.clone()),
                    domain_cell: parent.and_then(|p| p.domain_cell.clone()),
                    risk_area: parent.and_then(|p| p.risk_area.clone()),
                    tactical_phase: parent.map(|p| p.tactical_phase).unwrap_or_default(),
                    seam_depth: parent.map(|p| p.seam_depth).unwrap_or(0),
                    parent_intent_id: Some(rej.intent_id),
                    priority: 135,
                    status: IntentStatus::Open,
                    escalation_tier: 2,
                    evidence_artifact_hashes: [rej.artifact_hash].into_iter().collect(),
                    ..Default::default()
                };
                reprobe.tactical_phase = cur_st.derive_tactical_phase(&reprobe);
                if let Ok(st) = broker.store().upsert_intent(
                    holmes_kernel::ActorRole::Runtime,
                    "falsification-critic",
                    reprobe,
                ) {
                    let _ = broker
                        .events()
                        .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                            case_id: st.case_id.clone(),
                            revision: st.revision,
                        });
                }
            }
        }
        None => {
            let note = holmes_kernel::CognitionNote {
                id: holmes_kernel::CRITIC_INCONCLUSIVE_NOTE_ID.into(),
                kind: holmes_kernel::NoteKind::Strategy,
                target: None,
                content: preview_chars(
                    &format!("FalsificationCritic inconclusive after retry: {last_validation_err}"),
                    480,
                ),
                artifact_hashes: Default::default(),
                calibrated_confirmed: None,
                recorded_at_revision: 0,
            };
            if let Ok(st) = broker.store().record_note(
                holmes_kernel::ActorRole::Runtime,
                "falsification-critic",
                note,
            ) {
                let _ = broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: st.case_id.clone(),
                        revision: st.revision,
                    });
            }
        }
    }
}
