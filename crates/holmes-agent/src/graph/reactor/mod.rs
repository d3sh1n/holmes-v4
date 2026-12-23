//! Event-driven `GraphReactor` orchestrating all Case actors in a single `JoinSet` (`#101` Slice 3).

pub(crate) mod critic;
mod dispatch;
mod post_worker_triage;

pub use dispatch::sweep_expired_pending_micro_critics_for_broker;

#[cfg(test)]
pub(crate) use critic::run_falsification_critic_pass;
#[cfg(test)]
pub(crate) use dispatch::reap_expired_orphan_claimed_leases;

use crate::Result;
use crate::context::{StickyBranchState, operator_chat_cursor};
use crate::engine::MissionConfig;
use crate::graph::cursors::{
    GraphCursors, load_or_init_graph_cursors, save_curator_progress, save_graph_cursors,
};
use crate::graph::nodes::lead::maybe_auto_release_single_path_chat_holds;
use crate::graph::nodes::{
    CuratorRunSummary, LeadRunOutcome, LeadSession, LlmSemanticTruthJudge, RESUME_SIGNAL_TOKEN,
    SharedLeadRx, StrategistRunOutcome, UncommittedLeadChat, WorkerAttemptOutcome,
    abort_claimed_curator_job, abort_claimed_spec_repair_job, clear_stale_sticky_affinities,
    ensure_directed_origin_baseline_intents, ensure_origin_baseline_intents, get_curator_status,
    get_spec_repair_status, now_ms, reopen_claimed_intents_for_workers,
    run_tier0_seed_with_options,
};
use crate::graph::triggers::{
    TopologyInflight, evaluate_e7_projection_delta_sync, has_projection_sqlite_delta,
    has_semantic_estate_delta,
};
use crate::loop_engine::InFlightGuard;
use crate::provider::HolmesSystem1Engine;
use crate::stall_guard::GuardCache;
use crate::tools::{ToolExecutor, enforce_hygiene_and_operator_bans_on_open_queue};
use crate::trace::{UsageTracker, append_case_trace};
use holmes_kernel::{CaseOperationalState, IntentStatus};
use holmes_runtime::RuntimeBroker;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

#[derive(Debug)]
pub enum GraphCommand {
    SendChat(String),
    DispatchUnrecorded(String),
    Steer(String),
    NotifyResumed,
    VerifyFinding(String),
    VerifyOperatorAction(String),
    WakeOobVerification {
        finding_id: String,
    },
    DispatchCurator {
        focus: Option<String>,
        already_claimed: bool,
    },
    ResizeWorkerPool {
        target_workers: usize,
    },
    Stop,
}

#[derive(Clone, Debug)]
pub(crate) enum CuratorMode {
    UrgentSpecRepair {
        repair_triggers: Vec<(String, usize)>,
    },
    ActiveVerifiedMerge,
    DrainAuto {
        trigger_rev: u64,
    },
    Manual,
}

pub(super) enum InflightTaskTag {
    Lead {
        uncommitted_chats: Arc<Mutex<Vec<UncommittedLeadChat>>>,
    },
    Strategist {
        _inflight_guard: InFlightGuard,
    },
    Worker {
        worker_id: String,
        intent_id: String,
        _inflight_guard: InFlightGuard,
    },
    Verifier {
        key: String,
    },
    Curator {
        mode: CuratorMode,
        claimed_case_id: Option<String>,
    },
    SpecRepair {
        repair_triggers: Vec<(String, usize)>,
        claimed_case_id: Option<String>,
    },
    Critic,
    Estate {
        dispatched_rev: u64,
    },
    PerimeterReflex {
        origin: String,
    },
    CandidateCapVerify {
        primitive_id: String,
    },
    OperatorActionVerify {
        action_id: String,
    },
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
    PerimeterReflex {
        origin: String,
    },
    CandidateCapVerify {
        primitive_id: String,
    },
    OperatorActionVerify {
        action_id: String,
        passed: bool,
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
    pub run_tag: String,
    pub worker_ids: Arc<Mutex<Vec<String>>>,
    pub cmd_tx: mpsc::UnboundedSender<GraphCommand>,
    pub cmd_rx: mpsc::UnboundedReceiver<GraphCommand>,
    pub cancel_rx: watch::Receiver<bool>,
    pub usage: Arc<UsageTracker>,
    pub system1: Option<Arc<HolmesSystem1Engine>>,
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
    run_tag: String,
    logs_dir: PathBuf,
    worker_ids: Arc<Mutex<Vec<String>>>,
    target_worker_count: usize,
    next_worker_seq: u32,
    rev_rx: watch::Receiver<u64>,
    cmd_tx: mpsc::UnboundedSender<GraphCommand>,
    cmd_rx: mpsc::UnboundedReceiver<GraphCommand>,
    cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    pub(super) system1: Arc<HolmesSystem1Engine>,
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
    pub(super) shared_lead_chat_rx: SharedLeadRx,
    pub(super) shared_lead_steer_rx: SharedLeadRx,
    lead_overflow_chats: VecDeque<String>,
    pub(super) lead_panic_streak: u8,
    pub(super) lead_llm_error_streak: u8,
    pub(super) lead_replay_backoff_until: Option<tokio::time::Instant>,
    inflight: TopologyInflight,
    pub(super) pending_oob_verifications: VecDeque<String>,
    pub(super) inflight_tasks: HashMap<tokio::task::Id, InflightTaskTag>,
    pub(super) shutting_down: bool,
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
    last_completion_gate_op_action_rev: u64,
    last_completion_gate_target_count: usize,
    last_completion_gate_credential_epoch: u64,
    last_estate_dispatched_rev: u64,
    pub(super) last_e75_synthesized_rev: u64,
    pub(super) e74_inflight_origins: BTreeSet<String>,
    pub(super) e74_inflight_candidates: BTreeSet<String>,
    pub(super) e74_checked_candidates: BTreeSet<String>,
    pub(super) active_opact_verifiers: BTreeSet<String>,
    estate_checked_rev: u64,
    estate_pending_from_rev: Option<u64>,
    estate_debounce_deadline: Option<tokio::time::Instant>,
    pub(super) sqlite_sync_busy: bool,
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
    pub system1: Arc<HolmesSystem1Engine>,
    pub lead_inflight: Arc<AtomicUsize>,
    pub strategist_inflight: Arc<AtomicUsize>,
    pub worker_inflight: Arc<AtomicUsize>,
    pub verifier_inflight: Arc<AtomicUsize>,
    pub curator_busy: Arc<AtomicBool>,
    pub auto_repair_counts: Arc<Mutex<BTreeMap<String, u8>>>,
    pub worker_ids: Arc<Mutex<Vec<String>>>,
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
        let _ = broker
            .store()
            .recover_orphaned_attempts_as_outcome_unknown();
        let _ = broker.sweep_expired_async_oob_findings();
        if config.enable_proxy {
            let _ = broker.ensure_proxy().await?;
        }
        let is_pure_whitebox = broker
            .store()
            .read_arc()
            .is_ok_and(|st| st.is_pure_whitebox());
        if !is_pure_whitebox
            && broker.store().read_arc().is_ok_and(|st| {
                st.targets
                    .values()
                    .any(|t| matches!(t, holmes_kernel::TargetSpec::RepoPath { .. }))
            })
        {
            let _ = broker.seed_greybox_repo_candidates(
                holmes_kernel::ActorRole::Runtime,
                "e0-greybox-seeder",
            );
        }
        match config.mission_mode {
            Some(holmes_kernel::MissionMode::Autonomous) | None => {
                run_tier0_seed_with_options(
                    &broker,
                    config.enable_strategist && config.ablation.tactical_priority,
                )?;
                if !is_pure_whitebox {
                    ensure_origin_baseline_intents(&broker);
                }
            }
            Some(holmes_kernel::MissionMode::Directed) => {
                if !is_pure_whitebox {
                    ensure_directed_origin_baseline_intents(&broker);
                }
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
        let _ = mcp.all_tools().await;
        let executor = ToolExecutor::new(broker.clone(), mcp)
            .with_extra_tools(config.extra_tools.clone())
            .with_ablation(config.ablation)
            .with_web_intel(config.web_intel.clone())
            .with_reactor_managed_verifiers(true)
            .with_evolution_snapshot(Some(Arc::clone(&frozen_evolution)))
            .with_per_mission_mcp_freeze();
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
        let initial_worker_ids: Vec<String> = if config.enable_swarm {
            let cnt = broker
                .store()
                .read_arc()
                .map(|s| s.policy.max_concurrent_workers.clamp(1, 16))
                .unwrap_or(2);
            (1..=cnt).map(|i| format!("worker-{run_tag}-{i}")).collect()
        } else {
            Vec::new()
        };
        clear_stale_sticky_affinities(&broker, &initial_worker_ids);
        let shared_worker_ids = Arc::new(Mutex::new(initial_worker_ids));

        let lead_inflight = Arc::new(AtomicUsize::new(0));
        let strategist_inflight = Arc::new(AtomicUsize::new(0));
        let worker_inflight = Arc::new(AtomicUsize::new(0));
        let verifier_inflight = Arc::new(AtomicUsize::new(0));
        let curator_busy = Arc::new(AtomicBool::new(false));
        let auto_repair_counts = Arc::new(Mutex::new(BTreeMap::new()));
        let resume_pending = Arc::new(AtomicBool::new(false));
        let system1 = Arc::new(
            HolmesSystem1Engine::new(
                mission_case_id.clone(),
                Arc::clone(&config.models.fast_provider),
                config.models.fast_model.clone(),
                Arc::clone(&usage),
            )
            .with_trace_broker(broker.clone()),
        );

        let reactor = Self::new(GraphReactorInit {
            broker,
            executor,
            config,
            mission_case_id: mission_case_id.clone(),
            run_tag,
            worker_ids: Arc::clone(&shared_worker_ids),
            cmd_tx: cmd_tx.clone(),
            cmd_rx,
            cancel_rx,
            usage: Arc::clone(&usage),
            system1: Some(Arc::clone(&system1)),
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
            system1,
            lead_inflight,
            strategist_inflight,
            worker_inflight,
            verifier_inflight,
            curator_busy,
            auto_repair_counts,
            worker_ids: shared_worker_ids,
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
        let init_op_action_rev = init_state.last_operator_action_revision;
        let init_target_count = init_state.targets.len();
        let init_cred_epoch = init_state.credential_epoch;
        let mut cursors = load_or_init_graph_cursors(&logs_dir, &init_state, recon_len);
        // `v4.6.8`: Startup orphan-verifier reconciliation. `active_verifiers` is empty at
        // process startup, so any persisted `dispatched_verifier_specs` entry whose finding or
        // child instance never received a matching receipt (e.g. process killed mid-verification)
        // must be cleared so E3 immediately re-dispatches it instead of deadlocking at `ver=0:none`.
        let pruned_orphan_verifiers = prune_unfulfilled_dispatched_verifiers(&mut cursors, &init_state);
        let init_completion_op_cursor = cursors.strategist_seen_op_msgs;
        let init_estate_checked_rev = cursors.last_estate_projected_rev;
        if let Ok(mut g) = init.auto_repair_counts.lock() {
            *g = cursors.auto_repair_counts.clone();
        }
        let (lead_chat_tx, lead_chat_rx) = mpsc::channel(64);
        let (lead_steer_tx, lead_steer_rx) = mpsc::channel(64);
        let shared_lead_chat_rx = Arc::new(tokio::sync::Mutex::new(lead_chat_rx));
        let shared_lead_steer_rx = Arc::new(tokio::sync::Mutex::new(lead_steer_rx));
        let lead_session = LeadSession::new_shared(
            &init.broker,
            &init.executor,
            &init.config,
            Arc::clone(&shared_lead_chat_rx),
            Arc::clone(&shared_lead_steer_rx),
        );
        let system1 = init.system1.unwrap_or_else(|| {
            Arc::new(
                HolmesSystem1Engine::new(
                    init.mission_case_id.clone(),
                    Arc::clone(&init.config.models.fast_provider),
                    init.config.models.fast_model.clone(),
                    Arc::clone(&init.usage),
                )
                .with_trace_broker(init.broker.clone()),
            )
        });

        let init_worker_len = init
            .worker_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();

        Self {
            broker: init.broker,
            executor: init.executor,
            config: init.config,
            mission_case_id: init.mission_case_id,
            run_tag: init.run_tag,
            logs_dir,
            worker_ids: init.worker_ids,
            target_worker_count: init_worker_len,
            next_worker_seq: (init_worker_len as u32).saturating_add(1),
            rev_rx,
            cmd_tx: init.cmd_tx,
            cmd_rx: init.cmd_rx,
            cancel_rx: init.cancel_rx,
            usage: init.usage,
            system1,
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
            shared_lead_chat_rx,
            shared_lead_steer_rx,
            lead_overflow_chats: VecDeque::new(),
            lead_panic_streak: 0,
            lead_llm_error_streak: 0,
            lead_replay_backoff_until: None,
            inflight: TopologyInflight::default(),
            pending_oob_verifications: VecDeque::new(),
            inflight_tasks: HashMap::new(),
            shutting_down: false,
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
            last_completion_gate_op_action_rev: init_op_action_rev,
            last_completion_gate_target_count: init_target_count,
            last_completion_gate_credential_epoch: init_cred_epoch,
            last_estate_dispatched_rev: 0,
            last_e75_synthesized_rev: 0,
            e74_inflight_origins: BTreeSet::new(),
            e74_inflight_candidates: BTreeSet::new(),
            e74_checked_candidates: BTreeSet::new(),
            active_opact_verifiers: BTreeSet::new(),
            estate_checked_rev: init_estate_checked_rev,
            estate_pending_from_rev: None,
            estate_debounce_deadline: None,
            sqlite_sync_busy: false,
            cached_recon_len: Some((init_rev, recon_len)),
            cursors_dirty: pruned_orphan_verifiers,
            curator_watermark_dirty: false,
            cursors_flush_deadline: pruned_orphan_verifiers
                .then(|| tokio::time::Instant::now() + Duration::from_millis(500)),
            cursor_flush_seq: 0,
            cursor_flush_gate: Arc::new(Mutex::new(0)),
            #[cfg(test)]
            watchdog_override: init.watchdog_override,
        }
    }

    #[cfg(test)]
    pub(crate) fn cursors_snapshot_for_test(&self) -> GraphCursors {
        self.cursors.clone()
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

    fn spawn_node<F>(&mut self, session_suffix: &str, tag: InflightTaskTag, fut: F)
    where
        F: Future<Output = GraphTaskOutcome> + Send + 'static,
    {
        let session_id = format!("{}:{session_suffix}", self.mission_case_id);
        #[cfg(test)]
        let abort_handle = {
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
            ))
        };
        #[cfg(not(test))]
        let abort_handle = {
            self.join_set
                .spawn(crate::provider::with_llm_session_id(session_id, fut))
        };
        self.inflight_tasks.insert(abort_handle.id(), tag);
    }

    fn extract_join_error_message(join_err: &tokio::task::JoinError) -> String {
        if join_err.is_cancelled() {
            return "task cancelled unexpectedly outside shutdown".to_string();
        }
        join_err.to_string()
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

    pub(super) fn dec_lead_inflight(&self) {
        let _ = self
            .lead_inflight
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub(super) fn emit_suppressed_command_trace(
        &self,
        command: &str,
        op_state: CaseOperationalState,
        trigger_rev: u64,
    ) {
        append_case_trace(
            &self.broker,
            &json!({
                "ts_ms": now_ms(),
                "kind": "graph_dispatch_suppressed",
                "command": command,
                "operational_state": op_state,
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
                            self.handle_command(cmd).await;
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
                Some(joined) = self.join_set.join_next_with_id() => {
                    match joined {
                        Ok((task_id, outcome)) => {
                            let tag = self.inflight_tasks.remove(&task_id);
                            self.handle_task_completed(outcome, tag).await;
                        }
                        Err(join_err) => {
                            let tag = self.inflight_tasks.remove(&join_err.id());
                            if !self.shutting_down && (join_err.is_panic() || tag.is_some()) {
                                let panic_msg = Self::extract_join_error_message(&join_err);
                                self.handle_task_panicked(tag, &panic_msg).await;
                            }
                        }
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
        self.shutting_down = true;
        let had_curator_inflight = self.inflight.curator_busy;
        if (self.inflight.estate_busy || self.sqlite_sync_busy) && self.inflight.all_idle() {
            let _ = tokio::time::timeout(Duration::from_millis(250), async {
                while let Some(joined) = self.join_set.join_next().await {
                    if let Ok(NodeCompletion::EstateProjected {
                        projected_rev: Some(rev),
                    }) = joined
                    {
                        self.inflight.estate_busy = false;
                        self.sqlite_sync_busy = false;
                        self.cursors.last_estate_projected_rev =
                            self.cursors.last_estate_projected_rev.max(rev);
                    }
                }
            })
            .await;
        }
        self.join_set.abort_all();
        self.inflight_tasks.clear();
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
        self.sqlite_sync_busy = false;
        self.estate_debounce_deadline = None;
        let estate_opt = self.broker.estate_graph();
        if let Ok(st) = self.broker.store().read_arc()
            && let Some((estate_prog_opt, target_rev)) =
                evaluate_e7_projection_delta_sync(&st, &self.cursors, estate_opt.is_some(), false)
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
            let sqlite_missing =
                !holmes_kernel::ProjectionSqliteIndex::for_store(self.broker.store())
                    .db_path()
                    .is_file();
            if prev_rev == 0 || sqlite_missing || has_projection_sqlite_delta(&entries) {
                if target_rev > self.last_estate_dispatched_rev {
                    self.last_estate_dispatched_rev = target_rev;
                    self.emit_dispatch_trace("E7", "estate_projector", target_rev);
                }
                let store = self.broker.store().clone();
                if let Ok(Some(rev)) = tokio::task::spawn_blocking(move || -> Option<u64> {
                    let latest = store.read_arc().ok()?;
                    let latest_entries = store.read_events_since(prev_rev).unwrap_or_default();
                    let estate_ok = match (estate_opt, estate_prog_opt) {
                        (Some(estate), Some(prog_id))
                            if prev_rev == 0
                                || latest_entries.is_empty()
                                || has_semantic_estate_delta(&latest_entries) =>
                        {
                            if prev_rev == 0 || latest_entries.is_empty() {
                                estate.sync_case_state(&prog_id, &latest).is_ok()
                            } else {
                                estate
                                    .apply_case_delta(&prog_id, &latest, &latest_entries)
                                    .is_ok()
                            }
                        }
                        _ => true,
                    };
                    let sqlite_ok =
                        holmes_kernel::ProjectionSqliteIndex::sync_from_store(&store).is_ok();
                    (estate_ok && sqlite_ok).then_some(latest.revision)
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
            if get_spec_repair_status(&self.mission_case_id).running {
                abort_claimed_spec_repair_job(
                    &self.mission_case_id,
                    "任务停止，已取消 Spec-Repair",
                );
            }
            if get_curator_status(&self.mission_case_id).running || had_queued_claimed_curator {
                abort_claimed_curator_job(&self.mission_case_id, "任务停止，已取消编审");
            }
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

    async fn handle_command(&mut self, cmd: GraphCommand) {
        let mut cur_rev = self.broker.store().current_revision();
        let cur_op_state = self
            .broker
            .store()
            .read_arc()
            .map(|s| s.operational_state)
            .unwrap_or(CaseOperationalState::Active);
        match cmd {
            GraphCommand::SendChat(content) => {
                if content == RESUME_SIGNAL_TOKEN {
                    self.resume_pending.store(false, Ordering::SeqCst);
                }
                if cur_op_state == CaseOperationalState::Stopped {
                    self.dec_lead_inflight();
                    self.emit_suppressed_command_trace("SendChat", cur_op_state, cur_rev);
                    return;
                }
                if cur_op_state == CaseOperationalState::Paused && content == RESUME_SIGNAL_TOKEN {
                    self.dec_lead_inflight();
                    self.emit_suppressed_command_trace(
                        "SendChat:resume_while_paused",
                        cur_op_state,
                        cur_rev,
                    );
                    return;
                }
                if content != RESUME_SIGNAL_TOKEN {
                    let _ = maybe_auto_release_single_path_chat_holds(
                        &self.broker,
                        &self.system1,
                        &content,
                    )
                    .await;
                    cur_rev = self.broker.store().current_revision();
                }
                if let Ok(st) = self.broker.store().read_arc() {
                    self.last_completion_gate_op_cursor = self
                        .last_completion_gate_op_cursor
                        .max(operator_chat_cursor(&st));
                    self.last_completion_gate_op_action_rev = self
                        .last_completion_gate_op_action_rev
                        .max(st.last_operator_action_revision);
                }
                self.reset_completion_gate_cycle();
                let replay_gated = !self.lead_overflow_chats.is_empty()
                    || self
                        .lead_replay_backoff_until
                        .is_some_and(|due| tokio::time::Instant::now() < due);
                if self.lead_session.is_some() && !replay_gated {
                    self.dispatch_lead(content, false, "cmd:chat", cur_rev);
                } else if replay_gated {
                    self.lead_overflow_chats.push_back(content);
                } else if let Err(mpsc::error::TrySendError::Full(c)) =
                    self.lead_chat_tx.try_send(content)
                {
                    self.lead_overflow_chats.push_back(c);
                }
            }
            GraphCommand::DispatchUnrecorded(content) => {
                if content == RESUME_SIGNAL_TOKEN {
                    self.resume_pending.store(false, Ordering::SeqCst);
                }
                if cur_op_state == CaseOperationalState::Stopped {
                    self.dec_lead_inflight();
                    self.emit_suppressed_command_trace("DispatchUnrecorded", cur_op_state, cur_rev);
                    return;
                }
                if cur_op_state == CaseOperationalState::Paused && content == RESUME_SIGNAL_TOKEN {
                    self.dec_lead_inflight();
                    self.emit_suppressed_command_trace(
                        "DispatchUnrecorded:resume_while_paused",
                        cur_op_state,
                        cur_rev,
                    );
                    return;
                }
                if let Ok(st) = self.broker.store().read_arc() {
                    self.last_completion_gate_op_cursor = self
                        .last_completion_gate_op_cursor
                        .max(operator_chat_cursor(&st));
                    self.last_completion_gate_op_action_rev = self
                        .last_completion_gate_op_action_rev
                        .max(st.last_operator_action_revision);
                }
                self.reset_completion_gate_cycle();
                let replay_gated = !self.lead_overflow_chats.is_empty()
                    || self
                        .lead_replay_backoff_until
                        .is_some_and(|due| tokio::time::Instant::now() < due);
                if self.lead_session.is_some() && !replay_gated {
                    self.dispatch_lead(content, false, "cmd:chat", cur_rev);
                } else if replay_gated {
                    self.lead_overflow_chats.push_back(content);
                } else if let Err(mpsc::error::TrySendError::Full(c)) =
                    self.lead_chat_tx.try_send(content)
                {
                    self.lead_overflow_chats.push_back(c);
                }
            }
            GraphCommand::NotifyResumed => {
                self.resume_pending.store(false, Ordering::SeqCst);
                if cur_op_state != CaseOperationalState::Active {
                    self.dec_lead_inflight();
                    self.emit_suppressed_command_trace("NotifyResumed", cur_op_state, cur_rev);
                    return;
                }
                let resume_cutoff_ms = holmes_kernel::unix_millis();
                if self.inflight.busy_workers.is_empty()
                    && self.inflight.active_verifiers.is_empty()
                {
                    let _ = self
                        .broker
                        .store()
                        .recover_orphaned_attempts_started_before(Some(resume_cutoff_ms));
                }
                let _ = self.broker.sweep_expired_async_oob_findings();
                cur_rev = self.broker.store().current_revision();
                if let Ok(st) = self.broker.store().read_arc() {
                    self.last_completion_gate_op_cursor = self
                        .last_completion_gate_op_cursor
                        .max(operator_chat_cursor(&st));
                    self.last_completion_gate_op_action_rev = self
                        .last_completion_gate_op_action_rev
                        .max(st.last_operator_action_revision);
                }
                self.reset_completion_gate_cycle();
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
                if cur_op_state == CaseOperationalState::Stopped {
                    self.emit_suppressed_command_trace("Steer", cur_op_state, cur_rev);
                    return;
                }
                let _ =
                    maybe_auto_release_single_path_chat_holds(&self.broker, &self.system1, &steer)
                        .await;
                cur_rev = self.broker.store().current_revision();
                if let Ok(st) = self.broker.store().read_arc() {
                    self.last_completion_gate_op_cursor = self
                        .last_completion_gate_op_cursor
                        .max(operator_chat_cursor(&st));
                    self.last_completion_gate_op_action_rev = self
                        .last_completion_gate_op_action_rev
                        .max(st.last_operator_action_revision);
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
                if cur_op_state != CaseOperationalState::Active {
                    self.emit_suppressed_command_trace("VerifyFinding", cur_op_state, cur_rev);
                    return;
                }
                if !self.inflight.active_verifiers.contains(&key) {
                    self.spawn_verifier_for_key(key, None, "cmd:verify_finding", cur_rev);
                }
            }
            GraphCommand::VerifyOperatorAction(action_id) => {
                let aid = action_id.trim().to_string();
                if aid.is_empty() || self.active_opact_verifiers.contains(&aid) {
                    return;
                }
                self.active_opact_verifiers.insert(aid.clone());
                let node_label = format!("opact-verifier:{aid}");
                self.emit_dispatch_trace("cmd:verify_operator_action", &node_label, cur_rev);
                let broker = self.broker.clone();
                let fast_provider = Arc::clone(&self.config.models.fast_provider);
                let fast_model = self.config.models.fast_model.clone();
                let aid_ret = aid.clone();
                let tag = InflightTaskTag::OperatorActionVerify {
                    action_id: aid.clone(),
                };
                self.spawn_node(&node_label, tag, async move {
                    let passed = crate::graph::nodes::verify_operator_action_once(
                        &broker,
                        Some((fast_provider, fast_model)),
                        &aid,
                    )
                    .await
                    .unwrap_or(false);
                    GraphTaskOutcome::OperatorActionVerify {
                        action_id: aid_ret,
                        passed,
                    }
                });
            }
            GraphCommand::WakeOobVerification { finding_id } => {
                if cur_op_state != CaseOperationalState::Active {
                    self.emit_suppressed_command_trace(
                        "WakeOobVerification",
                        cur_op_state,
                        cur_rev,
                    );
                    return;
                }
                let fid = finding_id.trim().to_string();
                if !fid.is_empty() {
                    self.reset_completion_gate_cycle();
                    if !self.pending_oob_verifications.iter().any(|k| k == &fid) {
                        self.pending_oob_verifications.push_back(fid);
                    }
                }
            }
            GraphCommand::DispatchCurator {
                focus,
                already_claimed,
            } => {
                if cur_op_state != CaseOperationalState::Active {
                    if already_claimed {
                        abort_claimed_curator_job(
                            &self.mission_case_id,
                            "案件处于暂停或停止态，已跳过后台 Curator 派发",
                        );
                    }
                    self.emit_suppressed_command_trace("DispatchCurator", cur_op_state, cur_rev);
                    return;
                }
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
            GraphCommand::ResizeWorkerPool { target_workers } => {
                if !self.config.enable_swarm || self.shutting_down {
                    return;
                }
                let desired = target_workers.clamp(1, 16);
                self.target_worker_count = desired;
                let cur_len = self
                    .worker_ids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .len();
                if cur_len < desired {
                    let to_add = desired - cur_len;
                    let mut minted = Vec::with_capacity(to_add);
                    for _ in 0..to_add {
                        let seq = self.next_worker_seq;
                        self.next_worker_seq = self.next_worker_seq.saturating_add(1);
                        minted.push(format!("worker-{}-{seq}", self.run_tag));
                    }
                    {
                        let mut guard = self.worker_ids.lock().unwrap_or_else(|e| e.into_inner());
                        guard.extend(minted.iter().cloned());
                    }
                    append_case_trace(
                        &self.broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "worker_pool_scaled_up",
                            "target_workers": desired,
                            "added_workers": minted,
                        }),
                    );
                } else if cur_len > desired {
                    self.maybe_drain_excess_idle_workers().await;
                }
            }
            GraphCommand::Stop => {}
        }
    }

    pub(super) fn snapshot_worker_ids(&self) -> Vec<String> {
        self.worker_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(super) async fn maybe_drain_excess_idle_workers(&mut self) {
        if !self.config.enable_swarm {
            return;
        }
        let to_retire: Vec<String> = {
            let mut guard = self.worker_ids.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() <= self.target_worker_count {
                return;
            }
            let mut excess = guard.len() - self.target_worker_count;
            let mut picked = Vec::new();
            let mut idx = guard.len();
            while idx > 0 && excess > 0 {
                idx -= 1;
                if !self.inflight.busy_workers.contains(&guard[idx]) {
                    picked.push(guard.remove(idx));
                    excess -= 1;
                }
            }
            picked
        };
        for wid in to_retire {
            self.retire_worker_slot(&wid).await;
        }
    }

    async fn retire_worker_slot(&mut self, wid: &str) {
        self.worker_sticky.remove(wid);
        self.worker_consecutive_errors.remove(wid);
        self.worker_backoff_until.remove(wid);
        let single = [wid.to_string()];
        reopen_claimed_intents_for_workers(&self.broker, &single);
        let remaining = self.snapshot_worker_ids();
        clear_stale_sticky_affinities(&self.broker, &remaining);
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            self.broker.browser_manager().close_actor_slots(wid),
        )
        .await;
        append_case_trace(
            &self.broker,
            &json!({
                "ts_ms": now_ms(),
                "kind": "worker_slot_retired",
                "worker_id": wid,
                "remaining_worker_slots": remaining.len(),
                "target_workers": self.target_worker_count,
            }),
        );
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
            || self.cursors.last_completion_sweep_rev.is_some()
            || self.cursors.completion_announced_in_cycle
            || self.cursors.e8_critic_rounds_in_cycle != 0
        {
            self.cursors.completion_sweep_runs = 0;
            self.cursors.last_completion_sweep_epoch = None;
            self.cursors.last_completion_sweep_rev = None;
            self.cursors.completion_announced_in_cycle = false;
            self.cursors.e8_critic_rounds_in_cycle = 0;
            self.mark_cursors_dirty();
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
        if let Some(t) = self.lead_replay_backoff_until {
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
            && !self.sqlite_sync_busy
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
        for &due_ms in self.cursors.verifier_retry_not_before_ms.values() {
            let wait_ms = due_ms.saturating_sub(now_ms()).max(5);
            consider(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
        }
        for &due_ms in self.cursors.spec_repair_backoff_until_ms.values() {
            let wait_ms = due_ms.saturating_sub(now_ms()).max(5);
            consider(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
        }
        if let Some(due_ms) = self.cursors.curator_backoff_until_ms {
            let wait_ms = due_ms.saturating_sub(now_ms()).max(5);
            consider(tokio::time::Instant::now() + Duration::from_millis(wait_ms));
        }

        if let Ok(state) = self.broker.store().read_arc()
            && state.operational_state == CaseOperationalState::Active
        {
            let now = now_ms();
            let now_inst = tokio::time::Instant::now();
            for i in state.intents.values() {
                if i.status == IntentStatus::Claimed
                    && let Some(exp) = i.lease_expires_at_ms
                    && !self
                        .inflight
                        .active_worker_intents
                        .values()
                        .any(|iid| iid == &i.id)
                    && i.claimed_by
                        .as_deref()
                        .is_none_or(|owner| !self.inflight.busy_workers.contains(owner))
                {
                    let wait_ms = exp.saturating_sub(now).max(10);
                    consider(now_inst + Duration::from_millis(wait_ms));
                }
            }
            let cur_phase = state.completion_audit().phase;
            if self.config.workstream_stall_notify_ms > 0
                && state
                    .intents
                    .values()
                    .any(|i| matches!(i.status, IntentStatus::Open | IntentStatus::Parked))
                && !matches!(
                    cur_phase,
                    holmes_kernel::CaseExecutionPhase::NeedsOperatorReview
                        | holmes_kernel::CaseExecutionPhase::WaitingAsyncOob
                )
            {
                let check_ms = self.config.workstream_stall_notify_ms.clamp(100, 30_000);
                consider(now_inst + Duration::from_millis(check_ms));
            }
            for mc in state.pending_micro_critics.values() {
                if mc.status == holmes_kernel::MicroCriticStatus::Pending {
                    let wait_ms = mc
                        .deadline_at_ms
                        .saturating_sub(now)
                        .saturating_add(5)
                        .max(10);
                    consider(now_inst + Duration::from_millis(wait_ms));
                }
            }
            for f in state.findings.values() {
                if f.status == holmes_kernel::FindingStatus::Candidate
                    && f.verifications.last().is_none_or(|r| {
                        r.outcome == holmes_kernel::VerificationOutcome::PendingAsyncOob
                            && !r.expired
                    })
                    && let holmes_kernel::VerificationSpec::AsyncOob { ref token, .. } =
                        f.verification
                    && let Some(canary) = state.oob_canaries.get(token)
                    && let Some(exp_ms) = canary.expires_at_ms
                {
                    let wait_ms = exp_ms
                        .saturating_sub(now)
                        .saturating_add(5)
                        .clamp(25, 60_000);
                    consider(now_inst + Duration::from_millis(wait_ms));
                }
            }
            if let Some(due_ms) = self.broker.next_async_state_poll_due_ms() {
                let wait_ms = due_ms
                    .saturating_sub(now)
                    .saturating_add(5)
                    .clamp(25, 60_000);
                consider(now_inst + Duration::from_millis(wait_ms));
            }
        }
        earliest
    }
}

/// `v4.6.8`: Check whether a persisted `dispatched_verifier_specs` token for `key` (`fid` or
/// `fid#iid`) has actually been fulfilled by a committed `VerificationReceipt` in `state`.
/// Returns `false` when the finding/instance is still waiting with 0 receipts or still needs
/// verification for the exact same token (e.g. crashed/aborted mid-verification).
pub(crate) fn verifier_dispatch_token_fulfilled(
    state: &holmes_kernel::CaseState,
    key: &str,
    dispatched_token: &str,
) -> bool {
    if let Some((fid, iid)) = key.split_once('#') {
        let Some(f) = state.findings.get(fid) else {
            return true;
        };
        let Some(inst) = f.instances.iter().find(|i| i.id == iid) else {
            return true;
        };
        if inst.status != holmes_kernel::InstanceVerificationStatus::Unverified {
            return true;
        }
        if inst.verifications.is_empty() {
            return false;
        }
        if let Some((_, sh)) = f
            .instances_needing_verification()
            .into_iter()
            .find(|(id, _)| id == iid)
        {
            if crate::graph::triggers::consecutive_transport_inconclusive_count_for_spec(
                &inst.verifications,
                &sh,
            ) >= crate::graph::triggers::VERIFIER_TRANSPORT_CIRCUIT_BREAKER_THRESHOLD
            {
                return true;
            }
            let inc_cnt = crate::graph::triggers::inconclusive_receipt_count_for_spec(
                &inst.verifications,
                &sh,
            );
            let cur_tok = crate::graph::triggers::verifier_dispatch_token(&sh, inc_cnt);
            return cur_tok != dispatched_token;
        }
        if let Some(ref ispec) = inst.verification {
            let sh = ispec.canonical_hash();
            if let Some(pr_cnt) = crate::graph::triggers::pending_review_recoverable_for_spec(
                ispec,
                &inst.verifications,
                &sh,
            ) {
                let cur_tok = format!("{sh}#pending_retry:{pr_cnt}");
                return cur_tok != dispatched_token;
            }
        }
        true
    } else {
        let Some(f) = state.findings.get(key) else {
            return true;
        };
        if f.status != holmes_kernel::FindingStatus::Candidate {
            return true;
        }
        if f.verifications.is_empty() {
            return false;
        }
        if let Some(sh) = f.needs_verification_for_current_spec() {
            if !state
                .capability_unlocked_reverify_findings
                .contains_key(&f.id)
                && crate::graph::triggers::consecutive_transport_inconclusive_count_for_spec(
                    &f.verifications,
                    &sh,
                ) >= crate::graph::triggers::VERIFIER_TRANSPORT_CIRCUIT_BREAKER_THRESHOLD
            {
                return true;
            }
            let inc_cnt = crate::graph::triggers::inconclusive_receipt_count_for_spec(
                &f.verifications,
                &sh,
            );
            let cur_tok = crate::graph::triggers::verifier_dispatch_token(&sh, inc_cnt);
            return cur_tok != dispatched_token;
        }
        let sh = f.verification.canonical_hash();
        if let Some(pr_cnt) = crate::graph::triggers::pending_review_recoverable_for_spec(
            &f.verification,
            &f.verifications,
            &sh,
        ) {
            let cur_tok = format!("{sh}#pending_retry:{pr_cnt}");
            return cur_tok != dispatched_token;
        }
        true
    }
}

/// `v4.6.8`: Reconcile persisted `dispatched_verifier_specs` at `GraphReactor` startup when no
/// verifier tasks are in flight, pruning crash-orphaned tokens so E3 immediately re-dispatches.
pub(crate) fn prune_unfulfilled_dispatched_verifiers(
    cursors: &mut GraphCursors,
    state: &holmes_kernel::CaseState,
) -> bool {
    let before = cursors.dispatched_verifier_specs.len();
    cursors
        .dispatched_verifier_specs
        .retain(|key, tok| verifier_dispatch_token_fulfilled(state, key, tok));
    cursors.dispatched_verifier_specs.len() != before
}
