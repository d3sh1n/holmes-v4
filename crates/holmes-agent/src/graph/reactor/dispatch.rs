use super::critic::run_falsification_critic_pass;
use super::{
    CuratorBusyFlagGuard, CuratorMode, GraphReactor, GraphTaskOutcome, InflightTaskTag,
    NodeCompletion,
};
use crate::context::{operator_chat_cursor, strategist_cognitive_signature};
use crate::graph::nodes::{
    CuratorPassMode, RESUME_SIGNAL_TOKEN, UncommittedLeadChat, abort_claimed_curator_job,
    abort_claimed_spec_repair_job, ensure_directed_epoch_surface_recon_intents,
    ensure_directed_origin_baseline_intents, ensure_epoch_surface_recon_intents,
    ensure_origin_baseline_intents, execute_lead_invocation_tracked,
    execute_strategist_milestone_invocation, execute_verifier_node, execute_worker_attempt, now_ms,
    record_system_reply, run_curator_pass_scoped_with_mode, run_spec_repair_pass,
    try_claim_curator_job, try_claim_spec_repair_job,
};
use crate::graph::triggers::{
    ArchitectMilestone, CompletionGateDecision, ESTATE_PROJECTION_DEBOUNCE, LeadWakeupDecision,
    MAX_AUTO_CURATOR_RUNS_PER_MISSION, MAX_CONCURRENT_VERIFIERS, StrategistDecision,
    TopologyInflight, collect_recon_fanout_triggers, detect_active_architect_milestone,
    evaluate_e0_origin_baseline_seed_with_options, evaluate_e1_lead_checkpoint_wakeup,
    evaluate_e2_worker_intent_claim, evaluate_e3_pending_verification,
    evaluate_e4_urgent_micro_curator, evaluate_e5_strategist_schedule,
    evaluate_e6_active_verified_merge_curator, evaluate_e6_drain_auto_curator,
    evaluate_e7_projection_delta_sync, evaluate_e8_completion_gate_with_options,
    has_projection_sqlite_delta, has_semantic_estate_delta, is_information_scarcity_pivot_ready,
    plan_post_worker_anomaly_triage, run_e75_estate_chain_synthesizer,
};
use crate::loop_engine::{InFlightGuard, WORKER_INTENT_LEASE_MS};
use crate::stall_guard::{GuardAction, GuardCache, detect_and_notify_stalled_workstreams};
use crate::tools::enforce_hygiene_and_operator_bans_on_open_queue;
use holmes_kernel::{CaseOperationalState, IntentStatus};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

impl GraphReactor {
    pub(super) fn dispatch_lead(
        &mut self,
        incoming: String,
        is_auto_checkpoint: bool,
        edge: &str,
        rev: u64,
    ) {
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
        let uncommitted_chats = Arc::new(std::sync::Mutex::new(Vec::new()));
        if !is_auto_checkpoint
            && incoming != RESUME_SIGNAL_TOKEN
            && !incoming.starts_with("[OPERATOR STEERING]")
        {
            uncommitted_chats
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(UncommittedLeadChat {
                    absorbed_at_turn: 0,
                    consumed_by_llm: false,
                    history_msg_index: None,
                    text: incoming.clone(),
                });
        }
        let tag = InflightTaskTag::Lead {
            uncommitted_chats: Arc::clone(&uncommitted_chats),
        };
        self.spawn_node("lead-1", tag, async move {
            GraphTaskOutcome::Lead(
                execute_lead_invocation_tracked(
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
                    Some(uncommitted_chats),
                )
                .await,
            )
        });
    }

    pub(super) fn spawn_strategist_node(
        &mut self,
        state: &holmes_kernel::CaseState,
        edge: &str,
        pivot_streak: Option<usize>,
    ) {
        self.spawn_strategist_milestone_node(state, edge, pivot_streak, None);
    }

    pub(super) fn spawn_strategist_milestone_node(
        &mut self,
        state: &holmes_kernel::CaseState,
        edge: &str,
        pivot_streak: Option<usize>,
        milestone: Option<ArchitectMilestone>,
    ) {
        self.strategist_cooldown_timer = None;
        self.inflight.strategist_busy = true;
        self.strategist_inflight.fetch_add(1, Ordering::SeqCst);
        let strat_guard = InFlightGuard::from_acquired(Arc::clone(&self.strategist_inflight));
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
        let dummy_strat_inf = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        self.spawn_node(
            "strategist-1",
            InflightTaskTag::Strategist {
                _inflight_guard: strat_guard,
            },
            async move {
                GraphTaskOutcome::Strategist(
                    execute_strategist_milestone_invocation(
                        exec,
                        cfg,
                        cancel,
                        usage,
                        lead_inf,
                        dummy_strat_inf,
                        true,
                        pivot_streak,
                        milestone,
                    )
                    .await,
                )
            },
        );
    }

    pub(super) fn spawn_verifier_for_key(
        &mut self,
        key: String,
        spec_hash: Option<String>,
        edge: &str,
        rev: u64,
    ) {
        self.inflight.active_verifiers.insert(key.clone());
        self.cursors.verifier_retry_not_before_ms.remove(&key);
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
        let tag = InflightTaskTag::Verifier { key: key.clone() };
        self.spawn_node(&node_label, tag, async move {
            let _g = ver_guard;
            execute_verifier_node(broker, ver_model, key, None).await;
            GraphTaskOutcome::Verifier { key: key_ret }
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_curator_node(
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
        let pass_mode = if matches!(mode, CuratorMode::ActiveVerifiedMerge) {
            CuratorPassMode::ActiveVerifiedMergeOnly
        } else {
            CuratorPassMode::FullQuiescent
        };
        let tag = InflightTaskTag::Curator {
            mode: mode.clone(),
            claimed_case_id: claimed_case_id.clone(),
        };
        self.spawn_node("curator-1", tag, async move {
            let _bg = busy_guard;
            let res = run_curator_pass_scoped_with_mode(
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
                pass_mode,
                Some(cancel_rx),
            )
            .await;
            GraphTaskOutcome::Curator { res, mode }
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_spec_repair_node(
        &mut self,
        already_claimed: bool,
        claimed_case_id: Option<String>,
        target_finding_ids: std::collections::BTreeSet<String>,
        repair_triggers: Vec<(String, usize)>,
        edge: &str,
        rev: u64,
    ) {
        self.inflight.curator_busy = true;
        self.curator_busy_atomic.store(true, Ordering::SeqCst);
        let busy_guard = CuratorBusyFlagGuard(Arc::clone(&self.curator_busy_atomic));
        self.emit_dispatch_trace(edge, "spec-repair-1", rev);
        let broker = self.broker.clone();
        let prov = Arc::clone(&self.config.models.strong_provider);
        let model = self.config.models.strong_model.clone();
        let fast_fb = Some((
            Arc::clone(&self.config.models.fast_provider),
            self.config.models.fast_model.clone(),
        ));
        let usage = Some(Arc::clone(&self.usage));
        let ablation = self.config.ablation;
        let cancel_rx = self.cancel_rx.clone();
        let tag = InflightTaskTag::SpecRepair {
            repair_triggers: repair_triggers.clone(),
            claimed_case_id: claimed_case_id.clone(),
        };
        let mode = CuratorMode::UrgentSpecRepair { repair_triggers };
        self.spawn_node("spec-repair-1", tag, async move {
            let _bg = busy_guard;
            let res = run_spec_repair_pass(
                broker,
                prov,
                model,
                fast_fb,
                usage,
                already_claimed,
                claimed_case_id,
                target_finding_ids,
                ablation,
                Some(cancel_rx),
            )
            .await;
            GraphTaskOutcome::Curator { res, mode }
        });
    }

    pub(super) fn evaluate_and_dispatch(&mut self) {
        if *self.cancel_rx.borrow() {
            return;
        }
        let Ok(mut state) = self.broker.store().read_arc() else {
            return;
        };
        if self
            .lead_replay_backoff_until
            .is_some_and(|due| tokio::time::Instant::now() >= due)
        {
            self.lead_replay_backoff_until = None;
        }
        if state.operational_state == CaseOperationalState::Active {
            if self.lead_replay_backoff_until.is_none() && self.lead_session.is_some() {
                let mut next_replay: Option<String> = None;
                // Overflow-front-first pop order so `lead_llm_error_streak` aligns strictly with batch head (`F1`).
                if let Some(overflow) = self.lead_overflow_chats.pop_front() {
                    if overflow == RESUME_SIGNAL_TOKEN {
                        self.resume_pending.store(false, Ordering::SeqCst);
                    }
                    next_replay = Some(overflow);
                } else if let Some(ref ses) = self.lead_session
                    && let Some(chat) = ses.try_recv_chat()
                {
                    if chat == RESUME_SIGNAL_TOKEN {
                        self.resume_pending.store(false, Ordering::SeqCst);
                    }
                    next_replay = Some(chat);
                }
                if let Some(msg) = next_replay {
                    self.dispatch_lead(msg, false, "lead:backoff-replay", state.revision);
                }
            }
            let cur_now_ms = now_ms();
            if self.broker.sweep_expired_async_oob_findings().unwrap_or(0) > 0
                && let Ok(s) = self.broker.store().read_arc()
            {
                state = s;
            }
            if reap_expired_orphan_claimed_leases(&self.broker, &self.inflight, cur_now_ms) > 0
                && let Ok(s) = self.broker.store().read_arc()
            {
                state = s;
            }
            if self.sweep_expired_pending_micro_critics(cur_now_ms) > 0
                && let Ok(s) = self.broker.store().read_arc()
            {
                state = s;
            }
            if !matches!(
                state.completion_audit().phase,
                holmes_kernel::CaseExecutionPhase::NeedsOperatorReview
                    | holmes_kernel::CaseExecutionPhase::WaitingAsyncOob
            ) {
                let _ = detect_and_notify_stalled_workstreams(
                    &self.broker,
                    cur_now_ms,
                    self.config.workstream_stall_notify_ms,
                );
                if let Ok(s) = self.broker.store().read_arc() {
                    state = s;
                }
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
        if allow_auto_origin_baseline
            && state.operational_state == holmes_kernel::CaseOperationalState::Active
        {
            let epoch_seeded = match self.config.mission_mode {
                Some(holmes_kernel::MissionMode::Autonomous) | None => {
                    ensure_epoch_surface_recon_intents(&self.broker)
                }
                Some(holmes_kernel::MissionMode::Directed) => {
                    ensure_directed_epoch_surface_recon_intents(&self.broker)
                }
                Some(holmes_kernel::MissionMode::Solo) => 0,
            };
            if epoch_seeded > 0
                && let Ok(s) = self.broker.store().read_arc()
            {
                state = s;
            }
        }

        // Reset per-cycle Metacognitive Pivot & Completion Gate budgets on new Operator directive or post-pivot breakthrough
        let cur_op_msgs = operator_chat_cursor(&state);
        if cur_op_msgs > self.last_completion_gate_op_cursor {
            self.last_completion_gate_op_cursor = cur_op_msgs;
            self.reset_completion_gate_cycle();
        }
        if state.last_operator_action_revision > self.last_completion_gate_op_action_rev {
            self.last_completion_gate_op_action_rev = state.last_operator_action_revision;
            self.reset_completion_gate_cycle();
            self.reset_metacognitive_pivot_cycle();
        }
        if state.targets.len() > self.last_completion_gate_target_count {
            self.last_completion_gate_target_count = state.targets.len();
            self.reset_completion_gate_cycle();
            if state
                .targets
                .values()
                .any(|t| matches!(t, holmes_kernel::TargetSpec::RepoPath { .. }))
            {
                let _ = self.broker.seed_greybox_repo_candidates(
                    holmes_kernel::ActorRole::Runtime,
                    "e0-greybox-seeder",
                );
                if let Ok(s) = self.broker.store().read_arc() {
                    state = s;
                }
            }
        }
        if state.credential_epoch > self.last_completion_gate_credential_epoch {
            self.last_completion_gate_credential_epoch = state.credential_epoch;
            self.cursors.completion_sweep_runs = 0;
            self.cursors.last_completion_sweep_rev = None;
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

        let audit_phase = state.completion_audit().phase;
        let is_quiescent_operator_review =
            audit_phase == holmes_kernel::CaseExecutionPhase::NeedsOperatorReview;
        let is_quiescent_waiting_oob =
            audit_phase == holmes_kernel::CaseExecutionPhase::WaitingAsyncOob;
        let is_quiescent_phase = is_quiescent_operator_review || is_quiescent_waiting_oob;

        // E2: Idle Swarm Worker intent claims (plus decoupled pre-trip E5-Meta stall-streak pivot)
        if !is_quiescent_phase
            && self.config.enable_swarm
            && state.operational_state == CaseOperationalState::Active
        {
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
            // Respect pending graceful scale-down: only dispatch idle workers up to
            // `self.target_worker_count` active + idle capacity (`v4.4` `A4`).
            let wids = self.snapshot_worker_ids();
            for wid in wids {
                if self.inflight.busy_workers.len() >= self.target_worker_count {
                    break;
                }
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
                if cur_st.last_operator_action_revision > self.last_completion_gate_op_action_rev {
                    self.last_completion_gate_op_action_rev = cur_st.last_operator_action_revision;
                    self.reset_completion_gate_cycle();
                    self.reset_metacognitive_pivot_cycle();
                }

                let mut claim = evaluate_e2_worker_intent_claim(
                    &cur_st,
                    &wid,
                    self.worker_sticky.get(&wid),
                    self.config.ablation.lineage_capsule,
                    now_ms(),
                );
                // `v4.6.8` Greybox Whitebox Worker Slot Reservation & Finite Auto-Batch Seeding:
                // Reserve `max(1, target_worker_count / 2)` Worker slots for `repo:*` intents
                // whenever a Greybox Case still has < 85% sink or controller coverage and no
                // Operator `focus_targets` excludes `repo:*`.
                if self.should_reserve_greybox_whitebox_slot(&cur_st) {
                    let claimed_is_repo = claim
                        .as_ref()
                        .and_then(|(i, _)| i.target.as_deref())
                        .is_some_and(|t| t.trim().starts_with("repo:"));
                    if !claimed_is_repo {
                        let existing_open_repo = cur_st
                            .next_claimable_intents(&wid, now_ms(), 32)
                            .into_iter()
                            .find(|i| {
                                i.target
                                    .as_deref()
                                    .is_some_and(|t| t.trim().starts_with("repo:"))
                            })
                            .cloned();
                        if let Some(wb_intent) = existing_open_repo {
                            claim = Some((wb_intent, cur_st.revision));
                        } else if self.maybe_seed_greybox_whitebox_autobatch(&cur_st)
                            && let Ok(refreshed) = self.broker.store().read_arc()
                        {
                            cur_st = refreshed;
                            if let Some(wb_intent) = cur_st
                                .next_claimable_intents(&wid, now_ms(), 32)
                                .into_iter()
                                .find(|i| {
                                    i.target
                                        .as_deref()
                                        .is_some_and(|t| t.trim().starts_with("repo:"))
                                })
                                .cloned()
                            {
                                claim = Some((wb_intent, cur_st.revision));
                            }
                        }
                    }
                }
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
                        self.inflight
                            .active_worker_intents
                            .insert(wid.clone(), intent.id.clone());
                        self.worker_inflight.fetch_add(1, Ordering::SeqCst);
                        let worker_guard =
                            InFlightGuard::from_acquired(Arc::clone(&self.worker_inflight));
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
                        let dummy_worker_inf = Arc::new(std::sync::atomic::AtomicUsize::new(1));
                        let wid_ses = wid.clone();
                        let tag = InflightTaskTag::Worker {
                            worker_id: wid.clone(),
                            intent_id: intent.id.clone(),
                            _inflight_guard: worker_guard,
                        };
                        self.spawn_node(&wid_ses, tag, async move {
                            GraphTaskOutcome::Worker(
                                execute_worker_attempt(
                                    wid,
                                    intent,
                                    sticky,
                                    consec,
                                    exec,
                                    cfg,
                                    cancel,
                                    usage,
                                    failures,
                                    lead_inf,
                                    dummy_worker_inf,
                                    true,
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

        // E3: Reactive clean-context Verifier dispatch (including queued `WakeOobVerification` bounded by `MAX_CONCURRENT_VERIFIERS`)
        if state.operational_state == CaseOperationalState::Active
            && !self.pending_oob_verifications.is_empty()
        {
            let mut dispatched_oob = false;
            while self.inflight.active_verifiers.len() < MAX_CONCURRENT_VERIFIERS {
                let Some(pos) = self
                    .pending_oob_verifications
                    .iter()
                    .position(|fid| !self.inflight.active_verifiers.contains(fid))
                else {
                    break;
                };
                let Some(fid) = self.pending_oob_verifications.remove(pos) else {
                    break;
                };
                if crate::graph::nodes::verifier::is_oob_finding_wakeup_ready(&self.broker, &fid) {
                    let spec_hash = state
                        .findings
                        .get(&fid)
                        .map(|f| f.verification.canonical_hash());
                    self.spawn_verifier_for_key(fid, spec_hash, "E3:wake_oob", state.revision);
                    dispatched_oob = true;
                }
            }
            if dispatched_oob {
                self.flush_cursors_async();
            }
        }
        if state.operational_state == CaseOperationalState::Active && !is_quiescent_operator_review
        {
            let due_polls = self.broker.due_async_state_poll_finding_ids(now_ms());
            if !due_polls.is_empty() {
                let mut dispatched_poll = false;
                for (fid, sh) in due_polls {
                    if self.inflight.active_verifiers.len() >= MAX_CONCURRENT_VERIFIERS {
                        break;
                    }
                    if !self.inflight.active_verifiers.contains(&fid) {
                        self.spawn_verifier_for_key(fid, Some(sh), "E3:async_poll", state.revision);
                        dispatched_poll = true;
                    }
                }
                if dispatched_poll {
                    self.flush_cursors_async();
                }
            }
        }
        if !is_quiescent_operator_review {
            let cur_ms = now_ms();
            let prev_retry_len = self.cursors.verifier_retry_not_before_ms.len();
            self.cursors
                .verifier_retry_not_before_ms
                .retain(|_, &mut due| due > cur_ms);
            if self.cursors.verifier_retry_not_before_ms.len() != prev_retry_len {
                self.mark_cursors_dirty();
            }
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
        }

        // E4: Runtime Single-Finding Spec-Repair (`v4.2.2` `P3.1`: patches ONLY `verification` on NeedsRepair;
        // repair counters commit strictly after `!had_batch_errors` completion, never pre-incremented at dispatch).
        let now_epoch_e4 = now_ms();
        let had_expired_repair_backoff = self
            .cursors
            .spec_repair_backoff_until_ms
            .values()
            .any(|&due| now_epoch_e4 >= due);
        if had_expired_repair_backoff {
            self.cursors
                .spec_repair_backoff_until_ms
                .retain(|_, &mut due| due > now_epoch_e4);
            self.mark_cursors_dirty();
        }
        if !is_quiescent_operator_review
            && let Some(plan) = evaluate_e4_urgent_micro_curator(
                &state,
                self.config.ablation.auto_curator,
                &self.inflight,
                &self.cursors,
            )
            && try_claim_spec_repair_job(
                &state.case_id,
                "事件驱动 Spec-Repair 已激活（单点修补 NeedsRepair 复现规约）…",
            )
        {
            let still_active = !*self.cancel_rx.borrow()
                && self
                    .broker
                    .store()
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
            if !still_active {
                abort_claimed_spec_repair_job(&state.case_id, "案件已暂停或停止，跳过 Spec-Repair");
            } else {
                self.spawn_spec_repair_node(
                    true,
                    Some(state.case_id.clone()),
                    plan.target_ids,
                    plan.repair_triggers,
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
        } else if !is_quiescent_phase && self.lead_session.is_some() {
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
        } else if is_quiescent_phase {
            self.lead_checkpoint_timer = None;
            self.strategist_cooldown_timer = None;
        }

        // Coalesced 500ms E5 Semantic Architect wakeup on initial Phase-1 recon settlement
        if !is_quiescent_phase && self.config.enable_strategist {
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
        if !is_quiescent_phase
            && self.config.enable_strategist
            && !self.inflight.strategist_busy
        {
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

        // E7: Always-on per-Case `ProjectionSqliteIndex` sync (`G-02`) + conditional Cross-Case Estate Graph
        // semantic delta projector (`!isolate_case_scope` & non-isolated `program_id`) with 3s coalescing debounce
        // (advancing `last_estate_projected_rev` at 0 cost on pure note/claim/heartbeat revisions,
        // and flushing immediately without waiting 3s whenever `inflight.all_idle()` is true so E8 is never delayed)
        let estate_opt = self.broker.estate_graph();
        if let Some((estate_prog_opt, target_rev)) = evaluate_e7_projection_delta_sync(
            &state,
            &self.cursors,
            estate_opt.is_some(),
            self.inflight.estate_busy || self.sqlite_sync_busy,
        ) {
            if self.estate_pending_from_rev.is_none() && target_rev > self.estate_checked_rev {
                let check_from = self
                    .estate_checked_rev
                    .max(self.cursors.last_estate_projected_rev);
                let entries = self
                    .broker
                    .store()
                    .read_events_since(check_from)
                    .unwrap_or_default();
                let sqlite_missing =
                    !holmes_kernel::ProjectionSqliteIndex::for_store(self.broker.store())
                        .db_path()
                        .is_file();
                self.estate_checked_rev = target_rev;
                if self.cursors.last_estate_projected_rev == 0
                    || sqlite_missing
                    || has_projection_sqlite_delta(&entries)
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
                self.sqlite_sync_busy = true;
                if estate_opt.is_some() && estate_prog_opt.is_some() {
                    self.inflight.estate_busy = true;
                }
                self.last_estate_dispatched_rev = target_rev;
                self.emit_dispatch_trace("E7", "estate_projector", target_rev);
                let store = self.broker.store().clone();
                self.spawn_node(
                    "estate_projector",
                    InflightTaskTag::Estate {
                        dispatched_rev: target_rev,
                    },
                    async move {
                        let projected_rev = tokio::task::spawn_blocking(move || -> Option<u64> {
                            let st = store.read_arc().ok()?;
                            let entries = store.read_events_since(prev_rev).unwrap_or_default();
                            let estate_ok = match (estate_opt, estate_prog_opt) {
                                (Some(estate), Some(prog_id))
                                    if prev_rev == 0
                                        || entries.is_empty()
                                        || has_semantic_estate_delta(&entries) =>
                                {
                                    if prev_rev == 0 || entries.is_empty() {
                                        estate.sync_case_state(&prog_id, &st).is_ok()
                                    } else {
                                        estate.apply_case_delta(&prog_id, &st, &entries).is_ok()
                                    }
                                }
                                _ => true,
                            };
                            let sqlite_ok =
                                holmes_kernel::ProjectionSqliteIndex::sync_from_store(&store)
                                    .is_ok();
                            (estate_ok && sqlite_ok).then_some(st.revision)
                        })
                        .await
                        .ok()
                        .flatten();
                        NodeCompletion::EstateProjected { projected_rev }
                    },
                );
            }
        }

        // E7.4: Single-flight deterministic 0-token perimeter recovery reflex & Candidate
        // `CapabilityContract` single-variable verifier (`v4.6.3` `BP5` & `WCP Stage B`).
        if !is_quiescent_phase && state.operational_state == CaseOperationalState::Active {
            for (orig, pstate) in &state.origin_perimeter_states {
                if let holmes_kernel::OriginPerimeterState::Blocked {
                    detected_at_revision,
                    reflex_exhausted: false,
                    ..
                } = pstate
                    && self.e74_inflight_origins.insert(orig.clone())
                {
                    let broker = self.broker.clone();
                    let origin = orig.clone();
                    let det_rev = *detected_at_revision;
                    self.spawn_node(
                        "e7.4_perimeter_reflex",
                        InflightTaskTag::PerimeterReflex {
                            origin: origin.clone(),
                        },
                        async move {
                            let _ = broker
                                .run_deterministic_perimeter_unblock_reflex(&origin, det_rev)
                                .await;
                            NodeCompletion::PerimeterReflex { origin }
                        },
                    );
                }
            }
            for (pid, cc) in &state.capability_contracts {
                if cc.effective_stage() == holmes_kernel::CapabilityVerificationStage::Candidate
                    && cc.bypass_proof.is_some()
                    && !cc.wire_ops().is_empty()
                    && !self.e74_inflight_candidates.contains(pid)
                    && self.e74_checked_candidates.insert(pid.clone())
                {
                    self.e74_inflight_candidates.insert(pid.clone());
                    let broker = self.broker.clone();
                    let primitive_id = pid.clone();
                    self.spawn_node(
                        "e7.4_candidate_cap_verify",
                        InflightTaskTag::CandidateCapVerify {
                            primitive_id: primitive_id.clone(),
                        },
                        async move {
                            let _ = broker
                                .verify_candidate_capability_contract(&primitive_id)
                                .await;
                            NodeCompletion::CandidateCapVerify { primitive_id }
                        },
                    );
                }
            }
        }

        // E7.5: Streaming deterministic EstateChainSynthesizer & MechanismTemplate variant-regression
        // synthesizer (fires independently of `ModuleBatchDrained`, `lead_busy`, or `strategist_busy`).
        if !is_quiescent_phase
            && self.config.enable_swarm
            && state.operational_state == CaseOperationalState::Active
            && state.revision > self.last_e75_synthesized_rev
        {
            self.last_e75_synthesized_rev = state.revision;
            let spawned_e75 = run_e75_estate_chain_synthesizer(&self.broker);
            if !spawned_e75.is_empty() {
                self.emit_dispatch_trace(
                    "E7.5:estate_chain_synthesizer",
                    "estate_chain_synthesizer",
                    state.revision,
                );
                if let Ok(s) = self.broker.store().read_arc() {
                    state = s;
                    self.last_e75_synthesized_rev = state.revision;
                }
            }
        }

        // E6: Queue-drain Auto-Curator (requires ALL actors idle and no pending verifier retry backoff;
        // reserved final slot 6 also requires all strategist/lead/worker wakeup timers quiescent before E8)
        if self
            .cursors
            .curator_backoff_until_ms
            .is_some_and(|due| now_ms() >= due)
        {
            self.cursors.curator_backoff_until_ms = None;
            self.mark_cursors_dirty();
        }
        let e6_reserved_slot_ready = self.cursors.curator_runs_done
            < MAX_AUTO_CURATOR_RUNS_PER_MISSION.saturating_sub(1)
            || (self.lead_checkpoint_timer.is_none()
                && self.strategist_cooldown_timer.is_none()
                && self.strategist_error_backoff_until.is_none()
                && self.worker_backoff_until.is_empty());
        if !is_quiescent_operator_review
            && e6_reserved_slot_ready
            && self.cursors.verifier_retry_not_before_ms.is_empty()
            && self.cursors.spec_repair_backoff_until_ms.is_empty()
            && let Some(trigger_rev) = evaluate_e6_drain_auto_curator(
                &state,
                self.config.ablation.auto_curator,
                &self.inflight,
                &self.cursors,
            )
            && try_claim_curator_job(
                &state.case_id,
                "自动编审官 Curator 已激活（队列排空自动合并同根因漏洞与修复规约）…",
            )
        {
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
                let focus_msg = "依据「一处修复准则」归并同 Origin 下同根因症状拆单（如全域 CORS 或同一开发模式构建问题，优先保留 verified 条目；对 signed 条目转为 appends_to），增量省略未变更文本字段，并修补 falsified/needs_repair 候选复现规约。";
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
        } else if !is_quiescent_operator_review
            && let Some((_, verified_ids)) = evaluate_e6_active_verified_merge_curator(
                &state,
                self.config.ablation.auto_curator,
                &self.inflight,
                &self.cursors,
                now_ms(),
            )
            && try_claim_curator_job(
                &state.case_id,
                "活跃期 Curator 已激活（仅归并同 Origin 已验证重复漏洞，不触碰在途 Candidate）…",
            )
        {
            let still_active = !*self.cancel_rx.borrow()
                && self
                    .broker
                    .store()
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
            if !still_active {
                abort_claimed_curator_job(&state.case_id, "案件已暂停或停止，跳过活跃期归并");
            } else {
                let focus_msg = "活跃期只归并模式（ActiveVerifiedMergeOnly）：仅依据「一处修复准则」归并当前提供的已验证（Verified）同根因漏洞，严禁触碰任何 Candidate 漏洞或改写 verification 规约。";
                self.spawn_curator_node(
                    Some(focus_msg.into()),
                    true,
                    Some(state.case_id.clone()),
                    true,
                    Some(verified_ids),
                    CuratorMode::ActiveVerifiedMerge,
                    "E6:active_verified_merge",
                    state.revision,
                );
            }
        }

        // E8: Coverage-backed Completion Gate (defers while E6 Curator is consolidating findings)
        if state.operational_state == CaseOperationalState::Active {
            let swept_oob = self.broker.sweep_expired_async_oob_findings().unwrap_or(0);
            let swept_mc = self.sweep_expired_pending_micro_critics(now_ms());
            if (swept_oob > 0 || swept_mc > 0)
                && let Ok(s) = self.broker.store().read_arc()
            {
                state = s;
            }
        }
        let post_sweep_phase = state.completion_audit().phase;
        let e8_quiescent = matches!(
            post_sweep_phase,
            holmes_kernel::CaseExecutionPhase::NeedsOperatorReview
                | holmes_kernel::CaseExecutionPhase::WaitingAsyncOob
        );
        if !e8_quiescent
            && self.pending_oob_verifications.is_empty()
            && !self.inflight.curator_busy
            && !self.inflight.critic_busy
        {
            let has_pending_wakeup_timer = self.lead_checkpoint_timer.is_some()
                || self.lead_replay_backoff_until.is_some()
                || self.strategist_cooldown_timer.is_some()
                || self.strategist_error_backoff_until.is_some()
                || self.cursors.pending_recon_fanout_due_ms.is_some()
                || !self.cursors.verifier_retry_not_before_ms.is_empty()
                || !self.cursors.spec_repair_backoff_until_ms.is_empty()
                || self.cursors.curator_backoff_until_ms.is_some();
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
                        if self
                            .cursors
                            .last_completion_sweep_epoch
                            .is_some_and(|prev| state.credential_epoch > prev)
                        {
                            self.cursors.completion_sweep_runs = 0;
                        }
                        self.cursors.completion_sweep_runs =
                            self.cursors.completion_sweep_runs.saturating_add(1);
                        self.cursors.last_completion_sweep_epoch = Some(state.credential_epoch);
                        self.cursors.last_completion_sweep_rev = Some(state.revision);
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
                            priority: 195,
                            status: IntentStatus::Open,
                            escalation_tier: 2,
                            system1_origin: Some(
                                holmes_kernel::System1IntentOrigin::CompletionSweep,
                            ),
                            ..Default::default()
                        };
                        if let Ok(st) = self.broker.store().upsert_intent(
                            holmes_kernel::ActorRole::Runtime,
                            "completion-gate",
                            intent,
                        ) {
                            self.cursors.last_completion_sweep_rev = Some(st.revision);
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
                        self.spawn_node(
                            "falsification-critic",
                            InflightTaskTag::Critic,
                            async move {
                                run_falsification_critic_pass(
                                    broker, cfg, usage, cancel_rx, intent_ids,
                                )
                                .await;
                                GraphTaskOutcome::Critic
                            },
                        );
                    }
                    CompletionGateDecision::MarkCompleted { summary_banner } => {
                        if state.is_pure_whitebox()
                            && self.cursors.completion_sweep_runs == 0
                            && state.intents.len() < 16
                        {
                            let cov = self.broker.compute_whitebox_coverage(&state);
                            if (cov.entrypoint_coverage_ratio() < 0.60
                                || cov.sink_coverage_ratio() < 0.80)
                                && let Some(top_repo) = cov.repos.iter().max_by_key(|r| {
                                    (r.high_risk_sinks_total
                                        .saturating_sub(r.high_risk_sinks_inspected))
                                        * 2
                                        + r.entry_points_total
                                            .saturating_sub(r.entry_points_inspected)
                                })
                                && (!top_repo.uninspected_sinks_sample.is_empty()
                                    || !top_repo.uninspected_entrypoints_sample.is_empty())
                            {
                                self.cursors.completion_sweep_runs = 1;
                                self.cursors.last_completion_sweep_epoch =
                                    Some(state.credential_epoch);
                                self.cursors.last_completion_sweep_rev = Some(state.revision);
                                let sinks = top_repo
                                    .uninspected_sinks_sample
                                    .iter()
                                    .take(6)
                                    .map(|f| format!("repo:{}/{f}", top_repo.repo_id))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let entries = top_repo
                                    .uninspected_entrypoints_sample
                                    .iter()
                                    .take(6)
                                    .map(|f| format!("repo:{}/{f}", top_repo.repo_id))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let intent = holmes_kernel::Intent {
                                    id: "int-completion-sweep-wb-1".into(),
                                    title: format!(
                                        "[wb_slice_audit] Final coverage sweep on repo:{}",
                                        top_repo.repo_id
                                    ),
                                    description: format!(
                                        "[Known Facts] White-box coverage before completion: entries={}/{}, high_risk_sinks={}/{}. Uninspected sinks: [{}]. Uninspected entries: [{}]. | \
                                         [Single Mandate] Audit the highest-risk remaining files (up to 8 files) on `repo:{}` for reachable flaws, file confirmed defects via `propose_finding` (`static_code_proof`), and record checked-safe files via `record_dead_end`.",
                                        cov.entry_points_inspected,
                                        cov.entry_points_total,
                                        cov.high_risk_sinks_inspected,
                                        cov.high_risk_sinks_total,
                                        sinks,
                                        entries,
                                        top_repo.repo_id
                                    ),
                                    kind: holmes_kernel::IntentKind::DeepDive,
                                    target: Some(format!("repo:{}", top_repo.repo_id)),
                                    surface_profile: holmes_kernel::SurfaceProfile::WhiteboxCode,
                                    priority: 150,
                                    status: IntentStatus::Open,
                                    system1_origin: Some(
                                        holmes_kernel::System1IntentOrigin::CompletionSweep,
                                    ),
                                    ..Default::default()
                                };
                                if let Ok(st) = self.broker.store().upsert_intent(
                                    holmes_kernel::ActorRole::Runtime,
                                    "completion-gate",
                                    intent,
                                ) {
                                    self.cursors.last_completion_sweep_rev = Some(st.revision);
                                    let _ = self.broker.events().send(
                                        holmes_runtime::RuntimeEvent::CaseUpdated {
                                            case_id: st.case_id.clone(),
                                            revision: st.revision,
                                        },
                                    );
                                }
                                self.flush_cursors_async();
                                return;
                            }
                        }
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
                            taint_carrying: false,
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
                            taint_carrying: false,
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
            // Opt-in only (`BoundaryPolicy.auto_pause_when_operator_blocked == true`, default false):
            // when all active work is idle and pending operator actions are the sole remaining blocker,
            // pause the Case cleanly so the operator can respond before resuming.
            if state.policy.auto_pause_when_operator_blocked
                && self.inflight.all_idle()
                && self.active_opact_verifiers.is_empty()
                && state.open_intents_count() == 0
                && state.pending_operator_actions_count() > 0
                && let Ok(st_paused) = self.broker.store().append_latest(
                    holmes_kernel::ActorRole::Runtime,
                    "reactor",
                    holmes_kernel::Event::CasePaused {
                        reason: "All active work drained while waiting on pending Operator Action Inbox items (auto_pause_when_operator_blocked=true)".into(),
                    },
                )
            {
                let _ = self.broker.events().send(
                    holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: st_paused.case_id.clone(),
                        revision: st_paused.revision,
                    },
                );
                record_system_reply(
                    &self.broker,
                    format!(
                        "⏸ **[等待人工协助 · 已按策略自动暂停]** 当前有 {} 项待人工协助卡片，请前往「治理 → 人工协助」提交后自动验证推进。",
                        st_paused.pending_operator_actions_count()
                    ),
                );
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

    /// `v4.6.8`: Decide whether the next free Worker slot in a Greybox Case should prioritize
    /// `repo:*` source-audit intents (`max(1, target_worker_count / 2)` slots reserved while
    /// whitebox sink or controller coverage is `< 85%` and Operator `focus_targets` does not
    /// exclude repositories).
    fn should_reserve_greybox_whitebox_slot(&self, st: &holmes_kernel::CaseState) -> bool {
        if !st.has_repo_target() || st.is_pure_whitebox() {
            return false;
        }
        if !st.focus_targets.is_empty()
            && !st
                .focus_targets
                .iter()
                .any(|f| f.trim().starts_with("repo:"))
        {
            return false;
        }
        let reserved_slots = (self.target_worker_count / 2).max(1);
        let active_wb_workers = self
            .inflight
            .active_worker_intents
            .values()
            .filter(|iid| {
                st.intents
                    .get(iid.as_str())
                    .and_then(|i| i.target.as_deref())
                    .is_some_and(|t| t.trim().starts_with("repo:"))
            })
            .count();
        if active_wb_workers >= reserved_slots {
            return false;
        }
        let cov = self.broker.compute_whitebox_coverage(st);
        (cov.high_risk_sinks_total > 0 && cov.sink_coverage_ratio() < 0.85)
            || (cov.controllers_total > 0 && cov.controller_coverage_ratio() < 0.85)
    }

    /// `v4.6.8`: Seed ONE deterministic, finite 4-file `ModuleMap` batch
    /// (`int-wb-autobatch-<repo>-<idx>`) when a Greybox Case has ZERO `Open`/`Claimed` `repo:*`
    /// intents yet unread high-risk sinks or controllers remain (`cap <= 32` batches per repo).
    fn maybe_seed_greybox_whitebox_autobatch(&self, st: &holmes_kernel::CaseState) -> bool {
        let has_active_repo_intent = st.intents.values().any(|i| {
            matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                && i.target
                    .as_deref()
                    .is_some_and(|t| t.trim().starts_with("repo:"))
        });
        if has_active_repo_intent {
            return false;
        }
        let cov = self.broker.compute_whitebox_coverage(st);
        // Pick the repo with remaining unread sinks first, then remaining unread controllers.
        let candidate = cov
            .repos
            .iter()
            .filter(|r| {
                !r.uninspected_sinks_sample.is_empty()
                    || !r.uninspected_controllers_sample.is_empty()
            })
            .min_by_key(|r| {
                let sink_gap = r
                    .high_risk_sinks_total
                    .saturating_sub(r.high_risk_sinks_inspected);
                let ctrl_gap = r.controllers_total.saturating_sub(r.controllers_inspected);
                (
                    if sink_gap > 0 { 0usize } else { 1usize },
                    usize::MAX.saturating_sub(sink_gap + ctrl_gap),
                )
            });
        let Some(repo_cov) = candidate else {
            return false;
        };
        let repo_slug: String = repo_cov
            .repo_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .take(28)
            .collect();
        let prefix = format!("int-wb-autobatch-{repo_slug}-");
        let existing_batches = st
            .intents
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .count();
        if existing_batches >= 32 {
            return false;
        }
        let mut batch_files: Vec<String> = Vec::new();
        for f in repo_cov
            .uninspected_sinks_sample
            .iter()
            .chain(repo_cov.uninspected_controllers_sample.iter())
        {
            if !batch_files.contains(f) {
                batch_files.push(f.clone());
                if batch_files.len() >= 4 {
                    break;
                }
            }
        }
        if batch_files.is_empty() {
            return false;
        }
        let batch_idx = existing_batches + 1;
        let intent_id = format!("{prefix}{batch_idx}");
        if st.intents.contains_key(&intent_id) {
            return false;
        }
        let intent = holmes_kernel::Intent {
            id: intent_id,
            title: format!(
                "Whitebox audit batch #{batch_idx} on repo:{} ({} files)",
                repo_cov.repo_id,
                batch_files.len()
            ),
            description: format!(
                "Deterministic greybox whitebox sweep on `repo:{}` (batch #{batch_idx}). Deeply inspect ALL {} files (read full handler bodies, NOT header peeks): [{}]. Check authz/RBAC/tenant scoping (`__construct` middleware + object ownership), SQL/ORM raw queries, file upload/import handling, SSRF/XXE, and Vue/DOM XSS sinks (`v-html`/innerHTML). Immediately file every confirmed code vulnerability via `propose_finding(verification.kind=\"static_code_proof\")` and settle via `complete_intent`.",
                repo_cov.repo_id,
                batch_files.len(),
                batch_files.join(", ")
            ),
            kind: holmes_kernel::IntentKind::ModuleMap,
            affinity: holmes_kernel::IntentAffinity::Stateless,
            target: Some(format!("repo:{}", repo_cov.repo_id)),
            priority: 125,
            status: IntentStatus::Open,
            ..holmes_kernel::Intent::default()
        };
        match self.broker.store().upsert_intent(
            holmes_kernel::ActorRole::Runtime,
            "greybox-wb-autobatch",
            intent,
        ) {
            Ok(updated) => {
                let _ = self
                    .broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: updated.case_id.clone(),
                        revision: updated.revision,
                    });
                true
            }
            Err(_) => false,
        }
    }
}

pub(crate) fn reap_expired_orphan_claimed_leases(
    broker: &holmes_runtime::RuntimeBroker,
    inflight: &TopologyInflight,
    cur_now_ms: u64,
) -> usize {
    let Ok(state) = broker.store().read_arc() else {
        return 0;
    };
    if state.operational_state != CaseOperationalState::Active {
        return 0;
    }
    let orphans: Vec<holmes_kernel::Intent> = state
        .intents
        .values()
        .filter(|intent| {
            intent.status == IntentStatus::Claimed
                && intent
                    .lease_expires_at_ms
                    .is_some_and(|exp| exp <= cur_now_ms)
                && !inflight
                    .active_worker_intents
                    .values()
                    .any(|iid| iid == &intent.id)
                && intent
                    .claimed_by
                    .as_deref()
                    .is_none_or(|w| !inflight.busy_workers.contains(w))
        })
        .cloned()
        .collect();
    let mut reaped = 0usize;
    let mut last_st = None;
    for intent in orphans {
        let mut reclaimed = intent.clone();
        reclaimed.claimed_by = None;
        reclaimed.lease_expires_at_ms = None;
        reclaimed.attempt_count = intent.attempt_count.saturating_add(1);
        if reclaimed.attempt_count >= 4 {
            reclaimed.status = IntentStatus::Exhausted;
            reclaimed.outcome_summary = Some(format!(
                "[LEASE REAPER] Orphan Claimed lease expired after {} attempts without active worker; marked Exhausted.",
                reclaimed.attempt_count
            ));
        } else {
            reclaimed.status = IntentStatus::Open;
        }
        if let Ok(st) = broker.store().upsert_intent(
            holmes_kernel::ActorRole::Runtime,
            "lease-reaper",
            reclaimed,
        ) {
            reaped += 1;
            last_st = Some(st);
        }
    }
    if let Some(st) = last_st {
        let _ = broker
            .events()
            .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
    }
    reaped
}

impl GraphReactor {
    pub fn sweep_expired_pending_micro_critics(&self, cur_now_ms: u64) -> usize {
        sweep_expired_pending_micro_critics_for_broker(&self.broker, cur_now_ms)
    }
}

pub fn sweep_expired_pending_micro_critics_for_broker(
    broker: &holmes_runtime::RuntimeBroker,
    cur_now_ms: u64,
) -> usize {
    let Ok(state) = broker.store().read_arc() else {
        return 0;
    };
    let expired_ids: Vec<String> = state
        .pending_micro_critics
        .values()
        .filter(|mc| {
            mc.status == holmes_kernel::MicroCriticStatus::Pending
                && mc.deadline_at_ms <= cur_now_ms
        })
        .map(|mc| mc.id.clone())
        .collect();
    if expired_ids.is_empty() {
        return 0;
    }
    let mut swept = 0usize;
    let mut last_st = None;
    for mcid in expired_ids {
        let Ok(live) = broker.store().read_arc() else {
            break;
        };
        let Some(cur) = live.pending_micro_critics.get(&mcid) else {
            continue;
        };
        if cur.status != holmes_kernel::MicroCriticStatus::Pending
            || cur.deadline_at_ms > cur_now_ms
        {
            continue;
        }
        let mut patched = cur.clone();
        if !patched.browser_slot_released
            && !patched.worker_id.trim().is_empty()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let b = broker.clone();
            let wid = patched.worker_id.clone();
            rt.spawn(async move {
                b.browser_manager().close_actor_slots(&wid).await;
            });
        }
        patched.browser_slot_released = true;
        patched.consecutive_failure_count = cur.consecutive_failure_count.saturating_add(1);
        patched.status =
            if cur.consecutive_failure_count >= 2 || patched.consecutive_failure_count >= 2 {
                holmes_kernel::MicroCriticStatus::NeedsOperatorReview
            } else {
                holmes_kernel::MicroCriticStatus::TimedOut
            };
        patched.resolution_note = Some(format!(
            "PendingMicroCritic deadline ({} ms) expired at {} ms (consecutive_failure_count={})",
            cur.deadline_at_ms, cur_now_ms, patched.consecutive_failure_count
        ));
        if let Ok(st) = broker.store().upsert_pending_micro_critic(
            holmes_kernel::ActorRole::Runtime,
            "e2.5-timeout-sweeper",
            patched,
        ) {
            swept += 1;
            last_st = Some(st);
        }
    }
    if let Some(st) = last_st {
        let _ = broker
            .events()
            .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
    }
    swept
}
