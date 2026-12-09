use super::critic::run_falsification_critic_pass;
use super::{CuratorBusyFlagGuard, CuratorMode, GraphReactor, GraphTaskOutcome, NodeCompletion};
use crate::context::{operator_chat_cursor, strategist_cognitive_signature};
use crate::graph::nodes::{
    RESUME_SIGNAL_TOKEN, abort_claimed_curator_job, ensure_directed_origin_baseline_intents,
    ensure_origin_baseline_intents, execute_lead_invocation,
    execute_strategist_milestone_invocation, execute_verifier_node, execute_worker_attempt, now_ms,
    record_system_reply, run_curator_pass_scoped, try_claim_curator_job,
};
use crate::graph::triggers::{
    ArchitectMilestone, CompletionGateDecision, ESTATE_PROJECTION_DEBOUNCE, LeadWakeupDecision,
    StrategistDecision, TopologyInflight, collect_recon_fanout_triggers,
    detect_active_architect_milestone, evaluate_e0_origin_baseline_seed_with_options,
    evaluate_e1_lead_checkpoint_wakeup, evaluate_e2_worker_intent_claim,
    evaluate_e3_pending_verification, evaluate_e4_urgent_micro_curator,
    evaluate_e5_strategist_schedule, evaluate_e6_drain_auto_curator,
    evaluate_e7_estate_delta_project, evaluate_e8_completion_gate_with_options,
    has_semantic_estate_delta, is_information_scarcity_pivot_ready,
    plan_post_worker_anomaly_triage,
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
        self.spawn_node(&node_label, async move {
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

    pub(super) fn evaluate_and_dispatch(&mut self) {
        if *self.cancel_rx.borrow() {
            return;
        }
        let Ok(mut state) = self.broker.store().read_arc() else {
            return;
        };
        if state.operational_state == CaseOperationalState::Active {
            let cur_now_ms = now_ms();
            if reap_expired_orphan_claimed_leases(&self.broker, &self.inflight, cur_now_ms) > 0
                && let Ok(s) = self.broker.store().read_arc()
            {
                state = s;
            }
            if state.completion_audit().phase
                != holmes_kernel::CaseExecutionPhase::NeedsOperatorReview
            {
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

        let is_quiescent_operator_review = state.completion_audit().phase
            == holmes_kernel::CaseExecutionPhase::NeedsOperatorReview;

        // E2: Idle Swarm Worker intent claims (plus decoupled pre-trip E5-Meta stall-streak pivot)
        if !is_quiescent_operator_review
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

        // E4: Urgent Micro-Curator (fires immediately even while workers are busy)
        if !is_quiescent_operator_review
            && let Some(plan) = evaluate_e4_urgent_micro_curator(
                &state,
                self.config.ablation.auto_curator,
                &self.inflight,
                &self.cursors,
            )
            && try_claim_curator_job(
                &state.case_id,
                "事件驱动 Micro-Curator 已激活（实时修补 NeedsRepair 复现规约 / 同源候选归并）…",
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
        } else if !is_quiescent_operator_review && self.lead_session.is_some() {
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
        } else if is_quiescent_operator_review {
            self.lead_checkpoint_timer = None;
            self.strategist_cooldown_timer = None;
        }

        // Coalesced 500ms E5 Semantic Architect wakeup on initial Phase-1 recon settlement
        if !is_quiescent_operator_review && self.config.enable_strategist {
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
        if !is_quiescent_operator_review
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

        // E6: Queue-drain Auto-Curator (requires ALL actors idle and no pending verifier retry backoff)
        if !is_quiescent_operator_review
            && self.cursors.verifier_retry_not_before_ms.is_empty()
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
        if !is_quiescent_operator_review
            && !self.inflight.curator_busy
            && !self.inflight.critic_busy
        {
            let has_pending_wakeup_timer = self.lead_checkpoint_timer.is_some()
                || self.strategist_cooldown_timer.is_some()
                || self.strategist_error_backoff_until.is_some()
                || self.cursors.pending_recon_fanout_due_ms.is_some()
                || !self.cursors.verifier_retry_not_before_ms.is_empty();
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
