use super::{CuratorMode, GraphReactor, GraphTaskOutcome, NodeCompletion};
use crate::graph::cursors::compute_lead_signatures;
use crate::graph::nodes::{RESUME_SIGNAL_TOKEN, record_system_reply};
use crate::graph::triggers::{
    TriageSynthesisPlan, max_case_finding_or_instance_rev, plan_post_worker_anomaly_triage,
};
use holmes_kernel::IntentStatus;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

impl GraphReactor {
    pub(super) fn apply_triage_plan(&self, plan: TriageSynthesisPlan) {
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

    pub(super) fn run_post_worker_zero_token_triage(
        &self,
        intent_id: &str,
        _intent_kind: holmes_kernel::IntentKind,
    ) {
        let _ = self.broker.apply_session_wire_footprint(
            holmes_kernel::ActorRole::Runtime,
            "wire-footprint",
            intent_id,
        );
        // Prevent recursive `int-strike-* -> int-strike-*` chains while allowing `ModuleMap`,
        // `Explore`, `Chain`, and Lead/Strategist-authored `DeepStrike` intents to promote
        // unresolved `anomaly_leads` and backend `error_oracles` (`v4.1.1`).
        if intent_id.starts_with("int-strike-") {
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

    pub(super) async fn handle_task_completed(&mut self, outcome: GraphTaskOutcome) {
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
                self.inflight.active_worker_intents.remove(&out.worker_id);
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
                if let Ok(st) = self.broker.store().read_arc() {
                    let should_schedule_retry = if let Some((fid, iid)) = key.split_once('#') {
                        st.findings.get(fid).is_some_and(|f| {
                            f.instances_needing_verification()
                                .into_iter()
                                .find(|(id, _)| id == iid)
                                .is_some_and(|(_, sh)| {
                                    f.instances
                                        .iter()
                                        .find(|inst| inst.id == iid)
                                        .is_some_and(|inst| {
                                            crate::graph::triggers::inconclusive_receipt_count_for_spec(
                                                &inst.verifications,
                                                &sh,
                                            ) == 1
                                        })
                                })
                        })
                    } else {
                        st.findings.get(&key).is_some_and(|f| {
                            f.needs_verification_for_current_spec().is_some_and(|sh| {
                                crate::graph::triggers::inconclusive_receipt_count_for_spec(
                                    &f.verifications,
                                    &sh,
                                ) == 1
                            })
                        })
                    };
                    if should_schedule_retry {
                        let due_ms = crate::graph::nodes::now_ms().saturating_add(
                            crate::graph::triggers::VERIFIER_INCONCLUSIVE_RETRY_BACKOFF_MS,
                        );
                        self.cursors
                            .verifier_retry_not_before_ms
                            .insert(key.clone(), due_ms);
                        self.mark_cursors_dirty();
                        let broker_wake = self.broker.clone();
                        let cancel_wake = self.cancel_rx.clone();
                        let case_id = st.case_id.clone();
                        let rev = st.revision;
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(
                                crate::graph::triggers::VERIFIER_INCONCLUSIVE_RETRY_BACKOFF_MS,
                            ))
                            .await;
                            if !*cancel_wake.borrow() {
                                let _ = broker_wake.events().send(
                                    holmes_runtime::RuntimeEvent::CaseUpdated {
                                        case_id,
                                        revision: rev,
                                    },
                                );
                            }
                        });
                    }
                }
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
}
