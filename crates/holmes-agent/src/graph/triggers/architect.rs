use super::worker_claim::has_starved_claimable_intent;
use super::{ArchitectMilestone, StrategistDecision, TopologyInflight};
use crate::context::{
    active_primitive_count, operator_chat_cursor, strategist_cognitive_signature,
};
use crate::graph::cursors::GraphCursors;
use holmes_kernel::{
    CaseOperationalState, CaseState, FindingStatus, GapStatus, GoalStatus, Intent, IntentKind,
    IntentStatus, SeverityCandidate,
};
use std::time::Duration;

/// Pure gating helper for Strategist queue backpressure & StallGuard quiescence (`#91` Item 7).
pub fn should_suppress_strategist_wakeup(
    state: &CaseState,
    stall_guard_enabled: bool,
    seen_operator_msg_count: usize,
    last_goal_scheduled_rev: u64,
    last_prim_count: usize,
) -> bool {
    let worker_cap = state.policy.max_concurrent_workers.clamp(1, 16);
    let open_ready_count = state
        .intents
        .values()
        .filter(|i| state.is_intent_claimable_open(i))
        .count();
    let new_prim_hit = active_primitive_count(state) > last_prim_count;
    let new_op_directive = operator_chat_cursor(state) > seen_operator_msg_count;
    let has_unscheduled_goal = state.goals.values().any(|g| {
        matches!(g.status, GoalStatus::Open | GoalStatus::InProgress)
            && (g.updated_at_revision > last_goal_scheduled_rev || open_ready_count == 0)
            && !state.intents.values().any(|i| {
                matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                    && (i.goal_id.as_deref() == Some(g.id.as_str())
                        || i.description.contains(&g.id)
                        || i.title.contains(&g.id))
            })
    });
    let starved_backlog = has_starved_claimable_intent(state, holmes_kernel::unix_millis());
    if (open_ready_count >= (worker_cap as usize).saturating_mul(2) || starved_backlog)
        && !has_unscheduled_goal
        && !new_prim_hit
        && !new_op_directive
    {
        return true;
    }
    if stall_guard_enabled
        && state
            .intents
            .values()
            .any(crate::stall_guard::is_guard_parked)
        && !new_op_directive
    {
        return true;
    }
    false
}

/// True when at least one non-rejected `Medium`/`High`/`Critical` Finding or at least one
/// active verified `Primitive` exists on the Case blackboard (`#104`).
pub fn has_actionable_breakthrough(state: &CaseState) -> bool {
    state.findings.values().any(|f| {
        f.status != FindingStatus::Rejected
            && matches!(
                f.severity_candidate,
                SeverityCandidate::Critical | SeverityCandidate::High | SeverityCandidate::Medium
            )
    }) || state
        .primitives
        .values()
        .any(|p| !p.invalidated && p.verified)
}

/// True when all active exploration/seed intents have finished (`active_or_claimed == 0`),
/// no actionable breakthrough (`Medium+` Finding or verified `Primitive`) exists yet, no intents
/// are guard-parked, and the Case has not yet used its once-per-cycle `E5-Meta` Metacognitive
/// Breakthrough Pivot (`#102`, `#104`).
pub fn is_information_scarcity_pivot_ready(state: &CaseState, cursors: &GraphCursors) -> bool {
    if state.operational_state != CaseOperationalState::Active
        || cursors.metacognitive_pivot_used_in_cycle
        || has_actionable_breakthrough(state)
        || state.intents.is_empty()
        || state
            .intents
            .values()
            .any(crate::stall_guard::is_guard_parked)
    {
        return false;
    }
    let active_or_claimed = state
        .intents
        .values()
        .filter(|i| matches!(i.status, IntentStatus::Open | IntentStatus::Claimed))
        .count();
    let any_settled = state
        .intents
        .values()
        .any(|i| matches!(i.status, IntentStatus::Completed | IntentStatus::Exhausted));
    active_or_claimed == 0 && any_settled
}

/// True when `intent` is an initial Phase-1 reconnaissance intent (`int-seed-recon-*` or
/// `IntentKind::Explore` in `TacticalPhase::Phase1ReconAndKeyUnlock`).
pub fn is_initial_phase1_recon_intent(intent: &Intent) -> bool {
    intent.id.starts_with("int-seed-recon-")
        || (intent.kind == IntentKind::Explore
            && intent.tactical_phase == holmes_kernel::TacticalPhase::Phase1ReconAndKeyUnlock)
}

/// True when a Phase-1 reconnaissance intent has transitioned out of `Open | Claimed` into
/// `Completed` OR settled with a structured `settlement_verdict`.
pub fn is_recon_intent_settled(intent: &Intent) -> bool {
    !matches!(
        intent.status,
        IntentStatus::Open | IntentStatus::Claimed | IntentStatus::HoldDeferred
    ) && (intent.status == IntentStatus::Completed || intent.settlement_verdict.is_some())
}

/// Deadlock-free `E5:recon_fanout` detector (`v4.1` Wave 4):
/// Returns `(newly_settled_recon_ids, should_schedule_fanout)` whenever ANY initial Phase-1 recon
/// intent transitions to `Completed` OR settles with `settlement_verdict.is_some()`, OR when
/// `!cursors.first_recon_fanout_done` and `state.endpoints.len() >= 4` with zero active/open
/// `int-seed-recon-*` intents remaining.
pub fn collect_recon_fanout_triggers(
    state: &CaseState,
    cursors: &GraphCursors,
) -> (Vec<String>, bool) {
    let mut newly_settled = Vec::new();
    for i in state.intents.values() {
        if is_initial_phase1_recon_intent(i)
            && is_recon_intent_settled(i)
            && !cursors.recon_seen_completed_ids.contains(&i.id)
        {
            newly_settled.push(i.id.clone());
        }
    }
    let has_open_or_claimed_seed_recon = state.intents.values().any(|i| {
        i.id.starts_with("int-seed-recon-")
            && matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
    });
    let fallback_surface_ready = !cursors.first_recon_fanout_done
        && cursors.pending_recon_fanout_due_ms.is_none()
        && state.endpoints.len() >= 4
        && !has_open_or_claimed_seed_recon;
    let should_schedule = !newly_settled.is_empty() || fallback_surface_ready;
    (newly_settled, should_schedule)
}

/// Count settled (non-`Open`, non-`Claimed`) `IntentKind::ModuleMap` intents in `state`.
pub fn settled_module_map_count(state: &CaseState) -> usize {
    state
        .intents
        .values()
        .filter(|i| {
            i.kind == IntentKind::ModuleMap
                && !matches!(
                    i.status,
                    IntentStatus::Open | IntentStatus::Claimed | IntentStatus::HoldDeferred
                )
        })
        .count()
}

/// Milestone 2 (`E5:capability_or_internal_asset_unlock`): true when `state.credential_epoch`
/// advanced past `cursors.last_architect_credential_epoch` OR `fixture_bag.internal_target_candidates`
/// grew past `cursors.last_architect_internal_candidates_count`.
pub fn is_architect_capability_unlock_ready(state: &CaseState, cursors: &GraphCursors) -> bool {
    if state.operational_state != CaseOperationalState::Active {
        return false;
    }
    state.credential_epoch > cursors.last_architect_credential_epoch
        || state.fixture_bag.internal_target_candidates.len()
            > cursors.last_architect_internal_candidates_count
}

/// Milestone 3 (`E5:module_batch_drained`): true when all Stage-1 `IntentKind::ModuleMap`
/// intents have finished (`0` `Open`/`Claimed` `ModuleMap` remaining) and at least one new
/// `ModuleMap` batch settled since `cursors.last_module_batch_drained_count`.
pub fn is_architect_module_batch_drained(state: &CaseState, cursors: &GraphCursors) -> bool {
    if state.operational_state != CaseOperationalState::Active {
        return false;
    }
    let any_open_or_claimed_module_map = state.intents.values().any(|i| {
        i.kind == IntentKind::ModuleMap
            && matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
    });
    if any_open_or_claimed_module_map {
        return false;
    }
    settled_module_map_count(state) > cursors.last_module_batch_drained_count
}

/// Determine which of the 3 `Semantic Architect` milestones (if any) is currently ready to fire.
pub fn detect_active_architect_milestone(
    state: &CaseState,
    cursors: &GraphCursors,
    now_ms: u64,
) -> Option<ArchitectMilestone> {
    if cursors
        .pending_recon_fanout_due_ms
        .is_some_and(|due| now_ms >= due)
    {
        return Some(ArchitectMilestone::ReconFanout);
    }
    if !cursors.first_recon_fanout_done
        && cursors.pending_recon_fanout_due_ms.is_none()
        && collect_recon_fanout_triggers(state, cursors).1
    {
        return Some(ArchitectMilestone::ReconFanout);
    }
    if is_architect_capability_unlock_ready(state, cursors) {
        return Some(ArchitectMilestone::CapabilityOrInternalAssetUnlock);
    }
    if is_architect_module_batch_drained(state, cursors) {
        return Some(ArchitectMilestone::ModuleBatchDrained);
    }
    None
}

/// `E5 (StrategistSchedule)`: pure 3-milestone Semantic Architect + cognitive-signature +
/// backpressure + exact cooldown scheduler.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_e5_strategist_schedule(
    state: &CaseState,
    enable_strategist: bool,
    stall_guard_enabled: bool,
    cadence_revisions: u64,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    cur_recon_len: usize,
    elapsed_since_last_run: Duration,
    now_ms: u64,
) -> Option<StrategistDecision> {
    if !enable_strategist
        || inflight.strategist_busy
        || inflight.lead_busy
        || state.operational_state != CaseOperationalState::Active
    {
        return None;
    }
    if let Some(due_ms) = cursors.pending_recon_fanout_due_ms {
        if now_ms >= due_ms {
            return Some(StrategistDecision::FireNow);
        }
        return Some(StrategistDecision::WaitCooldown(Duration::from_millis(
            (due_ms - now_ms).max(10),
        )));
    }
    if (!cursors.first_recon_fanout_done && collect_recon_fanout_triggers(state, cursors).1)
        || is_architect_capability_unlock_ready(state, cursors)
        || is_architect_module_batch_drained(state, cursors)
        || is_information_scarcity_pivot_ready(state, cursors)
    {
        return Some(StrategistDecision::FireNow);
    }
    let cur_cog_sig = strategist_cognitive_signature(state);
    if cur_cog_sig == cursors.strategist_cog_sig && cur_recon_len == cursors.strategist_recon_len {
        return (state.revision > cursors.strategist_last_rev)
            .then_some(StrategistDecision::IdleAdvanceRev(state.revision));
    }

    let cur_active_prims = active_primitive_count(state);
    let graph_non_trivial = cur_recon_len > 0
        || cur_active_prims > 0
        || !state.gaps.is_empty()
        || !state.discovered_assets.is_empty()
        || !state.dead_ends.is_empty()
        || !state.notes.is_empty()
        || !state.product_models.is_empty()
        || !state.invariants.is_empty()
        || !state.hypotheses.is_empty()
        || state.intents.len() > 1
        || state.intents.values().any(|i| {
            matches!(
                i.status,
                IntentStatus::Completed | IntentStatus::Parked | IntentStatus::Exhausted
            )
        });
    if !graph_non_trivial {
        return None;
    }

    if should_suppress_strategist_wakeup(
        state,
        stall_guard_enabled,
        cursors.strategist_seen_op_msgs,
        cursors.strategist_last_goal_rev,
        cursors.strategist_last_prim_count,
    ) {
        return Some(StrategistDecision::IdleAdvanceRev(state.revision));
    }

    let cadence = cadence_revisions.max(1);
    let cur_op_cursor = operator_chat_cursor(state);
    let new_op_directive = cur_op_cursor > cursors.strategist_seen_op_msgs;
    let cadence_rev_ready = state.revision >= cursors.strategist_last_rev.saturating_add(cadence);
    let cadence_cooldown = if new_op_directive {
        Duration::ZERO
    } else {
        Duration::from_secs(30)
    };
    let cadence_hit = cadence_rev_ready && elapsed_since_last_run >= cadence_cooldown;

    let new_prim_hit = cur_active_prims > cursors.strategist_last_prim_count;
    let ready_count = state
        .next_claimable_intents("strategist-probe", now_ms, 1)
        .len();
    let active_or_claimed = state
        .intents
        .values()
        .filter(|i| {
            i.status == IntentStatus::Claimed
                || (i.status == IntentStatus::Open && !state.is_intent_out_of_focus(i))
        })
        .count();
    let has_exhausted_or_unmet_goals = state
        .intents
        .values()
        .any(|i| i.status == IntentStatus::Exhausted && !state.is_intent_out_of_focus(i))
        || state
            .goals
            .values()
            .any(|g| !matches!(g.status, GoalStatus::Completed | GoalStatus::Abandoned));
    let has_unresolved_graph = state.intents.values().any(|i| {
        !state.is_intent_out_of_focus(i)
            && (i.status == IntentStatus::Parked
                || (i.status == IntentStatus::Open && !state.is_intent_dag_ready(i)))
    }) || state.gaps.values().any(|g| g.status == GapStatus::Open);
    let min_reactive_cooldown = if new_op_directive {
        Duration::from_secs(1)
    } else if active_or_claimed == 0 {
        Duration::from_secs(8)
    } else {
        Duration::from_secs(30)
    };
    let reactive_cond = state.revision > cursors.strategist_last_rev
        && (new_op_directive
            || new_prim_hit
            || (ready_count == 0 && has_unresolved_graph)
            || (active_or_claimed == 0 && has_exhausted_or_unmet_goals));
    let reactive_wakeup = reactive_cond && elapsed_since_last_run >= min_reactive_cooldown;

    if cadence_hit || reactive_wakeup {
        return Some(StrategistDecision::FireNow);
    }

    let mut wait: Option<Duration> = None;
    if cadence_rev_ready && elapsed_since_last_run < cadence_cooldown {
        wait = Some(cadence_cooldown - elapsed_since_last_run);
    }
    if reactive_cond && elapsed_since_last_run < min_reactive_cooldown {
        let rem = min_reactive_cooldown - elapsed_since_last_run;
        wait = Some(wait.map_or(rem, |w| w.min(rem)));
    }
    wait.map(|w| StrategistDecision::WaitCooldown(w.max(Duration::from_millis(10))))
}

/// True when `event` represents a semantic estate-graph mutation worthy of triggering an `E7`
/// projection pass (skipping pure notes, lease claims/heartbeats, raw artifact blobs, and chat).
pub fn is_semantic_estate_event(event: &holmes_kernel::Event) -> bool {
    use holmes_kernel::Event;
    match event {
        Event::CaseOpened { .. }
        | Event::ProgramLinked { .. }
        | Event::TargetsUpdated { .. }
        | Event::AssetDiscovered { .. }
        | Event::AssetDecisionRecorded { approve: true, .. }
        | Event::EndpointsObserved { .. }
        | Event::PrimitiveRecorded { .. }
        | Event::PrimitiveInvalidated { .. }
        | Event::FindingProposed { .. }
        | Event::FindingVerified { .. }
        | Event::FindingCurated { .. }
        | Event::FindingSigned { .. }
        | Event::FindingInstanceAppended { .. }
        | Event::FindingInstanceVerified { .. }
        | Event::FindingSeverityEscalated { .. }
        | Event::FindingInstanceDetached { .. }
        | Event::BlockedEdgeUpserted { .. }
        | Event::DomainFixturesUpdated { .. }
        | Event::DeadEndRecorded { .. }
        | Event::ProductModelUpserted { .. }
        | Event::InvariantUpserted { .. } => true,
        Event::ExecutionRecorded { record } => record.endpoint.is_some(),
        Event::IntentUpserted { intent } => is_recon_intent_settled(intent),
        _ => false,
    }
}

/// True when `entries` since `cursors.last_estate_projected_rev` contain at least one semantic
/// estate mutation (`is_semantic_estate_event`).
pub fn has_semantic_estate_delta(entries: &[holmes_kernel::LedgerEntry]) -> bool {
    entries.iter().any(|e| is_semantic_estate_event(&e.event))
}

/// `E7 (EstateDeltaProject)`: pure sidecar projection trigger when an `EstateGraphStore`
/// is attached, the Case has a non-empty `program_id`, and `state.revision > cursors.last_estate_projected_rev`.
pub fn evaluate_e7_estate_delta_project(
    state: &CaseState,
    cursors: &GraphCursors,
    estate_attached: bool,
    estate_busy: bool,
) -> Option<(String, u64)> {
    if !estate_attached || estate_busy || state.operational_state == CaseOperationalState::Stopped {
        return None;
    }
    let prog_id = state.program_id.as_ref().filter(|s| !s.trim().is_empty())?;
    (state.revision > cursors.last_estate_projected_rev).then(|| (prog_id.clone(), state.revision))
}

pub use evaluate_e5_strategist_schedule as evaluate_e5_strategist_wakeup;
