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

/// Unified pre-generation capacity snapshot (`v4.4` `A2`): single source of truth shared across
/// `should_suppress_strategist_wakeup`, `StrategistNode` commit nudges, and pre-generation
/// `upsert_intent` -> `govern_existing_intent` tool-schema gating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlannerCapacitySnapshot {
    pub worker_cap: usize,
    pub open_ready_count: usize,
    pub target_queue_ceiling: usize,
    pub starved_backlog: bool,
    pub remaining_new_intent_slots: usize,
}

pub fn compute_planner_capacity_snapshot(state: &CaseState) -> PlannerCapacitySnapshot {
    let worker_cap = state.policy.max_concurrent_workers.clamp(1, 16) as usize;
    let open_ready_count = state
        .intents
        .values()
        .filter(|i| state.is_intent_claimable_open(i))
        .count();
    let target_queue_ceiling = worker_cap.saturating_mul(2);
    let starved_backlog = has_starved_claimable_intent(state, holmes_kernel::unix_millis());
    let remaining_new_intent_slots = if starved_backlog {
        0
    } else {
        target_queue_ceiling.saturating_sub(open_ready_count)
    };
    PlannerCapacitySnapshot {
        worker_cap,
        open_ready_count,
        target_queue_ceiling,
        starved_backlog,
        remaining_new_intent_slots,
    }
}

/// Pure gating helper for Strategist queue backpressure & StallGuard quiescence (`#91` Item 7 / `v4.4` `A2`).
pub fn should_suppress_strategist_wakeup(
    state: &CaseState,
    stall_guard_enabled: bool,
    seen_operator_msg_count: usize,
    last_goal_scheduled_rev: u64,
    last_prim_count: usize,
) -> bool {
    let cap = compute_planner_capacity_snapshot(state);
    let open_ready_count = cap.open_ready_count;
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
    if (cap.starved_backlog || (cap.remaining_new_intent_slots == 0 && !has_unscheduled_goal))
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

/// Maximum wall-clock time (`10 min`) an unclaimed `Open` Band-2 recon or `ModuleMap` intent
/// blocks `ArchitectMilestone` 2/3 before failing open (`v4.3` §2.2, closing `M5`).
pub const MAX_BAND2_RECON_UNCLAIMED_WAIT_MS: u64 = 600_000;

/// True when an in-focus Band-2 (`Tier0SeedRecon | EpochSurfaceRecon`) intent is actively claimed
/// (with valid lease) or claimable `Open` within `MAX_BAND2_RECON_UNCLAIMED_WAIT_MS`.
pub fn has_active_band2_recon_barrier(state: &CaseState, now_ms: u64) -> bool {
    state.intents.values().any(|i| {
        if state.is_intent_out_of_focus(i)
            || i.created_by_role != Some(holmes_kernel::ActorRole::Runtime)
            || !matches!(
                i.system1_origin,
                Some(
                    holmes_kernel::System1IntentOrigin::Tier0SeedRecon
                        | holmes_kernel::System1IntentOrigin::EpochSurfaceRecon
                )
            )
        {
            return false;
        }
        match i.status {
            IntentStatus::Claimed => i.lease_expires_at_ms.is_none_or(|exp| exp > now_ms),
            IntentStatus::Open => {
                state.is_intent_claimable_open(i)
                    && state.intent_wait_age_ms(i, now_ms) < MAX_BAND2_RECON_UNCLAIMED_WAIT_MS
            }
            _ => false,
        }
    })
}

/// Milestone 2 (`E5:capability_or_internal_asset_unlock`): true when `state.credential_epoch`
/// advanced past `cursors.last_architect_credential_epoch` OR `fixture_bag.internal_target_candidates`
/// grew past `cursors.last_architect_internal_candidates_count`, AND no Band-2 surface recon
/// barrier is currently in flight.
pub fn is_architect_capability_unlock_ready(state: &CaseState, cursors: &GraphCursors) -> bool {
    is_architect_capability_unlock_ready_at(
        state,
        cursors,
        state.active_clock.last_event_timestamp_ms,
    )
}

pub fn is_architect_capability_unlock_ready_at(
    state: &CaseState,
    cursors: &GraphCursors,
    now_ms: u64,
) -> bool {
    if state.operational_state != CaseOperationalState::Active {
        return false;
    }
    let has_unlock_delta = state.credential_epoch > cursors.last_architect_credential_epoch
        || state.fixture_bag.internal_target_candidates.len()
            > cursors.last_architect_internal_candidates_count;
    if !has_unlock_delta {
        return false;
    }
    !has_active_band2_recon_barrier(state, now_ms)
}

/// Milestone 3 (`E5:module_batch_drained`): true when all active in-focus Stage-1 `IntentKind::ModuleMap`
/// intents have finished (`0` claimable/claimed `ModuleMap` remaining within timeout) and at least one new
/// `ModuleMap` batch settled since `cursors.last_module_batch_drained_count`.
pub fn is_architect_module_batch_drained(state: &CaseState, cursors: &GraphCursors) -> bool {
    is_architect_module_batch_drained_at(state, cursors, state.active_clock.last_event_timestamp_ms)
}

pub fn is_architect_module_batch_drained_at(
    state: &CaseState,
    cursors: &GraphCursors,
    now_ms: u64,
) -> bool {
    if state.operational_state != CaseOperationalState::Active {
        return false;
    }
    let any_open_or_claimed_module_map = state.intents.values().any(|i| {
        if i.kind != IntentKind::ModuleMap || state.is_intent_out_of_focus(i) {
            return false;
        }
        match i.status {
            IntentStatus::Claimed => i.lease_expires_at_ms.is_none_or(|exp| exp > now_ms),
            IntentStatus::Open => {
                state.is_intent_claimable_open(i)
                    && state.intent_wait_age_ms(i, now_ms) < MAX_BAND2_RECON_UNCLAIMED_WAIT_MS
            }
            _ => false,
        }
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
    if is_architect_capability_unlock_ready_at(state, cursors, now_ms) {
        return Some(ArchitectMilestone::CapabilityOrInternalAssetUnlock);
    }
    if is_architect_module_batch_drained_at(state, cursors, now_ms) {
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
    let starved_now = has_starved_claimable_intent(state, now_ms);
    if (!cursors.first_recon_fanout_done && collect_recon_fanout_triggers(state, cursors).1)
        || is_architect_capability_unlock_ready_at(state, cursors, now_ms)
        || (!starved_now && is_architect_module_batch_drained_at(state, cursors, now_ms))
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
        | Event::InvariantUpserted { .. }
        | Event::WorkflowStateGraphUpserted { .. }
        | Event::CapabilityContractBound { .. }
        | Event::PrerequisiteSetBound { .. }
        | Event::CrossOriginTrustEdgeUpserted { .. } => true,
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

/// True when `event` mutates any entity indexed by per-Case `ProjectionSqliteIndex` (`G-02`).
pub fn is_projection_sqlite_event(event: &holmes_kernel::Event) -> bool {
    use holmes_kernel::Event;
    is_semantic_estate_event(event)
        || matches!(
            event,
            Event::AttemptStarted { .. }
                | Event::AttemptFinished { .. }
                | Event::AttemptSettlementCommitted { .. }
                | Event::EvidenceLinked { .. }
                | Event::HypothesisUpserted { .. }
                | Event::ExecutionRecorded { .. }
        )
}

/// True when `entries` contain at least one mutation relevant to `ProjectionSqliteIndex` (`G-02`).
pub fn has_projection_sqlite_delta(entries: &[holmes_kernel::LedgerEntry]) -> bool {
    entries.iter().any(|e| is_projection_sqlite_event(&e.event))
}

/// `E7 (EstateDeltaProject)`: pure sidecar projection trigger when an `EstateGraphStore`
/// is attached, the Case has a non-empty `program_id`, and `state.revision > cursors.last_estate_projected_rev`.
pub fn evaluate_e7_estate_delta_project(
    state: &CaseState,
    cursors: &GraphCursors,
    estate_attached: bool,
    estate_busy: bool,
) -> Option<(String, u64)> {
    if !estate_attached
        || estate_busy
        || state.operational_state == CaseOperationalState::Stopped
        || state.policy.isolate_case_scope
    {
        return None;
    }
    let prog_id = state.program_id.as_ref().filter(|s| !s.trim().is_empty())?;
    if holmes_kernel::is_dedicated_isolated_program_prefix(prog_id) {
        return None;
    }
    (state.revision > cursors.last_estate_projected_rev).then(|| (prog_id.clone(), state.revision))
}

/// Always-on `E7` projection trigger (`G-02`): fires for **every** non-stopped Case whenever
/// `state.revision > cursors.last_estate_projected_rev` so `projection_index.sqlite` stays
/// incrementally synchronized even on isolated/unlinked Cases, while returning `Some(prog_id)`
/// for `EstateGraphStore` strictly when `evaluate_e7_estate_delta_project` allows cross-case sync.
pub fn evaluate_e7_projection_delta_sync(
    state: &CaseState,
    cursors: &GraphCursors,
    estate_attached: bool,
    estate_busy: bool,
) -> Option<(Option<String>, u64)> {
    if estate_busy
        || state.operational_state == CaseOperationalState::Stopped
        || state.revision <= cursors.last_estate_projected_rev
    {
        return None;
    }
    let estate_prog =
        evaluate_e7_estate_delta_project(state, cursors, estate_attached, estate_busy)
            .map(|(prog_id, _)| prog_id);
    Some((estate_prog, state.revision))
}

pub use evaluate_e5_strategist_schedule as evaluate_e5_strategist_wakeup;

pub const MAX_E75_CHAIN_INTENTS_PER_CASE: usize = 8;
pub const MAX_E75_MECH_INTENTS_PER_CASE: usize = 8;

fn extract_origins_from_target_scope(scope: &holmes_kernel::TargetScope) -> Vec<String> {
    match scope {
        holmes_kernel::TargetScope::ExactOrigin { origin, .. } => {
            holmes_kernel::normalize_web_origin_url(origin)
                .into_iter()
                .collect()
        }
        holmes_kernel::TargetScope::OriginSet { origins } => origins
            .iter()
            .filter_map(|o| holmes_kernel::normalize_web_origin_url(o))
            .collect(),
        holmes_kernel::TargetScope::LegacyTargetString { raw_target } => {
            let mut out: Vec<String> = holmes_kernel::extract_target_web_origins(raw_target)
                .into_iter()
                .collect();
            if out.is_empty()
                && let Some(n) = holmes_kernel::normalize_web_origin_url(raw_target)
            {
                out.push(n);
            }
            out
        }
        holmes_kernel::TargetScope::InternalHostOrCidr { .. } => Vec::new(),
    }
}

fn route_pattern_matches_endpoint_path(route_pattern: &str, ep_path_template: &str) -> bool {
    let trimmed = route_pattern.trim();
    if trimmed.is_empty() {
        return false;
    }
    let raw_pat = trimmed
        .split_once(' ')
        .filter(|(verb, rest)| {
            matches!(
                verb.trim().to_ascii_uppercase().as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
            ) && rest.trim_start().starts_with('/')
        })
        .map(|(_, rest)| rest.trim())
        .unwrap_or(trimmed);
    let pat_path = if raw_pat.contains("://") {
        url::Url::parse(raw_pat)
            .ok()
            .map(|u| u.path().to_string())
            .unwrap_or_else(|| raw_pat.to_string())
    } else {
        raw_pat
            .split(['?', '#'])
            .next()
            .unwrap_or(raw_pat)
            .to_string()
    };
    let pat_lc = pat_path.trim().to_ascii_lowercase();
    let ep_lc = ep_path_template.trim().to_ascii_lowercase();
    if pat_lc.is_empty() || ep_lc.is_empty() {
        return false;
    }
    if pat_lc == ep_lc {
        return true;
    }
    let pat_tmpl = holmes_kernel::endpoint_path_template(&pat_path).to_ascii_lowercase();
    let ep_tmpl = holmes_kernel::endpoint_path_template(ep_path_template).to_ascii_lowercase();
    if pat_tmpl == ep_tmpl {
        return true;
    }
    if pat_lc.ends_with('*') {
        let prefix = pat_lc.trim_end_matches('*').trim_end_matches('/');
        if !prefix.is_empty() && (ep_lc == prefix || ep_lc.starts_with(&format!("{prefix}/"))) {
            return true;
        }
    }
    let pat_segs: Vec<&str> = pat_lc.split('/').filter(|s| !s.is_empty()).collect();
    let ep_segs: Vec<&str> = ep_lc.split('/').filter(|s| !s.is_empty()).collect();
    if !pat_segs.is_empty() && pat_segs.len() == ep_segs.len() {
        let seg_match = pat_segs.iter().zip(ep_segs.iter()).all(|(ps, es)| {
            *ps == "*"
                || (ps.starts_with('{') && ps.ends_with('}'))
                || (es.starts_with('{') && es.ends_with('}'))
                || ps == es
        });
        if seg_match {
            return true;
        }
    }
    false
}

fn protocol_extractors_match_origin(
    state: &CaseState,
    obs_origin: &str,
    tpl_ext: &holmes_kernel::OriginProtocolExtractors,
) -> bool {
    if let Some(orig_ext) = state.origin_protocol_extractors.get(obs_origin) {
        if tpl_ext.code_pointer.is_some() && tpl_ext.code_pointer == orig_ext.code_pointer {
            return true;
        }
        for r_tpl in &tpl_ext.operation_extractors {
            if orig_ext
                .operation_extractors
                .iter()
                .any(|r_obs| r_obs == r_tpl)
            {
                return true;
            }
        }
    }
    for r_tpl in &tpl_ext.operation_extractors {
        match r_tpl {
            holmes_kernel::OperationExtractorRule::Header { name } => {
                let needle = name.trim().to_ascii_lowercase();
                if !needle.is_empty()
                    && state.executions.values().any(|ex| {
                        ex.endpoint.as_ref().is_some_and(|ep| {
                            ep.on_wire
                                && holmes_kernel::normalize_web_origin_url(&ep.origin).as_deref()
                                    == Some(obs_origin)
                                && ep
                                    .req_header_names
                                    .iter()
                                    .any(|h| h.trim().eq_ignore_ascii_case(&needle))
                        })
                    })
                {
                    return true;
                }
            }
            holmes_kernel::OperationExtractorRule::QueryParam { name } => {
                let needle = name.trim().to_ascii_lowercase();
                if !needle.is_empty()
                    && state.executions.values().any(|ex| {
                        ex.endpoint.as_ref().is_some_and(|ep| {
                            ep.on_wire
                                && holmes_kernel::normalize_web_origin_url(&ep.origin).as_deref()
                                    == Some(obs_origin)
                                && (ep.path.to_ascii_lowercase().contains(&format!("{needle}="))
                                    || ep
                                        .req_body_keys
                                        .iter()
                                        .any(|k| k.trim().eq_ignore_ascii_case(&needle)))
                        })
                    })
                {
                    return true;
                }
            }
            holmes_kernel::OperationExtractorRule::JsonPointer { pointer } => {
                let leaf = pointer
                    .trim()
                    .trim_start_matches('/')
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !leaf.is_empty()
                    && state.executions.values().any(|ex| {
                        ex.endpoint.as_ref().is_some_and(|ep| {
                            ep.on_wire
                                && holmes_kernel::normalize_web_origin_url(&ep.origin).as_deref()
                                    == Some(obs_origin)
                                && (!holmes_kernel::EndpointObservation::is_default_operation(
                                    &ep.operation,
                                ) || ep
                                    .req_body_keys
                                    .iter()
                                    .any(|k| k.trim().eq_ignore_ascii_case(&leaf)))
                        })
                    })
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Deterministic streaming `E7.5 EstateChainSynthesizer` (`v4.5` Wave 3):
/// Triggered after `E7` projection delta sync (without waiting for `ModuleBatchDrained` or `lead_busy`):
/// 1. Synthesizes bounded, deduplicated `IntentKind::Chain` lateral-pivot intents (`int-e75-chain-*`,
///    `priority: 155`) across authorized sibling `TargetSpec::WebOrigin`s from `state.cross_origin_trust_edges`
///    and mounted `EstateGraphStore::find_shared_boundary_siblings` whenever verified `Primitive`s,
///    `CapabilityContract`s, `CrossOriginTrustEdge`s, or `Verified` `Finding`s exist.
/// 2. Inspects `state.imported_cards` and linked `MindPalaceStore` for `EpisodicCard`s carrying
///    `mechanism_template: Some(tpl)` whose `route_pattern` or `protocol_extractors` match an
///    observed in-scope origin on `state.endpoints`, auto-upserting bounded variant-regression
///    `IntentKind::Verify` intents (`int-e75-mech-*`, `priority: 145`).
pub fn plan_e75_estate_chain_synthesis(
    state: &CaseState,
    broker: &holmes_runtime::RuntimeBroker,
) -> Vec<Intent> {
    use std::collections::{BTreeMap, BTreeSet};

    if state.operational_state == CaseOperationalState::Stopped {
        return Vec::new();
    }

    let mut planned: Vec<Intent> = Vec::new();
    let existing_chain_count = state
        .intents
        .keys()
        .filter(|id| id.starts_with("int-e75-chain-"))
        .count();
    let existing_mech_count = state
        .intents
        .keys()
        .filter(|id| id.starts_with("int-e75-mech-"))
        .count();

    // --- 1. Collect source capability/finding signals by normalized origin ---
    let mut verified_prims_by_origin: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut signal_summaries_by_origin: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (pid, prim) in &state.primitives {
        if prim.invalidated || !prim.verified {
            continue;
        }
        let mut origs: BTreeSet<String> = holmes_kernel::extract_target_web_origins(&prim.target);
        if let Some(n) = holmes_kernel::normalize_web_origin_url(&prim.target) {
            origs.insert(n);
        }
        if let Some(cc) = state.capability_contracts.get(pid) {
            origs.extend(extract_origins_from_target_scope(&cc.target_scope));
        }
        for orig in origs {
            verified_prims_by_origin
                .entry(orig.clone())
                .or_default()
                .insert(pid.clone());
            signal_summaries_by_origin
                .entry(orig)
                .or_default()
                .push(format!("verified primitive `{pid}` (`{}`)", prim.kind));
        }
    }
    for (pid, cc) in &state.capability_contracts {
        if !cc.verified || state.primitives.get(pid).is_some_and(|p| p.invalidated) {
            continue;
        }
        for orig in extract_origins_from_target_scope(&cc.target_scope) {
            verified_prims_by_origin
                .entry(orig.clone())
                .or_default()
                .insert(pid.clone());
            signal_summaries_by_origin
                .entry(orig)
                .or_default()
                .push(format!(
                    "typed CapabilityContract on `{pid}` (`{:?}`)",
                    cc.family
                ));
        }
    }
    for (fid, finding) in &state.findings {
        if !matches!(
            finding.status,
            FindingStatus::Verified | FindingStatus::Signed
        ) {
            continue;
        }
        let mut origs = holmes_kernel::extract_finding_origins(finding);
        if let Some(n) = holmes_kernel::normalize_web_origin_url(&finding.target) {
            origs.insert(n);
        }
        for orig in origs {
            signal_summaries_by_origin
                .entry(orig)
                .or_default()
                .push(format!("verified finding `{fid}` ({})", finding.title));
        }
    }

    let has_breakthrough_or_trust_edge =
        !signal_summaries_by_origin.is_empty() || !state.cross_origin_trust_edges.is_empty();

    if has_breakthrough_or_trust_edge && existing_chain_count < MAX_E75_CHAIN_INTENTS_PER_CASE {
        // Candidate `(src_origin, dest_origin, pivot_reason)` edges:
        let mut lateral_pairs: BTreeMap<(String, String), String> = BTreeMap::new();

        for (eid, edge) in &state.cross_origin_trust_edges {
            match edge {
                holmes_kernel::CrossOriginTrustEdge::IdpToRelyingParty {
                    idp_origin,
                    relying_origins,
                } => {
                    let src = holmes_kernel::capability::normalize_origin_str(idp_origin);
                    for ro in relying_origins {
                        let dest = holmes_kernel::capability::normalize_origin_str(ro);
                        if dest != src
                            && holmes_kernel::origin_authorized_by_case_targets(
                                &dest,
                                &state.targets,
                            )
                        {
                            lateral_pairs
                                .entry((src.clone(), dest))
                                .or_insert_with(|| format!("IdpToRelyingParty trust edge `{eid}`"));
                        }
                    }
                }
                holmes_kernel::CrossOriginTrustEdge::PresignedStorage {
                    issuer_origin,
                    storage_origin,
                } => {
                    let src = holmes_kernel::capability::normalize_origin_str(issuer_origin);
                    let dest = holmes_kernel::capability::normalize_origin_str(storage_origin);
                    if dest != src
                        && holmes_kernel::origin_authorized_by_case_targets(&dest, &state.targets)
                    {
                        lateral_pairs
                            .entry((src, dest))
                            .or_insert_with(|| format!("PresignedStorage trust edge `{eid}`"));
                    }
                }
                holmes_kernel::CrossOriginTrustEdge::SsrfReachability {
                    sink_op,
                    reachable_targets,
                } => {
                    let src = holmes_kernel::capability::normalize_origin_str(&sink_op.origin);
                    for rt in reachable_targets {
                        if let Some(dest) = holmes_kernel::normalize_web_origin_url(rt)
                            && dest != src
                            && holmes_kernel::origin_authorized_by_case_targets(
                                &dest,
                                &state.targets,
                            )
                        {
                            lateral_pairs.entry((src.clone(), dest)).or_insert_with(|| {
                                format!(
                                    "SsrfReachability trust edge `{eid}` via `{} {}`",
                                    sink_op.method, sink_op.path_template
                                )
                            });
                        }
                    }
                }
                holmes_kernel::CrossOriginTrustEdge::SharedAuthBoundary {
                    boundary_id,
                    member_origins,
                } => {
                    let norm_members: Vec<String> = member_origins
                        .iter()
                        .map(|m| holmes_kernel::capability::normalize_origin_str(m))
                        .collect();
                    let active_sources: Vec<String> = norm_members
                        .iter()
                        .filter(|m| signal_summaries_by_origin.contains_key(*m))
                        .cloned()
                        .collect();
                    let sources = if active_sources.is_empty() {
                        norm_members.iter().take(1).cloned().collect()
                    } else {
                        active_sources
                    };
                    for src in sources {
                        for dest in &norm_members {
                            if *dest != src
                                && holmes_kernel::origin_authorized_by_case_targets(
                                    dest,
                                    &state.targets,
                                )
                            {
                                lateral_pairs
                                    .entry((src.clone(), dest.clone()))
                                    .or_insert_with(|| {
                                        format!("SharedAuthBoundary `{boundary_id}` (`{eid}`)")
                                    });
                            }
                        }
                    }
                }
            }
        }

        // Also query mounted `EstateGraphStore::find_shared_boundary_siblings` for every origin
        // holding a verified capability/finding when cross-case estate scope is enabled.
        if !state.policy.isolate_case_scope
            && let Some(estate) = broker.estate_graph()
            && let Some(prog_id) = state.program_id.as_deref().map(str::trim).filter(|s| {
                !s.is_empty() && !holmes_kernel::is_dedicated_isolated_program_prefix(s)
            })
        {
            let scope = holmes_kernel::EstateScopeFilter::new(
                prog_id.to_string(),
                Some(state.case_id.clone()),
                holmes_kernel::unix_millis(),
            );
            for src_origin in signal_summaries_by_origin.keys() {
                if let Ok(siblings) = estate.find_shared_boundary_siblings(&scope, src_origin, 16) {
                    for sib in siblings {
                        let cand_raw = sib
                            .canonical_key
                            .strip_prefix("web_origin:")
                            .unwrap_or(sib.label.as_str());
                        let dest_candidates: Vec<String> = if let Some(norm) =
                            holmes_kernel::normalize_web_origin_url(cand_raw)
                        {
                            vec![norm]
                        } else {
                            state
                                .targets
                                .values()
                                .filter_map(|t| match t {
                                    holmes_kernel::TargetSpec::WebOrigin { origin, .. } => {
                                        let no =
                                            holmes_kernel::capability::normalize_origin_str(origin);
                                        no.contains(&cand_raw.to_ascii_lowercase()).then_some(no)
                                    }
                                    _ => None,
                                })
                                .collect()
                        };
                        for dest in dest_candidates {
                            if &dest != src_origin
                                && holmes_kernel::origin_authorized_by_case_targets(
                                    &dest,
                                    &state.targets,
                                )
                            {
                                lateral_pairs
                                    .entry((src_origin.clone(), dest))
                                    .or_insert_with(|| {
                                        format!(
                                            "EstateGraph shared boundary sibling (`{}`)",
                                            sib.canonical_key
                                        )
                                    });
                            }
                        }
                    }
                }
            }
        }

        let mut remaining_chain_budget =
            MAX_E75_CHAIN_INTENTS_PER_CASE.saturating_sub(existing_chain_count);
        for ((src_origin, dest_origin), edge_reason) in lateral_pairs {
            if remaining_chain_budget == 0 {
                break;
            }
            let pair_hash =
                &blake3::hash(format!("e75-chain:{src_origin}->{dest_origin}").as_bytes()).to_hex()
                    [..10];
            let intent_id = format!("int-e75-chain-{pair_hash}");
            let already_queued = state.intents.contains_key(&intent_id)
                || state.intents.values().any(|ex| {
                    ex.status != IntentStatus::Pruned
                        && ex.kind == IntentKind::Chain
                        && ex.id.starts_with("int-e75-chain-")
                        && ex.target.as_deref() == Some(dest_origin.as_str())
                });
            if already_queued {
                continue;
            }
            let src_prims = verified_prims_by_origin
                .get(&src_origin)
                .cloned()
                .unwrap_or_default();
            let sig_notes = signal_summaries_by_origin
                .get(&src_origin)
                .map(|v| v.join(", "))
                .unwrap_or_else(|| "registered cross-origin trust boundary".into());
            let mut chain_intent = Intent {
                id: intent_id,
                title: format!("E7.5 Cross-Origin Lateral Pivot: {src_origin} -> {dest_origin}"),
                description: format!(
                    "Streaming E7.5 lateral-pivot verification across {edge_reason} from `{src_origin}` ({sig_notes}) onto authorized sibling origin `{dest_origin}`. Verify cross-origin token/session/assertion acceptance and privilege boundaries with fresh on-wire evidence (`http_workflow` / `run_differential_experiment`)."
                ),
                kind: IntentKind::Chain,
                target: Some(dest_origin),
                priority: 155,
                status: IntentStatus::Open,
                escalation_tier: 1,
                created_by_role: Some(holmes_kernel::ActorRole::Runtime),
                source_primitive_ids: src_prims,
                ..Intent::default()
            };
            chain_intent.tactical_phase = state.derive_tactical_phase(&chain_intent);
            planned.push(chain_intent);
            remaining_chain_budget -= 1;
        }
    }

    // --- 2. MechanismTemplate variant-regression synthesis (`int-e75-mech-*`, `priority: 145`) ---
    if existing_mech_count < MAX_E75_MECH_INTENTS_PER_CASE && !state.endpoints.is_empty() {
        let mut cards_by_id: BTreeMap<String, holmes_kernel::EpisodicCard> = state
            .imported_cards
            .iter()
            .filter(|(_, c)| c.mechanism_template.is_some())
            .map(|(k, c)| (k.clone(), c.clone()))
            .collect();
        if let Some(ref mp_dir) = state.mind_palace_directory {
            let mp = holmes_kernel::MindPalaceStore::new(mp_dir);
            if let Ok(search_res) = mp.search_for_case(
                &state.case_id,
                &holmes_kernel::MindPalaceSearchQuery {
                    text: None,
                    tag: None,
                    class: None,
                    limit: 64,
                },
            ) {
                for hit in search_res.hits {
                    if hit.mechanism_template.is_none() {
                        continue;
                    }
                    if state.policy.isolate_case_scope {
                        let src = hit.source_case_id.trim();
                        if src != state.case_id
                            && !src.is_empty()
                            && !matches!(src, "manual" | "operator-manual")
                        {
                            continue;
                        }
                    }
                    if !cards_by_id.contains_key(&hit.id)
                        && let Ok(full_card) = mp.resolve_card_for_case(&state.case_id, &hit.id)
                    {
                        cards_by_id.insert(full_card.id.clone(), full_card);
                    }
                }
            }
        }

        if !cards_by_id.is_empty() {
            let mut endpoints_by_origin: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for ep in state.endpoints.values() {
                let mut ep_origs: BTreeSet<String> = BTreeSet::new();
                if let Some(no) = holmes_kernel::normalize_web_origin_url(&ep.origin) {
                    ep_origs.insert(no);
                }
                for o in &ep.origins {
                    if let Some(no) = holmes_kernel::normalize_web_origin_url(o) {
                        ep_origs.insert(no);
                    }
                }
                for orig in ep_origs {
                    if holmes_kernel::origin_authorized_by_case_targets(&orig, &state.targets) {
                        endpoints_by_origin
                            .entry(orig)
                            .or_default()
                            .push(ep.path_template.clone());
                    }
                }
            }

            let mut remaining_mech_budget =
                MAX_E75_MECH_INTENTS_PER_CASE.saturating_sub(existing_mech_count);
            for (card_id, card) in cards_by_id {
                if remaining_mech_budget == 0 {
                    break;
                }
                let Some(ref tpl) = card.mechanism_template else {
                    continue;
                };
                for (obs_origin, paths) in &endpoints_by_origin {
                    if remaining_mech_budget == 0 {
                        break;
                    }
                    let matched_path = paths
                        .iter()
                        .find(|p| route_pattern_matches_endpoint_path(&tpl.route_pattern, p))
                        .cloned();
                    let extractor_matched = tpl.protocol_extractors.as_ref().is_some_and(|ext| {
                        protocol_extractors_match_origin(state, obs_origin, ext)
                    });
                    if matched_path.is_none() && !extractor_matched {
                        continue;
                    }
                    let mech_hash =
                        &blake3::hash(format!("e75-mech:{card_id}:{obs_origin}").as_bytes())
                            .to_hex()[..10];
                    let intent_id = format!("int-e75-mech-{mech_hash}");
                    if state.intents.contains_key(&intent_id)
                        || planned.iter().any(|p| p.id == intent_id)
                    {
                        continue;
                    }
                    let target_url = match matched_path {
                        Some(ref p) if p.starts_with('/') => format!("{obs_origin}{p}"),
                        _ => obs_origin.clone(),
                    };
                    let hdr_note = if tpl.required_header_names.is_empty() {
                        String::new()
                    } else {
                        format!(" Required headers: {:?}.", tpl.required_header_names)
                    };
                    let inv_note = tpl
                        .invariant_kind
                        .as_deref()
                        .map(|ik| format!(" Invariant kind: `{ik}`."))
                        .unwrap_or_default();
                    let skel_note = tpl
                        .wire_plan_skeleton
                        .as_ref()
                        .map(|wp| {
                            format!(
                                " WirePlan skeleton `{}` ({} step(s)).",
                                wp.plan_id,
                                wp.steps.len()
                            )
                        })
                        .unwrap_or_default();
                    let title_raw = format!(
                        "E7.5 Mechanism Variant Verify [{card_id}]: {} on {obs_origin}",
                        card.title
                    );
                    let title: String = title_raw.chars().take(160).collect();
                    let desc_raw = format!(
                        "Streaming E7.5 variant-regression verification from Mind Palace card [palace:{card_id}] (`{}`) matching observed surface `{target_url}` (route_pattern=`{}`).{}{}{} Mechanism prior: {}",
                        card.title,
                        tpl.route_pattern,
                        inv_note,
                        hdr_note,
                        skel_note,
                        card.mechanism
                    );
                    let description: String = desc_raw.chars().take(1400).collect();
                    let mut mech_intent = Intent {
                        id: intent_id,
                        title,
                        description,
                        kind: IntentKind::Verify,
                        target: Some(target_url),
                        priority: 145,
                        status: IntentStatus::Open,
                        escalation_tier: 1,
                        created_by_role: Some(holmes_kernel::ActorRole::Runtime),
                        ..Intent::default()
                    };
                    mech_intent.tactical_phase = state.derive_tactical_phase(&mech_intent);
                    planned.push(mech_intent);
                    remaining_mech_budget -= 1;
                }
            }
        }
    }

    planned
}

/// Execute `plan_e75_estate_chain_synthesis` and persist any newly synthesized `int-e75-chain-*`
/// and `int-e75-mech-*` intents onto `CaseStore`, returning the spawned intent IDs.
pub fn run_e75_estate_chain_synthesizer(broker: &holmes_runtime::RuntimeBroker) -> Vec<String> {
    let Ok(state) = broker.store().read_arc() else {
        return Vec::new();
    };
    let to_upsert = plan_e75_estate_chain_synthesis(&state, broker);
    if to_upsert.is_empty() {
        return Vec::new();
    }
    let mut spawned_ids = Vec::with_capacity(to_upsert.len());
    let mut last_st = None;
    for intent in to_upsert {
        let iid = intent.id.clone();
        if let Ok(st) = broker.store().upsert_intent(
            holmes_kernel::ActorRole::Runtime,
            "e7.5-estate-chain-synthesizer",
            intent,
        ) {
            spawned_ids.push(iid);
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
    spawned_ids
}
