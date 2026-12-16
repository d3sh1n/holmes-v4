use crate::context::{StickyBranchState, is_sticky_continuation};
use holmes_kernel::{CaseOperationalState, CaseState, Intent, IntentKind, IntentStatus};
use std::collections::BTreeSet;

/// True when the claimable queue already fills at least `worker_cap` slots AND contains an
/// unattempted business intent that has waited `>= 160` revisions (or `>= 10` minutes),
/// signaling queue starvation where Strategist must not pile on fresh low-delta intents.
pub fn has_starved_claimable_intent(state: &CaseState, now_ms: u64) -> bool {
    let worker_cap = state.policy.max_concurrent_workers.clamp(1, 16) as usize;
    let claimable: Vec<&Intent> = state
        .intents
        .values()
        .filter(|i| state.is_intent_claimable_open(i))
        .collect();
    if claimable.len() < worker_cap {
        return false;
    }
    claimable.iter().any(|i| {
        i.attempt_count == 0
            && i.kind != IntentKind::Verify
            && ((i.updated_at_revision > 0
                && state.revision.saturating_sub(i.updated_at_revision) >= 160)
                || (now_ms > 0 && state.intent_wait_age_ms(i, now_ms) >= 600_000))
    })
}

pub use holmes_kernel::is_session_mutating_intent;

/// Resolve canonical web origin(s) touched by `intent` for `SessionMutationLease` mutual exclusion.
pub fn extract_intent_lease_origins(state: &CaseState, intent: &Intent) -> BTreeSet<String> {
    let mut origins = BTreeSet::new();
    if let Some(raw_t) = intent.target.as_deref().map(str::trim)
        && !raw_t.is_empty()
        && raw_t != "*"
    {
        origins.extend(holmes_kernel::extract_target_web_origins(raw_t));
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(raw_t) {
            origins.insert(norm);
        }
        if let Some(spec) = state.targets.get(raw_t)
            && let Some(orig) = holmes_kernel::canonical_origin_dedup_key(spec)
        {
            origins.insert(orig);
        }
    }
    if origins.is_empty() {
        origins.extend(holmes_kernel::extract_target_web_origins(&intent.title));
        origins.extend(holmes_kernel::extract_target_web_origins(
            &intent.description,
        ));
    }
    if origins.is_empty() && state.targets.len() == 1 {
        for spec in state.targets.values() {
            if let Some(orig) = holmes_kernel::canonical_origin_dedup_key(spec) {
                origins.insert(orig);
            }
        }
    }
    origins
}

/// Valve 4: Baseline concurrent `Claimed` `IntentKind::DeepStrike` cap (`ceil(max_workers / 2)`).
pub fn max_concurrent_deep_strikes(state: &CaseState) -> usize {
    (state.policy.max_concurrent_workers.clamp(1, 16) as usize).div_ceil(2)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TacticalConcurrencyLane {
    Recon,
    ExploitAndChain,
    Verify,
}

pub fn classify_intent_concurrency_lane(kind: IntentKind) -> TacticalConcurrencyLane {
    match kind {
        IntentKind::Explore | IntentKind::ModuleMap => TacticalConcurrencyLane::Recon,
        IntentKind::DeepStrike
        | IntentKind::DeepDive
        | IntentKind::Chain
        | IntentKind::ProbeSynthesis => TacticalConcurrencyLane::ExploitAndChain,
        IntentKind::Verify => TacticalConcurrencyLane::Verify,
    }
}

/// VoI-density-aware dynamic concurrency allocation across `{Recon, ExploitAndChain, Verify}` (`v4.5` Wave 3 `Review §4.8`).
///
/// - Whenever claimable `Recon` (`Explore | ModuleMap`) intents ARE waiting in the queue, enforces
///   the `div_ceil(2)` / `>= 1` Recon anti-starvation floor (`max_concurrent_deep_strikes`).
/// - Whenever NO claimable `Recon` intents remain in the queue, lifts the `div_ceil(2)` cap so
///   `ExploitAndChain` (`DeepStrike | DeepDive | Chain | ProbeSynthesis`) can utilize up to
///   100% of `max_workers` slots!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiConcurrencyCaps {
    pub max_workers: usize,
    pub has_recon_waiting: bool,
    pub has_verify_waiting: bool,
    pub deep_strike_cap: usize,
    pub exploit_and_chain_cap: usize,
}

pub fn compute_voi_concurrency_caps(
    state: &CaseState,
    lease_eligible: &[&Intent],
) -> VoiConcurrencyCaps {
    let max_workers = state.policy.max_concurrent_workers.clamp(1, 16) as usize;
    let mut has_recon_waiting = false;
    let mut has_verify_waiting = false;
    for cand in lease_eligible {
        match classify_intent_concurrency_lane(cand.kind) {
            TacticalConcurrencyLane::Recon => {
                has_recon_waiting = true;
            }
            TacticalConcurrencyLane::ExploitAndChain => {}
            TacticalConcurrencyLane::Verify => {
                has_verify_waiting = true;
            }
        }
    }
    if !has_recon_waiting {
        return VoiConcurrencyCaps {
            max_workers,
            has_recon_waiting: false,
            has_verify_waiting,
            deep_strike_cap: max_workers,
            exploit_and_chain_cap: max_workers,
        };
    }
    let base_cap = max_concurrent_deep_strikes(state);
    VoiConcurrencyCaps {
        max_workers,
        has_recon_waiting: true,
        has_verify_waiting,
        deep_strike_cap: base_cap,
        exploit_and_chain_cap: base_cap,
    }
}

/// Bounded anti-starvation aging threshold (`10m`) after which a waiting session-mutating intent
/// activates an origin drain barrier against non-emergency (`Band >= 2`) readers (`v4.5.1` `C4`).
pub const SESSION_LEASE_MAX_STARVATION_MS: u64 = 600_000;

fn shares_lease_origin(
    state: &CaseState,
    origins_a: &BTreeSet<String>,
    origins_b: &BTreeSet<String>,
) -> bool {
    if origins_a.is_empty() || origins_b.is_empty() {
        state.targets.len() <= 1
    } else {
        !origins_a.is_disjoint(origins_b)
    }
}

fn passes_session_mutation_lease(
    state: &CaseState,
    candidate: &Intent,
    active_inflight: &[&Intent],
) -> bool {
    if active_inflight.is_empty() {
        return true;
    }
    let cand_origins = extract_intent_lease_origins(state, candidate);
    let cand_mutates_session = is_session_mutating_intent(candidate);
    for other in active_inflight {
        let other_origins = extract_intent_lease_origins(state, other);
        if shares_lease_origin(state, &cand_origins, &other_origins)
            && (cand_mutates_session || is_session_mutating_intent(other))
        {
            return false;
        }
    }
    true
}

struct PendingSessionWriterBarrier {
    rank_idx: usize,
    origins: BTreeSet<String>,
    inflight_blocked: bool,
    aged_starved: bool,
}

/// `E2 (WorkerIntentClaim)`: selects best claimable `(Intent, revision)` for an idle worker,
/// enforcing:
/// - work-conserving Valve 4 (`DeepStrike <= ceil(max_workers / 2)` when Recon is waiting, else `max_workers`),
/// - `Verify` lane cap (`<= 1` concurrent fast-verify when Band 0..=3 `Recon | ExploitAndChain` is waiting, `v4.5.1` `C3`),
/// - `SessionMutationLease` with Two-Clause Writer-Preference Origin Drain Barrier (`Rank-Head || Bounded-Aging`, `v4.5.1` `C4`).
pub fn evaluate_e2_worker_intent_claim(
    state: &CaseState,
    worker_id: &str,
    sticky_branch: Option<&StickyBranchState>,
    lineage_capsule_enabled: bool,
    now_ms: u64,
) -> Option<(Intent, u64)> {
    if state.operational_state != CaseOperationalState::Active {
        return None;
    }
    let active_inflight: Vec<&Intent> = state
        .intents
        .values()
        .filter(|i| {
            i.status == IntentStatus::Claimed
                && i.claimed_by.as_deref() != Some(worker_id)
                && i.lease_expires_at_ms.is_none_or(|exp| exp > now_ms)
        })
        .collect();
    let ranked = state.next_claimable_intents(worker_id, now_ms, 32);

    // Collect session-mutating reservations (`C4`):
    // - `inflight_blocked`: currently waiting for same-origin `active_inflight` to drain (`Rank-Head` barrier);
    // - `aged_starved`: waited `>= SESSION_LEASE_MAX_STARVATION_MS` (`Bounded-Aging` barrier, held both
    //   during drain AND at `active_inflight == 0` handoff so `Band >= 2` readers cannot steal the drained slot).
    let pending_writers: Vec<PendingSessionWriterBarrier> = ranked
        .iter()
        .enumerate()
        .filter_map(|(rank_idx, cand)| {
            if !is_session_mutating_intent(cand) {
                return None;
            }
            let inflight_blocked = !passes_session_mutation_lease(state, cand, &active_inflight);
            let aged_starved = now_ms > 0
                && cand.attempt_count == 0
                && state.intent_wait_age_ms(cand, now_ms) >= SESSION_LEASE_MAX_STARVATION_MS;
            (inflight_blocked || aged_starved).then(|| PendingSessionWriterBarrier {
                rank_idx,
                origins: extract_intent_lease_origins(state, cand),
                inflight_blocked,
                aged_starved,
            })
        })
        .collect();

    let lease_eligible: Vec<&Intent> = ranked
        .into_iter()
        .enumerate()
        .filter_map(|(cand_rank, c)| {
            if !passes_session_mutation_lease(state, c, &active_inflight) {
                return None;
            }
            if !pending_writers.is_empty() && !is_session_mutating_intent(c) {
                let cand_origins = extract_intent_lease_origins(state, c);
                let cand_band = state.intent_priority_band(c);
                let blocked_by_drain = pending_writers.iter().any(|w| {
                    shares_lease_origin(state, &cand_origins, &w.origins)
                        && ((w.inflight_blocked && w.rank_idx < cand_rank)
                            || (w.aged_starved && cand_band >= 2))
                });
                if blocked_by_drain {
                    return None;
                }
            }
            Some(c)
        })
        .collect();

    let voi_caps = compute_voi_concurrency_caps(state, &lease_eligible);
    let inflight_strikes = active_inflight
        .iter()
        .filter(|i| i.kind == IntentKind::DeepStrike)
        .count();
    let inflight_exploit_and_chain = active_inflight
        .iter()
        .filter(|i| {
            classify_intent_concurrency_lane(i.kind) == TacticalConcurrencyLane::ExploitAndChain
        })
        .count();
    let inflight_verifies = active_inflight
        .iter()
        .filter(|i| classify_intent_concurrency_lane(i.kind) == TacticalConcurrencyLane::Verify)
        .count();
    let has_core_work_waiting = lease_eligible.iter().any(|c| {
        classify_intent_concurrency_lane(c.kind) != TacticalConcurrencyLane::Verify
            && state.intent_priority_band(c) <= 3
    });
    // VC4: Cap `Phase3PerimeterHygiene` to <= 1 slot (`0` when `max_workers <= 2`) while any
    // non-out-of-focus `Phase 1 / Phase 2` intent remains unfinished (`Open | Claimed`).
    let has_unfinished_phase1_or_2 = state.intents.values().any(|i| {
        matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
            && !state.is_intent_out_of_focus(i)
            && !i.parked_by_guard
            && state.effective_tactical_phase(i, now_ms)
                != holmes_kernel::TacticalPhase::Phase3PerimeterHygiene
    });
    let inflight_phase3 = active_inflight
        .iter()
        .filter(|i| {
            state.effective_tactical_phase(i, now_ms)
                == holmes_kernel::TacticalPhase::Phase3PerimeterHygiene
        })
        .count();
    let phase3_slot_cap = if !has_unfinished_phase1_or_2 {
        voi_caps.max_workers
    } else if voi_caps.max_workers <= 2 {
        0
    } else {
        1
    };

    let candidates: Vec<&Intent> = lease_eligible
        .into_iter()
        .filter(|c| {
            if state.effective_tactical_phase(c, now_ms)
                == holmes_kernel::TacticalPhase::Phase3PerimeterHygiene
                && !state.is_p0_command_or_verified_goal(c)
                && inflight_phase3 >= phase3_slot_cap
            {
                return false;
            }
            match classify_intent_concurrency_lane(c.kind) {
                TacticalConcurrencyLane::Recon => true,
                TacticalConcurrencyLane::Verify => {
                    c.system1_origin
                        == Some(holmes_kernel::System1IntentOrigin::PerimeterCircuitBreaker)
                        || !has_core_work_waiting
                        || inflight_verifies < 1
                }
                TacticalConcurrencyLane::ExploitAndChain => {
                    if inflight_exploit_and_chain >= voi_caps.exploit_and_chain_cap
                        || (c.kind == IntentKind::DeepStrike
                            && inflight_strikes >= voi_caps.deep_strike_cap)
                    {
                        return false;
                    }
                    // `v4.6.3` `WCP §6.2`: cap concurrent `IntentKind::Chain` per origin to `min(2, exploit_and_chain_cap)`.
                    if c.kind == IntentKind::Chain {
                        let per_origin_cap = voi_caps.exploit_and_chain_cap.clamp(1, 2);
                        let cand_origins = extract_intent_lease_origins(state, c);
                        let inflight_origin_chains = active_inflight
                            .iter()
                            .filter(|ai| {
                                ai.kind == IntentKind::Chain
                                    && shares_lease_origin(
                                        state,
                                        &cand_origins,
                                        &extract_intent_lease_origins(state, ai),
                                    )
                            })
                            .count();
                        if inflight_origin_chains >= per_origin_cap {
                            return false;
                        }
                    }
                    true
                }
            }
        })
        .collect();
    if candidates.is_empty() {
        return None;
    }
    let has_primary_focus_candidate = !state.focus_targets.is_empty()
        && candidates
            .iter()
            .any(|c| state.is_intent_in_primary_focus(c));
    let chosen = if lineage_capsule_enabled
        && let Some(prev) = sticky_branch
        && prev
            .target
            .as_deref()
            .is_none_or(|t| state.matches_focus_targets(t))
    {
        let top_score = candidates
            .first()
            .map(|c| state.intent_search_score(c))
            .unwrap_or(0);
        candidates
            .iter()
            .copied()
            .find(|c| {
                is_sticky_continuation(prev, c)
                    && (!has_primary_focus_candidate || state.is_intent_in_primary_focus(c))
            })
            .or_else(|| {
                candidates.iter().copied().find(|c| {
                    prev.target.is_some()
                        && c.target == prev.target
                        && (!has_primary_focus_candidate || state.is_intent_in_primary_focus(c))
                        && matches!(
                            c.kind,
                            IntentKind::DeepDive
                                | IntentKind::DeepStrike
                                | IntentKind::Chain
                                | IntentKind::ProbeSynthesis
                        )
                        && state.intent_search_score(c) + 50 >= top_score
                })
            })
            .or_else(|| candidates.first().copied())
    } else {
        candidates.first().copied()
    };
    chosen.map(|i| (i.clone(), state.revision))
}

pub use evaluate_e2_worker_intent_claim as evaluate_e2_worker_claims;
pub use evaluate_e2_worker_intent_claim as evaluate_e2_swarm_claims;
