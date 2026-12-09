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

fn contains_session_mutating_path(raw: &str) -> bool {
    let lc = raw.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "/logout",
        "/signout",
        "/sign-out",
        "/log-out",
        "/reset-password",
        "/change-password",
        "/password",
        "/token/revoke",
        "/revoke",
        "/mfa",
        "/deactivate",
    ];
    for pat in PATTERNS {
        let mut search_from = 0usize;
        while let Some(rel_idx) = lc[search_from..].find(pat) {
            let idx = search_from + rel_idx;
            let after_idx = idx + pat.len();
            let boundary_ok = lc[after_idx..]
                .chars()
                .next()
                .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
            if boundary_ok {
                return true;
            }
            search_from = idx + 1;
        }
    }
    false
}

/// True when `intent.mutates_shared_session` is declared OR `intent.target` explicitly points at a
/// session-invalidating / credential-mutating endpoint (`/logout`, `/signout`, `/password`,
/// `/reset-password`, `/token/revoke`, `/revoke`, `/mfa`, `/deactivate`) requiring an exclusive
/// origin `SessionMutationLease` (`v4.2`).
///
/// Note: Intentionally inspects `intent.mutates_shared_session` and `intent.target` (not free-form
/// prose `title` / `description`) so broad origin-scoped recon or reset-token analysis intents
/// mentioning `/logout` or `reset-password` in prose checklists do not inadvertently hold a
/// whole-origin mutex.
pub fn is_session_mutating_intent(intent: &Intent) -> bool {
    intent.mutates_shared_session
        || intent
            .target
            .as_deref()
            .is_some_and(contains_session_mutating_path)
}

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

/// Valve 4: Maximum concurrent `Claimed` `IntentKind::DeepStrike` intents (`ceil(max_workers / 2)`).
pub fn max_concurrent_deep_strikes(state: &CaseState) -> usize {
    (state.policy.max_concurrent_workers.clamp(1, 16) as usize).div_ceil(2)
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
        let shares_origin = if cand_origins.is_empty() || other_origins.is_empty() {
            state.targets.len() <= 1
        } else {
            !cand_origins.is_disjoint(&other_origins)
        };
        if shares_origin && (cand_mutates_session || is_session_mutating_intent(other)) {
            return false;
        }
    }
    true
}

/// `E2 (WorkerIntentClaim)`: selects best claimable `(Intent, revision)` for an idle worker,
/// enforcing work-conserving Valve 4 (`DeepStrike <= ceil(max_workers / 2)` when non-`DeepStrike`
/// work is waiting, else up to full `max_workers`) and `SessionMutationLease`.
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
    let lease_eligible: Vec<&Intent> = state
        .next_claimable_intents(worker_id, now_ms, 32)
        .into_iter()
        .filter(|c| passes_session_mutation_lease(state, c, &active_inflight))
        .collect();
    let has_non_deep_strike_waiting = lease_eligible
        .iter()
        .any(|c| c.kind != IntentKind::DeepStrike);
    let inflight_strikes = active_inflight
        .iter()
        .filter(|i| i.kind == IntentKind::DeepStrike)
        .count();
    let strike_cap = if has_non_deep_strike_waiting {
        max_concurrent_deep_strikes(state)
    } else {
        state.policy.max_concurrent_workers.clamp(1, 16) as usize
    };
    let candidates: Vec<&Intent> = lease_eligible
        .into_iter()
        .filter(|c| c.kind != IntentKind::DeepStrike || inflight_strikes < strike_cap)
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
