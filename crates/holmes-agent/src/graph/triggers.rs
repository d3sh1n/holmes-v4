//! Pure declarative `E0..E8` edge trigger predicates for `GraphReactor` (`#101` Slice 3 & Slice 6, `#105`).
//!
//! Zero LLM calls, zero I/O, deterministic functions over `&CaseState`, `&TopologyInflight`,
//! and `&GraphCursors`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use holmes_kernel::{
    CaseOperationalState, CaseState, Finding, FindingStatus, GapStatus, GoalStatus,
    InstanceVerificationStatus, Intent, IntentKind, IntentStatus, SeverityCandidate,
    VerificationOutcome,
};

use super::cursors::{GraphCursors, compute_lead_signatures};
use crate::context::{
    StickyBranchState, active_primitive_count, is_sticky_continuation, operator_chat_cursor,
    strategist_cognitive_signature,
};

pub const MAX_AUTO_CURATOR_RUNS_PER_MISSION: usize = 6;
pub const MAX_AUTO_REPAIRS_PER_FINDING: u8 = 2;
pub const MAX_CONCURRENT_VERIFIERS: usize = 4;
pub const LEAD_AUTO_WAKEUP_COOLDOWN: Duration = Duration::from_millis(1600);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TopologyInflight {
    pub lead_busy: bool,
    pub strategist_busy: bool,
    pub curator_busy: bool,
    pub critic_busy: bool,
    pub estate_busy: bool,
    pub busy_workers: BTreeSet<String>,
    pub active_verifiers: BTreeSet<String>,
}

impl TopologyInflight {
    pub fn all_idle(&self) -> bool {
        !self.lead_busy
            && !self.strategist_busy
            && !self.curator_busy
            && !self.critic_busy
            && self.busy_workers.is_empty()
            && self.active_verifiers.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierTarget {
    pub key: String,
    pub spec_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrgentCuratorPlan {
    pub target_ids: BTreeSet<String>,
    pub repair_triggers: Vec<(String, usize)>,
    pub triggered_origins: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeadWakeupDecision {
    WaitCooldown(Duration),
    Fire {
        prompt: String,
        next_blocked_sig: usize,
        next_breakthrough_sig: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrategistDecision {
    IdleAdvanceRev(u64),
    WaitCooldown(Duration),
    FireNow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletionGateDecision {
    /// Coverage audit found concrete unprobed write planes, multi-role auth diff gaps, or
    /// `needs_follow_up` 2D risk cells before allowing the Case to settle.
    SeedCoverageSweep {
        target: Option<String>,
        title: String,
        description: String,
    },
    /// Stratified `FalsificationCritic` audit over settled `Narrowed | Opaque | GateBlocked` verdicts.
    RunFalsificationCritic { intent_ids: Vec<String> },
    /// All active work, verifications, critic checks, and coverage sweeps have settled; mark Case completed.
    MarkCompleted { summary_banner: String },
    /// Queue drained with residual coverage debt, `Opaque` surfaces, `GateBlocked` prerequisites, or `critic_inconclusive`.
    MarkPartialConvergence { summary_banner: String },
}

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

pub fn total_finding_verification_receipts(f: &Finding) -> usize {
    f.verifications.len()
        + f.instances
            .iter()
            .map(|inst| inst.verifications.len())
            .sum::<usize>()
}

pub fn finding_has_urgent_needs_repair_with_hint(f: &Finding) -> bool {
    if f.status == FindingStatus::Candidate
        && f.verifications.last().is_some_and(|r| {
            r.outcome == VerificationOutcome::NeedsRepair
                && r.repair_hint
                    .as_deref()
                    .is_some_and(|h| !h.trim().is_empty())
        })
    {
        return true;
    }
    f.status != FindingStatus::Rejected
        && f.status != FindingStatus::Signed
        && f.instances.iter().any(|inst| {
            inst.status == InstanceVerificationStatus::NeedsRepair
                && inst.verifications.last().is_some_and(|r| {
                    r.outcome == VerificationOutcome::NeedsRepair
                        && r.repair_hint
                            .as_deref()
                            .is_some_and(|h| !h.trim().is_empty())
                })
        })
}

pub type UrgentCuratorTargets = (
    BTreeSet<String>,
    Vec<(String, usize)>,
    BTreeMap<String, BTreeSet<String>>,
);

pub fn collect_urgent_micro_curator_targets(
    state: &CaseState,
    auto_repair_counts: &BTreeMap<String, u8>,
    last_repaired_ver_counts: &BTreeMap<String, usize>,
    last_urgent_origin_sets: &BTreeMap<String, BTreeSet<String>>,
) -> UrgentCuratorTargets {
    if state.operational_state != CaseOperationalState::Active {
        return (BTreeSet::new(), Vec::new(), BTreeMap::new());
    }
    let mut target_ids = BTreeSet::new();
    let mut repair_triggers = Vec::new();
    let mut origin_candidates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut origin_verified_companions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut origin_class_active: BTreeMap<(String, String), Vec<&Finding>> = BTreeMap::new();

    for f in state.findings.values() {
        if finding_has_urgent_needs_repair_with_hint(f) {
            let repairs_so_far = auto_repair_counts.get(&f.id).copied().unwrap_or(0);
            let cur_ver_cnt = total_finding_verification_receipts(f);
            let prev_ver_cnt = last_repaired_ver_counts.get(&f.id).copied().unwrap_or(0);
            if repairs_so_far < MAX_AUTO_REPAIRS_PER_FINDING && cur_ver_cnt > prev_ver_cnt {
                target_ids.insert(f.id.clone());
                repair_triggers.push((f.id.clone(), cur_ver_cnt));
            }
        }
        if matches!(f.status, FindingStatus::Rejected | FindingStatus::Signed)
            || f.appends_to.is_some()
        {
            continue;
        }
        if let Some(orig) = holmes_kernel::extract_single_finding_origin(f) {
            if f.status == FindingStatus::Candidate {
                origin_candidates
                    .entry(orig.clone())
                    .or_default()
                    .insert(f.id.clone());
            } else if f.status == FindingStatus::Verified {
                origin_verified_companions
                    .entry(orig.clone())
                    .or_default()
                    .insert(f.id.clone());
            }
            origin_class_active
                .entry((orig, format!("{:?}", f.class)))
                .or_default()
                .push(f);
        }
    }

    let mut triggered_origins = BTreeMap::new();
    for (orig, ids) in origin_candidates {
        if ids.len() >= 3 && last_urgent_origin_sets.get(&orig) != Some(&ids) {
            target_ids.extend(ids.iter().cloned());
            // Include already-Verified non-Signed primaries on the same origin in the batch details
            // so Curator sees their `granularity` / `root_cause_key` / `verification` immediately (#108).
            if let Some(ver_ids) = origin_verified_companions.get(&orig) {
                target_ids.extend(ver_ids.iter().cloned());
            }
            triggered_origins.insert(orig, ids);
        }
    }

    // Layer 4 (#108): Cross-granularity or shared-primitive same-Origin + same-FindingClass collision
    // (e.g. Verified `OriginConfig` primary + newly Verified `EndpointLogic` sibling that escaped 0-token dedup).
    for ((orig, class_tag), group) in origin_class_active {
        if group.len() < 2 {
            continue;
        }
        let has_broad_or_rck = group.iter().any(|f| {
            f.granularity != holmes_kernel::FindingGranularity::EndpointLogic
                || f.root_cause_key.is_some()
        });
        let has_shared_prim = {
            let mut seen_prims = BTreeSet::new();
            let mut shared = false;
            for f in &group {
                for p in &f.primitive_ids {
                    if !seen_prims.insert(p.as_str()) {
                        shared = true;
                        break;
                    }
                }
                if shared {
                    break;
                }
            }
            shared
        };
        if !has_broad_or_rck && !has_shared_prim {
            continue;
        }
        let ids: BTreeSet<String> = group.into_iter().map(|f| f.id.clone()).collect();
        let dedup_key = format!("{orig}#class:{class_tag}");
        if last_urgent_origin_sets.get(&dedup_key) != Some(&ids) {
            target_ids.extend(ids.iter().cloned());
            triggered_origins.insert(dedup_key, ids);
        }
    }

    (target_ids, repair_triggers, triggered_origins)
}

pub fn max_case_finding_or_instance_rev(state: &CaseState) -> u64 {
    state
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .map(|f| {
            let max_inst_rev = f
                .instances
                .iter()
                .map(|inst| inst.proposed_at_revision)
                .max()
                .unwrap_or(0);
            f.proposed_at_revision.max(max_inst_rev)
        })
        .max()
        .unwrap_or(0)
}

pub fn should_trigger_auto_curator(
    state: &CaseState,
    last_curated_finding_rev: u64,
) -> Option<u64> {
    if state.operational_state != CaseOperationalState::Active {
        return None;
    }
    let any_ready_or_claimed_intent = state
        .intents
        .values()
        .any(|i| i.status == IntentStatus::Claimed || state.is_intent_claimable_open(i));
    if any_ready_or_claimed_intent {
        return None;
    }
    let max_proposal_rev = max_case_finding_or_instance_rev(state);
    if max_proposal_rev == 0 || max_proposal_rev <= last_curated_finding_rev {
        return None;
    }

    let mut origin_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut has_falsified_candidate = false;
    for f in state.findings.values() {
        if matches!(f.status, FindingStatus::Rejected | FindingStatus::Signed) {
            continue;
        }
        if f.status == FindingStatus::Candidate
            && f.verifications.last().is_some_and(|r| {
                matches!(
                    r.outcome,
                    VerificationOutcome::Falsified | VerificationOutcome::NeedsRepair
                )
            })
        {
            has_falsified_candidate = true;
        }
        if f.instances.iter().any(|inst| {
            matches!(
                inst.status,
                InstanceVerificationStatus::NeedsRepair | InstanceVerificationStatus::Falsified
            )
        }) {
            has_falsified_candidate = true;
        }
        if let Some(orig) = holmes_kernel::extract_single_finding_origin(f) {
            *origin_counts.entry(orig).or_insert(0) += 1;
        }
    }
    let has_multi_on_same_origin = origin_counts.values().any(|&cnt| cnt >= 2);
    (has_multi_on_same_origin || has_falsified_candidate).then_some(max_proposal_rev)
}

/// Pure Lead checkpoint evaluation: returns `Some(prompt)` and mutates signature cursors
/// when Swarm workers drain ready/claimed intents and hit a breakthrough or prerequisite wall.
pub fn check_autonomous_lead_wakeup(
    state: &CaseState,
    baseline_blocked_sig: &mut usize,
    baseline_breakthrough_sig: &mut usize,
) -> Option<String> {
    if state.operational_state != CaseOperationalState::Active {
        return None;
    }
    let any_active_worker_intent = state
        .intents
        .values()
        .any(|i| i.status == IntentStatus::Claimed || state.is_intent_claimable_open(i));
    if any_active_worker_intent {
        return None;
    }

    let (cur_blocked, cur_breakthrough) = compute_lead_signatures(state);
    if cur_breakthrough > *baseline_breakthrough_sig {
        *baseline_breakthrough_sig = cur_breakthrough;
        *baseline_blocked_sig = cur_blocked;
        return Some(
            "[AUTONOMOUS CHECKPOINT — NEW CAPABILITY OR FINDING]\n\
             Swarm workers finished the current wave and recorded new Primitives or Candidate Findings. \
             Review the `[LIVE ATTACK GRAPH WAR-BOARD]`, `RECON_STATE.md`, and `auth_profiles.json`: \
             if multi-role credentials (`user_a`, `user_b`) are available, dispatch high-priority `auth_diff_probe` or `chain` intents \
             across discovered object and business APIs; otherwise synthesize follow-up `chain` intents or report verified results to the Operator."
                .into(),
        );
    }
    if cur_blocked > *baseline_blocked_sig {
        *baseline_blocked_sig = cur_blocked;
        if state
            .intents
            .values()
            .any(crate::stall_guard::is_guard_parked)
        {
            return None;
        }
        return Some(
            "[AUTONOMOUS CHECKPOINT — FRONTIER BLOCKED ON PREREQUISITES]\n\
             Swarm workers have parked intents or hit authentication/capability walls (`Open` Gaps) with no ready tasks left. \
             1) Review extracted JS/API routes in `RECON_STATE.md` and check if any unauthenticated registration, public token endpoint, or `.js.map` leak unlocks the gap; \
             2) If genuine human SSO/MFA credentials are required, write a concise summary to the Operator listing the discovered API surface and requesting two test roles (`user_a`, `user_b`) in `auth_profiles.json` (Auth Credential Vault) for cross-account access-control verification."
                .into(),
        );
    }
    None
}

fn insert_intent_covered_origins(raw_target: &str, out: &mut BTreeSet<String>) {
    out.insert(raw_target.to_string());
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed != raw_target {
        out.insert(trimmed.to_string());
    }
    if let Some(norm) = holmes_kernel::normalize_web_origin_url(trimmed) {
        out.insert(norm);
    }
    out.extend(holmes_kernel::extract_target_web_origins(trimmed));

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let authority_end = trimmed
            .find("://")
            .map(|idx| idx + 3)
            .and_then(|start| {
                trimmed[start..]
                    .find(['/', '?', '#'])
                    .map(|rel| start + rel)
            })
            .unwrap_or(trimmed.len());
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(&trimmed[..authority_end]) {
            out.insert(norm);
        }
    } else if !trimmed.contains(char::is_whitespace)
        && !trimmed.contains('/')
        && !trimmed.contains("://")
    {
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some((ipv6_host, after)) = rest.split_once(']')
                && let Some(port_s) = after.strip_prefix(':')
            {
                let scheme = match port_s {
                    "443" => Some("https"),
                    "80" => Some("http"),
                    _ => None,
                };
                if let Some(sc) = scheme
                    && let Some(norm) =
                        holmes_kernel::normalize_web_origin_url(&format!("{sc}://[{ipv6_host}]"))
                {
                    out.insert(norm);
                }
            }
        } else if let Some((h, port_s)) = trimmed.rsplit_once(':')
            && !h.contains(':')
            && !h.is_empty()
        {
            let scheme = match port_s {
                "443" => Some("https"),
                "80" => Some("http"),
                _ => None,
            };
            if let Some(sc) = scheme
                && let Some(norm) = holmes_kernel::normalize_web_origin_url(&format!("{sc}://{h}"))
            {
                out.insert(norm);
            }
        }
    }
}

/// `E0 (OriginBaselineSeed)`: detects uncovered in-scope `WebOrigin`s or open queue ban/goal hygiene work.
pub fn evaluate_e0_origin_baseline_seed(state: &CaseState) -> bool {
    evaluate_e0_origin_baseline_seed_with_options(state, true)
}

pub fn evaluate_e0_origin_baseline_seed_with_options(
    state: &CaseState,
    allow_auto_origin_baseline: bool,
) -> bool {
    if state.operational_state == CaseOperationalState::Stopped {
        return false;
    }
    if allow_auto_origin_baseline {
        let focus_set: BTreeSet<&str> = state.focus_targets.iter().map(String::as_str).collect();
        let has_focus_filter =
            !focus_set.is_empty() && state.targets.keys().any(|k| focus_set.contains(k.as_str()));
        let mut candidate_origins: Vec<(&str, String)> = Vec::new();
        let mut seen_origins: BTreeSet<String> = BTreeSet::new();
        for (key, target) in &state.targets {
            if has_focus_filter && !focus_set.contains(key.as_str()) {
                continue;
            }
            let Some(norm_orig) = holmes_kernel::canonical_origin_dedup_key(target) else {
                continue;
            };
            if seen_origins.insert(norm_orig.clone()) {
                candidate_origins.push((key.as_str(), norm_orig));
            }
        }
        if !candidate_origins.is_empty() {
            let mut covered_keys_and_origins: BTreeSet<String> = BTreeSet::new();
            for i in state.intents.values() {
                if let Some(t) = i.target.as_deref() {
                    insert_intent_covered_origins(t, &mut covered_keys_and_origins);
                }
            }
            for (key, norm_orig) in &candidate_origins {
                if !covered_keys_and_origins.contains(*key)
                    && !covered_keys_and_origins.contains(norm_orig.as_str())
                {
                    return true;
                }
            }
        }
    }
    state.intents.values().any(|i| {
        i.status == IntentStatus::Open
            && (crate::tools::operator_ban_reason_for_intent(state, i).is_some()
                || (i.goal_id.is_some() && i.priority < 95))
    })
}

/// `E1 (LeadCheckpointWakeup)`: pure autonomous Lead checkpoint evaluation.
pub fn evaluate_e1_lead_checkpoint_wakeup(
    state: &CaseState,
    enable_swarm: bool,
    lead_has_engaged: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    elapsed_since_last_lead_turn: Duration,
) -> Option<LeadWakeupDecision> {
    if !enable_swarm
        || !lead_has_engaged
        || inflight.lead_busy
        || cursors.lead_auto_wakeups_this_cycle >= 2
    {
        return None;
    }
    let mut next_blocked = cursors.lead_blocked_sig;
    let mut next_breakthrough = cursors.lead_breakthrough_sig;
    let prompt = check_autonomous_lead_wakeup(state, &mut next_blocked, &mut next_breakthrough)?;
    if elapsed_since_last_lead_turn < LEAD_AUTO_WAKEUP_COOLDOWN {
        return Some(LeadWakeupDecision::WaitCooldown(
            LEAD_AUTO_WAKEUP_COOLDOWN.saturating_sub(elapsed_since_last_lead_turn),
        ));
    }
    Some(LeadWakeupDecision::Fire {
        prompt,
        next_blocked_sig: next_blocked,
        next_breakthrough_sig: next_breakthrough,
    })
}

/// `E2 (WorkerIntentClaim)`: selects best claimable `(Intent, revision)` for an idle worker.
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
    let candidates = state.next_claimable_intents(worker_id, now_ms, 8);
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
                            IntentKind::DeepDive | IntentKind::Chain | IntentKind::ProbeSynthesis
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

/// `E3 (PendingVerification)`: detects findings and child instances needing clean-context replay,
/// bounded by `MAX_CONCURRENT_VERIFIERS` concurrent active verifier slots (`#104`).
pub fn evaluate_e3_pending_verification(
    state: &CaseState,
    auto_verify_findings: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
) -> Vec<VerifierTarget> {
    if !auto_verify_findings || state.operational_state != CaseOperationalState::Active {
        return Vec::new();
    }
    let available_slots = MAX_CONCURRENT_VERIFIERS.saturating_sub(inflight.active_verifiers.len());
    if available_slots == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(available_slots);
    for f in state.findings.values() {
        let finding_eligible = f.proposed_at_revision > cursors.mission_started_rev
            || cursors.dispatched_verifier_specs.contains_key(&f.id)
            || !f.verifications.is_empty();
        if finding_eligible
            && let Some(spec_hash) = f.needs_verification_for_current_spec()
            && !inflight.active_verifiers.contains(&f.id)
            && cursors.dispatched_verifier_specs.get(&f.id) != Some(&spec_hash)
        {
            out.push(VerifierTarget {
                key: f.id.clone(),
                spec_hash,
            });
            if out.len() >= available_slots {
                return out;
            }
        }
        for (iid, spec_hash) in f.instances_needing_verification() {
            let key = format!("{}#{}", f.id, iid);
            let inst_eligible = finding_eligible
                || cursors.dispatched_verifier_specs.contains_key(&key)
                || f.instances.iter().any(|inst| {
                    inst.id == iid
                        && (inst.proposed_at_revision > cursors.mission_started_rev
                            || !inst.verifications.is_empty())
                });
            if inst_eligible
                && !inflight.active_verifiers.contains(&key)
                && cursors.dispatched_verifier_specs.get(&key) != Some(&spec_hash)
            {
                out.push(VerifierTarget { key, spec_hash });
                if out.len() >= available_slots {
                    return out;
                }
            }
        }
    }
    out
}

/// `E4 (UrgentMicroCurator)`: fires immediately on `NeedsRepair` hints or >= 3 unmerged origin candidates.
pub fn evaluate_e4_urgent_micro_curator(
    state: &CaseState,
    auto_curator_enabled: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
) -> Option<UrgentCuratorPlan> {
    if !auto_curator_enabled || inflight.curator_busy {
        return None;
    }
    let (target_ids, repair_triggers, triggered_origins) = collect_urgent_micro_curator_targets(
        state,
        &cursors.auto_repair_counts,
        &cursors.last_repaired_ver_counts,
        &cursors.last_urgent_origin_sets,
    );
    (!target_ids.is_empty()).then_some(UrgentCuratorPlan {
        target_ids,
        repair_triggers,
        triggered_origins,
    })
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

/// `E5 (StrategistSchedule)`: pure cognitive-signature + backpressure + exact cooldown scheduler.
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
    if is_information_scarcity_pivot_ready(state, cursors) {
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

/// `E6 (DrainAutoCurator)`: triggers managed consolidation pass when all actors are idle.
pub fn evaluate_e6_drain_auto_curator(
    state: &CaseState,
    auto_curator_enabled: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
) -> Option<u64> {
    if !auto_curator_enabled
        || !inflight.all_idle()
        || cursors.curator_runs_done >= MAX_AUTO_CURATOR_RUNS_PER_MISSION
    {
        return None;
    }
    should_trigger_auto_curator(state, cursors.last_curated_finding_rev)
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

fn clip_utf8_bytes(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

fn extract_first_audit_origin(entry: &str) -> Option<String> {
    if let Some(orig) = holmes_kernel::extract_target_web_origins(entry)
        .into_iter()
        .next()
    {
        return Some(orig);
    }
    for tok in entry.split([' ', '\t', ',', ';', '|', '(', ')', '[', ']', '`', '\'', '"']) {
        let cleaned = tok.trim();
        if (cleaned.starts_with("http://") || cleaned.starts_with("https://"))
            && let Some(orig) = holmes_kernel::normalize_web_origin_url(cleaned)
        {
            return Some(orig);
        }
    }
    None
}

pub use evaluate_e5_strategist_schedule as evaluate_e5_strategist_wakeup;

fn sample_falsification_critic_intents(state: &CaseState, max_samples: usize) -> Vec<String> {
    if max_samples == 0 {
        return Vec::new();
    }
    let mut ranked: Vec<(u8, std::cmp::Reverse<u64>, String)> = state
        .intents
        .values()
        .filter(|i| {
            matches!(
                i.status,
                IntentStatus::Completed | IntentStatus::Exhausted | IntentStatus::Parked
            )
        })
        .filter_map(|i| {
            let sv = i.settlement_verdict.as_ref()?;
            let tier = match sv {
                holmes_kernel::SettlementVerdict::Narrowed { .. } => {
                    let high_risk = i.risk_area.as_deref().is_some_and(|ra| {
                        matches!(
                            ra,
                            "idor_bac" | "business_logic" | "authn_session" | "ssrf" | "sqli"
                        )
                    });
                    if high_risk { 0 } else { 1 }
                }
                holmes_kernel::SettlementVerdict::Opaque { raw_hashes, .. } => {
                    if !raw_hashes.is_empty() || !i.evidence_artifact_hashes.is_empty() {
                        2
                    } else {
                        3
                    }
                }
                holmes_kernel::SettlementVerdict::GateBlocked { .. } => 4,
                holmes_kernel::SettlementVerdict::ReconMapped { .. }
                | holmes_kernel::SettlementVerdict::Broken { .. } => return None,
            };
            Some((tier, std::cmp::Reverse(i.updated_at_revision), i.id.clone()))
        })
        .collect();
    ranked.sort();
    ranked
        .into_iter()
        .take(max_samples)
        .map(|(_, _, id)| id)
        .collect()
}

/// `E8 (CompletionGate)`: pure coverage-backed completion gate evaluated once all active actors,
/// verifications, approvals, and wakeup timers have settled (`#105`, `#106`).
pub fn evaluate_e8_completion_gate(
    state: &CaseState,
    enable_strategist: bool,
    endpoint_or_risk_ledger_enabled: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    has_pending_wakeup_timer: bool,
) -> Option<CompletionGateDecision> {
    evaluate_e8_completion_gate_with_options(
        state,
        enable_strategist,
        false,
        endpoint_or_risk_ledger_enabled,
        false,
        false,
        &holmes_kernel::EvolutionTuning::default(),
        inflight,
        cursors,
        has_pending_wakeup_timer,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_e8_completion_gate_with_options(
    state: &CaseState,
    e8_enabled: bool,
    directed_mode: bool,
    endpoint_or_risk_ledger_enabled: bool,
    falsification_gate: bool,
    falsification_critic: bool,
    tuning: &holmes_kernel::EvolutionTuning,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    has_pending_wakeup_timer: bool,
) -> Option<CompletionGateDecision> {
    if !e8_enabled
        || state.operational_state != CaseOperationalState::Active
        || !inflight.all_idle()
        || inflight.estate_busy
        || has_pending_wakeup_timer
    {
        return None;
    }

    let audit = state.completion_audit();
    let v45_honest_gate = falsification_gate || falsification_critic;
    if audit.active_or_claimed_intents != 0
        || audit.guard_parked_intents_count != 0
        || audit.pending_verifications_count != 0
        || state.pending_approvals_count() != 0
        || !evaluate_e3_pending_verification(state, true, inflight, cursors).is_empty()
    {
        return None;
    }
    if !v45_honest_gate {
        if audit.settled_intents_count == 0 || audit.parked_intents_count != 0 {
            return None;
        }
    } else if audit.settled_intents_count == 0
        && audit.gate_blocked_intents.is_empty()
        && audit.parked_intents_count == 0
    {
        return None;
    }

    let has_sweepable_gaps = if directed_mode {
        !audit.open_risk_follow_ups.is_empty()
    } else {
        !v45_honest_gate
            || !audit.unprobed_write_endpoints.is_empty()
            || !audit.single_role_auth_gaps.is_empty()
            || !audit.open_risk_follow_ups.is_empty()
            || audit.unprobed_read_endpoints_count > 0
            || (state.endpoints.is_empty()
                && audit.settled_intents_count > 0
                && audit.opaque_surfaces.is_empty()
                && audit.gate_blocked_intents.is_empty())
    };

    if !audit.is_coverage_satisfied
        && endpoint_or_risk_ledger_enabled
        && cursors.completion_sweep_runs == 0
        && audit.settled_intents_count > 0
        && has_sweepable_gaps
    {
        let target = if directed_mode {
            audit
                .open_risk_follow_ups
                .iter()
                .find_map(|s| extract_first_audit_origin(s))
                .filter(|orig| state.focus_targets.is_empty() || state.matches_focus_targets(orig))
                .or_else(|| state.focus_targets.first().cloned())
                .or_else(|| state.targets.keys().next().cloned())
        } else {
            audit
                .unprobed_write_endpoints
                .iter()
                .chain(audit.single_role_auth_gaps.iter())
                .chain(audit.open_risk_follow_ups.iter())
                .find_map(|s| extract_first_audit_origin(s))
                .filter(|orig| state.focus_targets.is_empty() || state.matches_focus_targets(orig))
                .or_else(|| state.focus_targets.first().cloned())
                .or_else(|| state.targets.keys().next().cloned())
        };

        let mut facts_parts = Vec::new();
        if !directed_mode && !audit.unprobed_write_endpoints.is_empty() {
            let items: Vec<String> = audit
                .unprobed_write_endpoints
                .iter()
                .take(6)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "unprobed_write({}): [{}]",
                audit.unprobed_write_endpoints.len(),
                items.join(", ")
            ));
        }
        if !directed_mode && !audit.single_role_auth_gaps.is_empty() {
            let items: Vec<String> = audit
                .single_role_auth_gaps
                .iter()
                .take(4)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "single_role_auth_gaps({}): [{}]",
                audit.single_role_auth_gaps.len(),
                items.join(", ")
            ));
        }
        if !audit.open_risk_follow_ups.is_empty() {
            let items: Vec<String> = audit
                .open_risk_follow_ups
                .iter()
                .take(4)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "open_risk_follow_ups({}): [{}]",
                audit.open_risk_follow_ups.len(),
                items.join(", ")
            ));
        }
        let raw_facts = if facts_parts.is_empty() {
            format!(
                "Coverage gate gaps remain (endpoints={}, unprobed_read={}, risk_cells={}); inspect RECON_STATE.md & auth_profiles.json",
                state.endpoints.len(),
                audit.unprobed_read_endpoints_count,
                state.risk_coverage.len(),
            )
        } else {
            format!(
                "{}; inspect RECON_STATE.md & auth_profiles.json",
                facts_parts.join("; ")
            )
        };
        let facts_clipped = clip_utf8_bytes(&raw_facts, 400);
        let scope_label = target
            .as_deref()
            .map(|t| clip_utf8_bytes(t, 64))
            .unwrap_or_else(|| "in-scope targets".into());
        let deliverable = if falsification_gate {
            "Propose reproducible flaws via `propose_finding`, close risk cells via `record_risk_coverage`, update `RECON_STATE.md`, and settle via `complete_intent` with a structured `verdict` (`narrowed | broken | opaque | gate_blocked`) grounded in on-wire `artifact_hashes`."
        } else {
            "Propose reproducible flaws via `propose_finding`, close risk cells via `record_risk_coverage`, and update `RECON_STATE.md`."
        };
        let single_mandate = if directed_mode {
            "Resolve remaining `needs_follow_up` risk cells (`record_risk_coverage`) on the directed target scope without site-wide blind crawling."
        } else {
            "Exercise remaining discovered write endpoints (within non-destructive read/validation bounds), run cross-role `auth_diff_probe` on single-role authenticated routes, and resolve `needs_follow_up` risk cells (`record_risk_coverage`)."
        };
        let raw_desc = format!(
            "[Known Facts & Tool/Session] {facts_clipped}. | \
             [Single Mandate] {single_mandate} | \
             [Scope] {scope_label}. | \
             [Deliverable] {deliverable}"
        );
        let description = clip_utf8_bytes(&raw_desc, 900);
        return Some(CompletionGateDecision::SeedCoverageSweep {
            target,
            title: "Final coverage-gate verification sweep".into(),
            description,
        });
    }

    if falsification_critic && cursors.e8_critic_rounds_in_cycle < tuning.max_e8_critic_rounds {
        let sampled_ids = sample_falsification_critic_intents(state, tuning.max_critic_samples);
        if !sampled_ids.is_empty() {
            return Some(CompletionGateDecision::RunFalsificationCritic {
                intent_ids: sampled_ids,
            });
        }
    }

    if v45_honest_gate {
        let directed_satisfied = audit.settled_intents_count > 0
            && audit.active_or_claimed_intents == 0
            && audit.parked_intents_count == 0
            && audit.guard_parked_intents_count == 0
            && audit.open_risk_follow_ups.is_empty()
            && !audit.critic_inconclusive
            && audit.opaque_surfaces.is_empty()
            && audit.gate_blocked_intents.is_empty();
        let gate_satisfied = if directed_mode {
            directed_satisfied
        } else {
            audit.is_coverage_satisfied
                && !audit.critic_inconclusive
                && audit.opaque_surfaces.is_empty()
                && audit.gate_blocked_intents.is_empty()
                && audit.parked_intents_count == 0
        };
        if gate_satisfied {
            if !cursors.completion_announced_in_cycle {
                let active_findings_count = state
                    .findings
                    .values()
                    .filter(|f| f.status != FindingStatus::Rejected)
                    .count();
                let verified_findings_count = state
                    .findings
                    .values()
                    .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
                    .count();
                let summary_banner = format!(
                    "✅ **[案件自动完测结案审计]** 所有活跃任务与独立复现已收敛结案：已收敛意图 `{}` 项 | 已追踪端点 `{}` 处 | 风险覆盖矩阵 `{}` 格 | 有效漏洞 `{}` 个（已验证/签发 `{}` 个）| 未闭环目标 `{}` 项。",
                    audit.settled_intents_count,
                    state.endpoints.len(),
                    state.risk_coverage.len(),
                    active_findings_count,
                    verified_findings_count,
                    audit.unclosed_goals_count,
                );
                return Some(CompletionGateDecision::MarkCompleted { summary_banner });
            }
        } else {
            let max_intent_updated_rev = state
                .intents
                .values()
                .map(|i| i.updated_at_revision)
                .max()
                .unwrap_or(0);
            let partial_note_stale_or_missing = match state
                .notes
                .get(holmes_kernel::PARTIAL_COMPLETION_GATE_NOTE_ID)
            {
                None => true,
                Some(note) => note.recorded_at_revision < max_intent_updated_rev,
            };
            if !cursors.completion_announced_in_cycle && partial_note_stale_or_missing {
                let header =
                    if audit.phase == holmes_kernel::CaseExecutionPhase::BlockedOnPrerequisites {
                        "⏸️ **[案件阶段性收敛 · 外部前置受阻]**"
                    } else {
                        "⚠️ **[案件阶段性收敛 · 待人工复核]**"
                    };
                let summary_banner = format!(
                    "{header} 活跃队列已排空，但仍存在未闭环盲区或外部受阻项，未标记为完测结案：未测写端点(`unprobed_write_endpoints`) `{}` 处 | 单角色鉴权缺口(`single_role_auth_gaps`) `{}` 处 | 待跟进风险格(`open_risk_follow_ups`) `{}` 格 | 不透明受阻面(`opaque_surfaces`) `{}` 处 | 前置受阻意图(`gate_blocked_intents`) `{}` 项 | 审计存疑(`critic_inconclusive`) `{}`。",
                    audit.unprobed_write_endpoints.len(),
                    audit.single_role_auth_gaps.len(),
                    audit.open_risk_follow_ups.len(),
                    audit.opaque_surfaces.len(),
                    audit.gate_blocked_intents.len(),
                    audit.critic_inconclusive,
                );
                return Some(CompletionGateDecision::MarkPartialConvergence { summary_banner });
            }
        }
        return None;
    }

    if !cursors.completion_announced_in_cycle {
        let active_findings_count = state
            .findings
            .values()
            .filter(|f| f.status != FindingStatus::Rejected)
            .count();
        let verified_findings_count = state
            .findings
            .values()
            .filter(|f| matches!(f.status, FindingStatus::Verified | FindingStatus::Signed))
            .count();
        let summary_banner = format!(
            "✅ **[案件自动完测结案审计]** 所有活跃任务与独立复现已收敛结案：已收敛意图 `{}` 项 | 已追踪端点 `{}` 处 | 风险覆盖矩阵 `{}` 格 | 有效漏洞 `{}` 个（已验证/签发 `{}` 个）| 未闭环目标 `{}` 项。",
            audit.settled_intents_count,
            state.endpoints.len(),
            state.risk_coverage.len(),
            active_findings_count,
            verified_findings_count,
            audit.unclosed_goals_count,
        );
        return Some(CompletionGateDecision::MarkCompleted { summary_banner });
    }

    None
}
