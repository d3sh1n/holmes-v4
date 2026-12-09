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
pub const ESTATE_PROJECTION_DEBOUNCE: Duration = Duration::from_secs(3);
pub const MAX_AUTO_DEEP_STRIKES_PER_CASE: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchitectMilestone {
    /// Milestone 1 (`E5:recon_fanout`): Initial Phase-1 recon settled -> group discovered routes by
    /// cohesive business module into `IntentKind::ModuleMap` (`6-10` ops, `HttpCore`) and seed
    /// `2..=5` falsifiable Business Campaign `Goals`.
    ReconFanout,
    /// Milestone 2 (`E5:capability_or_internal_asset_unlock`): `credential_epoch` advanced or
    /// `fixture_bag.internal_target_candidates` grew -> synthesize `Read -> Fetch/Auth Sink` (`G7`)
    /// chains and newly unlocked authenticated `ModuleMap` intents.
    CapabilityOrInternalAssetUnlock,
    /// Milestone 3 (`E5:module_batch_drained`): All Stage-1 `ModuleMap` intents drained -> synthesize
    /// bidirectional `Write -> Render` & `Read -> Fetch` second-order `DeepStrike` chains +
    /// multi-step transaction state-machine `DeepStrike`s (`setup_chain`, `G9`) and close `Goals`.
    ModuleBatchDrained,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriageSynthesisPlan {
    pub intents_to_upsert: Vec<Intent>,
    pub blocked_edges_to_upsert: Vec<holmes_kernel::BlockedEdge>,
    pub resolved_leads: Vec<holmes_kernel::AnomalyLead>,
}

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
    /// Materialize open `AnomalyLead`s (under the `DeepStrike` quota cap & anti-storm valves)
    /// before evaluating final Case closure.
    MaterializeAnomalyLeads,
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
    /// Queue drained with residual coverage debt, `ExplicitBlockedEdges`, `Opaque` surfaces, `GateBlocked` prerequisites, or `critic_inconclusive`.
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

/// True when `intent.target` explicitly points at a session-invalidating / credential-mutating
/// endpoint (`/logout`, `/signout`, `/password`, `/reset-password`, `/token/revoke`, `/revoke`,
/// `/mfa`, `/deactivate`) requiring an exclusive origin `SessionMutationLease` (`v4.1.1`).
///
/// Note: Intentionally inspects `intent.target` (not free-form prose `title` / `description`) so
/// broad origin-scoped recon or reset-token analysis intents mentioning `/logout` or `reset-password`
/// in prose checklists do not inadvertently hold a whole-origin mutex.
pub fn is_session_mutating_intent(intent: &Intent) -> bool {
    intent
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
    !matches!(intent.status, IntentStatus::Open | IntentStatus::Claimed)
        && (intent.status == IntentStatus::Completed || intent.settlement_verdict.is_some())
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
                && !matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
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

fn is_valid_64_hex_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn stable_hex_hash(input: &str, hex_len: usize) -> String {
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0x84222325cbf29ce4;
    for &b in input.as_bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x100000001b3);
        h2 = h2
            .wrapping_add(u64::from(b))
            .wrapping_mul(0x9e3779b97f4a7c15);
        h2 ^= h2 >> 30;
    }
    let full = format!("{h1:016x}{h2:016x}");
    full[..hex_len.min(full.len())].to_string()
}

fn infer_oracle_risk_area(sig_lc: &str) -> &'static str {
    if [
        "sql",
        "syntax",
        "mysql",
        "postgres",
        "sqlite",
        "ora-",
        "odbc",
        "jdbc",
        "prisma",
        "sequelize",
        "hibernate",
    ]
    .iter()
    .any(|kw| sig_lc.contains(kw))
    {
        "sqli"
    } else {
        "info_leak"
    }
}

fn extract_lead_origin_and_module(surface_key: &str) -> (Option<String>, String) {
    let origin = holmes_kernel::extract_target_web_origins(surface_key)
        .into_iter()
        .next()
        .or_else(|| extract_first_audit_origin(surface_key));
    let mut module_prefix = String::new();
    if let Some(ref orig) = origin {
        for tok in surface_key.split_whitespace() {
            if let Some(rest) = tok.strip_prefix(orig.as_str()) {
                let path = rest.split(['?', '#', '[']).next().unwrap_or(rest).trim();
                let segs: Vec<&str> = path
                    .split('/')
                    .filter(|s| {
                        !s.is_empty()
                            && !s.starts_with('{')
                            && !s.starts_with(':')
                            && !s.bytes().all(|b| b.is_ascii_digit())
                    })
                    .collect();
                module_prefix = match segs.as_slice() {
                    [a, b, c, ..]
                        if a.eq_ignore_ascii_case("api")
                            && (b.starts_with('v')
                                && b[1..].bytes().all(|ch| ch.is_ascii_digit())) =>
                    {
                        format!("/{a}/{b}/{c}")
                    }
                    [a, b, ..] if a.eq_ignore_ascii_case("api") => format!("/{a}/{b}"),
                    [a, ..] => format!("/{a}"),
                    [] => String::new(),
                };
                break;
            }
        }
    }
    (origin, module_prefix)
}

fn extract_concrete_target_from_surface_key(
    state: &CaseState,
    surface_key: &str,
) -> Option<String> {
    for tok in surface_key.split_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '[' | ']' | '(' | ')' | ',' | ';'));
        if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
            return Some(cleaned.to_string());
        }
    }
    extract_first_audit_origin(surface_key)
        .or_else(|| state.focus_targets.first().cloned())
        .or_else(|| state.targets.keys().next().cloned())
}

fn infer_lead_risk_area(lead: &holmes_kernel::AnomalyLead) -> &'static str {
    use holmes_kernel::AnomalyLeadKind;
    let rcp = lead.root_cause_prefix.to_ascii_lowercase();
    for canonical in [
        "idor_bac",
        "authn_session",
        "sqli",
        "xss",
        "ssrf",
        "cmdi",
        "path_traversal",
        "mass_assignment",
        "business_logic",
        "file_upload",
        "cors_misconfig",
        "info_leak",
        "crypto_protocol",
    ] {
        if rcp.contains(canonical) {
            return canonical;
        }
    }
    match lead.kind {
        AnomalyLeadKind::CrossRoleBusinessLeak => "idor_bac",
        AnomalyLeadKind::CapabilityUnlock => "authn_session",
        AnomalyLeadKind::CrossModuleDataflow => {
            let s = lead.summary.to_ascii_lowercase();
            if s.contains("xss") || s.contains("render") {
                "xss"
            } else {
                "ssrf"
            }
        }
        AnomalyLeadKind::Auth5xxVsAnon4xx => "business_logic",
        AnomalyLeadKind::StateTransitionAnomaly | AnomalyLeadKind::HypothesisDriven => {
            "business_logic"
        }
        AnomalyLeadKind::ErrorOracleFastVerify => "sqli",
    }
}

/// Deterministic 0-Token post-intent anomaly triage & anti-storm synthesis (`v4.1` Wave 4):
/// 1. Converts unfiled `footprint.error_oracles` into at most 1 lean `IntentKind::Verify` (`4`-turn)
///    intent per `(origin, matched_signature)`;
/// 2. Promotes unresolved `state.anomaly_leads` into `IntentKind::DeepStrike` (or `Verify`) while
///    enforcing Valve 1 (`SchemaRejected` `delta` gate), Valve 2 (`(response_skeleton_hash, root_cause_prefix)`
///    mechanism dedup), Valve 3 (`origin_degraded` / `module_degraded` `5xx` coalescing),
///    Valve 4 (`<= 16` total auto `DeepStrike`s per Case), and Valve 6 (Anti-CAPTCHA -> `BlockedEdge`).
pub fn plan_post_worker_anomaly_triage(
    state: &CaseState,
    footprint: Option<&holmes_runtime::SessionWireFootprint>,
) -> TriageSynthesisPlan {
    let mut plan = TriageSynthesisPlan::default();
    let mut planned_intent_ids: BTreeSet<String> = state.intents.keys().cloned().collect();

    let fallback_setup_chain: Vec<String> = footprint
        .map(|fp| {
            fp.setup_chain
                .iter()
                .filter(|s| !s.trim().is_empty())
                .take(16)
                .map(|s| clip_utf8_bytes(s, 120))
                .collect()
        })
        .unwrap_or_default();

    // 1. Error-Oracle 1-Step Fast Verify (`IntentKind::Verify`).
    if let Some(fp) = footprint {
        for eo in &fp.error_oracles {
            let sig_lc = eo.matched_signature.trim().to_ascii_lowercase();
            if sig_lc.is_empty() {
                continue;
            }
            let origin = holmes_kernel::normalize_web_origin_url(&eo.url)
                .or_else(|| {
                    holmes_kernel::extract_target_web_origins(&eo.surface_key)
                        .into_iter()
                        .next()
                })
                .unwrap_or_else(|| eo.surface_key.trim().to_string());
            let already_filed = state.findings.values().any(|f| {
                f.status != FindingStatus::Rejected
                    && (f.artifact_hashes.contains(&eo.artifact_hash)
                        || ((holmes_kernel::extract_finding_origins(f).contains(&origin)
                            || f.target.contains(&origin))
                            && (f.title.to_ascii_lowercase().contains(&sig_lc)
                                || f.summary.to_ascii_lowercase().contains(&sig_lc))))
            });
            if already_filed {
                continue;
            }
            let active_verify_exists = state.intents.values().any(|i| {
                i.kind == IntentKind::Verify
                    && matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                    && i.target.as_deref().is_some_and(|t| t.contains(&origin))
                    && (i.title.to_ascii_lowercase().contains(&sig_lc)
                        || i.description.to_ascii_lowercase().contains(&sig_lc))
            });
            if active_verify_exists {
                continue;
            }
            let hash12 = stable_hex_hash(&format!("oracle:{origin}:{sig_lc}"), 12);
            let verify_id = format!("int-oracle-verify-{hash12}");
            if !planned_intent_ids.insert(verify_id.clone()) {
                continue;
            }
            let mut ev_hashes = BTreeSet::new();
            if is_valid_64_hex_hash(&eo.artifact_hash)
                && (state.artifacts.is_empty() || state.artifacts.contains_key(&eo.artifact_hash))
            {
                ev_hashes.insert(eo.artifact_hash.clone());
            }
            let title = clip_utf8_bytes(
                &format!(
                    "Fast-verify error oracle ({}) on {} {}",
                    eo.matched_signature, eo.method, eo.url
                ),
                180,
            );
            let description = clip_utf8_bytes(
                &format!(
                    "0-Token WireFootprintExtractor detected backend error oracle `{}` (HTTP {}, role=`{}`, artifact `{}`) on `{} {}`. Confirm deterministic 1-step reproduction (vs baseline control), file via `propose_finding`, and settle via `complete_intent`.",
                    eo.matched_signature, eo.status, eo.role, eo.artifact_hash, eo.method, eo.url
                ),
                480,
            );
            plan.intents_to_upsert.push(Intent {
                id: verify_id,
                title,
                description,
                kind: IntentKind::Verify,
                target: Some(clip_utf8_bytes(&eo.url, 250)),
                priority: 118,
                status: IntentStatus::Open,
                escalation_tier: 2,
                risk_area: Some(infer_oracle_risk_area(&sig_lc).into()),
                tactical_phase: holmes_kernel::TacticalPhase::Phase2CoreImpact,
                surface_profile: holmes_kernel::SurfaceProfile::HttpCore,
                evidence_artifact_hashes: ev_hashes,
                setup_chain: fallback_setup_chain.clone(),
                ..Intent::default()
            });
        }
    }

    // 2. Promote unresolved `state.anomaly_leads` under the 6 Anti-Storm Valves.
    let mut total_auto_strikes = state
        .intents
        .values()
        .filter(|i| i.kind == IntentKind::DeepStrike && i.id.starts_with("int-strike-"))
        .count();
    let mut clusters: BTreeMap<String, Vec<holmes_kernel::AnomalyLead>> = BTreeMap::new();

    for lead in state.anomaly_leads.values().filter(|l| !l.resolved) {
        // Valve 6: Platform Anti-CAPTCHA Hard Gate.
        if crate::tools::is_prohibited_captcha_solver_text(&lead.summary)
            || crate::tools::is_prohibited_captcha_solver_text(&lead.surface_key)
            || crate::tools::is_prohibited_captcha_solver_text(&lead.root_cause_prefix)
        {
            plan.blocked_edges_to_upsert
                .push(holmes_kernel::BlockedEdge {
                    surface_key: clip_utf8_bytes(&lead.surface_key, 512),
                    required_capability: "auth_session".into(),
                    reason:
                        "CAPTCHA/bot-challenge anomaly lead blocked by Valve 6 Anti-CAPTCHA gate."
                            .into(),
                    credential_epoch: state.credential_epoch,
                    waived: false,
                });
            let mut resolved = lead.clone();
            resolved.resolved = true;
            plan.resolved_leads.push(resolved);
            continue;
        }

        // Valve 1: `SchemaRejected` / blocked-surface `delta` gate.
        if state.is_surface_blocked_without_delta(
            &lead.surface_key,
            false,
            false,
            state.credential_epoch,
        ) {
            let mut resolved = lead.clone();
            resolved.resolved = true;
            plan.resolved_leads.push(resolved);
            continue;
        }

        // Skip duplicate escalation if a non-rejected Finding already cites this lead's wire proof.
        if !lead.evidence_artifact_hashes.is_empty()
            && state.findings.values().any(|f| {
                f.status != FindingStatus::Rejected
                    && !f
                        .artifact_hashes
                        .is_disjoint(&lead.evidence_artifact_hashes)
            })
        {
            let mut resolved = lead.clone();
            resolved.resolved = true;
            plan.resolved_leads.push(resolved);
            continue;
        }

        if lead.kind == holmes_kernel::AnomalyLeadKind::ErrorOracleFastVerify {
            let hash12 = stable_hex_hash(lead.surface_key.trim(), 12);
            let verify_id = format!("int-oracle-verify-{hash12}");
            if planned_intent_ids.insert(verify_id.clone()) {
                let mut ev_hashes = BTreeSet::new();
                for h in &lead.evidence_artifact_hashes {
                    if is_valid_64_hex_hash(h)
                        && (state.artifacts.is_empty() || state.artifacts.contains_key(h))
                    {
                        ev_hashes.insert(h.clone());
                    }
                }
                let setup_chain = if !lead.setup_chain.is_empty() {
                    lead.setup_chain
                        .iter()
                        .take(16)
                        .map(|s| clip_utf8_bytes(s, 120))
                        .collect()
                } else {
                    fallback_setup_chain.clone()
                };
                plan.intents_to_upsert.push(Intent {
                    id: verify_id,
                    title: clip_utf8_bytes(
                        &format!("Fast-verify error oracle on {}", lead.surface_key),
                        180,
                    ),
                    description: clip_utf8_bytes(
                        &format!(
                            "Error-oracle fast verification on `{}`: {}. Confirm 1-step reproduction, file via `propose_finding`, and close via `complete_intent`.",
                            lead.surface_key,
                            if lead.summary.trim().is_empty() {
                                "backend error signature observed"
                            } else {
                                lead.summary.trim()
                            }
                        ),
                        480,
                    ),
                    kind: IntentKind::Verify,
                    target: extract_concrete_target_from_surface_key(state, &lead.surface_key),
                    priority: 118,
                    status: IntentStatus::Open,
                    escalation_tier: 2,
                    risk_area: Some("sqli".into()),
                    tactical_phase: holmes_kernel::TacticalPhase::Phase2CoreImpact,
                    surface_profile: lead.suggested_profile,
                    evidence_artifact_hashes: ev_hashes,
                    setup_chain,
                    ..Intent::default()
                });
            }
            let mut resolved = lead.clone();
            resolved.resolved = true;
            plan.resolved_leads.push(resolved);
            continue;
        }

        // Valve 3 (`5xx` `origin_degraded` / `module_degraded` coalescing) + Valve 2 (Mechanism dedup).
        let (origin_opt, module_prefix) = extract_lead_origin_and_module(&lead.surface_key);
        let is_5xx_lead = lead.kind == holmes_kernel::AnomalyLeadKind::Auth5xxVsAnon4xx
            || lead.root_cause_prefix.to_ascii_lowercase().contains("5xx")
            || lead.summary.contains("HTTP 5");
        let strike_id = if is_5xx_lead
            && let Some(ref orig) = origin_opt
            && state.is_origin_degraded(orig)
        {
            format!("int-strike-5xxdiag-{}", stable_hex_hash(orig, 10))
        } else if is_5xx_lead
            && let Some(ref orig) = origin_opt
            && !module_prefix.is_empty()
            && state.is_module_degraded(orig, &module_prefix)
        {
            format!(
                "int-strike-5xxdiag-{}",
                stable_hex_hash(&format!("{orig}{module_prefix}"), 10)
            )
        } else {
            let cluster_sig = match lead.dedup_key() {
                Some((skel, rcp)) => format!("mech:{skel}:{rcp}"),
                None => format!(
                    "surf:{}:{:?}",
                    lead.surface_key.trim().to_ascii_lowercase(),
                    lead.kind
                ),
            };
            format!("int-strike-{}", stable_hex_hash(&cluster_sig, 12))
        };
        clusters.entry(strike_id).or_default().push(lead.clone());
    }

    for (strike_id, grouped) in clusters {
        if state.intents.contains_key(&strike_id) || planned_intent_ids.contains(&strike_id) {
            for mut l in grouped {
                l.resolved = true;
                plan.resolved_leads.push(l);
            }
            continue;
        }
        // Valve 4: Total auto-synthesized `DeepStrike` quota cap (`<= 16` per Case).
        if total_auto_strikes >= MAX_AUTO_DEEP_STRIKES_PER_CASE {
            break;
        }
        planned_intent_ids.insert(strike_id.clone());
        total_auto_strikes += 1;

        let primary = &grouped[0];
        let profile = grouped
            .iter()
            .map(|l| l.suggested_profile)
            .max()
            .unwrap_or(primary.suggested_profile);
        let mut setup_chain: Vec<String> = Vec::new();
        for l in &grouped {
            for step in &l.setup_chain {
                let cleaned = clip_utf8_bytes(step, 120);
                if !cleaned.is_empty() && !setup_chain.contains(&cleaned) && setup_chain.len() < 16
                {
                    setup_chain.push(cleaned);
                }
            }
        }
        if setup_chain.is_empty() {
            setup_chain = fallback_setup_chain.clone();
        }
        let mut ev_hashes = BTreeSet::new();
        for l in &grouped {
            for h in &l.evidence_artifact_hashes {
                if ev_hashes.len() < 16
                    && is_valid_64_hex_hash(h)
                    && (state.artifacts.is_empty() || state.artifacts.contains_key(h))
                {
                    ev_hashes.insert(h.clone());
                }
            }
        }
        let surfaces: Vec<String> = grouped
            .iter()
            .map(|l| clip_utf8_bytes(&l.surface_key, 96))
            .take(3)
            .collect();
        let role_note = primary
            .active_role
            .as_deref()
            .map(|r| format!(" (active_role=`{r}`)"))
            .unwrap_or_default();
        let summary_text = if primary.summary.trim().is_empty() {
            format!("{:?} anomaly escalated from Stage-1 mapping", primary.kind)
        } else {
            clip_utf8_bytes(&primary.summary, 220)
        };
        let is_cap_unlock = primary.kind == holmes_kernel::AnomalyLeadKind::CapabilityUnlock;
        let title = clip_utf8_bytes(
            &format!(
                "DeepStrike {:?} on {} ({} lead{})",
                primary.kind,
                clip_utf8_bytes(&primary.surface_key, 84),
                grouped.len(),
                if grouped.len() == 1 { "" } else { "s" }
            ),
            180,
        );
        let description = clip_utf8_bytes(
            &format!(
                "Focused Stage-2 DeepStrike{role_note} across [{}]: {}. Replay prerequisite `setup_chain` if present, verify exploitability or symmetric guard enforcement, file confirmed flaw via `propose_finding`, and settle via `complete_intent`.",
                surfaces.join(", "),
                summary_text
            ),
            480,
        );
        plan.intents_to_upsert.push(Intent {
            id: strike_id,
            title,
            description,
            kind: IntentKind::DeepStrike,
            target: extract_concrete_target_from_surface_key(state, &primary.surface_key),
            priority: if is_cap_unlock { 140 } else { 112 },
            status: IntentStatus::Open,
            escalation_tier: 2,
            risk_area: Some(infer_lead_risk_area(primary).into()),
            tactical_phase: if is_cap_unlock {
                holmes_kernel::TacticalPhase::Phase1ReconAndKeyUnlock
            } else {
                holmes_kernel::TacticalPhase::Phase2CoreImpact
            },
            surface_profile: profile,
            evidence_artifact_hashes: ev_hashes,
            setup_chain,
            ..Intent::default()
        });
        for mut l in grouped {
            l.resolved = true;
            plan.resolved_leads.push(l);
        }
    }

    plan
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
    let has_exhausted_intent = state
        .intents
        .values()
        .any(|i| i.status == IntentStatus::Exhausted);
    let verdictless_exhausted_count = state
        .intents
        .values()
        .filter(|i| {
            !state.is_intent_out_of_focus(i)
                && i.status == IntentStatus::Exhausted
                && i.settlement_verdict.is_none()
        })
        .count();

    // Materialize open `AnomalyLead`s before closing if under the Case `DeepStrike` quota cap
    // (or when unresolved leads require Valve 1 / Valve 6 / dedup resolution).
    let auto_strikes_count = state
        .intents
        .values()
        .filter(|i| i.kind == IntentKind::DeepStrike && i.id.starts_with("int-strike-"))
        .count();
    if audit.open_anomaly_leads_count > 0 {
        let preview_plan = plan_post_worker_anomaly_triage(state, None);
        if (!preview_plan.intents_to_upsert.is_empty()
            && auto_strikes_count < MAX_AUTO_DEEP_STRIKES_PER_CASE)
            || !preview_plan.blocked_edges_to_upsert.is_empty()
            || !preview_plan.resolved_leads.is_empty()
        {
            return Some(CompletionGateDecision::MaterializeAnomalyLeads);
        }
    }

    if !v45_honest_gate {
        if (audit.settled_intents_count == 0
            && !has_exhausted_intent
            && audit.explicit_blocked_edges.is_empty())
            || audit.parked_intents_count != 0
        {
            return None;
        }
    } else if audit.settled_intents_count == 0
        && !has_exhausted_intent
        && audit.gate_blocked_intents.is_empty()
        && audit.explicit_blocked_edges.is_empty()
        && audit.parked_intents_count == 0
    {
        return None;
    }

    let unblocked_unprobed_writes: Vec<&String> = audit
        .unprobed_write_endpoints
        .iter()
        .filter(|s| {
            !state.is_surface_blocked_without_delta(s, false, false, state.credential_epoch)
        })
        .collect();
    let unblocked_auth_gaps: Vec<&String> = audit
        .single_role_auth_gaps
        .iter()
        .filter(|s| {
            !state.is_surface_blocked_without_delta(s, false, false, state.credential_epoch)
        })
        .collect();
    let has_sweepable_gaps = if directed_mode {
        !audit.open_risk_follow_ups.is_empty()
    } else {
        !v45_honest_gate
            || !unblocked_unprobed_writes.is_empty()
            || !unblocked_auth_gaps.is_empty()
            || !audit.open_risk_follow_ups.is_empty()
            || audit.unprobed_read_endpoints_count > 0
            || audit.unprobed_operations_count > 0
            || (state.endpoints.is_empty()
                && (audit.settled_intents_count > 0 || has_exhausted_intent)
                && audit.opaque_surfaces.is_empty()
                && audit.gate_blocked_intents.is_empty()
                && audit.explicit_blocked_edges.is_empty())
    };
    let sweep_allowed_for_epoch = cursors.completion_sweep_runs == 0
        || cursors
            .last_completion_sweep_epoch
            .is_none_or(|prev_epoch| state.credential_epoch > prev_epoch);

    if !audit.is_coverage_satisfied
        && endpoint_or_risk_ledger_enabled
        && sweep_allowed_for_epoch
        && (audit.settled_intents_count > 0 || has_exhausted_intent)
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
            unblocked_unprobed_writes
                .iter()
                .copied()
                .chain(unblocked_auth_gaps.iter().copied())
                .chain(audit.open_risk_follow_ups.iter())
                .find_map(|s| extract_first_audit_origin(s))
                .filter(|orig| state.focus_targets.is_empty() || state.matches_focus_targets(orig))
                .or_else(|| state.focus_targets.first().cloned())
                .or_else(|| state.targets.keys().next().cloned())
        };

        let mut facts_parts = Vec::new();
        if !directed_mode && !unblocked_unprobed_writes.is_empty() {
            let items: Vec<String> = unblocked_unprobed_writes
                .iter()
                .take(6)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "unprobed_write({}): [{}]",
                unblocked_unprobed_writes.len(),
                items.join(", ")
            ));
        }
        if !directed_mode && !unblocked_auth_gaps.is_empty() {
            let items: Vec<String> = unblocked_auth_gaps
                .iter()
                .take(4)
                .map(|s| clip_utf8_bytes(s, 96))
                .collect();
            facts_parts.push(format!(
                "single_role_auth_gaps({}): [{}]",
                unblocked_auth_gaps.len(),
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
                "Coverage gate gaps remain (endpoints={}, unprobed_read={}, unprobed_ops={}, epoch={}); inspect RECON_STATE.md & auth_profiles.json",
                state.endpoints.len(),
                audit.unprobed_read_endpoints_count,
                audit.unprobed_operations_count,
                state.credential_epoch,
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
            "Propose reproducible flaws via `propose_finding`, update `RECON_STATE.md`, and settle via `complete_intent(disposition=..., evidence_hashes=[...])`."
        } else {
            "Propose reproducible flaws via `propose_finding` and update `RECON_STATE.md`."
        };
        let single_mandate = if directed_mode {
            "Resolve remaining `needs_follow_up` risk cells on the directed target scope without site-wide blind crawling."
        } else {
            "Exercise remaining discovered write endpoints (within non-destructive read/validation bounds), run cross-role `auth_diff_probe` on single-role authenticated routes, and resolve `needs_follow_up` risk cells."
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

    let has_explicit_blocked_set = !audit.explicit_blocked_edges.is_empty()
        || !audit.gate_blocked_intents.is_empty()
        || !audit.opaque_surfaces.is_empty()
        || (v45_honest_gate && verdictless_exhausted_count > 0);

    if v45_honest_gate || has_explicit_blocked_set {
        let directed_satisfied = audit.settled_intents_count > 0
            && audit.active_or_claimed_intents == 0
            && audit.parked_intents_count == 0
            && audit.guard_parked_intents_count == 0
            && audit.open_risk_follow_ups.is_empty()
            && !audit.critic_inconclusive
            && !has_explicit_blocked_set;
        let gate_satisfied = if directed_mode {
            directed_satisfied
        } else {
            audit.is_coverage_satisfied
                && !audit.critic_inconclusive
                && audit.parked_intents_count == 0
                && !has_explicit_blocked_set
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
                    "✅ **[案件自动完测结案审计]** 所有可达攻击面与独立复现已收敛结案（显式受阻边 `0` 项）：已收敛意图 `{}` 项 | 已评估操作 `{}` 处 | 已追踪端点 `{}` 处 | 风险覆盖矩阵 `{}` 格 | 有效漏洞 `{}` 个（已验证/签发 `{}` 个）| 未闭环目标 `{}` 项。",
                    audit.settled_intents_count,
                    audit.handler_evaluated_operations_count,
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
                        "⚠️ **[案件阶段性收敛 · 待人工复核 (NeedsOperatorReview)]**"
                    };
                let blocked_edges_summary = if audit.explicit_blocked_edges.is_empty() {
                    "无".to_string()
                } else {
                    let preview: Vec<String> = audit
                        .explicit_blocked_edges
                        .iter()
                        .take(6)
                        .map(|e| clip_utf8_bytes(e, 96))
                        .collect();
                    preview.join("; ")
                };
                let summary_banner = format!(
                    "{header} 活跃队列已排空，按「可达完测集 vs 显式受阻集」二分审计转入人工复核（未标记完测结案）：可达已评估操作 `{}` 处 | 显式受阻边(`explicit_blocked_edges`) `{}` 处 [`{}`] | 未测写端点(`unprobed_write_endpoints`) `{}` 处 | 单角色鉴权缺口(`single_role_auth_gaps`) `{}` 处 | 待跟进风险格(`open_risk_follow_ups`) `{}` 格 | 不透明受阻面(`opaque_surfaces`) `{}` 处 | 前置受阻意图(`gate_blocked_intents`) `{}` 项 | 无裁决耗尽意图 `{}` 项 | 审计存疑(`critic_inconclusive`) `{}`。",
                    audit.handler_evaluated_operations_count,
                    audit.explicit_blocked_edges.len(),
                    blocked_edges_summary,
                    audit.unprobed_write_endpoints.len(),
                    audit.single_role_auth_gaps.len(),
                    audit.open_risk_follow_ups.len(),
                    audit.opaque_surfaces.len(),
                    audit.gate_blocked_intents.len(),
                    verdictless_exhausted_count,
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
