use super::{
    MAX_AUTO_CURATOR_RUNS_PER_MISSION, MAX_AUTO_REPAIRS_PER_FINDING, MAX_CONCURRENT_VERIFIERS,
    TopologyInflight, UrgentCuratorPlan, VerifierTarget,
};
use crate::graph::cursors::GraphCursors;
use holmes_kernel::{
    CaseOperationalState, CaseState, Finding, FindingStatus, InstanceVerificationStatus,
    IntentStatus, VerificationOutcome,
};
use std::collections::{BTreeMap, BTreeSet};

pub fn failed_verification_receipt_count(f: &Finding) -> usize {
    f.verifications
        .iter()
        .filter(|r| {
            matches!(
                r.outcome,
                VerificationOutcome::Falsified | VerificationOutcome::NeedsRepair
            )
        })
        .count()
}

pub fn total_finding_verification_receipts(f: &Finding) -> usize {
    f.verifications.len()
        + f.instances
            .iter()
            .map(|inst| inst.verifications.len())
            .sum::<usize>()
}

pub fn inconclusive_receipt_count_for_spec(
    receipts: &[holmes_kernel::VerificationReceipt],
    spec_hash: &str,
) -> usize {
    receipts
        .iter()
        .rev()
        .take_while(|r| {
            r.outcome == VerificationOutcome::Inconclusive
                && r.verification_hash
                    .as_deref()
                    .is_none_or(|h| h == spec_hash)
        })
        .count()
}

pub fn verifier_dispatch_token(spec_hash: &str, inconclusive_count: usize) -> String {
    if inconclusive_count == 0 {
        spec_hash.to_string()
    } else {
        format!("{spec_hash}#retry:{inconclusive_count}")
    }
}

pub fn finding_has_urgent_needs_repair_with_hint(f: &Finding) -> bool {
    if !matches!(f.status, FindingStatus::Rejected | FindingStatus::Signed)
        && f.has_exhausted_inconclusive_retries()
    {
        return true;
    }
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

pub const MAX_SPEC_REPAIR_BATCH_TARGETS: usize = 2;
pub const MAX_SPEC_REPAIR_CONSECUTIVE_ERRORS: u8 = 2;
pub const SPEC_REPAIR_ERROR_BACKOFF_MS: u64 = 30_000;
pub const MAX_AUTO_CURATOR_CONSECUTIVE_ERRORS: u8 = 2;
pub const AUTO_CURATOR_ERROR_BACKOFF_MS: u64 = 30_000;

pub fn collect_urgent_micro_curator_targets(
    state: &CaseState,
    auto_repair_counts: &BTreeMap<String, u8>,
    last_repaired_ver_counts: &BTreeMap<String, usize>,
    _last_urgent_origin_sets: &BTreeMap<String, BTreeSet<String>>,
) -> UrgentCuratorTargets {
    collect_urgent_spec_repair_targets(
        state,
        auto_repair_counts,
        last_repaired_ver_counts,
        &BTreeMap::new(),
        &BTreeMap::new(),
        0,
    )
}

pub fn collect_urgent_spec_repair_targets(
    state: &CaseState,
    auto_repair_counts: &BTreeMap<String, u8>,
    last_repaired_ver_counts: &BTreeMap<String, usize>,
    spec_repair_error_counts: &BTreeMap<String, u8>,
    spec_repair_backoff_until_ms: &BTreeMap<String, u64>,
    now_epoch_ms: u64,
) -> UrgentCuratorTargets {
    if state.operational_state != CaseOperationalState::Active {
        return (BTreeSet::new(), Vec::new(), BTreeMap::new());
    }
    let mut target_ids = BTreeSet::new();
    let mut repair_triggers = Vec::new();

    for f in state.findings.values() {
        if target_ids.len() >= MAX_SPEC_REPAIR_BATCH_TARGETS {
            break;
        }
        if finding_has_urgent_needs_repair_with_hint(f) {
            let repairs_so_far = auto_repair_counts.get(&f.id).copied().unwrap_or(0);
            let errs_so_far = spec_repair_error_counts.get(&f.id).copied().unwrap_or(0);
            let backoff_ready = spec_repair_backoff_until_ms
                .get(&f.id)
                .is_none_or(|&due_ms| now_epoch_ms >= due_ms);
            let cur_ver_cnt = total_finding_verification_receipts(f);
            let prev_ver_cnt = last_repaired_ver_counts.get(&f.id).copied().unwrap_or(0);
            let max_failed_receipts = usize::from(MAX_AUTO_REPAIRS_PER_FINDING).saturating_add(1);
            if repairs_so_far < MAX_AUTO_REPAIRS_PER_FINDING
                && failed_verification_receipt_count(f) < max_failed_receipts
                && errs_so_far < MAX_SPEC_REPAIR_CONSECUTIVE_ERRORS
                && backoff_ready
                && cur_ver_cnt > prev_ver_cnt
            {
                target_ids.insert(f.id.clone());
                repair_triggers.push((f.id.clone(), cur_ver_cnt));
            }
        }
    }

    (target_ids, repair_triggers, BTreeMap::new())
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

    let mut origin_total_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut origin_editable_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut has_falsified_candidate = false;
    for f in state.findings.values() {
        if f.status == FindingStatus::Rejected {
            continue;
        }
        if let Some(orig) = holmes_kernel::extract_single_finding_origin(f) {
            *origin_total_counts.entry(orig.clone()).or_insert(0) += 1;
            if f.status != FindingStatus::Signed {
                *origin_editable_counts.entry(orig).or_insert(0) += 1;
            }
        }
        if f.status == FindingStatus::Signed {
            continue;
        }
        if f.has_exhausted_inconclusive_retries() {
            has_falsified_candidate = true;
        }
        let max_failed_receipts = usize::from(MAX_AUTO_REPAIRS_PER_FINDING).saturating_add(1);
        if f.status == FindingStatus::Candidate
            && failed_verification_receipt_count(f) < max_failed_receipts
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
    }
    let has_multi_on_same_origin = origin_total_counts.iter().any(|(orig, &cnt)| {
        cnt >= 2 && origin_editable_counts.get(orig).copied().unwrap_or(0) >= 1
    });
    (has_multi_on_same_origin || has_falsified_candidate).then_some(max_proposal_rev)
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
    let now_epoch_ms = holmes_kernel::unix_millis();
    let mut out = Vec::with_capacity(available_slots);
    for f in state.findings.values() {
        let finding_eligible = f.proposed_at_revision > cursors.mission_started_rev
            || cursors.dispatched_verifier_specs.contains_key(&f.id)
            || !f.verifications.is_empty();
        let cap_unlock_rev = state
            .capability_unlocked_reverify_findings
            .get(&f.id)
            .copied()
            .filter(|_| f.status == FindingStatus::Candidate);
        let spec_hash_opt = f
            .needs_verification_for_current_spec()
            .or_else(|| cap_unlock_rev.map(|_| f.verification.canonical_hash()));
        if finding_eligible
            && let Some(spec_hash) = spec_hash_opt
            && !inflight.active_verifiers.contains(&f.id)
        {
            let inc_cnt = inconclusive_receipt_count_for_spec(&f.verifications, &spec_hash);
            let dispatch_token = match cap_unlock_rev {
                Some(rev) => format!("{spec_hash}#cap:{rev}"),
                None => verifier_dispatch_token(&spec_hash, inc_cnt),
            };
            let backoff_ready = cap_unlock_rev.is_some()
                || cursors
                    .verifier_retry_not_before_ms
                    .get(&f.id)
                    .is_none_or(|&due_ms| now_epoch_ms >= due_ms);
            if cursors.dispatched_verifier_specs.get(&f.id) != Some(&dispatch_token)
                && backoff_ready
            {
                out.push(VerifierTarget {
                    key: f.id.clone(),
                    spec_hash: dispatch_token,
                });
                if out.len() >= available_slots {
                    return out;
                }
            }
        }
        for (iid, spec_hash) in f.instances_needing_verification() {
            let key = format!("{}#{}", f.id, iid);
            let inst_opt = f.instances.iter().find(|inst| inst.id == iid);
            let inst_eligible = finding_eligible
                || cursors.dispatched_verifier_specs.contains_key(&key)
                || inst_opt.is_some_and(|inst| {
                    inst.proposed_at_revision > cursors.mission_started_rev
                        || !inst.verifications.is_empty()
                });
            if inst_eligible && !inflight.active_verifiers.contains(&key) {
                let inc_cnt = inst_opt
                    .map(|inst| {
                        inconclusive_receipt_count_for_spec(&inst.verifications, &spec_hash)
                    })
                    .unwrap_or(0);
                let dispatch_token = verifier_dispatch_token(&spec_hash, inc_cnt);
                let backoff_ready = cursors
                    .verifier_retry_not_before_ms
                    .get(&key)
                    .is_none_or(|&due_ms| now_epoch_ms >= due_ms);
                if cursors.dispatched_verifier_specs.get(&key) != Some(&dispatch_token)
                    && backoff_ready
                {
                    out.push(VerifierTarget {
                        key,
                        spec_hash: dispatch_token,
                    });
                    if out.len() >= available_slots {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// `E4 (UrgentSpecRepair)`: fires exclusively on `NeedsRepair` (or exhausted-inconclusive)
/// findings to patch ONLY `{ "finding_id", "verification" }` (`v4.2.2` `P3.1`).
pub fn evaluate_e4_urgent_micro_curator(
    state: &CaseState,
    auto_curator_enabled: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
) -> Option<UrgentCuratorPlan> {
    if !auto_curator_enabled
        || inflight.curator_busy
        || state.operational_state != CaseOperationalState::Active
    {
        return None;
    }
    let now_epoch_ms = holmes_kernel::unix_millis();
    let (target_ids, repair_triggers, triggered_origins) = collect_urgent_spec_repair_targets(
        state,
        &cursors.auto_repair_counts,
        &cursors.last_repaired_ver_counts,
        &cursors.spec_repair_error_counts,
        &cursors.spec_repair_backoff_until_ms,
        now_epoch_ms,
    );
    (!target_ids.is_empty()).then_some(UrgentCuratorPlan {
        target_ids,
        repair_triggers,
        triggered_origins,
    })
}

/// `E6 (DrainAutoCurator)`: triggers full consolidation pass when all actors are idle (`v4.2.2` `P3.1`).
///
/// Caps routine intermediate queue-drain passes at `MAX_AUTO_CURATOR_RUNS_PER_MISSION - 1` (`5`),
/// reserving slot `6` specifically for final pre-`E8` closure once all verifiers, milestones, and
/// retry timers are quiescent.
pub fn evaluate_e6_drain_auto_curator(
    state: &CaseState,
    auto_curator_enabled: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
) -> Option<u64> {
    if !auto_curator_enabled
        || !inflight.all_idle()
        || cursors.curator_runs_done >= MAX_AUTO_CURATOR_RUNS_PER_MISSION
        || cursors.curator_backoff_until_ms.is_some()
    {
        return None;
    }
    let routine_cap = MAX_AUTO_CURATOR_RUNS_PER_MISSION.saturating_sub(1);
    if cursors.curator_runs_done < routine_cap {
        return should_trigger_auto_curator(state, cursors.last_curated_finding_rev);
    }

    // Reserved final pre-E8 consolidation slot (`curator_runs_done == 5`):
    // Fires only when no verifiers, retry timers, recon fanout, or architect milestones remain pending.
    let now_epoch_ms = holmes_kernel::unix_millis();
    if cursors.pending_recon_fanout_due_ms.is_some()
        || !cursors.verifier_retry_not_before_ms.is_empty()
        || !cursors.spec_repair_backoff_until_ms.is_empty()
        || !evaluate_e3_pending_verification(state, true, inflight, cursors).is_empty()
        || super::detect_active_architect_milestone(state, cursors, now_epoch_ms).is_some()
    {
        return None;
    }
    if let Some(rev) = should_trigger_auto_curator(state, cursors.last_curated_finding_rev) {
        return Some(rev);
    }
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
    if max_proposal_rev == 0 || max_proposal_rev <= cursors.last_curated_finding_rev {
        return None;
    }
    let editable_active_findings = state
        .findings
        .values()
        .filter(|f| !matches!(f.status, FindingStatus::Rejected | FindingStatus::Signed))
        .count();
    (editable_active_findings >= 2).then_some(max_proposal_rev)
}

/// Active-phase `E6` (`v4.2.3` `P1.7`): fires `CuratorPassMode::ActiveVerifiedMergeOnly` during
/// long active missions when an Origin has `>= 3` independent `Verified` primary findings,
/// at least `15` minutes (`900_000ms`) have elapsed since `last_curator_finished_ms` (or
/// `mission_started_ms`), and `curator_runs_done < 3`.
pub const ACTIVE_VERIFIED_MERGE_COOLDOWN_MS: u64 = 15 * 60 * 1000;

pub fn evaluate_e6_active_verified_merge_curator(
    state: &CaseState,
    auto_curator_enabled: bool,
    inflight: &TopologyInflight,
    cursors: &GraphCursors,
    now_epoch_ms: u64,
) -> Option<(u64, BTreeSet<String>)> {
    if !auto_curator_enabled
        || inflight.curator_busy
        || state.operational_state != CaseOperationalState::Active
        || cursors.curator_runs_done >= 3
        || cursors
            .curator_backoff_until_ms
            .is_some_and(|due| now_epoch_ms < due)
    {
        return None;
    }
    let anchor_ms = if cursors.last_curator_finished_ms > 0 {
        cursors.last_curator_finished_ms
    } else {
        cursors.mission_started_ms
    };
    if anchor_ms == 0 || now_epoch_ms.saturating_sub(anchor_ms) < ACTIVE_VERIFIED_MERGE_COOLDOWN_MS
    {
        return None;
    }
    let mut origin_verified_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut repo_verified_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut code_file_verified_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut verified_ids = BTreeSet::new();
    let mut max_verified_rev = 0u64;
    for f in state.findings.values() {
        if f.status != FindingStatus::Verified {
            continue;
        }
        verified_ids.insert(f.id.clone());
        max_verified_rev = max_verified_rev.max(f.proposed_at_revision);
        if let Some(orig) = holmes_kernel::extract_single_finding_origin(f) {
            *origin_verified_counts.entry(orig).or_insert(0) += 1;
        }
        if let Some(repo_id) = holmes_kernel::extract_single_finding_repo_id(f) {
            *repo_verified_counts.entry(repo_id).or_insert(0) += 1;
        }
        if let Some((repo_id, rel_path, _)) = holmes_kernel::extract_finding_code_location(f) {
            let norm_rel = rel_path.to_ascii_lowercase();
            *code_file_verified_counts
                .entry(format!("repo:{repo_id}/{norm_rel}"))
                .or_insert(0) += 1;
            if !holmes_kernel::is_generic_framework_code_path(&rel_path) {
                *code_file_verified_counts
                    .entry(format!("shared:{norm_rel}"))
                    .or_insert(0) += 1;
            }
        }
    }
    let has_origin_cluster = origin_verified_counts.values().any(|&cnt| cnt >= 3);
    let has_repo_cluster = repo_verified_counts.values().any(|&cnt| cnt >= 3);
    let has_code_file_duplicate = code_file_verified_counts.values().any(|&cnt| cnt >= 2);
    if (!has_origin_cluster && !has_repo_cluster && !has_code_file_duplicate)
        || max_verified_rev <= cursors.last_curated_finding_rev
    {
        return None;
    }
    Some((max_verified_rev, verified_ids))
}
