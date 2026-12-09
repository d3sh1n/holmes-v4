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
        if f.has_exhausted_inconclusive_retries() {
            has_falsified_candidate = true;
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
        if finding_eligible
            && let Some(spec_hash) = f.needs_verification_for_current_spec()
            && !inflight.active_verifiers.contains(&f.id)
        {
            let inc_cnt = inconclusive_receipt_count_for_spec(&f.verifications, &spec_hash);
            let dispatch_token = verifier_dispatch_token(&spec_hash, inc_cnt);
            let backoff_ready = cursors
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

/// `E4 (UrgentMicroCurator)`: fires immediately on `NeedsRepair` hints or >= 3 unmerged origin candidates.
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
