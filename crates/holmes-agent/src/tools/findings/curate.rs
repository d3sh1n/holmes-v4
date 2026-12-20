use super::dedup::normalize_agent_root_cause_key;
use super::normalize_spec::{
    normalize_verification_spec_json, sanitize_finding_target_input,
    validate_http_replay_truth_gate_precheck,
};
use crate::tools::{
    ToolContext, ToolExecutor, clip_utf8_bytes, opt_str, opt_str_set, req_str,
    resolve_artifact_hashes,
};
use holmes_kernel::{
    ActorRole, CaseOperationalState, FindingClass, FindingCurationPatch, FindingStatus,
    SeverityCandidate,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

impl ToolExecutor {
    pub(in crate::tools) fn execute_curate_findings(
        &self,
        ctx: &ToolContext,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        let store = self.broker.store();
        let raw_items: Vec<Value> = if let Some(arr) = args.get("patches").and_then(Value::as_array)
        {
            arr.clone()
        } else if args.get("finding_id").is_some() {
            vec![args.clone()]
        } else {
            return Err("missing `patches` array in `curate_findings`".into());
        };
        if raw_items.is_empty() {
            return Err("`patches` array cannot be empty".into());
        }

        // Apply content/spec updates BEFORE `merged_into` merges so updating a primary finding
        // and merging duplicates into it in the same batch always succeeds cleanly!
        let (merges, updates): (Vec<Value>, Vec<Value>) = raw_items.into_iter().partition(|item| {
            item.get("merged_into")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        });

        let mut updated_ids = Vec::new();
        let mut merged_pairs = Vec::new();
        let mut pending_appends = Vec::new();
        let mut archived_ids = Vec::new();
        let mut reverify_ids = BTreeSet::new();
        let mut errors = Vec::new();

        for item in updates.into_iter().chain(merges.into_iter()) {
            let Ok(fid) = req_str(&item, "finding_id") else {
                errors.push("entry missing `finding_id`".to_string());
                continue;
            };
            let cur_state = match store.read_arc() {
                Ok(s) => s,
                Err(e) => return Err(e.to_string()),
            };
            let Some(existing) = cur_state.findings.get(&fid).cloned() else {
                errors.push(format!("unknown finding_id '{fid}'"));
                continue;
            };
            let sanitized_item_target = opt_str(&item, "target")
                .map(|t| sanitize_finding_target_input(&t))
                .filter(|t| !t.is_empty());
            let target_for_ver = sanitized_item_target
                .clone()
                .unwrap_or_else(|| existing.target.clone());
            let parsed_ver = match item.get("verification").cloned() {
                Some(v) if !v.is_null() => {
                    match normalize_verification_spec_json(
                        &self.broker,
                        &cur_state,
                        v,
                        &target_for_ver,
                    ) {
                        Ok(spec) => Some(spec),
                        Err(e) => {
                            errors.push(format!("{fid}: {e}"));
                            continue;
                        }
                    }
                }
                _ => None,
            };
            let parsed_class = item
                .get("class")
                .cloned()
                .and_then(|v| serde_json::from_value::<FindingClass>(v).ok());
            let parsed_claim_kind = item
                .get("claim_kind")
                .cloned()
                .and_then(|v| serde_json::from_value::<holmes_kernel::FindingClaimKind>(v).ok());
            if let Some(ref spec) = parsed_ver
                && let Err(e) = validate_http_replay_truth_gate_precheck(
                    parsed_class.unwrap_or(existing.class),
                    parsed_claim_kind.or(existing.claim_kind),
                    spec,
                )
            {
                errors.push(format!("{fid}: {e}"));
                continue;
            }
            let parsed_sev = item
                .get("severity_candidate")
                .cloned()
                .and_then(|v| serde_json::from_value::<SeverityCandidate>(v).ok());
            let parsed_granularity = item
                .get("granularity")
                .cloned()
                .and_then(|v| serde_json::from_value::<holmes_kernel::FindingGranularity>(v).ok());
            let raw_add_hashes = opt_str_set(&item, "add_artifact_hashes");
            let add_hashes: BTreeSet<String> = resolve_artifact_hashes(&cur_state, raw_add_hashes)
                .into_iter()
                .filter(|h| cur_state.artifacts.contains_key(h))
                .collect();

            let mut merged_into = opt_str(&item, "merged_into").map(|s| s.trim().to_string());
            let mut appends_to = opt_str(&item, "appends_to").map(|s| s.trim().to_string());
            if existing.status == FindingStatus::Rejected
                && merged_into.is_some()
                && existing
                    .signoff
                    .as_ref()
                    .and_then(|s| s.merged_into.as_deref())
                    == merged_into.as_deref()
            {
                continue;
            }
            let mut archive_reason =
                opt_str(&item, "archive_reason").map(|r| clip_utf8_bytes(&r, 480));

            // Enforce `Signed` immutability: if an agent (`ctx.actor != Operator`) tries to merge
            // a finding into an Operator-Signed primary, convert `merged_into` into `appends_to`
            // without touching the Signed finding!
            let mut converted_to_append: Option<String> = None;
            if ctx.actor != ActorRole::Operator
                && let Some(ref into_id) = merged_into.clone()
                && cur_state
                    .findings
                    .get(into_id)
                    .is_some_and(|p| p.status == FindingStatus::Signed)
            {
                converted_to_append = Some(into_id.clone());
                appends_to = Some(into_id.clone());
                merged_into = None;
                archive_reason = None;
            }

            let mut effective_granularity = parsed_granularity;
            let parsed_root_cause_key = match opt_str(&item, "root_cause_key") {
                Some(raw_k) => {
                    let trimmed_k = raw_k.trim();
                    if effective_granularity.is_none() {
                        effective_granularity = if trimmed_k.starts_with("origin://") {
                            Some(holmes_kernel::FindingGranularity::OriginConfig)
                        } else if trimmed_k.starts_with("ns://") {
                            Some(holmes_kernel::FindingGranularity::NamespacePolicy)
                        } else if trimmed_k.starts_with("asset://") {
                            Some(holmes_kernel::FindingGranularity::SharedAsset)
                        } else {
                            None
                        };
                    }
                    let eff_gran = effective_granularity.unwrap_or(existing.granularity);
                    let mut probe_f = existing.clone();
                    if let Some(ref t) = sanitized_item_target {
                        probe_f.target = clip_utf8_bytes(t, 250);
                    }
                    if let Some(ref pv) = parsed_ver {
                        probe_f.verification = pv.clone();
                    }
                    let single_orig = holmes_kernel::extract_single_finding_origin(&probe_f);
                    match normalize_agent_root_cause_key(&raw_k, eff_gran, single_orig.as_deref()) {
                        Ok(k) => Some(k),
                        Err(e) => {
                            errors.push(format!("{fid}: {e}"));
                            continue;
                        }
                    }
                }
                None => None,
            };

            // Guard & idempotence on independently `Verified` findings (`v4.2.2` `P2.1`):
            // - non-Operator Curator never alters `severity_candidate`;
            // - unchanged `verification` (by equality or canonical hash), established `granularity` /
            //   `root_cause_key`, and unchanged `target` pass through idempotently as `None` so prose
            //   polishing or artifact attachment never fails or demotes `Verified -> Candidate`!
            let effective_sev =
                if ctx.actor != ActorRole::Operator && existing.status == FindingStatus::Verified {
                    None
                } else {
                    parsed_sev
                };
            let mut effective_ver = parsed_ver;
            let mut effective_rck = parsed_root_cause_key;
            let cross_mech_jump = parsed_class.is_some_and(|next_cls| {
                !FindingClass::editorial_relabel_preserves_verification(existing.class, next_cls)
            });
            if ctx.actor != ActorRole::Operator && existing.status == FindingStatus::Verified {
                // Never allow non-Operator Curator to overwrite an independently `Verified`
                // finding's working `verification` spec and demote `Verified -> Candidate`
                // (unless performing an explicit cross-mechanism `FindingClass` jump).
                if !cross_mech_jump
                    || effective_ver.as_ref().is_some_and(|nv| {
                        nv == &existing.verification
                            || nv.canonical_hash() == existing.verification.canonical_hash()
                    })
                {
                    effective_ver = None;
                }
                if existing.root_cause_key.is_some() {
                    effective_granularity = None;
                    effective_rck = None;
                } else if effective_rck.is_none() {
                    effective_granularity = None;
                }
            }

            // Cap Curator / Spec-Repair ↔ Verifier ping-pong on repeatedly failed `Candidate`s:
            // once a Candidate has accumulated >= 3 `Falsified | NeedsRepair` receipts without new
            // target-measured evidence (`add_artifact_hashes`), stop mutating `verification` and
            // require archiving (`archive_reason`), merging (`merged_into`), or new wire evidence.
            let failed_ver_count = existing
                .verifications
                .iter()
                .filter(|r| {
                    matches!(
                        r.outcome,
                        holmes_kernel::VerificationOutcome::Falsified
                            | holmes_kernel::VerificationOutcome::NeedsRepair
                    )
                })
                .count();
            if ctx.actor != ActorRole::Operator
                && existing.status == FindingStatus::Candidate
                && failed_ver_count >= 3
                && add_hashes.is_empty()
                && merged_into.is_none()
                && archive_reason.is_none()
                && effective_ver.as_ref().is_some_and(|nv| {
                    nv != &existing.verification
                        && nv.canonical_hash() != existing.verification.canonical_hash()
                })
            {
                errors.push(format!(
                    "{fid}: candidate already failed independent verification {failed_ver_count} times without new wire evidence (`add_artifact_hashes`); archive it with `archive_reason`, merge via `merged_into`, or attach new target-measured evidence instead of endlessly rewriting `verification`"
                ));
                continue;
            }
            let effective_target = sanitized_item_target
                .map(|t| clip_utf8_bytes(&t, 250))
                .filter(|t| {
                    !(ctx.actor != ActorRole::Operator
                        && existing.status == FindingStatus::Verified
                        && t == &existing.target)
                });

            let ver_changed = effective_ver
                .as_ref()
                .is_some_and(|nv| nv != &existing.verification);

            // `WS1.3` & `R2`: Editorial curation on an independently `Verified` finding without a
            // new `verification` spec must never silently demote `Verified -> Candidate` via
            // accidental `target`/`claim_kind` edits or cross-mechanism `FindingClass` jumps!
            let effective_class = parsed_class;
            let mut effective_claim_kind = parsed_claim_kind;
            let mut effective_target = effective_target;
            if ctx.actor != ActorRole::Operator
                && existing.status == FindingStatus::Verified
                && !ver_changed
                && merged_into.is_none()
                && archive_reason.is_none()
            {
                if let Some(next_cls) = effective_class
                    && !FindingClass::editorial_relabel_preserves_verification(
                        existing.class,
                        next_cls,
                    )
                {
                    errors.push(format!(
                        "{fid}: cannot relabel Verified finding from `{:?}` to `{:?}` without attaching a matching `verification` spec (cross-mechanism class jump requires re-verification)",
                        existing.class, next_cls
                    ));
                    continue;
                }
                if !ctx.actor_id.starts_with("spec-repair") {
                    effective_target = None;
                    if existing.claim_kind.is_some() {
                        effective_claim_kind = None;
                    }
                }
            }

            let effective_claim = if existing.status == FindingStatus::Candidate {
                opt_str(&item, "claim")
                    .map(|c| clip_utf8_bytes(c.trim(), 512))
                    .filter(|c| !c.is_empty() && existing.claim.as_deref() != Some(c.as_str()))
            } else {
                None
            };
            let claim_changed = effective_claim.is_some();

            let patch = FindingCurationPatch {
                finding_id: fid.clone(),
                title: opt_str(&item, "title").map(|t| clip_utf8_bytes(&t, 240)),
                class: effective_class,
                severity_candidate: effective_sev,
                cwe: opt_str(&item, "cwe").map(|c| clip_utf8_bytes(&c, 64)),
                target: effective_target,
                summary: opt_str(&item, "summary").map(|s| clip_utf8_bytes(&s, 4000)),
                impact: opt_str(&item, "impact").map(|i| clip_utf8_bytes(&i, 4000)),
                remediation: opt_str(&item, "remediation").map(|r| clip_utf8_bytes(&r, 4000)),
                add_artifact_hashes: add_hashes,
                add_primitive_ids: opt_str_set(&item, "add_primitive_ids"),
                verification: effective_ver,
                merged_into: merged_into.clone(),
                archive_reason: archive_reason.clone(),
                granularity: effective_granularity,
                root_cause_key: effective_rck,
                appends_to: appends_to.clone(),
                claim_kind: effective_claim_kind,
                claim: effective_claim,
            };

            match store.curate_finding_cas(cur_state.revision, ctx.actor, &ctx.actor_id, patch) {
                Ok(new_state) => {
                    let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: new_state.case_id.clone(),
                        revision: new_state.revision,
                    });
                    let committed = new_state.findings.get(&fid);
                    if let Some(into) = merged_into.filter(|_| {
                        committed.is_some_and(|cf| cf.status == FindingStatus::Rejected)
                    }) {
                        merged_pairs.push(json!({ "duplicate": fid, "merged_into": into }));
                    } else if let Some(signed_id) = converted_to_append.or_else(|| {
                        committed.and_then(|cf| cf.appends_to.clone()).filter(|_| {
                            item.get("merged_into").is_some() || item.get("appends_to").is_some()
                        })
                    }) {
                        pending_appends.push(json!({
                            "finding_id": fid,
                            "appends_to": signed_id,
                        }));
                    } else if archive_reason.is_some() {
                        archived_ids.push(fid);
                    } else {
                        let pending_spec_verification = (item.get("verification").is_some()
                            || claim_changed)
                            && existing.needs_verification_for_current_spec().is_some();
                        if (ver_changed || claim_changed || pending_spec_verification)
                            && committed.is_some_and(|cf| cf.status == FindingStatus::Candidate)
                        {
                            reverify_ids.insert(fid.clone());
                        }
                        updated_ids.push(fid);
                    }
                }
                Err(err) => {
                    errors.push(format!("{fid}: {err}"));
                }
            }
        }

        // Automatically trigger Independent Verifier for repaired Candidate specs when Case is Active
        // unless running inside `run_curator_pass_internal` (`defer_curator_reverify == true`), which
        // dispatches stamped `verifier_model_label` verifiers once at pass end.
        if !self.defer_curator_reverify
            && !self.reactor_managed_verifiers
            && let Ok(final_st) = store.read_arc()
            && final_st.operational_state == CaseOperationalState::Active
        {
            for fid in &reverify_ids {
                let broker_bg = self.broker.clone();
                let fid_owned = fid.clone();
                tokio::spawn(async move {
                    let vid = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
                    let _ = broker_bg
                        .run_background_verification(&vid, None, &fid_owned)
                        .await;
                });
            }
        }

        if updated_ids.is_empty()
            && merged_pairs.is_empty()
            && pending_appends.is_empty()
            && archived_ids.is_empty()
            && !errors.is_empty()
        {
            return Err(format!(
                "curate_findings failed across all {} patch(es): {}",
                errors.len(),
                errors.join("; ")
            ));
        }

        let final_rev = store.read_arc().map(|s| s.revision).unwrap_or(0);
        Ok(json!({
            "revision": final_rev,
            "updated": updated_ids,
            "merged": merged_pairs,
            "pending_appends": pending_appends,
            "archived": archived_ids,
            "reverify_queued": reverify_ids,
            "errors": errors,
        }))
    }
}

pub(crate) fn build_findings_detail_json(
    state: &holmes_kernel::CaseState,
    include_rejected: bool,
) -> Value {
    let mut items = Vec::new();
    for f in state.findings.values() {
        if !include_rejected && f.status == FindingStatus::Rejected {
            continue;
        }
        let last_rec = f.verifications.last();
        items.push(json!({
            "id": f.id,
            "status": f.status,
            "severity_candidate": f.severity_candidate,
            "class": f.class,
            "cwe": f.cwe,
            "target": f.target,
            "title": f.title,
            "summary": clip_utf8_bytes(&f.summary, 900),
            "impact": clip_utf8_bytes(&f.impact, 450),
            "remediation": f.remediation.as_deref().map(|r| clip_utf8_bytes(r, 350)),
            "artifact_hashes": f.artifact_hashes,
            "verification": f.verification,
            "verifications_count": f.verifications.len(),
            "last_verification_outcome": last_rec.map(|r| r.outcome),
            "last_verification_summary": last_rec.map(|r| clip_utf8_bytes(&r.summary, 280)),
            "last_verification_repair_hint": last_rec.and_then(|r| r.repair_hint.as_deref()).map(|h| clip_utf8_bytes(h, 320)),
            "granularity": f.granularity,
            "root_cause_key": f.root_cause_key,
            "appends_to": f.appends_to,
            "instances_count": f.instances.len(),
            "instances": f.instances,
            "merged_into": f.signoff.as_ref().and_then(|s| s.merged_into.clone()),
        }));
    }
    json!({
        "active_count": state.findings.values().filter(|f| f.status != FindingStatus::Rejected).count(),
        "total_ledger_count": state.findings.len(),
        "findings": items,
    })
}

/// Compact per-batch payload for `ActorRole::Curator` (`<= 8` detailed findings + lightweight
/// 1-line index of all active findings so cross-batch `merged_into` remains 100% accurate
/// while keeping every single LLM turn under ~8KB instead of >100KB).
pub(crate) fn build_compact_findings_batch_json(
    state: &holmes_kernel::CaseState,
    batch_ids: &[String],
) -> Value {
    let batch_set: BTreeSet<&str> = batch_ids.iter().map(String::as_str).collect();
    let mut all_active_index = Vec::new();
    let mut batch_details = Vec::new();

    for f in state.findings.values() {
        if f.status == FindingStatus::Rejected {
            continue;
        }
        all_active_index.push(json!({
            "id": f.id,
            "status": f.status,
            "sev": f.severity_candidate,
            "granularity": f.granularity,
            "root_cause_key": f.root_cause_key,
            "appends_to": f.appends_to,
            "instances_count": f.instances.len(),
            "target": clip_utf8_bytes(&f.target, 96),
            "title": clip_utf8_bytes(&f.title, 110),
        }));
        if batch_set.contains(f.id.as_str()) {
            let last_rec = f.verifications.last();
            let capped_hashes: Vec<&String> = f.artifact_hashes.iter().take(4).collect();
            batch_details.push(json!({
                "id": f.id,
                "status": f.status,
                "severity_candidate": f.severity_candidate,
                "class": f.class,
                "cwe": f.cwe,
                "granularity": f.granularity,
                "root_cause_key": f.root_cause_key,
                "appends_to": f.appends_to,
                "instances_count": f.instances.len(),
                "target": f.target,
                "title": f.title,
                "summary": clip_utf8_bytes(&f.summary, 600),
                "impact": clip_utf8_bytes(&f.impact, 300),
                "remediation": f.remediation.as_deref().map(|r| clip_utf8_bytes(r, 240)),
                "artifact_hashes": capped_hashes,
                "artifact_total": f.artifact_hashes.len(),
                "verification": f.verification,
                "last_verification_outcome": last_rec.map(|r| r.outcome),
                "last_verification_summary": last_rec.map(|r| clip_utf8_bytes(&r.summary, 220)),
                "last_verification_repair_hint": last_rec.and_then(|r| r.repair_hint.as_deref()).map(|h| clip_utf8_bytes(h, 240)),
            }));
        }
    }

    json!({
        "active_total": all_active_index.len(),
        "all_active_index": all_active_index,
        "current_batch_count": batch_details.len(),
        "current_batch_findings": batch_details,
    })
}
