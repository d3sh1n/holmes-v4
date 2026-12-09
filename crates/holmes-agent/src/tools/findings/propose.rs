use super::dedup::{
    find_equivalent_existing_finding, find_matching_origin_wide_mechanism_primary,
    find_matching_root_cause_primary, find_matching_surface_primary, instance_location_for_finding,
    is_negative_non_vulnerability_finding, normalize_agent_root_cause_key,
};
use super::normalize_spec::{
    dedup_only_probe, normalize_verification_spec_json, validate_http_replay_truth_gate_precheck,
    validate_verification_target_binding,
};
use super::synthesize_seq::{
    auto_synthesize_verification_from_artifacts, dry_check_verification_body_against_artifacts,
};
use crate::tools::network::expand_brace_url_target;
use crate::tools::{
    ToolContext, ToolExecutor, clip_utf8_bytes, opt_str, opt_str_set, req_str,
    resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{
    ActorRole, Finding, FindingClass, FindingStatus, SeverityCandidate, VerificationSpec,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

impl ToolExecutor {
    pub(super) async fn execute_propose_finding(
        &self,
        ctx: &ToolContext,
        store: &holmes_kernel::CaseStore,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let class: FindingClass = serde_json::from_value(
            args.get("class")
                .cloned()
                .unwrap_or_else(|| json!("custom")),
        )
        .map_err(|e| format!("invalid finding class: {e}"))?;
        let severity: SeverityCandidate = serde_json::from_value(
            args.get("severity_candidate")
                .cloned()
                .unwrap_or_else(|| json!("medium")),
        )
        .map_err(|e| format!("invalid severity_candidate: {e}"))?;
        let target_input = req_str(&args, "target")?;
        let brace_expansion = expand_brace_url_target(&target_input);
        let target_raw = brace_expansion
            .as_ref()
            .map(|(primary, _, _)| primary.clone())
            .unwrap_or(target_input);
        let cur_state = store.read_arc().map_err(|e| e.to_string())?;
        let raw_hashes = opt_str_set(&args, "artifact_hashes");
        let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
        let finding_id = sanitize_slug_id(&req_str(&args, "id")?, "finding");
        let finding_title = clip_utf8_bytes(&req_str(&args, "title")?, 240);
        if is_negative_non_vulnerability_finding(&finding_id, &finding_title) {
            return Err(
                        "Rejected by Negative-Result Gate: non-vulnerabilities / enforced security controls (e.g. `-negative`, `bounded-negative`, `无 ATO`, `确实被强校验`) MUST NOT be filed via `propose_finding`. Record negative test results via `record_dead_end` or `[OBSERVED]` notes in `RECON_STATE.md` instead!"
                            .into(),
                    );
        }

        let active_setup_chain: Vec<String> = ctx
            .active_intent_id
            .as_deref()
            .and_then(|iid| {
                let from_intent = cur_state
                    .intents
                    .get(iid)
                    .map(|i| i.setup_chain.clone())
                    .unwrap_or_default();
                if !from_intent.is_empty() {
                    Some(from_intent)
                } else {
                    self.broker
                        .extract_session_wire_footprint(iid)
                        .ok()
                        .map(|fp| fp.setup_chain)
                }
            })
            .unwrap_or_default();

        let mut was_auto_synthesized = false;
        let derived_verification: Option<VerificationSpec> = match args.get("verification").cloned()
        {
            Some(v) if !v.is_null() => {
                let explicit_res =
                    normalize_verification_spec_json(&self.broker, &cur_state, v, &target_raw)
                        .and_then(|spec| {
                            validate_verification_target_binding(&cur_state, &target_raw, &spec)?;
                            validate_http_replay_truth_gate_precheck(class, &spec)?;
                            Ok(spec)
                        });
                match explicit_res {
                    Ok(spec) => Some(spec),
                    Err(explicit_err) => {
                        if let Some(synth) = auto_synthesize_verification_from_artifacts(
                            store,
                            &cur_state,
                            class,
                            &target_raw,
                            &resolved_hashes,
                            &active_setup_chain,
                        ) {
                            was_auto_synthesized = true;
                            Some(synth)
                        } else {
                            return Err(explicit_err);
                        }
                    }
                }
            }
            _ => {
                let synth = auto_synthesize_verification_from_artifacts(
                    store,
                    &cur_state,
                    class,
                    &target_raw,
                    &resolved_hashes,
                    &active_setup_chain,
                );
                if synth.is_some() {
                    was_auto_synthesized = true;
                }
                synth
            }
        };
        let has_replayable_spec = derived_verification.is_some();

        // Local 0-Token Dry-Run Precheck (`v4.1`): when an explicit `HttpReplay` / `HttpSequence`
        // declares `expect_body_contains`, verify it against the cited on-wire response artifact
        // on disk; if missing, emit a 1-shot diagnostic with a real response preview so the model
        // fixes the substring in 1 turn instead of failing Verifier repeatedly.
        if let Some(ref spec) = derived_verification
            && self.ablation.falsification_gate
            && !was_auto_synthesized
            && !ctx.in_settlement_phase
            && let Some(mismatch_msg) = dry_check_verification_body_against_artifacts(
                store,
                &cur_state,
                spec,
                &resolved_hashes,
            )
        {
            let nudge_key = format!("{}:{finding_id}", ctx.actor_id);
            let first_nudge = self
                .dry_run_nudged_findings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(nudge_key);
            if first_nudge {
                return Err(mismatch_msg);
            }
        }
        let verification = derived_verification.unwrap_or_else(|| dedup_only_probe(&target_raw));
        let explicit_granularity: Option<holmes_kernel::FindingGranularity> =
            match args.get("granularity").cloned() {
                Some(v) if !v.is_null() => Some(
                    serde_json::from_value::<holmes_kernel::FindingGranularity>(v)
                        .map_err(|e| format!("invalid granularity: {e}"))?,
                ),
                _ => None,
            };
        let raw_root_cause_key = opt_str(&args, "root_cause_key");
        let distinct_root_cause_rationale = opt_str(&args, "distinct_root_cause_rationale")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let inferred_granularity = match (
            explicit_granularity,
            raw_root_cause_key.as_deref().map(str::trim),
        ) {
            (_, Some(k)) if k.starts_with("origin://") => {
                holmes_kernel::FindingGranularity::OriginConfig
            }
            (_, Some(k)) if k.starts_with("ns://") => {
                holmes_kernel::FindingGranularity::NamespacePolicy
            }
            (_, Some(k)) if k.starts_with("asset://") => {
                holmes_kernel::FindingGranularity::SharedAsset
            }
            (Some(g), _) => g,
            (None, _)
                if brace_expansion
                    .as_ref()
                    .and_then(|(_, _, ns)| ns.as_deref())
                    .is_some() =>
            {
                holmes_kernel::FindingGranularity::NamespacePolicy
            }
            (None, _) => holmes_kernel::FindingGranularity::EndpointLogic,
        };
        let mut raw_summary = req_str(&args, "summary")?;
        if let Some((_, ref all_routes, ref ns_prefix)) = brace_expansion {
            let routes_line = format!(
                "\n\n[Brace-expanded routes{}: {}]",
                ns_prefix
                    .as_deref()
                    .map(|ns| format!(" under namespace {ns}"))
                    .unwrap_or_default(),
                all_routes.join(", ")
            );
            if !raw_summary.contains(&all_routes[0]) || all_routes.len() > 1 {
                let max_base = 4000usize.saturating_sub(routes_line.len());
                raw_summary = format!("{}{routes_line}", clip_utf8_bytes(&raw_summary, max_base));
            }
        }
        let mut finding = Finding {
            id: finding_id.clone(),
            title: finding_title,
            class,
            severity_candidate: severity,
            cwe: opt_str(&args, "cwe"),
            target: clip_utf8_bytes(&target_raw, 250),
            summary: clip_utf8_bytes(&raw_summary, 4000),
            impact: clip_utf8_bytes(&req_str(&args, "impact")?, 4000),
            remediation: opt_str(&args, "remediation").map(|r| clip_utf8_bytes(&r, 4000)),
            hypothesis_id: opt_str(&args, "hypothesis_id"),
            primitive_ids: opt_str_set(&args, "primitive_ids"),
            artifact_hashes: resolved_hashes,
            verification,
            status: FindingStatus::Candidate,
            proposed_by: ctx.actor_id.clone(),
            proposed_at_revision: 0,
            verifications: Vec::new(),
            signoff: None,
            granularity: inferred_granularity,
            root_cause_key: None,
            appends_to: None,
            instances: Vec::new(),
            base_severity_candidate: Some(severity),
        };
        if let Some(ref raw_k) = raw_root_cause_key {
            let mut single_orig = holmes_kernel::extract_single_finding_origin(&finding);
            if single_orig.is_none() {
                let key_body = raw_k
                    .trim()
                    .strip_prefix("origin://")
                    .or_else(|| raw_k.trim().strip_prefix("ns://"))
                    .or_else(|| raw_k.trim().strip_prefix("asset://"))
                    .and_then(|r| r.split_once('#').map(|(u, _)| u));
                if let Some(kb) = key_body
                    && let Some(norm) = holmes_kernel::normalize_web_origin_url(kb)
                {
                    single_orig = Some(norm.clone());
                    if holmes_kernel::extract_single_finding_origin(&finding).is_none() {
                        finding.target = norm;
                    }
                }
            }
            if finding.granularity != holmes_kernel::FindingGranularity::EndpointLogic
                && single_orig.is_none()
            {
                return Err(
                            "root_cause_key requires a single concrete Web Origin target (`target` cannot be `*`, a bare path, `org:`, `cidr:`, `repo:`, `binary:`, or a multi-host list)."
                                .into(),
                        );
            }
            let canonical_key =
                normalize_agent_root_cause_key(raw_k, finding.granularity, single_orig.as_deref())?;
            finding.root_cause_key = Some(canonical_key);
        }

        // 1. Exact ID retry deduplication (idempotent re-submission of the exact same finding ID
        //    when no distinct replayable instance vector is introduced).
        if let Some(exact) = cur_state.findings.get(&finding.id)
            && exact.status != FindingStatus::Rejected
        {
            let cand_loc = instance_location_for_finding(&finding);
            let cand_hash = finding.verification.canonical_hash();
            let exact_loc = instance_location_for_finding(exact);
            let same_spec = !has_replayable_spec
                || (exact.verification.canonical_hash() == cand_hash
                    && (exact.target == cand_loc || exact_loc == cand_loc));
            if same_spec {
                let reverify_id =
                    (exact.status == FindingStatus::Candidate).then(|| exact.id.clone());
                return Ok((
                    json!({
                        "finding_id": exact.id,
                        "deduplicated": true,
                        "status": exact.status,
                        "revision": cur_state.revision,
                        "note": format!(
                            "Finding '{}' is already registered on the ledger; skipped duplicate creation.",
                            exact.id
                        ),
                    }),
                    reverify_id,
                ));
            }
        }

        // 2. Proposal-Time Consolidation (`#84` + `#98`):
        //    - Consolidates matching `root_cause_key` (including normalized `{id}` path templates
        //      and same-app-family host aliases) AND same-vuln-concept findings across distinct
        //      query/body parameters, concrete path IDs (`/items/101` vs `/items/202`), and
        //      same-app-family host aliases (`https://app-a.corp.test/login` vs `https://app-b.corp.test/login`).
        //    - Preserves `Signed` immutability (`appends_to = Some(signed_id)`) and `instances.len() < 64` cap.
        let explicit_rck_primary = find_matching_root_cause_primary(&cur_state, &finding);
        let surface_primary = if explicit_rck_primary.is_none() {
            find_matching_surface_primary(&cur_state, &finding)
        } else {
            None
        };
        let origin_mechanism_primary =
            if explicit_rck_primary.is_none() && surface_primary.is_none() {
                find_matching_origin_wide_mechanism_primary(
                    &cur_state,
                    &finding,
                    ctx.active_intent_id.as_deref(),
                    distinct_root_cause_rationale.as_deref(),
                )
            } else {
                None
            };
        if let Some(primary) = explicit_rck_primary
            .or(surface_primary)
            .or(origin_mechanism_primary)
        {
            let matched_via_explicit_rck =
                explicit_rck_primary.is_some() || origin_mechanism_primary.is_some();
            if !has_replayable_spec && !matched_via_explicit_rck {
                let reverify_id =
                    (primary.status == FindingStatus::Candidate).then(|| primary.id.clone());
                return Ok((
                    json!({
                        "finding_id": primary.id,
                        "deduplicated": true,
                        "status": primary.status,
                        "revision": cur_state.revision,
                        "note": format!(
                            "Equivalent finding '{}' is already registered on the ledger; skipped duplicate creation.",
                            primary.id
                        ),
                    }),
                    reverify_id,
                ));
            }
            if primary.status == FindingStatus::Signed {
                if !has_replayable_spec {
                    return Err(
                                "verification is required when proposing an `appends_to` candidate for an Operator-Signed finding."
                                    .to_string(),
                            );
                }
                if let Some(existing_pending) = cur_state.findings.values().find(|ex| {
                    ex.status == FindingStatus::Candidate
                        && ex.appends_to.as_deref() == Some(primary.id.as_str())
                        && ex.target == finding.target
                        && (ex.root_cause_key == finding.root_cause_key
                            || ex.verification.canonical_hash()
                                == finding.verification.canonical_hash())
                }) {
                    let existing_id = existing_pending.id.clone();
                    let add_hashes: BTreeSet<String> = finding
                        .artifact_hashes
                        .iter()
                        .filter(|h| !existing_pending.artifact_hashes.contains(*h))
                        .cloned()
                        .collect();
                    let add_prims: BTreeSet<String> = finding
                        .primitive_ids
                        .iter()
                        .filter(|p| !existing_pending.primitive_ids.contains(*p))
                        .cloned()
                        .collect();
                    let mut rev_out = cur_state.revision;
                    if !add_hashes.is_empty() || !add_prims.is_empty() {
                        let patch = holmes_kernel::FindingCurationPatch {
                            finding_id: existing_id.clone(),
                            add_artifact_hashes: add_hashes,
                            add_primitive_ids: add_prims,
                            ..holmes_kernel::FindingCurationPatch::default()
                        };
                        if let Ok(st) = store.curate_finding_cas(
                            cur_state.revision,
                            ActorRole::Curator,
                            "auto-dedup",
                            patch,
                        ) {
                            rev_out = st.revision;
                        }
                    }
                    return Ok((
                        json!({
                            "finding_id": existing_id,
                            "status": "candidate",
                            "deduplicated": true,
                            "appends_to": primary.id,
                            "revision": rev_out,
                            "note": format!(
                                "Deduplicated retry onto existing pending `appends_to` candidate '{}' for Signed root cause '{}'.",
                                existing_id, primary.id
                            )
                        }),
                        Some(existing_id),
                    ));
                }
                finding.appends_to = Some(primary.id.clone());
                let state = store
                    .propose_finding(ctx.actor, &ctx.actor_id, finding)
                    .map_err(|e| e.to_string())?;
                return Ok((
                    json!({
                        "finding_id": finding_id,
                        "status": "candidate",
                        "appends_to": primary.id,
                        "revision": state.revision,
                        "note": format!(
                            "Matched Operator-Signed root cause '{}'; preserved Signed finding untouched and registered pending `appends_to` candidate for Operator confirmation.",
                            primary.id
                        )
                    }),
                    Some(finding_id),
                ));
            }
            if !has_replayable_spec {
                return Err(
                            "verification is required: pass an explicit `verification` spec so this consolidated child instance can be independently verified under Truth Gate #2."
                                .to_string(),
                        );
            }
            let inst_location = instance_location_for_finding(&finding);
            let primary_inst_location = instance_location_for_finding(primary);
            let spec_hash = finding.verification.canonical_hash();
            let already_covered = (primary.verification.canonical_hash() == spec_hash
                && (primary.target == inst_location || primary_inst_location == inst_location))
                || primary.instances.iter().any(|inst| {
                    inst.location == inst_location
                        && inst
                            .verification
                            .as_ref()
                            .is_some_and(|s| s.canonical_hash() == spec_hash)
                });
            if already_covered {
                let add_hashes: BTreeSet<String> = finding
                    .artifact_hashes
                    .iter()
                    .filter(|h| !primary.artifact_hashes.contains(*h))
                    .cloned()
                    .collect();
                let mut rev_out = cur_state.revision;
                if !add_hashes.is_empty() {
                    let patch = holmes_kernel::FindingCurationPatch {
                        finding_id: primary.id.clone(),
                        add_artifact_hashes: add_hashes,
                        ..holmes_kernel::FindingCurationPatch::default()
                    };
                    if let Ok(st) = store.curate_finding_cas(
                        cur_state.revision,
                        ActorRole::Curator,
                        "auto-dedup",
                        patch,
                    ) {
                        rev_out = st.revision;
                    }
                }
                let reverify_id =
                    (primary.status == FindingStatus::Candidate).then(|| primary.id.clone());
                return Ok((
                    json!({
                        "finding_id": primary.id,
                        "deduplicated": true,
                        "status": primary.status,
                        "revision": rev_out,
                        "note": format!(
                            "Exact same instance location & verification spec already recorded under finding '{}'.",
                            primary.id
                        )
                    }),
                    reverify_id,
                ));
            }
            let inst_hashes: BTreeSet<String> = finding
                .artifact_hashes
                .iter()
                .take(holmes_kernel::MAX_INSTANCE_ARTIFACTS)
                .cloned()
                .collect();
            if inst_hashes.is_empty() {
                return Err("finding must cite at least one registered artifact hash".into());
            }
            let slug_tail: String = sanitize_slug_id(&finding.id, "inst")
                .chars()
                .take(48)
                .collect();
            let mut inst_id = format!("inst-{}-{slug_tail}", primary.instances.len() + 1);
            if primary.instances.iter().any(|i| i.id == inst_id) {
                inst_id = format!(
                    "inst-{}-{}",
                    primary.instances.len() + 1,
                    &Uuid::new_v4().simple().to_string()[..8]
                );
            }
            let instance = holmes_kernel::FindingInstance {
                id: inst_id.clone(),
                location: inst_location,
                symptom: clip_utf8_bytes(&format!("{}: {}", finding.title, finding.summary), 500),
                artifact_hashes: inst_hashes,
                verification: Some(finding.verification.clone()),
                status: holmes_kernel::InstanceVerificationStatus::Unverified,
                severity_candidate: Some(finding.severity_candidate),
                proposed_by: ctx.actor_id.clone(),
                proposed_at_revision: 0,
                proposed_at_ms: holmes_kernel::unix_millis(),
                verifications: Vec::new(),
            };
            let state = store
                .append_finding_instance(ctx.actor, &ctx.actor_id, &primary.id, instance)
                .map_err(|e| e.to_string())?;
            let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: state.case_id.clone(),
                revision: state.revision,
            });
            let verify_token = format!("{}#{}", primary.id, inst_id);
            return Ok((
                json!({
                    "finding_id": primary.id,
                    "instance_id": inst_id,
                    "consolidated": true,
                    "parent_status": primary.status,
                    "instance_status": "unverified",
                    "revision": state.revision,
                    "note": format!(
                        "Appended as Unverified child instance '{}' onto primary finding '{}'; queued independent instance verification.",
                        inst_id, primary.id
                    ),
                }),
                Some(verify_token),
            ));
        }

        if let Some(existing) = find_equivalent_existing_finding(&cur_state, &finding) {
            let reverify_id =
                (existing.status == FindingStatus::Candidate).then(|| existing.id.clone());
            return Ok((
                json!({
                    "finding_id": existing.id,
                    "deduplicated": true,
                    "status": existing.status,
                    "revision": cur_state.revision,
                    "note": format!(
                        "Equivalent finding '{}' is already registered on the ledger; skipped duplicate creation.",
                        existing.id
                    ),
                }),
                reverify_id,
            ));
        }
        // Not a duplicate and nothing replayable was cited: refuse instead of filing an
        // unverifiable claim.
        if !has_replayable_spec {
            return Err(
                        "verification is required: pass an explicit `verification` spec (`http_replay` with a vulnerability-specific `expect_body_contains` on the same origin/target, `command_poc` with `expect_stdout_contains`, `static_code_proof`, `crash_trace`, or `browser_check`). Generic auto-synthesis from captured artifacts is disabled so unverified captures cannot self-promote."
                            .to_string(),
                    );
        }
        let state = store
            .propose_finding(ctx.actor, &ctx.actor_id, finding)
            .map_err(|e| e.to_string())?;
        Ok((
            json!({
                "finding_id": finding_id,
                "status": "candidate",
                "revision": state.revision,
                "note": "Submitted to Truth Gate #2 for independent verification."
            }),
            Some(finding_id),
        ))
    }
}
