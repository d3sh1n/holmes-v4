//! Finding truth-gate prechecks, verification binding, root-cause/origin consolidation, and Curator.

use super::browser_auth::apply_auth_profile_for_url;
use super::network::expand_brace_url_target;
use super::{
    ToolContext, ToolExecutor, clip_utf8_bytes, opt_str, opt_str_set, req_str,
    resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{
    ActorRole, CaseOperationalState, CaseState, Finding, FindingClass, FindingCurationPatch,
    FindingStatus, SeverityCandidate, TargetSpec, VerificationSpec, endpoint_path_template,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

impl ToolExecutor {
    pub(super) async fn execute_finding_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
            "propose_finding" => {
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
                let derived_verification: Option<VerificationSpec> = match args
                    .get("verification")
                    .cloned()
                {
                    Some(v) if !v.is_null() => {
                        let explicit_res = normalize_verification_spec_json(
                            &self.broker,
                            &cur_state,
                            v,
                            &target_raw,
                        )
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
                let verification =
                    derived_verification.unwrap_or_else(|| dedup_only_probe(&target_raw));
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
                        raw_summary =
                            format!("{}{routes_line}", clip_utf8_bytes(&raw_summary, max_base));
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
                    let canonical_key = normalize_agent_root_cause_key(
                        raw_k,
                        finding.granularity,
                        single_orig.as_deref(),
                    )?;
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
                        let reverify_id = (primary.status == FindingStatus::Candidate)
                            .then(|| primary.id.clone());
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
                        && (primary.target == inst_location
                            || primary_inst_location == inst_location))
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
                        let reverify_id = (primary.status == FindingStatus::Candidate)
                            .then(|| primary.id.clone());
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
                        return Err(
                            "finding must cite at least one registered artifact hash".into()
                        );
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
                        symptom: clip_utf8_bytes(
                            &format!("{}: {}", finding.title, finding.summary),
                            500,
                        ),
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

            "list_findings_detail" => {
                let st = store.read_arc().map_err(|e| e.to_string())?;
                let include_rejected = args
                    .get("include_rejected")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok((build_findings_detail_json(&st, include_rejected), None))
            }

            "curate_findings" => {
                let res = self.execute_curate_findings(ctx, &args)?;
                Ok((res, None))
            }
            other => Err(format!("unknown tool '{other}'")),
        }
    }

    pub(super) fn execute_curate_findings(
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
            let target_for_ver =
                opt_str(&item, "target").unwrap_or_else(|| existing.target.clone());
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
            if let Some(ref spec) = parsed_ver
                && let Err(e) = validate_http_replay_truth_gate_precheck(
                    parsed_class.unwrap_or(existing.class),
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
                    if let Some(t) = opt_str(&item, "target") {
                        probe_f.target = clip_utf8_bytes(&t, 250);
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

            // Guard: prevent non-Operator Curator from escalating a Verified finding's severity directly!
            let effective_sev =
                if ctx.actor != ActorRole::Operator && existing.status == FindingStatus::Verified {
                    None
                } else {
                    parsed_sev
                };

            let ver_changed = parsed_ver
                .as_ref()
                .is_some_and(|nv| nv != &existing.verification);

            let patch = FindingCurationPatch {
                finding_id: fid.clone(),
                title: opt_str(&item, "title").map(|t| clip_utf8_bytes(&t, 240)),
                class: parsed_class,
                severity_candidate: effective_sev,
                cwe: opt_str(&item, "cwe").map(|c| clip_utf8_bytes(&c, 64)),
                target: opt_str(&item, "target").map(|t| clip_utf8_bytes(&t, 250)),
                summary: opt_str(&item, "summary").map(|s| clip_utf8_bytes(&s, 4000)),
                impact: opt_str(&item, "impact").map(|i| clip_utf8_bytes(&i, 4000)),
                remediation: opt_str(&item, "remediation").map(|r| clip_utf8_bytes(&r, 4000)),
                add_artifact_hashes: add_hashes,
                add_primitive_ids: opt_str_set(&item, "add_primitive_ids"),
                verification: parsed_ver,
                merged_into: merged_into.clone(),
                archive_reason: archive_reason.clone(),
                granularity: effective_granularity,
                root_cause_key: parsed_root_cause_key,
                appends_to: appends_to.clone(),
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
                        if (ver_changed
                            || (existing.status == FindingStatus::Candidate
                                && item.get("verification").is_some()))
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

pub(super) fn instance_location_for_finding(f: &Finding) -> String {
    let seq_sanitized = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps
            .get(1)
            .or_else(|| steps.first())
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url)),
        _ => None,
    };
    let ver_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::HttpSequence { .. } => seq_sanitized.as_deref(),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    };
    if let Some(u) = ver_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        if !parsed.path().trim_matches('/').is_empty() || parsed.query().is_some() {
            return clip_utf8_bytes(u, 250);
        }
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(u) {
            return clip_utf8_bytes(&norm, 250);
        }
    }
    clip_utf8_bytes(&f.target, 250)
}

pub(super) fn normalize_agent_root_cause_key(
    raw: &str,
    granularity: holmes_kernel::FindingGranularity,
    single_origin: Option<&str>,
) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    let (prefix, rest) = if let Some(r) = trimmed.strip_prefix("origin://") {
        ("origin://", r)
    } else if let Some(r) = trimmed.strip_prefix("ns://") {
        ("ns://", r)
    } else if let Some(r) = trimmed.strip_prefix("asset://") {
        ("asset://", r)
    } else {
        return Err(
            "root_cause_key must start with `origin://`, `ns://`, or `asset://` followed by `<normalized_origin>[/path_prefix]#<slug>`"
                .into(),
        );
    };
    let Some((raw_url_part, raw_slug)) = rest.split_once('#') else {
        return Err("root_cause_key must end with `#<slug>`".into());
    };
    let slug: String = raw_slug
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(96)
        .collect();
    if slug.is_empty() {
        return Err("root_cause_key `#<slug>` cannot be empty".into());
    }

    // Canonicalize the URL/origin portion (supporting explicit `http(s)://...` or expanding bare
    // matching `host[:port][/path]` against `single_origin`).
    let url_candidate = if raw_url_part.starts_with("http://")
        || raw_url_part.starts_with("https://")
        || raw_url_part.to_ascii_lowercase().starts_with("http://")
        || raw_url_part.to_ascii_lowercase().starts_with("https://")
    {
        raw_url_part.to_string()
    } else if let Some(exp_orig) = single_origin {
        let exp_parsed =
            reqwest::Url::parse(exp_orig).map_err(|e| format!("invalid origin: {e}"))?;
        format!("{}://{}", exp_parsed.scheme(), raw_url_part)
    } else {
        raw_url_part.to_string()
    };

    let parsed = reqwest::Url::parse(&url_candidate)
        .map_err(|_| "root_cause_key must contain a valid http(s) origin before `#`".to_string())?;
    let Some(norm_orig) = holmes_kernel::normalize_web_origin_url(&url_candidate) else {
        return Err("root_cause_key origin failed canonical Web Origin normalization".into());
    };
    let canonical_url_part = if prefix == "origin://" {
        // `#94` Item 6: automatically strip any `/sub/path` on `origin://` keys down to canonical `origin://https://host#slug`.
        norm_orig
    } else {
        let raw_path = parsed.path().trim_end_matches('/');
        let clean_path = endpoint_path_template(raw_path);
        if clean_path.is_empty() || clean_path == "/" {
            return Err(format!(
                "`{prefix}` root_cause_key requires a non-empty `/path_prefix` before `#`"
            ));
        }
        format!("{norm_orig}{clean_path}")
    };

    let candidate_key = format!("{prefix}{canonical_url_part}#{slug}");
    holmes_kernel::validate_root_cause_key(&candidate_key, Some(granularity), single_origin)
        .map_err(|e| e.to_string())?;
    Ok(candidate_key)
}

pub(super) fn find_matching_root_cause_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    if cand.granularity == holmes_kernel::FindingGranularity::EndpointLogic
        || cand.root_cause_key.is_none()
    {
        return None;
    }
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| {
            if ex.status == FindingStatus::Signed {
                ex.instances.len() < holmes_kernel::MAX_FINDING_INSTANCES
                    && holmes_kernel::matches_same_root_cause_in_state(Some(state), ex, cand)
            } else {
                holmes_kernel::can_auto_append_to_primary_in_state(Some(state), ex, cand)
                    && ex.instances.len() < holmes_kernel::MAX_FINDING_INSTANCES
            }
        })
        .collect();
    matches.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

pub(super) fn extract_finding_surface_signature(
    f: &Finding,
) -> Option<(String, String, String, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(f)?;
    let seq_step = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps.get(1).or_else(|| steps.first()),
        _ => None,
    };
    let seq_sanitized = seq_step.map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url));
    let (method_raw, raw_url) = match &f.verification {
        VerificationSpec::HttpReplay { method, url, .. } => (method.as_str(), Some(url.as_str())),
        VerificationSpec::HttpSequence { .. } => (
            seq_step.map(|s| s.method.as_str()).unwrap_or("GET"),
            seq_sanitized.as_deref(),
        ),
        VerificationSpec::BrowserCheck { start_url, .. } => ("GET", Some(start_url.as_str())),
        _ => (
            "GET",
            (f.target.starts_with("http://") || f.target.starts_with("https://"))
                .then_some(f.target.as_str()),
        ),
    };
    let method = {
        let m = method_raw.trim().to_ascii_uppercase();
        if m.is_empty() { "GET".to_string() } else { m }
    };
    if let Some(u) = raw_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        let trimmed_path = parsed.path().trim_end_matches('/');
        if !trimmed_path.is_empty() {
            let exact = trimmed_path.to_string();
            let tpl = endpoint_path_template(&exact);
            return Some((origin, method, exact, tpl));
        } else if parsed.query().is_some() {
            return Some((origin, method, "/".to_string(), "/".to_string()));
        }
    }
    if let Some(route) =
        extract_route_from_text(&f.title).or_else(|| extract_route_from_text(&f.summary))
    {
        let tpl = endpoint_path_template(&route);
        return Some((origin, method, route, tpl));
    }
    None
}

fn is_crypto_token_forgery_finding(f: &Finding) -> bool {
    let hay = format!("{} {} {}", f.id, f.title, f.summary).to_ascii_lowercase();
    const FORGERY_MARKERS: &[&str] = &[
        "empty-secret",
        "empty secret",
        "empty hs256",
        "weak-secret",
        "weak secret",
        "alg:none",
        "alg\":\"none",
        "token forgery",
        "forged token",
        "forged jwt",
        "signature forgery",
        "signature bypass",
        "unsigned jwt",
        "空密钥",
        "空字符串",
        "签名伪造",
        "伪造令牌",
        "离线伪造",
    ];
    FORGERY_MARKERS.iter().any(|kw| hay.contains(kw))
}

pub(super) fn matches_surface_consolidation(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
) -> bool {
    if primary.status == FindingStatus::Rejected
        || primary.appends_to.is_some()
        || primary.instances.len() >= holmes_kernel::MAX_FINDING_INSTANCES
    {
        return false;
    }
    if is_crypto_token_forgery_finding(primary) != is_crypto_token_forgery_finding(cand) {
        return false;
    }
    let Some((orig_p, meth_p, exact_p, tpl_p)) = extract_finding_surface_signature(primary) else {
        return false;
    };
    let Some((orig_c, meth_c, exact_c, tpl_c)) = extract_finding_surface_signature(cand) else {
        return false;
    };
    if meth_p != meth_c || tpl_p != tpl_c || tpl_p.is_empty() {
        return false;
    }
    if orig_p == orig_c {
        if exact_p == exact_c {
            return shares_vuln_concept(primary, cand);
        }
        // Parameterized path IDs sharing the same template (e.g. `/api/v1/items/101` vs `/api/v1/items/202`):
        return (primary.class == cand.class
            && !matches!(primary.class, FindingClass::Custom | FindingClass::WebApi))
            || shares_concept_keyword_group(primary, cand);
    }
    // Cross-host-alias consolidation within the same app family (e.g. `https://app-a.corp.test/login`
    // and `https://app-b.corp.test/login`, or `/api/v1/version` across host aliases, #98):
    if tpl_p != "/"
        && holmes_kernel::hosts_belong_to_same_app_family(Some(state), &orig_p, &orig_c)
        && holmes_kernel::finding_classes_compatible_for_consolidation(primary.class, cand.class)
    {
        return (primary.class == cand.class && !matches!(primary.class, FindingClass::Custom))
            || shares_concept_keyword_group(primary, cand);
    }
    false
}

pub(super) fn find_matching_surface_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| ex.id != cand.id && matches_surface_consolidation(state, ex, cand))
        .collect();
    matches.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

pub(super) fn extract_route_from_text(text: &str) -> Option<String> {
    for tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';' | '：' | ':'
            )
    }) {
        if let Some(u) = tok
            .strip_prefix("https://")
            .or_else(|| tok.strip_prefix("http://"))
            && let Some((_, rest)) = u.split_once('/')
        {
            let p = format!("/{}", rest.split('?').next().unwrap_or(rest))
                .trim_end_matches('/')
                .to_string();
            if p.len() > 1 {
                return Some(p);
            }
        }
        if (tok.starts_with("/api/")
            || tok.starts_with("/sso/")
            || tok.starts_with("/k/")
            || tok.starts_with("/ajax/")
            || tok.starts_with("/custom/")
            || tok.starts_with("/v1/")
            || tok.starts_with("/v2/"))
            && !tok.contains('*')
        {
            let p = tok
                .split('?')
                .next()
                .unwrap_or(tok)
                .trim_end_matches('/')
                .to_string();
            if p.len() > 1 {
                return Some(p);
            }
        }
    }
    None
}

pub(super) fn extract_specific_finding_endpoint(f: &Finding) -> Option<(String, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(f)?;
    let seq_sanitized = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps
            .get(1)
            .or_else(|| steps.first())
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url)),
        _ => None,
    };
    let raw_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::HttpSequence { .. } => seq_sanitized.as_deref(),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    }
    .or_else(|| {
        (f.target.starts_with("http://") || f.target.starts_with("https://"))
            .then_some(f.target.as_str())
    });
    if let Some(u) = raw_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        let path = parsed.path().trim_end_matches('/').to_string();
        if !path.is_empty() {
            return Some((origin, path));
        }
    }
    if let Some(route) =
        extract_route_from_text(&f.title).or_else(|| extract_route_from_text(&f.summary))
    {
        return Some((origin, route));
    }
    None
}

pub(super) fn shares_concept_keyword_group(a: &Finding, b: &Finding) -> bool {
    let hay_a = format!("{} {}", a.id, a.title).to_ascii_lowercase();
    let hay_b = format!("{} {}", b.id, b.title).to_ascii_lowercase();
    const CONCEPTS: &[&[&str]] = &[
        &["captcha", "验证码"],
        &["phone", "手机号", "sms", "短信"],
        &["tenant", "租户"],
        &["redirect", "重定向"],
        &["aes", "key", "硬编码", "密钥", "httpencrypt"],
        &[
            "alg:none",
            "hmac",
            "empty-secret",
            "empty secret",
            "weak-secret",
            "weak secret",
            "token forgery",
            "forged jwt",
            "空密钥",
            "空字符串",
            "签名伪造",
        ],
        &["cors", "跨域"],
        &["idor", "越权", "bola", "unauthorized", "未授权"],
        &["xss", "跨站脚本"],
        &["sqli", "sql", "注入"],
        &["ssrf", "服务端请求伪造"],
        &["sourcemap", ".js.map", "源码映射"],
        &["swagger", "openapi", "actuator", "graphql"],
        &[
            "postgres",
            "postgresql",
            "prisma",
            "typeorm",
            "stack trace",
            "堆栈",
        ],
        &["confluence", "192.168.", "internal", "内网"],
    ];
    CONCEPTS.iter().any(|group| {
        group.iter().any(|kw| hay_a.contains(kw)) && group.iter().any(|kw| hay_b.contains(kw))
    })
}

pub(super) fn shares_high_specificity_origin_mechanism(a: &Finding, b: &Finding) -> bool {
    let hay_a = format!("{} {} {}", a.id, a.title, a.summary).to_ascii_lowercase();
    let hay_b = format!("{} {} {}", b.id, b.title, b.summary).to_ascii_lowercase();
    const MECHANISMS: &[&[&str]] = &[
        &[
            "alg:none",
            "alg\":\"none",
            "empty-secret",
            "empty secret",
            "weak-secret",
            "weak secret",
            "jwt_secret",
            "forged jwt",
            "forged token",
            "token forgery",
            "signature bypass",
            "unsigned jwt",
            "空密钥",
            "空字符串",
            "签名伪造",
            "伪造令牌",
        ],
        &["cors", "access-control-allow-origin", "跨域"],
        &["sourcemap", "source map", ".js.map", "源码映射"],
        &[
            "postgreserror",
            "postgresql",
            "prismaclient",
            "异常过滤器",
            "驱动报错",
            "driver error",
        ],
    ];
    MECHANISMS.iter().any(|group| {
        group.iter().any(|kw| hay_a.contains(kw)) && group.iter().any(|kw| hay_b.contains(kw))
    })
}

pub(super) fn is_forged_or_bypass_primitive(
    state: &holmes_kernel::CaseState,
    prim_id: &str,
) -> bool {
    let lc = prim_id.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "prim-auth-user_a"
            | "prim-auth-user_b"
            | "prim-auth-user_c"
            | "prim-auth-admin"
            | "prim-auth-owner"
    ) {
        return false;
    }
    if lc.contains("forge")
        || lc.contains("bypass")
        || lc.contains("empty-secret")
        || lc.contains("weak-secret")
        || lc.contains("weaksecret")
        || lc.contains("unsigned")
        || lc.contains("alg-none")
    {
        return true;
    }
    state.primitives.get(prim_id).is_some_and(|p| {
        let s = format!("{} {}", p.kind, p.summary).to_ascii_lowercase();
        s.contains("forge")
            || s.contains("empty-secret")
            || s.contains("empty secret")
            || s.contains("unsigned")
            || s.contains("伪造")
            || s.contains("空密钥")
    })
}

pub(super) fn finding_uses_forged_credential_or_jws(
    state: &holmes_kernel::CaseState,
    cand: &Finding,
) -> bool {
    let spec_uses_forged = match &cand.verification {
        VerificationSpec::HttpReplay {
            url, headers, body, ..
        } => {
            url.contains("eyJ")
                || headers
                    .values()
                    .any(|v| v.contains("eyJ") || v.to_ascii_lowercase().contains("forge"))
                || body.as_deref().is_some_and(|b| b.contains("eyJ"))
        }
        VerificationSpec::HttpSequence { steps } => steps.iter().any(|s| {
            s.auth_profile
                .as_deref()
                .is_some_and(|r| r.to_ascii_lowercase().contains("forge"))
                || s.url.contains("eyJ")
                || s.headers
                    .values()
                    .any(|v| v.contains("eyJ") || v.to_ascii_lowercase().contains("forge"))
                || s.body.as_deref().is_some_and(|b| b.contains("eyJ"))
        }),
        _ => false,
    };
    if spec_uses_forged {
        return true;
    }
    cand.artifact_hashes.iter().any(|h| {
        state.resolve_observation_by_artifact(h).is_some_and(|obs| {
            obs.role.to_ascii_lowercase().contains("forge") || obs.path.contains("eyJ")
        })
    })
}

/// Layer 3 (#108): Cross-granularity & forged-primitive-lineage absorption onto an existing
/// same-origin primary when a downstream Worker proposes a default `EndpointLogic` (`root_cause_key == None`)
/// finding that merely demonstrates another blast-radius symptom of the same single-fix root cause.
///
/// Enforces 4 strict recall-safety invariants:
/// 1. Same Web Origin / same-app-family host alias (plus namespace prefix match for `NamespacePolicy`).
/// 2. Exact `FindingClass` equality (`Injection`, `Ssrf`, `BrokenAccessControl` are NEVER absorbed into `AuthenticationBypass`).
/// 3. High-specificity origin mechanism match OR direct forged-credential / auth-bypass `Primitive` lineage.
/// 4. Escape hatch: bypassed whenever the caller provides a distinct `root_cause_key` or `distinct_root_cause_rationale`.
pub(super) fn matches_origin_wide_mechanism_consolidation(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
    active_intent_id: Option<&str>,
    distinct_root_cause_rationale: Option<&str>,
) -> bool {
    if distinct_root_cause_rationale.is_some_and(|r| !r.trim().is_empty()) {
        return false;
    }
    if primary.id == cand.id
        || primary.status == FindingStatus::Rejected
        || primary.appends_to.is_some()
        || primary.instances.len() >= holmes_kernel::MAX_FINDING_INSTANCES
    {
        return false;
    }
    if cand.granularity != holmes_kernel::FindingGranularity::EndpointLogic
        || cand.root_cause_key.is_some()
    {
        return false;
    }
    // Guard 2: Hard red line — never absorb across distinct vulnerability classes!
    if primary.class != cand.class {
        return false;
    }
    if is_crypto_token_forgery_finding(primary) != is_crypto_token_forgery_finding(cand) {
        return false;
    }
    // Guard 1: Same Web Origin / same-app-family host alias.
    let (Some(orig_p), Some(orig_c)) = (
        holmes_kernel::extract_single_finding_origin(primary),
        holmes_kernel::extract_single_finding_origin(cand),
    ) else {
        return false;
    };
    if !holmes_kernel::hosts_belong_to_same_app_family(Some(state), &orig_p, &orig_c) {
        return false;
    }
    if primary.granularity == holmes_kernel::FindingGranularity::NamespacePolicy
        && let Some(ref rck) = primary.root_cause_key
        && let Some(hash_idx) = rck.find('#')
        && let Some(ns_after_scheme) = rck[..hash_idx].strip_prefix("ns://")
        && let Some(slash_idx) = ns_after_scheme.find('/')
    {
        let ns_path = &ns_after_scheme[slash_idx..];
        if ns_path.len() > 1
            && let Some((_, cand_path)) = extract_specific_finding_endpoint(cand)
            && cand_path != ns_path
            && !cand_path.starts_with(&format!("{}/", ns_path.trim_end_matches('/')))
        {
            return false;
        }
    }

    let primary_is_broad = primary.granularity != holmes_kernel::FindingGranularity::EndpointLogic;
    // Guard 3(a): High-specificity origin-wide mechanism match against a broad-granularity primary.
    if primary_is_broad && shares_high_specificity_origin_mechanism(primary, cand) {
        return true;
    }

    // Guard 3(b): Forged-credential / auth-bypass primitive lineage (`AuthenticationBypass` only).
    if primary.class == FindingClass::AuthenticationBypass {
        let mut prim_forged_ids: BTreeSet<&str> = primary
            .primitive_ids
            .iter()
            .map(String::as_str)
            .filter(|pid| is_forged_or_bypass_primitive(state, pid))
            .collect();
        if primary_is_broad && prim_forged_ids.is_empty() {
            for (pid, p) in &state.primitives {
                if !p.invalidated
                    && is_forged_or_bypass_primitive(state, pid)
                    && holmes_kernel::normalize_web_origin_url(&p.target)
                        .is_some_and(|po| po.eq_ignore_ascii_case(&orig_p))
                    && p.artifact_hashes
                        .iter()
                        .any(|h| primary.artifact_hashes.contains(h))
                {
                    prim_forged_ids.insert(pid.as_str());
                }
            }
        }
        if !prim_forged_ids.is_empty() {
            let cand_cites_forged_prim = cand
                .primitive_ids
                .iter()
                .any(|pid| prim_forged_ids.contains(pid.as_str()));
            if cand_cites_forged_prim {
                return true;
            }
            let intent_cites_forged_prim = active_intent_id
                .and_then(|iid| state.intents.get(iid))
                .is_some_and(|it| {
                    it.source_primitive_ids
                        .iter()
                        .any(|pid| prim_forged_ids.contains(pid.as_str()))
                });
            if intent_cites_forged_prim
                && (finding_uses_forged_credential_or_jws(state, cand)
                    || shares_high_specificity_origin_mechanism(primary, cand))
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn find_matching_origin_wide_mechanism_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
    active_intent_id: Option<&str>,
    distinct_root_cause_rationale: Option<&str>,
) -> Option<&'a Finding> {
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| {
            matches_origin_wide_mechanism_consolidation(
                state,
                ex,
                cand,
                active_intent_id,
                distinct_root_cause_rationale,
            )
        })
        .collect();
    matches.sort_by(|a, b| {
        let broad_a = u8::from(a.granularity != holmes_kernel::FindingGranularity::EndpointLogic);
        let broad_b = u8::from(b.granularity != holmes_kernel::FindingGranularity::EndpointLogic);
        broad_b
            .cmp(&broad_a)
            .then_with(|| finding_primary_rank(b).cmp(&finding_primary_rank(a)))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

pub(super) fn shares_vuln_concept(a: &Finding, b: &Finding) -> bool {
    if a.class == b.class {
        return true;
    }
    shares_concept_keyword_group(a, b)
}

pub(super) fn find_equivalent_existing_finding<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    if let Some(exact) = state.findings.get(&cand.id) {
        return Some(exact);
    }
    let cand_ep = extract_specific_finding_endpoint(cand);
    state.findings.values().find(|ex| {
        if ex.status == FindingStatus::Rejected {
            return false;
        }
        if is_crypto_token_forgery_finding(ex) != is_crypto_token_forgery_finding(cand) {
            return false;
        }
        if ex.root_cause_key.is_some()
            && cand.root_cause_key.is_some()
            && ex.root_cause_key != cand.root_cause_key
        {
            return false;
        }
        if let Some(ref ep) = cand_ep
            && extract_specific_finding_endpoint(ex).as_ref() == Some(ep)
            && shares_vuln_concept(ex, cand)
        {
            return true;
        }
        false
    })
}

fn coerce_json_string_map(raw: &Value) -> Option<serde_json::Map<String, Value>> {
    match raw {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let s = match v {
                    Value::String(s) => s.clone(),
                    Value::Null => continue,
                    other => other.to_string(),
                };
                out.insert(k.clone(), Value::String(s));
            }
            Some(out)
        }
        Value::Array(arr) => {
            let mut out = serde_json::Map::new();
            for item in arr {
                match item {
                    Value::Array(pair) if pair.len() == 2 => {
                        if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                            out.insert(k.to_string(), Value::String(v.to_string()));
                        }
                    }
                    Value::Object(o) => {
                        let key = o
                            .get("name")
                            .or_else(|| o.get("key"))
                            .or_else(|| o.get("var"))
                            .or_else(|| o.get("variable"))
                            .or_else(|| o.get("header"))
                            .and_then(Value::as_str);
                        let val = o
                            .get("value")
                            .or_else(|| o.get("pointer"))
                            .or_else(|| o.get("json_pointer"))
                            .or_else(|| o.get("path"))
                            .and_then(Value::as_str);
                        if let (Some(k), Some(v)) = (key, val) {
                            out.insert(k.to_string(), Value::String(v.to_string()));
                        } else if o.len() == 1
                            && let Some((k, Value::String(v))) = o.iter().next()
                        {
                            out.insert(k.clone(), Value::String(v.clone()));
                        }
                    }
                    Value::String(s) => {
                        if let Some((k, v)) = s.split_once(':') {
                            out.insert(k.trim().to_string(), Value::String(v.trim().to_string()));
                        } else if s.starts_with('/') {
                            let var = s.trim_start_matches('/').replace('/', "_");
                            if !var.is_empty() {
                                out.insert(var, Value::String(s.clone()));
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn coerce_body_field_to_string(obj: &mut serde_json::Map<String, Value>, field: &str) {
    if let Some(bval) = obj.get(field)
        && (bval.is_object() || bval.is_array())
        && let Ok(s) = serde_json::to_string(bval)
    {
        obj.insert(field.into(), Value::String(s));
    }
}

pub(super) fn normalize_verification_spec_json(
    broker: &RuntimeBroker,
    cur_state: &CaseState,
    mut v: Value,
    target_raw: &str,
) -> std::result::Result<VerificationSpec, String> {
    if let Some(arr) = v.as_array().cloned() {
        if arr.len() == 1 && arr[0].is_object() {
            v = arr.into_iter().next().unwrap_or(Value::Null);
        } else if !arr.is_empty() && arr.iter().all(Value::is_object) {
            v = json!({
                "kind": "http_sequence",
                "steps": arr,
            });
        }
    }
    let Some(obj) = v.as_object_mut() else {
        return serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"));
    };
    if obj.is_empty() {
        return Err(
            "verification spec cannot be an empty `{}` object; supply `kind` plus concrete replay/assertion fields (`url` + `expect_body_contains`, `command` + `expect_stdout_contains`, etc.)"
                .into(),
        );
    }
    if let Some(steps_obj) = obj.get("steps").and_then(Value::as_object).cloned() {
        let converted: Vec<Value> =
            if steps_obj.contains_key("url") || steps_obj.contains_key("method") {
                vec![Value::Object(steps_obj)]
            } else {
                steps_obj.into_values().filter(Value::is_object).collect()
            };
        if !converted.is_empty() {
            obj.insert("steps".into(), Value::Array(converted));
        }
    }
    for hkey in ["headers", "negative_control_headers"] {
        if let Some(raw_h) = obj.get(hkey)
            && let Some(norm_h) = coerce_json_string_map(raw_h)
        {
            obj.insert(hkey.into(), Value::Object(norm_h));
        }
    }
    coerce_body_field_to_string(obj, "body");
    coerce_body_field_to_string(obj, "negative_control_body");
    let has_object_steps = obj
        .get("steps")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.first().is_some_and(Value::is_object));
    let has_repo_target = cur_state
        .targets
        .values()
        .any(|t| matches!(t, TargetSpec::RepoPath { .. }));
    let has_explicit_repo_id = obj
        .get("repo_target_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let inferred_kind = match obj.get("kind").and_then(Value::as_str).map(str::trim) {
        Some(k) if !k.is_empty() => k.to_string(),
        _ if has_object_steps => "http_sequence".to_string(),
        _ if obj.contains_key("command") => "command_poc".to_string(),
        _ if obj.contains_key("start_url")
            || obj.contains_key("expect_dom_or_cookie")
            || obj.contains_key("expect_dom_contains") =>
        {
            "browser_check".to_string()
        }
        _ if has_explicit_repo_id || (obj.contains_key("file_path") && has_repo_target) => {
            "static_code_proof".to_string()
        }
        _ if obj.contains_key("runner_command") => "crash_trace".to_string(),
        _ => "http_replay".to_string(),
    };
    obj.insert("kind".into(), json!(inferred_kind));

    match inferred_kind.as_str() {
        "http_replay" => {
            if let Some(m) = obj
                .get("method")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
            {
                obj.insert("method".into(), json!(m));
            } else {
                obj.insert("method".into(), json!("GET"));
            }
            let has_nonempty_url = obj
                .get("url")
                .and_then(Value::as_str)
                .is_some_and(|u| !u.trim().is_empty());
            if !has_nonempty_url {
                let resolved_origin = holmes_kernel::normalize_web_origin_url(target_raw)
                    .or_else(|| {
                        cur_state
                            .targets
                            .get(target_raw)
                            .and_then(holmes_kernel::canonical_origin_dedup_key)
                    })
                    .or_else(|| {
                        holmes_kernel::extract_target_web_origins(target_raw)
                            .into_iter()
                            .next()
                    })
                    .unwrap_or_else(|| {
                        if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                            target_raw.trim_end_matches('/').to_string()
                        } else {
                            format!("https://{}", target_raw.trim_start_matches("*."))
                        }
                    });
                let fallback_url = if let Some(fp_val) = obj.remove("file_path")
                    && let Some(fp) = fp_val.as_str()
                    && !fp.trim().is_empty()
                {
                    let fp_trimmed = fp.trim();
                    if fp_trimmed.starts_with("http://") || fp_trimmed.starts_with("https://") {
                        fp_trimmed.to_string()
                    } else {
                        let clean_path = fp_trimmed.trim_start_matches('/');
                        if clean_path.is_empty() {
                            resolved_origin
                        } else {
                            format!("{resolved_origin}/{clean_path}")
                        }
                    }
                } else if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                    target_raw.to_string()
                } else {
                    resolved_origin
                };
                obj.insert("url".into(), json!(fallback_url));
            } else {
                obj.remove("file_path");
            }
            if !obj.contains_key("expect_body_contains")
                && !obj.contains_key("expected_body_contains")
                && !obj.contains_key("body_contains")
                && let Some(alias) = obj.remove("must_contain").or_else(|| obj.remove("pattern"))
                && let Some(s) = alias.as_str()
                && !s.trim().is_empty()
            {
                obj.insert("expect_body_contains".into(), json!(s));
            }
            if let Some(prof) = obj
                .remove("auth_profile")
                .and_then(|x| x.as_str().map(ToOwned::to_owned))
                && !prof.trim().is_empty()
            {
                let mut hdrs: BTreeMap<String, String> = obj
                    .get("headers")
                    .cloned()
                    .and_then(|h| serde_json::from_value(h).ok())
                    .unwrap_or_default();
                let u_str = obj
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or(target_raw)
                    .to_string();
                apply_auth_profile_for_url(broker, &prof, &u_str, &mut hdrs)?;
                obj.insert(
                    "headers".into(),
                    serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                );
            }
        }
        "http_sequence" => {
            if let Some(arr) = obj.get_mut("steps").and_then(Value::as_array_mut) {
                for step_val in arr {
                    let Some(sobj) = step_val.as_object_mut() else {
                        continue;
                    };
                    for map_key in ["headers", "extract_json_pointers"] {
                        if let Some(raw_m) = sobj.get(map_key)
                            && let Some(norm_m) = coerce_json_string_map(raw_m)
                        {
                            sobj.insert(map_key.into(), Value::Object(norm_m));
                        }
                    }
                    coerce_body_field_to_string(sobj, "body");
                    let method_up = sobj
                        .get("method")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_uppercase())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "GET".to_string());
                    sobj.insert("method".into(), json!(method_up));
                    if let Some(prof) = sobj
                        .get("auth_profile")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                        .map(ToOwned::to_owned)
                    {
                        let mut hdrs: BTreeMap<String, String> = sobj
                            .get("headers")
                            .cloned()
                            .and_then(|h| serde_json::from_value(h).ok())
                            .unwrap_or_default();
                        let step_u = sobj
                            .get("url")
                            .and_then(Value::as_str)
                            .map(holmes_kernel::sanitize_sequence_template_url)
                            .unwrap_or_else(|| target_raw.to_string());
                        apply_auth_profile_for_url(broker, &prof, &step_u, &mut hdrs)?;
                        sobj.insert(
                            "headers".into(),
                            serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                        );
                    }
                }
            }
        }
        "browser_check" => {
            if !obj.contains_key("start_url") {
                let u = obj
                    .remove("url")
                    .and_then(|x| x.as_str().map(ToOwned::to_owned))
                    .unwrap_or_else(|| {
                        if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                            target_raw.to_string()
                        } else {
                            format!("https://{}", target_raw.trim_start_matches("*."))
                        }
                    });
                obj.insert("start_url".into(), json!(u));
            }
            if !obj.contains_key("steps")
                || obj
                    .get("steps")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
            {
                obj.insert("steps".into(), json!(["navigate_and_dump_dom"]));
            }
            if let Some(prof) = obj
                .get("auth_profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(ToOwned::to_owned)
            {
                let mut hdrs: BTreeMap<String, String> = obj
                    .get("headers")
                    .cloned()
                    .and_then(|h| serde_json::from_value(h).ok())
                    .unwrap_or_default();
                let start_u = obj
                    .get("start_url")
                    .and_then(Value::as_str)
                    .unwrap_or(target_raw)
                    .to_string();
                apply_auth_profile_for_url(broker, &prof, &start_u, &mut hdrs)?;
                obj.insert(
                    "headers".into(),
                    serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                );
            }
            if !obj.contains_key("expect_dom_or_cookie")
                && let Some(alias_val) = obj.remove("expect_dom_contains")
            {
                obj.insert("expect_dom_or_cookie".into(), alias_val);
            }
            let has_dom_exp = obj
                .get("expect_dom_or_cookie")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_cookie_exp = obj
                .get("expect_cookie_contains")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_dialog_exp = obj
                .get("expect_dialog_contains")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !has_dom_exp && !has_cookie_exp && !has_dialog_exp {
                // A generic marker such as `<html` holds on any page: not evidence.
                return Err(
                    "browser_check needs `expect_dom_or_cookie` (or `expect_cookie_contains` / `expect_dialog_contains`): the exact DOM text, cookie, or JS dialog the vulnerable page must exhibit."
                        .into(),
                );
            }
        }
        "command_poc" => {
            if !obj.contains_key("args") {
                obj.insert("args".into(), json!([]));
            }
        }
        _ => {}
    }
    serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"))
}

/// Verify that `HttpReplay` / `BrowserCheck` URLs belong to Case Scope and match the host/origin
/// claimed in `finding.target` so unrelated page captures cannot verify another target (#59).
pub(super) fn validate_verification_target_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    spec: &VerificationSpec,
) -> std::result::Result<(), String> {
    let urls_to_check: Vec<String> = match spec {
        VerificationSpec::HttpReplay { url, .. } => vec![url.clone()],
        VerificationSpec::HttpSequence { steps } => steps
            .iter()
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url))
            .collect(),
        VerificationSpec::BrowserCheck { start_url, .. } => vec![start_url.clone()],
        _ => Vec::new(),
    };
    if urls_to_check.is_empty() {
        return Ok(());
    }
    for raw_u in &urls_to_check {
        validate_single_verification_url_binding(state, target_raw, raw_u)?;
    }
    Ok(())
}

pub(super) fn validate_single_verification_url_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    raw_u: &str,
) -> std::result::Result<(), String> {
    let parsed_spec = url::Url::parse(raw_u.trim())
        .map_err(|e| format!("verification URL '{raw_u}' is invalid: {e}"))?;
    let spec_host = parsed_spec
        .host_str()
        .ok_or_else(|| format!("verification URL '{raw_u}' has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let spec_port = parsed_spec.port_or_known_default();
    let has_cidr_scope = state
        .targets
        .values()
        .any(|t| matches!(t, holmes_kernel::TargetSpec::Cidr { .. }));
    let host_is_ip = spec_host.parse::<std::net::IpAddr>().is_ok();
    if !state.targets.is_empty()
        && !state.is_network_in_scope(&spec_host, spec_port)
        && (!has_cidr_scope || host_is_ip)
    {
        return Err(format!(
            "verification URL '{raw_u}' is outside authorized Case Scope"
        ));
    }
    let ft = target_raw.trim();
    if ft.is_empty()
        || ft == "*"
        || ft.starts_with("org:")
        || ft.starts_with("cidr:")
        || ft.starts_with("lab:")
        || ft.starts_with("repo:")
        || ft.starts_with("binary:")
    {
        return Ok(());
    }
    if ft.contains(char::is_whitespace) || ft.contains(',') {
        return Err(format!(
            "finding target '{ft}' must be a single canonical origin, hostname, or target key without spaces or commas"
        ));
    }
    if ft.starts_with("*.") {
        if !holmes_kernel::model::host_matches_domain_rule(&spec_host, ft) {
            return Err(format!(
                "verification URL host '{spec_host}' does not match finding target '{ft}'"
            ));
        }
        return Ok(());
    }
    if ft.starts_with("http://") || ft.starts_with("https://") {
        if let Ok(parsed_ft) = url::Url::parse(ft)
            && let Some(fh) = parsed_ft.host_str()
        {
            let fh_clean = fh
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
            let fp = parsed_ft.port_or_known_default();
            if fh_clean != spec_host || fp != spec_port {
                return Err(format!(
                    "verification URL '{raw_u}' origin ({spec_host}:{spec_port:?}) does not match finding target '{ft}' ({fh_clean}:{fp:?})"
                ));
            }
        }
        return Ok(());
    }
    if (!ft.contains(':') || !ft.starts_with("repo:") && !ft.starts_with("binary:"))
        && let Ok(parsed_ft) = url::Url::parse(&format!("http://{ft}"))
        && let Some(fh) = parsed_ft.host_str()
    {
        let fh_clean = fh
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if fh_clean != spec_host
            && !holmes_kernel::model::host_matches_domain_rule(&spec_host, &format!("*.{fh_clean}"))
        {
            return Err(format!(
                "verification URL host '{spec_host}' does not match finding target '{ft}'"
            ));
        }
    }
    Ok(())
}

pub(super) fn is_weak_structural_bac_needle(raw: &str) -> bool {
    holmes_kernel::is_weak_structural_bac_needle(raw)
}

pub(super) fn validate_http_replay_truth_gate_precheck(
    class: FindingClass,
    spec: &VerificationSpec,
) -> std::result::Result<(), String> {
    if let VerificationSpec::HttpSequence { steps } = spec {
        if matches!(
            class,
            FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
        ) {
            for (idx, step) in steps.iter().enumerate() {
                if let Some(needle) = step.expect_body_contains.as_deref()
                    && is_weak_structural_bac_needle(needle)
                {
                    return Err(format!(
                        "Rejected by Truth Gate #2: `{class:?}` http_sequence step {idx} `expect_body_contains` ('{needle}') is a generic JSON key or structural token. Supply a victim-specific literal, `{{{{extracted_var}}}}`, or status transition (e.g. 200 -> 204 -> 404)."
                    ));
                }
            }
        }
        return Ok(());
    }
    let VerificationSpec::HttpReplay {
        url,
        expect_status,
        expect_body_contains,
        negative_control_url,
        object_id_location,
        sentinel_object_id,
        ..
    } = spec
    else {
        return Ok(());
    };

    if let Some(loc) = object_id_location
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (_, orig_id) = holmes_kernel::resolve_url_object_id_slot(url, loc)
            .map_err(|e| format!("Rejected by Truth Gate #2: {e}"))?;
        if let Some(sid) = sentinel_object_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !holmes_kernel::sentinel_matches_id_shape(&orig_id, sid)
        {
            return Err(format!(
                "Rejected by Truth Gate #2: `sentinel_object_id` ('{sid}') must differ from original ID ('{orig_id}') and preserve its exact shape (UUID / positive INT4 digits / fixed-length hex / ULID / prefixed ID) so parameter validators do not reject the sentinel before business logic. Omit `sentinel_object_id` to let Verifier synthesize a random shape-matched sentinel automatically."
            ));
        }
    } else if let Some(sid) = sentinel_object_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(format!(
            "Rejected by Truth Gate #2: `sentinel_object_id` ('{sid}') requires `object_id_location` (e.g. 'path:2', 'path:-1', or 'query:orgId') so Verifier knows which URL parameter to substitute."
        ));
    }

    if matches!(
        class,
        FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
    ) {
        if let Some(needle) = expect_body_contains.as_deref()
            && is_weak_structural_bac_needle(needle)
        {
            return Err(format!(
                "Rejected by Truth Gate #2: `{class:?}` `expect_body_contains` ('{needle}') is a generic JSON key or structural token. Supply a victim-specific value (e.g. victim's actual email/UUID/secret) or specific business validation error pair (e.g. `\"field\":\"name\"`)."
            ));
        }
        if let Some(status) = expect_status
            && *status >= 400
        {
            let has_neg_url = negative_control_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty());
            let has_needle = expect_body_contains
                .as_deref()
                .is_some_and(|n| !n.trim().is_empty());
            let valid_4xx =
                (400..500).contains(status) && !matches!(*status, 401 | 403 | 404 | 405 | 429);
            if !valid_4xx || !has_neg_url || !has_needle {
                return Err(format!(
                    "Rejected by Truth Gate #2: `{class:?}` with error-status `http_replay` (`expect_status: {status}`) is only permitted for auth-middleware bypass proven by negative-control differential. Verifier asserts ALL 4 conditions: (1) positive status is a business-layer 4xx (`400..500` excluding `401/403/404/405/429`, never 5xx); (2) `negative_control_url` is declared and returns `401` or `403` (`!= pos.status`); (3) non-empty `expect_body_contains` matches positive response (business error signature) and does NOT match negative control; (4) `GET`/`HEAD` URLs with an object ID still pass Gate B sentinel check. Otherwise prove 2xx/3xx unauthorized access or file pure error leakage under `sensitive_data_exposure`."
                ));
            }
        }
    }
    Ok(())
}

/// Stand-in spec for running dedup on a proposal that carries no replayable evidence.
/// It is never stored: the proposal is either folded into an existing finding or refused.
pub(super) fn dedup_only_probe(target_raw: &str) -> VerificationSpec {
    let url = if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
        target_raw.to_string()
    } else {
        format!("https://{}", target_raw.trim_start_matches("*."))
    };
    VerificationSpec::HttpReplay {
        method: "GET".into(),
        url,
        headers: BTreeMap::new(),
        body: None,
        expect_status: None,
        expect_body_contains: None,
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    }
}

#[derive(Clone, Debug)]
struct CapturedWireHttpArtifact {
    hash: String,
    method: String,
    url: String,
    req_headers: BTreeMap<String, String>,
    req_body: Option<String>,
    resp_status: u16,
    resp_body: String,
    resp_body_full_len: u64,
    is_binary: bool,
}

fn load_captured_wire_http_artifact(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    hash: &str,
) -> Option<CapturedWireHttpArtifact> {
    let bytes = store.read_artifact(hash).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let req_obj = val.get("request")?.as_object()?;
    let resp_obj = val.get("response")?.as_object()?;
    let obs_opt = state.resolve_observation_by_artifact(hash);
    if let Some(ref obs) = obs_opt
        && !obs.on_wire
    {
        return None;
    }
    let method = req_obj
        .get("method")
        .and_then(Value::as_str)
        .or_else(|| obs_opt.as_ref().map(|o| o.method.as_str()))
        .unwrap_or("GET")
        .trim()
        .to_ascii_uppercase();
    let url = req_obj
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let mut req_headers = BTreeMap::new();
    if let Some(hm) = req_obj.get("headers").and_then(Value::as_object) {
        for (k, v) in hm {
            let kl = k.trim();
            if matches!(
                kl.to_ascii_lowercase().as_str(),
                "host" | "content-length" | "connection" | "accept-encoding"
            ) {
                continue;
            }
            if let Some(vs) = v.as_str()
                && !vs.contains("[REDACTED")
                && !vs.contains("***")
            {
                req_headers.insert(kl.to_string(), vs.to_string());
            }
        }
    }
    let req_body = req_obj
        .get("body")
        .and_then(Value::as_str)
        .or_else(|| req_obj.get("body_preview").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let resp_status = resp_obj
        .get("status")
        .and_then(Value::as_u64)
        .map(|s| s as u16)
        .or_else(|| obs_opt.as_ref().and_then(|o| o.status))?;
    let is_binary = resp_obj
        .get("is_binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let resp_body = if is_binary {
        String::new()
    } else {
        resp_obj
            .get("body")
            .and_then(Value::as_str)
            .or_else(|| resp_obj.get("body_preview").and_then(Value::as_str))
            .unwrap_or("")
            .to_string()
    };
    let resp_body_full_len = resp_obj
        .get("body_len")
        .and_then(Value::as_u64)
        .or_else(|| obs_opt.as_ref().map(|o| o.body_len))
        .unwrap_or(resp_body.len() as u64);
    Some(CapturedWireHttpArtifact {
        hash: hash.to_string(),
        method,
        url,
        req_headers,
        req_body,
        resp_status,
        resp_body,
        resp_body_full_len,
        is_binary,
    })
}

fn urls_share_origin_and_path(a: &str, b: &str) -> bool {
    let Ok(ua) = url::Url::parse(a.trim()) else {
        return false;
    };
    let Ok(ub) = url::Url::parse(b.trim()) else {
        return false;
    };
    ua.host_str()
        .zip(ub.host_str())
        .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && ua.port_or_known_default() == ub.port_or_known_default()
        && ua.path().trim_end_matches('/') == ub.path().trim_end_matches('/')
}

fn extract_distinctive_body_needle(body: &str, class: FindingClass) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.len() < 6 {
        return None;
    }
    let lc = trimmed.to_ascii_lowercase();
    if lc.starts_with("<!doctype html") || lc.starts_with("<html") {
        return None;
    }
    let is_bac = matches!(
        class,
        FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
    );
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let mut stack = vec![&val];
        while let Some(cur) = stack.pop() {
            match cur {
                Value::Object(map) => {
                    for (k, v) in map {
                        let kl = k.trim().to_ascii_lowercase();
                        if matches!(
                            kl.as_str(),
                            "ok" | "status"
                                | "code"
                                | "errno"
                                | "success"
                                | "msg"
                                | "message"
                                | "timestamp"
                                | "time"
                                | "request_id"
                                | "trace_id"
                        ) {
                            continue;
                        }
                        match v {
                            Value::String(s)
                                if (6..=96).contains(&s.trim().len())
                                    && !s.contains("[REDACTED")
                                    && !is_weak_structural_bac_needle(s)
                                    && body.contains(s.as_str()) =>
                            {
                                return Some(s.clone());
                            }
                            Value::Number(n) => {
                                let compact = format!("\"{k}\":{n}");
                                let spaced = format!("\"{k}\": {n}");
                                if body.contains(&compact)
                                    && !is_weak_structural_bac_needle(&compact)
                                {
                                    return Some(compact);
                                }
                                if body.contains(&spaced) && !is_weak_structural_bac_needle(&spaced)
                                {
                                    return Some(spaced);
                                }
                            }
                            Value::Bool(b) => {
                                let compact = format!("\"{k}\":{b}");
                                let spaced = format!("\"{k}\": {b}");
                                if body.contains(&compact)
                                    && !is_weak_structural_bac_needle(&compact)
                                {
                                    return Some(compact);
                                }
                                if body.contains(&spaced) && !is_weak_structural_bac_needle(&spaced)
                                {
                                    return Some(spaced);
                                }
                            }
                            Value::Object(_) | Value::Array(_) => stack.push(v),
                            _ => {}
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter().take(4) {
                        stack.push(item);
                    }
                }
                _ => {}
            }
        }
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if (8..=120).contains(&l.len())
            && !l.contains("[REDACTED")
            && (!is_bac || !is_weak_structural_bac_needle(l))
        {
            return Some(l.to_string());
        }
    }
    None
}

fn auto_synthesize_verification_from_artifacts(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    class: FindingClass,
    target_raw: &str,
    resolved_hashes: &BTreeSet<String>,
    setup_chain: &[String],
) -> Option<VerificationSpec> {
    let mut exchanges: Vec<CapturedWireHttpArtifact> = resolved_hashes
        .iter()
        .filter_map(|h| load_captured_wire_http_artifact(store, state, h))
        .collect();
    if exchanges.is_empty() {
        return None;
    }
    // Prefer an exchange matching `target_raw` with a 2xx/3xx (or non-outer-gate) status and distinctive body.
    exchanges.sort_by_key(|ex| {
        let url_match =
            target_raw.starts_with("http") && urls_share_origin_and_path(&ex.url, target_raw);
        let good_status = (200..400).contains(&ex.resp_status);
        (!url_match, !good_status)
    });
    let primary_ex = exchanges.first()?.clone();

    // Multi-step `HttpSequence` synthesis (`v4.1.1`: evaluated BEFORE single-step body-needle bailout
    // so 2..=4 step state-transition sequences whose mutating step returns `"OK"` / `204` still synthesize!).
    if !setup_chain.is_empty() || exchanges.len() >= 2 {
        let mut seq_exchanges: Vec<CapturedWireHttpArtifact> = Vec::new();
        for sh in setup_chain {
            let resolved_sh = super::resolve_single_artifact_hash(state, sh);
            if let Some(ex) = load_captured_wire_http_artifact(store, state, &resolved_sh)
                && seq_exchanges.iter().all(|prev| prev.hash != ex.hash)
            {
                seq_exchanges.push(ex);
            }
        }
        if seq_exchanges.is_empty() && exchanges.len() >= 2 {
            for ex in &exchanges {
                if seq_exchanges.iter().all(|prev| prev.hash != ex.hash) {
                    seq_exchanges.push(ex.clone());
                }
            }
        } else if seq_exchanges
            .iter()
            .all(|prev| prev.hash != primary_ex.hash)
        {
            seq_exchanges.push(primary_ex.clone());
        }
        if seq_exchanges.len() > 4 {
            let keep_from = seq_exchanges.len() - 4;
            seq_exchanges = seq_exchanges.split_off(keep_from);
        }
        if seq_exchanges.len() >= 2 {
            let last_idx = seq_exchanges.len() - 1;
            let last_needle =
                extract_distinctive_body_needle(&seq_exchanges[last_idx].resp_body, class)
                    .or_else(|| extract_distinctive_body_needle(&primary_ex.resp_body, class));
            let resp_snapshots: Vec<(u16, String)> = seq_exchanges
                .iter()
                .map(|ex| (ex.resp_status, ex.resp_body.clone()))
                .collect();
            let mut steps: Vec<holmes_kernel::HttpSequenceStep> = seq_exchanges
                .into_iter()
                .enumerate()
                .map(|(idx, ex)| holmes_kernel::HttpSequenceStep {
                    method: ex.method,
                    url: ex.url,
                    auth_profile: None,
                    headers: ex.req_headers,
                    body: ex.req_body,
                    expect_status: Some(ex.resp_status),
                    expect_body_contains: if idx == last_idx {
                        last_needle.clone()
                    } else {
                        None
                    },
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                })
                .collect();
            wire_sequence_dynamic_json_pointers(&resp_snapshots, &mut steps, class);
            let seq_spec = VerificationSpec::HttpSequence { steps };
            if validate_verification_target_binding(state, target_raw, &seq_spec).is_ok()
                && validate_http_replay_truth_gate_precheck(class, &seq_spec).is_ok()
            {
                return Some(seq_spec);
            }
        }
    }

    if primary_ex.resp_status >= 400
        && matches!(
            class,
            FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
        )
    {
        return None;
    }
    let needle = extract_distinctive_body_needle(&primary_ex.resp_body, class)?;

    let replay_spec = VerificationSpec::HttpReplay {
        method: primary_ex.method,
        url: primary_ex.url,
        headers: primary_ex.req_headers,
        body: primary_ex.req_body,
        expect_status: Some(primary_ex.resp_status),
        expect_body_contains: Some(needle),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    if validate_verification_target_binding(state, target_raw, &replay_spec).is_ok()
        && validate_http_replay_truth_gate_precheck(class, &replay_spec).is_ok()
    {
        Some(replay_spec)
    } else {
        None
    }
}

fn is_blacklisted_sequence_metadata_key(key: &str) -> bool {
    let kl = key.trim().to_ascii_lowercase();
    kl.is_empty()
        || kl.ends_with("_at")
        || matches!(
            kl.as_str(),
            "code"
                | "errno"
                | "errcode"
                | "status"
                | "status_code"
                | "http_status"
                | "ok"
                | "success"
                | "total"
                | "count"
                | "page"
                | "per_page"
                | "page_size"
                | "size"
                | "limit"
                | "offset"
                | "msg"
                | "message"
                | "error"
                | "detail"
                | "reason"
                | "type"
                | "kind"
                | "role"
                | "method"
                | "path"
                | "url"
                | "version"
                | "timestamp"
                | "time"
                | "ttl"
                | "expires_in"
                | "amount"
                | "price"
                | "balance"
                | "fee"
                | "rate"
                | "currency"
        )
}

fn sanitize_sequence_var_name(key_name: &str) -> String {
    let mut out = String::with_capacity(key_name.len().min(48));
    let mut prev_underscore = false;
    for ch in key_name.trim().chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_uppercase() {
            if !out.is_empty() && !prev_underscore {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_underscore = false;
        } else if !out.is_empty() && !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "extracted_id".to_string()
    } else {
        out
    }
}

fn collect_response_json_pointer_scalars(
    val: &Value,
    ptr_prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String, String, bool)>,
) {
    if depth > 8 || out.len() >= 64 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let escaped_k = k.replace('~', "~0").replace('/', "~1");
                let ptr = format!("{ptr_prefix}/{escaped_k}");
                if ptr.len() <= 256 && !is_blacklisted_sequence_metadata_key(k) {
                    match v {
                        Value::String(s) => {
                            let valid_shape = s.len() >= 3
                                && s.len() <= 128
                                && s == s.trim()
                                && !s.chars().any(|c| {
                                    c.is_whitespace()
                                        || c.is_control()
                                        || matches!(c, '"' | '\\' | '{' | '}')
                                })
                                && (!s.bytes().all(|b| b.is_ascii_digit()) || !s.starts_with('0'));
                            let lc = s.to_ascii_lowercase();
                            let generic_word = matches!(
                                lc.as_str(),
                                "true"
                                    | "false"
                                    | "null"
                                    | "none"
                                    | "nil"
                                    | "undefined"
                                    | "admin"
                                    | "user"
                                    | "guest"
                                    | "active"
                                    | "pending"
                                    | "created"
                                    | "updated"
                                    | "deleted"
                                    | "locked"
                                    | "applied"
                                    | "ok"
                                    | "success"
                                    | "error"
                                    | "failed"
                            );
                            if valid_shape && !generic_word {
                                out.push((ptr.clone(), k.clone(), s.clone(), false));
                            }
                        }
                        Value::Number(n) => {
                            if let Some(pos_int) = n.as_u64().filter(|&num| num >= 100) {
                                let s = pos_int.to_string();
                                let kl = k.trim().to_ascii_lowercase();
                                let is_id_like_key = kl == "id"
                                    || kl.ends_with("_id")
                                    || k.ends_with("Id")
                                    || kl.ends_with("_no")
                                    || kl.ends_with("_num")
                                    || kl.ends_with("token")
                                    || kl.ends_with("key")
                                    || kl.ends_with("nonce")
                                    || kl.ends_with("ticket");
                                let looks_like_http_code = matches!(
                                    pos_int,
                                    200 | 201 | 202 | 204 | 400 | 401 | 403 | 404 | 500
                                );
                                if !looks_like_http_code || is_id_like_key {
                                    out.push((ptr.clone(), k.clone(), s, true));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if matches!(v, Value::Object(_) | Value::Array(_)) {
                    collect_response_json_pointer_scalars(v, &ptr, depth + 1, out);
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().take(16).enumerate() {
                let ptr = format!("{ptr_prefix}/{idx}");
                if ptr.len() <= 256 {
                    collect_response_json_pointer_scalars(item, &ptr, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

fn replace_scalar_in_step_url(url: &mut String, scalar: &str, placeholder: &str) -> bool {
    let Some(scheme_sep) = url.find("://") else {
        return false;
    };
    let after_scheme = scheme_sep + 3;
    let Some(rel_path_start) = url[after_scheme..].find('/') else {
        return false;
    };
    let path_start = after_scheme + rel_path_start;
    let origin_prefix = &url[..path_start];
    let rest = &url[path_start..];
    let (before_frag, frag_opt) = match rest.split_once('#') {
        Some((h, f)) => (h, Some(f)),
        None => (rest, None),
    };
    let (path_part, query_opt) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };

    let mut changed = false;
    let new_segments: Vec<&str> = path_part
        .split('/')
        .map(|seg| {
            if seg == scalar {
                changed = true;
                placeholder
            } else {
                seg
            }
        })
        .collect();
    let new_path = new_segments.join("/");

    let new_query = query_opt.map(|q| {
        q.split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=')
                    && v == scalar
                {
                    changed = true;
                    format!("{k}={placeholder}")
                } else {
                    pair.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    });

    if !changed {
        return false;
    }
    let mut rebuilt = format!("{origin_prefix}{new_path}");
    if let Some(q) = new_query {
        rebuilt.push('?');
        rebuilt.push_str(&q);
    }
    if let Some(f) = frag_opt {
        rebuilt.push('#');
        rebuilt.push_str(f);
    }
    *url = rebuilt;
    true
}

fn replace_scalar_in_step_body(
    body_opt: &mut Option<String>,
    scalar: &str,
    placeholder: &str,
    is_numeric_scalar: bool,
) -> bool {
    let Some(body) = body_opt.as_mut() else {
        return false;
    };
    if body.is_empty() {
        return false;
    }

    let mut changed = false;

    // 1. Exact JSON string value occurrences (`"scalar"` NOT followed by `:` object-key colon).
    if let Ok(quoted_scalar) = serde_json::to_string(scalar) {
        let quoted_placeholder = format!("\"{placeholder}\"");
        let mut rebuilt = String::with_capacity(body.len() + 16);
        let mut cursor = 0usize;
        while let Some(rel) = body[cursor..].find(&quoted_scalar) {
            let match_start = cursor + rel;
            let match_end = match_start + quoted_scalar.len();
            let after_trimmed = body[match_end..].trim_start();
            let is_object_key = after_trimmed.starts_with(':');
            rebuilt.push_str(&body[cursor..match_start]);
            if is_object_key {
                rebuilt.push_str(&quoted_scalar);
            } else {
                rebuilt.push_str(&quoted_placeholder);
                changed = true;
            }
            cursor = match_end;
        }
        if changed {
            rebuilt.push_str(&body[cursor..]);
            *body = rebuilt;
        }
    }

    // 2. Bare JSON numeric property value occurrences (`: 9912` followed by `,` / `}` / `]` / ws / EOF).
    if (is_numeric_scalar || scalar.bytes().all(|b| b.is_ascii_digit())) && body.contains(scalar) {
        let mut rebuilt = String::with_capacity(body.len() + 16);
        let mut cursor = 0usize;
        let mut num_changed = false;
        while let Some(rel) = body[cursor..].find(scalar) {
            let match_start = cursor + rel;
            let match_end = match_start + scalar.len();
            let before_trimmed = body[..match_start].trim_end();
            let valid_before = before_trimmed.ends_with(':')
                || before_trimmed.ends_with('[')
                || before_trimmed.ends_with(',');
            let next_byte = body.as_bytes().get(match_end).copied();
            let valid_after = match next_byte {
                None => true,
                Some(b) => b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']'),
            };
            rebuilt.push_str(&body[cursor..match_start]);
            if valid_before && valid_after {
                rebuilt.push_str(placeholder);
                num_changed = true;
            } else {
                rebuilt.push_str(scalar);
            }
            cursor = match_end;
        }
        if num_changed {
            rebuilt.push_str(&body[cursor..]);
            *body = rebuilt;
            changed = true;
        }
    }

    // 3. URL-encoded form body (`key=scalar` bounded by start/`&` and `&`/EOF).
    if !changed && !body.trim_start().starts_with(['{', '[']) && body.contains('=') {
        let mut form_changed = false;
        let pairs: Vec<String> = body
            .split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=')
                    && v == scalar
                {
                    form_changed = true;
                    format!("{k}={placeholder}")
                } else {
                    pair.to_string()
                }
            })
            .collect();
        if form_changed {
            *body = pairs.join("&");
            changed = true;
        }
    }

    changed
}

fn wire_sequence_dynamic_json_pointers(
    resp_snapshots: &[(u16, String)],
    steps: &mut [holmes_kernel::HttpSequenceStep],
    class: FindingClass,
) {
    if steps.len() < 2 || resp_snapshots.len() != steps.len() {
        return;
    }

    // Collect earliest upstream `(step_idx, json_pointer, key_name, scalar_str, is_num)` per distinct `scalar_str`.
    let mut seen_scalars: BTreeSet<String> = BTreeSet::new();
    let mut candidates: Vec<(usize, String, String, String, bool)> = Vec::new();
    for (up_idx, (status, resp_body)) in resp_snapshots[..steps.len() - 1].iter().enumerate() {
        if !(200..300).contains(status) {
            continue;
        }
        let trimmed = resp_body.trim();
        if !(trimmed.starts_with('{') || trimmed.starts_with('[')) || trimmed.len() > 256 * 1024 {
            continue;
        }
        let Ok(jval) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let mut raw_scalars = Vec::new();
        collect_response_json_pointer_scalars(&jval, "", 0, &mut raw_scalars);
        for (ptr, key_name, scalar_str, is_num) in raw_scalars {
            if seen_scalars.insert(scalar_str.clone()) {
                candidates.push((up_idx, ptr, key_name, scalar_str, is_num));
            }
        }
    }
    if candidates.is_empty() {
        return;
    }

    // Replace longer scalars first so prefix substrings cannot split a longer handle/token.
    candidates.sort_by(|a, b| {
        b.3.len()
            .cmp(&a.3.len())
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut used_var_names: BTreeSet<String> = BTreeSet::new();
    let last_idx = steps.len() - 1;
    let is_bac = matches!(
        class,
        FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
    );

    for (up_idx, json_pointer, key_name, scalar_str, is_num) in candidates {
        let base_var = sanitize_sequence_var_name(&key_name);
        let mut var_name = base_var.clone();
        let mut suffix = 1usize;
        while used_var_names.contains(&var_name) {
            let tag = format!("_{suffix}");
            let prefix_len = base_var.len().min(64usize.saturating_sub(tag.len()));
            var_name = format!("{}{tag}", &base_var[..prefix_len]);
            suffix += 1;
        }
        let placeholder = format!("{{{{{var_name}}}}}");

        let mut matched_downstream = false;
        for down_step in &mut steps[(up_idx + 1)..] {
            if replace_scalar_in_step_url(&mut down_step.url, &scalar_str, &placeholder) {
                matched_downstream = true;
            }
            if replace_scalar_in_step_body(&mut down_step.body, &scalar_str, &placeholder, is_num) {
                matched_downstream = true;
            }
        }

        if matched_downstream {
            used_var_names.insert(var_name.clone());
            steps[up_idx]
                .extract_json_pointers
                .insert(var_name, json_pointer);
            if let Some(ref mut needle) = steps[last_idx].expect_body_contains
                && needle.contains(&scalar_str)
            {
                let templated_needle = needle.replace(&scalar_str, &placeholder);
                if !is_bac || !is_weak_structural_bac_needle(&templated_needle) {
                    *needle = templated_needle;
                }
            }
        }
    }
}

fn dry_check_verification_body_against_artifacts(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    spec: &VerificationSpec,
    resolved_hashes: &BTreeSet<String>,
) -> Option<String> {
    let (check_method, check_url, check_status, needle) = match spec {
        VerificationSpec::HttpReplay {
            method,
            url,
            expect_status,
            expect_body_contains: Some(n),
            ..
        } if !n.trim().is_empty() => (method.as_str(), url.as_str(), *expect_status, n.as_str()),
        VerificationSpec::HttpSequence { steps } => {
            let last = steps.last()?;
            let n = last.expect_body_contains.as_deref()?;
            if n.trim().is_empty() || n.contains("{{") || last.url.contains("{{") {
                return None;
            }
            (
                last.method.as_str(),
                last.url.as_str(),
                last.expect_status,
                n,
            )
        }
        _ => return None,
    };
    let exchanges: Vec<CapturedWireHttpArtifact> = resolved_hashes
        .iter()
        .filter_map(|h| load_captured_wire_http_artifact(store, state, h))
        .collect();
    if exchanges.is_empty() {
        return None;
    }
    // If ANY cited artifact already contains `needle`, dry-run passes immediately.
    if exchanges.iter().any(|ex| ex.resp_body.contains(needle)) {
        return None;
    }
    let matched_url_ex = exchanges.iter().find(|ex| {
        !ex.is_binary
            && !ex.resp_body.is_empty()
            && !ex.resp_body.contains("[REDACTED")
            && (ex.resp_body.len() as u64) >= ex.resp_body_full_len
            && ex.method.eq_ignore_ascii_case(check_method)
            && check_status.is_none_or(|st| st == ex.resp_status)
            && urls_share_origin_and_path(&ex.url, check_url)
    })?;
    let preview = clip_utf8_bytes(&matched_url_ex.resp_body, 320);
    let short_hash = &matched_url_ex.hash[..12.min(matched_url_ex.hash.len())];
    Some(format!(
        "Local dry-run precheck: `expect_body_contains` ('{needle}') was not found in the cited on-wire response artifact `{short_hash}` (`HTTP {}`, {} bytes) for `{check_url}`. Actual cited response body preview:\n{preview}\nUpdate `expect_body_contains` to an exact substring from the response (or re-submit if live target state changed).",
        matched_url_ex.resp_status,
        matched_url_ex.resp_body.len()
    ))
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

pub(super) fn finding_primary_rank(f: &Finding) -> (u8, u8, u8, usize, usize) {
    let status_rank = match f.status {
        FindingStatus::Signed => 3,
        FindingStatus::Verified => 2,
        FindingStatus::Candidate => 1,
        FindingStatus::Rejected => 0,
    };
    let ver_rank = match f.verifications.last().map(|r| r.outcome) {
        Some(holmes_kernel::VerificationOutcome::Verified) => 3,
        Some(holmes_kernel::VerificationOutcome::NeedsRepair) => 2,
        Some(holmes_kernel::VerificationOutcome::Falsified) => 0,
        _ => 1,
    };
    let sev_rank = match f.severity_candidate {
        SeverityCandidate::Critical => 5,
        SeverityCandidate::High => 4,
        SeverityCandidate::Medium => 3,
        SeverityCandidate::Low => 2,
        SeverityCandidate::Info => 1,
    };
    (
        status_rank,
        ver_rank,
        sev_rank,
        f.artifact_hashes.len(),
        f.summary.len(),
    )
}

pub(super) fn is_deterministic_duplicate_finding_in_state(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
) -> bool {
    if is_crypto_token_forgery_finding(primary) != is_crypto_token_forgery_finding(cand) {
        return false;
    }
    if holmes_kernel::matches_same_root_cause_in_state(Some(state), primary, cand) {
        return true;
    }
    if primary.root_cause_key.is_some()
        && cand.root_cause_key.is_some()
        && primary.root_cause_key != cand.root_cause_key
    {
        return false;
    }
    if matches_surface_consolidation(state, primary, cand) {
        return true;
    }
    if matches_origin_wide_mechanism_consolidation(state, primary, cand, None, None) {
        return true;
    }
    if primary.root_cause_key.is_some() != cand.root_cause_key.is_some() {
        return false;
    }
    let Some(ep_a) = extract_specific_finding_endpoint(primary) else {
        return false;
    };
    let Some(ep_b) = extract_specific_finding_endpoint(cand) else {
        return false;
    };
    if ep_a != ep_b {
        return false;
    }
    if shares_concept_keyword_group(primary, cand) {
        return true;
    }
    primary.class == cand.class
        && !matches!(
            primary.class,
            FindingClass::WebApi
                | FindingClass::Custom
                | FindingClass::BusinessLogicFlaw
                | FindingClass::SensitiveDataExposure
        )
}

/// Phase-1 deterministic pre-deduplication (`< 20ms`, 0 LLM tokens): consolidates obvious
/// same-root-cause / same-endpoint duplicate findings onto `Candidate` or `Verified` primaries
/// via snapshot-aware CAS, while preserving `Signed` immutability (`appends_to` instead of merge).
pub(crate) fn auto_merge_duplicate_findings_in_ledger(broker: &RuntimeBroker) -> usize {
    let Ok(state0) = broker.store().read_arc() else {
        return 0;
    };
    let mut active: Vec<Finding> = state0
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .cloned()
        .collect();
    if active.len() < 2 {
        return 0;
    }
    active.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut primaries: Vec<Finding> = Vec::with_capacity(active.len());
    let mut merged = 0usize;

    for cand in active {
        if cand.status == FindingStatus::Signed || cand.appends_to.is_some() {
            primaries.push(cand);
            continue;
        }
        if let Some(prim) = primaries
            .iter()
            .find(|p| is_deterministic_duplicate_finding_in_state(&state0, p, &cand))
        {
            if matches!(cand.status, FindingStatus::Verified | FindingStatus::Signed)
                && prim.status == FindingStatus::Candidate
            {
                primaries.push(cand);
                continue;
            }
            let expected_rev = broker
                .store()
                .read_arc()
                .map(|s| s.revision)
                .unwrap_or(state0.revision);
            if prim.status == FindingStatus::Signed {
                // Never mutate an Operator-Signed primary: link via `appends_to` for Operator review.
                let patch = FindingCurationPatch {
                    finding_id: cand.id.clone(),
                    appends_to: Some(prim.id.clone()),
                    ..FindingCurationPatch::default()
                };
                if let Ok(new_st) = broker.store().curate_finding_cas(
                    expected_rev,
                    ActorRole::Curator,
                    "curator-1",
                    patch,
                ) {
                    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: new_st.case_id.clone(),
                        revision: new_st.revision,
                    });
                }
                primaries.push(cand);
                continue;
            }
            let patch = FindingCurationPatch {
                finding_id: cand.id.clone(),
                merged_into: Some(prim.id.clone()),
                archive_reason: Some(format!(
                    "Curator 规则预去重：同源/同根因重复项已自动归并至主漏洞 `{}`（子实例与证据已无损保留）",
                    prim.id
                )),
                ..FindingCurationPatch::default()
            };
            if let Ok(new_st) = broker.store().curate_finding_cas(
                expected_rev,
                ActorRole::Curator,
                "curator-1",
                patch,
            ) {
                let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: new_st.case_id.clone(),
                    revision: new_st.revision,
                });
                merged += 1;
                continue;
            }
        }
        primaries.push(cand);
    }
    merged
}

pub(super) fn is_negative_non_vulnerability_finding(id: &str, title: &str) -> bool {
    let id_lc = id.to_ascii_lowercase();
    let title_lc = title.to_ascii_lowercase();
    id_lc.ends_with("-negative")
        || id_lc.contains("bounded-negative")
        || title_lc.contains("无 ato")
        || title_lc.contains("（无 ato）")
        || title_lc.contains("(no ato)")
        || title_lc.contains("确实被强校验")
        || title_lc.contains("not vulnerable")
        || title_lc.contains("不存在漏洞")
}
