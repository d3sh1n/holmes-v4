use super::dedup::{
    extract_finding_surface_signature, finding_has_wire_crypto_token_forgery, finding_primary_rank,
    findings_collide_on_code_surface, instance_location_for_finding,
    is_exact_same_repo_code_slice_clone, normalize_agent_root_cause_key,
};
use super::normalize_spec::{
    dedup_only_probe, normalize_verification_spec_json, sanitize_finding_target_input,
    validate_http_replay_truth_gate_precheck, validate_verification_target_binding,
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
    ActorRole, CaseState, Finding, FindingClass, FindingStatus, SeverityCandidate, VerificationSpec,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

fn resolve_append_target_primary<'a>(
    state: &'a CaseState,
    raw_target_fid: &str,
    self_finding_id: &str,
) -> std::result::Result<&'a Finding, String> {
    let trimmed = raw_target_fid.trim();
    let mut cur_id = if state.findings.contains_key(trimmed) {
        trimmed.to_string()
    } else {
        sanitize_slug_id(trimmed, "finding")
    };
    if !state.findings.contains_key(&cur_id) {
        if cur_id == self_finding_id || trimmed == self_finding_id {
            return Err(format!(
                "invalid `append_to_finding_id`: target finding '{trimmed}' equals `id` ('{self_finding_id}') which has not been created yet. Omit `append_to_finding_id` when registering a new primary finding, or pass an existing active finding ID."
            ));
        }
        return Err(format!(
            "invalid `append_to_finding_id`: primary finding '{trimmed}' does not exist on the Case ledger. Omit `append_to_finding_id` to file a standalone finding, or pass an existing active primary finding ID."
        ));
    }
    for _ in 0..=4 {
        let Some(f) = state.findings.get(&cur_id) else {
            break;
        };
        if f.status != FindingStatus::Rejected {
            return Ok(f);
        }
        if let Some(next_id) = f
            .signoff
            .as_ref()
            .and_then(|s| s.merged_into.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cur_id = next_id.to_string();
        } else {
            return Err(format!(
                "invalid `append_to_finding_id`: finding '{trimmed}' is Rejected/archived without an active `merged_into` primary. Omit `append_to_finding_id` to register a new primary finding, or target an active primary finding ID."
            ));
        }
    }
    Err(format!(
        "invalid `append_to_finding_id`: could not resolve '{trimmed}' to an active non-Rejected primary finding within 4 `merged_into` hops."
    ))
}

fn ensure_non_colliding_standalone_id(state: &CaseState, candidate_id: &str) -> String {
    if !state.findings.contains_key(candidate_id) {
        return candidate_id.to_string();
    }
    let prefix = clip_utf8_bytes(candidate_id, 48)
        .trim_end_matches('-')
        .to_string();
    loop {
        let suffix = &Uuid::new_v4().simple().to_string()[..6];
        let minted = sanitize_slug_id(&format!("{prefix}-{suffix}"), "finding");
        if !state.findings.contains_key(&minted) {
            return minted;
        }
    }
}

impl ToolExecutor {
    async fn consolidate_finding_onto_primary(
        &self,
        ctx: &ToolContext,
        store: &holmes_kernel::CaseStore,
        cur_state: &CaseState,
        primary: &Finding,
        mut finding: Finding,
        has_replayable_spec: bool,
    ) -> std::result::Result<(Value, Option<String>), String> {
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
                    && ((ex.root_cause_key.is_some()
                        && ex.root_cause_key == finding.root_cause_key)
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
            let pending_id = ensure_non_colliding_standalone_id(cur_state, &finding.id);
            finding.id = pending_id.clone();
            finding.appends_to = Some(primary.id.clone());
            let state = store
                .propose_finding(ctx.actor, &ctx.actor_id, finding)
                .map_err(|e| e.to_string())?;
            return Ok((
                json!({
                    "finding_id": pending_id,
                    "status": "candidate",
                    "appends_to": primary.id,
                    "revision": state.revision,
                    "note": format!(
                        "Matched Operator-Signed root cause '{}'; preserved Signed finding untouched and registered pending `appends_to` candidate for Operator confirmation.",
                        primary.id
                    )
                }),
                Some(pending_id),
            ));
        }

        if primary.instances.len() >= holmes_kernel::MAX_FINDING_INSTANCES {
            if !has_replayable_spec {
                return Err(
                    "verification is required: pass an explicit `verification` spec (`http_replay` with a vulnerability-specific `expect_body_contains` on the same origin/target, `command_poc` with `expect_stdout_contains`, `static_code_proof`, `crash_trace`, or `browser_check`)."
                        .to_string(),
                );
            }
            let standalone_id = ensure_non_colliding_standalone_id(cur_state, &finding.id);
            finding.id = standalone_id.clone();
            let state = store
                .propose_finding(ctx.actor, &ctx.actor_id, finding)
                .map_err(|e| e.to_string())?;
            return Ok((
                json!({
                    "finding_id": standalone_id,
                    "status": "candidate",
                    "revision": state.revision,
                    "note": format!(
                        "Primary finding '{}' reached the {}-instance cap; registered as standalone Candidate finding.",
                        primary.id,
                        holmes_kernel::MAX_FINDING_INSTANCES
                    )
                }),
                Some(standalone_id),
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
        Ok((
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
        ))
    }

    pub(super) async fn execute_propose_finding(
        &self,
        ctx: &ToolContext,
        store: &holmes_kernel::CaseStore,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        if args.get("is_security_defect").and_then(Value::as_bool) == Some(false) {
            return Err(
                "Rejected by Negative-Result Gate: `is_security_defect=false` — non-vulnerabilities / enforced security controls MUST NOT be filed via `propose_finding`. Record negative test results via `record_dead_end`, `complete_intent(disposition=\"defended\", ...)`, or `[OBSERVED]` notes in `RECON_STATE.md` instead!"
                    .into(),
            );
        }

        let class: FindingClass = serde_json::from_value(
            args.get("class")
                .cloned()
                .unwrap_or_else(|| json!("custom")),
        )
        .map_err(|e| format!("invalid finding class: {e}"))?;
        let claim_kind: Option<holmes_kernel::FindingClaimKind> = match args.get("claim_kind") {
            Some(v) if !v.is_null() => Some(
                serde_json::from_value::<holmes_kernel::FindingClaimKind>(v.clone()).map_err(
                    |e| {
                        format!(
                            "invalid `claim_kind` (expected \"read\", \"mutate\", or \"config\"): {e}"
                        )
                    },
                )?,
            ),
            _ => {
                return Err(
                    "missing required field `claim_kind` in `propose_finding`: explicitly declare `\"read\"` (unauthorized data disclosure/read/enumeration), `\"mutate\"` (unauthorized state write/update/delete/privilege change), or `\"config\"` (origin/protocol/crypto configuration defect)."
                        .into(),
                );
            }
        };
        let severity: SeverityCandidate = serde_json::from_value(
            args.get("severity_candidate")
                .cloned()
                .unwrap_or_else(|| json!("medium")),
        )
        .map_err(|e| format!("invalid severity_candidate: {e}"))?;
        let target_input = sanitize_finding_target_input(&req_str(&args, "target")?);
        let brace_expansion = expand_brace_url_target(&target_input);
        let target_raw = brace_expansion
            .as_ref()
            .map(|(primary, _, _)| sanitize_finding_target_input(primary))
            .unwrap_or(target_input);
        let mut cur_state = store.read_arc().map_err(|e| e.to_string())?;
        let mut raw_hashes = opt_str_set(&args, "artifact_hashes");
        let resolved_wpe_id: Option<String> = opt_str(&args, "from_wire_plan_execution_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let dexp_id = opt_str(&args, "from_differential_experiment_id")?;
                cur_state
                    .differential_experiments
                    .get(dexp_id.trim())
                    .map(|d| d.wire_plan_execution_id.clone())
            });
        let source_wire_plan_exec = match resolved_wpe_id.as_deref() {
            Some(wpe_id) => {
                let wpe = cur_state.wire_plan_executions.get(wpe_id).ok_or_else(|| {
                    format!(
                        "`from_wire_plan_execution_id` '{wpe_id}' not found in `CaseState.wire_plan_executions`"
                    )
                })?;
                raw_hashes.extend(wpe.all_artifact_hashes());
                Some(wpe.clone())
            }
            None => None,
        };
        let mut resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
        let finding_id = sanitize_slug_id(&req_str(&args, "id")?, "finding");
        let finding_title = clip_utf8_bytes(&req_str(&args, "title")?, 240);
        let explicit_append_to = opt_str(&args, "append_to_finding_id")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let raw_root_cause_key_hint = opt_str(&args, "root_cause_key");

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
            Some(mut v) if !v.is_null() => {
                if cur_state.has_repo_target()
                    && raw_root_cause_key_hint
                        .as_deref()
                        .is_some_and(|k| k.trim().starts_with("repo://"))
                    && let Some(obj) = v.as_object_mut()
                    && !obj.contains_key("kind")
                    && !obj.contains_key("url")
                    && !obj.contains_key("steps")
                    && !obj.contains_key("command")
                {
                    obj.insert("kind".into(), json!("static_code_proof"));
                }
                let explicit_res =
                    normalize_verification_spec_json(&self.broker, &cur_state, v, &target_raw)
                        .and_then(|spec| {
                            validate_verification_target_binding(&cur_state, &target_raw, &spec)?;
                            validate_http_replay_truth_gate_precheck(class, claim_kind, &spec)?;
                            Ok(spec)
                        });
                match explicit_res {
                    Ok(spec) => Some(spec),
                    Err(explicit_err) => {
                        let is_hard_contract_rejection = explicit_err
                            .contains("Rejected by Truth Gate #2")
                            || explicit_err.contains("unbound template variable")
                            || explicit_err.contains("unbound baseline variable")
                            || explicit_err.contains("unclosed '{{'")
                            || explicit_err.contains("empty '{{}}'")
                            || explicit_err.contains("unfrozen graph placeholder")
                            || explicit_err.contains("outside authorized Case Scope")
                            || explicit_err.contains("does not match finding target");
                        if !is_hard_contract_rejection
                            && let Some(synth) = auto_synthesize_verification_from_artifacts(
                                store,
                                &cur_state,
                                class,
                                claim_kind,
                                &target_raw,
                                &resolved_hashes,
                                &active_setup_chain,
                            )
                        {
                            was_auto_synthesized = true;
                            Some(synth)
                        } else {
                            return Err(explicit_err);
                        }
                    }
                }
            }
            _ => {
                if let Some(ref wpe) = source_wire_plan_exec {
                    let spec = wpe
                        .compile_frozen_verification_spec()
                        .map_err(|e| e.to_string())?;
                    validate_verification_target_binding(&cur_state, &target_raw, &spec)?;
                    validate_http_replay_truth_gate_precheck(class, claim_kind, &spec)?;
                    was_auto_synthesized = true;
                    Some(spec)
                } else {
                    let synth = auto_synthesize_verification_from_artifacts(
                        store,
                        &cur_state,
                        class,
                        claim_kind,
                        &target_raw,
                        &resolved_hashes,
                        &active_setup_chain,
                    );
                    if synth.is_some() {
                        was_auto_synthesized = true;
                    }
                    synth
                }
            }
        };
        let has_replayable_spec = derived_verification.is_some();
        // `v4.6.8`: Auto-materialize an immutable `application/vnd.holmes.code-slice+json` CAS
        // artifact for `StaticCodeProof` whenever `artifact_hashes` is empty or lacks a registered
        // target-measured artifact (e.g. after `has_ingested_external_intel = true` in Greybox Cases
        // or when consolidating onto a primary via `append_to_finding_id`).
        if let Some(VerificationSpec::StaticCodeProof {
            ref repo_target_id,
            ref file_path,
            start_line,
            end_line,
            ref trace_spans,
            ..
        }) = derived_verification
        {
            let has_non_intel_registered = resolved_hashes
                .iter()
                .any(|h| cur_state.is_target_measured_artifact(h));
            if !has_non_intel_registered
                && let Ok(meta) = self.broker.materialize_repo_code_slice_artifact(
                    ctx.actor,
                    &ctx.actor_id,
                    repo_target_id,
                    file_path,
                    start_line,
                    end_line,
                    trace_spans,
                    &format!("code-slice:{finding_id}"),
                )
            {
                resolved_hashes.insert(meta.hash);
                if let Ok(refreshed) = store.read_arc() {
                    cur_state = refreshed;
                }
            }
        }
        let sensitivity_rationale = opt_str(&args, "sensitivity_rationale")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        // Pillar 5 (`v4.3` §二.支柱五): Purely structural zero-keyword static-asset finding gate.
        // Blocks routine public `.js` / `.css` / `.map` bundle padding while preserving genuine
        // `config.js` / hardcoded-secret / sensitive SourceMap leaks backed by a real 200 wire witness.
        if matches!(
            class,
            FindingClass::SensitiveDataExposure
                | FindingClass::AuthenticationBypass
                | FindingClass::CloudInfraMisconfig
        ) && let Some(ref spec) = derived_verification
            && let Some((static_url, opt_needle)) =
                extract_single_readonly_static_asset_target(spec)
        {
            let Some(needle) = opt_needle.map(str::trim).filter(|s| s.len() >= 6) else {
                return Err(format!(
                    "Static asset finding gate rejected `{static_url}`: proposing `{class:?}` on a static asset path requires a concrete `verification.expect_body_contains` (`>= 6` chars) witnessing the exposed non-public secret/credential/config in the response body. Public `.js`/`.css`/`.map` bundles without sensitive content are NOT vulnerabilities — extract their routes and domain entities via `upsert_product_model` instead."
                ));
            };
            let witnessed_in_200_wire_artifact = resolved_hashes.iter().any(|h| {
                let is_200_wire = cur_state
                    .resolve_observation_by_artifact(h)
                    .is_some_and(|obs| obs.on_wire && obs.status == Some(200));
                if !is_200_wire {
                    return false;
                }
                let Ok(bytes) = store.read_artifact(h) else {
                    return false;
                };
                let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                    return false;
                };
                val.get("response")
                    .and_then(|r| r.get("body"))
                    .and_then(Value::as_str)
                    .is_some_and(|body| body.contains(needle))
            });
            if !witnessed_in_200_wire_artifact {
                return Err(format!(
                    "Static asset finding gate rejected `{static_url}`: `verification.expect_body_contains` ('{needle}') was not found inside any cited `HTTP 200` on-wire target artifact in `artifact_hashes`. Cite the real 200 wire artifact hash containing the secret literal."
                ));
            }
            let has_valid_rationale = sensitivity_rationale
                .as_ref()
                .is_some_and(|r| r.chars().count() >= 20);
            if !has_valid_rationale {
                return Err(format!(
                    "Static asset finding gate rejected `{static_url}`: pass `\"sensitivity_rationale\"` (`>= 20` characters) explaining the specific non-public credential, cryptographic key, private backend endpoint, or debug control plane exposed in this static asset. Routine public UI/CSS/SourceMap files must be modeled via `upsert_product_model` rather than submitted as findings."
                ));
            }
        }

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
        let mut explicit_primitive_ids = opt_str_set(&args, "primitive_ids");
        let mut chained_from_finding_ids = opt_str_set(&args, "chained_from_finding_ids");
        let yields_capability: Option<holmes_kernel::FindingCapabilityYield> =
            match args.get("yields_capability").cloned() {
                Some(v) if !v.is_null() => {
                    let parsed: holmes_kernel::FindingCapabilityYield =
                        serde_json::from_value(v)
                            .map_err(|e| format!("invalid yields_capability: {e}"))?;
                    parsed
                        .validate()
                        .map_err(|e| format!("invalid yields_capability: {e}"))?;
                    Some(parsed)
                }
                _ => None,
            };

        // VC1/VC2: Collect active verified `source_primitive_ids` from the claiming Intent (plus
        // explicit `primitive_ids`), automatically recording `chained_from_finding_ids` and
        // compiling upstream `WireTransform`s into a self-contained `VerificationSpec`!
        let mut active_chain_prims: Vec<String> = Vec::new();
        if let Some(iid) = ctx.active_intent_id.as_deref()
            && let Some(intent) = cur_state.intents.get(iid)
        {
            for pid in &intent.source_primitive_ids {
                if !active_chain_prims.contains(pid) {
                    active_chain_prims.push(pid.clone());
                }
                explicit_primitive_ids.insert(pid.clone());
            }
        }
        for pid in &explicit_primitive_ids {
            if !active_chain_prims.contains(pid) {
                active_chain_prims.push(pid.clone());
            }
        }
        // `v4.6.3` `BP4`: when proposing a downstream finding on a surface gated by `IpOrRateGate`
        // while an active verified `AmbientPerimeter` bypass primitive `P` exists, auto-link `P`
        // so `chained_from` and the standalone `VerificationSpec` preserve full `AND-2` provenance.
        let is_self_ip_bypass = opt_str(&args, "cwe")
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("CWE-290"))
            || finding_title
                .to_ascii_lowercase()
                .contains("client-ip perimeter");
        if !is_self_ip_bypass
            && active_chain_prims.len() < 2
            && let Some(probe_url) = derived_verification
                .as_ref()
                .and_then(|v| v.primary_http_url_sanitized())
                .or_else(|| Some(target_raw.clone()))
            && let Some(norm_orig) = holmes_kernel::normalize_web_origin_url(&probe_url)
            && let Some(amb_pid) = cur_state
                .has_active_ambient_perimeter_bypass(&norm_orig, holmes_kernel::unix_millis())
            && !active_chain_prims.contains(&amb_pid)
        {
            let probe_path_tpl = url::Url::parse(&probe_url)
                .ok()
                .map(|u| holmes_kernel::endpoint_path_template(u.path()));
            let on_ip_gated_surface = cur_state.surface_block_records.values().any(|rec| {
                rec.origin.eq_ignore_ascii_case(&norm_orig)
                    && rec.gate_kind == holmes_kernel::SurfaceGateKind::IpOrRateGate
                    && probe_path_tpl
                        .as_deref()
                        .is_none_or(|tp| rec.path_template == tp || rec.path_template == "/")
            });
            let not_self_origin = cur_state
                .capability_contracts
                .get(&amb_pid)
                .and_then(|cc| cc.attributes.get("source_finding_id"))
                .is_none_or(|sf| sf != &finding_id);
            if on_ip_gated_surface && not_self_origin {
                active_chain_prims.push(amb_pid.clone());
                explicit_primitive_ids.insert(amb_pid);
            }
        }

        let mut derived_verification = derived_verification;
        let caller_supplied_explicit_prims = args
            .get("primitive_ids")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let consumer_method_hint: String = match &derived_verification {
            Some(VerificationSpec::HttpReplay { method, .. }) => method.clone(),
            Some(VerificationSpec::HttpSequence { steps }) => steps
                .last()
                .map(|s| s.method.clone())
                .unwrap_or_else(|| "GET".to_string()),
            _ => "GET".to_string(),
        };
        let consumer_url_hint = derived_verification
            .as_ref()
            .and_then(|v| v.primary_http_url_sanitized())
            .unwrap_or_else(|| target_raw.clone());

        let candidate_comp_prims: Vec<String> = active_chain_prims
            .iter()
            .filter(|pid| {
                let Some(cc) = cur_state.capability_contracts.get(*pid) else {
                    return false;
                };
                if cc.attributes.get("source_finding_id") == Some(&finding_id) {
                    return false;
                }
                matches!(
                    cc.material_ref,
                    Some(holmes_kernel::CapabilityMaterialRef::WireTransform { .. })
                ) || cc.attributes.contains_key("source_finding_id")
                    || cc.attributes.get("fixture_ownership").map(String::as_str)
                        == Some("foreign_read_only")
                    || caller_supplied_explicit_prims
            })
            .cloned()
            .collect();

        let is_static_or_repo_chain = matches!(
            derived_verification,
            Some(VerificationSpec::StaticCodeProof { .. })
        ) || (!candidate_comp_prims.is_empty()
            && candidate_comp_prims.iter().all(|pid| {
                cur_state
                    .primitives
                    .get(pid)
                    .is_some_and(|p| p.target.trim().starts_with("repo:"))
            }));

        if !candidate_comp_prims.is_empty() && !is_static_or_repo_chain {
            match holmes_kernel::check_primitive_composition_compatibility(
                &candidate_comp_prims,
                &cur_state.primitives,
                &cur_state.capability_contracts,
                &cur_state.targets,
                &cur_state.cross_origin_trust_edges,
                &consumer_url_hint,
                &consumer_method_hint,
                cur_state.credential_epoch,
                holmes_kernel::unix_millis(),
            ) {
                Ok(composed_ops) => {
                    for pid in &candidate_comp_prims {
                        if let Some(cc) = cur_state.capability_contracts.get(pid) {
                            if let Some(src_fid) = cc.attributes.get("source_finding_id")
                                && src_fid != &finding_id
                            {
                                chained_from_finding_ids.insert(src_fid.clone());
                            }
                            if let Some(holmes_kernel::CapabilityMaterialRef::WireTransform {
                                ref material,
                            }) = cc.material_ref
                                && material.source_finding_id != finding_id
                            {
                                chained_from_finding_ids.insert(material.source_finding_id.clone());
                            }
                        }
                    }
                    if !composed_ops.is_empty()
                        && let Some(cur_spec) = derived_verification.take()
                    {
                        derived_verification = Some(compile_upstream_wire_transform_into_spec(
                            cur_spec,
                            class,
                            &composed_ops,
                        ));
                    }
                }
                Err(conflict) => {
                    if caller_supplied_explicit_prims {
                        return Err(format!(
                            "Rejected by CompositionCompatibilityChecker (v4.6.2 CS2): {conflict}"
                        ));
                    }
                }
            }
        } else if is_static_or_repo_chain {
            for pid in &candidate_comp_prims {
                if let Some(cc) = cur_state.capability_contracts.get(pid)
                    && let Some(src_fid) = cc.attributes.get("source_finding_id")
                    && src_fid != &finding_id
                {
                    chained_from_finding_ids.insert(src_fid.clone());
                }
            }
        }
        chained_from_finding_ids.remove(&finding_id);

        let verification = match derived_verification {
            Some(spec) => spec,
            None if cur_state.is_pure_whitebox() => {
                return Err(
                    "PureWhitebox `propose_finding` requires an explicit `verification` spec (`kind=\"static_code_proof\"` with `repo_target_id`, `file_path`, `start_line`, `end_line`, `dataflow_summary`, or offline `kind=\"command_poc\"`)."
                        .into(),
                );
            }
            None => dedup_only_probe(&target_raw),
        };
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
        if let Some(ref sr) = sensitivity_rationale {
            let sr_line = format!("\n\n[Static Asset Sensitivity Rationale]: {sr}");
            if !raw_summary.contains("[Static Asset Sensitivity Rationale]:") {
                let max_base = 4000usize.saturating_sub(sr_line.len());
                raw_summary = format!("{}{sr_line}", clip_utf8_bytes(&raw_summary, max_base));
            }
        }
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
        let active_attempt_id = holmes_runtime::current_active_attempt_id().or_else(|| {
            ctx.active_intent_id
                .as_deref()
                .and_then(|iid| cur_state.intents.get(iid))
                .and_then(|i| i.active_attempt_id.clone())
        });
        let explicit_claim = opt_str(&args, "claim")
            .map(|s| clip_utf8_bytes(s.trim(), 512))
            .filter(|s| !s.is_empty());
        let resolved_impact = match opt_str(&args, "impact")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(imp) => imp,
            None if explicit_append_to.is_some() => explicit_append_to
                .as_deref()
                .and_then(|raw_id| resolve_append_target_primary(&cur_state, raw_id, &finding_id).ok())
                .map(|p| p.impact.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| raw_summary.clone()),
            None => return Err("missing string argument 'impact'".into()),
        };
        let mut finding = Finding {
            id: finding_id.clone(),
            title: finding_title,
            class,
            severity_candidate: severity,
            cwe: opt_str(&args, "cwe"),
            target: clip_utf8_bytes(&target_raw, 250),
            summary: clip_utf8_bytes(&raw_summary, 4000),
            impact: clip_utf8_bytes(&resolved_impact, 4000),
            remediation: opt_str(&args, "remediation").map(|r| clip_utf8_bytes(&r, 4000)),
            hypothesis_id: opt_str(&args, "hypothesis_id"),
            primitive_ids: explicit_primitive_ids,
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
            claim_kind,
            attempt_id: active_attempt_id,
            claim: explicit_claim,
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
            let is_repo_rck = raw_k.trim().starts_with("repo://");
            if !is_repo_rck
                && finding.granularity != holmes_kernel::FindingGranularity::EndpointLogic
                && single_orig.is_none()
            {
                return Err(
                    "root_cause_key requires a single concrete Web Origin target (`target` cannot be `*`, a bare path, `org:`, `cidr:`, `repo:`, `binary:`, or a multi-host list). For source repositories use `repo://<repo_id>[/rel_path]#<slug>`."
                        .into(),
                );
            }
            let canonical_key =
                normalize_agent_root_cause_key(raw_k, finding.granularity, single_orig.as_deref())?;
            finding.root_cause_key = Some(canonical_key);
        }

        let cors_equiv_key = if distinct_root_cause_rationale.is_none() {
            super::dedup::canonical_origin_cors_equivalence_key(&finding)
        } else {
            None
        };
        if let Some(ref cors_key) = cors_equiv_key {
            finding.granularity = holmes_kernel::FindingGranularity::OriginConfig;
            if finding.root_cause_key.is_none() {
                finding.root_cause_key = Some(cors_key.clone());
            }
        }

        // Case 1 — Exact same `finding.id` already exists on ledger (`exact.status != Rejected`):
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
            if explicit_append_to.is_none() {
                return self
                    .consolidate_finding_onto_primary(
                        ctx,
                        store,
                        &cur_state,
                        exact,
                        finding,
                        has_replayable_spec,
                    )
                    .await;
            }
        }

        // Case 2 — Explicit `append_to_finding_id` provided:
        if let Some(ref raw_target_fid) = explicit_append_to {
            let primary = resolve_append_target_primary(&cur_state, raw_target_fid, &finding.id)?;
            return self
                .consolidate_finding_onto_primary(
                    ctx,
                    store,
                    &cur_state,
                    primary,
                    finding,
                    has_replayable_spec,
                )
                .await;
        }

        // Case 3 — `append_to_finding_id` OMITTED:
        // 3(0). Same-Origin semantic CORS equivalence immediate consolidation (`v4.2.3` `P1.7` / `R4`):
        if let Some(ref cors_key) = cors_equiv_key {
            let mut cors_primaries: Vec<&Finding> = cur_state
                .findings
                .values()
                .filter(|ex| {
                    ex.status != FindingStatus::Rejected
                        && ex.id != finding.id
                        && ex.appends_to.is_none()
                        && super::dedup::canonical_origin_cors_equivalence_key(ex).as_deref()
                            == Some(cors_key.as_str())
                })
                .collect();
            cors_primaries.sort_by(|a, b| {
                finding_primary_rank(b)
                    .cmp(&finding_primary_rank(a))
                    .then_with(|| a.id.cmp(&b.id))
            });
            if let Some(primary) = cors_primaries.into_iter().next() {
                return self
                    .consolidate_finding_onto_primary(
                        ctx,
                        store,
                        &cur_state,
                        primary,
                        finding,
                        has_replayable_spec,
                    )
                    .await;
            }
        }

        // 3(a). Byte-exact identical replay clone guard:
        if distinct_root_cause_rationale.is_none() {
            let cand_loc = instance_location_for_finding(&finding);
            let cand_spec_hash = finding.verification.canonical_hash();
            let cand_wire_forgery =
                finding_has_wire_crypto_token_forgery(store, &cur_state, &finding);
            let mut exact_clones: Vec<&Finding> = cur_state
                .findings
                .values()
                .filter(|ex| {
                    if ex.status == FindingStatus::Rejected || ex.appends_to.is_some() {
                        return false;
                    }
                    let exact_web_or_spec = ex.class == finding.class
                        && instance_location_for_finding(ex) == cand_loc
                        && ex.root_cause_key == finding.root_cause_key
                        && (!has_replayable_spec
                            || ex.verification.canonical_hash() == cand_spec_hash)
                        && (has_replayable_spec
                            || finding_has_wire_crypto_token_forgery(store, &cur_state, ex)
                                == cand_wire_forgery);
                    exact_web_or_spec || is_exact_same_repo_code_slice_clone(ex, &finding)
                })
                .collect();
            exact_clones.sort_by(|a, b| {
                finding_primary_rank(b)
                    .cmp(&finding_primary_rank(a))
                    .then_with(|| a.id.cmp(&b.id))
            });
            if let Some(existing) = exact_clones.into_iter().next() {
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
        }

        // Not a byte-exact duplicate and nothing replayable was cited: refuse instead of filing an
        // unverifiable claim.
        if !has_replayable_spec {
            return Err(
                "verification is required: pass an explicit `verification` spec (`http_replay` with a vulnerability-specific `expect_body_contains` on the same origin/target, `command_poc` with `expect_stdout_contains`, `static_code_proof`, `crash_trace`, or `browser_check`). Generic auto-synthesis from captured artifacts is disabled so unverified captures cannot self-promote."
                    .to_string(),
            );
        }

        // 3(b). 1-Shot Endpoint / Source-File / Root-Cause Collision Reminder (never silently merges!):
        if !ctx.in_settlement_phase && distinct_root_cause_rationale.is_none() {
            let cand_surface = extract_finding_surface_signature(&finding);
            let cand_wire_forgery =
                finding_has_wire_crypto_token_forgery(store, &cur_state, &finding);
            let mut colliding: Vec<(&Finding, Option<&'static str>)> =
                cur_state
                    .findings
                    .values()
                    .filter_map(|ex| {
                        if ex.status == FindingStatus::Rejected
                            || ex.id == finding.id
                            || ex.appends_to.is_some()
                        {
                            return None;
                        }
                        let same_rck = ex.root_cause_key.is_some()
                            && finding.root_cause_key.is_some()
                            && holmes_kernel::matches_same_root_cause_in_state(
                                Some(&cur_state),
                                ex,
                                &finding,
                            );
                        let same_surface = if ex.class == finding.class
                            && let (
                                Some((orig_a, meth_a, _, tpl_a)),
                                Some((orig_b, meth_b, _, tpl_b)),
                            ) = (extract_finding_surface_signature(ex), cand_surface.as_ref())
                        {
                            orig_a == *orig_b
                                && meth_a == *meth_b
                                && tpl_a == *tpl_b
                                && finding_has_wire_crypto_token_forgery(store, &cur_state, ex)
                                    == cand_wire_forgery
                        } else {
                            false
                        };
                        let code_collision = findings_collide_on_code_surface(ex, &finding);
                        (same_rck || same_surface || code_collision.is_some())
                            .then_some((ex, code_collision))
                    })
                    .collect();
            if !colliding.is_empty() {
                colliding.sort_by(|(a, _), (b, _)| {
                    finding_primary_rank(b)
                        .cmp(&finding_primary_rank(a))
                        .then_with(|| a.id.cmp(&b.id))
                });
                let nudge_key = format!("{}:{}", ctx.actor_id, finding.id);
                let first_collision = self
                    .finding_collision_nudges
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(nudge_key);
                if first_collision {
                    let has_cross_repo = colliding
                        .iter()
                        .any(|(_, reason)| *reason == Some("cross_repo_copied_file"));
                    let has_same_file = colliding.iter().any(|(_, reason)| {
                        matches!(
                            *reason,
                            Some("same_repo_same_file_overlap" | "same_repo_same_config_file")
                        )
                    });
                    let listed: Vec<String> = colliding
                        .iter()
                        .take(5)
                        .map(|(ex, reason)| {
                            let loc_hint =
                                holmes_kernel::extract_finding_code_location(ex).map(
                                    |(r, p, rng)| match rng {
                                        Some((s, e)) => format!("repo:{r}/{p}:{s}-{e}"),
                                        None => format!("repo:{r}/{p}"),
                                    },
                                );
                            let loc = loc_hint.as_deref().unwrap_or(ex.target.as_str());
                            let tag = reason.map(|r| format!(" match={r}")).unwrap_or_default();
                            format!(
                                "- id=`{}` status={:?} class={:?}{} loc=`{}` title=\"{}\"",
                                ex.id, ex.status, ex.class, tag, loc, ex.title
                            )
                        })
                        .collect();
                    let primary_hint = &colliding[0].0.id;
                    let guidance = if has_same_file {
                        format!(
                            "If `{}` describes the same bug in the same source file, DO NOT re-submit (skip it and audit uncovered files/sinks). If it is a genuinely separate vulnerability in this file, pass `\"distinct_root_cause_rationale\": \"<1-sentence reason>\"`. If it is an additional affected call-site of the exact same single-fix root cause, pass `\"append_to_finding_id\": \"{}\"`.",
                            finding.id, primary_hint
                        )
                    } else if has_cross_repo {
                        format!(
                            "A sibling repository already has an active finding on the identical relative file path. If `{}` is a copied-code instance of the exact same root cause, pass `\"append_to_finding_id\": \"{}\"` to attach it as a sibling instance instead of filing a duplicate primary finding. Only if it is genuinely independent, pass `\"distinct_root_cause_rationale\": \"<1-sentence reason>\"`.",
                            finding.id, primary_hint
                        )
                    } else {
                        format!(
                            "If `{}` shares the exact same single-fix root cause, pass `\"append_to_finding_id\": \"{}\"` to append a child FindingInstance. If it is genuinely independent, pass `\"distinct_root_cause_rationale\": \"<1-sentence reason>\"` (or re-submit) to register an independent Candidate finding.",
                            finding.id, primary_hint
                        )
                    };
                    return Err(format!(
                        "Finding collision reminder (1-shot): existing active finding(s) already cover this endpoint, source file, or root cause:\n{}\n{}",
                        listed.join("\n"),
                        guidance
                    ));
                }
            }
        }

        let persisted_for_preflight = finding.clone();
        let mut state = store
            .propose_finding(ctx.actor, &ctx.actor_id, finding)
            .map_err(|e| e.to_string())?;
        if (!chained_from_finding_ids.is_empty() || yields_capability.is_some())
            && let Ok(st_chain) = store.bind_finding_chain_metadata(
                ctx.actor,
                &ctx.actor_id,
                &finding_id,
                chained_from_finding_ids.clone(),
                yields_capability,
            )
        {
            state = st_chain;
        }
        let mut preflight_json: Option<Value> = None;
        if let Some(ref wpe) = source_wire_plan_exec {
            let ok = wpe.status == holmes_kernel::WirePlanExecutionStatus::Succeeded;
            preflight_json = Some(json!({
                "stage": if ok { "wire_plan_preflight_verified" } else { "tier1_preflight_needs_repair" },
                "ok": ok,
                "wire_plan_execution_id": wpe.id,
                "summary": format!(
                    "Grounded from WirePlanExecution `{}` (status={:?}, {} step receipts); skipped duplicate mutating preflight.",
                    wpe.id,
                    wpe.status,
                    wpe.step_receipts.len()
                ),
            }));
        } else if let Some(pf) = self
            .broker
            .run_side_effect_safe_tier1_preflight(&ctx.actor_id, &persisted_for_preflight)
            .await
        {
            let stage = pf
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or("tier1_preflight");
            let pf_summary = pf
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("Hot Tier-1 preflight executed");
            let mut pf_hashes = BTreeSet::new();
            if let Some(ah) = pf.get("artifact_hash").and_then(Value::as_str)
                && ah.len() == 64
            {
                pf_hashes.insert(ah.to_string());
            }
            // Record stage-tagged diagnostic preflight receipt on `CaseState.finding_preflight_receipts`
            // (NEVER polluting Truth Gate #2 `Finding.verifications` or `E3 -> E4 -> E3` retry counters,
            // while preserving `NeedsRepair` drafts on the ledger — `v4.5` Review §4.3).
            let pf_receipt = holmes_kernel::VerificationReceipt {
                id: format!("ver-pf-{}", &Uuid::new_v4().simple().to_string()[..10]),
                finding_id: finding_id.clone(),
                verifier_id: "tier1-preflight".into(),
                verifier_model: None,
                verification_hash: Some(persisted_for_preflight.verification.canonical_hash()),
                claim_hash: Some(persisted_for_preflight.canonical_claim_hash()),
                outcome: holmes_kernel::VerificationOutcome::Inconclusive,
                expired: false,
                summary: format!("[{stage}] {pf_summary}"),
                repair_hint: (!pf.get("ok").and_then(Value::as_bool).unwrap_or(false))
                    .then(|| pf_summary.to_string()),
                max_severity: None,
                assurance_level: None,
                artifact_hashes: pf_hashes,
                verified_at_ms: holmes_kernel::unix_millis(),
            };
            if let Ok(st2) =
                store.record_finding_preflight(ctx.actor, &ctx.actor_id, &finding_id, pf_receipt)
            {
                state = st2;
            }
            preflight_json = Some(pf);
        }
        let mut resp_json = json!({
            "finding_id": finding_id,
            "status": "candidate",
            "revision": state.revision,
            "note": "Submitted to Truth Gate #2 for independent verification."
        });
        if let Some(pf) = preflight_json {
            resp_json["tier1_preflight"] = pf;
        }
        if !chained_from_finding_ids.is_empty() {
            resp_json["chained_from_finding_ids"] = json!(chained_from_finding_ids);
        }
        Ok((resp_json, Some(finding_id)))
    }
}

fn compile_upstream_wire_transform_into_spec(
    spec: VerificationSpec,
    finding_class: FindingClass,
    ops: &[holmes_kernel::WireTransformOp],
) -> VerificationSpec {
    let mut candidate = spec.clone();
    for op in ops {
        match op {
            holmes_kernel::WireTransformOp::InjectHeaders { headers: th } => match &mut candidate {
                VerificationSpec::HttpReplay {
                    headers,
                    negative_control_headers,
                    ..
                } => {
                    for (tk, tv) in th {
                        if holmes_kernel::is_sensitive_header_name(tk) {
                            continue;
                        }
                        if !headers.keys().any(|ek| ek.eq_ignore_ascii_case(tk)) {
                            headers.insert(tk.clone(), tv.clone());
                        }
                        if finding_class != FindingClass::AuthenticationBypass
                            && !negative_control_headers.is_empty()
                            && !negative_control_headers
                                .keys()
                                .any(|ek| ek.eq_ignore_ascii_case(tk))
                        {
                            negative_control_headers.insert(
                                tk.clone(),
                                tv.replace("{{random_ipv4}}", "{{random_ipv4_2}}"),
                            );
                        }
                    }
                }
                VerificationSpec::HttpSequence { steps } => {
                    for st in steps.iter_mut() {
                        for (tk, tv) in th {
                            if !holmes_kernel::is_sensitive_header_name(tk)
                                && !st.headers.keys().any(|ek| ek.eq_ignore_ascii_case(tk))
                            {
                                st.headers.insert(tk.clone(), tv.clone());
                            }
                        }
                    }
                }
                _ => {}
            },
            holmes_kernel::WireTransformOp::PrependWireSteps { steps: pre_steps } => {
                if pre_steps.is_empty() {
                    continue;
                }
                let tagged_pre: Vec<holmes_kernel::HttpSequenceStep> = pre_steps
                    .iter()
                    .enumerate()
                    .take(4)
                    .map(|(idx, s)| {
                        let mut c = s.clone();
                        c.step_id = Some(format!(
                            "{}{idx}",
                            holmes_kernel::CHAIN_PREREQ_STEP_ID_PREFIX
                        ));
                        c
                    })
                    .collect();
                match &candidate {
                    VerificationSpec::HttpReplay {
                        method,
                        url,
                        headers,
                        body,
                        expect_status,
                        expect_body_contains,
                        expect_header_contains,
                        ..
                    } => {
                        if tagged_pre[0].url == *url && tagged_pre[0].method == *method {
                            continue;
                        }
                        let mut combined = tagged_pre;
                        combined.push(holmes_kernel::HttpSequenceStep {
                            step_id: None,
                            method: method.clone(),
                            url: url.clone(),
                            auth_profile: None,
                            headers: headers.clone(),
                            body: body.clone(),
                            expect_status: *expect_status,
                            expect_body_contains: expect_body_contains.clone(),
                            expect_header_contains: expect_header_contains.clone(),
                            ..Default::default()
                        });
                        if combined.len() <= 8 {
                            candidate = VerificationSpec::HttpSequence { steps: combined };
                        }
                    }
                    VerificationSpec::HttpSequence { steps } => {
                        if steps.first().is_some_and(|f| {
                            f.url == tagged_pre[0].url && f.method == tagged_pre[0].method
                        }) {
                            continue;
                        }
                        if tagged_pre.len() + steps.len() <= 8 {
                            let mut combined = tagged_pre;
                            combined.extend(steps.iter().cloned());
                            candidate = VerificationSpec::HttpSequence { steps: combined };
                        }
                    }
                    _ => {}
                }
            }
            holmes_kernel::WireTransformOp::RewritePath { rewrite } => match &mut candidate {
                VerificationSpec::HttpReplay { url, headers, .. } => {
                    if let Ok(mut parsed) = url::Url::parse(url) {
                        holmes_runtime::broker::ambient_wire::apply_path_rewrite(
                            &mut parsed,
                            headers,
                            rewrite,
                            &BTreeSet::new(),
                        );
                        *url = parsed.to_string();
                    }
                }
                VerificationSpec::HttpSequence { steps } => {
                    for st in steps.iter_mut() {
                        if let Ok(mut parsed) = url::Url::parse(&st.url) {
                            holmes_runtime::broker::ambient_wire::apply_path_rewrite(
                                &mut parsed,
                                &mut st.headers,
                                rewrite,
                                &BTreeSet::new(),
                            );
                            st.url = parsed.to_string();
                        }
                    }
                }
                _ => {}
            },
            holmes_kernel::WireTransformOp::OverrideMethodOrContentType {
                wire_method,
                override_header,
                content_type,
            } => match &mut candidate {
                VerificationSpec::HttpReplay {
                    method, headers, ..
                } => {
                    if let Some(wm) = wire_method {
                        *method = wm.trim().to_ascii_uppercase();
                    }
                    if let Some((hk, hv)) = override_header
                        && !holmes_kernel::is_sensitive_header_name(hk)
                        && !headers.keys().any(|ek| ek.eq_ignore_ascii_case(hk))
                    {
                        headers.insert(hk.clone(), hv.clone());
                    }
                    if let Some(ct) = content_type
                        && !headers
                            .keys()
                            .any(|ek| ek.eq_ignore_ascii_case("content-type"))
                    {
                        headers.insert("Content-Type".into(), ct.clone());
                    }
                }
                VerificationSpec::HttpSequence { steps } => {
                    for st in steps.iter_mut() {
                        if let Some((hk, hv)) = override_header
                            && !holmes_kernel::is_sensitive_header_name(hk)
                            && !st.headers.keys().any(|ek| ek.eq_ignore_ascii_case(hk))
                        {
                            st.headers.insert(hk.clone(), hv.clone());
                        }
                        if let Some(ct) = content_type
                            && !st
                                .headers
                                .keys()
                                .any(|ek| ek.eq_ignore_ascii_case("content-type"))
                        {
                            st.headers.insert("Content-Type".into(), ct.clone());
                        }
                    }
                }
                _ => {}
            },
            holmes_kernel::WireTransformOp::OverrideQueryOrJsonFields { .. } => {}
        }
    }
    if candidate.validate().is_ok() {
        candidate
    } else {
        spec
    }
}

fn extract_single_readonly_static_asset_target(
    spec: &VerificationSpec,
) -> Option<(&str, Option<&str>)> {
    let (method, raw_url, opt_body) = match spec {
        VerificationSpec::HttpReplay {
            method,
            url,
            expect_body_contains,
            ..
        } => (
            method.as_str(),
            url.as_str(),
            expect_body_contains.as_deref(),
        ),
        VerificationSpec::HttpSequence { steps, .. } if steps.len() == 1 => (
            steps[0].method.as_str(),
            steps[0].url.as_str(),
            steps[0].expect_body_contains.as_deref(),
        ),
        _ => return None,
    };
    if !matches!(method.trim().to_ascii_uppercase().as_str(), "GET" | "HEAD") {
        return None;
    }
    let url_lc = raw_url.to_ascii_lowercase();
    if raw_url.contains("..")
        || url_lc.contains("%2e%2e")
        || url_lc.contains("%2e.")
        || url_lc.contains(".%2e")
    {
        return None;
    }
    let parsed = url::Url::parse(raw_url).ok()?;
    let path = parsed.path();
    if path.contains("..") || !holmes_kernel::is_static_asset_path(path) {
        return None;
    }
    Some((raw_url, opt_body))
}
