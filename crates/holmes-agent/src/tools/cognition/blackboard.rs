use crate::tools::{
    ToolContext, ToolExecutor, clip_utf8_bytes, opt_str, opt_str_set, opt_str_vec, opt_ver_ref,
    req_str, resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{
    ActorRole, CaseState, CaseStore, CognitionNote, CognitiveBasis, EndpointSignal, EvidenceLink,
    EvidenceRelation, EvidenceSubject, Gap, GapStatus, Hypothesis, HypothesisStatus,
    IMPORTED_HAR_MEDIA_TYPE, ImplementationAssumption, IntentKind, IntentStatus, Invariant,
    NoteKind, Primitive, ProductModel, ProductModelEntry, ProductModelEntryKind, RequirementSource,
    VersionedObjectRef,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

impl ToolExecutor {
    pub(super) fn execute_blackboard_cognition_tool(
        &self,
        ctx: &ToolContext,
        store: &CaseStore,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        match tool_name {
            "upsert_product_model" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let raw_entries = args
                    .get("entries")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut normalized_entries = Vec::with_capacity(raw_entries.len());
                let mut downgraded_to_inferred: Vec<Value> = Vec::new();
                for (idx, item) in raw_entries.into_iter().enumerate() {
                    let mut parsed = if let Ok(direct) =
                        serde_json::from_value::<ProductModelEntry>(item.clone())
                    {
                        direct
                    } else {
                        // Tolerantly accept common LLM field aliases (type/entry_type -> kind,
                        // description/name -> statement, default basis -> inferred) so valid modeling
                        // calls succeed on the first attempt without fabricating Observed status.
                        let Some(obj) = item.as_object() else {
                            return Err(format!("invalid entries[{idx}]: expected object"));
                        };
                        let mut patched = obj.clone();
                        if !patched.contains_key("id") {
                            patched.insert("id".into(), json!(format!("entry-{}", idx + 1)));
                        }
                        if !patched.contains_key("kind") {
                            let fallback_kind = patched
                                .get("type")
                                .or_else(|| patched.get("entry_type"))
                                .and_then(Value::as_str)
                                .unwrap_or("unknown")
                                .to_ascii_lowercase();
                            patched.insert("kind".into(), json!(fallback_kind));
                        }
                        if !patched.contains_key("statement") {
                            let fallback_stmt = patched
                                .get("description")
                                .or_else(|| patched.get("summary"))
                                .or_else(|| patched.get("name"))
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            patched.insert("statement".into(), json!(fallback_stmt));
                        }
                        if !patched.contains_key("basis") {
                            patched.insert("basis".into(), json!("inferred"));
                        }
                        serde_json::from_value(Value::Object(patched)).map_err(|e| {
                            format!(
                                "invalid entries[{idx}]: {e} (required: id, kind in [entity|operation|state_transition|authority_source|trust_boundary|unknown], statement, basis in [observed|inferred|unknown])"
                            )
                        })?
                    };
                    verify_product_model_entry_provenance(
                        store,
                        &cur_state,
                        &mut parsed,
                        &mut downgraded_to_inferred,
                    );
                    normalized_entries.push(parsed);
                }
                let pm_id = req_str(&args, "id")?;
                let next_ver = store
                    .read_arc()
                    .ok()
                    .and_then(|s| s.product_models.get(&pm_id).map(|c| c.current_version + 1))
                    .unwrap_or_else(|| args.get("version").and_then(Value::as_u64).unwrap_or(1));
                let model = ProductModel {
                    id: pm_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    entries: normalized_entries,
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_product_model(ctx.actor, &ctx.actor_id, model)
                    .map_err(|e| e.to_string())?;
                let mut out = json!({
                    "revision": state.revision,
                    "version": next_ver,
                    "stale_references": state.stale_references()
                });
                if !downgraded_to_inferred.is_empty() {
                    out["downgraded_to_inferred"] = Value::Array(downgraded_to_inferred);
                }
                Ok((out, None))
            }

            "upsert_invariant" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let inv_id = req_str(&args, "id")?;
                let pm_id = req_str(&args, "product_model_id")?;
                let (next_ver, pm_ver) = {
                    let iv = cur_state
                        .invariants
                        .get(&inv_id)
                        .map(|c| c.current_version + 1)
                        .unwrap_or_else(|| {
                            args.get("version").and_then(Value::as_u64).unwrap_or(1)
                        });
                    let pv = args
                        .get("product_model_version")
                        .and_then(Value::as_u64)
                        .or_else(|| {
                            cur_state
                                .product_models
                                .get(&pm_id)
                                .map(|c| c.current_version)
                        })
                        .unwrap_or(1);
                    (iv, pv)
                };
                let inv = Invariant {
                    id: inv_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    product_model_ref: VersionedObjectRef {
                        object_id: pm_id,
                        version: pm_ver,
                    },
                    subjects: opt_str_vec(&args, "subjects"),
                    statement: req_str(&args, "statement")?,
                    conditions: opt_str_vec(&args, "conditions"),
                    requirement_source: RequirementSource::InferredExpectation,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_invariant(ctx.actor, &ctx.actor_id, inv)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver }),
                    None,
                ))
            }

            "upsert_assumption" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let basis = args
                    .get("basis")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<CognitiveBasis>(v).ok())
                    .unwrap_or(CognitiveBasis::Inferred);
                let asm_id = req_str(&args, "id")?;
                let inv_id = req_str(&args, "invariant_id")?;
                let (next_ver, inv_ver) = {
                    let av = cur_state
                        .assumptions
                        .get(&asm_id)
                        .map(|c| c.current_version + 1)
                        .unwrap_or_else(|| {
                            args.get("version").and_then(Value::as_u64).unwrap_or(1)
                        });
                    let iv = args
                        .get("invariant_version")
                        .and_then(Value::as_u64)
                        .or_else(|| cur_state.invariants.get(&inv_id).map(|c| c.current_version))
                        .unwrap_or(1);
                    (av, iv)
                };
                let asm = ImplementationAssumption {
                    id: asm_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    invariant_ref: VersionedObjectRef {
                        object_id: inv_id,
                        version: inv_ver,
                    },
                    statement: req_str(&args, "statement")?,
                    basis,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_assumption(ctx.actor, &ctx.actor_id, asm)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver }),
                    None,
                ))
            }

            "upsert_hypothesis" => {
                let mut cur_state = store.read_arc().unwrap_or_default();
                let hyp_id = req_str(&args, "id")?;
                let hyp_target = req_str(&args, "target")?;
                let status = match args.get("status") {
                    Some(v) if !v.is_null() => serde_json::from_value::<HypothesisStatus>(v.clone())
                        .map_err(|e| {
                            format!(
                                "invalid hypothesis `status` (expected open | active | supported | refuted | inconclusive | parked | dead_end): {e}"
                            )
                        })?,
                    _ => HypothesisStatus::Active,
                };
                let active_intent_is_deep = ctx
                    .active_intent_id
                    .as_deref()
                    .and_then(|iid| cur_state.intents.get(iid))
                    .is_some_and(|i| matches!(i.kind, IntentKind::DeepStrike | IntentKind::Chain));
                let active_intent_is_repo = ctx
                    .active_intent_id
                    .as_deref()
                    .and_then(|iid| cur_state.intents.get(iid))
                    .and_then(|i| i.target.as_deref())
                    .is_some_and(|t| t.trim().starts_with("repo:"));
                let existing_deep = cur_state
                    .hypotheses
                    .get(&hyp_id)
                    .is_some_and(|h| h.deep_required);
                // `deep_required` is monotonic (`WP5` / `B2`): model arguments may strengthen
                // shallow -> deep (`true`), NEVER weaken an existing deep hypothesis or deep intent (`false`).
                let explicit_deep = args
                    .get("deep_required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let deep_required = explicit_deep || existing_deep || active_intent_is_deep;

                let mut supporting_artifacts =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "supporting_artifacts"));
                let mut contrary_artifacts =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "contrary_artifacts"));
                let is_repo_hyp = cur_state.has_repo_target()
                    && (hyp_target.trim().starts_with("repo:") || active_intent_is_repo);
                if is_repo_hyp && deep_required {
                    if status == HypothesisStatus::Supported && supporting_artifacts.is_empty()
                        && let Ok(Some(meta)) = self.broker.materialize_recent_repo_code_slice_artifact(
                            ctx.actor,
                            &ctx.actor_id,
                            Some(&hyp_target),
                            &format!("hyp-slice:{hyp_id}"),
                        )
                    {
                        supporting_artifacts.insert(meta.hash);
                        if let Ok(refreshed) = store.read_arc() {
                            cur_state = refreshed;
                        }
                    }
                    if status == HypothesisStatus::Refuted && contrary_artifacts.is_empty()
                        && let Ok(Some(meta)) = self.broker.materialize_recent_repo_code_slice_artifact(
                            ctx.actor,
                            &ctx.actor_id,
                            Some(&hyp_target),
                            &format!("hyp-contrary-slice:{hyp_id}"),
                        )
                    {
                        contrary_artifacts.insert(meta.hash);
                        if let Ok(refreshed) = store.read_arc() {
                            cur_state = refreshed;
                        }
                    }
                }

                let attempt_id = holmes_runtime::current_active_attempt_id()
                    .or_else(|| {
                        ctx.active_intent_id
                            .as_deref()
                            .and_then(|iid| cur_state.intents.get(iid))
                            .and_then(|i| i.active_attempt_id.clone())
                    })
                    .unwrap_or_else(|| "att-hyp-manual".to_string());
                let subject = EvidenceSubject::Hypothesis { id: hyp_id.clone() };
                let resolve_exec_for_hash = |h: &str| -> String {
                    cur_state
                        .resolve_observation_by_artifact(h)
                        .and_then(|o| o.execution_id)
                        .or_else(|| {
                            cur_state
                                .executions
                                .values()
                                .find(|e| e.artifact_hashes.contains(h))
                                .map(|e| e.id.clone())
                        })
                        .unwrap_or_else(|| format!("exec-hyp-{}", &h[..12]))
                };
                let mut auto_links: Vec<EvidenceLink> = Vec::new();
                for h in &supporting_artifacts {
                    let already_linked = cur_state.evidence_links.iter().any(|l| {
                        l.subject == subject
                            && l.artifact_hash == *h
                            && l.relation == EvidenceRelation::Supporting
                    });
                    if !already_linked {
                        auto_links.push(EvidenceLink {
                            attempt_id: attempt_id.clone(),
                            execution_id: resolve_exec_for_hash(h),
                            artifact_hash: h.clone(),
                            relation: EvidenceRelation::Supporting,
                            subject: subject.clone(),
                            note: Some("upsert_hypothesis supporting_artifacts".into()),
                        });
                    }
                }
                for h in &contrary_artifacts {
                    let already_linked = cur_state.evidence_links.iter().any(|l| {
                        l.subject == subject
                            && l.artifact_hash == *h
                            && l.relation == EvidenceRelation::Contradicting
                    });
                    if !already_linked {
                        auto_links.push(EvidenceLink {
                            attempt_id: attempt_id.clone(),
                            execution_id: resolve_exec_for_hash(h),
                            artifact_hash: h.clone(),
                            relation: EvidenceRelation::Contradicting,
                            subject: subject.clone(),
                            note: Some("upsert_hypothesis contrary_artifacts".into()),
                        });
                    }
                }
                let post_link_state = if !auto_links.is_empty() {
                    store
                        .link_evidence(ctx.actor, &ctx.actor_id, auto_links)
                        .map_err(|e| e.to_string())?
                } else {
                    cur_state
                };

                let hyp = Hypothesis {
                    id: hyp_id,
                    target: hyp_target,
                    title: req_str(&args, "title")?,
                    mechanism: req_str(&args, "mechanism")?,
                    conditions: opt_str_vec(&args, "conditions"),
                    status,
                    competing_hypothesis_ids: opt_str_set(&args, "competing_hypothesis_ids"),
                    expected_observations: opt_str_vec(&args, "expected_observations"),
                    falsification_conditions: opt_str_vec(&args, "falsification_conditions"),
                    product_model_ref: opt_ver_ref(
                        &args,
                        "product_model_id",
                        "product_model_version",
                    ),
                    invariant_ref: opt_ver_ref(&args, "invariant_id", "invariant_version"),
                    assumption_ref: opt_ver_ref(&args, "assumption_id", "assumption_version"),
                    supporting_artifacts,
                    contrary_artifacts,
                    updated_at_revision: 0,
                    deep_required,
                };
                if deep_required
                    && matches!(
                        hyp.status,
                        HypothesisStatus::Supported | HypothesisStatus::Refuted
                    )
                {
                    hyp.validate_evidence_backing(&post_link_state.evidence_links)
                        .map_err(|e| e.to_string())?;
                }
                let state = store
                    .upsert_hypothesis(ctx.actor, &ctx.actor_id, hyp)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "revision": state.revision,
                        "status": status,
                        "deep_required": deep_required,
                    }),
                    None,
                ))
            }

            "record_primitive" => {
                let mut cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let mut resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                let prim_id = sanitize_slug_id(&req_str(&args, "id")?, "prim");
                let prim_target = clip_utf8_bytes(&req_str(&args, "target")?, 250);
                let active_intent_is_repo = ctx
                    .active_intent_id
                    .as_deref()
                    .and_then(|iid| cur_state.intents.get(iid))
                    .and_then(|i| i.target.as_deref())
                    .is_some_and(|t| t.trim().starts_with("repo:"));
                if cur_state.has_repo_target()
                    && (prim_target.trim().starts_with("repo:") || active_intent_is_repo)
                    && !resolved_hashes
                        .iter()
                        .any(|h| cur_state.is_target_measured_artifact(h))
                    && let Ok(Some(meta)) = self.broker.materialize_recent_repo_code_slice_artifact(
                        ctx.actor,
                        &ctx.actor_id,
                        Some(&prim_target),
                        &format!("prim-slice:{prim_id}"),
                    )
                {
                    resolved_hashes.insert(meta.hash);
                    if let Ok(refreshed) = store.read_arc() {
                        cur_state = refreshed;
                    }
                }
                // Agent-supplied `verified: true` is ONLY honored when grounded in real Case artifacts (#54.15).
                let verified = args
                    .get("verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && !resolved_hashes.is_empty()
                    && matches!(ctx.actor, ActorRole::Operator | ActorRole::Runtime);
                let prim = Primitive {
                    id: prim_id.clone(),
                    kind: clip_utf8_bytes(&req_str(&args, "kind")?, 120),
                    target: prim_target,
                    summary: clip_utf8_bytes(&req_str(&args, "summary")?, 500),
                    conditions: opt_str_vec(&args, "conditions"),
                    artifact_hashes: resolved_hashes,
                    reusable_tool_id: opt_str(&args, "reusable_tool_id"),
                    verified,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                };
                let parsed_bypass_proof =
                    if let Some(raw_bp) = args.get("bypass_proof").filter(|v| !v.is_null()) {
                        let mut normalized_bp = raw_bp.clone();
                        if raw_bp.is_string() {
                            return Err(
                                "invalid `bypass_proof`: expected a JSON object `{\"blocked_artifact_hash\":\"<hash>\",\"bypassed_artifact_hash\":\"<hash>\",\"bypass_layer\":\"ambient_perimeter|routing_and_acl|privileged_tactical\",\"wire_ops\":[{\"op_kind\":\"inject_headers\",\"headers\":{\"X-Custom\":\"val\"}}],\"tactical_recipe\":\"...\"}` (omit `bypass_proof` when recording a standard non-bypass primitive)"
                                    .into(),
                            );
                        }
                        if let Some(bp_obj) = normalized_bp.as_object_mut()
                            && let Some(Value::Array(ops_arr)) = bp_obj.get_mut("wire_ops")
                        {
                            let mut prose_notes = Vec::new();
                            ops_arr.retain(|entry| {
                                if let Some(s) = entry.as_str() {
                                    if !s.trim().is_empty() {
                                        prose_notes.push(s.trim().to_string());
                                    }
                                    false
                                } else {
                                    true
                                }
                            });
                            for entry in ops_arr.iter_mut() {
                                if let Some(op_obj) = entry.as_object_mut() {
                                    if !op_obj.contains_key("op_kind")
                                        && let Some(legacy_op) = op_obj.remove("op")
                                    {
                                        op_obj.insert("op_kind".into(), legacy_op);
                                    }
                                    let is_set_header = op_obj
                                        .get("op_kind")
                                        .and_then(Value::as_str)
                                        .is_some_and(|s| {
                                            s.eq_ignore_ascii_case("set_header")
                                                || s.eq_ignore_ascii_case("add_header")
                                        });
                                    if is_set_header {
                                        op_obj.insert(
                                            "op_kind".into(),
                                            Value::String("inject_headers".into()),
                                        );
                                        if !op_obj.contains_key("headers")
                                            && let Some(hname) = op_obj
                                                .remove("name")
                                                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                                        {
                                            let hval = op_obj
                                                .remove("value")
                                                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                                                .unwrap_or_default();
                                            let mut hdrs = serde_json::Map::new();
                                            hdrs.insert(hname, Value::String(hval));
                                            op_obj.insert("headers".into(), Value::Object(hdrs));
                                        }
                                    }
                                }
                            }
                            if !prose_notes.is_empty()
                                && bp_obj
                                    .get("tactical_recipe")
                                    .and_then(Value::as_str)
                                    .is_none_or(|s| s.trim().is_empty())
                            {
                                bp_obj.insert(
                                    "tactical_recipe".into(),
                                    Value::String(clip_utf8_bytes(&prose_notes.join("; "), 1000)),
                                );
                            }
                        }
                        let mut bp: holmes_kernel::BypassProofSpec =
                            serde_json::from_value(normalized_bp).map_err(|e| {
                                format!(
                                    "invalid `bypass_proof`: {e} (note: `wire_ops` entries must be tagged objects like `{{\"op_kind\":\"inject_headers\",\"headers\":{{\"X-Header\":\"val\"}}}}` or `{{\"op_kind\":\"rewrite_path\",...}}`; put free-text notes in `tactical_recipe`)"
                                )
                            })?;
                        bp.blocked_artifact_hash = resolve_artifact_hashes(
                            &cur_state,
                            std::collections::BTreeSet::from([bp.blocked_artifact_hash.clone()]),
                        )
                        .into_iter()
                        .next()
                        .unwrap_or(bp.blocked_artifact_hash);
                        bp.bypassed_artifact_hash = resolve_artifact_hashes(
                            &cur_state,
                            std::collections::BTreeSet::from([bp.bypassed_artifact_hash.clone()]),
                        )
                        .into_iter()
                        .next()
                        .unwrap_or(bp.bypassed_artifact_hash);
                        cur_state
                            .validate_bypass_proof(&bp)
                            .map_err(|e| e.to_string())?;
                        Some(bp)
                    } else {
                        None
                    };
                let mut state = store
                    .record_primitive(ctx.actor, &ctx.actor_id, prim)
                    .map_err(|e| e.to_string())?;
                let mut contract_bound = false;
                let mut contract_stage: Option<&'static str> = None;
                if let Some(bp) = parsed_bypass_proof {
                    let norm_origin = state
                        .resolve_observation_by_artifact(&bp.bypassed_artifact_hash)
                        .and_then(|o| holmes_kernel::normalize_web_origin_url(&o.origin))
                        .or_else(|| {
                            req_str(&args, "target")
                                .ok()
                                .and_then(|t| holmes_kernel::normalize_web_origin_url(&t))
                        })
                        .ok_or_else(|| {
                            "`bypass_proof` requires a valid http(s) origin on `target` or cited artifact".to_string()
                        })?;
                    let family = match bp.bypass_layer {
                        holmes_kernel::BypassLayer::AmbientPerimeter => {
                            holmes_kernel::CapabilityFamily::ClientIdentityOrFilterBypass
                        }
                        holmes_kernel::BypassLayer::RoutingAndAcl => {
                            if bp.wire_ops.iter().any(|op| {
                                matches!(op, holmes_kernel::WireTransformOp::RewritePath { .. })
                            }) {
                                holmes_kernel::CapabilityFamily::PathNormalizationBypass
                            } else {
                                holmes_kernel::CapabilityFamily::ClientIdentityOrFilterBypass
                            }
                        }
                        holmes_kernel::BypassLayer::ParserAndFilter => {
                            holmes_kernel::CapabilityFamily::Custom(
                                "parser_or_filter_bypass".into(),
                            )
                        }
                        holmes_kernel::BypassLayer::StateAndPrivilegePivot => {
                            holmes_kernel::CapabilityFamily::CrossTenantStateWrite
                        }
                    };
                    let material_ref = if !bp.wire_ops.is_empty() {
                        Some(holmes_kernel::CapabilityMaterialRef::WireTransform {
                            material: Box::new(holmes_kernel::WireTransformMaterial {
                                source_finding_id: prim_id.clone(),
                                anchor_artifact_hash: Some(bp.bypassed_artifact_hash.clone()),
                                ops: bp.wire_ops.clone(),
                            }),
                        })
                    } else {
                        None
                    };
                    let principal = opt_str(&args, "principal")
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let mut contract = holmes_kernel::CapabilityContract::new(
                        family,
                        holmes_kernel::TargetScope::ExactOrigin {
                            origin: norm_origin,
                            path_prefix: None,
                        },
                        std::collections::BTreeMap::new(),
                        material_ref,
                        false,
                        state.credential_epoch,
                        None,
                    );
                    contract.layer = Some(bp.bypass_layer);
                    contract.principal = principal;
                    contract.verification_stage =
                        Some(holmes_kernel::CapabilityVerificationStage::Candidate);
                    contract.proof_kind =
                        Some(holmes_kernel::CapabilityProofKind::CandidateDifferential);
                    contract.proof_artifacts = std::collections::BTreeSet::from([
                        bp.blocked_artifact_hash.clone(),
                        bp.bypassed_artifact_hash.clone(),
                    ]);
                    contract.tactical_recipe = bp.tactical_recipe.clone();
                    contract.bypass_proof = Some(Box::new(bp));
                    contract.created_by_actor = Some(ctx.actor);
                    state = store
                        .bind_capability_contract(ctx.actor, &ctx.actor_id, &prim_id, contract)
                        .map_err(|e| e.to_string())?;
                    contract_bound = true;
                    contract_stage = Some("candidate");
                } else if let Some(raw_cc) =
                    args.get("capability_contract").filter(|v| !v.is_null())
                {
                    let mut contract =
                        parse_capability_contract_value(raw_cc, state.credential_epoch, verified)?;
                    if !matches!(ctx.actor, ActorRole::Operator | ActorRole::Runtime) && !verified {
                        contract.verified = false;
                        contract.verification_stage =
                            Some(holmes_kernel::CapabilityVerificationStage::Candidate);
                    }
                    state = store
                        .bind_capability_contract(ctx.actor, &ctx.actor_id, &prim_id, contract)
                        .map_err(|e| e.to_string())?;
                    contract_bound = true;
                }
                let mut out = json!({ "revision": state.revision });
                if contract_bound {
                    out["capability_contract_bound"] = json!(true);
                }
                if let Some(stage) = contract_stage {
                    out["verification_stage"] = json!(stage);
                }
                Ok((out, None))
            }

            "invalidate_primitive" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let primitive_id = opt_str(&args, "primitive_id")
                    .or_else(|| opt_str(&args, "id"))
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "missing required string field 'primitive_id'".to_string())?;
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 500);
                let resolved_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                if resolved_hashes.is_empty() {
                    return Err(
                        "`invalidate_primitive` requires at least one valid 64-char Case `artifact_hashes` entry proving the primitive is falsified."
                            .into(),
                    );
                }
                let pre_bridged: BTreeSet<String> = cur_state
                    .gaps
                    .values()
                    .filter(|g| g.status == GapStatus::Bridged)
                    .map(|g| g.id.clone())
                    .collect();
                let pre_open_autochains: BTreeSet<String> = cur_state
                    .intents
                    .values()
                    .filter(|i| {
                        i.id.starts_with("int-autochain-") && i.status == IntentStatus::Open
                    })
                    .map(|i| i.id.clone())
                    .collect();
                let state = store
                    .invalidate_primitive(
                        ctx.actor,
                        &ctx.actor_id,
                        &primitive_id,
                        reason,
                        resolved_hashes,
                    )
                    .map_err(|e| e.to_string())?;
                let reopened_gaps: Vec<String> = pre_bridged
                    .into_iter()
                    .filter(|gid| {
                        state
                            .gaps
                            .get(gid)
                            .is_some_and(|g| g.status == GapStatus::Open)
                    })
                    .collect();
                let pruned_autochains: Vec<String> = pre_open_autochains
                    .into_iter()
                    .filter(|iid| {
                        state
                            .intents
                            .get(iid)
                            .is_some_and(|i| i.status == IntentStatus::Pruned)
                    })
                    .collect();
                let _ = self
                    .broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: state.case_id.clone(),
                        revision: state.revision,
                    });
                Ok((
                    json!({
                        "revision": state.revision,
                        "primitive_id": primitive_id,
                        "invalidated": true,
                        "reopened_gaps": reopened_gaps,
                        "pruned_autochains": pruned_autochains,
                    }),
                    None,
                ))
            }

            "upsert_gap" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let _ = resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<GapStatus>(v).ok())
                    .unwrap_or(GapStatus::Open);
                let gap_id = sanitize_slug_id(&req_str(&args, "id")?, "gap");
                let gap = Gap {
                    id: gap_id.clone(),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    target_invariant_id: opt_str(&args, "target_invariant_id"),
                    description: clip_utf8_bytes(&req_str(&args, "description")?, 4000),
                    required_capability: clip_utf8_bytes(
                        &req_str(&args, "required_capability")?,
                        500,
                    ),
                    status,
                    bridged_by_primitive_ids: opt_str_set(&args, "bridged_by_primitive_ids"),
                    updated_at_revision: 0,
                };
                let mut state = store
                    .upsert_gap(ctx.actor, &ctx.actor_id, gap)
                    .map_err(|e| e.to_string())?;
                let mut prereqs_bound = false;
                if let Some(raw_ps) = args.get("prerequisites").filter(|v| !v.is_null()) {
                    let prereqs = parse_prerequisite_set_value(raw_ps)?;
                    state = store
                        .bind_prerequisite_set(ctx.actor, &ctx.actor_id, "gap", &gap_id, prereqs)
                        .map_err(|e| e.to_string())?;
                    prereqs_bound = true;
                }
                let mut out = json!({ "revision": state.revision });
                if prereqs_bound {
                    out["prerequisites_bound"] = json!(true);
                }
                Ok((out, None))
            }

            "record_cognition_note" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<NoteKind>(v).ok())
                    .filter(|k| match k {
                        NoteKind::OperatorHint => ctx.actor == ActorRole::Operator,
                        NoteKind::Strategy | NoteKind::Modeling | NoteKind::Learning => true,
                        NoteKind::IntentCalibration => false,
                    })
                    .unwrap_or(NoteKind::Modeling);
                let note_id = opt_str(&args, "id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|raw| sanitize_slug_id(&raw, "note"))
                    .unwrap_or_else(|| {
                        format!("note-{}", &Uuid::new_v4().simple().to_string()[..10])
                    });
                let target = opt_str(&args, "target")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let raw_content = req_str(&args, "content")?;
                let content = clip_utf8_bytes(raw_content.trim(), holmes_kernel::MAX_TEXT_BYTES);
                if content.is_empty() {
                    return Err("record_cognition_note `content` cannot be empty".into());
                }
                let artifact_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let taint_carrying = cur_state.intel_tainted_actors.contains(&ctx.actor_id)
                    || ctx
                        .active_intent_id
                        .as_deref()
                        .is_some_and(|iid| cur_state.intel_tainted_intents.contains(iid));
                let note = CognitionNote {
                    id: note_id.clone(),
                    kind,
                    target,
                    content,
                    artifact_hashes,
                    calibrated_confirmed: None,
                    taint_carrying,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_note(ctx.actor, &ctx.actor_id, note)
                    .map_err(|e| e.to_string())?;
                let _ = self
                    .broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: state.case_id.clone(),
                        revision: state.revision,
                    });
                Ok((
                    json!({
                        "revision": state.revision,
                        "id": note_id,
                    }),
                    None,
                ))
            }

            "record_note" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<NoteKind>(v).ok())
                    .filter(|k| !matches!(k, NoteKind::OperatorHint | NoteKind::IntentCalibration))
                    .unwrap_or(NoteKind::Learning);
                let taint_carrying = cur_state.intel_tainted_actors.contains(&ctx.actor_id)
                    || ctx
                        .active_intent_id
                        .as_deref()
                        .is_some_and(|iid| cur_state.intel_tainted_intents.contains(iid));
                let note = CognitionNote {
                    id: opt_str(&args, "id").unwrap_or_else(|| {
                        format!("note-{}", &Uuid::new_v4().simple().to_string()[..10])
                    }),
                    kind,
                    target: opt_str(&args, "target"),
                    content: req_str(&args, "content")?,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    calibrated_confirmed: None,
                    taint_carrying,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_note(ctx.actor, &ctx.actor_id, note)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "defer_direction" => {
                let workstream = clip_utf8_bytes(&req_str(&args, "workstream")?, 240);
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 480);
                let affected_scope = clip_utf8_bytes(&req_str(&args, "affected_scope")?, 480);
                let kind: holmes_kernel::DeferralKind = match args.get("kind").cloned() {
                    Some(v) if !v.is_null() => serde_json::from_value(v)
                        .map_err(|e| format!("invalid deferral kind: {e}"))?,
                    _ => holmes_kernel::DeferralKind::Deprioritized,
                };
                let resolved = args
                    .get("resolved")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let related_intent_ids: Vec<String> = opt_str_vec(&args, "related_intent_ids")
                    .into_iter()
                    .filter(|id| !id.trim().is_empty() && id.len() <= 128)
                    .take(128)
                    .collect();
                let id = opt_str(&args, "id")
                    .map(|raw| sanitize_slug_id(&raw, "def"))
                    .unwrap_or_else(|| format!("def-{}", sanitize_slug_id(&workstream, "dir")));
                let now = holmes_kernel::unix_millis();
                let deferral = holmes_kernel::DeferredDirection {
                    id: id.clone(),
                    workstream: workstream.clone(),
                    kind,
                    reason: reason.clone(),
                    affected_scope: affected_scope.clone(),
                    related_intent_ids,
                    actor: ctx.actor,
                    created_at_ms: now,
                    updated_at_ms: now,
                    resolved,
                };
                let state = store
                    .record_deferred_direction(ctx.actor, &ctx.actor_id, deferral.clone())
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                let mut chat_notified = false;
                if !resolved {
                    let chat_role = if ctx.actor == ActorRole::Lead {
                        holmes_kernel::ChatRole::Lead
                    } else {
                        holmes_kernel::ChatRole::System
                    };
                    let notice_text = format!(
                        "⏸ **【方向搁置/降级通告】**\n- **决定**：将「{}」标记为 `{}`（`{}`）\n- **原因**：{}\n- **影响范围**：{}\n如需立即恢复或优先推进该方向，请随时在对话中指示。",
                        deferral.workstream,
                        deferral.kind.zh_label(),
                        deferral.kind.as_str(),
                        deferral.reason,
                        deferral.affected_scope
                    );
                    let msg = holmes_kernel::ChatMessage {
                        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
                        role: chat_role,
                        content: notice_text,
                        steering: false,
                        timestamp_ms: now,
                        artifact_hashes: BTreeSet::new(),
                    };
                    if let Ok(st_chat) = store.record_chat(ctx.actor, &ctx.actor_id, msg.clone()) {
                        let _ = self.broker.events().send(RuntimeEvent::ChatMessage {
                            case_id: st_chat.case_id.clone(),
                            message: msg,
                        });
                        chat_notified = true;
                    }
                }
                Ok((
                    json!({
                        "deferred_id": id,
                        "workstream": workstream,
                        "kind": kind,
                        "resolved": resolved,
                        "operator_notified": chat_notified,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }

            "upsert_workflow_state_graph" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_graph = args.get("graph").unwrap_or(&args);
                let graph =
                    parse_workflow_state_graph_value(raw_graph, cur_state.credential_epoch)?;
                let workflow_id = graph.workflow_id.clone();
                let state = store
                    .upsert_workflow_state_graph(ctx.actor, &ctx.actor_id, graph)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "workflow_id": workflow_id,
                    }),
                    None,
                ))
            }

            "bind_capability_contract" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_pid = opt_str(&args, "primitive_id")
                    .or_else(|| opt_str(&args, "id"))
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "missing string argument 'primitive_id'".to_string())?;
                let primitive_id = if cur_state.primitives.contains_key(raw_pid.trim()) {
                    raw_pid.trim().to_string()
                } else {
                    let slug = sanitize_slug_id(&raw_pid, "prim");
                    if cur_state.primitives.contains_key(&slug) {
                        slug
                    } else {
                        raw_pid.trim().to_string()
                    }
                };
                let prim_verified = cur_state
                    .primitives
                    .get(&primitive_id)
                    .is_some_and(|p| p.verified && !p.invalidated);
                let raw_cc = args
                    .get("contract")
                    .or_else(|| args.get("capability_contract"))
                    .unwrap_or(&args);
                let mut contract = parse_capability_contract_value(
                    raw_cc,
                    cur_state.credential_epoch,
                    prim_verified,
                )?;
                if !matches!(ctx.actor, ActorRole::Operator | ActorRole::Runtime) && !prim_verified
                {
                    contract.verified = false;
                }
                let state = store
                    .bind_capability_contract(ctx.actor, &ctx.actor_id, &primitive_id, contract)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "primitive_id": primitive_id,
                    }),
                    None,
                ))
            }

            "bind_prerequisite_set" => {
                let subject_kind = req_str(&args, "subject_kind")?.trim().to_ascii_lowercase();
                let subject_id = req_str(&args, "subject_id")?.trim().to_string();
                if subject_id.is_empty() {
                    return Err("bind_prerequisite_set `subject_id` cannot be empty".into());
                }
                let raw_ps = args
                    .get("prerequisites")
                    .or_else(|| args.get("prerequisite_set"))
                    .unwrap_or(&args);
                let prereqs = parse_prerequisite_set_value(raw_ps)?;
                let state = store
                    .bind_prerequisite_set(
                        ctx.actor,
                        &ctx.actor_id,
                        &subject_kind,
                        &subject_id,
                        prereqs,
                    )
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "subject_kind": subject_kind,
                        "subject_id": subject_id,
                    }),
                    None,
                ))
            }

            "upsert_cross_origin_trust_edge" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_eid = opt_str(&args, "edge_id")
                    .or_else(|| opt_str(&args, "id"))
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "missing string argument 'edge_id'".to_string())?;
                let edge_id = sanitize_slug_id(&raw_eid, "edge");
                let raw_edge = args.get("edge").unwrap_or(&args);
                let edge =
                    parse_cross_origin_trust_edge_value(raw_edge, cur_state.credential_epoch)?;
                let state = store
                    .upsert_cross_origin_trust_edge(ctx.actor, &ctx.actor_id, &edge_id, edge)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "edge_id": edge_id,
                    }),
                    None,
                ))
            }

            other => Err(format!("unknown blackboard tool '{other}'")),
        }
    }
}

fn normalize_capability_family_json(v: &mut Value) {
    if let Some(s) = v.as_str() {
        let lc = s.trim().to_ascii_lowercase();
        let known = [
            "auth_session",
            "admin_privilege",
            "request_signer",
            "cipher_info_leak",
            "ssrf_pivot",
            "arbitrary_file_read",
            "sql_injection",
            "code_execution",
            "workflow_handle",
        ];
        if known.contains(&lc.as_str()) {
            *v = json!({ "family": lc });
        } else if let Some(rest) = lc.strip_prefix("custom:") {
            *v = json!({ "family": "custom", "name": rest.trim() });
        } else {
            *v = json!({ "family": "custom", "name": s.trim() });
        }
    }
}

fn normalize_five_dim_op_key_json(v: &mut Value, default_epoch: u64) {
    if let Some(obj) = v.as_object_mut() {
        if !obj.contains_key("operation") {
            obj.insert("operation".into(), json!("*"));
        }
        if !obj.contains_key("credential_epoch") {
            obj.insert("credential_epoch".into(), json!(default_epoch));
        }
    }
}

fn normalize_string_map_json(v: &mut Value) {
    let Some(map) = v.as_object_mut() else {
        return;
    };
    let keys: Vec<String> = map.keys().cloned().collect();
    for k in keys {
        let Some(val) = map.get(&k) else {
            continue;
        };
        let coerced = match val {
            Value::String(_) => continue,
            Value::Null => {
                map.remove(&k);
                continue;
            }
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Array(arr) => arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    Value::Null => None,
                    other => Some(other.to_string()),
                })
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", "),
            Value::Object(_) => val.to_string(),
        };
        map.insert(k, Value::String(coerced));
    }
}

fn parse_capability_contract_value(
    raw: &Value,
    default_epoch: u64,
    default_verified: bool,
) -> std::result::Result<holmes_kernel::CapabilityContract, String> {
    let mut patched = raw.clone();
    if let Some(obj) = patched.as_object_mut() {
        obj.remove("primitive_id");
        obj.remove("id");
        if let Some(fam) = obj.get_mut("family") {
            normalize_capability_family_json(fam);
        }
        if let Some(attrs) = obj.get_mut("attributes") {
            normalize_string_map_json(attrs);
        }
        if !obj.contains_key("credential_epoch") {
            obj.insert("credential_epoch".into(), json!(default_epoch));
        }
        if !obj.contains_key("verified") {
            obj.insert("verified".into(), json!(default_verified));
        }
    }
    serde_json::from_value(patched).map_err(|e| format!("invalid CapabilityContract: {e}"))
}

fn parse_prerequisite_set_value(
    raw: &Value,
) -> std::result::Result<holmes_kernel::PrerequisiteSet, String> {
    let mut patched = if raw.is_array() {
        json!({ "all_of": raw })
    } else {
        raw.clone()
    };
    if let Some(obj) = patched.as_object_mut() {
        obj.remove("subject_kind");
        obj.remove("subject_id");
        if let Some(arr) = obj.get_mut("all_of").and_then(Value::as_array_mut) {
            for item in arr {
                if let Some(pobj) = item.as_object_mut() {
                    if let Some(fam) = pobj.get_mut("family") {
                        normalize_capability_family_json(fam);
                    }
                    if let Some(attrs) = pobj.get_mut("required_attributes") {
                        normalize_string_map_json(attrs);
                    }
                }
            }
        }
    }
    serde_json::from_value(patched).map_err(|e| format!("invalid PrerequisiteSet: {e}"))
}

fn parse_workflow_state_graph_value(
    raw: &Value,
    default_epoch: u64,
) -> std::result::Result<holmes_kernel::WorkflowStateGraph, String> {
    let mut patched = raw.clone();
    if let Some(obj) = patched.as_object_mut() {
        if !obj.contains_key("workflow_id")
            && let Some(id_val) = obj.get("id").cloned()
        {
            obj.insert("workflow_id".into(), id_val);
        }
        if !obj.contains_key("updated_at_revision") {
            obj.insert("updated_at_revision".into(), json!(0));
        }
        if let Some(states_val) = obj.get_mut("states") {
            if let Some(arr) = states_val.as_array() {
                let mut map = serde_json::Map::new();
                for item in arr {
                    let mut entry = item.clone();
                    if let Some(eobj) = entry.as_object_mut() {
                        if let Some(rop) = eobj.get_mut("readback_op") {
                            normalize_five_dim_op_key_json(rop, default_epoch);
                        }
                        if let Some(sn) = eobj
                            .get("state_name")
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                        {
                            map.insert(sn, entry);
                        }
                    }
                }
                *states_val = Value::Object(map);
            } else if let Some(map) = states_val.as_object_mut() {
                for (state_key, node_val) in map.iter_mut() {
                    if let Some(nobj) = node_val.as_object_mut() {
                        if !nobj.contains_key("state_name") {
                            nobj.insert("state_name".into(), json!(state_key));
                        }
                        if let Some(rop) = nobj.get_mut("readback_op") {
                            normalize_five_dim_op_key_json(rop, default_epoch);
                        }
                    }
                }
            }
        }
        if let Some(transitions) = obj.get_mut("transitions").and_then(Value::as_array_mut) {
            for t in transitions {
                if let Some(tobj) = t.as_object_mut()
                    && let Some(vop) = tobj.get_mut("via_op")
                {
                    normalize_five_dim_op_key_json(vop, default_epoch);
                }
            }
        }
        if let Some(invariants) = obj.get_mut("invariants").and_then(Value::as_array_mut) {
            for inv in invariants {
                if let Some(iobj) = inv.as_object_mut() {
                    for k in ["readback_op", "mutation_op", "owner_readback_op"] {
                        if let Some(op_v) = iobj.get_mut(k) {
                            normalize_five_dim_op_key_json(op_v, default_epoch);
                        }
                    }
                }
            }
        }
    }
    serde_json::from_value(patched).map_err(|e| format!("invalid WorkflowStateGraph: {e}"))
}

fn parse_cross_origin_trust_edge_value(
    raw: &Value,
    default_epoch: u64,
) -> std::result::Result<holmes_kernel::CrossOriginTrustEdge, String> {
    let mut patched = raw.clone();
    if let Some(obj) = patched.as_object_mut() {
        obj.remove("edge_id");
        obj.remove("id");
        if let Some(sop) = obj.get_mut("sink_op") {
            normalize_five_dim_op_key_json(sop, default_epoch);
        }
    }
    serde_json::from_value(patched).map_err(|e| format!("invalid CrossOriginTrustEdge: {e}"))
}

/// True iff `hash` resolves to a non-empty target-sourced artifact (wire observation, native/MCP
/// browser capture, DOM snapshot, Operator-imported HAR, or inbound OOB hit), rejecting local
/// workspace files (`workspace:*`), scripts (`tool:*`), shell logs, external intel, and `401/403`
/// outer-gate shells (`v4.3` §1.2, closing `M1`).
pub(in crate::tools) fn is_target_sourced_substantive_evidence(
    store: &CaseStore,
    state: &CaseState,
    hash: &str,
    entry_kind: ProductModelEntryKind,
) -> bool {
    let Some(meta) = state.artifacts.get(hash) else {
        return false;
    };
    if meta.byte_len == 0 {
        return false;
    }
    let is_boundary_kind = matches!(
        entry_kind,
        ProductModelEntryKind::TrustBoundary | ProductModelEntryKind::AuthoritySource
    );
    if let Some(obs) = state.obs_by_artifact.get(hash) {
        if !obs.on_wire {
            return false;
        }
        if is_boundary_kind {
            return true;
        }
        let is_empty_redirect =
            matches!(obs.status, Some(301 | 302 | 303 | 307 | 308)) && obs.body_len == 0;
        return obs.signal != EndpointSignal::AuthWall
            && !matches!(obs.status, Some(401 | 403 | 407))
            && !is_empty_redirect;
    }
    if meta.media_type == "application/vnd.holmes.http+json" {
        if is_boundary_kind {
            return true;
        }
        if let Ok(raw) = store.read_artifact(hash)
            && let Ok(parsed) = serde_json::from_slice::<Value>(&raw)
        {
            let st = parsed
                .pointer("/response/status")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let body_len = parsed
                .pointer("/response/body")
                .and_then(Value::as_str)
                .map(str::len)
                .or_else(|| {
                    parsed
                        .pointer("/response/body_len")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                })
                .unwrap_or(0);
            let is_empty_redirect = matches!(st, 301 | 302 | 303 | 307 | 308) && body_len == 0;
            return st > 0 && !matches!(st, 401 | 403 | 407) && !is_empty_redirect;
        }
        return false;
    }
    meta.media_type == "application/vnd.holmes.dom+json"
        || meta.media_type == IMPORTED_HAR_MEDIA_TYPE
        || meta.label.starts_with("browser:")
        || meta.label.starts_with("mcp:chrome-hook:")
        || meta.label.starts_with("OOB hit ")
}

fn verify_product_model_entry_provenance(
    store: &CaseStore,
    cur_state: &CaseState,
    entry: &mut ProductModelEntry,
    downgraded_out: &mut Vec<Value>,
) {
    let resolved = resolve_artifact_hashes(cur_state, std::mem::take(&mut entry.artifact_hashes));
    entry.artifact_hashes = resolved
        .into_iter()
        .filter(|h| cur_state.artifacts.contains_key(h))
        .collect();
    if entry.basis == CognitiveBasis::Observed {
        let has_substantive = entry
            .artifact_hashes
            .iter()
            .any(|h| is_target_sourced_substantive_evidence(store, cur_state, h, entry.kind));
        if !has_substantive {
            entry.basis = CognitiveBasis::Inferred;
            downgraded_out.push(json!({
                "id": entry.id,
                "hint": "仅凭 401/403 拦截响应或非目标来源本地文件无法确证内部业务结构，已保守记为 inferred；获取带有效凭据的 2xx/JS/DOM 目标工件后再次 upsert 即可升格为 observed"
            }));
        }
    }
}
