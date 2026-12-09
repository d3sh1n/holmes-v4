use crate::tools::{
    ToolContext, ToolExecutor, clip_utf8_bytes, opt_str, opt_str_set, opt_str_vec, opt_ver_ref,
    req_str, resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{
    ActorRole, CaseStore, CognitionNote, CognitiveBasis, Gap, GapStatus, Hypothesis,
    HypothesisStatus, ImplementationAssumption, IntentStatus, Invariant, NoteKind, Primitive,
    ProductModel, ProductModelEntry, RequirementSource, VersionedObjectRef,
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
                for (idx, item) in raw_entries.into_iter().enumerate() {
                    if let Ok(mut parsed) =
                        serde_json::from_value::<ProductModelEntry>(item.clone())
                    {
                        parsed.artifact_hashes =
                            resolve_artifact_hashes(&cur_state, parsed.artifact_hashes);
                        normalized_entries.push(parsed);
                        continue;
                    }
                    // Tolerantly accept common LLM field aliases (type/entry_type -> kind,
                    // description/name -> statement, default basis -> observed) so valid modeling
                    // calls succeed on the first attempt.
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
                        patched.insert("basis".into(), json!("observed"));
                    }
                    let mut parsed: ProductModelEntry =
                        serde_json::from_value(Value::Object(patched)).map_err(|e| {
                            format!(
                                "invalid entries[{idx}]: {e} (required: id, kind in [entity|operation|state_transition|authority_source|trust_boundary|unknown], statement, basis in [observed|inferred|unknown])"
                            )
                        })?;
                    parsed.artifact_hashes =
                        resolve_artifact_hashes(&cur_state, parsed.artifact_hashes);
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
                Ok((
                    json!({ "revision": state.revision, "version": next_ver, "stale_references": state.stale_references() }),
                    None,
                ))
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
                let cur_state = store.read_arc().unwrap_or_default();
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<HypothesisStatus>(v).ok())
                    .unwrap_or(HypothesisStatus::Active);
                let hyp = Hypothesis {
                    id: req_str(&args, "id")?,
                    target: req_str(&args, "target")?,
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
                    supporting_artifacts: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "supporting_artifacts"),
                    ),
                    contrary_artifacts: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "contrary_artifacts"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_hypothesis(ctx.actor, &ctx.actor_id, hyp)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "record_primitive" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                // Agent-supplied `verified: true` is ONLY honored when grounded in real Case artifacts (#54.15).
                let verified = args
                    .get("verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && !resolved_hashes.is_empty()
                    && matches!(ctx.actor, ActorRole::Operator | ActorRole::Runtime);
                let prim = Primitive {
                    id: sanitize_slug_id(&req_str(&args, "id")?, "prim"),
                    kind: clip_utf8_bytes(&req_str(&args, "kind")?, 120),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    summary: clip_utf8_bytes(&req_str(&args, "summary")?, 500),
                    conditions: opt_str_vec(&args, "conditions"),
                    artifact_hashes: resolved_hashes,
                    reusable_tool_id: opt_str(&args, "reusable_tool_id"),
                    verified,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                };
                let state = store
                    .record_primitive(ctx.actor, &ctx.actor_id, prim)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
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
                let gap = Gap {
                    id: sanitize_slug_id(&req_str(&args, "id")?, "gap"),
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
                let state = store
                    .upsert_gap(ctx.actor, &ctx.actor_id, gap)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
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
                let note = CognitionNote {
                    id: note_id.clone(),
                    kind,
                    target,
                    content,
                    artifact_hashes,
                    calibrated_confirmed: None,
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

            other => Err(format!("unknown blackboard tool '{other}'")),
        }
    }
}
