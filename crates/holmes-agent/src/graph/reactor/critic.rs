use crate::engine::MissionConfig;
use crate::provider::{ChatRequest, LlmMessage, ToolChoicePolicy};
use crate::trace::{UsageTracker, preview_chars};
use holmes_kernel::IntentStatus;
use holmes_runtime::RuntimeBroker;
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Clone, Debug)]
struct ValidatedCriticRejection {
    intent_id: String,
    artifact_hash: String,
    reason: String,
    counter_probe: String,
}

fn middle_preserving_clip_utf8(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    if max_bytes < 96 {
        let mut end = max_bytes;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        return trimmed[..end].to_string();
    }
    let slice_budget = max_bytes.saturating_sub(32) / 3;
    let mut head_end = slice_budget.min(trimmed.len());
    while head_end > 0 && !trimmed.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mid_center = trimmed.len() / 2;
    let mut mid_start = mid_center.saturating_sub(slice_budget / 2);
    while mid_start < trimmed.len() && !trimmed.is_char_boundary(mid_start) {
        mid_start += 1;
    }
    let mut mid_end = (mid_start + slice_budget).min(trimmed.len());
    while mid_end > mid_start && !trimmed.is_char_boundary(mid_end) {
        mid_end -= 1;
    }
    let mut tail_start = trimmed.len().saturating_sub(slice_budget);
    while tail_start < trimmed.len() && !trimmed.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "{}\n...[HEAD->MID]...\n{}\n...[MID->TAIL]...\n{}",
        &trimmed[..head_end],
        &trimmed[mid_start..mid_end],
        &trimmed[tail_start..]
    )
}

fn read_redacted_artifact_snippet(
    store: &holmes_kernel::CaseStore,
    hash: &str,
    max_bytes: usize,
) -> String {
    let Ok(bytes) = store.read_artifact(hash) else {
        return String::new();
    };
    let text = if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) {
        val.pointer("/response/body")
            .or_else(|| val.pointer("/response/body_preview"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned())
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let sanitized = holmes_kernel::strip_ansi_and_control_chars(&text);
    let redacted = holmes_kernel::redact_with_extra_secrets(&sanitized, &[]);
    middle_preserving_clip_utf8(&redacted, max_bytes)
}

fn resolve_critic_packet_hash(valid_hashes: &BTreeSet<String>, raw: &str) -> Option<String> {
    let lc = raw.trim().to_ascii_lowercase();
    let stripped = lc
        .strip_prefix("artifact:")
        .or_else(|| lc.strip_prefix("artifacts/"))
        .or_else(|| lc.strip_prefix("blake3:"))
        .unwrap_or(&lc)
        .trim();
    if stripped.is_empty() {
        return None;
    }
    if valid_hashes.contains(stripped) {
        return Some(stripped.to_string());
    }
    if stripped.len() >= 12
        && stripped
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        let mut matches = valid_hashes.iter().filter(|h| h.starts_with(stripped));
        if let Some(first) = matches.next()
            && matches.next().is_none()
        {
            return Some(first.clone());
        }
    }
    None
}

fn parse_and_validate_critic_response(
    raw_text: &str,
    valid_intent_ids: &BTreeSet<String>,
    valid_packet_hashes: &BTreeSet<String>,
) -> std::result::Result<Vec<ValidatedCriticRejection>, String> {
    let trimmed = raw_text.trim();
    let unfenced = if let Some(after_open) = trimmed.strip_prefix("```") {
        let body = after_open
            .find('\n')
            .map(|idx| &after_open[idx + 1..])
            .unwrap_or(after_open);
        body.rsplit_once("```")
            .map(|(inner, _)| inner.trim())
            .unwrap_or(body.trim())
    } else {
        trimmed
    };
    let val: serde_json::Value =
        serde_json::from_str(unfenced).map_err(|e| format!("unparseable critic JSON: {e}"))?;
    let arr = val
        .get("rejections")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "critic JSON must contain array field `rejections`".to_string())?;

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw_iid = item
            .get("intent_id")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("rejection[{idx}] missing non-empty `intent_id`"))?;
        if !valid_intent_ids.contains(raw_iid) {
            return Err(format!(
                "rejection[{idx}] `intent_id` ('{raw_iid}') is not in sampled packet intents"
            ));
        }
        let raw_hash = item
            .get("artifact_hash")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("rejection[{idx}] missing non-empty `artifact_hash`"))?;
        let resolved_hash = resolve_critic_packet_hash(valid_packet_hashes, raw_hash)
            .ok_or_else(|| {
                format!(
                    "rejection[{idx}] `artifact_hash` ('{raw_hash}') is not present in the assembled critic packet"
                )
            })?;
        let counter_probe = item
            .get("counter_probe")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("rejection[{idx}] missing non-empty `counter_probe`"))?
            .to_string();
        let reason = item
            .get("reason")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(counter_probe.as_str())
            .to_string();
        out.push(ValidatedCriticRejection {
            intent_id: raw_iid.to_string(),
            artifact_hash: resolved_hash,
            reason,
            counter_probe,
        });
    }
    Ok(out)
}

pub(crate) async fn run_falsification_critic_pass(
    broker: RuntimeBroker,
    config: MissionConfig,
    usage: Arc<UsageTracker>,
    cancel_rx: watch::Receiver<bool>,
    intent_ids: Vec<String>,
) {
    if *cancel_rx.borrow() || intent_ids.is_empty() {
        return;
    }
    let Ok(state) = broker.store().read_arc() else {
        return;
    };
    let mut valid_intent_ids = BTreeSet::new();
    let mut valid_packet_hashes = BTreeSet::new();
    let mut packet_entries = Vec::new();

    for iid in &intent_ids {
        let Some(intent) = state.intents.get(iid) else {
            continue;
        };
        let Some(ref sv) = intent.settlement_verdict else {
            continue;
        };
        valid_intent_ids.insert(intent.id.clone());

        let mut primary_hashes: Vec<String> = Vec::new();
        let mut owner_hash_opt: Option<String> = None;
        let mut readback_hash_opt: Option<String> = None;
        let verdict_kind_str = match sv {
            holmes_kernel::SettlementVerdict::Narrowed {
                guard_evidence_hashes,
                owner_control_artifact_hash,
                readback_artifact_hash,
                ..
            } => {
                primary_hashes.extend(guard_evidence_hashes.iter().cloned());
                owner_hash_opt = owner_control_artifact_hash.clone();
                readback_hash_opt = readback_artifact_hash.clone();
                "narrowed"
            }
            holmes_kernel::SettlementVerdict::Opaque { raw_hashes, .. } => {
                primary_hashes.extend(raw_hashes.iter().cloned());
                "opaque"
            }
            holmes_kernel::SettlementVerdict::GateBlocked { .. } => "gate_blocked",
            _ => continue,
        };
        for eh in &intent.evidence_artifact_hashes {
            if !primary_hashes.contains(eh) {
                primary_hashes.push(eh.clone());
            }
        }
        primary_hashes.retain(|h| state.artifacts.contains_key(h));
        if let Some(ref oh) = owner_hash_opt
            && state.artifacts.contains_key(oh)
        {
            valid_packet_hashes.insert(oh.clone());
        }
        if let Some(ref rh) = readback_hash_opt
            && state.artifacts.contains_key(rh)
        {
            valid_packet_hashes.insert(rh.clone());
        }
        for h in primary_hashes.iter().take(4) {
            valid_packet_hashes.insert(h.clone());
        }

        let owner_obs = owner_hash_opt
            .as_deref()
            .and_then(|oh| state.resolve_observation_by_artifact(oh));
        let owner_summary = owner_hash_opt.as_deref().map(|oh| {
            let snippet = read_redacted_artifact_snippet(broker.store(), oh, 280);
            match owner_obs.as_ref() {
                Some(o) => json!({
                    "artifact_hash": oh,
                    "method": o.method,
                    "path": o.path,
                    "role": o.role,
                    "status": o.status,
                    "body_len": o.body_len,
                    "req_header_names": o.req_header_names,
                    "req_body_keys": o.req_body_keys,
                    "response_snippet": snippet,
                }),
                None => json!({
                    "artifact_hash": oh,
                    "response_snippet": snippet,
                }),
            }
        });

        let mut probes = Vec::new();
        for ph in primary_hashes.iter().take(4) {
            let snippet = read_redacted_artifact_snippet(broker.store(), ph, 320);
            if let Some(p_obs) = state.resolve_observation_by_artifact(ph) {
                let req_diff = owner_obs.as_ref().map(|o_obs| {
                    let missing_headers: Vec<&String> = o_obs
                        .req_header_names
                        .difference(&p_obs.req_header_names)
                        .collect();
                    let extra_headers: Vec<&String> = p_obs
                        .req_header_names
                        .difference(&o_obs.req_header_names)
                        .collect();
                    let missing_body_keys: Vec<&String> = o_obs
                        .req_body_keys
                        .difference(&p_obs.req_body_keys)
                        .collect();
                    let extra_body_keys: Vec<&String> = p_obs
                        .req_body_keys
                        .difference(&o_obs.req_body_keys)
                        .collect();
                    json!({
                        "missing_req_headers_vs_owner": missing_headers,
                        "extra_req_headers_vs_owner": extra_headers,
                        "missing_req_body_keys_vs_owner": missing_body_keys,
                        "extra_req_body_keys_vs_owner": extra_body_keys,
                        "owner_status": o_obs.status,
                        "probe_status": p_obs.status,
                        "owner_body_len": o_obs.body_len,
                        "probe_body_len": p_obs.body_len,
                    })
                });
                probes.push(json!({
                    "artifact_hash": ph,
                    "method": p_obs.method,
                    "path": p_obs.path,
                    "role": p_obs.role,
                    "status": p_obs.status,
                    "body_len": p_obs.body_len,
                    "response_envelope_deny_hint": p_obs.response_envelope_deny_hint,
                    "req_header_names": p_obs.req_header_names,
                    "req_body_keys": p_obs.req_body_keys,
                    "owner_control_diff": req_diff,
                    "response_snippet": snippet,
                }));
            } else {
                probes.push(json!({
                    "artifact_hash": ph,
                    "response_snippet": snippet,
                }));
            }
        }

        let raw_entry = json!({
            "intent_id": intent.id,
            "title": preview_chars(&intent.title, 140),
            "target": intent.target,
            "risk_area": intent.risk_area,
            "verdict_kind": verdict_kind_str,
            "verdict": sv,
            "owner_control": owner_summary,
            "readback_artifact_hash": readback_hash_opt,
            "probes": probes,
        });
        let entry_str = serde_json::to_string(&raw_entry).unwrap_or_default();
        packet_entries.push(middle_preserving_clip_utf8(&entry_str, 8_192));
    }

    if valid_intent_ids.is_empty() {
        return;
    }

    let critic_system = "You are Holmes v4.5 FalsificationCritic auditing settled `Narrowed`, `Opaque`, and `GateBlocked` verdicts against on-wire request/response evidence.\n\
        Inspect request-side `req_header_names` & `req_body_keys` parity vs `owner_control`, HTTP status codes, response envelope hints, and response snippets.\n\
        Reject a verdict ONLY when concrete packet evidence shows premature closure (e.g. missing required header/CSRF/body keys on probe vs owner control, outer 401/302/WAF/Soft-404 mislabeled as business guard, or untested obvious bypass seam).\n\
        Respond ONLY with strict JSON: {\"rejections\": [{\"intent_id\": \"...\", \"artifact_hash\": \"<exact 64-hex hash from packet>\", \"reason\": \"...\", \"counter_probe\": \"<specific follow-up HTTP probe>\"}]} (return {\"rejections\": []} when all verdicts hold)."
        .to_string();
    let user_packet = format!(
        "Audit the following {} settled intent evidence packet(s) and return strict JSON {{\"rejections\": [...]}}:\n\n{}",
        packet_entries.len(),
        packet_entries.join("\n\n")
    );

    let mut messages = vec![LlmMessage::User {
        content: user_packet,
    }];
    let mut validated_rejections: Option<Vec<ValidatedCriticRejection>> = None;
    let mut last_validation_err = String::new();

    for attempt in 0..2 {
        if *cancel_rx.borrow() {
            return;
        }
        let req = ChatRequest {
            model: config.models.strong_model.clone(),
            system: critic_system.clone(),
            messages: messages.clone(),
            tools: Vec::new(),
            tool_choice: ToolChoicePolicy::None,
            temperature: Some(0.0),
            max_tokens: Some(2048),
        };
        match config.models.strong_provider.complete(req).await {
            Ok(resp) => {
                usage.record(&resp.usage);
                match parse_and_validate_critic_response(
                    &resp.text,
                    &valid_intent_ids,
                    &valid_packet_hashes,
                ) {
                    Ok(rejs) => {
                        validated_rejections = Some(rejs);
                        break;
                    }
                    Err(err_msg) => {
                        last_validation_err = err_msg.clone();
                        if attempt == 0 {
                            messages.push(LlmMessage::Assistant {
                                text: resp.text,
                                tool_calls: Vec::new(),
                            });
                            let allowed_intents: Vec<&String> = valid_intent_ids.iter().collect();
                            let allowed_hashes: Vec<&String> = valid_packet_hashes.iter().collect();
                            messages.push(LlmMessage::User {
                                content: format!(
                                    "Validation error: {err_msg}. Retry once and output ONLY valid JSON {{\"rejections\": [...]}} where every item cites a valid `intent_id` from {allowed_intents:?}, a real `artifact_hash` from {allowed_hashes:?}, and a non-empty `counter_probe` (or {{\"rejections\": []}} if no valid rejection applies)."
                                ),
                            });
                        }
                    }
                }
            }
            Err(err) => {
                last_validation_err = format!("LLM call failed: {err}");
                if attempt == 0 {
                    messages.push(LlmMessage::User {
                        content: "Retry: output ONLY strict JSON {\"rejections\": [...]}.".into(),
                    });
                }
            }
        }
    }

    if *cancel_rx.borrow() {
        return;
    }

    match validated_rejections {
        Some(rejs) => {
            if rejs.is_empty() {
                return;
            }
            let Ok(cur_st) = broker.store().read_arc() else {
                return;
            };
            let mut next_idx = 1usize;
            for rej in rejs.into_iter().take(4) {
                while cur_st
                    .intents
                    .contains_key(&format!("int-critic-reprobe-{next_idx}"))
                {
                    next_idx += 1;
                }
                let reprobe_id = format!("int-critic-reprobe-{next_idx}");
                next_idx += 1;
                let parent = cur_st.intents.get(&rej.intent_id);
                let scope_str = parent
                    .and_then(|p| p.target.as_deref())
                    .unwrap_or("in-scope target surface");
                let desc = format!(
                    "[Known Facts] FalsificationCritic rejected verdict on `{}` (artifact `{}`): {}. | \
                     [Single Mandate] Execute counter-probe: {}. | \
                     [Scope] {}. | \
                     [Deliverable] Settle via flat `complete_intent(disposition=\"finding_logged\" | \"defended\" | \"business_rule_verified\" | \"lead_escalated\" | \"blocked\", summary=..., evidence_hashes=[...])`.",
                    rej.intent_id,
                    rej.artifact_hash,
                    preview_chars(&rej.reason, 220),
                    preview_chars(&rej.counter_probe, 260),
                    preview_chars(scope_str, 96),
                );
                let overturned_intent_id = rej.intent_id.clone();
                let parent_was_narrowed = parent
                    .and_then(|p| p.settlement_verdict.as_ref())
                    .is_some_and(|sv| {
                        matches!(sv, holmes_kernel::SettlementVerdict::Narrowed { .. })
                    });
                let mut reprobe = holmes_kernel::Intent {
                    id: reprobe_id,
                    title: preview_chars(
                        &format!("Critic counter-probe for {}", rej.intent_id),
                        160,
                    ),
                    description: preview_chars(&desc, 900),
                    kind: holmes_kernel::IntentKind::DeepDive,
                    target: parent.and_then(|p| p.target.clone()),
                    domain_cell: parent.and_then(|p| p.domain_cell.clone()),
                    risk_area: parent.and_then(|p| p.risk_area.clone()),
                    tactical_phase: parent.map(|p| p.tactical_phase).unwrap_or_default(),
                    seam_depth: parent.map(|p| p.seam_depth).unwrap_or(0),
                    parent_intent_id: Some(rej.intent_id),
                    priority: 135,
                    status: IntentStatus::Open,
                    escalation_tier: 2,
                    evidence_artifact_hashes: [rej.artifact_hash].into_iter().collect(),
                    ..Default::default()
                };
                reprobe.tactical_phase = cur_st.derive_tactical_phase(&reprobe);
                if let Ok(st) = broker.store().upsert_intent(
                    holmes_kernel::ActorRole::Runtime,
                    "falsification-critic",
                    reprobe,
                ) {
                    if parent_was_narrowed {
                        record_false_narrowed_experience_telemetry(
                            &broker,
                            &st,
                            &overturned_intent_id,
                        );
                    }
                    let _ = broker
                        .events()
                        .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                            case_id: st.case_id.clone(),
                            revision: st.revision,
                        });
                }
            }
        }
        None => {
            let note = holmes_kernel::CognitionNote {
                id: holmes_kernel::CRITIC_INCONCLUSIVE_NOTE_ID.into(),
                kind: holmes_kernel::NoteKind::Strategy,
                target: None,
                content: preview_chars(
                    &format!("FalsificationCritic inconclusive after retry: {last_validation_err}"),
                    480,
                ),
                artifact_hashes: Default::default(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            };
            if let Ok(st) = broker.store().record_note(
                holmes_kernel::ActorRole::Runtime,
                "falsification-critic",
                note,
            ) {
                let _ = broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: st.case_id.clone(),
                        revision: st.revision,
                    });
            }
        }
    }
}

pub(crate) fn record_false_narrowed_experience_telemetry(
    broker: &RuntimeBroker,
    state: &holmes_kernel::CaseState,
    overturned_intent_id: &str,
) {
    record_false_narrowed_experience_telemetry_for_attempt(
        broker,
        state,
        overturned_intent_id,
        None,
    );
}

pub(crate) fn record_false_narrowed_experience_telemetry_for_attempt(
    broker: &RuntimeBroker,
    state: &holmes_kernel::CaseState,
    overturned_intent_id: &str,
    explicit_attempt_id: Option<&str>,
) {
    let Some(evo_store) = broker.evolution_store() else {
        return;
    };
    let attempt_opt = explicit_attempt_id
        .and_then(|aid| state.attempts.get(aid))
        .or_else(|| {
            state
                .attempts_by_intent
                .get(overturned_intent_id)
                .and_then(|ids| {
                    ids.iter()
                        .rev()
                        .filter_map(|aid| state.attempts.get(aid))
                        .find(|a| a.status.is_terminal())
                        .or_else(|| ids.last().and_then(|aid| state.attempts.get(aid)))
                })
        });
    let (attempt_id_str, intent_id_str, model_route_str, mounted_cards, cited_cards) =
        match attempt_opt {
            Some(attempt) => (
                attempt.id.clone(),
                attempt.intent_id.clone(),
                attempt.model_route.clone(),
                attempt.mounted_card_ids.clone(),
                attempt.explicitly_cited_card_ids.clone(),
            ),
            None => {
                let Some(aid) = explicit_attempt_id.filter(|s| !s.trim().is_empty()) else {
                    return;
                };
                (
                    aid.to_string(),
                    overturned_intent_id.to_string(),
                    "e2.5-micro-critic".to_string(),
                    BTreeSet::new(),
                    BTreeSet::new(),
                )
            }
        };
    let snap = evo_store
        .load_snapshot()
        .unwrap_or_else(|_| holmes_kernel::EvolutionSnapshot::default_seeded());
    let digest_by_id: std::collections::BTreeMap<String, String> = snap
        .playbooks
        .iter()
        .map(|p| {
            (
                p.id.clone(),
                holmes_kernel::compute_single_playbook_digest(p),
            )
        })
        .collect();
    let mut all_assets: BTreeSet<String> = mounted_cards.clone();
    all_assets.extend(cited_cards.iter().cloned());
    if all_assets.is_empty() {
        all_assets.insert(holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.to_string());
    }

    let mut target_features = std::collections::BTreeMap::new();
    if let Some(parent) = state.intents.get(overturned_intent_id) {
        target_features.insert(
            "intent_kind".into(),
            format!("{:?}", parent.kind).to_ascii_lowercase(),
        );
        if let Some(ref ra) = parent.risk_area {
            target_features.insert("risk_area".into(), ra.clone());
        }
    }
    let telem_store = holmes_kernel::ExperienceTelemetryStore::new(evo_store.directory());
    let now = holmes_kernel::unix_millis();
    for asset_id in all_assets {
        let content_digest = digest_by_id
            .get(&asset_id)
            .cloned()
            .or_else(|| {
                state.imported_cards.get(&asset_id).map(|card| {
                    let bytes = serde_json::to_vec(card).unwrap_or_default();
                    blake3::hash(&bytes).to_hex().to_string()
                })
            })
            .unwrap_or_else(|| blake3::hash(asset_id.as_bytes()).to_hex().to_string());
        let rec = holmes_kernel::ExperienceTelemetry {
            asset_id,
            content_digest,
            case_id: state.case_id.clone(),
            attempt_id: attempt_id_str.clone(),
            intent_id: intent_id_str.clone(),
            model_route: model_route_str.clone(),
            target_features: target_features.clone(),
            mission_phase: "falsification_critic".into(),
            mounted_card_ids: mounted_cards.clone(),
            explicitly_cited_card_ids: cited_cards.clone(),
            coverage_delta: 0,
            unlocked_gap_count: 0,
            duplicate_probe_count: 0,
            token_cost: 0,
            elapsed_ms: 0,
            verified_signed_outcome: None,
            false_narrowed: true,
            pending_async: false,
            stage: "attempt_false_narrowed".into(),
            idempotency_key: None,
            recorded_at_ms: now,
        };
        let _ = telem_store.record_live(rec, false);
    }
}
