//! Deterministic & bounded-LLM verifier for `OperatorActionItem` submissions (`v4.6.7`).
//!
//! Runs both inside `GraphReactor` (when a mission is live) and directly from `holmes-server`
//! (when a Case is `Paused` or no mission is active), verifying operator deliveries without
//! risking raw secret leakage into `events.jsonl` and waking up blocked `Parked` intents on pass.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use holmes_kernel::{
    ActorRole, CapabilityContract, CapabilityFamily, CapabilityProofKind,
    CapabilityVerificationStage, CognitionNote, DomainFixture, NoteKind, OperatorActionItem,
    OperatorActionKind, OperatorActionVerifySpec, Primitive, TargetScope, normalize_web_origin_url,
    unix_millis,
};
use holmes_runtime::{HttpProbeRequest, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::graph::nodes::lead::record_system_reply;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, ToolChoicePolicy};

const OPACT_VERIFIER_ACTOR_ID: &str = "opact-verifier";

fn slugify_id_part(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "default".into()
    } else {
        trimmed
    }
}

fn substitute_fixture_placeholders(template: &str, fixtures: &BTreeMap<String, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in fixtures {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

fn target_scope_from_hint(hint: &str) -> TargetScope {
    if let Some(norm) = normalize_web_origin_url(hint) {
        TargetScope::ExactOrigin {
            origin: norm,
            path_prefix: None,
        }
    } else {
        TargetScope::LegacyTargetString {
            raw_target: hint.trim().to_string(),
        }
    }
}

fn make_verified_contract(
    family: CapabilityFamily,
    target_hint: &str,
    principal: Option<String>,
    proof_hash: &str,
    credential_epoch: u64,
    attributes: BTreeMap<String, String>,
) -> CapabilityContract {
    CapabilityContract {
        family,
        target_scope: target_scope_from_hint(target_hint),
        attributes,
        material_ref: None,
        verified: true,
        credential_epoch,
        expires_at_ms: None,
        layer: None,
        principal,
        verification_stage: Some(CapabilityVerificationStage::Verified),
        proof_kind: Some(CapabilityProofKind::IndependentVerifiedReplay),
        proof_artifacts: [proof_hash.to_string()].into(),
        bypass_proof: None,
        tactical_recipe: None,
        revoked_reason: None,
        created_by_actor: Some(ActorRole::Operator),
        created_at_revision: 0,
    }
}

fn mark_vault_role_verified(broker: &RuntimeBroker, role_name: &str) {
    let Ok(entries) = broker.ensure_vault_synced() else {
        return;
    };
    let Some(entry) = entries.into_iter().find(|v| {
        v.get("role")
            .or_else(|| v.get("name"))
            .and_then(Value::as_str)
            .is_some_and(|r| r.eq_ignore_ascii_case(role_name))
    }) else {
        return;
    };
    let mut updated = entry;
    if let Some(obj) = updated.as_object_mut() {
        obj.insert("status".into(), Value::String("active".into()));
        obj.insert("verified".into(), Value::Bool(true));
        obj.insert("verified_at_ms".into(), json!(unix_millis()));
    }
    let _ = broker.save_vault_auth_profile(ActorRole::Runtime, OPACT_VERIFIER_ACTOR_ID, &updated);
}

fn mint_auth_session_primitive(
    broker: &RuntimeBroker,
    role_name: &str,
    target_origin: &str,
    artifact_hash: &str,
    summary: &str,
    credential_epoch: u64,
) -> Option<String> {
    let prim_id = format!("prim-auth-{}", slugify_id_part(role_name));
    let target = normalize_web_origin_url(target_origin)
        .unwrap_or_else(|| target_origin.trim().to_string());
    let prim = Primitive {
        id: prim_id.clone(),
        kind: "auth_session".into(),
        target: target.clone(),
        summary: summary.to_string(),
        conditions: Vec::new(),
        reusable_tool_id: None,
        artifact_hashes: [artifact_hash.to_string()].into(),
        verified: true,
        invalidated: false,
        invalidated_reason: None,
        recorded_at_revision: 0,
    };
    broker
        .store()
        .record_primitive(ActorRole::Runtime, OPACT_VERIFIER_ACTOR_ID, prim)
        .ok()?;
    let mut attrs = BTreeMap::new();
    attrs.insert("role".into(), role_name.to_string());
    let contract = make_verified_contract(
        CapabilityFamily::AuthSession,
        &target,
        Some(role_name.to_string()),
        artifact_hash,
        credential_epoch,
        attrs,
    );
    let _ = broker.store().bind_capability_contract(
        ActorRole::Runtime,
        OPACT_VERIFIER_ACTOR_ID,
        &prim_id,
        contract,
    );
    Some(prim_id)
}

async fn run_live_http_check(
    broker: &RuntimeBroker,
    method: &str,
    url: &str,
    auth_profile: Option<&str>,
    expected_status_in: &[u16],
    must_contain: Option<&str>,
    must_not_contain: Option<&str>,
) -> std::result::Result<(bool, String, Option<String>), String> {
    let state = broker.store().read_arc().map_err(|e| e.to_string())?;
    let mut headers = BTreeMap::new();
    if let Some(profile) = auth_profile
        && !profile.trim().is_empty()
    {
        broker
            .resolve_auth_profile_headers_for_url(profile, url, &state, &mut headers)
            .map_err(|e| format!("failed to resolve Vault profile '{profile}': {e}"))?;
    }
    let resp = broker
        .http_request(
            ActorRole::Verifier,
            OPACT_VERIFIER_ACTOR_ID,
            HttpProbeRequest {
                method: method.to_ascii_uppercase(),
                url: url.to_string(),
                headers,
                body: None,
                timeout_secs: Some(20),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: auth_profile.map(ToOwned::to_owned),
                suppress_ambient_headers: BTreeSet::new(),
            },
        )
        .await
        .map_err(|e| format!("HTTP verification probe failed: {e}"))?;

    let status_ok = if expected_status_in.is_empty() {
        (200..300).contains(&resp.status)
    } else {
        expected_status_in.contains(&resp.status)
    };
    let preview_lc = resp.body_preview.to_ascii_lowercase();
    let contain_ok = must_contain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none_or(|needle| preview_lc.contains(&needle.to_ascii_lowercase()));
    let not_contain_ok = must_not_contain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none_or(|needle| !preview_lc.contains(&needle.to_ascii_lowercase()));

    let passed = status_ok && contain_ok && not_contain_ok;
    let snippet: String = resp
        .body_preview
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(180)
        .collect();
    let detail = if passed {
        format!(
            "{} {} -> HTTP {} ({} B, role={})",
            method.to_ascii_uppercase(),
            url,
            resp.status,
            resp.body_len,
            auth_profile.unwrap_or("none")
        )
    } else {
        let mut reasons = Vec::new();
        if !status_ok {
            reasons.push(format!("HTTP {} outside expected {:?}", resp.status, expected_status_in));
        }
        if !contain_ok {
            reasons.push(format!(
                "missing expected substring '{}'",
                must_contain.unwrap_or_default()
            ));
        }
        if !not_contain_ok {
            reasons.push(format!(
                "matched forbidden failure marker '{}'",
                must_not_contain.unwrap_or_default()
            ));
        }
        format!(
            "{} {} failed ({}) — snippet: {}",
            method.to_ascii_uppercase(),
            url,
            reasons.join("; "),
            snippet
        )
    };
    Ok((passed, detail, Some(resp.artifact_hash)))
}

struct VerifyEvalResult {
    passed: bool,
    summary: String,
    artifact_hashes: BTreeSet<String>,
    produced_primitive_ids: BTreeSet<String>,
}

async fn evaluate_verify_spec(
    broker: &RuntimeBroker,
    provider: Option<(Arc<dyn LlmProvider>, String)>,
    item: &OperatorActionItem,
) -> VerifyEvalResult {
    let store = broker.store();
    let state = match store.read_arc() {
        Ok(s) => s,
        Err(e) => {
            return VerifyEvalResult {
                passed: false,
                summary: format!("Failed to read case state: {e}"),
                artifact_hashes: BTreeSet::new(),
                produced_primitive_ids: BTreeSet::new(),
            };
        }
    };
    let submission = item.submission.as_ref();

    match &item.verify_spec {
        OperatorActionVerifySpec::GrantImmediate => {
            if submission.is_none() {
                return VerifyEvalResult {
                    passed: false,
                    summary: "Explicit grant requires operator confirmation before verification."
                        .into(),
                    artifact_hashes: BTreeSet::new(),
                    produced_primitive_ids: BTreeSet::new(),
                };
            }
            let (grant_key, cap_name, scope_hint, max_uses) = match &item.kind {
                OperatorActionKind::ExplicitGrant {
                    grant_key,
                    capability_name,
                    target_scope_hint,
                    max_uses,
                    ..
                } => (
                    grant_key.clone(),
                    capability_name.clone(),
                    target_scope_hint.clone(),
                    *max_uses,
                ),
                _ => (
                    item.id.clone(),
                    "operator_explicit_grant".into(),
                    "*".into(),
                    None,
                ),
            };
            let payload = json!({
                "action_id": item.id,
                "grant_key": grant_key,
                "capability_name": cap_name,
                "target_scope_hint": scope_hint,
                "max_uses": max_uses,
                "operator_note": submission.and_then(|s| s.operator_note.clone()),
                "verified_at_ms": unix_millis(),
            });
            let mut artifacts = BTreeSet::new();
            let mut prims = BTreeSet::new();
            if let Ok(meta) = store.store_artifact(
                ActorRole::Runtime,
                OPACT_VERIFIER_ACTOR_ID,
                "application/json",
                &format!("opact-grant-{}.json", item.id),
                serde_json::to_vec_pretty(&payload)
                    .unwrap_or_default()
                    .as_slice(),
            ) {
                artifacts.insert(meta.hash.clone());
                let prim_id = format!("prim-opgrant-{}", slugify_id_part(&grant_key));
                let prim = Primitive {
                    id: prim_id.clone(),
                    kind: cap_name.clone(),
                    target: scope_hint.clone(),
                    summary: format!(
                        "Operator explicit grant '{}' ({}) confirmed",
                        grant_key, item.title
                    ),
                    conditions: Vec::new(),
                    reusable_tool_id: None,
                    artifact_hashes: [meta.hash.clone()].into(),
                    verified: true,
                    invalidated: false,
                    invalidated_reason: None,
                    recorded_at_revision: 0,
                };
                if store
                    .record_primitive(ActorRole::Runtime, OPACT_VERIFIER_ACTOR_ID, prim)
                    .is_ok()
                {
                    let mut attrs = BTreeMap::new();
                    attrs.insert("grant_key".into(), grant_key.clone());
                    if let Some(m) = max_uses {
                        attrs.insert("max_uses".into(), m.to_string());
                    }
                    let contract = make_verified_contract(
                        CapabilityFamily::Custom(cap_name.clone()),
                        &scope_hint,
                        None,
                        &meta.hash,
                        state.credential_epoch,
                        attrs,
                    );
                    let _ = store.bind_capability_contract(
                        ActorRole::Runtime,
                        OPACT_VERIFIER_ACTOR_ID,
                        &prim_id,
                        contract,
                    );
                    prims.insert(prim_id);
                }
            }
            VerifyEvalResult {
                passed: true,
                summary: format!(
                    "Explicit operator grant '{grant_key}' verified; minted capability `{cap_name}`."
                ),
                artifact_hashes: artifacts,
                produced_primitive_ids: prims,
            }
        }

        OperatorActionVerifySpec::ContextAcceptedImmediate => {
            let has_delivery = submission.is_some_and(|s| {
                s.context_answer
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty())
                    || s.saved_workspace_path
                        .as_deref()
                        .is_some_and(|p| !p.trim().is_empty())
                    || s.operator_note
                        .as_deref()
                        .is_some_and(|n| !n.trim().is_empty())
            });
            if !has_delivery {
                return VerifyEvalResult {
                    passed: false,
                    summary: "Context/file delivery is empty; please provide an answer or upload a file."
                        .into(),
                    artifact_hashes: BTreeSet::new(),
                    produced_primitive_ids: BTreeSet::new(),
                };
            }
            let sub = submission.unwrap();
            let target = match &item.kind {
                OperatorActionKind::ContextOrFileDelivery { target, .. } => Some(target.clone()),
                _ => None,
            };
            let mut summary_parts = Vec::new();
            if let Some(ref p) = sub.saved_workspace_path {
                summary_parts.push(format!("saved workspace file `{p}`"));
            }
            if let Some(ref ans) = sub.context_answer {
                summary_parts.push(format!("operator answer: {}", ans.trim()));
            }
            if let Some(ref note) = sub.operator_note {
                summary_parts.push(format!("note: {}", note.trim()));
            }
            let note_body = format!("[Operator Action {}] {}", item.id, summary_parts.join(" | "));
            let mut artifacts = BTreeSet::new();
            if let Ok(meta) = store.store_artifact(
                ActorRole::Runtime,
                OPACT_VERIFIER_ACTOR_ID,
                "text/plain",
                &format!("opact-context-{}.txt", item.id),
                note_body.as_bytes(),
            ) {
                artifacts.insert(meta.hash);
            }
            let note = CognitionNote {
                id: format!("hint-opact-{}", &Uuid::new_v4().simple().to_string()[..10]),
                kind: NoteKind::OperatorHint,
                target,
                content: note_body.clone(),
                artifact_hashes: artifacts.clone(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            };
            let _ = store.record_note(ActorRole::Operator, "operator", note);
            VerifyEvalResult {
                passed: true,
                summary: format!("Operator context/file delivery accepted ({})", summary_parts.join("; ")),
                artifact_hashes: artifacts,
                produced_primitive_ids: BTreeSet::new(),
            }
        }

        OperatorActionVerifySpec::ScopeContainsTargets => {
            let expected_keys: Vec<String> = match &item.kind {
                OperatorActionKind::ScopeExpansion {
                    proposed_targets, ..
                } => proposed_targets
                    .iter()
                    .map(|t| t.canonical_key().to_ascii_lowercase())
                    .collect(),
                _ => submission
                    .map(|s| {
                        s.approved_target_keys
                            .iter()
                            .map(|k| k.to_ascii_lowercase())
                            .collect()
                    })
                    .unwrap_or_default(),
            };
            let state_keys: BTreeSet<String> = state
                .targets
                .values()
                .map(|t| t.canonical_key().to_ascii_lowercase())
                .collect();
            let approved_keys = submission
                .map(|s| s.approved_target_keys.clone())
                .unwrap_or_default();
            let matched: Vec<String> = if !approved_keys.is_empty() {
                approved_keys
                    .iter()
                    .filter(|k| state_keys.contains(&k.to_ascii_lowercase()))
                    .cloned()
                    .collect()
            } else {
                expected_keys
                    .iter()
                    .filter(|k| state_keys.contains(*k))
                    .cloned()
                    .collect()
            };
            let mut artifacts = BTreeSet::new();
            let report = json!({
                "action_id": item.id,
                "matched_targets": matched,
                "upgraded_to_greybox": submission.is_some_and(|s| s.upgraded_to_greybox),
                "domain_profile": format!("{:?}", state.domain_profile()),
            });
            if let Ok(meta) = store.store_artifact(
                ActorRole::Runtime,
                OPACT_VERIFIER_ACTOR_ID,
                "application/json",
                &format!("opact-scope-{}.json", item.id),
                serde_json::to_vec_pretty(&report)
                    .unwrap_or_default()
                    .as_slice(),
            ) {
                artifacts.insert(meta.hash);
            }
            if matched.is_empty() {
                VerifyEvalResult {
                    passed: false,
                    summary: "No approved expansion targets are present in Case scope yet.".into(),
                    artifact_hashes: artifacts,
                    produced_primitive_ids: BTreeSet::new(),
                }
            } else {
                let greybox_tag = if submission.is_some_and(|s| s.upgraded_to_greybox) {
                    " (whitebox->greybox intents upgraded to HttpCore)"
                } else {
                    ""
                };
                VerifyEvalResult {
                    passed: true,
                    summary: format!(
                        "Verified {} approved target(s) in Case scope: {}{}",
                        matched.len(),
                        matched.join(", "),
                        greybox_tag
                    ),
                    artifact_hashes: artifacts,
                    produced_primitive_ids: BTreeSet::new(),
                }
            }
        }

        OperatorActionVerifySpec::VaultRoleActive {
            role_name,
            target_origin,
            check_url,
            expected_status_in,
            must_not_contain,
        } => {
            let effective_role = submission
                .and_then(|s| s.slim_profile_name.as_deref().or(s.vault_profile_name.as_deref()))
                .filter(|r| !r.trim().is_empty())
                .unwrap_or(role_name.as_str());
            let entries = broker.ensure_vault_synced().unwrap_or_default();
            let vault_entry = entries.iter().find(|v| {
                v.get("role")
                    .or_else(|| v.get("name"))
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.eq_ignore_ascii_case(effective_role))
            });
            if vault_entry.is_none() {
                return VerifyEvalResult {
                    passed: false,
                    summary: format!(
                        "Vault role '{effective_role}' is missing from workspace/auth_profiles.json."
                    ),
                    artifact_hashes: BTreeSet::new(),
                    produced_primitive_ids: BTreeSet::new(),
                };
            }
            let mut artifacts = BTreeSet::new();
            let mut prims = BTreeSet::new();
            if let Some(url) = check_url {
                match run_live_http_check(
                    broker,
                    "GET",
                    url,
                    Some(effective_role),
                    expected_status_in,
                    None,
                    must_not_contain.as_deref(),
                )
                .await
                {
                    Ok((true, detail, art_opt)) => {
                        let art_hash = art_opt.unwrap_or_else(|| {
                            store
                                .store_artifact(
                                    ActorRole::Runtime,
                                    OPACT_VERIFIER_ACTOR_ID,
                                    "text/plain",
                                    &format!("opact-vault-{}.txt", item.id),
                                    detail.as_bytes(),
                                )
                                .map(|m| m.hash)
                                .unwrap_or_default()
                        });
                        if !art_hash.is_empty() {
                            artifacts.insert(art_hash.clone());
                            if let Some(pid) = mint_auth_session_primitive(
                                broker,
                                role_name,
                                target_origin,
                                &art_hash,
                                &format!("Verified operator credential role `{effective_role}`: {detail}"),
                                state.credential_epoch,
                            ) {
                                prims.insert(pid);
                            }
                        }
                        mark_vault_role_verified(broker, effective_role);
                        if !effective_role.eq_ignore_ascii_case(role_name) {
                            mark_vault_role_verified(broker, role_name);
                        }
                        VerifyEvalResult {
                            passed: true,
                            summary: format!("Vault role `{effective_role}` verified live: {detail}"),
                            artifact_hashes: artifacts,
                            produced_primitive_ids: prims,
                        }
                    }
                    Ok((false, detail, art_opt)) => {
                        if let Some(h) = art_opt {
                            artifacts.insert(h);
                        }
                        VerifyEvalResult {
                            passed: false,
                            summary: format!(
                                "Vault role `{effective_role}` check failed: {detail}"
                            ),
                            artifact_hashes: artifacts,
                            produced_primitive_ids: BTreeSet::new(),
                        }
                    }
                    Err(err) => VerifyEvalResult {
                        passed: false,
                        summary: format!("Vault role `{effective_role}` probe error: {err}"),
                        artifact_hashes: artifacts,
                        produced_primitive_ids: BTreeSet::new(),
                    },
                }
            } else {
                let fp = vault_entry
                    .and_then(Value::as_object)
                    .map(holmes_runtime::compute_vault_entry_secret_fingerprint)
                    .unwrap_or_default();
                let audit = format!(
                    "Vault role '{effective_role}' present for origin '{target_origin}' (fp={})",
                    &fp.chars().take(12).collect::<String>()
                );
                if let Ok(meta) = store.store_artifact(
                    ActorRole::Runtime,
                    OPACT_VERIFIER_ACTOR_ID,
                    "text/plain",
                    &format!("opact-vault-{}.txt", item.id),
                    audit.as_bytes(),
                ) {
                    artifacts.insert(meta.hash.clone());
                    if let Some(pid) = mint_auth_session_primitive(
                        broker,
                        role_name,
                        target_origin,
                        &meta.hash,
                        &audit,
                        state.credential_epoch,
                    ) {
                        prims.insert(pid);
                    }
                }
                mark_vault_role_verified(broker, effective_role);
                VerifyEvalResult {
                    passed: true,
                    summary: audit,
                    artifact_hashes: artifacts,
                    produced_primitive_ids: prims,
                }
            }
        }

        OperatorActionVerifySpec::BrowserSlotSyncAndCheck {
            slot_name,
            role_name,
            target_origin,
            check_url,
        } => {
            // If the live native CDP browser slot is open, capture its cookies into Vault first.
            if let Some(slot) = broker.browser_manager().get_slot(slot_name).await {
                if let Ok(cookies) = slot.get_cookies().await
                    && !cookies.is_empty()
                {
                    let target_host = url::Url::parse(target_origin)
                        .ok()
                        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                        .unwrap_or_default();
                    let pairs: Vec<String> = cookies
                        .iter()
                        .filter_map(|c| {
                            let name = c.get("name").and_then(Value::as_str)?.trim();
                            let val = c.get("value").and_then(Value::as_str)?;
                            if name.is_empty() {
                                return None;
                            }
                            if !target_host.is_empty()
                                && let Some(dom) = c.get("domain").and_then(Value::as_str)
                            {
                                let d = dom.trim().trim_start_matches('.').to_ascii_lowercase();
                                if !d.is_empty()
                                    && target_host != d
                                    && !target_host.ends_with(&format!(".{d}"))
                                {
                                    return None;
                                }
                            }
                            Some(format!("{name}={val}"))
                        })
                        .collect();
                    if !pairs.is_empty() {
                        let cookie_header = pairs.join("; ");
                        let entry = json!({
                            "role": role_name,
                            "header_name": "Cookie",
                            "header_value": cookie_header,
                            "allowed_origins": [normalize_web_origin_url(target_origin).unwrap_or_else(|| target_origin.clone())],
                            "status": "active",
                            "notes": format!("Synced from browser slot '{slot_name}' via Operator Action {}", item.id),
                        });
                        let _ = broker.save_vault_auth_profile(
                            ActorRole::Runtime,
                            OPACT_VERIFIER_ACTOR_ID,
                            &entry,
                        );
                    }
                }
            }
            let effective_role = submission
                .and_then(|s| s.vault_profile_name.as_deref())
                .filter(|r| !r.trim().is_empty())
                .unwrap_or(role_name.as_str());
            let entries = broker.ensure_vault_synced().unwrap_or_default();
            let has_role = entries.iter().any(|v| {
                v.get("role")
                    .or_else(|| v.get("name"))
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.eq_ignore_ascii_case(effective_role))
            });
            if !has_role {
                return VerifyEvalResult {
                    passed: false,
                    summary: format!(
                        "No captured session found in browser slot '{slot_name}' or Vault role '{effective_role}'. Complete the challenge or paste a fresh Cookie."
                    ),
                    artifact_hashes: BTreeSet::new(),
                    produced_primitive_ids: BTreeSet::new(),
                };
            }
            let mut artifacts = BTreeSet::new();
            let mut prims = BTreeSet::new();
            if let Some(url) = check_url {
                match run_live_http_check(
                    broker,
                    "GET",
                    url,
                    Some(effective_role),
                    &[],
                    None,
                    None,
                )
                .await
                {
                    Ok((true, detail, art_opt)) => {
                        let art_hash = art_opt.unwrap_or_else(|| {
                            store
                                .store_artifact(
                                    ActorRole::Runtime,
                                    OPACT_VERIFIER_ACTOR_ID,
                                    "text/plain",
                                    &format!("opact-browser-{}.txt", item.id),
                                    detail.as_bytes(),
                                )
                                .map(|m| m.hash)
                                .unwrap_or_default()
                        });
                        if !art_hash.is_empty() {
                            artifacts.insert(art_hash.clone());
                            if let Some(pid) = mint_auth_session_primitive(
                                broker,
                                effective_role,
                                target_origin,
                                &art_hash,
                                &format!("Browser challenge cleared & synced (`{effective_role}`): {detail}"),
                                state.credential_epoch,
                            ) {
                                prims.insert(pid);
                            }
                        }
                        mark_vault_role_verified(broker, effective_role);
                        VerifyEvalResult {
                            passed: true,
                            summary: format!("Browser slot '{slot_name}' synced and verified: {detail}"),
                            artifact_hashes: artifacts,
                            produced_primitive_ids: prims,
                        }
                    }
                    Ok((false, detail, art_opt)) => {
                        if let Some(h) = art_opt {
                            artifacts.insert(h);
                        }
                        VerifyEvalResult {
                            passed: false,
                            summary: format!("Post-challenge verification failed: {detail}"),
                            artifact_hashes: artifacts,
                            produced_primitive_ids: BTreeSet::new(),
                        }
                    }
                    Err(err) => VerifyEvalResult {
                        passed: false,
                        summary: format!("Post-challenge probe error: {err}"),
                        artifact_hashes: artifacts,
                        produced_primitive_ids: BTreeSet::new(),
                    },
                }
            } else {
                let audit = format!(
                    "Browser slot '{slot_name}' session synced to Vault role '{effective_role}' for '{target_origin}'"
                );
                if let Ok(meta) = store.store_artifact(
                    ActorRole::Runtime,
                    OPACT_VERIFIER_ACTOR_ID,
                    "text/plain",
                    &format!("opact-browser-{}.txt", item.id),
                    audit.as_bytes(),
                ) {
                    artifacts.insert(meta.hash.clone());
                    if let Some(pid) = mint_auth_session_primitive(
                        broker,
                        effective_role,
                        target_origin,
                        &meta.hash,
                        &audit,
                        state.credential_epoch,
                    ) {
                        prims.insert(pid);
                    }
                }
                mark_vault_role_verified(broker, effective_role);
                VerifyEvalResult {
                    passed: true,
                    summary: audit,
                    artifact_hashes: artifacts,
                    produced_primitive_ids: prims,
                }
            }
        }

        OperatorActionVerifySpec::HttpProbe {
            method,
            url,
            auth_profile,
            expected_status_in,
            must_contain,
            must_not_contain,
        } => {
            let empty_fixtures = BTreeMap::new();
            let fixtures_map = submission
                .map(|s| &s.fixture_values)
                .unwrap_or(&empty_fixtures);
            let resolved_url = substitute_fixture_placeholders(url, fixtures_map);
            let effective_profile = auth_profile
                .as_deref()
                .or_else(|| submission.and_then(|s| s.vault_profile_name.as_deref()));

            let mut artifacts = BTreeSet::new();
            match run_live_http_check(
                broker,
                method,
                &resolved_url,
                effective_profile,
                expected_status_in,
                must_contain.as_deref(),
                must_not_contain.as_deref(),
            )
            .await
            {
                Ok((passed, detail, art_opt)) => {
                    if let Some(h) = art_opt {
                        artifacts.insert(h);
                    }
                    if passed && !fixtures_map.is_empty() {
                        let owner_role = match &item.kind {
                            OperatorActionKind::DataOrEnvPrep { owner_role, .. } => {
                                owner_role.clone().unwrap_or_else(|| "operator".into())
                            }
                            _ => effective_profile.unwrap_or("operator").to_string(),
                        };
                        let dom_fixtures: Vec<DomainFixture> = fixtures_map
                            .iter()
                            .map(|(k, v)| DomainFixture {
                                entity_type: k.clone(),
                                id_value: v.clone(),
                                owner_role: owner_role.clone(),
                                created_by_holmes: false,
                                verified: true,
                                tombstoned: false,
                                credential_epoch: state.credential_epoch,
                            })
                            .collect();
                        let _ = store.update_domain_fixtures(
                            ActorRole::Runtime,
                            OPACT_VERIFIER_ACTOR_ID,
                            dom_fixtures,
                            BTreeSet::new(),
                        );
                    }
                    VerifyEvalResult {
                        passed,
                        summary: detail,
                        artifact_hashes: artifacts,
                        produced_primitive_ids: BTreeSet::new(),
                    }
                }
                Err(err) => VerifyEvalResult {
                    passed: false,
                    summary: err,
                    artifact_hashes: artifacts,
                    produced_primitive_ids: BTreeSet::new(),
                },
            }
        }

        OperatorActionVerifySpec::AgentVerify { instructions, .. } => {
            if let Some(sub) = submission
                && !sub.fixture_values.is_empty()
            {
                let owner_role = match &item.kind {
                    OperatorActionKind::DataOrEnvPrep { owner_role, .. } => {
                        owner_role.clone().unwrap_or_else(|| "operator".into())
                    }
                    _ => "operator".into(),
                };
                let dom_fixtures: Vec<DomainFixture> = sub
                    .fixture_values
                    .iter()
                    .map(|(k, v)| DomainFixture {
                        entity_type: k.clone(),
                        id_value: v.clone(),
                        owner_role: owner_role.clone(),
                        created_by_holmes: false,
                        verified: true,
                        tombstoned: false,
                        credential_epoch: state.credential_epoch,
                    })
                    .collect();
                let _ = store.update_domain_fixtures(
                    ActorRole::Runtime,
                    OPACT_VERIFIER_ACTOR_ID,
                    dom_fixtures,
                    BTreeSet::new(),
                );
            }
            if let Some((llm, model)) = provider {
                let prompt = format!(
                    "Verify whether the operator submission satisfies the prerequisite.\n\
                     Action: {} ({})\n\
                     Verify instructions: {}\n\
                     Submission summary: {}\n\
                     Respond ONLY with JSON: {{\"passed\": true|false, \"summary\": \"concise 1-sentence result\"}}",
                    item.title,
                    item.kind.kind_slug(),
                    instructions,
                    serde_json::to_string(&item.submission).unwrap_or_else(|_| "null".into()),
                );
                let req = ChatRequest {
                    model,
                    system: "You are Holmes Operator Action Verifier. Output strict JSON only."
                        .into(),
                    messages: vec![LlmMessage::User { content: prompt }],
                    tools: Vec::new(),
                    tool_choice: ToolChoicePolicy::Auto,
                    temperature: Some(0.0),
                    max_tokens: Some(256),
                };
                if let Ok(resp) = llm.complete(req).await {
                    let raw = resp.text.trim();
                    let json_slice = raw
                        .find('{')
                        .and_then(|s| raw.rfind('}').map(|e| &raw[s..=e]))
                        .unwrap_or(raw);
                    if let Ok(parsed) = serde_json::from_str::<Value>(json_slice)
                        && let Some(passed) = parsed.get("passed").and_then(Value::as_bool)
                    {
                        let summary = parsed
                            .get("summary")
                            .and_then(Value::as_str)
                            .unwrap_or("Agent verification completed")
                            .to_string();
                        return VerifyEvalResult {
                            passed,
                            summary,
                            artifact_hashes: BTreeSet::new(),
                            produced_primitive_ids: BTreeSet::new(),
                        };
                    }
                }
            }
            let has_any = submission.is_some();
            VerifyEvalResult {
                passed: has_any,
                summary: if has_any {
                    format!(
                        "Operator delivery recorded for '{}' (fixtures/context persisted).",
                        item.title
                    )
                } else {
                    "No operator submission payload found.".into()
                },
                artifact_hashes: BTreeSet::new(),
                produced_primitive_ids: BTreeSet::new(),
            }
        }
    }
}

/// Run a single verification pass for `action_id` and persist `OperatorActionVerifyResult`,
/// a 1-line `ChatRole::System` receipt, and a `RuntimeEvent::CaseUpdated` broadcast.
pub async fn verify_operator_action_once(
    broker: &RuntimeBroker,
    provider: Option<(Arc<dyn LlmProvider>, String)>,
    action_id: &str,
) -> crate::Result<bool> {
    let store = broker.store();
    let item = {
        let st = store.read_arc()?;
        st.operator_actions.get(action_id).cloned().ok_or_else(|| {
            crate::AgentError::Tool(format!("unknown operator action '{action_id}'"))
        })?
    };

    let st_start = store.start_operator_action_verify(
        ActorRole::Runtime,
        OPACT_VERIFIER_ACTOR_ID,
        action_id,
        unix_millis(),
    )?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: st_start.case_id.clone(),
        revision: st_start.revision,
    });

    let eval = evaluate_verify_spec(broker, provider, &item).await;
    let st_done = store.record_operator_action_verify_result(
        ActorRole::Runtime,
        OPACT_VERIFIER_ACTOR_ID,
        action_id,
        eval.passed,
        eval.summary.clone(),
        eval.artifact_hashes,
        eval.produced_primitive_ids,
        unix_millis(),
    )?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: st_done.case_id.clone(),
        revision: st_done.revision,
    });

    let unparked_count = st_done
        .operator_actions
        .get(action_id)
        .map(|i| i.unparked_intent_ids.len())
        .unwrap_or(0);
    let receipt = if eval.passed {
        if unparked_count > 0 {
            format!(
                "✓ **[人工协助已验证通过]** `{}` — {}（已自动唤醒 {} 条受阻意图）",
                item.title, eval.summary, unparked_count
            )
        } else {
            format!("✓ **[人工协助已验证通过]** `{}` — {}", item.title, eval.summary)
        }
    } else {
        format!(
            "✗ **[人工协助验证未通过 · 待重试]** `{}` — {}",
            item.title, eval.summary
        )
    };
    record_system_reply(broker, receipt);

    Ok(eval.passed)
}
