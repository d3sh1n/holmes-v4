//! Operator Action Inbox cognition tools (`v4.6.7`):
//! - `upsert_operator_action`: declare or update a verifiable human-in-the-loop prerequisite
//!   (multi-role credentials, test data/fixtures, explicit write/billable grants, scope &
//!   whitebox->greybox expansion, manual MFA/CAPTCHA challenges, or architecture context/files).
//! - `close_operator_action`: mark an obsolete/superseded card `Obsolete` (`Lead`/`Strategist`)
//!   or `Declined` (`Operator` only).

use std::collections::BTreeSet;

use holmes_kernel::{
    ActorRole, OperatorActionItem, OperatorActionKind, OperatorActionPriority,
    OperatorActionStatus, OperatorActionVerifySpec, canonical_operator_action_id,
    canonicalize_operator_action_dedup_key,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};

use crate::tools::{ToolContext, ToolExecutor};

fn parse_string_set(args: &Value, key: &str) -> BTreeSet<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_string_vec(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn parse_priority(args: &Value) -> OperatorActionPriority {
    match args
        .get("priority")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("high")
        .to_ascii_lowercase()
        .as_str()
    {
        "critical" | "p0" => OperatorActionPriority::Critical,
        "medium" | "p2" => OperatorActionPriority::Medium,
        _ => OperatorActionPriority::High,
    }
}

fn default_verify_spec_for_kind(kind: &OperatorActionKind) -> OperatorActionVerifySpec {
    match kind {
        OperatorActionKind::CredentialDelivery {
            role_name,
            target_origin,
            ..
        } => OperatorActionVerifySpec::VaultRoleActive {
            role_name: role_name.clone(),
            target_origin: target_origin.clone(),
            check_url: None,
            expected_status_in: Vec::new(),
            must_not_contain: None,
        },
        OperatorActionKind::ExplicitGrant { .. } => OperatorActionVerifySpec::GrantImmediate,
        OperatorActionKind::ScopeExpansion { .. } => OperatorActionVerifySpec::ScopeContainsTargets,
        OperatorActionKind::ContextOrFileDelivery { .. } => {
            OperatorActionVerifySpec::ContextAcceptedImmediate
        }
        OperatorActionKind::ManualChallenge {
            target_origin,
            browser_slot_hint,
            ..
        } => OperatorActionVerifySpec::BrowserSlotSyncAndCheck {
            slot_name: browser_slot_hint
                .clone()
                .unwrap_or_else(|| "default".into()),
            role_name: "browser_a".into(),
            target_origin: target_origin.clone(),
            check_url: None,
        },
        OperatorActionKind::DataOrEnvPrep {
            target_origin,
            expected_object_kind,
            ..
        } => OperatorActionVerifySpec::AgentVerify {
            instructions: format!(
                "Verify that the operator prepared `{expected_object_kind}` on `{target_origin}` and supplied usable fixture identifiers."
            ),
            max_turns: 2,
        },
    }
}

fn worker_intent_has_blocker_execution_evidence(
    state: &holmes_kernel::CaseState,
    intent_id: &str,
) -> Option<String> {
    state
        .executions
        .values()
        .rev()
        .find(|ex| {
            ex.intent_id.as_deref() == Some(intent_id)
                && (ex.error.is_some()
                    || ex.endpoint.as_ref().is_some_and(|ep| {
                        ep.status
                            .is_some_and(|s| matches!(s, 401 | 403 | 407 | 429 | 451))
                    }))
        })
        .and_then(|ex| ex.artifact_hashes.iter().next().cloned())
}

fn copy_alias_if_missing(
    obj: &mut serde_json::Map<String, Value>,
    canonical: &str,
    aliases: &[&str],
) {
    let missing_or_empty = match obj.get(canonical) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.trim().is_empty(),
        _ => false,
    };
    if !missing_or_empty {
        return;
    }
    for alias in aliases {
        if let Some(val) = obj.get(*alias).cloned() {
            let valid = match &val {
                Value::Null => false,
                Value::String(s) => !s.trim().is_empty(),
                _ => true,
            };
            if valid {
                obj.insert(canonical.to_string(), val);
                return;
            }
        }
    }
}

fn normalize_operator_action_kind_json(val: &mut Value, blocking_scope: Option<&str>) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    copy_alias_if_missing(obj, "kind", &["type", "action_kind"]);
    let raw_slug = obj
        .get("kind")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let kind_slug = match raw_slug.as_str() {
        "provide_credential" | "credential" | "credentials" | "auth_credential"
        | "login_session" => "credential_delivery".to_string(),
        "prepare_data" | "fixture_prep" | "env_prep" | "test_data" => {
            "data_or_env_prep".to_string()
        }
        "grant" | "permission_grant" | "write_grant" | "billable_grant" => {
            "explicit_grant".to_string()
        }
        "expand_scope" | "add_target" | "greybox_upgrade" => "scope_expansion".to_string(),
        "captcha" | "mfa" | "challenge" | "manual_login" => "manual_challenge".to_string(),
        "context_or_artifact_request" | "provide_context" | "architecture_context"
        | "file_delivery" => "context_or_file_delivery".to_string(),
        _ => raw_slug,
    };
    if !kind_slug.is_empty() {
        obj.insert("kind".into(), Value::String(kind_slug.clone()));
    }
    copy_alias_if_missing(obj, "role_name", &["role", "profile_name", "auth_profile"]);
    if kind_slug != "context_or_file_delivery" {
        copy_alias_if_missing(
            obj,
            "target_origin",
            &["origin", "url", "base_url", "target_url", "target"],
        );
    } else {
        copy_alias_if_missing(obj, "target", &["target_origin", "origin", "repo"]);
    }
    copy_alias_if_missing(
        obj,
        "target_scope_hint",
        &["scope_summary", "target_scope", "scope"],
    );
    copy_alias_if_missing(
        obj,
        "question_or_file_spec",
        &["question", "file_spec", "requested_items", "spec"],
    );
    copy_alias_if_missing(obj, "browser_slot_hint", &["browser_slot", "slot", "slot_name"]);
    if let Some(scope) = blocking_scope.map(str::trim).filter(|s| !s.is_empty()) {
        match kind_slug.as_str() {
            "context_or_file_delivery" => {
                if obj
                    .get("target")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.trim().is_empty())
                {
                    obj.insert("target".into(), Value::String(scope.to_string()));
                }
            }
            "explicit_grant" => {
                if obj
                    .get("target_scope_hint")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.trim().is_empty())
                {
                    obj.insert("target_scope_hint".into(), Value::String(scope.to_string()));
                }
            }
            "credential_delivery" | "data_or_env_prep" | "manual_challenge" => {
                if (scope.starts_with("http://") || scope.starts_with("https://"))
                    && obj
                        .get("target_origin")
                        .and_then(Value::as_str)
                        .is_none_or(|s| s.trim().is_empty())
                {
                    obj.insert("target_origin".into(), Value::String(scope.to_string()));
                }
            }
            _ => {}
        }
    }
}

fn normalize_operator_action_verify_spec_json(val: &mut Value, kind: &OperatorActionKind) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    copy_alias_if_missing(obj, "mode", &["kind", "verify_mode", "type"]);
    let raw_mode = obj
        .get("mode")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mode_slug = match raw_mode.as_str() {
        "vault_role_probe" | "vault_probe" | "vault_role" | "credential_active" => {
            "vault_role_active".to_string()
        }
        "browser_slot_check" | "browser_slot" | "slot_sync" => {
            "browser_slot_sync_and_check".to_string()
        }
        "scope_check" | "targets_in_scope" => "scope_contains_targets".to_string(),
        "manual_confirm" => {
            if matches!(kind, OperatorActionKind::ContextOrFileDelivery { .. }) {
                "context_accepted_immediate".to_string()
            } else {
                "grant_immediate".to_string()
            }
        }
        "probe" | "url_probe" => "http_probe".to_string(),
        _ => raw_mode,
    };
    if !mode_slug.is_empty() {
        obj.insert("mode".into(), Value::String(mode_slug.clone()));
    }
    copy_alias_if_missing(obj, "role_name", &["role", "profile_name", "auth_profile"]);
    copy_alias_if_missing(obj, "slot_name", &["slot", "browser_slot", "browser_slot_hint"]);
    if mode_slug == "http_probe" {
        copy_alias_if_missing(obj, "url", &["probe_url", "check_url", "verify_url"]);
    } else {
        copy_alias_if_missing(obj, "check_url", &["probe_url", "verify_url"]);
        copy_alias_if_missing(
            obj,
            "target_origin",
            &["origin", "base_url", "target_url", "target"],
        );
    }
    // Backfill shared identity fields from the already-validated `kind` when omitted on `verify_spec`.
    match kind {
        OperatorActionKind::CredentialDelivery {
            role_name,
            target_origin,
            browser_slot_hint,
            ..
        } => {
            if matches!(
                mode_slug.as_str(),
                "vault_role_active" | "browser_slot_sync_and_check"
            ) {
                obj.entry("role_name".to_string())
                    .or_insert_with(|| Value::String(role_name.clone()));
                obj.entry("target_origin".to_string())
                    .or_insert_with(|| Value::String(target_origin.clone()));
                if mode_slug == "browser_slot_sync_and_check" {
                    obj.entry("slot_name".to_string()).or_insert_with(|| {
                        Value::String(
                            browser_slot_hint
                                .clone()
                                .unwrap_or_else(|| "default".to_string()),
                        )
                    });
                }
            }
        }
        OperatorActionKind::ManualChallenge {
            target_origin,
            browser_slot_hint,
            ..
        } => {
            if mode_slug == "browser_slot_sync_and_check" {
                obj.entry("target_origin".to_string())
                    .or_insert_with(|| Value::String(target_origin.clone()));
                obj.entry("slot_name".to_string()).or_insert_with(|| {
                    Value::String(
                        browser_slot_hint
                            .clone()
                            .unwrap_or_else(|| "default".to_string()),
                    )
                });
                obj.entry("role_name".to_string())
                    .or_insert_with(|| Value::String("browser_a".to_string()));
            }
        }
        _ => {}
    }
}

impl ToolExecutor {
    pub(super) fn execute_upsert_operator_action(
        &self,
        ctx: &ToolContext,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        let state = store.read_arc().map_err(|e| e.to_string())?;

        let blocking_scope_hint = args
            .get("blocking_scope")
            .or_else(|| args.get("target"))
            .and_then(Value::as_str);
        let mut kind_val = args
            .get("kind")
            .cloned()
            .ok_or_else(|| "upsert_operator_action requires a `kind` object".to_string())?;
        normalize_operator_action_kind_json(&mut kind_val, blocking_scope_hint);
        let kind: OperatorActionKind = serde_json::from_value(kind_val)
            .map_err(|e| format!("invalid `kind` in upsert_operator_action: {e}"))?;
        kind.validate().map_err(|e| e.to_string())?;

        let verify_spec: OperatorActionVerifySpec = match args.get("verify_spec") {
            Some(v) if !v.is_null() => {
                let mut v_norm = v.clone();
                normalize_operator_action_verify_spec_json(&mut v_norm, &kind);
                serde_json::from_value(v_norm)
                    .map_err(|e| format!("invalid `verify_spec` in upsert_operator_action: {e}"))?
            }
            _ => default_verify_spec_for_kind(&kind),
        };
        verify_spec.validate().map_err(|e| e.to_string())?;

        let title = args
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "upsert_operator_action requires non-empty `title`".to_string())?
            .to_string();
        let why_blocked = args
            .get("why_blocked")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "upsert_operator_action requires non-empty `why_blocked`".to_string())?
            .to_string();
        let expected_unlock_value = args
            .get("expected_unlock_value")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "upsert_operator_action requires non-empty `expected_unlock_value`".to_string()
            })?
            .to_string();
        let instructions = parse_string_vec(&args, "instructions");
        if instructions.is_empty() {
            return Err(
                "upsert_operator_action requires 1..=8 concrete `instructions` steps for the Operator"
                    .into(),
            );
        }

        let mut blocked_intent_ids = parse_string_set(&args, "blocked_intent_ids");
        if let Some(ref active_iid) = ctx.active_intent_id
            && !active_iid.trim().is_empty()
        {
            blocked_intent_ids.insert(active_iid.clone());
        }
        let blocked_goal_ids = parse_string_set(&args, "blocked_goal_ids");
        let blocked_gap_ids = parse_string_set(&args, "blocked_gap_ids");
        let mut evidence_artifact_hashes = parse_string_set(&args, "evidence_artifact_hashes");

        // Optimization #4: Worker pre-gate prevents ungrounded / duplicate spam into the Operator Inbox.
        if ctx.actor == ActorRole::Worker {
            if blocked_intent_ids.is_empty() && blocked_goal_ids.is_empty() {
                return Err(
                    "Worker `upsert_operator_action` must cite >= 1 `blocked_intent_ids` or `blocked_goal_ids`"
                        .into(),
                );
            }
            let requires_wire_evidence = matches!(
                kind,
                OperatorActionKind::CredentialDelivery { .. }
                    | OperatorActionKind::ManualChallenge { .. }
                    | OperatorActionKind::ScopeExpansion { .. }
            );
            if requires_wire_evidence && evidence_artifact_hashes.is_empty() {
                if let Some(ref active_iid) = ctx.active_intent_id
                    && let Some(auto_hash) =
                        worker_intent_has_blocker_execution_evidence(&state, active_iid)
                {
                    evidence_artifact_hashes.insert(auto_hash);
                } else {
                    return Err(
                        "Worker `upsert_operator_action` for `credential_delivery` / `manual_challenge` / `scope_expansion` must cite >= 1 registered `evidence_artifact_hashes` proving the observed 401/403/MFA/CAPTCHA/scope blocker (or execute a probe first)"
                            .into(),
                    );
                }
            }
        }

        let dedup_hint = args
            .get("dedup_key")
            .and_then(Value::as_str)
            .unwrap_or("");
        let canonical_dedup = canonicalize_operator_action_dedup_key(&kind, dedup_hint);
        if let Some(reason) = state.declined_operator_action_dedups.get(&canonical_dedup)
            && ctx.actor != ActorRole::Operator
        {
            return Err(format!(
                "Operator explicitly declined this prerequisite (`{canonical_dedup}`): {reason}. Do not re-request it unless the Operator reopens the card."
            ));
        }

        let existing_id = state.operator_action_by_dedup.get(&canonical_dedup).cloned();
        let action_id = existing_id
            .clone()
            .unwrap_or_else(|| canonical_operator_action_id(&canonical_dedup));
        let item = OperatorActionItem {
            id: action_id.clone(),
            dedup_key: canonical_dedup.clone(),
            kind,
            priority: parse_priority(&args),
            title,
            why_blocked,
            expected_unlock_value,
            instructions,
            blocked_intent_ids,
            blocked_goal_ids,
            blocked_gap_ids,
            evidence_artifact_hashes,
            verify_spec,
            status: OperatorActionStatus::Open,
            submission: None,
            verification_history: Vec::new(),
            granted_primitive_ids: BTreeSet::new(),
            unparked_intent_ids: BTreeSet::new(),
            close_or_expiry_reason: None,
            created_by: ctx.actor_id.clone(),
            created_at_revision: 0,
            updated_at_revision: 0,
        };

        let st = store
            .upsert_operator_action(ctx.actor, &ctx.actor_id, item)
            .map_err(|e| e.to_string())?;
        let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: st.case_id.clone(),
            revision: st.revision,
        });

        let final_item = st.operator_actions.get(&action_id);
        Ok((
            json!({
                "ok": true,
                "action_id": action_id,
                "dedup_key": canonical_dedup,
                "merged_into_existing": existing_id.is_some(),
                "status": final_item.map(|i| i.status),
                "pending_operator_actions_count": st.pending_operator_actions_count(),
                "note": "Queued in Operator Action Inbox (待人工协助清单). Do NOT poll or block waiting for the Operator; settle or pivot to unblocked surfaces — Holmes will verify automatically once the Operator submits."
            }),
            None,
        ))
    }

    pub(super) fn execute_close_operator_action(
        &self,
        ctx: &ToolContext,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        if !matches!(
            ctx.actor,
            ActorRole::Lead | ActorRole::Strategist | ActorRole::Operator
        ) {
            return Err(
                "Only Lead, Strategist, or Operator may call `close_operator_action`".into(),
            );
        }
        let action_id = args
            .get("action_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "close_operator_action requires non-empty `action_id`".to_string())?;
        let status_raw = args
            .get("status")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("obsolete")
            .to_ascii_lowercase();
        let status = match status_raw.as_str() {
            "obsolete" => OperatorActionStatus::Obsolete,
            "declined" => {
                if ctx.actor != ActorRole::Operator {
                    return Err(
                        "Only the human Operator may mark an OperatorActionItem `declined`; agents may only mark superseded cards `obsolete`."
                            .into(),
                    );
                }
                OperatorActionStatus::Declined
            }
            other => {
                return Err(format!(
                    "Invalid close status '{other}'; expected 'obsolete' (or 'declined' for Operator)"
                ));
            }
        };
        let reason = args
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Superseded or no longer needed")
            .to_string();

        let st = self
            .broker
            .store()
            .close_operator_action(
                ctx.actor,
                &ctx.actor_id,
                action_id,
                status,
                reason.clone(),
                holmes_kernel::unix_millis(),
            )
            .map_err(|e| e.to_string())?;
        let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: st.case_id.clone(),
            revision: st.revision,
        });
        Ok((
            json!({
                "ok": true,
                "action_id": action_id,
                "status": status,
                "reason": reason,
                "pending_operator_actions_count": st.pending_operator_actions_count(),
            }),
            None,
        ))
    }
}
