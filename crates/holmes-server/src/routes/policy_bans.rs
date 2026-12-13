//! Boundary policy edits, operator scope bans, target updates, discovered asset decisions, and approvals.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use holmes_kernel::{
    ActorRole, ApprovalDecision, BoundaryPolicy, CaseStore, DenyRule, TargetSpec,
    normalize_deny_rule, sanitize_slug,
};
use holmes_runtime::RuntimeEvent;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{api_err, edit_policy_with_retry, now_ms, truncate_utf8_bytes};
use crate::AppState;

/// Operator: ban an endpoint path for every actor (Risk Gate #1 hard deny).
#[derive(Deserialize)]
pub(super) struct AddBanReq {
    /// Absolute path such as `/sso/sendSms` (also covers `/sso/sendSms/...`); `/admin*` bans a prefix.
    path_pattern: String,
    /// Optional exact host; omit to ban the path on every host.
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    reason: String,
}

pub(super) async fn add_case_ban(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<AddBanReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let raw = req.path_pattern.trim();
    if !raw.starts_with('/') {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "path_pattern must be an absolute path such as /sso/sendSms",
        ));
    }
    let rule = normalize_deny_rule(DenyRule {
        id: String::new(),
        label: String::new(),
        host: req.host.filter(|h| !h.trim().is_empty()),
        path_pattern: raw.to_string(),
        reason: if req.reason.trim().is_empty() {
            "Operator ban issued from the console".to_string()
        } else {
            req.reason.trim().to_string()
        },
        source: "api".into(),
        created_at_ms: now_ms(),
        active: true,
    });
    let label = match &rule.host {
        Some(h) => format!("{h}{}", rule.path_pattern),
        None => rule.path_pattern.clone(),
    };
    let slug = sanitize_slug(&label);
    let rule = DenyRule {
        id: format!("ban-{}", if slug.is_empty() { "all" } else { &slug }),
        label,
        ..rule
    };
    let rule_for_closure = rule.clone();
    let updated = edit_policy_with_retry(&broker, |rev| {
        broker.store().add_deny_rule(rev, rule_for_closure.clone())
    })
    .await
    .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    // Take effect immediately for queued work AND already-open EgressProxy CONNECT tunnels (#70.1)!
    broker.abort_proxy_for_ban(&rule).await;
    holmes_agent::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision, "rule": rule })))
}

/// Operator: lift a ban. The rule stays on the policy as inactive history.
pub(super) async fn lift_case_ban(
    State(state): State<AppState>,
    Path((id, rule_id)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let rid = rule_id.clone();
    let updated = edit_policy_with_retry(&broker, |rev| broker.store().lift_deny_rule(rev, &rid))
        .await
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision })))
}

#[derive(Default, Deserialize)]
pub(super) struct HoldDecisionReq {
    #[serde(default)]
    reason: Option<String>,
}

fn parse_optional_hold_decision(
    body: &Bytes,
) -> std::result::Result<HoldDecisionReq, (StatusCode, Json<Value>)> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(HoldDecisionReq::default());
    }
    serde_json::from_slice::<HoldDecisionReq>(body)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))
}

/// Operator: promote a `PendingChatHold` into a permanent `DenyRule`, pruning matching
/// `Open` / `HoldDeferred` intents and aborting matching open proxy tunnels.
pub(super) async fn confirm_case_hold(
    State(state): State<AppState>,
    Path((id, hold_id)): Path<(String, String)>,
    body: Bytes,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = parse_optional_hold_decision(&body)?;
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !cur
        .policy
        .pending_chat_holds
        .iter()
        .any(|h| h.id == hold_id)
    {
        return Err(api_err(
            StatusCode::NOT_FOUND,
            format!("pending chat hold '{hold_id}' not found"),
        ));
    }
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Operator confirmed pending chat hold from the console")
        .to_string();
    let hid = hold_id.clone();
    let updated = edit_policy_with_retry(&broker, |_rev| {
        broker.store().confirm_pending_chat_hold(
            ActorRole::Operator,
            "operator",
            &hid,
            reason.clone(),
        )
    })
    .await
    .map_err(|e| match e {
        holmes_kernel::Error::Denied(ref msg) if msg.contains("unknown pending chat hold") => {
            api_err(StatusCode::NOT_FOUND, e.to_string())
        }
        _ => api_err(StatusCode::CONFLICT, e.to_string()),
    })?;
    for rule in &updated.policy.deny_rules {
        if rule.active {
            broker.abort_proxy_for_ban(rule).await;
        }
    }
    holmes_agent::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    let latest = broker.store().read_arc().unwrap_or(updated);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: latest.case_id.clone(),
        revision: latest.revision,
    });
    Ok(Json(json!({
        "revision": latest.revision,
        "confirmed_hold_id": hold_id,
        "pending_chat_holds": latest.policy.pending_chat_holds,
        "deny_rules": latest.policy.deny_rules,
    })))
}

/// Operator: release a `PendingChatHold`, deterministically reopening matching `HoldDeferred` intents.
pub(super) async fn release_case_hold(
    State(state): State<AppState>,
    Path((id, hold_id)): Path<(String, String)>,
    body: Bytes,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req = parse_optional_hold_decision(&body)?;
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !cur
        .policy
        .pending_chat_holds
        .iter()
        .any(|h| h.id == hold_id)
    {
        return Err(api_err(
            StatusCode::NOT_FOUND,
            format!("pending chat hold '{hold_id}' not found"),
        ));
    }
    let confidence = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_utf8_bytes(s, 64))
        .unwrap_or_else(|| "operator_release".to_string());
    let hid = hold_id.clone();
    let updated = edit_policy_with_retry(&broker, |rev| {
        let latest = broker.store().read_arc()?;
        let target_hold = latest
            .policy
            .pending_chat_holds
            .iter()
            .find(|h| h.active && h.id == hid)
            .or_else(|| {
                latest
                    .policy
                    .pending_chat_holds
                    .iter()
                    .find(|h| h.id == hid)
            })
            .cloned()
            .ok_or_else(|| {
                holmes_kernel::Error::Denied(format!("unknown pending chat hold '{hid}'"))
            })?;
        broker.store().release_pending_chat_hold(
            ActorRole::Operator,
            "operator",
            &target_hold.path_pattern,
            target_hold.host.clone(),
            &target_hold.msg_blake3,
            rev,
            "operator_manual",
            confidence.clone(),
        )
    })
    .await
    .map_err(|e| match e {
        holmes_kernel::Error::Denied(ref msg) if msg.contains("unknown pending chat hold") => {
            api_err(StatusCode::NOT_FOUND, e.to_string())
        }
        _ => api_err(StatusCode::CONFLICT, e.to_string()),
    })?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({
        "revision": updated.revision,
        "released_hold_id": hold_id,
        "pending_chat_holds": updated.policy.pending_chat_holds,
    })))
}

fn core_policy_fields_match(a: &BoundaryPolicy, b: &BoundaryPolicy) -> bool {
    if a.origin_session_peers != b.origin_session_peers
        || a.allow_http_race != b.allow_http_race
        || a.accept_pending_async_oob_risk != b.accept_pending_async_oob_risk
    {
        return false;
    }
    let mut ca = a.clone();
    let mut cb = b.clone();
    ca.deny_rules.clear();
    cb.deny_rules.clear();
    ca.pending_chat_holds.clear();
    cb.pending_chat_holds.clear();
    ca.approved_patterns.clear();
    cb.approved_patterns.clear();
    serde_json::to_value(&ca).ok() == serde_json::to_value(&cb).ok()
}

fn is_origin_in_case_focus_targets(st: &holmes_kernel::CaseState, orig: &str) -> bool {
    let Some(norm_orig) = holmes_kernel::normalize_web_origin_url(orig) else {
        return false;
    };
    let Ok(parsed) = url::Url::parse(&norm_orig) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let port = parsed.port_or_known_default();
    if !st.is_network_in_scope(host, port) {
        return false;
    }
    let probe_spec = TargetSpec::WebOrigin {
        origin: norm_orig.clone(),
        notes: None,
    };
    st.is_target_spec_in_focus(&probe_spec) && !st.is_target_str_out_of_focus(&norm_orig)
}

fn prune_origin_session_peers_for_state(
    st: &holmes_kernel::CaseState,
    peers: &mut std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
) -> bool {
    let before = peers.clone();
    let mut pruned = std::collections::BTreeMap::new();
    for (orig, peer_set) in peers.iter() {
        if !is_origin_in_case_focus_targets(st, orig) {
            continue;
        }
        let retained_peers: std::collections::BTreeSet<String> = peer_set
            .iter()
            .filter(|peer| is_origin_in_case_focus_targets(st, peer))
            .cloned()
            .collect();
        if !retained_peers.is_empty() {
            pruned.insert(orig.clone(), retained_peers);
        }
    }
    *peers = pruned;
    *peers != before
}

#[derive(Deserialize)]
pub(super) struct PatchPolicyReq {
    expected_revision: Option<u64>,
    policy: BoundaryPolicy,
    #[serde(default = "default_policy_update_reason")]
    reason: String,
    #[serde(default)]
    replace_approved_patterns: bool,
    #[serde(default)]
    base_policy: Option<BoundaryPolicy>,
}

fn default_policy_update_reason() -> String {
    "Update Case policy".into()
}

pub(super) async fn patch_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(raw): Json<Value>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let pol_json = raw.get("policy").unwrap_or(&raw);
    let base_pol_json = raw.get("base_policy");
    let has_explicit_pending_holds = pol_json.get("pending_chat_holds").is_some();
    let has_explicit_origin_session_peers = pol_json.get("origin_session_peers").is_some();
    let has_explicit_allow_http_race = pol_json.get("allow_http_race").is_some();
    let has_explicit_accept_pending_async_oob_risk =
        pol_json.get("accept_pending_async_oob_risk").is_some();
    let base_has_origin_session_peers = base_pol_json
        .and_then(|b| b.get("origin_session_peers"))
        .is_some();
    let base_has_allow_http_race = base_pol_json
        .and_then(|b| b.get("allow_http_race"))
        .is_some();
    let base_has_accept_pending_async_oob_risk = base_pol_json
        .and_then(|b| b.get("accept_pending_async_oob_risk"))
        .is_some();
    let req: PatchPolicyReq = if raw.get("policy").is_some() {
        serde_json::from_value(raw).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    } else {
        let policy: BoundaryPolicy = serde_json::from_value(raw)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
        PatchPolicyReq {
            expected_revision: None,
            policy,
            reason: default_policy_update_reason(),
            replace_approved_patterns: false,
            base_policy: None,
        }
    };
    let latest_initial = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let expected_revision = req.expected_revision.unwrap_or(latest_initial.revision);
    let had_proxy = latest_initial.policy.normalized_upstream_proxy().is_some();

    // Retry on concurrent revision conflicts ONLY when concurrent events touched non-core fields
    // (e.g. chat/API bans or interactive approvals); if another operator modified core policy
    // settings (rate limit, sandbox, upstream proxy) relative to `base_policy`, return 409 (#72)!
    let req_policy_raw = req.policy;
    let req_baseline_raw = req.base_policy;
    let mut base_policy = req_policy_raw.clone();
    base_policy.restore_masked_proxy_secrets_from(&latest_initial.policy);
    // M1: Never clobber `isolate_case_scope` via generic PUT/PATCH `/policy`; use `/scope/isolate`.
    base_policy.isolate_case_scope = latest_initial.policy.isolate_case_scope;
    if !has_explicit_origin_session_peers {
        base_policy.origin_session_peers = latest_initial.policy.origin_session_peers.clone();
    }
    if !has_explicit_allow_http_race {
        base_policy.allow_http_race = latest_initial.policy.allow_http_race;
    }
    if !has_explicit_accept_pending_async_oob_risk {
        base_policy.accept_pending_async_oob_risk =
            latest_initial.policy.accept_pending_async_oob_risk;
    }
    if !has_explicit_pending_holds {
        base_policy.pending_chat_holds = latest_initial.policy.pending_chat_holds.clone();
    } else {
        for live_hold in &latest_initial.policy.pending_chat_holds {
            if !base_policy
                .pending_chat_holds
                .iter()
                .any(|h| h.id == live_hold.id)
            {
                base_policy.pending_chat_holds.push(live_hold.clone());
            }
        }
    }
    if base_policy.upstream_proxy_config.as_ref().is_some_and(|c| {
        c.enabled
            && (c.password.as_deref() == Some("***")
                || c.custom_auth_header.as_deref() == Some("***"))
    }) {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "代理认证密钥不能为脱敏占位符 '***'，请输入真实密码或认证头后再保存。",
        ));
    }
    let mut baseline = req_baseline_raw.clone();
    if let Some(ref mut orig) = baseline {
        orig.restore_masked_proxy_secrets_from(&latest_initial.policy);
        orig.isolate_case_scope = latest_initial.policy.isolate_case_scope;
        if !base_has_origin_session_peers && !has_explicit_origin_session_peers {
            orig.origin_session_peers = latest_initial.policy.origin_session_peers.clone();
        }
        if !base_has_allow_http_race && !has_explicit_allow_http_race {
            orig.allow_http_race = latest_initial.policy.allow_http_race;
        }
        if !base_has_accept_pending_async_oob_risk && !has_explicit_accept_pending_async_oob_risk {
            orig.accept_pending_async_oob_risk =
                latest_initial.policy.accept_pending_async_oob_risk;
        }
    }
    let reason = req.reason;
    let replace_patterns = req.replace_approved_patterns;
    if let Some(ref orig) = baseline
        && !core_policy_fields_match(&latest_initial.policy, orig)
        && !core_policy_fields_match(&latest_initial.policy, &base_policy)
    {
        return Err(api_err(
            StatusCode::CONFLICT,
            "Policy settings were modified concurrently by another operator; refresh before saving.",
        ));
    }
    let updated = match broker.store().update_policy(
        expected_revision,
        base_policy.clone(),
        reason.clone(),
    ) {
        Ok(st) => st,
        Err(holmes_kernel::Error::Conflict { .. }) => {
            if let Ok(latest) = broker.store().read_arc() {
                let mut retry_orig = req_baseline_raw.clone();
                if let Some(ref mut orig) = retry_orig {
                    orig.restore_masked_proxy_secrets_from(&latest.policy);
                    orig.isolate_case_scope = latest.policy.isolate_case_scope;
                    if !base_has_origin_session_peers && !has_explicit_origin_session_peers {
                        orig.origin_session_peers = latest.policy.origin_session_peers.clone();
                    }
                    if !base_has_allow_http_race && !has_explicit_allow_http_race {
                        orig.allow_http_race = latest.policy.allow_http_race;
                    }
                    if !base_has_accept_pending_async_oob_risk
                        && !has_explicit_accept_pending_async_oob_risk
                    {
                        orig.accept_pending_async_oob_risk =
                            latest.policy.accept_pending_async_oob_risk;
                    }
                }
                let mut retry_target = req_policy_raw.clone();
                retry_target.restore_masked_proxy_secrets_from(&latest.policy);
                retry_target.isolate_case_scope = latest.policy.isolate_case_scope;
                if !has_explicit_origin_session_peers {
                    retry_target.origin_session_peers = latest.policy.origin_session_peers.clone();
                }
                if !has_explicit_allow_http_race {
                    retry_target.allow_http_race = latest.policy.allow_http_race;
                }
                if !has_explicit_accept_pending_async_oob_risk {
                    retry_target.accept_pending_async_oob_risk =
                        latest.policy.accept_pending_async_oob_risk;
                }
                if let Some(ref orig) = retry_orig
                    && !core_policy_fields_match(&latest.policy, orig)
                    && !core_policy_fields_match(&latest.policy, &retry_target)
                {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "Policy settings were modified concurrently by another operator; refresh before saving.",
                    ));
                }
            }
            edit_policy_with_retry(&broker, |rev| {
                let latest = broker.store().read_arc()?;
                let mut merged = req_policy_raw.clone();
                merged.restore_masked_proxy_secrets_from(&latest.policy);
                merged.isolate_case_scope = latest.policy.isolate_case_scope;
                if !has_explicit_origin_session_peers {
                    merged.origin_session_peers = latest.policy.origin_session_peers.clone();
                }
                if !has_explicit_allow_http_race {
                    merged.allow_http_race = latest.policy.allow_http_race;
                }
                if !has_explicit_accept_pending_async_oob_risk {
                    merged.accept_pending_async_oob_risk =
                        latest.policy.accept_pending_async_oob_risk;
                }
                for live_rule in &latest.policy.deny_rules {
                    if let Some(pos) = merged.deny_rules.iter().position(|r| r.id == live_rule.id) {
                        // Preserve newly added active status if timestamps show live_rule is newer.
                        if live_rule.created_at_ms > merged.deny_rules[pos].created_at_ms {
                            merged.deny_rules[pos] = live_rule.clone();
                        }
                    } else {
                        merged.deny_rules.push(live_rule.clone());
                    }
                }
                for live_hold in &latest.policy.pending_chat_holds {
                    if let Some(pos) = merged
                        .pending_chat_holds
                        .iter()
                        .position(|h| h.id == live_hold.id)
                    {
                        if live_hold.created_at_ms > merged.pending_chat_holds[pos].created_at_ms
                            || !live_hold.active
                        {
                            merged.pending_chat_holds[pos] = live_hold.clone();
                        }
                    } else {
                        merged.pending_chat_holds.push(live_hold.clone());
                    }
                }
                if !replace_patterns {
                    for pat in &latest.policy.approved_patterns {
                        if holmes_kernel::model::is_valid_http_approval_pattern(pat) {
                            merged.approved_patterns.insert(pat.clone());
                        }
                    }
                }
                broker.store().update_policy(rev, merged, reason.clone())
            })
            .await
            .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?
        }
        Err(other) => return Err(api_err(StatusCode::BAD_REQUEST, other.to_string())),
    };
    broker.refresh_upstream_proxy_cache().await;
    if !had_proxy
        && let Some(up_masked) = updated.policy.masked_upstream_proxy_display()
        && let Some(first_target) = updated.targets.keys().next().cloned()
        && let Ok(art) = broker.store().store_artifact(
            ActorRole::Operator,
            "operator",
            "application/json",
            format!("Upstream proxy receipt: {up_masked}"),
            serde_json::to_string_pretty(&json!({
                "upstream_proxy": up_masked,
                "configured_by": "operator",
            }))
            .unwrap_or_default()
            .as_bytes(),
        )
    {
        let _ = broker.store().record_primitive(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Primitive {
                id: "prim-upstream-proxy-vantage".into(),
                kind: "authorized_network_vantage".into(),
                target: first_target,
                summary: format!("Operator configured upstream proxy {up_masked}"),
                conditions: Vec::new(),
                artifact_hashes: [art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        );
        // Automatically trigger independent verification for any existing Candidate findings
        // ONLY when the Case is currently Active!
        if updated.operational_state == holmes_kernel::CaseOperationalState::Active {
            let pending_fids: Vec<String> = updated
                .findings
                .values()
                .filter(|f| f.status == holmes_kernel::FindingStatus::Candidate)
                .map(|f| f.id.clone())
                .collect();
            for fid in pending_fids {
                let broker_bg = broker.clone();
                tokio::spawn(async move {
                    let vid = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
                    let _ = broker_bg.run_verification(&vid, None, &fid).await;
                });
            }
        }
    }
    let auto_approved_count = if updated.policy.ignore_risk_approvals {
        broker.approve_all_pending("Auto-approved: operator enabled Ignore Risk mode")
    } else {
        0
    };
    let final_revision = broker
        .store()
        .read_arc()
        .map(|s| s.revision)
        .unwrap_or(updated.revision);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: final_revision,
    });
    Ok(Json(json!({
        "revision": final_revision,
        "auto_approved_count": auto_approved_count
    })))
}

#[derive(Deserialize)]
pub(super) struct PostTargetsReq {
    #[serde(default)]
    expected_revision: u64,
    #[serde(default)]
    add: Vec<TargetSpec>,
    #[serde(default)]
    remove_keys: Vec<String>,
    reason: String,
}

pub(super) async fn post_targets(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<PostTargetsReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let _ = req.expected_revision;
    let add = if req.add.is_empty() {
        req.add
    } else {
        holmes_kernel::expand_target_specs(req.add)
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    };
    let updated = broker
        .store()
        .update_targets_latest(add, req.remove_keys, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision })))
}

#[derive(Deserialize)]
pub(super) struct DecideAssetReq {
    #[serde(default)]
    expected_revision: u64,
    approve: bool,
    reason: String,
}

pub(super) async fn decide_discovered_asset(
    State(state): State<AppState>,
    Path((id, asset_id)): Path<(String, String)>,
    Json(req): Json<DecideAssetReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let _ = req.expected_revision;
    let updated = broker
        .store()
        .decide_discovered_asset_latest(&asset_id, req.approve, req.reason)
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    if req.approve
        && let Some(asset) = updated.discovered_assets.get(&asset_id)
    {
        seed_manual_asset_explore_intent(
            broker.store(),
            &asset.target.canonical_key(),
            &asset.source,
        );
    }
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({ "revision": updated.revision })))
}

pub(super) fn seed_manual_asset_explore_intent(store: &CaseStore, target_key: &str, source: &str) {
    let Ok(st) = store.read_arc() else {
        return;
    };
    let already_queued = st.intents.values().any(|i| {
        i.target.as_deref() == Some(target_key)
            && matches!(
                i.status,
                holmes_kernel::IntentStatus::Open | holmes_kernel::IntentStatus::Claimed
            )
    });
    if !already_queued {
        let _ = store.upsert_intent(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Intent {
                id: format!("int-osint-{}", &Uuid::new_v4().simple().to_string()[..8]),
                title: format!("Probe operator-approved asset {target_key}"),
                description: format!(
                    "Asset `{target_key}` was approved into Scope (`{source}`). Run `web_surface_probe` / surface triage, map exposed APIs & auth boundaries, and append concise findings to `RECON_STATE.md`."
                ),
                kind: holmes_kernel::IntentKind::Explore,
                target: Some(target_key.to_string()),
                priority: 72,
                status: holmes_kernel::IntentStatus::Open,
                ..holmes_kernel::Intent::default()
            },
        );
    }
}

#[derive(Deserialize)]
pub(super) struct ResolveApprovalReq {
    expected_revision: u64,
    decision: ApprovalDecision,
    #[serde(default)]
    operator_note: Option<String>,
}

pub(super) async fn resolve_approval(
    State(state): State<AppState>,
    Path((id, req_id)): Path<(String, String)>,
    Json(req): Json<ResolveApprovalReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let updated = broker
        .resolve_approval(
            req.expected_revision,
            &req_id,
            req.decision,
            req.operator_note,
        )
        .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
    Ok(Json(json!({ "revision": updated.revision })))
}

fn default_isolate_true() -> bool {
    true
}

#[derive(Deserialize)]
pub(super) struct IsolateCaseScopeReq {
    #[serde(default = "default_isolate_true")]
    isolate_case_scope: bool,
    #[serde(default = "default_isolate_true")]
    retract_to_focus_targets: bool,
    #[serde(default, alias = "keep_targets")]
    retain_target_keys: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// Toggle single-point isolated Scope (`v4.4 A6` `S1, S2`) and optionally retract inherited
/// multi-target Scope down to the active focus/retained targets while parking out-of-scope
/// `Open | Parked | Claimed` intents into `IntentStatus::HoldDeferred(deferred_by_focus = true)`.
pub(super) async fn isolate_case_scope(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<IsolateCaseScopeReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    {
        let guard = state.live_cases.lock().await;
        if guard
            .get(&id)
            .and_then(|live| live.mission.as_ref())
            .is_some_and(|m| !m.is_stopped())
        {
            return Err(api_err(
                StatusCode::CONFLICT,
                "任务运行中无法收缩或切换单点独立 Scope，请先暂停或停止当前任务 / Cannot change isolated Scope while a Mission is running; pause or stop the Mission first.",
            ));
        }
    }
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur_initial = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut retained_keys: Vec<String> = Vec::new();
    if req.isolate_case_scope && req.retract_to_focus_targets {
        if !req.retain_target_keys.is_empty() {
            for k in cur_initial.targets.keys() {
                if req.retain_target_keys.iter().any(|rk| rk.trim() == k) {
                    retained_keys.push(k.clone());
                }
            }
        } else if !cur_initial.focus_targets.is_empty() {
            for (k, spec) in &cur_initial.targets {
                if cur_initial.focus_targets.iter().any(|fk| fk == k)
                    || cur_initial.is_target_spec_in_focus(spec)
                {
                    retained_keys.push(k.clone());
                }
            }
        } else if cur_initial.targets.len() == 1
            && let Some(only_k) = cur_initial.targets.keys().next()
        {
            retained_keys.push(only_k.clone());
        }
        if retained_keys.is_empty() {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "收缩为单点独立 Scope 至少需要保留 1 个有效目标（请先选择保留目标或设置 focus_targets）/ Retracting to isolated Scope requires at least 1 retained target.",
            ));
        }
    }

    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if req.isolate_case_scope {
            "Operator enabled single-point isolated Case Scope"
        } else {
            "Operator disabled single-point isolated Case Scope"
        })
        .to_string();

    let target_isolate = req.isolate_case_scope;
    let reason_pol = reason.clone();
    let mut latest = edit_policy_with_retry(&broker, |rev| {
        let st = broker.store().read_arc()?;
        let mut next_pol = st.policy.clone();
        next_pol.isolate_case_scope = target_isolate;
        if target_isolate {
            next_pol.auto_promote_high_confidence_assets = false;
        }
        broker
            .store()
            .update_policy(rev, next_pol, reason_pol.clone())
    })
    .await
    .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;

    let mut removed_target_keys: Vec<String> = Vec::new();
    let mut deferred_intent_ids: Vec<String> = Vec::new();
    if req.isolate_case_scope && req.retract_to_focus_targets {
        let remove_keys: Vec<String> = latest
            .targets
            .keys()
            .filter(|k| !retained_keys.contains(*k))
            .cloned()
            .collect();
        if !remove_keys.is_empty() {
            let _ = broker
                .store()
                .update_targets_latest(
                    Vec::new(),
                    remove_keys.clone(),
                    format!("{reason} (retracted inherited targets)"),
                )
                .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
            removed_target_keys = remove_keys;
        }
        latest = broker
            .store()
            .update_focus_targets(
                ActorRole::Operator,
                "operator",
                retained_keys.clone(),
                format!("{reason} (aligned focus_targets)"),
            )
            .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;

        let to_defer: Vec<holmes_kernel::Intent> = latest
            .intents
            .values()
            .filter(|i| {
                matches!(
                    i.status,
                    holmes_kernel::IntentStatus::Open
                        | holmes_kernel::IntentStatus::Parked
                        | holmes_kernel::IntentStatus::Claimed
                ) && (latest.is_intent_out_of_focus(i)
                    || i.target.as_deref().is_some_and(|t| {
                        let tk = t.trim();
                        !tk.is_empty()
                            && tk != "*"
                            && !latest.targets.contains_key(tk)
                            && latest
                                .resolve_target_in_scope_web_origin(Some(tk))
                                .is_none()
                    }))
            })
            .cloned()
            .collect();
        for mut intent in to_defer {
            intent.status = holmes_kernel::IntentStatus::HoldDeferred;
            intent.claimed_by = None;
            intent.lease_expires_at_ms = None;
            intent.deferred_by_focus = true;
            intent.prune_reason = None;
            intent.hold_reason = Some(truncate_utf8_bytes(
                &format!(
                    "Deferred by single-point Scope retraction ({reason}): target outside isolated Scope [{}]",
                    retained_keys.join(", ")
                ),
                480,
            ));
            if let Ok(next_st) =
                broker
                    .store()
                    .upsert_intent(ActorRole::Operator, "operator", intent.clone())
            {
                deferred_intent_ids.push(intent.id);
                latest = next_st;
            }
        }
    }

    if !latest.policy.origin_session_peers.is_empty() {
        let mut check_peers = latest.policy.origin_session_peers.clone();
        if prune_origin_session_peers_for_state(&latest, &mut check_peers) {
            let reason_prune = format!("{reason} (pruned out-of-focus origin_session_peers)");
            latest = edit_policy_with_retry(&broker, |rev| {
                let st = broker.store().read_arc()?;
                let mut next_pol = st.policy.clone();
                let _ =
                    prune_origin_session_peers_for_state(&st, &mut next_pol.origin_session_peers);
                broker
                    .store()
                    .update_policy(rev, next_pol, reason_prune.clone())
            })
            .await
            .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
        }
    }

    let container_note = match latest.program_id.as_deref() {
        Some(pid)
            if !req.isolate_case_scope
                && holmes_kernel::is_dedicated_isolated_program_prefix(pid) =>
        {
            format!(
                "Case remains mounted in dedicated container '{pid}'; call POST /api/cases/{id}/program to join a shared AssetProgram."
            )
        }
        Some(pid) if req.isolate_case_scope => {
            format!(
                "Single-point isolated Scope active (program container '{pid}' shared sync disabled)."
            )
        }
        _ => "Case Scope isolation updated.".to_string(),
    };

    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: latest.case_id.clone(),
        revision: latest.revision,
    });
    Ok(Json(json!({
        "ok": true,
        "case_id": latest.case_id,
        "revision": latest.revision,
        "isolate_case_scope": latest.policy.isolate_case_scope,
        "retained_target_keys": latest.targets.keys().cloned().collect::<Vec<_>>(),
        "removed_target_keys": removed_target_keys,
        "deferred_intent_ids": deferred_intent_ids,
        "container_note": container_note,
    })))
}
