//! Operator Action Inbox (`v4.6.7`) REST routes:
//! - `GET  /api/cases/{id}/operator-actions`
//! - `POST /api/cases/{id}/operator-actions/{action_id}/submit`
//! - `POST /api/cases/{id}/operator-actions/{action_id}/reverify`
//! - `POST /api/cases/{id}/operator-actions/{action_id}/decline`
//! - `POST /api/cases/{id}/operator-actions/{action_id}/reopen`
//!
//! Strict secret hygiene: raw cookies, Bearer tokens, and curl headers NEVER enter
//! `OperatorActionSubmission` or `events.jsonl`. They are written solely to the Case Vault
//! (and optionally merged into the owning `AssetProgram` shared Vault when `!isolate_case_scope`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use holmes_agent::{LlmProvider, build_provider, verify_operator_action_once};
use holmes_kernel::{
    ActorRole, ChatMessage, ChatRole, DomainFixture, OperatorActionItem, OperatorActionKind,
    OperatorActionStatus, OperatorActionSubmission, TargetSpec, normalize_web_origin_url,
};
use holmes_runtime::RuntimeEvent;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{api_err, now_ms};
use crate::AppState;

const COOKIE_SLIM_THRESHOLD_BYTES: usize = 3_500;
const MAX_OPERATOR_CONTEXT_UPLOAD_BYTES: usize = 2 * 1024 * 1024;

fn record_operator_inbox_system_chat(broker: &holmes_runtime::RuntimeBroker, content: String) {
    let msg = ChatMessage {
        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::System,
        content,
        steering: false,
        timestamp_ms: now_ms(),
        artifact_hashes: BTreeSet::new(),
    };
    if let Ok(st) = broker
        .store()
        .record_chat(ActorRole::Runtime, "opact-inbox", msg.clone())
    {
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: st.case_id.clone(),
            message: msg,
        });
    }
}

fn sort_operator_actions(items: &mut [OperatorActionItem]) {
    let bucket = |s: OperatorActionStatus| match s {
        OperatorActionStatus::Open
        | OperatorActionStatus::NeedsRetry
        | OperatorActionStatus::Expired => 0u8,
        OperatorActionStatus::Verifying | OperatorActionStatus::Submitted => 1u8,
        OperatorActionStatus::Verified => 2u8,
        OperatorActionStatus::Declined | OperatorActionStatus::Obsolete => 3u8,
    };
    items.sort_by(|a, b| {
        bucket(a.status)
            .cmp(&bucket(b.status))
            .then_with(|| b.priority.rank().cmp(&a.priority.rank()))
            .then_with(|| b.updated_at_revision.cmp(&a.updated_at_revision))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn decode_standard_base64(input: &str) -> std::result::Result<Vec<u8>, String> {
    let mut cleaned = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        cleaned.push(b);
    }
    if cleaned.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }
    let val_of = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for chunk in cleaned.chunks_exact(4) {
        let a = val_of(chunk[0]).ok_or_else(|| "invalid base64 byte".to_string())?;
        let b = val_of(chunk[1]).ok_or_else(|| "invalid base64 byte".to_string())?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val_of(chunk[2]).ok_or_else(|| "invalid base64 byte".to_string())?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val_of(chunk[3]).ok_or_else(|| "invalid base64 byte".to_string())?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn sanitize_context_filename(raw: &str) -> Option<String> {
    let base = raw.trim().rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() || base == "." || base == ".." || base.starts_with('.') {
        return None;
    }
    let mut clean = String::with_capacity(base.len().min(128));
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            clean.push(ch);
        } else {
            clean.push('_');
        }
        if clean.len() >= 128 {
            break;
        }
    }
    if clean.is_empty() || clean.contains("..") {
        None
    } else {
        Some(clean)
    }
}

fn is_tracking_cookie_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    lc == "_ga"
        || lc.starts_with("_ga_")
        || lc == "_gid"
        || lc == "_gat"
        || lc.starts_with("_gat_")
        || lc.starts_with("hm_lvt_")
        || lc.starts_with("hm_lpvt_")
        || lc == "_clck"
        || lc == "_clsk"
        || lc == "_fbp"
        || lc == "_fbc"
        || lc.starts_with("amplitude_")
        || lc.starts_with("mp_")
        || lc.starts_with("intercom-")
        || lc.starts_with("ajs_")
        || lc.starts_with("__utm")
        || lc == "hubspotutk"
        || lc.starts_with("__hs")
        || lc.starts_with("_hj")
        || lc.starts_with("sensorsdata")
        || lc.starts_with("sa_jssdk_")
        || lc.starts_with("tea_")
        || lc == "gr_user_id"
        || lc.starts_with("_ym_")
        || lc == "ym_d"
        || lc == "ttwid"
        || lc == "s_v_web_id"
}

fn slim_cookie_header(raw_cookie: &str) -> Option<String> {
    let mut kept = Vec::new();
    for pair in raw_cookie.split(';') {
        let trimmed = pair.trim();
        if trimmed.is_empty() {
            continue;
        }
        let name = trimmed.split('=').next().unwrap_or("").trim();
        if name.is_empty() || is_tracking_cookie_name(name) {
            continue;
        }
        kept.push(trimmed);
    }
    if kept.is_empty() {
        return None;
    }
    let slim = kept.join("; ");
    if slim.len() < raw_cookie.len() {
        Some(slim)
    } else {
        None
    }
}

fn unquote_shell_arg(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("'\\''", "'")
    } else if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        t.to_string()
    }
}

/// Parse a pasted `curl` command, raw HTTP header lines, `Bearer <token>`, or raw Cookie string
/// into `(headers_map, primary_header_name, primary_header_value)`.
fn parse_credential_input(
    raw_input: Option<&str>,
    explicit_header_name: Option<&str>,
    explicit_header_value: Option<&str>,
    header_hint: Option<&str>,
) -> std::result::Result<BTreeMap<String, String>, String> {
    let mut headers = BTreeMap::new();
    if let (Some(hn), Some(hv)) = (
        explicit_header_name.map(str::trim).filter(|s| !s.is_empty()),
        explicit_header_value.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        headers.insert(hn.to_string(), hv.to_string());
    }
    let Some(raw) = raw_input.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(headers);
    };

    let flattened = raw.replace("\\\r\n", " ").replace("\\\n", " ");
    let lower_flat = flattened.to_ascii_lowercase();
    if lower_flat.starts_with("curl ") || lower_flat.contains(" -h ") || lower_flat.contains(" --header ") {
        // Extract `-H '...'` / `--header "..."` and `-b '...'` / `--cookie "..."`.
        let header_re =
            regex::Regex::new(r#"(?i)(?:^|\s)(?:-H|--header)\s+('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|\S+)"#)
                .map_err(|e| e.to_string())?;
        for cap in header_re.captures_iter(&flattened) {
            if let Some(m) = cap.get(1) {
                let h = unquote_shell_arg(m.as_str());
                if let Some((k, v)) = h.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    let kl = key.to_ascii_lowercase();
                    let is_auth_hdr = matches!(
                        kl.as_str(),
                        "cookie"
                            | "authorization"
                            | "x-csrf-token"
                            | "x-xsrf-token"
                            | "csrf-token"
                            | "x-token"
                            | "x-auth-token"
                            | "x-access-token"
                            | "x-api-key"
                            | "token"
                    ) || kl.contains("token")
                        || kl.contains("auth")
                        || kl.contains("session")
                        || kl.contains("csrf")
                        || header_hint
                            .is_some_and(|hint| hint.trim().eq_ignore_ascii_case(key));
                    if is_auth_hdr && !val.is_empty() {
                        headers.insert(key.to_string(), val.to_string());
                    }
                }
            }
        }
        let cookie_re =
            regex::Regex::new(r#"(?i)(?:^|\s)(?:-b|--cookie)\s+('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|\S+)"#)
                .map_err(|e| e.to_string())?;
        for cap in cookie_re.captures_iter(&flattened) {
            if let Some(m) = cap.get(1) {
                let val = unquote_shell_arg(m.as_str());
                if !val.trim().is_empty() {
                    headers.insert("Cookie".into(), val.trim().to_string());
                }
            }
        }
        if !headers.is_empty() {
            return Ok(headers);
        }
    }

    // Multi-line or single-line `Header-Name: Value` pairs.
    let mut parsed_header_lines = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty()
                && !val.is_empty()
                && key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                headers.insert(key.to_string(), val.to_string());
                parsed_header_lines = true;
            }
        }
    }
    if parsed_header_lines && !headers.is_empty() {
        return Ok(headers);
    }

    // Single raw token or cookie string.
    if raw.to_ascii_lowercase().starts_with("bearer ") {
        headers.insert("Authorization".into(), raw.to_string());
    } else if let Some(hint) = header_hint.map(str::trim).filter(|s| !s.is_empty()) {
        headers.insert(hint.to_string(), raw.to_string());
    } else if raw.contains('=') {
        headers.insert("Cookie".into(), raw.to_string());
    } else {
        headers.insert("Authorization".into(), format!("Bearer {raw}"));
    }
    Ok(headers)
}

async fn resolve_optional_fast_provider(
    state: &AppState,
    preferred_pid: Option<&str>,
) -> Option<(Arc<dyn LlmProvider>, String)> {
    let list = state.providers.lock().await;
    let chosen = preferred_pid
        .and_then(|pid| list.iter().find(|p| p.id == pid).cloned())
        .or_else(|| list.first().cloned())?;
    let prov = build_provider(&chosen).ok()?;
    let model = chosen
        .fast_model
        .clone()
        .unwrap_or_else(|| chosen.default_model.clone());
    Some((prov, model))
}

async fn get_running_mission_handle(
    state: &AppState,
    case_id: &str,
) -> Option<holmes_agent::MissionHandle> {
    let live = state.live_cases.lock().await;
    live.get(case_id)
        .and_then(|lc| lc.mission.as_ref())
        .filter(|m| !m.is_stopped())
        .cloned()
}

pub(super) async fn list_operator_actions(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut items: Vec<OperatorActionItem> = cur.operator_actions.values().cloned().collect();
    sort_operator_actions(&mut items);
    let can_share_with_program = cur.program_id.is_some() && !cur.policy.isolate_case_scope;
    Ok(Json(json!({
        "case_id": cur.case_id,
        "revision": cur.revision,
        "pending_count": cur.pending_operator_actions_count(),
        "program_id": cur.program_id,
        "can_share_with_program": can_share_with_program,
        "is_pure_whitebox": cur.is_pure_whitebox(),
        "has_repo_target": cur.has_repo_target(),
        "items": items,
    })))
}

#[derive(Deserialize, Default)]
pub(super) struct SubmitOperatorActionReq {
    #[serde(default)]
    raw_cookie_or_header_or_curl: Option<String>,
    #[serde(default)]
    header_name: Option<String>,
    #[serde(default)]
    header_value: Option<String>,
    #[serde(default)]
    role_name: Option<String>,
    #[serde(default)]
    browser_slot: Option<String>,
    #[serde(default)]
    auto_slim_cookie: Option<bool>,
    #[serde(default)]
    share_with_program: Option<bool>,
    #[serde(default)]
    fixture_values: Option<BTreeMap<String, String>>,
    #[serde(default)]
    approved_targets: Option<Vec<TargetSpec>>,
    #[serde(default)]
    upgrade_to_greybox: Option<bool>,
    #[serde(default)]
    confirm_grant: Option<bool>,
    #[serde(default)]
    context_answer: Option<String>,
    #[serde(default)]
    upload_filename: Option<String>,
    #[serde(default)]
    upload_content_utf8: Option<String>,
    #[serde(default)]
    upload_content_base64: Option<String>,
    #[serde(default)]
    operator_note: Option<String>,
    #[serde(default)]
    await_verify: Option<bool>,
}

pub(super) async fn submit_operator_action(
    State(state): State<AppState>,
    Path((id, action_id)): Path<(String, String)>,
    Json(req): Json<SubmitOperatorActionReq>,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(item) = cur.operator_actions.get(&action_id).cloned() else {
        return Err(api_err(
            StatusCode::NOT_FOUND,
            format!("operator action '{action_id}' not found"),
        ));
    };

    let can_share_with_program = cur.program_id.is_some() && !cur.policy.isolate_case_scope;
    let share_with_program = can_share_with_program && req.share_with_program.unwrap_or(true);
    let mut submission = OperatorActionSubmission {
        submitted_at_ms: now_ms(),
        operator_note: req
            .operator_note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        ..Default::default()
    };
    let mut cookie_slim_warning: Option<String> = None;

    match &item.kind {
        OperatorActionKind::CredentialDelivery {
            target_origin,
            browser_slot_hint,
            ..
        }
        | OperatorActionKind::ManualChallenge {
            target_origin,
            browser_slot_hint,
            ..
        } => {
            let eff_role = req
                .role_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| match &item.kind {
                    OperatorActionKind::CredentialDelivery { role_name, .. } => role_name.clone(),
                    _ => "browser_a".into(),
                });
            let eff_header_hint = match &item.kind {
                OperatorActionKind::CredentialDelivery { header_hint, .. } => {
                    header_hint.as_deref()
                }
                _ => Some("Cookie"),
            };
            let mut parsed_headers = parse_credential_input(
                req.raw_cookie_or_header_or_curl.as_deref(),
                req.header_name.as_deref(),
                req.header_value.as_deref(),
                eff_header_hint,
            )
            .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

            // If no raw credentials pasted, try pulling live cookies from the requested or hinted browser slot.
            let slot_name_opt = req
                .browser_slot
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(browser_slot_hint.as_deref());
            if parsed_headers.is_empty()
                && let Some(slot_name) = slot_name_opt
                && let Some(slot) = broker.browser_manager().get_slot(slot_name).await
                && let Ok(cookies) = slot.get_cookies().await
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
                    parsed_headers.insert("Cookie".into(), pairs.join("; "));
                }
            }

            if matches!(item.kind, OperatorActionKind::CredentialDelivery { .. })
                && parsed_headers.is_empty()
            {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Please paste a Cookie / Authorization header / curl command, or select an active authenticated browser slot.",
                ));
            }

            let norm_origin = normalize_web_origin_url(target_origin)
                .unwrap_or_else(|| target_origin.trim().to_string());
            if !parsed_headers.is_empty() {
                let mut vault_entries_to_sync: Vec<Value> = Vec::new();
                let (primary_name, primary_val) = if let Some(v) = parsed_headers.get("Cookie") {
                    ("Cookie".to_string(), v.clone())
                } else if let Some(v) = parsed_headers.get("Authorization") {
                    ("Authorization".to_string(), v.clone())
                } else {
                    let (k, v) = parsed_headers.iter().next().unwrap();
                    (k.clone(), v.clone())
                };
                let fp = blake3::hash(primary_val.as_bytes()).to_hex()[..12].to_string();
                let cookie_len = parsed_headers.get("Cookie").map(String::len);
                let full_entry = json!({
                    "role": eff_role,
                    "header_name": primary_name,
                    "header_value": primary_val,
                    "headers": parsed_headers,
                    "allowed_origins": [norm_origin],
                    "status": "active",
                    "notes": format!("Delivered via Operator Action {}", item.id),
                });
                broker
                    .save_vault_auth_profile(ActorRole::Operator, "operator", &full_entry)
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
                vault_entries_to_sync.push(full_entry);

                // Optimization #5: detect oversized Cookie (> 3,500 B) and auto-create `<role>_slim`.
                if let Some(full_cookie) = parsed_headers.get("Cookie")
                    && full_cookie.len() > COOKIE_SLIM_THRESHOLD_BYTES
                {
                    let auto_slim = req.auto_slim_cookie.unwrap_or(true);
                    if auto_slim && let Some(slim_cookie) = slim_cookie_header(full_cookie) {
                        let slim_role = format!("{eff_role}_slim");
                        let mut slim_headers = parsed_headers.clone();
                        slim_headers.insert("Cookie".into(), slim_cookie.clone());
                        let slim_entry = json!({
                            "role": slim_role,
                            "header_name": "Cookie",
                            "header_value": slim_cookie,
                            "headers": slim_headers,
                            "allowed_origins": [norm_origin],
                            "status": "active",
                            "notes": format!(
                                "Auto-slimmed from `{eff_role}` ({} B -> {} B) to prevent HTTP 431 / 400 Request Header Too Large",
                                full_cookie.len(),
                                slim_cookie.len()
                            ),
                        });
                        if broker
                            .save_vault_auth_profile(ActorRole::Operator, "operator", &slim_entry)
                            .is_ok()
                        {
                            submission.slim_profile_name = Some(slim_role.clone());
                            cookie_slim_warning = Some(format!(
                                "Cookie 体积 {} B 超过 3.5KB，已同步生成瘦身凭证 `{slim_role}`（{} B），完整凭证保留在 `{eff_role}`。",
                                full_cookie.len(),
                                slim_cookie.len()
                            ));
                            vault_entries_to_sync.push(slim_entry);
                        }
                    } else {
                        cookie_slim_warning = Some(format!(
                            "Cookie 体积 {} B 超过 3.5KB，如遇网关 HTTP 431/400 可精简非核心追踪 Cookie。",
                            full_cookie.len()
                        ));
                    }
                }

                // Optimization #6: optional non-destructive merge into owning AssetProgram shared Vault.
                if share_with_program && let Some(ref pid) = cur.program_id {
                    let pstore = state.program_store();
                    let existing_prog = pstore.read_shared_file(pid, "auth_profiles.json");
                    if let Ok(incoming_json) = serde_json::to_string(&vault_entries_to_sync)
                        && let Ok(merged) =
                            crate::merge_auth_profiles_json(existing_prog.as_deref(), &incoming_json)
                        && pstore
                            .write_shared_file(pid, "auth_profiles.json", &merged)
                            .is_ok()
                    {
                        submission.shared_with_program = true;
                    }
                }

                submission.vault_profile_name = Some(eff_role);
                submission.secret_fingerprint = Some(fp);
                submission.header_names = parsed_headers.keys().cloned().collect();
                submission.bound_origins = vec![norm_origin];
                submission.cookie_bytes = cookie_len;
            }
        }

        OperatorActionKind::DataOrEnvPrep { owner_role, .. } => {
            let fixtures = req.fixture_values.clone().unwrap_or_default();
            if fixtures.is_empty() && submission.operator_note.is_none() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Please supply at least one fixture value or confirmation note.",
                ));
            }
            if !fixtures.is_empty() {
                let owner = owner_role.clone().unwrap_or_else(|| "operator".into());
                let dom_fixtures: Vec<DomainFixture> = fixtures
                    .iter()
                    .map(|(k, v)| DomainFixture {
                        entity_type: k.clone(),
                        id_value: v.clone(),
                        owner_role: owner.clone(),
                        created_by_holmes: false,
                        verified: true,
                        tombstoned: false,
                        credential_epoch: cur.credential_epoch,
                    })
                    .collect();
                broker
                    .store()
                    .update_domain_fixtures(
                        ActorRole::Operator,
                        "operator",
                        dom_fixtures,
                        BTreeSet::new(),
                    )
                    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
                submission.fixture_values = fixtures;
            }
        }

        OperatorActionKind::ExplicitGrant { .. } => {
            if req.confirm_grant == Some(false) {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Explicit grant requires `confirm_grant: true`.",
                ));
            }
        }

        OperatorActionKind::ScopeExpansion {
            proposed_targets,
            allow_greybox_online_upgrade,
            ..
        } => {
            let chosen_targets = match req.approved_targets {
                Some(t) if !t.is_empty() => t,
                _ => proposed_targets.clone(),
            };
            if chosen_targets.is_empty() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Please select at least one target to add to Case scope.",
                ));
            }
            let expanded = holmes_kernel::expand_target_specs(chosen_targets)
                .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
            let has_network_target = expanded.iter().any(|t| {
                matches!(
                    t,
                    TargetSpec::WebOrigin { .. }
                        | TargetSpec::DomainWildcard { .. }
                        | TargetSpec::HostPort { .. }
                        | TargetSpec::Cidr { .. }
                )
            });
            let keys: Vec<String> = expanded.iter().map(TargetSpec::canonical_key).collect();
            broker
                .store()
                .update_targets_latest(
                    expanded.clone(),
                    Vec::new(),
                    format!("Operator approved ScopeExpansion via action {}", item.id),
                )
                .map_err(|e| api_err(StatusCode::CONFLICT, e.to_string()))?;
            if share_with_program && let Some(ref pid) = cur.program_id {
                if state
                    .program_store()
                    .update_targets(pid, expanded, Vec::new())
                    .is_ok()
                {
                    submission.shared_with_program = true;
                }
            }
            submission.approved_target_keys = keys;
            submission.upgraded_to_greybox = has_network_target
                && req
                    .upgrade_to_greybox
                    .unwrap_or(*allow_greybox_online_upgrade || cur.has_repo_target());
        }

        OperatorActionKind::ContextOrFileDelivery {
            target_workspace_path,
            ..
        } => {
            let ans = req
                .context_answer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let mut saved_rel: Option<String> = None;
            if let Some(raw_name) = req
                .upload_filename
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or(target_workspace_path.as_deref())
                && (req.upload_content_utf8.is_some() || req.upload_content_base64.is_some())
            {
                let safe_name = sanitize_context_filename(raw_name).ok_or_else(|| {
                    api_err(StatusCode::BAD_REQUEST, "invalid upload_filename")
                })?;
                let bytes = if let Some(ref b64) = req.upload_content_base64 {
                    decode_standard_base64(b64)
                        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?
                } else {
                    req.upload_content_utf8
                        .as_deref()
                        .unwrap_or_default()
                        .as_bytes()
                        .to_vec()
                };
                if bytes.len() > MAX_OPERATOR_CONTEXT_UPLOAD_BYTES {
                    return Err(api_err(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "uploaded context file exceeds 2 MiB limit",
                    ));
                }
                let rel = format!("operator_context/{safe_name}");
                let ctx_dir = broker.store().workspace_dir().join("operator_context");
                std::fs::create_dir_all(&ctx_dir)
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                let dest = ctx_dir.join(&safe_name);
                std::fs::write(&dest, &bytes)
                    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                saved_rel = Some(rel);
            }
            if ans.is_none() && saved_rel.is_none() && submission.operator_note.is_none() {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "Please provide a text answer or upload a supplemental context file.",
                ));
            }
            submission.context_answer = ans;
            submission.saved_workspace_path = saved_rel;
        }
    }

    let st_sub = broker
        .store()
        .submit_operator_action(ActorRole::Operator, "operator", &action_id, submission)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: st_sub.case_id.clone(),
        revision: st_sub.revision,
    });

    // Trigger verification immediately: dispatch via live MissionHandle when running (unless
    // `await_verify=true`), or run `verify_operator_action_once` directly when stopped/paused!
    let live_mission = get_running_mission_handle(&state, &id).await;
    let mut verified_sync: Option<bool> = None;
    if let Some(handle) = live_mission
        && !req.await_verify.unwrap_or(false)
    {
        record_operator_inbox_system_chat(
            &broker,
            format!(
                "📥 **[人工协助已提交 · 正在自动验证]** `{}` — 后台验证器已启动。",
                item.title
            ),
        );
        handle.verify_operator_action(action_id.clone());
    } else {
        let fast_prov =
            resolve_optional_fast_provider(&state, st_sub.policy.preferred_provider_id.as_deref())
                .await;
        let passed = verify_operator_action_once(&broker, fast_prov, &action_id)
            .await
            .unwrap_or(false);
        verified_sync = Some(passed);
    }

    let latest = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "revision": latest.revision,
        "pending_count": latest.pending_operator_actions_count(),
        "verified_sync": verified_sync,
        "cookie_slim_warning": cookie_slim_warning,
        "item": latest.operator_actions.get(&action_id),
    })))
}

#[derive(Deserialize, Default)]
pub(super) struct ReverifyOperatorActionReq {
    #[serde(default)]
    await_verify: Option<bool>,
}

pub(super) async fn reverify_operator_action(
    State(state): State<AppState>,
    Path((id, action_id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req: ReverifyOperatorActionReq = if body.iter().all(u8::is_ascii_whitespace) {
        ReverifyOperatorActionReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    };
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let cur = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !cur.operator_actions.contains_key(&action_id) {
        return Err(api_err(
            StatusCode::NOT_FOUND,
            format!("operator action '{action_id}' not found"),
        ));
    }

    let live_mission = get_running_mission_handle(&state, &id).await;
    let mut verified_sync: Option<bool> = None;
    if let Some(handle) = live_mission
        && !req.await_verify.unwrap_or(false)
    {
        handle.verify_operator_action(action_id.clone());
    } else {
        let fast_prov =
            resolve_optional_fast_provider(&state, cur.policy.preferred_provider_id.as_deref())
                .await;
        let passed = verify_operator_action_once(&broker, fast_prov, &action_id)
            .await
            .unwrap_or(false);
        verified_sync = Some(passed);
    }

    let latest = broker
        .store()
        .read_arc()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "revision": latest.revision,
        "pending_count": latest.pending_operator_actions_count(),
        "verified_sync": verified_sync,
        "item": latest.operator_actions.get(&action_id),
    })))
}

#[derive(Deserialize, Default)]
pub(super) struct ReasonReq {
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn decline_operator_action(
    State(state): State<AppState>,
    Path((id, action_id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req: ReasonReq = if body.iter().all(u8::is_ascii_whitespace) {
        ReasonReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    };
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let title = broker
        .store()
        .read_arc()
        .ok()
        .and_then(|s| s.operator_actions.get(&action_id).map(|i| i.title.clone()))
        .unwrap_or_else(|| action_id.clone());
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Operator declined this prerequisite")
        .to_string();
    let updated = broker
        .store()
        .close_operator_action(
            ActorRole::Operator,
            "operator",
            &action_id,
            OperatorActionStatus::Declined,
            reason.clone(),
            now_ms(),
        )
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    record_operator_inbox_system_chat(
        &broker,
        format!("⏭ **[人工协助已跳过]** `{title}` — {reason}（已剪枝受阻意图，不会重复请求）"),
    );
    Ok(Json(json!({
        "ok": true,
        "revision": updated.revision,
        "pending_count": updated.pending_operator_actions_count(),
        "item": updated.operator_actions.get(&action_id),
    })))
}

pub(super) async fn reopen_operator_action(
    State(state): State<AppState>,
    Path((id, action_id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> std::result::Result<Json<Value>, (StatusCode, Json<Value>)> {
    let req: ReasonReq = if body.iter().all(u8::is_ascii_whitespace) {
        ReasonReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?
    };
    let Some(broker) = state.ensure_live_broker(&id).await else {
        return Err(api_err(StatusCode::NOT_FOUND, "case not found"));
    };
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Reopened by Operator")
        .to_string();
    let updated = broker
        .store()
        .reopen_operator_action(ActorRole::Operator, "operator", &action_id, reason, now_ms())
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: updated.case_id.clone(),
        revision: updated.revision,
    });
    Ok(Json(json!({
        "ok": true,
        "revision": updated.revision,
        "pending_count": updated.pending_operator_actions_count(),
        "item": updated.operator_actions.get(&action_id),
    })))
}
