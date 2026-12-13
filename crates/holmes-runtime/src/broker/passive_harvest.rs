//! Passive fixture harvesting, login `2xx` session auto-persistence, and JS bundle internal URL discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use holmes_kernel::{ActorRole, CaseState, EndpointObservation};
use url::Url;

use super::RuntimeBroker;

impl RuntimeBroker {
    #[allow(clippy::too_many_arguments)]
    pub fn harvest_passive_fixtures_and_login_session(
        &self,
        state: &Arc<CaseState>,
        obs: &EndpointObservation,
        eff_url: &Url,
        method_upper: &str,
        auth_role: Option<&str>,
        sent_headers: &BTreeMap<String, String>,
        req_body: Option<&str>,
        status_code: u16,
        resp_headers: &BTreeMap<String, String>,
        set_cookies: &[String],
        resp_body_full: &str,
        resp_body_preview: &str,
        artifact_hash: &str,
    ) -> Option<Arc<CaseState>> {
        let mut latest_state: Option<Arc<CaseState>> = None;

        let eff_path_with_query = match eff_url.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}", eff_url.path()),
            _ => eff_url.path().to_string(),
        };

        // 1. Passive `DomainFixtureBag` & internal target candidate harvesting.
        {
            let snap = latest_state
                .as_ref()
                .cloned()
                .unwrap_or_else(|| Arc::clone(state));
            let mut bag = snap.fixture_bag.clone();
            if method_upper == "DELETE" {
                let tombstoned = bag.mark_deleted_on_path(&eff_path_with_query);
                if tombstoned > 0 {
                    let delta_fixtures: Vec<holmes_kernel::DomainFixture> = bag
                        .fixtures
                        .into_iter()
                        .filter(|f| !snap.fixture_bag.fixtures.contains(f))
                        .collect();
                    if !delta_fixtures.is_empty()
                        && let Ok(next) = self.store.update_domain_fixtures(
                            ActorRole::Runtime,
                            "runtime-broker",
                            delta_fixtures,
                            BTreeSet::new(),
                        )
                    {
                        latest_state = Some(next);
                    }
                }
            } else {
                let is_write_creation = matches!(method_upper, "POST" | "PUT");
                let trimmed = resp_body_full.trim();
                let json_input = if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    trimmed
                } else {
                    ""
                };
                let _ = bag.harvest_from_json_response(
                    &obs.origin,
                    &eff_path_with_query,
                    method_upper,
                    &obs.role,
                    is_write_creation,
                    json_input,
                    snap.credential_epoch,
                );
                let path_lc = eff_url.path().to_ascii_lowercase();
                if json_input.is_empty()
                    && !trimmed.is_empty()
                    && (path_lc.ends_with(".js") || path_lc.ends_with(".mjs"))
                {
                    harvest_js_bundle_internal_urls(
                        &obs.origin,
                        trimmed,
                        &mut bag.internal_target_candidates,
                    );
                }
                let delta_fixtures: Vec<holmes_kernel::DomainFixture> = bag
                    .fixtures
                    .into_iter()
                    .filter(|f| !snap.fixture_bag.fixtures.contains(f))
                    .collect();
                let delta_internal: BTreeSet<String> = bag
                    .internal_target_candidates
                    .difference(&snap.fixture_bag.internal_target_candidates)
                    .cloned()
                    .collect();
                if (!delta_fixtures.is_empty() || !delta_internal.is_empty())
                    && let Ok(next) = self.store.update_domain_fixtures(
                        ActorRole::Runtime,
                        "runtime-broker",
                        delta_fixtures,
                        delta_internal,
                    )
                {
                    latest_state = Some(next);
                }
            }
        }

        // 2. Vault-safe `ParameterDataflowGraph` schema + `SecretMaterialRef` harvesting (`v4.5` Wave 1C).
        {
            let snap = latest_state
                .as_ref()
                .cloned()
                .unwrap_or_else(|| Arc::clone(state));
            let slot_tag = auth_role.unwrap_or("default");
            let mut secret_refs = self.session_bus.store_set_cookies(
                &obs.origin,
                slot_tag,
                Some(&obs.role),
                snap.credential_epoch,
                set_cookies,
                obs.execution_id.as_deref(),
            );
            for (hk, hv) in resp_headers {
                if crate::session_bus::is_csrf_or_nonce_name(hk) && !hv.trim().is_empty() {
                    secret_refs.push(self.session_bus.store_ephemeral_secret(
                        &obs.origin,
                        slot_tag,
                        &obs.role,
                        snap.credential_epoch,
                        hk,
                        hv.trim(),
                        obs.execution_id.as_deref(),
                    ));
                }
            }
            if (200..300).contains(&status_code) {
                let _ = self.session_bus.record_protected_endpoint_2xx(
                    &obs.origin,
                    slot_tag,
                    eff_url.path(),
                );
            }
            if let Some(ref exec_id) = obs.execution_id {
                let resp_keys: Vec<String> =
                    EndpointObservation::extract_json_body_keys(Some(resp_body_full))
                        .into_iter()
                        .collect();
                if (!resp_keys.is_empty() || !secret_refs.is_empty())
                    && let Ok(next) = self.store.record_parameter_dataflow_observed(
                        ActorRole::Runtime,
                        "runtime-broker",
                        exec_id.clone(),
                        resp_keys,
                        secret_refs,
                    )
                {
                    latest_state = Some(next);
                }
            }
        }

        // 3. Login `2xx` session auto-persistence into Case vault + verified `auth_session` Primitive.
        let snap = latest_state
            .as_ref()
            .cloned()
            .unwrap_or_else(|| Arc::clone(state));
        if let Some(next) = self.maybe_auto_persist_login_session(
            &snap,
            obs,
            eff_url,
            method_upper,
            auth_role,
            sent_headers,
            req_body,
            status_code,
            resp_headers,
            set_cookies,
            resp_body_full,
            resp_body_preview,
            artifact_hash,
        ) {
            latest_state = Some(next);
        }

        latest_state
    }

    #[allow(clippy::too_many_arguments)]
    fn maybe_auto_persist_login_session(
        &self,
        state: &CaseState,
        obs: &EndpointObservation,
        eff_url: &Url,
        method_upper: &str,
        auth_role: Option<&str>,
        sent_headers: &BTreeMap<String, String>,
        req_body: Option<&str>,
        status_code: u16,
        resp_headers: &BTreeMap<String, String>,
        set_cookies: &[String],
        resp_body_full: &str,
        resp_body_preview: &str,
        artifact_hash: &str,
    ) -> Option<Arc<CaseState>> {
        if !(200..300).contains(&status_code)
            || artifact_hash.len() != 64
            || obs.envelope_verdict == Some(holmes_kernel::EnvelopeVerdict::BusinessDenied)
            || obs.response_envelope_deny_hint
            || crate::telemetry::is_anonymous_or_failed_auth_response(
                status_code,
                resp_headers,
                resp_body_preview,
            )
        {
            return None;
        }

        let on_auth_endpoint = is_auth_issuance_endpoint(eff_url.path());
        let eff_op = obs.effective_operation();
        let is_post_rpc_auth_op = method_upper == "POST"
            && (is_auth_issuance_operation(&eff_op)
                || extract_req_rpc_operation_hint(req_body)
                    .as_deref()
                    .is_some_and(is_auth_issuance_operation));
        let classify_ctx_path = if !on_auth_endpoint && is_post_rpc_auth_op {
            format!(
                "{}/__rpc_login/{}",
                eff_url.path().trim_end_matches('/'),
                eff_op
            )
        } else {
            eff_url.path().to_string()
        };
        let hybrid_verdict = crate::session_bus::classify_hybrid_login_exchange(
            &classify_ctx_path,
            method_upper,
            status_code,
            set_cookies,
            resp_body_full,
        );
        if matches!(
            hybrid_verdict,
            crate::session_bus::HybridLoginVerdict::CsrfOrNonceRejected { .. }
        ) {
            return None;
        }
        if !on_auth_endpoint {
            let allowed_custom_rpc = if is_post_rpc_auth_op {
                matches!(
                    hybrid_verdict,
                    crate::session_bus::HybridLoginVerdict::TentativeSessionIssued { .. }
                        | crate::session_bus::HybridLoginVerdict::VerifiedAuthenticatedSession { .. }
                )
            } else {
                method_upper == "POST"
                    && matches!(
                        hybrid_verdict,
                        crate::session_bus::HybridLoginVerdict::TentativeSessionIssued {
                            has_jwt_structure: true,
                            has_httponly_session_cookie: true,
                            ..
                        }
                    )
            };
            if !allowed_custom_rpc {
                return None;
            }
        }

        let query_lc = eff_url.query().unwrap_or("").to_ascii_lowercase();
        let is_sso_callback_get = matches!(method_upper, "GET" | "HEAD")
            && ["code=", "ticket=", "id_token=", "token=", "samlresponse="]
                .iter()
                .any(|kw| query_lc.contains(kw));
        let is_mutating_method = !matches!(method_upper, "GET" | "HEAD" | "OPTIONS");

        let had_auth_hdr = sent_headers.keys().any(|k| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "authorization" | "cookie" | "x-auth-token" | "x-access-token" | "x-api-key"
            )
        });
        let was_unauth_role = auth_role.is_none_or(|r| holmes_kernel::is_synthetic_role(r.trim()));
        let req_has_login_fields = req_body.is_some_and(|b| {
            let lc = b.to_ascii_lowercase();
            [
                "password",
                "passwd",
                "pwd",
                "username",
                "grant_type",
                "client_secret",
                "refresh_token",
                "otp",
                "passcode",
            ]
            .iter()
            .any(|kw| lc.contains(kw))
        });
        if !(was_unauth_role || !had_auth_hdr || req_has_login_fields) {
            return None;
        }

        let auth_cookies = extract_auth_cookies_for_vault(set_cookies, is_mutating_method);
        let (bearer_token, resp_user_hint) = extract_json_auth_token_and_hint(resp_body_full);

        // Plain `GET /login` without SSO callback query or JSON token issuance must never mint a vault profile.
        if !is_mutating_method && !is_sso_callback_get && bearer_token.is_none() {
            return None;
        }
        if auth_cookies.is_empty() && bearer_token.is_none() {
            return None;
        }

        let origin = holmes_kernel::normalize_web_origin_url(eff_url.as_str())
            .unwrap_or_else(|| eff_url.origin().ascii_serialization());
        let cookie_str = (!auth_cookies.is_empty()).then(|| auth_cookies.join("; "));

        let mut hdr_map = serde_json::Map::new();
        if let Some(ref cs) = cookie_str {
            hdr_map.insert("Cookie".into(), serde_json::Value::String(cs.clone()));
        }
        if let Some(ref bt) = bearer_token {
            hdr_map.insert(
                "Authorization".into(),
                serde_json::Value::String(format!("Bearer {bt}")),
            );
        }

        let mut probe_obj = serde_json::Map::new();
        if let Some(ref cs) = cookie_str {
            probe_obj.insert("cookies".into(), serde_json::Value::String(cs.clone()));
        }
        if let Some(ref bt) = bearer_token {
            probe_obj.insert("bearer".into(), serde_json::Value::String(bt.clone()));
        }
        probe_obj.insert("headers".into(), serde_json::Value::Object(hdr_map.clone()));

        let short_fp = crate::vault::compute_vault_entry_secret_fingerprint(&probe_obj);
        if short_fp.is_empty() {
            return None;
        }

        let role_hint = auth_role
            .map(str::trim)
            .filter(|r| !r.is_empty() && !holmes_kernel::is_synthetic_role(r))
            .and_then(sanitize_auto_session_hint)
            .or_else(|| extract_req_login_user_hint(req_body))
            .or_else(|| {
                resp_user_hint
                    .as_deref()
                    .and_then(sanitize_auto_session_hint)
            });

        let profile_id = match role_hint {
            Some(ref hint) if !hint.is_empty() => {
                format!("auto_session_{hint}_{}", &short_fp[..6.min(short_fp.len())])
            }
            _ => format!("auto_session_{short_fp}"),
        };

        {
            let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let existing = crate::vault::ensure_case_vault_synced(&self.store).ok()?;
            if crate::vault::vault_contains_session_secret(
                &existing,
                &probe_obj,
                &auth_cookies,
                bearer_token.as_deref(),
            ) {
                return None;
            }
            // Deduplicate passive login-enumeration churn (`v4.2`): if an active `auto_login_2xx`
            // profile already exists for the same principal `role_hint` on `origin`, or the
            // per-origin auto-capture cap is reached (`2` when `< 2` active configured roles exist
            // on `origin`, else `4`), skip minting throwaway auto-profiles.
            let matches_origin = |item: &serde_json::Value| -> bool {
                item.get("allowed_origins")
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|o| o.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&origin)))
                    })
            };
            let configured_origin_roles = existing
                .iter()
                .filter(|item| {
                    item.get("source").and_then(|v| v.as_str()) != Some("auto_login_2xx")
                        && item
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("active")
                            .eq_ignore_ascii_case("active")
                        && (matches_origin(item)
                            || item
                                .get("allowed_origins")
                                .and_then(|v| v.as_array())
                                .is_none_or(|arr| arr.is_empty()))
                })
                .count();
            let same_origin_auto_count = existing
                .iter()
                .filter(|item| {
                    item.get("source").and_then(|v| v.as_str()) == Some("auto_login_2xx")
                        && matches_origin(item)
                })
                .count();
            let cap = if configured_origin_roles < 2 { 2 } else { 4 };
            if same_origin_auto_count >= cap {
                return None;
            }
            if let Some(ref hint) = role_hint
                && !hint.is_empty()
            {
                let prefix = format!("auto_session_{hint}_");
                let same_principal_exists = existing.iter().any(|item| {
                    item.get("source").and_then(|v| v.as_str()) == Some("auto_login_2xx")
                        && item
                            .get("role")
                            .or_else(|| item.get("id"))
                            .and_then(|v| v.as_str())
                            .is_some_and(|r| r.starts_with(&prefix))
                });
                if same_principal_exists {
                    return None;
                }
            }
            let mut entry_json = serde_json::json!({
                "id": profile_id,
                "role": profile_id,
                "allowed_origins": [origin],
                "cookies": cookie_str,
                "bearer": bearer_token,
                "headers": hdr_map,
                "login_url": eff_url.as_str(),
                "source": "auto_login_2xx",
                "source_artifact_hash": artifact_hash,
                "self_issuable": true,
                "status": "active",
                "verified": true,
                "notes": format!("Auto-persisted from {} {}", method_upper, eff_url.path()),
            });
            if let Some(obj) = entry_json.as_object_mut() {
                let ts = crate::vault_structure::describe_vault_entry_structure(obj);
                obj.insert("token_structure".into(), serde_json::Value::String(ts));
            }
            let raw_arr = serde_json::to_string(&serde_json::json!([entry_json])).ok()?;
            crate::vault::persist_case_vault_and_projection(&self.store, &raw_arr, false).ok()?;
        }

        let prim_id = format!("prim-auto-session-{short_fp}");
        if state.primitives.contains_key(&prim_id) {
            return None;
        }
        let envelope_tag = {
            let probe_obj = serde_json::json!({
                "cookies": cookie_str,
                "bearer": bearer_token,
                "headers": hdr_map,
                "source_artifact_hash": artifact_hash,
                "self_issuable": true,
            });
            probe_obj
                .as_object()
                .map(crate::vault_structure::format_vault_envelope_provenance)
                .unwrap_or_else(|| "envelope=unknown".into())
        };
        self.store
            .record_primitive(
                ActorRole::Runtime,
                "runtime-broker",
                holmes_kernel::Primitive {
                    id: prim_id,
                    kind: "auth_session".into(),
                    target: origin,
                    summary: format!(
                        "[{envelope_tag}] Verified login session auto-persisted into Vault profile `{profile_id}` via {} {}",
                        method_upper,
                        eff_url.path()
                    ),
                    conditions: Vec::new(),
                    artifact_hashes: [artifact_hash.to_string()].into(),
                    reusable_tool_id: None,
                    verified: true,
                    invalidated: false,
                    invalidated_reason: None,
                    recorded_at_revision: 0,
                },
            )
            .ok()
    }
}

fn is_auth_issuance_operation(op: &str) -> bool {
    let lc = op.trim().to_ascii_lowercase();
    if lc.is_empty() || lc == EndpointObservation::DEFAULT_OPERATION {
        return false;
    }
    if ["logout", "log_out", "signout", "sign_out", "revoke"]
        .iter()
        .any(|kw| lc.contains(kw))
    {
        return false;
    }
    [
        "login",
        "signin",
        "sign_in",
        "sign-in",
        "authenticate",
        "issue_token",
        "issuetoken",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

fn extract_req_rpc_operation_hint(req_body: Option<&str>) -> Option<String> {
    let raw = req_body?.trim();
    if !raw.starts_with('{') || raw.len() > 64 * 1024 {
        return None;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return None;
    };
    for key in ["action", "op", "operation", "method", "cmd", "command"] {
        if let Some(val) = map.get(key).and_then(serde_json::Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed.len() <= 128 {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn is_auth_issuance_endpoint(path: &str) -> bool {
    let norm = holmes_kernel::model::normalize_rule_path(path).to_ascii_lowercase();
    for raw_seg in norm.split('/').filter(|s| !s.is_empty()) {
        let seg = raw_seg
            .rsplit_once('.')
            .map(|(stem, _)| stem)
            .unwrap_or(raw_seg);
        if matches!(
            seg,
            "login"
                | "signin"
                | "sign-in"
                | "sign_in"
                | "auth"
                | "authenticate"
                | "token"
                | "tokens"
                | "accesstoken"
                | "access_token"
                | "access-token"
                | "oauth"
                | "oauth2"
                | "session"
                | "sessions"
                | "jwt"
                | "sso"
                | "cas"
                | "saml"
                | "callback"
        ) || seg.ends_with("login")
            || seg.ends_with("signin")
            || seg.ends_with("accesstoken")
        {
            return true;
        }
    }
    false
}

fn extract_auth_cookies_for_vault(set_cookies: &[String], is_mutating_method: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw in set_cookies {
        let mut parts = raw.split(';');
        let Some(first_pair) = parts.next().map(str::trim) else {
            continue;
        };
        let Some((name_raw, val_raw)) = first_pair.split_once('=') else {
            continue;
        };
        let name = name_raw.trim();
        let val = val_raw.trim().trim_matches('"');
        if name.is_empty()
            || val.len() < 4
            || matches!(
                val.to_ascii_lowercase().as_str(),
                "deleted" | "null" | "none" | "false" | "0" | "expired" | "empty"
            )
            || crate::vault::is_masked_secret_placeholder(val)
        {
            continue;
        }
        let lc = name.to_ascii_lowercase();
        if [
            "csrf",
            "xsrf",
            "_ga",
            "_gid",
            "locale",
            "lang",
            "theme",
            "pref",
            "anon",
            "guest",
            "visitor",
            "track",
            "uuid",
            "device",
            "trace",
            "captcha",
            "remember_username",
        ]
        .iter()
        .any(|noise| lc.contains(noise))
        {
            continue;
        }
        let is_jwt = crate::telemetry::is_genuine_auth_jwt(val);
        // Reject Flask `itsdangerous` `eyJ...` signed CSRF blobs that are not genuine auth JWTs.
        if val.starts_with("eyJ") && !is_jwt {
            continue;
        }
        let has_httponly = parts.any(|attr| attr.trim().eq_ignore_ascii_case("httponly"));
        let has_auth_name = [
            "sess", "sid", "token", "jwt", "sso", "auth", "ticket", "cred", "login", "user", "key",
        ]
        .iter()
        .any(|kw| lc.contains(kw));
        if is_jwt || has_auth_name || (is_mutating_method && has_httponly && val.len() >= 12) {
            let pair = format!("{name}={val}");
            if !out.contains(&pair) {
                out.push(pair);
            }
        }
    }
    out
}

fn sanitize_auto_session_hint(raw: &str) -> Option<String> {
    let local = raw.trim().split('@').next().unwrap_or("").trim();
    let cleaned: String = local
        .chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() {
                Some(c.to_ascii_lowercase())
            } else if matches!(c, '_' | '-') {
                Some(c)
            } else {
                None
            }
        })
        .take(20)
        .collect();
    let trimmed = cleaned.trim_matches(['_', '-']).to_string();
    (!trimmed.is_empty() && !holmes_kernel::is_synthetic_role(&trimmed)).then_some(trimmed)
}

fn extract_req_login_user_hint(req_body: Option<&str>) -> Option<String> {
    let raw = req_body?.trim();
    if raw.starts_with('{')
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw)
    {
        for key in ["username", "user", "email", "account", "login", "role"] {
            if let Some(val) = map.get(key).and_then(serde_json::Value::as_str)
                && let Some(h) = sanitize_auto_session_hint(val)
            {
                return Some(h);
            }
        }
    }
    None
}

fn extract_json_auth_token_and_hint(resp_body: &str) -> (Option<String>, Option<String>) {
    let trimmed = resp_body.trim();
    if !trimmed.starts_with('{') || trimmed.len() > 256 * 1024 {
        return (None, None);
    }
    let Ok(root) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return (None, None);
    };

    fn walk(
        val: &serde_json::Value,
        depth: usize,
        found_tok: &mut Option<String>,
        found_hint: &mut Option<String>,
    ) {
        if depth > 3 {
            return;
        }
        let Some(map) = val.as_object() else {
            return;
        };
        for (k, v) in map {
            let kl = k.trim().to_ascii_lowercase().replace('-', "_");
            if found_tok.is_none()
                && matches!(
                    kl.as_str(),
                    "access_token"
                        | "accesstoken"
                        | "token"
                        | "jwt"
                        | "id_token"
                        | "idtoken"
                        | "auth_token"
                        | "authtoken"
                        | "bearer_token"
                        | "bearer"
                        | "session_token"
                )
                && let Some(raw_s) = v.as_str()
            {
                let clean = raw_s
                    .trim()
                    .strip_prefix("Bearer ")
                    .or_else(|| raw_s.trim().strip_prefix("bearer "))
                    .unwrap_or(raw_s.trim())
                    .trim();
                let lc_val = clean.to_ascii_lowercase();
                if clean.len() >= 8
                    && clean.len() <= 4096
                    && !clean.chars().any(char::is_whitespace)
                    && !crate::vault::is_masked_secret_placeholder(clean)
                    && !matches!(
                        lc_val.as_str(),
                        "undefined" | "null" | "none" | "false" | "true"
                    )
                {
                    *found_tok = Some(clean.to_string());
                }
            }
            if found_hint.is_none()
                && matches!(kl.as_str(), "role" | "username" | "user" | "account")
                && let Some(s) = v.as_str()
                && let Some(h) = sanitize_auto_session_hint(s)
            {
                *found_hint = Some(h);
            }
        }
        for container in [
            "data", "result", "payload", "auth", "session", "tokens", "user",
        ] {
            if let Some(sub) = map.get(container)
                && sub.is_object()
            {
                walk(sub, depth + 1, found_tok, found_hint);
            }
        }
    }

    let mut tok = None;
    let mut hint = None;
    walk(&root, 0, &mut tok, &mut hint);
    (tok, hint)
}

fn harvest_js_bundle_internal_urls(origin: &str, js_text: &str, candidates: &mut BTreeSet<String>) {
    if candidates.len() >= 64 {
        return;
    }
    let origin_hp = Url::parse(origin).ok().map(|u| {
        (
            u.host_str().unwrap_or("").to_ascii_lowercase(),
            u.port_or_known_default(),
        )
    });
    let slice = &js_text[..js_text.floor_char_boundary(js_text.len().min(512 * 1024))];
    for prefix in ["http://", "https://"] {
        let mut search_from = 0usize;
        while let Some(rel) = slice[search_from..].find(prefix) {
            if candidates.len() >= 64 {
                return;
            }
            let start = search_from + rel;
            let rest = &slice[start..];
            let end_offset = rest
                .find(|c: char| {
                    c.is_whitespace()
                        || c.is_control()
                        || matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | '<' | '>' | ';')
                })
                .unwrap_or(rest.len())
                .min(256);
            let url_cand = rest[..end_offset].trim_end_matches([',', '.']);
            if let Ok(u) = Url::parse(url_cand)
                && let Some(h) = u.host_str()
            {
                let same_origin = origin_hp.as_ref().is_some_and(|(oh, op)| {
                    oh.eq_ignore_ascii_case(h) && *op == u.port_or_known_default()
                });
                let h_clean = h.trim_matches(['[', ']']).to_ascii_lowercase();
                let is_internal = h_clean == "localhost"
                    || h_clean.ends_with(".localhost")
                    || h_clean.ends_with(".internal")
                    || h_clean.ends_with(".local")
                    || h_clean.ends_with(".svc")
                    || h_clean.ends_with(".cluster.local")
                    || h_clean.ends_with(".intranet")
                    || h_clean.ends_with(".corp")
                    || h_clean.ends_with(".lan")
                    || h_clean.parse::<IpAddr>().is_ok_and(|ip| match ip {
                        IpAddr::V4(v4) => {
                            v4.is_loopback()
                                || v4.is_private()
                                || v4.is_link_local()
                                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
                        }
                        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
                    });
                if !same_origin && is_internal {
                    candidates.insert(url_cand.to_string());
                }
            }
            search_from = start + prefix.len();
        }
    }
}
