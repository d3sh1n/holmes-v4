use super::{extract_mcp_json_payload, is_login_or_blank_url};
use crate::tools::{
    ToolContext, ToolExecutor, opt_str, opt_str_vec, resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{ActorRole, AssetPromotionStatus, Primitive, TargetSpec};
use holmes_runtime::RuntimeBroker;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct ParsedCurlAuth {
    url: Option<String>,
    origin_hint: Option<String>,
    headers: BTreeMap<String, String>,
    cookies: Option<String>,
}

fn split_posix_curl_tokens(raw: &str) -> Vec<String> {
    let cleaned = raw.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cleaned.chars().peekable();
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' => in_single = true,
                '"' => in_double = true,
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                ch if ch.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                ch => cur.push(ch),
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn parse_curl_auth_material(curl_cmd: &str) -> ParsedCurlAuth {
    let mut out = ParsedCurlAuth::default();
    let tokens = split_posix_curl_tokens(curl_cmd);
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok.eq_ignore_ascii_case("curl") && i == 0 {
            i += 1;
            continue;
        }
        if matches!(tok, "--url") {
            if let Some(u) = tokens.get(i + 1) {
                out.url = Some(u.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok.strip_prefix("--url=") {
            out.url = Some(rest.to_string());
            i += 1;
            continue;
        } else if matches!(tok, "-H" | "--header") {
            if let Some(h) = tokens.get(i + 1)
                && let Some((k, v)) = h.split_once(':')
            {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("cookie") {
                    out.cookies = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("origin")
                    || (key.eq_ignore_ascii_case("referer") && out.origin_hint.is_none())
                {
                    out.origin_hint = holmes_runtime::normalize_origin_entry(val);
                } else if !key.is_empty() && !val.is_empty() {
                    let kl = key.to_ascii_lowercase();
                    if kl == "authorization"
                        || kl.contains("token")
                        || kl.contains("auth")
                        || kl.contains("csrf")
                        || kl.contains("xsrf")
                        || kl.contains("session")
                        || kl.contains("api-key")
                        || kl.contains("apikey")
                    {
                        out.headers.insert(key.to_string(), val.to_string());
                    }
                }
            }
            i += 2;
            continue;
        } else if matches!(tok, "-b" | "--cookie") {
            if let Some(c) = tokens.get(i + 1) {
                out.cookies = Some(c.trim().to_string());
            }
            i += 2;
            continue;
        } else if !tok.starts_with('-')
            && out.url.is_none()
            && (tok.starts_with("http://") || tok.starts_with("https://"))
        {
            out.url = Some(tok.to_string());
        }
        i += 1;
    }
    out
}

fn is_third_party_telemetry_host(host: &str) -> bool {
    let lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let known_collectors = [
        "google-analytics.com",
        "doubleclick.net",
        "googletagmanager.com",
        "sensorsdata.cn",
        "umeng.com",
        "clarity.ms",
        "hm.baidu.com",
        "sentry.io",
        "segment.io",
        "mixpanel.com",
        "amplitude.com",
    ];
    if known_collectors
        .iter()
        .any(|d| lc == *d || lc.ends_with(&format!(".{d}")))
    {
        return true;
    }
    let first_label = lc.split('.').next().unwrap_or("");
    matches!(
        first_label,
        "mcs" | "telemetry" | "beacon" | "analytics" | "metrics" | "tracking" | "collect"
    )
}

fn cookie_string_has_auth_material(cookie_str: &str) -> bool {
    for part in cookie_str.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() || holmes_runtime::is_masked_secret_placeholder(val) {
            continue;
        }
        if val.starts_with("eyJ") && val.split('.').count() == 3 {
            return true;
        }
        if matches!(
            kl.as_str(),
            "csrf" | "csrftoken" | "xsrf-token" | "_csrf" | "_ga" | "_gid" | "_fbp"
        ) || kl.starts_with("utm_")
            || kl.starts_with("monitor_")
            || kl.contains("uuid")
            || kl == "hasuserbehavior"
        {
            continue;
        }
        if [
            "sess", "sid", "token", "jwt", "sso", "auth", "ticket", "digest", "userinfo",
            "credential", "remember",
        ]
        .iter()
        .any(|kw| kl.contains(kw))
        {
            return true;
        }
    }
    false
}

fn looks_like_non_http_loot_dsn(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    [
        "mysql://",
        "postgres://",
        "postgresql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "mqtt://",
        "mqtts://",
        "amqp://",
        "amqps://",
        "jdbc:",
        "ssh://",
    ]
    .iter()
    .any(|pfx| lc.starts_with(pfx))
}

impl ToolExecutor {
    pub(super) fn execute_save_auth_profile(
        &self,
        ctx: &ToolContext,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        let raw_role = opt_str(&args, "role")
            .or_else(|| opt_str(&args, "name"))
            .or_else(|| opt_str(&args, "id"))
            .ok_or_else(|| "missing string argument 'role'".to_string())?;
        let role = sanitize_slug_id(&raw_role, "role");
        let mut header_name = opt_str(&args, "header_name").unwrap_or_default();
        let mut header_value = opt_str(&args, "header_value").unwrap_or_default();
        if header_name.is_empty() && header_value.is_empty() {
            if let Some(bearer) = opt_str(&args, "bearer") {
                header_name = "Authorization".into();
                header_value = if bearer.len() >= 7 && bearer[..7].eq_ignore_ascii_case("bearer ") {
                    bearer
                } else {
                    format!("Bearer {}", bearer.trim())
                };
            } else if let Some(cookie) = opt_str(&args, "cookie") {
                header_name = "Cookie".into();
                header_value = cookie;
            }
        }
        let secret_opt = opt_str(&args, "secret");
        let username_opt = opt_str(&args, "username");
        let login_url_opt = opt_str(&args, "login_url");
        let role_tier_opt = opt_str(&args, "role_tier");
        let source_opt = opt_str(&args, "source");
        let curl_cmd_opt = opt_str(&args, "curl_command");
        let explicit_cred_kind = opt_str(&args, "credential_kind")
            .map(|s| s.trim().to_ascii_lowercase());

        let mut hdr_map = serde_json::Map::new();
        if !header_name.is_empty() && !header_value.is_empty() {
            hdr_map.insert(header_name.clone(), Value::String(header_value.clone()));
        }
        if let Some(extra) = args.get("headers").and_then(Value::as_object) {
            for (k, v) in extra {
                if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                    hdr_map.insert(k.clone(), Value::String(s.to_string()));
                }
            }
        }

        let mut query_params_map = serde_json::Map::new();
        if let Some(qp_obj) = args.get("query_params").and_then(Value::as_object) {
            for (k, v) in qp_obj {
                let ck = k.trim();
                if !ck.is_empty()
                    && let Some(s) = v.as_str()
                    && !holmes_runtime::is_masked_secret_placeholder(s)
                {
                    query_params_map.insert(ck.to_string(), Value::String(s.trim().to_string()));
                }
            }
        }
        if let (Some(qn), Some(qv)) = (
            opt_str(&args, "query_param_name"),
            opt_str(&args, "query_param_value"),
        ) && !qn.trim().is_empty()
            && !holmes_runtime::is_masked_secret_placeholder(&qv)
        {
            query_params_map
                .entry(qn.trim().to_string())
                .or_insert_with(|| Value::String(qv.trim().to_string()));
        }

        let cur_state = store.read_arc().map_err(|e| e.to_string())?;
        let mut allowed_origins: Vec<String> = Vec::new();
        let mut cookie_domains: Vec<String> = Vec::new();
        let mut curl_warning_note: Option<String> = None;

        let push_ao = |allowed_origins: &mut Vec<String>, raw: &str| {
            if let Some(norm) = holmes_runtime::normalize_origin_or_wildcard_entry(raw)
                && !allowed_origins.contains(&norm)
            {
                allowed_origins.push(norm);
            }
        };
        let push_cd = |cookie_domains: &mut Vec<String>, raw: &str| {
            if let Some(norm) = holmes_runtime::normalize_cookie_domain(raw)
                && !cookie_domains.contains(&norm)
            {
                cookie_domains.push(norm);
            }
        };

        if let Some(ref curl_raw) = curl_cmd_opt {
            let parsed_curl = parse_curl_auth_material(curl_raw);
            if let Some(ref c_cookie) = parsed_curl.cookies
                && !c_cookie.trim().is_empty()
            {
                if header_name.is_empty() && header_value.is_empty() {
                    header_name = "Cookie".into();
                    header_value = c_cookie.clone();
                }
                hdr_map
                    .entry("Cookie".to_string())
                    .or_insert_with(|| Value::String(c_cookie.clone()));
            }
            for (hk, hv) in &parsed_curl.headers {
                if header_name.is_empty() && header_value.is_empty() {
                    header_name = hk.clone();
                    header_value = hv.clone();
                }
                hdr_map
                    .entry(hk.clone())
                    .or_insert_with(|| Value::String(hv.clone()));
            }
            if let Some(ref u) = parsed_curl.url
                && let Ok(parsed_u) = url::Url::parse(u)
                && let Some(h) = parsed_u.host_str()
            {
                let h_lc = h.to_ascii_lowercase();
                let in_scope = cur_state.is_network_in_scope(&h_lc, parsed_u.port_or_known_default());
                let is_telemetry = is_third_party_telemetry_host(&h_lc);
                let has_auth = parsed_curl.headers.keys().any(|k| {
                    k.eq_ignore_ascii_case("authorization")
                        || k.to_ascii_lowercase().contains("token")
                }) || parsed_curl
                    .cookies
                    .as_deref()
                    .is_some_and(cookie_string_has_auth_material);
                if is_telemetry || !in_scope {
                    let rescued = parsed_curl.origin_hint.as_deref().filter(|orig| {
                        url::Url::parse(orig)
                            .ok()
                            .and_then(|ou| {
                                ou.host_str().map(|oh| {
                                    cur_state.is_network_in_scope(
                                        &oh.to_ascii_lowercase(),
                                        ou.port_or_known_default(),
                                    )
                                })
                            })
                            .unwrap_or(false)
                    });
                    if let Some(orig) = rescued
                        && has_auth
                    {
                        push_ao(&mut allowed_origins, orig);
                        curl_warning_note = Some(format!(
                            "Rescued in-scope Origin '{orig}' from cURL targeting third-party/out-of-scope host '{h_lc}'."
                        ));
                    } else {
                        return Err(format!(
                            "Rejected cURL credential capture: URL host '{h_lc}' is a third-party telemetry/out-of-scope endpoint and lacks valid login session material for an in-scope target. Copy a cURL request to an authenticated in-scope API/page instead."
                        ));
                    }
                } else {
                    push_ao(&mut allowed_origins, u);
                }
            }
        }

        let is_loot = explicit_cred_kind.as_deref() == Some("loot")
            || looks_like_non_http_loot_dsn(&header_value)
            || secret_opt
                .as_deref()
                .is_some_and(looks_like_non_http_loot_dsn);

        if is_loot {
            let loot_secret = if !header_value.trim().is_empty() {
                header_value.clone()
            } else {
                secret_opt.clone().unwrap_or_default()
            };
            if loot_secret.trim().is_empty()
                || holmes_runtime::is_masked_secret_placeholder(&loot_secret)
            {
                return Err(
                    "loot credential requires a non-empty unmasked `secret` or `header_value`"
                        .into(),
                );
            }
            let loot_notes = opt_str(&args, "notes").unwrap_or_default();
            let mut loot_list: Vec<Value> = self
                .broker
                .fs_read("loot_credentials.json", None, None)
                .ok()
                .and_then(|raw| serde_json::from_str::<Vec<Value>>(&raw).ok())
                .unwrap_or_default();
            let fp = blake3::hash(loot_secret.as_bytes()).to_hex()[..8].to_string();
            let loot_rec = json!({
                "id": role,
                "credential_kind": "loot",
                "username": username_opt,
                "secret_fingerprint": fp,
                "notes": holmes_kernel::redact_inline_credentials_in_text(&loot_notes),
                "source": source_opt.unwrap_or_else(|| ctx.actor_id.clone()),
            });
            if let Some(slot) = loot_list
                .iter_mut()
                .find(|e| e.get("id").and_then(Value::as_str) == Some(role.as_str()))
            {
                *slot = loot_rec;
            } else {
                loot_list.push(loot_rec);
            }
            let loot_json =
                serde_json::to_string_pretty(&loot_list).unwrap_or_else(|_| "[]".into());
            let _ = self.broker.fs_write(
                ctx.actor,
                &ctx.actor_id,
                "loot_credentials.json",
                loot_json.as_bytes(),
            );
            let meta = store
                .store_artifact(
                    ctx.actor,
                    &ctx.actor_id,
                    "application/json",
                    format!("loot_credential:{role}"),
                    loot_json.as_bytes(),
                )
                .map_err(|e| e.to_string())?;
            let prim = Primitive {
                id: format!("prim-loot-{role}"),
                kind: "loot_credential".into(),
                target: opt_str(&args, "origin").unwrap_or_else(|| "*".into()),
                summary: format!(
                    "Non-HTTP loot credential `{role}` (fingerprint={fp}) recorded in workspace/loot_credentials.json (isolated from HTTP auth_profiles.json)"
                ),
                conditions: Vec::new(),
                artifact_hashes: [meta.hash.clone()].into_iter().collect(),
                reusable_tool_id: None,
                verified: false,
                recorded_at_revision: 0,
                ..Primitive::default()
            };
            let _ = store.record_primitive(ctx.actor, &ctx.actor_id, prim);
            return Ok((
                json!({
                    "saved_role": role,
                    "credential_kind": "loot",
                    "saved_to": "workspace/loot_credentials.json",
                    "secret_fingerprint": fp,
                    "artifact_hash": meta.hash,
                    "note": "Stored non-HTTP secret in isolated workspace/loot_credentials.json without polluting HTTP auth_profiles.json."
                }),
                None,
            ));
        }

        // Reject empty or masked ghost HTTP profiles (`secret_fingerprint == ""`).
        let has_real_hdr = hdr_map.values().any(|v| {
            v.as_str()
                .is_some_and(|s| !holmes_runtime::is_masked_secret_placeholder(s))
        });
        let has_real_qp = !query_params_map.is_empty();
        let has_real_sec = secret_opt
            .as_deref()
            .is_some_and(|s| !holmes_runtime::is_masked_secret_placeholder(s));
        if !has_real_hdr && !has_real_qp && !has_real_sec {
            return Err(
                "`save_auth_profile` requires real unmasked credential material via (`header_name` + `header_value`), `headers`, `query_params`, `curl_command`, or `secret` (empty or `<redacted>` placeholders are rejected)"
                    .into(),
            );
        }

        for raw_ao in opt_str_vec(&args, "allowed_origins") {
            push_ao(&mut allowed_origins, &raw_ao);
        }
        if let Some(s) = opt_str(&args, "allowed_origins") {
            for tok in s.split([',', ';', ' ']) {
                push_ao(&mut allowed_origins, tok);
            }
        }
        for raw_cd in opt_str_vec(&args, "cookie_domains") {
            push_cd(&mut cookie_domains, &raw_cd);
        }
        if let Some(s) = opt_str(&args, "cookie_domains") {
            for tok in s.split([',', ';', ' ']) {
                push_cd(&mut cookie_domains, tok);
            }
        }
        if let Some(s) = opt_str(&args, "cookie_domain") {
            push_cd(&mut cookie_domains, &s);
        }
        for alias_key in ["origin", "target_origin"] {
            if let Some(s) = opt_str(&args, alias_key) {
                push_ao(&mut allowed_origins, &s);
            }
        }
        if allowed_origins.is_empty()
            && let Some(ref lu) = login_url_opt
        {
            push_ao(&mut allowed_origins, lu);
        }

        // Evaluate `proof_artifact_hash` (`#94` Item 9): non-Operator `verified = true`
        // ONLY when citing an in-scope target-measured HTTP artifact with status `< 500`,
        // non-401/403, not matching `OriginResponseBaseline` uniform fault, and not an
        // anonymous/failed auth response (`telemetry::is_anonymous_or_failed_auth_response`).
        let mut valid_proof_hash: Option<String> = None;
        let mut proof_origin: Option<String> = None;
        let mut is_verified = ctx.actor == ActorRole::Operator;
        if let Some(raw_proof) = opt_str(&args, "proof_artifact_hash") {
            let resolved = resolve_artifact_hashes(&cur_state, [raw_proof].into());
            if let Some(ph) = resolved.into_iter().next()
                && cur_state.is_target_measured_artifact(&ph)
                && let Ok(bytes) = store.read_artifact(&ph)
                && let Ok(art_val) = serde_json::from_slice::<Value>(&bytes)
                && let (Some(req_v), Some(resp_v)) =
                    (art_val.get("request"), art_val.get("response"))
                && let Some(req_url) = req_v.get("url").and_then(Value::as_str)
                && let Some(status_u64) = resp_v.get("status").and_then(Value::as_u64)
                && let Ok(parsed_u) = url::Url::parse(req_url)
                && let Some(host_s) = parsed_u.host_str()
            {
                let clean_host = host_s.trim_matches(['[', ']']).to_ascii_lowercase();
                let port_opt = parsed_u.port_or_known_default();
                let status = status_u64 as u16;
                let norm_req_orig = holmes_runtime::normalize_origin_entry(req_url);
                if cur_state.is_network_in_scope(&clean_host, port_opt)
                    && status > 0
                    && status < 500
                    && !matches!(status, 401 | 403 | 407 | 429)
                {
                    let mut resp_hdrs = BTreeMap::new();
                    if let Some(hm) = resp_v.get("headers").and_then(Value::as_object) {
                        for (hk, hv) in hm {
                            if let Some(hs) = hv.as_str() {
                                resp_hdrs.insert(hk.clone(), hs.to_string());
                            }
                        }
                    }
                    let body_str = resp_v
                        .get("body")
                        .or_else(|| resp_v.get("body_preview"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let body_len = resp_v
                        .get("body_len")
                        .and_then(Value::as_u64)
                        .unwrap_or(body_str.len() as u64);
                    let hits_fault_baseline = norm_req_orig.as_deref().is_some_and(|o| {
                        cur_state.matches_origin_fault_baseline(o, status, body_len)
                    });
                    let origin_matches_allowlist = allowed_origins.is_empty()
                        || norm_req_orig
                            .as_deref()
                            .is_some_and(|o| allowed_origins.iter().any(|ao| ao == o));
                    if !hits_fault_baseline
                        && origin_matches_allowlist
                        && !holmes_runtime::is_anonymous_or_failed_auth_response(
                            status, &resp_hdrs, body_str,
                        )
                        && holmes_runtime::detect_waf_or_ratelimit(status, &resp_hdrs, body_str)
                            .is_none()
                        && holmes_runtime::detect_spa_soft_404(
                            status,
                            parsed_u.path(),
                            &resp_hdrs,
                            body_str,
                        )
                        .is_none()
                    {
                        is_verified = true;
                        valid_proof_hash = Some(ph);
                        proof_origin = norm_req_orig;
                    }
                }
            }
        }

        if allowed_origins.is_empty() {
            if let Some(po) = proof_origin {
                allowed_origins.push(po);
            } else if let Some(ref iid) = ctx.active_intent_id
                && let Some(it) = cur_state.intents.get(iid)
                && let Some(ref it_tgt) = it.target
            {
                let it_origins = holmes_kernel::extract_target_web_origins(it_tgt);
                if it_origins.len() == 1 {
                    allowed_origins.extend(it_origins);
                }
            }
        }
        let case_concrete_origins: BTreeSet<String> = cur_state
            .targets
            .values()
            .filter_map(holmes_kernel::canonical_origin_dedup_key)
            .collect();
        if allowed_origins.is_empty() && case_concrete_origins.len() == 1 {
            allowed_origins.extend(case_concrete_origins.iter().cloned());
        }

        let prim_target = if let Some(first_ao) = allowed_origins.first() {
            first_ao.clone()
        } else if let Some(first_case_orig) = case_concrete_origins.iter().next() {
            first_case_orig.clone()
        } else {
            "*".to_string()
        };

        let mut notes = opt_str(&args, "notes").unwrap_or_default();
        if let Some(warn) = curl_warning_note {
            if !notes.is_empty() {
                notes.push(' ');
            }
            notes.push_str(&warn);
        }
        let mut entry_obj = serde_json::Map::new();
        entry_obj.insert("id".into(), Value::String(role.clone()));
        entry_obj.insert("role".into(), Value::String(role.clone()));
        if !header_name.is_empty() {
            entry_obj.insert("header_name".into(), Value::String(header_name.clone()));
        }
        if !header_value.is_empty() {
            entry_obj.insert("header_value".into(), Value::String(header_value));
        }
        if !hdr_map.is_empty() {
            entry_obj.insert("headers".into(), Value::Object(hdr_map));
        }
        if !query_params_map.is_empty() {
            entry_obj.insert("query_params".into(), Value::Object(query_params_map));
        }
        if !allowed_origins.is_empty() {
            entry_obj.insert(
                "allowed_origins".into(),
                Value::Array(allowed_origins.iter().cloned().map(Value::String).collect()),
            );
        }
        if !cookie_domains.is_empty() {
            entry_obj.insert(
                "cookie_domains".into(),
                Value::Array(cookie_domains.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(u) = username_opt {
            entry_obj.insert("username".into(), Value::String(u));
        }
        if let Some(sec) = secret_opt {
            entry_obj.insert("secret".into(), Value::String(sec));
        }
        if let Some(lu) = login_url_opt {
            entry_obj.insert("login_url".into(), Value::String(lu));
        }
        if let Some(rt) = role_tier_opt {
            entry_obj.insert("role_tier".into(), Value::String(rt));
        }
        let eff_source = source_opt.unwrap_or_else(|| {
            if ctx.actor == ActorRole::Operator {
                "operator".into()
            } else {
                ctx.actor_id.clone()
            }
        });
        entry_obj.insert("source".into(), Value::String(eff_source));
        entry_obj.insert("verified".into(), Value::Bool(is_verified));
        entry_obj.insert("notes".into(), Value::String(notes));
        if let Some(ref ph) = valid_proof_hash {
            entry_obj.insert("source_artifact_hash".into(), Value::String(ph.clone()));
        }
        let token_structure = holmes_runtime::describe_vault_entry_structure(&entry_obj);
        entry_obj.insert("token_structure".into(), Value::String(token_structure));
        let envelope_prov = holmes_runtime::format_vault_envelope_provenance(&entry_obj);

        let meta = self
            .broker
            .save_vault_auth_profile(ctx.actor, &ctx.actor_id, &Value::Object(entry_obj))
            .map_err(|e| e.to_string())?;

        let mut prim_arts: BTreeSet<String> = [meta.hash.clone()].into_iter().collect();
        if let Some(ph) = valid_proof_hash {
            prim_arts.insert(ph);
        }
        let label_kind = if !header_name.is_empty() {
            header_name
        } else {
            "vault_credentials".into()
        };
        let prim = Primitive {
            id: format!("prim-auth-{role}"),
            kind: "auth_session".into(),
            target: prim_target.clone(),
            summary: format!(
                "[{envelope_prov}] Credential profile `{role}` ({label_kind}, verified={is_verified}) stored in externalized Case vault for `{prim_target}`"
            ),
            conditions: Vec::new(),
            artifact_hashes: prim_arts,
            reusable_tool_id: None,
            verified: is_verified,
            recorded_at_revision: 0,
            ..Primitive::default()
        };
        let _ = store.record_primitive(ctx.actor, &ctx.actor_id, prim);

        let all_roles = list_auth_profile_names(&self.broker);
        Ok((
            json!({
                "saved_role": role,
                "allowed_origins": allowed_origins,
                "primitive_target": prim_target,
                "verified": is_verified,
                "active_roles": all_roles,
                "artifact_hash": meta.hash,
                "note": if is_verified {
                    "Stored in externalized Case vault (`vault/auth_profiles.json`), synced redacted projection to `workspace/auth_profiles.json`, and bridged verified `auth_session` capability."
                } else {
                    "Stored in externalized Case vault (`vault/auth_profiles.json`) with `verified: false` (pass `proof_artifact_hash` of a live authenticated HTTP response to promote `verified: true`)."
                }
            }),
            None,
        ))
    }
}

/// Resolve `profile_name` from the externalized Case Credential Vault with HTTP Origin Pinning
/// (`#95` Step 1; `"none"` / `"unauth"` strips Cookie & Authorization for negative controls).
pub(in crate::tools) fn apply_auth_profile_for_url(
    broker: &RuntimeBroker,
    profile_name: &str,
    target_url: &str,
    headers: &mut BTreeMap<String, String>,
) -> std::result::Result<(), String> {
    let state = broker.store().read_arc().map_err(|e| e.to_string())?;
    broker
        .resolve_auth_profile_headers_for_url(profile_name, target_url, &state, headers)
        .map_err(|e| e.to_string())
}

pub(in crate::tools) fn list_auth_profile_names(broker: &RuntimeBroker) -> Vec<String> {
    if let Ok(entries) = broker.ensure_vault_synced()
        && !entries.is_empty()
    {
        let mut names = Vec::new();
        for entry in &entries {
            if let Some(r) = entry
                .get("role")
                .or_else(|| entry.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('_'))
                && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(r))
            {
                names.push(r.to_string());
            }
        }
        return names;
    }
    let Ok(raw) = broker.fs_read("auth_profiles.json", None, None) else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    if let Some(arr) = parsed.as_array() {
        for entry in arr {
            if let Some(r) = entry
                .get("role")
                .or_else(|| entry.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('_'))
                && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(r))
            {
                names.push(r.to_string());
            }
        }
    } else if let Some(obj) = parsed.as_object() {
        for (k, v) in obj {
            let kt = k.trim();
            if kt.is_empty() || kt.starts_with('_') {
                continue;
            }
            let has_hdr = v.as_str().is_some_and(|s| !s.trim().is_empty())
                || v.as_object().is_some_and(|sub| {
                    sub.iter().any(|(hk, hv)| {
                        !hk.starts_with('_')
                            && !hk.eq_ignore_ascii_case("notes")
                            && hv.as_str().is_some_and(|s| !s.trim().is_empty())
                    })
                });
            if has_hdr && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(kt)) {
                names.push(kt.to_string());
            }
        }
    }
    names
}

/// Convert any incoming JSON Array or Object map (filtering out `_comment` / `_login_contract`
/// metadata keys) into the canonical Web Console / `auth_diff_probe` JSON Array format, while
/// preserving existing non-overwritten roles in `existing_raw`!
pub(crate) fn merge_and_normalize_auth_profiles_value(
    existing_raw: Option<&str>,
    incoming: &Value,
) -> std::result::Result<Value, String> {
    fn value_to_entries(val: &Value) -> Vec<Value> {
        let mut out = Vec::new();
        match val {
            Value::Array(arr) => {
                for item in arr {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let Some(role) = obj
                        .get("role")
                        .or_else(|| obj.get("id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('_'))
                    else {
                        continue;
                    };
                    let id = obj
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(role);
                    let mut hdr_map = serde_json::Map::new();
                    if let Some(sub) = obj.get("headers").and_then(Value::as_object) {
                        for (k, v) in sub {
                            if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                                hdr_map.insert(k.clone(), Value::String(s.to_string()));
                            }
                        }
                    }
                    let mut hn = obj
                        .get("header_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let mut hv = obj
                        .get("header_value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if (hn.is_empty() || hv.is_empty())
                        && let Some((first_k, first_v)) = hdr_map.iter().next()
                        && let Some(first_s) = first_v.as_str()
                    {
                        hn = first_k.clone();
                        hv = first_s.to_string();
                    }
                    if hn.is_empty() || hv.is_empty() {
                        continue;
                    }
                    hdr_map
                        .entry(hn.clone())
                        .or_insert_with(|| Value::String(hv.clone()));
                    let notes = obj
                        .get("notes")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    out.push(json!({
                        "id": id,
                        "role": role,
                        "header_name": hn,
                        "header_value": hv,
                        "headers": hdr_map,
                        "notes": notes,
                    }));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let role = k.trim();
                    if role.is_empty() || role.starts_with('_') {
                        continue;
                    }
                    if matches!(
                        role.to_ascii_lowercase().as_str(),
                        "profiles" | "roles" | "accounts"
                    ) && (v.is_object() || v.is_array())
                    {
                        out.extend(value_to_entries(v));
                        continue;
                    }
                    let mut hdr_map = serde_json::Map::new();
                    let mut notes = String::new();
                    if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                        hdr_map.insert("Cookie".into(), Value::String(s.to_string()));
                    } else if let Some(sub) = v.as_object() {
                        if let Some(n) = sub.get("notes").and_then(Value::as_str) {
                            notes = n.to_string();
                        }
                        if let Some(nested_hdrs) = sub.get("headers").and_then(Value::as_object) {
                            for (nhk, nhv) in nested_hdrs {
                                if let Some(s) = nhv.as_str().filter(|s| !s.trim().is_empty()) {
                                    hdr_map.insert(nhk.clone(), Value::String(s.to_string()));
                                }
                            }
                        }
                        if let (Some(hn), Some(hv)) = (
                            sub.get("header_name").and_then(Value::as_str),
                            sub.get("header_value").and_then(Value::as_str),
                        ) && !hn.trim().is_empty()
                            && !hv.trim().is_empty()
                        {
                            hdr_map.insert(
                                hn.trim().to_string(),
                                Value::String(hv.trim().to_string()),
                            );
                        }
                        for (hk, hv) in sub {
                            if hk.starts_with('_')
                                || matches!(
                                    hk.to_ascii_lowercase().as_str(),
                                    "id" | "role"
                                        | "notes"
                                        | "headers"
                                        | "header_name"
                                        | "header_value"
                                )
                            {
                                continue;
                            }
                            if let Some(s) = hv.as_str().filter(|s| !s.trim().is_empty()) {
                                hdr_map.insert(hk.clone(), Value::String(s.to_string()));
                            }
                        }
                    }
                    let Some((primary_k, primary_v)) = hdr_map
                        .get_key_value("Cookie")
                        .or_else(|| hdr_map.get_key_value("Authorization"))
                        .or_else(|| hdr_map.iter().next())
                    else {
                        continue;
                    };
                    let hn = primary_k.clone();
                    let hv = primary_v.as_str().unwrap_or_default().to_string();
                    out.push(json!({
                        "id": role,
                        "role": role,
                        "header_name": hn,
                        "header_value": hv,
                        "headers": hdr_map,
                        "notes": notes,
                    }));
                }
            }
            _ => {}
        }
        out
    }

    if !incoming.is_array() && !incoming.is_object() {
        return Err("`auth_profiles.json` must be a JSON array of role objects (or use `save_auth_profile`)".into());
    }
    let mut merged: Vec<Value> = existing_raw
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| value_to_entries(&v))
        .unwrap_or_default();

    for new_entry in value_to_entries(incoming) {
        let new_role = new_entry
            .get("role")
            .or_else(|| new_entry.get("id"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(pos) = merged.iter().position(|e| {
            e.get("role")
                .or_else(|| e.get("id"))
                .and_then(Value::as_str)
                .is_some_and(|r| r.eq_ignore_ascii_case(new_role))
        }) {
            merged[pos] = new_entry;
        } else {
            merged.push(new_entry);
        }
    }
    Ok(Value::Array(merged))
}

pub(super) fn is_anonymous_noise_cookie_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    lc.contains("csrf")
        || lc.contains("xsrf")
        || lc.contains("anon")
        || lc.contains("guest")
        || lc.contains("locale")
        || lc.contains("lang")
        || lc.contains("theme")
        || lc.contains("pref")
        || lc == "uuid"
        || lc.ends_with("_uuid")
        || lc == "device_id"
        || lc == "deviceid"
        || lc.starts_with("_ga")
        || lc.starts_with("_gid")
        || lc.starts_with("hm_lvt")
}

/// Inspect Playwright `storage_state` saved by `chrome-hook` (`auth/<case_id>/<slot>.json`)
/// and sync in-scope session cookies / bearer tokens into `workspace/auth_profiles.json`
/// (grouped per domain so IdP/cross-subdomain cookies are not leaked across unrelated origins),
/// registering a verified `auth_session` Primitive ONLY when genuine post-login evidence exists (#15, #35.2)!
#[allow(clippy::too_many_arguments)]
pub(super) fn sync_chrome_hook_session_to_case(
    broker: &RuntimeBroker,
    _ctx: &ToolContext,
    state: &holmes_kernel::CaseState,
    remote_tool: &str,
    slot: &str,
    main_res: &Value,
    persist_extra: Option<&Value>,
    exec_hashes: &BTreeSet<String>,
) -> Option<String> {
    let main_payload = extract_mcp_json_payload(main_res);
    let payload = persist_extra
        .and_then(extract_mcp_json_payload)
        .or_else(|| main_payload.clone())?;
    let primary_path = payload
        .get("primary")
        .and_then(Value::as_str)
        .or_else(|| payload.pointer("/persist/primary").and_then(Value::as_str))?;
    let raw_storage = std::fs::read_to_string(primary_path).ok()?;
    let storage: Value = serde_json::from_str(&raw_storage).ok()?;

    let current_page_url = main_payload
        .as_ref()
        .and_then(|p| {
            p.get("url")
                .or_else(|| p.get("final_url"))
                .or_else(|| p.pointer("/page/url"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    let current_page_host = url::Url::parse(current_page_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));

    // Group cookies by matched in-scope domain so cookies from distinct domains stay separated (#35.2).
    let mut cookies_by_domain: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut has_authenticated_cookie = false;
    if let Some(cookies) = storage.get("cookies").and_then(Value::as_array) {
        for c in cookies {
            let Some(name) = c
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(val) = c
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let raw_dom = c.get("domain").and_then(Value::as_str).unwrap_or("");
            let Some(matched_target_host) = cookie_domain_for_case(state, raw_dom) else {
                continue;
            };
            if !is_anonymous_noise_cookie_name(name) {
                let looks_jwt = val.split('.').count() == 3 && val.starts_with("eyJ");
                let lc_name = name.to_ascii_lowercase();
                let explicit_auth_cookie = matches!(
                    lc_name.as_str(),
                    "access_token"
                        | "id_token"
                        | "auth_token"
                        | "authtoken"
                        | "jwt"
                        | "sso_token"
                        | "ssosessionid"
                        | "remember_token"
                );
                let interactive_session_cookie = remote_tool == "browser_action"
                    && !is_login_or_blank_url(current_page_url)
                    && [
                        "sess", "sid", "token", "jwt", "sso", "auth", "ticket", "remember",
                    ]
                    .iter()
                    .any(|k| lc_name.contains(k));
                if looks_jwt || explicit_auth_cookie || interactive_session_cookie {
                    has_authenticated_cookie = true;
                }
            }
            let entry = cookies_by_domain.entry(matched_target_host).or_default();
            let pair = format!("{name}={val}");
            if !entry.contains(&pair) {
                entry.push(pair);
            }
        }
    }

    let mut bearer_by_domain: BTreeMap<String, String> = BTreeMap::new();
    if let Some(origins) = storage.get("origins").and_then(Value::as_array) {
        for orig in origins {
            let orig_str = orig.get("origin").and_then(Value::as_str).unwrap_or("");
            let Ok(parsed_orig) = url::Url::parse(orig_str) else {
                continue;
            };
            let host = parsed_orig.host_str().unwrap_or("");
            let port = parsed_orig.port_or_known_default();
            if host.is_empty()
                || (!state.is_network_in_scope(host, port)
                    && cookie_domain_for_case(state, host).is_none())
            {
                continue;
            }
            let host_lc = host.to_ascii_lowercase();
            if let Some(ls) = orig.get("localStorage").and_then(Value::as_array) {
                for item in ls {
                    let k = item.get("name").and_then(Value::as_str).unwrap_or("");
                    let v = item
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if v.is_empty() || v.len() > 4096 {
                        continue;
                    }
                    let kl = k.to_ascii_lowercase();
                    if !kl.contains("csrf")
                        && !kl.contains("xsrf")
                        && !bearer_by_domain.contains_key(&host_lc)
                        && (kl == "token"
                            || kl == "jwt"
                            || kl == "access_token"
                            || kl == "id_token"
                            || kl == "authorization"
                            || kl == "ssosessionid"
                            || kl.ends_with("_token")
                            || kl.ends_with("authtoken"))
                    {
                        bearer_by_domain.insert(host_lc.clone(), v.to_string());
                    }
                }
            }
        }
    }

    if cookies_by_domain.is_empty() && bearer_by_domain.is_empty() {
        return None;
    }

    let clean_slot: String = slot
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let clean_slot = if clean_slot.is_empty() {
        "a".to_string()
    } else {
        clean_slot
    };

    let mut all_domains: BTreeSet<String> = cookies_by_domain.keys().cloned().collect();
    all_domains.extend(bearer_by_domain.keys().cloned());
    let primary_domain = current_page_host
        .as_ref()
        .and_then(|ph| {
            all_domains
                .iter()
                .find(|d| *d == ph || ph.ends_with(&format!(".{d}")))
                .cloned()
        })
        .or_else(|| all_domains.iter().next().cloned())?;

    let primary_profile_id = format!("browser_{clean_slot}");
    let mut entries = Vec::new();
    for dom in &all_domains {
        let is_primary = dom == &primary_domain;
        let prof_id = if is_primary {
            primary_profile_id.clone()
        } else {
            format!(
                "browser_{clean_slot}_{}",
                sanitize_slug_id(dom, "host").replace('-', "_")
            )
        };
        let mut hdr_map = serde_json::Map::new();
        let mut primary_hn = "Cookie".to_string();
        let mut primary_hv = String::new();
        if let Some(pairs) = cookies_by_domain.get(dom)
            && !pairs.is_empty()
        {
            let joined = pairs.join("; ");
            primary_hv = joined.clone();
            hdr_map.insert("Cookie".into(), json!(joined));
        }
        if let Some(tok) = bearer_by_domain.get(dom) {
            let auth_val = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
                tok.clone()
            } else {
                format!("Bearer {tok}")
            };
            if primary_hv.is_empty() {
                primary_hn = "Authorization".into();
                primary_hv = auth_val.clone();
            }
            hdr_map.insert("Authorization".into(), json!(auth_val));
        }
        if primary_hv.is_empty() {
            continue;
        }
        let mut dom_origins: Vec<String> = Vec::new();
        if let Some(po) = holmes_runtime::normalize_origin_entry(current_page_url)
            && po.contains(dom)
        {
            dom_origins.push(po);
        }
        if let Some(origins_arr) = storage.get("origins").and_then(Value::as_array) {
            for orig in origins_arr {
                if let Some(os) = orig.get("origin").and_then(Value::as_str)
                    && let Some(no) = holmes_runtime::normalize_origin_entry(os)
                    && no.contains(dom)
                    && !dom_origins.contains(&no)
                {
                    dom_origins.push(no);
                }
            }
        }
        entries.push(json!({
            "id": prof_id,
            "role": prof_id,
            "domain": dom,
            "allowed_origins": dom_origins,
            "source": "chrome-hook",
            "header_name": primary_hn,
            "header_value": primary_hv,
            "headers": hdr_map,
            "notes": format!("Auto-synced from bundled chrome-hook slot '{clean_slot}' for domain '{dom}'")
        }));
    }
    if entries.is_empty() {
        return None;
    }

    // Upsert into externalized Case vault (`vault/auth_profiles.json`) + redacted workspace projection!
    let incoming_entry = Value::Array(entries);
    if let Ok(pretty) = serde_json::to_string_pretty(&incoming_entry) {
        let _ = broker.write_vault_auth_profiles(
            ActorRole::Runtime,
            "chrome-hook-sync",
            &pretty,
            false,
        );
    }

    // Only emit a verified `auth_session` Primitive (which wakes Parked post-auth intents) when
    // genuine authenticated evidence is present (#35.2)!
    let is_genuinely_authenticated = !bearer_by_domain.is_empty() || has_authenticated_cookie;
    if is_genuinely_authenticated {
        let mut prim_hashes = exec_hashes.clone();
        if prim_hashes.is_empty()
            && let Ok(meta) = broker.store().store_artifact(
                ActorRole::Runtime,
                "chrome-hook-sync",
                "application/json",
                format!("auth_session:{primary_profile_id}"),
                raw_storage.as_bytes(),
            )
        {
            prim_hashes.insert(meta.hash);
        }
        if !prim_hashes.is_empty() {
            let prim_id = format!("prim-browser-session-{clean_slot}");
            let prim_target = if all_domains.len() > 1 {
                "*".to_string()
            } else {
                primary_domain
            };
            let _ = broker.store().record_primitive(
                ActorRole::Runtime,
                "chrome-hook-sync",
                Primitive {
                    id: prim_id,
                    kind: "auth_session".into(),
                    target: prim_target,
                    summary: format!(
                        "Live authenticated browser session synced from chrome-hook slot '{clean_slot}' into `auth_profiles.json` role `{primary_profile_id}`"
                    ),
                    conditions: Vec::new(),
                    artifact_hashes: prim_hashes,
                    reusable_tool_id: None,
                    verified: true,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                },
            );
        }
    }

    Some(primary_profile_id)
}

/// Match a cookie `Domain` attribute (including parent-domain `.example.com` cookies and
/// non-80/443 `HostPort` / `Cidr` targets) against authorized Case Scope (#15).
pub(super) fn cookie_domain_for_case(
    state: &holmes_kernel::CaseState,
    raw_domain: &str,
) -> Option<String> {
    let trimmed = raw_domain.trim();
    let dom = trimmed.trim_start_matches('.').to_ascii_lowercase();
    if dom.is_empty() {
        return None;
    }
    if state.is_network_in_scope(&dom, None)
        || state.is_network_in_scope(&dom, Some(80))
        || state.is_network_in_scope(&dom, Some(443))
    {
        return Some(dom);
    }

    let check_spec = |spec: &TargetSpec| -> Option<String> {
        match spec {
            TargetSpec::WebOrigin { origin, .. } => {
                let u = url::Url::parse(origin).ok()?;
                let th = u.host_str()?.to_ascii_lowercase();
                if th == dom || th.ends_with(&format!(".{dom}")) {
                    Some(th)
                } else {
                    None
                }
            }
            TargetSpec::DomainWildcard {
                pattern,
                exclude_hosts,
                ..
            } => {
                let base = pattern.trim().trim_start_matches("*.").to_ascii_lowercase();
                let excluded = exclude_hosts.iter().any(|ex| {
                    let ex_lc = ex.trim().to_ascii_lowercase();
                    if let Some(suf) = ex_lc.strip_prefix("*.") {
                        dom == suf || dom.ends_with(&format!(".{suf}"))
                    } else {
                        dom == ex_lc
                    }
                });
                if excluded {
                    return None;
                }
                if dom == base
                    || dom.ends_with(&format!(".{base}"))
                    || base.ends_with(&format!(".{dom}"))
                {
                    Some(base)
                } else {
                    None
                }
            }
            TargetSpec::HostPort { host, .. } => {
                let th = host.trim().to_ascii_lowercase();
                if th == dom || th.ends_with(&format!(".{dom}")) {
                    Some(th)
                } else {
                    None
                }
            }
            TargetSpec::Cidr { .. } => {
                if state.is_network_in_scope(&dom, None) {
                    Some(dom.clone())
                } else {
                    None
                }
            }
            _ => None,
        }
    };

    for spec in state.targets.values() {
        if let Some(matched) = check_spec(spec) {
            return Some(matched);
        }
    }
    for asset in state.discovered_assets.values() {
        if asset.status == AssetPromotionStatus::Promoted
            && let Some(matched) = check_spec(&asset.target)
        {
            return Some(matched);
        }
    }
    None
}
