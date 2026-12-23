//! Externalized Origin-Pinned Credential Vault (`#95` Step 1 + `#94` Item 9).
//!
//! Security model:
//! 1. Real Case credentials live at `<case_dir>/vault/auth_profiles.json` (`0o700` dir, `0o600`
//!    file, `O_NOFOLLOW` symlink rejection), outside `<case_dir>/workspace/` so neither LLM
//!    `fs_read` nor `LocalWorkspaceSandbox` / Docker bind-mounts expose cleartext tokens/secrets.
//! 2. `<case_dir>/workspace/auth_profiles.json` holds ONLY a redacted read-only metadata
//!    projection (`id`, `role`, `role_tier`, `allowed_origins`, `username_hint`, `auth_kind`,
//!    `has_login_credentials`, `status`, `verified`, `secret_fingerprint`, `notes`, plus any
//!    non-sensitive routing headers).
//! 3. Seamless Legacy Migration: if `<case_dir>/workspace/auth_profiles.json` ever contains
//!    unmasked secrets, they are non-destructively merged into `vault/auth_profiles.json` and
//!    replaced in-place with the redacted projection.
//! 4. HTTP Origin Pinning (`profile_allows_target_origin`): credentials with `allowed_origins`
//!    are injected ONLY onto matching normalized Web Origins; legacy entries without
//!    `allowed_origins` are restricted to in-scope Case hosts sharing a registrable apex domain
//!    (or exact in-scope IP) with Case targets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use holmes_kernel::{
    CaseState, CaseStore, TargetSpec, extract_auth_profiles_secret_literals,
    is_sensitive_header_name, is_sensitive_json_key_name, normalize_web_origin_url,
    redact_inline_credentials_in_text,
};
use serde_json::{Map, Value};
use url::Url;
use uuid::Uuid;

use crate::sandbox::open_nofollow_read;
use crate::{Result, RuntimeError};

const MAX_VAULT_FILE_BYTES: u64 = 1024 * 1024;
const SECOND_LEVEL_PUBLIC_LABELS: [&str; 7] = ["com", "net", "org", "gov", "edu", "ac", "co"];

pub fn is_masked_secret_placeholder(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.is_empty()
        || trimmed.contains("<redacted>")
        || trimmed.contains("...")
        || trimmed == "***"
}

fn mask_username_hint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some((local, dom)) = trimmed.split_once('@') {
        let lchars: Vec<char> = local.chars().collect();
        let masked_local = match lchars.len() {
            0 => "***".to_string(),
            1 => format!("{}***", lchars[0]),
            _ => format!("{}{}***", lchars[0], lchars[1]),
        };
        return format!("{masked_local}@{dom}");
    }
    let chars: Vec<char> = trimmed.chars().collect();
    match chars.len() {
        0 => String::new(),
        1 | 2 => format!("{}***", chars[0]),
        _ => format!("{}{}***{}", chars[0], chars[1], chars[chars.len() - 1]),
    }
}

pub fn infer_role_tier(role: &str, explicit: Option<&str>) -> String {
    if let Some(exp) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let lc = exp.to_ascii_lowercase();
        if matches!(
            lc.as_str(),
            "anon" | "user" | "admin" | "cross_tenant" | "unknown"
        ) {
            return lc;
        }
    }
    let lc = role.trim().to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "none" | "anon" | "anonymous" | "unauth" | "guest"
    ) {
        "anon".to_string()
    } else {
        "unknown".to_string()
    }
}

/// Principal isolation tier (`v4.6.1` `VC4`) protecting clean BOLA baseline accounts from
/// server-side `user_id` bans triggered during boundary/fuzzing/perimeter probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalTier {
    #[default]
    CleanBaseline,
    BurnerProbe,
}

pub fn infer_principal_tier(role: &str, explicit: Option<&str>) -> &'static str {
    if let Some(exp) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        if exp.eq_ignore_ascii_case("burner_probe") || exp.eq_ignore_ascii_case("burner") {
            return "burner_probe";
        }
        if exp.eq_ignore_ascii_case("clean_baseline") || exp.eq_ignore_ascii_case("clean") {
            return "clean_baseline";
        }
    }
    let lc = role.trim().to_ascii_lowercase();
    if ["burner", "probe", "fuzz", "temp", "disp", "ban_test"]
        .iter()
        .any(|kw| lc.contains(kw))
    {
        "burner_probe"
    } else {
        "clean_baseline"
    }
}

pub fn extract_profile_jwt_exp_ms(obj: &Map<String, Value>) -> Option<u64> {
    if let Some(hv) = obj.get("header_value").and_then(Value::as_str)
        && let Some(exp) = crate::session_bus::extract_jwt_exp_ms(hv)
    {
        return Some(exp);
    }
    if let Some(b) = obj.get("bearer").and_then(Value::as_str)
        && let Some(exp) = crate::session_bus::extract_jwt_exp_ms(b)
    {
        return Some(exp);
    }
    if let Some(hm) = obj.get("headers").and_then(Value::as_object) {
        for v in hm.values() {
            if let Some(s) = v.as_str()
                && let Some(exp) = crate::session_bus::extract_jwt_exp_ms(s)
            {
                return Some(exp);
            }
        }
    }
    obj.get("expires_at_ms").and_then(Value::as_u64)
}

pub fn normalize_origin_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.contains('*') {
        return None;
    }
    if let Some(norm) = normalize_web_origin_url(trimmed) {
        return Some(norm);
    }
    if trimmed.contains("://")
        && let Ok(mut parsed) = Url::parse(trimmed)
        && matches!(parsed.scheme(), "http" | "https")
        && parsed.host_str().is_some()
    {
        parsed.set_path("");
        parsed.set_query(None);
        parsed.set_fragment(None);
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        return normalize_web_origin_url(parsed.as_str());
    }
    None
}

pub fn normalize_cookie_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.contains('*')
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.contains(' ')
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    let lc = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lc.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    if labels.len() == 2 && SECOND_LEVEL_PUBLIC_LABELS.contains(&labels[0]) && labels[1].len() == 2
    {
        return None;
    }
    Some(format!(".{lc}"))
}

pub fn normalize_origin_or_wildcard_entry(raw: &str) -> Option<String> {
    if let Some(exact) = normalize_origin_entry(raw) {
        return Some(exact);
    }
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://*.") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://*.") {
        ("http", r)
    } else {
        return None;
    };
    let host_part = rest.split('/').next().unwrap_or("").trim();
    let (dom_raw, port_opt) = match host_part.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_part, None),
    };
    let norm_dom = normalize_cookie_domain(dom_raw)?;
    let dom = norm_dom.trim_start_matches('.');
    if let Some(p) = port_opt {
        let port_num: u16 = p.parse().ok()?;
        Some(format!("{scheme}://*.{dom}:{port_num}"))
    } else {
        Some(format!("{scheme}://*.{dom}"))
    }
}

fn extract_cookie_domains_from_obj(obj: &Map<String, Value>) -> Vec<String> {
    let mut domains = Vec::new();
    let mut push_dom = |s: &str| {
        if let Some(norm) = normalize_cookie_domain(s)
            && !domains.contains(&norm)
        {
            domains.push(norm);
        }
    };
    if let Some(arr) = obj.get("cookie_domains").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_dom(s);
            }
        }
    } else if let Some(s) = obj.get("cookie_domains").and_then(Value::as_str) {
        for tok in s.split([',', ';', ' ']) {
            push_dom(tok);
        }
    }
    if let Some(s) = obj.get("cookie_domain").and_then(Value::as_str) {
        push_dom(s);
    }
    domains
}

fn extract_wildcard_allowed_origins_from_obj(
    obj: &Map<String, Value>,
) -> Vec<(String, String, Option<u16>)> {
    let mut out = Vec::new();
    let mut push_wc = |s: &str| {
        if let Some(norm) = normalize_origin_or_wildcard_entry(s)
            && norm.contains("://*.")
            && let Some((scheme, rest)) = norm.split_once("://*.")
        {
            let (dom, port_opt) = match rest.split_once(':') {
                Some((d, p)) => (d.to_string(), p.parse::<u16>().ok()),
                None => (rest.to_string(), None),
            };
            let key = (scheme.to_string(), dom, port_opt);
            if !out.contains(&key) {
                out.push(key);
            }
        }
    };
    if let Some(arr) = obj.get("allowed_origins").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_wc(s);
            }
        }
    } else if let Some(s) = obj.get("allowed_origins").and_then(Value::as_str) {
        for tok in s.split([',', ';', ' ']) {
            push_wc(tok);
        }
    }
    out
}

fn extract_allowed_origins_with_wildcards_from_obj(obj: &Map<String, Value>) -> Vec<String> {
    let mut origins = extract_allowed_origins_from_obj(obj);
    let mut push_wc = |s: &str| {
        if let Some(norm) = normalize_origin_or_wildcard_entry(s)
            && !origins.contains(&norm)
        {
            origins.push(norm);
        }
    };
    if let Some(arr) = obj.get("allowed_origins").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_wc(s);
            }
        }
    } else if let Some(s) = obj.get("allowed_origins").and_then(Value::as_str) {
        for tok in s.split([',', ';', ' ']) {
            push_wc(tok);
        }
    }
    origins
}

fn extract_allowed_origins_from_obj(obj: &Map<String, Value>) -> Vec<String> {
    let mut origins = Vec::new();
    let push_orig = |origins: &mut Vec<String>, s: &str| {
        if let Some(norm) = normalize_origin_entry(s)
            && !origins.contains(&norm)
        {
            origins.push(norm);
        }
    };
    if let Some(arr) = obj.get("allowed_origins").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_orig(&mut origins, s);
            }
        }
    } else if let Some(s) = obj.get("allowed_origins").and_then(Value::as_str) {
        for tok in s.split([',', ';', ' ']) {
            push_orig(&mut origins, tok);
        }
    }
    for single_key in ["origin", "target_origin"] {
        if let Some(s) = obj.get(single_key).and_then(Value::as_str) {
            push_orig(&mut origins, s);
        }
    }
    if origins.is_empty()
        && let Some(login_u) = obj.get("login_url").and_then(Value::as_str)
    {
        push_orig(&mut origins, login_u);
    }
    origins
}

fn profile_entry_role(obj: &Map<String, Value>) -> Option<String> {
    for k in ["role", "id", "name"] {
        if let Some(s) = obj
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('_'))
        {
            return Some(s.to_string());
        }
    }
    None
}

fn is_entry_secret_header(obj: &Map<String, Value>, hk: &str) -> bool {
    is_sensitive_header_name(hk)
        || obj
            .get("header_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some_and(|hn| hn.eq_ignore_ascii_case(hk))
}

/// True when `val` contains any unmasked credential material or legacy object-map syntax that
/// belongs in `<case_dir>/vault/auth_profiles.json` rather than `workspace/auth_profiles.json`.
pub fn json_contains_unmasked_auth_secrets(val: &Value) -> bool {
    match val {
        Value::Object(map) => {
            if map.is_empty() {
                return false;
            }
            // Any legacy object map (`{"user_a": ...}` or single profile with secret fields)
            // needs canonicalization into `vault/auth_profiles.json` + redacted array projection.
            true
        }
        Value::Array(arr) => arr.iter().any(|item| {
            let Some(obj) = item.as_object() else {
                return false;
            };
            for sk in [
                "header_value",
                "bearer",
                "cookies",
                "secret",
                "password",
                "token",
                "access_token",
                "query_param_value",
            ] {
                if let Some(s) = obj.get(sk).and_then(Value::as_str)
                    && !is_masked_secret_placeholder(s)
                {
                    return true;
                }
            }
            if let Some(qmap) = obj.get("query_params").and_then(Value::as_object) {
                for qv in qmap.values() {
                    if let Some(s) = qv.as_str()
                        && !is_masked_secret_placeholder(s)
                    {
                        return true;
                    }
                }
            }
            if let Some(hmap) = obj.get("headers").and_then(Value::as_object) {
                for (hk, hv) in hmap {
                    if is_entry_secret_header(obj, hk)
                        && let Some(s) = hv.as_str()
                        && !is_masked_secret_placeholder(s)
                    {
                        return true;
                    }
                }
            }
            if let Some(u) = obj.get("username").and_then(Value::as_str)
                && !u.trim().is_empty()
            {
                return true;
            }
            false
        }),
        _ => false,
    }
}

/// Normalize arbitrary JSON (`[...]`, `{ "user_a": ... }`, `{ "profiles": ... }`, or single role
/// object) into canonical vault profile objects.
pub fn normalize_vault_profiles_json(val: &Value) -> std::result::Result<Vec<Value>, String> {
    fn normalize_single_obj(default_role: Option<&str>, obj: &Map<String, Value>) -> Option<Value> {
        let role = profile_entry_role(obj).or_else(|| {
            default_role
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('_'))
                .map(ToOwned::to_owned)
        })?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&role)
            .to_string();

        let mut hdr_map = Map::new();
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
        let bearer = obj
            .get("bearer")
            .or_else(|| obj.get("token"))
            .or_else(|| obj.get("access_token"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let cookies = obj
            .get("cookies")
            .or_else(|| obj.get("cookie"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if let Some(ref b) = bearer
            && !is_masked_secret_placeholder(b)
        {
            let auth_v = if b.starts_with("Bearer ") || b.starts_with("bearer ") {
                b.clone()
            } else {
                format!("Bearer {b}")
            };
            hdr_map
                .entry("Authorization".to_string())
                .or_insert_with(|| Value::String(auth_v.clone()));
            if hn.is_empty() {
                hn = "Authorization".to_string();
                hv = auth_v;
            }
        }
        if let Some(ref c) = cookies
            && !is_masked_secret_placeholder(c)
        {
            hdr_map
                .entry("Cookie".to_string())
                .or_insert_with(|| Value::String(c.clone()));
            if hn.is_empty() {
                hn = "Cookie".to_string();
                hv = c.clone();
            }
        }

        // Legacy flat header entries directly inside `{ "user_a": { "Cookie": "sid=1", "X-Custom": "2" } }`.
        for (k, v) in obj {
            if k.starts_with('_')
                || matches!(
                    k.as_str(),
                    "id" | "role"
                        | "name"
                        | "role_tier"
                        | "allowed_origins"
                        | "origin"
                        | "target_origin"
                        | "domain"
                        | "username"
                        | "username_hint"
                        | "account"
                        | "email"
                        | "user_id"
                        | "userId"
                        | "org_id"
                        | "orgId"
                        | "tenant_id"
                        | "tenantId"
                        | "secret"
                        | "password"
                        | "login_url"
                        | "source"
                        | "status"
                        | "verified"
                        | "auth_kind"
                        | "has_login_credentials"
                        | "secret_fingerprint"
                        | "token_structure"
                        | "source_artifact_hash"
                        | "self_issuable"
                        | "principal_tier"
                        | "tombstoned_banned"
                        | "expires_at_ms"
                        | "refresh_url"
                        | "refresh_method"
                        | "refresh_token"
                        | "refresh_cookie"
                        | "login_body"
                        | "token_json_pointer"
                        | "headers"
                        | "header_name"
                        | "header_value"
                        | "bearer"
                        | "token"
                        | "access_token"
                        | "cookies"
                        | "cookie"
                        | "cookie_domains"
                        | "cookie_domain"
                        | "query_params"
                        | "query_param_name"
                        | "query_param_value"
                        | "query_param_names"
                        | "credential_kind"
                        | "notes"
                )
            {
                continue;
            }
            if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                hdr_map
                    .entry(k.clone())
                    .or_insert_with(|| Value::String(s.to_string()));
            }
        }

        if !hn.is_empty() && !hv.is_empty() && !is_masked_secret_placeholder(&hv) {
            hdr_map
                .entry(hn.clone())
                .or_insert_with(|| Value::String(hv.clone()));
        } else if (hn.is_empty() || hv.is_empty())
            && let Some((fk, fv)) = hdr_map
                .iter()
                .find(|(k, _)| is_sensitive_header_name(k))
                .or_else(|| hdr_map.iter().next())
            && let Some(fs) = fv.as_str()
        {
            hn = fk.clone();
            hv = fs.to_string();
        }

        let allowed_origins = extract_allowed_origins_with_wildcards_from_obj(obj);
        let cookie_domains = extract_cookie_domains_from_obj(obj);
        let mut query_params = Map::new();
        if let Some(qp_obj) = obj.get("query_params").and_then(Value::as_object) {
            for (qk, qv) in qp_obj {
                let clean_k = qk.trim();
                if !clean_k.is_empty()
                    && let Some(sv) = qv.as_str()
                    && !is_masked_secret_placeholder(sv)
                {
                    query_params.insert(clean_k.to_string(), Value::String(sv.trim().to_string()));
                }
            }
        }
        if let (Some(qn), Some(qv)) = (
            obj.get("query_param_name").and_then(Value::as_str),
            obj.get("query_param_value").and_then(Value::as_str),
        ) && !qn.trim().is_empty()
            && !is_masked_secret_placeholder(qv)
        {
            query_params
                .entry(qn.trim().to_string())
                .or_insert_with(|| Value::String(qv.trim().to_string()));
        }
        let credential_kind = obj
            .get("credential_kind")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "http_session" | "loot"));
        let role_tier = infer_role_tier(&role, obj.get("role_tier").and_then(Value::as_str));
        let username = obj
            .get("username")
            .or_else(|| obj.get("account"))
            .or_else(|| obj.get("email"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let secret = obj
            .get("secret")
            .or_else(|| obj.get("password"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_masked_secret_placeholder(s))
            .map(ToOwned::to_owned);
        let login_url = obj
            .get("login_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let source = obj
            .get("source")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let status = match obj
            .get("status")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("expired") => "expired".to_string(),
            _ => "active".to_string(),
        };
        let verified = obj
            .get("verified")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let notes = obj
            .get("notes")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut out = Map::new();
        out.insert("id".into(), Value::String(id));
        out.insert("role".into(), Value::String(role.clone()));
        out.insert("name".into(), Value::String(role));
        out.insert("role_tier".into(), Value::String(role_tier));
        out.insert(
            "allowed_origins".into(),
            Value::Array(allowed_origins.into_iter().map(Value::String).collect()),
        );
        if !cookie_domains.is_empty() {
            out.insert(
                "cookie_domains".into(),
                Value::Array(cookie_domains.into_iter().map(Value::String).collect()),
            );
        }
        if !query_params.is_empty() {
            out.insert("query_params".into(), Value::Object(query_params));
        }
        if let Some(ck) = credential_kind {
            out.insert("credential_kind".into(), Value::String(ck));
        }
        if !hn.is_empty() {
            out.insert("header_name".into(), Value::String(hn));
        }
        if !hv.is_empty() && !is_masked_secret_placeholder(&hv) {
            out.insert("header_value".into(), Value::String(hv));
        }
        if let Some(b) = bearer.filter(|s| !is_masked_secret_placeholder(s)) {
            out.insert("bearer".into(), Value::String(b));
        }
        if let Some(c) = cookies.filter(|s| !is_masked_secret_placeholder(s)) {
            out.insert("cookies".into(), Value::String(c));
        }
        let hn_for_hdr_filter = out
            .get("header_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !hdr_map.is_empty() {
            // Strip any masked header values from vault storage so we don't overwrite real ones.
            hdr_map.retain(|k, v| {
                let is_sec_hdr = is_sensitive_header_name(k)
                    || (!hn_for_hdr_filter.is_empty()
                        && k.eq_ignore_ascii_case(&hn_for_hdr_filter));
                v.as_str()
                    .is_some_and(|s| !is_sec_hdr || !is_masked_secret_placeholder(s))
            });
            if !hdr_map.is_empty() {
                out.insert("headers".into(), Value::Object(hdr_map));
            }
        }
        if let Some(u) = username {
            out.insert("username".into(), Value::String(u));
        }
        if let Some(sec) = secret {
            out.insert("secret".into(), Value::String(sec));
        }
        if let Some(lu) = login_url {
            out.insert("login_url".into(), Value::String(lu));
        }
        if let Some(src) = source {
            out.insert("source".into(), Value::String(src));
        }
        out.insert("status".into(), Value::String(status));
        out.insert("verified".into(), Value::Bool(verified));
        out.insert("notes".into(), Value::String(notes));

        // Preserve auxiliary non-secret identity anchor & provenance fields (`v4.2.2` `P1.2`).
        for aux in [
            "email",
            "user_id",
            "userId",
            "org_id",
            "orgId",
            "tenant_id",
            "tenantId",
            "domain",
            "token_structure",
        ] {
            if !out.contains_key(aux)
                && let Some(v) = obj
                    .get(aux)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                out.insert(aux.into(), Value::String(v.to_string()));
            }
        }
        if let Some(h) = obj
            .get("source_artifact_hash")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            out.insert("source_artifact_hash".into(), Value::String(h.to_string()));
        }
        if let Some(si) = obj.get("self_issuable").and_then(Value::as_bool) {
            out.insert("self_issuable".into(), Value::Bool(si));
        }
        let role_for_tier = out.get("role").and_then(Value::as_str).unwrap_or("");
        let ptier = infer_principal_tier(
            role_for_tier,
            obj.get("principal_tier").and_then(Value::as_str),
        );
        out.insert("principal_tier".into(), Value::String(ptier.to_string()));
        if let Some(tb) = obj.get("tombstoned_banned").and_then(Value::as_bool) {
            out.insert("tombstoned_banned".into(), Value::Bool(tb));
        }
        if let Some(exp_ms) =
            extract_profile_jwt_exp_ms(&out).or_else(|| extract_profile_jwt_exp_ms(obj))
        {
            out.insert("expires_at_ms".into(), Value::Number(exp_ms.into()));
        }
        for refresh_k in [
            "refresh_url",
            "refresh_method",
            "refresh_token",
            "refresh_cookie",
            "login_body",
            "token_json_pointer",
        ] {
            if let Some(rv) = obj
                .get(refresh_k)
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty() && !is_masked_secret_placeholder(s))
            {
                out.insert(refresh_k.into(), Value::String(rv.to_string()));
            }
        }
        Some(Value::Object(out))
    }

    match val {
        Value::Array(arr) => {
            let mut out = Vec::new();
            for item in arr {
                if let Some(obj) = item.as_object()
                    && let Some(norm) = normalize_single_obj(None, obj)
                {
                    out.push(norm);
                }
            }
            Ok(out)
        }
        Value::Object(map) => {
            if profile_entry_role(map).is_some()
                && (map.contains_key("header_value")
                    || map.contains_key("headers")
                    || map.contains_key("bearer")
                    || map.contains_key("cookies")
                    || map.contains_key("query_params")
                    || map.contains_key("query_param_value")
                    || map.contains_key("secret")
                    || map.contains_key("allowed_origins")
                    || map.contains_key("cookie_domains")
                    || map.contains_key("secret_fingerprint"))
            {
                return Ok(normalize_single_obj(None, map).into_iter().collect());
            }
            let mut out = Vec::new();
            for (k, v) in map {
                let r = k.trim();
                if r.is_empty() || r.starts_with('_') {
                    continue;
                }
                if matches!(
                    r.to_ascii_lowercase().as_str(),
                    "profiles" | "roles" | "accounts"
                ) && (v.is_array() || v.is_object())
                {
                    out.extend(normalize_vault_profiles_json(v)?);
                    continue;
                }
                match v {
                    Value::String(tok) if !tok.trim().is_empty() => {
                        let mut synth = Map::new();
                        if tok.contains('=') {
                            synth.insert("header_name".into(), Value::String("Cookie".into()));
                            synth.insert("header_value".into(), Value::String(tok.clone()));
                        } else {
                            let bv = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
                                tok.clone()
                            } else {
                                format!("Bearer {tok}")
                            };
                            synth.insert(
                                "header_name".into(),
                                Value::String("Authorization".into()),
                            );
                            synth.insert("header_value".into(), Value::String(bv));
                        }
                        if let Some(norm) = normalize_single_obj(Some(r), &synth) {
                            out.push(norm);
                        }
                    }
                    Value::Object(sub) => {
                        if let Some(norm) = normalize_single_obj(Some(r), sub) {
                            out.push(norm);
                        }
                    }
                    _ => {}
                }
            }
            Ok(out)
        }
        _ => Err("auth_profiles.json must be a JSON array or role object".into()),
    }
}

fn entry_has_real_secret(obj: &Map<String, Value>) -> bool {
    for k in [
        "header_value",
        "bearer",
        "cookies",
        "secret",
        "query_param_value",
    ] {
        if let Some(s) = obj.get(k).and_then(Value::as_str)
            && !is_masked_secret_placeholder(s)
        {
            return true;
        }
    }
    if let Some(qmap) = obj.get("query_params").and_then(Value::as_object) {
        for qv in qmap.values() {
            if let Some(s) = qv.as_str()
                && !is_masked_secret_placeholder(s)
            {
                return true;
            }
        }
    }
    if let Some(hmap) = obj.get("headers").and_then(Value::as_object) {
        for (hk, hv) in hmap {
            if is_entry_secret_header(obj, hk)
                && let Some(s) = hv.as_str()
                && !is_masked_secret_placeholder(s)
            {
                return true;
            }
        }
    }
    false
}

fn collect_explicit_role_tier_roles(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_explicit_role_tier_roles(item, out);
            }
        }
        Value::Object(map) => {
            if let Some(role) = profile_entry_role(map) {
                if map
                    .get("role_tier")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    out.insert(role.to_ascii_lowercase());
                }
            } else {
                for (k, v) in map {
                    if let Some(sub) = v.as_object()
                        && sub
                            .get("role_tier")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.trim().is_empty())
                    {
                        out.insert(k.trim().to_ascii_lowercase());
                    } else if v.is_array() || v.is_object() {
                        collect_explicit_role_tier_roles(v, out);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Merge `incoming_raw` onto `existing_vault` (`replace = false` preserves all existing roles;
/// `replace = true` keeps only roles in `incoming`, while still preserving existing vault secrets
/// for any role whose incoming payload came from a redacted projection).
pub fn merge_vault_profiles(
    existing_vault: &[Value],
    incoming_val: &Value,
    replace: bool,
) -> std::result::Result<Vec<Value>, String> {
    let mut explicit_tier_roles = BTreeSet::new();
    collect_explicit_role_tier_roles(incoming_val, &mut explicit_tier_roles);
    let incoming_entries = normalize_vault_profiles_json(incoming_val)?;
    let merge_role_pair = |prev: &Map<String, Value>, next: &Map<String, Value>| -> Value {
        let role_lc = profile_entry_role(next)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let has_explicit_incoming_tier = explicit_tier_roles.contains(&role_lc);
        let mut merged = prev.clone();
        for meta_key in [
            "id",
            "role",
            "name",
            "role_tier",
            "status",
            "verified",
            "notes",
            "login_url",
            "source",
            "username",
            "domain",
            "token_structure",
            "source_artifact_hash",
            "self_issuable",
            "principal_tier",
            "tombstoned_banned",
            "expires_at_ms",
            "refresh_url",
            "refresh_method",
            "token_json_pointer",
        ] {
            if let Some(v) = next.get(meta_key) {
                if meta_key == "role_tier"
                    && !has_explicit_incoming_tier
                    && v.as_str() == Some("unknown")
                    && prev
                        .get("role_tier")
                        .and_then(Value::as_str)
                        .is_some_and(|pt| !pt.trim().is_empty() && pt != "unknown")
                {
                    continue;
                }
                let skip_empty_str =
                    v.as_str().is_some_and(|s| s.trim().is_empty()) && meta_key != "notes";
                if !skip_empty_str {
                    merged.insert(meta_key.to_string(), v.clone());
                }
            }
        }
        if let Some(ao) = next.get("allowed_origins").and_then(Value::as_array)
            && !ao.is_empty()
        {
            merged.insert("allowed_origins".into(), Value::Array(ao.clone()));
        }
        if let Some(cd) = next.get("cookie_domains").and_then(Value::as_array)
            && !cd.is_empty()
        {
            let mut combined: Vec<Value> = merged
                .get("cookie_domains")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for item in cd {
                if !combined.contains(item) {
                    combined.push(item.clone());
                }
            }
            merged.insert("cookie_domains".into(), Value::Array(combined));
        }
        if let Some(ck) = next.get("credential_kind") {
            merged.insert("credential_kind".into(), ck.clone());
        }
        if entry_has_real_secret(next) {
            if let Some(next_qp) = next.get("query_params").and_then(Value::as_object)
                && !next_qp.is_empty()
            {
                merged.insert("query_params".into(), Value::Object(next_qp.clone()));
            }
            for sec_k in ["header_name", "header_value", "bearer", "cookies", "secret"] {
                if let Some(v) = next.get(sec_k) {
                    merged.insert(sec_k.to_string(), v.clone());
                } else if matches!(sec_k, "header_value" | "bearer" | "cookies")
                    && next.contains_key("header_value")
                {
                    // Replace stale auth mechanism when new real header_value is supplied.
                    if sec_k != "header_value" {
                        merged.remove(sec_k);
                    }
                }
            }
            if let Some(next_hdrs) = next.get("headers").and_then(Value::as_object) {
                merged.insert("headers".into(), Value::Object(next_hdrs.clone()));
            }
            if let Some(exp_ms) = extract_profile_jwt_exp_ms(next) {
                merged.insert("expires_at_ms".into(), Value::Number(exp_ms.into()));
            }
        } else if let Some(next_hdrs) = next.get("headers").and_then(Value::as_object) {
            // Merge non-sensitive header updates while preserving sensitive vault headers!
            let mut combined = merged
                .get("headers")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            combined.retain(|k, _| is_entry_secret_header(&merged, k));
            for (k, v) in next_hdrs {
                if !is_entry_secret_header(&merged, k) && !is_entry_secret_header(next, k) {
                    combined.insert(k.clone(), v.clone());
                }
            }
            if !combined.is_empty() {
                merged.insert("headers".into(), Value::Object(combined));
            }
        }
        for refresh_sec_k in ["refresh_token", "refresh_cookie", "login_body"] {
            if let Some(rv) = next
                .get(refresh_sec_k)
                .and_then(Value::as_str)
                .filter(|s| !is_masked_secret_placeholder(s))
            {
                merged.insert(refresh_sec_k.to_string(), Value::String(rv.to_string()));
            }
        }
        Value::Object(merged)
    };

    if replace {
        let mut result = Vec::with_capacity(incoming_entries.len());
        for inc in incoming_entries {
            let Some(inc_obj) = inc.as_object() else {
                continue;
            };
            let Some(role) = profile_entry_role(inc_obj) else {
                continue;
            };
            if let Some(prev_obj) = existing_vault
                .iter()
                .filter_map(Value::as_object)
                .find(|p| profile_entry_role(p).is_some_and(|pr| pr.eq_ignore_ascii_case(&role)))
            {
                result.push(merge_role_pair(prev_obj, inc_obj));
            } else {
                result.push(inc);
            }
        }
        return Ok(result);
    }

    let mut result = existing_vault.to_vec();
    for inc in incoming_entries {
        let Some(inc_obj) = inc.as_object() else {
            continue;
        };
        let Some(role) = profile_entry_role(inc_obj) else {
            continue;
        };
        if let Some(slot) = result.iter_mut().find(|e| {
            e.as_object()
                .and_then(profile_entry_role)
                .is_some_and(|pr| pr.eq_ignore_ascii_case(&role))
        }) {
            if let Some(prev_obj) = slot.as_object() {
                *slot = merge_role_pair(prev_obj, inc_obj);
            } else {
                *slot = inc;
            }
        } else {
            result.push(inc);
        }
    }
    Ok(result)
}

fn infer_auth_kind_and_fingerprint(obj: &Map<String, Value>) -> (String, String) {
    let mut secret_parts: Vec<String> = Vec::new();
    let mut kind = String::new();

    if let Some(hv) = obj
        .get("header_value")
        .and_then(Value::as_str)
        .filter(|s| !is_masked_secret_placeholder(s))
    {
        secret_parts.push(hv.to_string());
        let hn_lc = obj
            .get("header_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let hv_lc = hv.trim_start().to_ascii_lowercase();
        kind = if hn_lc == "cookie" {
            "cookie".into()
        } else if hv_lc.starts_with("bearer ") {
            "bearer".into()
        } else if hv_lc.starts_with("basic ") {
            "basic".into()
        } else if hn_lc.contains("key") {
            "api_key".into()
        } else {
            "custom_header".into()
        };
    }
    if let Some(b) = obj
        .get("bearer")
        .and_then(Value::as_str)
        .filter(|s| !is_masked_secret_placeholder(s))
    {
        secret_parts.push(b.to_string());
        if kind.is_empty() {
            kind = "bearer".into();
        }
    }
    if let Some(c) = obj
        .get("cookies")
        .and_then(Value::as_str)
        .filter(|s| !is_masked_secret_placeholder(s))
    {
        secret_parts.push(c.to_string());
        if kind.is_empty() {
            kind = "cookie".into();
        }
    }
    if let Some(hmap) = obj.get("headers").and_then(Value::as_object) {
        for (hk, hv) in hmap {
            if is_entry_secret_header(obj, hk)
                && let Some(s) = hv.as_str()
                && !is_masked_secret_placeholder(s)
            {
                secret_parts.push(format!("{hk}:{s}"));
                if kind.is_empty() {
                    let hk_lc = hk.to_ascii_lowercase();
                    let sv_lc = s.trim_start().to_ascii_lowercase();
                    kind = if hk_lc == "cookie" {
                        "cookie".into()
                    } else if sv_lc.starts_with("bearer ") {
                        "bearer".into()
                    } else if sv_lc.starts_with("basic ") {
                        "basic".into()
                    } else if hk_lc.contains("key") {
                        "api_key".into()
                    } else {
                        "custom_header".into()
                    };
                }
            }
        }
    }
    if let Some(qmap) = obj.get("query_params").and_then(Value::as_object) {
        for (qk, qv) in qmap {
            if let Some(s) = qv.as_str()
                && !is_masked_secret_placeholder(s)
            {
                secret_parts.push(format!("query:{qk}={s}"));
                if kind.is_empty() {
                    kind = "query_param".into();
                }
            }
        }
    }
    if let (Some(qn), Some(qv)) = (
        obj.get("query_param_name").and_then(Value::as_str),
        obj.get("query_param_value").and_then(Value::as_str),
    ) && !qn.trim().is_empty()
        && !is_masked_secret_placeholder(qv)
    {
        secret_parts.push(format!("query:{}={}", qn.trim(), qv.trim()));
        if kind.is_empty() {
            kind = "query_param".into();
        }
    }
    if let Some(sec) = obj
        .get("secret")
        .and_then(Value::as_str)
        .filter(|s| !is_masked_secret_placeholder(s))
    {
        secret_parts.push(format!("secret:{sec}"));
        if kind.is_empty() {
            kind = "credentials_only".into();
        }
    }
    if kind.is_empty() {
        kind = obj
            .get("auth_kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("none")
            .to_string();
    }
    let fingerprint = if !secret_parts.is_empty() {
        let joined = secret_parts.join("|");
        blake3::hash(joined.as_bytes()).to_hex()[..8].to_string()
    } else {
        obj.get("secret_fingerprint")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    (kind, fingerprint)
}

/// Build the safe, cleartext-free metadata projection written to `workspace/auth_profiles.json`
/// and returned by `fs_read("auth_profiles.json")`.
pub fn build_redacted_projection_array(vault_entries: &[Value]) -> Value {
    let mut projected = Vec::with_capacity(vault_entries.len());
    for item in vault_entries {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(role) = profile_entry_role(obj) else {
            continue;
        };
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&role);
        let role_tier = infer_role_tier(&role, obj.get("role_tier").and_then(Value::as_str));
        let allowed_origins = extract_allowed_origins_with_wildcards_from_obj(obj);
        let cookie_domains = extract_cookie_domains_from_obj(obj);
        let query_param_names: Vec<String> =
            extract_profile_query_params(&Value::Object(obj.clone()))
                .into_keys()
                .collect();
        let username_hint = obj
            .get("username")
            .and_then(Value::as_str)
            .map(mask_username_hint)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                obj.get("username_hint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            });
        let has_login_credentials = obj
            .get("secret")
            .and_then(Value::as_str)
            .is_some_and(|s| !is_masked_secret_placeholder(s))
            || obj
                .get("has_login_credentials")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .filter(|s| matches!(*s, "active" | "expired"))
            .unwrap_or("active");
        let verified = obj
            .get("verified")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (auth_kind, secret_fingerprint) = infer_auth_kind_and_fingerprint(obj);
        let raw_notes = obj.get("notes").and_then(Value::as_str).unwrap_or("");
        let safe_notes = redact_inline_credentials_in_text(raw_notes);

        let primary_header_name = obj
            .get("header_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                if obj
                    .get("bearer")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    Some("Authorization".to_string())
                } else if obj
                    .get("cookies")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    Some("Cookie".to_string())
                } else {
                    obj.get("headers")
                        .and_then(Value::as_object)
                        .and_then(|hm| {
                            hm.keys()
                                .find(|k| is_sensitive_header_name(k))
                                .or_else(|| hm.keys().next())
                                .cloned()
                        })
                }
            });

        let mut safe_non_sensitive_headers = Map::new();
        if let Some(hmap) = obj.get("headers").and_then(Value::as_object) {
            for (hk, hv) in hmap {
                if !is_entry_secret_header(obj, hk)
                    && !is_sensitive_json_key_name(hk)
                    && !primary_header_name
                        .as_deref()
                        .is_some_and(|hn| hn.eq_ignore_ascii_case(hk))
                    && let Some(s) = hv.as_str()
                {
                    let red = redact_inline_credentials_in_text(s);
                    if red == s && !s.contains("<redacted>") {
                        safe_non_sensitive_headers.insert(hk.clone(), Value::String(s.to_string()));
                    }
                }
            }
        }

        let mut entry = Map::new();
        entry.insert("id".into(), Value::String(id.to_string()));
        entry.insert("role".into(), Value::String(role));
        entry.insert("role_tier".into(), Value::String(role_tier));
        if let Some(hn) = primary_header_name {
            entry.insert("header_name".into(), Value::String(hn));
        }
        entry.insert(
            "allowed_origins".into(),
            Value::Array(allowed_origins.into_iter().map(Value::String).collect()),
        );
        if !cookie_domains.is_empty() {
            entry.insert(
                "cookie_domains".into(),
                Value::Array(cookie_domains.into_iter().map(Value::String).collect()),
            );
        }
        if !query_param_names.is_empty() {
            entry.insert(
                "query_param_names".into(),
                Value::Array(query_param_names.into_iter().map(Value::String).collect()),
            );
        }
        if let Some(ck) = obj.get("credential_kind").and_then(Value::as_str) {
            entry.insert("credential_kind".into(), Value::String(ck.to_string()));
        }
        entry.insert(
            "username_hint".into(),
            match username_hint {
                Some(h) => Value::String(h),
                None => Value::Null,
            },
        );
        entry.insert("auth_kind".into(), Value::String(auth_kind));
        entry.insert(
            "has_login_credentials".into(),
            Value::Bool(has_login_credentials),
        );
        entry.insert("status".into(), Value::String(status.to_string()));
        entry.insert("verified".into(), Value::Bool(verified));
        entry.insert(
            "secret_fingerprint".into(),
            Value::String(secret_fingerprint),
        );
        entry.insert(
            "token_structure".into(),
            Value::String(crate::vault_structure::describe_vault_entry_structure(obj)),
        );
        let ptier = infer_principal_tier(
            entry.get("role").and_then(Value::as_str).unwrap_or(""),
            obj.get("principal_tier").and_then(Value::as_str),
        );
        entry.insert("principal_tier".into(), Value::String(ptier.to_string()));
        entry.insert(
            "tombstoned_banned".into(),
            Value::Bool(
                obj.get("tombstoned_banned")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        );
        if let Some(exp_ms) = extract_profile_jwt_exp_ms(obj) {
            entry.insert("expires_at_ms".into(), Value::Number(exp_ms.into()));
        }
        if let Some(src_hash) = obj
            .get("source_artifact_hash")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            entry.insert(
                "source_artifact_hash".into(),
                Value::String(src_hash.to_string()),
            );
        }
        if let Some(si) = obj.get("self_issuable").and_then(Value::as_bool) {
            entry.insert("self_issuable".into(), Value::Bool(si));
        }
        entry.insert("notes".into(), Value::String(safe_notes));
        if !safe_non_sensitive_headers.is_empty() {
            entry.insert("headers".into(), Value::Object(safe_non_sensitive_headers));
        }
        projected.push(Value::Object(entry));
    }
    Value::Array(projected)
}

fn ensure_private_vault_dir(case_dir: &Path) -> Result<PathBuf> {
    let vault_dir = case_dir.join("vault");
    if let Ok(meta) = fs::symlink_metadata(&vault_dir)
        && meta.file_type().is_symlink()
    {
        return Err(RuntimeError::Denied(format!(
            "vault directory '{}' cannot be a symlink",
            vault_dir.display()
        )));
    }
    fs::create_dir_all(&vault_dir)?;
    let meta = fs::symlink_metadata(&vault_dir)?;
    if !meta.file_type().is_dir() {
        return Err(RuntimeError::Denied(format!(
            "vault path '{}' is not a real directory",
            vault_dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(RuntimeError::Denied(
                "vault directory must be owned by current user".into(),
            ));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(vault_dir)
}

pub fn read_vault_file_raw(case_dir: &Path) -> Option<String> {
    let path = case_dir.join("vault/auth_profiles.json");
    if !path.exists() {
        return None;
    }
    let file = open_nofollow_read(&path).ok()?;
    let mut buf = String::new();
    file.take(MAX_VAULT_FILE_BYTES)
        .read_to_string(&mut buf)
        .ok()?;
    Some(buf)
}

pub fn write_vault_file_atomic(case_dir: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let vault_dir = ensure_private_vault_dir(case_dir)?;
    let dest = vault_dir.join("auth_profiles.json");
    if let Ok(meta) = fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(RuntimeError::Denied(format!(
            "refusing to overwrite symlink '{}'",
            dest.display()
        )));
    }
    let tmp = vault_dir.join(format!(
        ".auth_profiles.tmp.{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_data()) {
        let _ = fs::remove_file(&tmp);
        return Err(RuntimeError::Io(err));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(RuntimeError::Io(err));
    }
    Ok(dest)
}

fn write_workspace_projection_atomic(ws_dir: &Path, projected_json: &str) -> Result<()> {
    fs::create_dir_all(ws_dir)?;
    let dest = ws_dir.join("auth_profiles.json");
    if let Ok(meta) = fs::symlink_metadata(&dest)
        && meta.file_type().is_symlink()
    {
        return Err(RuntimeError::Denied(format!(
            "refusing to overwrite symlink '{}'",
            dest.display()
        )));
    }
    let tmp = ws_dir.join(format!(
        ".auth_profiles.proj.tmp.{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp)?;
    if let Err(err) = file
        .write_all(projected_json.as_bytes())
        .and_then(|_| file.sync_data())
    {
        let _ = fs::remove_file(&tmp);
        return Err(RuntimeError::Io(err));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, &dest) {
        let _ = fs::remove_file(&tmp);
        return Err(RuntimeError::Io(err));
    }
    Ok(())
}

/// Seamless Legacy Migration: inspect `workspace/auth_profiles.json`; if it holds any unmasked
/// credentials, merge them into `vault/auth_profiles.json` and rewrite `workspace/auth_profiles.json`
/// with the redacted projection. Returns the current canonical vault entries.
pub fn ensure_case_vault_synced(store: &CaseStore) -> Result<Vec<Value>> {
    let case_dir = store.directory();
    let ws_dir = store.workspace_dir();
    let ws_auth = ws_dir.join("auth_profiles.json");

    let existing_vault: Vec<Value> = read_vault_file_raw(case_dir)
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| normalize_vault_profiles_json(&v).ok())
        .unwrap_or_default();

    if ws_auth.exists()
        && let Ok(wf) = open_nofollow_read(&ws_auth)
    {
        let mut ws_text = String::new();
        let _ = wf.take(MAX_VAULT_FILE_BYTES).read_to_string(&mut ws_text);
        if let Ok(ws_val) = serde_json::from_str::<Value>(&ws_text)
            && json_contains_unmasked_auth_secrets(&ws_val)
            && let Ok(merged) = merge_vault_profiles(&existing_vault, &ws_val, false)
        {
            let vault_pretty = serde_json::to_vec_pretty(&merged)?;
            write_vault_file_atomic(case_dir, &vault_pretty)?;
            let projected =
                serde_json::to_string_pretty(&build_redacted_projection_array(&merged))?;
            write_workspace_projection_atomic(&ws_dir, &projected)?;
            return Ok(merged);
        }
        if !existing_vault.is_empty()
            && let Ok(projected) =
                serde_json::to_string_pretty(&build_redacted_projection_array(&existing_vault))
            && ws_text.trim() != projected.trim()
        {
            let _ = write_workspace_projection_atomic(&ws_dir, &projected);
        }
    } else if !existing_vault.is_empty() && !ws_auth.exists() {
        let projected =
            serde_json::to_string_pretty(&build_redacted_projection_array(&existing_vault))?;
        let _ = write_workspace_projection_atomic(&ws_dir, &projected);
    }

    Ok(existing_vault)
}

static VAULT_PERSIST_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();

fn lock_vault_persist() -> std::sync::MutexGuard<'static, ()> {
    VAULT_PERSIST_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Write or merge `raw_json` into `<case_dir>/vault/auth_profiles.json` and sync the redacted
/// read-only projection to `<case_dir>/workspace/auth_profiles.json`. Returns `(vault_entries, projected_json)`.
pub fn persist_case_vault_and_projection(
    store: &CaseStore,
    raw_json: &str,
    replace: bool,
) -> Result<(Vec<Value>, String)> {
    let _vault_guard = lock_vault_persist();
    let existing = ensure_case_vault_synced(store)?;
    let incoming_val: Value = serde_json::from_str(raw_json.trim())
        .map_err(|e| RuntimeError::Denied(format!("invalid JSON in auth_profiles.json: {e}")))?;
    let merged =
        merge_vault_profiles(&existing, &incoming_val, replace).map_err(RuntimeError::Denied)?;
    let vault_pretty = serde_json::to_vec_pretty(&merged)?;
    write_vault_file_atomic(store.directory(), &vault_pretty)?;
    let projected_val = build_redacted_projection_array(&merged);
    let projected_str = serde_json::to_string_pretty(&projected_val)?;
    write_workspace_projection_atomic(&store.workspace_dir(), &projected_str)?;
    Ok((merged, projected_str))
}

/// Remove `role_to_delete` from `<case_dir>/vault/auth_profiles.json` and update `workspace/auth_profiles.json`
/// without creating empty files on Cases that never had an `auth_profiles.json`.
pub fn delete_case_vault_role(store: &CaseStore, role_to_delete: &str) -> Result<Option<String>> {
    let target = role_to_delete.trim();
    if target.is_empty() {
        return Err(RuntimeError::Denied(
            "role_to_delete cannot be empty".into(),
        ));
    }
    let _vault_guard = lock_vault_persist();
    let vault_path = store.vault_auth_profiles_path();
    let ws_path = store.workspace_dir().join("auth_profiles.json");
    if !vault_path.exists() && !ws_path.exists() {
        return Ok(None);
    }
    let mut entries = ensure_case_vault_synced(store)?;
    entries.retain(|e| {
        !e.as_object()
            .and_then(profile_entry_role)
            .is_some_and(|r| r.eq_ignore_ascii_case(target))
    });
    let vault_pretty = serde_json::to_vec_pretty(&entries)?;
    write_vault_file_atomic(store.directory(), &vault_pretty)?;
    let projected_str = serde_json::to_string_pretty(&build_redacted_projection_array(&entries))?;
    write_workspace_projection_atomic(&store.workspace_dir(), &projected_str)?;
    Ok(Some(projected_str))
}

pub fn extract_vault_secret_literals(store: &CaseStore) -> Vec<String> {
    let mut merged = std::collections::BTreeSet::new();
    if let Ok(entries) = ensure_case_vault_synced(store) {
        for lit in extract_auth_profiles_secret_literals(&Value::Array(entries), 6) {
            merged.insert(lit);
        }
    }
    for lit in holmes_kernel::harvest_case_vault_secret_literals(store.directory(), 6) {
        merged.insert(lit);
    }
    if let Ok(st) = store.read_arc() {
        if let Some(ref cfg) = st.policy.upstream_proxy_config {
            for opt in [&cfg.password, &cfg.custom_auth_header] {
                if let Some(sec) = opt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| s.len() >= 6 && *s != "***" && !s.contains("<redacted>"))
                {
                    merged.insert(sec.to_string());
                }
            }
        }
        if let Some(cfg) = st.policy.effective_proxy_config()
            && let Some(sec) = cfg
                .password
                .as_deref()
                .map(str::trim)
                .filter(|s| s.len() >= 6 && *s != "***" && !s.contains("<redacted>"))
        {
            merged.insert(sec.to_string());
        }
    }
    let mut out: Vec<String> = merged.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out
}

// ---------------------------------------------------------------------------
// HTTP Origin Pinning (`#95` Step 1)
// ---------------------------------------------------------------------------

pub(crate) fn registrable_apex(host: &str) -> Option<String> {
    let clean = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean.parse::<IpAddr>().is_ok() || clean == "localhost" {
        return None;
    }
    let labels: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let keep = if labels.len() >= 3
        && labels[labels.len() - 1].len() == 2
        && SECOND_LEVEL_PUBLIC_LABELS.contains(&labels[labels.len() - 2])
    {
        3
    } else {
        2
    };
    let start = labels.len().saturating_sub(keep);
    Some(labels[start..].join("."))
}

/// Verify that `profile` is permitted to inject credentials onto `target_url` (`#95` Step 1 + `WP8` `14.2 B1-Session`):
/// - Non-empty `allowed_origins`: normalized `target_url` Web Origin MUST match an entry in
///   `allowed_origins`, UNLESS `profile.id` starts with `"browser_auto_"` (auto-captured browser
///   session) AND `state.are_origins_session_peers(pinned_origin, target_origin)` is `true`
///   (operator-configured explicit `allowed_origins` always take precedence over `origin_session_peers`).
/// - Empty `allowed_origins`: permitted if `state.are_origins_session_peers(src, target_origin)` holds
///   for any configured peer group (passing Scope + Focus + Case Targets triple check), otherwise
///   target `(host, port)` MUST be in Case Scope (and not out of Focus) AND share the same registrable
///   apex domain (or exact in-scope IP / single-label host) as Case targets.
pub fn profile_allows_target_origin(
    profile: &Value,
    target_url: &str,
    state: &CaseState,
) -> std::result::Result<(), String> {
    let Some(obj) = profile.as_object() else {
        return Err("Origin-Pinning denied: malformed vault auth_profile entry".into());
    };
    let role = profile_entry_role(obj).unwrap_or_else(|| "unknown".into());
    let profile_id = obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&role);
    if obj
        .get("credential_kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k.eq_ignore_ascii_case("loot"))
    {
        return Err(format!(
            "Origin-Pinning denied: non-HTTP loot credential '{role}' cannot be injected into HTTP requests"
        ));
    }
    let Some(target_origin) = normalize_origin_entry(target_url) else {
        return Err(format!(
            "Origin-Pinning denied: target URL '{target_url}' does not have a valid HTTP(S) Web Origin"
        ));
    };
    let allowed_origins = extract_allowed_origins_from_obj(obj);
    let wildcard_origins = extract_wildcard_allowed_origins_from_obj(obj);
    let cookie_domains = extract_cookie_domains_from_obj(obj);
    if !allowed_origins.is_empty() || !wildcard_origins.is_empty() || !cookie_domains.is_empty() {
        if allowed_origins.iter().any(|ao| ao == &target_origin) {
            return Ok(());
        }
        if let Ok(parsed) = Url::parse(target_url.trim())
            && let Some(host_raw) = parsed.host_str()
        {
            let clean_host = host_raw
                .trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let port = parsed.port_or_known_default();
            if state.is_network_in_scope(&clean_host, port)
                && !state.is_target_str_out_of_focus(&target_origin)
            {
                let scheme = parsed.scheme().to_ascii_lowercase();
                let matches_wc = wildcard_origins.iter().any(|(ws, dom, wp)| {
                    ws == &scheme
                        && (clean_host == *dom || clean_host.ends_with(&format!(".{dom}")))
                        && wp.is_none_or(|p| port == Some(p))
                });
                let matches_cookie_dom = cookie_domains.iter().any(|cd| {
                    let dom = cd.trim_start_matches('.');
                    clean_host == dom || clean_host.ends_with(&format!(".{dom}"))
                });
                if matches_wc || matches_cookie_dom {
                    return Ok(());
                }
            }
        }
        if profile_id.starts_with("browser_auto_")
            && allowed_origins
                .iter()
                .any(|pinned| state.are_origins_session_peers(pinned, &target_origin))
        {
            return Ok(());
        }
        return Err(format!(
            "Origin-Pinning denied: auth_profile '{role}' is pinned to {:?} (cookie_domains={:?}) and cannot send credentials to '{target_origin}'",
            allowed_origins, cookie_domains
        ));
    }

    // Profile without explicit conflicting `allowed_origins`: allow verified `origin_session_peers`
    // when `are_origins_session_peers` passes its Scope + Focus + Case Targets triple check.
    if state
        .policy
        .origin_session_peers
        .keys()
        .any(|src| src != &target_origin && state.are_origins_session_peers(src, &target_origin))
    {
        return Ok(());
    }

    // Legacy fallback (`allowed_origins` empty): must be in Case Scope AND share registrable apex.
    let parsed = Url::parse(target_url.trim())
        .map_err(|e| format!("Origin-Pinning denied: invalid target URL '{target_url}': {e}"))?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "Origin-Pinning denied: target URL is missing host".to_string())?;
    let clean_host = host_raw
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default();

    if !state.is_network_in_scope(&clean_host, port) {
        return Err(format!(
            "Origin-Pinning denied: legacy auth_profile '{role}' cannot be sent to out-of-scope target '{target_origin}'"
        ));
    }
    if state.is_target_str_out_of_focus(&target_origin) {
        return Err(format!(
            "Origin-Pinning denied: legacy auth_profile '{role}' cannot be sent to out-of-focus target '{target_origin}'"
        ));
    }

    if let Some(target_apex) = registrable_apex(&clean_host) {
        let mut case_apexes = BTreeSet::new();
        for t in state.targets.values() {
            match t {
                TargetSpec::WebOrigin { .. }
                | TargetSpec::HostPort { .. }
                | TargetSpec::DomainWildcard { .. } => {
                    if let Some(h) = t.primary_host()
                        && let Some(ap) = registrable_apex(&h)
                    {
                        case_apexes.insert(ap);
                    }
                }
                _ => {}
            }
        }
        if !case_apexes.contains(&target_apex) {
            return Err(format!(
                "Origin-Pinning denied: legacy auth_profile '{role}' target '{clean_host}' (apex '{target_apex}') does not match any Case target registrable domain"
            ));
        }
    }

    Ok(())
}

pub fn extract_profile_headers(profile: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(obj) = profile.as_object() else {
        return out;
    };
    if obj
        .get("credential_kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k.eq_ignore_ascii_case("loot"))
    {
        return out;
    }
    if let (Some(hn), Some(hv)) = (
        obj.get("header_name").and_then(Value::as_str),
        obj.get("header_value").and_then(Value::as_str),
    ) && !hn.trim().is_empty()
        && !is_masked_secret_placeholder(hv)
    {
        out.insert(hn.trim().to_string(), hv.trim().to_string());
    }
    if let Some(b) = obj
        .get("bearer")
        .and_then(Value::as_str)
        .filter(|s| !is_masked_secret_placeholder(s))
    {
        let auth_val = if b.trim().starts_with("Bearer ") || b.trim().starts_with("bearer ") {
            b.trim().to_string()
        } else {
            format!("Bearer {}", b.trim())
        };
        out.entry("Authorization".to_string()).or_insert(auth_val);
    }
    if let Some(c) = obj
        .get("cookies")
        .and_then(Value::as_str)
        .filter(|s| !is_masked_secret_placeholder(s))
    {
        out.entry("Cookie".to_string())
            .or_insert_with(|| c.trim().to_string());
    }
    if let Some(hmap) = obj.get("headers").and_then(Value::as_object) {
        for (k, v) in hmap {
            if let Some(s) = v.as_str().filter(|s| !is_masked_secret_placeholder(s)) {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

/// Extract URL query-parameter credentials (`query_params` map or `query_param_name`/`query_param_value`)
/// from a Vault profile (`v4.6.9`). Returns empty for non-HTTP `loot` credentials.
pub fn extract_profile_query_params(profile: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(obj) = profile.as_object() else {
        return out;
    };
    if obj
        .get("credential_kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k.eq_ignore_ascii_case("loot"))
    {
        return out;
    }
    if let Some(qmap) = obj.get("query_params").and_then(Value::as_object) {
        for (k, v) in qmap {
            let ck = k.trim();
            if !ck.is_empty()
                && let Some(s) = v.as_str().filter(|s| !is_masked_secret_placeholder(s))
            {
                out.insert(ck.to_string(), s.trim().to_string());
            }
        }
    }
    if let (Some(qn), Some(qv)) = (
        obj.get("query_param_name").and_then(Value::as_str),
        obj.get("query_param_value").and_then(Value::as_str),
    ) && !qn.trim().is_empty()
        && !is_masked_secret_placeholder(qv)
    {
        out.entry(qn.trim().to_string())
            .or_insert_with(|| qv.trim().to_string());
    }
    out
}

/// Append query-parameter credentials to `raw_url` without overwriting query keys already supplied
/// explicitly in `raw_url` (`v4.6.9`).
pub fn apply_query_params_to_url(raw_url: &str, qp: &BTreeMap<String, String>) -> String {
    if qp.is_empty() {
        return raw_url.to_string();
    }
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    let existing_keys: BTreeSet<String> = parsed
        .query_pairs()
        .map(|(k, _)| k.to_string())
        .collect();
    {
        let mut pairs = parsed.query_pairs_mut();
        for (k, v) in qp {
            if !existing_keys.contains(k) {
                pairs.append_pair(k, v);
            }
        }
    }
    parsed.to_string()
}

pub fn find_vault_profile_by_name<'a>(entries: &'a [Value], name: &str) -> Option<&'a Value> {
    let needle = name.trim();
    if needle.is_empty() {
        return None;
    }
    let match_exact = |cand: &str| -> Option<&'a Value> {
        entries.iter().find(|entry| {
            let Some(obj) = entry.as_object() else {
                return false;
            };
            obj.get("role")
                .and_then(Value::as_str)
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(cand))
                || obj
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(cand))
                || obj
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(cand))
        })
    };
    if let Some(found) = match_exact(needle) {
        return Some(found);
    }
    // Tolerate `prim-auth-<role>` when agents accidentally pass the auto-minted primitive ID.
    if let Some(stripped) = needle.strip_prefix("prim-auth-")
        && !stripped.is_empty()
    {
        return match_exact(stripped);
    }
    None
}

/// Collect all non-synthetic test role identifiers (`role`, `id`, `name`) configured in the Case vault.
pub fn collect_known_vault_roles(store: &CaseStore) -> BTreeSet<String> {
    let mut roles = BTreeSet::new();
    let Ok(entries) = ensure_case_vault_synced(store) else {
        return roles;
    };
    for entry in &entries {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        for key in ["role", "id", "name"] {
            if let Some(raw) = obj
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('_'))
                && !holmes_kernel::is_synthetic_role(raw)
            {
                roles.insert(raw.to_string());
            }
        }
    }
    roles
}

/// Compute the 8-hex-char secret fingerprint for a candidate vault profile object.
pub fn compute_vault_entry_secret_fingerprint(obj: &Map<String, Value>) -> String {
    infer_auth_kind_and_fingerprint(obj).1
}

/// True when `entries` already holds the same secret fingerprint, bearer token, or session cookie material.
pub fn vault_contains_session_secret(
    entries: &[Value],
    candidate_obj: &Map<String, Value>,
    cookie_pairs: &[String],
    bearer_tok: Option<&str>,
) -> bool {
    let cand_fp = compute_vault_entry_secret_fingerprint(candidate_obj);
    let clean_bearer = bearer_tok
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
                .unwrap_or(s)
                .trim()
        });
    for existing in entries {
        let Some(obj) = existing.as_object() else {
            continue;
        };
        let (_, existing_fp) = infer_auth_kind_and_fingerprint(obj);
        if !cand_fp.is_empty() && existing_fp == cand_fp {
            return true;
        }
        if let Some(bt) = clean_bearer {
            let matches_bearer = obj
                .get("bearer")
                .and_then(Value::as_str)
                .is_some_and(|s| s.trim() == bt)
                || obj
                    .get("header_value")
                    .and_then(Value::as_str)
                    .is_some_and(|s| {
                        s.trim()
                            .strip_prefix("Bearer ")
                            .or_else(|| s.trim().strip_prefix("bearer "))
                            .unwrap_or(s.trim())
                            .trim()
                            == bt
                    })
                || obj
                    .get("headers")
                    .and_then(Value::as_object)
                    .is_some_and(|hm| {
                        hm.iter().any(|(k, v)| {
                            k.eq_ignore_ascii_case("authorization")
                                && v.as_str().is_some_and(|sv| {
                                    sv.trim()
                                        .strip_prefix("Bearer ")
                                        .or_else(|| sv.trim().strip_prefix("bearer "))
                                        .unwrap_or(sv.trim())
                                        .trim()
                                        == bt
                                })
                        })
                    });
            if matches_bearer {
                return true;
            }
        }
        if clean_bearer.is_none() && !cookie_pairs.is_empty() {
            let existing_cookie_blob = obj
                .get("cookies")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| {
                    obj.get("headers")
                        .and_then(Value::as_object)
                        .and_then(|hm| {
                            hm.iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("cookie"))
                                .and_then(|(_, v)| v.as_str())
                                .map(ToOwned::to_owned)
                        })
                })
                .or_else(|| {
                    let is_cookie_hdr = obj
                        .get("header_name")
                        .and_then(Value::as_str)
                        .is_some_and(|h| h.trim().eq_ignore_ascii_case("cookie"));
                    is_cookie_hdr
                        .then(|| {
                            obj.get("header_value")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                        })
                        .flatten()
                });
            if let Some(blob) = existing_cookie_blob {
                let existing_tokens: BTreeSet<&str> = blob
                    .split(';')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if cookie_pairs
                    .iter()
                    .all(|pair| existing_tokens.contains(pair.as_str()))
                {
                    return true;
                }
            }
        }
    }
    false
}
