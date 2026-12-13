//! Zero-untrusted-byte credential envelope structure descriptor & audited companion-origin
//! pairing for the Case Credential Vault (`v4.2.2` `P1.2` & `P4.2`).
//!
//! Security Invariants:
//! 1. `describe_credential_structure` inspects up to `32 KiB` input, at most `4` tokens, and
//!    at most `16 KiB` decoded JSON Object payloads, producing a `<= 96`-char ASCII summary
//!    built strictly from static allowlists and numeric counts (**0 untrusted bytes**).
//! 2. `try_pair_companion_api_origin_for_vault` keeps `profile_allows_target_origin` exact
//!    `scheme://host:port`, extending `allowed_origins` in one direction (`frontend -> api`)
//!    only when all 5 scope/policy/apex/evidence conditions hold.

use std::collections::BTreeSet;

use holmes_kernel::{ActorRole, CaseState, CaseStore, CognitionNote, NoteKind, TargetSpec};
use serde_json::{Map, Value};
use url::Url;

use crate::vault::{
    ensure_case_vault_synced, is_masked_secret_placeholder, normalize_origin_entry,
    persist_case_vault_and_projection, registrable_apex,
};
use crate::{Result, RuntimeError};

pub const MAX_CREDENTIAL_INSPECT_INPUT_BYTES: usize = 32 * 1024;
pub const MAX_CREDENTIAL_INSPECT_TOKENS: usize = 4;
pub const MAX_CREDENTIAL_JSON_PAYLOAD_BYTES: usize = 16 * 1024;
pub const MAX_CREDENTIAL_STRUCTURE_CHARS: usize = 96;
pub const MAX_RENDERED_ALLOWLIST_KEYS: usize = 8;

pub const KNOWN_SAFE_JOSE_ALGS: &[&str] = &[
    "none",
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
    "dir",
    "RSA-OAEP",
    "RSA-OAEP-256",
    "A128KW",
    "A192KW",
    "A256KW",
    "ECDH-ES",
];

pub const KNOWN_SAFE_JWE_ENCS: &[&str] = &[
    "A128GCM",
    "A192GCM",
    "A256GCM",
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
];

pub const KNOWN_SAFE_JWT_CLAIM_KEYS: &[&str] = &[
    "sub",
    "id",
    "uid",
    "user_id",
    "userId",
    "org_id",
    "orgId",
    "tenant_id",
    "tenantId",
    "project_id",
    "projectId",
    "role",
    "roles",
    "scope",
    "scopes",
    "permissions",
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "email",
    "username",
    "type",
    "purpose",
    "admin",
    "is_admin",
];

pub const KNOWN_SAFE_COOKIE_NAMES: &[&str] = &[
    "session",
    "sessionid",
    "session_id",
    "sid",
    "connect.sid",
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "rememberMe",
    "remember_me",
    "auth_token",
    "access_token",
    "refresh_token",
    "id_token",
    "jwt",
    "token",
    "csrf",
    "csrftoken",
    "xsrf-token",
    "_csrf",
    "__Host-session",
    "__Secure-session",
];

fn match_allowlist_ci<'a>(raw: &str, allowlist: &'a [&'a str]) -> Option<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    allowlist
        .iter()
        .copied()
        .find(|cand| cand.eq_ignore_ascii_case(trimmed))
}

fn decode_b64url_capped(segment: &str, max_out_bytes: usize) -> Option<Vec<u8>> {
    let trimmed = segment.trim().trim_end_matches('=');
    if trimmed.is_empty() || trimmed.len() > max_out_bytes.saturating_mul(4) / 3 + 8 {
        return None;
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3 / 4).min(max_out_bytes));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in trimmed.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= max_out_bytes {
                return None;
            }
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn summarize_allowlisted_object_keys(
    obj: &Map<String, Value>,
    allowlist: &'static [&'static str],
    max_keys: usize,
) -> String {
    let mut safe_keys: Vec<&'static str> = Vec::new();
    let mut custom_count: usize = 0;
    for raw_k in obj.keys() {
        if let Some(canon) = allowlist.iter().copied().find(|c| *c == raw_k.as_str()) {
            if !safe_keys.contains(&canon) {
                safe_keys.push(canon);
            }
        } else if let Some(canon_ci) = match_allowlist_ci(raw_k, allowlist) {
            if !safe_keys.contains(&canon_ci) {
                safe_keys.push(canon_ci);
            }
        } else {
            custom_count += 1;
        }
    }
    let mut parts: Vec<String> = Vec::new();
    let mut extra_safe = 0usize;
    for (idx, k) in safe_keys.into_iter().enumerate() {
        if idx < max_keys {
            parts.push(k.to_string());
        } else {
            extra_safe += 1;
        }
    }
    let folded_custom = custom_count + extra_safe;
    if folded_custom > 0 {
        parts.push(format!("+{folded_custom}_custom"));
    }
    parts.join(",")
}

fn classify_single_token_value(raw_tok: &str) -> String {
    let tok = raw_tok
        .trim()
        .trim_matches('"')
        .strip_prefix("s%3A")
        .or_else(|| raw_tok.trim().strip_prefix("s:"))
        .unwrap_or_else(|| raw_tok.trim().trim_matches('"'));
    if tok.is_empty() {
        return "empty".into();
    }

    let dot_parts: Vec<&str> = tok.split('.').collect();
    // 1. 5-segment JWE (`header.encrypted_key.iv.ciphertext.tag`)
    if dot_parts.len() == 5
        && let Some(hdr_bytes) = decode_b64url_capped(dot_parts[0], 4096)
        && let Ok(Value::Object(hdr)) = serde_json::from_slice::<Value>(&hdr_bytes)
        && (hdr.contains_key("enc") || hdr.contains_key("alg"))
    {
        let alg = hdr
            .get("alg")
            .and_then(Value::as_str)
            .and_then(|a| match_allowlist_ci(a, KNOWN_SAFE_JOSE_ALGS))
            .unwrap_or("other");
        let enc = hdr
            .get("enc")
            .and_then(Value::as_str)
            .and_then(|e| match_allowlist_ci(e, KNOWN_SAFE_JWE_ENCS))
            .unwrap_or("other");
        let kid_tag = if hdr
            .get("kid")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        {
            ",kid=present"
        } else {
            ""
        };
        return format!("jwe(alg={alg},enc={enc}{kid_tag})");
    }

    // 2. 3-segment JWS / JWT (`header.payload.sig`)
    if dot_parts.len() == 3
        && let Some(hdr_bytes) = decode_b64url_capped(dot_parts[0], 4096)
        && let Ok(Value::Object(hdr)) = serde_json::from_slice::<Value>(&hdr_bytes)
        && (hdr.contains_key("alg") || hdr.contains_key("typ"))
    {
        let alg = hdr
            .get("alg")
            .and_then(Value::as_str)
            .and_then(|a| match_allowlist_ci(a, KNOWN_SAFE_JOSE_ALGS))
            .unwrap_or("other");
        let kid_tag = if hdr
            .get("kid")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        {
            ",kid=present"
        } else {
            ""
        };
        if let Some(pay_bytes) =
            decode_b64url_capped(dot_parts[1], MAX_CREDENTIAL_JSON_PAYLOAD_BYTES)
            && let Ok(Value::Object(claims)) = serde_json::from_slice::<Value>(&pay_bytes)
        {
            let keys = summarize_allowlisted_object_keys(&claims, KNOWN_SAFE_JWT_CLAIM_KEYS, 5);
            return format!("jwt(alg={alg}{kid_tag},claims=[{keys}])");
        }
        return format!("jwt(alg={alg}{kid_tag})");
    }

    // 3. Base64-encoded JSON object session (e.g. Flask/Rails/Cookie-session/Express JSON)
    let first_seg = dot_parts[0];
    if first_seg.len() >= 8
        && let Some(decoded) = decode_b64url_capped(first_seg, MAX_CREDENTIAL_JSON_PAYLOAD_BYTES)
        && let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(&decoded)
    {
        let keys = summarize_allowlisted_object_keys(&obj, KNOWN_SAFE_JWT_CLAIM_KEYS, 4);
        if dot_parts.len() > 1 {
            return format!("signed_b64json(parts={},keys=[{keys}])", dot_parts.len());
        }
        return format!("b64json(keys=[{keys}])");
    }

    // 4. Multi-part signed/HMAC delimiter token (`val.sig` or `id:ts:sig`)
    if (2..=4).contains(&dot_parts.len()) && dot_parts.iter().all(|p| !p.is_empty()) {
        return format!("delim_token(dot_parts={})", dot_parts.len());
    }

    // 5. Pure hex or opaque token (bucketed length, zero raw characters)
    let len_bucket = match tok.len() {
        0..=15 => "short",
        16..=40 => "med",
        41..=96 => "long",
        _ => "xlong",
    };
    if tok.len() >= 16 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("hex({len_bucket})")
    } else {
        format!("opaque({len_bucket})")
    }
}

fn clamp_ascii_96(mut s: String) -> String {
    // Safety belt: guarantee strictly printable ASCII and <= 96 chars.
    s.retain(|c| c.is_ascii() && !c.is_ascii_control());
    if s.len() <= MAX_CREDENTIAL_STRUCTURE_CHARS {
        return s;
    }
    s.truncate(MAX_CREDENTIAL_STRUCTURE_CHARS.saturating_sub(3));
    s.push_str("...");
    s
}

/// Inspect a raw credential header/cookie/bearer value and return a `<= 96`-char zero-untrusted-byte
/// structural envelope summary (`v4.2.2` `P1.2`).
pub fn describe_credential_structure(header_name_hint: Option<&str>, raw_value: &str) -> String {
    let capped = if raw_value.len() <= MAX_CREDENTIAL_INSPECT_INPUT_BYTES {
        raw_value
    } else {
        let mut end = MAX_CREDENTIAL_INSPECT_INPUT_BYTES;
        while end > 0 && !raw_value.is_char_boundary(end) {
            end -= 1;
        }
        &raw_value[..end]
    };
    let trimmed = capped.trim();
    if trimmed.is_empty() || is_masked_secret_placeholder(trimmed) {
        return "redacted".into();
    }

    let hint_lc = header_name_hint.unwrap_or("").trim().to_ascii_lowercase();
    let looks_like_cookie = hint_lc == "cookie"
        || (trimmed.contains('=')
            && (trimmed.contains(';')
                || (!trimmed.starts_with("Bearer ")
                    && !trimmed.starts_with("bearer ")
                    && !trimmed.starts_with("Basic ")
                    && !trimmed.starts_with("basic ")
                    && !trimmed.starts_with("eyJ"))));

    if looks_like_cookie {
        let mut rendered_cookies: Vec<String> = Vec::new();
        let mut custom_cookies = 0usize;
        let mut inspected = 0usize;
        for pair in trimmed.split(';') {
            let p = pair.trim();
            if p.is_empty() {
                continue;
            }
            let Some((raw_k, raw_v)) = p.split_once('=') else {
                continue;
            };
            if inspected >= MAX_CREDENTIAL_INSPECT_TOKENS {
                custom_cookies += 1;
                continue;
            }
            inspected += 1;
            let val_shape = classify_single_token_value(raw_v);
            if let Some(canon_cookie) = match_allowlist_ci(raw_k, KNOWN_SAFE_COOKIE_NAMES) {
                if rendered_cookies.len() < 2 {
                    rendered_cookies.push(format!("{canon_cookie}:{val_shape}"));
                } else {
                    custom_cookies += 1;
                }
            } else if rendered_cookies.is_empty()
                && (val_shape.starts_with("jwt(")
                    || val_shape.starts_with("jwe(")
                    || val_shape.starts_with("signed_b64json(")
                    || val_shape.starts_with("b64json("))
            {
                rendered_cookies.push(format!("custom_cookie:{val_shape}"));
            } else {
                custom_cookies += 1;
            }
        }
        if custom_cookies > 0 {
            rendered_cookies.push(format!("+{custom_cookies}_custom"));
        }
        if !rendered_cookies.is_empty() {
            return clamp_ascii_96(format!("cookie[{}]", rendered_cookies.join(",")));
        }
    }

    if let Some(rest) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    {
        return clamp_ascii_96(format!("bearer:{}", classify_single_token_value(rest)));
    }
    if trimmed.starts_with("Basic ") || trimmed.starts_with("basic ") {
        return "basic_auth".into();
    }

    clamp_ascii_96(classify_single_token_value(trimmed))
}

/// Derive a `<= 96`-char zero-untrusted-byte `token_structure` summary from a raw Vault JSON entry.
pub fn describe_vault_entry_structure(obj: &Map<String, Value>) -> String {
    if let Some(b) = obj
        .get("bearer")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && !is_masked_secret_placeholder(s))
    {
        let raw = if b.trim_start().starts_with("Bearer ") || b.trim_start().starts_with("bearer ")
        {
            b.trim().to_string()
        } else {
            format!("Bearer {}", b.trim())
        };
        return describe_credential_structure(Some("Authorization"), &raw);
    }
    if let (Some(hn), Some(hv)) = (
        obj.get("header_name").and_then(Value::as_str),
        obj.get("header_value").and_then(Value::as_str),
    ) && !hv.trim().is_empty()
        && !is_masked_secret_placeholder(hv)
    {
        return describe_credential_structure(Some(hn), hv);
    }
    if let Some(c) = obj
        .get("cookies")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && !is_masked_secret_placeholder(s))
    {
        return describe_credential_structure(Some("Cookie"), c);
    }
    if let Some(hmap) = obj.get("headers").and_then(Value::as_object) {
        for pref in [
            "Authorization",
            "authorization",
            "Cookie",
            "cookie",
            "X-Auth-Token",
            "X-API-Key",
        ] {
            if let Some(v) = hmap.get(pref).and_then(Value::as_str)
                && !v.trim().is_empty()
                && !is_masked_secret_placeholder(v)
            {
                return describe_credential_structure(Some(pref), v);
            }
        }
        for (hk, hv) in hmap {
            if let Some(v) = hv.as_str()
                && !v.trim().is_empty()
                && !is_masked_secret_placeholder(v)
            {
                return describe_credential_structure(Some(hk), v);
            }
        }
    }
    if let Some(existing) = obj
        .get("token_structure")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return clamp_ascii_96(existing.to_string());
    }
    if obj
        .get("secret")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty() && !is_masked_secret_placeholder(s))
        || obj
            .get("has_login_credentials")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return "login_credentials".into();
    }
    "none".into()
}

/// Format compact `(token_structure, provenance)` tag for Strategist, Worker, and Primitive views.
pub fn format_vault_envelope_provenance(obj: &Map<String, Value>) -> String {
    let structure = obj
        .get("token_structure")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| describe_vault_entry_structure(obj));
    let src_hash = obj
        .get("source_artifact_hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|h| h.len() >= 12 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    let self_issuable = obj.get("self_issuable").and_then(Value::as_bool);
    match (src_hash, self_issuable) {
        (Some(h), Some(si)) => {
            format!(
                "envelope={structure}, issued_by=artifact:{}, self_issuable={si}",
                &h[..12]
            )
        }
        (Some(h), None) => format!("envelope={structure}, issued_by=artifact:{}", &h[..12]),
        (None, Some(si)) => format!("envelope={structure}, self_issuable={si}"),
        (None, None) => format!("envelope={structure}"),
    }
}

fn origins_share_apex_or_host(origin_a: &str, origin_b: &str) -> bool {
    let (Ok(ua), Ok(ub)) = (Url::parse(origin_a), Url::parse(origin_b)) else {
        return false;
    };
    let (Some(ha), Some(hb)) = (ua.host_str(), ub.host_str()) else {
        return false;
    };
    let ca = ha
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let cb = hb
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if ca == cb {
        return true;
    }
    match (registrable_apex(&ca), registrable_apex(&cb)) {
        (Some(aa), Some(ab)) => aa == ab,
        _ => false,
    }
}

fn origin_is_explicitly_in_case_scope(state: &CaseState, norm_origin: &str) -> bool {
    if state.targets.values().any(|t| match t {
        TargetSpec::WebOrigin { origin, .. } => holmes_kernel::normalize_web_origin_url(origin)
            .as_deref()
            .unwrap_or_else(|| origin.trim_end_matches('/'))
            .eq_ignore_ascii_case(norm_origin),
        _ => false,
    }) {
        return true;
    }
    let Ok(parsed) = Url::parse(norm_origin) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    state.is_network_in_scope(host, parsed.port_or_known_default())
}

/// Audited 5-condition single-direction (`frontend_origin -> api_origin`) `allowed_origins`
/// pairing helper (`v4.2.2` `P4.2`). Keeps `profile_allows_target_origin` exact `scheme://host:port`.
pub fn try_pair_companion_api_origin_for_vault(
    store: &CaseStore,
    state: &CaseState,
    frontend_origin: &str,
    api_origin: &str,
    evidence_reason: &str,
) -> Result<usize> {
    // Condition 1: Both valid distinct bare HTTP(S) Web Origins.
    let (Some(norm_fe), Some(norm_api)) = (
        normalize_origin_entry(frontend_origin),
        normalize_origin_entry(api_origin),
    ) else {
        return Err(RuntimeError::Denied(
            "vault origin pairing requires two valid HTTP(S) Web Origins".into(),
        ));
    };
    if norm_fe == norm_api {
        return Ok(0);
    }

    // Condition 2: Both explicitly in Case Scope.
    if !origin_is_explicitly_in_case_scope(state, &norm_fe)
        || !origin_is_explicitly_in_case_scope(state, &norm_api)
    {
        return Err(RuntimeError::Denied(format!(
            "vault origin pairing denied: both '{norm_fe}' and '{norm_api}' must be in Case Scope"
        )));
    }

    // Condition 3: Target API origin not denied or held by BoundaryPolicy.
    if let Ok(parsed_api) = Url::parse(&norm_api)
        && let Some(api_host) = parsed_api.host_str()
        && (state.policy.denied_by(api_host, "/").is_some()
            || state.policy.held_by(api_host, "/").is_some())
    {
        return Err(RuntimeError::Denied(format!(
            "vault origin pairing denied: '{norm_api}' is blocked or held by BoundaryPolicy"
        )));
    }

    // Condition 4: Same registrable apex domain or same exact IP/single-label host.
    if !origins_share_apex_or_host(&norm_fe, &norm_api) {
        return Err(RuntimeError::Denied(format!(
            "vault origin pairing denied: '{norm_fe}' and '{norm_api}' do not share registrable apex or host"
        )));
    }

    // Condition 5: Non-empty empirical declaration/CORS/issuance evidence reason.
    let clean_reason = evidence_reason.trim();
    if clean_reason.is_empty() {
        return Err(RuntimeError::Denied(
            "vault origin pairing requires empirical declaration/CORS/issuance evidence".into(),
        ));
    }

    let entries = ensure_case_vault_synced(store)?;
    let mut updated_roles: BTreeSet<String> = BTreeSet::new();
    let mut next_entries: Vec<Value> = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(mut obj) = entry.as_object().cloned() else {
            next_entries.push(entry);
            continue;
        };
        let mut origins: Vec<String> = obj
            .get("allowed_origins")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .filter_map(normalize_origin_entry)
                    .collect()
            })
            .unwrap_or_default();
        if origins.iter().any(|o| o == &norm_fe) && !origins.iter().any(|o| o == &norm_api) {
            origins.push(norm_api.clone());
            obj.insert(
                "allowed_origins".into(),
                Value::Array(origins.into_iter().map(Value::String).collect()),
            );
            if let Some(role) = obj
                .get("role")
                .or_else(|| obj.get("id"))
                .and_then(Value::as_str)
            {
                updated_roles.insert(role.to_string());
            }
        }
        next_entries.push(Value::Object(obj));
    }

    if updated_roles.is_empty() {
        return Ok(0);
    }

    let raw_json = serde_json::to_string(&Value::Array(next_entries))?;
    persist_case_vault_and_projection(store, &raw_json, true)?;

    let roles_list: Vec<String> = updated_roles.iter().cloned().collect();
    let note_id = format!(
        "note-vault-origin-pair-{}",
        &blake3::hash(format!("{norm_fe}->{norm_api}").as_bytes()).to_hex()[..10]
    );
    let _ = store.record_note(
        ActorRole::Runtime,
        "runtime-vault",
        CognitionNote {
            id: note_id,
            kind: NoteKind::Modeling,
            target: Some(norm_api.clone()),
            content: format!(
                "[VAULT ORIGIN PAIRING AUDIT] Extended allowed_origins `{norm_fe}` -> `{norm_api}` for roles {:?} (5/5 conditions verified: {})",
                roles_list,
                &clean_reason[..clean_reason.floor_char_boundary(200)]
            ),
            artifact_hashes: BTreeSet::new(),
            calibrated_confirmed: None,
            taint_carrying: false,
            recorded_at_revision: 0,
        },
    );

    Ok(updated_roles.len())
}
