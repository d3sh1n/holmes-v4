//! Credential detection shared by report export and the `#90` outbound intel guard.
//!
//! Re-exports the unified `holmes_kernel::redact` primitives and provides wire-artifact
//! credential harvesting over `CaseStore`.

use holmes_kernel::CaseStore;
pub use holmes_kernel::redact::{
    extract_auth_profiles_secret_literals, harvest_case_vault_secret_literals,
    is_sensitive_header_name, is_sensitive_json_key_name, json_secret_kv_regex,
    looks_like_inline_auth_token, mask_header_value, mask_token_atom,
    redact_inline_credentials_in_text, redact_with_extra_secrets,
};
use serde_json::Value;

pub fn harvest_artifact_secret_literals(
    store: &CaseStore,
    hashes: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let st = store;
    let mut found = std::collections::BTreeSet::new();
    let mut push_candidate = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.len() >= 12
            && !trimmed.contains("<redacted>")
            && !trimmed.contains('@')
            && !trimmed.contains("://")
            && looks_like_inline_auth_token(trimmed)
        {
            if let Some((_, rest)) = trimmed.split_once(' ') {
                let tok = rest.trim();
                if tok.len() >= 12
                    && !tok.contains('@')
                    && !tok.contains("://")
                    && !tok.chars().any(char::is_whitespace)
                {
                    found.insert(tok.to_string());
                }
            } else if !trimmed.chars().any(char::is_whitespace) {
                found.insert(trimmed.to_string());
            }
        }
    };

    for hash in hashes.iter().take(8) {
        let Ok(bytes) = st.read_artifact(hash) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        for section in ["request", "response"] {
            if let Some(sec) = val.get(section) {
                if let Some(hmap) = sec.get("headers").and_then(Value::as_object) {
                    for (hk, hv) in hmap {
                        if is_sensitive_header_name(hk)
                            && let Some(s) = hv.as_str()
                        {
                            if hk.eq_ignore_ascii_case("cookie")
                                || hk.eq_ignore_ascii_case("set-cookie")
                            {
                                for seg in s.split(';') {
                                    if let Some((_, cv)) = seg.trim().split_once('=') {
                                        push_candidate(cv);
                                    }
                                }
                            } else {
                                push_candidate(s);
                            }
                        }
                    }
                }
                if let Some(body) = sec
                    .get("body")
                    .or_else(|| sec.get("body_preview"))
                    .and_then(Value::as_str)
                {
                    for caps in json_secret_kv_regex().captures_iter(body) {
                        let key_name = &caps[2];
                        if is_sensitive_json_key_name(key_name)
                            && let Some(sv) = caps.get(4).or_else(|| caps.get(5))
                        {
                            push_candidate(sv.as_str());
                        }
                    }
                }
            }
        }
    }
    let mut vec: Vec<String> = found.into_iter().collect();
    vec.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    vec
}
