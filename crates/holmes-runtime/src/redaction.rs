//! Credential detection shared by report export and the `#90` outbound intel guard.
//!
//! One source of truth for "what counts as a secret" so a value that is masked in a
//! report is also refused in an outbound `web_search` / `web_fetch` argument.

use holmes_kernel::CaseStore;
use serde_json::Value;

pub fn is_sensitive_header_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "signature"
            | "x-signature"
            | "x-sig"
    ) {
        return true;
    }
    lc.split(['-', '_']).any(|seg| {
        matches!(
            seg,
            "key"
                | "apikey"
                | "token"
                | "secret"
                | "session"
                | "cookie"
                | "auth"
                | "jwt"
                | "credential"
                | "credentials"
                | "password"
                | "passwd"
                | "sig"
                | "signature"
        )
    })
}

pub fn is_sensitive_json_key_name(key: &str) -> bool {
    let lc = key.trim().to_ascii_lowercase();
    for meta_suffix in [
        "_type",
        "-type",
        "_url",
        "-url",
        "_uri",
        "-uri",
        "_endpoint",
        "-endpoint",
        "_policy",
        "-policy",
        "_alg",
        "-alg",
        "_algorithm",
        "-algorithm",
        "_ttl",
        "-ttl",
        "_count",
        "-count",
        "_expired",
        "-expired",
        "_doc",
        "-doc",
        "_docs",
        "-docs",
        "_mode",
        "-mode",
        "_method",
        "-method",
        "_scheme",
        "-scheme",
        "_status",
        "-status",
        "_header",
        "-header",
        "_field",
        "-field",
        "_name",
        "-name",
        "_owner",
        "-owner",
    ] {
        if lc.ends_with(meta_suffix) {
            return false;
        }
    }
    if matches!(
        lc.as_str(),
        "author" | "authors" | "authority" | "tokenizer" | "tokens"
    ) {
        return false;
    }
    lc.split(['_', '-', '.']).any(|seg| {
        matches!(
            seg,
            "token"
                | "accesstoken"
                | "refreshtoken"
                | "idtoken"
                | "secret"
                | "clientsecret"
                | "password"
                | "passwd"
                | "pwd"
                | "session"
                | "sessionid"
                | "ssosessionid"
                | "sid"
                | "cookie"
                | "auth"
                | "authorization"
                | "credential"
                | "credentials"
                | "apikey"
                | "privatekey"
                | "accesskey"
                | "appkey"
                | "key"
                | "sig"
                | "signature"
                | "jwt"
        )
    })
}

pub fn looks_like_inline_auth_token(tok: &str) -> bool {
    let lc = tok.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "auth"
            | "authentication"
            | "authorization"
            | "token"
            | "tokens"
            | "scheme"
            | "header"
            | "headers"
            | "credential"
            | "credentials"
            | "access"
            | "mode"
    ) {
        return false;
    }
    tok.len() >= 10
        || tok
            .bytes()
            .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'='))
}

pub fn json_secret_kv_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)("([a-z0-9_.-]{2,80})"\s*:\s*)("([^"\r\n]{1,4096})"|([0-9]{4,64}))"#,
        )
        .expect("valid json_secret_kv_regex")
    })
}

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
