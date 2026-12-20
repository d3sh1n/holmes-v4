//! Unified Kernel credential detection and redaction (`#83` Phase 0.3 + `#84` Review #1 + `#95`).
//!
//! Single source of truth across `holmes-kernel`, `holmes-runtime` (`#90` outbound `web_intel`
//! leak guard & vault projection), and `holmes-server` (Markdown, JSON, SARIF, and
//! `VerificationSpec` report exports).

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

const MAX_VAULT_READ_BYTES: u64 = 1024 * 1024;

/// Split camelCase / snake_case / kebab-case / dot-separated identifiers into lowercase tokens.
fn split_identifier_segments(raw: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = raw.trim().chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | '.' | ' ' | '/') {
            if !cur.is_empty() {
                segs.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if ch.is_ascii_uppercase() && !cur.is_empty() {
            let prev_lower = idx > 0 && chars[idx - 1].is_ascii_lowercase();
            let next_lower = idx + 1 < chars.len() && chars[idx + 1].is_ascii_lowercase();
            if prev_lower || (next_lower && cur.chars().all(|c| c.is_ascii_uppercase())) {
                segs.push(std::mem::take(&mut cur));
            }
        }
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        segs.push(cur);
    }
    segs
}

fn has_non_secret_meta_suffix(lc: &str) -> bool {
    [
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
        "_hint",
        "-hint",
        "_kind",
        "-kind",
        "_fingerprint",
        "-fingerprint",
        "_location",
        "-location",
    ]
    .iter()
    .any(|suffix| lc.ends_with(suffix))
}

pub fn is_sensitive_header_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    if lc.is_empty() || has_non_secret_meta_suffix(&lc) {
        return false;
    }
    if matches!(
        lc.as_str(),
        "public-key"
            | "public-key-pins"
            | "public-key-pins-report-only"
            | "sec-websocket-key"
            | "sec-websocket-accept"
            | "idempotency-key"
            | "accept-encoding"
            | "content-encoding"
            | "transfer-encoding"
            | "cache-control"
    ) {
        return false;
    }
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
    if lc.is_empty() || has_non_secret_meta_suffix(&lc) {
        return false;
    }
    if matches!(
        lc.as_str(),
        "author"
            | "authors"
            | "authority"
            | "authorities"
            | "tokenizer"
            | "tokens"
            | "public_key"
            | "publickey"
            | "primary_key"
            | "foreign_key"
            | "sort_key"
            | "partition_key"
            | "cache_key"
            | "root_cause_key"
            | "idempotency_key"
            | "pattern_key"
    ) {
        return false;
    }
    let raw_segs: Vec<&str> = lc.split(['_', '-', '.']).collect();
    let check_seg = |seg: &str| {
        matches!(
            seg,
            "token"
                | "accesstoken"
                | "refreshtoken"
                | "idtoken"
                | "authtoken"
                | "quiztoken"
                | "secret"
                | "clientsecret"
                | "appsecret"
                | "jwtsecret"
                | "password"
                | "passwd"
                | "pwd"
                | "session"
                | "sessionid"
                | "ssosessionid"
                | "jsessionid"
                | "phpsessid"
                | "sid"
                | "cookie"
                | "cookies"
                | "bearer"
                | "auth"
                | "authorization"
                | "credential"
                | "credentials"
                | "apikey"
                | "privatekey"
                | "accesskey"
                | "secretkey"
                | "appkey"
                | "key"
                | "sig"
                | "signature"
                | "jwt"
        )
    };
    if raw_segs.iter().copied().any(check_seg) {
        return true;
    }
    split_identifier_segments(key)
        .iter()
        .any(|s| check_seg(s.as_str()))
}

pub fn looks_like_inline_auth_token(tok: &str) -> bool {
    if tok.contains("<redacted>") {
        return false;
    }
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
            | "flow"
            | "login"
            | "session"
            | "sessions"
            | "bucket"
            | "endpoint"
            | "refresh"
            | "rotation"
            | "validation"
            | "required"
            | "only"
            | "based"
            | "true"
            | "false"
            | "null"
            | "none"
    ) {
        return false;
    }
    let has_digit_or_symbol = tok
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'='));
    if has_digit_or_symbol {
        return tok.len() >= 4;
    }
    let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    (has_upper && has_lower && tok.len() >= 10) || tok.len() >= 16
}

pub fn mask_token_atom(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains("<redacted>") {
        return trimmed.to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() >= 12 {
        let prefix: String = chars[..3].iter().collect();
        let suffix: String = chars[chars.len() - 2..].iter().collect();
        format!("{prefix}...<redacted>...{suffix}")
    } else {
        "<redacted>".to_string()
    }
}

pub fn mask_header_value(header_name: &str, raw: &str) -> String {
    let lc = header_name.trim().to_ascii_lowercase();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if lc == "cookie" {
        return trimmed
            .split(';')
            .map(|pair| {
                let p = pair.trim();
                match p.split_once('=') {
                    Some((k, v)) => format!("{}={}", k.trim(), mask_token_atom(v.trim())),
                    None => "<redacted>".to_string(),
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
    }
    if lc == "set-cookie" {
        let mut segments = trimmed.split(';');
        let Some(first) = segments.next() else {
            return "<redacted>".into();
        };
        let head = match first.trim().split_once('=') {
            Some((k, v)) => format!("{}={}", k.trim(), mask_token_atom(v.trim())),
            None => "<redacted>".to_string(),
        };
        let attrs: Vec<String> = segments
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        return if attrs.is_empty() {
            head
        } else {
            format!("{head}; {}", attrs.join("; "))
        };
    }
    if let Some((scheme, rest)) = trimmed.split_once(' ')
        && matches!(
            scheme.to_ascii_lowercase().as_str(),
            "bearer" | "basic" | "token" | "digest" | "apikey"
        )
    {
        return format!("{scheme} {}", mask_token_atom(rest.trim()));
    }
    mask_token_atom(trimmed)
}

pub fn json_secret_kv_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)("([a-z0-9_.-]{2,80})"\s*:\s*)("([^"\r\n]{1,4096})"|([0-9]{4,64}))"#)
            .expect("valid json_secret_kv_regex")
    })
}

fn url_userinfo_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)([a-z][a-z0-9+.-]{1,23}://)([^/\s@"'<>`]*?):([^@\s/"'<>`]+)@"#)
            .expect("valid url_userinfo_regex")
    })
}

fn inline_scheme_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(bearer|basic|token)([ \t]+)([A-Za-z0-9_.+/=-]{4,4096})"#)
            .expect("valid inline_scheme_token_regex")
    })
}

fn inline_header_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?im)(^|[\r\n(\[{,;]|-H\s+['"]?|['"`]|\s)([a-z][a-z0-9_-]{2,79}):([ \t]*)([^\r\n"'`\]]{1,4096})"#,
        )
        .expect("valid inline_header_regex")
    })
}

fn quoted_secret_kv_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)([`'"]?([a-z][a-z0-9_.-]{1,79})[`'"]?[ \t]*(?::|：|=|为|是|值(?:为|是)?|\(|（)[ \t]*)([`'"])([^`'"\r\n]{2,4096})([`'"])"#,
        )
        .expect("valid quoted_secret_kv_regex")
    })
}

fn unquoted_secret_assignment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)([?&;#\s(\[{,|`'"]|^)([a-z][a-z0-9_.-]{1,79})([ \t]*=[ \t]*)([^\s=&"'#<>)\]},;`]{2,1024})"#,
        )
        .expect("valid unquoted_secret_assignment_regex")
    })
}

fn jwt_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}")
            .expect("valid jwt_token_regex")
    })
}

fn bare_cloud_or_api_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b",
        )
        .expect("valid bare_cloud_or_api_key_regex")
    })
}

fn is_non_secret_placeholder(val: &str) -> bool {
    let lc = val.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "true" | "false" | "null" | "none" | "undefined" | "redacted" | "<redacted>"
    )
}

fn is_inline_header_candidate(lead: &str, name: &str, raw_val: &str) -> bool {
    let val = raw_val.trim();
    if val.is_empty() || val.starts_with("//") || val.starts_with("://") {
        return false;
    }
    if !is_sensitive_header_name(name) {
        return false;
    }
    // Avoid matching inside `"key":` JSON property syntax unless it is `-H "Header: val"`.
    if matches!(lead, "\"" | "'" | "`") && !name.contains('-') {
        return false;
    }
    // Single-word header names (`Authorization:`, `Cookie:`, `Signature:`, `Apikey:`) in mid-line
    // prose should look like HTTP headers rather than casual English (`token: is missing`).
    if !name.contains('-') && !name.contains('_') {
        let lc = name.to_ascii_lowercase();
        if !matches!(
            lc.as_str(),
            "authorization" | "cookie" | "signature" | "apikey"
        ) {
            return false;
        }
    }
    true
}

fn redact_inline_header_tail(header_name: &str, space_after_colon: &str, raw_tail: &str) -> String {
    let lc = header_name.trim().to_ascii_lowercase();
    let trimmed = raw_tail.trim_start();
    if trimmed.is_empty() {
        return format!("{space_after_colon}{raw_tail}");
    }
    let sep = if space_after_colon.is_empty() {
        " "
    } else {
        space_after_colon
    };

    if lc == "cookie" || lc == "set-cookie" {
        // Consume cookie k=v pairs (and standard cookie attributes on full-line headers).
        let end_idx = trimmed
            .find(['\r', '\n', ')', ']'])
            .unwrap_or(trimmed.len());
        let masked = mask_header_value(header_name, &trimmed[..end_idx]);
        return format!("{sep}{masked}{}", &trimmed[end_idx..]);
    }

    // Scheme + token: `Bearer <tok>`, `Basic <tok>`, `Token <tok>`, `Digest <tok>`, `ApiKey <tok>`.
    if let Some(ws_pos) = trimmed.find(char::is_whitespace) {
        let scheme = &trimmed[..ws_pos];
        if matches!(
            scheme.to_ascii_lowercase().as_str(),
            "bearer" | "basic" | "token" | "digest" | "apikey"
        ) {
            let after_scheme = &trimmed[ws_pos..];
            let ws_between_len = after_scheme.len() - after_scheme.trim_start().len();
            let ws_between = &after_scheme[..ws_between_len];
            let rest = &after_scheme[ws_between_len..];
            let tok_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
                .unwrap_or(rest.len());
            let tok = &rest[..tok_len];
            if !tok.is_empty()
                && (looks_like_inline_auth_token(tok)
                    || (!matches!(
                        tok.to_ascii_lowercase().as_str(),
                        "auth" | "authentication" | "token" | "tokens" | "scheme"
                    ) && tok.len() >= 4))
            {
                let masked = mask_token_atom(tok);
                let rem = redact_inline_headers(&rest[tok_len..]);
                return format!("{sep}{scheme}{ws_between}{masked}{rem}");
            }
            return format!("{space_after_colon}{}", redact_inline_headers(raw_tail));
        }
    }

    // Single header value atom (stops before trailing prose whitespace or closing paren/comma).
    let tok_len = trimmed
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']'))
        .unwrap_or(trimmed.len());
    let tok = &trimmed[..tok_len];
    if tok.is_empty() || is_non_secret_placeholder(tok) {
        return format!("{space_after_colon}{}", redact_inline_headers(raw_tail));
    }
    let masked = mask_token_atom(tok);
    let rem = redact_inline_headers(&trimmed[tok_len..]);
    format!("{sep}{masked}{rem}")
}

fn redact_inline_headers(input: &str) -> String {
    if !input.contains(':') {
        return input.to_string();
    }
    inline_header_regex()
        .replace_all(input, |caps: &regex::Captures<'_>| {
            let full = &caps[0];
            let lead = &caps[1];
            let hdr_name = &caps[2];
            let space_after = &caps[3];
            let tail = &caps[4];
            if !is_inline_header_candidate(lead, hdr_name, tail) {
                return full.to_string();
            }
            let replaced_tail = redact_inline_header_tail(hdr_name, space_after, tail);
            format!("{lead}{hdr_name}:{replaced_tail}")
        })
        .into_owned()
}

pub fn scrub_extra_secrets(mut text: String, extra_secrets: &[String]) -> String {
    if extra_secrets.is_empty() || text.is_empty() {
        return text;
    }
    let mut ordered: Vec<&str> = extra_secrets
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("<redacted>"))
        .collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    ordered.dedup();
    for lit in ordered {
        if text.contains(lit) {
            let masked = mask_token_atom(lit);
            text = text.replace(lit, &masked);
        }
    }
    text
}

pub fn scrub_extra_secrets_in_value(val: &mut Value, extra_secrets: &[String]) {
    if extra_secrets.is_empty() {
        return;
    }
    match val {
        Value::String(s) => {
            *s = scrub_extra_secrets(std::mem::take(s), extra_secrets);
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_extra_secrets_in_value(item, extra_secrets);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                scrub_extra_secrets_in_value(v, extra_secrets);
            }
        }
        _ => {}
    }
}

pub fn redact_inline_credentials_in_text(raw: &str) -> String {
    redact_with_extra_secrets(raw, &[])
}

/// Alias for [`redact_inline_credentials_in_text`] used by cross-Case projections (`#101`).
pub fn redact_secrets_in_text(raw: &str) -> String {
    redact_inline_credentials_in_text(raw)
}

pub fn redact_with_extra_secrets(raw: &str, extra_secrets: &[String]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    // 1. Redact URL userinfo passwords (`http://user:pass@host`, `postgres://u:p@host`, `redis://:pass@host`).
    let mut out = url_userinfo_regex()
        .replace_all(raw, |caps: &regex::Captures<'_>| {
            let scheme = &caps[1];
            let user = &caps[2];
            let pass = &caps[3];
            if pass.contains("<redacted>") {
                caps[0].to_string()
            } else {
                format!("{scheme}{user}:{}@", mask_token_atom(pass))
            }
        })
        .into_owned();

    // 2. Redact case-insensitive HTTP headers (`AUTHORIZATION: Token ...`, `X-Access-Token: ...`,
    //    `X-Quiz-Token: ...`, `X-*-Token:`, `X-*-Key:`, `X-*-Secret:`, `Cookie:`, `Set-Cookie:`).
    out = redact_inline_headers(&out);

    // 3. Redact `Bearer <tok>` / `Basic <tok>` / `Token <tok>` while preserving prose (`Basic auth`, `Bearer token`).
    out = inline_scheme_token_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            let full = &caps[0];
            let scheme = &caps[1];
            let ws = &caps[2];
            let tok = &caps[3];
            if looks_like_inline_auth_token(tok) {
                format!("{scheme}{ws}{}", mask_token_atom(tok))
            } else {
                full.to_string()
            }
        })
        .into_owned();

    // 4. Redact JSON object fields carrying credentials/tokens/passwords/cookies.
    out = json_secret_kv_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            let full = &caps[0];
            let prefix = &caps[1];
            let key_name = &caps[2];
            if !is_sensitive_json_key_name(key_name) {
                return full.to_string();
            }
            if let Some(str_val) = caps.get(4) {
                let val = str_val.as_str();
                if val.contains("<redacted>") {
                    full.to_string()
                } else {
                    format!("{prefix}\"{}\"", mask_header_value(key_name, val))
                }
            } else if let Some(num_val) = caps.get(5) {
                format!("{prefix}\"{}\"", mask_token_atom(num_val.as_str()))
            } else {
                full.to_string()
            }
        })
        .into_owned();

    // 5. Redact quoted prose/code/env key-value pairs (`secret = "value123456"`, `password = 'hunter222'`,
    //    `` `jwt_secret`: `...` ``).
    out = quoted_secret_kv_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            let full = &caps[0];
            let prefix = &caps[1];
            let key_name = &caps[2];
            let open_q = &caps[3];
            let val = &caps[4];
            let close_q = &caps[5];
            if open_q != close_q
                || !is_sensitive_json_key_name(key_name)
                || is_non_secret_placeholder(val)
            {
                return full.to_string();
            }
            format!(
                "{prefix}{open_q}{}{close_q}",
                mask_header_value(key_name, val)
            )
        })
        .into_owned();

    // 6. Redact unquoted query-string, form, parenthesized `(password=hunter2)`, bracketed
    //    `[api_key=secret123]`, env `DB_PASSWORD=supersecret`, and spaced `secret = val` assignments.
    out = unquoted_secret_assignment_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            let full = &caps[0];
            let sep = &caps[1];
            let key_name = &caps[2];
            let eq = &caps[3];
            let val = &caps[4];
            if !is_sensitive_json_key_name(key_name)
                || is_non_secret_placeholder(val)
                || val.starts_with("http://")
                || val.starts_with("https://")
                || val.starts_with("origin://")
                || val.starts_with("ns://")
                || val.starts_with("asset://")
            {
                return full.to_string();
            }
            format!("{sep}{key_name}{eq}{}", mask_token_atom(val))
        })
        .into_owned();

    // 7. Redact bare JWTs and cloud/API keys (`AKIA...`, `ASIA...`, `sk_live_...`, `ghp_...`).
    out = jwt_token_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| mask_token_atom(&caps[0]))
        .into_owned();
    out = bare_cloud_or_api_key_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| mask_token_atom(&caps[0]))
        .into_owned();

    // 8. Scrub dynamic extra secrets (e.g. Case vault secrets & harvested wire tokens).
    scrub_extra_secrets(out, extra_secrets)
}

fn read_nofollow_text(path: &Path) -> Option<String> {
    if !path.exists() {
        return None;
    }
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_VAULT_READ_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// Return `true` when a `name=value` pair inside a multi-cookie `Cookie:` / `Set-Cookie:` header
/// is clearly a standard cookie attribute or non-secret UI/region/locale/telemetry preference
/// rather than authentication material.
///
/// High-entropy tokens (JWTs or `>= 24`-byte multi-class values) ALWAYS return `false` so genuine
/// secrets are never skipped regardless of cookie name.
pub fn is_non_secret_cookie_pair(name: &str, value: &str) -> bool {
    let k_lc = name.trim().to_ascii_lowercase();
    if matches!(
        k_lc.as_str(),
        "path"
            | "domain"
            | "expires"
            | "max-age"
            | "samesite"
            | "priority"
            | "httponly"
            | "secure"
            | "partitioned"
    ) {
        return true;
    }
    let v = value.trim().trim_matches(['"', '\'']);
    if v.is_empty() {
        return true;
    }
    let looks_high_entropy = {
        let is_jwt = v.starts_with("eyJ") && v.matches('.').count() >= 2 && v.len() >= 24;
        let has_lower = v.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = v.bytes().any(|b| b.is_ascii_uppercase());
        let has_digit = v.bytes().any(|b| b.is_ascii_digit());
        let has_sym = v
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'-' | b'_' | b'.'));
        let classes = usize::from(has_lower)
            + usize::from(has_upper)
            + usize::from(has_digit)
            + usize::from(has_sym);
        is_jwt || (v.len() >= 24 && classes >= 2)
    };
    if looks_high_entropy {
        return false;
    }
    let is_preference_or_telemetry_key = k_lc.starts_with("utm_")
        || k_lc.contains("_utm")
        || k_lc.starts_with("_ga")
        || k_lc == "_gid"
        || k_lc.starts_with("_gcl_")
        || k_lc.starts_with("referrer")
        || k_lc.starts_with("landing_")
        || k_lc == "region"
        || k_lc.ends_with("_region")
        || k_lc.ends_with("_zone")
        || k_lc == "locale"
        || k_lc.ends_with("_locale")
        || k_lc == "lang"
        || k_lc == "language"
        || k_lc.ends_with("_lang")
        || k_lc.ends_with("_language")
        || k_lc == "theme"
        || k_lc.ends_with("_theme")
        || k_lc == "timezone"
        || k_lc.ends_with("_timezone")
        || k_lc == "tz"
        || k_lc == "currency"
        || k_lc.contains("consent")
        || k_lc.ends_with("_active_time")
        || k_lc.ends_with("_login_method")
        || k_lc.ends_with("loginmethod")
        || k_lc.starts_with("sidebar")
        || k_lc.starts_with("layout");
    if is_preference_or_telemetry_key {
        return true;
    }
    let is_auth_hint_key = [
        "auth", "token", "sess", "sid", "secret", "pass", "pwd", "key", "jwt", "csrf", "xsrf",
        "digest", "cred", "ticket", "oauth", "sso", "sig", "hmac", "nonce", "bearer", "cookie",
        "user", "account", "login", "access", "refresh",
    ]
    .iter()
    .any(|kw| k_lc.contains(kw));
    if !is_auth_hint_key && v.len() < 16 {
        let is_plain_lower_slug = v
            .bytes()
            .all(|b| b.is_ascii_lowercase() || matches!(b, b'-' | b'_' | b'.'))
            && v.bytes().any(|b| b.is_ascii_lowercase());
        let is_short_numeric = v.len() <= 13 && v.bytes().all(|b| b.is_ascii_digit());
        let vb = v.as_bytes();
        let is_locale_tag = vb.len() == 5
            && vb[0].is_ascii_alphabetic()
            && vb[1].is_ascii_alphabetic()
            && matches!(vb[2], b'-' | b'_')
            && vb[3].is_ascii_alphabetic()
            && vb[4].is_ascii_alphabetic();
        if is_plain_lower_slug || is_short_numeric || is_locale_tag {
            return true;
        }
    }
    false
}

/// Extract raw secret literals (`>= min_len` bytes, excluding masked projections) from an
/// `auth_profiles.json` JSON value.
pub fn extract_auth_profiles_secret_literals(val: &Value, min_len: usize) -> Vec<String> {
    const NON_SECRET_PROTO_WORDS: &[&str] = &[
        "bearer",
        "basic",
        "digest",
        "oauth",
        "token",
        "apikey",
        "none",
        "null",
        "undefined",
        "true",
        "false",
        "active",
        "expired",
        "cookie",
        "session",
        "password",
        "secret",
        "admin",
        "anonymous",
    ];
    let mut found = BTreeSet::new();
    let mut push_atom = |raw: &str| {
        let trimmed = raw.trim().trim_matches(['"', '\'']);
        if trimmed.len() < min_len
            || trimmed.contains("<redacted>")
            || trimmed.contains("...")
            || NON_SECRET_PROTO_WORDS.contains(&trimmed.to_ascii_lowercase().as_str())
        {
            return;
        }
        found.insert(trimmed.to_string());
    };
    let mut push_cred = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains("<redacted>") || trimmed.contains("...") {
            return;
        }
        if trimmed.contains(';') {
            for seg in trimmed.split(';') {
                let seg = seg.trim();
                if let Some((ck, cv)) = seg.split_once('=') {
                    if !is_non_secret_cookie_pair(ck, cv) {
                        push_atom(cv);
                    }
                } else {
                    push_atom(seg);
                }
            }
        } else if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace)
            && !scheme.contains('=')
        {
            push_atom(rest);
        } else if let Some((_, cv)) = trimmed.split_once('=') {
            push_atom(cv);
            if !trimmed.chars().any(char::is_whitespace) {
                push_atom(trimmed);
            }
        } else {
            push_atom(trimmed);
        }
    };

    let inspect_obj = |obj: &serde_json::Map<String, Value>, push_cred: &mut dyn FnMut(&str)| {
        let declared_hn = obj
            .get("header_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        for (k, v) in obj {
            if matches!(
                k.as_str(),
                "id" | "role"
                    | "name"
                    | "role_tier"
                    | "allowed_origins"
                    | "username"
                    | "username_hint"
                    | "login_url"
                    | "auth_kind"
                    | "status"
                    | "secret_fingerprint"
                    | "source"
                    | "notes"
                    | "header_name"
            ) || k.starts_with('_')
            {
                continue;
            }
            if k == "headers"
                && let Some(hmap) = v.as_object()
            {
                for (hk, hv) in hmap {
                    let is_declared_primary =
                        declared_hn.is_some_and(|hn| hn.eq_ignore_ascii_case(hk));
                    if (is_sensitive_header_name(hk) || is_declared_primary)
                        && let Some(s) = hv.as_str()
                    {
                        push_cred(s);
                    }
                }
                continue;
            }
            if (k == "header_value"
                || k == "secret"
                || k == "bearer"
                || k == "cookies"
                || is_sensitive_json_key_name(k))
                && let Some(s) = v.as_str()
            {
                push_cred(s);
            }
        }
    };

    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Some(obj) = item.as_object() {
                    inspect_obj(obj, &mut push_cred);
                }
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k.starts_with('_') {
                    continue;
                }
                if let Some(s) = v.as_str() {
                    push_cred(s);
                } else if let Some(sub) = v.as_object() {
                    inspect_obj(sub, &mut push_cred);
                } else if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(obj) = item.as_object() {
                            inspect_obj(obj, &mut push_cred);
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut out: Vec<String> = found.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out
}

/// Harvest raw secret literals (`>= min_len` bytes) from `<case_dir>/vault/auth_profiles.json`
/// (and any unmigrated `<case_dir>/workspace/auth_profiles.json`).
pub fn harvest_case_vault_secret_literals(case_dir: &Path, min_len: usize) -> Vec<String> {
    let mut merged = BTreeSet::new();
    for rel in ["vault/auth_profiles.json", "workspace/auth_profiles.json"] {
        let p = case_dir.join(rel);
        if let Some(txt) = read_nofollow_text(&p)
            && let Ok(val) = serde_json::from_str::<Value>(&txt)
        {
            for lit in extract_auth_profiles_secret_literals(&val, min_len) {
                merged.insert(lit);
            }
        }
    }
    let st_path = case_dir.join("state.json");
    if let Some(st_txt) = read_nofollow_text(&st_path)
        && let Ok(st_val) = serde_json::from_str::<Value>(&st_txt)
        && let Some(pol) = st_val.get("policy")
    {
        if let Some(cfg) = pol.get("upstream_proxy_config") {
            for key in ["password", "custom_auth_header"] {
                if let Some(sec) = cfg
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| s.len() >= min_len && *s != "***" && !s.contains("<redacted>"))
                {
                    merged.insert(sec.to_string());
                }
            }
        }
        if let Some(raw_up) = pol.get("upstream_proxy").and_then(Value::as_str)
            && let Ok(parsed_cfg) = crate::model::UpstreamProxyConfig::parse_smart(raw_up)
            && let Some(sec) = parsed_cfg
                .password
                .as_deref()
                .map(str::trim)
                .filter(|s| s.len() >= min_len && *s != "***" && !s.contains("<redacted>"))
        {
            merged.insert(sec.to_string());
        }
    }
    if let Some(root_dir) = case_dir.parent() {
        let gp_path = root_dir.join("platform/proxy_settings.json");
        if let Some(gp_txt) = read_nofollow_text(&gp_path)
            && let Ok(gp_val) = serde_json::from_str::<Value>(&gp_txt)
        {
            for key in ["password", "custom_auth_header"] {
                if let Some(sec) = gp_val
                    .get(key)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| s.len() >= min_len && *s != "***" && !s.contains("<redacted>"))
                {
                    merged.insert(sec.to_string());
                }
            }
        }
    }
    let mut out: Vec<String> = merged.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out
}
