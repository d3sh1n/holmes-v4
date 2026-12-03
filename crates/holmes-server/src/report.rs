//! Multi-format report generator: SRC-grade Markdown (with inline redacted HTTP/Shell packets),
//! consolidated AssetProgram reports, JSON, and SARIF 2.1.0.

use holmes_kernel::{
    AssetProgram, CaseState, CaseStore, Finding, FindingGranularity, FindingStatus,
    InstanceVerificationStatus, SeverityCandidate, VerificationSpec,
};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Default)]
pub struct ReportExportOptions {
    /// When false (default), sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, API keys)
    /// and inline bearer/cookie tokens are masked before export (`#6`).
    pub include_secrets: bool,
    /// When false (default), `FindingStatus::Rejected` entries are excluded across Markdown, JSON,
    /// and SARIF reports (`#6`).
    pub include_rejected: bool,
}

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

fn is_sensitive_json_key_name(key: &str) -> bool {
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

fn looks_like_inline_auth_token(tok: &str) -> bool {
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

fn mask_token_atom(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() >= 12 {
        let prefix: String = chars[..3].iter().collect();
        let suffix: String = chars[chars.len() - 2..].iter().collect();
        format!("{prefix}...<redacted>...{suffix}")
    } else {
        "<redacted>".to_string()
    }
}

fn json_secret_kv_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)("([a-z0-9_.-]{2,80})"\s*:\s*)("([^"\r\n]{1,4096})"|([0-9]{4,64}))"#,
        )
        .expect("valid json_secret_kv_regex")
    })
}

fn query_or_form_secret_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)([?&;#\s]|^)((?:[a-z0-9_-]*(?:token|secret|password|passwd|session[_-]?id|ssosessionid|jsessionid|phpsessid|cookie|api[_-]?key|apikey|app[_-]?key|access[_-]?key|signature)|sid|key|sig))=([^&\s"'#<>]{2,1024})"#,
        )
        .expect("valid query_or_form_secret_regex")
    })
}

fn jwt_token_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}")
            .expect("valid jwt_token_regex")
    })
}

fn prose_secret_kv_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)([`'"]?([a-z0-9_.-]{2,80})[`'"]?\s*(?::|：|=|为|是|值(?:为|是)?|\(|（)\s*)([`'"]([^`'"\r\n]{4,4096})[`'"])"#,
        )
        .expect("valid prose_secret_kv_regex")
    })
}

pub fn harvest_artifact_secret_literals(
    store: Option<&CaseStore>,
    hashes: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let Some(st) = store else {
        return Vec::new();
    };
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

fn scrub_harvested_literals(mut text: String, literals: &[String]) -> String {
    for lit in literals {
        if !lit.is_empty() && text.contains(lit.as_str()) {
            let masked = mask_token_atom(lit);
            text = text.replace(lit.as_str(), &masked);
        }
    }
    text
}

fn scrub_harvested_literals_in_value(val: &mut Value, literals: &[String]) {
    if literals.is_empty() {
        return;
    }
    match val {
        Value::String(s) => {
            *s = scrub_harvested_literals(std::mem::take(s), literals);
        }
        Value::Array(arr) => {
            for item in arr {
                scrub_harvested_literals_in_value(item, literals);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                scrub_harvested_literals_in_value(v, literals);
            }
        }
        _ => {}
    }
}

pub fn redact_inline_credentials_in_text(raw: &str) -> String {
    // 1. Redact `Bearer <tok>` / `Basic <tok>` (skipping ordinary English prose like `Basic auth`)
    //    and inline header lines.
    let mut out = raw.to_string();
    for scheme in ["Bearer ", "bearer ", "Basic ", "basic "] {
        let mut cursor = 0usize;
        while let Some(rel) = out[cursor..].find(scheme) {
            let start = cursor + rel + scheme.len();
            let rest = &out[start..];
            let tok_len = rest
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                })
                .count();
            if tok_len >= 4 && looks_like_inline_auth_token(&out[start..start + tok_len]) {
                let masked = mask_token_atom(&out[start..start + tok_len]);
                out.replace_range(start..start + tok_len, &masked);
                cursor = start + masked.len();
            } else {
                cursor = start + tok_len.max(1);
            }
        }
    }
    for hdr in [
        "Cookie:",
        "cookie:",
        "Set-Cookie:",
        "set-cookie:",
        "Authorization:",
        "authorization:",
        "Proxy-Authorization:",
        "X-Api-Key:",
        "x-api-key:",
        "X-App-Key:",
        "x-app-key:",
        "X-Key:",
        "x-key:",
        "X-Auth-Token:",
        "x-auth-token:",
        "Signature:",
        "signature:",
        "X-Goog-Api-Key:",
        "x-goog-api-key:",
        "Ocp-Apim-Subscription-Key:",
        "ocp-apim-subscription-key:",
    ] {
        let mut cursor = 0usize;
        while let Some(rel) = out[cursor..].find(hdr) {
            let val_start = cursor + rel + hdr.len();
            let rest = &out[val_start..];
            let end_rel = rest.find(['\r', '\n', '"', '\'']).unwrap_or(rest.len());
            let replaced = format!(
                " {}",
                mask_header_value(hdr.trim_end_matches(':'), &rest[..end_rel])
            );
            out.replace_range(val_start..val_start + end_rel, &replaced);
            cursor = val_start + replaced.len();
        }
    }
    // 2. Redact JSON object fields carrying credentials/tokens/passwords/cookies (#71, #80.4).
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
    // 3. Redact URL query-string / form-encoded credential parameters (#71).
    out = query_or_form_secret_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            let sep = &caps[1];
            let k = &caps[2];
            let v = &caps[3];
            if v.contains("<redacted>") {
                format!("{sep}{k}={v}")
            } else {
                format!("{sep}{k}={}", mask_token_atom(v))
            }
        })
        .into_owned();
    // 4. Redact Markdown / YAML / prose key-value secret references (e.g. `` `jwt_secret`: `...` ``).
    out = prose_secret_kv_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| {
            let full = &caps[0];
            let prefix = &caps[1];
            let key_name = &caps[2];
            let quoted_whole = &caps[3];
            let val = &caps[4];
            if !is_sensitive_json_key_name(key_name) || val.contains("<redacted>") {
                return full.to_string();
            }
            let quote_ch = quoted_whole.chars().next().unwrap_or('`');
            format!(
                "{prefix}{quote_ch}{}{quote_ch}",
                mask_header_value(key_name, val)
            )
        })
        .into_owned();
    // 5. Redact raw JWT tokens anywhere in text/JSON/summaries (#71).
    out = jwt_token_regex()
        .replace_all(&out, |caps: &regex::Captures<'_>| mask_token_atom(&caps[0]))
        .into_owned();
    out
}

pub fn serialize_verification_for_export(spec: &VerificationSpec, include_secrets: bool) -> Value {
    let mut val = serde_json::to_value(spec).unwrap_or(Value::Null);
    if include_secrets {
        return val;
    }
    if let Some(obj) = val.as_object_mut() {
        for hdr_field in ["headers", "negative_control_headers"] {
            if let Some(hmap) = obj.get_mut(hdr_field).and_then(Value::as_object_mut) {
                let keys: Vec<String> = hmap.keys().cloned().collect();
                for k in keys {
                    if let Some(raw_v) = hmap.get(&k).and_then(Value::as_str).map(ToOwned::to_owned)
                    {
                        let next_v = if is_sensitive_header_name(&k) {
                            mask_header_value(&k, &raw_v)
                        } else {
                            redact_inline_credentials_in_text(&raw_v)
                        };
                        hmap.insert(k.clone(), Value::String(next_v));
                    }
                }
            }
        }
        for txt_field in [
            "url",
            "start_url",
            "negative_control_url",
            "body",
            "negative_control_body",
            "expect_body_contains",
            "expect_header_contains",
            "negative_control_must_not_contain",
            "negative_control_must_not_contain_header",
            "expect_dom_or_cookie",
            "expect_stdout_contains",
            "expect_stderr_contains",
            "command",
            "harness_command",
            "runner_command",
            "dataflow_summary",
        ] {
            if let Some(raw_s) = obj
                .get(txt_field)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            {
                obj.insert(
                    txt_field.into(),
                    Value::String(redact_inline_credentials_in_text(&raw_s)),
                );
            }
        }
        for arr_field in ["args", "steps"] {
            if let Some(arr) = obj.get_mut(arr_field).and_then(Value::as_array_mut) {
                for elem in arr.iter_mut() {
                    if let Some(raw_s) = elem.as_str().map(ToOwned::to_owned) {
                        *elem = Value::String(redact_inline_credentials_in_text(&raw_s));
                    } else if let Some(step_obj) = elem.as_object_mut() {
                        if let Some(hmap) =
                            step_obj.get_mut("headers").and_then(Value::as_object_mut)
                        {
                            let keys: Vec<String> = hmap.keys().cloned().collect();
                            for k in keys {
                                if let Some(raw_v) =
                                    hmap.get(&k).and_then(Value::as_str).map(ToOwned::to_owned)
                                {
                                    let next_v = if is_sensitive_header_name(&k) {
                                        mask_header_value(&k, &raw_v)
                                    } else {
                                        redact_inline_credentials_in_text(&raw_v)
                                    };
                                    hmap.insert(k.clone(), Value::String(next_v));
                                }
                            }
                        }
                        for step_txt in [
                            "url",
                            "body",
                            "expect_body_contains",
                            "expect_body_not_contains",
                            "expect_header_contains",
                        ] {
                            if let Some(raw_s) = step_obj
                                .get(step_txt)
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                            {
                                step_obj.insert(
                                    step_txt.into(),
                                    Value::String(redact_inline_credentials_in_text(&raw_s)),
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    val
}

fn collect_all_finding_artifact_hashes(f: &Finding) -> std::collections::BTreeSet<String> {
    let mut all = f.artifact_hashes.clone();
    for inst in &f.instances {
        all.extend(inst.artifact_hashes.iter().cloned());
    }
    all
}

fn instance_status_label(s: InstanceVerificationStatus) -> &'static str {
    match s {
        InstanceVerificationStatus::Verified => "VERIFIED",
        InstanceVerificationStatus::Unverified => "UNVERIFIED",
        InstanceVerificationStatus::NeedsRepair => "NEEDS_REPAIR",
        InstanceVerificationStatus::Falsified => "FALSIFIED",
    }
}

pub fn finding_for_json_export(f: &Finding, include_secrets: bool) -> Value {
    finding_for_json_export_with_store(f, None, include_secrets)
}

pub fn finding_for_json_export_with_store(
    f: &Finding,
    store: Option<&CaseStore>,
    include_secrets: bool,
) -> Value {
    let mut val = serde_json::to_value(f).unwrap_or(Value::Null);
    if !include_secrets && let Some(obj) = val.as_object_mut() {
        let all_hashes = collect_all_finding_artifact_hashes(f);
        let harvested = harvest_artifact_secret_literals(store, &all_hashes);
        for str_field in ["title", "target", "summary", "impact", "remediation"] {
            if let Some(raw_s) = obj
                .get(str_field)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            {
                let redacted =
                    scrub_harvested_literals(redact_inline_credentials_in_text(&raw_s), &harvested);
                obj.insert(str_field.into(), Value::String(redacted));
            }
        }
        if let Some(verifs) = obj.get_mut("verifications").and_then(Value::as_array_mut) {
            for v in verifs.iter_mut() {
                if let Some(vobj) = v.as_object_mut() {
                    for vfield in ["summary", "repair_hint"] {
                        if let Some(raw_v) = vobj
                            .get(vfield)
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                        {
                            let redacted = scrub_harvested_literals(
                                redact_inline_credentials_in_text(&raw_v),
                                &harvested,
                            );
                            vobj.insert(vfield.into(), Value::String(redacted));
                        }
                    }
                }
            }
        }
        if let Some(sobj) = obj.get_mut("signoff").and_then(Value::as_object_mut)
            && let Some(r) = sobj
                .get("reason")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        {
            let redacted =
                scrub_harvested_literals(redact_inline_credentials_in_text(&r), &harvested);
            sobj.insert("reason".into(), Value::String(redacted));
        }
        let mut spec_val = serialize_verification_for_export(&f.verification, false);
        scrub_harvested_literals_in_value(&mut spec_val, &harvested);
        obj.insert("verification".into(), spec_val);

        if let Some(inst_arr) = obj.get_mut("instances").and_then(Value::as_array_mut) {
            for (idx, inst_val) in inst_arr.iter_mut().enumerate() {
                let Some(iobj) = inst_val.as_object_mut() else {
                    continue;
                };
                for inst_field in ["location", "symptom"] {
                    if let Some(raw_s) = iobj
                        .get(inst_field)
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                    {
                        let redacted = scrub_harvested_literals(
                            redact_inline_credentials_in_text(&raw_s),
                            &harvested,
                        );
                        iobj.insert(inst_field.into(), Value::String(redacted));
                    }
                }
                if let Some(iverifs) = iobj.get_mut("verifications").and_then(Value::as_array_mut) {
                    for iv in iverifs.iter_mut() {
                        if let Some(ivobj) = iv.as_object_mut() {
                            for ivfield in ["summary", "repair_hint"] {
                                if let Some(raw_v) = ivobj
                                    .get(ivfield)
                                    .and_then(Value::as_str)
                                    .map(ToOwned::to_owned)
                                {
                                    let redacted = scrub_harvested_literals(
                                        redact_inline_credentials_in_text(&raw_v),
                                        &harvested,
                                    );
                                    ivobj.insert(ivfield.into(), Value::String(redacted));
                                }
                            }
                        }
                    }
                }
                if let Some(orig_inst) = f.instances.get(idx)
                    && let Some(ref ispec) = orig_inst.verification
                {
                    let mut ispec_val = serialize_verification_for_export(ispec, false);
                    scrub_harvested_literals_in_value(&mut ispec_val, &harvested);
                    iobj.insert("verification".into(), ispec_val);
                }
            }
        }
    }
    val
}

pub fn markdown_report(state: &CaseState) -> String {
    markdown_report_with_options(state, None, ReportExportOptions::default())
}

pub fn markdown_report_with_store(state: &CaseState, store: Option<&CaseStore>) -> String {
    markdown_report_with_options(state, store, ReportExportOptions::default())
}

pub fn markdown_report_with_options(
    state: &CaseState,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Holmes v4 Security Research Report — `{}`\n\n",
        state.case_id
    ));
    if let Some(pid) = &state.program_id {
        out.push_str(&format!("- **Asset Program**: `{pid}`\n"));
    }
    out.push_str(&format!("- **Objective**: {}\n", state.objective));
    out.push_str(&format!(
        "- **Ledger Revision**: r{} (`{}`)\n",
        state.revision,
        &state.head_hash[..16.min(state.head_hash.len())]
    ));
    out.push_str(&format!("- **State**: `{:?}`\n", state.operational_state));
    out.push_str(&format!(
        "- **Targets**: {}\n",
        state.targets.keys().cloned().collect::<Vec<_>>().join(", ")
    ));
    out.push_str(&format!(
        "- **Credential Redaction**: {}\n",
        if opts.include_secrets {
            "DISABLED (`include_secrets=true` — contains live session material)"
        } else {
            "ENABLED (sensitive headers & tokens masked)"
        }
    ));
    let active_findings: Vec<&Finding> = state
        .findings
        .values()
        .filter(|f| opts.include_rejected || f.status != FindingStatus::Rejected)
        .collect();
    out.push_str(&format!(
        "- **Stats**: {} executions · {} immutable artifacts · {} primitives · {} findings\n\n",
        state.executions.len(),
        state.artifacts.len(),
        state.primitives.len(),
        active_findings.len()
    ));

    out.push_str("## Findings\n\n");
    if active_findings.is_empty() {
        out.push_str("_No findings recorded._\n");
        return out;
    }

    let mut findings = active_findings;
    findings.sort_by_key(|f| (f.severity_candidate, f.id.clone()));

    for f in findings {
        render_finding_markdown(&mut out, f, store, opts);
    }
    out
}

pub fn program_markdown_report(
    program: &AssetProgram,
    child_cases: &[(CaseState, CaseStore)],
) -> String {
    program_markdown_report_with_options(program, child_cases, ReportExportOptions::default())
}

pub fn program_markdown_report_with_options(
    program: &AssetProgram,
    child_cases: &[(CaseState, CaseStore)],
    opts: ReportExportOptions,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Asset Security Assessment Report — 🏢 {} (`{}`)\n\n",
        program.name, program.id
    ));
    if !program.description.is_empty() {
        out.push_str(&format!("- **Description**: {}\n", program.description));
    }
    out.push_str(&format!(
        "- **Authorized Asset Scope ({})**: {}\n",
        program.targets.len(),
        program
            .targets
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "- **Mounted Specialist Cases ({})**: {}\n",
        child_cases.len(),
        child_cases
            .iter()
            .map(|(s, _)| format!("`{}`", s.case_id))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "- **Shared Knowledge**: {} ProductModels · {} Invariants · {} Primitives · {} DeadEnds\n\n",
        program.product_models.len(),
        program.invariants.len(),
        program.primitives.len(),
        program.dead_ends.len()
    ));

    let total_findings: usize = child_cases
        .iter()
        .map(|(s, _)| {
            s.findings
                .values()
                .filter(|f| opts.include_rejected || f.status != FindingStatus::Rejected)
                .count()
        })
        .sum();
    out.push_str(&format!("## Consolidated Findings ({total_findings})\n\n"));
    if total_findings == 0 {
        out.push_str("_No findings recorded across mounted Cases yet._\n");
        return out;
    }

    for (state, store) in child_cases {
        let mut findings: Vec<&Finding> = state
            .findings
            .values()
            .filter(|f| opts.include_rejected || f.status != FindingStatus::Rejected)
            .collect();
        if findings.is_empty() {
            continue;
        }
        out.push_str(&format!(
            "### Case: `{}` — {}\n\n",
            state.case_id, state.objective
        ));
        findings.sort_by_key(|f| (f.severity_candidate, f.id.clone()));
        for f in findings {
            render_finding_markdown(&mut out, f, Some(store), opts);
        }
    }
    out
}

fn render_finding_markdown(
    out: &mut String,
    f: &Finding,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) {
    let all_hashes = collect_all_finding_artifact_hashes(f);
    let harvested = if opts.include_secrets {
        Vec::new()
    } else {
        harvest_artifact_secret_literals(store, &all_hashes)
    };
    let maybe_redact = |s: &str| -> String {
        if opts.include_secrets {
            s.to_string()
        } else {
            scrub_harvested_literals(redact_inline_credentials_in_text(s), &harvested)
        }
    };
    out.push_str(&format!(
        "### [{}] {} (`{:?}` / `{:?}`)\n\n",
        status_label(f.status),
        maybe_redact(&f.title),
        f.severity_candidate,
        f.class
    ));
    out.push_str(&format!("- **ID**: `{}`\n", f.id));
    out.push_str(&format!("- **Target**: `{}`\n", maybe_redact(&f.target)));
    if f.granularity != FindingGranularity::EndpointLogic || f.root_cause_key.is_some() {
        out.push_str(&format!(
            "- **Root-Cause Granularity**: `{:?}`{}\n",
            f.granularity,
            f.root_cause_key
                .as_deref()
                .map(|k| format!(" (`{}`)", maybe_redact(k)))
                .unwrap_or_default()
        ));
    }
    if let Some(ref parent_id) = f.appends_to {
        out.push_str(&format!(
            "- **Pending Append To Signed Finding**: `{parent_id}` (awaiting Operator confirmation)\n"
        ));
    }
    if let Some(cwe) = &f.cwe {
        out.push_str(&format!("- **CWE**: `{cwe}`\n"));
    }
    out.push_str(&format!("- **Summary**: {}\n", maybe_redact(&f.summary)));
    out.push_str(&format!("- **Impact**: {}\n", maybe_redact(&f.impact)));
    if let Some(rem) = &f.remediation {
        out.push_str(&format!("- **Remediation**: {}\n", maybe_redact(rem)));
    }
    out.push_str(&format!(
        "- **Evidence Artifacts**: {}\n",
        f.artifact_hashes
            .iter()
            .map(|h| format!("`{}`", &h[..12.min(h.len())]))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if !f.instances.is_empty() {
        out.push_str(&format!(
            "\n#### Affected Instances ({})\n\n",
            f.instances.len()
        ));
        for inst in &f.instances {
            let inst_arts = inst
                .artifact_hashes
                .iter()
                .map(|h| format!("`{}`", &h[..12.min(h.len())]))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!(
                "- **[{}]** `{}` — `{}`: {} (artifacts: {})\n",
                instance_status_label(inst.status),
                inst.id,
                maybe_redact(&inst.location),
                maybe_redact(&inst.symptom),
                inst_arts
            ));
        }
    }

    // Inline raw HTTP Request / Response or Shell PoC packets (redacted by default unless `include_secrets=true`).
    if let Some(st) = store {
        let mut expanded = 0usize;
        for hash in &f.artifact_hashes {
            if expanded >= 3 {
                break;
            }
            let Ok(bytes) = st.read_artifact(hash) else {
                continue;
            };
            let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            if let (Some(req), Some(resp)) = (val.get("request"), val.get("response")) {
                expanded += 1;
                let method = req["method"].as_str().unwrap_or("GET");
                let url_str = req["url"].as_str().unwrap_or("/");
                let (raw_path_q, host_hdr) = if let Ok(u) = url::Url::parse(url_str) {
                    let pq = match u.query() {
                        Some(q) => format!("{}?{q}", u.path()),
                        None => u.path().to_string(),
                    };
                    let hh = match u.port() {
                        Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
                        None => u.host_str().unwrap_or("").to_string(),
                    };
                    (pq, hh)
                } else {
                    (url_str.to_string(), String::new())
                };
                let path_q = maybe_redact(&raw_path_q);
                out.push_str(&format!(
                    "\n#### Raw HTTP Evidence (`{}`)\n\n**Request:**\n```http\n{method} {path_q} HTTP/1.1\n",
                    &hash[..12.min(hash.len())]
                ));
                if !host_hdr.is_empty() {
                    out.push_str(&format!("Host: {host_hdr}\n"));
                }
                if let Some(hmap) = req["headers"].as_object() {
                    for (hk, hv) in hmap {
                        if !hk.eq_ignore_ascii_case("host")
                            && let Some(s) = hv.as_str()
                        {
                            let rendered = if !opts.include_secrets && is_sensitive_header_name(hk)
                            {
                                mask_header_value(hk, s)
                            } else {
                                s.to_string()
                            };
                            out.push_str(&format!("{hk}: {rendered}\n"));
                        }
                    }
                }
                if let Some(b) = req
                    .get("body")
                    .or_else(|| req.get("body_preview"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let body_txt = if opts.include_secrets {
                        b.to_string()
                    } else {
                        redact_inline_credentials_in_text(b)
                    };
                    out.push('\n');
                    out.push_str(&body_txt.chars().take(2000).collect::<String>());
                    if !body_txt.ends_with('\n') {
                        out.push('\n');
                    }
                }
                out.push_str("```\n\n**Response:**\n```http\n");
                let status = resp["status"].as_u64().unwrap_or(200);
                out.push_str(&format!("HTTP/1.1 {status}\n"));
                if let Some(hmap) = resp["headers"].as_object() {
                    for (hk, hv) in hmap.iter().take(16) {
                        if let Some(s) = hv.as_str() {
                            let clean = s.replace('\n', "; ");
                            let rendered = if !opts.include_secrets && is_sensitive_header_name(hk)
                            {
                                mask_header_value(hk, &clean)
                            } else {
                                clean
                            };
                            out.push_str(&format!("{hk}: {rendered}\n"));
                        }
                    }
                }
                if !opts.include_secrets {
                    if let Some(sc_arr) = resp.get("set_cookies").and_then(Value::as_array) {
                        for sc in sc_arr.iter().take(4) {
                            if let Some(s) = sc.as_str()
                                && resp["headers"].as_object().is_none_or(|m| {
                                    !m.keys().any(|k| k.eq_ignore_ascii_case("set-cookie"))
                                })
                            {
                                out.push_str(&format!(
                                    "Set-Cookie: {}\n",
                                    mask_header_value("set-cookie", s)
                                ));
                            }
                        }
                    }
                }
                if let Some(b) = resp
                    .get("body")
                    .or_else(|| resp.get("body_preview"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let resp_body_txt = maybe_redact(b);
                    out.push('\n');
                    out.push_str(&resp_body_txt.chars().take(2400).collect::<String>());
                    if !resp_body_txt.ends_with('\n') {
                        out.push('\n');
                    }
                }
                out.push_str("```\n");
            } else if let Some(cmd) = val.get("command").and_then(Value::as_str) {
                expanded += 1;
                let cmd_txt = if opts.include_secrets {
                    cmd.to_string()
                } else {
                    redact_inline_credentials_in_text(cmd)
                };
                let stdout = val["stdout"].as_str().unwrap_or("");
                let stdout_txt = if opts.include_secrets {
                    stdout.to_string()
                } else {
                    redact_inline_credentials_in_text(stdout)
                };
                out.push_str(&format!(
                    "\n#### Command PoC Evidence (`{}`)\n\n```sh\n$ {cmd_txt}\n{}\n```\n",
                    &hash[..12.min(hash.len())],
                    stdout_txt.chars().take(2000).collect::<String>()
                ));
            }
        }
    }

    let mut exported_spec =
        serialize_verification_for_export(&f.verification, opts.include_secrets);
    if !opts.include_secrets {
        scrub_harvested_literals_in_value(&mut exported_spec, &harvested);
    }
    out.push_str("\n#### Verification Specification\n\n```json\n");
    out.push_str(&serde_json::to_string_pretty(&exported_spec).unwrap_or_default());
    out.push_str("\n```\n\n");
    if !f.verifications.is_empty() {
        out.push_str("#### Independent Verification Receipts\n\n");
        for v in &f.verifications {
            out.push_str(&format!(
                "- `{:?}` by `{}` — {}\n",
                v.outcome,
                v.verifier_id,
                maybe_redact(&v.summary)
            ));
        }
        out.push('\n');
    }
    if let Some(s) = &f.signoff {
        out.push_str(&format!(
            "**Operator Sign-Off** (r{}): {} — {}\n\n",
            s.signed_at_revision,
            if s.approved { "APPROVED" } else { "REJECTED" },
            maybe_redact(&s.reason)
        ));
    }
}

pub fn json_report(state: &CaseState) -> String {
    json_report_with_options(state, ReportExportOptions::default())
}

pub fn json_report_with_options(state: &CaseState, opts: ReportExportOptions) -> String {
    json_report_with_store_and_options(state, None, opts)
}

pub fn json_report_with_store_and_options(
    state: &CaseState,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) -> String {
    let findings: Vec<Value> = state
        .findings
        .values()
        .filter(|f| opts.include_rejected || f.status != FindingStatus::Rejected)
        .map(|f| finding_for_json_export_with_store(f, store, opts.include_secrets))
        .collect();
    let primitives: Vec<Value> = state
        .primitives
        .values()
        .map(|p| {
            let mut pv = serde_json::to_value(p).unwrap_or(Value::Null);
            if !opts.include_secrets
                && let Some(pobj) = pv.as_object_mut()
                && let Some(sum) = pobj
                    .get("summary")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            {
                let harvested = harvest_artifact_secret_literals(store, &p.artifact_hashes);
                pobj.insert(
                    "summary".into(),
                    Value::String(scrub_harvested_literals(
                        redact_inline_credentials_in_text(&sum),
                        &harvested,
                    )),
                );
            }
            pv
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "schema": "holmes-v4-report",
        "case_id": state.case_id,
        "program_id": state.program_id,
        "objective": state.objective,
        "revision": state.revision,
        "head_hash": state.head_hash,
        "secrets_redacted": !opts.include_secrets,
        "rejected_included": opts.include_rejected,
        "targets": state.targets,
        "findings": findings,
        "primitives": primitives,
        "gaps": state.gaps.values().collect::<Vec<_>>(),
    }))
    .unwrap_or_else(|_| "{}".into())
}

/// SARIF 2.1.0 compliant export for CI/CD, GitHub Code Scanning, and enterprise GRC ingestion.
pub fn sarif_report(state: &CaseState) -> String {
    sarif_report_with_options(state, ReportExportOptions::default())
}

pub fn sarif_report_with_options(state: &CaseState, opts: ReportExportOptions) -> String {
    sarif_report_with_store_and_options(state, None, opts)
}

pub fn sarif_report_with_store_and_options(
    state: &CaseState,
    store: Option<&CaseStore>,
    opts: ReportExportOptions,
) -> String {
    let results: Vec<_> = state
        .findings
        .values()
        .filter(|f| opts.include_rejected || f.status != FindingStatus::Rejected)
        .map(|f| {
            let all_hashes = collect_all_finding_artifact_hashes(f);
            let harvested = if opts.include_secrets {
                Vec::new()
            } else {
                harvest_artifact_secret_literals(store, &all_hashes)
            };
            let redact_if_needed = |s: &str| -> String {
                if opts.include_secrets {
                    s.to_string()
                } else {
                    scrub_harvested_literals(redact_inline_credentials_in_text(s), &harvested)
                }
            };
            let level = match f.severity_candidate {
                SeverityCandidate::Critical | SeverityCandidate::High => "error",
                SeverityCandidate::Medium => "warning",
                SeverityCandidate::Low | SeverityCandidate::Info => "note",
            };
            let mut locations = vec![json!({
                "physicalLocation": {
                    "artifactLocation": { "uri": redact_if_needed(&f.target) }
                }
            })];
            let mut exported_instances = Vec::with_capacity(f.instances.len());
            for inst in &f.instances {
                let red_loc = redact_if_needed(&inst.location);
                let red_sym = redact_if_needed(&inst.symptom);
                locations.push(json!({
                    "physicalLocation": {
                        "artifactLocation": { "uri": red_loc }
                    },
                    "message": {
                        "text": format!(
                            "[{}] {}: {}",
                            instance_status_label(inst.status),
                            inst.id,
                            red_sym
                        )
                    }
                }));
                exported_instances.push(json!({
                    "id": inst.id,
                    "status": inst.status,
                    "location": redact_if_needed(&inst.location),
                    "symptom": red_sym,
                    "artifact_hashes": inst.artifact_hashes,
                }));
            }
            json!({
                "ruleId": format!("holmes/{:?}", f.class).to_ascii_lowercase(),
                "level": level,
                "message": {
                    "text": format!(
                        "[{}] {} — {}",
                        status_label(f.status),
                        redact_if_needed(&f.title),
                        redact_if_needed(&f.summary)
                    )
                },
                "locations": locations,
                "properties": {
                    "finding_id": f.id,
                    "status": f.status,
                    "granularity": f.granularity,
                    "root_cause_key": f.root_cause_key.as_deref().map(redact_if_needed),
                    "appends_to": f.appends_to,
                    "severity_candidate": f.severity_candidate,
                    "cwe": f.cwe,
                    "impact": redact_if_needed(&f.impact),
                    "artifact_hashes": f.artifact_hashes,
                    "instances": exported_instances,
                    "verification_receipts": f.verifications.len(),
                }
            })
        })
        .collect();

    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Holmes v4",
                    "version": crate::VERSION,
                    "informationUri": "https://holmes.local/v4"
                }
            },
            "results": results
        }]
    }))
    .unwrap_or_else(|_| "{}".into())
}

fn status_label(s: FindingStatus) -> &'static str {
    match s {
        FindingStatus::Signed => "SIGNED",
        FindingStatus::Verified => "VERIFIED",
        FindingStatus::Candidate => "CANDIDATE",
        FindingStatus::Rejected => "REJECTED",
    }
}
