use crate::tools::browser_auth::apply_auth_profile_for_url;
use holmes_kernel::{CaseState, FindingClaimKind, FindingClass, TargetSpec, VerificationSpec};
use holmes_runtime::RuntimeBroker;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn coerce_json_string_map(raw: &Value) -> Option<serde_json::Map<String, Value>> {
    match raw {
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let s = match v {
                    Value::String(s) => s.clone(),
                    Value::Null => continue,
                    other => other.to_string(),
                };
                out.insert(k.clone(), Value::String(s));
            }
            Some(out)
        }
        Value::Array(arr) => {
            let mut out = serde_json::Map::new();
            for item in arr {
                match item {
                    Value::Array(pair) if pair.len() == 2 => {
                        if let (Some(k), Some(v)) = (pair[0].as_str(), pair[1].as_str()) {
                            out.insert(k.to_string(), Value::String(v.to_string()));
                        }
                    }
                    Value::Object(o) => {
                        let key = o
                            .get("name")
                            .or_else(|| o.get("key"))
                            .or_else(|| o.get("var"))
                            .or_else(|| o.get("variable"))
                            .or_else(|| o.get("header"))
                            .and_then(Value::as_str);
                        let val = o
                            .get("value")
                            .or_else(|| o.get("pointer"))
                            .or_else(|| o.get("json_pointer"))
                            .or_else(|| o.get("path"))
                            .and_then(Value::as_str);
                        if let (Some(k), Some(v)) = (key, val) {
                            out.insert(k.to_string(), Value::String(v.to_string()));
                        } else if o.len() == 1
                            && let Some((k, Value::String(v))) = o.iter().next()
                        {
                            out.insert(k.clone(), Value::String(v.clone()));
                        }
                    }
                    Value::String(s) => {
                        if let Some((k, v)) = s.split_once(':') {
                            out.insert(k.trim().to_string(), Value::String(v.trim().to_string()));
                        } else if s.starts_with('/') {
                            let var = s.trim_start_matches('/').replace('/', "_");
                            if !var.is_empty() {
                                out.insert(var, Value::String(s.clone()));
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn coerce_body_field_to_string(obj: &mut serde_json::Map<String, Value>, field: &str) {
    if let Some(bval) = obj.get(field)
        && (bval.is_object() || bval.is_array())
        && let Ok(s) = serde_json::to_string(bval)
    {
        obj.insert(field.into(), Value::String(s));
    }
}

fn normalize_http_sequence_steps_array(
    broker: &RuntimeBroker,
    arr: &mut Vec<Value>,
    target_raw: &str,
) -> std::result::Result<(), String> {
    for step_val in arr {
        let Some(sobj) = step_val.as_object_mut() else {
            continue;
        };
        for map_key in [
            "headers",
            "extract_json_pointers",
            "expect_json_pointer_ne_var",
        ] {
            if let Some(raw_m) = sobj.get(map_key)
                && let Some(norm_m) = coerce_json_string_map(raw_m)
            {
                sobj.insert(map_key.into(), Value::Object(norm_m));
            }
        }
        coerce_body_field_to_string(sobj, "body");
        let method_up = sobj
            .get("method")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "GET".to_string());
        sobj.insert("method".into(), json!(method_up));
        if let Some(prof) = sobj
            .get("auth_profile")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            .map(ToOwned::to_owned)
        {
            let mut hdrs: BTreeMap<String, String> = sobj
                .get("headers")
                .cloned()
                .and_then(|h| serde_json::from_value(h).ok())
                .unwrap_or_default();
            let step_u = sobj
                .get("url")
                .and_then(Value::as_str)
                .map(holmes_kernel::sanitize_sequence_template_url)
                .unwrap_or_else(|| target_raw.to_string());
            apply_auth_profile_for_url(broker, &prof, &step_u, &mut hdrs)?;
            sobj.insert(
                "headers".into(),
                serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
            );
        }
    }
    Ok(())
}

pub(super) fn normalize_verification_spec_json(
    broker: &RuntimeBroker,
    cur_state: &CaseState,
    mut v: Value,
    target_raw: &str,
) -> std::result::Result<VerificationSpec, String> {
    if let Some(arr) = v.as_array().cloned() {
        if arr.len() == 1 && arr[0].is_object() {
            v = arr.into_iter().next().unwrap_or(Value::Null);
        } else if !arr.is_empty() && arr.iter().all(Value::is_object) {
            v = json!({
                "kind": "http_sequence",
                "steps": arr,
            });
        }
    }
    let Some(obj) = v.as_object_mut() else {
        return serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"));
    };
    if obj.is_empty() {
        return Err(
            "verification spec cannot be an empty `{}` object; supply `kind` plus concrete replay/assertion fields (`url` + `expect_body_contains`, `command` + `expect_stdout_contains`, etc.)"
                .into(),
        );
    }
    if let Some(steps_obj) = obj.get("steps").and_then(Value::as_object).cloned() {
        let converted: Vec<Value> =
            if steps_obj.contains_key("url") || steps_obj.contains_key("method") {
                vec![Value::Object(steps_obj)]
            } else {
                steps_obj.into_values().filter(Value::is_object).collect()
            };
        if !converted.is_empty() {
            obj.insert("steps".into(), Value::Array(converted));
        }
    }
    for hkey in ["headers", "negative_control_headers"] {
        if let Some(raw_h) = obj.get(hkey)
            && let Some(norm_h) = coerce_json_string_map(raw_h)
        {
            obj.insert(hkey.into(), Value::Object(norm_h));
        }
    }
    coerce_body_field_to_string(obj, "body");
    coerce_body_field_to_string(obj, "negative_control_body");
    let has_object_steps = obj
        .get("steps")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.first().is_some_and(Value::is_object));
    let has_repo_target = cur_state
        .targets
        .values()
        .any(|t| matches!(t, TargetSpec::RepoPath { .. }));
    let has_explicit_repo_id = obj
        .get("repo_target_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let inferred_kind = match obj.get("kind").and_then(Value::as_str).map(str::trim) {
        Some(k) if !k.is_empty() => k.to_string(),
        _ if obj.contains_key("race_requests") => "http_race".to_string(),
        _ if obj.contains_key("trigger_spec") && obj.contains_key("token") => {
            "async_oob".to_string()
        }
        _ if has_object_steps => "http_sequence".to_string(),
        _ if obj.contains_key("command") => "command_poc".to_string(),
        _ if obj.contains_key("start_url")
            || obj.contains_key("expect_dom_or_cookie")
            || obj.contains_key("expect_dom_contains") =>
        {
            "browser_check".to_string()
        }
        _ if has_explicit_repo_id || (obj.contains_key("file_path") && has_repo_target) => {
            "static_code_proof".to_string()
        }
        _ if obj.contains_key("runner_command") => "crash_trace".to_string(),
        _ => "http_replay".to_string(),
    };
    obj.insert("kind".into(), json!(inferred_kind));

    match inferred_kind.as_str() {
        "http_replay" => {
            if let Some(m) = obj
                .get("method")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
            {
                obj.insert("method".into(), json!(m));
            } else {
                obj.insert("method".into(), json!("GET"));
            }
            let has_nonempty_url = obj
                .get("url")
                .and_then(Value::as_str)
                .is_some_and(|u| !u.trim().is_empty());
            if !has_nonempty_url {
                let resolved_origin = holmes_kernel::normalize_web_origin_url(target_raw)
                    .or_else(|| {
                        cur_state
                            .targets
                            .get(target_raw)
                            .and_then(holmes_kernel::canonical_origin_dedup_key)
                    })
                    .or_else(|| {
                        holmes_kernel::extract_target_web_origins(target_raw)
                            .into_iter()
                            .next()
                    })
                    .unwrap_or_else(|| {
                        if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                            target_raw.trim_end_matches('/').to_string()
                        } else {
                            format!("https://{}", target_raw.trim_start_matches("*."))
                        }
                    });
                let fallback_url = if let Some(fp_val) = obj.remove("file_path")
                    && let Some(fp) = fp_val.as_str()
                    && !fp.trim().is_empty()
                {
                    let fp_trimmed = fp.trim();
                    if fp_trimmed.starts_with("http://") || fp_trimmed.starts_with("https://") {
                        fp_trimmed.to_string()
                    } else {
                        let clean_path = fp_trimmed.trim_start_matches('/');
                        if clean_path.is_empty() {
                            resolved_origin
                        } else {
                            format!("{resolved_origin}/{clean_path}")
                        }
                    }
                } else if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                    target_raw.to_string()
                } else {
                    resolved_origin
                };
                obj.insert("url".into(), json!(fallback_url));
            } else {
                obj.remove("file_path");
            }
            if !obj.contains_key("expect_body_contains")
                && !obj.contains_key("expected_body_contains")
                && !obj.contains_key("body_contains")
                && let Some(alias) = obj.remove("must_contain").or_else(|| obj.remove("pattern"))
                && let Some(s) = alias.as_str()
                && !s.trim().is_empty()
            {
                obj.insert("expect_body_contains".into(), json!(s));
            }
            if let Some(prof) = obj
                .remove("auth_profile")
                .and_then(|x| x.as_str().map(ToOwned::to_owned))
                && !prof.trim().is_empty()
            {
                let mut hdrs: BTreeMap<String, String> = obj
                    .get("headers")
                    .cloned()
                    .and_then(|h| serde_json::from_value(h).ok())
                    .unwrap_or_default();
                let u_str = obj
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or(target_raw)
                    .to_string();
                apply_auth_profile_for_url(broker, &prof, &u_str, &mut hdrs)?;
                obj.insert(
                    "headers".into(),
                    serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                );
            }
        }
        "http_sequence" => {
            if let Some(arr) = obj.get_mut("steps").and_then(Value::as_array_mut) {
                normalize_http_sequence_steps_array(broker, arr, target_raw)?;
            }
        }
        "http_race" => {
            for arr_key in ["setup_steps", "race_requests", "verify_steps"] {
                if let Some(arr) = obj.get_mut(arr_key).and_then(Value::as_array_mut) {
                    normalize_http_sequence_steps_array(broker, arr, target_raw)?;
                }
            }
            // If a single template request was passed in `race_requests` alongside a stream repeat
            // count (`stream_count` or `repeat` >= 2), expand it into concurrent streams (`2..=20`)
            // and normalize `repeat` into the `1..=10` cohort-attempt range expected by `HttpRace`.
            if obj
                .get("race_requests")
                .and_then(Value::as_array)
                .is_some_and(|a| a.len() == 1)
            {
                let expand_n = obj
                    .remove("stream_count")
                    .and_then(|x| x.as_u64())
                    .or_else(|| {
                        obj.get("repeat")
                            .and_then(Value::as_u64)
                            .filter(|&r| r >= 2)
                    })
                    .unwrap_or(2)
                    .clamp(2, 20) as usize;
                if let Some(arr) = obj.get_mut("race_requests").and_then(Value::as_array_mut)
                    && let Some(template) = arr.first().cloned()
                {
                    *arr = (0..expand_n).map(|_| template.clone()).collect();
                }
                if obj
                    .get("repeat")
                    .and_then(Value::as_u64)
                    .is_some_and(|r| r > 1)
                {
                    obj.insert("repeat".into(), json!(1));
                }
            }
        }
        "async_oob" => {
            if let Some(tok) = obj.get("token").and_then(Value::as_str) {
                obj.insert("token".into(), json!(tok.trim()));
            }
            let raw_trigger = obj
                .remove("trigger_spec")
                .ok_or("async_oob verification spec requires `trigger_spec`")?;
            let norm_trigger =
                normalize_verification_spec_json(broker, cur_state, raw_trigger, target_raw)?;
            if matches!(norm_trigger, VerificationSpec::AsyncOob { .. }) {
                return Err("async_oob `trigger_spec` cannot nest another `async_oob` spec".into());
            }
            let trigger_val = serde_json::to_value(norm_trigger)
                .map_err(|e| format!("invalid async_oob trigger_spec: {e}"))?;
            obj.insert("trigger_spec".into(), trigger_val);
        }
        "browser_check" => {
            if !obj.contains_key("start_url") {
                let u = obj
                    .remove("url")
                    .and_then(|x| x.as_str().map(ToOwned::to_owned))
                    .unwrap_or_else(|| {
                        if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                            target_raw.to_string()
                        } else {
                            format!("https://{}", target_raw.trim_start_matches("*."))
                        }
                    });
                obj.insert("start_url".into(), json!(u));
            }
            if !obj.contains_key("steps")
                || obj
                    .get("steps")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
            {
                obj.insert("steps".into(), json!(["navigate_and_dump_dom"]));
            }
            if let Some(prof) = obj
                .get("auth_profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(ToOwned::to_owned)
            {
                let mut hdrs: BTreeMap<String, String> = obj
                    .get("headers")
                    .cloned()
                    .and_then(|h| serde_json::from_value(h).ok())
                    .unwrap_or_default();
                let start_u = obj
                    .get("start_url")
                    .and_then(Value::as_str)
                    .unwrap_or(target_raw)
                    .to_string();
                apply_auth_profile_for_url(broker, &prof, &start_u, &mut hdrs)?;
                obj.insert(
                    "headers".into(),
                    serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                );
            }
            if !obj.contains_key("expect_dom_or_cookie")
                && let Some(alias_val) = obj.remove("expect_dom_contains")
            {
                obj.insert("expect_dom_or_cookie".into(), alias_val);
            }
            let has_dom_exp = obj
                .get("expect_dom_or_cookie")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_cookie_exp = obj
                .get("expect_cookie_contains")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_dialog_exp = obj
                .get("expect_dialog_contains")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !has_dom_exp && !has_cookie_exp && !has_dialog_exp {
                // A generic marker such as `<html` holds on any page: not evidence.
                return Err(
                    "browser_check needs `expect_dom_or_cookie` (or `expect_cookie_contains` / `expect_dialog_contains`): the exact DOM text, cookie, or JS dialog the vulnerable page must exhibit."
                        .into(),
                );
            }
        }
        "command_poc" => {
            if !obj.contains_key("args") {
                obj.insert("args".into(), json!([]));
            }
        }
        _ => {}
    }
    let spec: VerificationSpec =
        serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"))?;
    if matches!(
        spec,
        VerificationSpec::HttpRace { .. } | VerificationSpec::AsyncOob { .. }
    ) {
        spec.validate()
            .map_err(|e| format!("invalid verification spec: {e}"))?;
    }
    Ok(spec)
}

/// Verify that `HttpReplay` / `BrowserCheck` URLs belong to Case Scope and match the host/origin
/// claimed in `finding.target` so unrelated page captures cannot verify another target (#59).
/// Strip leading HTTP verb prefixes (`"GET "`, `"PATCH/DELETE "`, etc.) and trailing coverage
/// matrix decorations (`" [*]"`, `" [act:...]"`, `" [op:...]"`) from `propose_finding.target`
/// / `curate_findings.target` (`v4.2.2` `P2.1`).
pub(super) fn sanitize_finding_target_input(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    while let Some(open_idx) = s.rfind('[') {
        let tail = &s[open_idx..];
        if tail.ends_with(']')
            && open_idx > 0
            && s[..open_idx].ends_with(char::is_whitespace)
            && !s[..open_idx].trim_end().ends_with("://")
        {
            s = s[..open_idx].trim_end();
        } else {
            break;
        }
    }
    if let Some((first_tok, rest)) = s.split_once(char::is_whitespace) {
        let is_verb_group = !first_tok.is_empty()
            && first_tok.split(['/', '|']).all(|part| {
                matches!(
                    part.trim().to_ascii_uppercase().as_str(),
                    "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "*"
                )
            });
        let rest_trimmed = rest.trim();
        if is_verb_group && !rest_trimmed.is_empty() {
            s = rest_trimmed;
        }
    }
    s.to_string()
}

pub(super) fn validate_verification_target_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    spec: &VerificationSpec,
) -> std::result::Result<(), String> {
    let sanitized_target = sanitize_finding_target_input(target_raw);
    let target_raw = sanitized_target.as_str();
    let urls_to_check: Vec<String> = match spec {
        VerificationSpec::HttpReplay { url, .. } => vec![url.clone()],
        VerificationSpec::HttpSequence { steps } => steps
            .iter()
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url))
            .collect(),
        VerificationSpec::HttpRace {
            setup_steps,
            race_requests,
            verify_steps,
            ..
        } => setup_steps
            .iter()
            .chain(race_requests.iter())
            .chain(verify_steps.iter())
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url))
            .collect(),
        VerificationSpec::AsyncOob { trigger_spec, .. } => {
            return validate_verification_target_binding(state, target_raw, trigger_spec);
        }
        VerificationSpec::BrowserCheck { start_url, .. } => vec![start_url.clone()],
        _ => Vec::new(),
    };
    if urls_to_check.is_empty() {
        return Ok(());
    }
    for raw_u in &urls_to_check {
        validate_single_verification_url_binding(state, target_raw, raw_u)?;
    }
    Ok(())
}

pub(super) fn validate_single_verification_url_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    raw_u: &str,
) -> std::result::Result<(), String> {
    let sanitized_target = sanitize_finding_target_input(target_raw);
    let target_raw = sanitized_target.as_str();
    let parsed_spec = url::Url::parse(raw_u.trim())
        .map_err(|e| format!("verification URL '{raw_u}' is invalid: {e}"))?;
    let spec_host = parsed_spec
        .host_str()
        .ok_or_else(|| format!("verification URL '{raw_u}' has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let spec_port = parsed_spec.port_or_known_default();
    let has_cidr_scope = state
        .targets
        .values()
        .any(|t| matches!(t, holmes_kernel::TargetSpec::Cidr { .. }));
    let host_is_ip = spec_host.parse::<std::net::IpAddr>().is_ok();
    if !state.targets.is_empty()
        && !state.is_network_in_scope(&spec_host, spec_port)
        && (!has_cidr_scope || host_is_ip)
    {
        return Err(format!(
            "verification URL '{raw_u}' is outside authorized Case Scope"
        ));
    }
    let ft = target_raw.trim();
    if ft.is_empty()
        || ft == "*"
        || ft.starts_with("org:")
        || ft.starts_with("cidr:")
        || ft.starts_with("lab:")
        || ft.starts_with("repo:")
        || ft.starts_with("binary:")
    {
        return Ok(());
    }
    if ft.contains(char::is_whitespace) || ft.contains(',') {
        return Err(format!(
            "finding target '{ft}' must be a single canonical origin, hostname, or target key without spaces or commas"
        ));
    }
    if ft.starts_with("*.") {
        if !holmes_kernel::model::host_matches_domain_rule(&spec_host, ft) {
            return Err(format!(
                "verification URL host '{spec_host}' does not match finding target '{ft}'"
            ));
        }
        return Ok(());
    }
    if ft.starts_with("http://") || ft.starts_with("https://") {
        if let Ok(parsed_ft) = url::Url::parse(ft)
            && let Some(fh) = parsed_ft.host_str()
        {
            let fh_clean = fh
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
            let fp = parsed_ft.port_or_known_default();
            if fh_clean != spec_host || fp != spec_port {
                return Err(format!(
                    "verification URL '{raw_u}' origin ({spec_host}:{spec_port:?}) does not match finding target '{ft}' ({fh_clean}:{fp:?})"
                ));
            }
        }
        return Ok(());
    }
    if (!ft.contains(':') || !ft.starts_with("repo:") && !ft.starts_with("binary:"))
        && let Ok(parsed_ft) = url::Url::parse(&format!("http://{ft}"))
        && let Some(fh) = parsed_ft.host_str()
    {
        let fh_clean = fh
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if fh_clean != spec_host
            && !holmes_kernel::model::host_matches_domain_rule(&spec_host, &format!("*.{fh_clean}"))
        {
            return Err(format!(
                "verification URL host '{spec_host}' does not match finding target '{ft}'"
            ));
        }
    }
    Ok(())
}

pub(super) fn is_weak_structural_bac_needle(raw: &str) -> bool {
    holmes_kernel::is_weak_structural_bac_needle(raw)
}

pub(crate) fn validate_http_replay_truth_gate_precheck(
    class: FindingClass,
    claim_kind: Option<FindingClaimKind>,
    spec: &VerificationSpec,
) -> std::result::Result<(), String> {
    let requires_mutation_witness = claim_kind == Some(FindingClaimKind::Mutate)
        && matches!(
            class,
            FindingClass::BrokenAccessControl
                | FindingClass::PrivilegeEscalation
                | FindingClass::BusinessLogicFlaw
        );

    if let VerificationSpec::HttpSequence { steps } = spec {
        if matches!(
            class,
            FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
        ) {
            for (idx, step) in steps.iter().enumerate() {
                if let Some(needle) = step.expect_body_contains.as_deref()
                    && is_weak_structural_bac_needle(needle)
                {
                    return Err(format!(
                        "Rejected by Truth Gate #2: `{class:?}` http_sequence step {idx} `expect_body_contains` ('{needle}') is a generic JSON key or structural token. Supply a victim-specific literal, `{{{{random_slug}}}}`, `{{{{extracted_var}}}}`, `expect_json_pointer_equals`, `expect_json_pointer_ne_var`, or status transition (e.g. 200 -> 204 -> 404)."
                    ));
                }
            }
        }
        if requires_mutation_witness && !sequence_satisfies_state_mutation_witness(steps) {
            return Err(format!(
                "Rejected by Truth Gate #2 (v4.2.3 P0.3 State-Mutation Witness): `claim_kind=\"mutate\"` on `{class:?}` requires an explicit state-change witness in `http_sequence` (read-only GET sequences asserting static pre-existing fields are forbidden). Provide at least one of:\n\
                 (A) Mutation step writes a non-weak value or `{{{{random_slug}}}}` (e.g. `{{\"name\":\"BOLA-{{{{random_slug}}}}\"}}`), and a subsequent readback step asserts `expect_body_contains` with that value (append a trailing restore step when reversible);\n\
                 (B) Mutation step extracts a dynamic field via `extract_json_pointers` and a later readback step asserts `{{{{var}}}}`;\n\
                 (C) Mutation step writes a boolean/number/enum field (e.g. `{{\"activated\":true}}`) and a readback step asserts `expect_json_pointer_equals: {{\"/activated\": true}}` (ideally with Step 0 baseline);\n\
                 (D) Step 0 baseline extracts `before_val` via `extract_json_pointers`, Step 1 mutates, and Step 2 readback asserts `expect_json_pointer_ne_var: {{\"/field\": \"before_val\"}}`;\n\
                 (E) Existence status transition (`200/201/202/204 -> 404/410` after delete, or `404 -> 200` after create)."
            ));
        }
        return Ok(());
    }
    let VerificationSpec::HttpReplay {
        method,
        url,
        body,
        expect_status,
        expect_body_contains,
        negative_control_url,
        negative_control_method,
        negative_control_body,
        object_id_location,
        sentinel_object_id,
        ..
    } = spec
    else {
        return Ok(());
    };

    // v4.2.3 P2.10: Non-GET/HEAD/OPTIONS negative control MUST use run-scoped random templates.
    if let Some(neg_u) = negative_control_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let eff_neg_m = negative_control_method
            .as_deref()
            .unwrap_or(method.as_str())
            .trim()
            .to_ascii_uppercase();
        if !matches!(eff_neg_m.as_str(), "GET" | "HEAD" | "OPTIONS") {
            let has_rand = neg_u.contains("{{random_slug}}")
                || neg_u.contains("{{random_uuid}}")
                || negative_control_body.as_deref().is_some_and(|b| {
                    b.contains("{{random_slug}}") || b.contains("{{random_uuid}}")
                });
            if !has_rand {
                return Err(format!(
                    "Rejected by Truth Gate #2 (v4.2.3 P2.10): non-GET/HEAD/OPTIONS negative control (`{eff_neg_m}`) mutates state on replay and MUST include `{{{{random_slug}}}}` or `{{{{random_uuid}}}}` in `negative_control_url` or `negative_control_body` so repeated verification runs never fail on duplicate-key/409 collisions."
                ));
            }
        }
    }

    if requires_mutation_witness {
        let m_up = method.trim().to_ascii_uppercase();
        let is_write_or_query_action =
            matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") || url.contains('?');
        let echoes_mutation_input = is_write_or_query_action
            && expect_status.is_none_or(|st| (200..300).contains(&st))
            && expect_body_contains
                .as_deref()
                .map(str::trim)
                .filter(|n| n.len() >= 4 && !is_weak_structural_bac_needle(n))
                .is_some_and(|n| {
                    if n.contains("{{random_slug}}") || n.contains("{{random_uuid}}") {
                        url.contains("{{random_")
                            || body.as_deref().is_some_and(|b| b.contains("{{random_"))
                    } else if matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                        url.contains(n) || body.as_deref().is_some_and(|b| b.contains(n))
                    } else {
                        url.split_once('?').is_some_and(|(_, q)| q.contains(n))
                    }
                });
        if !echoes_mutation_input {
            return Err(format!(
                "Rejected by Truth Gate #2 (v4.2.3 P0.3 State-Mutation Witness): `claim_kind=\"mutate\"` on `{class:?}` cannot use a single-step `http_replay` unless the 2xx mutation response directly echoes the newly written non-weak value / `{{{{random_slug}}}}` from the request. Rewrite `verification` as a 2..=4 step `http_sequence` (`Attack -> Victim/Independent Readback [-> Restore]`) using `{{{{random_slug}}}}`, `expect_json_pointer_equals`, `expect_json_pointer_ne_var`, or `2xx -> 404` status transition (or set `claim_kind=\"read\"` if this is a read-only disclosure)."
            ));
        }
    }

    if let Some(loc) = object_id_location
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (_, orig_id) = holmes_kernel::resolve_url_object_id_slot(url, loc)
            .map_err(|e| format!("Rejected by Truth Gate #2: {e}"))?;
        if let Some(sid) = sentinel_object_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !holmes_kernel::sentinel_matches_id_shape(&orig_id, sid)
        {
            return Err(format!(
                "Rejected by Truth Gate #2: `sentinel_object_id` ('{sid}') must differ from original ID ('{orig_id}') and preserve its exact shape (UUID / positive INT4 digits / fixed-length hex / ULID / prefixed ID) so parameter validators do not reject the sentinel before business logic. Omit `sentinel_object_id` to let Verifier synthesize a random shape-matched sentinel automatically."
            ));
        }
    } else if let Some(sid) = sentinel_object_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(format!(
            "Rejected by Truth Gate #2: `sentinel_object_id` ('{sid}') requires `object_id_location` (e.g. 'path:2', 'path:-1', or 'query:orgId') so Verifier knows which URL parameter to substitute."
        ));
    }

    if matches!(
        class,
        FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
    ) {
        if let Some(needle) = expect_body_contains.as_deref()
            && is_weak_structural_bac_needle(needle)
        {
            return Err(format!(
                "Rejected by Truth Gate #2: `{class:?}` `expect_body_contains` ('{needle}') is a generic JSON key or structural token. Supply a victim-specific value (e.g. victim's actual email/UUID/secret) or specific business validation error pair (e.g. `\"field\":\"name\"`)."
            ));
        }
        if let Some(status) = expect_status
            && *status >= 400
        {
            let has_neg_url = negative_control_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty());
            let has_needle = expect_body_contains
                .as_deref()
                .is_some_and(|n| !n.trim().is_empty());
            let valid_4xx =
                (400..500).contains(status) && !matches!(*status, 401 | 403 | 404 | 405 | 429);
            if !valid_4xx || !has_neg_url || !has_needle {
                return Err(format!(
                    "Rejected by Truth Gate #2: `{class:?}` with error-status `http_replay` (`expect_status: {status}`) is only permitted for auth-middleware bypass proven by negative-control differential. Verifier asserts ALL 4 conditions: (1) positive status is a business-layer 4xx (`400..500` excluding `401/403/404/405/429`, never 5xx); (2) `negative_control_url` is declared and returns `401` or `403` (`!= pos.status`); (3) non-empty `expect_body_contains` matches positive response (business error signature) and does NOT match negative control; (4) `GET`/`HEAD` URLs with an object ID still pass Gate B sentinel check. Otherwise prove 2xx/3xx unauthorized access or file pure error leakage under `sensitive_data_exposure`."
                ));
            }
        }
    }
    Ok(())
}

/// Stand-in spec for running dedup on a proposal that carries no replayable evidence.
/// It is never stored: the proposal is either folded into an existing finding or refused.
pub(super) fn dedup_only_probe(target_raw: &str) -> VerificationSpec {
    let url = if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
        target_raw.to_string()
    } else {
        format!("https://{}", target_raw.trim_start_matches("*."))
    };
    VerificationSpec::HttpReplay {
        method: "GET".into(),
        url,
        headers: BTreeMap::new(),
        body: None,
        expect_status: None,
        expect_body_contains: None,
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    }
}

fn is_candidate_mutation_step(step: &holmes_kernel::HttpSequenceStep) -> bool {
    let m = step.method.trim().to_ascii_uppercase();
    matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") || step.url.contains('?')
}

fn step_writes_pointer_or_value(
    step: &holmes_kernel::HttpSequenceStep,
    ptr: &str,
    expected_val: &Value,
) -> bool {
    let field_name = ptr.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    let val_compact = serde_json::to_string(expected_val).unwrap_or_default();
    let val_raw_str = expected_val.as_str().unwrap_or(&val_compact);
    if let Some(ref b) = step.body {
        if let Ok(b_json) = serde_json::from_str::<Value>(b)
            && !field_name.is_empty()
            && json_tree_contains_field(&b_json, field_name)
        {
            return true;
        }
        if (!field_name.is_empty() && b.contains(field_name))
            || (!val_raw_str.is_empty() && b.contains(val_raw_str))
        {
            return true;
        }
    }
    if let Some((_, q)) = step.url.split_once('?')
        && ((!field_name.is_empty() && q.contains(field_name))
            || (!val_raw_str.is_empty() && q.contains(val_raw_str)))
    {
        return true;
    }
    false
}

fn json_tree_contains_field(v: &Value, key: &str) -> bool {
    match v {
        Value::Object(m) => {
            m.contains_key(key) || m.values().any(|sub| json_tree_contains_field(sub, key))
        }
        Value::Array(arr) => arr.iter().any(|sub| json_tree_contains_field(sub, key)),
        _ => false,
    }
}

fn sequence_satisfies_state_mutation_witness(steps: &[holmes_kernel::HttpSequenceStep]) -> bool {
    let has_http_write_step = steps.iter().any(|s| {
        matches!(
            s.method.trim().to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        )
    });

    // Witness A: Non-weak literal or `{{random_slug}}`/`{{random_uuid}}` injected in a mutation step
    // and echoed in `expect_body_contains` of a readback step (or write step response itself).
    for (m_idx, m_step) in steps.iter().enumerate() {
        if !is_candidate_mutation_step(m_step) {
            continue;
        }
        let m_is_write = matches!(
            m_step.method.trim().to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        );
        for (r_idx, r_step) in steps.iter().enumerate() {
            if r_idx < m_idx || (!m_is_write && r_idx == m_idx) {
                continue;
            }
            if let Some(needle) = r_step
                .expect_body_contains
                .as_deref()
                .map(str::trim)
                .filter(|n| n.len() >= 4 && !is_weak_structural_bac_needle(n))
            {
                if needle.contains("{{random_slug}}") || needle.contains("{{random_uuid}}") {
                    let m_has_rand = m_step.url.contains("{{random_")
                        || m_step
                            .body
                            .as_deref()
                            .is_some_and(|b| b.contains("{{random_"));
                    if m_has_rand {
                        return true;
                    }
                } else if m_is_write {
                    if m_step.url.contains(needle)
                        || m_step.body.as_deref().is_some_and(|b| b.contains(needle))
                    {
                        return true;
                    }
                } else if m_step
                    .url
                    .split_once('?')
                    .is_some_and(|(_, q)| q.contains(needle))
                {
                    return true;
                }
            }
        }
    }

    // Witness B: Dynamic variable extracted via `extract_json_pointers` on a mutation step
    // and asserted in a subsequent readback step.
    for (m_idx, m_step) in steps.iter().enumerate() {
        if !is_candidate_mutation_step(m_step) || m_step.extract_json_pointers.is_empty() {
            continue;
        }
        for var in m_step.extract_json_pointers.keys() {
            let p1 = format!("{{{{{var}}}}}");
            let p2 = format!("{{{{step{m_idx}.{var}}}}}");
            if steps.iter().skip(m_idx + 1).any(|r_step| {
                r_step
                    .expect_body_contains
                    .as_deref()
                    .is_some_and(|s| s.contains(&p1) || s.contains(&p2))
                    || r_step
                        .expect_header_contains
                        .as_deref()
                        .is_some_and(|s| s.contains(&p1) || s.contains(&p2))
                    || r_step.expect_json_pointer_equals.values().any(|v| {
                        v.as_str()
                            .is_some_and(|s| s.contains(&p1) || s.contains(&p2))
                    })
            }) {
                return true;
            }
        }
    }

    // Witness C: Structured `expect_json_pointer_equals` matching field/value written in a mutation step
    // (with either an explicit HTTP write step or an earlier baseline step asserting a different value).
    for (m_idx, m_step) in steps.iter().enumerate() {
        if !is_candidate_mutation_step(m_step) {
            continue;
        }
        let m_is_write = matches!(
            m_step.method.trim().to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        );
        for (r_idx, r_step) in steps.iter().enumerate() {
            if r_idx < m_idx
                || (!m_is_write && r_idx == m_idx)
                || r_step.expect_json_pointer_equals.is_empty()
            {
                continue;
            }
            for (ptr, val) in &r_step.expect_json_pointer_equals {
                if !step_writes_pointer_or_value(m_step, ptr, val) {
                    continue;
                }
                let prior_diff_baseline = steps[..m_idx].iter().any(|b_step| {
                    b_step
                        .expect_json_pointer_equals
                        .get(ptr)
                        .is_some_and(|bv| bv != val)
                });
                if has_http_write_step || prior_diff_baseline {
                    return true;
                }
            }
        }
    }

    // Witness D: `expect_json_pointer_ne_var` proving pre-mutation baseline -> post-mutation readback change.
    for (r_idx, r_step) in steps.iter().enumerate() {
        if r_step.expect_json_pointer_ne_var.is_empty() {
            continue;
        }
        for var_ref in r_step.expect_json_pointer_ne_var.values() {
            let base_var = var_ref
                .split_once('.')
                .map(|(_, v)| v)
                .unwrap_or(var_ref.as_str());
            let baseline_idx = steps[..r_idx]
                .iter()
                .position(|b| b.extract_json_pointers.contains_key(base_var));
            if let Some(b_idx) = baseline_idx
                && steps[b_idx + 1..=r_idx]
                    .iter()
                    .any(is_candidate_mutation_step)
            {
                return true;
            }
        }
    }

    // Witness E: Existence status-code transition (`200/201/202/204 -> 404/410` or `404/410 -> 200/201`).
    for (i, s1) in steps.iter().enumerate() {
        for s2 in steps.iter().skip(i + 1) {
            match (s1.expect_status, s2.expect_status) {
                (Some(200 | 201 | 202 | 204), Some(404 | 410))
                    if is_candidate_mutation_step(s1)
                        || steps[..=i].iter().any(is_candidate_mutation_step) =>
                {
                    return true;
                }
                (Some(404 | 410), Some(200 | 201))
                    if steps[i + 1..].iter().any(is_candidate_mutation_step) =>
                {
                    return true;
                }
                _ => {}
            }
        }
    }

    false
}
