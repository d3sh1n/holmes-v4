use crate::tools::browser_auth::apply_auth_profile_for_url;
use holmes_kernel::{
    CaseState, FindingClaimKind, FindingClass, HttpSequenceStep, TargetSpec, VerificationSpec,
};
use holmes_runtime::RuntimeBroker;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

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

/// Coerce JSON arrays accidentally passed for scalar string assertion/URL fields (e.g.
/// `expect_body_contains: ["Exception", "at com."]`) into their first non-empty string element
/// (or removes empty arrays) so `serde_json::from_value::<VerificationSpec>` never fails with
/// `invalid type: sequence, expected a string`.
fn coerce_scalar_string_fields(obj: &mut serde_json::Map<String, Value>, fields: &[&str]) {
    for &field in fields {
        if let Some(Value::Array(arr)) = obj.get(field) {
            let first_str = arr
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .next();
            match first_str {
                Some(s) => {
                    obj.insert(field.into(), Value::String(s));
                }
                None => {
                    obj.remove(field);
                }
            }
        }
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
        coerce_scalar_string_fields(
            sobj,
            &[
                "url",
                "method",
                "expect_body_contains",
                "expect_header_contains",
                "must_not_contain",
                "must_not_contain_header",
            ],
        );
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
    coerce_scalar_string_fields(
        obj,
        &[
            "url",
            "method",
            "expect_body_contains",
            "expect_header_contains",
            "negative_control_url",
            "negative_control_method",
            "negative_control_must_not_contain",
            "negative_control_must_not_contain_header",
            "object_id_location",
            "sentinel_object_id",
            "start_url",
            "expect_dom_or_cookie",
            "expect_dom_contains",
            "expect_cookie_contains",
            "expect_dialog_contains",
            "command",
            "expect_stdout_contains",
            "expect_stderr_contains",
            "repo_target_id",
            "file_path",
            "dataflow_summary",
            "harness_command",
        ],
    );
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
    let is_pure_whitebox = cur_state.is_pure_whitebox();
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
        _ if has_explicit_repo_id
            || obj.contains_key("repo")
            || obj.contains_key("repo_id")
            || ((obj.contains_key("file_path")
                || obj.contains_key("path")
                || obj.contains_key("file"))
                && has_repo_target)
            || (has_repo_target
                && target_raw.trim().starts_with("repo:")
                && !obj.contains_key("url")
                && !obj.contains_key("steps")
                && !obj.contains_key("command")) =>
        {
            "static_code_proof".to_string()
        }
        _ if obj.contains_key("runner_command") => "crash_trace".to_string(),
        _ if is_pure_whitebox => "static_code_proof".to_string(),
        _ => "http_replay".to_string(),
    };
    obj.insert("kind".into(), json!(inferred_kind));

    if is_pure_whitebox
        && matches!(
            inferred_kind.as_str(),
            "http_replay"
                | "http_sequence"
                | "http_race"
                | "browser_check"
                | "async_oob"
                | "async_state_poll"
        )
    {
        return Err(format!(
            "Rejected by Truth Gate #2 (PureWhitebox): `verification.kind=\"{inferred_kind}\"` requires a live network/Web target, which is absent in this pure white-box Case. Submit `kind=\"static_code_proof\"` (with `repo_target_id`, `file_path`, `start_line`, `end_line`, `dataflow_summary`, optional `trace_spans` / `preconditions` / `harness_command`) or offline `kind=\"command_poc\"` instead."
        ));
    }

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
            if matches!(
                norm_trigger,
                VerificationSpec::AsyncOob { .. } | VerificationSpec::AsyncStatePoll { .. }
            ) {
                return Err("async_oob `trigger_spec` cannot nest another async spec".into());
            }
            let trigger_val = serde_json::to_value(norm_trigger)
                .map_err(|e| format!("invalid async_oob trigger_spec: {e}"))?;
            obj.insert("trigger_spec".into(), trigger_val);
        }
        "async_state_poll" => {
            for arr_key in ["trigger_steps", "witness_steps"] {
                if let Some(arr) = obj.get_mut(arr_key).and_then(Value::as_array_mut) {
                    normalize_http_sequence_steps_array(broker, arr, target_raw)?;
                }
            }
            if let Some(nc_val) = obj.remove("negative_control_step")
                && !nc_val.is_null()
            {
                let mut one = vec![nc_val];
                normalize_http_sequence_steps_array(broker, &mut one, target_raw)?;
                if let Some(norm_nc) = one.into_iter().next() {
                    obj.insert("negative_control_step".into(), norm_nc);
                }
            }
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
        "static_code_proof" => {
            normalize_static_code_proof_object(broker, cur_state, obj, target_raw)?;
        }
        _ => {}
    }
    let mut spec: VerificationSpec =
        serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"))?;
    canonicalize_verification_spec_bindings(&mut spec);
    spec.validate()
        .map_err(|e| format!("invalid verification spec: {e}"))?;
    Ok(spec)
}

fn extract_leading_command_binary(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    while let Some(tok) = parts.next() {
        let clean = tok.trim_matches(['"', '\'', '(', ';']);
        if clean.is_empty() {
            continue;
        }
        // Skip inline environment variable assignments like `FOO=bar python3 ...`
        if clean.contains('=') && !clean.starts_with('/') && !clean.starts_with('.') {
            continue;
        }
        // Skip `env` wrapper
        if clean == "env" {
            continue;
        }
        // If `cd <dir> && <cmd>`, advance past `&&`
        if clean == "cd" {
            for next in parts.by_ref() {
                if next == "&&" || next.ends_with("&&") || next.ends_with(';') {
                    break;
                }
            }
            continue;
        }
        if clean == "&&" || clean == "||" || clean == ";" {
            continue;
        }
        return Some(clean.to_string());
    }
    None
}

fn normalize_static_code_proof_object(
    broker: &RuntimeBroker,
    cur_state: &holmes_kernel::CaseState,
    obj: &mut serde_json::Map<String, Value>,
    target_raw: &str,
) -> std::result::Result<(), String> {
    let rename_if_missing = |map: &mut serde_json::Map<String, Value>, from: &str, to: &str| {
        if !map.contains_key(to)
            && let Some(val) = map.remove(from)
        {
            map.insert(to.to_string(), val);
        }
    };
    rename_if_missing(obj, "path", "file_path");
    rename_if_missing(obj, "file", "file_path");
    rename_if_missing(obj, "line", "start_line");
    rename_if_missing(obj, "line_start", "start_line");
    rename_if_missing(obj, "end", "end_line");
    rename_if_missing(obj, "line_end", "end_line");
    rename_if_missing(obj, "repo", "repo_target_id");
    rename_if_missing(obj, "repo_id", "repo_target_id");
    rename_if_missing(obj, "summary", "dataflow_summary");
    rename_if_missing(obj, "dataflow", "dataflow_summary");

    let repos: Vec<(String, String)> = cur_state
        .targets
        .values()
        .filter_map(|t| match t {
            TargetSpec::RepoPath { id, path, .. } => Some((id.clone(), path.clone())),
            _ => None,
        })
        .collect();

    // Strip `repo:` prefix or recover `repo_target_id` from `file_path` / `target_raw` / sole repo.
    let mut resolved_rid = obj
        .get("repo_target_id")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches("repo:").to_string())
        .filter(|s| !s.is_empty());
    if resolved_rid.is_none()
        && let Some(fp) = obj.get("file_path").and_then(Value::as_str)
        && let Some(rest) = fp.trim().strip_prefix("repo:")
        && let Some((rid, _)) = rest.split_once('/')
        && !rid.is_empty()
    {
        resolved_rid = Some(rid.to_string());
    }
    if resolved_rid.is_none()
        && let Some(rest) = target_raw.trim().strip_prefix("repo:")
    {
        let rid = rest.split('/').next().unwrap_or("").trim();
        if !rid.is_empty() {
            resolved_rid = Some(rid.to_string());
        }
    }
    if resolved_rid.is_none() && repos.len() == 1 {
        resolved_rid = Some(repos[0].0.clone());
    }
    if let Some(ref rid) = resolved_rid {
        obj.insert("repo_target_id".into(), json!(rid));
    }

    let clean_repo_rel_path = |raw: &str, rid_hint: Option<&str>| -> String {
        let mut s = raw.trim().replace('\\', "/");
        if let Some(rest) = s.strip_prefix("repo:")
            && let Some((_, tail)) = rest.split_once('/')
        {
            s = tail.to_string();
        }
        if let Some(rid) = rid_hint
            && let Some((_, root)) = repos.iter().find(|(id, _)| id == rid)
        {
            let root_norm = root.replace('\\', "/");
            if let Some(tail) = s.strip_prefix(&root_norm) {
                s = tail.to_string();
            } else if let Ok(canon) = std::fs::canonicalize(root) {
                let c_norm = canon.to_string_lossy().replace('\\', "/");
                if let Some(tail) = s.strip_prefix(&c_norm) {
                    s = tail.to_string();
                }
            }
        }
        s.trim_start_matches("./")
            .trim_start_matches('/')
            .to_string()
    };

    if let Some(fp) = obj
        .get("file_path")
        .and_then(Value::as_str)
        .map(|s| clean_repo_rel_path(s, resolved_rid.as_deref()))
    {
        obj.insert("file_path".into(), json!(fp));
    }
    if !obj.contains_key("end_line")
        && let Some(sl) = obj.get("start_line").cloned()
    {
        obj.insert("end_line".into(), sl);
    }
    // `v4.6.8`: Clamp primary line span to `<= 120` lines so oversized ranges auto-fit contract limits.
    if let (Some(sl), Some(el)) = (
        obj.get("start_line").and_then(Value::as_u64),
        obj.get("end_line").and_then(Value::as_u64),
    ) && sl >= 1
        && el > sl.saturating_add(119)
    {
        obj.insert("end_line".into(), json!(sl.saturating_add(119)));
    }
    // `v4.6.8`: Clip `preconditions` entries to `<= 160` UTF-8 bytes.
    if let Some(Value::Array(preconds)) = obj.get_mut("preconditions") {
        for item in preconds.iter_mut() {
            if let Some(s) = item.as_str()
                && s.len() > 160
            {
                *item = Value::String(crate::tools::clip_utf8_bytes(s, 160));
            }
        }
    }
    // `v4.6.8`: Pre-check `harness_command` leading host binary against available sandbox runtimes.
    if let Some(hcmd) = obj
        .get("harness_command")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(bin) = extract_leading_command_binary(hcmd)
        && broker.is_host_runtime_available(&bin) == Some(false)
    {
        return Err(format!(
            "Rejected static_code_proof.harness_command: host binary '{bin}' is NOT available in this sandbox ({}). Rewrite `harness_command` using an installed runtime (e.g. `python3` or `node`) or omit `harness_command` for pure static verification.",
            broker.render_host_runtimes_summary()
        ));
    }
    if let Some(Value::Array(spans)) = obj.get_mut("trace_spans") {
        for item in spans.iter_mut() {
            let Some(sm) = item.as_object_mut() else {
                continue;
            };
            rename_if_missing(sm, "path", "file_path");
            rename_if_missing(sm, "file", "file_path");
            rename_if_missing(sm, "line", "start_line");
            rename_if_missing(sm, "end", "end_line");
            rename_if_missing(sm, "repo", "repo_target_id");
            rename_if_missing(sm, "repo_id", "repo_target_id");
            if let Some(role) = sm
                .get("role")
                .and_then(Value::as_str)
                .map(|r| r.trim().to_ascii_lowercase())
            {
                let norm_role = match role.as_str() {
                    "guard" | "check" | "sanitizer" | "filter" | "auth" => "guard_check",
                    "prop" | "transform" | "helper" => "propagator",
                    "entry" | "input" | "entrypoint" => "source",
                    "configuration" | "schema" => "config",
                    other => other,
                };
                sm.insert("role".into(), json!(norm_role));
            }
            let span_rid = sm
                .get("repo_target_id")
                .and_then(Value::as_str)
                .map(|s| s.trim().trim_start_matches("repo:").to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref srid) = span_rid {
                sm.insert("repo_target_id".into(), json!(srid));
            }
            let eff_rid = span_rid.as_deref().or(resolved_rid.as_deref());
            if let Some(fp) = sm
                .get("file_path")
                .and_then(Value::as_str)
                .map(|s| clean_repo_rel_path(s, eff_rid))
            {
                sm.insert("file_path".into(), json!(fp));
            }
            if !sm.contains_key("end_line")
                && let Some(sl) = sm.get("start_line").cloned()
            {
                sm.insert("end_line".into(), sl);
            }
            if let (Some(sl), Some(el)) = (
                sm.get("start_line").and_then(Value::as_u64),
                sm.get("end_line").and_then(Value::as_u64),
            ) && sl >= 1
                && el > sl.saturating_add(119)
            {
                sm.insert("end_line".into(), json!(sl.saturating_add(119)));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct StepBindingRecord {
    canonical_prefix: String,
    step_idx: usize,
    step_id: Option<String>,
    vars: BTreeSet<String>,
    pointer_to_var: BTreeMap<String, String>,
}

fn normalize_declared_json_pointer(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty()
        || t.starts_with("html_csrf:")
        || t.starts_with("header:")
        || t.starts_with("cookie:")
    {
        return None;
    }
    if t.starts_with('/') {
        Some(t.to_string())
    } else {
        Some(format!("/{t}"))
    }
}

fn dot_or_bracket_path_to_json_pointer(raw_path: &str) -> Option<String> {
    let trimmed = raw_path.trim().trim_start_matches(['.', '/']);
    if trimmed.is_empty() {
        return None;
    }
    let mut segments: Vec<String> = Vec::new();
    for part in trimmed.split(['.', '/']) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let mut rest = p;
        while let Some(b_open) = rest.find('[') {
            let head = rest[..b_open].trim();
            if !head.is_empty() {
                segments.push(head.to_string());
            }
            let after = &rest[b_open + 1..];
            let b_close = after.find(']')?;
            let idx_tok = after[..b_close].trim().trim_matches(['\'', '"']);
            if !idx_tok.is_empty() {
                segments.push(idx_tok.to_string());
            }
            rest = &after[b_close + 1..];
        }
        let tail = rest.trim();
        if !tail.is_empty() {
            segments.push(tail.to_string());
        }
    }
    (!segments.is_empty()).then(|| format!("/{}", segments.join("/")))
}

fn match_step_ref_index(step_ref: &str, rec: &StepBindingRecord) -> bool {
    let sr = step_ref.trim();
    if sr.is_empty() {
        return false;
    }
    if rec.step_id.as_deref() == Some(sr) {
        return true;
    }
    let idx_s = rec.step_idx.to_string();
    sr == format!("s{idx_s}")
        || sr == format!("step{idx_s}")
        || sr == format!("step_{idx_s}")
        || sr == format!("steps.{idx_s}")
        || sr == format!("steps[{idx_s}]")
}

fn split_step_ref_and_tail(raw_key: &str) -> Option<(&str, &str)> {
    let t = raw_key.trim();
    if let Some(after_steps) = t.strip_prefix("steps.") {
        let (idx_part, tail) = after_steps.split_once('.')?;
        if !idx_part.is_empty() && idx_part.bytes().all(|b| b.is_ascii_digit()) {
            let prefix_len = "steps.".len() + idx_part.len();
            return Some((&t[..prefix_len], tail));
        }
    }
    t.split_once('.')
}

/// Conservatively canonicalize step-qualified aliases (`{{s0.var}}`, `{{step_0.var}}`,
/// `{{steps.0.var}}`, `{{steps[0].var}}`, `{{<step_id>.var}}`, and `{{steps.0.response.body.<ptr>}}`
/// ONLY when `/<ptr>` is already explicitly declared in step `0`'s `extract_json_pointers`, `v4.5.1` `C1` & `R1`).
fn resolve_canonical_step_var_key(
    raw_key: &str,
    available: &[StepBindingRecord],
) -> Option<String> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed,
            "random_uuid" | "random_slug" | "race_idx" | "race_uuid"
        )
        || trimmed.starts_with("graph:")
    {
        return None;
    }
    let (step_ref, tail) = split_step_ref_and_tail(trimmed)?;
    let rec = available
        .iter()
        .rev()
        .find(|r| match_step_ref_index(step_ref, r))?;

    // 1. Direct variable match (`{{s0.token}}`, `{{steps[0].token}}`, `{{login.token}}` -> `step0.token` or `token`).
    if rec.vars.contains(tail) {
        return Some(if rec.canonical_prefix.is_empty() {
            tail.to_string()
        } else {
            format!("{}.{tail}", rec.canonical_prefix)
        });
    }

    // 2. Conservative response-body JSON path match (`R1`: ONLY resolves if `/<path>` is ALREADY
    //    declared in `rec.pointer_to_var`; NEVER silently injects undeclared extractors).
    let body_tail = tail
        .strip_prefix("response.body.")
        .or_else(|| tail.strip_prefix("response.body/"))
        .or_else(|| tail.strip_prefix("response.json."))
        .or_else(|| tail.strip_prefix("response.json/"))
        .or_else(|| tail.strip_prefix("body."))
        .or_else(|| tail.strip_prefix("body/"))
        .or_else(|| tail.strip_prefix("json."))
        .or_else(|| tail.strip_prefix("json/"))?;
    let norm_ptr = dot_or_bracket_path_to_json_pointer(body_tail)?;
    let declared_var = rec.pointer_to_var.get(&norm_ptr)?;
    Some(if rec.canonical_prefix.is_empty() {
        declared_var.clone()
    } else {
        format!("{}.{declared_var}", rec.canonical_prefix)
    })
}

fn rewrite_template_str_bindings(raw: &str, available: &[StepBindingRecord]) -> String {
    if !raw.contains("{{") {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str("{{");
            rest = after;
            break;
        };
        let key = after[..close].trim();
        if let Some(canon) = resolve_canonical_step_var_key(key, available) {
            out.push_str("{{");
            out.push_str(&canon);
            out.push_str("}}");
        } else {
            out.push_str("{{");
            out.push_str(&after[..close]);
            out.push_str("}}");
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

fn rewrite_single_step_bindings(step: &mut HttpSequenceStep, available: &[StepBindingRecord]) {
    step.url = rewrite_template_str_bindings(&step.url, available);
    for hv in step.headers.values_mut() {
        *hv = rewrite_template_str_bindings(hv, available);
    }
    if let Some(ref mut b) = step.body {
        *b = rewrite_template_str_bindings(b, available);
    }
    if let Some(ref mut n) = step.expect_body_contains {
        *n = rewrite_template_str_bindings(n, available);
    }
    if let Some(ref mut n) = step.expect_body_not_contains {
        *n = rewrite_template_str_bindings(n, available);
    }
    if let Some(ref mut h) = step.expect_header_contains {
        *h = rewrite_template_str_bindings(h, available);
    }
    for val in step.expect_json_pointer_equals.values_mut() {
        if let Some(s) = val.as_str() {
            *val = Value::String(rewrite_template_str_bindings(s, available));
        }
    }
    for var_ref in step.expect_json_pointer_ne_var.values_mut() {
        if let Some(canon) = resolve_canonical_step_var_key(var_ref, available) {
            *var_ref = canon;
        }
    }
}

fn build_step_binding_record(
    idx: usize,
    step: &HttpSequenceStep,
    use_unqualified_prefix: bool,
) -> StepBindingRecord {
    let mut vars = BTreeSet::new();
    let mut pointer_to_var = BTreeMap::new();
    for (var_name, raw_expr) in &step.extract_json_pointers {
        vars.insert(var_name.clone());
        if let Some(norm_ptr) = normalize_declared_json_pointer(raw_expr) {
            pointer_to_var
                .entry(norm_ptr)
                .or_insert_with(|| var_name.clone());
        }
    }
    StepBindingRecord {
        canonical_prefix: if use_unqualified_prefix {
            String::new()
        } else {
            format!("step{idx}")
        },
        step_idx: idx,
        step_id: step
            .step_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        vars,
        pointer_to_var,
    }
}

fn canonicalize_verification_spec_bindings(spec: &mut VerificationSpec) {
    match spec {
        VerificationSpec::HttpSequence { steps } => {
            let mut available = Vec::with_capacity(steps.len());
            for (idx, step) in steps.iter_mut().enumerate() {
                rewrite_single_step_bindings(step, &available);
                available.push(build_step_binding_record(idx, step, false));
            }
        }
        VerificationSpec::HttpRace {
            setup_steps,
            race_requests,
            verify_steps,
            ..
        } => {
            let mut setup_local = Vec::with_capacity(setup_steps.len());
            for (idx, step) in setup_steps.iter_mut().enumerate() {
                rewrite_single_step_bindings(step, &setup_local);
                setup_local.push(build_step_binding_record(idx, step, false));
            }
            // Across phase boundaries (`setup_steps -> race_requests / verify_steps`), rewrite to
            // unqualified `{{var}}` so `verify_steps`'s own `step0.*` index namespace never collides.
            let setup_cross_phase: Vec<StepBindingRecord> = setup_steps
                .iter()
                .enumerate()
                .map(|(idx, s)| build_step_binding_record(idx, s, true))
                .collect();
            for step in race_requests.iter_mut() {
                rewrite_single_step_bindings(step, &setup_cross_phase);
            }
            let mut verify_available = setup_cross_phase;
            for (idx, step) in verify_steps.iter_mut().enumerate() {
                rewrite_single_step_bindings(step, &verify_available);
                verify_available.push(build_step_binding_record(idx, step, false));
            }
        }
        VerificationSpec::AsyncOob { trigger_spec, .. } => {
            canonicalize_verification_spec_bindings(trigger_spec);
        }
        VerificationSpec::AsyncStatePoll {
            trigger_steps,
            witness_steps,
            negative_control_step,
            ..
        } => {
            let mut trig_local = Vec::with_capacity(trigger_steps.len());
            for (idx, step) in trigger_steps.iter_mut().enumerate() {
                rewrite_single_step_bindings(step, &trig_local);
                trig_local.push(build_step_binding_record(idx, step, false));
            }
            let trig_cross_phase: Vec<StepBindingRecord> = trigger_steps
                .iter()
                .enumerate()
                .map(|(idx, s)| build_step_binding_record(idx, s, true))
                .collect();
            let mut wit_available = trig_cross_phase;
            for (idx, step) in witness_steps.iter_mut().enumerate() {
                rewrite_single_step_bindings(step, &wit_available);
                wit_available.push(build_step_binding_record(idx, step, false));
            }
            if let Some(nc) = negative_control_step.as_deref_mut() {
                rewrite_single_step_bindings(nc, &wit_available);
            }
        }
        _ => {}
    }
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
    // If multiple comma-separated targets were passed at top level (outside `{...}` brace groups),
    // keep the primary canonical target while preserving `{a,b,c}` brace-group expansion!
    let mut top_comma_idx: Option<usize> = None;
    let mut scan_depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '{' => scan_depth += 1,
            '}' => scan_depth = scan_depth.saturating_sub(1),
            ',' if scan_depth == 0 => {
                top_comma_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    if let Some(cidx) = top_comma_idx {
        let p = s[..cidx].trim();
        if !p.is_empty() {
            s = p;
        }
    }
    // Replace spaces inside `{...}` template placeholders (e.g. `{forged JWT}` -> `{forged_JWT}`).
    let mut normalized = String::with_capacity(s.len());
    let mut brace_depth = 0usize;
    for ch in s.chars() {
        match ch {
            '{' => {
                brace_depth += 1;
                normalized.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                normalized.push(ch);
            }
            c if c.is_whitespace() && brace_depth > 0 => {
                normalized.push('_');
            }
            c => normalized.push(c),
        }
    }
    normalized
}

/// True when an initial step URL looks like an authentication/session bootstrap endpoint
/// (`/login`, `/signin`, `/token`, `/oauth`, `/session`, `/csrf`) rather than a business resource (`R1`).
fn is_auth_bootstrap_step_url(raw_u: &str) -> bool {
    let sanitized = holmes_kernel::sanitize_sequence_template_url(raw_u);
    let Ok(parsed) = url::Url::parse(sanitized.trim()) else {
        return false;
    };
    let path_lc = parsed.path().to_ascii_lowercase();
    path_lc.split('/').filter(|seg| !seg.is_empty()).any(|seg| {
        matches!(
            seg,
            "login"
                | "signin"
                | "sign-in"
                | "token"
                | "oauth"
                | "oidc"
                | "sso"
                | "session"
                | "sessions"
                | "csrf"
                | "refresh"
        )
    })
}

/// True when `step` at `(idx, total_len)` inside `HttpSequence` is a claim-bearing effect or
/// witness step eligible to anchor `finding.target` (`WS1.1` & `R1` — pure prerequisite/setup
/// steps at `idx == 0` cannot anchor `finding.target` alone).
fn is_claim_bearing_sequence_step(
    idx: usize,
    total_len: usize,
    step: &holmes_kernel::HttpSequenceStep,
) -> bool {
    let m_up = step.method.trim().to_ascii_uppercase();
    let is_mutating = matches!(m_up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    let has_strong_witness = step_carries_strong_bac_witness(step)
        || step
            .expect_body_not_contains
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    if idx == 0 && total_len >= 2 {
        // Step 0 is eligible as an attack anchor ONLY when it mutates a non-auth-bootstrap
        // resource without merely minting extracted tokens/IDs for downstream steps (`R1`).
        return is_mutating
            && step.extract_json_pointers.is_empty()
            && !is_auth_bootstrap_step_url(&step.url);
    }

    is_mutating || has_strong_witness || idx + 1 == total_len
}

pub(super) fn validate_verification_target_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    spec: &VerificationSpec,
) -> std::result::Result<(), String> {
    let sanitized_target = sanitize_finding_target_input(target_raw);
    let target_raw = sanitized_target.as_str();
    match spec {
        VerificationSpec::HttpReplay {
            url,
            negative_control_url,
            ..
        } => {
            let clean_pos = holmes_kernel::sanitize_sequence_template_url(url);
            validate_single_verification_url_binding(state, target_raw, &clean_pos)?;
            if let Some(neg_u) = negative_control_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let clean_neg = holmes_kernel::sanitize_sequence_template_url(neg_u);
                validate_verification_url_in_scope(state, &clean_neg)?;
            }
            Ok(())
        }
        VerificationSpec::BrowserCheck { start_url, .. } => {
            validate_single_verification_url_binding(state, target_raw, start_url)
        }
        VerificationSpec::HttpSequence { steps } => {
            // 1. Universal Scope Containment: EVERY step must belong to authorized Case Scope (`WS1.1`).
            let mut sanitized_urls = Vec::with_capacity(steps.len());
            for s in steps {
                let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                validate_verification_url_in_scope(state, &clean_u)?;
                sanitized_urls.push(clean_u);
            }
            // 2. Existential Claim-Bearing Effect/Witness Anchor (`WS1.1` & `R1`):
            //    At least one non-setup effect/witness step MUST match `finding.target`.
            let mut last_mismatch_err: Option<String> = None;
            let mut anchored_on_effect = false;
            for (idx, (step, clean_u)) in steps.iter().zip(sanitized_urls.iter()).enumerate() {
                if !is_claim_bearing_sequence_step(idx, steps.len(), step) {
                    continue;
                }
                match validate_url_matches_finding_target(target_raw, clean_u) {
                    Ok(()) => {
                        anchored_on_effect = true;
                        break;
                    }
                    Err(e) => {
                        if last_mismatch_err.is_none() {
                            last_mismatch_err = Some(e);
                        }
                    }
                }
            }
            if anchored_on_effect {
                Ok(())
            } else {
                Err(last_mismatch_err.unwrap_or_else(|| {
                    format!(
                        "http_sequence has no claim-bearing effect/witness step matching finding target '{target_raw}' (setup-only step 0 cannot anchor target alone)"
                    )
                }))
            }
        }
        VerificationSpec::HttpRace {
            setup_steps,
            race_requests,
            verify_steps,
            ..
        } => {
            // 1. Universal Scope Containment across setup, race, and verify steps.
            for s in setup_steps
                .iter()
                .chain(race_requests.iter())
                .chain(verify_steps.iter())
            {
                let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                validate_verification_url_in_scope(state, &clean_u)?;
            }
            // 2. Existential Effect/Witness Anchor (`R1`): `setup_steps` can NEVER anchor
            //    `finding.target`; at least one `race_request` or `verify_step` must match!
            let mut last_err: Option<String> = None;
            for s in race_requests.iter().chain(verify_steps.iter()) {
                let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                match validate_url_matches_finding_target(target_raw, &clean_u) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                format!(
                    "http_race has no race_requests or verify_steps matching finding target '{target_raw}' (setup_steps cannot anchor target)"
                )
            }))
        }
        VerificationSpec::AsyncOob { trigger_spec, .. } => {
            validate_verification_target_binding(state, target_raw, trigger_spec)
        }
        VerificationSpec::AsyncStatePoll {
            trigger_steps,
            witness_steps,
            negative_control_step,
            ..
        } => {
            for s in trigger_steps
                .iter()
                .chain(witness_steps.iter())
                .chain(negative_control_step.iter().map(AsRef::as_ref))
            {
                let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                validate_verification_url_in_scope(state, &clean_u)?;
            }
            let mut last_err: Option<String> = None;
            for (idx, s) in trigger_steps.iter().enumerate() {
                let is_setup_only = idx == 0
                    && trigger_steps.len() > 1
                    && (!matches!(
                        s.method.trim().to_ascii_uppercase().as_str(),
                        "POST" | "PUT" | "PATCH" | "DELETE"
                    ) || !s.extract_json_pointers.is_empty()
                        || is_auth_bootstrap_step_url(&s.url));
                if is_setup_only {
                    continue;
                }
                let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                match validate_url_matches_finding_target(target_raw, &clean_u) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
            for s in witness_steps {
                let clean_u = holmes_kernel::sanitize_sequence_template_url(&s.url);
                match validate_url_matches_finding_target(target_raw, &clean_u) {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if last_err.is_none() {
                            last_err = Some(e);
                        }
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                format!(
                    "async_state_poll has no non-setup trigger_steps or witness_steps matching finding target '{target_raw}'"
                )
            }))
        }
        VerificationSpec::StaticCodeProof {
            repo_target_id,
            trace_spans,
            ..
        } => {
            let repo_key = format!("repo:{}", repo_target_id.trim().trim_start_matches("repo:"));
            if !state.targets.contains_key(&repo_key) {
                return Err(format!(
                    "static_code_proof repo_target_id '{repo_key}' is outside authorized Case Scope"
                ));
            }
            for sp in trace_spans {
                if let Some(ref sp_rid) = sp.repo_target_id {
                    let sp_key = format!("repo:{}", sp_rid.trim().trim_start_matches("repo:"));
                    if !state.targets.contains_key(&sp_key) {
                        return Err(format!(
                            "static_code_proof trace_span repo_target_id '{sp_key}' is outside authorized Case Scope"
                        ));
                    }
                }
            }
            // `v4.6.8`: Greybox findings may set `target` to an in-scope `http(s)://` URL while
            // proving root cause via an in-scope `StaticCodeProof`.
            if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                validate_verification_url_in_scope(state, target_raw)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(super) fn validate_verification_url_in_scope(
    state: &holmes_kernel::CaseState,
    raw_u: &str,
) -> std::result::Result<(String, Option<u16>), String> {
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
    Ok((spec_host, spec_port))
}

pub(super) fn validate_url_matches_finding_target(
    target_raw: &str,
    raw_u: &str,
) -> std::result::Result<(), String> {
    let sanitized_target = sanitize_finding_target_input(target_raw);
    let ft = sanitized_target.trim();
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
    let parsed_spec = url::Url::parse(raw_u.trim())
        .map_err(|e| format!("verification URL '{raw_u}' is invalid: {e}"))?;
    let spec_host = parsed_spec
        .host_str()
        .ok_or_else(|| format!("verification URL '{raw_u}' has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let spec_port = parsed_spec.port_or_known_default();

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

pub(super) fn validate_single_verification_url_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    raw_u: &str,
) -> std::result::Result<(), String> {
    validate_verification_url_in_scope(state, raw_u)?;
    validate_url_matches_finding_target(target_raw, raw_u)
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
            let first_weak = steps.iter().enumerate().find_map(|(idx, step)| {
                step.expect_body_contains
                    .as_deref()
                    .filter(|n| is_weak_structural_bac_needle(n))
                    .map(|n| (idx, n))
            });
            if let Some((bad_idx, bad_needle)) = first_weak {
                let has_mutation_witness = sequence_satisfies_state_mutation_witness(steps);
                let any_strong_step = steps.iter().any(step_carries_strong_bac_witness);
                let has_status_diff = sequence_has_status_differential(steps);
                let last_step = steps.last().expect("2..=4 steps checked by validate()");
                let last_is_readonly = matches!(
                    last_step.method.trim().to_ascii_uppercase().as_str(),
                    "GET" | "HEAD"
                );
                let last_is_weak_only = last_step
                    .expect_body_contains
                    .as_deref()
                    .is_some_and(is_weak_structural_bac_needle)
                    && last_step
                        .expect_header_contains
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty())
                    && last_step.expect_json_pointer_equals.is_empty()
                    && last_step.expect_json_pointer_ne_var.is_empty();
                let has_valid_readback_witness =
                    any_strong_step && (!last_is_readonly || !last_is_weak_only || has_status_diff);
                if !has_mutation_witness && !has_valid_readback_witness {
                    return Err(format!(
                        "Rejected by Truth Gate #2: `{class:?}` http_sequence step {bad_idx} `expect_body_contains` ('{bad_needle}') is a generic JSON key or structural token without a strong readback/state-mutation witness step. Supply a victim-specific literal, `{{{{random_slug}}}}`, `{{{{extracted_var}}}}`, `expect_json_pointer_equals`, `expect_json_pointer_ne_var`, or status transition (e.g. 200 -> 204 -> 404) on the witness step."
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

fn is_readonly_rpc_negative_control(
    url: &str,
    neg_url: &str,
    claim_kind: Option<holmes_kernel::FindingClaimKind>,
) -> bool {
    if claim_kind == Some(holmes_kernel::FindingClaimKind::Mutate) {
        return false;
    }
    let raw = if !neg_url.trim().is_empty() {
        neg_url
    } else {
        url
    };
    let path_lc = url::Url::parse(raw)
        .map(|u| u.path().to_ascii_lowercase())
        .unwrap_or_else(|_| raw.to_ascii_lowercase());
    let segments: Vec<&str> = path_lc
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let has_mutating_verb = segments.iter().any(|seg| {
        let words: Vec<&str> = seg
            .split(['-', '_', '.'])
            .filter(|w| !w.is_empty())
            .collect();
        [
            "signup", "register", "create", "add", "insert", "update", "edit", "modify", "delete",
            "remove", "drop", "reset", "upload", "import", "bind", "unbind", "approve", "reject",
            "submit", "pay", "transfer", "send",
        ]
        .iter()
        .any(|verb| {
            *seg == *verb
                || words.iter().any(|w| *w == *verb)
                || seg.starts_with(verb)
                || seg.ends_with(verb)
        })
    });
    if has_mutating_verb {
        return false;
    }
    if claim_kind == Some(holmes_kernel::FindingClaimKind::Read) {
        return true;
    }
    let last_seg = segments.last().copied().unwrap_or("");
    let last_words: Vec<&str> = last_seg
        .split(['-', '_', '.'])
        .filter(|w| !w.is_empty())
        .collect();
    [
        "list", "query", "search", "get", "detail", "details", "info", "stat", "stats", "count",
        "history", "view", "select", "page", "fetch", "lookup", "export", "profile", "status",
    ]
    .iter()
    .any(|kw| {
        last_seg == *kw
            || last_words.iter().any(|w| *w == *kw)
            || last_seg.starts_with(kw)
            || last_seg.ends_with(kw)
    })
}

    // v4.2.3 P2.10: Non-GET/HEAD/OPTIONS negative control MUST use run-scoped random templates
    // (exempting verified read-only POST-RPC query endpoints such as `/webapi/*/list`, `v4.6.9`).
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
        if !matches!(eff_neg_m.as_str(), "GET" | "HEAD" | "OPTIONS")
            && !is_readonly_rpc_negative_control(url, neg_u, claim_kind)
        {
            let has_rand = neg_u.contains("{{random_slug}}")
                || neg_u.contains("{{random_uuid}}")
                || negative_control_body.as_deref().is_some_and(|b| {
                    b.contains("{{random_slug}}") || b.contains("{{random_uuid}}")
                });
            if !has_rand {
                return Err(format!(
                    "Rejected by Truth Gate #2 (v4.2.3 P2.10): non-GET/HEAD/OPTIONS negative control (`{eff_neg_m}`) mutates state on replay and MUST include `{{{{random_slug}}}}` or `{{{{random_uuid}}}}` in `negative_control_url` or `negative_control_body` so repeated verification runs never fail on duplicate-key/409 collisions (for read-only POST-RPC query endpoints, set `claim_kind=\"read\"`)."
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

fn step_carries_strong_bac_witness(step: &holmes_kernel::HttpSequenceStep) -> bool {
    let strong_body = step
        .expect_body_contains
        .as_deref()
        .map(str::trim)
        .is_some_and(|n| !n.is_empty() && (!is_weak_structural_bac_needle(n) || n.contains("{{")));
    let strong_hdr = step
        .expect_header_contains
        .as_deref()
        .map(str::trim)
        .is_some_and(|h| !h.is_empty());
    strong_body
        || strong_hdr
        || !step.expect_json_pointer_ne_var.is_empty()
        || !step.expect_json_pointer_equals.is_empty()
}

fn sequence_has_status_differential(steps: &[holmes_kernel::HttpSequenceStep]) -> bool {
    let mut first_status: Option<u16> = None;
    for st in steps.iter().filter_map(|s| s.expect_status) {
        match first_status {
            None => first_status = Some(st),
            Some(prev) if prev != st => return true,
            Some(_) => {}
        }
    }
    false
}

fn canonicalize_resource_id_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
    {
        let base = inner
            .trim()
            .rsplit_once('.')
            .map(|(_, v)| v)
            .unwrap_or_else(|| inner.trim());
        return format!("{{{{{base}}}}}");
    }
    trimmed.to_ascii_lowercase()
}

fn looks_like_resource_id_segment(seg: &str) -> bool {
    let t = seg.trim();
    if t.is_empty() {
        return false;
    }
    if t.contains("{{") && t.contains("}}") {
        return true;
    }
    if matches!(
        t.to_ascii_lowercase().as_str(),
        "v1" | "v2" | "v3" | "v4" | "api" | "rest" | "graphql" | "rpc"
    ) {
        return false;
    }
    if t.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID / hex (>= 12 hex digits ignoring '-')
    let hex_digits = t.bytes().filter(|b| b.is_ascii_hexdigit()).count();
    if t.len() >= 12 && hex_digits >= 12 && t.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return true;
    }
    // Prefixed object IDs such as `proj-8801`, `org-victim-99`, `usr_1024`, `org-victim`
    if let Some((prefix, suffix)) = t.split_once(['-', '_'])
        && prefix.len() <= 8
        && !suffix.is_empty()
        && (suffix.bytes().any(|b| b.is_ascii_digit())
            || matches!(
                prefix.to_ascii_lowercase().as_str(),
                "org" | "proj" | "usr" | "user" | "acct" | "item" | "ord" | "doc" | "team"
            ))
    {
        return true;
    }
    false
}

struct ResourceUrlIdentity {
    origin: (String, String, Option<u16>),
    resource_nouns: Vec<String>,
    id_tokens: Vec<String>,
    query_ids: BTreeMap<String, String>,
}

fn extract_resource_url_identity(raw_url: &str) -> Option<ResourceUrlIdentity> {
    let san = holmes_kernel::sanitize_sequence_template_url(raw_url.trim());
    let parsed_san = url::Url::parse(&san).ok()?;
    let host = parsed_san.host_str()?.to_ascii_lowercase();
    let origin = (
        parsed_san.scheme().to_ascii_lowercase(),
        host,
        parsed_san.port_or_known_default(),
    );

    let without_frag = raw_url.trim().split('#').next().unwrap_or("");
    let (before_q, query_opt) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };
    let path_part = before_q
        .find("://")
        .and_then(|i| before_q[i + 3..].find('/').map(|j| &before_q[i + 3 + j..]))
        .unwrap_or("/");

    let mut resource_nouns = Vec::new();
    let mut id_tokens = Vec::new();
    for seg in path_part.split('/').filter(|s| !s.is_empty()) {
        if looks_like_resource_id_segment(seg) {
            id_tokens.push(canonicalize_resource_id_token(seg));
        } else {
            let lc = seg.to_ascii_lowercase();
            if !matches!(
                lc.as_str(),
                "api" | "v1" | "v2" | "v3" | "v4" | "rest" | "public" | "internal"
            ) {
                resource_nouns.push(lc);
            }
        }
    }

    let mut query_ids = BTreeMap::new();
    if let Some(q) = query_opt {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                if (kl == "id" || kl.ends_with("_id") || kl.ends_with("id")) && !v.trim().is_empty()
                {
                    query_ids.insert(kl, canonicalize_resource_id_token(v));
                }
            }
        }
    }

    Some(ResourceUrlIdentity {
        origin,
        resource_nouns,
        id_tokens,
        query_ids,
    })
}

/// True iff two steps target the same origin + compatible resource family without conflicting
/// concrete object IDs (`v4.5.1` `C2` & `R2`: prevents cross-object false pass on Witness C/D).
fn steps_bind_same_resource_identity(url_a: &str, url_b: &str) -> bool {
    let (Some(id_a), Some(id_b)) = (
        extract_resource_url_identity(url_a),
        extract_resource_url_identity(url_b),
    ) else {
        return false;
    };
    if id_a.origin != id_b.origin {
        return false;
    }
    if let (Some(n_a), Some(n_b)) = (id_a.resource_nouns.first(), id_b.resource_nouns.first())
        && n_a != n_b
    {
        return false;
    }
    for (ia, ib) in id_a.id_tokens.iter().zip(id_b.id_tokens.iter()) {
        if ia != ib {
            return false;
        }
    }
    for (qk, va) in &id_a.query_ids {
        if let Some(vb) = id_b.query_ids.get(qk)
            && va != vb
        {
            return false;
        }
    }
    true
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
                || !steps_bind_same_resource_identity(&m_step.url, &r_step.url)
            {
                continue;
            }
            for (ptr, val) in &r_step.expect_json_pointer_equals {
                if !step_writes_pointer_or_value(m_step, ptr, val) {
                    continue;
                }
                let prior_diff_baseline = steps[..m_idx].iter().any(|b_step| {
                    steps_bind_same_resource_identity(&b_step.url, &r_step.url)
                        && b_step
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

    // Witness D: `expect_json_pointer_ne_var` proving pre-mutation baseline -> post-mutation readback change
    // on the same bound resource identity (`R2`).
    for (r_idx, r_step) in steps.iter().enumerate() {
        if r_step.expect_json_pointer_ne_var.is_empty() {
            continue;
        }
        for var_ref in r_step.expect_json_pointer_ne_var.values() {
            let base_var = var_ref
                .rsplit_once('.')
                .map(|(_, v)| v)
                .unwrap_or(var_ref.as_str());
            let baseline_idx = steps[..r_idx].iter().position(|b| {
                b.extract_json_pointers.contains_key(base_var)
                    && steps_bind_same_resource_identity(&b.url, &r_step.url)
            });
            if let Some(b_idx) = baseline_idx
                && steps[b_idx + 1..=r_idx].iter().any(|m| {
                    is_candidate_mutation_step(m)
                        && steps_bind_same_resource_identity(&m.url, &r_step.url)
                })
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
