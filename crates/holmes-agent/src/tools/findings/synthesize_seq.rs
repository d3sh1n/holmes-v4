use super::normalize_spec::{
    is_weak_structural_bac_needle, validate_http_replay_truth_gate_precheck,
    validate_verification_target_binding,
};
use crate::tools::clip_utf8_bytes;
use holmes_kernel::{CaseState, FindingClass, VerificationSpec};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
struct CapturedWireHttpArtifact {
    hash: String,
    method: String,
    url: String,
    req_headers: BTreeMap<String, String>,
    req_body: Option<String>,
    resp_status: u16,
    resp_headers: Vec<(String, String)>,
    resp_body: String,
    resp_body_full_len: u64,
    is_binary: bool,
}

fn load_captured_wire_http_artifact(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    hash: &str,
) -> Option<CapturedWireHttpArtifact> {
    let bytes = store.read_artifact(hash).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let req_obj = val.get("request")?.as_object()?;
    let resp_obj = val.get("response")?.as_object()?;
    let obs_opt = state.resolve_observation_by_artifact(hash);
    if let Some(ref obs) = obs_opt
        && !obs.on_wire
    {
        return None;
    }
    let method = req_obj
        .get("method")
        .and_then(Value::as_str)
        .or_else(|| obs_opt.as_ref().map(|o| o.method.as_str()))
        .unwrap_or("GET")
        .trim()
        .to_ascii_uppercase();
    let url = req_obj
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let mut req_headers = BTreeMap::new();
    if let Some(hm) = req_obj.get("headers").and_then(Value::as_object) {
        for (k, v) in hm {
            let kl = k.trim();
            if matches!(
                kl.to_ascii_lowercase().as_str(),
                "host" | "content-length" | "connection" | "accept-encoding"
            ) {
                continue;
            }
            if let Some(vs) = v.as_str()
                && !vs.contains("[REDACTED")
                && !vs.contains("***")
            {
                req_headers.insert(kl.to_string(), vs.to_string());
            }
        }
    }
    let req_body = req_obj
        .get("body")
        .and_then(Value::as_str)
        .or_else(|| req_obj.get("body_preview").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let resp_status = resp_obj
        .get("status")
        .and_then(Value::as_u64)
        .map(|s| s as u16)
        .or_else(|| obs_opt.as_ref().and_then(|o| o.status))?;
    let mut resp_headers = Vec::new();
    if let Some(rhm) = resp_obj.get("headers").and_then(Value::as_object) {
        for (k, v) in rhm {
            if let Some(vs) = v.as_str() {
                resp_headers.push((k.trim().to_string(), vs.to_string()));
            }
        }
    }
    let is_binary = resp_obj
        .get("is_binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let resp_body = if is_binary {
        String::new()
    } else {
        resp_obj
            .get("body")
            .and_then(Value::as_str)
            .or_else(|| resp_obj.get("body_preview").and_then(Value::as_str))
            .unwrap_or("")
            .to_string()
    };
    let resp_body_full_len = resp_obj
        .get("body_len")
        .and_then(Value::as_u64)
        .or_else(|| obs_opt.as_ref().map(|o| o.body_len))
        .unwrap_or(resp_body.len() as u64);
    Some(CapturedWireHttpArtifact {
        hash: hash.to_string(),
        method,
        url,
        req_headers,
        req_body,
        resp_status,
        resp_headers,
        resp_body,
        resp_body_full_len,
        is_binary,
    })
}

/// `v4.2.3` `P1.6` Step 0: 0-Token deterministic extraction of an exact on-wire HTTP replay
/// artifact for a `NeedsRepair` `HttpReplay` finding whose manually transcribed payload/signature
/// failed Tier-1 while a genuine 2xx/matching wire artifact on the exact `(method, origin, path_template)`
/// already sits in `finding.artifact_hashes`.
pub(crate) fn try_extract_step0_original_artifact_replay(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    finding: &holmes_kernel::Finding,
) -> Option<VerificationSpec> {
    if finding.status != holmes_kernel::FindingStatus::Candidate
        || finding.artifact_hashes.is_empty()
    {
        return None;
    }
    let VerificationSpec::HttpReplay {
        method: ref failed_method,
        url: ref failed_url,
        expect_status: failed_expect_status,
        expect_body_contains: ref failed_body_needle,
        expect_header_contains: ref failed_hdr_needle,
        negative_control_url: ref nc_url,
        negative_control_method: ref nc_method,
        negative_control_headers: ref nc_headers,
        negative_control_body: ref nc_body,
        negative_control_must_not_contain: ref nc_body_not,
        negative_control_must_not_contain_header: ref nc_hdr_not,
        object_id_location: ref obj_loc,
        sentinel_object_id: ref sent_id,
        ..
    } = finding.verification
    else {
        return None;
    };
    let req_method = failed_method.trim().to_ascii_uppercase();
    if req_method == "DELETE" {
        return None;
    }
    let req_origin = holmes_kernel::normalize_web_origin_url(failed_url)?;
    let req_path_tmpl = holmes_kernel::endpoint_path_template(failed_url);

    let mut tried_hashes: BTreeSet<String> = BTreeSet::new();
    tried_hashes.insert(finding.verification.canonical_hash());
    for r in &finding.verifications {
        if let Some(ref h) = r.verification_hash {
            tried_hashes.insert(h.clone());
        }
    }

    let risk_class = if matches!(req_method.as_str(), "GET" | "HEAD" | "OPTIONS") {
        holmes_kernel::RiskActionClass::NetworkRead
    } else {
        holmes_kernel::RiskActionClass::NetworkWrite
    };

    for hash in &finding.artifact_hashes {
        let Some(ex) = load_captured_wire_http_artifact(store, state, hash) else {
            continue;
        };
        if !ex.method.trim().eq_ignore_ascii_case(&req_method) {
            continue;
        }
        if holmes_kernel::normalize_web_origin_url(&ex.url).as_deref() != Some(req_origin.as_str())
        {
            continue;
        }
        if holmes_kernel::endpoint_path_template(&ex.url) != req_path_tmpl {
            continue;
        }
        let Ok(parsed_url) = url::Url::parse(&ex.url) else {
            continue;
        };
        let host = parsed_url.host_str().unwrap_or("");
        if state.policy.denied_by(host, parsed_url.path()).is_some()
            || state.policy.held_by(host, parsed_url.path()).is_some()
        {
            continue;
        }
        let pat_key = format!("{} {}", req_method, ex.url);
        if state.policy.evaluate_risk(risk_class, Some(&pat_key)) != holmes_kernel::RiskTier::Auto {
            continue;
        }
        let status_matches = match failed_expect_status {
            Some(st) if (200..400).contains(&st) => ex.resp_status == st,
            _ => (200..300).contains(&ex.resp_status),
        };
        if !status_matches {
            continue;
        }
        if let Some(h_needle) = failed_hdr_needle
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let hn_lc = h_needle.to_ascii_lowercase();
            let hdr_hit = ex
                .resp_headers
                .iter()
                .any(|(k, v)| format!("{k}: {v}").to_ascii_lowercase().contains(&hn_lc));
            if !hdr_hit {
                continue;
            }
        }
        let chosen_body_needle = if let Some(b_needle) = failed_body_needle
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            if !ex.resp_body.contains(b_needle) || is_weak_structural_bac_needle(b_needle) {
                continue;
            }
            Some(b_needle.to_string())
        } else if failed_hdr_needle
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            None
        } else {
            let Some(extracted) = extract_distinctive_body_needle(&ex.resp_body, finding.class)
            else {
                continue;
            };
            Some(extracted)
        };

        let with_nc = VerificationSpec::HttpReplay {
            method: ex.method.clone(),
            url: ex.url.clone(),
            headers: ex.req_headers.clone(),
            body: ex.req_body.clone(),
            expect_status: Some(ex.resp_status),
            expect_body_contains: chosen_body_needle.clone(),
            expect_header_contains: failed_hdr_needle.clone(),
            negative_control_url: nc_url.clone(),
            negative_control_method: nc_method.clone(),
            negative_control_headers: nc_headers.clone(),
            negative_control_body: nc_body.clone(),
            negative_control_must_not_contain: nc_body_not.clone(),
            negative_control_must_not_contain_header: nc_hdr_not.clone(),
            object_id_location: obj_loc.clone(),
            sentinel_object_id: sent_id.clone(),
        };
        let without_nc = VerificationSpec::HttpReplay {
            method: ex.method,
            url: ex.url,
            headers: ex.req_headers,
            body: ex.req_body,
            expect_status: Some(ex.resp_status),
            expect_body_contains: chosen_body_needle,
            expect_header_contains: failed_hdr_needle.clone(),
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: obj_loc.clone(),
            sentinel_object_id: sent_id.clone(),
        };
        for cand in [with_nc, without_nc] {
            if cand.validate().is_ok()
                && validate_verification_target_binding(state, &finding.target, &cand).is_ok()
                && validate_http_replay_truth_gate_precheck(
                    finding.class,
                    finding.claim_kind,
                    &cand,
                )
                .is_ok()
                && !tried_hashes.contains(&cand.canonical_hash())
            {
                return Some(cand);
            }
        }
    }
    None
}

fn urls_share_origin_and_path(a: &str, b: &str) -> bool {
    let Ok(ua) = url::Url::parse(a.trim()) else {
        return false;
    };
    let Ok(ub) = url::Url::parse(b.trim()) else {
        return false;
    };
    ua.host_str()
        .zip(ub.host_str())
        .is_some_and(|(ha, hb)| ha.eq_ignore_ascii_case(hb))
        && ua.port_or_known_default() == ub.port_or_known_default()
        && ua.path().trim_end_matches('/') == ub.path().trim_end_matches('/')
}

fn extract_distinctive_body_needle(body: &str, class: FindingClass) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.len() < 6 {
        return None;
    }
    let lc = trimmed.to_ascii_lowercase();
    if lc.starts_with("<!doctype html") || lc.starts_with("<html") {
        return None;
    }
    let is_bac = matches!(
        class,
        FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
    );
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let mut stack = vec![&val];
        while let Some(cur) = stack.pop() {
            match cur {
                Value::Object(map) => {
                    for (k, v) in map {
                        let kl = k.trim().to_ascii_lowercase();
                        if matches!(
                            kl.as_str(),
                            "ok" | "status"
                                | "code"
                                | "errno"
                                | "success"
                                | "msg"
                                | "message"
                                | "timestamp"
                                | "time"
                                | "request_id"
                                | "trace_id"
                        ) {
                            continue;
                        }
                        match v {
                            Value::String(s)
                                if (6..=96).contains(&s.trim().len())
                                    && !s.contains("[REDACTED")
                                    && !is_weak_structural_bac_needle(s)
                                    && body.contains(s.as_str()) =>
                            {
                                return Some(s.clone());
                            }
                            Value::Number(n) => {
                                let compact = format!("\"{k}\":{n}");
                                let spaced = format!("\"{k}\": {n}");
                                if body.contains(&compact)
                                    && !is_weak_structural_bac_needle(&compact)
                                {
                                    return Some(compact);
                                }
                                if body.contains(&spaced) && !is_weak_structural_bac_needle(&spaced)
                                {
                                    return Some(spaced);
                                }
                            }
                            Value::Bool(b) => {
                                let compact = format!("\"{k}\":{b}");
                                let spaced = format!("\"{k}\": {b}");
                                if body.contains(&compact)
                                    && !is_weak_structural_bac_needle(&compact)
                                {
                                    return Some(compact);
                                }
                                if body.contains(&spaced) && !is_weak_structural_bac_needle(&spaced)
                                {
                                    return Some(spaced);
                                }
                            }
                            Value::Object(_) | Value::Array(_) => stack.push(v),
                            _ => {}
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter().take(4) {
                        stack.push(item);
                    }
                }
                _ => {}
            }
        }
    }
    for line in trimmed.lines() {
        let l = line.trim();
        if (8..=120).contains(&l.len())
            && !l.contains("[REDACTED")
            && (!is_bac || !is_weak_structural_bac_needle(l))
        {
            return Some(l.to_string());
        }
    }
    None
}

pub(super) fn auto_synthesize_verification_from_artifacts(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    class: FindingClass,
    claim_kind: Option<holmes_kernel::FindingClaimKind>,
    target_raw: &str,
    resolved_hashes: &BTreeSet<String>,
    setup_chain: &[String],
) -> Option<VerificationSpec> {
    let mut exchanges: Vec<CapturedWireHttpArtifact> = resolved_hashes
        .iter()
        .filter_map(|h| load_captured_wire_http_artifact(store, state, h))
        .collect();
    if exchanges.is_empty() {
        return None;
    }
    // Prefer an exchange matching `target_raw` with a 2xx/3xx (or non-outer-gate) status and distinctive body.
    exchanges.sort_by_key(|ex| {
        let url_match =
            target_raw.starts_with("http") && urls_share_origin_and_path(&ex.url, target_raw);
        let good_status = (200..400).contains(&ex.resp_status);
        (!url_match, !good_status)
    });
    let primary_ex = exchanges.first()?.clone();

    // Multi-step `HttpSequence` synthesis (`v4.1.1`: evaluated BEFORE single-step body-needle bailout
    // so 2..=4 step state-transition sequences whose mutating step returns `"OK"` / `204` still synthesize!).
    if !setup_chain.is_empty() || exchanges.len() >= 2 {
        let mut seq_exchanges: Vec<CapturedWireHttpArtifact> = Vec::new();
        for sh in setup_chain {
            let resolved_sh = crate::tools::resolve_single_artifact_hash(state, sh);
            if let Some(ex) = load_captured_wire_http_artifact(store, state, &resolved_sh)
                && seq_exchanges.iter().all(|prev| prev.hash != ex.hash)
            {
                seq_exchanges.push(ex);
            }
        }
        if seq_exchanges.is_empty() && exchanges.len() >= 2 {
            for ex in &exchanges {
                if seq_exchanges.iter().all(|prev| prev.hash != ex.hash) {
                    seq_exchanges.push(ex.clone());
                }
            }
        } else if seq_exchanges
            .iter()
            .all(|prev| prev.hash != primary_ex.hash)
        {
            seq_exchanges.push(primary_ex.clone());
        }
        if seq_exchanges.len() > 4 {
            let keep_from = seq_exchanges.len() - 4;
            seq_exchanges = seq_exchanges.split_off(keep_from);
        }
        if seq_exchanges.len() >= 2 {
            let last_idx = seq_exchanges.len() - 1;
            let last_needle =
                extract_distinctive_body_needle(&seq_exchanges[last_idx].resp_body, class)
                    .or_else(|| extract_distinctive_body_needle(&primary_ex.resp_body, class));
            let resp_snapshots: Vec<(u16, String)> = seq_exchanges
                .iter()
                .map(|ex| (ex.resp_status, ex.resp_body.clone()))
                .collect();
            let mut steps: Vec<holmes_kernel::HttpSequenceStep> = seq_exchanges
                .into_iter()
                .enumerate()
                .map(|(idx, ex)| holmes_kernel::HttpSequenceStep {
                    step_id: None,
                    method: ex.method,
                    url: ex.url,
                    auth_profile: None,
                    headers: ex.req_headers,
                    body: ex.req_body,
                    expect_status: Some(ex.resp_status),
                    expect_body_contains: if idx == last_idx {
                        last_needle.clone()
                    } else {
                        None
                    },
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                    expect_json_pointer_equals: Default::default(),
                    expect_json_pointer_ne_var: Default::default(),
                    ..Default::default()
                })
                .collect();
            wire_sequence_dynamic_json_pointers(&resp_snapshots, &mut steps, class);
            let seq_spec = VerificationSpec::HttpSequence { steps };
            if validate_verification_target_binding(state, target_raw, &seq_spec).is_ok()
                && validate_http_replay_truth_gate_precheck(class, claim_kind, &seq_spec).is_ok()
            {
                return Some(seq_spec);
            }
        }
    }

    if primary_ex.resp_status >= 400
        && matches!(
            class,
            FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
        )
    {
        return None;
    }
    let needle = extract_distinctive_body_needle(&primary_ex.resp_body, class)?;

    let replay_spec = VerificationSpec::HttpReplay {
        method: primary_ex.method,
        url: primary_ex.url,
        headers: primary_ex.req_headers,
        body: primary_ex.req_body,
        expect_status: Some(primary_ex.resp_status),
        expect_body_contains: Some(needle),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    if validate_verification_target_binding(state, target_raw, &replay_spec).is_ok()
        && validate_http_replay_truth_gate_precheck(class, claim_kind, &replay_spec).is_ok()
    {
        Some(replay_spec)
    } else {
        None
    }
}

fn is_blacklisted_sequence_metadata_key(key: &str) -> bool {
    let kl = key.trim().to_ascii_lowercase();
    kl.is_empty()
        || kl.ends_with("_at")
        || matches!(
            kl.as_str(),
            "code"
                | "errno"
                | "errcode"
                | "status"
                | "status_code"
                | "http_status"
                | "ok"
                | "success"
                | "total"
                | "count"
                | "page"
                | "per_page"
                | "page_size"
                | "size"
                | "limit"
                | "offset"
                | "msg"
                | "message"
                | "error"
                | "detail"
                | "reason"
                | "type"
                | "kind"
                | "role"
                | "method"
                | "path"
                | "url"
                | "version"
                | "timestamp"
                | "time"
                | "ttl"
                | "expires_in"
                | "amount"
                | "price"
                | "balance"
                | "fee"
                | "rate"
                | "currency"
        )
}

fn sanitize_sequence_var_name(key_name: &str) -> String {
    let mut out = String::with_capacity(key_name.len().min(48));
    let mut prev_underscore = false;
    for ch in key_name.trim().chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_uppercase() {
            if !out.is_empty() && !prev_underscore {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_underscore = false;
        } else if !out.is_empty() && !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "extracted_id".to_string()
    } else {
        out
    }
}

fn collect_response_json_pointer_scalars(
    val: &Value,
    ptr_prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String, String, bool)>,
) {
    if depth > 8 || out.len() >= 64 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let escaped_k = k.replace('~', "~0").replace('/', "~1");
                let ptr = format!("{ptr_prefix}/{escaped_k}");
                if ptr.len() <= 256 && !is_blacklisted_sequence_metadata_key(k) {
                    match v {
                        Value::String(s) => {
                            let valid_shape = s.len() >= 3
                                && s.len() <= 128
                                && s == s.trim()
                                && !s.chars().any(|c| {
                                    c.is_whitespace()
                                        || c.is_control()
                                        || matches!(c, '"' | '\\' | '{' | '}')
                                })
                                && (!s.bytes().all(|b| b.is_ascii_digit()) || !s.starts_with('0'));
                            let lc = s.to_ascii_lowercase();
                            let generic_word = matches!(
                                lc.as_str(),
                                "true"
                                    | "false"
                                    | "null"
                                    | "none"
                                    | "nil"
                                    | "undefined"
                                    | "admin"
                                    | "user"
                                    | "guest"
                                    | "active"
                                    | "pending"
                                    | "created"
                                    | "updated"
                                    | "deleted"
                                    | "locked"
                                    | "applied"
                                    | "ok"
                                    | "success"
                                    | "error"
                                    | "failed"
                            );
                            if valid_shape && !generic_word {
                                out.push((ptr.clone(), k.clone(), s.clone(), false));
                            }
                        }
                        Value::Number(n) => {
                            if let Some(pos_int) = n.as_u64().filter(|&num| num >= 100) {
                                let s = pos_int.to_string();
                                let kl = k.trim().to_ascii_lowercase();
                                let is_id_like_key = kl == "id"
                                    || kl.ends_with("_id")
                                    || k.ends_with("Id")
                                    || kl.ends_with("_no")
                                    || kl.ends_with("_num")
                                    || kl.ends_with("token")
                                    || kl.ends_with("key")
                                    || kl.ends_with("nonce")
                                    || kl.ends_with("ticket");
                                let looks_like_http_code = matches!(
                                    pos_int,
                                    200 | 201 | 202 | 204 | 400 | 401 | 403 | 404 | 500
                                );
                                if !looks_like_http_code || is_id_like_key {
                                    out.push((ptr.clone(), k.clone(), s, true));
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if matches!(v, Value::Object(_) | Value::Array(_)) {
                    collect_response_json_pointer_scalars(v, &ptr, depth + 1, out);
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().take(16).enumerate() {
                let ptr = format!("{ptr_prefix}/{idx}");
                if ptr.len() <= 256 {
                    collect_response_json_pointer_scalars(item, &ptr, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

fn replace_scalar_in_step_url(url: &mut String, scalar: &str, placeholder: &str) -> bool {
    let Some(scheme_sep) = url.find("://") else {
        return false;
    };
    let after_scheme = scheme_sep + 3;
    let Some(rel_path_start) = url[after_scheme..].find('/') else {
        return false;
    };
    let path_start = after_scheme + rel_path_start;
    let origin_prefix = &url[..path_start];
    let rest = &url[path_start..];
    let (before_frag, frag_opt) = match rest.split_once('#') {
        Some((h, f)) => (h, Some(f)),
        None => (rest, None),
    };
    let (path_part, query_opt) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };

    let mut changed = false;
    let new_segments: Vec<&str> = path_part
        .split('/')
        .map(|seg| {
            if seg == scalar {
                changed = true;
                placeholder
            } else {
                seg
            }
        })
        .collect();
    let new_path = new_segments.join("/");

    let new_query = query_opt.map(|q| {
        q.split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=')
                    && v == scalar
                {
                    changed = true;
                    format!("{k}={placeholder}")
                } else {
                    pair.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    });

    if !changed {
        return false;
    }
    let mut rebuilt = format!("{origin_prefix}{new_path}");
    if let Some(q) = new_query {
        rebuilt.push('?');
        rebuilt.push_str(&q);
    }
    if let Some(f) = frag_opt {
        rebuilt.push('#');
        rebuilt.push_str(f);
    }
    *url = rebuilt;
    true
}

fn replace_scalar_in_step_body(
    body_opt: &mut Option<String>,
    scalar: &str,
    placeholder: &str,
    is_numeric_scalar: bool,
) -> bool {
    let Some(body) = body_opt.as_mut() else {
        return false;
    };
    if body.is_empty() {
        return false;
    }

    let mut changed = false;

    // 1. Exact JSON string value occurrences (`"scalar"` NOT followed by `:` object-key colon).
    if let Ok(quoted_scalar) = serde_json::to_string(scalar) {
        let quoted_placeholder = format!("\"{placeholder}\"");
        let mut rebuilt = String::with_capacity(body.len() + 16);
        let mut cursor = 0usize;
        while let Some(rel) = body[cursor..].find(&quoted_scalar) {
            let match_start = cursor + rel;
            let match_end = match_start + quoted_scalar.len();
            let after_trimmed = body[match_end..].trim_start();
            let is_object_key = after_trimmed.starts_with(':');
            rebuilt.push_str(&body[cursor..match_start]);
            if is_object_key {
                rebuilt.push_str(&quoted_scalar);
            } else {
                rebuilt.push_str(&quoted_placeholder);
                changed = true;
            }
            cursor = match_end;
        }
        if changed {
            rebuilt.push_str(&body[cursor..]);
            *body = rebuilt;
        }
    }

    // 2. Bare JSON numeric property value occurrences (`: 9912` followed by `,` / `}` / `]` / ws / EOF).
    if (is_numeric_scalar || scalar.bytes().all(|b| b.is_ascii_digit())) && body.contains(scalar) {
        let mut rebuilt = String::with_capacity(body.len() + 16);
        let mut cursor = 0usize;
        let mut num_changed = false;
        while let Some(rel) = body[cursor..].find(scalar) {
            let match_start = cursor + rel;
            let match_end = match_start + scalar.len();
            let before_trimmed = body[..match_start].trim_end();
            let valid_before = before_trimmed.ends_with(':')
                || before_trimmed.ends_with('[')
                || before_trimmed.ends_with(',');
            let next_byte = body.as_bytes().get(match_end).copied();
            let valid_after = match next_byte {
                None => true,
                Some(b) => b.is_ascii_whitespace() || matches!(b, b',' | b'}' | b']'),
            };
            rebuilt.push_str(&body[cursor..match_start]);
            if valid_before && valid_after {
                rebuilt.push_str(placeholder);
                num_changed = true;
            } else {
                rebuilt.push_str(scalar);
            }
            cursor = match_end;
        }
        if num_changed {
            rebuilt.push_str(&body[cursor..]);
            *body = rebuilt;
            changed = true;
        }
    }

    // 3. URL-encoded form body (`key=scalar` bounded by start/`&` and `&`/EOF).
    if !changed && !body.trim_start().starts_with(['{', '[']) && body.contains('=') {
        let mut form_changed = false;
        let pairs: Vec<String> = body
            .split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=')
                    && v == scalar
                {
                    form_changed = true;
                    format!("{k}={placeholder}")
                } else {
                    pair.to_string()
                }
            })
            .collect();
        if form_changed {
            *body = pairs.join("&");
            changed = true;
        }
    }

    changed
}

pub(super) fn wire_sequence_dynamic_json_pointers(
    resp_snapshots: &[(u16, String)],
    steps: &mut [holmes_kernel::HttpSequenceStep],
    class: FindingClass,
) {
    if steps.len() < 2 || resp_snapshots.len() != steps.len() {
        return;
    }

    // Collect earliest upstream `(step_idx, json_pointer, key_name, scalar_str, is_num)` per distinct `scalar_str`.
    let mut seen_scalars: BTreeSet<String> = BTreeSet::new();
    let mut candidates: Vec<(usize, String, String, String, bool)> = Vec::new();
    for (up_idx, (status, resp_body)) in resp_snapshots[..steps.len() - 1].iter().enumerate() {
        if !(200..300).contains(status) {
            continue;
        }
        let trimmed = resp_body.trim();
        if !(trimmed.starts_with('{') || trimmed.starts_with('[')) || trimmed.len() > 256 * 1024 {
            continue;
        }
        let Ok(jval) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let mut raw_scalars = Vec::new();
        collect_response_json_pointer_scalars(&jval, "", 0, &mut raw_scalars);
        for (ptr, key_name, scalar_str, is_num) in raw_scalars {
            if seen_scalars.insert(scalar_str.clone()) {
                candidates.push((up_idx, ptr, key_name, scalar_str, is_num));
            }
        }
    }
    if candidates.is_empty() {
        return;
    }

    // Replace longer scalars first so prefix substrings cannot split a longer handle/token.
    candidates.sort_by(|a, b| {
        b.3.len()
            .cmp(&a.3.len())
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut used_var_names: BTreeSet<String> = BTreeSet::new();
    let last_idx = steps.len() - 1;
    let is_bac = matches!(
        class,
        FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
    );

    for (up_idx, json_pointer, key_name, scalar_str, is_num) in candidates {
        let base_var = sanitize_sequence_var_name(&key_name);
        let mut var_name = base_var.clone();
        let mut suffix = 1usize;
        while used_var_names.contains(&var_name) {
            let tag = format!("_{suffix}");
            let prefix_len = base_var.len().min(64usize.saturating_sub(tag.len()));
            var_name = format!("{}{tag}", &base_var[..prefix_len]);
            suffix += 1;
        }
        let placeholder = format!("{{{{{var_name}}}}}");

        let mut matched_downstream = false;
        for down_step in &mut steps[(up_idx + 1)..] {
            if replace_scalar_in_step_url(&mut down_step.url, &scalar_str, &placeholder) {
                matched_downstream = true;
            }
            if replace_scalar_in_step_body(&mut down_step.body, &scalar_str, &placeholder, is_num) {
                matched_downstream = true;
            }
        }

        if matched_downstream {
            used_var_names.insert(var_name.clone());
            steps[up_idx]
                .extract_json_pointers
                .insert(var_name, json_pointer);
            if let Some(ref mut needle) = steps[last_idx].expect_body_contains
                && needle.contains(&scalar_str)
            {
                let templated_needle = needle.replace(&scalar_str, &placeholder);
                if !is_bac || !is_weak_structural_bac_needle(&templated_needle) {
                    *needle = templated_needle;
                }
            }
        }
    }
}

pub(super) fn dry_check_verification_body_against_artifacts(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    spec: &VerificationSpec,
    resolved_hashes: &BTreeSet<String>,
) -> Option<String> {
    let (check_method, check_url, check_status, needle) = match spec {
        VerificationSpec::HttpReplay {
            method,
            url,
            expect_status,
            expect_body_contains: Some(n),
            ..
        } if !n.trim().is_empty() => (method.as_str(), url.as_str(), *expect_status, n.as_str()),
        VerificationSpec::HttpSequence { steps } => {
            let last = steps.last()?;
            let n = last.expect_body_contains.as_deref()?;
            if n.trim().is_empty() || n.contains("{{") || last.url.contains("{{") {
                return None;
            }
            (
                last.method.as_str(),
                last.url.as_str(),
                last.expect_status,
                n,
            )
        }
        _ => return None,
    };
    let exchanges: Vec<CapturedWireHttpArtifact> = resolved_hashes
        .iter()
        .filter_map(|h| load_captured_wire_http_artifact(store, state, h))
        .collect();
    if exchanges.is_empty() {
        return None;
    }
    // If ANY cited artifact already contains `needle`, dry-run passes immediately.
    if exchanges.iter().any(|ex| ex.resp_body.contains(needle)) {
        return None;
    }
    let matched_url_ex = exchanges.iter().find(|ex| {
        !ex.is_binary
            && !ex.resp_body.is_empty()
            && !ex.resp_body.contains("[REDACTED")
            && (ex.resp_body.len() as u64) >= ex.resp_body_full_len
            && ex.method.eq_ignore_ascii_case(check_method)
            && check_status.is_none_or(|st| st == ex.resp_status)
            && urls_share_origin_and_path(&ex.url, check_url)
    })?;
    let preview = clip_utf8_bytes(&matched_url_ex.resp_body, 320);
    let short_hash = &matched_url_ex.hash[..12.min(matched_url_ex.hash.len())];
    Some(format!(
        "Local dry-run precheck: `expect_body_contains` ('{needle}') was not found in the cited on-wire response artifact `{short_hash}` (`HTTP {}`, {} bytes) for `{check_url}`. Actual cited response body preview:\n{preview}\nUpdate `expect_body_contains` to an exact substring from the response (or re-submit if live target state changed).",
        matched_url_ex.resp_status,
        matched_url_ex.resp_body.len()
    ))
}
