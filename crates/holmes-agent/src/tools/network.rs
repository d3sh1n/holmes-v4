//! Network, HTTP batch, auth-diff, DNS, OOB callback, and traffic/coverage ledger drivers.

use super::browser_auth::{apply_auth_profile_for_url, list_auth_profile_names};
use super::cognition::build_risk_coverage_summary_json;
use super::{ToolContext, ToolExecutor, clip_utf8_bytes, now_ms, opt_str, opt_str_vec, req_str};
use holmes_kernel::{ActorRole, EndpointCoverageFilter, EndpointCoverageNode, Primitive};
use holmes_runtime::{
    DEFAULT_TRAFFIC_SEARCH_LIMIT, DnsLookupRequest, HttpProbeRequest, MAX_HTTP_BATCH_ITEMS,
    MAX_TRAFFIC_SEARCH_LIMIT, RuntimeBroker, RuntimeEvent, TrafficSearchQuery,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

impl ToolExecutor {
    pub(super) async fn execute_network_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
            "dns_lookup" => {
                let mut names: Vec<String> = match args.get("names") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect(),
                    Some(Value::String(s)) => s
                        .split([',', ' ', '\n', '\t'])
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(ToOwned::to_owned)
                        .collect(),
                    _ => Vec::new(),
                };
                if names.is_empty()
                    && let Some(single) = opt_str(&args, "name")
                {
                    names.push(single.trim().to_string());
                }
                if names.is_empty() {
                    return Err("dns_lookup requires `names` (array of domain strings or single domain string)".into());
                }
                let record_types: Vec<String> = match args.get("record_types") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_ascii_uppercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    Some(Value::String(s)) => s
                        .split([',', ' '])
                        .map(|x| x.trim().to_ascii_uppercase())
                        .filter(|x| !x.is_empty())
                        .collect(),
                    _ => Vec::new(),
                };
                let wildcard_check = args
                    .get("wildcard_check")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let mut req = DnsLookupRequest {
                    names,
                    wildcard_check,
                    intent_id: ctx.active_intent_id.clone(),
                    ..DnsLookupRequest::default()
                };
                if !record_types.is_empty() {
                    req.record_types = record_types;
                }
                let resp = self
                    .broker
                    .dns_lookup(ctx.actor, &ctx.actor_id, req)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(resp).unwrap_or(Value::Null), None))
            }

            "calibrate_origin_baseline" => {
                let raw_origin = req_str(&args, "origin")?;
                let origin = holmes_kernel::normalize_web_origin_url(&raw_origin)
                    .unwrap_or_else(|| raw_origin.trim().to_string());
                let status_u64 = args.get("status").and_then(Value::as_u64).ok_or(
                    "calibrate_origin_baseline requires integer `status` (e.g. 500 or 200)",
                )?;
                if !(100..=599).contains(&status_u64) {
                    return Err(format!(
                        "invalid HTTP status {status_u64} (expected 100..=599)"
                    ));
                }
                let status = status_u64 as u16;
                let body_len = args.get("body_len").and_then(Value::as_u64).unwrap_or(0);
                let body_contains = opt_str(&args, "body_contains")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let note = opt_str(&args, "note")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let state = store
                    .calibrate_origin_baseline(
                        ctx.actor,
                        &ctx.actor_id,
                        origin.clone(),
                        status,
                        body_len,
                        body_contains,
                        note,
                    )
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "origin": origin,
                        "status": status,
                        "body_len": body_len,
                        "calibrated": true,
                    }),
                    None,
                ))
            }

            "search_traffic" => {
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| (n as usize).clamp(1, MAX_TRAFFIC_SEARCH_LIMIT))
                    .unwrap_or(DEFAULT_TRAFFIC_SEARCH_LIMIT);
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let status = match args.get("status").and_then(Value::as_u64) {
                    Some(code) if (100..=599).contains(&code) => Some(code as u16),
                    Some(bad) => return Err(format!("invalid HTTP status filter {bad}")),
                    None => None,
                };
                let query = TrafficSearchQuery {
                    origin: opt_str(&args, "origin"),
                    path_template: opt_str(&args, "path_template"),
                    method: opt_str(&args, "method"),
                    status,
                    role: opt_str(&args, "role"),
                    min_resp_len: args.get("min_resp_len").and_then(Value::as_u64),
                    max_resp_len: args.get("max_resp_len").and_then(Value::as_u64),
                    header_name: opt_str(&args, "header_name"),
                    param_name: opt_str(&args, "param_name"),
                    body_contains: opt_str(&args, "body_contains"),
                    on_wire: args.get("on_wire").and_then(Value::as_bool),
                    limit: Some(limit),
                    offset,
                };
                let res = self
                    .broker
                    .search_traffic(&query)
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "http_batch" => {
                let requests = args
                    .get("requests")
                    .and_then(Value::as_array)
                    .ok_or("http_batch needs a `requests` array")?;
                if requests.len() > MAX_HTTP_BATCH_ITEMS {
                    return Err(format!(
                        "http_batch is limited to {MAX_HTTP_BATCH_ITEMS} requests per call (got {})",
                        requests.len()
                    ));
                }
                let default_role = opt_str(&args, "auth_profile");
                let batch_force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let mut live_indices: Vec<usize> = Vec::new();
                let mut items: Vec<(Option<String>, HttpProbeRequest)> = Vec::new();
                let mut cached_outcomes: Vec<(holmes_runtime::HttpBatchItemOutcome, bool)> =
                    Vec::new();
                for (index, request) in requests.iter().enumerate() {
                    let method = request
                        .get("method")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|m| !m.is_empty())
                        .unwrap_or("GET")
                        .to_ascii_uppercase();
                    let url = request
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| format!("requests[{index}] needs `url`"))?;
                    let role = request
                        .get("auth_profile")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|r| !r.is_empty())
                        .map(ToOwned::to_owned)
                        .or_else(|| default_role.clone());
                    let req_force = batch_force
                        || request
                            .get("force")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                    let mut headers = BTreeMap::new();
                    if let Some(map) = request.get("headers").and_then(Value::as_object) {
                        for (k, v) in map {
                            if !v.is_null() {
                                let val_str = match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                };
                                headers.insert(k.clone(), val_str);
                            }
                        }
                    }
                    if let Some(profile) = &role {
                        apply_auth_profile_for_url(&self.broker, profile, url, &mut headers)?;
                    }
                    let body = match request.get("body") {
                        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                        Some(Value::Object(_) | Value::Array(_)) => {
                            if !headers
                                .keys()
                                .any(|k| k.eq_ignore_ascii_case("content-type"))
                            {
                                headers.insert("Content-Type".into(), "application/json".into());
                            }
                            request.get("body").map(|v| v.to_string())
                        }
                        Some(Value::Number(n)) => Some(n.to_string()),
                        _ => None,
                    };
                    let label = opt_str(request, "label");
                    let probe_req = HttpProbeRequest {
                        method: method.to_string(),
                        url: url.to_string(),
                        headers,
                        body,
                        timeout_secs: request.get("timeout_secs").and_then(Value::as_u64),
                        intent_id: ctx.active_intent_id.clone(),
                        session_slot: opt_str(request, "session_slot"),
                        follow_redirects: request
                            .get("follow_redirects")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        auth_role: role.clone(),
                    };
                    if self.ablation.endpoint_ledger
                        && !req_force
                        && let Some(cached) =
                            self.broker.lookup_exact_wire_dedup(ctx.actor, &probe_req)
                    {
                        let role_label = role.unwrap_or_else(|| "none".into());
                        cached_outcomes.push((
                            holmes_runtime::HttpBatchItemOutcome {
                                index,
                                label,
                                method,
                                url: url.to_string(),
                                role: role_label,
                                status: Some(cached.status),
                                signal: holmes_kernel::EndpointSignal::classify(
                                    Some(cached.status),
                                    cached.waf_warning.is_some(),
                                    cached.soft_404_hint.is_some(),
                                ),
                                body_len: cached.body_len,
                                artifact_hash: Some(cached.artifact_hash),
                                execution_id: Some(cached.execution_id),
                                error: None,
                            },
                            true,
                        ));
                        continue;
                    }
                    live_indices.push(index);
                    items.push((label, probe_req));
                }
                let dedup_cached_count = cached_outcomes.len();
                let (sent_count, stopped_early, duration_ms, merged_outcomes) = if items.is_empty()
                {
                    let mut all = cached_outcomes;
                    all.sort_by_key(|(o, _)| o.index);
                    (0usize, None, 0u64, all)
                } else {
                    let batch = self
                        .broker
                        .http_batch(
                            ctx.actor,
                            &ctx.actor_id,
                            items,
                            args.get("concurrency").and_then(Value::as_u64).unwrap_or(6) as usize,
                            args.get("stop_on_block")
                                .and_then(Value::as_bool)
                                .unwrap_or(true),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut all = cached_outcomes;
                    for mut out in batch.outcomes {
                        if let Some(&orig_idx) = live_indices.get(out.index) {
                            out.index = orig_idx;
                        }
                        all.push((out, false));
                    }
                    all.sort_by_key(|(o, _)| o.index);
                    (batch.sent, batch.stopped_early, batch.duration_ms, all)
                };
                let post_batch_state = store.read_arc().ok();
                let tuning = self.effective_tuning();
                let preview_bytes = tuning.http_batch_preview_bytes;
                let extra_secrets = if preview_bytes > 0 {
                    holmes_kernel::harvest_case_vault_secret_literals(store.directory(), 8)
                } else {
                    Vec::new()
                };
                let mut by_signal: BTreeMap<String, usize> = BTreeMap::new();
                let rows: Vec<Value> = merged_outcomes
                    .iter()
                    .map(|(outcome, was_cached)| {
                        *by_signal
                            .entry(format!("{:?}", outcome.signal))
                            .or_default() += 1;
                        // Path + query is what the model needs; the origin is constant noise.
                        let target = url::Url::parse(&outcome.url)
                            .map(|u| {
                                format!(
                                    "{}{}",
                                    u.path(),
                                    u.query().map(|q| format!("?{q}")).unwrap_or_default()
                                )
                            })
                            .unwrap_or_else(|_| outcome.url.chars().take(120).collect());
                        let mut row = json!({
                            "#": outcome.index,
                            "method": outcome.method,
                            "target": target.chars().take(160).collect::<String>(),
                            "role": outcome.role,
                            "status": outcome.status,
                            "signal": outcome.signal,
                            "len": outcome.body_len,
                        });
                        if *was_cached {
                            row["dedup_cached"] = json!(true);
                        }
                        if let Some(label) = &outcome.label {
                            row["label"] = json!(label);
                        }
                        if let Some(hash) = &outcome.artifact_hash {
                            // A 12-char prefix resolves through `artifact:<prefix>` lookups.
                            row["artifact"] = json!(&hash[..12]);
                        }
                        let is_uniform_fault = outcome.status.is_some_and(|status| {
                            post_batch_state.as_ref().is_some_and(|st| {
                                holmes_kernel::normalize_web_origin_url(&outcome.url).is_some_and(
                                    |orig| {
                                        st.matches_origin_fault_baseline(
                                            &orig,
                                            status,
                                            outcome.body_len as u64,
                                        )
                                    },
                                )
                            })
                        });
                        if is_uniform_fault {
                            row["soft_fault_hint"] = json!(
                                "Matches uniform origin fault baseline (OriginFaultSignature / Soft-500); treat as error shell, NOT a vulnerability."
                            );
                        }
                        if preview_bytes > 0
                            && !is_uniform_fault
                            && !matches!(
                                outcome.signal,
                                holmes_kernel::EndpointSignal::Soft404
                                    | holmes_kernel::EndpointSignal::Soft500
                                    | holmes_kernel::EndpointSignal::WafBlock
                                    | holmes_kernel::EndpointSignal::Denied
                                    | holmes_kernel::EndpointSignal::NeedsApproval
                            )
                            && let Some(hash) = &outcome.artifact_hash
                            && let Some(preview) = build_http_batch_untrusted_preview(
                                store,
                                hash,
                                preview_bytes,
                                &extra_secrets,
                            )
                        {
                            row["untrusted_preview"] = json!(preview);
                        }
                        if let Some(error) = &outcome.error {
                            row["error"] = json!(error.chars().take(160).collect::<String>());
                        }
                        row
                    })
                    .collect();
                let mut payload = json!({
                    "sent": sent_count,
                    "stopped_early": stopped_early,
                    "duration_ms": duration_ms,
                    "by_signal": by_signal,
                    "results": rows,
                    "note": "Every row is a gated, captured request folded into the endpoint ledger. Non-noise responses include `untrusted_preview`; only call fs_read(path=\"artifact:<12-char-id>\") when you need full body lines beyond the preview.",
                });
                if dedup_cached_count > 0 {
                    payload["dedup_cached_count"] = json!(dedup_cached_count);
                }
                Ok((payload, None))
            }

            "read_endpoint_coverage" => {
                let unprobed_methods_only = args
                    .get("unprobed_methods")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let unprobed_only = args
                    .get("unprobed")
                    .and_then(Value::as_bool)
                    .unwrap_or(!unprobed_methods_only);
                let filter = EndpointCoverageFilter {
                    origin: opt_str(&args, "origin"),
                    unprobed_only,
                    unprobed_methods_only,
                    single_role_only: args
                        .get("single_role")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    self_reported_only: args
                        .get("self_reported")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    limit: args.get("limit").and_then(Value::as_u64).unwrap_or(60) as usize,
                };
                let risk_gaps = args
                    .get("risk_gaps")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let view = store
                    .endpoint_coverage_view(&filter)
                    .map_err(|e| e.to_string())?;
                let endpoints: Vec<Value> =
                    view.endpoints.iter().map(compact_coverage_node).collect();
                let mut payload = json!({
                    "revision": view.revision,
                    "totals": {
                        "endpoints": view.total,
                        "never_requested": view.unprobed,
                        "unprobed_methods": view.unprobed_methods,
                        "single_identity_only": view.single_role,
                        "self_reported_only": view.self_reported_only,
                        "refused_attempts": view.denied_attempts,
                    },
                    "returned": endpoints.len(),
                    "endpoints": endpoints,
                    "legend": "roles: status number = seen on the wire by the runtime; `200?` = script self-report only; signal name = no HTTP status. `unprobed_methods` lists discovered HTTP verbs (e.g. DELETE/PATCH/POST) never probed on that path even if GET returned 404.",
                });
                if risk_gaps && let Ok(cur_st) = store.read_arc() {
                    payload["risk_coverage_summary"] =
                        build_risk_coverage_summary_json(&cur_st, filter.origin.as_deref());
                }
                Ok((payload, None))
            }

            "auth_diff_probe" => {
                let res = execute_auth_diff_probe(&self.broker, ctx, &args).await?;
                Ok((res, None))
            }

            "oob_probe" => {
                let res = execute_oob_probe(&self.broker, ctx, &args).await?;
                Ok((res, None))
            }

            "http_request" => {
                let method = req_str(&args, "method")?;
                let url = req_str(&args, "url")?;
                // Tolerantly coerce scalar header values (string/number/bool) so one numeric header
                // never wipes out the entire header map (e.g. Cookie / Authorization).
                let mut headers = BTreeMap::new();
                if let Some(map) = args.get("headers").and_then(Value::as_object) {
                    for (k, v) in map {
                        match v {
                            Value::String(s) => {
                                headers.insert(k.clone(), s.clone());
                            }
                            Value::Number(n) => {
                                headers.insert(k.clone(), n.to_string());
                            }
                            Value::Bool(b) => {
                                headers.insert(k.clone(), b.to_string());
                            }
                            Value::Null => {}
                            other => {
                                headers.insert(k.clone(), other.to_string());
                            }
                        }
                    }
                }
                let used_profile = opt_str(&args, "auth_profile");
                if let Some(ref prof) = used_profile {
                    apply_auth_profile_for_url(&self.broker, prof, &url, &mut headers)?;
                }
                // Accept both raw string bodies AND JSON objects/arrays directly!
                let body = match args.get("body") {
                    Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                    Some(Value::Object(_) | Value::Array(_)) => {
                        let has_ct = headers
                            .keys()
                            .any(|k| k.eq_ignore_ascii_case("content-type"));
                        if !has_ct {
                            headers.insert("Content-Type".into(), "application/json".into());
                        }
                        args.get("body").map(|v| v.to_string())
                    }
                    Some(Value::Number(n)) => Some(n.to_string()),
                    Some(Value::Bool(b)) => Some(b.to_string()),
                    _ => None,
                };
                let follow_redirects = args
                    .get("follow_redirects")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let req_url = url.clone();
                let probe_req = HttpProbeRequest {
                    method,
                    url,
                    headers,
                    body,
                    timeout_secs: args.get("timeout_secs").and_then(Value::as_u64),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: opt_str(&args, "session_slot"),
                    follow_redirects,
                    auth_role: used_profile.clone(),
                };
                let (res, was_dedup_cached) = if self.ablation.endpoint_ledger
                    && !force
                    && let Some(cached) = self.broker.lookup_exact_wire_dedup(ctx.actor, &probe_req)
                {
                    (cached, true)
                } else {
                    let live = self
                        .broker
                        .http_request(ctx.actor, &ctx.actor_id, probe_req)
                        .await
                        .map_err(|e| e.to_string())?;
                    (live, false)
                };
                let mut out_val = serde_json::to_value(&res).unwrap_or(Value::Null);
                if was_dedup_cached && let Value::Object(ref mut map) = out_val {
                    map.insert("dedup_cached".into(), Value::Bool(true));
                    map.insert(
                        "dedup_note".into(),
                        Value::String(
                            "Byte-identical request matched prior deterministic rejection with unchanged credentials and origin state; returning cached artifact_hash without re-sending wire traffic (pass `force: true` to force re-send)."
                                .into(),
                        ),
                    );
                }
                if let Some(ref prof) = used_profile
                    && let Some(exp_warn) = check_auth_profile_expiry(prof, &res)
                    && let Value::Object(ref mut map) = out_val
                {
                    map.insert("auth_expired_warning".into(), Value::String(exp_warn));
                }
                if let Ok(post_st) = store.read_arc()
                    && let Some(orig) = holmes_kernel::normalize_web_origin_url(
                        res.final_url.as_deref().unwrap_or(&req_url),
                    )
                    && post_st.matches_origin_fault_baseline(&orig, res.status, res.body_len as u64)
                    && let Value::Object(ref mut map) = out_val
                {
                    map.insert(
                        "soft_fault_hint".into(),
                        Value::String(
                            "Response matches calibrated/clustered uniform origin fault baseline (OriginFaultSignature / Soft-500); treat as uniform error shell, NOT a vulnerability proof."
                                .into(),
                        ),
                    );
                }
                Ok((out_val, None))
            }
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}

/// Deterministically expand single-level brace-grouped route sets in `propose_finding.target`
/// (e.g. `https://host/app.php/{oauth,api,test}/` -> primary `https://host/app.php/oauth/`,
/// full route list, and optional common namespace prefix `/app.php`) (`#100` Item 7.4).
pub(super) fn expand_brace_url_target(
    raw_target: &str,
) -> Option<(String, Vec<String>, Option<String>)> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) || trimmed.contains("{{") {
        return None;
    }
    let open = trimmed.find('{')?;
    let rel_close = trimmed[open + 1..].find('}')?;
    let close = open + 1 + rel_close;
    let inner = &trimmed[open + 1..close];
    if !inner.contains(',') {
        return None;
    }
    let prefix = &trimmed[..open];
    let suffix = &trimmed[close + 1..];
    if prefix.contains(',') || suffix.contains(',') {
        return None;
    }
    let items: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(32)
        .collect();
    if items.is_empty() {
        return None;
    }
    let expanded: Vec<String> = items
        .into_iter()
        .map(|seg| format!("{prefix}{seg}{suffix}"))
        .collect();
    let primary = expanded.first()?.clone();
    if primary.contains(',') || primary.contains(char::is_whitespace) {
        return None;
    }
    let ns_prefix = url::Url::parse(prefix)
        .ok()
        .map(|u| u.path().trim_end_matches('/').to_string())
        .filter(|p| p.starts_with('/') && p.len() > 1);
    Some((primary, expanded, ns_prefix))
}

/// Compact, token-cheap rendering of one coverage node for an LLM tool result.
pub(super) fn compact_coverage_node(node: &EndpointCoverageNode) -> Value {
    let methods: Vec<Value> = node
        .methods
        .iter()
        .map(|(method, coverage)| {
            let vectors: Vec<Value> = coverage
                .vectors
                .iter()
                .map(|(vector, vc)| {
                    let roles: serde_json::Map<String, Value> = vc
                        .roles
                        .iter()
                        .map(|(role, outcome)| {
                            (
                                role.clone(),
                                match outcome.status {
                                    Some(status) if outcome.on_wire => json!(status),
                                    Some(status) => json!(format!("{status}?")),
                                    None => json!(format!("{:?}", outcome.signal)),
                                },
                            )
                        })
                        .collect();
                    json!({ "vector": vector, "roles": roles })
                })
                .collect();
            json!({ "method": method, "requests": coverage.request_count, "vectors": vectors })
        })
        .collect();
    let unprobed_methods = node.unprobed_methods();
    let origins = if node.origins.is_empty() {
        vec![node.origin.clone()]
    } else {
        node.origins.clone()
    };
    json!({
        "endpoint": node.path_template,
        "origin": node.origin,
        "origins": origins,
        "probed": node.probed(),
        "unprobed_methods": unprobed_methods,
        "self_reported_only": node.self_reported_only(),
        "denied_attempts": node.denied_attempts,
        "methods": methods,
    })
}

/// Veteran 1-call Multi-Role Access Control / IDOR Differential Probe.
pub(super) async fn execute_auth_diff_probe(
    broker: &RuntimeBroker,
    ctx: &ToolContext,
    args: &Value,
) -> std::result::Result<Value, String> {
    let method = req_str(args, "method")?;
    let url = req_str(args, "url")?;
    let mut base_headers = BTreeMap::new();
    if let Some(map) = args.get("headers").and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                base_headers.insert(k.clone(), s.to_string());
            }
        }
    }
    let body = match args.get("body") {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Object(_) | Value::Array(_)) => {
            if !base_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                base_headers.insert("Content-Type".into(), "application/json".into());
            }
            args.get("body").map(|v| v.to_string())
        }
        _ => None,
    };

    let mut profiles: Vec<String> = opt_str_vec(args, "profiles");
    if profiles.is_empty() {
        profiles.push("none".into());
        for p in list_auth_profile_names(broker) {
            if !profiles.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                profiles.push(p);
            }
        }
    }

    let mut matrix = Vec::new();
    for prof in &profiles {
        let mut h = base_headers.clone();
        apply_auth_profile_for_url(broker, prof, &url, &mut h)?;
        let res = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: method.clone(),
                    url: url.clone(),
                    headers: h,
                    body: body.clone(),
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: Some(prof.clone()),
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        let ct = res
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        matrix.push(json!({
            "profile": prof,
            "status": res.status,
            "body_len": res.body_len,
            "content_type": ct,
            "waf_warning": res.waf_warning,
            "soft_404_hint": res.soft_404_hint,
            "auth_expired_warning": check_auth_profile_expiry(prof, &res),
            "body_snippet": res.body_preview.chars().take(280).collect::<String>(),
            "artifact_hash": res.artifact_hash,
        }));
    }

    let mut alerts = Vec::new();
    let unauth_200 = matrix.iter().find(|r| {
        r["profile"].as_str() == Some("none")
            && r["status"].as_u64() == Some(200)
            && r["soft_404_hint"].is_null()
            && r["body_len"].as_u64().unwrap_or(0) > 2
    });
    if let Some(u) = unauth_200 {
        alerts.push(format!(
            "Unauthenticated ('none') request returned HTTP 200 ({} bytes, non-Soft-404) — inspect `body_snippet` to verify whether sensitive data or unauthorized state change leaked without auth!",
            u["body_len"]
        ));
    }
    let authed_200s: Vec<&Value> = matrix
        .iter()
        .filter(|r| {
            r["profile"].as_str() != Some("none")
                && r["status"].as_u64() == Some(200)
                && r["soft_404_hint"].is_null()
        })
        .collect();
    if authed_200s.len() >= 2 {
        alerts.push(format!(
            "{} distinct authenticated profiles received HTTP 200 on `{url}` — compare returned user/tenant/object fields across profiles for horizontal/vertical IDOR (BOLA)!",
            authed_200s.len()
        ));
    }

    if let Some(exp) = matrix
        .iter()
        .find_map(|r| r["auth_expired_warning"].as_str().map(ToOwned::to_owned))
    {
        alerts.push(exp);
    }

    Ok(json!({
        "method": method,
        "url": url,
        "profiles_tested": profiles,
        "results": matrix,
        "differential_alerts": alerts,
    }))
}

pub(super) fn check_auth_profile_expiry(
    profile_name: &str,
    res: &holmes_runtime::HttpProbeResponse,
) -> Option<String> {
    let p = profile_name.trim();
    if p.is_empty()
        || p.eq_ignore_ascii_case("none")
        || p.eq_ignore_ascii_case("unauth")
        || p.eq_ignore_ascii_case("anonymous")
    {
        return None;
    }
    let login_redir = (300..400).contains(&res.status)
        && res.redirect_location.as_deref().is_some_and(|loc| {
            let l = loc.to_ascii_lowercase();
            l.contains("/login")
                || l.contains("/sso")
                || l.contains("/oauth")
                || l.contains("signin")
        });
    if res.status == 401 || login_redir {
        Some(format!(
            "Auth profile '{p}' received HTTP {} (login/SSO rejection) — session cookie/JWT may have expired! Ask the Operator to refresh '{p}' in `auth_profiles.json` (Auth Credential Vault).",
            res.status
        ))
    } else {
        None
    }
}

#[derive(Clone, serde::Serialize)]
pub(super) struct OobHit {
    ts_ms: u64,
    peer: String,
    request_line: String,
    raw_preview: String,
    artifact_hash: String,
}

pub(super) type OobRegistryMap =
    std::collections::HashMap<String, (String, Arc<std::sync::Mutex<Vec<OobHit>>>)>;

pub(super) fn oob_registry() -> &'static std::sync::Mutex<OobRegistryMap> {
    static REG: std::sync::OnceLock<std::sync::Mutex<OobRegistryMap>> = std::sync::OnceLock::new();
    REG.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub(super) async fn execute_oob_probe(
    broker: &RuntimeBroker,
    ctx: &ToolContext,
    args: &Value,
) -> std::result::Result<Value, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let action = req_str(args, "action")?;
    match action.as_str() {
        "start_local" => {
            let allow_lan = args
                .get("allow_lan")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let bind_addr = if allow_lan {
                "0.0.0.0:0"
            } else {
                "127.0.0.1:0"
            };
            let listener = tokio::net::TcpListener::bind(bind_addr)
                .await
                .map_err(|e| format!("failed to bind local OOB listener: {e}"))?;
            let local_addr = listener
                .local_addr()
                .map_err(|e| format!("failed to inspect OOB listener addr: {e}"))?;
            let token = format!("oob-{}", &Uuid::new_v4().simple().to_string()[..10]);
            let port = local_addr.port();
            let loopback_url = format!("http://127.0.0.1:{port}/cb/{token}");
            let docker_host_url = format!("http://host.docker.internal:{port}/cb/{token}");
            let lan_ip = if allow_lan {
                detect_local_lan_ip()
            } else {
                None
            };
            let lan_url = lan_ip
                .as_ref()
                .map(|ip| format!("http://{ip}:{port}/cb/{token}"));
            let primary_url = if allow_lan {
                lan_url.clone().unwrap_or_else(|| docker_host_url.clone())
            } else {
                loopback_url.clone()
            };
            let hits: Arc<std::sync::Mutex<Vec<OobHit>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));
            oob_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(token.clone(), (primary_url.clone(), Arc::clone(&hits)));

            let store = broker.store().clone();
            let tok_clone = token.clone();
            tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
                while tokio::time::Instant::now() < deadline {
                    let accept_fut = listener.accept();
                    let Ok(Ok((mut stream, peer))) =
                        tokio::time::timeout(std::time::Duration::from_secs(10), accept_fut).await
                    else {
                        continue;
                    };
                    let mut buf = [0u8; 8192];
                    let n = match tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => continue,
                    };
                    let raw_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let req_line = raw_txt.lines().next().unwrap_or("").to_string();
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        ),
                    )
                    .await;
                    // Require the Case-unique callback token in the HTTP request line / body before
                    // recording an OOB hit or `ssrf_pivot` primitive so port scanners never trigger false wakes (#52.1)!
                    if !req_line.contains(&tok_clone) && !raw_txt.contains(&tok_clone) {
                        continue;
                    }
                    let payload = json!({
                        "token": tok_clone,
                        "peer": peer.to_string(),
                        "request_line": req_line,
                        "raw_http": raw_txt,
                    });
                    if let Ok(meta) = store.store_artifact(
                        ActorRole::Runtime,
                        "oob-listener",
                        "application/json",
                        format!("OOB hit {tok_clone}"),
                        &serde_json::to_vec_pretty(&payload).unwrap_or_default(),
                    ) {
                        if let Ok(st) = store.read_arc() {
                            let prim_id = format!("prim-{tok_clone}");
                            if !st.primitives.contains_key(&prim_id) {
                                let _ = store.record_primitive(
                                    ActorRole::Runtime,
                                    "oob-listener",
                                    Primitive {
                                        id: prim_id,
                                        kind: "ssrf_pivot".into(),
                                        target: "*".into(),
                                        summary: format!(
                                            "Verified Out-of-Band HTTP callback `{req_line}` from `{peer}`"
                                        ),
                                        conditions: Vec::new(),
                                        artifact_hashes: [meta.hash.clone()].into(),
                                        reusable_tool_id: None,
                                        verified: true,
                                        recorded_at_revision: 0,
                                        ..Primitive::default()
                                    },
                                );
                            }
                        }
                        let mut guard = hits.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.len() < 64 {
                            guard.push(OobHit {
                                ts_ms: now_ms(),
                                peer: peer.to_string(),
                                request_line: req_line,
                                raw_preview: raw_txt.chars().take(500).collect(),
                                artifact_hash: meta.hash,
                            });
                        }
                    }
                }
                // Evict expired listener entries once no hits arrived, keeping hit-bearing tokens readable briefly (#52.1).
                let should_remove = hits.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
                if should_remove {
                    oob_registry()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&tok_clone);
                } else {
                    let mut reg = oob_registry().lock().unwrap_or_else(|e| e.into_inner());
                    if reg.len() > 256 {
                        reg.remove(&tok_clone);
                    }
                }
            });

            Ok(json!({
                "token": token,
                "port": port,
                "callback_url": primary_url,
                "loopback_url": loopback_url,
                "docker_host_url": if allow_lan { Some(docker_host_url) } else { None },
                "lan_url": lan_url,
                "ttl_secs": 600,
                "usage": "Inject `callback_url` (or `docker_host_url` / `lan_url` for container/LAN targets when `allow_lan=true`), then call `oob_probe(action=\"poll_local\", token=...)`.",
            }))
        }

        "poll_local" => {
            let token = req_str(args, "token")?;
            let entry = oob_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&token)
                .cloned();
            let Some((cb_url, hits_arc)) = entry else {
                return Err(format!("unknown OOB token '{token}'"));
            };
            let list = hits_arc.lock().unwrap_or_else(|e| e.into_inner()).clone();
            Ok(json!({
                "token": token,
                "callback_url": cb_url,
                "hit_count": list.len(),
                "hits": list,
            }))
        }

        "poll_external" => {
            let poll_url = req_str(args, "poll_url")?;
            let res = broker
                .http_request(
                    ctx.actor,
                    &ctx.actor_id,
                    HttpProbeRequest {
                        method: "GET".into(),
                        url: poll_url.clone(),
                        headers: BTreeMap::new(),
                        body: None,
                        timeout_secs: Some(15),
                        intent_id: ctx.active_intent_id.clone(),
                        session_slot: None,
                        follow_redirects: false,
                        auth_role: None,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "poll_url": poll_url,
                "status": res.status,
                "body_preview": res.body_preview.chars().take(4000).collect::<String>(),
                "artifact_hash": res.artifact_hash,
            }))
        }

        other => Err(format!(
            "unsupported oob_probe action '{other}' (expected start_local | poll_local | poll_external)"
        )),
    }
}

pub(super) fn detect_local_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
}

pub(super) fn build_http_batch_untrusted_preview(
    store: &holmes_kernel::CaseStore,
    artifact_hash: &str,
    preview_bytes: usize,
    extra_secrets: &[String],
) -> Option<String> {
    if preview_bytes == 0 {
        return None;
    }
    let bytes = store.read_artifact(artifact_hash).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let raw_body = val
        .pointer("/response/body")
        .or_else(|| val.pointer("/response/body_preview"))
        .and_then(Value::as_str)?;
    if raw_body.trim().is_empty() || raw_body.starts_with("[BINARY RESPONSE") {
        return None;
    }
    let pre_slice = clip_utf8_bytes(raw_body, preview_bytes.saturating_mul(4).max(512));
    let sanitized = holmes_kernel::strip_ansi_and_control_chars(&pre_slice);
    let redacted = holmes_kernel::redact_with_extra_secrets(&sanitized, extra_secrets);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(clip_utf8_bytes(trimmed, preview_bytes))
}

// ---------------------------------------------------------------------------
// Native Cross-Platform Browser Engine Tools (`#93`)
// ---------------------------------------------------------------------------
