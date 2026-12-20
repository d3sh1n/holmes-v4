//! Network, HTTP batch, auth-diff, DNS, OOB callback, and traffic/coverage ledger drivers.

use super::browser_auth::{apply_auth_profile_for_url, list_auth_profile_names};
use super::cognition::build_risk_coverage_summary_json;
use super::{
    ToolContext, ToolExecutor, clip_utf8_bytes, now_ms, opt_str, opt_str_set, opt_str_vec, req_str,
    resolve_artifact_hashes,
};
use holmes_kernel::{
    ActorRole, EndpointCoverageFilter, EndpointCoverageNode, EvidenceLink, EvidenceRelation,
    EvidenceSubject, HttpRaceMode, OperationExtractorRule, OriginProtocolExtractors, Primitive,
};
use holmes_runtime::{
    DEFAULT_TRAFFIC_SEARCH_LIMIT, DnsLookupRequest, HttpCohortOptions, HttpProbeRequest,
    MAX_CONCURRENCY_COHORT_STREAMS, MAX_TRAFFIC_SEARCH_LIMIT, MintOobCanaryRequest, RuntimeBroker,
    RuntimeEvent, TrafficSearchQuery,
};

pub(crate) const MAX_AGENT_HTTP_BATCH_ITEMS: usize = 16;
pub(crate) const MAX_AGENT_HTTP_BATCH_TOTAL_BYTES: usize = 16_384;
pub(crate) const MAX_AGENT_HTTP_BATCH_SINGLE_BODY_BYTES: usize = 4_096;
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
                let clean_dns_tok = |raw: &str| -> String {
                    raw.trim()
                        .trim_matches(|c: char| matches!(c, '[' | ']' | '"' | '\'' | '`'))
                        .trim()
                        .to_string()
                };
                let mut names: Vec<String> = match args.get("names") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(clean_dns_tok)
                        .filter(|s| !s.is_empty())
                        .collect(),
                    Some(Value::String(s)) => {
                        if let Ok(parsed) = serde_json::from_str::<Vec<String>>(s.trim()) {
                            parsed
                                .into_iter()
                                .map(|x| clean_dns_tok(&x))
                                .filter(|x| !x.is_empty())
                                .collect()
                        } else {
                            s.split([',', ' ', '\n', '\t'])
                                .map(clean_dns_tok)
                                .filter(|x| !x.is_empty())
                                .collect()
                        }
                    }
                    _ => Vec::new(),
                };
                if names.is_empty()
                    && let Some(single) = opt_str(&args, "name")
                {
                    let cleaned = clean_dns_tok(&single);
                    if !cleaned.is_empty() {
                        names.push(cleaned);
                    }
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
                let note = opt_str(&args, "note")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());

                let mut extractor_rules: Vec<OperationExtractorRule> = Vec::new();
                if let Some(raw_arr) = args.get("operation_extractors").and_then(Value::as_array) {
                    for (idx, item) in raw_arr.iter().enumerate() {
                        let rule = parse_operation_extractor_rule_json(item)
                            .map_err(|e| format!("invalid operation_extractors[{idx}]: {e}"))?;
                        extractor_rules.push(rule);
                    }
                }
                let code_pointer = opt_str(&args, "code_pointer")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let has_protocol_spec = !extractor_rules.is_empty() || code_pointer.is_some();

                let status_opt = match args.get("status") {
                    Some(v) if !v.is_null() => {
                        let code = v.as_u64().ok_or(
                            "calibrate_origin_baseline `status` must be an integer (100..=599)",
                        )?;
                        if !(100..=599).contains(&code) {
                            return Err(format!("invalid HTTP status {code} (expected 100..=599)"));
                        }
                        Some(code as u16)
                    }
                    _ => None,
                };

                if status_opt.is_none() && !has_protocol_spec {
                    return Err(
                        "calibrate_origin_baseline requires integer `status` (e.g. 500 or 200) and/or protocol extractors (`operation_extractors` / `code_pointer`)"
                            .into(),
                    );
                }

                let mut latest_state = None;
                let mut calibrated_status = None;
                let mut calibrated_body_len = None;
                if let Some(status) = status_opt {
                    let body_len = args.get("body_len").and_then(Value::as_u64).unwrap_or(0);
                    let body_contains = opt_str(&args, "body_contains")
                        .map(|s| clip_utf8_bytes(s.trim(), 256))
                        .filter(|s| !s.is_empty());
                    let st = store
                        .calibrate_origin_baseline(
                            ctx.actor,
                            &ctx.actor_id,
                            origin.clone(),
                            status,
                            body_len,
                            body_contains,
                            note.clone(),
                        )
                        .map_err(|e| e.to_string())?;
                    calibrated_status = Some(status);
                    calibrated_body_len = Some(body_len);
                    latest_state = Some(st);
                }

                if has_protocol_spec {
                    let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                    let mut raw_hashes = opt_str_set(&args, "evidence_hashes");
                    if raw_hashes.is_empty() {
                        raw_hashes = opt_str_set(&args, "artifact_hashes");
                    }
                    let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                    let spec = OriginProtocolExtractors {
                        operation_extractors: extractor_rules,
                        code_pointer,
                    };
                    let st = store
                        .calibrate_origin_protocol(
                            ctx.actor,
                            &ctx.actor_id,
                            origin.clone(),
                            spec,
                            resolved_hashes,
                            note,
                        )
                        .map_err(|e| e.to_string())?;
                    latest_state = Some(st);
                }

                let state = latest_state
                    .or_else(|| store.read_arc().ok())
                    .ok_or_else(|| "failed to read CaseState after calibration".to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                let mut resp = json!({
                    "revision": state.revision,
                    "origin": origin,
                    "calibrated": true,
                });
                if let Some(st_code) = calibrated_status {
                    resp["status"] = json!(st_code);
                    resp["body_len"] = json!(calibrated_body_len.unwrap_or(0));
                }
                if has_protocol_spec {
                    resp["protocol_calibrated"] = json!(true);
                }
                Ok((resp, None))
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
                let raw_race_mode = opt_str(&args, "race_mode")
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "none".to_string());
                let parsed_race_mode: Option<HttpRaceMode> = match raw_race_mode.as_str() {
                    "none" => None,
                    "concurrent_burst" => Some(HttpRaceMode::ConcurrentBurst),
                    "h2_single_packet" => Some(HttpRaceMode::H2SinglePacket),
                    "h1_last_byte" => Some(HttpRaceMode::H1LastByte),
                    other => {
                        return Err(format!(
                            "unsupported http_batch `race_mode` '{other}' (expected 'none' | 'concurrent_burst' | 'h2_single_packet' | 'h1_last_byte')"
                        ));
                    }
                };
                let max_items = if parsed_race_mode.is_some() {
                    MAX_CONCURRENCY_COHORT_STREAMS
                } else {
                    MAX_AGENT_HTTP_BATCH_ITEMS
                };
                if requests.is_empty() {
                    return Err("http_batch `requests` array must contain at least 1 item".into());
                }
                if requests.len() > max_items {
                    return Err(format!(
                        "http_batch is limited to {max_items} requests per call (got {}); split into smaller batches or use crystallize_tool",
                        requests.len()
                    ));
                }
                let max_total_bytes = if parsed_race_mode.is_some() {
                    MAX_AGENT_HTTP_BATCH_TOTAL_BYTES.saturating_add(8_192)
                } else {
                    MAX_AGENT_HTTP_BATCH_TOTAL_BYTES
                };
                let serialized_len = serde_json::to_vec(&args).map(|b| b.len()).unwrap_or(0);
                if serialized_len > max_total_bytes {
                    return Err(format!(
                        "http_batch arguments exceed {max_total_bytes} serialized JSON bytes (got {serialized_len} bytes); keep batches <= {max_items} requests and each body <= {MAX_AGENT_HTTP_BATCH_SINGLE_BODY_BYTES} bytes"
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
                    let body = if let Some(mp_arr) =
                        request.get("multipart_parts").and_then(Value::as_array)
                        && !mp_arr.is_empty()
                    {
                        if request
                            .get("body")
                            .is_some_and(|b| !b.is_null() && b.as_str() != Some(""))
                        {
                            return Err(format!(
                                "requests[{index}] cannot set both `body` and `multipart_parts`"
                            ));
                        }
                        let raw_parts: Vec<holmes_kernel::MultipartPartSpec> =
                            serde_json::from_value(Value::Array(mp_arr.clone()))
                                .map_err(|e| format!("requests[{index}].multipart_parts: {e}"))?;
                        let expanded =
                            holmes_runtime::expand_run_scoped_macros_in_multipart_parts(&raw_parts);
                        let (ct, encoded_body) =
                            holmes_runtime::encode_multipart_form_data_raw(&expanded)
                                .map_err(|e| e.to_string())?;
                        headers.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));
                        headers.insert("Content-Type".into(), ct);
                        Some(encoded_body)
                    } else {
                        match request.get("body") {
                            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                            Some(Value::Object(_) | Value::Array(_)) => {
                                if !headers
                                    .keys()
                                    .any(|k| k.eq_ignore_ascii_case("content-type"))
                                {
                                    headers
                                        .insert("Content-Type".into(), "application/json".into());
                                }
                                request.get("body").map(|v| v.to_string())
                            }
                            Some(Value::Number(n)) => Some(n.to_string()),
                            _ => None,
                        }
                    };
                    if let Some(ref b) = body
                        && b.len() > MAX_AGENT_HTTP_BATCH_SINGLE_BODY_BYTES
                    {
                        return Err(format!(
                            "requests[{index}].body exceeds {MAX_AGENT_HTTP_BATCH_SINGLE_BODY_BYTES} bytes (got {} bytes); use http_request or crystallize_tool for large payloads",
                            b.len()
                        ));
                    }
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
                        suppress_ambient_headers: std::collections::BTreeSet::new(),
                    };
                    if parsed_race_mode.is_none()
                        && self.ablation.endpoint_ledger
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
                                body_preview: None,
                                redirect_location: None,
                                error: None,
                            },
                            true,
                        ));
                        continue;
                    }
                    live_indices.push(index);
                    items.push((label, probe_req));
                }

                if let Some(race_mode) = parsed_race_mode {
                    let repeat = match args.get("repeat") {
                        Some(v) if !v.is_null() => {
                            let r = v
                                .as_u64()
                                .ok_or("http_batch `repeat` must be an integer in 2..=20")?;
                            if !(2..=20).contains(&r) {
                                return Err(format!(
                                    "http_batch `repeat` must be in 2..=20 (got {r})"
                                ));
                            }
                            r as usize
                        }
                        _ => {
                            if items.len() == 1 {
                                8
                            } else {
                                1
                            }
                        }
                    };
                    let settle_ms = match args.get("settle_ms") {
                        Some(v) if !v.is_null() => {
                            let ms = v
                                .as_u64()
                                .ok_or("http_batch `settle_ms` must be an integer in 10..=250")?;
                            if !(10..=250).contains(&ms) {
                                return Err(format!(
                                    "http_batch `settle_ms` must be in 10..=250 (got {ms})"
                                ));
                            }
                            ms
                        }
                        _ => 50,
                    };
                    let cohort = self
                        .broker
                        .http_concurrency_cohort(
                            ctx.actor,
                            &ctx.actor_id,
                            items,
                            HttpCohortOptions {
                                mode: race_mode,
                                repeat,
                                settle_ms,
                                fail_warmup_at_index: None,
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    let extra_secrets =
                        holmes_kernel::harvest_case_vault_secret_literals(store.directory(), 8);
                    let payload = format_compact_concurrency_cohort_json(
                        &raw_race_mode,
                        &cohort,
                        &extra_secrets,
                    );
                    return Ok((payload, None));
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
                        if let Some(loc) = &outcome.redirect_location {
                            row["location"] = json!(loc);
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
                        {
                            let cap_chars = preview_bytes.min(200);
                            let inline_prev = outcome
                                .body_preview
                                .as_deref()
                                .and_then(|raw| sanitize_batch_preview_str(raw, cap_chars, &extra_secrets))
                                .or_else(|| {
                                    outcome.artifact_hash.as_deref().and_then(|hash| {
                                        build_http_batch_untrusted_preview(
                                            store,
                                            hash,
                                            preview_bytes,
                                            &extra_secrets,
                                        )
                                        .map(|s| s.chars().take(200).collect::<String>())
                                    })
                                });
                            if let Some(preview) = inline_prev {
                                row["untrusted_preview"] = json!(preview);
                            }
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

            "diff_browser_wire_headers" => {
                let blocked_hash = req_str(&args, "blocked_artifact_hash")?;
                let probe_url = opt_str(&args, "browser_probe_url");
                let res = self
                    .broker
                    .diff_browser_wire_headers(
                        ctx.actor,
                        &ctx.actor_id,
                        blocked_hash.trim(),
                        probe_url.as_deref(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((res, None))
            }

            "upsert_origin_transport_profile" => {
                let raw_origin = req_str(&args, "origin")?;
                let origin = holmes_kernel::normalize_web_origin_url(&raw_origin)
                    .ok_or_else(|| format!("invalid http/https Web Origin '{raw_origin}'"))?;
                let mut default_headers: BTreeMap<String, String> = BTreeMap::new();
                if let Some(hmap) = args.get("default_headers").and_then(Value::as_object) {
                    for (k, v) in hmap {
                        if let Some(s) = v.as_str() {
                            if holmes_kernel::is_sensitive_header_name(k) {
                                return Err(format!(
                                    "default_headers forbids sensitive credential header '{k}'; store credentials via `save_auth_profile`"
                                ));
                            }
                            default_headers.insert(k.trim().to_string(), s.to_string());
                        }
                    }
                }
                let pinned_user_agent = opt_str(&args, "pinned_user_agent")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let min_pacing_ms = args.get("min_pacing_ms").and_then(Value::as_u64);
                let ip_header_strategy = match opt_str(&args, "ip_rotation_mode")
                    .as_deref()
                    .map(str::trim)
                {
                    None | Some("") | Some("disabled") => {
                        holmes_kernel::IpHeaderRotationMode::Disabled
                    }
                    Some("per_attempt") => {
                        holmes_kernel::IpHeaderRotationMode::PerAttemptFreshIpv4 {
                            header_name: opt_str(&args, "ip_rotation_header")
                                .unwrap_or_else(|| "X-Forwarded-For".to_string()),
                        }
                    }
                    Some("per_request") => {
                        holmes_kernel::IpHeaderRotationMode::PerRequestFreshIpv4 {
                            header_name: opt_str(&args, "ip_rotation_header")
                                .unwrap_or_else(|| "X-Forwarded-For".to_string()),
                        }
                    }
                    Some(other) => {
                        return Err(format!(
                            "invalid ip_rotation_mode '{other}' (expected 'disabled' | 'per_attempt' | 'per_request')"
                        ));
                    }
                };
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let mut anchor_artifact_hash = opt_str(&args, "anchor_artifact_hash")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|raw_h| {
                        crate::tools::resolve_artifact_hashes(
                            &cur_state,
                            std::collections::BTreeSet::from([raw_h.clone()]),
                        )
                        .into_iter()
                        .next()
                        .unwrap_or(raw_h)
                    });
                if ctx.actor != ActorRole::Operator {
                    let anchor = anchor_artifact_hash.as_deref().ok_or(
                        "upsert_origin_transport_profile requires `anchor_artifact_hash` proving a non-blocked on-wire response on this origin",
                    )?;
                    let raw = store
                        .read_artifact(anchor)
                        .map_err(|_| format!("unknown anchor_artifact_hash '{anchor}'"))?;
                    let art_json: Value = serde_json::from_slice(&raw).map_err(|_| {
                        format!("anchor_artifact_hash '{anchor}' is not an http+json wire capture")
                    })?;
                    let req_u = art_json
                        .get("request")
                        .and_then(|r| r.get("url"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| {
                            art_json
                                .get("url")
                                .or_else(|| art_json.get("origin"))
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                        })
                        .unwrap_or("");
                    let art_orig = holmes_kernel::normalize_web_origin_url(req_u)
                        .or_else(|| {
                            cur_state
                                .resolve_observation_by_artifact(anchor)
                                .and_then(|obs| holmes_kernel::normalize_web_origin_url(&obs.origin))
                        })
                        .unwrap_or_default();
                    if !art_orig.eq_ignore_ascii_case(&origin) {
                        return Err(format!(
                            "anchor_artifact_hash '{anchor}' belongs to origin '{art_orig}', expected '{origin}'"
                        ));
                    }
                    let resp_status = art_json
                        .get("response")
                        .and_then(|r| r.get("status"))
                        .and_then(Value::as_u64)
                        .or_else(|| art_json.get("status").and_then(Value::as_u64))
                        .or_else(|| {
                            cur_state
                                .resolve_observation_by_artifact(anchor)
                                .and_then(|obs| obs.status.map(u64::from))
                        })
                        .unwrap_or(0);
                    if matches!(resp_status, 0 | 403 | 429 | 503) {
                        return Err(format!(
                            "anchor_artifact_hash '{anchor}' recorded blocked/error HTTP status {resp_status}; verify a non-blocked response first before persisting OriginTransportProfile"
                        ));
                    }
                    anchor_artifact_hash = Some(anchor.to_string());
                }
                let profile = holmes_kernel::OriginTransportProfile {
                    origin: origin.clone(),
                    pinned_user_agent,
                    default_headers,
                    ip_header_strategy,
                    min_pacing_ms,
                    anchor_artifact_hash,
                    bound_primitive_id: None,
                    updated_at_revision: 0,
                };
                let st = store
                    .upsert_origin_transport_profile(ctx.actor, &ctx.actor_id, profile)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: st.case_id.clone(),
                    revision: st.revision,
                });
                Ok((
                    json!({
                        "ok": true,
                        "origin": origin,
                        "perimeter_state": "clear",
                        "revision": st.revision,
                    }),
                    None,
                ))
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
                // Accept structured `multipart_parts` (`VC5`), raw string bodies, or JSON objects/arrays!
                let body = if let Some(mp_arr) =
                    args.get("multipart_parts").and_then(Value::as_array)
                    && !mp_arr.is_empty()
                {
                    if args
                        .get("body")
                        .is_some_and(|b| !b.is_null() && b.as_str() != Some(""))
                    {
                        return Err(
                            "http_request cannot set both `body` and `multipart_parts`".into()
                        );
                    }
                    let raw_parts: Vec<holmes_kernel::MultipartPartSpec> =
                        serde_json::from_value(Value::Array(mp_arr.clone()))
                            .map_err(|e| format!("invalid multipart_parts: {e}"))?;
                    let expanded =
                        holmes_runtime::expand_run_scoped_macros_in_multipart_parts(&raw_parts);
                    let (ct, encoded_body) =
                        holmes_runtime::encode_multipart_form_data_raw(&expanded)
                            .map_err(|e| e.to_string())?;
                    headers.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));
                    headers.insert("Content-Type".into(), ct);
                    Some(encoded_body)
                } else {
                    match args.get("body") {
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
                    }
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
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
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
            "http_workflow" => {
                let resume_id = opt_str(&args, "resume_from_execution_id");
                let spec: holmes_kernel::WirePlanSpec = if let Some(spec_val) =
                    args.get("spec").or_else(|| args.get("plan"))
                    && !spec_val.is_null()
                {
                    serde_json::from_value(spec_val.clone())
                        .map_err(|e| format!("invalid `WirePlanSpec` in `http_workflow`: {e}"))?
                } else if args.get("steps").is_some() {
                    serde_json::from_value(args.clone()).map_err(|e| {
                        format!("invalid inline `WirePlanSpec` in `http_workflow`: {e}")
                    })?
                } else if let Some(pid) = opt_str(&args, "plan_id") {
                    let st = store.read_arc().map_err(|e| e.to_string())?;
                    st.crystallized_wire_plans.get(&pid).cloned().ok_or_else(|| {
                        format!(
                            "http_workflow `plan_id` '{pid}' not found in `CaseState.crystallized_wire_plans` (pass `spec` inline or call `crystallize_wire_plan` first)"
                        )
                    })?
                } else {
                    return Err(
                        "http_workflow requires either `spec` (a `WirePlanSpec` object) or `plan_id` (an existing crystallized wire plan)".into(),
                    );
                };
                let run = self
                    .broker
                    .execute_wire_plan(
                        ctx.actor,
                        &ctx.actor_id,
                        ctx.active_intent_id.clone(),
                        spec,
                        resume_id.as_deref(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((run.folded_summary, None))
            }

            "crystallize_wire_plan" => {
                let plan_id = opt_str(&args, "plan_id");
                let execution_ids: Vec<String> = args
                    .get("execution_ids")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let eff_attempt = self
                    .broker
                    .resolve_effective_attempt_id(ctx.active_intent_id.as_deref());
                let (plan, source_ids) = self
                    .broker
                    .crystallize_wire_plan_from_executions(
                        ctx.actor,
                        &ctx.actor_id,
                        plan_id,
                        &execution_ids,
                        eff_attempt.as_deref(),
                    )
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "crystallized": true,
                        "plan_id": plan.plan_id,
                        "spec_hash": plan.canonical_spec_hash(),
                        "step_count": plan.steps.len(),
                        "source_execution_ids": source_ids,
                        "spec": plan,
                    }),
                    None,
                ))
            }

            "run_differential_experiment" => {
                let exp_val = args
                    .get("experiment")
                    .cloned()
                    .unwrap_or_else(|| args.clone());
                let experiment: holmes_kernel::DifferentialExperiment =
                    serde_json::from_value(exp_val).map_err(|e| {
                        format!(
                            "invalid `DifferentialExperiment` in `run_differential_experiment`: {e}"
                        )
                    })?;
                let (record, run) = self
                    .broker
                    .execute_differential_experiment(
                        ctx.actor,
                        &ctx.actor_id,
                        ctx.active_intent_id.clone(),
                        experiment,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "differential_experiment_id": record.id,
                        "hypothesis_id": record.experiment.hypothesis_id,
                        "competing_hypothesis_ids": record.experiment.competing_hypothesis_ids,
                        "verdict": record.verdict,
                        "summary": record.summary,
                        "wire_plan_execution_id": record.wire_plan_execution_id,
                        "baseline_artifact_hash": record.baseline_artifact_hash,
                        "perturbation_artifact_hash": record.perturbation_artifact_hash,
                        "readback_artifact_hash": record.readback_artifact_hash,
                        "wire_plan_summary": run.folded_summary,
                    }),
                    None,
                ))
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
    let explicit_profiles = !profiles.is_empty();
    let mut skipped_profiles: Vec<Value> = Vec::new();
    if !explicit_profiles {
        profiles.push("none".into());
        for p in list_auth_profile_names(broker) {
            if !profiles.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                let mut probe_h = BTreeMap::new();
                match apply_auth_profile_for_url(broker, &p, &url, &mut probe_h) {
                    Ok(()) => profiles.push(p),
                    Err(reason) if reason.contains("Origin-Pinning") => {
                        skipped_profiles.push(json!({
                            "profile": p,
                            "reason": reason,
                        }));
                    }
                    Err(_) => profiles.push(p),
                }
            }
        }
    }

    let is_anon_profile = |p: &str| -> bool {
        let t = p.trim();
        t.is_empty()
            || t.eq_ignore_ascii_case("none")
            || t.eq_ignore_ascii_case("unauth")
            || t.eq_ignore_ascii_case("anonymous")
    };
    let explicit_non_anon_requested = explicit_profiles
        && profiles.iter().any(|p| !is_anon_profile(p));

    let mut matrix = Vec::new();
    let mut tested_profiles: Vec<String> = Vec::new();
    let mut non_anon_probed = 0usize;
    let mut last_origin_pin_err: Option<String> = None;
    let mut captured_wire: Vec<(String, u16, bool, String, String)> = Vec::new();
    for prof in &profiles {
        let mut h = base_headers.clone();
        if let Err(err) = apply_auth_profile_for_url(broker, prof, &url, &mut h) {
            if err.contains("Origin-Pinning") {
                last_origin_pin_err = Some(err.clone());
                skipped_profiles.push(json!({
                    "profile": prof,
                    "reason": err,
                }));
                continue;
            }
            return Err(err);
        }
        if !is_anon_profile(prof) {
            non_anon_probed += 1;
        }
        tested_profiles.push(prof.clone());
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
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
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
        captured_wire.push((
            prof.clone(),
            res.status,
            res.soft_404_hint.is_some(),
            res.execution_id.clone(),
            res.artifact_hash.clone(),
        ));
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

    if captured_wire.len() >= 2
        && let Ok(cur_state) = broker.store().read_arc()
    {
        let attempt_id = holmes_runtime::current_active_attempt_id()
            .or_else(|| {
                ctx.active_intent_id
                    .as_deref()
                    .and_then(|iid| cur_state.intents.get(iid))
                    .and_then(|i| i.active_attempt_id.clone())
            })
            .unwrap_or_else(|| "att-auth-diff".to_string());
        let cell_key = cur_state
            .resolve_observation_by_artifact(&captured_wire[0].4)
            .map(|obs| {
                clip_utf8_bytes(
                    &format!(
                        "{} {}{} [{}]::idor_bac",
                        obs.method,
                        obs.origin,
                        obs.path_template,
                        obs.effective_operation()
                    ),
                    384,
                )
            })
            .unwrap_or_else(|| {
                clip_utf8_bytes(
                    &format!("{} {}::idor_bac", method.trim().to_ascii_uppercase(), url),
                    384,
                )
            });
        let subject = EvidenceSubject::CoverageCell { key: cell_key };
        let is_anon_role = |p: &str| -> bool {
            let t = p.trim();
            t.is_empty()
                || t.eq_ignore_ascii_case("none")
                || t.eq_ignore_ascii_case("unauth")
                || t.eq_ignore_ascii_case("anonymous")
        };
        let owner_idx = captured_wire
            .iter()
            .position(|(p, st, soft404, _, _)| {
                !is_anon_role(p) && (200..300).contains(st) && !soft404
            })
            .or_else(|| {
                captured_wire
                    .iter()
                    .position(|(p, _, _, _, _)| !is_anon_role(p))
            });
        let mut links = Vec::with_capacity(captured_wire.len());
        for (idx, (prof, status, _, exec_id, art_hash)) in captured_wire.iter().enumerate() {
            if exec_id.is_empty() || art_hash.len() != 64 {
                continue;
            }
            let relation = if is_anon_role(prof) {
                EvidenceRelation::Anonymous
            } else if Some(idx) == owner_idx {
                EvidenceRelation::OwnerBaseline
            } else {
                EvidenceRelation::Attacker
            };
            links.push(EvidenceLink {
                attempt_id: attempt_id.clone(),
                execution_id: exec_id.clone(),
                artifact_hash: art_hash.clone(),
                relation,
                subject: subject.clone(),
                note: Some(clip_utf8_bytes(
                    &format!("auth_diff_probe role='{prof}' status={status}"),
                    256,
                )),
            });
        }
        if !links.is_empty() {
            let _ = broker
                .store()
                .link_evidence(ctx.actor, &ctx.actor_id, links);
        }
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

    if explicit_non_anon_requested
        && non_anon_probed == 0
        && let Some(pin_err) = last_origin_pin_err
    {
        return Err(pin_err);
    }

    Ok(json!({
        "method": method,
        "url": url,
        "profiles_tested": tested_profiles,
        "skipped_profiles": skipped_profiles,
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
        "start_local" | "mint_canary" => {
            if let Some(daemon) = broker.oob_daemon() {
                let cur_state = broker.store().read_arc().map_err(|e| e.to_string())?;
                daemon.register_case_store(&cur_state.case_id, broker.store().clone());
                let sink_url = opt_str(args, "sink_url")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let sink_method = opt_str(args, "sink_method")
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty());
                let sink_param = opt_str(args, "sink_param")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let target_surface = sink_url.as_ref().map(|u| {
                    let m_prefix = sink_method
                        .as_deref()
                        .map(|m| format!("{m} "))
                        .unwrap_or_default();
                    let p_suffix = sink_param
                        .as_deref()
                        .map(|p| format!(" [param:{p}]"))
                        .unwrap_or_default();
                    clip_utf8_bytes(&format!("{m_prefix}{u}{p_suffix}"), 240)
                });
                let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64);
                let canary = daemon
                    .mint_canary(MintOobCanaryRequest {
                        case_id: cur_state.case_id.clone(),
                        actor: ctx.actor,
                        actor_id: ctx.actor_id.clone(),
                        intent_id: ctx.active_intent_id.clone(),
                        hypothesis_id: opt_str(args, "hypothesis_id"),
                        finding_id: opt_str(args, "finding_id"),
                        target_surface,
                        ttl_secs,
                    })
                    .map_err(|e| e.to_string())?;
                let port = daemon.port();
                let callback_url = daemon.callback_url_for(&canary.token, "");
                let loopback_url = format!("http://127.0.0.1:{port}/{}", canary.token);
                let docker_host_url =
                    format!("http://host.docker.internal:{port}/{}", canary.token);
                let lan_url =
                    detect_local_lan_ip().map(|ip| format!("http://{ip}:{port}/{}", canary.token));
                return Ok(json!({
                    "token": canary.token,
                    "port": port,
                    "callback_url": callback_url,
                    "js_callback_url": daemon.callback_url_for(&canary.token, ".js"),
                    "gif_callback_url": daemon.callback_url_for(&canary.token, ".gif"),
                    "loopback_url": loopback_url,
                    "docker_host_url": docker_host_url,
                    "lan_url": lan_url,
                    "attempt_id": canary.attempt_id,
                    "expires_at_ms": canary.expires_at_ms,
                    "ttl_secs": ttl_secs.unwrap_or(holmes_runtime::OOB_DEFAULT_TTL_SECS),
                    "persistent_daemon": true,
                    "usage": "Inject `callback_url` (or `.js`/`.gif` variant, or `docker_host_url`/`lan_url` for container/LAN targets) via a gated target request, then call `oob_probe(action=\"poll_local\", token=...)` or submit `propose_finding(..., verification={ kind: \"async_oob\", token, trigger_spec })`.",
                }));
            }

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
            if let Ok(st) = broker.store().read_arc()
                && let Some(canary) = st.oob_canaries.get(&token)
            {
                let cb_url = broker
                    .oob_daemon()
                    .map(|d| d.callback_url_for(&canary.token, ""))
                    .unwrap_or_else(|| format!("oob://{}", canary.token));
                return Ok(json!({
                    "token": canary.token,
                    "callback_url": cb_url,
                    "attempt_id": canary.attempt_id,
                    "expires_at_ms": canary.expires_at_ms,
                    "hit_count": canary.hits.len(),
                    "hits": canary.hits,
                    "persistent_daemon": broker.oob_daemon().is_some(),
                }));
            }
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
                        suppress_ambient_headers: std::collections::BTreeSet::new(),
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
            "unsupported oob_probe action '{other}' (expected start_local | mint_canary | poll_local | poll_external)"
        )),
    }
}

fn parse_operation_extractor_rule_json(
    raw: &Value,
) -> std::result::Result<OperationExtractorRule, String> {
    if let Ok(direct) = serde_json::from_value::<OperationExtractorRule>(raw.clone()) {
        direct.validate().map_err(|e| e.to_string())?;
        return Ok(direct);
    }
    let Some(obj) = raw.as_object() else {
        return Err("extractor rule must be a JSON object".into());
    };
    let kind_lc = obj
        .get("kind")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let rule = match kind_lc.as_str() {
        "header" => {
            let name = obj
                .get("name")
                .or_else(|| obj.get("header"))
                .and_then(Value::as_str)
                .ok_or("header extractor requires `name`")?;
            OperationExtractorRule::Header {
                name: name.trim().to_string(),
            }
        }
        "query_param" | "query" | "param" => {
            let name = obj
                .get("name")
                .or_else(|| obj.get("param"))
                .or_else(|| obj.get("query_param"))
                .and_then(Value::as_str)
                .ok_or("query_param extractor requires `name`")?;
            OperationExtractorRule::QueryParam {
                name: name.trim().to_string(),
            }
        }
        "json_pointer" | "body_json_pointer" | "json" | "pointer" => {
            let ptr = obj
                .get("pointer")
                .or_else(|| obj.get("json_pointer"))
                .or_else(|| obj.get("path"))
                .and_then(Value::as_str)
                .ok_or("json_pointer extractor requires `pointer`")?;
            OperationExtractorRule::JsonPointer {
                pointer: ptr.trim().to_string(),
            }
        }
        other => {
            return Err(format!(
                "unsupported extractor kind '{other}' (expected 'header' | 'query_param' | 'json_pointer')"
            ));
        }
    };
    rule.validate().map_err(|e| e.to_string())?;
    Ok(rule)
}

fn format_compact_concurrency_cohort_json(
    race_mode: &str,
    cohort: &holmes_runtime::HttpCohortResponse,
    extra_secrets: &[String],
) -> Value {
    struct ClusterAcc {
        status: Option<u16>,
        signal: holmes_kernel::EndpointSignal,
        body_len: usize,
        count: usize,
        indices: Vec<usize>,
        sample_artifact: Option<String>,
        sample_preview: Option<String>,
        sample_error: Option<String>,
    }

    let mut cluster_order: Vec<(Option<u16>, String, usize, String)> = Vec::new();
    let mut clusters_map: std::collections::HashMap<
        (Option<u16>, String, usize, String),
        ClusterAcc,
    > = std::collections::HashMap::new();
    let mut streams: Vec<Value> = Vec::with_capacity(cohort.batch.outcomes.len());

    for out in &cohort.batch.outcomes {
        let short_art = out
            .artifact_hash
            .as_deref()
            .map(|h| h[..h.len().min(12)].to_string());
        let clean_prev = out
            .body_preview
            .as_deref()
            .and_then(|raw| sanitize_batch_preview_str(raw, 96, extra_secrets));
        let clean_err = out
            .error
            .as_deref()
            .map(|e| e.chars().take(96).collect::<String>());
        let discr = clean_err
            .clone()
            .or_else(|| clean_prev.as_deref().map(|p| p.chars().take(40).collect()))
            .unwrap_or_default();
        let key = (out.status, format!("{:?}", out.signal), out.body_len, discr);
        let acc = clusters_map.entry(key.clone()).or_insert_with(|| {
            cluster_order.push(key);
            ClusterAcc {
                status: out.status,
                signal: out.signal,
                body_len: out.body_len,
                count: 0,
                indices: Vec::new(),
                sample_artifact: short_art.clone(),
                sample_preview: clean_prev,
                sample_error: clean_err.clone(),
            }
        });
        acc.count += 1;
        acc.indices.push(out.index);
        if acc.sample_artifact.is_none() {
            acc.sample_artifact = short_art.clone();
        }

        let mut row = json!({
            "#": out.index,
            "status": out.status,
            "len": out.body_len,
        });
        if let Some(ref lbl) = out.label {
            row["label"] = json!(clip_utf8_bytes(lbl, 32));
        }
        if let Some(ref art) = short_art {
            row["artifact"] = json!(art);
        }
        if let Some(ref err) = clean_err {
            row["error"] = json!(clip_utf8_bytes(err, 72));
        }
        streams.push(row);
    }

    let clusters: Vec<Value> = cluster_order
        .into_iter()
        .take(10)
        .filter_map(|k| clusters_map.remove(&k))
        .map(|c| {
            let mut obj = json!({
                "status": c.status,
                "signal": c.signal,
                "len": c.body_len,
                "count": c.count,
                "streams": c.indices,
            });
            if let Some(art) = c.sample_artifact {
                obj["sample_artifact"] = json!(art);
            }
            if let Some(prev) = c.sample_preview {
                obj["sample_preview"] = json!(prev);
            }
            if let Some(err) = c.sample_error {
                obj["sample_error"] = json!(err);
            }
            obj
        })
        .collect();

    let mut payload = json!({
        "race_mode": race_mode,
        "sent": cohort.batch.sent,
        "duration_ms": cohort.batch.duration_ms,
        "telemetry": {
            "coordination_mode": cohort.telemetry.coordination_mode,
            "stream_count": cohort.telemetry.stream_count,
            "local_write_spread_us": cohort.telemetry.local_write_spread_us,
            "response_spread_ms": cohort.telemetry.response_spread_ms,
            "status_histogram": cohort.telemetry.status_histogram,
        },
        "clusters": clusters,
        "results": streams,
        "note": "Client-coordinated cohort (`local_write_spread_us` measures client dispatch window only; verify persistent server-side state via readback before proposing a race finding).",
    });

    if serde_json::to_string(&payload)
        .map(|s| s.len())
        .unwrap_or(0)
        >= 4_400
        && let Some(arr) = payload.get_mut("clusters").and_then(Value::as_array_mut)
    {
        for item in arr {
            if let Some(m) = item.as_object_mut() {
                m.remove("sample_preview");
            }
        }
    }
    payload
}

pub(super) fn detect_local_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
}

pub(super) fn sanitize_batch_preview_str(
    raw: &str,
    max_chars: usize,
    extra_secrets: &[String],
) -> Option<String> {
    if max_chars == 0 || raw.trim().is_empty() || raw.starts_with("[BINARY RESPONSE") {
        return None;
    }
    let sanitized = holmes_kernel::strip_ansi_and_control_chars(raw);
    let neutralized = holmes_kernel::neutralize_recon_control_markers(&sanitized);
    let redacted = holmes_kernel::redact_with_extra_secrets(&neutralized, extra_secrets);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(max_chars.min(200)).collect())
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
