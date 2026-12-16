//! Unified outbound `AmbientWirePipeline` shared across `RuntimeBroker::http_request`,
//! `Vault` `0-Token` refresh, and `EgressProxy` plaintext `http://` forwarding (`v4.6.3` `BP4`).
//!
//! Coverage boundary:
//! - Plaintext `http://` and direct `RuntimeBroker` HTTPS requests pass through this pipeline.
//! - `HTTPS CONNECT` tunnels (`proxy/mitm_tls.rs`) are raw end-to-end encrypted TLS passthrough
//!   and raw TCP streams bypass HTTP framing; neither is rewritten by this pipeline.
//!
//! Security boundary:
//! - Only `BypassLayer::AmbientPerimeter` contracts passing `is_safe_ambient_perimeter()` and
//!   non-credential `OriginTransportProfile` settings mount ambiently.
//! - `RoutingAndAcl`, `ParserAndFilter`, and `StateAndPrivilegePivot` transforms (including
//!   `RewritePath`, `OverrideMethodOrContentType`, and static private/loopback IP headers)
//!   mount strictly when explicitly referenced by `Intent.source_primitive_ids`.

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    BypassLayer, CapabilityConsumptionReceipt, CapabilityContract, CapabilityMaterialRef,
    CaseState, ConsumptionOutcome, EndpointSignal, IpHeaderRotationMode, PathRewriteMode,
    WireTransformOp, compute_wire_transform_hash, contains_reserved_or_private_ip_literal,
    is_client_ip_header_name, is_routing_or_override_header_name, is_sensitive_header_name,
    normalize_web_origin_url,
};
use url::Url;

use super::{DEFAULT_BROWSER_USER_AGENT, generate_fresh_public_test_ipv4};
use crate::now_ms;

/// Default CLI/HTTP library `User-Agent` prefixes normalized to a browser UA when present.
/// An explicit empty `User-Agent: ""` returns `false` and is preserved verbatim.
pub fn is_default_cli_library_user_agent(ua: &str) -> bool {
    let lc = ua.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    [
        "curl/",
        "python-requests/",
        "python-urllib/",
        "python-httpx/",
        "aiohttp/",
        "go-http-client/",
        "wget/",
        "undici",
        "node-fetch/",
        "okhttp/",
        "axios/",
    ]
    .iter()
    .any(|pref| lc.starts_with(pref))
}

/// Zero-copy-friendly bounded detector for explicit perimeter ban/rate-limit signatures
/// (including SSE ban frames such as `{"type":"ban"}`).
pub fn detect_explicit_ban_signature(
    status: Option<u16>,
    resp_headers: &BTreeMap<String, String>,
    resp_body: &[u8],
) -> bool {
    let is_block_status = matches!(status, Some(403 | 429 | 503));
    if is_block_status {
        for (k, v) in resp_headers {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_ascii_lowercase();
            if kl == "cf-mitigated" && vl.contains("challenge") {
                return true;
            }
            if kl == "x-ratelimit-remaining" && vl == "0" && status == Some(429) {
                return true;
            }
        }
    }
    let is_sse = resp_headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && v.to_ascii_lowercase().contains("text/event-stream")
    });
    if !(is_block_status || (is_sse && status == Some(200)) || status == Some(401)) {
        return false;
    }
    let slice = &resp_body[..resp_body.len().min(8192)];
    if slice.is_empty() {
        return false;
    }
    let text = String::from_utf8_lossy(slice).to_ascii_lowercase();
    if text.contains("\"type\":\"ban\"")
        || text.contains("\"type\": \"ban\"")
        || text.contains("\"banned\":true")
        || text.contains("\"banned\": true")
        || text.contains("event: ban")
    {
        return true;
    }
    if !is_block_status {
        return false;
    }
    [
        "your account has been banned",
        "you have been banned",
        "temporarily banned",
        "permanently banned",
        "ip has been banned",
        "ip address is banned",
        "ip is blocked",
        "access denied - ip",
        "illegal request",
        "too many requests",
        "rate limit exceeded",
        "you are being rate limited",
        "violation of terms",
        "auto-banned",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

#[derive(Clone, Debug)]
pub struct PendingCapabilityReceipt {
    pub capability_id: String,
    pub transform_hash: String,
    pub layer: BypassLayer,
    /// `None` means the capability was applied and awaits the wire response outcome.
    pub fixed_outcome: Option<ConsumptionOutcome>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct AmbientTransformOutcome {
    pub effective_pacing_ms: Option<u64>,
    pub effective_method: String,
    pub pending_receipts: Vec<PendingCapabilityReceipt>,
}

#[derive(Clone, Copy, Debug)]
pub enum ReceiptExecOutcome {
    Response {
        status: u16,
        signal: EndpointSignal,
        explicit_ban: bool,
    },
    TransportError,
}

fn outcome_for_applied_layer(layer: BypassLayer, res: ReceiptExecOutcome) -> ConsumptionOutcome {
    match res {
        ReceiptExecOutcome::TransportError => ConsumptionOutcome::OutcomeUnknown,
        ReceiptExecOutcome::Response {
            status,
            signal,
            explicit_ban,
        } => {
            if explicit_ban || signal == EndpointSignal::WafBlock {
                return ConsumptionOutcome::AppliedButBlocked;
            }
            let blocked = match layer {
                BypassLayer::AmbientPerimeter => matches!(status, 403 | 429),
                BypassLayer::RoutingAndAcl => matches!(status, 401 | 403),
                BypassLayer::ParserAndFilter => matches!(status, 400 | 405 | 415 | 422),
                BypassLayer::StateAndPrivilegePivot => matches!(status, 401 | 403),
            };
            if blocked {
                ConsumptionOutcome::AppliedButBlocked
            } else {
                ConsumptionOutcome::Applied
            }
        }
    }
}

pub fn finalize_capability_receipts(
    pending: &[PendingCapabilityReceipt],
    execution_id: &str,
    attempt_id: Option<&str>,
    exec_outcome: ReceiptExecOutcome,
) -> Vec<CapabilityConsumptionReceipt> {
    pending
        .iter()
        .map(|p| CapabilityConsumptionReceipt {
            capability_id: p.capability_id.clone(),
            attempt_id: attempt_id.map(ToString::to_string),
            execution_id: execution_id.to_string(),
            transform_hash: p.transform_hash.clone(),
            outcome: p
                .fixed_outcome
                .unwrap_or_else(|| outcome_for_applied_layer(p.layer, exec_outcome)),
            error: p.error.clone(),
        })
        .collect()
}

fn header_is_suppressed(name: &str, suppress: &BTreeSet<String>) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    suppress.iter().any(|s| s.eq_ignore_ascii_case(&lc))
}

fn has_header_ci(headers: &BTreeMap<String, String>, name: &str) -> bool {
    headers.keys().any(|k| k.eq_ignore_ascii_case(name))
}

fn find_header_key_ci(headers: &BTreeMap<String, String>, name: &str) -> Option<String> {
    headers
        .keys()
        .find(|k| k.eq_ignore_ascii_case(name))
        .cloned()
}

/// Apply `User-Agent` normalization while preserving explicit custom UAs and explicit `User-Agent: ""`.
pub fn maybe_apply_user_agent(
    headers: &mut BTreeMap<String, String>,
    candidate_ua: &str,
    suppress: &BTreeSet<String>,
) {
    if header_is_suppressed("user-agent", suppress) || candidate_ua.trim().is_empty() {
        return;
    }
    if let Some(existing_key) = find_header_key_ci(headers, "user-agent") {
        let existing_val = headers.get(&existing_key).map(String::as_str).unwrap_or("");
        if existing_val.is_empty() || !is_default_cli_library_user_agent(existing_val) {
            return;
        }
        headers.remove(&existing_key);
    }
    headers.insert("User-Agent".into(), candidate_ua.to_string());
}

/// Apply a single declarative `PathRewriteMode` onto `target_url` (and optional carrier header),
/// keeping scheme, host, port, and query intact.
pub fn apply_path_rewrite(
    target_url: &mut Url,
    headers: &mut BTreeMap<String, String>,
    rewrite: &PathRewriteMode,
    suppress: &BTreeSet<String>,
) {
    let orig_path = target_url.path().to_string();
    match rewrite {
        PathRewriteMode::PrependNormalizedPrefix { prefix } => {
            if !orig_path.starts_with(prefix.as_str()) {
                let p = prefix.trim_end_matches('/');
                let rest = orig_path.trim_start_matches('/');
                let next = if rest.is_empty() {
                    format!("{p}/")
                } else {
                    format!("{p}/{rest}")
                };
                target_url.set_path(&next);
            }
        }
        PathRewriteMode::AppendSuffix { suffix } => {
            if !orig_path.ends_with(suffix.as_str()) {
                let next = format!("{orig_path}{suffix}");
                target_url.set_path(&next);
            }
        }
        PathRewriteMode::PercentEncodeLastSlash => {
            if orig_path.len() > 1
                && let Some(pos) = orig_path.rfind('/')
                && pos > 0
            {
                let mut next = String::with_capacity(orig_path.len() + 2);
                next.push_str(&orig_path[..pos]);
                next.push_str("%2f");
                next.push_str(&orig_path[pos + 1..]);
                target_url.set_path(&next);
            }
        }
        PathRewriteMode::CarrierPathWithRewriteHeader {
            public_carrier_path,
            header_name,
        } => {
            if !header_is_suppressed(header_name, suppress)
                && !is_sensitive_header_name(header_name)
                && !has_header_ci(headers, header_name)
            {
                headers.insert(header_name.clone(), orig_path);
            }
            target_url.set_path(public_carrier_path);
        }
    }
}

/// Apply a slice of explicit `WireTransformOp`s (already compatibility-checked) onto an outgoing request.
/// Explicit caller headers are never overwritten; `suppress` prevents injecting suppressed header names.
#[allow(clippy::too_many_arguments)]
pub fn apply_explicit_wire_ops<F>(
    ops: &[WireTransformOp],
    method_upper: &mut String,
    target_url: &mut Url,
    headers: &mut BTreeMap<String, String>,
    body: &mut Option<String>,
    suppress: &BTreeSet<String>,
    mut interpolate_ip: F,
    mut set_json_ptr: impl FnMut(&mut serde_json::Value, &str, serde_json::Value),
) where
    F: FnMut(&str) -> String,
{
    for op in ops {
        match op {
            WireTransformOp::InjectHeaders { headers: th } => {
                for (tk, tv) in th {
                    if !is_sensitive_header_name(tk)
                        && !header_is_suppressed(tk, suppress)
                        && !has_header_ci(headers, tk)
                    {
                        headers.insert(tk.clone(), interpolate_ip(tv));
                    }
                }
            }
            WireTransformOp::OverrideQueryOrJsonFields {
                query_params,
                json_pointers,
            } => {
                if !query_params.is_empty() {
                    let existing_q: BTreeSet<String> = target_url
                        .query_pairs()
                        .map(|(k, _)| k.into_owned())
                        .collect();
                    let mut qp = target_url.query_pairs_mut();
                    for (qk, qv) in query_params {
                        if !existing_q.contains(qk) {
                            qp.append_pair(qk, &interpolate_ip(qv));
                        }
                    }
                }
                if !json_pointers.is_empty()
                    && let Some(raw_b) = body.as_deref()
                    && let Ok(mut jval) = serde_json::from_str::<serde_json::Value>(raw_b)
                    && jval.is_object()
                {
                    for (ptr, val) in json_pointers {
                        set_json_ptr(&mut jval, ptr, val.clone());
                    }
                    if let Ok(serialized) = serde_json::to_string(&jval) {
                        *body = Some(serialized);
                    }
                }
            }
            WireTransformOp::RewritePath { rewrite } => {
                apply_path_rewrite(target_url, headers, rewrite, suppress);
            }
            WireTransformOp::OverrideMethodOrContentType {
                wire_method,
                override_header,
                content_type,
            } => {
                if let Some(wm) = wire_method {
                    *method_upper = wm.trim().to_ascii_uppercase();
                }
                if let Some((hk, hv)) = override_header
                    && !is_sensitive_header_name(hk)
                    && !header_is_suppressed(hk, suppress)
                    && !has_header_ci(headers, hk)
                {
                    headers.insert(hk.clone(), hv.clone());
                }
                if let Some(ct) = content_type
                    && !header_is_suppressed("content-type", suppress)
                    && !has_header_ci(headers, "content-type")
                {
                    headers.insert("Content-Type".into(), ct.clone());
                }
            }
            WireTransformOp::PrependWireSteps { .. } => {}
        }
    }
}

/// Apply safe ambient same-origin `CapabilityContract`s (`AmbientPerimeter`),
/// `OriginTransportProfile`, and browser `User-Agent` normalization onto `headers`.
///
/// Shared between `RuntimeBroker` (`http_client` / `Vault` refresh) and `EgressProxy`
/// plaintext `http://` forwarding so both egress paths follow identical ambient rules.
#[allow(clippy::too_many_arguments)]
pub fn apply_ambient_origin_layer<F, G>(
    state: &CaseState,
    norm_origin: &str,
    headers: &mut BTreeMap<String, String>,
    suppress: &BTreeSet<String>,
    slot_ua: Option<&str>,
    mut interpolate_ip: F,
    mut attempt_scoped_ip: G,
    pending_receipts: &mut Vec<PendingCapabilityReceipt>,
) -> Option<u64>
where
    F: FnMut(&str) -> String,
    G: FnMut() -> String,
{
    let mut effective_pacing_ms = state.policy.rate_limit_ms;
    let ts_now = now_ms();
    let mut recorded_ids: BTreeSet<String> = pending_receipts
        .iter()
        .map(|r| r.capability_id.clone())
        .collect();

    // 1. Verified, safe `AmbientPerimeter` capability contracts covering `norm_origin`.
    for (pid, cc) in &state.capability_contracts {
        if !state
            .primitives
            .get(pid)
            .is_some_and(|p| p.verified && !p.invalidated)
            || !cc.is_usable_at(state.credential_epoch, ts_now)
            || !cc.is_safe_ambient_perimeter()
            || !cc.covers_origin_or_target(norm_origin, &state.cross_origin_trust_edges)
        {
            continue;
        }
        let Some(CapabilityMaterialRef::WireTransform { ref material }) = cc.material_ref else {
            continue;
        };
        let mut applied_any = false;
        for op in &material.ops {
            if let WireTransformOp::InjectHeaders { headers: th } = op {
                for (tk, tv) in th {
                    if is_sensitive_header_name(tk)
                        || is_routing_or_override_header_name(tk)
                        || header_is_suppressed(tk, suppress)
                        || has_header_ci(headers, tk)
                    {
                        continue;
                    }
                    let rendered = interpolate_ip(tv);
                    if contains_reserved_or_private_ip_literal(&rendered) {
                        continue;
                    }
                    headers.insert(tk.clone(), rendered);
                    applied_any = true;
                }
            }
        }
        if applied_any && recorded_ids.insert(pid.clone()) {
            pending_receipts.push(PendingCapabilityReceipt {
                capability_id: pid.clone(),
                transform_hash: compute_wire_transform_hash(&material.ops),
                layer: BypassLayer::AmbientPerimeter,
                fixed_outcome: None,
                error: None,
            });
        }
    }

    // 2. `OriginTransportProfile` (`VC3` / `v4.6.3`)
    if let Some(prof) = state.origin_transport_profiles.get(norm_origin) {
        if let Some(ms) = prof.min_pacing_ms {
            effective_pacing_ms = Some(effective_pacing_ms.unwrap_or(0).max(ms));
        }
        for (dk, dv) in &prof.default_headers {
            if is_sensitive_header_name(dk)
                || is_routing_or_override_header_name(dk)
                || header_is_suppressed(dk, suppress)
                || has_header_ci(headers, dk)
            {
                continue;
            }
            if is_client_ip_header_name(dk) && !dv.contains("{{random_ipv4}}") {
                continue;
            }
            let rendered = interpolate_ip(dv);
            if contains_reserved_or_private_ip_literal(&rendered) {
                continue;
            }
            headers.insert(dk.clone(), rendered);
        }
        let mut applied_profile_ip = false;
        match &prof.ip_header_strategy {
            IpHeaderRotationMode::Disabled => {}
            IpHeaderRotationMode::PerAttemptFreshIpv4 { header_name } => {
                if !header_is_suppressed(header_name, suppress)
                    && !has_header_ci(headers, header_name)
                {
                    let ip = attempt_scoped_ip();
                    if !contains_reserved_or_private_ip_literal(&ip) {
                        headers.insert(header_name.clone(), ip);
                        applied_profile_ip = true;
                    }
                }
            }
            IpHeaderRotationMode::PerRequestFreshIpv4 { header_name } => {
                if !header_is_suppressed(header_name, suppress)
                    && !has_header_ci(headers, header_name)
                {
                    let ip = generate_fresh_public_test_ipv4();
                    if !contains_reserved_or_private_ip_literal(&ip) {
                        headers.insert(header_name.clone(), ip);
                        applied_profile_ip = true;
                    }
                }
            }
        }
        if applied_profile_ip
            && let Some(ref bound_pid) = prof.bound_primitive_id
            && recorded_ids.insert(bound_pid.clone())
        {
            let thash = state
                .capability_contracts
                .get(bound_pid)
                .map(CapabilityContract::wire_ops)
                .map(compute_wire_transform_hash)
                .unwrap_or_else(|| "profile-ip-rotation".into());
            pending_receipts.push(PendingCapabilityReceipt {
                capability_id: bound_pid.clone(),
                transform_hash: thash,
                layer: BypassLayer::AmbientPerimeter,
                fixed_outcome: None,
                error: None,
            });
        }
        if let Some(ref pinned_ua) = prof.pinned_user_agent {
            maybe_apply_user_agent(headers, pinned_ua, suppress);
        }
    }

    // 3. Slot pinned UA -> global `DEFAULT_BROWSER_USER_AGENT`
    let fallback_ua = slot_ua.unwrap_or(DEFAULT_BROWSER_USER_AGENT);
    maybe_apply_user_agent(headers, fallback_ua, suppress);

    effective_pacing_ms
}

/// Apply `AmbientWirePipeline` to an `EgressProxy` plaintext HTTP header vector in-place.
/// Preserves duplicate non-UA headers and explicit custom or empty `User-Agent: ""`.
pub fn apply_ambient_layer_to_proxy_headers(
    state: &CaseState,
    parsed: &Url,
    raw_headers: &mut Vec<(String, String)>,
) -> (Option<u64>, Vec<PendingCapabilityReceipt>) {
    let norm_origin = normalize_web_origin_url(parsed.as_str())
        .unwrap_or_else(|| parsed.origin().ascii_serialization());
    let mut header_map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in raw_headers.iter() {
        if !has_header_ci(&header_map, k) {
            header_map.insert(k.clone(), v.clone());
        }
    }
    let before_keys: BTreeSet<String> = header_map.keys().map(|k| k.to_ascii_lowercase()).collect();
    let before_ua =
        find_header_key_ci(&header_map, "user-agent").and_then(|k| header_map.get(&k).cloned());
    let suppress = BTreeSet::new();
    let mut pending = Vec::new();
    let pacing = apply_ambient_origin_layer(
        state,
        &norm_origin,
        &mut header_map,
        &suppress,
        None,
        |raw| {
            if !raw.contains("{{random_ipv4") {
                return raw.to_string();
            }
            let ip1 = generate_fresh_public_test_ipv4();
            let ip2 = generate_fresh_public_test_ipv4();
            raw.replace("{{random_ipv4}}", &ip1)
                .replace("{{random_ipv4_2}}", &ip2)
        },
        generate_fresh_public_test_ipv4,
        &mut pending,
    );
    let after_ua =
        find_header_key_ci(&header_map, "user-agent").and_then(|k| header_map.get(&k).cloned());
    if after_ua != before_ua {
        raw_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("user-agent"));
        if let Some(ua) = after_ua {
            raw_headers.push(("User-Agent".into(), ua));
        }
    }
    for (k, v) in header_map {
        let kl = k.to_ascii_lowercase();
        if kl != "user-agent" && !before_keys.contains(&kl) {
            raw_headers.push((k, v));
        }
    }
    (pacing, pending)
}
