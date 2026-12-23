//! Proxy execution ledger recording, approval gating, chunked-body decoding, and wire responses.

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, CaseState, CaseStore, DenialKind,
    EndpointObservation, EndpointSignal, ExecutionRecord, ExecutionStatus, RiskActionClass,
    RiskTier, endpoint_path_template, endpoint_vector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use uuid::Uuid;

use super::{DEFAULT_APPROVAL_TIMEOUT, MAX_PROXY_BODY_BYTES, MAX_PROXY_HEADER_BYTES, ProxyState};
use crate::{Result, now_ms};

pub(super) fn truncate_utf8_bytes(bytes: &[u8], max_bytes: usize) -> String {
    if bytes.is_empty() || max_bytes == 0 {
        return String::new();
    }
    let slice = &bytes[..bytes.len().min(max_bytes)];
    match std::str::from_utf8(slice) {
        Ok(s) => s.to_string(),
        Err(e) => {
            let valid = e.valid_up_to();
            if valid > 0 && bytes.len() > max_bytes && e.error_len().is_none() {
                String::from_utf8_lossy(&slice[..valid]).into_owned()
            } else {
                String::from_utf8_lossy(slice).into_owned()
            }
        }
    }
}

pub(super) fn is_proxy_sensitive_auth_header(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("proxy-authorization")
        || holmes_kernel::OperationExtractorRule::is_forbidden_auth_header(trimmed)
        || crate::redaction::is_sensitive_header_name(trimmed)
}

pub(super) fn stamp_proxy_execution_attempt_with_hint(
    store: &CaseStore,
    task_local_hint: Option<String>,
    record: &mut ExecutionRecord,
) {
    let eff_attempt = task_local_hint
        .or_else(crate::broker::current_active_attempt_id)
        .or_else(|| {
            store.read_arc().ok().and_then(|st| {
                crate::broker::resolve_effective_attempt_id_in_state(
                    &st,
                    record.intent_id.as_deref(),
                )
            })
        });
    record.attempt_id = eff_attempt.clone();
    if let Some(ref mut ep) = record.endpoint {
        ep.attempt_id = eff_attempt;
    }
}

pub(super) async fn record_proxy_execution_async(store: &CaseStore, mut record: ExecutionRecord) {
    let store = store.clone();
    let task_hint = crate::broker::current_active_attempt_id();
    let _ = tokio::task::spawn_blocking(move || {
        if store.directory().join("events.jsonl").is_file() {
            stamp_proxy_execution_attempt_with_hint(&store, task_hint, &mut record);
            let _ = store.record_execution(record);
        }
    })
    .await;
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` request body up to `MAX_PROXY_BODY_BYTES`.
pub(super) async fn read_chunked_request_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    mut pos: usize,
) -> Result<Option<Vec<u8>>> {
    let mut decoded = Vec::new();
    loop {
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if buf.len().saturating_sub(pos) > MAX_PROXY_HEADER_BYTES {
                return Ok(None);
            }
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(Some(decoded));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_line = String::from_utf8_lossy(&buf[pos..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_size) = usize::from_str_radix(size_hex, 16) else {
            return Ok(Some(decoded));
        };
        pos = line_end + 2;
        if chunk_size == 0 {
            break;
        }
        if decoded.len().saturating_add(chunk_size) > MAX_PROXY_BODY_BYTES {
            return Ok(None);
        }
        let needed = pos + chunk_size + 2;
        while buf.len() < needed {
            let mut tmp = [0u8; 4096];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let take_end = (pos + chunk_size).min(buf.len());
        decoded.extend_from_slice(&buf[pos..take_end]);
        pos = (pos + chunk_size + 2).min(buf.len());
    }
    Ok(Some(decoded))
}

pub(super) async fn authorize_proxy_action(
    state: &ProxyState,
    exec_id: &str,
    class: RiskActionClass,
    target: Option<String>,
    summary: &str,
    tier: RiskTier,
) -> bool {
    match tier {
        RiskTier::Auto => true,
        RiskTier::Deny => false,
        RiskTier::Approve => {
            let req = ApprovalRequest {
                id: format!("appr-{}", &Uuid::new_v4().simple().to_string()[..12]),
                execution_id: exec_id.to_string(),
                actor: ActorRole::Runtime,
                actor_id: "egress-proxy".into(),
                action_class: class,
                target,
                pattern_key: summary.to_string(),
                summary: summary.to_string(),
                details_artifact_hash: None,
                requested_at_ms: now_ms(),
                status: ApprovalStatus::Pending,
                resolved_at_ms: None,
                operator_note: None,
            };
            matches!(
                state
                    .approvals
                    .request_and_wait(&state.store, &state.events, req, DEFAULT_APPROVAL_TIMEOUT)
                    .await,
                Ok(ApprovalDecision::ApprovedOnce | ApprovalDecision::ApprovedPattern { .. })
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn proxy_observation(
    state: Option<&CaseState>,
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    raw_req_headers: &[(String, String)],
    req_body_preview: Option<&str>,
    status: Option<u16>,
    signal: EndpointSignal,
    content_type: Option<String>,
    body_len: u64,
    resp_body_bytes: &[u8],
    artifact_hash: Option<String>,
    on_wire: bool,
) -> Option<EndpointObservation> {
    let mut req_header_names = BTreeSet::new();
    let mut non_auth_headers = BTreeMap::new();
    for (k, v) in raw_req_headers {
        let trimmed = k.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("proxy-authorization")
            || trimmed.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        let lc = trimmed.to_ascii_lowercase();
        if lc.len() <= 128 && req_header_names.len() < 64 {
            req_header_names.insert(lc.clone());
        }
        if !is_proxy_sensitive_auth_header(trimmed) {
            non_auth_headers
                .entry(lc)
                .and_modify(|existing: &mut String| {
                    existing.push('\n');
                    existing.push_str(v);
                })
                .or_insert_with(|| v.clone());
        }
    }
    let norm_origin = holmes_kernel::normalize_web_origin_url(parsed.as_str())
        .unwrap_or_else(|| parsed.origin().ascii_serialization());
    let proto_spec = state.and_then(|s| s.origin_protocol_extractors.get(&norm_origin));
    let strict_cal =
        crate::broker::http_client::strict_physical_envelope_calibration(state, &norm_origin);
    let req_body_keys = EndpointObservation::extract_json_body_keys(req_body_preview);
    let (envelope_verdict, business_code) = match status {
        Some(st) if on_wire && (200..300).contains(&st) => {
            let (v, code) = EndpointObservation::classify_envelope_with_spec(
                st,
                content_type.as_deref(),
                resp_body_bytes,
                proto_spec,
                strict_cal.as_ref(),
            );
            (Some(v), code)
        }
        _ => (None, None),
    };
    let response_envelope_deny_hint = on_wire
        && (envelope_verdict == Some(holmes_kernel::EnvelopeVerdict::BusinessDenied)
            || status.is_some_and(|st| {
                EndpointObservation::detect_response_envelope_deny_hint(
                    st,
                    content_type.as_deref(),
                    resp_body_bytes,
                )
            }));
    let observation = EndpointObservation {
        method: method_upper.to_string(),
        origin: parsed.origin().ascii_serialization(),
        path: parsed.path().to_string(),
        path_template: endpoint_path_template(parsed.path()),
        operation: EndpointObservation::extract_operation_with_spec(
            method_upper,
            parsed.as_str(),
            Some(&non_auth_headers),
            req_body_preview,
            proto_spec,
        ),
        role: "proxy".into(),
        vector: endpoint_vector(
            parsed.path(),
            parsed.query().unwrap_or(""),
            req_body_preview,
        ),
        status,
        signal,
        content_type,
        body_len,
        actor: ActorRole::Runtime,
        execution_id: Some(exec_id.to_string()),
        artifact_hash,
        intent_id: None,
        on_wire,
        observed_at_ms: now_ms(),
        req_header_names,
        req_body_keys,
        response_envelope_deny_hint,
        envelope_verdict,
        business_code,
        attempt_id: None,
        explicit_ban_signature: false,
    };
    observation.validate().ok()?;
    Some(observation)
}

#[allow(clippy::too_many_arguments)]
/// Extract the lowercased hostname from a proxy target (`host:port`, `http(s)://host/path`, or bare host).
fn extract_proxy_target_host(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(parsed) = url::Url::parse(trimmed)
        && let Some(h) = parsed.host_str()
    {
        return Some(h.trim_end_matches('.').to_ascii_lowercase());
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let lc = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!lc.is_empty()).then_some(lc)
}

/// Well-known browser-internal background telemetry/sync/updater hosts that Chromium may probe
/// even under `--disable-background-networking`. These are STILL strictly 403-blocked on
/// `DenialKind::OutOfScope`, while deduplicated in `events.jsonl` to one audited record per
/// host per proxy session so repeated background retries never flood the Case ledger.
pub(crate) fn is_browser_telemetry_host(target: &str) -> bool {
    let Some(host) = extract_proxy_target_host(target) else {
        return false;
    };
    matches!(
        host.as_str(),
        "android.clients.google.com"
            | "accounts.google.com"
            | "content-autofill.googleapis.com"
            | "update.googleapis.com"
            | "clients2.google.com"
            | "clientservices.googleapis.com"
            | "optimizationguide-pa.googleapis.com"
            | "safebrowsing.googleapis.com"
            | "safebrowsingohttpgateway.googleapis.com"
            | "mtalk.google.com"
            | "chrome-variations.googleapis.com"
            | "edgedl.me.gvt1.com"
    )
}

pub(super) async fn refuse_proxy_request(
    state: &ProxyState,
    client_stream: &mut TcpStream,
    exec_id: &str,
    tool: &str,
    target: String,
    pattern_key: String,
    started_at_ms: u64,
    error: &str,
    endpoint: Option<EndpointObservation>,
    denial_kind: DenialKind,
) {
    let suppress_duplicate_telemetry_ledger = denial_kind == DenialKind::OutOfScope
        && is_browser_telemetry_host(&target)
        && extract_proxy_target_host(&target).is_some_and(|host| {
            state
                .telemetry_denial_logged
                .lock()
                .map(|mut seen| !seen.insert(host))
                .unwrap_or(false)
        });
    if !suppress_duplicate_telemetry_ledger {
        record_proxy_execution_async(
            &state.store,
            ExecutionRecord {
                id: exec_id.to_string(),
                actor: ActorRole::Runtime,
                actor_id: "egress-proxy".into(),
                tool: tool.into(),
                target: Some(target.clone()),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms,
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(error.to_string()),
                endpoint,
                intel_usage: None,
                denial_kind: Some(denial_kind),
                attempt_id: None,
                capability_receipts: Vec::new(),
            },
        )
        .await;
    }
    write_proxy_blocked_response_detailed(
        client_stream,
        Some(&target),
        Some(denial_kind),
        Some(error),
    )
    .await;
}

fn sanitize_proxy_header_token(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|&c| c.is_ascii_graphic() || c == ' ')
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn denial_kind_header_label(kind: DenialKind, error_hint: Option<&str>) -> &'static str {
    let err_lc = error_hint.unwrap_or("").to_ascii_lowercase();
    if err_lc.contains("private") || err_lc.contains("loopback") || err_lc.contains("non-public") {
        return "private_or_loopback_ip";
    }
    match kind {
        DenialKind::OutOfScope => "out_of_scope_host",
        DenialKind::HardDenyRule | DenialKind::PendingChatHold => "operator_ban",
        DenialKind::RiskGateDenied => "risk_gate_denied",
        DenialKind::CaseNotRunnable => "case_not_runnable",
    }
}

pub(super) async fn write_proxy_blocked_response(stream: &mut TcpStream) {
    write_proxy_blocked_response_detailed(stream, None, None, None).await;
}

pub(super) async fn write_proxy_blocked_response_detailed(
    stream: &mut TcpStream,
    target: Option<&str>,
    denial_kind: Option<DenialKind>,
    error_hint: Option<&str>,
) {
    let clean_target = target
        .map(|t| sanitize_proxy_header_token(t, 160))
        .filter(|s| !s.is_empty());
    let kind_label = denial_kind
        .map(|k| denial_kind_header_label(k, error_hint))
        .unwrap_or("boundary_policy");
    let body = match clean_target.as_deref() {
        Some(t) => format!(
            "blocked by Holmes boundary policy (kind={kind_label}, target={t}). Hint: if an in-scope endpoint redirected cross-origin to an out-of-scope host (e.g. SSO/CDN), disable auto-redirect (`follow_redirects=false`) to inspect the raw 302 Location."
        ),
        None => "blocked by Holmes boundary policy".to_string(),
    };
    let mut extra_headers = format!("X-Holmes-Denial-Kind: {kind_label}\r\n");
    if let Some(ref t) = clean_target {
        extra_headers.push_str(&format!("X-Holmes-Denied-Target: {t}\r\n"));
    }
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nX-Holmes-Proxy-Blocked: 1\r\nX-Holmes-Proxy-Error: 1\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}

pub(super) async fn write_simple_response(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nX-Holmes-Proxy-Error: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}
