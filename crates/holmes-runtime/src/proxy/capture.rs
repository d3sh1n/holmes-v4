//! Proxy execution ledger recording, approval gating, chunked-body decoding, and wire responses.

use std::collections::BTreeSet;

use holmes_kernel::{
    ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, CaseStore, DenialKind,
    EndpointObservation, EndpointSignal, ExecutionRecord, ExecutionStatus, RiskActionClass,
    RiskTier, endpoint_path_template, endpoint_vector,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use uuid::Uuid;

use super::{DEFAULT_APPROVAL_TIMEOUT, MAX_PROXY_BODY_BYTES, MAX_PROXY_HEADER_BYTES, ProxyState};
use crate::{Result, now_ms};

pub(super) async fn record_proxy_execution_async(store: &CaseStore, record: ExecutionRecord) {
    let store = store.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if store.directory().join("events.jsonl").is_file() {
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
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    status: Option<u16>,
    signal: EndpointSignal,
    content_type: Option<String>,
    body_len: u64,
    resp_body_bytes: &[u8],
    artifact_hash: Option<String>,
    on_wire: bool,
) -> Option<EndpointObservation> {
    let response_envelope_deny_hint = on_wire
        && status.is_some_and(|st| {
            EndpointObservation::detect_response_envelope_deny_hint(
                st,
                content_type.as_deref(),
                resp_body_bytes,
            )
        });
    let (envelope_verdict, business_code) = match status {
        Some(st) if on_wire && (200..300).contains(&st) => {
            let (v, code) = EndpointObservation::classify_envelope_physical(
                st,
                content_type.as_deref(),
                resp_body_bytes,
            );
            (Some(v), code)
        }
        _ => (None, None),
    };
    let observation = EndpointObservation {
        method: method_upper.to_string(),
        origin: parsed.origin().ascii_serialization(),
        path: parsed.path().to_string(),
        path_template: endpoint_path_template(parsed.path()),
        operation: EndpointObservation::extract_operation(method_upper, parsed.as_str(), None),
        role: "proxy".into(),
        vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), None),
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
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint,
        envelope_verdict,
        business_code,
    };
    observation.validate().ok()?;
    Some(observation)
}

#[allow(clippy::too_many_arguments)]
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
    record_proxy_execution_async(
        &state.store,
        ExecutionRecord {
            id: exec_id.to_string(),
            actor: ActorRole::Runtime,
            actor_id: "egress-proxy".into(),
            tool: tool.into(),
            target: Some(target),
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
        },
    )
    .await;
    write_proxy_blocked_response(client_stream).await;
}

pub(super) async fn write_proxy_blocked_response(stream: &mut TcpStream) {
    let body = "blocked by Holmes boundary policy";
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nX-Holmes-Proxy-Blocked: 1\r\nX-Holmes-Proxy-Error: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
