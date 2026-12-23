use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use serde_json::{Value, json};

use super::{
    ChatRequest, DeltaCallback, LlmMessage, LlmResponse, ToolCall, current_llm_project_id,
    current_llm_session_id,
};
use crate::trace::estimate_tokens_conservative;
use crate::{AgentError, Result};

const MAX_TRANSIENT_RETRIES: usize = 5;
pub(super) const MAX_RETRY_DELAY_SECS: u64 = 25;
/// Hard ceiling on emitted characters beyond which a mid-stream disconnect will NOT retry (`S3.2`).
pub(crate) const MAX_MID_STREAM_RETRY_EMITTED_CHARS: usize = 16_000;
/// Maximum consecutive whitespace characters allowed inside a single streaming tool-call
/// argument before aborting runaway repetition degeneration (`#94` Item 7).
const MAX_CONSECUTIVE_TOOL_ARG_WHITESPACE: usize = 1024;
/// Hard ceiling on a single streaming tool-call argument buffer (`#94` Item 7).
const MAX_SINGLE_TOOL_ARG_STREAM_BYTES: usize = 262_144;

pub(super) fn is_loopback_provider_base_url(base_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(base_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let clean = host.trim().trim_matches(['[', ']']);
    if clean.eq_ignore_ascii_case("localhost") || clean.ends_with(".localhost") {
        return true;
    }
    clean
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn build_llm_http_client(base_url: &str) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(20));
    if is_loopback_provider_base_url(base_url) {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

pub(super) fn split_url_path_and_query(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('?') {
        Some((p, q)) => (p.trim_end_matches('/'), Some(q)),
        None => (raw.trim_end_matches('/'), None),
    }
}

pub(super) fn join_url_suffix(base_url: &str, suffix: &str) -> String {
    let (path, query) = split_url_path_and_query(base_url);
    match query {
        Some(q) if !q.is_empty() => format!("{path}{suffix}?{q}"),
        _ => format!("{path}{suffix}"),
    }
}

fn sanitize_header_pair(k: &str, v: &str) -> Option<(String, String)> {
    let ck: String = k
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    let cv: String = v
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect();
    (!ck.is_empty() && !cv.is_empty()).then_some((ck, cv))
}

pub(super) fn apply_custom_and_opencode_headers(
    mut builder: reqwest::RequestBuilder,
    extra_headers: &BTreeMap<String, String>,
    opencode_mode: bool,
) -> reqwest::RequestBuilder {
    let mut seen_lc = BTreeSet::new();
    for (k, v) in extra_headers {
        if let Some((ck, cv)) = sanitize_header_pair(k, v) {
            seen_lc.insert(ck.to_ascii_lowercase());
            builder = builder.header(&ck, &cv);
        }
    }
    if opencode_mode {
        if !seen_lc.contains("x-opencode-session") {
            builder = builder.header("x-opencode-session", current_llm_session_id());
        }
        if !seen_lc.contains("x-opencode-request") {
            let req_id = format!("req_{}", uuid::Uuid::new_v4().simple());
            builder = builder.header("x-opencode-request", req_id);
        }
        if !seen_lc.contains("x-opencode-client") {
            builder = builder.header("x-opencode-client", "holmes-v4");
        }
        if !seen_lc.contains("x-opencode-project")
            && let Some(proj) = current_llm_project_id()
        {
            builder = builder.header("x-opencode-project", proj);
        }
    }
    builder
}

pub(crate) fn effective_max_tokens(
    req_max: Option<u32>,
    provider_override: Option<u32>,
) -> Option<u32> {
    let Some(ovr) = provider_override.filter(|&n| n >= 64) else {
        return req_max;
    };
    match req_max {
        None => Some(ovr),
        Some(req) if req <= 512 => Some(req.min(ovr)),
        Some(req) if req < 16384 => Some(req.min(ovr)),
        Some(_) => Some(ovr),
    }
}

pub(crate) fn fallback_max_tokens_on_400(
    status: reqwest::StatusCode,
    body_text: &str,
    current_max: Option<u32>,
) -> Option<u32> {
    if status != reqwest::StatusCode::BAD_REQUEST {
        return None;
    }
    let lc = body_text.to_ascii_lowercase();
    let mentions_token_limit = lc.contains("max_tokens")
        || lc.contains("max_completion_tokens")
        || lc.contains("completion_tokens")
        || lc.contains("max_output_tokens");
    if !mentions_token_limit {
        return None;
    }
    let cur = current_max.unwrap_or(0);
    if cur > 8192 {
        Some(8192)
    } else if cur > 4096 {
        Some(4096)
    } else {
        None
    }
}

/// Detect unambiguous model context-window / payload-length overflow errors while strictly
/// excluding all HTTP 429 / TPM / RPM / quota / overload rate-limit errors (`D3` / `M5`).
pub(crate) fn is_context_length_error(err_str: &str) -> bool {
    let lc = err_str.to_ascii_lowercase();
    if lc.contains("max_output_tokens") || lc.contains("max_completion_tokens") {
        return false;
    }
    if [
        "429",
        "too many requests",
        "rate limit",
        "rate_limit",
        "ratelimit",
        "tokens per minute",
        "requests per minute",
        "per-minute",
        "per minute",
        "quota",
        "1302",
        "1305",
        "resource_exhausted",
        "overloaded",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
    {
        return false;
    }
    [
        "context_length_exceeded",
        "model_context_window_exceeded",
        "maximum context length",
        "exceeds the context window",
        "exceeded model context window",
        "prompt is too long",
        "input is too long",
        "exceeds the maximum number of tokens",
        "request payload too large",
        "payload too large",
        "http 413",
        "\"code\":\"1261\"",
        "code: 1261",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
        || ((lc.contains("http 400") || lc.contains("invalid_request"))
            && lc.contains("token")
            && (lc.contains("context") || lc.contains("prompt") || lc.contains("input")))
}

pub(crate) fn compute_reasoning_exhausted(
    text: &str,
    tool_calls: &[ToolCall],
    saw_reasoning: bool,
    finish_reason: Option<&str>,
    output_tokens: u64,
    request_max_tokens: Option<u32>,
) -> bool {
    if !text.trim().is_empty() || !tool_calls.is_empty() {
        return false;
    }
    if saw_reasoning || is_length_truncation_reason(finish_reason) {
        return true;
    }
    if let Some(req_max) = request_max_tokens.filter(|&m| m > 0)
        && output_tokens >= u64::from(req_max.saturating_sub(32))
    {
        return true;
    }
    false
}

pub(super) fn finalize_response_with_request(
    mut resp: LlmResponse,
    request_max_tokens: Option<u32>,
) -> LlmResponse {
    if !resp.reasoning_exhausted
        && compute_reasoning_exhausted(
            &resp.text,
            &resp.tool_calls,
            false,
            None,
            resp.usage.output_tokens,
            request_max_tokens,
        )
    {
        resp.reasoning_exhausted = true;
    }
    resp
}

pub(crate) fn is_length_truncation_reason(reason: Option<&str>) -> bool {
    reason.is_some_and(|r| {
        matches!(
            r.trim().to_ascii_lowercase().as_str(),
            "length" | "max_tokens" | "max_output_tokens" | "model_context_window_exceeded"
        )
    })
}

// ---------------------------------------------------------------------------
// Transient HTTP retry helper (429 / 408 / 5xx + transport blips)
// ---------------------------------------------------------------------------

fn is_transient_status(code: u16) -> bool {
    matches!(code, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Single-HTTP-attempt RAII permit guard (`S4.1`): notifies the active four-budget watchdog on
/// queue entry and permit acquisition, and must be dropped explicitly BEFORE any backoff sleep.
pub(super) struct TrackedProviderPermit<'a> {
    _permit: tokio::sync::SemaphorePermit<'a>,
}

pub(super) async fn acquire_tracked_provider_permit<'a>(
    sem: &'a tokio::sync::Semaphore,
) -> Result<TrackedProviderPermit<'a>> {
    crate::loop_engine::notify_llm_queue_wait_entered();
    let permit = sem
        .acquire()
        .await
        .map_err(|_| AgentError::Provider("provider concurrency semaphore closed".into()))?;
    crate::loop_engine::notify_llm_permit_acquired();
    Ok(TrackedProviderPermit { _permit: permit })
}

pub(super) async fn sleep_without_permit(delay: Duration) {
    crate::loop_engine::notify_llm_backoff_entered();
    tokio::time::sleep(delay).await;
}

/// Acquire a single-attempt semaphore permit per HTTP request, immediately dropping the permit
/// before any `429 / 5xx` or network-error backoff sleep (`S4.1`). Returns both the response and
/// the held permit so callers can finish reading the body/stream before releasing it.
pub(super) async fn send_with_retry_permitted<'a, F>(
    sem: &'a tokio::sync::Semaphore,
    provider_name: &str,
    mut make_req: F,
) -> Result<(reqwest::Response, TrackedProviderPermit<'a>)>
where
    F: FnMut() -> reqwest::RequestBuilder,
{
    let mut attempt = 0usize;
    loop {
        let permit = acquire_tracked_provider_permit(sem).await?;
        match make_req().send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if !is_transient_status(code) || attempt >= MAX_TRANSIENT_RETRIES {
                    return Ok((resp, permit));
                }
                let retry_after_ms = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|s| s.clamp(1, MAX_RETRY_DELAY_SECS) * 1000);
                drop(resp);
                drop(permit);
                let jitter_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| u64::from(d.subsec_nanos() % 750))
                    .unwrap_or(250);
                let base_ms = if code == 429 {
                    2000u64.saturating_mul(1u64 << attempt)
                } else {
                    1000u64.saturating_mul(1u64 << attempt)
                };
                let delay_ms = retry_after_ms
                    .unwrap_or_else(|| (base_ms + jitter_ms).min(MAX_RETRY_DELAY_SECS * 1000));
                tracing::warn!(
                    provider = provider_name,
                    status = code,
                    attempt = attempt + 1,
                    delay_ms = delay_ms,
                    "transient LLM HTTP status; released permit and retrying with backoff"
                );
                sleep_without_permit(Duration::from_millis(delay_ms)).await;
                attempt += 1;
            }
            Err(err) => {
                drop(permit);
                let max_retries = if err.is_timeout() {
                    1
                } else {
                    MAX_TRANSIENT_RETRIES
                };
                if attempt >= max_retries
                    || (!err.is_timeout() && !err.is_connect() && !err.is_body())
                {
                    return Err(err.into());
                }
                let delay = (1u64 << attempt).min(MAX_RETRY_DELAY_SECS);
                tracing::warn!(
                    provider = provider_name,
                    attempt = attempt + 1,
                    delay_secs = delay,
                    "transient LLM network error ({err}); released permit and retrying"
                );
                sleep_without_permit(Duration::from_secs(delay)).await;
                attempt += 1;
            }
        }
    }
}

/// Non-streaming single-attempt permitted variant (`S4.1`): acquires a permit per HTTP attempt
/// and releases it before any backoff sleep across both HTTP status retries and body read blips.
pub(super) async fn send_and_read_text_with_retry_permitted<F>(
    sem: &tokio::sync::Semaphore,
    provider_name: &str,
    mut make_req: F,
) -> Result<(reqwest::StatusCode, String)>
where
    F: FnMut() -> reqwest::RequestBuilder,
{
    let mut attempt = 0usize;
    loop {
        let (resp, permit) = send_with_retry_permitted(sem, provider_name, &mut make_req).await?;
        let status = resp.status();
        let body_timed = tokio::time::timeout(Duration::from_secs(30), resp.text()).await;
        drop(permit);
        let body_res = match body_timed {
            Ok(r) => r,
            Err(_) => {
                if attempt >= 1 {
                    return Err(crate::AgentError::Provider(format!(
                        "{provider_name} non-streaming response body read timed out after 30s"
                    )));
                }
                let delay = (1u64 << attempt).min(MAX_RETRY_DELAY_SECS);
                tracing::warn!(
                    provider = provider_name,
                    attempt = attempt + 1,
                    delay_secs = delay,
                    "transient LLM body read 30s timeout; released permit and retrying"
                );
                sleep_without_permit(Duration::from_secs(delay)).await;
                attempt += 1;
                continue;
            }
        };
        match body_res {
            Ok(text) => return Ok((status, text)),
            Err(err) => {
                let max_retries = if err.is_timeout() {
                    1
                } else {
                    MAX_TRANSIENT_RETRIES
                };
                if attempt >= max_retries {
                    return Err(err.into());
                }
                let delay = (1u64 << attempt).min(MAX_RETRY_DELAY_SECS);
                tracing::warn!(
                    provider = provider_name,
                    attempt = attempt + 1,
                    delay_secs = delay,
                    "transient LLM body read error ({err}); released permit and retrying"
                );
                sleep_without_permit(Duration::from_secs(delay)).await;
                attempt += 1;
            }
        }
    }
}

pub(super) fn wrap_delta_tracker(
    on_delta: Option<&DeltaCallback>,
    emitted: &Arc<AtomicBool>,
) -> Option<DeltaCallback> {
    on_delta.map(|cb| {
        let cb = Arc::clone(cb);
        let flag = Arc::clone(emitted);
        Arc::new(move |chunk: &str| {
            if !chunk.is_empty() {
                flag.store(true, Ordering::Relaxed);
            }
            cb(chunk);
        }) as DeltaCallback
    })
}

/// Parse tool-call JSON arguments without silently swallowing truncation/syntax errors.
/// Also treats `serde_json` `EOF while parsing ...` as implicit truncation even when
/// OpenAI-compatible gateways report `finish_reason == "tool_calls"` (`#94` Item 7).
pub(crate) fn parse_tool_args_json_with_reason(raw: &str, finish_reason: Option<&str>) -> Value {
    let trimmed = raw.trim();
    let truncated_by_length = is_length_truncation_reason(finish_reason);
    if trimmed.is_empty() {
        if truncated_by_length {
            let mut obj = json!({
                "__malformed_json_args": "",
                "__parse_error": "EOF while parsing tool arguments (empty arguments due to max_tokens limit)",
                "__truncated_by_max_tokens": true,
            });
            if let Some(r) = finish_reason {
                obj["__finish_reason"] = Value::String(r.to_string());
            }
            return obj;
        }
        return json!({});
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(val) => val,
        Err(err) => {
            let implicit_eof = err.is_eof();
            let mut obj = json!({
                "__malformed_json_args": trimmed.chars().take(500).collect::<String>(),
                "__parse_error": err.to_string(),
            });
            if truncated_by_length || implicit_eof {
                obj["__truncated_by_max_tokens"] = Value::Bool(true);
                if let Some(r) = finish_reason {
                    obj["__finish_reason"] = Value::String(r.to_string());
                }
            }
            obj
        }
    }
}

pub(super) fn has_degenerate_tool_arg_tail(buf: &str) -> bool {
    if buf.len() > MAX_SINGLE_TOOL_ARG_STREAM_BYTES {
        return true;
    }
    if buf.len() <= MAX_CONSECUTIVE_TOOL_ARG_WHITESPACE {
        return false;
    }
    let tail_ws = buf
        .as_bytes()
        .iter()
        .rev()
        .take_while(|&&b| matches!(b, b'\n' | b'\r' | b' ' | b'\t'))
        .count();
    tail_ws > MAX_CONSECUTIVE_TOOL_ARG_WHITESPACE
}

pub(super) fn degenerated_tool_arg_value(raw: &str) -> Value {
    json!({
        "__malformed_json_args": raw.chars().take(320).collect::<String>(),
        "__parse_error": "stream aborted early: degenerate runaway whitespace/size loop in tool arguments",
        "__truncated_by_max_tokens": true,
        "__stream_degenerated": true,
    })
}

pub(super) struct SseStreamSummary {
    pub(super) saw_data_frame: bool,
    pub(super) saw_done_marker: bool,
    pub(super) non_sse_preview: String,
}

/// Drive a raw byte stream through an SSE line parser, accumulating raw bytes up to `\n`
/// before UTF-8 decoding so multi-byte characters (e.g. CJK/emoji) split across TCP chunks
/// are NEVER corrupted into U+FFFD replacement characters.
/// When `on_data` returns `Ok(false)`, the stream is cleanly terminated immediately (`#94` Item 7).
pub(super) async fn read_sse_data_stream<F>(
    resp: reqwest::Response,
    mut on_data: F,
) -> Result<SseStreamSummary>
where
    F: FnMut(&str) -> Result<bool>,
{
    let mut stream = resp.bytes_stream();
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut saw_data_frame = false;
    let mut saw_done_marker = false;
    let mut aborted_degenerated = false;
    let mut non_sse_bytes: Vec<u8> = Vec::new();
    let ttft_secs = std::env::var("HOLMES_LLM_TTFT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| (5..=600).contains(&n))
        .unwrap_or(180);
    let first_chunk_timeout = Duration::from_secs(ttft_secs);
    let chunk_idle_timeout = crate::loop_engine::effective_stream_idle_timeout();

    'outer: loop {
        let wait_limit = if saw_data_frame {
            chunk_idle_timeout
        } else {
            first_chunk_timeout
        };
        let next_chunk = tokio::time::timeout(wait_limit, stream.next())
            .await
            .map_err(|_| {
                AgentError::Provider(format!(
                    "SSE stream idle timeout after {}s",
                    wait_limit.as_secs()
                ))
            })?;
        let Some(chunk) = next_chunk else {
            break;
        };
        let bytes = chunk.map_err(|e| {
            if e.is_timeout() {
                AgentError::Provider(format!("SSE stream timed out: {e}"))
            } else if e.is_connect() {
                AgentError::Provider(format!("SSE stream connect error: {e}"))
            } else {
                AgentError::Http(e)
            }
        })?;
        if !saw_data_frame && non_sse_bytes.len() < 262_144 {
            let take = bytes.len().min(262_144 - non_sse_bytes.len());
            non_sse_bytes.extend_from_slice(&bytes[..take]);
        }
        raw_buf.extend_from_slice(&bytes);
        while let Some(nl) = raw_buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes: Vec<u8> = raw_buf.drain(..=nl).collect();
            if line_bytes.ends_with(b"\n") {
                line_bytes.pop();
            }
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            let line = String::from_utf8_lossy(&line_bytes);
            if let Some(data) = line.strip_prefix("data:") {
                saw_data_frame = true;
                let trimmed = data.trim();
                if trimmed == "[DONE]" {
                    saw_done_marker = true;
                } else if !trimmed.is_empty() && !on_data(trimmed)? {
                    saw_done_marker = true;
                    aborted_degenerated = true;
                    break 'outer;
                }
            }
        }
    }
    if !aborted_degenerated && !raw_buf.is_empty() {
        let line = String::from_utf8_lossy(&raw_buf);
        if let Some(data) = line.trim().strip_prefix("data:") {
            saw_data_frame = true;
            let trimmed = data.trim();
            if trimmed == "[DONE]" || (!trimmed.is_empty() && !on_data(trimmed)?) {
                saw_done_marker = true;
            }
        }
    }
    let non_sse_preview = if saw_data_frame {
        String::new()
    } else {
        String::from_utf8_lossy(&non_sse_bytes).into_owned()
    };
    Ok(SseStreamSummary {
        saw_data_frame,
        saw_done_marker,
        non_sse_preview,
    })
}

pub(super) fn is_retryable_stream_error_message(msg: &str) -> bool {
    let lc = msg.to_ascii_lowercase();
    lc.contains("overloaded")
        || lc.contains("rate_limit")
        || lc.contains("too many requests")
        || lc.contains("429")
        || lc.contains("1305")
        || lc.contains("503")
        || lc.contains("502")
}

pub(crate) fn format_stream_error_json(err_val: &Value) -> String {
    let msg = err_val
        .get("message")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| err_val.to_string());
    let ty = err_val.get("type").and_then(Value::as_str).unwrap_or("");
    let code = err_val
        .get("code")
        .map(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| v.to_string())
        })
        .unwrap_or_default();
    let status = err_val.get("status").and_then(Value::as_str).unwrap_or("");
    let mut prefix = Vec::new();
    if !ty.is_empty() {
        prefix.push(format!("type={ty}"));
    }
    if !code.is_empty() && code != "null" {
        prefix.push(format!("code={code}"));
    }
    if !status.is_empty() {
        prefix.push(format!("status={status}"));
    }
    let full = if prefix.is_empty() {
        msg
    } else {
        format!("[{}] {msg}", prefix.join(" "))
    };
    full.chars().take(500).collect()
}

/// Explicit transient whitelist for pre-delta SSE stream retries (`#72`, `#82.1`):
/// timeouts retry at most once; capacity/transport hiccups retry up to 3 times; all deterministic
/// auth, policy, schema, context-length, and non-SSE payload errors fail fast immediately.
pub(crate) fn should_retry_stream_error(msg: &str, stream_attempt: usize) -> bool {
    let lc = msg.to_ascii_lowercase();
    if lc.contains("idle timeout") || lc.contains("timed out") {
        return stream_attempt < 1;
    }
    let is_transient = is_retryable_stream_error_message(msg)
        || lc.contains("connect error")
        || lc.contains("connection reset")
        || lc.contains("connection closed")
        || lc.contains("broken pipe")
        || lc.contains("unexpected eof")
        || lc.contains("incomplete")
        || lc.contains("ended without")
        || lc.contains("temporarily unavailable")
        || lc.contains("internal_error")
        || lc.contains("server_error")
        || lc.contains("500")
        || lc.contains("504");
    is_transient && stream_attempt < 3
}

/// Snapshot of accumulated partial output at the end of a streaming attempt (`S3.2` / `S3.3`).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AttemptOutputSnapshot {
    pub(crate) had_any_progress: bool,
    pub(crate) reasoning_only: bool,
    pub(crate) degenerated: bool,
    pub(crate) emitted_chars: usize,
    pub(crate) est_output_tokens: u64,
}

/// Narrow 3-category transport disconnect whitelist with `16,000`-char cost fuse and tiered retry
/// limit (`<= 2` when reasoning-only, `<= 1` once text or tool arguments started) for headless
/// background streams (`S3.2`).
pub(crate) fn should_retry_mid_stream_disconnect(
    err: &AgentError,
    snap: &AttemptOutputSnapshot,
    mid_stream_retries: usize,
) -> bool {
    if snap.degenerated || snap.emitted_chars > MAX_MID_STREAM_RETRY_EMITTED_CHARS {
        return false;
    }
    let max_retries = if snap.reasoning_only { 2 } else { 1 };
    if mid_stream_retries >= max_retries {
        return false;
    }

    let msg = err.to_string();
    let lc = msg.to_ascii_lowercase();

    // Explicit blacklist: in-stream protocol/policy/length errors and 4xx business refusals never retry.
    if [
        "context_length_exceeded",
        "max_output_tokens",
        "model_context_window_exceeded",
        "content_filter",
        "invalid_request",
        "promptfeedback.blockreason",
        "sse error event",
        "http 400",
        "http 401",
        "http 403",
        "http 404",
        "http 413",
        "http 422",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
    {
        return false;
    }

    // Category 1: reqwest body / connect / decode / timeout transport drop
    let cat1_transport =
        matches!(err, AgentError::Http(e) if e.is_body() || e.is_connect() || e.is_decode() || e.is_timeout())
            || lc.contains("error decoding response body")
            || lc.contains("connection reset")
            || lc.contains("broken pipe")
            || lc.contains("connection closed before message completed")
            || lc.contains("sse stream connect error");

    // Category 2: underlying TCP/TLS unexpected EOF
    let cat2_eof = lc.contains("unexpected eof") || lc.contains("early eof");

    // Category 3: premature stream termination before protocol completion frame
    let cat3_premature = lc.contains("ended prematurely before");

    // Category 4: mid-stream SSE idle timeout before `[DONE]` / `finish_reason` (`v4.6.8`)
    let cat4_idle_timeout =
        lc.contains("sse stream idle timeout") || lc.contains("sse stream timed out");

    cat1_transport || cat2_eof || cat3_premature || cat4_idle_timeout
}

pub(crate) fn estimate_chat_request_input_tokens_conservative(req: &ChatRequest) -> u64 {
    let mut total = estimate_tokens_conservative(&req.system);
    for m in &req.messages {
        match m {
            LlmMessage::User { content } => {
                total = total.saturating_add(estimate_tokens_conservative(content));
            }
            LlmMessage::Assistant { text, tool_calls } => {
                total = total.saturating_add(estimate_tokens_conservative(text));
                for tc in tool_calls {
                    total = total
                        .saturating_add(estimate_tokens_conservative(&tc.name))
                        .saturating_add(estimate_tokens_conservative(&tc.arguments.to_string()));
                }
            }
            LlmMessage::ToolResult { name, content, .. } => {
                total = total
                    .saturating_add(estimate_tokens_conservative(name))
                    .saturating_add(estimate_tokens_conservative(content));
            }
        }
    }
    for t in &req.tools {
        total = total
            .saturating_add(estimate_tokens_conservative(&t.name))
            .saturating_add(estimate_tokens_conservative(&t.description))
            .saturating_add(estimate_tokens_conservative(&t.parameters.to_string()));
    }
    total
}
