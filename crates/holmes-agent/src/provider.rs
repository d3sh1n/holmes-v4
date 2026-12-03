//! Native multi-model LLM provider abstraction supporting OpenAI /
//! OpenAI-compatible endpoints (GLM, DeepSeek, Qwen, Grok, Ollama, vLLM),
//! Anthropic Messages API, and Google Gemini API — with real SSE streaming
//! and exponential-backoff retries on transient 429 / 5xx errors.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::{AgentError, Result};

const MAX_TRANSIENT_RETRIES: usize = 5;
const MAX_RETRY_DELAY_SECS: u64 = 25;
const DEFAULT_LLM_CONCURRENCY: usize = 2;

/// Process-wide per-(endpoint, api_key) concurrency limiter so Lead + Strategist + Swarm Workers
/// sharing one provider key (e.g. BigModel GLM Coding API) queue smoothly in-memory instead of
/// stampeding into `HTTP 429` concurrency rejections. Override via `HOLMES_LLM_CONCURRENCY`.
fn shared_provider_semaphore(base_url: &str, api_key: &str) -> Arc<Semaphore> {
    static SEMAPHORES: OnceLock<Mutex<HashMap<String, Arc<Semaphore>>>> = OnceLock::new();
    let limit = std::env::var("HOLMES_LLM_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 64))
        .unwrap_or(DEFAULT_LLM_CONCURRENCY);
    let key = format!("{}|{}|{limit}", base_url.trim_end_matches('/'), api_key);
    let map = SEMAPHORES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(Semaphore::new(limit))),
    )
}

tokio::task_local! {
    static VIP_LLM_CALL: bool;
}

/// Run `fut` on the dedicated VIP LLM concurrency lane (used by interactive `Lead`
/// turns and Operator-triggered `Curator` passes) so foreground requests bypass
/// queued background Swarm Worker permits on FIFO provider semaphores in 0ms.
pub async fn with_vip_llm_priority<F: std::future::Future>(fut: F) -> F::Output {
    VIP_LLM_CALL.scope(true, fut).await
}

/// True when the current async task is executing inside [`with_vip_llm_priority`].
pub fn is_vip_llm_call() -> bool {
    VIP_LLM_CALL.try_with(|v| *v).unwrap_or(false)
}

fn shared_vip_provider_semaphore(base_url: &str, api_key: &str) -> Arc<Semaphore> {
    static VIP_SEMAPHORES: OnceLock<Mutex<HashMap<String, Arc<Semaphore>>>> = OnceLock::new();
    let key = format!("vip|{}|{}", base_url.trim_end_matches('/'), api_key);
    let map = VIP_SEMAPHORES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(Semaphore::new(1))),
    )
}

fn select_provider_semaphore<'a>(regular: &'a Semaphore, vip: &'a Semaphore) -> &'a Semaphore {
    if is_vip_llm_call() { vip } else { regular }
}

/// Optional streaming text delta callback invoked as chunks arrive from the LLM.
pub type DeltaCallback = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenAiCompatible,
    Anthropic,
    Gemini,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub id: String,
    pub name: String,
    pub kind: ProviderKind,
    /// Base URL (e.g. `https://api.openai.com/v1`, `https://open.bigmodel.cn/api/paas/v4`,
    /// `https://api.anthropic.com`, `https://generativelanguage.googleapis.com/v1beta`).
    pub base_url: String,
    pub api_key: String,
    pub default_model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_model: Option<String>,
    /// Server-side web search this provider can also be used for (`#90`). Set explicitly on
    /// the provider entry; the chat provider itself is unaffected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_intel: Option<crate::web_intel::WebIntelBackendKind>,
    /// Optional per-provider output token budget override (`#91` Item 6).
    #[serde(default, alias = "max_tokens", skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
}

impl ProviderConfig {
    /// Return a UI-safe clone with `api_key` masked (UTF-8 character boundary safe).
    pub fn masked(&self) -> Self {
        let char_count = self.api_key.chars().count();
        let masked = if char_count > 8 {
            let prefix: String = self.api_key.chars().take(4).collect();
            let suffix: String = self
                .api_key
                .chars()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("{prefix}...{suffix}")
        } else if self.api_key.is_empty() {
            String::new()
        } else {
            "***".to_string()
        };
        let mut copy = self.clone();
        copy.api_key = masked;
        copy
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum LlmMessage {
    User {
        content: String,
    },
    Assistant {
        #[serde(default)]
        text: String,
        #[serde(default)]
        tool_calls: Vec<ToolCall>,
    },
    ToolResult {
        tool_call_id: String,
        name: String,
        content: String,
        #[serde(default)]
        is_error: bool,
    },
}

#[derive(Clone, Debug)]
pub struct ChatRequest {
    pub model: String,
    pub system: String,
    pub messages: Vec<LlmMessage>,
    pub tools: Vec<ToolDefinition>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

#[derive(Clone, Debug)]
pub struct LlmResponse {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: TokenUsage,
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn provider_name(&self) -> &str;
    async fn complete(&self, request: ChatRequest) -> Result<LlmResponse>;

    /// Whether this provider supports autonomous Tier 2 narrative-blind Truth Gate calls (`#88`).
    /// Real HTTP providers return `true`; deterministic `ScriptedProvider` test queues default to `false`
    /// so scripted turn indices are never shifted unexpectedly unless opted in.
    fn supports_blind_truth_judge(&self) -> bool {
        false
    }

    /// Streaming variant: pushes text chunks to `on_delta` as they arrive.
    /// Providers that don't override this fall back cleanly to `complete()`.
    async fn complete_streaming(
        &self,
        request: ChatRequest,
        on_delta: Option<DeltaCallback>,
    ) -> Result<LlmResponse> {
        let resp = self.complete(request).await?;
        if let Some(cb) = on_delta
            && !resp.text.is_empty()
        {
            cb(&resp.text);
        }
        Ok(resp)
    }
}

pub fn build_provider(cfg: &ProviderConfig) -> Result<Arc<dyn LlmProvider>> {
    match cfg.kind {
        ProviderKind::OpenAiCompatible => Ok(Arc::new(
            OpenAiCompatibleProvider::new(
                cfg.name.clone(),
                cfg.base_url.clone(),
                cfg.api_key.clone(),
            )?
            .with_max_output_tokens(cfg.max_output_tokens),
        )),
        ProviderKind::Anthropic => Ok(Arc::new(
            AnthropicProvider::new(cfg.name.clone(), cfg.base_url.clone(), cfg.api_key.clone())?
                .with_max_output_tokens(cfg.max_output_tokens),
        )),
        ProviderKind::Gemini => Ok(Arc::new(
            GeminiProvider::new(cfg.name.clone(), cfg.base_url.clone(), cfg.api_key.clone())?
                .with_max_output_tokens(cfg.max_output_tokens),
        )),
    }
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

async fn send_with_retry<F>(provider_name: &str, mut make_req: F) -> Result<reqwest::Response>
where
    F: FnMut() -> reqwest::RequestBuilder,
{
    let mut attempt = 0usize;
    loop {
        match make_req().send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                if !is_transient_status(code) || attempt >= MAX_TRANSIENT_RETRIES {
                    return Ok(resp);
                }
                let retry_after_ms = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|s| s.clamp(1, MAX_RETRY_DELAY_SECS) * 1000);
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
                    "transient LLM HTTP status; retrying with backoff"
                );
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                attempt += 1;
            }
            Err(err) => {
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
                    "transient LLM network error ({err}); retrying"
                );
                tokio::time::sleep(Duration::from_secs(delay)).await;
                attempt += 1;
            }
        }
    }
}

/// Send a non-streaming LLM request and read its full response body with retries
/// across both transient HTTP statuses and mid-body TCP resets / timeouts.
async fn send_and_read_text_with_retry<F>(
    provider_name: &str,
    mut make_req: F,
) -> Result<(reqwest::StatusCode, String)>
where
    F: FnMut() -> reqwest::RequestBuilder,
{
    let mut attempt = 0usize;
    loop {
        let resp = send_with_retry(provider_name, &mut make_req).await?;
        let status = resp.status();
        match resp.text().await {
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
                    "transient LLM body read error ({err}); retrying"
                );
                tokio::time::sleep(Duration::from_secs(delay)).await;
                attempt += 1;
            }
        }
    }
}

fn wrap_delta_tracker(
    on_delta: Option<&DeltaCallback>,
    emitted: &Arc<AtomicBool>,
) -> Option<DeltaCallback> {
    on_delta.map(|cb| {
        let cb = Arc::clone(cb);
        let flag = Arc::clone(emitted);
        Arc::new(move |chunk: &str| {
            if !chunk.is_empty() {
                flag.store(true, Ordering::Relaxed);
                cb(chunk);
            }
        }) as DeltaCallback
    })
}

/// Parse tool-call JSON arguments without silently swallowing truncation/syntax errors.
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
            let mut obj = json!({
                "__malformed_json_args": trimmed.chars().take(500).collect::<String>(),
                "__parse_error": err.to_string(),
            });
            if truncated_by_length {
                obj["__truncated_by_max_tokens"] = Value::Bool(true);
                if let Some(r) = finish_reason {
                    obj["__finish_reason"] = Value::String(r.to_string());
                }
            }
            obj
        }
    }
}

struct SseStreamSummary {
    saw_data_frame: bool,
    saw_done_marker: bool,
    non_sse_preview: String,
}

/// Drive a raw byte stream through an SSE line parser, accumulating raw bytes up to `\n`
/// before UTF-8 decoding so multi-byte characters (e.g. CJK/emoji) split across TCP chunks
/// are NEVER corrupted into U+FFFD replacement characters.
async fn read_sse_data_stream<F>(
    resp: reqwest::Response,
    mut on_data: F,
) -> Result<SseStreamSummary>
where
    F: FnMut(&str) -> Result<()>,
{
    let mut stream = resp.bytes_stream();
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut saw_data_frame = false;
    let mut saw_done_marker = false;
    let mut non_sse_bytes: Vec<u8> = Vec::new();
    let ttft_secs = std::env::var("HOLMES_LLM_TTFT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| (5..=600).contains(&n))
        .unwrap_or(180);
    let first_chunk_timeout = Duration::from_secs(ttft_secs);
    let chunk_idle_timeout = Duration::from_secs(60);

    loop {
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
                } else if !trimmed.is_empty() {
                    on_data(trimmed)?;
                }
            }
        }
    }
    if !raw_buf.is_empty() {
        let line = String::from_utf8_lossy(&raw_buf);
        if let Some(data) = line.trim().strip_prefix("data:") {
            saw_data_frame = true;
            let trimmed = data.trim();
            if trimmed == "[DONE]" {
                saw_done_marker = true;
            } else if !trimmed.is_empty() {
                on_data(trimmed)?;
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

fn is_retryable_stream_error_message(msg: &str) -> bool {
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

// ---------------------------------------------------------------------------
// 1. OpenAI / OpenAI-Compatible Provider (OpenAI, GLM, DeepSeek, Qwen, Grok, Ollama)
// ---------------------------------------------------------------------------

pub struct OpenAiCompatibleProvider {
    name: String,
    base_url: String,
    api_key: String,
    client: reqwest::Client,
    semaphore: Arc<Semaphore>,
    vip_semaphore: Arc<Semaphore>,
    max_output_tokens: Option<u32>,
}

#[derive(Default)]
pub struct OpenAiStreamAccumulator {
    text: String,
    tool_calls: BTreeMap<usize, (String, String, String)>,
    usage: TokenUsage,
    saw_finish: bool,
    finish_reason: Option<String>,
    stream_error: Option<String>,
}

impl OpenAiStreamAccumulator {
    pub fn push_chunk(&mut self, val: &Value, on_delta: Option<&DeltaCallback>) {
        if let Some(err_val) = val.get("error").filter(|v| !v.is_null()) {
            self.stream_error = Some(format_stream_error_json(err_val));
            return;
        }
        if let Some(u) = val.get("usage").filter(|v| v.is_object()) {
            if let Some(i) = u.get("prompt_tokens").and_then(Value::as_u64) {
                self.usage.input_tokens = i;
            }
            if let Some(o) = u.get("completion_tokens").and_then(Value::as_u64) {
                self.usage.output_tokens = o;
            }
        }
        if let Some(fr) = val
            .pointer("/choices/0/finish_reason")
            .filter(|v| !v.is_null())
        {
            self.saw_finish = true;
            if let Some(s) = fr.as_str().filter(|s| !s.is_empty()) {
                self.finish_reason = Some(s.to_string());
            }
        }
        let Some(delta) = val.pointer("/choices/0/delta") else {
            return;
        };
        if let Some(piece) = delta.get("content").and_then(Value::as_str)
            && !piece.is_empty()
        {
            self.text.push_str(piece);
            if let Some(cb) = on_delta {
                cb(piece);
            }
        }
        if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
            for item in calls {
                let incoming_id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let idx = if let Some(explicit) = item.get("index").and_then(Value::as_u64) {
                    explicit as usize
                } else if let Some(id) = incoming_id {
                    // Some OpenAI-compatible gateways omit `index` when emitting multiple calls.
                    // Match existing slot by ID or allocate a fresh slot instead of clobbering slot 0.
                    self.tool_calls
                        .iter()
                        .find_map(|(&k, (existing_id, _, _))| (existing_id == id).then_some(k))
                        .unwrap_or_else(|| self.tool_calls.len())
                } else {
                    self.tool_calls.keys().next_back().copied().unwrap_or(0)
                };
                let entry = self
                    .tool_calls
                    .entry(idx)
                    .or_insert_with(|| (format!("call_{idx}"), String::new(), String::new()));
                if let Some(id) = incoming_id {
                    entry.0 = id.to_string();
                }
                if let Some(name) = item.pointer("/function/name").and_then(Value::as_str) {
                    entry.1.push_str(name);
                }
                match item.pointer("/function/arguments") {
                    Some(Value::String(args)) => entry.2.push_str(args),
                    Some(Value::Object(_) | Value::Array(_)) => {
                        if let Some(v) = item.pointer("/function/arguments") {
                            entry.2.push_str(&v.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn push_chunk_checked(
        &mut self,
        provider_name: &str,
        val: &Value,
        on_delta: Option<&DeltaCallback>,
    ) -> Result<()> {
        self.push_chunk(val, on_delta);
        if let Some(ref err) = self.stream_error {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE error event: {err}"
            )));
        }
        Ok(())
    }

    pub fn finish(self) -> LlmResponse {
        let finish_reason = self.finish_reason;
        let tool_calls = self
            .tool_calls
            .into_values()
            .filter(|(_, name, _)| !name.is_empty())
            .map(|(id, name, args_raw)| ToolCall {
                id,
                name,
                arguments: parse_tool_args_json_with_reason(&args_raw, finish_reason.as_deref()),
            })
            .collect();
        LlmResponse {
            text: self.text,
            tool_calls,
            usage: self.usage,
        }
    }

    pub fn finish_checked(self, provider_name: &str, saw_done_marker: bool) -> Result<LlmResponse> {
        if let Some(err) = self.stream_error {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE error event: {err}"
            )));
        }
        if !saw_done_marker && !self.saw_finish {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE stream ended prematurely before [DONE] or finish_reason"
            )));
        }
        Ok(self.finish())
    }
}

impl OpenAiCompatibleProvider {
    pub fn new(name: String, base_url: String, api_key: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(180))
            .build()?;
        let norm_url = base_url.trim_end_matches('/').to_string();
        let semaphore = shared_provider_semaphore(&norm_url, &api_key);
        let vip_semaphore = shared_vip_provider_semaphore(&norm_url, &api_key);
        Ok(Self {
            name,
            base_url: norm_url,
            api_key,
            client,
            semaphore,
            vip_semaphore,
            max_output_tokens: None,
        })
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn build_payload(request: &ChatRequest) -> Value {
        let mut msgs: Vec<Value> = Vec::with_capacity(request.messages.len() + 1);
        if !request.system.is_empty() {
            msgs.push(json!({ "role": "system", "content": request.system }));
        }
        for m in &request.messages {
            match m {
                LlmMessage::User { content } => {
                    if let Some(prev) = msgs.last_mut()
                        && prev.get("role").and_then(Value::as_str) == Some("user")
                        && let Some(prev_text) = prev.get("content").and_then(Value::as_str)
                    {
                        let merged = format!("{prev_text}\n\n{content}");
                        prev["content"] = Value::String(merged);
                    } else {
                        msgs.push(json!({ "role": "user", "content": content }));
                    }
                }
                LlmMessage::Assistant { text, tool_calls } => {
                    if text.is_empty() && tool_calls.is_empty() {
                        continue;
                    }
                    let mut obj = json!({
                        "role": "assistant",
                        "content": if text.is_empty() && !tool_calls.is_empty() { Value::Null } else { json!(text) },
                    });
                    if !tool_calls.is_empty() {
                        let calls: Vec<Value> = tool_calls
                            .iter()
                            .map(|tc| {
                                json!({
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.name,
                                        "arguments": tc.arguments.to_string(),
                                    }
                                })
                            })
                            .collect();
                        obj["tool_calls"] = Value::Array(calls);
                    }
                    msgs.push(obj);
                }
                LlmMessage::ToolResult {
                    tool_call_id,
                    content,
                    ..
                } => {
                    msgs.push(json!({
                        "role": "tool",
                        "tool_call_id": tool_call_id,
                        "content": content,
                    }));
                }
            }
        }
        let mut payload = json!({
            "model": request.model,
            "messages": msgs,
        });
        if !request.tools.is_empty() {
            payload["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|t| {
                        json!({
                            "type": "function",
                            "function": {
                                "name": t.name,
                                "description": t.description,
                                "parameters": t.parameters,
                            }
                        })
                    })
                    .collect(),
            );
        }
        let reasoning_model = is_openai_reasoning_model(&request.model);
        if let Some(temp) = request.temperature
            && (!reasoning_model || (temp - 1.0).abs() < f32::EPSILON)
        {
            payload["temperature"] = json!(temp);
        }
        if let Some(max_tok) = request.max_tokens {
            if reasoning_model {
                payload["max_completion_tokens"] = json!(max_tok);
            } else {
                payload["max_tokens"] = json!(max_tok);
            }
        }
        payload
    }

    pub fn parse_response(val: &Value) -> Result<LlmResponse> {
        let msg = val
            .pointer("/choices/0/message")
            .ok_or_else(|| AgentError::Provider(format!("missing choices[0].message: {val}")))?;
        let finish_reason = val
            .pointer("/choices/0/finish_reason")
            .and_then(Value::as_str);
        let text = msg
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut tool_calls = Vec::new();
        if let Some(arr) = msg.get("tool_calls").and_then(Value::as_array) {
            for item in arr {
                let id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("call_0")
                    .to_string();
                let name = item
                    .pointer("/function/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let arguments = match item.pointer("/function/arguments") {
                    Some(Value::String(s)) => parse_tool_args_json_with_reason(s, finish_reason),
                    Some(obj @ (Value::Object(_) | Value::Array(_))) => obj.clone(),
                    _ => parse_tool_args_json_with_reason("", finish_reason),
                };
                if !name.is_empty() {
                    tool_calls.push(ToolCall {
                        id,
                        name,
                        arguments,
                    });
                }
            }
        }
        let usage = TokenUsage {
            input_tokens: val
                .pointer("/usage/prompt_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: val
                .pointer("/usage/completion_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        Ok(LlmResponse {
            text,
            tool_calls,
            usage,
        })
    }
}

#[async_trait]
impl LlmProvider for OpenAiCompatibleProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    fn supports_blind_truth_judge(&self) -> bool {
        true
    }

    async fn complete(&self, mut request: ChatRequest) -> Result<LlmResponse> {
        let _permit = select_provider_semaphore(&self.semaphore, &self.vip_semaphore)
            .acquire()
            .await
            .map_err(|_| AgentError::Provider("provider concurrency semaphore closed".into()))?;
        let url = format!("{}/chat/completions", self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        loop {
            let payload = Self::build_payload(&request);
            let (status, text) = send_and_read_text_with_retry(&self.name, || {
                let mut r = self.client.post(&url).json(&payload);
                if !self.api_key.is_empty() {
                    r = r.bearer_auth(&self.api_key);
                }
                r
            })
            .await?;
            if !status.is_success() {
                if let Some(fallback_tok) =
                    fallback_max_tokens_on_400(status, &text, request.max_tokens)
                {
                    tracing::warn!(
                        provider = %self.name,
                        previous_max_tokens = ?request.max_tokens,
                        fallback_max_tokens = fallback_tok,
                        "OpenAI-compatible gateway rejected max_tokens with HTTP 400; retrying with lower limit"
                    );
                    request.max_tokens = Some(fallback_tok);
                    continue;
                }
                let preview: String = text.chars().take(600).collect();
                return Err(AgentError::Provider(format!(
                    "{} returned HTTP {status}: {preview}",
                    self.name
                )));
            }
            let body: Value = serde_json::from_str(&text).map_err(|e| {
                let preview: String = text.chars().take(300).collect();
                AgentError::Provider(format!(
                    "invalid JSON from {} ({status}): {e} | body={preview}",
                    self.name
                ))
            })?;
            return Self::parse_response(&body);
        }
    }

    async fn complete_streaming(
        &self,
        mut request: ChatRequest,
        on_delta: Option<DeltaCallback>,
    ) -> Result<LlmResponse> {
        if on_delta.is_none() {
            return self.complete(request).await;
        }
        let _permit = select_provider_semaphore(&self.semaphore, &self.vip_semaphore)
            .acquire()
            .await
            .map_err(|_| AgentError::Provider("provider concurrency semaphore closed".into()))?;
        let url = format!("{}/chat/completions", self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let mut payload = Self::build_payload(&request);
        payload["stream"] = json!(true);
        payload["stream_options"] = json!({ "include_usage": true });

        let emitted = Arc::new(AtomicBool::new(false));
        let tracked_cb = wrap_delta_tracker(on_delta.as_ref(), &emitted);

        let mut max_tok_downgrades = 0u8;
        let mut stream_attempt = 0usize;
        while stream_attempt <= 3 {
            emitted.store(false, Ordering::Relaxed);
            let resp = send_with_retry(&self.name, || {
                let mut r = self.client.post(&url).json(&payload);
                if !self.api_key.is_empty() {
                    r = r.bearer_auth(&self.api_key);
                }
                r
            })
            .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                if max_tok_downgrades < 2
                    && let Some(fallback_tok) =
                        fallback_max_tokens_on_400(status, &text, request.max_tokens)
                {
                    max_tok_downgrades += 1;
                    tracing::warn!(
                        provider = %self.name,
                        previous_max_tokens = ?request.max_tokens,
                        fallback_max_tokens = fallback_tok,
                        "OpenAI-compatible streaming gateway rejected max_tokens with HTTP 400; retrying with lower limit"
                    );
                    request.max_tokens = Some(fallback_tok);
                    payload = Self::build_payload(&request);
                    payload["stream"] = json!(true);
                    payload["stream_options"] = json!({ "include_usage": true });
                    continue;
                }
                let preview: String = text.chars().take(600).collect();
                return Err(AgentError::Provider(format!(
                    "{} returned HTTP {status}: {preview}",
                    self.name
                )));
            }
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ct.contains("application/json") {
                let body: Value = resp.json().await?;
                let parsed = Self::parse_response(&body)?;
                if let Some(cb) = &tracked_cb
                    && !parsed.text.is_empty()
                {
                    cb(&parsed.text);
                }
                return Ok(parsed);
            }

            let mut acc = OpenAiStreamAccumulator::default();
            let stream_outcome = read_sse_data_stream(resp, |data| {
                let val = serde_json::from_str::<Value>(data).map_err(|e| {
                    let preview: String = data.chars().take(300).collect();
                    AgentError::Provider(format!(
                        "invalid JSON in {} SSE frame ({e}): {preview}",
                        self.name
                    ))
                })?;
                acc.push_chunk_checked(&self.name, &val, tracked_cb.as_ref())
            })
            .await;

            let final_res = match stream_outcome {
                Ok(summary) => {
                    if !summary.saw_data_frame {
                        let trimmed = summary.non_sse_preview.trim();
                        if trimmed.starts_with('{')
                            && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                            && let Ok(parsed) = Self::parse_response(&body)
                        {
                            if let Some(cb) = &tracked_cb
                                && !parsed.text.is_empty()
                            {
                                cb(&parsed.text);
                            }
                            return Ok(parsed);
                        }
                        let preview: String = trimmed.chars().take(300).collect();
                        Err(AgentError::Provider(format!(
                            "{} returned non-SSE HTTP 200 payload: {preview}",
                            self.name
                        )))
                    } else {
                        acc.finish_checked(&self.name, summary.saw_done_marker)
                    }
                }
                Err(err) => Err(err),
            };

            match final_res {
                Ok(done) => return Ok(done),
                Err(err)
                    if !emitted.load(Ordering::Relaxed)
                        && should_retry_stream_error(&err.to_string(), stream_attempt) =>
                {
                    let msg = err.to_string();
                    let delay_secs = if is_retryable_stream_error_message(&msg) {
                        (2u64 << stream_attempt).min(MAX_RETRY_DELAY_SECS)
                    } else {
                        1u64 << stream_attempt
                    };
                    tracing::warn!(
                        provider = %self.name,
                        attempt = stream_attempt + 1,
                        delay_secs = delay_secs,
                        error = %err,
                        "SSE stream failed before any delta; retrying"
                    );
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                    stream_attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }
}

// ---------------------------------------------------------------------------
// 2. Anthropic Messages API Provider
// ---------------------------------------------------------------------------

pub struct AnthropicProvider {
    name: String,
    base_url: String,
    api_key: String,
    client: reqwest::Client,
    semaphore: Arc<Semaphore>,
    vip_semaphore: Arc<Semaphore>,
    max_output_tokens: Option<u32>,
}

#[derive(Default)]
pub struct AnthropicStreamAccumulator {
    text: String,
    blocks: BTreeMap<usize, (String, String, String)>,
    usage: TokenUsage,
    saw_finish: bool,
    stop_reason: Option<String>,
    stream_error: Option<String>,
}

impl AnthropicStreamAccumulator {
    pub fn push_event(&mut self, val: &Value, on_delta: Option<&DeltaCallback>) {
        match val.get("type").and_then(Value::as_str) {
            Some("error") => {
                let msg = val
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .map(|m| {
                        let ty = val
                            .pointer("/error/type")
                            .and_then(Value::as_str)
                            .unwrap_or("error");
                        format!("{ty}: {m}")
                    })
                    .unwrap_or_else(|| val.to_string());
                self.stream_error = Some(msg.chars().take(500).collect());
            }
            Some("message_start") => {
                if let Some(i) = val
                    .pointer("/message/usage/input_tokens")
                    .and_then(Value::as_u64)
                {
                    self.usage.input_tokens = i;
                }
            }
            Some("content_block_start") => {
                let idx = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if val.pointer("/content_block/type").and_then(Value::as_str) == Some("tool_use") {
                    let id = val
                        .pointer("/content_block/id")
                        .and_then(Value::as_str)
                        .unwrap_or("toolu_0")
                        .to_string();
                    let name = val
                        .pointer("/content_block/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    self.blocks.insert(idx, (id, name, String::new()));
                }
            }
            Some("content_block_delta") => {
                let idx = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                match val.pointer("/delta/type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        if let Some(piece) = val.pointer("/delta/text").and_then(Value::as_str)
                            && !piece.is_empty()
                        {
                            self.text.push_str(piece);
                            if let Some(cb) = on_delta {
                                cb(piece);
                            }
                        }
                    }
                    Some("input_json_delta") => {
                        if let Some(piece) =
                            val.pointer("/delta/partial_json").and_then(Value::as_str)
                            && let Some(entry) = self.blocks.get_mut(&idx)
                        {
                            entry.2.push_str(piece);
                        }
                    }
                    _ => {}
                }
            }
            Some("message_delta") => {
                if let Some(o) = val.pointer("/usage/output_tokens").and_then(Value::as_u64) {
                    self.usage.output_tokens = o;
                }
                if let Some(sr) = val.pointer("/delta/stop_reason").filter(|v| !v.is_null()) {
                    self.saw_finish = true;
                    if let Some(s) = sr.as_str().filter(|s| !s.is_empty()) {
                        self.stop_reason = Some(s.to_string());
                    }
                }
            }
            Some("message_stop") => {
                self.saw_finish = true;
            }
            _ => {
                if let Some(err_val) = val.get("error").filter(|v| !v.is_null()) {
                    self.stream_error = Some(err_val.to_string().chars().take(500).collect());
                }
            }
        }
    }

    pub fn push_event_checked(
        &mut self,
        provider_name: &str,
        val: &Value,
        on_delta: Option<&DeltaCallback>,
    ) -> Result<()> {
        self.push_event(val, on_delta);
        if let Some(ref err) = self.stream_error {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE error event: {err}"
            )));
        }
        Ok(())
    }

    pub fn finish(self) -> LlmResponse {
        let stop_reason = self.stop_reason;
        let tool_calls = self
            .blocks
            .into_values()
            .filter(|(_, name, _)| !name.is_empty())
            .map(|(id, name, raw)| ToolCall {
                id,
                name,
                arguments: parse_tool_args_json_with_reason(&raw, stop_reason.as_deref()),
            })
            .collect();
        LlmResponse {
            text: self.text,
            tool_calls,
            usage: self.usage,
        }
    }

    pub fn finish_checked(self, provider_name: &str, saw_done_marker: bool) -> Result<LlmResponse> {
        if let Some(err) = self.stream_error {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE error event: {err}"
            )));
        }
        if !saw_done_marker && !self.saw_finish {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE stream ended prematurely before message_stop"
            )));
        }
        Ok(self.finish())
    }
}

impl AnthropicProvider {
    pub fn new(name: String, base_url: String, api_key: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(180))
            .build()?;
        let norm_url = base_url.trim_end_matches('/').to_string();
        let semaphore = shared_provider_semaphore(&norm_url, &api_key);
        let vip_semaphore = shared_vip_provider_semaphore(&norm_url, &api_key);
        Ok(Self {
            name,
            base_url: norm_url,
            api_key,
            client,
            semaphore,
            vip_semaphore,
            max_output_tokens: None,
        })
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn build_payload(request: &ChatRequest) -> Value {
        let mut msgs: Vec<Value> = Vec::new();
        let push_user_block = |msgs: &mut Vec<Value>, block: Value| {
            if let Some(prev) = msgs.last_mut()
                && prev.get("role").and_then(Value::as_str) == Some("user")
            {
                if let Some(arr) = prev.get_mut("content").and_then(Value::as_array_mut) {
                    arr.push(block);
                    return;
                }
                if let Some(prev_str) = prev.get("content").and_then(Value::as_str) {
                    let existing = json!({ "type": "text", "text": prev_str });
                    prev["content"] = Value::Array(vec![existing, block]);
                    return;
                }
            }
            msgs.push(json!({ "role": "user", "content": [block] }));
        };
        for m in &request.messages {
            match m {
                LlmMessage::User { content } => {
                    push_user_block(&mut msgs, json!({ "type": "text", "text": content }));
                }
                LlmMessage::Assistant { text, tool_calls } => {
                    let mut blocks = Vec::new();
                    if !text.is_empty() {
                        blocks.push(json!({ "type": "text", "text": text }));
                    }
                    for tc in tool_calls {
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.arguments,
                        }));
                    }
                    if !blocks.is_empty() {
                        msgs.push(json!({ "role": "assistant", "content": blocks }));
                    }
                }
                LlmMessage::ToolResult {
                    tool_call_id,
                    content,
                    is_error,
                    ..
                } => {
                    push_user_block(
                        &mut msgs,
                        json!({
                            "type": "tool_result",
                            "tool_use_id": tool_call_id,
                            "content": content,
                            "is_error": is_error,
                        }),
                    );
                }
            }
        }
        let mut payload = json!({
            "model": request.model,
            "max_tokens": request.max_tokens.unwrap_or(4096),
            "system": request.system,
            "messages": msgs,
        });
        if !request.tools.is_empty() {
            payload["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|t| {
                        json!({
                            "name": t.name,
                            "description": t.description,
                            "input_schema": t.parameters,
                        })
                    })
                    .collect(),
            );
        }
        if let Some(temp) = request.temperature {
            payload["temperature"] = json!(temp);
        }
        payload
    }

    pub fn parse_response(val: &Value) -> Result<LlmResponse> {
        let blocks = val
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| AgentError::Provider(format!("missing content blocks: {val}")))?;
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        for b in blocks {
            match b.get("type").and_then(Value::as_str) {
                Some("text") => {
                    if let Some(t) = b.get("text").and_then(Value::as_str) {
                        text_parts.push(t.to_string());
                    }
                }
                Some("tool_use") => {
                    let id = b
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or("toolu_0")
                        .to_string();
                    let name = b
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let arguments = b.get("input").cloned().unwrap_or_else(|| json!({}));
                    if !name.is_empty() {
                        tool_calls.push(ToolCall {
                            id,
                            name,
                            arguments,
                        });
                    }
                }
                _ => {}
            }
        }
        let usage = TokenUsage {
            input_tokens: val
                .pointer("/usage/input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: val
                .pointer("/usage/output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        Ok(LlmResponse {
            text: text_parts.join("\n"),
            tool_calls,
            usage,
        })
    }
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    fn supports_blind_truth_judge(&self) -> bool {
        true
    }

    async fn complete(&self, mut request: ChatRequest) -> Result<LlmResponse> {
        let _permit = select_provider_semaphore(&self.semaphore, &self.vip_semaphore)
            .acquire()
            .await
            .map_err(|_| AgentError::Provider("provider concurrency semaphore closed".into()))?;
        let url = format!("{}/v1/messages", self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let payload = Self::build_payload(&request);
        let (status, text) = send_and_read_text_with_retry(&self.name, || {
            self.client
                .post(&url)
                .header("x-api-key", &self.api_key)
                .header("anthropic-version", "2023-06-01")
                .json(&payload)
        })
        .await?;
        if !status.is_success() {
            let preview: String = text.chars().take(600).collect();
            return Err(AgentError::Provider(format!(
                "{} returned HTTP {status}: {preview}",
                self.name
            )));
        }
        let body: Value = serde_json::from_str(&text).map_err(|e| {
            let preview: String = text.chars().take(300).collect();
            AgentError::Provider(format!(
                "invalid JSON from {} ({status}): {e} | body={preview}",
                self.name
            ))
        })?;
        Self::parse_response(&body)
    }

    async fn complete_streaming(
        &self,
        mut request: ChatRequest,
        on_delta: Option<DeltaCallback>,
    ) -> Result<LlmResponse> {
        if on_delta.is_none() {
            return self.complete(request).await;
        }
        let _permit = select_provider_semaphore(&self.semaphore, &self.vip_semaphore)
            .acquire()
            .await
            .map_err(|_| AgentError::Provider("provider concurrency semaphore closed".into()))?;
        let url = format!("{}/v1/messages", self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let mut payload = Self::build_payload(&request);
        payload["stream"] = json!(true);

        let emitted = Arc::new(AtomicBool::new(false));
        let tracked_cb = wrap_delta_tracker(on_delta.as_ref(), &emitted);

        for stream_attempt in 0..=3usize {
            emitted.store(false, Ordering::Relaxed);
            let resp = send_with_retry(&self.name, || {
                self.client
                    .post(&url)
                    .header("x-api-key", &self.api_key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&payload)
            })
            .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                let preview: String = text.chars().take(600).collect();
                return Err(AgentError::Provider(format!(
                    "{} returned HTTP {status}: {preview}",
                    self.name
                )));
            }
            let mut acc = AnthropicStreamAccumulator::default();
            let stream_outcome = read_sse_data_stream(resp, |data| {
                let val = serde_json::from_str::<Value>(data).map_err(|e| {
                    let preview: String = data.chars().take(300).collect();
                    AgentError::Provider(format!(
                        "invalid JSON in {} SSE frame ({e}): {preview}",
                        self.name
                    ))
                })?;
                acc.push_event_checked(&self.name, &val, tracked_cb.as_ref())
            })
            .await;

            let final_res = match stream_outcome {
                Ok(summary) => {
                    if !summary.saw_data_frame {
                        let trimmed = summary.non_sse_preview.trim();
                        if trimmed.starts_with('{')
                            && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                            && let Ok(parsed) = Self::parse_response(&body)
                        {
                            if let Some(cb) = &tracked_cb
                                && !parsed.text.is_empty()
                            {
                                cb(&parsed.text);
                            }
                            return Ok(parsed);
                        }
                        let preview: String = trimmed.chars().take(300).collect();
                        Err(AgentError::Provider(format!(
                            "{} returned non-SSE HTTP 200 payload: {preview}",
                            self.name
                        )))
                    } else {
                        acc.finish_checked(&self.name, summary.saw_done_marker)
                    }
                }
                Err(err) => Err(err),
            };

            match final_res {
                Ok(done) => return Ok(done),
                Err(err)
                    if !emitted.load(Ordering::Relaxed)
                        && should_retry_stream_error(&err.to_string(), stream_attempt) =>
                {
                    let msg = err.to_string();
                    let delay_secs = if is_retryable_stream_error_message(&msg) {
                        (2u64 << stream_attempt).min(MAX_RETRY_DELAY_SECS)
                    } else {
                        1u64 << stream_attempt
                    };
                    tracing::warn!(
                        provider = %self.name,
                        attempt = stream_attempt + 1,
                        delay_secs = delay_secs,
                        error = %err,
                        "Anthropic SSE stream failed before any delta; retrying"
                    );
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }
}

// ---------------------------------------------------------------------------
// 3. Google Gemini API Provider
// ---------------------------------------------------------------------------

pub struct GeminiProvider {
    name: String,
    base_url: String,
    api_key: String,
    client: reqwest::Client,
    semaphore: Arc<Semaphore>,
    vip_semaphore: Arc<Semaphore>,
    max_output_tokens: Option<u32>,
}

#[derive(Default)]
pub struct GeminiStreamAccumulator {
    text: String,
    tool_calls: Vec<ToolCall>,
    usage: TokenUsage,
    saw_finish: bool,
    stream_error: Option<String>,
}

impl GeminiStreamAccumulator {
    pub fn push_chunk(&mut self, val: &Value, on_delta: Option<&DeltaCallback>) {
        if let Some(err_val) = val.get("error").filter(|v| !v.is_null()) {
            self.stream_error = Some(format_stream_error_json(err_val));
            return;
        }
        if let Some(reason) = val
            .pointer("/promptFeedback/blockReason")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.stream_error = Some(format!("blocked by promptFeedback.blockReason={reason}"));
            return;
        }
        if let Some(i) = val
            .pointer("/usageMetadata/promptTokenCount")
            .and_then(Value::as_u64)
        {
            self.usage.input_tokens = i;
        }
        let candidates_tok = val
            .pointer("/usageMetadata/candidatesTokenCount")
            .and_then(Value::as_u64);
        let thoughts_tok = val
            .pointer("/usageMetadata/thoughtsTokenCount")
            .and_then(Value::as_u64);
        if candidates_tok.is_some() || thoughts_tok.is_some() {
            self.usage.output_tokens = candidates_tok
                .unwrap_or(0)
                .saturating_add(thoughts_tok.unwrap_or(0));
        }
        if val
            .pointer("/candidates/0/finishReason")
            .is_some_and(|v| !v.is_null())
        {
            self.saw_finish = true;
        }
        if let Some(parts) = val
            .pointer("/candidates/0/content/parts")
            .and_then(Value::as_array)
        {
            for part in parts {
                let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
                if !is_thought
                    && let Some(piece) = part.get("text").and_then(Value::as_str)
                    && !piece.is_empty()
                {
                    self.text.push_str(piece);
                    if let Some(cb) = on_delta {
                        cb(piece);
                    }
                }
                if let Some(fc) = part.get("functionCall") {
                    let name = fc
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let arguments = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                    if !name.is_empty() {
                        let idx = self.tool_calls.len();
                        let sig = part
                            .get("thoughtSignature")
                            .or_else(|| part.get("thought_signature"))
                            .and_then(Value::as_str);
                        let id = if let Some(s) = sig {
                            let uid = format!(
                                "gemini_ts_{}_{idx}",
                                &uuid::Uuid::new_v4().simple().to_string()[..8]
                            );
                            record_gemini_thought_signature(&uid, s);
                            uid
                        } else {
                            format!("gemini_call_{idx}")
                        };
                        self.tool_calls.push(ToolCall {
                            id,
                            name,
                            arguments,
                        });
                    }
                }
            }
        }
    }

    pub fn push_chunk_checked(
        &mut self,
        provider_name: &str,
        val: &Value,
        on_delta: Option<&DeltaCallback>,
    ) -> Result<()> {
        self.push_chunk(val, on_delta);
        if let Some(ref err) = self.stream_error {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE error event: {err}"
            )));
        }
        Ok(())
    }

    pub fn finish(self) -> LlmResponse {
        LlmResponse {
            text: self.text,
            tool_calls: self.tool_calls,
            usage: self.usage,
        }
    }

    pub fn finish_checked(self, provider_name: &str, saw_done_marker: bool) -> Result<LlmResponse> {
        if let Some(err) = self.stream_error {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE error event: {err}"
            )));
        }
        if !saw_done_marker && !self.saw_finish {
            return Err(AgentError::Provider(format!(
                "{provider_name} SSE stream ended prematurely before finishReason"
            )));
        }
        Ok(self.finish())
    }
}

impl GeminiProvider {
    pub fn new(name: String, base_url: String, api_key: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(180))
            .build()?;
        let norm_url = base_url.trim_end_matches('/').to_string();
        let semaphore = shared_provider_semaphore(&norm_url, &api_key);
        let vip_semaphore = shared_vip_provider_semaphore(&norm_url, &api_key);
        Ok(Self {
            name,
            base_url: norm_url,
            api_key,
            client,
            semaphore,
            vip_semaphore,
            max_output_tokens: None,
        })
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn build_payload(request: &ChatRequest) -> Value {
        let mut contents: Vec<Value> = Vec::new();
        let push_user_part = |contents: &mut Vec<Value>, part: Value| {
            if let Some(prev) = contents.last_mut()
                && prev.get("role").and_then(Value::as_str) == Some("user")
                && let Some(parts) = prev.get_mut("parts").and_then(Value::as_array_mut)
            {
                parts.push(part);
                return;
            }
            contents.push(json!({ "role": "user", "parts": [part] }));
        };
        for m in &request.messages {
            match m {
                LlmMessage::User { content } => {
                    push_user_part(&mut contents, json!({ "text": content }));
                }
                LlmMessage::Assistant { text, tool_calls } => {
                    let mut parts = Vec::new();
                    if !text.is_empty() {
                        parts.push(json!({ "text": text }));
                    }
                    for tc in tool_calls {
                        let mut fc_part = json!({
                            "functionCall": { "name": tc.name, "args": tc.arguments }
                        });
                        if let Some(sig) = lookup_gemini_thought_signature(&tc.id) {
                            fc_part["thoughtSignature"] = Value::String(sig);
                        }
                        parts.push(fc_part);
                    }
                    if !parts.is_empty() {
                        contents.push(json!({ "role": "model", "parts": parts }));
                    }
                }
                LlmMessage::ToolResult { name, content, .. } => {
                    push_user_part(
                        &mut contents,
                        json!({
                            "functionResponse": {
                                "name": name,
                                "response": { "output": content }
                            }
                        }),
                    );
                }
            }
        }
        let mut payload = json!({
            "contents": contents,
        });
        if !request.system.is_empty() {
            payload["systemInstruction"] = json!({ "parts": [{ "text": request.system }] });
        }
        if !request.tools.is_empty() {
            payload["tools"] = json!([{
                "functionDeclarations": request.tools.iter().map(|t| json!({
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                })).collect::<Vec<_>>()
            }]);
        }
        let mut gen_cfg = serde_json::Map::new();
        if let Some(temp) = request.temperature {
            gen_cfg.insert("temperature".into(), json!(temp));
        }
        if let Some(max_tok) = request.max_tokens {
            gen_cfg.insert("maxOutputTokens".into(), json!(max_tok));
        }
        if !gen_cfg.is_empty() {
            payload["generationConfig"] = Value::Object(gen_cfg);
        }
        payload
    }

    pub fn parse_response(val: &Value) -> Result<LlmResponse> {
        let parts = val
            .pointer("/candidates/0/content/parts")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                AgentError::Provider(format!("missing Gemini candidate parts: {val}"))
            })?;
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        for (idx, part) in parts.iter().enumerate() {
            let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
            if !is_thought && let Some(t) = part.get("text").and_then(Value::as_str) {
                text_parts.push(t.to_string());
            }
            if let Some(fc) = part.get("functionCall") {
                let name = fc
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let arguments = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                if !name.is_empty() {
                    let sig = part
                        .get("thoughtSignature")
                        .or_else(|| part.get("thought_signature"))
                        .and_then(Value::as_str);
                    let id = if let Some(s) = sig {
                        let uid = format!(
                            "gemini_ts_{}_{idx}",
                            &uuid::Uuid::new_v4().simple().to_string()[..8]
                        );
                        record_gemini_thought_signature(&uid, s);
                        uid
                    } else {
                        format!("gemini_call_{idx}")
                    };
                    tool_calls.push(ToolCall {
                        id,
                        name,
                        arguments,
                    });
                }
            }
        }
        let usage = TokenUsage {
            input_tokens: val
                .pointer("/usageMetadata/promptTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: val
                .pointer("/usageMetadata/candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_add(
                    val.pointer("/usageMetadata/thoughtsTokenCount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                ),
        };
        Ok(LlmResponse {
            text: text_parts.join("\n"),
            tool_calls,
            usage,
        })
    }
}

#[async_trait]
impl LlmProvider for GeminiProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    fn supports_blind_truth_judge(&self) -> bool {
        true
    }

    async fn complete(&self, mut request: ChatRequest) -> Result<LlmResponse> {
        let _permit = select_provider_semaphore(&self.semaphore, &self.vip_semaphore)
            .acquire()
            .await
            .map_err(|_| AgentError::Provider("provider concurrency semaphore closed".into()))?;
        let url = format!("{}/models/{}:generateContent", self.base_url, request.model);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let payload = Self::build_payload(&request);
        let (status, text) = send_and_read_text_with_retry(&self.name, || {
            let mut r = self.client.post(&url).json(&payload);
            if !self.api_key.is_empty() {
                r = r.header("x-goog-api-key", &self.api_key);
            }
            r
        })
        .await?;
        if !status.is_success() {
            let preview: String = text.chars().take(600).collect();
            return Err(AgentError::Provider(format!(
                "{} returned HTTP {status}: {preview}",
                self.name
            )));
        }
        let body: Value = serde_json::from_str(&text).map_err(|e| {
            let preview: String = text.chars().take(300).collect();
            AgentError::Provider(format!(
                "invalid JSON from {} ({status}): {e} | body={preview}",
                self.name
            ))
        })?;
        Self::parse_response(&body)
    }

    async fn complete_streaming(
        &self,
        mut request: ChatRequest,
        on_delta: Option<DeltaCallback>,
    ) -> Result<LlmResponse> {
        if on_delta.is_none() {
            return self.complete(request).await;
        }
        let _permit = select_provider_semaphore(&self.semaphore, &self.vip_semaphore)
            .acquire()
            .await
            .map_err(|_| AgentError::Provider("provider concurrency semaphore closed".into()))?;
        let url = format!(
            "{}/models/{}:streamGenerateContent?alt=sse",
            self.base_url, request.model
        );
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let payload = Self::build_payload(&request);

        let emitted = Arc::new(AtomicBool::new(false));
        let tracked_cb = wrap_delta_tracker(on_delta.as_ref(), &emitted);

        for stream_attempt in 0..=3usize {
            emitted.store(false, Ordering::Relaxed);
            let resp = send_with_retry(&self.name, || {
                let mut r = self.client.post(&url).json(&payload);
                if !self.api_key.is_empty() {
                    r = r.header("x-goog-api-key", &self.api_key);
                }
                r
            })
            .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                let preview: String = text.chars().take(600).collect();
                return Err(AgentError::Provider(format!(
                    "{} returned HTTP {status}: {preview}",
                    self.name
                )));
            }
            let mut acc = GeminiStreamAccumulator::default();
            let stream_outcome = read_sse_data_stream(resp, |data| {
                let val = serde_json::from_str::<Value>(data).map_err(|e| {
                    let preview: String = data.chars().take(300).collect();
                    AgentError::Provider(format!(
                        "invalid JSON in {} SSE frame ({e}): {preview}",
                        self.name
                    ))
                })?;
                acc.push_chunk_checked(&self.name, &val, tracked_cb.as_ref())
            })
            .await;

            let final_res = match stream_outcome {
                Ok(summary) => {
                    if !summary.saw_data_frame {
                        let trimmed = summary.non_sse_preview.trim();
                        if trimmed.starts_with('{')
                            && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                            && let Ok(parsed) = Self::parse_response(&body)
                        {
                            if let Some(cb) = &tracked_cb
                                && !parsed.text.is_empty()
                            {
                                cb(&parsed.text);
                            }
                            return Ok(parsed);
                        }
                        let preview: String = trimmed.chars().take(300).collect();
                        Err(AgentError::Provider(format!(
                            "{} returned non-SSE HTTP 200 payload: {preview}",
                            self.name
                        )))
                    } else {
                        acc.finish_checked(&self.name, summary.saw_done_marker)
                    }
                }
                Err(err) => Err(err),
            };

            match final_res {
                Ok(done) => return Ok(done),
                Err(err)
                    if !emitted.load(Ordering::Relaxed)
                        && should_retry_stream_error(&err.to_string(), stream_attempt) =>
                {
                    let msg = err.to_string();
                    let delay_secs = if is_retryable_stream_error_message(&msg) {
                        (2u64 << stream_attempt).min(MAX_RETRY_DELAY_SECS)
                    } else {
                        1u64 << stream_attempt
                    };
                    tracing::warn!(
                        provider = %self.name,
                        attempt = stream_attempt + 1,
                        delay_secs = delay_secs,
                        error = %err,
                        "Gemini SSE stream failed before any delta; retrying"
                    );
                    tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }
}

/// True for OpenAI reasoning models (`o1`, `o3`, `o4-mini`, `gpt-5*`) that require
/// `max_completion_tokens` instead of `max_tokens` and reject non-1.0 `temperature`.
pub fn is_openai_reasoning_model(model: &str) -> bool {
    let leaf = model
        .rsplit('/')
        .next()
        .unwrap_or(model)
        .trim()
        .to_ascii_lowercase();
    leaf == "o1"
        || leaf.starts_with("o1-")
        || leaf == "o3"
        || leaf.starts_with("o3-")
        || leaf == "o4"
        || leaf.starts_with("o4-")
        || leaf == "gpt-5"
        || leaf.starts_with("gpt-5-")
}

fn gemini_sig_store() -> &'static std::sync::Mutex<(
    std::collections::VecDeque<String>,
    std::collections::HashMap<String, String>,
)> {
    static SIGS: std::sync::OnceLock<
        std::sync::Mutex<(
            std::collections::VecDeque<String>,
            std::collections::HashMap<String, String>,
        )>,
    > = std::sync::OnceLock::new();
    SIGS.get_or_init(|| {
        std::sync::Mutex::new((
            std::collections::VecDeque::new(),
            std::collections::HashMap::new(),
        ))
    })
}

fn record_gemini_thought_signature(call_id: &str, sig: &str) {
    if sig.is_empty() {
        return;
    }
    let mut guard = gemini_sig_store().lock().unwrap_or_else(|e| e.into_inner());
    if !guard.1.contains_key(call_id) {
        if guard.0.len() >= 2048
            && let Some(oldest) = guard.0.pop_front()
        {
            guard.1.remove(&oldest);
        }
        guard.0.push_back(call_id.to_string());
    }
    guard.1.insert(call_id.to_string(), sig.to_string());
}

fn lookup_gemini_thought_signature(call_id: &str) -> Option<String> {
    gemini_sig_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .1
        .get(call_id)
        .cloned()
}
