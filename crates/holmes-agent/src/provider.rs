//! Native multi-model LLM provider abstraction supporting OpenAI /
//! OpenAI-compatible endpoints (GLM, DeepSeek, Qwen, Grok, Ollama, vLLM),
//! Anthropic Messages API, and Google Gemini API — with real SSE streaming
//! and exponential-backoff retries on transient 429 / 5xx errors.

use std::collections::{BTreeMap, BTreeSet, HashMap};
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
const DEFAULT_LLM_CONCURRENCY: usize = 4;
/// Maximum consecutive whitespace characters allowed inside a single streaming tool-call
/// argument before aborting runaway repetition degeneration (`#94` Item 7).
const MAX_CONSECUTIVE_TOOL_ARG_WHITESPACE: usize = 1024;
/// Hard ceiling on a single streaming tool-call argument buffer (`#94` Item 7).
const MAX_SINGLE_TOOL_ARG_STREAM_BYTES: usize = 262_144;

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
    static LLM_SESSION_ID: String;
}

/// Bind a deterministic session identifier (e.g. `"{case_id}:{actor_id}"`) across all LLM calls
/// within `fut` so gateways like OpenCode (`x-opencode-session`) preserve KV prompt caching and
/// session affinity (`#96`).
pub async fn with_llm_session_id<F: std::future::Future>(session_id: String, fut: F) -> F::Output {
    LLM_SESSION_ID.scope(session_id, fut).await
}

/// Explicit session identifier bound via [`with_llm_session_id`] (never the fallback UUID).
pub fn active_llm_session_id() -> Option<String> {
    LLM_SESSION_ID
        .try_with(|v| v.clone())
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// Active session identifier for `x-opencode-session` headers (`#96`).
pub fn current_llm_session_id() -> String {
    if let Some(s) = active_llm_session_id() {
        return s;
    }
    static FALLBACK_SES: OnceLock<String> = OnceLock::new();
    FALLBACK_SES
        .get_or_init(|| {
            format!(
                "ses_holmes_{}",
                &uuid::Uuid::new_v4().simple().to_string()[..12]
            )
        })
        .clone()
}

fn current_llm_project_id() -> Option<String> {
    LLM_SESSION_ID.try_with(|v| v.clone()).ok().and_then(|s| {
        let proj = s.split(':').next().unwrap_or("").trim();
        (!proj.is_empty()).then(|| proj.to_string())
    })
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
    #[serde(alias = "opencode")]
    OpenCode,
    Anthropic,
    Gemini,
}

fn is_secret_header_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    lc.contains("authorization")
        || lc.contains("api-key")
        || lc.contains("apikey")
        || lc.contains("token")
        || lc.contains("secret")
        || lc.contains("cookie")
        || lc.contains("password")
}

fn mask_secret_string(raw: &str) -> String {
    let char_count = raw.chars().count();
    if char_count > 8 {
        let prefix: String = raw.chars().take(4).collect();
        let suffix: String = raw
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{prefix}...{suffix}")
    } else if raw.is_empty() {
        String::new()
    } else {
        "***".to_string()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub id: String,
    pub name: String,
    pub kind: ProviderKind,
    /// Base URL or full custom endpoint URL (e.g. `https://api.openai.com/v1`,
    /// `https://opencode.ai/zen/v1`, `https://api.anthropic.com`, or custom gateway link).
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
    /// Optional custom HTTP headers (e.g. `x-opencode-session`, `x-opencode-project`,
    /// or custom proxy routing headers, `#96`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: String::new(),
            api_key: String::new(),
            default_model: String::new(),
            fast_model: None,
            web_intel: None,
            max_output_tokens: None,
            headers: BTreeMap::new(),
        }
    }
}

impl ProviderConfig {
    /// Return a UI-safe clone with `api_key` and secret headers masked (UTF-8 boundary safe).
    pub fn masked(&self) -> Self {
        let mut copy = self.clone();
        copy.api_key = mask_secret_string(&self.api_key);
        copy.headers = self
            .headers
            .iter()
            .map(|(k, v)| {
                let mv = if is_secret_header_name(k) {
                    mask_secret_string(v)
                } else {
                    v.clone()
                };
                (k.clone(), mv)
            })
            .collect();
        copy
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChoicePolicy {
    #[default]
    Auto,
    None,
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
    pub tool_choice: ToolChoicePolicy,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub cached_input_tokens: u64,
    #[serde(default)]
    pub cache_write_input_tokens: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LlmResponse {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub usage: TokenUsage,
    #[serde(default)]
    pub reasoning_exhausted: bool,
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

pub fn is_opencode_endpoint(base_url: &str) -> bool {
    let lc = base_url.trim().to_ascii_lowercase();
    lc.contains("opencode.ai") || lc.contains("opencode.")
}

fn has_opencode_header(headers: &BTreeMap<String, String>) -> bool {
    headers
        .keys()
        .any(|k| k.trim().to_ascii_lowercase().starts_with("x-opencode-"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenAiWireProtocol {
    ChatCompletions,
    AnthropicMessages,
    Responses,
}

pub fn supports_openai_prompt_cache_key(
    base_url: &str,
    opencode_mode: bool,
    proto: OpenAiWireProtocol,
) -> bool {
    proto == OpenAiWireProtocol::Responses
        || opencode_mode
        || base_url.to_ascii_lowercase().contains("api.openai.com")
}

fn split_url_path_and_query(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('?') {
        Some((p, q)) => (p.trim_end_matches('/'), Some(q)),
        None => (raw.trim_end_matches('/'), None),
    }
}

fn join_url_suffix(base_url: &str, suffix: &str) -> String {
    let (path, query) = split_url_path_and_query(base_url);
    match query {
        Some(q) if !q.is_empty() => format!("{path}{suffix}?{q}"),
        _ => format!("{path}{suffix}"),
    }
}

/// Resolve the concrete HTTP URL and wire protocol for `OpenAiCompatibleProvider` / `OpenCode` (`#96`).
/// Preserves full custom endpoint URLs verbatim (`/chat/completions`, `/messages`, `/responses`)
/// and performs model-family multi-route dispatch on OpenCode endpoints (`claude-*` -> `/messages`,
/// `gpt-5*`/`o1*`/`o3*`/`o4*`/`codex*` -> `/responses`, others -> `/chat/completions`).
pub fn resolve_openai_wire_route(
    base_url: &str,
    model: &str,
    opencode_mode: bool,
) -> (String, OpenAiWireProtocol) {
    let trimmed = base_url.trim();
    let (path_no_slash, _) = split_url_path_and_query(trimmed);
    let path_lc = path_no_slash.to_ascii_lowercase();
    if path_lc.ends_with("/chat/completions") {
        return (trimmed.to_string(), OpenAiWireProtocol::ChatCompletions);
    }
    if path_lc.ends_with("/messages") {
        return (trimmed.to_string(), OpenAiWireProtocol::AnthropicMessages);
    }
    if path_lc.ends_with("/responses") {
        return (trimmed.to_string(), OpenAiWireProtocol::Responses);
    }
    if opencode_mode {
        let leaf = model
            .rsplit('/')
            .next()
            .unwrap_or(model)
            .trim()
            .to_ascii_lowercase();
        if leaf.starts_with("claude-") || leaf == "claude" {
            return (
                join_url_suffix(trimmed, "/messages"),
                OpenAiWireProtocol::AnthropicMessages,
            );
        }
        if is_openai_reasoning_model(&leaf) || leaf.contains("codex") {
            return (
                join_url_suffix(trimmed, "/responses"),
                OpenAiWireProtocol::Responses,
            );
        }
    }
    (
        join_url_suffix(trimmed, "/chat/completions"),
        OpenAiWireProtocol::ChatCompletions,
    )
}

pub(crate) fn resolve_anthropic_messages_url(base_url: &str) -> String {
    let trimmed = base_url.trim();
    let (path_no_slash, _) = split_url_path_and_query(trimmed);
    let path_lc = path_no_slash.to_ascii_lowercase();
    if path_lc.ends_with("/messages") {
        trimmed.to_string()
    } else if path_lc.ends_with("/v1") {
        join_url_suffix(trimmed, "/messages")
    } else {
        join_url_suffix(trimmed, "/v1/messages")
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

fn apply_custom_and_opencode_headers(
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

pub fn build_provider(cfg: &ProviderConfig) -> Result<Arc<dyn LlmProvider>> {
    let opencode_auto = cfg.kind == ProviderKind::OpenCode
        || is_opencode_endpoint(&cfg.base_url)
        || has_opencode_header(&cfg.headers);
    match cfg.kind {
        ProviderKind::OpenAiCompatible | ProviderKind::OpenCode => Ok(Arc::new(
            OpenAiCompatibleProvider::new(
                cfg.name.clone(),
                cfg.base_url.clone(),
                cfg.api_key.clone(),
            )?
            .with_max_output_tokens(cfg.max_output_tokens)
            .with_opencode_mode(opencode_auto)
            .with_extra_headers(cfg.headers.clone()),
        )),
        ProviderKind::Anthropic => Ok(Arc::new(
            AnthropicProvider::new(cfg.name.clone(), cfg.base_url.clone(), cfg.api_key.clone())?
                .with_max_output_tokens(cfg.max_output_tokens)
                .with_opencode_mode(opencode_auto)
                .with_extra_headers(cfg.headers.clone()),
        )),
        ProviderKind::Gemini => Ok(Arc::new(
            GeminiProvider::new(cfg.name.clone(), cfg.base_url.clone(), cfg.api_key.clone())?
                .with_max_output_tokens(cfg.max_output_tokens)
                .with_extra_headers(cfg.headers.clone()),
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

fn finalize_response_with_request(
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

fn has_degenerate_tool_arg_tail(buf: &str) -> bool {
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

fn degenerated_tool_arg_value(raw: &str) -> Value {
    json!({
        "__malformed_json_args": raw.chars().take(320).collect::<String>(),
        "__parse_error": "stream aborted early: degenerate runaway whitespace/size loop in tool arguments",
        "__truncated_by_max_tokens": true,
        "__stream_degenerated": true,
    })
}

struct SseStreamSummary {
    saw_data_frame: bool,
    saw_done_marker: bool,
    non_sse_preview: String,
}

/// Drive a raw byte stream through an SSE line parser, accumulating raw bytes up to `\n`
/// before UTF-8 decoding so multi-byte characters (e.g. CJK/emoji) split across TCP chunks
/// are NEVER corrupted into U+FFFD replacement characters.
/// When `on_data` returns `Ok(false)`, the stream is cleanly terminated immediately (`#94` Item 7).
async fn read_sse_data_stream<F>(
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
    let chunk_idle_timeout = Duration::from_secs(60);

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
    opencode_mode: bool,
    extra_headers: BTreeMap<String, String>,
}

#[derive(Default)]
pub struct OpenAiStreamAccumulator {
    text: String,
    reasoning: String,
    saw_reasoning_tokens: bool,
    tool_calls: BTreeMap<usize, (String, String, String)>,
    degenerated_slots: BTreeSet<usize>,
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
            if let Some(c) = u
                .pointer("/prompt_tokens_details/cached_tokens")
                .or_else(|| u.get("prompt_cache_hit_tokens"))
                .and_then(Value::as_u64)
            {
                self.usage.cached_input_tokens = c;
            }
            if let Some(cw) = u
                .pointer("/prompt_tokens_details/cache_creation_input_tokens")
                .and_then(Value::as_u64)
            {
                self.usage.cache_write_input_tokens = cw;
            }
            if u.pointer("/completion_tokens_details/reasoning_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
            {
                self.saw_reasoning_tokens = true;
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
        let mut non_text_progress = false;
        if let Some(rc) = delta
            .get("reasoning_content")
            .or_else(|| delta.get("reasoning"))
            .and_then(Value::as_str)
            && !rc.is_empty()
        {
            self.saw_reasoning_tokens = true;
            non_text_progress = true;
            if self.reasoning.len() < 131_072 {
                self.reasoning.push_str(rc);
            }
        }
        if let Some(piece) = delta.get("content").and_then(Value::as_str)
            && !piece.is_empty()
        {
            self.text.push_str(piece);
            if let Some(cb) = on_delta {
                cb(piece);
            }
        }
        if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
            if !calls.is_empty() {
                non_text_progress = true;
            }
            for item in calls {
                let incoming_id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let idx = if let Some(explicit) = item.get("index").and_then(Value::as_u64) {
                    explicit as usize
                } else if let Some(id) = incoming_id {
                    self.tool_calls
                        .iter()
                        .find_map(|(&k, (existing_id, _, _))| (existing_id == id).then_some(k))
                        .unwrap_or(self.tool_calls.len())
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
                if !self.degenerated_slots.contains(&idx) {
                    match item.pointer("/function/arguments") {
                        Some(Value::String(args)) => entry.2.push_str(args),
                        Some(Value::Object(_) | Value::Array(_)) => {
                            if let Some(v) = item.pointer("/function/arguments") {
                                entry.2.push_str(&v.to_string());
                            }
                        }
                        _ => {}
                    }
                    if has_degenerate_tool_arg_tail(&entry.2) {
                        self.degenerated_slots.insert(idx);
                        self.saw_finish = true;
                    }
                }
            }
        }
        if non_text_progress && let Some(cb) = on_delta {
            cb("");
        }
    }

    pub fn has_stream_degeneration(&self) -> bool {
        !self.degenerated_slots.is_empty()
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
        let degenerated = self.degenerated_slots;
        let reasoning = self.reasoning;
        let tool_calls: Vec<ToolCall> = self
            .tool_calls
            .into_iter()
            .filter(|(_, (_, name, _))| !name.is_empty())
            .map(|(idx, (id, name, args_raw))| ToolCall {
                id,
                name,
                arguments: if degenerated.contains(&idx) {
                    degenerated_tool_arg_value(&args_raw)
                } else {
                    parse_tool_args_json_with_reason(&args_raw, finish_reason.as_deref())
                },
            })
            .collect();
        if !reasoning.is_empty()
            && let Some(first) = tool_calls.first()
        {
            record_openai_reasoning_content(&first.id, &reasoning);
        }
        let saw_reasoning = self.saw_reasoning_tokens || !reasoning.trim().is_empty();
        let reasoning_exhausted = compute_reasoning_exhausted(
            &self.text,
            &tool_calls,
            saw_reasoning,
            finish_reason.as_deref(),
            self.usage.output_tokens,
            None,
        );
        LlmResponse {
            text: self.text,
            tool_calls,
            usage: self.usage,
            reasoning_exhausted,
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

/// Streaming accumulator for the OpenAI `/responses` wire protocol (`#96`).
#[derive(Default)]
pub struct ResponsesStreamAccumulator {
    text: String,
    saw_reasoning: bool,
    calls: BTreeMap<usize, (String, String, String)>,
    degenerated_slots: BTreeSet<usize>,
    usage: TokenUsage,
    saw_finish: bool,
    finish_reason: Option<String>,
    stream_error: Option<String>,
}

impl ResponsesStreamAccumulator {
    pub fn push_event(&mut self, val: &Value, on_delta: Option<&DeltaCallback>) {
        if let Some(err_val) = val.get("error").filter(|v| !v.is_null()) {
            self.stream_error = Some(format_stream_error_json(err_val));
            return;
        }
        let ev_type = val.get("type").and_then(Value::as_str);
        if ev_type.is_some_and(|t| t.contains("reasoning")) {
            self.saw_reasoning = true;
            if let Some(cb) = on_delta {
                cb("");
            }
        }
        match ev_type {
            Some("error") | Some("response.failed") => {
                let err_obj = val
                    .pointer("/response/error")
                    .or_else(|| val.get("error"))
                    .unwrap_or(val);
                self.stream_error = Some(format_stream_error_json(err_obj));
            }
            Some("response.output_text.delta") => {
                if let Some(piece) = val.get("delta").and_then(Value::as_str)
                    && !piece.is_empty()
                {
                    self.text.push_str(piece);
                    if let Some(cb) = on_delta {
                        cb(piece);
                    }
                }
            }
            Some("response.output_item.added") => {
                let idx = val.get("output_index").and_then(Value::as_u64).unwrap_or(0) as usize;
                let item_type = val.pointer("/item/type").and_then(Value::as_str);
                if item_type == Some("reasoning") {
                    self.saw_reasoning = true;
                    if let Some(cb) = on_delta {
                        cb("");
                    }
                } else if item_type == Some("function_call") {
                    let call_id = val
                        .pointer("/item/call_id")
                        .or_else(|| val.pointer("/item/id"))
                        .and_then(Value::as_str)
                        .unwrap_or("call_0")
                        .to_string();
                    let name = val
                        .pointer("/item/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let init_args = val
                        .pointer("/item/arguments")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    self.calls.insert(idx, (call_id, name, init_args));
                    if let Some(cb) = on_delta {
                        cb("");
                    }
                }
            }
            Some("response.function_call_arguments.delta") => {
                let idx = val.get("output_index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if !self.degenerated_slots.contains(&idx)
                    && let Some(delta) = val.get("delta").and_then(Value::as_str)
                {
                    let entry = self
                        .calls
                        .entry(idx)
                        .or_insert_with(|| (format!("call_{idx}"), String::new(), String::new()));
                    entry.2.push_str(delta);
                    if has_degenerate_tool_arg_tail(&entry.2) {
                        self.degenerated_slots.insert(idx);
                        self.saw_finish = true;
                    }
                    if let Some(cb) = on_delta {
                        cb("");
                    }
                }
            }
            Some("response.output_item.done") => {
                let idx = val.get("output_index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if val.pointer("/item/type").and_then(Value::as_str) == Some("function_call") {
                    let entry = self
                        .calls
                        .entry(idx)
                        .or_insert_with(|| (format!("call_{idx}"), String::new(), String::new()));
                    if let Some(cid) = val
                        .pointer("/item/call_id")
                        .or_else(|| val.pointer("/item/id"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        entry.0 = cid.to_string();
                    }
                    if entry.1.is_empty()
                        && let Some(n) = val.pointer("/item/name").and_then(Value::as_str)
                    {
                        entry.1 = n.to_string();
                    }
                    if entry.2.is_empty()
                        && !self.degenerated_slots.contains(&idx)
                        && let Some(a) = val.pointer("/item/arguments").and_then(Value::as_str)
                    {
                        entry.2 = a.to_string();
                    }
                }
            }
            Some("response.completed") | Some("response.incomplete") => {
                self.saw_finish = true;
                if val.get("type").and_then(Value::as_str) == Some("response.incomplete") {
                    let reason = val
                        .pointer("/response/incomplete_details/reason")
                        .and_then(Value::as_str)
                        .unwrap_or("max_output_tokens");
                    self.finish_reason = Some(reason.to_string());
                }
                if let Some(i) = val
                    .pointer("/response/usage/input_tokens")
                    .and_then(Value::as_u64)
                {
                    self.usage.input_tokens = i;
                }
                if let Some(o) = val
                    .pointer("/response/usage/output_tokens")
                    .and_then(Value::as_u64)
                {
                    self.usage.output_tokens = o;
                }
                if let Some(c) = val
                    .pointer("/response/usage/input_tokens_details/cached_tokens")
                    .and_then(Value::as_u64)
                {
                    self.usage.cached_input_tokens = c;
                }
                if val
                    .pointer("/response/usage/output_tokens_details/reasoning_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    > 0
                {
                    self.saw_reasoning = true;
                }
            }
            _ => {}
        }
    }

    pub fn has_stream_degeneration(&self) -> bool {
        !self.degenerated_slots.is_empty()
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
        let fr = self.finish_reason;
        let degenerated = self.degenerated_slots;
        let tool_calls: Vec<ToolCall> = self
            .calls
            .into_iter()
            .filter(|(_, (_, name, _))| !name.is_empty())
            .map(|(idx, (id, name, raw))| ToolCall {
                id,
                name,
                arguments: if degenerated.contains(&idx) {
                    degenerated_tool_arg_value(&raw)
                } else {
                    parse_tool_args_json_with_reason(&raw, fr.as_deref())
                },
            })
            .collect();
        let reasoning_exhausted = compute_reasoning_exhausted(
            &self.text,
            &tool_calls,
            self.saw_reasoning,
            fr.as_deref(),
            self.usage.output_tokens,
            None,
        );
        LlmResponse {
            text: self.text,
            tool_calls,
            usage: self.usage,
            reasoning_exhausted,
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
                "{provider_name} SSE stream ended prematurely before response.completed"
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
        let opencode_mode = is_opencode_endpoint(&norm_url);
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
            opencode_mode,
            extra_headers: BTreeMap::new(),
        })
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn with_opencode_mode(mut self, enabled: bool) -> Self {
        self.opencode_mode = enabled;
        self
    }

    pub fn with_extra_headers(mut self, headers: BTreeMap<String, String>) -> Self {
        if has_opencode_header(&headers) {
            self.opencode_mode = true;
        }
        self.extra_headers = headers;
        self
    }

    fn decorate_request(
        &self,
        mut r: reqwest::RequestBuilder,
        proto: OpenAiWireProtocol,
    ) -> reqwest::RequestBuilder {
        if !self.api_key.is_empty() {
            r = r.bearer_auth(&self.api_key);
            if proto == OpenAiWireProtocol::AnthropicMessages {
                r = r.header("x-api-key", &self.api_key);
            }
        }
        if proto == OpenAiWireProtocol::AnthropicMessages {
            r = r.header("anthropic-version", "2023-06-01");
        }
        apply_custom_and_opencode_headers(r, &self.extra_headers, self.opencode_mode)
    }

    pub fn build_payload(request: &ChatRequest) -> Value {
        Self::build_chat_payload(request, false)
    }

    pub fn build_chat_payload(request: &ChatRequest, opencode_mode: bool) -> Value {
        let cache_key = if opencode_mode {
            active_llm_session_id()
        } else {
            None
        };
        Self::build_chat_payload_with_cache_key(request, opencode_mode, cache_key.as_deref())
    }

    pub fn build_chat_payload_with_cache_key(
        request: &ChatRequest,
        opencode_mode: bool,
        prompt_cache_key: Option<&str>,
    ) -> Value {
        let mut msgs: Vec<Value> = Vec::with_capacity(request.messages.len() + 1);
        if !request.system.is_empty() {
            msgs.push(json!({ "role": "system", "content": request.system }));
        }
        let needs_interleaved_rc =
            requires_interleaved_reasoning_content(&request.model, opencode_mode);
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
                        if let Some(rc) = tool_calls
                            .iter()
                            .find_map(|tc| lookup_openai_reasoning_content(&tc.id))
                        {
                            obj["reasoning_content"] = Value::String(rc);
                        } else if needs_interleaved_rc {
                            obj["reasoning_content"] = Value::String(String::new());
                        }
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
            if request.tool_choice == ToolChoicePolicy::None {
                payload["tool_choice"] = json!("none");
            }
        }
        if let Some(ck) = prompt_cache_key.filter(|s| !s.is_empty()) {
            payload["prompt_cache_key"] = Value::String(ck.to_string());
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

    pub fn build_responses_payload(request: &ChatRequest) -> Value {
        let mut input: Vec<Value> = Vec::new();
        for m in &request.messages {
            match m {
                LlmMessage::User { content } => {
                    input.push(json!({
                        "type": "message",
                        "role": "user",
                        "content": content,
                    }));
                }
                LlmMessage::Assistant { text, tool_calls } => {
                    if !text.is_empty() {
                        input.push(json!({
                            "type": "message",
                            "role": "assistant",
                            "content": [{ "type": "output_text", "text": text }],
                        }));
                    }
                    for tc in tool_calls {
                        input.push(json!({
                            "type": "function_call",
                            "call_id": tc.id,
                            "name": tc.name,
                            "arguments": tc.arguments.to_string(),
                        }));
                    }
                }
                LlmMessage::ToolResult {
                    tool_call_id,
                    content,
                    ..
                } => {
                    input.push(json!({
                        "type": "function_call_output",
                        "call_id": tool_call_id,
                        "output": content,
                    }));
                }
            }
        }
        let mut payload = json!({
            "model": request.model,
            "input": input,
        });
        if !request.system.is_empty() {
            payload["instructions"] = Value::String(request.system.clone());
        }
        if !request.tools.is_empty() {
            payload["tools"] = Value::Array(
                request
                    .tools
                    .iter()
                    .map(|t| {
                        json!({
                            "type": "function",
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        })
                    })
                    .collect(),
            );
            if request.tool_choice == ToolChoicePolicy::None {
                payload["tool_choice"] = json!("none");
            }
        }
        if let Some(sid) = active_llm_session_id() {
            payload["prompt_cache_key"] = Value::String(sid);
        }
        let reasoning_model = is_openai_reasoning_model(&request.model);
        if let Some(temp) = request.temperature
            && (!reasoning_model || (temp - 1.0).abs() < f32::EPSILON)
        {
            payload["temperature"] = json!(temp);
        }
        if let Some(max_tok) = request.max_tokens {
            payload["max_output_tokens"] = json!(max_tok);
        }
        payload
    }

    pub fn parse_responses_body(val: &Value) -> Result<LlmResponse> {
        let items = val
            .get("output")
            .and_then(Value::as_array)
            .ok_or_else(|| AgentError::Provider(format!("missing Responses output[]: {val}")))?;
        let finish_reason = if val.get("status").and_then(Value::as_str) == Some("incomplete") {
            Some(
                val.pointer("/incomplete_details/reason")
                    .and_then(Value::as_str)
                    .unwrap_or("max_output_tokens"),
            )
        } else {
            None
        };
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        let mut saw_reasoning = val
            .pointer("/usage/output_tokens_details/reasoning_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0;
        for item in items {
            match item.get("type").and_then(Value::as_str) {
                Some("reasoning") => {
                    saw_reasoning = true;
                }
                Some("message") => {
                    if let Some(content) = item.get("content").and_then(Value::as_array) {
                        for c in content {
                            if matches!(
                                c.get("type").and_then(Value::as_str),
                                Some("output_text" | "text")
                            ) && let Some(t) = c.get("text").and_then(Value::as_str)
                            {
                                text_parts.push(t.to_string());
                            }
                        }
                    }
                }
                Some("function_call") => {
                    let id = item
                        .get("call_id")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("call_0")
                        .to_string();
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let arguments = match item.get("arguments") {
                        Some(Value::String(s)) => {
                            parse_tool_args_json_with_reason(s, finish_reason)
                        }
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
            cached_input_tokens: val
                .pointer("/usage/input_tokens_details/cached_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_write_input_tokens: 0,
        };
        let text = text_parts.join("\n");
        let reasoning_exhausted = compute_reasoning_exhausted(
            &text,
            &tool_calls,
            saw_reasoning,
            finish_reason,
            usage.output_tokens,
            None,
        );
        Ok(LlmResponse {
            text,
            tool_calls,
            usage,
            reasoning_exhausted,
        })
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
        let reasoning = msg
            .get("reasoning_content")
            .or_else(|| msg.get("reasoning"))
            .and_then(Value::as_str)
            .unwrap_or("");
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
        if !reasoning.is_empty()
            && let Some(first) = tool_calls.first()
        {
            record_openai_reasoning_content(&first.id, reasoning);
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
            cached_input_tokens: val
                .pointer("/usage/prompt_tokens_details/cached_tokens")
                .or_else(|| val.pointer("/usage/prompt_cache_hit_tokens"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_write_input_tokens: val
                .pointer("/usage/prompt_tokens_details/cache_creation_input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        let saw_reasoning = !reasoning.trim().is_empty()
            || val
                .pointer("/usage/completion_tokens_details/reasoning_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0;
        let reasoning_exhausted = compute_reasoning_exhausted(
            &text,
            &tool_calls,
            saw_reasoning,
            finish_reason,
            usage.output_tokens,
            None,
        );
        Ok(LlmResponse {
            text,
            tool_calls,
            usage,
            reasoning_exhausted,
        })
    }

    fn build_payload_for_protocol(
        &self,
        request: &ChatRequest,
        proto: OpenAiWireProtocol,
    ) -> Value {
        let cache_key =
            if supports_openai_prompt_cache_key(&self.base_url, self.opencode_mode, proto) {
                active_llm_session_id()
            } else {
                None
            };
        match proto {
            OpenAiWireProtocol::ChatCompletions => Self::build_chat_payload_with_cache_key(
                request,
                self.opencode_mode,
                cache_key.as_deref(),
            ),
            OpenAiWireProtocol::AnthropicMessages => AnthropicProvider::build_payload(request),
            OpenAiWireProtocol::Responses => {
                let mut payload = Self::build_responses_payload(request);
                if let Some(sid) = cache_key {
                    payload["prompt_cache_key"] = Value::String(sid);
                }
                payload
            }
        }
    }

    fn parse_body_for_protocol(body: &Value, proto: OpenAiWireProtocol) -> Result<LlmResponse> {
        match proto {
            OpenAiWireProtocol::ChatCompletions => Self::parse_response(body),
            OpenAiWireProtocol::AnthropicMessages => AnthropicProvider::parse_response(body),
            OpenAiWireProtocol::Responses => Self::parse_responses_body(body),
        }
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
        let (url, proto) =
            resolve_openai_wire_route(&self.base_url, &request.model, self.opencode_mode);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let mut strip_cache_key = false;
        loop {
            let mut payload = self.build_payload_for_protocol(&request, proto);
            if strip_cache_key && let Some(m) = payload.as_object_mut() {
                m.remove("prompt_cache_key");
            }
            let (status, text) = send_and_read_text_with_retry(&self.name, || {
                let r = self.client.post(&url).json(&payload);
                self.decorate_request(r, proto)
            })
            .await?;
            if !status.is_success() {
                if status == reqwest::StatusCode::BAD_REQUEST
                    && !strip_cache_key
                    && payload.get("prompt_cache_key").is_some()
                    && text.to_ascii_lowercase().contains("prompt_cache_key")
                {
                    strip_cache_key = true;
                    tracing::warn!(
                        provider = %self.name,
                        "OpenAI-compatible gateway rejected prompt_cache_key with HTTP 400; retrying without it"
                    );
                    continue;
                }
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
            return Self::parse_body_for_protocol(&body, proto)
                .map(|r| finalize_response_with_request(r, request.max_tokens));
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
        let (url, proto) =
            resolve_openai_wire_route(&self.base_url, &request.model, self.opencode_mode);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let mut payload = self.build_payload_for_protocol(&request, proto);
        payload["stream"] = json!(true);
        if proto == OpenAiWireProtocol::ChatCompletions {
            payload["stream_options"] = json!({ "include_usage": true });
        }

        let emitted = Arc::new(AtomicBool::new(false));
        let tracked_cb = wrap_delta_tracker(on_delta.as_ref(), &emitted);

        let mut strip_cache_key = false;
        let mut max_tok_downgrades = 0u8;
        let mut stream_attempt = 0usize;
        while stream_attempt <= 3 {
            emitted.store(false, Ordering::Relaxed);
            let resp = send_with_retry(&self.name, || {
                let r = self.client.post(&url).json(&payload);
                self.decorate_request(r, proto)
            })
            .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = resp.text().await.unwrap_or_default();
                if status == reqwest::StatusCode::BAD_REQUEST
                    && !strip_cache_key
                    && payload.get("prompt_cache_key").is_some()
                    && text.to_ascii_lowercase().contains("prompt_cache_key")
                {
                    strip_cache_key = true;
                    if let Some(m) = payload.as_object_mut() {
                        m.remove("prompt_cache_key");
                    }
                    tracing::warn!(
                        provider = %self.name,
                        "OpenAI-compatible streaming gateway rejected prompt_cache_key with HTTP 400; retrying without it"
                    );
                    continue;
                }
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
                    payload = self.build_payload_for_protocol(&request, proto);
                    if strip_cache_key && let Some(m) = payload.as_object_mut() {
                        m.remove("prompt_cache_key");
                    }
                    payload["stream"] = json!(true);
                    if proto == OpenAiWireProtocol::ChatCompletions {
                        payload["stream_options"] = json!({ "include_usage": true });
                    }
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
                let parsed = Self::parse_body_for_protocol(&body, proto)?;
                if let Some(cb) = &tracked_cb
                    && !parsed.text.is_empty()
                {
                    cb(&parsed.text);
                }
                return Ok(finalize_response_with_request(parsed, request.max_tokens));
            }

            let final_res = match proto {
                OpenAiWireProtocol::ChatCompletions => {
                    let mut acc = OpenAiStreamAccumulator::default();
                    let stream_outcome = read_sse_data_stream(resp, |data| {
                        let val = serde_json::from_str::<Value>(data).map_err(|e| {
                            let preview: String = data.chars().take(300).collect();
                            AgentError::Provider(format!(
                                "invalid JSON in {} SSE frame ({e}): {preview}",
                                self.name
                            ))
                        })?;
                        acc.push_chunk_checked(&self.name, &val, tracked_cb.as_ref())?;
                        Ok(!acc.has_stream_degeneration())
                    })
                    .await;
                    match stream_outcome {
                        Ok(summary) if !summary.saw_data_frame => {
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
                        }
                        Ok(summary) => acc.finish_checked(&self.name, summary.saw_done_marker),
                        Err(err) => Err(err),
                    }
                }
                OpenAiWireProtocol::AnthropicMessages => {
                    let mut acc = AnthropicStreamAccumulator::default();
                    let stream_outcome = read_sse_data_stream(resp, |data| {
                        let val = serde_json::from_str::<Value>(data).map_err(|e| {
                            let preview: String = data.chars().take(300).collect();
                            AgentError::Provider(format!(
                                "invalid JSON in {} SSE frame ({e}): {preview}",
                                self.name
                            ))
                        })?;
                        acc.push_event_checked(&self.name, &val, tracked_cb.as_ref())?;
                        Ok(!acc.has_stream_degeneration())
                    })
                    .await;
                    match stream_outcome {
                        Ok(summary) if !summary.saw_data_frame => {
                            let trimmed = summary.non_sse_preview.trim();
                            if trimmed.starts_with('{')
                                && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                                && let Ok(parsed) = AnthropicProvider::parse_response(&body)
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
                        }
                        Ok(summary) => acc.finish_checked(&self.name, summary.saw_done_marker),
                        Err(err) => Err(err),
                    }
                }
                OpenAiWireProtocol::Responses => {
                    let mut acc = ResponsesStreamAccumulator::default();
                    let stream_outcome = read_sse_data_stream(resp, |data| {
                        let val = serde_json::from_str::<Value>(data).map_err(|e| {
                            let preview: String = data.chars().take(300).collect();
                            AgentError::Provider(format!(
                                "invalid JSON in {} SSE frame ({e}): {preview}",
                                self.name
                            ))
                        })?;
                        acc.push_event_checked(&self.name, &val, tracked_cb.as_ref())?;
                        Ok(!acc.has_stream_degeneration())
                    })
                    .await;
                    match stream_outcome {
                        Ok(summary) if !summary.saw_data_frame => {
                            let trimmed = summary.non_sse_preview.trim();
                            if trimmed.starts_with('{')
                                && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                                && let Ok(parsed) = Self::parse_responses_body(&body)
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
                        }
                        Ok(summary) => acc.finish_checked(&self.name, summary.saw_done_marker),
                        Err(err) => Err(err),
                    }
                }
            };

            match final_res {
                Ok(done) => return Ok(finalize_response_with_request(done, request.max_tokens)),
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
    opencode_mode: bool,
    extra_headers: BTreeMap<String, String>,
}

#[derive(Default)]
pub struct AnthropicStreamAccumulator {
    text: String,
    saw_thinking: bool,
    blocks: BTreeMap<usize, (String, String, String)>,
    degenerated_slots: BTreeSet<usize>,
    uncached_input_tokens: u64,
    usage: TokenUsage,
    saw_finish: bool,
    stop_reason: Option<String>,
    stream_error: Option<String>,
}

impl AnthropicStreamAccumulator {
    fn sync_total_input_tokens(&mut self) {
        self.usage.input_tokens = self
            .uncached_input_tokens
            .saturating_add(self.usage.cached_input_tokens)
            .saturating_add(self.usage.cache_write_input_tokens);
    }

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
                if let Some(u) = val.pointer("/message/usage").filter(|v| v.is_object()) {
                    if let Some(i) = u.get("input_tokens").and_then(Value::as_u64) {
                        self.uncached_input_tokens = i;
                    }
                    if let Some(cr) = u.get("cache_read_input_tokens").and_then(Value::as_u64) {
                        self.usage.cached_input_tokens = cr;
                    }
                    if let Some(cw) = u.get("cache_creation_input_tokens").and_then(Value::as_u64) {
                        self.usage.cache_write_input_tokens = cw;
                    }
                    if let Some(o) = u.get("output_tokens").and_then(Value::as_u64) {
                        self.usage.output_tokens = o;
                    }
                    self.sync_total_input_tokens();
                }
            }
            Some("content_block_start") => {
                let idx = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                let cb_type = val.pointer("/content_block/type").and_then(Value::as_str);
                if matches!(cb_type, Some("thinking" | "redacted_thinking")) {
                    self.saw_thinking = true;
                    if let Some(cb) = on_delta {
                        cb("");
                    }
                } else if cb_type == Some("tool_use") {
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
                    if let Some(cb) = on_delta {
                        cb("");
                    }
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
                    Some("thinking_delta" | "signature_delta") => {
                        self.saw_thinking = true;
                        if let Some(cb) = on_delta {
                            cb("");
                        }
                    }
                    Some("input_json_delta") => {
                        if !self.degenerated_slots.contains(&idx)
                            && let Some(piece) =
                                val.pointer("/delta/partial_json").and_then(Value::as_str)
                            && let Some(entry) = self.blocks.get_mut(&idx)
                        {
                            entry.2.push_str(piece);
                            if has_degenerate_tool_arg_tail(&entry.2) {
                                self.degenerated_slots.insert(idx);
                                self.saw_finish = true;
                            }
                            if let Some(cb) = on_delta {
                                cb("");
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some("message_delta") => {
                if let Some(u) = val.get("usage").filter(|v| v.is_object()) {
                    if let Some(i) = u.get("input_tokens").and_then(Value::as_u64) {
                        self.uncached_input_tokens = i;
                    }
                    if let Some(cr) = u.get("cache_read_input_tokens").and_then(Value::as_u64) {
                        self.usage.cached_input_tokens = cr;
                    }
                    if let Some(cw) = u.get("cache_creation_input_tokens").and_then(Value::as_u64) {
                        self.usage.cache_write_input_tokens = cw;
                    }
                    if let Some(o) = u.get("output_tokens").and_then(Value::as_u64) {
                        self.usage.output_tokens = o;
                    }
                    self.sync_total_input_tokens();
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

    pub fn has_stream_degeneration(&self) -> bool {
        !self.degenerated_slots.is_empty()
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
        let degenerated = self.degenerated_slots;
        let tool_calls: Vec<ToolCall> = self
            .blocks
            .into_iter()
            .filter(|(_, (_, name, _))| !name.is_empty())
            .map(|(idx, (id, name, raw))| ToolCall {
                id,
                name,
                arguments: if degenerated.contains(&idx) {
                    degenerated_tool_arg_value(&raw)
                } else {
                    parse_tool_args_json_with_reason(&raw, stop_reason.as_deref())
                },
            })
            .collect();
        let reasoning_exhausted = compute_reasoning_exhausted(
            &self.text,
            &tool_calls,
            self.saw_thinking,
            stop_reason.as_deref(),
            self.usage.output_tokens,
            None,
        );
        LlmResponse {
            text: self.text,
            tool_calls,
            usage: self.usage,
            reasoning_exhausted,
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
        let opencode_mode = is_opencode_endpoint(&norm_url);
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
            opencode_mode,
            extra_headers: BTreeMap::new(),
        })
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn with_opencode_mode(mut self, enabled: bool) -> Self {
        self.opencode_mode = enabled;
        self
    }

    pub fn with_extra_headers(mut self, headers: BTreeMap<String, String>) -> Self {
        if has_opencode_header(&headers) {
            self.opencode_mode = true;
        }
        self.extra_headers = headers;
        self
    }

    fn decorate_request(&self, mut r: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if !self.api_key.is_empty() {
            r = r.header("x-api-key", &self.api_key);
            if self.opencode_mode {
                r = r.bearer_auth(&self.api_key);
            }
        }
        r = r.header("anthropic-version", "2023-06-01");
        apply_custom_and_opencode_headers(r, &self.extra_headers, self.opencode_mode)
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
        if let Some(last_msg) = msgs.last_mut()
            && let Some(content_arr) = last_msg.get_mut("content").and_then(Value::as_array_mut)
            && let Some(last_block) = content_arr.last_mut()
        {
            last_block["cache_control"] = json!({ "type": "ephemeral" });
        }
        let system_val = if request.system.is_empty() {
            json!("")
        } else {
            json!([{
                "type": "text",
                "text": request.system,
                "cache_control": { "type": "ephemeral" }
            }])
        };
        let mut payload = json!({
            "model": request.model,
            "max_tokens": request.max_tokens.unwrap_or(4096),
            "system": system_val,
            "messages": msgs,
        });
        if !request.tools.is_empty() {
            let mut tools_arr: Vec<Value> = request
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.parameters,
                    })
                })
                .collect();
            if let Some(last_tool) = tools_arr.last_mut() {
                last_tool["cache_control"] = json!({ "type": "ephemeral" });
            }
            payload["tools"] = Value::Array(tools_arr);
            if request.tool_choice == ToolChoicePolicy::None {
                payload["tool_choice"] = json!({ "type": "none" });
            }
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
        let mut saw_thinking = false;
        let stop_reason = val.get("stop_reason").and_then(Value::as_str);
        for b in blocks {
            match b.get("type").and_then(Value::as_str) {
                Some("thinking" | "redacted_thinking") => {
                    saw_thinking = true;
                }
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
        let uncached = val
            .pointer("/usage/input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache_read = val
            .pointer("/usage/cache_read_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let cache_write = val
            .pointer("/usage/cache_creation_input_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let usage = TokenUsage {
            input_tokens: uncached
                .saturating_add(cache_read)
                .saturating_add(cache_write),
            output_tokens: val
                .pointer("/usage/output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cached_input_tokens: cache_read,
            cache_write_input_tokens: cache_write,
        };
        let text = text_parts.join("\n");
        let reasoning_exhausted = compute_reasoning_exhausted(
            &text,
            &tool_calls,
            saw_thinking,
            stop_reason,
            usage.output_tokens,
            None,
        );
        Ok(LlmResponse {
            text,
            tool_calls,
            usage,
            reasoning_exhausted,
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
        let url = resolve_anthropic_messages_url(&self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let payload = Self::build_payload(&request);
        let (status, text) = send_and_read_text_with_retry(&self.name, || {
            self.decorate_request(self.client.post(&url).json(&payload))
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
        Self::parse_response(&body).map(|r| finalize_response_with_request(r, request.max_tokens))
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
        let url = resolve_anthropic_messages_url(&self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let mut payload = Self::build_payload(&request);
        payload["stream"] = json!(true);

        let emitted = Arc::new(AtomicBool::new(false));
        let tracked_cb = wrap_delta_tracker(on_delta.as_ref(), &emitted);

        for stream_attempt in 0..=3usize {
            emitted.store(false, Ordering::Relaxed);
            let resp = send_with_retry(&self.name, || {
                self.decorate_request(self.client.post(&url).json(&payload))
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
                acc.push_event_checked(&self.name, &val, tracked_cb.as_ref())?;
                Ok(!acc.has_stream_degeneration())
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
                Ok(done) => return Ok(finalize_response_with_request(done, request.max_tokens)),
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
    extra_headers: BTreeMap<String, String>,
}

#[derive(Default)]
pub struct GeminiStreamAccumulator {
    text: String,
    saw_thought: bool,
    finish_reason: Option<String>,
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
        if let Some(c) = val
            .pointer("/usageMetadata/cachedContentTokenCount")
            .and_then(Value::as_u64)
        {
            self.usage.cached_input_tokens = c;
        }
        let candidates_tok = val
            .pointer("/usageMetadata/candidatesTokenCount")
            .and_then(Value::as_u64);
        let thoughts_tok = val
            .pointer("/usageMetadata/thoughtsTokenCount")
            .and_then(Value::as_u64);
        if thoughts_tok.unwrap_or(0) > 0 {
            self.saw_thought = true;
        }
        if candidates_tok.is_some() || thoughts_tok.is_some() {
            self.usage.output_tokens = candidates_tok
                .unwrap_or(0)
                .saturating_add(thoughts_tok.unwrap_or(0));
        }
        if let Some(fr) = val
            .pointer("/candidates/0/finishReason")
            .filter(|v| !v.is_null())
        {
            self.saw_finish = true;
            if let Some(s) = fr.as_str().filter(|s| !s.is_empty()) {
                self.finish_reason = Some(s.to_string());
            }
        }
        if let Some(parts) = val
            .pointer("/candidates/0/content/parts")
            .and_then(Value::as_array)
        {
            let mut non_text_progress = false;
            for part in parts {
                let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
                if is_thought {
                    self.saw_thought = true;
                    non_text_progress = true;
                }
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
                    non_text_progress = true;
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
            if non_text_progress && let Some(cb) = on_delta {
                cb("");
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
        let reasoning_exhausted = compute_reasoning_exhausted(
            &self.text,
            &self.tool_calls,
            self.saw_thought,
            self.finish_reason.as_deref(),
            self.usage.output_tokens,
            None,
        );
        LlmResponse {
            text: self.text,
            tool_calls: self.tool_calls,
            usage: self.usage,
            reasoning_exhausted,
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
            extra_headers: BTreeMap::new(),
        })
    }

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn with_extra_headers(mut self, headers: BTreeMap<String, String>) -> Self {
        self.extra_headers = headers;
        self
    }

    fn decorate_request(&self, mut r: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if !self.api_key.is_empty() {
            r = r.header("x-goog-api-key", &self.api_key);
        }
        let opencode =
            is_opencode_endpoint(&self.base_url) || has_opencode_header(&self.extra_headers);
        apply_custom_and_opencode_headers(r, &self.extra_headers, opencode)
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
            if request.tool_choice == ToolChoicePolicy::None {
                payload["toolConfig"] = json!({
                    "functionCallingConfig": { "mode": "NONE" }
                });
            }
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
        let finish_reason = val
            .pointer("/candidates/0/finishReason")
            .and_then(Value::as_str);
        let mut saw_thought = val
            .pointer("/usageMetadata/thoughtsTokenCount")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0;
        for (idx, part) in parts.iter().enumerate() {
            let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
            if is_thought {
                saw_thought = true;
            }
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
            cached_input_tokens: val
                .pointer("/usageMetadata/cachedContentTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            cache_write_input_tokens: 0,
        };
        let text = text_parts.join("\n");
        let reasoning_exhausted = compute_reasoning_exhausted(
            &text,
            &tool_calls,
            saw_thought,
            finish_reason,
            usage.output_tokens,
            None,
        );
        Ok(LlmResponse {
            text,
            tool_calls,
            usage,
            reasoning_exhausted,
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
        let url = if self.base_url.contains(":generateContent") {
            self.base_url.clone()
        } else {
            format!("{}/models/{}:generateContent", self.base_url, request.model)
        };
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let payload = Self::build_payload(&request);
        let (status, text) = send_and_read_text_with_retry(&self.name, || {
            self.decorate_request(self.client.post(&url).json(&payload))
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
        Self::parse_response(&body).map(|r| finalize_response_with_request(r, request.max_tokens))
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
        let url = if self.base_url.contains(":streamGenerateContent") {
            self.base_url.clone()
        } else {
            format!(
                "{}/models/{}:streamGenerateContent?alt=sse",
                self.base_url, request.model
            )
        };
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let payload = Self::build_payload(&request);

        let emitted = Arc::new(AtomicBool::new(false));
        let tracked_cb = wrap_delta_tracker(on_delta.as_ref(), &emitted);

        for stream_attempt in 0..=3usize {
            emitted.store(false, Ordering::Relaxed);
            let resp = send_with_retry(&self.name, || {
                self.decorate_request(self.client.post(&url).json(&payload))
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
                acc.push_chunk_checked(&self.name, &val, tracked_cb.as_ref())?;
                Ok(true)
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
                Ok(done) => return Ok(finalize_response_with_request(done, request.max_tokens)),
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
        || leaf.starts_with("gpt-5.")
}

/// True for interleaved reasoning models (OpenCode Zen `interleaved.field = "reasoning_content"`,
/// `deepseek-reasoner`, `kimi-*`, `glm-5*`, `glm-4.7*`, `minimax-*`, `qwq*`) that expect
/// `reasoning_content` on historical assistant `tool_calls` turns (`#96`).
pub fn requires_interleaved_reasoning_content(model: &str, opencode_mode: bool) -> bool {
    let leaf = model
        .rsplit('/')
        .next()
        .unwrap_or(model)
        .trim()
        .to_ascii_lowercase();
    if opencode_mode
        && (leaf.starts_with("glm-")
            || leaf.starts_with("kimi-")
            || leaf.starts_with("minimax-")
            || leaf.starts_with("deepseek-")
            || leaf.starts_with("qwen")
            || leaf == "big-pickle")
    {
        return true;
    }
    leaf.contains("reasoner")
        || leaf.starts_with("deepseek-r1")
        || leaf.starts_with("kimi-k2")
        || leaf.starts_with("qwq")
}

type LruCallStore = std::sync::Mutex<(
    std::collections::VecDeque<String>,
    std::collections::HashMap<String, String>,
)>;

fn openai_reasoning_store() -> &'static LruCallStore {
    static RC_STORE: std::sync::OnceLock<LruCallStore> = std::sync::OnceLock::new();
    RC_STORE.get_or_init(|| {
        std::sync::Mutex::new((
            std::collections::VecDeque::new(),
            std::collections::HashMap::new(),
        ))
    })
}

pub(crate) fn record_openai_reasoning_content(call_id: &str, reasoning: &str) {
    if call_id.is_empty() || reasoning.is_empty() {
        return;
    }
    let mut guard = openai_reasoning_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !guard.1.contains_key(call_id) {
        if guard.0.len() >= 2048
            && let Some(oldest) = guard.0.pop_front()
        {
            guard.1.remove(&oldest);
        }
        guard.0.push_back(call_id.to_string());
    }
    guard.1.insert(call_id.to_string(), reasoning.to_string());
}

pub(crate) fn lookup_openai_reasoning_content(call_id: &str) -> Option<String> {
    openai_reasoning_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .1
        .get(call_id)
        .cloned()
}

fn gemini_sig_store() -> &'static LruCallStore {
    static SIGS: std::sync::OnceLock<LruCallStore> = std::sync::OnceLock::new();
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
