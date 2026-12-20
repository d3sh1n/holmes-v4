//! Native multi-model LLM provider abstraction supporting OpenAI /
//! OpenAI-compatible endpoints (GLM, DeepSeek, Qwen, Grok, Ollama, vLLM),
//! Anthropic Messages API, and Google Gemini API — with real SSE streaming
//! and exponential-backoff retries on transient 429 / 5xx errors.

mod anthropic;
mod gemini;
mod openai_compat;
mod streaming_retry;
pub mod system1;

pub use anthropic::{AnthropicProvider, AnthropicStreamAccumulator};
pub use gemini::{GeminiProvider, GeminiStreamAccumulator};
pub use openai_compat::{
    OpenAiCompatibleProvider, OpenAiStreamAccumulator, OpenAiWireProtocol,
    ResponsesStreamAccumulator, is_openai_reasoning_model, is_opencode_endpoint,
    requires_interleaved_reasoning_content, resolve_openai_wire_route,
    supports_openai_prompt_cache_key,
};
pub(crate) use streaming_retry::is_context_length_error;
#[cfg(test)]
pub(crate) use streaming_retry::{
    AttemptOutputSnapshot, MAX_MID_STREAM_RETRY_EMITTED_CHARS, format_stream_error_json,
    parse_tool_args_json_with_reason, should_retry_mid_stream_disconnect,
    should_retry_stream_error,
};
pub use system1::{
    AmbiguousEnvelopeClass, AmbiguousEnvelopeEvaluation, CalibrationTier, ChatHoldEvaluation,
    ChoiceOption, DecisionProgram, HolmesSystem1Engine, OperatorChatHoldIntent, System1CacheKey,
    System1Confidence, System1HealthState, System1StatusSnapshot, TrustDomain,
    WireAnomalyTriageResult, WireDistillInput, compute_wire_skeleton_blake3,
};

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;

use self::openai_compat::has_opencode_header;
use crate::Result;

const DEFAULT_LLM_CONCURRENCY: usize = 4;
const CODING_PLAN_DEFAULT_LLM_CONCURRENCY: usize = 2;

/// Path-sensitive detector for rate-capped Coding Plan endpoints (`S4.2` / `M7`):
/// matches `/api/coding/` paths and BigModel / Z.ai `/api/anthropic` Coding Plan endpoints,
/// while leaving standard pay-per-token paths (e.g. `open.bigmodel.cn/api/paas/v4`) at `4`.
pub fn is_coding_plan_endpoint(base_url: &str) -> bool {
    let lc = base_url.trim().to_ascii_lowercase();
    lc.contains("/api/coding/")
        || lc.contains("open.bigmodel.cn/api/anthropic")
        || lc.contains("api.z.ai/api/anthropic")
}

/// Resolve regular-lane LLM concurrency (`ProviderConfig.max_concurrency` > `HOLMES_LLM_CONCURRENCY`
/// > Coding Plan path-adaptive default `2` vs standard `4`).
pub fn resolve_provider_concurrency(base_url: &str, configured_max: Option<usize>) -> usize {
    if let Some(cfg_n) = configured_max.filter(|&n| n >= 1) {
        return cfg_n.clamp(1, 64);
    }
    if let Some(env_n) = std::env::var("HOLMES_LLM_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
    {
        return env_n.clamp(1, 64);
    }
    if is_coding_plan_endpoint(base_url) {
        CODING_PLAN_DEFAULT_LLM_CONCURRENCY
    } else {
        DEFAULT_LLM_CONCURRENCY
    }
}

/// Process-wide per-(endpoint, api_key, limit) concurrency limiter so Lead + Strategist + Swarm Workers
/// sharing one provider key queue smoothly in-memory instead of stampeding into `HTTP 429`.
fn shared_provider_semaphore(base_url: &str, api_key: &str) -> Arc<Semaphore> {
    shared_provider_semaphore_with_limit(base_url, api_key, None)
}

fn shared_provider_semaphore_with_limit(
    base_url: &str,
    api_key: &str,
    configured_max: Option<usize>,
) -> Arc<Semaphore> {
    static SEMAPHORES: OnceLock<Mutex<HashMap<String, Arc<Semaphore>>>> = OnceLock::new();
    let limit = resolve_provider_concurrency(base_url, configured_max);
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

/// Explicitly clear `VIP_LLM_CALL` task-local inheritance so background/System-1 micro-calls
/// invoked from a foreground Lead turn NEVER steal the 1-permit `VIP_SEMAPHORES` lane (`C3`).
pub async fn without_vip_llm_priority<F: std::future::Future>(fut: F) -> F::Output {
    VIP_LLM_CALL.scope(false, fut).await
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

/// Dedicated 1-permit System-1 micro-decision semaphore isolated from BOTH the interactive
/// `VIP_SEMAPHORES` lane (preserving `C3` non-VIP isolation) AND the long-running Worker
/// `SEMAPHORES` queue (preventing 80s coding-plan Worker turns from starving 1-token System-1
/// probes while strictly capping System-1 to 1 concurrent call per API key).
fn shared_system1_provider_semaphore(base_url: &str, api_key: &str) -> Arc<Semaphore> {
    static SYS1_SEMAPHORES: OnceLock<Mutex<HashMap<String, Arc<Semaphore>>>> = OnceLock::new();
    let key = format!("sys1|{}|{}", base_url.trim_end_matches('/'), api_key);
    let map = SYS1_SEMAPHORES.get_or_init(|| Mutex::new(HashMap::new()));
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
    /// Optional per-provider regular-lane concurrency override (`S4.2`; takes precedence over
    /// `HOLMES_LLM_CONCURRENCY` and path-adaptive defaults).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<usize>,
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
            max_concurrency: None,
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

#[derive(Clone, Debug)]
pub struct System1RawRequest {
    pub model: String,
    pub system: String,
    pub prompt: String,
    pub max_tokens: u32,
    pub timeout_ms: u64,
    /// Request top-logprobs when supported by the wire protocol (NEVER sends `logit_bias`!).
    pub want_logprobs: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct System1TokenLogprob {
    pub token: String,
    pub top_logprobs: Vec<(String, f64)>,
}

#[derive(Clone, Debug, Default)]
pub struct System1RawResponse {
    pub text: String,
    /// `Some(positions)` when the gateway returned real token logprobs; `None` on non-logprobs gateways.
    pub token_logprobs: Option<Vec<System1TokenLogprob>>,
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

    fn supports_system1_decider(&self) -> bool {
        false
    }

    /// Regular non-VIP provider concurrency semaphore (acquired with a bounded `150ms` timeout by `HolmesSystem1Engine`).
    /// Implementations of `complete_system1` MUST NOT re-acquire `self.semaphore` internally so `HolmesSystem1Engine`
    /// can hold a single acquired permit across Tier-B dual-permutation probes without self-deadlock on `concurrency=1`.
    fn provider_regular_semaphore(&self) -> Option<Arc<Semaphore>> {
        None
    }

    /// Semaphore acquired by `HolmesSystem1Engine` before dispatching `complete_system1`.
    /// Real providers return a dedicated 1-permit System-1 semaphore (isolated from both VIP and
    /// long-running Worker turns); mock/test providers default to `provider_regular_semaphore()`.
    fn provider_system1_semaphore(&self) -> Option<Arc<Semaphore>> {
        self.provider_regular_semaphore()
    }

    async fn complete_system1(&self, _request: System1RawRequest) -> Result<System1RawResponse> {
        Err(crate::AgentError::Provider(
            "System-1 raw completion not supported by this provider".into(),
        ))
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
            .with_max_concurrency(cfg.max_concurrency)
            .with_max_output_tokens(cfg.max_output_tokens)
            .with_opencode_mode(opencode_auto)
            .with_extra_headers(cfg.headers.clone()),
        )),
        ProviderKind::Anthropic => Ok(Arc::new(
            AnthropicProvider::new(cfg.name.clone(), cfg.base_url.clone(), cfg.api_key.clone())?
                .with_max_concurrency(cfg.max_concurrency)
                .with_max_output_tokens(cfg.max_output_tokens)
                .with_opencode_mode(opencode_auto)
                .with_extra_headers(cfg.headers.clone()),
        )),
        ProviderKind::Gemini => Ok(Arc::new(
            GeminiProvider::new(cfg.name.clone(), cfg.base_url.clone(), cfg.api_key.clone())?
                .with_max_concurrency(cfg.max_concurrency)
                .with_max_output_tokens(cfg.max_output_tokens)
                .with_extra_headers(cfg.headers.clone()),
        )),
    }
}

type LruCallStore = std::sync::Mutex<(
    std::collections::VecDeque<String>,
    std::collections::HashMap<String, String>,
)>;
