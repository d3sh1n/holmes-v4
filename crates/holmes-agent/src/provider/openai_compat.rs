use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::anthropic::{AnthropicProvider, AnthropicStreamAccumulator};
use super::streaming_retry::{
    AttemptOutputSnapshot, MAX_RETRY_DELAY_SECS, apply_custom_and_opencode_headers,
    compute_reasoning_exhausted, degenerated_tool_arg_value, effective_max_tokens,
    estimate_chat_request_input_tokens_conservative, fallback_max_tokens_on_400,
    finalize_response_with_request, format_stream_error_json, has_degenerate_tool_arg_tail,
    is_retryable_stream_error_message, join_url_suffix, parse_tool_args_json_with_reason,
    read_sse_data_stream, send_and_read_text_with_retry_permitted, send_with_retry_permitted,
    should_retry_mid_stream_disconnect, should_retry_stream_error, sleep_without_permit,
    split_url_path_and_query, wrap_delta_tracker,
};
use super::{
    ChatRequest, DeltaCallback, LlmMessage, LlmProvider, LlmResponse, LruCallStore,
    System1RawRequest, System1RawResponse, System1TokenLogprob, TokenUsage, ToolCall,
    ToolChoicePolicy, active_llm_session_id, select_provider_semaphore, shared_provider_semaphore,
    shared_provider_semaphore_with_limit, shared_system1_provider_semaphore,
    shared_vip_provider_semaphore,
};
use crate::trace::estimate_tokens_conservative;
use crate::{AgentError, Result};

pub fn is_opencode_endpoint(base_url: &str) -> bool {
    let lc = base_url.trim().to_ascii_lowercase();
    lc.contains("opencode.ai") || lc.contains("opencode.")
}

pub(super) fn has_opencode_header(headers: &BTreeMap<String, String>) -> bool {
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
    system1_semaphore: Arc<Semaphore>,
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

    pub(crate) fn output_snapshot(&self, emitted_flag: bool) -> AttemptOutputSnapshot {
        let reasoning_chars = self.reasoning.chars().count();
        let text_chars = self.text.chars().count();
        let tool_chars: usize = self
            .tool_calls
            .values()
            .map(|(_, n, a)| n.chars().count() + a.chars().count())
            .sum();
        let emitted_chars = reasoning_chars + text_chars + tool_chars;
        let est_out = estimate_tokens_conservative(&self.reasoning)
            .saturating_add(estimate_tokens_conservative(&self.text))
            .saturating_add(
                self.tool_calls
                    .values()
                    .map(|(_, n, a)| {
                        estimate_tokens_conservative(n)
                            .saturating_add(estimate_tokens_conservative(a))
                    })
                    .sum::<u64>(),
            )
            .max(self.usage.output_tokens);
        let saw_reasoning = self.saw_reasoning_tokens || !self.reasoning.is_empty();
        let has_tools = self
            .tool_calls
            .values()
            .any(|(_, n, a)| !n.is_empty() || !a.is_empty());
        AttemptOutputSnapshot {
            had_any_progress: emitted_flag || emitted_chars > 0 || saw_reasoning || has_tools,
            reasoning_only: saw_reasoning && self.text.is_empty() && !has_tools,
            degenerated: self.has_stream_degeneration(),
            emitted_chars,
            est_output_tokens: est_out,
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
    reasoning: String,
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
            if let Some(piece) = val.get("delta").and_then(Value::as_str)
                && !piece.is_empty()
                && self.reasoning.len() < 131_072
            {
                self.reasoning.push_str(piece);
            }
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

    pub(crate) fn output_snapshot(&self, emitted_flag: bool) -> AttemptOutputSnapshot {
        let reasoning_chars = self.reasoning.chars().count();
        let text_chars = self.text.chars().count();
        let tool_chars: usize = self
            .calls
            .values()
            .map(|(_, n, a)| n.chars().count() + a.chars().count())
            .sum();
        let emitted_chars = reasoning_chars + text_chars + tool_chars;
        let est_out = estimate_tokens_conservative(&self.reasoning)
            .saturating_add(estimate_tokens_conservative(&self.text))
            .saturating_add(
                self.calls
                    .values()
                    .map(|(_, n, a)| {
                        estimate_tokens_conservative(n)
                            .saturating_add(estimate_tokens_conservative(a))
                    })
                    .sum::<u64>(),
            )
            .max(self.usage.output_tokens);
        let saw_reasoning = self.saw_reasoning || !self.reasoning.is_empty();
        let has_tools = self
            .calls
            .values()
            .any(|(_, n, a)| !n.is_empty() || !a.is_empty());
        AttemptOutputSnapshot {
            had_any_progress: emitted_flag || emitted_chars > 0 || saw_reasoning || has_tools,
            reasoning_only: saw_reasoning && self.text.is_empty() && !has_tools,
            degenerated: self.has_stream_degeneration(),
            emitted_chars,
            est_output_tokens: est_out,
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

/// Remember `(base_url, model)` pairs whose System-1 micro-calls returned `reasoning_exhausted`
/// (always-thinking models that consume `max_tokens <= 16` entirely in `reasoning_content`),
/// so subsequent System-1 calls allocate a compact `256`-token thinking headroom directly
/// without wasting a round-trip (`RSI Cycle #4`).
const SYSTEM1_ALWAYS_THINKING_MAX_TOKENS: u32 = 256;

fn system1_always_thinking_cache() -> &'static Mutex<HashSet<String>> {
    static CACHE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashSet::new()))
}

fn system1_model_cache_key(base_url: &str, model: &str) -> String {
    format!(
        "{}|{}",
        base_url.trim_end_matches('/').to_ascii_lowercase(),
        model.trim().to_ascii_lowercase()
    )
}

fn is_latched_always_thinking_system1(base_url: &str, model: &str) -> bool {
    system1_always_thinking_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&system1_model_cache_key(base_url, model))
}

fn latch_always_thinking_system1(base_url: &str, model: &str) {
    system1_always_thinking_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(system1_model_cache_key(base_url, model));
}

fn apply_always_thinking_system1_budget(payload: &mut Value, proto: OpenAiWireProtocol) {
    let Some(obj) = payload.as_object_mut() else {
        return;
    };
    match proto {
        OpenAiWireProtocol::ChatCompletions => {
            if obj.contains_key("max_completion_tokens") {
                obj.insert(
                    "max_completion_tokens".into(),
                    json!(SYSTEM1_ALWAYS_THINKING_MAX_TOKENS),
                );
            } else {
                obj.insert(
                    "max_tokens".into(),
                    json!(SYSTEM1_ALWAYS_THINKING_MAX_TOKENS),
                );
            }
            obj.remove("logprobs");
            obj.remove("top_logprobs");
        }
        OpenAiWireProtocol::Responses => {
            obj.insert(
                "max_output_tokens".into(),
                json!(SYSTEM1_ALWAYS_THINKING_MAX_TOKENS),
            );
        }
        OpenAiWireProtocol::AnthropicMessages => {
            obj.insert(
                "max_tokens".into(),
                json!(SYSTEM1_ALWAYS_THINKING_MAX_TOKENS),
            );
        }
    }
}

impl OpenAiCompatibleProvider {
    pub fn new(name: String, base_url: String, api_key: String) -> Result<Self> {
        let norm_url = base_url.trim_end_matches('/').to_string();
        let client = super::streaming_retry::build_llm_http_client(&norm_url)?;
        let opencode_mode = is_opencode_endpoint(&norm_url);
        let semaphore = shared_provider_semaphore(&norm_url, &api_key);
        let vip_semaphore = shared_vip_provider_semaphore(&norm_url, &api_key);
        let system1_semaphore = shared_system1_provider_semaphore(&norm_url, &api_key);
        Ok(Self {
            name,
            base_url: norm_url,
            api_key,
            client,
            semaphore,
            vip_semaphore,
            system1_semaphore,
            max_output_tokens: None,
            opencode_mode,
            extra_headers: BTreeMap::new(),
        })
    }

    pub fn with_max_concurrency(mut self, max_concurrency: Option<usize>) -> Self {
        self.semaphore =
            shared_provider_semaphore_with_limit(&self.base_url, &self.api_key, max_concurrency);
        self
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

    pub fn build_system1_chat_payload(req: &System1RawRequest) -> Value {
        let max_tok = req.max_tokens.clamp(1, 16);
        let reasoning_model = is_openai_reasoning_model(&req.model);
        let mut payload = json!({
            "model": req.model,
            "messages": [
                { "role": "system", "content": req.system },
                { "role": "user", "content": req.prompt }
            ],
            "stream": false,
        });
        if reasoning_model {
            payload["max_completion_tokens"] = json!(max_tok);
        } else {
            payload["temperature"] = json!(0.0);
            payload["max_tokens"] = json!(max_tok);
        }
        let model_lc = req.model.to_ascii_lowercase();
        if model_lc.contains("glm") || model_lc.contains("qwen") || model_lc.contains("deepseek") {
            payload["thinking"] = json!({ "type": "disabled" });
        }
        if req.want_logprobs && !reasoning_model {
            payload["logprobs"] = json!(true);
            payload["top_logprobs"] = json!(8);
        }
        payload
    }

    pub fn build_system1_payload_for_protocol(
        &self,
        req: &System1RawRequest,
        proto: OpenAiWireProtocol,
    ) -> Value {
        match proto {
            OpenAiWireProtocol::ChatCompletions => Self::build_system1_chat_payload(req),
            OpenAiWireProtocol::AnthropicMessages => AnthropicProvider::build_system1_payload(req),
            OpenAiWireProtocol::Responses => {
                let max_tok = req.max_tokens.clamp(1, 16);
                let mut payload = json!({
                    "model": req.model,
                    "input": [{
                        "type": "message",
                        "role": "user",
                        "content": req.prompt,
                    }],
                    "max_output_tokens": max_tok,
                });
                if !req.system.is_empty() {
                    payload["instructions"] = Value::String(req.system.clone());
                }
                if !is_openai_reasoning_model(&req.model) {
                    payload["temperature"] = json!(0.0);
                }
                payload
            }
        }
    }

    pub fn parse_system1_chat_logprobs(val: &Value) -> Option<Vec<System1TokenLogprob>> {
        let content = val
            .pointer("/choices/0/logprobs/content")
            .and_then(Value::as_array)?;
        if content.is_empty() {
            return None;
        }
        let mut positions = Vec::with_capacity(content.len());
        for item in content {
            let token = item
                .get("token")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let top_arr = item.get("top_logprobs").and_then(Value::as_array)?;
            let mut top_logprobs = Vec::with_capacity(top_arr.len());
            for cand in top_arr {
                if let (Some(tok), Some(lp)) = (
                    cand.get("token").and_then(Value::as_str),
                    cand.get("logprob").and_then(Value::as_f64),
                ) {
                    top_logprobs.push((tok.to_string(), lp));
                }
            }
            if top_logprobs.is_empty() {
                return None;
            }
            positions.push(System1TokenLogprob {
                token,
                top_logprobs,
            });
        }
        Some(positions)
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

    fn supports_system1_decider(&self) -> bool {
        true
    }

    fn provider_regular_semaphore(&self) -> Option<Arc<Semaphore>> {
        Some(Arc::clone(&self.semaphore))
    }

    fn provider_system1_semaphore(&self) -> Option<Arc<Semaphore>> {
        Some(Arc::clone(&self.system1_semaphore))
    }

    async fn complete_system1(&self, req: System1RawRequest) -> Result<System1RawResponse> {
        let (url, proto) =
            resolve_openai_wire_route(&self.base_url, &req.model, self.opencode_mode);
        let mut payload = self.build_system1_payload_for_protocol(&req, proto);
        let mut thinking_budget_applied =
            is_latched_always_thinking_system1(&self.base_url, &req.model);
        if thinking_budget_applied {
            apply_always_thinking_system1_budget(&mut payload, proto);
        }
        let deadline = std::time::Instant::now() + Duration::from_millis(req.timeout_ms.max(100));
        let mut stripped_logprobs = false;
        let mut stripped_thinking = false;

        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(AgentError::Provider(format!(
                    "{} System-1 call timed out after {}ms",
                    self.name,
                    req.timeout_ms.max(100)
                )));
            }
            let (status, text) = tokio::time::timeout(remaining, async {
                let builder = self.client.post(&url).json(&payload);
                let resp = self.decorate_request(builder, proto).send().await?;
                let status = resp.status();
                let text = resp.text().await?;
                Ok::<(reqwest::StatusCode, String), reqwest::Error>((status, text))
            })
            .await
            .map_err(|_| {
                AgentError::Provider(format!(
                    "{} System-1 call timed out after {}ms",
                    self.name,
                    req.timeout_ms.max(100)
                ))
            })??;

            if !status.is_success() {
                if status == reqwest::StatusCode::BAD_REQUEST
                    && proto == OpenAiWireProtocol::ChatCompletions
                    && deadline.saturating_duration_since(std::time::Instant::now())
                        >= Duration::from_millis(80)
                    && let Some(obj) = payload.as_object_mut()
                {
                    let lc = text.to_ascii_lowercase();
                    let mut changed = false;
                    // Strip `logprobs` first without unnecessarily stripping `thinking: disabled`
                    // on non-English generic 400 errors; only strip `thinking` when explicitly
                    // named OR when `logprobs` is no longer present.
                    if !stripped_logprobs
                        && obj.contains_key("logprobs")
                        && (lc.contains("logprob") || !lc.contains("thinking"))
                    {
                        changed |= obj.remove("logprobs").is_some();
                        changed |= obj.remove("top_logprobs").is_some();
                        stripped_logprobs = true;
                    } else if !stripped_thinking
                        && obj.contains_key("thinking")
                        && (lc.contains("thinking") || !obj.contains_key("logprobs"))
                    {
                        changed |= obj.remove("thinking").is_some();
                        stripped_thinking = true;
                    }
                    if changed {
                        continue;
                    }
                }
                let preview: String = text.chars().take(400).collect();
                return Err(AgentError::Provider(format!(
                    "{} System-1 returned HTTP {status}: {preview}",
                    self.name
                )));
            }

            let body: Value = serde_json::from_str(&text).map_err(|e| {
                let preview: String = text.chars().take(240).collect();
                AgentError::Provider(format!(
                    "invalid System-1 JSON from {} ({status}): {e} | body={preview}",
                    self.name
                ))
            })?;
            let parsed = Self::parse_body_for_protocol(&body, proto)?;
            if parsed.reasoning_exhausted
                && !thinking_budget_applied
                && deadline.saturating_duration_since(std::time::Instant::now())
                    >= Duration::from_millis(150)
            {
                latch_always_thinking_system1(&self.base_url, &req.model);
                apply_always_thinking_system1_budget(&mut payload, proto);
                thinking_budget_applied = true;
                continue;
            }
            let token_logprobs = if proto == OpenAiWireProtocol::ChatCompletions {
                Self::parse_system1_chat_logprobs(&body)
            } else {
                None
            };
            return Ok(System1RawResponse {
                text: parsed.text,
                token_logprobs,
                usage: parsed.usage,
            });
        }
    }

    async fn complete(&self, mut request: ChatRequest) -> Result<LlmResponse> {
        let sem = select_provider_semaphore(&self.semaphore, &self.vip_semaphore);
        let (url, proto) =
            resolve_openai_wire_route(&self.base_url, &request.model, self.opencode_mode);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let mut strip_cache_key = false;
        loop {
            let mut payload = self.build_payload_for_protocol(&request, proto);
            if strip_cache_key && let Some(m) = payload.as_object_mut() {
                m.remove("prompt_cache_key");
            }
            let (status, text) = send_and_read_text_with_retry_permitted(sem, &self.name, || {
                let r = self
                    .client
                    .post(&url)
                    .timeout(Duration::from_secs(180))
                    .json(&payload);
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
        let sem = select_provider_semaphore(&self.semaphore, &self.vip_semaphore);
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
        let mut pre_delta_retries = 0usize;
        let mut mid_stream_retries = 0usize;
        loop {
            emitted.store(false, Ordering::Relaxed);
            let (resp, attempt_permit) = send_with_retry_permitted(sem, &self.name, || {
                let r = self.client.post(&url).json(&payload);
                self.decorate_request(r, proto)
            })
            .await?;
            let status = resp.status();
            if !status.is_success() {
                let text = tokio::time::timeout(Duration::from_secs(30), resp.text())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();
                drop(attempt_permit);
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
                let body_res =
                    tokio::time::timeout(Duration::from_secs(30), resp.json::<Value>()).await;
                drop(attempt_permit);
                let body = body_res.map_err(|_| {
                    AgentError::Provider(format!(
                        "{} non-SSE JSON fallback body read timed out after 30s",
                        self.name
                    ))
                })??;
                let parsed = Self::parse_body_for_protocol(&body, proto)?;
                if let Some(cb) = &tracked_cb
                    && !parsed.text.is_empty()
                {
                    cb(&parsed.text);
                }
                return Ok(finalize_response_with_request(parsed, request.max_tokens));
            }

            let (final_res, snap) = match proto {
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
                    let snap = acc.output_snapshot(emitted.load(Ordering::Relaxed));
                    let res = match stream_outcome {
                        Ok(summary) if !summary.saw_data_frame => {
                            let trimmed = summary.non_sse_preview.trim();
                            if trimmed.starts_with('{')
                                && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                                && let Ok(parsed) = Self::parse_response(&body)
                            {
                                drop(attempt_permit);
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
                    };
                    (res, snap)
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
                    let snap = acc.output_snapshot(emitted.load(Ordering::Relaxed));
                    let res = match stream_outcome {
                        Ok(summary) if !summary.saw_data_frame => {
                            let trimmed = summary.non_sse_preview.trim();
                            if trimmed.starts_with('{')
                                && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                                && let Ok(parsed) = AnthropicProvider::parse_response(&body)
                            {
                                drop(attempt_permit);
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
                    };
                    (res, snap)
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
                    let snap = acc.output_snapshot(emitted.load(Ordering::Relaxed));
                    let res = match stream_outcome {
                        Ok(summary) if !summary.saw_data_frame => {
                            let trimmed = summary.non_sse_preview.trim();
                            if trimmed.starts_with('{')
                                && let Ok(body) = serde_json::from_str::<Value>(trimmed)
                                && let Ok(parsed) = Self::parse_responses_body(&body)
                            {
                                drop(attempt_permit);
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
                    };
                    (res, snap)
                }
            };
            drop(attempt_permit);

            match final_res {
                Ok(done) => return Ok(finalize_response_with_request(done, request.max_tokens)),
                Err(err)
                    if !emitted.load(Ordering::Relaxed)
                        && !snap.had_any_progress
                        && should_retry_stream_error(&err.to_string(), pre_delta_retries) =>
                {
                    let msg = err.to_string();
                    let delay_secs = if is_retryable_stream_error_message(&msg) {
                        (2u64 << pre_delta_retries).min(MAX_RETRY_DELAY_SECS)
                    } else {
                        1u64 << pre_delta_retries
                    };
                    tracing::warn!(
                        provider = %self.name,
                        attempt = pre_delta_retries + 1,
                        delay_secs = delay_secs,
                        error = %err,
                        "SSE stream failed before any delta; released permit and retrying"
                    );
                    sleep_without_permit(Duration::from_secs(delay_secs)).await;
                    pre_delta_retries += 1;
                }
                Err(err)
                    if crate::loop_engine::is_headless_retryable_stream()
                        && should_retry_mid_stream_disconnect(&err, &snap, mid_stream_retries) =>
                {
                    let est_in = estimate_chat_request_input_tokens_conservative(&request);
                    crate::loop_engine::notify_aborted_stream_retry(
                        est_in,
                        snap.est_output_tokens.max(1),
                    );
                    let delay_secs = (1u64 << mid_stream_retries).min(MAX_RETRY_DELAY_SECS);
                    tracing::warn!(
                        provider = %self.name,
                        mid_retry = mid_stream_retries + 1,
                        reasoning_only = snap.reasoning_only,
                        emitted_chars = snap.emitted_chars,
                        delay_secs = delay_secs,
                        error = %err,
                        "headless SSE stream disconnected mid-stream; released permit and retrying"
                    );
                    sleep_without_permit(Duration::from_secs(delay_secs)).await;
                    mid_stream_retries += 1;
                }
                Err(err) => return Err(err),
            }
        }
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
