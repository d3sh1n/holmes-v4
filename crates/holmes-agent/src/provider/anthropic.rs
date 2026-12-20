use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::openai_compat::{has_opencode_header, is_opencode_endpoint};
use super::streaming_retry::{
    AttemptOutputSnapshot, MAX_RETRY_DELAY_SECS, apply_custom_and_opencode_headers,
    compute_reasoning_exhausted, degenerated_tool_arg_value, effective_max_tokens,
    estimate_chat_request_input_tokens_conservative, finalize_response_with_request,
    has_degenerate_tool_arg_tail, is_retryable_stream_error_message, join_url_suffix,
    parse_tool_args_json_with_reason, read_sse_data_stream,
    send_and_read_text_with_retry_permitted, send_with_retry_permitted,
    should_retry_mid_stream_disconnect, should_retry_stream_error, sleep_without_permit,
    split_url_path_and_query, wrap_delta_tracker,
};
use super::{
    ChatRequest, DeltaCallback, LlmMessage, LlmProvider, LlmResponse, System1RawRequest,
    System1RawResponse, TokenUsage, ToolCall, ToolChoicePolicy, select_provider_semaphore,
    shared_provider_semaphore, shared_provider_semaphore_with_limit,
    shared_system1_provider_semaphore, shared_vip_provider_semaphore,
};
use crate::trace::estimate_tokens_conservative;
use crate::{AgentError, Result};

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
    system1_semaphore: Arc<Semaphore>,
    max_output_tokens: Option<u32>,
    opencode_mode: bool,
    extra_headers: BTreeMap<String, String>,
}

#[derive(Default)]
pub struct AnthropicStreamAccumulator {
    text: String,
    thinking_text: String,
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
                        if let Some(th) = val.pointer("/delta/thinking").and_then(Value::as_str)
                            && !th.is_empty()
                            && self.thinking_text.len() < 131_072
                        {
                            self.thinking_text.push_str(th);
                        }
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

    pub(crate) fn output_snapshot(&self, emitted_flag: bool) -> AttemptOutputSnapshot {
        let reasoning_chars = self.thinking_text.chars().count();
        let text_chars = self.text.chars().count();
        let tool_chars: usize = self
            .blocks
            .values()
            .map(|(_, n, a)| n.chars().count() + a.chars().count())
            .sum();
        let emitted_chars = reasoning_chars + text_chars + tool_chars;
        let est_out = estimate_tokens_conservative(&self.thinking_text)
            .saturating_add(estimate_tokens_conservative(&self.text))
            .saturating_add(
                self.blocks
                    .values()
                    .map(|(_, n, a)| {
                        estimate_tokens_conservative(n)
                            .saturating_add(estimate_tokens_conservative(a))
                    })
                    .sum::<u64>(),
            )
            .max(self.usage.output_tokens);
        let saw_reasoning = self.saw_thinking || !self.thinking_text.is_empty();
        let has_tools = self
            .blocks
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

    pub fn with_max_output_tokens(mut self, max_output_tokens: Option<u32>) -> Self {
        self.max_output_tokens = max_output_tokens;
        self
    }

    pub fn with_max_concurrency(mut self, max_concurrency: Option<usize>) -> Self {
        self.semaphore =
            shared_provider_semaphore_with_limit(&self.base_url, &self.api_key, max_concurrency);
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
    pub fn build_system1_payload(req: &System1RawRequest) -> Value {
        let mut payload = json!({
            "model": req.model,
            "max_tokens": req.max_tokens.clamp(1, 16),
            "temperature": 0.0,
            "messages": [{
                "role": "user",
                "content": [{ "type": "text", "text": req.prompt }]
            }],
        });
        if !req.system.is_empty() {
            payload["system"] = Value::String(req.system.clone());
        }
        payload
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
        let url = resolve_anthropic_messages_url(&self.base_url);
        let payload = Self::build_system1_payload(&req);
        let budget = Duration::from_millis(req.timeout_ms.max(100));
        let (status, text) = tokio::time::timeout(budget, async {
            let resp = self
                .decorate_request(self.client.post(&url).json(&payload))
                .send()
                .await?;
            let status = resp.status();
            let text = resp.text().await?;
            Ok::<(reqwest::StatusCode, String), reqwest::Error>((status, text))
        })
        .await
        .map_err(|_| {
            AgentError::Provider(format!(
                "{} System-1 call timed out after {}ms",
                self.name,
                budget.as_millis()
            ))
        })??;

        if !status.is_success() {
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
        let parsed = Self::parse_response(&body)?;
        Ok(System1RawResponse {
            text: parsed.text,
            token_logprobs: None,
            usage: parsed.usage,
        })
    }

    async fn complete(&self, mut request: ChatRequest) -> Result<LlmResponse> {
        let sem = select_provider_semaphore(&self.semaphore, &self.vip_semaphore);
        let url = resolve_anthropic_messages_url(&self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let payload = Self::build_payload(&request);
        let (status, text) = send_and_read_text_with_retry_permitted(sem, &self.name, || {
            self.decorate_request(
                self.client
                    .post(&url)
                    .timeout(Duration::from_secs(180))
                    .json(&payload),
            )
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
        let sem = select_provider_semaphore(&self.semaphore, &self.vip_semaphore);
        let url = resolve_anthropic_messages_url(&self.base_url);
        request.max_tokens = effective_max_tokens(request.max_tokens, self.max_output_tokens);
        let mut payload = Self::build_payload(&request);
        payload["stream"] = json!(true);

        let emitted = Arc::new(AtomicBool::new(false));
        let tracked_cb = wrap_delta_tracker(on_delta.as_ref(), &emitted);

        let mut pre_delta_retries = 0usize;
        let mut mid_stream_retries = 0usize;
        loop {
            emitted.store(false, Ordering::Relaxed);
            let (resp, attempt_permit) = send_with_retry_permitted(sem, &self.name, || {
                self.decorate_request(self.client.post(&url).json(&payload))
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
            let snap = acc.output_snapshot(emitted.load(Ordering::Relaxed));

            let final_res = match stream_outcome {
                Ok(summary) => {
                    if !summary.saw_data_frame {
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
                    } else {
                        acc.finish_checked(&self.name, summary.saw_done_marker)
                    }
                }
                Err(err) => Err(err),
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
                        "Anthropic SSE stream failed before any delta; released permit and retrying"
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
                        "headless Anthropic SSE stream disconnected mid-stream; released permit and retrying"
                    );
                    sleep_without_permit(Duration::from_secs(delay_secs)).await;
                    mid_stream_retries += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }
}
