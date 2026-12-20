use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use super::openai_compat::{has_opencode_header, is_opencode_endpoint};
use super::streaming_retry::{
    AttemptOutputSnapshot, MAX_RETRY_DELAY_SECS, apply_custom_and_opencode_headers,
    compute_reasoning_exhausted, effective_max_tokens,
    estimate_chat_request_input_tokens_conservative, finalize_response_with_request,
    format_stream_error_json, is_retryable_stream_error_message, read_sse_data_stream,
    send_and_read_text_with_retry_permitted, send_with_retry_permitted,
    should_retry_mid_stream_disconnect, should_retry_stream_error, sleep_without_permit,
    wrap_delta_tracker,
};
use super::{
    ChatRequest, DeltaCallback, LlmMessage, LlmProvider, LlmResponse, LruCallStore,
    System1RawRequest, System1RawResponse, System1TokenLogprob, TokenUsage, ToolCall,
    ToolChoicePolicy, select_provider_semaphore, shared_provider_semaphore,
    shared_provider_semaphore_with_limit, shared_system1_provider_semaphore,
    shared_vip_provider_semaphore,
};
use crate::trace::estimate_tokens_conservative;
use crate::{AgentError, Result};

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
    system1_semaphore: Arc<Semaphore>,
    max_output_tokens: Option<u32>,
    extra_headers: BTreeMap<String, String>,
}

#[derive(Default)]
pub struct GeminiStreamAccumulator {
    text: String,
    thought_text: String,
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
                    if let Some(tp) = part.get("text").and_then(Value::as_str)
                        && !tp.is_empty()
                        && self.thought_text.len() < 131_072
                    {
                        self.thought_text.push_str(tp);
                    }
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

    pub(crate) fn output_snapshot(&self, emitted_flag: bool) -> AttemptOutputSnapshot {
        let reasoning_chars = self.thought_text.chars().count();
        let text_chars = self.text.chars().count();
        let tool_chars: usize = self
            .tool_calls
            .iter()
            .map(|tc| tc.name.chars().count() + tc.arguments.to_string().chars().count())
            .sum();
        let emitted_chars = reasoning_chars + text_chars + tool_chars;
        let est_out = estimate_tokens_conservative(&self.thought_text)
            .saturating_add(estimate_tokens_conservative(&self.text))
            .saturating_add(
                self.tool_calls
                    .iter()
                    .map(|tc| {
                        estimate_tokens_conservative(&tc.name)
                            .saturating_add(estimate_tokens_conservative(&tc.arguments.to_string()))
                    })
                    .sum::<u64>(),
            )
            .max(self.usage.output_tokens);
        let saw_reasoning = self.saw_thought || !self.thought_text.is_empty();
        let has_tools = !self.tool_calls.is_empty();
        AttemptOutputSnapshot {
            had_any_progress: emitted_flag || emitted_chars > 0 || saw_reasoning || has_tools,
            reasoning_only: saw_reasoning && self.text.is_empty() && !has_tools,
            degenerated: false,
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
        let norm_url = base_url.trim_end_matches('/').to_string();
        let client = super::streaming_retry::build_llm_http_client(&norm_url)?;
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
    pub fn build_system1_payload(req: &System1RawRequest) -> Value {
        let mut gen_cfg = json!({
            "temperature": 0.0,
            "maxOutputTokens": req.max_tokens.clamp(1, 16),
            "thinkingConfig": { "thinkingBudget": 0 },
        });
        if req.want_logprobs {
            gen_cfg["responseLogprobs"] = json!(true);
            gen_cfg["logprobs"] = json!(8);
        }
        let mut payload = json!({
            "contents": [{
                "role": "user",
                "parts": [{ "text": req.prompt }]
            }],
            "generationConfig": gen_cfg,
        });
        if !req.system.is_empty() {
            payload["systemInstruction"] = json!({ "parts": [{ "text": req.system }] });
        }
        payload
    }

    pub fn parse_system1_logprobs(val: &Value) -> Option<Vec<System1TokenLogprob>> {
        let lp_res = val.pointer("/candidates/0/logprobsResult")?;
        let top_arr = lp_res.get("topCandidates")?.as_array()?;
        if top_arr.is_empty() {
            return None;
        }
        let chosen_arr = lp_res.get("chosenCandidates").and_then(Value::as_array);
        let mut positions = Vec::with_capacity(top_arr.len());
        for (idx, pos_val) in top_arr.iter().enumerate() {
            let cands = pos_val.get("candidates").and_then(Value::as_array)?;
            let mut top_logprobs = Vec::with_capacity(cands.len());
            for cand in cands {
                if let (Some(tok), Some(lp)) = (
                    cand.get("token").and_then(Value::as_str),
                    cand.get("logProbability").and_then(Value::as_f64),
                ) {
                    top_logprobs.push((tok.to_string(), lp));
                }
            }
            if top_logprobs.is_empty() {
                return None;
            }
            let chosen_tok = chosen_arr
                .and_then(|arr| arr.get(idx))
                .and_then(|v| v.get("token"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| top_logprobs[0].0.clone());
            positions.push(System1TokenLogprob {
                token: chosen_tok,
                top_logprobs,
            });
        }
        Some(positions)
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
        let url = if self.base_url.contains(":generateContent") {
            self.base_url.clone()
        } else {
            format!("{}/models/{}:generateContent", self.base_url, req.model)
        };
        let mut payload = Self::build_system1_payload(&req);
        let deadline = std::time::Instant::now() + Duration::from_millis(req.timeout_ms.max(100));
        let mut stripped_optional = false;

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
                    req.timeout_ms.max(100)
                ))
            })??;

            if !status.is_success() {
                if status == reqwest::StatusCode::BAD_REQUEST
                    && !stripped_optional
                    && deadline.saturating_duration_since(std::time::Instant::now())
                        >= Duration::from_millis(80)
                    && let Some(gen_obj) = payload
                        .get_mut("generationConfig")
                        .and_then(Value::as_object_mut)
                {
                    let removed_resp_lp = gen_obj.remove("responseLogprobs").is_some();
                    let removed_top_lp = gen_obj.remove("logprobs").is_some();
                    let removed_th = gen_obj.remove("thinkingConfig").is_some();
                    if removed_resp_lp || removed_top_lp || removed_th {
                        stripped_optional = true;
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
            let parsed = Self::parse_response(&body)?;
            let token_logprobs = Self::parse_system1_logprobs(&body);
            return Ok(System1RawResponse {
                text: parsed.text,
                token_logprobs,
                usage: parsed.usage,
            });
        }
    }

    async fn complete(&self, mut request: ChatRequest) -> Result<LlmResponse> {
        let sem = select_provider_semaphore(&self.semaphore, &self.vip_semaphore);
        let url = if self.base_url.contains(":generateContent") {
            self.base_url.clone()
        } else {
            format!("{}/models/{}:generateContent", self.base_url, request.model)
        };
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
                        "Gemini SSE stream failed before any delta; released permit and retrying"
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
                        "headless Gemini SSE stream disconnected mid-stream; released permit and retrying"
                    );
                    sleep_without_permit(Duration::from_secs(delay_secs)).await;
                    mid_stream_retries += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }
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
