//! Case trace JSONL persistence, rotation-safe lossless merging, token usage
//! accounting, and structured `TraceRecorder` helpers (`#101`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::provider::{LlmResponse, TokenUsage, ToolCall};

const MAX_TRACE_JSONL_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_LEDGER_CHAT_BYTES: usize = 60_000;

/// Conservative character-set-aware token estimator (`S3.3`):
/// `ceil(n_ascii / 4.0 + n_non_ascii * 1.0)` so Chinese / non-ASCII reasoning text is never underestimated.
pub fn estimate_tokens_conservative(text: &str) -> u64 {
    let mut ascii = 0usize;
    let mut non_ascii = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii += 1;
        } else {
            non_ascii += 1;
        }
    }
    ((ascii as f64 / 4.0) + (non_ascii as f64)).ceil() as u64
}

/// Aborted mid-stream disconnect retry statistics (`S3.3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortedStreamStats {
    pub retries: u64,
    pub est_input_tokens: u64,
    pub est_output_tokens: u64,
}

/// Cumulative token consumption snapshot exposed to `holmes-server` and live UI.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSnapshot {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub cached_input_tokens: u64,
    #[serde(default)]
    pub cache_write_input_tokens: u64,
    pub llm_calls: u64,
    #[serde(default)]
    pub system1_calls: u64,
    #[serde(default)]
    pub system1_high_stakes_calls: u64,
    #[serde(default)]
    pub aborted_stream_retries: u64,
    #[serde(default)]
    pub est_aborted_input_tokens: u64,
    #[serde(default)]
    pub est_aborted_output_tokens: u64,
}

#[derive(Default)]
pub struct UsageTracker {
    input_tokens: AtomicU64,
    output_tokens: AtomicU64,
    cached_input_tokens: AtomicU64,
    cache_write_input_tokens: AtomicU64,
    llm_calls: AtomicU64,
    system1_calls: AtomicU64,
    system1_high_stakes_calls: AtomicU64,
    aborted_stream_retries: AtomicU64,
    est_aborted_input_tokens: AtomicU64,
    est_aborted_output_tokens: AtomicU64,
}

impl UsageTracker {
    pub fn record(&self, usage: &TokenUsage) -> UsageSnapshot {
        let input = self
            .input_tokens
            .fetch_add(usage.input_tokens, Ordering::Relaxed)
            + usage.input_tokens;
        let output = self
            .output_tokens
            .fetch_add(usage.output_tokens, Ordering::Relaxed)
            + usage.output_tokens;
        let cached_input = self
            .cached_input_tokens
            .fetch_add(usage.cached_input_tokens, Ordering::Relaxed)
            + usage.cached_input_tokens;
        let cache_write = self
            .cache_write_input_tokens
            .fetch_add(usage.cache_write_input_tokens, Ordering::Relaxed)
            + usage.cache_write_input_tokens;
        let calls = self.llm_calls.fetch_add(1, Ordering::Relaxed) + 1;
        UsageSnapshot {
            input_tokens: input,
            output_tokens: output,
            cached_input_tokens: cached_input,
            cache_write_input_tokens: cache_write,
            llm_calls: calls,
            system1_calls: self.system1_calls.load(Ordering::Relaxed),
            system1_high_stakes_calls: self.system1_high_stakes_calls.load(Ordering::Relaxed),
            aborted_stream_retries: self.aborted_stream_retries.load(Ordering::Relaxed),
            est_aborted_input_tokens: self.est_aborted_input_tokens.load(Ordering::Relaxed),
            est_aborted_output_tokens: self.est_aborted_output_tokens.load(Ordering::Relaxed),
        }
    }

    pub fn record_aborted_stream_stats(&self, stats: &AbortedStreamStats) {
        if stats.retries == 0 && stats.est_input_tokens == 0 && stats.est_output_tokens == 0 {
            return;
        }
        self.aborted_stream_retries
            .fetch_add(stats.retries, Ordering::Relaxed);
        self.est_aborted_input_tokens
            .fetch_add(stats.est_input_tokens, Ordering::Relaxed);
        self.est_aborted_output_tokens
            .fetch_add(stats.est_output_tokens, Ordering::Relaxed);
    }

    /// Record an underlying Layer-1 System-1 HTTP call. Increments BOTH total `llm_calls`/tokens
    /// AND `system1_calls` (`+ system1_high_stakes_calls` when `is_high_stakes == true`) so Layer-1
    /// budget consumption is never hidden from mission totals (`<= +5%` redline).
    pub fn record_system1(&self, usage: &TokenUsage, is_high_stakes: bool) -> UsageSnapshot {
        let input = self
            .input_tokens
            .fetch_add(usage.input_tokens, Ordering::Relaxed)
            + usage.input_tokens;
        let output = self
            .output_tokens
            .fetch_add(usage.output_tokens, Ordering::Relaxed)
            + usage.output_tokens;
        let cached_input = self
            .cached_input_tokens
            .fetch_add(usage.cached_input_tokens, Ordering::Relaxed)
            + usage.cached_input_tokens;
        let cache_write = self
            .cache_write_input_tokens
            .fetch_add(usage.cache_write_input_tokens, Ordering::Relaxed)
            + usage.cache_write_input_tokens;
        let calls = self.llm_calls.fetch_add(1, Ordering::Relaxed) + 1;
        let s1_calls = self.system1_calls.fetch_add(1, Ordering::Relaxed) + 1;
        let s1_high = if is_high_stakes {
            self.system1_high_stakes_calls
                .fetch_add(1, Ordering::Relaxed)
                + 1
        } else {
            self.system1_high_stakes_calls.load(Ordering::Relaxed)
        };
        UsageSnapshot {
            input_tokens: input,
            output_tokens: output,
            cached_input_tokens: cached_input,
            cache_write_input_tokens: cache_write,
            llm_calls: calls,
            system1_calls: s1_calls,
            system1_high_stakes_calls: s1_high,
            aborted_stream_retries: self.aborted_stream_retries.load(Ordering::Relaxed),
            est_aborted_input_tokens: self.est_aborted_input_tokens.load(Ordering::Relaxed),
            est_aborted_output_tokens: self.est_aborted_output_tokens.load(Ordering::Relaxed),
        }
    }

    pub fn snapshot(&self) -> UsageSnapshot {
        UsageSnapshot {
            input_tokens: self.input_tokens.load(Ordering::Relaxed),
            output_tokens: self.output_tokens.load(Ordering::Relaxed),
            cached_input_tokens: self.cached_input_tokens.load(Ordering::Relaxed),
            cache_write_input_tokens: self.cache_write_input_tokens.load(Ordering::Relaxed),
            llm_calls: self.llm_calls.load(Ordering::Relaxed),
            system1_calls: self.system1_calls.load(Ordering::Relaxed),
            system1_high_stakes_calls: self.system1_high_stakes_calls.load(Ordering::Relaxed),
            aborted_stream_retries: self.aborted_stream_retries.load(Ordering::Relaxed),
            est_aborted_input_tokens: self.est_aborted_input_tokens.load(Ordering::Relaxed),
            est_aborted_output_tokens: self.est_aborted_output_tokens.load(Ordering::Relaxed),
        }
    }
}

fn is_valid_cas_hash_token(raw: &str) -> bool {
    (12..=64).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn extract_artifact_hash(content: &str) -> Option<String> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
        for key in ["artifact_hash", "artifact"] {
            if let Some(h) = val.get(key).and_then(serde_json::Value::as_str)
                && is_valid_cas_hash_token(h)
            {
                return Some(h.to_string());
            }
        }
    }
    for marker in ["\"artifact_hash\"", "\"artifact\""] {
        let Some(pos) = content.find(marker) else {
            continue;
        };
        let start = pos + marker.len();
        let rest = content[start..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        let hash = &rest[..end];
        if is_valid_cas_hash_token(hash) {
            return Some(hash.to_string());
        }
    }
    None
}

/// Ordered two-generation trace file paths (`[logs/trace.jsonl.1, logs/trace.1.jsonl, logs/trace.jsonl]`)
/// for lossless trace merging across rotations (`#83` v6 Phase 0.2).
pub fn case_trace_generation_paths(case_dir: &Path) -> [PathBuf; 3] {
    let logs = case_dir.join("logs");
    [
        logs.join("trace.jsonl.1"),
        logs.join("trace.1.jsonl"),
        logs.join("trace.jsonl"),
    ]
}

/// Parse a single physical trace JSONL line into one or more JSON objects, seamlessly
/// recovering legacy concatenated `}{` multi-object lines (`#100` Item 6).
pub fn parse_trace_json_line_lossless(line: &str) -> Vec<serde_json::Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(single) = serde_json::from_str::<serde_json::Value>(trimmed) {
        return vec![single];
    }
    serde_json::Deserializer::from_str(trimmed)
        .into_iter::<serde_json::Value>()
        .filter_map(std::result::Result::ok)
        .collect()
}

/// Read and concatenate all non-empty trace records across `[logs/trace.jsonl.1, logs/trace.1.jsonl, logs/trace.jsonl]`
/// in chronological order (`#83` v6 Phase 0.2), automatically splitting any legacy concatenated `}{`
/// multi-object lines into canonical single-object JSON strings (`#100` Item 6).
pub fn read_merged_case_trace_lines(case_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for path in case_trace_generation_paths(case_dir) {
        if let Ok(raw) = std::fs::read_to_string(&path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
                    out.push(line.to_string());
                } else {
                    let recovered = serde_json::Deserializer::from_str(trimmed)
                        .into_iter::<serde_json::Value>()
                        .filter_map(std::result::Result::ok)
                        .collect::<Vec<_>>();
                    if recovered.is_empty() {
                        out.push(line.to_string());
                    } else {
                        for val in recovered {
                            if let Ok(encoded) = serde_json::to_string(&val) {
                                out.push(encoded);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn trace_dir_lock(logs_dir: &Path) -> std::sync::Arc<std::sync::Mutex<()>> {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, OnceLock};

    static TRACE_DIR_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let canonical = std::fs::canonicalize(logs_dir).unwrap_or_else(|_| logs_dir.to_path_buf());
    let map = TRACE_DIR_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(canonical)
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// Atomically append one JSON trace line + trailing `\n` under a per-directory process mutex
/// (`O_APPEND` file descriptor, `0600` + `O_NOFOLLOW` on Unix) so concurrent Swarm Worker threads
/// never interleave `}{` payloads or race across `trace.jsonl -> trace.1.jsonl` rotation (`#100`, `v4.6.9`).
pub fn append_case_trace_to_dir(
    case_dir: &Path,
    entry: &serde_json::Value,
    disable_rotation: bool,
) {
    let logs_dir = case_dir.join("logs");
    if std::fs::create_dir_all(&logs_dir).is_err() {
        return;
    }
    let dir_lock = trace_dir_lock(&logs_dir);
    let _io_guard = dir_lock.lock().unwrap_or_else(|e| e.into_inner());
    let path = logs_dir.join("trace.jsonl");
    if !disable_rotation
        && let Ok(meta) = std::fs::metadata(&path)
        && meta.len() >= MAX_TRACE_JSONL_BYTES
    {
        let rotated = logs_dir.join("trace.1.jsonl");
        let _ = std::fs::rename(&path, rotated);
    }
    let Ok(mut line) = serde_json::to_string(entry) else {
        return;
    };
    line.push('\n');
    if let Ok(mut file) = holmes_kernel::open_private_append_file(&path) {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
}

pub fn append_case_trace(broker: &RuntimeBroker, entry: &serde_json::Value) {
    let ws = broker.store().workspace_dir();
    let Some(case_dir) = ws.parent() else {
        return;
    };
    append_case_trace_to_dir(case_dir, entry, broker.trace_rotation_disabled());
}

/// Clip chat text safely on a UTF-8 char boundary so `CaseStore::record_chat` never fails
/// or silently drops long Lead reports / oversized operator prompts while preserving the
/// full message in LLM conversation history.
pub fn clip_chat_for_ledger(text: &str, max_bytes: usize) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "[empty message]".to_string();
    }
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let suffix = "\n\n... [truncated for ledger storage; full content preserved in live context]";
    let keep = max_bytes.saturating_sub(suffix.len()).max(64);
    let mut cut = keep.min(text.len());
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{suffix}", &text[..cut])
}

pub fn preview_chars(s: &str, max: usize) -> String {
    if s.chars().count() > max {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}…")
    } else {
        s.to_string()
    }
}

pub fn record_and_emit_usage(broker: &RuntimeBroker, tracker: &UsageTracker, usage: &TokenUsage) {
    let snap = tracker.record(usage);
    if let Ok(state) = broker.store().read_arc() {
        let _ = broker.events().send(RuntimeEvent::TokenUsageUpdated {
            case_id: state.case_id.clone(),
            input_tokens: snap.input_tokens,
            output_tokens: snap.output_tokens,
            cached_input_tokens: snap.cached_input_tokens,
            llm_calls: snap.llm_calls,
        });
    }
}

pub fn emit_tool_call_started(broker: &RuntimeBroker, actor_id: &str, tc: &ToolCall) {
    if let Ok(state) = broker.store().read_arc() {
        let raw = tc.arguments.to_string();
        let preview = preview_chars(&raw, 160);
        let _ = broker.events().send(RuntimeEvent::ToolCallStarted {
            case_id: state.case_id.clone(),
            actor_id: actor_id.to_string(),
            tool_name: tc.name.clone(),
            args_preview: preview,
        });
    }
}

/// Structured trace emitter encapsulating `llm_call` and `tool_exec` telemetry for
/// agent loops and Slice 2's unified `TurnRunner` (`#101`).
#[derive(Clone)]
pub struct TraceRecorder {
    broker: RuntimeBroker,
    actor: String,
    actor_id: String,
    intent_id: Option<String>,
    phase: Option<String>,
    batch: Option<usize>,
}

impl TraceRecorder {
    pub fn new(
        broker: RuntimeBroker,
        actor: impl Into<String>,
        actor_id: impl Into<String>,
    ) -> Self {
        Self {
            broker,
            actor: actor.into(),
            actor_id: actor_id.into(),
            intent_id: None,
            phase: None,
            batch: None,
        }
    }

    pub fn with_intent_id(mut self, intent_id: impl Into<String>) -> Self {
        self.intent_id = Some(intent_id.into());
        self
    }

    pub fn with_phase(mut self, phase: impl Into<String>) -> Self {
        self.phase = Some(phase.into());
        self
    }

    pub fn with_batch(mut self, batch: usize) -> Self {
        self.batch = Some(batch);
        self
    }

    pub fn record_llm_call(
        &self,
        model: &str,
        turn: usize,
        latency_ms: u64,
        prompt_chars: usize,
        compacted: bool,
        outcome: std::result::Result<&LlmResponse, &str>,
    ) {
        self.record_llm_call_with_aborted(
            model,
            turn,
            latency_ms,
            prompt_chars,
            compacted,
            AbortedStreamStats::default(),
            outcome,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_llm_call_with_aborted(
        &self,
        model: &str,
        turn: usize,
        latency_ms: u64,
        prompt_chars: usize,
        compacted: bool,
        aborted: AbortedStreamStats,
        outcome: std::result::Result<&LlmResponse, &str>,
    ) {
        let mut obj = serde_json::Map::new();
        obj.insert("ts_ms".into(), json!(holmes_kernel::unix_millis()));
        obj.insert("kind".into(), json!("llm_call"));
        obj.insert("actor".into(), json!(self.actor));
        obj.insert("actor_id".into(), json!(self.actor_id));
        if let Some(ref iid) = self.intent_id {
            obj.insert("intent_id".into(), json!(iid));
        }
        if let Some(ref phase) = self.phase {
            obj.insert("phase".into(), json!(phase));
        }
        if let Some(batch) = self.batch {
            obj.insert("batch".into(), json!(batch));
        }
        obj.insert("model".into(), json!(model));
        obj.insert("turn".into(), json!(turn));
        obj.insert("latency_ms".into(), json!(latency_ms));
        if aborted.retries > 0 || aborted.est_input_tokens > 0 || aborted.est_output_tokens > 0 {
            obj.insert("aborted_stream_retries".into(), json!(aborted.retries));
            obj.insert(
                "est_aborted_input_tokens".into(),
                json!(aborted.est_input_tokens),
            );
            obj.insert(
                "est_aborted_output_tokens".into(),
                json!(aborted.est_output_tokens),
            );
        }
        match outcome {
            Ok(resp) => {
                let tc_names: Vec<&str> = resp.tool_calls.iter().map(|t| t.name.as_str()).collect();
                obj.insert("input_tokens".into(), json!(resp.usage.input_tokens));
                obj.insert("output_tokens".into(), json!(resp.usage.output_tokens));
                obj.insert(
                    "cached_input_tokens".into(),
                    json!(resp.usage.cached_input_tokens),
                );
                obj.insert(
                    "cache_write_input_tokens".into(),
                    json!(resp.usage.cache_write_input_tokens),
                );
                obj.insert("prompt_chars".into(), json!(prompt_chars));
                obj.insert("tool_calls".into(), json!(tc_names));
                obj.insert(
                    "text_preview".into(),
                    json!(preview_chars(resp.text.trim(), 160)),
                );
                obj.insert("compacted".into(), json!(compacted));
                obj.insert("error".into(), serde_json::Value::Null);
            }
            Err(err_msg) => {
                obj.insert("input_tokens".into(), json!(0u64));
                obj.insert("output_tokens".into(), json!(0u64));
                obj.insert("cached_input_tokens".into(), json!(0u64));
                obj.insert("cache_write_input_tokens".into(), json!(0u64));
                obj.insert("prompt_chars".into(), json!(prompt_chars));
                obj.insert("tool_calls".into(), json!(Vec::<&str>::new()));
                obj.insert("text_preview".into(), json!(""));
                obj.insert("compacted".into(), json!(compacted));
                obj.insert("error".into(), json!(err_msg));
            }
        }
        append_case_trace(&self.broker, &serde_json::Value::Object(obj));
    }

    pub fn record_tool_exec(
        &self,
        tc: &ToolCall,
        duration_ms: u64,
        raw_output: &str,
        folded_content: &str,
        is_error: bool,
    ) {
        let was_folded =
            folded_content.len() < raw_output.len() || raw_output.contains("chars omitted] ...");
        let mut obj = serde_json::Map::new();
        obj.insert("ts_ms".into(), json!(holmes_kernel::unix_millis()));
        obj.insert("kind".into(), json!("tool_exec"));
        obj.insert("actor".into(), json!(self.actor));
        obj.insert("actor_id".into(), json!(self.actor_id));
        if let Some(ref iid) = self.intent_id {
            obj.insert("intent_id".into(), json!(iid));
        }
        if let Some(ref phase) = self.phase {
            obj.insert("phase".into(), json!(phase));
        }
        if let Some(batch) = self.batch {
            obj.insert("batch".into(), json!(batch));
        }
        obj.insert("tool_name".into(), json!(tc.name));
        obj.insert(
            "args_preview".into(),
            json!(preview_chars(&tc.arguments.to_string(), 160)),
        );
        obj.insert("duration_ms".into(), json!(duration_ms));
        obj.insert("is_error".into(), json!(is_error));
        obj.insert("output_chars".into(), json!(raw_output.len()));
        obj.insert("folded".into(), json!(was_folded));
        obj.insert(
            "artifact_hash".into(),
            json!(extract_artifact_hash(raw_output)),
        );
        obj.insert(
            "error_preview".into(),
            json!(if is_error {
                Some(preview_chars(raw_output, 200))
            } else {
                None
            }),
        );
        append_case_trace(&self.broker, &serde_json::Value::Object(obj));
    }
}
