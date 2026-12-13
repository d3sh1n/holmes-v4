//! Cross-Intent hot-context capsules (backlog `P4-LINEAGE-CAPSULE`).
//!
//! A worker that runs out of turns, or a continuation of an `Exhausted` intent, used to
//! start from nothing: the previous attempt's context window was gone and only a
//! one-line summary survived. A capsule keeps what actually happened: an index of every
//! tool call the attempt made (tool, arguments, outcome, captured artifact), the
//! artifacts it produced, and the findings it proposed.
//!
//! The capsule is stored as a content-addressed artifact, so it is evidence like any
//! other: immutable, hash-cited, and readable on demand with `fs_read("artifact:…")`.
//! The next worker on the same line gets a bounded rendering of it in its system
//! prompt. Nothing here calls a model.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use holmes_kernel::{ActorRole, AttemptTokenUsage, Intent, IntentStatus};
use holmes_runtime::RuntimeBroker;
use serde::Serialize;
use serde_json::Value;

/// Live task-local attempt telemetry accumulator so atomic `AttemptSettlementCommitted` inside
/// `complete_intent` captures up-to-date token usage and tool call counts.
#[derive(Clone, Default)]
pub struct ActiveAttemptMetrics {
    inner: Arc<Mutex<(AttemptTokenUsage, u32)>>,
}

impl ActiveAttemptMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_llm_usage(&self, prompt: u64, completion: u64, cached: u64) {
        if let Ok(mut g) = self.inner.lock() {
            g.0.prompt_tokens = g.0.prompt_tokens.saturating_add(prompt);
            g.0.completion_tokens = g.0.completion_tokens.saturating_add(completion);
            g.0.cached_tokens = g.0.cached_tokens.saturating_add(cached);
            g.0.total_tokens = g.0.prompt_tokens.saturating_add(g.0.completion_tokens);
        }
    }

    pub fn inc_tool_call(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.1 = g.1.saturating_add(1);
        }
    }

    pub fn snapshot(&self) -> (AttemptTokenUsage, u32) {
        self.inner.lock().map(|g| *g).unwrap_or_default()
    }
}

tokio::task_local! {
    static ACTIVE_ATTEMPT_METRICS: ActiveAttemptMetrics;
}

pub async fn with_active_attempt_metrics<F: std::future::Future>(
    metrics: ActiveAttemptMetrics,
    fut: F,
) -> F::Output {
    ACTIVE_ATTEMPT_METRICS.scope(metrics, fut).await
}

pub fn current_active_attempt_metrics() -> Option<(AttemptTokenUsage, u32)> {
    ACTIVE_ATTEMPT_METRICS.try_with(|m| m.snapshot()).ok()
}

/// Media type of a persisted capsule.
pub const CAPSULE_MEDIA_TYPE: &str = "application/vnd.holmes.lineage-capsule+json";
/// Tool calls kept in the stored capsule.
const MAX_CAPSULE_TOOL_CALLS: usize = 200;
/// Artifacts listed in the stored capsule.
const MAX_CAPSULE_ARTIFACTS: usize = 64;
/// Tool calls shown in a prompt, and the prompt's hard character budget.
const MAX_PROMPT_CALLS: usize = 40;
const MAX_PROMPT_CHARS: usize = 3600;
/// Characters kept for one argument preview / result gist.
const ARGS_PREVIEW_CHARS: usize = 140;
const GIST_CHARS: usize = 110;

fn clip(text: &str, max_chars: usize) -> String {
    let clean: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() <= max_chars {
        clean
    } else {
        clean.chars().take(max_chars).collect::<String>() + "…"
    }
}

/// One tool call the attempt made.
#[derive(Clone, Debug, Serialize)]
pub struct TraceCall {
    pub seq: usize,
    pub tool: String,
    pub args: String,
    pub ok: bool,
    pub ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    pub gist: String,
    /// Set when this call created a new finding on the ledger.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    /// Expanded per-endpoint wire outcomes for `http_batch` (`R2.9`), preserving
    /// `METHOD path [role] -> status signal len=B art=12hex` across continuations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub batch_rows: Vec<String>,
}

/// Everything an attempt did, collected as it goes (so context compaction cannot lose it).
#[derive(Debug, Default)]
pub struct AttemptTrace {
    pub started_at_ms: Option<u64>,
    pub turns: usize,
    calls: Vec<TraceCall>,
}

impl AttemptTrace {
    pub fn start(now_ms: u64) -> Self {
        Self {
            started_at_ms: Some(now_ms),
            turns: 0,
            calls: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    pub fn calls(&self) -> &[TraceCall] {
        &self.calls
    }

    /// Index one tool result.
    pub fn record(&mut self, tool: &str, args: &Value, content: &str, is_error: bool, ms: u64) {
        let value = serde_json::from_str::<Value>(content).ok();
        let artifact = value
            .as_ref()
            .and_then(|v| v.get("artifact_hash"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .or_else(|| extract_artifact_hash(content));
        let gist = value
            .as_ref()
            .map(|v| gist_of(v, is_error))
            .unwrap_or_else(|| clip(content, GIST_CHARS));
        let args_text = if args.is_null() || args.as_object().is_some_and(|o| o.is_empty()) {
            String::new()
        } else {
            clip(&args.to_string(), ARGS_PREVIEW_CHARS)
        };
        // A proposal that was folded into an existing finding created nothing new.
        let finding_id = (tool == "propose_finding")
            .then(|| {
                value.as_ref().and_then(|v| {
                    (v.get("deduplicated").and_then(Value::as_bool) != Some(true))
                        .then(|| v.get("finding_id"))
                        .flatten()
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
            })
            .flatten();
        let batch_rows = if tool == "http_batch" {
            value
                .as_ref()
                .and_then(|v| v.get("results"))
                .and_then(Value::as_array)
                .map(|rows| {
                    rows.iter()
                        .take(24)
                        .filter_map(|row| {
                            let method = row.get("method").and_then(Value::as_str).unwrap_or("GET");
                            let target = row.get("target").and_then(Value::as_str)?;
                            let path_only = target.split('?').next().unwrap_or(target);
                            let tmpl = holmes_kernel::endpoint_path_template(path_only);
                            let role = row.get("role").and_then(Value::as_str).unwrap_or("none");
                            if let Some(err) = row.get("error").and_then(Value::as_str) {
                                return Some(format!(
                                    "{method} {tmpl} [{role}] -> ERR {}",
                                    clip(err, 48)
                                ));
                            }
                            let st = row
                                .get("status")
                                .and_then(Value::as_u64)
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "?".into());
                            let sig = row.get("signal").and_then(Value::as_str).unwrap_or("");
                            let len = row.get("len").and_then(Value::as_u64).unwrap_or(0);
                            let art = row
                                .get("artifact")
                                .and_then(Value::as_str)
                                .map(|a| format!(" art={a}"))
                                .unwrap_or_default();
                            Some(format!(
                                "{method} {tmpl} [{role}] -> {st} {sig} len={len}{art}"
                            ))
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.calls.push(TraceCall {
            seq: self.calls.len() + 1,
            tool: tool.to_string(),
            args: args_text,
            ok: !is_error,
            ms,
            artifact,
            gist,
            finding_id,
            batch_rows,
        });
    }
}

fn extract_artifact_hash(content: &str) -> Option<String> {
    let start = content.find("\"artifact_hash\"")? + "\"artifact_hash\"".len();
    let rest = content[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let hash = &rest[..rest.find('"')?];
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then(|| hash.to_string())
}

/// A one-line outcome for a tool result.
fn gist_of(value: &Value, is_error: bool) -> String {
    if let Some(error) = value.get("error").and_then(Value::as_str) {
        return clip(&format!("error: {error}"), GIST_CHARS);
    }
    if let Some(status) = value.get("status").and_then(Value::as_u64) {
        let len = value.get("body_len").and_then(Value::as_u64).unwrap_or(0);
        let signal = value
            .get("signal")
            .and_then(Value::as_str)
            .map(|signal| format!(" {signal}"))
            .unwrap_or_default();
        return format!("status={status}{signal} len={len}");
    }
    if let Some(rows) = value.get("results").and_then(Value::as_array) {
        let blocked = rows.iter().filter(|row| row.get("error").is_some()).count();
        return format!("batch {} row(s), {blocked} failed", rows.len());
    }
    if let Some(receipts) = value.get("receipts_harvested").and_then(Value::as_u64) {
        let exit_str = value
            .get("exit_code")
            .map(Value::to_string)
            .unwrap_or_else(|| "null".into());
        return format!("exit={exit_str} receipts_harvested={receipts}");
    }
    if let Some(exit) = value.get("exit_code") {
        return format!("exit={exit}");
    }
    if let Some(finding) = value.get("finding_id").and_then(Value::as_str) {
        let dedup = value.get("deduplicated").and_then(Value::as_bool);
        return match dedup {
            Some(true) => format!("deduplicated into {finding}"),
            _ => format!("finding {finding}"),
        };
    }
    if let Some(revision) = value.get("revision").and_then(Value::as_u64) {
        return format!("revision={revision}");
    }
    let _ = is_error;
    clip(&value.to_string(), GIST_CHARS)
}

#[derive(Serialize)]
struct Capsule<'a> {
    schema: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt_id: Option<&'a str>,
    intent_id: &'a str,
    intent_title: &'a str,
    kind: &'a str,
    worker_id: &'a str,
    escalation_tier: u8,
    started_at_ms: Option<u64>,
    finished_at_ms: u64,
    turns: usize,
    /// `completed`, `exhausted`, `reopened`, `parked`, `pruned`: how the attempt ended.
    outcome: &'a str,
    /// The attempt's own one-line takeaway: settlement summary, else the intent's
    /// `outcome_summary`, else the worker's final text.
    #[serde(skip_serializing_if = "str_is_empty")]
    takeaway: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    settlement_summary: Option<String>,
    /// Capsule of the attempt before this one on the same intent, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    prior_capsule: Option<&'a str>,
    tool_calls: Vec<&'a TraceCall>,
    artifacts: Vec<String>,
    findings_proposed: Vec<String>,
}

fn str_is_empty(text: &str) -> bool {
    text.is_empty()
}

fn outcome_label(status: IntentStatus) -> &'static str {
    match status {
        IntentStatus::Completed => "completed",
        IntentStatus::Exhausted => "exhausted",
        IntentStatus::Open => "reopened",
        IntentStatus::Parked => "parked",
        IntentStatus::HoldDeferred => "hold_deferred",
        IntentStatus::Pruned => "pruned",
        IntentStatus::Merged => "merged",
        IntentStatus::Claimed => "claimed",
    }
}

/// Store a capsule for the attempt that just ended and return its hash. `None` when
/// the attempt made no tool call: there is nothing to carry over.
#[allow(clippy::too_many_arguments)]
pub fn persist_capsule(
    broker: &RuntimeBroker,
    worker_id: &str,
    intent: &Intent,
    trace: &AttemptTrace,
    final_status: IntentStatus,
    final_text: &str,
    settlement_summary: Option<&str>,
    finished_at_ms: u64,
) -> Option<String> {
    let active_aid = holmes_runtime::current_active_attempt_id();
    persist_capsule_for_attempt(
        broker,
        worker_id,
        intent,
        active_aid.as_deref(),
        trace,
        final_status,
        final_text,
        settlement_summary,
        finished_at_ms,
    )
}

/// Store a capsule scoped strictly to `attempt_id` when `Some` (collecting executions
/// exclusively from `state.executions_by_attempt[aid]`, 100% isolated from overlapping/prior
/// attempts on the same `intent_id`), falling back to `intent_id + started_at_ms` ONLY when
/// `attempt_id` is `None` (`10.1 #4`).
#[allow(clippy::too_many_arguments)]
pub fn persist_capsule_for_attempt(
    broker: &RuntimeBroker,
    worker_id: &str,
    intent: &Intent,
    attempt_id: Option<&str>,
    trace: &AttemptTrace,
    final_status: IntentStatus,
    final_text: &str,
    settlement_summary: Option<&str>,
    finished_at_ms: u64,
) -> Option<String> {
    if trace.is_empty() {
        return None;
    }
    let state = broker.store().read_arc().ok()?;
    let started = trace.started_at_ms.unwrap_or(0);
    let mut ordered_artifacts: Vec<String> = Vec::new();
    let mut seen_artifacts: BTreeSet<String> = BTreeSet::new();
    let mut findings: BTreeSet<String> = BTreeSet::new();
    let mut execs: Vec<_> = match attempt_id {
        Some(aid) => state
            .executions_by_attempt
            .get(aid)
            .map(|ids| {
                ids.iter()
                    .filter_map(|eid| state.executions.get(eid))
                    .collect()
            })
            .unwrap_or_default(),
        None => state
            .executions
            .values()
            .filter(|execution| {
                execution.intent_id.as_deref() == Some(intent.id.as_str())
                    && execution.started_at_ms >= started
            })
            .collect(),
    };
    execs.sort_by_key(|e| (e.started_at_ms, e.id.as_str()));
    for execution in execs {
        for hash in &execution.artifact_hashes {
            if seen_artifacts.insert(hash.clone()) {
                ordered_artifacts.push(hash.clone());
            }
        }
    }
    for call in &trace.calls {
        if let Some(hash) = &call.artifact {
            if seen_artifacts.insert(hash.clone()) {
                ordered_artifacts.push(hash.clone());
            } else if let Some(pos) = ordered_artifacts.iter().position(|h| h == hash) {
                let moved = ordered_artifacts.remove(pos);
                ordered_artifacts.push(moved);
            }
        }
        if let Some(finding) = &call.finding_id {
            findings.insert(finding.clone());
        }
    }
    let newest_first: Vec<String> = ordered_artifacts
        .into_iter()
        .rev()
        .take(MAX_CAPSULE_ARTIFACTS)
        .collect();
    let kind = format!("{:?}", intent.kind);
    let finished_at_ms = if finished_at_ms > 0 {
        finished_at_ms
    } else {
        started
    };
    let capsule = Capsule {
        schema: "holmes.lineage_capsule.v1",
        attempt_id,
        intent_id: &intent.id,
        intent_title: &intent.title,
        kind: &kind,
        worker_id,
        escalation_tier: intent.escalation_tier,
        started_at_ms: trace.started_at_ms,
        finished_at_ms,
        turns: trace.turns,
        outcome: outcome_label(final_status),
        takeaway: clip(
            settlement_summary
                .or(intent.outcome_summary.as_deref())
                .unwrap_or(final_text),
            600,
        ),
        settlement_summary: settlement_summary.map(|s| clip(s, 600)),
        prior_capsule: intent.lineage_capsule_hash.as_deref(),
        tool_calls: trace
            .calls
            .iter()
            .skip(trace.calls.len().saturating_sub(MAX_CAPSULE_TOOL_CALLS))
            .collect(),
        artifacts: newest_first,
        findings_proposed: findings.into_iter().collect(),
    };
    let bytes = serde_json::to_vec_pretty(&capsule).ok()?;
    let meta = broker
        .store()
        .store_artifact(
            ActorRole::Runtime,
            worker_id,
            CAPSULE_MEDIA_TYPE,
            format!("lineage-capsule: {}", intent.id),
            &bytes,
        )
        .ok()?;
    Some(meta.hash)
}

/// The capsule an intent hands to its next worker: its own previous attempt first,
/// then its parent's latest attempt. Bounded for the system prompt.
pub fn lineage_prompt(broker: &RuntimeBroker, intent: &Intent) -> Option<String> {
    let state = broker.store().read_arc().ok()?;
    let mut sources: Vec<(&str, String)> = Vec::new();
    if let Some(hash) = &intent.lineage_capsule_hash {
        sources.push(("earlier attempt on this intent", hash.clone()));
    }
    if let Some(parent_id) = &intent.parent_intent_id
        && parent_id != &intent.id
        && let Some(parent) = state.intents.get(parent_id)
        && let Some(hash) = &parent.lineage_capsule_hash
        && !sources.iter().any(|(_, h)| h == hash)
    {
        sources.push(("parent intent", hash.clone()));
    }
    if sources.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (kind, hash) in &sources {
        let rem = MAX_PROMPT_CHARS.saturating_sub(out.len());
        if rem < 280 {
            break;
        }
        let block = render_capsule(broker, kind, hash, rem);
        if block.is_empty() || out.len() + block.len() > MAX_PROMPT_CHARS {
            break;
        }
        out.push_str(&block);
        if out.len() < MAX_PROMPT_CHARS {
            out.push('\n');
        }
    }
    (!out.is_empty()).then_some(out)
}

fn render_capsule(broker: &RuntimeBroker, kind: &str, hash: &str, max_bytes: usize) -> String {
    let Ok(bytes) = broker.store().read_artifact(hash) else {
        let msg = format!("Capsule {hash} could not be read.\n");
        return if msg.len() <= max_bytes {
            msg
        } else {
            String::new()
        };
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        let msg = format!("Capsule {hash} is not readable JSON.\n");
        return if msg.len() <= max_bytes {
            msg
        } else {
            String::new()
        };
    };
    let text = |pointer: &str| {
        value
            .pointer(pointer)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let settlement = text("/settlement_summary");
    let takeaway = if settlement.is_empty() {
        text("/takeaway")
    } else {
        settlement
    };
    let header = format!(
        "From {kind} `{}` ({}): attempt by {} — {} turn(s), ended {}. Takeaway: {}",
        text("/intent_id"),
        clip(&text("/intent_title"), 80),
        text("/worker_id"),
        value.get("turns").and_then(Value::as_u64).unwrap_or(0),
        text("/outcome"),
        clip(&takeaway, 220)
    );
    let findings_line = value
        .get("findings_proposed")
        .and_then(Value::as_array)
        .filter(|f| !f.is_empty())
        .map(|findings| {
            let ids: Vec<&str> = findings.iter().filter_map(Value::as_str).collect();
            format!("Findings already proposed: {}", ids.join(", "))
        });
    let hash_disp: String = hash.chars().take(64).collect();
    let footer = format!(
        "Do not repeat these calls unless something changed. Full capsule: fs_read(\"artifact:{hash_disp}\")."
    );

    let reserved = header.len()
        + 1
        + footer.len()
        + 2
        + findings_line.as_ref().map(|l| l.len() + 1).unwrap_or(0);
    if reserved > max_bytes {
        let minimal = format!("{header}\n{footer}\n");
        return if minimal.len() <= max_bytes {
            minimal
        } else {
            String::new()
        };
    }

    let mut body_budget = max_bytes.saturating_sub(reserved);
    let mut call_lines_rev: Vec<String> = Vec::new();
    let mut calls_total = 0usize;
    if let Some(calls) = value.get("tool_calls").and_then(Value::as_array) {
        calls_total = calls.len();
        let sub_header = format!("Already tried ({calls_total} call(s)):");
        let omitted_worst_case = format!(
            " … ({calls_total} earlier call(s) omitted for prompt budget; read full capsule artifact)"
        );
        let overhead = sub_header.len() + 1 + omitted_worst_case.len() + 1;
        if body_budget > overhead {
            body_budget = body_budget.saturating_sub(overhead);
            for call in calls.iter().rev().take(MAX_PROMPT_CALLS) {
                let args = call.get("args").and_then(Value::as_str).unwrap_or("");
                let artifact = call
                    .get("artifact")
                    .and_then(Value::as_str)
                    .map(|h| format!(" artifact={}", h.chars().take(12).collect::<String>()))
                    .unwrap_or_default();
                let mut line = format!(
                    " {}. {}{}{} → {}{}",
                    call.get("seq").and_then(Value::as_u64).unwrap_or(0),
                    call.get("tool").and_then(Value::as_str).unwrap_or("?"),
                    if args.is_empty() { "" } else { " " },
                    clip(args, 90),
                    call.get("gist").and_then(Value::as_str).unwrap_or("?"),
                    artifact
                );
                if let Some(brows) = call
                    .get("batch_rows")
                    .and_then(Value::as_array)
                    .filter(|a| !a.is_empty())
                {
                    for br in brows.iter().filter_map(Value::as_str).take(16) {
                        let sub = format!("\n    • {br}");
                        if line.len() + sub.len() + 1 > body_budget {
                            break;
                        }
                        line.push_str(&sub);
                    }
                }
                if line.len() + 1 > body_budget {
                    break;
                }
                body_budget = body_budget.saturating_sub(line.len() + 1);
                call_lines_rev.push(line);
            }
        }
    }
    call_lines_rev.reverse();

    loop {
        let mut lines = vec![header.clone()];
        if calls_total > 0 {
            lines.push(format!("Already tried ({calls_total} call(s)):"));
            if calls_total > call_lines_rev.len() {
                lines.push(format!(
                    " … ({} earlier call(s) omitted for prompt budget; read full capsule artifact)",
                    calls_total - call_lines_rev.len()
                ));
            }
            lines.extend(call_lines_rev.iter().cloned());
        }
        if let Some(ref fl) = findings_line {
            lines.push(fl.clone());
        }
        lines.push(footer.clone());
        let rendered = lines.join("\n") + "\n";
        if rendered.len() <= max_bytes {
            return rendered;
        }
        if !call_lines_rev.is_empty() {
            call_lines_rev.remove(0);
            continue;
        }
        let minimal = format!("{header}\n{footer}\n");
        return if minimal.len() <= max_bytes {
            minimal
        } else {
            String::new()
        };
    }
}

/// Capsules available for an intent, newest first, for the console.
pub fn capsule_index(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> BTreeMap<String, String> {
    let mut index = BTreeMap::new();
    let mut push = |role: &str, hash: &str| {
        if let Some(meta) = state.artifacts.get(hash)
            && meta.media_type == CAPSULE_MEDIA_TYPE
        {
            index.insert(role.to_string(), hash.to_string());
        }
    };
    if let Some(hash) = &intent.lineage_capsule_hash {
        push("last_attempt", hash);
    }
    if let Some(parent) = &intent.parent_intent_id
        && let Some(hash) = state
            .intents
            .get(parent)
            .and_then(|parent| parent.lineage_capsule_hash.as_deref())
    {
        push("parent", hash);
    }
    index
}
