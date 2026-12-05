//! Dual-Frequency AI-Native Mission Engine (Gen-3 + Gen-4 Holmes v4).
//!
//! Combines:
//! 1. **Tier 0 Deterministic Pre-Pass** (0 tokens): inspects targets and seeds
//!    initial `Explore` intents on the shared blackboard.
//! 2. **Interactive Lead Investigator** (Tier 2 strong model): converses with
//!    the human operator, absorbs mid-run steering between tool turns, drives
//!    deep business-logic modeling (`ProductModel -> Invariant -> Assumption -> Hypothesis`),
//!    and auto-compacts cleanly from `CaseStore::anchor()` + `blackboard()`.
//! 3. **Fast-Frequency Swarm Pool** (Tier 1 fast model for breadth `Explore`,
//!    automatically upgraded to Tier 2 strong model for `DeepDive` / `Chain` /
//!    `ProbeSynthesis`!): workers atomically claim intents with CAS fencing,
//!    honor `Sticky` affinity, and read focused `ScopedContextLens` projections.
//! 4. **Slow-Frequency Async Strategist** (Tier 2 strong model): wakes every N
//!    revisions without blocking workers to deduplicate/merge/prune intents,
//!    synthesize cross-branch `Primitive -> Gap` chain intents, and emit
//!    differential/probe-synthesis tasks.
//! 5. **Automatic Clean-Context Independent Verifier**: triggered on every
//!    `propose_finding` to run `VerificationSpec` deterministically with a
//!    distinct verifier identity.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, AssetProgramStore, CaseOperationalState, ChatMessage, ChatRole, CognitionNote,
    Event, Intent, IntentAffinity, IntentKind, IntentStatus, NoteKind, TargetSpec,
    VerificationReceipt,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::Result;
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, DeltaCallback, LlmMessage, LlmProvider, TokenUsage, ToolCall};
use crate::tools::{ExtraToolHandler, ToolContext, ToolExecutor};
use crate::web_intel::{LEAD_WEB_INTEL_RULE, worker_web_intel_paragraph};

const COMPACTION_THRESHOLD_MESSAGES: usize = 48;
const COMPACTION_THRESHOLD_CHARS: usize = 140_000;
const COMPACTION_TARGET_CHARS: usize = 84_000;
const COMPACTION_KEEP_TAIL: usize = 12;
const MAX_SHARED_RECON_CHARS: usize = 6_000;
const MAX_COMPACT_BLACKBOARD_CHARS: usize = 28_000;
const WORKER_INTENT_LEASE_MS: u64 = 300_000;

/// Cumulative token consumption snapshot exposed to `holmes-server` and live UI.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSnapshot {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub llm_calls: u64,
}

#[derive(Default)]
pub(crate) struct UsageTracker {
    input_tokens: AtomicU64,
    output_tokens: AtomicU64,
    llm_calls: AtomicU64,
}

impl UsageTracker {
    fn record(&self, usage: &TokenUsage) -> UsageSnapshot {
        let input = self
            .input_tokens
            .fetch_add(usage.input_tokens, Ordering::Relaxed)
            + usage.input_tokens;
        let output = self
            .output_tokens
            .fetch_add(usage.output_tokens, Ordering::Relaxed)
            + usage.output_tokens;
        let calls = self.llm_calls.fetch_add(1, Ordering::Relaxed) + 1;
        UsageSnapshot {
            input_tokens: input,
            output_tokens: output,
            llm_calls: calls,
        }
    }

    fn snapshot(&self) -> UsageSnapshot {
        UsageSnapshot {
            input_tokens: self.input_tokens.load(Ordering::Relaxed),
            output_tokens: self.output_tokens.load(Ordering::Relaxed),
            llm_calls: self.llm_calls.load(Ordering::Relaxed),
        }
    }
}

/// Estimate total character footprint of an LLM conversation history so compaction
/// triggers on token/byte pressure as well as message count.
pub fn estimate_history_chars(messages: &[LlmMessage]) -> usize {
    messages
        .iter()
        .map(|m| match m {
            LlmMessage::User { content } => content.len(),
            LlmMessage::Assistant { text, tool_calls } => {
                text.len()
                    + tool_calls
                        .iter()
                        .map(|tc| tc.name.len() + tc.arguments.to_string().len() + 16)
                        .sum::<usize>()
            }
            LlmMessage::ToolResult { name, content, .. } => name.len() + content.len() + 16,
        })
        .sum()
}

/// Fold oversized tool outputs before appending them to LLM context, preserving
/// head + tail excerpts and any captured `artifact_hash` so agents can inspect
/// full outputs on demand without blowing the context window.
pub fn fold_tool_output(content: &str, max_chars: usize) -> String {
    let total_chars = content.chars().count();
    if total_chars <= max_chars || max_chars < 256 {
        return content.to_string();
    }
    let head_len = ((max_chars * 7) / 12).max(64);
    let tail_len = ((max_chars * 3) / 12).max(32);
    let head: String = content.chars().take(head_len).collect();
    let tail: String = content
        .chars()
        .skip(total_chars.saturating_sub(tail_len))
        .collect();
    let omitted = total_chars.saturating_sub(head_len + tail_len);
    let artifact_hint = extract_artifact_hash(content)
        .map(|h| {
            format!(
                "; full output preserved in artifact_hash={h}. Use fs_read(path=\"artifact:{h}\", start_line=1, end_line=200) to paginate locally from CAS without re-requesting over the network."
            )
        })
        .unwrap_or_default();
    format!(
        "{head}\n\n... [TRUNCATED {omitted} chars of tool output to stay within context budget{artifact_hint}] ...\n\n{tail}"
    )
}

fn is_valid_cas_hash_token(raw: &str) -> bool {
    (12..=64).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_artifact_hash(content: &str) -> Option<String> {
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

/// Sliding-window context compaction that preserves the recent message tail cleanly
/// (never stranding an orphan `ToolResult` without its preceding `Assistant` tool call)
/// while enforcing a post-compaction byte budget so consecutive turns never thrash.
pub fn compact_history_sliding(
    history: &mut Vec<LlmMessage>,
    anchor_json: &str,
    blackboard_json: &str,
    shared_recon: &str,
    keep_tail: usize,
) {
    let mut start = history.len().saturating_sub(keep_tail);
    while start < history.len() && matches!(history[start], LlmMessage::ToolResult { .. }) {
        start += 1;
    }
    let mut tail = if start < history.len() {
        history.split_off(start)
    } else {
        Vec::new()
    };
    history.clear();

    let bb_clipped = fold_tool_output(blackboard_json, MAX_COMPACT_BLACKBOARD_CHARS);
    let recon_clipped = clip_head_tail(shared_recon, MAX_SHARED_RECON_CHARS);
    let mut summary = format!(
        "[CONTEXT COMPACTED — RECENT TAIL PRESERVED + AUTHORITATIVE STATE]\n\
         Anchor:\n{anchor_json}\n\
         Blackboard:\n{bb_clipped}"
    );
    if !recon_clipped.trim().is_empty() {
        summary.push_str("\nShared Workspace Recon:\n");
        summary.push_str(&recon_clipped);
    }

    // Shrink tail dynamically if retained messages + summary still exceed the post-compaction
    // target budget, preventing turn-by-turn compaction thrashing.
    while tail.len() > 2 && summary.len() + estimate_history_chars(&tail) > COMPACTION_TARGET_CHARS
    {
        tail.remove(0);
        while !tail.is_empty() && matches!(tail[0], LlmMessage::ToolResult { .. }) {
            tail.remove(0);
        }
    }

    history.push(LlmMessage::User { content: summary });
    history.extend(tail);
}

fn clip_head_tail(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars || max_chars < 128 {
        return text.to_string();
    }
    let head_len = (max_chars / 3).max(64);
    let tail_len = max_chars.saturating_sub(head_len + 48).max(64);
    let head: String = text.chars().take(head_len).collect();
    let tail: String = text.chars().skip(total.saturating_sub(tail_len)).collect();
    let omitted = total.saturating_sub(head_len + tail_len);
    format!("{head}\n... [+{omitted} chars omitted] ...\n{tail}")
}

/// Build a compact snapshot of shared files in `workspace/` plus `RECON_STATE.md` /
/// `recon_state.json` / `recon_*.md` (preserving BOTH initial header AND newest appended
/// entries at the tail) so all Swarm Workers and post-compaction Lead inherit live
/// credentials, cookies, tokens, and API route maps instead of restarting blind.
pub fn load_shared_workspace_snapshot(broker: &RuntimeBroker) -> String {
    let files = broker.fs_list(None).unwrap_or_default();
    let mut sections = Vec::new();
    if !files.is_empty() {
        let listed: Vec<String> = files.iter().take(40).cloned().collect();
        let extra = files.len().saturating_sub(listed.len());
        let suffix = if extra > 0 {
            format!(" (+{extra} more)")
        } else {
            String::new()
        };
        sections.push(format!("Workspace files: {}{}", listed.join(", "), suffix));
    }

    let mut remaining_budget = MAX_SHARED_RECON_CHARS;
    let mut recon_files: Vec<String> = Vec::new();
    for primary in ["RECON_STATE.md", "recon_state.json", "auth_profiles.json"] {
        if files.iter().any(|f| f == primary) {
            recon_files.push(primary.to_string());
        }
    }
    for f in &files {
        if (f.starts_with("recon_") || f.starts_with("RECON_"))
            && f.ends_with(".md")
            && !recon_files.iter().any(|existing| existing == f)
        {
            recon_files.push(f.clone());
        }
    }
    for candidate in recon_files.into_iter().take(4) {
        if remaining_budget < 256 {
            break;
        }
        if let Ok(raw) = broker.fs_read(&candidate, None, None)
            && !raw.trim().is_empty()
        {
            let clipped = clip_head_tail(raw.trim(), remaining_budget);
            remaining_budget = remaining_budget.saturating_sub(clipped.chars().count());
            sections.push(format!("--- {candidate} ---\n{clipped}"));
        }
    }
    let has_local_recon = files.iter().any(|f| f == "RECON_STATE.md");
    let has_local_auth = files.iter().any(|f| f == "auth_profiles.json");
    if let Some(prog_ctx) = sync_and_load_program_context(broker, !has_local_recon, !has_local_auth)
    {
        sections.push(prog_ctx);
    }
    if let Ok(st) = broker.store().read_arc() {
        let bans: Vec<&str> = st
            .policy
            .deny_rules
            .iter()
            .filter(|rule| rule.active)
            .map(|rule| rule.label.as_str())
            .collect();
        if !bans.is_empty() {
            sections.push(format!(
                "[OPERATOR HARD BANS — the runtime refuses every request to these paths, verification replays included]\n{}",
                bans.join(", ")
            ));
        }
        if !st.intents.is_empty()
            || !st.primitives.is_empty()
            || !st.gaps.is_empty()
            || !st.findings.is_empty()
        {
            sections.push(st.war_board_summary());
        }
    }
    sections.join("\n")
}

/// Bidirectionally syncs a Case's discovered assets, Scope targets, ProductModels, Invariants,
/// Primitives, DeadEnds, and shared credentials/recon with its parent `AssetProgram` (if linked),
/// returning a compact prompt overlay so sibling Cases under the same Asset share cognition live.
fn sync_and_load_program_context(
    broker: &RuntimeBroker,
    include_shared_recon: bool,
    include_shared_auth: bool,
) -> Option<String> {
    let state = broker.store().read_arc().ok()?;
    let program_id = state.program_id.as_deref()?;
    let root_dir = broker.store().directory().parent()?;
    let prog_store = AssetProgramStore::new(root_dir.join("platform/programs"));
    let prog = prog_store.sync_from_case(program_id, &state).ok()?;

    // Propagate any new Scope targets added by sibling Cases or at the AssetProgram level
    // into this Case's live authorized Scope — EXCEPT targets explicitly removed or rejected
    // by the Operator on this Case (`suppressed_target_keys` / `Rejected` assets), and respecting
    // `state.focus_targets` (`#100` Item 5) so focused Cases do not auto-pull unfocused siblings.
    let missing_targets: Vec<TargetSpec> = prog
        .targets
        .iter()
        .filter_map(|(k, raw_t)| {
            let norm_t = raw_t.clone().normalize_user_input();
            let norm_k = norm_t.canonical_key();
            let already_present = state.targets.contains_key(&norm_k)
                || state.targets.contains_key(k)
                || holmes_kernel::canonical_origin_dedup_key(&norm_t).is_some_and(|dk| {
                    state.targets.values().any(|ex| {
                        holmes_kernel::canonical_origin_dedup_key(ex).as_deref() == Some(&dk)
                    })
                });
            let suppressed = state.suppressed_target_keys.contains(&norm_k)
                || state.suppressed_target_keys.contains(k)
                || holmes_kernel::canonical_origin_dedup_key(&norm_t)
                    .is_some_and(|dk| state.suppressed_target_keys.contains(&dk));
            let rejected = state.discovered_assets.values().any(|a| {
                a.status == holmes_kernel::AssetPromotionStatus::Rejected && {
                    let ak = a.target.clone().normalize_user_input().canonical_key();
                    ak == norm_k || &a.target.canonical_key() == k
                }
            });
            let in_focus = state.is_target_spec_in_focus(&norm_t);
            (!already_present
                && !suppressed
                && !rejected
                && !state.is_target_excluded(&norm_t)
                && in_focus)
                .then_some(norm_t)
        })
        .collect();
    if !missing_targets.is_empty() {
        let _ = broker.store().update_targets(
            state.revision,
            missing_targets,
            Vec::new(),
            format!("[ProgramSync] Synced shared AssetProgram '{program_id}' scope"),
        );
    }

    let local_vault = broker.read_vault_auth_profiles_raw();
    let mut shared_auth = prog_store.read_shared_file(program_id, "auth_profiles.json");
    if shared_auth
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
        && let Some(ref lv) = local_vault
        && !lv.trim().is_empty()
    {
        let _ = prog_store.write_shared_file(program_id, "auth_profiles.json", lv);
        shared_auth = Some(lv.clone());
    } else if let Some(ref sa) = shared_auth
        && !sa.trim().is_empty()
        && local_vault.is_none()
    {
        let _ = broker.write_vault_auth_profiles(ActorRole::Runtime, "program-sync", sa, false);
    }

    let shared_recon = include_shared_recon
        .then(|| prog_store.read_shared_file(program_id, "RECON_STATE.md"))
        .flatten();
    let redacted_auth_for_prompt = if include_shared_auth {
        broker
            .fs_read("auth_profiles.json", None, None)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                shared_auth
                    .as_deref()
                    .and_then(|sa| serde_json::from_str::<serde_json::Value>(sa).ok())
                    .and_then(|v| holmes_runtime::normalize_vault_profiles_json(&v).ok())
                    .and_then(|entries| {
                        serde_json::to_string_pretty(
                            &holmes_runtime::build_redacted_projection_array(&entries),
                        )
                        .ok()
                    })
            })
    } else {
        None
    };
    Some(prog.format_shared_cognition_prompt(
        Some(&state.case_id),
        &state.focus_targets,
        shared_recon.as_deref(),
        redacted_auth_for_prompt.as_deref(),
    ))
}

#[cfg(test)]
pub(crate) fn sync_and_load_program_context_for_test(broker: &RuntimeBroker) -> Option<String> {
    sync_and_load_program_context(broker, true, true)
}

const MAX_TRACE_JSONL_BYTES: u64 = 16 * 1024 * 1024;

/// Ordered two-generation trace file paths (`[logs/trace.jsonl.1, logs/trace.1.jsonl, logs/trace.jsonl]`)
/// for lossless trace merging across rotations (`#83` v6 Phase 0.2).
pub fn case_trace_generation_paths(case_dir: &std::path::Path) -> [std::path::PathBuf; 3] {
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
pub fn read_merged_case_trace_lines(case_dir: &std::path::Path) -> Vec<String> {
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

/// Atomically append one JSON trace line + trailing `\n` in a single `write()` syscall on an
/// `O_APPEND` file descriptor (`0600` + `O_NOFOLLOW` on Unix) so concurrent Swarm Worker threads
/// never interleave `}{` payloads (`#100` Item 6).
pub fn append_case_trace_to_dir(
    case_dir: &std::path::Path,
    entry: &serde_json::Value,
    disable_rotation: bool,
) {
    let logs_dir = case_dir.join("logs");
    if std::fs::create_dir_all(&logs_dir).is_err() {
        return;
    }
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
    }
}

pub(crate) fn append_case_trace(broker: &RuntimeBroker, entry: &serde_json::Value) {
    let ws = broker.store().workspace_dir();
    let Some(case_dir) = ws.parent() else {
        return;
    };
    append_case_trace_to_dir(case_dir, entry, broker.trace_rotation_disabled());
}

const MAX_LEDGER_CHAT_BYTES: usize = 60_000;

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

fn preview_chars(s: &str, max: usize) -> String {
    if s.chars().count() > max {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}…")
    } else {
        s.to_string()
    }
}

#[derive(Clone)]
pub struct TieredModels {
    /// Tier 2 strong reasoning provider & model (Lead, Strategist, DeepDive/Chain/ProbeSynthesis).
    pub strong_provider: Arc<dyn LlmProvider>,
    pub strong_model: String,
    /// Tier 1 fast high-throughput provider & model (Swarm breadth `Explore` workers).
    pub fast_provider: Arc<dyn LlmProvider>,
    pub fast_model: String,
    /// Independent verifier model name (optional metadata stamped on verification receipts).
    pub verifier_model_label: Option<String>,
}

/// Feature switches flipped by `holmes eval-ablation` to measure what each Phase 4
/// subsystem contributes. Every switch defaults to `true`; an ablation arm turns
/// features off, never on. A switched-off feature is invisible to the agents (not in
/// prompts, not in the toolset) so the arm really runs the way the system did before
/// the feature existed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AblationSwitches {
    /// Endpoint coverage ledger surfaced in Worker / Strategist / Lead prompts and tools.
    pub endpoint_ledger: bool,
    /// Native concurrent `http_batch` tool (and the SOP text that points agents at it).
    pub http_batch: bool,
    /// Cross-Intent hot-context capsule injected into continuation / escalated intents
    /// (also governs Sticky Branch Worker hot-context continuation & warm browser slot retention).
    pub lineage_capsule: bool,
    /// 0-Token stall circuit breaker (script-error streak, zero-yield queue parking).
    pub stall_guard: bool,
    /// Managed background `Curator` pass when the active worker queue drains (`#84` Step 4).
    pub auto_curator: bool,
    /// Tier 2 narrative-blind adversarial LLM judge + `NeedsRepair` FN rescue (`#88`).
    pub blind_truth_gate: bool,
    /// Native `web_search` / `web_fetch` vulnerability-intel retrieval (`#90`). The Case
    /// policy's own opt-in still applies on top of this switch.
    pub web_intel: bool,
    /// 2D empirical `surface_key x risk_area` coverage ledger (`#95` Step 2).
    pub risk_coverage_ledger: bool,
    /// Case-private HTTP/HAR traffic search index (`#95` Step 3).
    pub traffic_search: bool,
}

impl AblationSwitches {
    /// Normal missions: everything on.
    pub fn all_on() -> Self {
        Self {
            endpoint_ledger: true,
            http_batch: true,
            lineage_capsule: true,
            stall_guard: true,
            auto_curator: true,
            blind_truth_gate: true,
            web_intel: true,
            risk_coverage_ledger: true,
            traffic_search: true,
        }
    }

    /// Alias of [`Self::all_on`].
    pub fn all_enabled() -> Self {
        Self::all_on()
    }

    /// Everything off (ablation baseline arm).
    pub fn all_off() -> Self {
        Self::default()
    }
}

#[derive(Clone)]
pub struct MissionConfig {
    pub models: TieredModels,
    pub enable_swarm: bool,
    pub enable_strategist: bool,
    pub enable_proxy: bool,
    pub strategist_cadence_revisions: u64,
    pub max_lead_turns_per_message: usize,
    pub max_worker_turns_per_intent: usize,
    pub auto_verify_findings: bool,
    /// Optional initial operator prompt auto-dispatched to Lead immediately on mission start.
    pub initial_prompt: Option<String>,
    /// Optional mission-specific instructions appended to Lead and Worker system prompts.
    pub system_prompt_appendix: Option<String>,
    /// Optional mission-scoped extra tools (e.g. target-range benchmark harnesses).
    pub extra_tools: Vec<Arc<dyn ExtraToolHandler>>,
    /// Ablation switches for the Phase 4 subsystems (defaults to all on).
    pub ablation: AblationSwitches,
    /// Search backend for `web_search` (`#90`): a provider-backed channel, or `None` for the
    /// key-free OSV / GitHub Advisories / NVD channel.
    pub web_intel: Option<Arc<dyn crate::web_intel::WebIntelBackend>>,
    /// Disable `trace.jsonl` overwrite rotation (`#83` Phase 0.2: set `true` in `eval-ablation`
    /// so long benchmark runs retain 100% lossless trace telemetry).
    pub disable_trace_rotation: bool,
    /// Wall-clock threshold in milliseconds (`default = 4h`) before an unclaimed open workstream
    /// emits a proactive `Event::DirectionDeferred` + Operator confirmation notice (`#99`).
    pub workstream_stall_notify_ms: u64,
}

impl MissionConfig {
    pub fn with_single_provider(provider: Arc<dyn LlmProvider>, model: impl Into<String>) -> Self {
        let model = model.into();
        Self {
            models: TieredModels {
                strong_provider: Arc::clone(&provider),
                strong_model: model.clone(),
                fast_provider: provider,
                fast_model: model.clone(),
                verifier_model_label: Some(model),
            },
            enable_swarm: true,
            enable_strategist: true,
            enable_proxy: false,
            strategist_cadence_revisions: 36,
            max_lead_turns_per_message: 40,
            max_worker_turns_per_intent: 20,
            auto_verify_findings: true,
            initial_prompt: None,
            system_prompt_appendix: None,
            extra_tools: Vec::new(),
            ablation: AblationSwitches::all_on(),
            web_intel: None,
            disable_trace_rotation: false,
            workstream_stall_notify_ms: crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
        }
    }
}

struct CancelOnDrop(watch::Sender<bool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

/// Live control handle owned by `holmes-server` or tests for a running Case mission.
#[derive(Clone)]
pub struct MissionHandle {
    broker: RuntimeBroker,
    mcp: McpRegistry,
    chat_tx: mpsc::Sender<String>,
    steer_tx: mpsc::Sender<String>,
    cancel_guard: Arc<CancelOnDrop>,
    verifier_model_label: Option<String>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    worker_inflight: Arc<AtomicUsize>,
    verifier_inflight: Arc<AtomicUsize>,
    curator_busy: Arc<std::sync::atomic::AtomicBool>,
    auto_repair_counts: Arc<std::sync::Mutex<BTreeMap<String, u8>>>,
    worker_ids: Arc<Vec<String>>,
    resume_pending: Arc<std::sync::atomic::AtomicBool>,
    tasks: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
}

impl MissionHandle {
    async fn apply_chat_bans_and_abort_tunnels(&self) {
        let newly_registered = crate::tools::sync_operator_ban_rules(&self.broker);
        if newly_registered.is_empty() {
            return;
        }
        if let Ok(st) = self.broker.store().read_arc() {
            for rule in &st.policy.deny_rules {
                if rule.active && rule.source == "chat" {
                    self.broker.abort_proxy_for_ban(rule).await;
                }
            }
        }
        record_system_reply(
            &self.broker,
            format!(
                "⛔ 已登记对话硬禁令（如需调整可在「禁令」面板解除）：{}",
                newly_registered.join(", ")
            ),
        );
    }

    /// Send a primary operator chat instruction to the Lead Investigator.
    pub async fn send_chat(&self, content: impl Into<String>) -> Result<ChatMessage> {
        let content = content.into();
        let ledger_content = clip_chat_for_ledger(&content, MAX_LEDGER_CHAT_BYTES);
        let msg = ChatMessage {
            id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
            role: ChatRole::Operator,
            content: ledger_content,
            steering: false,
            timestamp_ms: now_ms(),
            artifact_hashes: BTreeSet::new(),
        };
        let state =
            self.broker
                .store()
                .record_chat(ActorRole::Operator, "operator", msg.clone())?;
        let _ = self.broker.events().send(RuntimeEvent::ChatMessage {
            case_id: state.case_id.clone(),
            message: msg.clone(),
        });
        self.apply_chat_bans_and_abort_tunnels().await;
        self.lead_inflight.fetch_add(1, Ordering::SeqCst);
        if self.chat_tx.send(content).await.is_err() {
            let _ = self
                .lead_inflight
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    Some(v.saturating_sub(1))
                });
        }
        Ok(msg)
    }

    /// Dispatch a prompt directly to Lead without recording a duplicate `ChatMessage` on the ledger
    /// (e.g. resuming an unanswered Operator message typed before `MissionEngine::start`).
    pub async fn dispatch_unrecorded(&self, content: impl Into<String>) {
        self.lead_inflight.fetch_add(1, Ordering::SeqCst);
        if self.chat_tx.send(content.into()).await.is_err() {
            let _ = self
                .lead_inflight
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    Some(v.saturating_sub(1))
                });
        }
    }

    /// Wake Lead immediately when a paused Case transitions back to `Active` so queued operator
    /// guidance and interrupted reasoning resume live in the console without requiring manual chat.
    pub async fn notify_resumed(&self) {
        if !self.resume_pending.swap(true, Ordering::SeqCst) {
            self.dispatch_unrecorded(RESUME_SIGNAL_TOKEN).await;
        }
    }

    /// Inject mid-run steering guidance absorbed by Lead on its very next turn without restart.
    pub async fn steer(&self, content: impl Into<String>) -> Result<ChatMessage> {
        let content = content.into();
        let ledger_content = clip_chat_for_ledger(&content, MAX_LEDGER_CHAT_BYTES);
        let msg = ChatMessage {
            id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
            role: ChatRole::Operator,
            content: ledger_content,
            steering: true,
            timestamp_ms: now_ms(),
            artifact_hashes: BTreeSet::new(),
        };
        let state =
            self.broker
                .store()
                .record_chat(ActorRole::Operator, "operator", msg.clone())?;
        let _ = self.broker.events().send(RuntimeEvent::ChatMessage {
            case_id: state.case_id.clone(),
            message: msg.clone(),
        });
        self.apply_chat_bans_and_abort_tunnels().await;
        let _ = self.steer_tx.send(content).await;
        Ok(msg)
    }

    /// Inject an operator hint directly onto the shared blackboard for all workers & Strategist.
    pub fn inject_hint(&self, target: Option<String>, content: impl Into<String>) -> Result<()> {
        let note = CognitionNote {
            id: format!("hint-{}", &Uuid::new_v4().simple().to_string()[..10]),
            kind: NoteKind::OperatorHint,
            target,
            content: content.into(),
            artifact_hashes: BTreeSet::new(),
            calibrated_confirmed: None,
            recorded_at_revision: 0,
        };
        let state = self
            .broker
            .store()
            .record_note(ActorRole::Operator, "operator", note)?;
        let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: state.case_id.clone(),
            revision: state.revision,
        });
        Ok(())
    }

    /// Manually trigger clean-context independent verification for a finding.
    pub async fn verify_finding(&self, finding_id: &str) -> Result<VerificationReceipt> {
        let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
        let receipt = self
            .broker
            .run_verification(&verifier_id, self.verifier_model_label.clone(), finding_id)
            .await?;
        Ok(receipt)
    }

    pub fn stop(&self) {
        let _ = self.cancel_guard.0.send(true);
    }

    /// Signal stop and wait up to `timeout` for spawned Lead / Worker / Strategist tasks to exit,
    /// aborting any stragglers after `timeout`, releasing any still-claimed worker leases immediately,
    /// and closing all Case browser slots so an immediate `start()` never hangs or leaks (#48.3, #68.1, #68.2).
    pub async fn stop_and_wait(&self, timeout: Duration) {
        self.stop();
        let handles: Vec<tokio::task::JoinHandle<()>> = {
            let mut guard = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        if !handles.is_empty() {
            let deadline = tokio::time::Instant::now()
                .checked_add(timeout)
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(5));
            for mut h in handles {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    h.abort();
                    continue;
                }
                if tokio::time::timeout(rem, &mut h).await.is_err() {
                    h.abort();
                }
            }
        }
        // Release any Claimed intents still held by aborted workers of this run immediately (#68.1).
        reopen_claimed_intents_for_workers(&self.broker, &self.worker_ids);
        // Reap headless browser slots opened for this Case within a strict 3s bound (`#79.1`),
        // keeping operator-launched `browser_open_real` windows untouched (`close_real = false`).
        if let Ok(st) = self.broker.store().read_arc() {
            let _ = tokio::time::timeout(Duration::from_secs(3), async {
                for wid in self.worker_ids.iter() {
                    self.broker.browser_manager().close_actor_slots(wid).await;
                }
                self.broker
                    .browser_manager()
                    .close_actor_slots("lead")
                    .await;
                self.mcp
                    .close_case_chrome_hook_slots(&st.case_id, false)
                    .await;
            })
            .await;
        }
    }

    pub fn is_stopped(&self) -> bool {
        *self.cancel_guard.0.borrow()
    }

    pub fn usage(&self) -> UsageSnapshot {
        self.usage.snapshot()
    }

    /// True while Lead Investigator is actively processing a turn batch (or has a queued chat).
    pub fn is_lead_busy(&self) -> bool {
        self.lead_inflight.load(Ordering::SeqCst) > 0
    }

    /// True while Async Strategist is actively running a planning synthesis turn (#36).
    pub fn is_strategist_busy(&self) -> bool {
        self.strategist_inflight.load(Ordering::SeqCst) > 0
    }

    /// True while ANY actor (Lead, Strategist, Swarm Worker, Verifier, or Curator) is in flight (#72, #79.3).
    pub fn is_any_actor_busy(&self) -> bool {
        self.is_lead_busy()
            || self.is_strategist_busy()
            || self.worker_inflight.load(Ordering::SeqCst) > 0
            || self.verifier_inflight.load(Ordering::SeqCst) > 0
            || self.curator_busy.load(Ordering::SeqCst)
            || self
                .broker
                .store()
                .read_arc()
                .ok()
                .is_some_and(|s| get_curator_status(&s.case_id).running)
    }

    /// Snapshot per-finding reactive Micro-Curator auto-repair counts (`#94` Item 10).
    pub fn auto_repair_counts(&self) -> BTreeMap<String, u8> {
        self.auto_repair_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn reopen_claimed_intents_for_workers(broker: &RuntimeBroker, worker_ids: &[String]) {
    if worker_ids.is_empty() {
        return;
    }
    let Ok(st) = broker.store().read_arc() else {
        return;
    };
    let to_reopen: Vec<(String, String)> = st
        .intents
        .values()
        .filter_map(|ci| {
            let owner = ci.claimed_by.as_deref()?;
            (ci.status == IntentStatus::Claimed && worker_ids.iter().any(|w| w == owner))
                .then(|| (ci.id.clone(), owner.to_string()))
        })
        .collect();
    for (intent_id, owner) in to_reopen {
        let _ = broker
            .store()
            .settle_claimed_intent_cas(&owner, &intent_id, |next| {
                next.status = IntentStatus::Open;
                next.claimed_by = None;
                next.lease_expires_at_ms = None;
                next.parked_by_guard = false;
            });
    }
}

fn clear_stale_sticky_affinities(broker: &RuntimeBroker, active_worker_ids: &[String]) {
    let Ok(st) = broker.store().read_arc() else {
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let stale_ids: Vec<String> = st
        .intents
        .values()
        .filter_map(|ci| match &ci.affinity {
            IntentAffinity::Sticky { worker_id }
                if !active_worker_ids.iter().any(|w| w == worker_id)
                    && (matches!(ci.status, IntentStatus::Open | IntentStatus::Parked)
                        || (ci.status == IntentStatus::Claimed
                            && ci.lease_expires_at_ms.is_none_or(|exp| exp <= now))) =>
            {
                Some(ci.id.clone())
            }
            _ => None,
        })
        .collect();
    for iid in stale_ids {
        for _ in 0..4 {
            let Ok(cur) = broker.store().read_arc() else {
                break;
            };
            let Some(mut updated) = cur.intents.get(&iid).cloned() else {
                break;
            };
            if !matches!(updated.affinity, IntentAffinity::Sticky { .. }) {
                break;
            }
            updated.affinity = IntentAffinity::Stateless;
            let now_inner = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            if updated.status == IntentStatus::Claimed
                && updated
                    .lease_expires_at_ms
                    .is_none_or(|exp| exp <= now_inner)
            {
                updated.status = IntentStatus::Open;
                updated.claimed_by = None;
                updated.lease_expires_at_ms = None;
            }
            match broker.store().append_event(
                cur.revision,
                ActorRole::Runtime,
                "engine-startup",
                Event::IntentUpserted { intent: updated },
            ) {
                Ok(_) => break,
                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                Err(_) => break,
            }
        }
    }
}

pub struct MissionEngine;

impl MissionEngine {
    /// Launch a full Dual-Frequency AI-Native Mission for one Case.
    pub async fn start(
        broker: RuntimeBroker,
        mcp: McpRegistry,
        config: MissionConfig,
    ) -> Result<MissionHandle> {
        broker.set_disable_trace_rotation(config.disable_trace_rotation);
        if config.enable_proxy {
            let _ = broker.ensure_proxy().await?;
        }

        // Tier 0 deterministic pre-pass (0 LLM tokens): seed initial Explore intents if empty,
        // ensure newly added WebOrigins always have a high-priority baseline intent ahead of deep
        // dives (`#84` Step 3), normalize legacy Credential Vault schema, prune stale census/banned
        // Open intents, and boost Operator-pinned Goal intents to P0 priority!
        run_tier0_seed(&broker)?;
        ensure_origin_baseline_intents(&broker);
        crate::tools::enforce_hygiene_and_operator_bans_on_open_queue(&broker);

        // #83 Layer 3: Freeze the active platform evolution snapshot (`tuning.json`, `playbooks/`,
        // `operators/`) for the entire duration of this MissionEngine run and record `MissionStarted`.
        let frozen_evolution = Arc::new(
            broker
                .evolution_store()
                .and_then(|es| es.load_snapshot().ok())
                .unwrap_or_else(holmes_kernel::EvolutionSnapshot::default_seeded),
        );

        let executor = ToolExecutor::new(broker.clone(), mcp.clone())
            .with_extra_tools(config.extra_tools.clone())
            .with_ablation(config.ablation)
            .with_web_intel(config.web_intel.clone())
            .with_evolution_snapshot(Some(Arc::clone(&frozen_evolution)));
        let (chat_tx, chat_rx) = mpsc::channel::<String>(32);
        let (steer_tx, steer_rx) = mpsc::channel::<String>(32);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_guard = Arc::new(CancelOnDrop(cancel_tx));
        let usage = Arc::new(UsageTracker::default());
        if config.ablation.blind_truth_gate
            && config.models.strong_provider.supports_blind_truth_judge()
        {
            let judge = LlmSemanticTruthJudge::new(
                Arc::clone(&config.models.strong_provider),
                config.models.strong_model.clone(),
                Some(Arc::clone(&usage)),
            );
            broker.set_semantic_judge(Some(Arc::new(judge)));
        } else {
            broker.set_semantic_judge(None);
        }
        let lead_inflight = Arc::new(AtomicUsize::new(0));
        let strategist_inflight = Arc::new(AtomicUsize::new(0));
        let worker_inflight = Arc::new(AtomicUsize::new(0));
        let verifier_inflight = Arc::new(AtomicUsize::new(0));
        let curator_busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let auto_repair_counts: Arc<std::sync::Mutex<BTreeMap<String, u8>>> =
            Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let resume_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut spawned_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let mut worker_ids_vec: Vec<String> = Vec::new();
        let run_tag = Uuid::new_v4().simple().to_string()[..6].to_string();
        if broker
            .store()
            .read_arc()
            .is_ok_and(|st| st.operational_state != CaseOperationalState::Stopped)
        {
            let _ = broker.store().record_mission_started(
                ActorRole::Runtime,
                "mission-engine",
                format!("run-{run_tag}"),
                frozen_evolution.manifest.tuning_digest.clone(),
                serde_json::to_value(&frozen_evolution.tuning).unwrap_or(serde_json::Value::Null),
            );
        }
        let mission_case_id = broker
            .store()
            .read_arc()
            .map(|s| s.case_id.clone())
            .unwrap_or_else(|_| "holmes".into());
        let initial_prompt = config
            .initial_prompt
            .clone()
            .filter(|p| !p.trim().is_empty());

        // 1. Spawn Lead Investigator interactive loop.
        {
            let lead_exec = executor.clone();
            let lead_cfg = config.clone();
            let lead_cancel = cancel_rx.clone();
            let lead_usage = Arc::clone(&usage);
            let lead_inflight_cnt = Arc::clone(&lead_inflight);
            let lead_verifier_inflight = Arc::clone(&verifier_inflight);
            let lead_resume_pending = Arc::clone(&resume_pending);
            let lead_ses = format!("{mission_case_id}:lead-1");
            spawned_tasks.push(tokio::spawn(crate::provider::with_llm_session_id(
                lead_ses,
                async move {
                    run_lead_loop(
                        lead_exec,
                        lead_cfg,
                        chat_rx,
                        steer_rx,
                        lead_cancel,
                        lead_usage,
                        lead_inflight_cnt,
                        lead_verifier_inflight,
                        lead_resume_pending,
                    )
                    .await;
                },
            )));
        }

        // 2. Spawn Fast-Frequency Swarm Workers (respecting BoundaryPolicy::max_concurrent_workers).
        if config.enable_swarm {
            let worker_count = broker
                .store()
                .read_arc()
                .map(|s| s.policy.max_concurrent_workers.clamp(1, 16))
                .unwrap_or(2);
            for idx in 1..=worker_count {
                worker_ids_vec.push(format!("worker-{run_tag}-{idx}"));
            }
            clear_stale_sticky_affinities(&broker, &worker_ids_vec);
            let intent_failures: Arc<std::sync::Mutex<std::collections::HashMap<String, u32>>> =
                Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
            let guard: Arc<std::sync::Mutex<crate::stall_guard::GuardCache>> = Arc::new(
                std::sync::Mutex::new(crate::stall_guard::GuardCache::default()),
            );
            for worker_id in worker_ids_vec.iter().cloned() {
                let w_exec = executor.clone();
                let w_cfg = config.clone();
                let w_cancel = cancel_rx.clone();
                let w_usage = Arc::clone(&usage);
                let w_failures = Arc::clone(&intent_failures);
                let w_lead_inflight = Arc::clone(&lead_inflight);
                let w_worker_inflight = Arc::clone(&worker_inflight);
                let w_verifier_inflight = Arc::clone(&verifier_inflight);
                let w_guard = Arc::clone(&guard);
                let w_ses = format!("{mission_case_id}:{worker_id}");
                spawned_tasks.push(tokio::spawn(crate::provider::with_llm_session_id(
                    w_ses,
                    async move {
                        run_swarm_worker(
                            worker_id,
                            w_exec,
                            w_cfg,
                            w_cancel,
                            w_usage,
                            w_failures,
                            w_lead_inflight,
                            w_worker_inflight,
                            w_verifier_inflight,
                            w_guard,
                        )
                        .await;
                    },
                )));
            }
        } else {
            clear_stale_sticky_affinities(&broker, &[]);
        }

        // 3. Spawn Slow-Frequency Async Strategist (never blocks workers).
        if config.enable_strategist {
            let s_exec = executor.clone();
            let s_cfg = config.clone();
            let s_cancel = cancel_rx.clone();
            let s_usage = Arc::clone(&usage);
            let s_lead_inflight = Arc::clone(&lead_inflight);
            let s_inflight = Arc::clone(&strategist_inflight);
            let s_ses = format!("{mission_case_id}:strategist-1");
            spawned_tasks.push(tokio::spawn(crate::provider::with_llm_session_id(
                s_ses,
                async move {
                    run_async_strategist(
                        s_exec,
                        s_cfg,
                        s_cancel,
                        s_usage,
                        s_lead_inflight,
                        s_inflight,
                    )
                    .await;
                },
            )));
        }

        // 4. Spawn Managed Auto-Curator on queue-drain settlement (`#84` Step 4):
        //    strictly idle while Paused/Stopped, aborts immediately on Stop, and holds
        //    `CuratorJobStatus.running == true` (`is_any_actor_busy()`) until finished.
        if config.ablation.auto_curator {
            let c_broker = broker.clone();
            let c_cfg = config.clone();
            let c_cancel = cancel_rx.clone();
            let c_usage = Arc::clone(&usage);
            let c_lead = Arc::clone(&lead_inflight);
            let c_strat = Arc::clone(&strategist_inflight);
            let c_worker = Arc::clone(&worker_inflight);
            let c_ver = Arc::clone(&verifier_inflight);
            let c_busy = Arc::clone(&curator_busy);
            let c_repairs = Arc::clone(&auto_repair_counts);
            let c_ses = format!("{mission_case_id}:curator-1");
            spawned_tasks.push(tokio::spawn(crate::provider::with_llm_session_id(
                c_ses,
                async move {
                    run_managed_auto_curator(
                        c_broker, c_cfg, c_cancel, c_usage, c_lead, c_strat, c_worker, c_ver,
                        c_busy, c_repairs,
                    )
                    .await;
                },
            )));
        }

        let handle = MissionHandle {
            broker,
            mcp,
            chat_tx,
            steer_tx,
            cancel_guard,
            verifier_model_label: config.models.verifier_model_label,
            usage,
            lead_inflight,
            strategist_inflight,
            worker_inflight,
            verifier_inflight,
            curator_busy,
            auto_repair_counts,
            worker_ids: Arc::new(worker_ids_vec),
            resume_pending,
            tasks: Arc::new(std::sync::Mutex::new(spawned_tasks)),
        };

        if let Some(prompt) = initial_prompt
            && let Err(err) = handle.send_chat(prompt).await
        {
            tracing::warn!(error = %err, "Failed to dispatch initial Lead prompt");
        }

        Ok(handle)
    }
}

/// Tier 0 deterministic pre-pass: inspects declared targets with 0 LLM tokens
/// and seeds initial `Explore` intents if the blackboard is currently empty.
/// Multiple `HostPort` targets on the same host are consolidated into a single
/// unified host-level intent so multi-service targets (e.g. AD domain controllers)
/// share one coherent `ScopedContextLens` instead of fragmenting by port.
pub(crate) fn run_tier0_seed(broker: &RuntimeBroker) -> Result<()> {
    let state = broker.store().read_arc()?;
    if !state.intents.is_empty() {
        return Ok(());
    }

    let focus_set: BTreeSet<&str> = state.focus_targets.iter().map(String::as_str).collect();
    let has_focus_filter =
        !focus_set.is_empty() && state.targets.keys().any(|k| focus_set.contains(k.as_str()));

    let mut host_groups: BTreeMap<String, Vec<(String, Option<u16>)>> = BTreeMap::new();
    let mut other_targets: Vec<(String, TargetSpec)> = Vec::new();
    for (key, target) in &state.targets {
        if has_focus_filter && !focus_set.contains(key.as_str()) {
            continue;
        }
        if let TargetSpec::HostPort { host, port, .. } = target {
            host_groups
                .entry(host.to_ascii_lowercase())
                .or_default()
                .push((key.clone(), *port));
        } else {
            other_targets.push((key.clone(), target.clone()));
        }
    }

    let mut next_idx = 1usize;

    for (host, entries) in host_groups {
        let primary_key = entries
            .first()
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| host.clone());
        let ports: Vec<u16> = entries.iter().filter_map(|(_, p)| *p).collect();
        let (title, desc) = if ports.len() > 1 {
            let port_list = ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            (
                format!("Probe multi-service host {host} (ports: {port_list})"),
                format!(
                    "Enumerate and correlate all exposed services on host {host} across ports [{port_list}]; combine findings across protocols (e.g. SMB/LDAP/Kerberos/HTTP) before deep exploitation."
                ),
            )
        } else {
            (
                format!("Probe service on {primary_key}"),
                format!(
                    "Identify service protocol, banners, and attack surface on {host}:{:?}.",
                    ports.first().copied()
                ),
            )
        };
        let _ = broker.store().upsert_intent(
            ActorRole::Runtime,
            "tier0-seeder",
            Intent {
                id: format!("int-seed-{next_idx}"),
                title,
                description: desc,
                kind: IntentKind::Explore,
                affinity: IntentAffinity::Stateless,
                target: Some(primary_key),
                priority: 60,
                status: IntentStatus::Open,
                source_primitive_ids: BTreeSet::new(),
                fills_gap_ids: BTreeSet::new(),
                hypothesis_id: None,
                claimed_by: None,
                lease_expires_at_ms: None,
                merged_into: None,
                prune_reason: None,
                updated_at_revision: 0,
                ..Intent::default()
            },
        );
        next_idx += 1;
    }

    for (key, target) in other_targets {
        let (title, desc) = match &target {
            TargetSpec::Organization {
                name,
                aliases,
                icp_or_asn,
                notes,
                ..
            } => {
                let alias_hint = if aliases.is_empty() {
                    String::new()
                } else {
                    format!(" (aliases: {})", aliases.join(", "))
                };
                let icp_hint = icp_or_asn
                    .as_deref()
                    .map(|v| format!("; ICP/ASN hint: {v}"))
                    .unwrap_or_default();
                let extra = notes
                    .as_deref()
                    .map(|v| format!("; notes: {v}"))
                    .unwrap_or_default();
                (
                    format!("OSINT asset discovery & attribution for {name}"),
                    format!(
                        "Perform passive OSINT reconnaissance for organization '{name}'{alias_hint}{icp_hint}{extra}. Query approved OSINT sources (DNS/DoH, RDAP, HackerTarget, crt.sh, public filings/certs, MCP intel tools) with strict fast timeouts (`--connect-timeout 5 --max-time 12`, zero `sleep` retry loops if crt.sh times out or 502s) to discover root domains, subdomains, IPs, and web portals owned by the organization. Call `discover_asset` with concrete attribution evidence so high-confidence assets auto-promote into live Case Scope."
                    ),
                )
            }
            TargetSpec::DomainWildcard {
                pattern,
                exclude_hosts,
                ..
            } => {
                let excl = if exclude_hosts.is_empty() {
                    String::new()
                } else {
                    format!(" (STRICTLY EXCLUDE: {})", exclude_hosts.join(", "))
                };
                (
                    format!("Subdomain discovery & surface mapping for {pattern}"),
                    format!(
                        "Enumerate active subdomains and exposed web/API services matching authorized wildcard scope {pattern}{excl} via fast passive OSINT (`--connect-timeout 5 --max-time 12`, no `sleep` retry loops on slow crt.sh — pivot immediately to DNS/DoH, HackerTarget, or URLScan) and record concrete assets via `discover_asset` before deep vulnerability testing."
                    ),
                )
            }
            TargetSpec::WebOrigin { origin, .. } => (
                format!("Full-spectrum Web & API surface audit for {origin}"),
                format!(
                    "Run `web_surface_probe` on {origin} first to establish Soft-404 baseline, fingerprint WAF/stack, check `.js.map` SourceMap exposure, and extract frontend JS API routes & hardcoded keys/crypto. Audit ALL vulnerability classes & severities (unauthenticated config/info leaks, hardcoded JS secrets/ciphers, no-CAPTCHA login & username/tenant enumeration, session-in-URL, CORS/open-redirect, injection/XSS/SSRF, and `auth_profiles.json` access control). For origin-wide config/middleware/build defects (e.g. credentialed CORS reflection or dev-mode bundle/manifest leaks), set `granularity=\"origin_config\"` and `root_cause_key=\"origin://{origin}#<slug>\"` so sibling routes consolidate cleanly. IMMEDIATELY call `propose_finding` for every reproducible High/Medium/Low/Info security defect discovered — do NOT hold back pre-auth or medium/low findings if authenticated routes require credentials (`outcome=\"parked\"` only after logging all confirmed pre-auth findings!)."
                ),
            ),
            TargetSpec::Cidr { cidr, .. } => (
                format!("Discover active services in {cidr}"),
                format!("Enumerate live hosts and exposed services within authorized CIDR {cidr}."),
            ),
            TargetSpec::RepoPath { id, path, .. } => {
                let preview = broker
                    .fs_list(Some(&format!("repo:{id}")))
                    .map(|f| f.into_iter().take(25).collect::<Vec<_>>().join(", "))
                    .unwrap_or_default();
                (
                    format!("Audit architecture & security invariants of repo:{id}"),
                    format!(
                        "Inspect source repository at {path} (top files: {preview}); identify trust boundaries, auth/state invariants, and dangerous sinks."
                    ),
                )
            }
            TargetSpec::BinaryFile {
                id, path, format, ..
            } => (
                format!(
                    "Analyze binary:{id} ({})",
                    format.as_deref().unwrap_or("binary")
                ),
                format!(
                    "Inspect binary at {path} (checksec, imports, strings, parser entry points); identify memory/crypto/logic primitives."
                ),
            ),
            TargetSpec::ContainerLab { id, image, .. } => (
                format!("Investigate lab container:{id} ({image})"),
                format!("Assess target container lab {id} ({image}) against Case objective."),
            ),
            TargetSpec::HostPort { .. } => continue,
        };
        let seed_priority = match &target {
            TargetSpec::Organization { .. } => 85,
            TargetSpec::WebOrigin { .. } => 82,
            TargetSpec::DomainWildcard { .. } => 75,
            _ => 60,
        };
        let _ = broker.store().upsert_intent(
            ActorRole::Runtime,
            "tier0-seeder",
            Intent {
                id: format!("int-seed-{next_idx}"),
                title,
                description: desc,
                kind: IntentKind::Explore,
                affinity: IntentAffinity::Stateless,
                target: Some(key),
                priority: seed_priority,
                status: IntentStatus::Open,
                source_primitive_ids: BTreeSet::new(),
                fills_gap_ids: BTreeSet::new(),
                hypothesis_id: None,
                claimed_by: None,
                lease_expires_at_ms: None,
                merged_into: None,
                prune_reason: None,
                updated_at_revision: 0,
                ..Intent::default()
            },
        );
        next_idx += 1;
    }
    Ok(())
}

/// Deterministic front-loaded `WebOrigin` baseline scheduler (`#84` Step 3):
/// Whenever a `TargetSpec::WebOrigin` is present in Scope (including newly approved / added
/// origins when the blackboard already holds deep-dive intents on other targets) and has ZERO
/// covering intents yet, seeds a high-priority (`priority: 88`) baseline `Explore` intent so
/// origin-level characterization runs ahead of deep-dive queues.
pub fn ensure_origin_baseline_intents(broker: &RuntimeBroker) -> usize {
    let Ok(state) = broker.store().read_arc() else {
        return 0;
    };
    if state.operational_state == CaseOperationalState::Stopped {
        return 0;
    }
    let focus_set: BTreeSet<&str> = state.focus_targets.iter().map(String::as_str).collect();
    let has_focus_filter =
        !focus_set.is_empty() && state.targets.keys().any(|k| focus_set.contains(k.as_str()));

    let mut seeded = 0usize;
    let mut seen_origins: BTreeSet<String> = BTreeSet::new();
    for (key, target) in &state.targets {
        if has_focus_filter && !focus_set.contains(key.as_str()) {
            continue;
        }
        let Some(norm_orig) = holmes_kernel::canonical_origin_dedup_key(target) else {
            continue;
        };
        if !seen_origins.insert(norm_orig.clone()) {
            continue;
        }
        let covered = state.intents.values().any(|i| {
            i.target.as_deref() == Some(key.as_str())
                || i.target.as_deref() == Some(norm_orig.as_str())
                || i.target.as_deref().is_some_and(|t| {
                    holmes_kernel::extract_target_web_origins(t).contains(&norm_orig)
                        || holmes_kernel::canonical_origin_dedup_key(
                            &TargetSpec::Organization {
                                id: "probe".into(),
                                name: t.trim().to_string(),
                                aliases: Vec::new(),
                                icp_or_asn: None,
                                notes: None,
                            }
                            .normalize_user_input(),
                        )
                        .as_deref()
                            == Some(norm_orig.as_str())
                })
        });
        if covered {
            continue;
        }
        let slug: String = norm_orig
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(48)
            .collect();
        let intent_id = format!("int-origin-baseline-{slug}");
        if state.intents.contains_key(&intent_id) {
            continue;
        }
        if broker
            .store()
            .upsert_intent(
                ActorRole::Runtime,
                "origin-baseline-seeder",
                Intent {
                    id: intent_id,
                    title: format!("Origin baseline & environment characterization for {norm_orig}"),
                    description: format!(
                        "Run `web_surface_probe(origin=\"{norm_orig}\", check_cors=true)` first to establish Soft-404 baseline, CORS credentialed-reflection policy, and bundle/SourceMap inventory before deep endpoint testing. Register any origin-wide configuration or development-mode exposure once with `granularity=\"origin_config\"` and `root_cause_key=\"origin://{norm_orig}#<slug>\"`."
                    ),
                    kind: IntentKind::Explore,
                    affinity: IntentAffinity::Stateless,
                    target: Some(key.clone()),
                    priority: 88,
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .is_ok()
        {
            seeded += 1;
        }
    }
    seeded
}

struct InFlightGuard(Arc<AtomicUsize>);

impl InFlightGuard {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(counter))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let _ = self
            .0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                Some(v.saturating_sub(1))
            });
    }
}

/// Process-wide active foreground VIP LLM call counter (`Lead` + `Curator`) so background
/// Swarm Workers and Strategist courteously pause before initiating new LLM requests while
/// foreground interactive / curation work is running.
static GLOBAL_VIP_INFLIGHT: AtomicUsize = AtomicUsize::new(0);

struct VipInflightGuard;

impl VipInflightGuard {
    fn new() -> Self {
        GLOBAL_VIP_INFLIGHT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for VipInflightGuard {
    fn drop(&mut self) {
        let _ = GLOBAL_VIP_INFLIGHT.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            Some(v.saturating_sub(1))
        });
    }
}

const RESUME_SIGNAL_TOKEN: &str = "\x00__HOLMES_CASE_RESUMED__";

async fn run_lead_loop(
    executor: ToolExecutor,
    config: MissionConfig,
    mut chat_rx: mpsc::Receiver<String>,
    mut steer_rx: mpsc::Receiver<String>,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    verifier_inflight: Arc<AtomicUsize>,
    resume_pending: Arc<std::sync::atomic::AtomicBool>,
) {
    let broker = executor.broker().clone();
    // Hydrate prior completed Operator <-> Lead turns from the Case ledger so stopping and
    // restarting a mission preserves conversational continuity without duplicating any
    // trailing unanswered Operator message that is about to be dispatched.
    // Filter `System` messages BEFORE windowing and drop any leading `Assistant` turns so
    // `history` ALWAYS starts with `LlmMessage::User` as required by Anthropic (#48.5)!
    let mut history: Vec<LlmMessage> = broker
        .store()
        .read_arc()
        .map(|s| {
            let last_lead_idx = s
                .chat_messages
                .iter()
                .rposition(|m| m.role == ChatRole::Lead);
            let slice = match last_lead_idx {
                Some(idx) => &s.chat_messages[..=idx],
                None => &[],
            };
            let filtered: Vec<LlmMessage> = slice
                .iter()
                .filter_map(|m| match m.role {
                    ChatRole::Operator => Some(LlmMessage::User {
                        content: m.content.clone(),
                    }),
                    ChatRole::Lead => Some(LlmMessage::Assistant {
                        text: m.content.clone(),
                        tool_calls: Vec::new(),
                    }),
                    ChatRole::System => None,
                })
                .collect();
            let start = filtered.len().saturating_sub(16);
            let mut tail: Vec<LlmMessage> = filtered[start..].to_vec();
            while matches!(tail.first(), Some(LlmMessage::Assistant { .. })) {
                tail.remove(0);
            }
            tail
        })
        .unwrap_or_default();
    let mut last_injected_recon = String::new();
    let mut has_engaged = !history.is_empty();
    let mut paused_inbox: Vec<String> = Vec::new();
    let mut auto_wakeups_this_cycle = 0usize;
    let mut last_turn_finished_at = Instant::now();
    let (mut baseline_blocked_sig, mut baseline_breakthrough_sig) = broker
        .store()
        .read_arc()
        .map(|s| {
            let blocked = s
                .intents
                .values()
                .filter(|i| matches!(i.status, IntentStatus::Parked | IntentStatus::Exhausted))
                .count()
                + s.gaps
                    .values()
                    .filter(|g| g.status == holmes_kernel::GapStatus::Open)
                    .count();
            let breakthrough = s.primitives.len() + s.findings.len();
            (blocked, breakthrough)
        })
        .unwrap_or((0, 0));

    // Build static Lead system prompt ONCE so the LLM prefix remains byte-identical across
    // turns, preserving KV Prompt Caching instead of busting cache on every revision increment.
    let system = build_lead_system_prompt(
        &broker,
        config.enable_swarm,
        config.system_prompt_appendix.as_deref(),
        config
            .ablation
            .web_intel
            .then(|| executor.web_intel_channel())
            .flatten(),
    );
    let ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
    };

    loop {
        let can_auto_check = config.enable_swarm && has_engaged && auto_wakeups_this_cycle < 2;
        let incoming = tokio::select! {
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    lead_inflight.store(0, Ordering::SeqCst);
                    break;
                }
                continue;
            }
            Some(steer) = steer_rx.recv() => {
                auto_wakeups_this_cycle = 0;
                lead_inflight.fetch_add(1, Ordering::SeqCst);
                format!("[OPERATOR STEERING] {steer}")
            }
            Some(chat) = chat_rx.recv() => {
                if chat == RESUME_SIGNAL_TOKEN {
                    resume_pending.store(false, Ordering::SeqCst);
                }
                auto_wakeups_this_cycle = 0;
                chat
            }
            _ = tokio::time::sleep(Duration::from_millis(400)), if !paused_inbox.is_empty() && !resume_pending.load(Ordering::SeqCst) => {
                let is_active = broker
                    .store()
                    .read_arc()
                    .is_ok_and(|s| s.operational_state == CaseOperationalState::Active);
                if !is_active || resume_pending.load(Ordering::SeqCst) {
                    continue;
                }
                auto_wakeups_this_cycle = 0;
                lead_inflight.fetch_add(1, Ordering::SeqCst);
                RESUME_SIGNAL_TOKEN.to_string()
            }
            _ = tokio::time::sleep(Duration::from_millis(1800)), if can_auto_check => {
                let _ = crate::stall_guard::detect_and_notify_stalled_workstreams(
                    &broker,
                    now_ms(),
                    config.workstream_stall_notify_ms,
                );
                if last_turn_finished_at.elapsed() < Duration::from_millis(1600) {
                    continue;
                }
                let Some(checkpoint_msg) = check_autonomous_lead_wakeup(
                    &broker,
                    &mut baseline_blocked_sig,
                    &mut baseline_breakthrough_sig,
                ) else {
                    continue;
                };
                auto_wakeups_this_cycle += 1;
                lead_inflight.fetch_add(1, Ordering::SeqCst);
                checkpoint_msg
            }
            else => {
                lead_inflight.store(0, Ordering::SeqCst);
                break;
            }
        };

        has_engaged = true;
        let _inflight_guard = InFlightGuard(Arc::clone(&lead_inflight));

        if let Ok(state) = broker.store().read_arc()
            && state.operational_state != CaseOperationalState::Active
        {
            if state.operational_state == CaseOperationalState::Paused
                && incoming != RESUME_SIGNAL_TOKEN
            {
                paused_inbox.push(incoming);
                if paused_inbox.len() == 1 {
                    record_system_reply(
                        &broker,
                        "Case is currently paused — your directive is queued and will execute automatically as soon as you click Resume."
                            .into(),
                    );
                }
            }
            continue;
        }

        let incoming = if incoming == RESUME_SIGNAL_TOKEN {
            auto_wakeups_this_cycle = 0;
            if paused_inbox.is_empty() {
                "[CASE RESUMED] Case resumed by operator. Inspect `[LIVE ATTACK GRAPH WAR-BOARD]` and `RECON_STATE.md`, summarize live progress (including `### 被搁置方向`) for the operator, register any confirmed defects not yet in `findings`, and continue full-spectrum assessment."
                    .to_string()
            } else {
                let queued = std::mem::take(&mut paused_inbox).join("\n\n");
                format!("[CASE RESUMED — QUEUED OPERATOR DIRECTIVES]\n{queued}")
            }
        } else if !paused_inbox.is_empty() {
            let mut all = std::mem::take(&mut paused_inbox);
            all.push(incoming);
            format!(
                "[CASE RESUMED — QUEUED OPERATOR DIRECTIVES]\n{}",
                all.join("\n\n")
            )
        } else {
            incoming
        };
        let is_periodic_sitrep_turn = auto_wakeups_this_cycle > 0
            || incoming.starts_with("[CASE RESUMED]")
            || incoming.starts_with("[AUTONOMOUS CHECKPOINT")
            || incoming.contains("战报")
            || incoming.contains("进展")
            || incoming.to_ascii_lowercase().contains("sitrep")
            || incoming.to_ascii_lowercase().contains("status");

        // Purge any already-queued Open intents newly banned by the Operator and boost Goal intents!
        crate::tools::enforce_hygiene_and_operator_bans_on_open_queue(&broker);

        // Attach fresh shared workspace recon delta onto the new turn's user message when
        // workers updated `RECON_STATE.md` since Lead's last turn — without mutating `system`.
        let recon_now = load_shared_workspace_snapshot(&broker);
        let turn_msg = if !recon_now.is_empty() && recon_now != last_injected_recon {
            last_injected_recon = recon_now.clone();
            format!("{incoming}\n\n[SHARED WORKSPACE SNAPSHOT]\n{recon_now}")
        } else {
            incoming
        };
        history.push(LlmMessage::User { content: turn_msg });
        let _ = executor.mcp().all_tools().await;
        let mut empty_retries = 0usize;
        let mut rate_limit_retries = 0usize;
        let mut lead_replied_or_aborted = false;
        let mut absorbed_chat_guards: Vec<InFlightGuard> = Vec::new();
        let mut turn = 0usize;
        let mut turn_budget = if config.enable_swarm && config.max_lead_turns_per_message > 8 {
            8
        } else {
            config.max_lead_turns_per_message
        };

        while turn < turn_budget {
            let cur_turn = turn;
            turn += 1;
            if *cancel_rx.borrow() {
                lead_replied_or_aborted = true;
                break;
            }
            if let Ok(st_cur) = broker.store().read_arc()
                && st_cur.operational_state != CaseOperationalState::Active
            {
                if st_cur.operational_state == CaseOperationalState::Paused {
                    paused_inbox.push(
                        "Continue from the previous interrupted Lead turn and incorporate any new Attack Graph / RECON_STATE.md updates."
                            .into(),
                    );
                    record_system_reply(
                        &broker,
                        "Case paused mid-run — Lead yielded cleanly between steps and will resume automatically when you click Resume."
                            .into(),
                    );
                }
                lead_replied_or_aborted = true;
                break;
            }
            // Absorb any queued mid-run steering OR live operator chat messages BEFORE invoking the LLM again.
            while let Ok(steer) = steer_rx.try_recv() {
                history.push(LlmMessage::User {
                    content: format!("[MID-RUN OPERATOR STEERING] {steer}"),
                });
            }
            while let Ok(chat_mid) = chat_rx.try_recv() {
                absorbed_chat_guards.push(InFlightGuard(Arc::clone(&lead_inflight)));
                if chat_mid == RESUME_SIGNAL_TOKEN {
                    resume_pending.store(false, Ordering::SeqCst);
                    continue;
                }
                auto_wakeups_this_cycle = 0;
                turn_budget = turn_budget.max(turn.saturating_add(8));
                history.push(LlmMessage::User {
                    content: format!("[LIVE OPERATOR MESSAGE] {chat_mid}"),
                });
            }

            // Mid-loop sliding-window compaction so long 60-turn sessions NEVER overflow LLM context!
            let mut compacted_this_turn = false;
            if (history.len() >= COMPACTION_THRESHOLD_MESSAGES
                || estimate_history_chars(&history) >= COMPACTION_THRESHOLD_CHARS)
                && let Ok(bb) = broker.store().blackboard()
            {
                let anchor = broker
                    .store()
                    .anchor()
                    .and_then(|a| Ok(serde_json::to_string(&a)?))
                    .unwrap_or_default();
                let compact = serde_json::to_string(&bb).unwrap_or_default();
                let shared_recon = load_shared_workspace_snapshot(&broker);
                last_injected_recon = shared_recon.clone();
                compact_history_sliding(
                    &mut history,
                    &anchor,
                    &compact,
                    &shared_recon,
                    COMPACTION_KEEP_TAIL,
                );
                compacted_this_turn = true;
            }

            let case_id = broker
                .store()
                .read_arc()
                .map(|s| s.case_id.clone())
                .unwrap_or_default();
            if !case_id.is_empty() {
                let _ = broker.events().send(RuntimeEvent::AgentProgress {
                    case_id: case_id.clone(),
                    actor: ActorRole::Lead,
                    actor_id: ctx.actor_id.clone(),
                    phase: format!("lead_turn_{}", cur_turn + 1),
                    detail: "reasoning".into(),
                });
            }

            let delta_cb: DeltaCallback = {
                let events = broker.events().clone();
                let cid = case_id.clone();
                let aid = ctx.actor_id.clone();
                Arc::new(move |chunk: &str| {
                    if !cid.is_empty() && !chunk.is_empty() {
                        let _ = events.send(RuntimeEvent::ChatDelta {
                            case_id: cid.clone(),
                            actor_id: aid.clone(),
                            delta: chunk.to_string(),
                        });
                    }
                })
            };

            let cur_tools_state = broker.store().read_arc().unwrap_or_default();
            let tools = if config.enable_swarm {
                executor.definitions_for_swarm_supervisor_context(
                    &ctx,
                    &cur_tools_state,
                    config.ablation,
                )
            } else {
                executor.definitions_for_context(&ctx, &cur_tools_state, config.ablation)
            };
            let prompt_chars = system.len() + estimate_history_chars(&history);
            let call_started = Instant::now();
            let req = ChatRequest {
                model: config.models.strong_model.clone(),
                system: system.clone(),
                messages: history.clone(),
                tools,
                temperature: Some(0.2),
                max_tokens: Some(16384),
            };
            let _vip_guard = VipInflightGuard::new();
            let resp = match crate::provider::with_vip_llm_priority(
                config
                    .models
                    .strong_provider
                    .complete_streaming(req, Some(delta_cb)),
            )
            .await
            {
                Ok(r) => {
                    record_and_emit_usage(&broker, &usage, &r.usage);
                    let tc_names: Vec<&str> =
                        r.tool_calls.iter().map(|t| t.name.as_str()).collect();
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "llm_call",
                            "actor": "lead",
                            "actor_id": ctx.actor_id,
                            "model": config.models.strong_model,
                            "turn": cur_turn + 1,
                            "latency_ms": call_started.elapsed().as_millis() as u64,
                            "input_tokens": r.usage.input_tokens,
                            "output_tokens": r.usage.output_tokens,
                            "prompt_chars": prompt_chars,
                            "tool_calls": tc_names,
                            "text_preview": preview_chars(r.text.trim(), 160),
                            "compacted": compacted_this_turn,
                            "error": null,
                        }),
                    );
                    r
                }
                Err(err) => {
                    let err_str = err.to_string();
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "llm_call",
                            "actor": "lead",
                            "actor_id": ctx.actor_id,
                            "model": config.models.strong_model,
                            "turn": cur_turn + 1,
                            "latency_ms": call_started.elapsed().as_millis() as u64,
                            "input_tokens": 0,
                            "output_tokens": 0,
                            "prompt_chars": prompt_chars,
                            "tool_calls": [],
                            "text_preview": "",
                            "compacted": compacted_this_turn,
                            "error": err_str,
                        }),
                    );
                    let is_rate_limited = err_str.contains("429")
                        || err_str.contains("Too Many Requests")
                        || err_str.contains("1305");
                    if is_rate_limited && rate_limit_retries < 2 && !*cancel_rx.borrow() {
                        rate_limit_retries += 1;
                        turn = cur_turn; // re-run this exact turn while holding `lead_inflight` VIP priority!
                        tokio::time::sleep(Duration::from_secs(4 * rate_limit_retries as u64))
                            .await;
                        continue;
                    }
                    record_system_reply(&broker, format!("Lead LLM error: {err_str}"));
                    lead_replied_or_aborted = true;
                    break;
                }
            };

            // Guard against reasoning-exhausted empty responses (empty text + no tool_calls):
            // never pollute history with an empty Assistant message; retry cleanly up to twice.
            if resp.text.trim().is_empty() && resp.tool_calls.is_empty() {
                if empty_retries < 2 {
                    empty_retries += 1;
                    history.push(LlmMessage::User {
                        content: "[SYSTEM] Your previous response produced empty content and no tool calls (reasoning token budget likely exhausted). Emit a concrete tool call or concise conclusion directly.".into(),
                    });
                    continue;
                }
                record_system_reply(
                    &broker,
                    "Lead LLM returned empty content across 3 attempts (provider filter or reasoning token exhaustion). Please retry or adjust model settings."
                        .into(),
                );
                lead_replied_or_aborted = true;
                break;
            }
            empty_retries = 0;

            history.push(LlmMessage::Assistant {
                text: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
            });

            if resp.tool_calls.is_empty() {
                record_lead_reply_with_sitrep(&broker, resp.text, is_periodic_sitrep_turn);
                lead_replied_or_aborted = true;
                break;
            }

            let mut cancelled_in_batch = false;
            for (tc_idx, tc) in resp.tool_calls.iter().enumerate() {
                if *cancel_rx.borrow() {
                    for skipped in &resp.tool_calls[tc_idx..] {
                        history.push(LlmMessage::ToolResult {
                            tool_call_id: skipped.id.clone(),
                            name: skipped.name.clone(),
                            content: "{\"error\":\"mission stopped before tool execution\"}".into(),
                            is_error: true,
                        });
                    }
                    cancelled_in_batch = true;
                    break;
                }
                emit_tool_call_started(&broker, &ctx.actor_id, tc);
                let tool_started = Instant::now();
                let out = if tc.name == "dispatch_curator" {
                    let focus = tc
                        .arguments
                        .get("focus")
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned);
                    let case_id_now = broker
                        .store()
                        .read_arc()
                        .map(|s| s.case_id.clone())
                        .unwrap_or_default();
                    if !case_id_now.is_empty()
                        && !try_claim_curator_job(
                            &case_id_now,
                            "Lead 已唤醒漏洞编审官 Curator，准备启动归并润色…",
                        )
                    {
                        crate::tools::ToolExecutionOutput {
                            content: json!({
                                "dispatched": false,
                                "already_running": true,
                                "actor": "curator-1",
                                "note": "Curator is already running in the background for this Case; wait for its completion banner."
                            })
                            .to_string(),
                            is_error: false,
                            proposed_finding_id: None,
                        }
                    } else {
                        let broker_bg = broker.clone();
                        let prov_bg = Arc::clone(&config.models.strong_provider);
                        let model_bg = config.models.strong_model.clone();
                        let fast_fb = Some((
                            Arc::clone(&config.models.fast_provider),
                            config.models.fast_model.clone(),
                        ));
                        let ver_label_bg = config.models.verifier_model_label.clone();
                        let usage_bg = Arc::clone(&usage);
                        let claimed_cid = (!case_id_now.is_empty()).then_some(case_id_now);
                        let ver_inflight_bg = Arc::clone(&verifier_inflight);
                        tokio::spawn(async move {
                            let _ = run_curator_pass_internal(
                                broker_bg,
                                prov_bg,
                                model_bg,
                                fast_fb,
                                ver_label_bg,
                                focus,
                                Some(usage_bg),
                                true,
                                claimed_cid,
                                false,
                                Some(ver_inflight_bg),
                            )
                            .await;
                        });
                        crate::tools::ToolExecutionOutput {
                            content: json!({
                                "dispatched": true,
                                "actor": "curator-1",
                                "note": "Curator (`ActorRole::Curator`) has been launched asynchronously on the VIP priority lane to deduplicate, consolidate, repair verification specs, and polish all findings. You may reply concisely to the Operator immediately."
                            })
                            .to_string(),
                            is_error: false,
                            proposed_finding_id: None,
                        }
                    }
                } else if config.enable_swarm {
                    executor
                        .execute_swarm_supervisor_only(&ctx, &tc.name, tc.arguments.clone())
                        .await
                } else {
                    executor.execute(&ctx, &tc.name, tc.arguments.clone()).await
                };
                let lead_max_out = executor
                    .effective_tuning()
                    .resolve_for_model(&config.models.strong_model)
                    .max_tool_output_chars;
                let folded_content = fold_tool_output(&out.content, lead_max_out);
                let was_folded = folded_content.len() < out.content.len()
                    || out.content.contains("chars omitted] ...");
                append_case_trace(
                    &broker,
                    &json!({
                        "ts_ms": now_ms(),
                        "kind": "tool_exec",
                        "actor": "lead",
                        "actor_id": ctx.actor_id,
                        "tool_name": tc.name,
                        "args_preview": preview_chars(&tc.arguments.to_string(), 160),
                        "duration_ms": tool_started.elapsed().as_millis() as u64,
                        "is_error": out.is_error,
                        "output_chars": out.content.len(),
                        "folded": was_folded,
                        "artifact_hash": extract_artifact_hash(&out.content),
                        "error_preview": if out.is_error { Some(preview_chars(&out.content, 200)) } else { None },
                    }),
                );
                if let Some(fid) = out.proposed_finding_id
                    && config.auto_verify_findings
                {
                    spawn_independent_verifier(
                        broker.clone(),
                        config.models.verifier_model_label.clone(),
                        fid,
                        Some(Arc::clone(&verifier_inflight)),
                    );
                }
                history.push(LlmMessage::ToolResult {
                    tool_call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    content: folded_content,
                    is_error: out.is_error,
                });
            }
            if cancelled_in_batch {
                lead_replied_or_aborted = true;
                break;
            }
        }

        if !lead_replied_or_aborted {
            let mut settled_with_summary = false;
            if turn_budget >= 4 && !*cancel_rx.borrow() {
                history.push(LlmMessage::User {
                    content: "[SUPERVISOR MANDATORY SETTLEMENT — ALL TOOLS DISABLED] 本轮编排步数已达上限。请立即直接用简明中文向操作员汇报：(1) 当前关键进展与已确认发现；(2) 已为你置顶派发给后台 Swarm Worker 接力执行的任务清单；(3) `### 被搁置方向`（列出当前被降级、暂缓或停摆的测试方向及原因，若无则明确写无）。".into(),
                });
                let settle_req = ChatRequest {
                    model: config.models.strong_model.clone(),
                    system: system.clone(),
                    messages: history.clone(),
                    tools: Vec::new(),
                    temperature: Some(0.2),
                    max_tokens: Some(8192),
                };
                let _vip = VipInflightGuard::new();
                if let Ok(Ok(settle_resp)) = tokio::time::timeout(
                    Duration::from_secs(60),
                    crate::provider::with_vip_llm_priority(
                        config.models.strong_provider.complete(settle_req),
                    ),
                )
                .await
                {
                    record_and_emit_usage(&broker, &usage, &settle_resp.usage);
                    let txt = settle_resp.text.trim().to_string();
                    if !txt.is_empty() {
                        history.push(LlmMessage::Assistant {
                            text: txt.clone(),
                            tool_calls: Vec::new(),
                        });
                        record_lead_reply_with_sitrep(&broker, txt, true);
                        settled_with_summary = true;
                    }
                }
            }
            if !settled_with_summary {
                record_lead_reply_with_sitrep(
                    &broker,
                    format!(
                        "已完成本轮 {} 步主控调度与证据落盘，后台 Swarm Worker 正继续并发推进任务队列（如需补充指令或追问某条链路可随时发送消息）。",
                        turn_budget
                    ),
                    true,
                );
            }
        }

        last_turn_finished_at = Instant::now();
        if let Ok(st) = broker.store().read_arc() {
            baseline_blocked_sig = st
                .intents
                .values()
                .filter(|i| matches!(i.status, IntentStatus::Parked | IntentStatus::Exhausted))
                .count()
                + st.gaps
                    .values()
                    .filter(|g| g.status == holmes_kernel::GapStatus::Open)
                    .count();
            baseline_breakthrough_sig = st.primitives.len() + st.findings.len();
        }
    }
}

/// Inputs of the Worker system prompt, kept explicit so the prompt can be built and
/// compared in tests: the ablation baseline arm must stay byte-identical to the text
/// that shipped before Phase 4.
pub(crate) struct WorkerPromptInput<'a> {
    pub worker_id: &'a str,
    pub intent_id: &'a str,
    pub kind: IntentKind,
    pub lens_json: &'a str,
    pub intent_ws_rel: &'a str,
    pub playbook_and_handoff: &'a str,
    pub shared_workspace: &'a str,
    pub appendix: Option<&'a str>,
    /// `http_batch` ablation switch: selects the probing SOP.
    pub http_batch: bool,
    /// Endpoint coverage brief (already budgeted); `None` when the switch is off.
    pub endpoint_brief: Option<&'a str>,
    /// Rendering of what earlier attempts on this line already did; `None` when the
    /// lineage switch is off or nothing was handed on.
    pub lineage_capsule: Option<&'a str>,
    /// `#90`: web-intel discipline when the tools are available, plus the execution-gate note
    /// while it is in force; `None` when neither applies (the pre-#90 prompt).
    pub web_intel: Option<&'a str>,
}

pub(crate) const WORKER_SOP_PROBING_BASELINE: &str = "3. Automated Baseline & Concurrent Enumeration (NEVER click 1-by-1!):\n\
- Start with `web_surface_probe` AND `shell_exec(command=\"python3\", args=[\"tools/holmes_auto_enum.py\", \"<origin>\", \"--extra\", \"<js_routes>\"])` \
when mapping a fresh host (Case `upstream_proxy` is automatically injected into native HTTP, EgressProxy, and Python/curl env vars!).\n\
- Whenever testing >=5 API routes, GraphQL object/field matrices, or custom target crypto (`httpEncrypt`), \
**WRITE AN AUTOMATED PYTHON TOOL** via `crystallize_tool(id=\"...\", entrypoint=\"..._enum.py\", script=\"...\", run_now_args=[...])` using \
`ThreadPoolExecutor` + Soft-404 deduplication! Switch strategy after 3 consecutive failures with the same params.\n";

/// Item 3 with the native batch tool: every request stays inside the broker gates and
/// the endpoint ledger, and a custom script's traffic is receipted instead of invisible.
pub(crate) const WORKER_SOP_PROBING_HTTP_BATCH: &str = "3. Structured Concurrent Probing (NEVER click 1-by-1!):\n\
- Start with `web_surface_probe`, then `read_endpoint_coverage` to see which endpoints are known but \
never requested and which were only ever tried under one identity.\n\
- For >=5 routes, parameter permutations, or role matrices use `http_batch` (<= 64 gated, captured requests \
per call, all folded into the endpoint ledger); keep `http_request` for one-off confirmations and anything \
that needs interactive approval.\n\
- Only when the target needs custom signing, encryption, or multi-step stateful logic, write an automated \
tool via `crystallize_tool(id=\"...\", entrypoint=\"..._enum.py\", script=\"...\", run_now_args=[...])` and make it call \
`holmes_http.request(...)` (`import holmes_http` works from any script) so its requests reach the endpoint \
ledger as self-reported evidence. Switch strategy after 3 consecutive failures with the same params.\n";

pub(crate) fn build_worker_system_prompt(input: &WorkerPromptInput) -> String {
    let probing_sop = if input.http_batch {
        WORKER_SOP_PROBING_HTTP_BATCH
    } else {
        WORKER_SOP_PROBING_BASELINE
    };
    // Named format arguments of the literal below.
    let (worker_id, intent_ws_rel, lens_json) =
        (input.worker_id, input.intent_ws_rel, input.lens_json);
    let mut system = format!(
        "You are Holmes v4 Veteran Specialist `{worker_id}` executing ONLY Intent `{}` ({:?}).\n\
         Field SOP (strictly enforced — zero ceremony, maximum signal):\n\
         1. Strict Single-Mandate & Anti-Archaeology Discipline (`<= 2` local reads MAX!): Execute ONLY this assigned Intent (`{}`). \
            Spend AT MOST 2 turns reading local workspace files before firing live target probes — **NEVER run `ls`/`grep`/`python` archaeology loops across old `intents/*` folders or 10MB JSON dumps!** \
            If you spot clues for out-of-mandate endpoints, append `[LEAD-FOR-PLANNER] <1-line clue>` to `RECON_STATE.md` (`mode=\"append\"`) and stay focused (NEVER propose statistical population census tasks!).\n\
         2. Read-Only Probing vs Destructive Mutation Boundary:\n\
            - Operator 'no insert / no harm' constraints forbid **destructive writes, record deletion, password resets, and account lockouts ONLY**.\n\
            - **Minimal read-only data queries / exports (`pageSize=1` / `limit=1`) ARE REQUIRED** to verify GraphQL/API data exposure, field-level authz, and cross-account IDOR — NEVER self-censor into sending only malformed missing-parameter error packets!\n\
         {probing_sop}4. One-Proof-Per-Root-Cause & Zero Negative Findings:\n\
            - Confirm a real live trigger vs SPA Soft-404 (`soft_404_hint`) or WAF block (`waf_warning`), then IMMEDIATELY submit confirmed defects (`critical`..`info`) via `propose_finding`.\n\
            - **One reproducible sample proves the bug** — NEVER run tenant-wide population censuses! NEVER file non-vulnerabilities / enforced controls (`-negative`) via `propose_finding` (use `record_dead_end` or `RECON_STATE.md` `[OBSERVED]` notes instead).\n\
            - Store any newly acquired login cookies/tokens via `save_auth_profile(role=..., header_name=..., header_value=...)` — NEVER overwrite `auth_profiles.json` with a custom dict!\n\
         5. Bundled Interactive Browser & JS Hooks (`mcp__chrome-hook__*`):\n\
            - Launch isolated Chromium via `mcp__chrome-hook__browser_launch(start_url=\"...\")` (your private slot `{worker_id}`, proxy, and `crypto_log.js`/`xhr_log.js`/`fetch_log.js` hooks preload automatically). Drive UI via `browser_snapshot_actions` -> `browser_action`, dump live crypto keys/XHRs via `browser_eval(dump_hooks=true)`, and close when done.\n\
         6. Workspace Isolation & SMS Safety: Write scratch files ONLY inside `{intent_ws_rel}/` (NEVER `/tmp`, NEVER inline multi-line `bash -c`). Use synthetic numbers (`10000000000`) for OTP rate checks — NEVER flood real phones!\n\
         Focused ScopedContextLens:\n{lens_json}",
        input.intent_id, input.kind, input.intent_id
    );
    if let Some(capsule) = input.lineage_capsule {
        system.push_str(
            "\n\n[LINEAGE CAPSULE — what earlier attempts on this line already did; do not repeat it]\n",
        );
        system.push_str(capsule.trim_end());
    }
    if !input.playbook_and_handoff.is_empty() {
        system.push_str("\n\n");
        system.push_str(input.playbook_and_handoff);
    }
    if !input.shared_workspace.is_empty() {
        system.push_str("\n\nShared Workspace State:\n");
        system.push_str(input.shared_workspace);
    }
    if let Some(brief) = input.endpoint_brief {
        system.push_str("\n\nEndpoint coverage ledger (structured, costs no tokens to build):\n");
        system.push_str(brief);
    }
    if let Some(web_intel) = input.web_intel {
        system.push_str("\n\n");
        system.push_str(web_intel);
    }
    if let Some(extra) = input.appendix {
        system.push_str("\n\n");
        system.push_str(extra);
    }
    system
}

/// Event-driven checkpoint monitor for `run_lead_loop`: wakes Lead when Swarm workers drain
/// the active queue AND hit either a capability/authentication/budget wall (`Parked`/`Exhausted`
/// intents or `Open` `Gap`s) or a new capability/finding milestone (`Primitive` / `Finding`).
fn check_autonomous_lead_wakeup(
    broker: &RuntimeBroker,
    baseline_blocked_sig: &mut usize,
    baseline_breakthrough_sig: &mut usize,
) -> Option<String> {
    let state = broker.store().read_arc().ok()?;
    if state.operational_state != CaseOperationalState::Active {
        return None;
    }
    let any_active_worker_intent = state.intents.values().any(|i| {
        i.status == IntentStatus::Claimed
            || (i.status == IntentStatus::Open && state.is_intent_dag_ready(i))
    });
    if any_active_worker_intent {
        return None;
    }

    let cur_blocked = state
        .intents
        .values()
        .filter(|i| matches!(i.status, IntentStatus::Parked | IntentStatus::Exhausted))
        .count()
        + state
            .gaps
            .values()
            .filter(|g| g.status == holmes_kernel::GapStatus::Open)
            .count();
    let cur_breakthrough = state.primitives.len() + state.findings.len();

    if cur_breakthrough > *baseline_breakthrough_sig {
        *baseline_breakthrough_sig = cur_breakthrough;
        *baseline_blocked_sig = cur_blocked;
        return Some(
            "[AUTONOMOUS CHECKPOINT — NEW CAPABILITY OR FINDING]\n\
             Swarm workers finished the current wave and recorded new Primitives or Candidate Findings. \
             Review the `[LIVE ATTACK GRAPH WAR-BOARD]`, `RECON_STATE.md`, and `auth_profiles.json`: \
             if multi-role credentials (`user_a`, `user_b`) are available, dispatch or run `auth_diff_probe` \
             across discovered object/business APIs; otherwise synthesize follow-up `chain` intents or report verified results to the Operator."
                .into(),
        );
    }

    if cur_blocked > *baseline_blocked_sig {
        *baseline_blocked_sig = cur_blocked;
        // When StallGuard parked the queue, it already informed the Operator deterministically
        // with 0 tokens; do not wake Lead to burn a redundant LLM turn while awaiting input.
        if state
            .intents
            .values()
            .any(crate::stall_guard::is_guard_parked)
        {
            return None;
        }
        return Some(
            "[AUTONOMOUS CHECKPOINT — FRONTIER BLOCKED ON PREREQUISITES]\n\
             Swarm workers have parked intents or hit authentication/capability walls (`Open` Gaps) with no ready tasks left. \
             1) Review extracted JS/API routes in `RECON_STATE.md` and check if any unauthenticated registration, public token endpoint, or `.js.map` leak unlocks the gap; \
             2) If genuine human SSO/MFA credentials are required, write a concise summary to the Operator listing the discovered API surface and requesting two test roles (`user_a`, `user_b`) in `auth_profiles.json` (Auth Credential Vault) for cross-account access-control verification."
                .into(),
        );
    }

    None
}

/// Courteous VIP priority lane: when the human Operator has an active chat/steering turn
/// or `Curator` batch in flight (`lead_inflight > 0 || GLOBAL_VIP_INFLIGHT > 0`), background
/// Swarm Workers and Strategist pause briefly before starting new LLM calls so foreground
/// work never contends for rate-limited Coding Plan slots.
async fn yield_to_active_lead(lead_inflight: &AtomicUsize, cancel_rx: &mut watch::Receiver<bool>) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while (lead_inflight.load(Ordering::Relaxed) > 0
        || GLOBAL_VIP_INFLIGHT.load(Ordering::Relaxed) > 0)
        && Instant::now() < deadline
    {
        if *cancel_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = cancel_rx.changed() => { if *cancel_rx.borrow() { break; } }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
    }
}

/// Bounded per-worker hot-branch state (`P4-STICKY-WORKER`) so a Worker that unlocks a
/// `Primitive`, spawns a continuation, or advances a multi-step chain (`G3` bundle crypto ->
/// login -> API, `G2 -> G7` config leak -> SSRF) preferentially claims the downstream intent
/// with warm context and warm browser session slots.
struct StickyBranchState {
    intent_id: String,
    intent_title: String,
    target: Option<String>,
    primitive_ids: std::collections::BTreeSet<String>,
    takeaway: String,
    recent_calls: Vec<String>,
}

fn is_sticky_continuation(prev: &StickyBranchState, cand: &Intent) -> bool {
    cand.id == prev.intent_id
        || cand.parent_intent_id.as_deref() == Some(prev.intent_id.as_str())
        || cand.depends_on_intent_ids.contains(&prev.intent_id)
        || (!prev.primitive_ids.is_empty()
            && cand
                .source_primitive_ids
                .iter()
                .any(|p| prev.primitive_ids.contains(p)))
}

struct WorkerCleanupOnAbort {
    broker: RuntimeBroker,
    mcp: McpRegistry,
    worker_id: String,
    active_intent_id: Option<String>,
    armed: bool,
}

impl Drop for WorkerCleanupOnAbort {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(ref iid) = self.active_intent_id {
            let _ = self
                .broker
                .store()
                .settle_claimed_intent_cas(&self.worker_id, iid, |next| {
                    next.status = IntentStatus::Open;
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;
                    next.parked_by_guard = false;
                });
        }
        if let Ok(st) = self.broker.store().read_arc()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let broker = self.broker.clone();
            let mcp = self.mcp.clone();
            let cid = st.case_id.clone();
            let wid = self.worker_id.clone();
            rt.spawn(async move {
                broker.browser_manager().close_actor_slots(&wid).await;
                mcp.close_actor_chrome_hook_slots(&cid, &wid).await;
            });
        }
    }
}

async fn run_swarm_worker(
    worker_id: String,
    executor: ToolExecutor,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    intent_failures: Arc<std::sync::Mutex<std::collections::HashMap<String, u32>>>,
    lead_inflight: Arc<AtomicUsize>,
    worker_inflight: Arc<AtomicUsize>,
    verifier_inflight: Arc<AtomicUsize>,
    guard: Arc<std::sync::Mutex<crate::stall_guard::GuardCache>>,
) {
    let broker = executor.broker().clone();
    let mut consecutive_errors = 0u32;
    let mut sticky_branch: Option<StickyBranchState> = None;
    loop {
        if *cancel_rx.borrow() {
            break;
        }
        let claim = {
            ensure_origin_baseline_intents(&broker);
            let Ok(state) = broker.store().read_arc() else {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            };
            if state.operational_state != CaseOperationalState::Active {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            let candidates = state.next_claimable_intents(&worker_id, now_ms(), 8);
            let has_primary_focus_candidate = !state.focus_targets.is_empty()
                && candidates
                    .iter()
                    .any(|c| state.is_intent_in_primary_focus(c));
            let chosen = if config.ablation.lineage_capsule
                && let Some(ref prev) = sticky_branch
                && prev
                    .target
                    .as_deref()
                    .is_none_or(|t| state.matches_focus_targets(t))
            {
                let top_score = candidates
                    .first()
                    .map(|c| state.intent_search_score(c))
                    .unwrap_or(0);
                candidates
                    .iter()
                    .copied()
                    .find(|c| {
                        is_sticky_continuation(prev, c)
                            && (!has_primary_focus_candidate || state.is_intent_in_primary_focus(c))
                    })
                    .or_else(|| {
                        candidates.iter().copied().find(|c| {
                            prev.target.is_some()
                                && c.target == prev.target
                                && (!has_primary_focus_candidate
                                    || state.is_intent_in_primary_focus(c))
                                && matches!(
                                    c.kind,
                                    IntentKind::DeepDive
                                        | IntentKind::Chain
                                        | IntentKind::ProbeSynthesis
                                )
                                && state.intent_search_score(c) + 50 >= top_score
                        })
                    })
                    .or_else(|| candidates.first().copied())
            } else {
                candidates.first().copied()
            };
            chosen.map(|i| (i.clone(), state.revision))
        };

        let Some((intent, rev)) = claim else {
            // A tripped StallGuard ends only with operator input, which can arrive while
            // nothing is claimable: keep watching while idle.
            if config.ablation.stall_guard
                && matches!(
                    crate::stall_guard::guard_while_idle(&broker),
                    crate::stall_guard::GuardAction::Released
                )
                && let Ok(mut cache) = guard.lock()
            {
                *cache = crate::stall_guard::GuardCache::default();
            }
            tokio::select! {
                changed = cancel_rx.changed() => { if changed.is_err() || *cancel_rx.borrow() { break; } }
                _ = tokio::time::sleep(Duration::from_millis(400)) => {}
            }
            continue;
        };

        // StallGuard (0 tokens): once recent attempts stopped producing anything new,
        // the queue is parked and the operator is told instead of workers burning turns.
        if config.ablation.stall_guard {
            let action = match guard.lock() {
                Ok(mut cache) => crate::stall_guard::guard_before_claim(&broker, &mut cache),
                Err(_) => crate::stall_guard::GuardAction::Proceed,
            };
            if !matches!(action, crate::stall_guard::GuardAction::Proceed) {
                tokio::select! {
                    changed = cancel_rx.changed() => { if changed.is_err() || *cancel_rx.borrow() { break; } }
                    _ = tokio::time::sleep(Duration::from_millis(400)) => {}
                }
                continue;
            }
        }

        // Atomic CAS claim prevents two workers taking the same intent.
        // Back off on non-Conflict storage errors so disk-full / read-only ledgers never spin at 100% CPU (#54.13).
        match broker
            .store()
            .claim_intent(rev, &intent.id, &worker_id, WORKER_INTENT_LEASE_MS)
        {
            Ok(_) => {}
            Err(holmes_kernel::Error::Conflict { .. }) => continue,
            Err(err) => {
                tracing::warn!(worker = %worker_id, intent_id = %intent.id, error = %err, "claim_intent storage error; backing off");
                tokio::select! {
                    changed = cancel_rx.changed() => { if changed.is_err() || *cancel_rx.borrow() { break; } }
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                continue;
            }
        }

        let _worker_busy_guard = InFlightGuard::acquire(&worker_inflight);
        let mut _abort_cleanup_guard = WorkerCleanupOnAbort {
            broker: broker.clone(),
            mcp: executor.mcp().clone(),
            worker_id: worker_id.clone(),
            active_intent_id: Some(intent.id.clone()),
            armed: true,
        };

        // Spawn a background lease-renewal heartbeat across the ENTIRE attempt (including Lead yield,
        // 180s LLM calls, 600s shell/approval waits, Paused sleeps, and Mandatory Settlement) (#48.1).
        let lease_lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let lease_task = {
            let l_store = broker.store().clone();
            let l_intent_id = intent.id.clone();
            let l_worker_id = worker_id.clone();
            let l_lost = Arc::clone(&lease_lost);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    match l_store.renew_intent_lease(
                        &l_intent_id,
                        &l_worker_id,
                        WORKER_INTENT_LEASE_MS,
                    ) {
                        Ok(_) => {}
                        Err(_) => {
                            let still_ours = match l_store.read_arc() {
                                Ok(st) => st.intents.get(&l_intent_id).is_some_and(|ci| {
                                    ci.status != IntentStatus::Claimed
                                        || ci.claimed_by.as_deref() == Some(l_worker_id.as_str())
                                }),
                                // Transient storage error on BOTH renew and read: keep working rather
                                // than falsely abandoning a healthy lease (#68.5).
                                Err(_) => true,
                            };
                            if !still_ours {
                                l_lost.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }
            })
        };
        struct AbortOnDrop(tokio::task::JoinHandle<()>);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _lease_guard = AbortOnDrop(lease_task);

        // Tiered Compute Routing + Escalation Ladder:
        // Breadth Explore uses Tier 1 fast model initially, and automatically escalates to
        // Tier 2 strong "General" model on DeepDive / Chain / ProbeSynthesis, capability-unlocked
        // intents, or `escalation_tier >= 2` retries!
        let use_strong = matches!(
            intent.kind,
            IntentKind::DeepDive | IntentKind::Chain | IntentKind::ProbeSynthesis
        ) || intent.escalation_tier >= 2
            || !intent.source_primitive_ids.is_empty();
        let (provider, model) = if use_strong {
            (
                Arc::clone(&config.models.strong_provider),
                config.models.strong_model.clone(),
            )
        } else {
            (
                Arc::clone(&config.models.fast_provider),
                config.models.fast_model.clone(),
            )
        };

        // Fallback to wildcard `*` lens when `intent.target` is omitted so workers are never blind.
        let lens_target = intent.target.as_deref().unwrap_or("*");
        let lens_json = broker
            .store()
            .scoped_lens(lens_target)
            .ok()
            .and_then(|l| serde_json::to_string(&l).ok())
            .unwrap_or_else(|| "{}".into());

        let ctx = ToolContext {
            actor: ActorRole::Worker,
            actor_id: worker_id.clone(),
            active_intent_id: Some(intent.id.clone()),
        };
        let intent_ws_rel = broker.ensure_intent_workspace(&intent.id);
        let _ = executor.mcp().all_tools().await;
        let frozen_evo = executor.effective_evolution_snapshot();
        let worker_tuning = frozen_evo.tuning.resolve_for_model(&model);
        let shared_workspace = load_shared_workspace_snapshot(&broker);
        let mut playbook_and_handoff = broker
            .store()
            .read_arc()
            .ok()
            .map(|st| {
                build_worker_tactical_playbook_and_context_with_evolution(
                    &st,
                    &intent,
                    &frozen_evo,
                    worker_tuning.max_mounted_playbooks,
                )
            })
            .unwrap_or_default();
        let switch_tools_note = build_worker_switch_tools_note(config.ablation);
        if !switch_tools_note.is_empty() {
            if !playbook_and_handoff.is_empty() {
                playbook_and_handoff.push_str("\n\n");
            }
            playbook_and_handoff.push_str(&switch_tools_note);
        }
        // Phase 4: the endpoint ledger brief enters the prompt only when its switch is on.
        let endpoint_brief = config
            .ablation
            .endpoint_ledger
            .then(|| {
                broker
                    .store()
                    .read_arc()
                    .ok()
                    .map(|st| st.endpoint_coverage_brief(Some(lens_target)))
            })
            .flatten()
            .filter(|brief| !brief.is_empty());
        // What earlier attempts on this line already did (own previous attempt, parent).
        let lineage_capsule = config
            .ablation
            .lineage_capsule
            .then(|| crate::lineage::lineage_prompt(&broker, &intent))
            .flatten();
        // #90 / #94: the intel paragraph follows the switch and the Case opt-in; the execution-gate
        // note follows the scoped taint state of `(worker_id, intent.id)`.
        let (intel_available, exec_gate_active) = broker
            .store()
            .read_arc()
            .map(|st| {
                (
                    config.ablation.web_intel && st.policy.web_intel.enabled,
                    st.web_intel_exec_gate_active_for(
                        ActorRole::Worker,
                        &worker_id,
                        Some(&intent.id),
                    ),
                )
            })
            .unwrap_or((false, false));
        let web_intel = worker_web_intel_paragraph(intel_available, exec_gate_active);
        let system = build_worker_system_prompt(&WorkerPromptInput {
            lineage_capsule: lineage_capsule.as_deref(),
            web_intel: web_intel.as_deref(),
            worker_id: &worker_id,
            intent_id: &intent.id,
            kind: intent.kind,
            lens_json: &lens_json,
            intent_ws_rel: &intent_ws_rel,
            playbook_and_handoff: &playbook_and_handoff,
            shared_workspace: &shared_workspace,
            appendix: config
                .system_prompt_appendix
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
            http_batch: config.ablation.http_batch,
            endpoint_brief: endpoint_brief.as_deref(),
        });
        let sticky_note = if config.ablation.lineage_capsule
            && let Some(ref prev) = sticky_branch
            && (is_sticky_continuation(prev, &intent)
                || (prev.target.is_some()
                    && intent.target == prev.target
                    && matches!(
                        intent.kind,
                        IntentKind::DeepDive | IntentKind::Chain | IntentKind::ProbeSynthesis
                    ))) {
            let calls_block = if prev.recent_calls.is_empty() {
                String::new()
            } else {
                format!(
                    "\nRecent calls on branch:\n{}",
                    prev.recent_calls.join("\n")
                )
            };
            format!(
                "\n\n[STICKY BRANCH HOT CONTEXT — continuing directly from `{}` ({})]\nPrevious takeaway: {}\nUnlocked primitives: {:?}{}",
                prev.intent_id,
                preview_chars(&prev.intent_title, 80),
                prev.takeaway,
                prev.primitive_ids,
                calls_block
            )
        } else {
            String::new()
        };
        let origin_findings_block = broker
            .store()
            .read_arc()
            .ok()
            .map(|st| build_worker_origin_findings_index(&st, &intent))
            .unwrap_or_default();
        let mut messages = vec![LlmMessage::User {
            content: format!(
                "Execute intent `{}`: {}\nDetails: {}\nIsolated scratch dir: `{intent_ws_rel}/`\nSource primitives: {:?}\nFills gaps: {:?}{sticky_note}{origin_findings_block}",
                intent.id,
                intent.title,
                intent.description,
                intent.source_primitive_ids,
                intent.fills_gap_ids
            ),
        }];

        let mut aborted_by_error = false;
        let mut stopped_externally_flag = false;
        let mut last_llm_error: Option<String> = None;
        let mut final_worker_text = String::new();
        let mut settlement_summary: Option<String> = None;
        let mut worker_finished_cleanly = false;
        let mut empty_retries = 0usize;
        let mut worker_max_tokens: u32 = 16384;
        let mut aborted_by_ban: Option<String> = None;
        // What this attempt does, collected as it goes so context compaction cannot lose
        // it (lineage capsule), plus the in-intent StallGuard counters.
        let mut attempt_trace = crate::lineage::AttemptTrace::start(now_ms());
        let mut attempt_stall = crate::stall_guard::AttemptStall::default();
        let mut stall_break: Option<String> = None;

        let mut turn = 0usize;
        while turn < config.max_worker_turns_per_intent {
            if *cancel_rx.borrow() || lease_lost.load(Ordering::SeqCst) {
                stopped_externally_flag = *cancel_rx.borrow();
                break;
            }
            // Wait cleanly while Case is Paused (background lease task keeps the claim alive!)
            // instead of burning turns on broker `Paused` errors or tripping StallGuard (#48.2).
            let mut stopped_externally = false;
            while let Ok(st_op) = broker.store().read_arc() {
                if st_op.operational_state == CaseOperationalState::Active {
                    break;
                }
                if st_op.operational_state != CaseOperationalState::Paused {
                    stopped_externally = true;
                    break;
                }
                tokio::select! {
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            stopped_externally = true;
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
            }
            if stopped_externally || *cancel_rx.borrow() || lease_lost.load(Ordering::SeqCst) {
                stopped_externally_flag = stopped_externally || *cancel_rx.borrow();
                break;
            }
            // An operator ban issued while this intent was already running stops it now.
            // (The broker refuses the requests regardless; this saves the remaining turns.)
            if let Ok(st_now) = broker.store().read_arc()
                && let Some(reason) = crate::tools::operator_ban_reason_for_intent(&st_now, &intent)
            {
                aborted_by_ban = Some(reason);
                break;
            }
            let mut worker_compacted = false;
            if messages.len() >= COMPACTION_THRESHOLD_MESSAGES
                || estimate_history_chars(&messages) >= COMPACTION_THRESHOLD_CHARS
            {
                let shared_now = load_shared_workspace_snapshot(&broker);
                compact_history_sliding(
                    &mut messages,
                    &format!(
                        "{{\"intent_id\":\"{}\",\"title\":\"{}\"}}",
                        intent.id, intent.title
                    ),
                    &lens_json,
                    &shared_now,
                    COMPACTION_KEEP_TAIL,
                );
                worker_compacted = true;
            }
            if let Ok(state) = broker.store().read_arc() {
                let _ = broker.events().send(RuntimeEvent::AgentProgress {
                    case_id: state.case_id.clone(),
                    actor: ActorRole::Worker,
                    actor_id: worker_id.clone(),
                    phase: format!("intent:{}:turn_{}", intent.id, turn + 1),
                    detail: intent.title.clone(),
                });
            }

            if empty_retries == 0
                && config.max_worker_turns_per_intent >= 4
                && turn + 2 == config.max_worker_turns_per_intent
            {
                messages.push(LlmMessage::User {
                    content: "[SYSTEM WRAP-UP NOTICE: 2 turns remaining in this intent budget] Stop starting new broad scans. Immediately call `propose_finding` for EVERY reproducible security defect discovered so far (including Medium/Low config or info leaks, hardcoded JS keys, auth/enumeration/session flaws, CORS/redirect, or logic bugs), append concise takeaway bullets to `RECON_STATE.md`, and close with `complete_intent`.".into(),
                });
            }

            yield_to_active_lead(&lead_inflight, &mut cancel_rx).await;
            let cur_tools_state = broker.store().read_arc().unwrap_or_default();
            let turn_tools =
                executor.definitions_for_context(&ctx, &cur_tools_state, config.ablation);
            let prompt_chars = system.len() + estimate_history_chars(&messages);
            let call_started = Instant::now();
            let resp = match provider
                .complete(ChatRequest {
                    model: model.clone(),
                    system: system.clone(),
                    messages: messages.clone(),
                    tools: turn_tools,
                    temperature: Some(0.2),
                    max_tokens: Some(worker_max_tokens),
                })
                .await
            {
                Ok(r) => {
                    consecutive_errors = 0;
                    if let Ok(mut g) = intent_failures.lock() {
                        g.remove(&intent.id);
                    }
                    record_and_emit_usage(&broker, &usage, &r.usage);
                    let tc_names: Vec<&str> =
                        r.tool_calls.iter().map(|t| t.name.as_str()).collect();
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "llm_call",
                            "actor": "worker",
                            "actor_id": worker_id,
                            "intent_id": intent.id,
                            "model": model,
                            "turn": turn + 1,
                            "latency_ms": call_started.elapsed().as_millis() as u64,
                            "input_tokens": r.usage.input_tokens,
                            "output_tokens": r.usage.output_tokens,
                            "prompt_chars": prompt_chars,
                            "tool_calls": tc_names,
                            "text_preview": preview_chars(r.text.trim(), 160),
                            "compacted": worker_compacted,
                            "error": null,
                        }),
                    );
                    r
                }
                Err(err) => {
                    let err_str = err.to_string();
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "llm_call",
                            "actor": "worker",
                            "actor_id": worker_id,
                            "intent_id": intent.id,
                            "model": model,
                            "turn": turn + 1,
                            "latency_ms": call_started.elapsed().as_millis() as u64,
                            "input_tokens": 0,
                            "output_tokens": 0,
                            "prompt_chars": prompt_chars,
                            "tool_calls": [],
                            "text_preview": "",
                            "compacted": worker_compacted,
                            "error": err_str,
                        }),
                    );
                    last_llm_error = Some(err_str);
                    aborted_by_error = true;
                    break;
                }
            };

            if resp.text.trim().is_empty() && resp.tool_calls.is_empty() {
                if empty_retries < 2 {
                    empty_retries += 1;
                    worker_max_tokens = worker_max_tokens.saturating_mul(2).min(32768);
                    let directive = if resp.reasoning_exhausted {
                        "[SYSTEM] Your previous response exhausted its output/reasoning budget without emitting an action. Keep internal reasoning brief (<= 500 words) and emit your concrete tool call or concise summary immediately."
                    } else {
                        "[SYSTEM] Your previous response was empty (reasoning budget likely exhausted). Keep internal reasoning brief (<= 500 words) and emit your concrete tool call or concise summary immediately."
                    };
                    messages.push(LlmMessage::User {
                        content: directive.into(),
                    });
                    continue;
                }
                break;
            }
            empty_retries = 0;
            attempt_trace.turns += 1;
            turn += 1;

            messages.push(LlmMessage::Assistant {
                text: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
            });

            if resp.tool_calls.is_empty() {
                final_worker_text = resp.text.trim().to_string();
                worker_finished_cleanly = true;
                break;
            }
            let mut cancelled_in_batch = false;
            for (tc_idx, tc) in resp.tool_calls.iter().enumerate() {
                if *cancel_rx.borrow() || lease_lost.load(Ordering::SeqCst) {
                    for skipped in &resp.tool_calls[tc_idx..] {
                        messages.push(LlmMessage::ToolResult {
                            tool_call_id: skipped.id.clone(),
                            name: skipped.name.clone(),
                            content: "{\"error\":\"skipped: mission stopped or lease lost\"}"
                                .into(),
                            is_error: true,
                        });
                    }
                    cancelled_in_batch = true;
                    break;
                }
                emit_tool_call_started(&broker, &worker_id, tc);
                let tool_started = Instant::now();
                let out = executor.execute(&ctx, &tc.name, tc.arguments.clone()).await;
                let folded_content =
                    fold_tool_output(&out.content, worker_tuning.max_tool_output_chars);
                let was_folded = folded_content.len() < out.content.len()
                    || out.content.contains("chars omitted] ...");
                append_case_trace(
                    &broker,
                    &json!({
                        "ts_ms": now_ms(),
                        "kind": "tool_exec",
                        "actor": "worker",
                        "actor_id": worker_id,
                        "intent_id": intent.id,
                        "tool_name": tc.name,
                        "args_preview": preview_chars(&tc.arguments.to_string(), 160),
                        "duration_ms": tool_started.elapsed().as_millis() as u64,
                        "is_error": out.is_error,
                        "output_chars": out.content.len(),
                        "folded": was_folded,
                        "artifact_hash": extract_artifact_hash(&out.content),
                        "error_preview": if out.is_error { Some(preview_chars(&out.content, 200)) } else { None },
                    }),
                );
                if let Some(fid) = out.proposed_finding_id
                    && config.auto_verify_findings
                {
                    spawn_independent_verifier(
                        broker.clone(),
                        config.models.verifier_model_label.clone(),
                        fid,
                        Some(Arc::clone(&verifier_inflight)),
                    );
                }
                attempt_trace.record(
                    &tc.name,
                    &tc.arguments,
                    &out.content,
                    out.is_error,
                    tool_started.elapsed().as_millis() as u64,
                );
                messages.push(LlmMessage::ToolResult {
                    tool_call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    content: folded_content,
                    is_error: out.is_error,
                });
                // In-intent StallGuard (0 tokens): a loop that keeps crashing or keeps
                // re-learning the same answer ends the probing now.
                // Emit synthetic ToolResult blocks for any remaining unexecuted tool_calls in this
                // assistant batch BEFORE appending the user prompt so OpenAI/Anthropic/Gemini settlement
                // requests NEVER fail with unmatched tool_call_id / tool_use_id HTTP 400 (#44.1)!
                if config.ablation.stall_guard
                    && let Some(reason) = crate::stall_guard::note_tool_result(
                        Some(&broker),
                        &tc.name,
                        &out.content,
                        out.is_error,
                        &mut attempt_stall,
                    )
                {
                    for skipped in &resp.tool_calls[(tc_idx + 1)..] {
                        messages.push(LlmMessage::ToolResult {
                            tool_call_id: skipped.id.clone(),
                            name: skipped.name.clone(),
                            content: "{\"error\":\"skipped: StallGuard tripped earlier in batch\"}"
                                .into(),
                            is_error: true,
                        });
                    }
                    messages.push(LlmMessage::User {
                        content: format!(
                            "[STALLGUARD] {reason} Do not repeat this line: move to something different or wrap up."
                        ),
                    });
                    stall_break = Some(reason);
                    break;
                }
            }
            if cancelled_in_batch {
                aborted_by_error = *cancel_rx.borrow();
                break;
            }
            if stall_break.is_some() {
                break;
            }
        }

        // ARTEX-style Engine-Level Mandatory Settlement Phase:
        // When a Worker exhausts `max_worker_turns_per_intent` without calling `complete_intent`,
        // physically strip ALL execution & network probing tools and run up to 2 write-back-only turns
        // so already-identified findings, primitives, assets, and `RECON_STATE.md` notes are guaranteed
        // to be persisted before escalating (T1->T2) or marking `IntentStatus::Exhausted` (T2).
        let still_claimed_by_self = broker
            .store()
            .read_arc()
            .ok()
            .and_then(|st| st.intents.get(&intent.id).cloned())
            .is_some_and(|ci| {
                ci.status == IntentStatus::Claimed
                    && ci.claimed_by.as_deref() == Some(worker_id.as_str())
            });
        if worker_tuning.enable_two_stage_settlement
            && !worker_finished_cleanly
            && !aborted_by_error
            && aborted_by_ban.is_none()
            && !*cancel_rx.borrow()
            && still_claimed_by_self
        {
            let settle_tools = executor.settlement_definitions_for_worker().await;
            messages.push(LlmMessage::User {
                content: format!(
                    "{}[MANDATORY SETTLEMENT PHASE — PROBE BUDGET REACHED, ALL EXECUTION & NETWORK TOOLS PHYSICALLY DISABLED]\n\
                          Stop probing immediately. Persist all results already identified in this run:\n\
                          1. Call `propose_finding` for EVERY confirmed reproducible vulnerability (Critical/High/Medium/Low/Info) not yet logged.\n\
                          2. Call `discover_asset` / `record_primitive` for newly verified assets or capabilities.\n\
                          3. Append concise `[OBSERVED]` / `[INFERRED]` / `[LEAD-FOR-PLANNER]` takeaways to `RECON_STATE.md` (`mode=\"append\"`).\n\
                          4. Only call `complete_intent` if this intent's verification is genuinely 100% finished; otherwise output a 1-sentence checkpoint summary of what was covered and what remains.",
                    stall_break
                        .as_deref()
                        .map(|reason| format!("[STALLGUARD] Probing was stopped early: {reason}\n"))
                        .unwrap_or_default()
                ),
            });
            let mut settle_turn = 0usize;
            let mut settle_empty_retries = 0usize;
            let mut settle_max_tokens: u32 = 16384;
            while settle_turn < 2 {
                if *cancel_rx.borrow() || lease_lost.load(Ordering::SeqCst) {
                    break;
                }
                let mut stopped_in_settle = false;
                while let Ok(st_op) = broker.store().read_arc() {
                    if st_op.operational_state == CaseOperationalState::Active {
                        break;
                    }
                    if st_op.operational_state != CaseOperationalState::Paused {
                        stopped_in_settle = true;
                        break;
                    }
                    tokio::select! {
                        changed = cancel_rx.changed() => {
                            if changed.is_err() || *cancel_rx.borrow() {
                                stopped_in_settle = true;
                                break;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                    }
                }
                if stopped_in_settle || *cancel_rx.borrow() || lease_lost.load(Ordering::SeqCst) {
                    if stopped_in_settle || *cancel_rx.borrow() {
                        stopped_externally_flag = true;
                    }
                    break;
                }
                if let Ok(state) = broker.store().read_arc() {
                    let _ = broker.events().send(RuntimeEvent::AgentProgress {
                        case_id: state.case_id.clone(),
                        actor: ActorRole::Worker,
                        actor_id: worker_id.clone(),
                        phase: format!("intent:{}:settlement_{}", intent.id, settle_turn + 1),
                        detail: format!("Mandatory settlement write-back for {}", intent.title),
                    });
                }
                yield_to_active_lead(&lead_inflight, &mut cancel_rx).await;
                let prompt_chars = system.len() + estimate_history_chars(&messages);
                let call_started = Instant::now();
                let resp = match provider
                    .complete(ChatRequest {
                        model: model.clone(),
                        system: system.clone(),
                        messages: messages.clone(),
                        tools: settle_tools.clone(),
                        temperature: Some(0.1),
                        max_tokens: Some(settle_max_tokens),
                    })
                    .await
                {
                    Ok(r) => {
                        record_and_emit_usage(&broker, &usage, &r.usage);
                        let tc_names: Vec<&str> =
                            r.tool_calls.iter().map(|t| t.name.as_str()).collect();
                        append_case_trace(
                            &broker,
                            &json!({
                                "ts_ms": now_ms(),
                                "kind": "llm_call",
                                "actor": "worker",
                                "actor_id": worker_id,
                                "intent_id": intent.id,
                                "model": model,
                                "phase": "settlement",
                                "turn": settle_turn + 1,
                                "latency_ms": call_started.elapsed().as_millis() as u64,
                                "input_tokens": r.usage.input_tokens,
                                "output_tokens": r.usage.output_tokens,
                                "prompt_chars": prompt_chars,
                                "tool_calls": tc_names,
                                "text_preview": preview_chars(r.text.trim(), 160),
                                "compacted": false,
                                "error": null,
                            }),
                        );
                        r
                    }
                    Err(err) => {
                        let err_str = err.to_string();
                        tracing::warn!(
                            worker = %worker_id,
                            intent_id = %intent.id,
                            error = %err_str,
                            "Worker settlement LLM call failed"
                        );
                        append_case_trace(
                            &broker,
                            &json!({
                                "ts_ms": now_ms(),
                                "kind": "llm_call",
                                "actor": "worker",
                                "actor_id": worker_id,
                                "intent_id": intent.id,
                                "model": model,
                                "phase": "settlement",
                                "turn": settle_turn + 1,
                                "latency_ms": call_started.elapsed().as_millis() as u64,
                                "input_tokens": 0,
                                "output_tokens": 0,
                                "prompt_chars": prompt_chars,
                                "tool_calls": [],
                                "text_preview": "",
                                "compacted": false,
                                "error": err_str,
                            }),
                        );
                        break;
                    }
                };
                if resp.text.trim().is_empty() && resp.tool_calls.is_empty() {
                    if settle_empty_retries < 1 {
                        settle_empty_retries += 1;
                        settle_max_tokens = 24576;
                        messages.push(LlmMessage::User {
                            content: "[SYSTEM] Your settlement response was empty (reasoning budget exhausted). Keep internal reasoning brief (<= 500 words) and emit your concrete settlement tool calls (`propose_finding` / `fs_write`) or 1-sentence checkpoint summary immediately.".into(),
                        });
                        continue;
                    }
                    break;
                }
                settle_turn += 1;
                if resp.tool_calls.is_empty() {
                    if !resp.text.trim().is_empty() {
                        settlement_summary = Some(resp.text.clone());
                        final_worker_text = resp.text;
                    }
                    break;
                }
                messages.push(LlmMessage::Assistant {
                    text: resp.text.clone(),
                    tool_calls: resp.tool_calls.clone(),
                });
                if !resp.text.trim().is_empty() {
                    settlement_summary = Some(resp.text.clone());
                    final_worker_text = resp.text;
                }
                for tc in resp.tool_calls {
                    emit_tool_call_started(&broker, &worker_id, &tc);
                    let tool_started = Instant::now();
                    let out = executor
                        .execute_settlement_only(&ctx, &tc.name, tc.arguments.clone())
                        .await;
                    let folded_content =
                        fold_tool_output(&out.content, worker_tuning.max_tool_output_chars);
                    let was_folded = folded_content.len() < out.content.len()
                        || out.content.contains("chars omitted] ...");
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "tool_exec",
                            "actor": "worker",
                            "actor_id": worker_id,
                            "intent_id": intent.id,
                            "phase": "settlement",
                            "tool_name": tc.name,
                            "args_preview": preview_chars(&tc.arguments.to_string(), 160),
                            "duration_ms": tool_started.elapsed().as_millis() as u64,
                            "is_error": out.is_error,
                            "output_chars": out.content.len(),
                            "folded": was_folded,
                            "artifact_hash": extract_artifact_hash(&out.content),
                            "error_preview": if out.is_error { Some(preview_chars(&out.content, 200)) } else { None },
                        }),
                    );
                    attempt_trace.record(
                        &tc.name,
                        &tc.arguments,
                        &out.content,
                        out.is_error,
                        tool_started.elapsed().as_millis() as u64,
                    );
                    if tc.name == "complete_intent" && !out.is_error {
                        worker_finished_cleanly = true;
                    }
                    if let Some(fid) = out.proposed_finding_id
                        && config.auto_verify_findings
                    {
                        spawn_independent_verifier(
                            broker.clone(),
                            config.models.verifier_model_label.clone(),
                            fid,
                            Some(Arc::clone(&verifier_inflight)),
                        );
                    }
                    messages.push(LlmMessage::ToolResult {
                        tool_call_id: tc.id.clone(),
                        name: tc.name.clone(),
                        content: folded_content,
                        is_error: out.is_error,
                    });
                }
                let transitioned = broker
                    .store()
                    .read_arc()
                    .ok()
                    .and_then(|st| st.intents.get(&intent.id).cloned())
                    .is_some_and(|ci| ci.status != IntentStatus::Claimed);
                if transitioned {
                    worker_finished_cleanly = true;
                    break;
                }
            }
        }

        // Phase 4: when the attempt ends, what it did is stored as a capsule the next
        // attempt on this line inherits. Switched off, nothing is written.
        let attach_capsule = |target: &mut Intent, status: IntentStatus, summary: Option<&str>| {
            // An attempt that made no tool call leaves the previous capsule in place.
            if config.ablation.lineage_capsule
                && let Some(hash) = crate::lineage::persist_capsule(
                    &broker,
                    &worker_id,
                    target,
                    &attempt_trace,
                    status,
                    &final_worker_text,
                    summary,
                    now_ms(),
                )
            {
                target.lineage_capsule_hash = Some(hash);
            }
        };

        let settle_with_cas = |mut build_next: Box<dyn FnMut(&Intent) -> Intent>| -> bool {
            matches!(
                broker
                    .store()
                    .settle_claimed_intent_cas(&worker_id, &intent.id, |ci| {
                        let updated = build_next(ci);
                        *ci = updated;
                    }),
                Ok(Some(_))
            )
        };

        // A banned intent is pruned (not reopened, not completed) — ONLY if we still own the lease (#55.8).
        if let Some(ref reason) = aborted_by_ban
            && let Ok(cur_st) = broker.store().read_arc()
            && let Some(cur_int) = cur_st.intents.get(&intent.id)
            && cur_int.status == IntentStatus::Claimed
            && cur_int.claimed_by.as_deref() == Some(worker_id.as_str())
        {
            let mut probe_pruned = cur_int.clone();
            attach_capsule(&mut probe_pruned, IntentStatus::Pruned, None);
            let cap_hash = probe_pruned.lineage_capsule_hash.clone();
            let prune_note = preview_chars(reason, 240);
            if settle_with_cas(Box::new(move |ci| {
                let mut pruned = ci.clone();
                pruned.status = IntentStatus::Pruned;
                pruned.claimed_by = None;
                pruned.lease_expires_at_ms = None;
                pruned.parked_by_guard = false;
                pruned.prune_reason = Some(prune_note.clone());
                if cap_hash.is_some() {
                    pruned.lineage_capsule_hash = cap_hash.clone();
                }
                pruned
            })) {
                record_system_reply(
                    &broker,
                    format!(
                        "🚫 Worker `{worker_id}` stopped intent `{}`: {reason}",
                        intent.id
                    ),
                );
            }
        }

        // Atomically finalize, prune (on repeated consecutive LLM failures), or reopen ONLY if we still own the lease:
        _abort_cleanup_guard.active_intent_id = None;
        if *cancel_rx.borrow() || stopped_externally_flag {
            // Release lease back to Open WITHOUT incrementing attempt_count / escalation_tier or error counters (#68.4)!
            let _ = settle_with_cas(Box::new(|ci| {
                let mut reopened = ci.clone();
                reopened.status = IntentStatus::Open;
                reopened.claimed_by = None;
                reopened.lease_expires_at_ms = None;
                reopened.parked_by_guard = false;
                reopened
            }));
            if *cancel_rx.borrow() {
                break;
            }
            continue;
        }
        if aborted_by_error {
            consecutive_errors = consecutive_errors.saturating_add(1);
            let fail_count = {
                let mut g = intent_failures.lock().unwrap_or_else(|e| e.into_inner());
                let c = g.entry(intent.id.clone()).or_insert(0);
                *c = c.saturating_add(1);
                *c
            };
            if fail_count >= 3 {
                let err_msg = last_llm_error.unwrap_or_else(|| "LLM provider error".into());
                let mut probe_pruned = intent.clone();
                attach_capsule(&mut probe_pruned, IntentStatus::Pruned, None);
                let cap_hash = probe_pruned.lineage_capsule_hash.clone();
                let prune_note = preview_chars(
                    &format!("Paused after {fail_count} consecutive LLM errors: {err_msg}"),
                    240,
                );
                let settled_ok = settle_with_cas(Box::new(move |ci| {
                    let mut pruned = ci.clone();
                    pruned.status = IntentStatus::Pruned;
                    pruned.claimed_by = None;
                    pruned.lease_expires_at_ms = None;
                    pruned.parked_by_guard = false;
                    pruned.prune_reason = Some(prune_note.clone());
                    if cap_hash.is_some() {
                        pruned.lineage_capsule_hash = cap_hash.clone();
                    }
                    pruned
                }));
                if settled_ok && fail_count == 3 {
                    record_system_reply(
                        &broker,
                        format!(
                            "⚠ Swarm worker `{worker_id}` paused intent `{}` after 3 consecutive LLM errors ({err_msg}). Verify your LLM Provider API key, Base URL, and model names in System Settings.",
                            intent.id
                        ),
                    );
                }
            } else {
                // Reopen without escalating `escalation_tier` on transient LLM/network error (#54.9)!
                let _ = settle_with_cas(Box::new(|ci| {
                    let mut reopened = ci.clone();
                    reopened.status = IntentStatus::Open;
                    reopened.claimed_by = None;
                    reopened.lease_expires_at_ms = None;
                    reopened.parked_by_guard = false;
                    reopened
                }));
            }

            let backoff_ms = match consecutive_errors {
                1 => 2_000,
                2 => 5_000,
                3 => 12_000,
                _ => 30_000,
            };
            tokio::select! {
                changed = cancel_rx.changed() => { if changed.is_err() || *cancel_rx.borrow() { break; } }
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
        } else {
            // Only finalize or escalate if the worker didn't already transition the intent via `complete_intent`.
            if let Ok(cur_st) = broker.store().read_arc()
                && let Some(cur_int) = cur_st.intents.get(&intent.id)
                && cur_int.status == IntentStatus::Claimed
                && cur_int.claimed_by.as_deref() == Some(worker_id.as_str())
            {
                let mut probe_next = cur_int.clone();
                let planned_status =
                    if !worker_finished_cleanly && !use_strong && cur_int.escalation_tier < 2 {
                        IntentStatus::Open
                    } else if !worker_finished_cleanly {
                        IntentStatus::Exhausted
                    } else {
                        IntentStatus::Completed
                    };
                attach_capsule(
                    &mut probe_next,
                    planned_status,
                    settlement_summary.as_deref(),
                );
                let cap_hash = probe_next.lineage_capsule_hash.clone();
                let settle_sum_cl = settlement_summary.clone();
                let final_txt_cl = final_worker_text.clone();
                let worker_id_cl = worker_id.clone();
                let budget_turns = config.max_worker_turns_per_intent;
                let _ = settle_with_cas(Box::new(move |ci| {
                    let mut next = ci.clone();
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;
                    next.parked_by_guard = false;
                    if !worker_finished_cleanly && !use_strong && ci.escalation_tier < 2 {
                        next.status = IntentStatus::Open;
                        next.attempt_count = ci.attempt_count.saturating_add(1);
                        next.escalation_tier = 2;
                        let checkpoint = settle_sum_cl
                            .as_deref()
                            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                            .map(|l| preview_chars(l.trim(), 180));
                        next.outcome_summary = Some(match checkpoint {
                            Some(cp) => format!(
                                "Tier-1 worker `{worker_id_cl}` exhausted {budget_turns}-turn budget ({cp}); escalated to Tier-2 General model."
                            ),
                            None => format!(
                                "Tier-1 worker `{worker_id_cl}` exhausted {budget_turns}-turn budget while actively probing; escalated to Tier-2 General model for continuation."
                            ),
                        });
                    } else if !worker_finished_cleanly {
                        next.status = IntentStatus::Exhausted;
                        next.attempt_count = ci.attempt_count.saturating_add(1);
                        let checkpoint = settle_sum_cl
                            .as_deref()
                            .or_else(|| {
                                (!final_txt_cl.trim().is_empty()).then_some(final_txt_cl.as_str())
                            })
                            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                            .map(|l| preview_chars(l.trim(), 240));
                        next.outcome_summary = Some(match checkpoint {
                            Some(cp) => format!("[EXHAUSTED after {budget_turns} turns] {cp}"),
                            None => format!(
                                "Exhausted {budget_turns}-turn worker budget before completion; inspect RECON_STATE.md & artifacts and dispatch continuation intent."
                            ),
                        });
                    } else {
                        next.status = IntentStatus::Completed;
                        if next.outcome_summary.is_none() && !final_txt_cl.is_empty() {
                            let first_line = final_txt_cl
                                .lines()
                                .find(|l| !l.trim().is_empty())
                                .unwrap_or(&final_txt_cl);
                            next.outcome_summary = Some(preview_chars(first_line.trim(), 280));
                        }
                    }
                    if cap_hash.is_some() {
                        next.lineage_capsule_hash = cap_hash.clone();
                    }
                    next
                }));
            }
        }
        // The intent may have been closed from inside the attempt (`complete_intent`):
        // a continuation of it should still inherit what was tried. Storing the capsule
        // bumps the ledger revision, so the write-back is a separate compare-and-set.
        if config.ablation.lineage_capsule && !attempt_trace.is_empty() {
            let closed = broker.store().read_arc().ok().and_then(|cur_st| {
                let cur_int = cur_st.intents.get(&intent.id)?;
                let untouched = cur_int.lineage_capsule_hash == intent.lineage_capsule_hash;
                (untouched && !matches!(cur_int.status, IntentStatus::Open | IntentStatus::Claimed))
                    .then(|| cur_int.clone())
            });
            if let Some(closed) = closed {
                let status = closed.status;
                let hash = crate::lineage::persist_capsule(
                    &broker,
                    &worker_id,
                    &closed,
                    &attempt_trace,
                    status,
                    &final_worker_text,
                    settlement_summary.as_deref(),
                    now_ms(),
                );
                if let Some(hash) = hash {
                    for _ in 0..6 {
                        let Ok(cur_st) = broker.store().read_arc() else {
                            break;
                        };
                        let Some(cur_int) = cur_st.intents.get(&intent.id) else {
                            break;
                        };
                        if cur_int.lineage_capsule_hash != intent.lineage_capsule_hash
                            || matches!(cur_int.status, IntentStatus::Open | IntentStatus::Claimed)
                        {
                            break;
                        }
                        let mut next = cur_int.clone();
                        next.lineage_capsule_hash = Some(hash.clone());
                        match broker.store().append_event(
                            cur_st.revision,
                            ActorRole::Runtime,
                            "lineage-capsule",
                            Event::IntentUpserted { intent: next },
                        ) {
                            Ok(_) => break,
                            Err(holmes_kernel::Error::Conflict { .. }) => continue,
                            Err(_) => break,
                        }
                    }
                }
            }
        }
        // Record sticky branch state for hot-context continuation and keep browser slots warm
        // only when an immediately claimable continuation intent exists on the same target.
        if let Ok(st_after) = broker.store().read_arc() {
            let unlocked_prims: std::collections::BTreeSet<String> = st_after
                .primitives
                .keys()
                .filter(|pid| {
                    attempt_trace.calls().iter().any(|c| {
                        c.tool == "record_primitive"
                            && (c.args.contains(pid.as_str()) || c.gist.contains(pid.as_str()))
                    })
                })
                .cloned()
                .collect();
            let recent_calls: Vec<String> = attempt_trace
                .calls()
                .iter()
                .rev()
                .take(8)
                .rev()
                .map(|c| {
                    format!(
                        "- #{}: {}({}) -> {}",
                        c.seq,
                        c.tool,
                        preview_chars(&c.args, 90),
                        preview_chars(&c.gist, 90)
                    )
                })
                .collect();
            let takeaway = st_after
                .intents
                .get(&intent.id)
                .and_then(|i| i.outcome_summary.clone())
                .or_else(|| settlement_summary.clone())
                .unwrap_or_else(|| preview_chars(final_worker_text.trim(), 200));
            let next_sticky = StickyBranchState {
                intent_id: intent.id.clone(),
                intent_title: intent.title.clone(),
                target: intent.target.clone(),
                primitive_ids: unlocked_prims,
                takeaway,
                recent_calls,
            };
            let keep_browser_warm = config.ablation.lineage_capsule
                && next_sticky.target.is_some()
                && st_after
                    .next_claimable_intents(&worker_id, now_ms(), 8)
                    .iter()
                    .any(|cand| {
                        cand.target == next_sticky.target
                            && is_sticky_continuation(&next_sticky, cand)
                    });
            sticky_branch = Some(next_sticky);
            if !keep_browser_warm {
                broker.browser_manager().close_actor_slots(&worker_id).await;
                executor
                    .mcp()
                    .close_actor_chrome_hook_slots(&st_after.case_id, &worker_id)
                    .await;
            }
        }
        _abort_cleanup_guard.armed = false;
    }
    broker.browser_manager().close_actor_slots(&worker_id).await;
    if let Ok(st_final) = broker.store().read_arc() {
        executor
            .mcp()
            .close_actor_chrome_hook_slots(&st_final.case_id, &worker_id)
            .await;
    }
}

pub(crate) fn strategist_cognitive_signature(state: &holmes_kernel::CaseState) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut h = DefaultHasher::new();
    for (id, intent) in &state.intents {
        id.hash(&mut h);
        // Ignore noisy Claimed <-> Open lease transitions when status hasn't produced an outcome;
        // collapse Open and Claimed into the same pre-outcome bucket so merely claiming a seed intent
        // doesn't wake Strategist before any discovery occurs.
        let status_bucket: u8 = match intent.status {
            IntentStatus::Open | IntentStatus::Claimed => 0,
            IntentStatus::Parked => 1,
            IntentStatus::Completed => 2,
            IntentStatus::Merged => 3,
            IntentStatus::Pruned => 4,
            IntentStatus::Exhausted => 5,
        };
        status_bucket.hash(&mut h);
        intent.priority.hash(&mut h);
        intent.escalation_tier.hash(&mut h);
        intent.depends_on_intent_ids.hash(&mut h);
        intent.required_capabilities.hash(&mut h);
        intent.outcome_summary.hash(&mut h);
        intent.merged_into.hash(&mut h);
    }
    for (id, prim) in &state.primitives {
        id.hash(&mut h);
        prim.kind.hash(&mut h);
        prim.target.hash(&mut h);
        prim.verified.hash(&mut h);
        prim.invalidated.hash(&mut h);
    }
    for (id, gap) in &state.gaps {
        id.hash(&mut h);
        std::mem::discriminant(&gap.status).hash(&mut h);
        gap.required_capability.hash(&mut h);
    }
    for (id, finding) in &state.findings {
        id.hash(&mut h);
        std::mem::discriminant(&finding.status).hash(&mut h);
    }
    for (id, asset) in &state.discovered_assets {
        id.hash(&mut h);
        std::mem::discriminant(&asset.status).hash(&mut h);
    }
    for k in state.dead_ends.keys() {
        k.hash(&mut h);
    }
    for (id, note) in &state.notes {
        id.hash(&mut h);
        std::mem::discriminant(&note.kind).hash(&mut h);
    }
    for (id, goal) in &state.goals {
        id.hash(&mut h);
        std::mem::discriminant(&goal.status).hash(&mut h);
        goal.title.hash(&mut h);
    }
    let op_chat_count = state
        .chat_messages
        .iter()
        .filter(|m| m.role == ChatRole::Operator)
        .count();
    op_chat_count.hash(&mut h);
    state.product_models.len().hash(&mut h);
    state.invariants.len().hash(&mut h);
    state.hypotheses.len().hash(&mut h);
    state.risk_coverage.len().hash(&mut h);
    state.stale_references().len().hash(&mut h);
    state.deferred_directions.len().hash(&mut h);
    h.finish()
}

/// Compact per-Origin active findings index injected into each Worker's initial User message
/// (`#84` Step 1): keeps the static Worker System Prompt 100% cache-stable, emits empty string
/// when no active findings exist on the target Origin (byte-identical baseline), and caps at
/// 16 lines (`id | status | granularity | root_cause_key | title`).
pub(crate) fn build_worker_origin_findings_index(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> String {
    if state.findings.is_empty() {
        return String::new();
    }
    let mut target_origins = BTreeSet::new();
    if let Some(ref tgt_key) = intent.target {
        target_origins.extend(holmes_kernel::extract_target_web_origins(tgt_key));
        if let Some(TargetSpec::WebOrigin { origin, .. }) = state.targets.get(tgt_key)
            && let Some(norm) = holmes_kernel::normalize_web_origin_url(origin)
        {
            target_origins.insert(norm);
        }
    }
    if target_origins.is_empty() {
        return String::new();
    }

    let mut matching: Vec<&holmes_kernel::Finding> = state
        .findings
        .values()
        .filter(|f| {
            f.status != holmes_kernel::FindingStatus::Rejected
                && holmes_kernel::extract_finding_origins(f)
                    .iter()
                    .any(|o| target_origins.contains(o))
        })
        .collect();
    if matching.is_empty() {
        return String::new();
    }
    matching.sort_by(|a, b| {
        b.proposed_at_revision
            .cmp(&a.proposed_at_revision)
            .then_with(|| a.id.cmp(&b.id))
    });
    let lines: Vec<String> = matching
        .into_iter()
        .take(16)
        .map(|f| {
            let status_s = match f.status {
                holmes_kernel::FindingStatus::Signed => "signed",
                holmes_kernel::FindingStatus::Verified => "verified",
                holmes_kernel::FindingStatus::Candidate => "candidate",
                holmes_kernel::FindingStatus::Rejected => "rejected",
            };
            let gran_s = match f.granularity {
                holmes_kernel::FindingGranularity::OriginConfig => "origin_config",
                holmes_kernel::FindingGranularity::NamespacePolicy => "namespace_policy",
                holmes_kernel::FindingGranularity::SharedAsset => "shared_asset",
                holmes_kernel::FindingGranularity::EndpointLogic => "endpoint_logic",
            };
            let rck = f.root_cause_key.as_deref().unwrap_or("-");
            format!(
                "- `{}` | {} | {} | {} | {}",
                f.id,
                status_s,
                gran_s,
                rck,
                preview_chars(&f.title, 90)
            )
        })
        .collect();
    format!(
        "\n\n[ACTIVE FINDINGS ON TARGET ORIGIN — Single-Fix Principle: do NOT file separate findings for the same origin/namespace root cause; pass the matching `granularity` + `root_cause_key` so new routes append as instances]\n{}",
        lines.join("\n")
    )
}

pub(crate) fn build_worker_switch_tools_note(switches: AblationSwitches) -> String {
    let mut parts = Vec::new();
    if switches.traffic_search {
        parts.push(
            "- `search_traffic`: query captured HTTP/HAR responses locally by path/method/status/header/param/body substring (`artifact:<hash>` refs) before resending network requests.",
        );
    }
    if switches.risk_coverage_ledger {
        parts.push(
            "- `record_risk_coverage`: after empirically testing an endpoint for `idor_bac`, `sqli`, `xss`, `ssrf`, `mass_assignment`, or `business_logic`, record the outcome (`reported`, `ruled_out`, `no_issue_observed`, or `needs_follow_up`) with `artifact_hashes`.",
        );
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("[2D RISK LEDGER & TRAFFIC INDEX]\n{}", parts.join("\n"))
    }
}

pub(crate) fn build_worker_origin_baseline_artifacts_block(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> String {
    if state.endpoints.is_empty() && state.origin_fault_baselines.is_empty() {
        return String::new();
    }
    let mut target_origins = BTreeSet::new();
    if let Some(ref tgt_key) = intent.target
        && tgt_key.trim() != "*"
    {
        target_origins.extend(holmes_kernel::extract_target_web_origins(tgt_key));
        if let Some(spec) = state.targets.get(tgt_key)
            && let Some(orig) = holmes_kernel::canonical_origin_dedup_key(spec)
        {
            target_origins.insert(orig);
        }
    }
    if target_origins.is_empty() {
        let case_origins: Vec<String> = state
            .targets
            .values()
            .filter_map(holmes_kernel::canonical_origin_dedup_key)
            .collect();
        if case_origins.len() == 1 {
            target_origins.extend(case_origins);
        }
    }
    if target_origins.is_empty() {
        return String::new();
    }

    let mut measured: Vec<(u64, String)> = Vec::new();
    for node in state.endpoints.values() {
        let matches_origin = target_origins.contains(&node.origin)
            || node.origins.iter().any(|o| target_origins.contains(o));
        if !matches_origin {
            continue;
        }
        for (method, mcov) in &node.methods {
            if method == holmes_kernel::EndpointCoverageNode::DISCOVERED_METHOD {
                continue;
            }
            let mut best: Option<&holmes_kernel::EndpointRoleOutcome> = None;
            for vcov in mcov.vectors.values() {
                for ro in vcov.roles.values() {
                    if ro.on_wire
                        && ro.status.is_some()
                        && ro.artifact_hash.as_deref().is_some_and(|h| h.len() >= 12)
                        && best.is_none_or(|b| ro.last_seen_revision > b.last_seen_revision)
                    {
                        best = Some(ro);
                    }
                }
            }
            if let Some(ro) = best
                && let (Some(status), Some(hash)) = (ro.status, ro.artifact_hash.as_deref())
            {
                let h12 = &hash[..12.min(hash.len())];
                measured.push((
                    ro.last_seen_revision,
                    format!(
                        "- {method} {} -> {status} ({} B) artifact:{h12}",
                        node.path_template, ro.last_body_len
                    ),
                ));
            }
        }
    }
    measured.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let route_lines: Vec<String> = measured.into_iter().take(10).map(|(_, l)| l).collect();

    let mut fault_lines: Vec<String> = Vec::new();
    for orig in &target_origins {
        if let Some(sigs) = state.origin_fault_baselines.get(orig) {
            for sig in sigs.iter().take(4) {
                fault_lines.push(format!(
                    "- [OriginFaultSignature] {} status={} len={}B{} — uniform error shell; do NOT re-probe or report as vulnerability!",
                    sig.origin,
                    sig.status,
                    sig.body_len,
                    sig.note
                        .as_deref()
                        .map(|n| format!(" ({})", preview_chars(n, 60)))
                        .unwrap_or_default()
                ));
            }
        }
    }

    if route_lines.is_empty() && fault_lines.is_empty() {
        return String::new();
    }

    let mut out = String::from(
        "[MEASURED ORIGIN BASELINE ARTIFACTS — inspect locally via fs_read(path=\"artifact:<12-hex>\", start_line=1, end_line=200) instead of re-probing]",
    );
    for line in route_lines.iter().chain(fault_lines.iter()) {
        let next_len = out.len() + 1 + line.len();
        if next_len > 1_200 {
            break;
        }
        out.push('\n');
        out.push_str(line);
    }
    out
}

#[cfg(test)]
pub(crate) fn build_worker_tactical_playbook_and_context(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> String {
    let default_evo = holmes_kernel::EvolutionSnapshot::default_seeded();
    build_worker_tactical_playbook_and_context_with_evolution(
        state,
        intent,
        &default_evo,
        holmes_kernel::DEFAULT_MAX_MOUNTED_PLAYBOOKS,
    )
}

pub(crate) fn build_worker_tactical_playbook_and_context_with_evolution(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
    evo: &holmes_kernel::EvolutionSnapshot,
    max_mounted_playbooks: usize,
) -> String {
    let mut blocks = Vec::new();
    let (op_directives, op_bans) = crate::tools::extract_operator_directives_and_bans(state);
    if !op_directives.is_empty() || !op_bans.is_empty() {
        let ban_labels: Vec<&str> = op_bans.iter().map(|(l, _)| *l).collect();
        blocks.push(format!(
            "[PINNED OPERATOR DIRECTIVES & BANS]\n- Recent Operator Directives: {:?}\n- Hard Banned Scopes (DO NOT PROBE): {:?}",
            op_directives, ban_labels
        ));
    }

    if !state.crystallized_tools.is_empty() {
        let tool_lines: Vec<String> = state
            .crystallized_tools
            .values()
            .take(16)
            .map(|t| {
                format!(
                    "- `{}` (`tools/{}`): {}",
                    t.id,
                    t.entrypoint,
                    preview_chars(&t.description, 110)
                )
            })
            .collect();
        blocks.push(format!(
            "[REGISTERED CRYSTALLIZED TOOLS — REUSE DIRECTLY INSTEAD OF `ls`/`grep` ARCHAEOLOGY]\n{}",
            tool_lines.join("\n")
        ));
    }

    let global_ops_block = holmes_kernel::format_enabled_global_operators_block(&evo.operators);
    if !global_ops_block.is_empty() {
        blocks.push(global_ops_block);
    }

    let hay = format!(
        "{} {} {} {}",
        intent.id,
        intent.title,
        intent.description,
        intent.target.as_deref().unwrap_or_default()
    )
    .to_ascii_lowercase();

    for card_content in
        holmes_kernel::select_playbooks_for_haystack(&evo.playbooks, &hay, max_mounted_playbooks)
    {
        blocks.push(card_content);
    }

    let baseline_artifacts = build_worker_origin_baseline_artifacts_block(state, intent);
    if !baseline_artifacts.is_empty() {
        blocks.push(baseline_artifacts);
    }
    blocks.join("\n\n")
}

pub(crate) fn build_strategist_compact_digest(
    state: &holmes_kernel::CaseState,
    endpoint_ledger: bool,
    stall_guard: bool,
) -> String {
    let (operator_directives, raw_bans) = crate::tools::extract_operator_directives_and_bans(state);
    let operator_bans: Vec<&str> = raw_bans.iter().map(|(l, _)| *l).collect();
    let goals: Vec<serde_json::Value> = state
        .goals
        .values()
        .rev()
        .take(24)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|g| {
            json!({
                "id": g.id,
                "status": g.status,
                "priority": g.priority,
                "title": preview_chars(&g.title, 140),
            })
        })
        .collect();
    let mut active_prims: Vec<&holmes_kernel::Primitive> = state
        .primitives
        .values()
        .filter(|p| !p.invalidated)
        .collect();
    active_prims.sort_by(|a, b| {
        b.verified
            .cmp(&a.verified)
            .then_with(|| b.recorded_at_revision.cmp(&a.recorded_at_revision))
            .then_with(|| a.id.cmp(&b.id))
    });
    let prims: Vec<serde_json::Value> = active_prims
        .into_iter()
        .take(32)
        .map(|p| {
            json!({
                "id": p.id,
                "kind": p.kind,
                "target": p.target,
                "verified": p.verified,
                "summary": preview_chars(&p.summary, 140),
            })
        })
        .collect();
    let mut sorted_tools: Vec<&holmes_kernel::CrystallizedTool> =
        state.crystallized_tools.values().collect();
    sorted_tools.sort_by(|a, b| {
        b.usage_count
            .cmp(&a.usage_count)
            .then_with(|| b.verified.cmp(&a.verified))
            .then_with(|| b.created_at_ms.cmp(&a.created_at_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
    let tools: Vec<String> = sorted_tools
        .into_iter()
        .take(24)
        .map(|t| {
            if t.usage_count > 0 {
                format!("{} ({}, reused={}x)", t.id, t.entrypoint, t.usage_count)
            } else {
                format!("{} ({})", t.id, t.entrypoint)
            }
        })
        .collect();
    let mut sorted_dead_ends: Vec<&holmes_kernel::DeadEnd> = state.dead_ends.values().collect();
    sorted_dead_ends.sort_by(|a, b| {
        b.recorded_at_revision
            .cmp(&a.recorded_at_revision)
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    let dead_ends: Vec<String> = sorted_dead_ends
        .into_iter()
        .take(16)
        .map(|d| format!("{}: {}", d.fingerprint, preview_chars(&d.reason, 90)))
        .collect();
    let mut sorted_assets: Vec<&holmes_kernel::DiscoveredAsset> =
        state.discovered_assets.values().collect();
    sorted_assets.sort_by(|a, b| {
        b.discovered_at_revision
            .cmp(&a.discovered_at_revision)
            .then_with(|| a.id.cmp(&b.id))
    });
    let assets: Vec<String> = sorted_assets
        .into_iter()
        .take(16)
        .map(|a| format!("{} [{:?}]", a.id, a.status))
        .collect();
    let mut digest = json!({
        "operator_directives": operator_directives,
        "operator_bans": operator_bans,
        "goals": goals,
        "primitives": prims,
        "crystallized_tools": tools,
        "discovered_assets": assets,
        "dead_ends": dead_ends,
        "stale_references_count": state.stale_references().len(),
    });
    // Ablation baseline: the key is absent, not empty, when the switch is off.
    if endpoint_ledger {
        let brief = state.endpoint_coverage_brief(None);
        if !brief.is_empty() {
            digest["endpoint_coverage"] = json!(brief);
        }
        let auth_roles_count = state
            .primitives
            .values()
            .filter(|p| !p.invalidated && p.kind.eq_ignore_ascii_case("auth_session"))
            .count();
        digest["cognition_models"] = json!({
            "product_models": state.product_models.len(),
            "invariants": state.invariants.len(),
            "open_hypotheses": state.hypotheses.values().filter(|h| matches!(h.status, holmes_kernel::HypothesisStatus::Open | holmes_kernel::HypothesisStatus::Active)).count(),
            "auth_roles_count": auth_roles_count,
        });
    }
    // Ablation baseline: the key is absent when the switch is off.
    if stall_guard {
        digest["stall_guard"] =
            json!({ "tripped": state.intents.values().any(crate::stall_guard::is_guard_parked) });
    }
    digest.to_string()
}

fn active_primitive_count(state: &holmes_kernel::CaseState) -> usize {
    state.primitives.values().filter(|p| !p.invalidated).count()
}

fn operator_chat_cursor(state: &holmes_kernel::CaseState) -> usize {
    state
        .chat_messages
        .iter()
        .filter(|m| m.role == ChatRole::Operator)
        .count()
}

/// Pure gating helper for Strategist queue backpressure & StallGuard quiescence (`#91` Item 7).
pub(crate) fn should_suppress_strategist_wakeup(
    state: &holmes_kernel::CaseState,
    stall_guard_enabled: bool,
    seen_operator_msg_count: usize,
    last_goal_scheduled_rev: u64,
    last_prim_count: usize,
) -> bool {
    let worker_cap = state.policy.max_concurrent_workers.clamp(1, 16);
    let open_ready_count = state
        .intents
        .values()
        .filter(|i| i.status == IntentStatus::Open && state.is_intent_dag_ready(i))
        .count();
    let new_prim_hit = active_primitive_count(state) > last_prim_count;
    let new_op_directive = operator_chat_cursor(state) > seen_operator_msg_count;
    let has_unscheduled_goal = state.goals.values().any(|g| {
        matches!(
            g.status,
            holmes_kernel::GoalStatus::Open | holmes_kernel::GoalStatus::InProgress
        ) && (g.updated_at_revision > last_goal_scheduled_rev || open_ready_count == 0)
            && !state.intents.values().any(|i| {
                matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                    && (i.goal_id.as_deref() == Some(g.id.as_str())
                        || i.description.contains(&g.id)
                        || i.title.contains(&g.id))
            })
    });
    if open_ready_count >= (worker_cap as usize).saturating_mul(2)
        && !has_unscheduled_goal
        && !new_prim_hit
        && !new_op_directive
    {
        return true;
    }
    if stall_guard_enabled
        && state
            .intents
            .values()
            .any(crate::stall_guard::is_guard_parked)
        && !new_op_directive
    {
        return true;
    }
    false
}

async fn run_async_strategist(
    executor: ToolExecutor,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
) {
    let broker = executor.broker().clone();
    let initial_state = broker.store().read_arc().ok();
    let mut last_reviewed_rev = initial_state.as_ref().map(|s| s.revision).unwrap_or(0);
    let mut last_goal_scheduled_rev = last_reviewed_rev;
    let mut last_prim_count = initial_state
        .as_ref()
        .map(|s| active_primitive_count(s))
        .unwrap_or(0);
    let mut seen_operator_msg_count = initial_state
        .as_ref()
        .map(|s| operator_chat_cursor(s))
        .unwrap_or(0);
    let mut last_cog_sig = initial_state
        .as_ref()
        .map(|s| strategist_cognitive_signature(s))
        .unwrap_or(0);
    let mut last_recon_len = broker
        .fs_read("RECON_STATE.md", None, None)
        .map(|s| s.len())
        .unwrap_or(0);
    drop(initial_state);
    let mut last_run_at = Instant::now() - Duration::from_secs(60);
    let mut consecutive_strat_errors = 0u32;
    let cadence = config.strategist_cadence_revisions.max(1);
    let ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
    };

    loop {
        tokio::select! {
            changed = cancel_rx.changed() => { if changed.is_err() || *cancel_rx.borrow() { break; } }
            _ = tokio::time::sleep(Duration::from_millis(600)) => {}
        }
        let Ok(state) = broker.store().read_arc() else {
            continue;
        };
        if state.operational_state != CaseOperationalState::Active {
            continue;
        };
        let _ = crate::stall_guard::detect_and_notify_stalled_workstreams(
            &broker,
            now_ms(),
            config.workstream_stall_notify_ms,
        );
        let Ok(state) = broker.store().read_arc() else {
            continue;
        };

        let cur_cog_sig = strategist_cognitive_signature(&state);
        let cur_recon_len = broker
            .fs_read("RECON_STATE.md", None, None)
            .map(|s| s.len())
            .unwrap_or(0);
        if cur_cog_sig == last_cog_sig && cur_recon_len == last_recon_len {
            // Pure operational/telemetry noise (`execution_recorded`, `artifact_registered`,
            // `proxy_connect`, or worker lease claims) — advance baseline revision without
            // burning Strategist LLM tokens!
            last_reviewed_rev = state.revision;
            continue;
        }
        let cur_active_prims = active_primitive_count(&state);
        let graph_non_trivial = cur_recon_len > 0
            || cur_active_prims > 0
            || !state.gaps.is_empty()
            || !state.discovered_assets.is_empty()
            || !state.dead_ends.is_empty()
            || !state.notes.is_empty()
            || !state.product_models.is_empty()
            || !state.invariants.is_empty()
            || !state.hypotheses.is_empty()
            || state.intents.len() > 1
            || state.intents.values().any(|i| {
                matches!(
                    i.status,
                    IntentStatus::Completed | IntentStatus::Parked | IntentStatus::Exhausted
                )
            });
        if !graph_non_trivial {
            continue;
        }

        let cur_op_cursor = operator_chat_cursor(&state);
        let new_op_directive = cur_op_cursor > seen_operator_msg_count;
        let cadence_hit = state.revision >= last_reviewed_rev.saturating_add(cadence)
            && (new_op_directive || last_run_at.elapsed() >= Duration::from_secs(30));
        let new_prim_hit = cur_active_prims > last_prim_count;
        let ready_count = state
            .next_claimable_intents("strategist-probe", now_ms(), 1)
            .len();
        let active_or_claimed = state
            .intents
            .values()
            .filter(|i| matches!(i.status, IntentStatus::Open | IntentStatus::Claimed))
            .count();
        let has_exhausted_or_unmet_goals = state
            .intents
            .values()
            .any(|i| i.status == IntentStatus::Exhausted)
            || state.goals.values().any(|g| {
                !matches!(
                    g.status,
                    holmes_kernel::GoalStatus::Completed | holmes_kernel::GoalStatus::Abandoned
                )
            });
        let has_unresolved_graph = state
            .intents
            .values()
            .any(|i| i.status == IntentStatus::Parked || !state.is_intent_dag_ready(i))
            || state
                .gaps
                .values()
                .any(|g| g.status == holmes_kernel::GapStatus::Open);
        // Immediate Anti-Stall wakeup on frontier starvation (`active_or_claimed == 0` while
        // Exhausted intents or unmet Goals remain), new Operator directive, Parked harvest,
        // OR new capability breakthrough!
        let min_reactive_cooldown = if new_op_directive {
            Duration::from_secs(1)
        } else if active_or_claimed == 0 {
            Duration::from_secs(8)
        } else {
            Duration::from_secs(30)
        };
        let reactive_wakeup = state.revision > last_reviewed_rev
            && last_run_at.elapsed() >= min_reactive_cooldown
            && (new_op_directive
                || new_prim_hit
                || (ready_count == 0 && has_unresolved_graph)
                || (active_or_claimed == 0 && has_exhausted_or_unmet_goals));

        if should_suppress_strategist_wakeup(
            &state,
            config.ablation.stall_guard,
            seen_operator_msg_count,
            last_goal_scheduled_rev,
            last_prim_count,
        ) {
            last_reviewed_rev = state.revision;
            last_cog_sig = cur_cog_sig;
            last_recon_len = cur_recon_len;
            continue;
        }

        if !cadence_hit && !reactive_wakeup {
            continue;
        }
        strategist_inflight.fetch_add(1, Ordering::SeqCst);
        let _strat_guard = InFlightGuard(Arc::clone(&strategist_inflight));
        last_run_at = Instant::now();

        let compact_digest = build_strategist_compact_digest(
            &state,
            config.ablation.endpoint_ledger,
            config.ablation.stall_guard,
        );
        let risk_briefing = if config.ablation.risk_coverage_ledger {
            build_strategist_risk_briefing(&state)
        } else {
            String::new()
        };
        let lean_recon = broker
            .fs_read("RECON_STATE.md", None, None)
            .ok()
            .map(|r| clip_head_tail(r.trim(), 10_000))
            .unwrap_or_default();
        let war_board = state.war_board_summary();
        let _ = executor.mcp().all_tools().await;
        let _ = broker.events().send(RuntimeEvent::AgentProgress {
            case_id: state.case_id.clone(),
            actor: ActorRole::Strategist,
            actor_id: ctx.actor_id.clone(),
            phase: format!("strategist_r{}", state.revision),
            detail: format!(
                "synthesizing {} primitives, {} gaps",
                state.primitives.len(),
                state.gaps.len()
            ),
        });

        let mut strategist_system = "You are Holmes v4 Full-Spectrum Security Strategist (`Planner`). `war_board`, `RECON_STATE.md`, and the compact Case Digest (including `operator_directives` & `operator_bans`) are ALREADY provided below — do NOT re-read `RECON_STATE.md` or raw `.js` files!\n\
             0. Concise Output Budget & Zero-Intent Pass: Keep internal reasoning brief (<400 words). Emit at most `3` high-value `upsert_intent` calls per turn (`description <= 480 chars`). If existing `Open`/`Claimed` intents already cover active goals and surfaces, emit **0** tool calls (1-sentence status) instead of inventing filler tasks!\n\
             1. Operator Directives & Hard Bans FIRST (TOP PRIORITY): Inspect `operator_directives`, `operator_bans`, and unfinished `goals` in the Digest FIRST. Immediately schedule any Operator-requested vector (e.g. GraphQL `batchExport` query/introspection/IDOR, backend XSS, multi-account IDOR) with `priority >= 300`, and **NEVER** schedule tasks matching `operator_bans` (e.g. banned CAPTCHA/login brute-forcing)!\n\
             2. Anti-Census & Retest-Isolation Law (STRICTLY ENFORCED BY KERNEL): (a) **One reproducible PoC proves a root cause** — NEVER schedule population `census`, `offline quantification`, or `offline join` tasks on already-confirmed findings! (b) **Workers CANNOT promote existing `Candidate` findings to `Verified`** (`Curator` & `Verifier` own finding promotion) — NEVER emit `promote-verify` intents for existing `Candidate` findings!\n\
             3. Unreported-Finding & Exhausted Continuation: Only schedule a `verify` intent if a genuinely NEW confirmed `[VULN]`/`[LEAK]` in `RECON_STATE.md` has ZERO matching entry in `Registered Findings`. For `Exhausted` intents on **unproven** surfaces, emit at most 1 continuation covering untested endpoints.\n\
             4. Self-Contained 4-Part Handoff Packet: Every `upsert_intent.description` MUST include exact endpoint + known session/tool IDs so Workers never waste turns searching files: `[Known Facts & Tool/Session] ... | [Single Mandate & Do-Not-Repeat] ... | [Scope] ... | [Deliverable] ...`."
            .to_string();
        if config.ablation.endpoint_ledger {
            strategist_system.push_str(
                "\n             (a) Endpoint Coverage Ledger & Write-Plane Priority: `endpoint_coverage` in the Digest lists \
                 endpoints never requested, concrete `Unprobed discovered methods` (e.g. `DELETE`/`PATCH`/`POST` extracted \
                 from frontend contracts), and single-identity endpoints. Schedule `Unprobed discovered methods` (especially \
                 `DELETE`/`PATCH`/`PUT` write planes) and multi-tenant auth state-machine flows (`auth_roles_count >= 2`) \
                 BEFORE low-severity header/config re-checks — a `GET /:id -> 404` DeadEnd applies ONLY to `GET` and NEVER \
                 exempts `DELETE`/`PATCH`/`PUT` on that resource template. For single-identity endpoints dispatch a cross-role \
                 `auth_diff_probe`, not another one-identity request.",
            );
        }
        if config.ablation.lineage_capsule {
            strategist_system.push_str(
                "\n             (b) Lineage: when you dispatch a continuation of an `Exhausted` intent, set its \
                 `parent_intent_id` so the next worker inherits a capsule of what was already tried instead of starting over.",
            );
        }
        if config.ablation.stall_guard {
            strategist_system.push_str(
                "\n             (c) StallGuard: if `stall_guard.tripped` in the Digest is true, the runtime has parked the \
                 queue because recent attempts produced nothing new. Emit NO `upsert_intent` calls — just a one-sentence \
                 status — until the operator responds.",
            );
        }
        if config.ablation.endpoint_ledger || config.ablation.lineage_capsule {
            strategist_system.push_str(
                "\n             (d) Object & State-Machine Cognition: when endpoints expose stateful domain objects (user profiles, \
                 roles, orders, webhooks/avatars, encrypted login packets), model their writable attributes and trust boundaries via \
                 `upsert_product_model` / `upsert_hypothesis`, and schedule targeted `DeepDive` or `Chain` intents (mass-assignment, \
                 SSRF chains, client-side crypto reverse) rather than flat endpoint scans.",
            );
        }
        if config.ablation.risk_coverage_ledger || config.ablation.traffic_search {
            strategist_system.push_str(
                "\n             (e) 2D Risk Coverage & Traffic Search: prioritize `needs_follow_up` entries and high-value endpoints \
                 missing priority `risk_area` checks in `[OPEN FOLLOW-UPS & UNEXAMINED HIGH-VALUE SURFACES]`, and use `search_traffic` \
                 for fast cross-exchange inspection instead of blind re-probing.",
            );
        }
        if let Some(extra) = config
            .system_prompt_appendix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            strategist_system.push_str("\n\n");
            strategist_system.push_str(extra);
        }

        let risk_section = if risk_briefing.is_empty() {
            String::new()
        } else {
            format!("\n\n{risk_briefing}")
        };
        // Deduplicated ~15KB Strategist context (eliminates the previous 59KB 3x RECON/Primitive duplication!).
        let mut strat_messages = vec![LlmMessage::User {
            content: format!(
                "--- RECON_STATE.md ---\n{lean_recon}\n\n--- Live War-Board ---\n{war_board}\n\n--- Compact Case Digest ---\n{compact_digest}{risk_section}"
            ),
        }];

        // Anti-Paralysis 2-Turn Strategist Loop:
        // - Turn 0: Strategist emits `upsert_intent` directly (or at most 1 surgical `fs_read` on an artifact).
        // - Turn 1 (Commit Turn): `fs_read` is stripped; also triggered if Turn 0 burned high output tokens
        //   in reasoning without emitting `tool_calls`!
        let mut emitted_graph_mutation = false;
        let mut strat_call_succeeded = false;
        let mut strat_last_err: Option<String> = None;
        let mut strat_turn = 0usize;
        let mut strat_empty_retries = 0usize;
        let mut strat_max_tokens: u32 = 16384;
        let mut strat_commit_prompt_pushed = false;
        while strat_turn < 2 {
            if *cancel_rx.borrow() {
                break;
            }
            let cur_tools_state = broker
                .store()
                .read_arc()
                .unwrap_or_else(|_| Arc::clone(&state));
            let mut turn_tools =
                executor.definitions_for_context(&ctx, &cur_tools_state, config.ablation);
            if strat_turn >= 1 {
                turn_tools.retain(|t| t.name != "fs_read");
                if !emitted_graph_mutation && !strat_commit_prompt_pushed {
                    strat_commit_prompt_pushed = true;
                    strat_messages.push(LlmMessage::User {
                        content: "[PLANNING COMMIT TURN — ZERO PROSE, READ TOOLS DISABLED] Immediately emit 1..=3 concise `upsert_intent` / `upsert_gap` / `upsert_goal` tool calls now (description <= 480 chars each), or output a 1-sentence status if zero changes are needed.".into(),
                    });
                }
            }
            yield_to_active_lead(&lead_inflight, &mut cancel_rx).await;
            let call_started = Instant::now();
            let prompt_chars = strategist_system.len() + estimate_history_chars(&strat_messages);
            let strat_req = ChatRequest {
                model: config.models.strong_model.clone(),
                system: strategist_system.clone(),
                messages: strat_messages.clone(),
                tools: turn_tools,
                temperature: Some(0.2),
                max_tokens: Some(strat_max_tokens),
            };
            let resp = match complete_streaming_with_idle_watchdog(
                config.models.strong_provider.as_ref(),
                strat_req,
                effective_stream_idle_timeout(),
                effective_strategist_max_wall(),
                false,
            )
            .await
            {
                Ok(r) => {
                    strat_call_succeeded = true;
                    consecutive_strat_errors = 0;
                    record_and_emit_usage(&broker, &usage, &r.usage);
                    let tc_names: Vec<&str> =
                        r.tool_calls.iter().map(|t| t.name.as_str()).collect();
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "llm_call",
                            "actor": "strategist",
                            "actor_id": ctx.actor_id,
                            "model": config.models.strong_model,
                            "turn": strat_turn + 1,
                            "latency_ms": call_started.elapsed().as_millis() as u64,
                            "input_tokens": r.usage.input_tokens,
                            "output_tokens": r.usage.output_tokens,
                            "prompt_chars": prompt_chars,
                            "tool_calls": tc_names,
                            "text_preview": preview_chars(r.text.trim(), 160),
                            "compacted": false,
                            "error": null,
                        }),
                    );
                    r
                }
                Err(err_msg) => {
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "llm_call",
                            "actor": "strategist",
                            "actor_id": ctx.actor_id,
                            "model": config.models.strong_model,
                            "turn": strat_turn + 1,
                            "latency_ms": call_started.elapsed().as_millis() as u64,
                            "prompt_chars": prompt_chars,
                            "tool_calls": [],
                            "text_preview": "",
                            "compacted": false,
                            "error": err_msg,
                        }),
                    );
                    strat_last_err = Some(err_msg);
                    break;
                }
            };

            if resp.text.trim().is_empty() && resp.tool_calls.is_empty() {
                if strat_empty_retries < 1 {
                    strat_empty_retries += 1;
                    strat_max_tokens = 24576;
                    strat_messages.push(LlmMessage::User {
                        content: "[SYSTEM] Your previous planning response was empty (internal reasoning budget exhausted). Keep internal reasoning brief (<= 500 words) and emit your concrete planning tool calls or 1-sentence status immediately.".into(),
                    });
                    continue;
                }
                break;
            }

            let cur_strat_turn = strat_turn;
            strat_turn += 1;

            if resp.tool_calls.is_empty() {
                // If Turn 0 exhausted output tokens in internal reasoning (>= 6000 tokens) without
                // emitting tool calls, continue into Turn 1 (`[PLANNING COMMIT TURN]`) so Strategist
                // gets a forced commit shot instead of silently dropping the planning cycle!
                if cur_strat_turn == 0
                    && (resp.usage.output_tokens >= 6000 || resp.reasoning_exhausted)
                {
                    if !resp.text.trim().is_empty() {
                        strat_messages.push(LlmMessage::Assistant {
                            text: preview_chars(resp.text.trim(), 600),
                            tool_calls: Vec::new(),
                        });
                    }
                    continue;
                }
                break;
            }
            strat_messages.push(LlmMessage::Assistant {
                text: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
            });

            for tc in &resp.tool_calls {
                if tc.name != "fs_read" {
                    emitted_graph_mutation = true;
                }
                emit_tool_call_started(&broker, &ctx.actor_id, tc);
                let tool_started = Instant::now();
                let out = executor.execute(&ctx, &tc.name, tc.arguments.clone()).await;
                let strat_max_out = executor
                    .effective_tuning()
                    .resolve_for_model(&config.models.strong_model)
                    .max_tool_output_chars;
                let folded = fold_tool_output(&out.content, strat_max_out);
                append_case_trace(
                    &broker,
                    &json!({
                        "ts_ms": now_ms(),
                        "kind": "tool_exec",
                        "actor": "strategist",
                        "actor_id": ctx.actor_id,
                        "tool_name": tc.name,
                        "args_preview": preview_chars(&tc.arguments.to_string(), 160),
                        "duration_ms": tool_started.elapsed().as_millis() as u64,
                        "is_error": out.is_error,
                        "output_chars": out.content.len(),
                        "folded": folded.len() < out.content.len(),
                        "artifact_hash": extract_artifact_hash(&out.content),
                        "error_preview": if out.is_error { Some(preview_chars(&out.content, 200)) } else { None },
                    }),
                );
                strat_messages.push(LlmMessage::ToolResult {
                    tool_call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    content: folded,
                    is_error: out.is_error,
                });
            }
        }
        if strat_call_succeeded {
            let post_state = broker.store().read_arc().unwrap_or(state);
            last_reviewed_rev = post_state.revision;
            last_goal_scheduled_rev = post_state.revision;
            last_prim_count = active_primitive_count(&post_state);
            seen_operator_msg_count = operator_chat_cursor(&post_state);
            last_cog_sig = strategist_cognitive_signature(&post_state);
            last_recon_len = broker
                .fs_read("RECON_STATE.md", None, None)
                .map(|s| s.len())
                .unwrap_or(cur_recon_len);
            last_run_at = Instant::now();
        } else {
            // Keep `last_reviewed_rev` / `last_cog_sig` at their prior baseline so a transient
            // timeout or 429/5xx is retried with bounded exponential backoff instead of leaving
            // unmet Goals stranded forever (#48.4)!
            consecutive_strat_errors = consecutive_strat_errors.saturating_add(1);
            if consecutive_strat_errors == 2
                && let Some(ref err_msg) = strat_last_err
            {
                record_system_reply(
                    &broker,
                    format!(
                        "⚠ Async Strategist failed twice consecutively ({err_msg}); retrying with backoff."
                    ),
                );
            }
            let backoff_secs = (4u64 << consecutive_strat_errors.min(4)).min(60);
            tokio::select! {
                changed = cancel_rx.changed() => { if changed.is_err() || *cancel_rx.borrow() { break; } }
                _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            }
        }
    }
}

fn record_and_emit_usage(broker: &RuntimeBroker, tracker: &UsageTracker, usage: &TokenUsage) {
    let snap = tracker.record(usage);
    if let Ok(state) = broker.store().read_arc() {
        let _ = broker.events().send(RuntimeEvent::TokenUsageUpdated {
            case_id: state.case_id.clone(),
            input_tokens: snap.input_tokens,
            output_tokens: snap.output_tokens,
            llm_calls: snap.llm_calls,
        });
    }
}

fn emit_tool_call_started(broker: &RuntimeBroker, actor_id: &str, tc: &ToolCall) {
    if let Ok(state) = broker.store().read_arc() {
        let raw = tc.arguments.to_string();
        let preview: String = if raw.chars().count() > 160 {
            let cut: String = raw.chars().take(160).collect();
            format!("{cut}…")
        } else {
            raw
        };
        let _ = broker.events().send(RuntimeEvent::ToolCallStarted {
            case_id: state.case_id.clone(),
            actor_id: actor_id.to_string(),
            tool_name: tc.name.clone(),
            args_preview: preview,
        });
    }
}

fn spawn_independent_verifier(
    broker: RuntimeBroker,
    verifier_model: Option<String>,
    finding_id: String,
    inflight: Option<Arc<AtomicUsize>>,
) {
    let is_active = broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
    if !is_active {
        return;
    }
    tokio::spawn(async move {
        let _guard = inflight.as_ref().map(InFlightGuard::acquire);
        let still_active = broker
            .store()
            .read_arc()
            .ok()
            .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
        if !still_active {
            return;
        }
        let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
        if let Some((fid, iid)) = finding_id.split_once('#') {
            let _ = broker
                .run_background_instance_verification(&verifier_id, verifier_model, fid, iid)
                .await;
        } else {
            let _ = broker
                .run_background_verification(&verifier_id, verifier_model, &finding_id)
                .await;
        }
    });
}

const MAX_AUTO_CURATOR_RUNS_PER_MISSION: usize = 6;
const MAX_AUTO_REPAIRS_PER_FINDING: u8 = 2;

pub(crate) fn build_strategist_risk_briefing(state: &holmes_kernel::CaseState) -> String {
    let summary = crate::tools::build_risk_coverage_summary_json(state, None);
    let follow_ups = summary
        .get("needs_follow_up")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let unexamined = summary
        .get("high_value_unexamined")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    if state.risk_coverage.is_empty() && follow_ups.is_empty() && unexamined.is_empty() {
        return String::new();
    }
    let total = summary
        .get("total_recorded")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let mut lines = vec![format!(
        "[OPEN FOLLOW-UPS & UNEXAMINED HIGH-VALUE SURFACES]\nRecorded 2D risk cells: {total}"
    )];
    if !follow_ups.is_empty() {
        lines.push("Needs Follow-Up:".into());
        for item in follow_ups.iter().take(8) {
            let sk = item
                .get("surface_key")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-");
            let area = item
                .get("risk_area")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-");
            let reason = item
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            lines.push(format!("- `{sk}#{area}`: {}", preview_chars(reason, 96)));
        }
    }
    if !unexamined.is_empty() {
        lines.push("Unexamined High-Value Surfaces:".into());
        for item in unexamined.iter().take(10) {
            let sk = item
                .get("surface_key")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-");
            let methods: Vec<&str> = item
                .get("methods")
                .and_then(serde_json::Value::as_array)
                .map(|arr| arr.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            let areas: Vec<&str> = item
                .get("unexamined_risk_areas")
                .and_then(serde_json::Value::as_array)
                .map(|arr| arr.iter().filter_map(serde_json::Value::as_str).collect())
                .unwrap_or_default();
            lines.push(format!(
                "- [{}] `{sk}` -> missing: {}",
                methods.join(","),
                areas.join(", ")
            ));
        }
    }
    let mut out = String::new();
    for line in lines {
        let sep = if out.is_empty() { "" } else { "\n" };
        if out.len() + sep.len() + line.len() > 1_500 {
            break;
        }
        out.push_str(sep);
        out.push_str(&line);
    }
    out
}

fn total_finding_verification_receipts(f: &holmes_kernel::Finding) -> usize {
    f.verifications.len()
        + f.instances
            .iter()
            .map(|inst| inst.verifications.len())
            .sum::<usize>()
}

fn finding_has_urgent_needs_repair_with_hint(f: &holmes_kernel::Finding) -> bool {
    if f.status == holmes_kernel::FindingStatus::Candidate
        && f.verifications.last().is_some_and(|r| {
            r.outcome == holmes_kernel::VerificationOutcome::NeedsRepair
                && r.repair_hint
                    .as_deref()
                    .is_some_and(|h| !h.trim().is_empty())
        })
    {
        return true;
    }
    f.status != holmes_kernel::FindingStatus::Rejected
        && f.status != holmes_kernel::FindingStatus::Signed
        && f.instances.iter().any(|inst| {
            inst.status == holmes_kernel::InstanceVerificationStatus::NeedsRepair
                && inst.verifications.last().is_some_and(|r| {
                    r.outcome == holmes_kernel::VerificationOutcome::NeedsRepair
                        && r.repair_hint
                            .as_deref()
                            .is_some_and(|h| !h.trim().is_empty())
                })
        })
}

/// Detect urgent event-driven Micro-Curator work (`#94` Item 10) that MUST NOT wait for
/// `worker_inflight == 0`:
/// 1. Any `Candidate` finding (or child instance) whose latest verification receipt is
///    `VerificationOutcome::NeedsRepair` with a non-empty `repair_hint`, capped at `< 2`
///    auto-repairs per `finding_id` and only once per new verification receipt.
/// 2. Any normalized Web Origin accumulating `>= 3` unmerged `Candidate` findings whose ID set
///    has changed since the last urgent consolidation pass on that Origin.
pub(crate) fn collect_urgent_micro_curator_targets(
    state: &holmes_kernel::CaseState,
    auto_repair_counts: &BTreeMap<String, u8>,
    last_repaired_ver_counts: &BTreeMap<String, usize>,
    last_urgent_origin_sets: &BTreeMap<String, BTreeSet<String>>,
) -> (
    BTreeSet<String>,
    Vec<(String, usize)>,
    BTreeMap<String, BTreeSet<String>>,
) {
    if state.operational_state != CaseOperationalState::Active {
        return (BTreeSet::new(), Vec::new(), BTreeMap::new());
    }
    let mut target_ids = BTreeSet::new();
    let mut repair_triggers = Vec::new();
    let mut origin_candidates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for f in state.findings.values() {
        if finding_has_urgent_needs_repair_with_hint(f) {
            let repairs_so_far = auto_repair_counts.get(&f.id).copied().unwrap_or(0);
            let cur_ver_cnt = total_finding_verification_receipts(f);
            let prev_ver_cnt = last_repaired_ver_counts.get(&f.id).copied().unwrap_or(0);
            if repairs_so_far < MAX_AUTO_REPAIRS_PER_FINDING && cur_ver_cnt > prev_ver_cnt {
                target_ids.insert(f.id.clone());
                repair_triggers.push((f.id.clone(), cur_ver_cnt));
            }
        }
        if f.status == holmes_kernel::FindingStatus::Candidate
            && f.appends_to.is_none()
            && let Some(orig) = holmes_kernel::extract_single_finding_origin(f)
        {
            origin_candidates
                .entry(orig)
                .or_default()
                .insert(f.id.clone());
        }
    }

    let mut triggered_origins = BTreeMap::new();
    for (orig, ids) in origin_candidates {
        if ids.len() >= 3 && last_urgent_origin_sets.get(&orig) != Some(&ids) {
            target_ids.extend(ids.iter().cloned());
            triggered_origins.insert(orig, ids);
        }
    }

    (target_ids, repair_triggers, triggered_origins)
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct CuratorWatermark {
    pub last_curated_finding_rev: u64,
    pub runs_done: usize,
}

pub(crate) fn max_case_finding_or_instance_rev(state: &holmes_kernel::CaseState) -> u64 {
    state
        .findings
        .values()
        .filter(|f| f.status != holmes_kernel::FindingStatus::Rejected)
        .map(|f| {
            let max_inst_rev = f
                .instances
                .iter()
                .map(|inst| inst.proposed_at_revision)
                .max()
                .unwrap_or(0);
            f.proposed_at_revision.max(max_inst_rev)
        })
        .max()
        .unwrap_or(0)
}

pub fn load_curator_watermark(logs_dir: &std::path::Path) -> Option<CuratorWatermark> {
    let path = logs_dir.join("curator_watermark.json");
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<CuratorWatermark>(&raw).ok()
}

pub fn save_curator_watermark(logs_dir: &std::path::Path, wm: &CuratorWatermark) {
    if std::fs::create_dir_all(logs_dir).is_ok()
        && let Ok(bytes) = serde_json::to_vec_pretty(wm)
    {
        let _ = std::fs::write(logs_dir.join("curator_watermark.json"), bytes);
    }
}

pub(crate) fn should_trigger_auto_curator(
    state: &holmes_kernel::CaseState,
    last_curated_finding_rev: u64,
) -> Option<u64> {
    if state.operational_state != CaseOperationalState::Active {
        return None;
    }
    let any_ready_or_claimed_intent = state.intents.values().any(|i| {
        i.status == IntentStatus::Claimed
            || (i.status == IntentStatus::Open && state.is_intent_dag_ready(i))
    });
    if any_ready_or_claimed_intent {
        return None;
    }
    let max_proposal_rev = max_case_finding_or_instance_rev(state);
    if max_proposal_rev == 0 || max_proposal_rev <= last_curated_finding_rev {
        return None;
    }

    // Trigger only when actionable consolidation/repair work exists:
    // (a) >= 2 non-Signed active findings share a normalized Web Origin, OR
    // (b) >= 1 Candidate finding failed verification (`Falsified`) and needs spec triage.
    let mut origin_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut has_falsified_candidate = false;
    for f in state.findings.values() {
        if f.status == holmes_kernel::FindingStatus::Rejected
            || f.status == holmes_kernel::FindingStatus::Signed
        {
            continue;
        }
        if f.status == holmes_kernel::FindingStatus::Candidate
            && f.verifications.last().is_some_and(|r| {
                matches!(
                    r.outcome,
                    holmes_kernel::VerificationOutcome::Falsified
                        | holmes_kernel::VerificationOutcome::NeedsRepair
                )
            })
        {
            has_falsified_candidate = true;
        }
        if f.instances.iter().any(|inst| {
            matches!(
                inst.status,
                holmes_kernel::InstanceVerificationStatus::NeedsRepair
                    | holmes_kernel::InstanceVerificationStatus::Falsified
            )
        }) {
            has_falsified_candidate = true;
        }
        if let Some(orig) = holmes_kernel::extract_single_finding_origin(f) {
            *origin_counts.entry(orig).or_insert(0) += 1;
        }
    }
    let has_multi_on_same_origin = origin_counts.values().any(|&cnt| cnt >= 2);
    (has_multi_on_same_origin || has_falsified_candidate).then_some(max_proposal_rev)
}

#[allow(clippy::too_many_arguments)]
async fn run_managed_auto_curator(
    broker: RuntimeBroker,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    lead_inflight: Arc<AtomicUsize>,
    strategist_inflight: Arc<AtomicUsize>,
    worker_inflight: Arc<AtomicUsize>,
    verifier_inflight: Arc<AtomicUsize>,
    curator_busy: Arc<std::sync::atomic::AtomicBool>,
    auto_repair_counts: Arc<std::sync::Mutex<BTreeMap<String, u8>>>,
) {
    struct CuratorBusyGuard(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for CuratorBusyGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    let logs_dir = broker.store().logs_dir();
    let (mut last_curated_finding_rev, mut runs_done) =
        if let Some(wm) = load_curator_watermark(&logs_dir) {
            (wm.last_curated_finding_rev, wm.runs_done)
        } else {
            let init_rev = broker
                .store()
                .read_arc()
                .ok()
                .map(|s| max_case_finding_or_instance_rev(&s))
                .unwrap_or(0);
            save_curator_watermark(
                &logs_dir,
                &CuratorWatermark {
                    last_curated_finding_rev: init_rev,
                    runs_done: 0,
                },
            );
            (init_rev, 0usize)
        };
    let mut last_repaired_ver_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut last_urgent_origin_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut events_rx = broker.events().subscribe();

    loop {
        if *cancel_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            ev = events_rx.recv() => {
                if matches!(ev, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
        }
        if *cancel_rx.borrow() {
            break;
        }
        if curator_busy.load(Ordering::SeqCst) {
            continue;
        }
        let Ok(state) = broker.store().read_arc() else {
            continue;
        };
        if state.operational_state != CaseOperationalState::Active {
            continue;
        }

        let cur_repair_snapshot = auto_repair_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let (urgent_ids, repair_triggers, urgent_origins) = collect_urgent_micro_curator_targets(
            &state,
            &cur_repair_snapshot,
            &last_repaired_ver_counts,
            &last_urgent_origin_sets,
        );

        let is_urgent = !urgent_ids.is_empty();
        let mut queue_drain_trigger_rev: Option<u64> = None;

        if !is_urgent {
            if runs_done >= MAX_AUTO_CURATOR_RUNS_PER_MISSION
                || lead_inflight.load(Ordering::SeqCst) > 0
                || strategist_inflight.load(Ordering::SeqCst) > 0
                || worker_inflight.load(Ordering::SeqCst) > 0
                || verifier_inflight.load(Ordering::SeqCst) > 0
            {
                continue;
            }
            let Some(trigger_rev) = should_trigger_auto_curator(&state, last_curated_finding_rev)
            else {
                continue;
            };
            queue_drain_trigger_rev = Some(trigger_rev);
        }

        if curator_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            continue;
        }
        let _busy_guard = CuratorBusyGuard(Arc::clone(&curator_busy));

        let banner = if is_urgent {
            "事件驱动 Micro-Curator 已激活（实时修补 NeedsRepair 复现规约 / 同源候选归并）…"
        } else {
            "自动编审官 Curator 已激活（队列排空自动合并同根因漏洞与修复规约）…"
        };
        if !try_claim_curator_job(&state.case_id, banner) {
            continue;
        }
        // Re-check operational_state & cancel immediately after claiming so a concurrent Pause/Stop
        // never launches an LLM call!
        let still_active = !*cancel_rx.borrow()
            && broker
                .store()
                .read_arc()
                .ok()
                .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
        if !still_active {
            let slot = curator_status_slot(&state.case_id);
            let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
            g.running = false;
            g.phase = "案件已暂停或停止，跳过自动编审".into();
            g.updated_at_ms = now_ms();
            continue;
        }

        if is_urgent {
            {
                let mut counts = auto_repair_counts.lock().unwrap_or_else(|e| e.into_inner());
                for (fid, ver_cnt) in &repair_triggers {
                    let next = counts.get(fid).copied().unwrap_or(0).saturating_add(1);
                    counts.insert(fid.clone(), next);
                    last_repaired_ver_counts.insert(fid.clone(), *ver_cnt);
                }
            }
            for (orig, ids) in urgent_origins {
                last_urgent_origin_sets.insert(orig, ids);
            }
        }

        let fast_fb = Some((
            Arc::clone(&config.models.fast_provider),
            config.models.fast_model.clone(),
        ));
        let focus_msg = if is_urgent {
            "事件驱动增量 Micro-Curator：优先依据 `last_verification_repair_hint` 修补 `needs_repair` 候选漏洞的 `verification` 复现规约，并依据「一处修复准则」归并同 Origin 下 >= 3 条同根因候选漏洞。"
        } else {
            "依据「一处修复准则」归并同 Origin 下同根因症状拆单（如全域 CORS 或同一开发模式构建问题，优先保留 verified 条目；严禁直接改动 signed 条目，若命中 signed 则转为 appends_to），并修补 falsified 候选复现规约。"
        };
        let pass_fut = run_curator_pass_scoped(
            broker.clone(),
            Arc::clone(&config.models.strong_provider),
            config.models.strong_model.clone(),
            fast_fb,
            config.models.verifier_model_label.clone(),
            Some(focus_msg.into()),
            Some(Arc::clone(&usage)),
            true,
            Some(state.case_id.clone()),
            true,
            Some(Arc::clone(&verifier_inflight)),
            is_urgent.then_some(urgent_ids),
            config.ablation,
        );

        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    break;
                }
            }
            pass_res = pass_fut => {
                if pass_res.is_ok() && let Some(trigger_rev) = queue_drain_trigger_rev {
                    runs_done += 1;
                    let post_max_rev = broker
                        .store()
                        .read_arc()
                        .ok()
                        .map(|s| max_case_finding_or_instance_rev(&s))
                        .unwrap_or(trigger_rev);
                    last_curated_finding_rev = last_curated_finding_rev.max(trigger_rev).max(post_max_rev);
                    save_curator_watermark(
                        &logs_dir,
                        &CuratorWatermark {
                            last_curated_finding_rev,
                            runs_done,
                        },
                    );
                }
            }
        }
    }
}

/// Build a **cache-stable** system prompt for Lead Investigator.
/// Deliberately omits volatile fields (`revision`, `head_hash`, live counters, and changing
/// `RECON_STATE.md`) so the LLM prompt prefix stays byte-identical across turns and maximizes
/// server-side KV Prompt Caching. Dynamic workspace state is injected per user turn / compaction.
#[allow(clippy::too_many_arguments)]
fn build_lead_system_prompt(
    broker: &RuntimeBroker,
    enable_swarm: bool,
    appendix: Option<&str>,
    web_intel_channel: Option<&str>,
) -> String {
    let static_case_header = broker
        .store()
        .read_arc()
        .map(|s| {
            let targets: Vec<String> = s.targets.keys().cloned().collect();
            let goals: Vec<serde_json::Value> = s
                .goals
                .values()
                .map(|g| {
                    json!({
                        "id": g.id,
                        "parent_id": g.parent_id,
                        "title": g.title,
                        "target": g.target,
                        "status": g.status,
                        "priority": g.priority,
                    })
                })
                .collect();
            serde_json::to_string_pretty(&json!({
                "case_id": s.case_id,
                "objective": s.objective,
                "targets": targets,
                "initial_goals": goals,
                "upstream_proxy": s.policy.upstream_proxy,
                "osint_allowed_hosts": s.policy.osint_allowed_hosts,
                "auto_promote_high_confidence_assets": s.policy.auto_promote_high_confidence_assets,
            }))
            .unwrap_or_default()
        })
        .unwrap_or_default();
    let role_mode_directive = if enable_swarm {
        "Swarm Supervisor Mode (`enable_swarm=true` — HARD TOOL ISOLATION IN FORCE):\n\
         - Direct probing/shell/browser tools (`shell_exec`, `http_request`, `chrome-hook`) are physically disabled on `Lead` so you stay 100% responsive (<15s, 1–3 turns per message) and NEVER block the Worker pool!\n\
         - When the Operator asks a progress question, inspect `[SHARED WORKSPACE SNAPSHOT]` / `read_blackboard` / `list_findings_detail` in 1 turn and answer directly in concise Chinese.\n\
         - When the Operator assigns a target/vector (e.g. GraphQL `batchExport`, backend XSS) or provides test accounts/cookies, IMMEDIATELY: (1) store raw cookies/tokens via `save_auth_profile` (or dispatch a login+vault-sync `upsert_intent` if username/password login is needed); (2) emit `1..=3` P0 `upsert_intent` tasks (auto-boosted to `priority >= 400`, carrying `[Known Facts & Tool/Session] | [Single Mandate & Do-Not-Repeat] | [Scope] | [Deliverable]`); (3) prune conflicting/banned `Open` intents via `upsert_intent(status=\"pruned\")` + `record_dead_end` when the Operator bans an action (e.g. 'stop CAPTCHA brute-force'); and (4) reply concisely in Chinese!"
    } else {
        "Solo Veteran Pentester Mode (`enable_swarm=false`):\n\
         - Run the full end-to-end pentest loop directly: map broad attack surface (`web_surface_probe` + `tools/holmes_auto_enum.py`), pursue 2–3 diverse attack routes, crystallize concurrent Python enumerators (`crystallize_tool(..., run_now_args=[...])`) whenever testing >=5 endpoints/params/ciphers, store credentials via `save_auth_profile`. If the Operator provides an upstream proxy (Burp / VPN), direct them to 「策略与审批 → 全局上游代理」: Case policy is Operator-only and agents have no tool to change it."
    };
    let mut prompt = format!(
        "You are Holmes v4 Lead Investigator — a senior penetration testing commander conducting comprehensive, \
         full-spectrum security assessments across Critical / High / Medium / Low / Info.\n\
         {role_mode_directive}\n\
         Core Craft & Code-Owned Rules (NON-NEGOTIABLE):\n\
         1. Automated Concurrent Tooling Over Manual Clicking: Use `tools/holmes_auto_enum.py` and `crystallize_tool(..., run_now_args=[...])` \
            with `ThreadPoolExecutor` + Soft-404 deduplication whenever probing >=5 routes, param permutations, or custom JS encryption (`httpEncrypt`); \
            reserve `http_request` for surgical 1-shot confirmation.\n\
         2. Adversarial Self-Check & Immediate Finding Registration (`propose_finding`): Before calling `propose_finding`, verify a real live trigger \
            vs SPA Soft-404 (`soft_404_hint`), WAF block (`waf_warning`), or pure version-to-CVE guess. Log EVERY confirmed reproducible defect across \
            ALL severities (`critical`, `high`, `medium`, `low`, `info`) immediately via `propose_finding` — audit `RECON_STATE.md` so zero confirmed \
            `[OBSERVED]`/`[VULN]`/`[LEAK]` items sit unrecorded in `findings`!\n\
         3. Bundled Browser & JS Hook Arsenal (`mcp__chrome-hook__*`): Holmes ships with a dedicated bundled Chromium + `chrome-hook` engine (`browser_launch`, \
            `browser_snapshot_actions` + `browser_action` `jev` loop, `browser_sitemap`/`browser_network_dump`/`browser_replay`/`browser_request_dual`, and pre-seeded \
            `tools/hooks/{{crypto_log.js,xhr_log.js,fetch_log.js}}` + `tools/js_search.py`). Dispatch browser/JS-hook intents whenever targets use SPAs, SSO/login forms, \
            dynamic post-auth menus, or client-side payload encryption (`httpEncrypt`); browser logins auto-sync into `workspace/auth_profiles.json`!\n\
         4. Workspace & Negative-Test Hygiene: Write files ONLY inside `workspace/` (`tools/` or `scratch/`) — **NEVER write to `/tmp`** and **NEVER inline \
            multi-line scripts in `bash -c`** (write script file first, then execute). NEVER call `record_dead_end` on transient timeouts or proxy errors. \
            When the Operator asks to organize/deduplicate/polish existing `findings` (issues), call `dispatch_curator(focus=...)` for full-board curation \
            (or `curate_findings` for quick 1–2 item tweaks)!\n\
         5. Proactive Deferral Disclosure (`defer_direction` & `### 被搁置方向`): NEVER silently drop or deprioritize an in-scope testing direction \
            (such as primary-target version->CVE verification displaced by other findings). Whenever you deprioritize, defer, or postpone a direction, \
            IMMEDIATELY call `defer_direction(workstream=..., reason=..., affected_scope=...)` so the Operator is notified proactively, and ALWAYS include \
            a `### 被搁置方向` section in periodic/checkpoint sitreps!\n\
         Case Scope:\n{static_case_header}"
    );
    if let Some(channel) = web_intel_channel {
        prompt.push_str(
            "\n\nWeb vulnerability intel (`web_search` / `web_fetch`, enabled by the Operator):\n",
        );
        prompt.push_str(LEAD_WEB_INTEL_RULE);
        prompt.push_str("\nChannel: ");
        prompt.push_str(channel);
        prompt.push('.');
    }
    if let Some(extra) = appendix.filter(|s| !s.trim().is_empty()) {
        prompt.push_str("\n\n");
        prompt.push_str(extra);
    }
    prompt
}

/// Deterministically render the mandatory `### 被搁置方向` section for Lead sitreps and
/// Case reports (`#99`), covering both unresolved `DeferredDirection` records and `Parked` intents.
pub fn render_deferred_directions_sitrep_section(state: &holmes_kernel::CaseState) -> String {
    let mut bullets: Vec<String> = Vec::new();
    let mut covered_intents: BTreeSet<&str> = BTreeSet::new();

    for d in state.deferred_directions.values().filter(|d| !d.resolved) {
        for iid in &d.related_intent_ids {
            covered_intents.insert(iid.as_str());
        }
        bullets.push(format!(
            "- **[{}]** {} — 原因：{}；影响范围：{}",
            d.kind.zh_label(),
            d.workstream,
            d.reason,
            d.affected_scope
        ));
    }

    for intent in state
        .intents
        .values()
        .filter(|i| i.status == IntentStatus::Parked && !covered_intents.contains(i.id.as_str()))
        .take(8)
    {
        let tgt = intent.target.as_deref().unwrap_or("global");
        let reason = intent
            .outcome_summary
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("等待前置条件或操作员确认");
        bullets.push(format!(
            "- **[已泊车 Intent]** `{}`（{}） — 原因：{}；影响范围：`{tgt}`",
            intent.id, intent.title, reason
        ));
    }

    if bullets.is_empty() {
        "### 被搁置方向\n- 当前无被搁置、降级或长期停摆的测试方向。".to_string()
    } else {
        format!("### 被搁置方向\n{}", bullets.join("\n"))
    }
}

fn record_lead_reply_with_sitrep(broker: &RuntimeBroker, text: String, force_sitrep_section: bool) {
    let final_text = if let Ok(st) = broker.store().read_arc() {
        let has_unresolved = st.deferred_directions.values().any(|d| !d.resolved)
            || st
                .intents
                .values()
                .any(|i| i.status == IntentStatus::Parked);
        let already_mentioned =
            text.contains("被搁置方向") || text.to_ascii_lowercase().contains("deferred direction");
        if !already_mentioned && (force_sitrep_section || has_unresolved) {
            format!(
                "{}\n\n{}",
                text.trim_end(),
                render_deferred_directions_sitrep_section(&st)
            )
        } else {
            text
        }
    } else {
        text
    };
    let msg = ChatMessage {
        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::Lead,
        content: clip_chat_for_ledger(&final_text, MAX_LEDGER_CHAT_BYTES),
        steering: false,
        timestamp_ms: now_ms(),
        artifact_hashes: BTreeSet::new(),
    };
    if let Ok(state) = broker
        .store()
        .record_chat(ActorRole::Lead, "lead-1", msg.clone())
    {
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: state.case_id.clone(),
            message: msg,
        });
    }
}

fn record_system_reply(broker: &RuntimeBroker, text: String) {
    let msg = ChatMessage {
        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
        role: ChatRole::System,
        content: clip_chat_for_ledger(&text, MAX_LEDGER_CHAT_BYTES),
        steering: false,
        timestamp_ms: now_ms(),
        artifact_hashes: BTreeSet::new(),
    };
    if let Ok(state) = broker
        .store()
        .record_chat(ActorRole::Runtime, "runtime-broker", msg.clone())
    {
        let _ = broker.events().send(RuntimeEvent::ChatMessage {
            case_id: state.case_id.clone(),
            message: msg,
        });
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct CuratorRunSummary {
    pub updated_count: usize,
    pub merged_count: usize,
    pub archived_count: usize,
    pub reverify_triggered: Vec<String>,
    pub active_findings_after: usize,
    pub curator_summary: String,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct CuratorJobStatus {
    pub running: bool,
    pub phase: String,
    pub batches_done: usize,
    pub batches_total: usize,
    pub merged_count: usize,
    pub updated_count: usize,
    pub archived_count: usize,
    pub active_findings_after: usize,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

fn curator_status_slot(case_id: &str) -> Arc<std::sync::Mutex<CuratorJobStatus>> {
    static STATUS_MAP: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<String, Arc<std::sync::Mutex<CuratorJobStatus>>>,
        >,
    > = std::sync::OnceLock::new();
    let map = STATUS_MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(case_id.to_string())
            .or_insert_with(|| Arc::new(std::sync::Mutex::new(CuratorJobStatus::default()))),
    )
}

/// Snapshot the live or most recent `Curator` job status for `case_id`.
pub fn get_curator_status(case_id: &str) -> CuratorJobStatus {
    let slot = curator_status_slot(case_id);
    let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    guard.clone()
}

/// Atomically claim a `Curator` run for `case_id`. Returns `false` if one is already running.
pub fn try_claim_curator_job(case_id: &str, initial_phase: impl Into<String>) -> bool {
    let slot = curator_status_slot(case_id);
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if guard.running {
        return false;
    }
    *guard = CuratorJobStatus {
        running: true,
        phase: initial_phase.into(),
        batches_done: 0,
        batches_total: 0,
        merged_count: 0,
        updated_count: 0,
        archived_count: 0,
        active_findings_after: 0,
        last_error: None,
        updated_at_ms: now_ms(),
    };
    true
}

struct CuratorJobGuard {
    slot: Arc<std::sync::Mutex<CuratorJobStatus>>,
    finalized: bool,
}

impl CuratorJobGuard {
    fn update<F: FnOnce(&mut CuratorJobStatus)>(&self, f: F) {
        let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g);
        g.updated_at_ms = now_ms();
    }

    fn finish_ok(&mut self, summary: &CuratorRunSummary, warning: Option<String>) {
        let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        g.running = false;
        g.batches_done = g.batches_total;
        g.merged_count = summary.merged_count;
        g.updated_count = summary.updated_count;
        g.archived_count = summary.archived_count;
        g.active_findings_after = summary.active_findings_after;
        g.phase = format!(
            "编审完成：归并重复 {} 条 · 修订润色 {} 条 · 当前有效漏洞 {} 条",
            summary.merged_count, summary.updated_count, summary.active_findings_after
        );
        g.last_error = warning;
        g.updated_at_ms = now_ms();
        self.finalized = true;
    }

    fn finish_err(&mut self, err_msg: String) {
        let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        g.running = false;
        g.phase = "编审执行中断".into();
        g.last_error = Some(err_msg);
        g.updated_at_ms = now_ms();
        self.finalized = true;
    }
}

impl Drop for CuratorJobGuard {
    fn drop(&mut self) {
        if !self.finalized {
            let mut g = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            g.running = false;
            if g.last_error.is_none() {
                g.last_error = Some("Curator 任务被中止".into());
            }
            g.updated_at_ms = now_ms();
        }
    }
}

const CURATOR_BATCH_SIZE: usize = 8;
pub(crate) const IDLE_CHUNK_TIMEOUT_SECS: u64 = 75;
pub(crate) const CURATOR_MAX_WALL_SECS: u64 = 240;
pub(crate) const STRATEGIST_MAX_WALL_SECS: u64 = 240;
const CURATOR_FAST_FALLBACK_MAX_WALL_SECS: u64 = 150;

#[cfg(test)]
static TEST_STREAM_IDLE_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static TEST_STREAM_MAX_WALL_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(crate) fn set_test_stream_watchdog_overrides_ms(idle_ms: u64, max_wall_ms: u64) {
    TEST_STREAM_IDLE_TIMEOUT_MS.store(idle_ms, Ordering::SeqCst);
    TEST_STREAM_MAX_WALL_MS.store(max_wall_ms, Ordering::SeqCst);
}

fn effective_stream_idle_timeout() -> Duration {
    #[cfg(test)]
    {
        let v = TEST_STREAM_IDLE_TIMEOUT_MS.load(Ordering::SeqCst);
        if v > 0 {
            return Duration::from_millis(v);
        }
    }
    Duration::from_secs(IDLE_CHUNK_TIMEOUT_SECS)
}

fn effective_curator_max_wall() -> Duration {
    #[cfg(test)]
    {
        let v = TEST_STREAM_MAX_WALL_MS.load(Ordering::SeqCst);
        if v > 0 {
            return Duration::from_millis(v);
        }
    }
    Duration::from_secs(CURATOR_MAX_WALL_SECS)
}

fn effective_strategist_max_wall() -> Duration {
    #[cfg(test)]
    {
        let v = TEST_STREAM_MAX_WALL_MS.load(Ordering::SeqCst);
        if v > 0 {
            return Duration::from_millis(v);
        }
    }
    Duration::from_secs(STRATEGIST_MAX_WALL_SECS)
}

/// Execute `complete_streaming` guarded by an **idle-chunk watchdog** (`deadline_ms` renewed on
/// every incoming text/reasoning/tool-call `StreamDelta`) bounded by an outer `max_wall` ceiling
/// (`#100` Item 4). Active reasoning streams (e.g. `glm-5.4` at 95s..140s) are never killed early,
/// while dead/hung TCP streams still fail fast within `idle_timeout`.
pub(crate) async fn complete_streaming_with_idle_watchdog(
    provider: &dyn LlmProvider,
    req: ChatRequest,
    idle_timeout: Duration,
    max_wall: Duration,
    vip_priority: bool,
) -> std::result::Result<crate::provider::LlmResponse, String> {
    let epoch = Instant::now();
    let idle_ms = idle_timeout.as_millis().max(20) as u64;
    let deadline_ms = Arc::new(AtomicU64::new(idle_ms));
    let dl_cb = Arc::clone(&deadline_ms);
    let delta_cb: DeltaCallback = Arc::new(move |_chunk: &str| {
        let now_rel = epoch.elapsed().as_millis() as u64;
        dl_cb.store(now_rel.saturating_add(idle_ms), Ordering::SeqCst);
    });

    let stream_fut = async {
        if vip_priority {
            crate::provider::with_vip_llm_priority(provider.complete_streaming(req, Some(delta_cb)))
                .await
        } else {
            provider.complete_streaming(req, Some(delta_cb)).await
        }
    };

    let idle_fut = async {
        loop {
            let dl = deadline_ms.load(Ordering::SeqCst);
            let now_rel = epoch.elapsed().as_millis() as u64;
            if now_rel >= dl {
                break;
            }
            let sleep_ms = (dl - now_rel).min(200).max(5);
            tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
        }
    };

    tokio::select! {
        biased;
        res = stream_fut => res.map_err(|e| e.to_string()),
        _ = tokio::time::sleep(max_wall) => Err(format!(
            "LLM streaming call exceeded outer wall ceiling ({:.1}s)",
            max_wall.as_secs_f64()
        )),
        _ = idle_fut => Err(format!(
            "LLM streaming call idle-timed out after {:.1}s without chunks",
            idle_timeout.as_secs_f64()
        )),
    }
}

/// On-demand, isolated-context Finding Triage & SRC Report Curator (`ActorRole::Curator`).
/// Works cleanly whether the Case is `Active`, `Paused`, or `Stopped` (only auto-triggers
/// live network `Verifier` runs when `CaseOperationalState::Active`).
pub async fn run_curator_pass(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
) -> Result<CuratorRunSummary> {
    run_curator_pass_internal(
        broker,
        provider,
        model,
        None,
        verifier_model_label,
        focus_instructions,
        None,
        false,
        None,
        false,
        None,
    )
    .await
}

/// Tracked variant supporting an optional `fast_fallback` `(provider, model)` (e.g. `glm-5.3-flash`)
/// and an optional `already_claimed` flag when `try_claim_curator_job` was invoked by the HTTP route.
pub async fn run_curator_pass_tracked(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
    already_claimed: bool,
) -> Result<CuratorRunSummary> {
    run_curator_pass_internal(
        broker,
        provider,
        model,
        fast_fallback,
        verifier_model_label,
        focus_instructions,
        None,
        already_claimed,
        None,
        false,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_curator_pass_internal(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
    usage_tracker: Option<Arc<UsageTracker>>,
    already_claimed: bool,
    claimed_case_id: Option<String>,
    is_auto: bool,
    verifier_inflight: Option<Arc<AtomicUsize>>,
) -> Result<CuratorRunSummary> {
    run_curator_pass_scoped(
        broker,
        provider,
        model,
        fast_fallback,
        verifier_model_label,
        focus_instructions,
        usage_tracker,
        already_claimed,
        claimed_case_id,
        is_auto,
        verifier_inflight,
        None,
        AblationSwitches::all_on(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_curator_pass_scoped(
    broker: RuntimeBroker,
    provider: Arc<dyn LlmProvider>,
    model: String,
    fast_fallback: Option<(Arc<dyn LlmProvider>, String)>,
    verifier_model_label: Option<String>,
    focus_instructions: Option<String>,
    usage_tracker: Option<Arc<UsageTracker>>,
    already_claimed: bool,
    claimed_case_id: Option<String>,
    is_auto: bool,
    verifier_inflight: Option<Arc<AtomicUsize>>,
    only_finding_ids: Option<BTreeSet<String>>,
    ablation: AblationSwitches,
) -> Result<CuratorRunSummary> {
    let fallback_case_id = claimed_case_id.or_else(|| {
        broker
            .store()
            .directory()
            .file_name()
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned)
    });
    // Establish CuratorJobGuard BEFORE `read_arc()?` when `already_claimed` is true so an early
    // ledger read error can NEVER strand `running = true` until server restart (#54.10)!
    let mut pre_guard = if already_claimed {
        fallback_case_id.as_deref().map(|cid| CuratorJobGuard {
            slot: curator_status_slot(cid),
            finalized: false,
        })
    } else {
        None
    };

    let state0 = broker.store().read_arc()?;
    let case_id = state0.case_id.clone();

    if !already_claimed && !try_claim_curator_job(&case_id, "正在启动漏洞编审官 Curator…")
    {
        return Err(crate::AgentError::Tool(
            "漏洞编审官 Curator 正在后台运行中，请等待当前批次完成".into(),
        ));
    }
    if let Some(mut g) = pre_guard.take() {
        g.finalized = true;
    }
    let mut job_guard = CuratorJobGuard {
        slot: curator_status_slot(&case_id),
        finalized: false,
    };

    let active_before = state0
        .findings
        .values()
        .filter(|f| f.status != holmes_kernel::FindingStatus::Rejected)
        .count();
    if active_before == 0 {
        let empty = CuratorRunSummary {
            curator_summary: "当前案件暂无待整理的活跃漏洞记录。".into(),
            ..CuratorRunSummary::default()
        };
        job_guard.finish_ok(&empty, None);
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id,
            revision: state0.revision,
        });
        return Ok(empty);
    }

    let mut summary = CuratorRunSummary::default();
    let mut reverify_set = std::collections::BTreeSet::new();

    // -------------------------------------------------------------------------
    // Phase 1 (<20ms, 0 LLM tokens): Deterministic same-endpoint / host-singleton pre-merge
    // -------------------------------------------------------------------------
    job_guard.update(|st| {
        st.phase = format!("阶段 1/2：正在对 {active_before} 条漏洞执行毫秒级同源规则预去重…");
    });
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: case_id.clone(),
        revision: state0.revision,
    });

    let pre_merged = crate::tools::auto_merge_duplicate_findings_in_ledger(&broker);
    summary.merged_count += pre_merged;
    job_guard.update(|st| {
        st.merged_count = summary.merged_count;
    });

    // -------------------------------------------------------------------------
    // Phase 2: VIP Priority Incremental Batches (<= 8 findings/batch, <8KB prompt)
    // -------------------------------------------------------------------------
    let state_after_pre = broker.store().read_arc()?;
    let mut remaining_findings: Vec<holmes_kernel::Finding> = state_after_pre
        .findings
        .values()
        .filter(|f| {
            f.status != holmes_kernel::FindingStatus::Rejected
                && only_finding_ids
                    .as_ref()
                    .is_none_or(|subset| subset.contains(&f.id))
        })
        .cloned()
        .collect();
    // Group findings on the same target/host together so semantic siblings land in the same batch!
    remaining_findings.sort_by(|a, b| a.target.cmp(&b.target).then_with(|| a.id.cmp(&b.id)));
    let remaining_ids: Vec<String> = remaining_findings.into_iter().map(|f| f.id).collect();

    if remaining_ids.is_empty() {
        job_guard.finish_ok(&summary, None);
        return Ok(summary);
    }

    let batches: Vec<Vec<String>> = remaining_ids
        .chunks(CURATOR_BATCH_SIZE)
        .map(|c| c.to_vec())
        .collect();
    let batches_total = batches.len();
    job_guard.update(|st| {
        st.batches_total = batches_total;
        st.active_findings_after = remaining_ids.len();
        st.phase = format!(
            "阶段 2/2：规则预归并 {pre_merged} 条完成，准备分 {batches_total} 批精修剩余 {} 条漏洞…",
            remaining_ids.len()
        );
    });

    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(ablation)
        .with_deferred_curator_reverify(true);
    let _ = executor.mcp().all_tools().await;
    let ctx = ToolContext {
        actor: ActorRole::Curator,
        actor_id: "curator-1".into(),
        active_intent_id: None,
    };

    let recon_excerpt = broker
        .fs_read("RECON_STATE.md", None, None)
        .ok()
        .map(|r| clip_head_tail(r.trim(), 3_500))
        .unwrap_or_default();

    let curator_system = "你是 Holmes v4 首席漏洞编审官（`ActorRole::Curator`），负责按批次对当前案件漏洞账本执行「一处修复准则」同根因归并、复现规约（`verification`）诊断修复与 SRC 级中文报告精修。\n\
        核心职责与铁律：\n\
        1. 一处修复准则与同根因归并（`merged_into` / `root_cause_key`）：对比 `current_batch_findings` 与全局索引 `all_active_index`，凡修改同一处配置、同一中间件规则或同一次构建模式即可一并消除的多条症状（例如同一 Origin 端口的多路由 CORS 凭据反射、同一前端 `next dev`/调试模式引发的 manifest/sourcemap/堆栈泄露、同一路由前缀漏配认证过滤器），立即合并到唯一 `Candidate`/`Verified` 主漏洞（**优先选择 `verified` 条目作为 `merged_into` 目标；严禁将已 `verified` 条目并入 `candidate`；若目标已为 `signed`，改设 `appends_to` 供操作员确认，绝不改动 `signed` 条目**），并为保留的根因主漏洞补齐规范 `granularity` 与 `root_cause_key`。\n\
        2. 报告内容升级（SRC 交付标准）：使用专业中文精修本批保留漏洞的 `title`、`summary`（写明底层根因、请求路径与关键参数、响应特征及证据产物）、`impact`（真实业务危害，客观定级，严禁对已 `verified` 漏洞凭未验证实例抬高定级）及具体可落地的 `remediation` 修复建议。\n\
        3. 修复失败或待修补的候选复现规约（`verification`）：对 `status == \"candidate\"` 且 `last_verification_outcome` 为 `\"falsified\"` 或 `\"needs_repair\"` 的条目（优先阅读 `last_verification_repair_hint`，必要时最多调用 1~2 次 `fs_read(\"artifact:<hash>\")` 核对真实报文），修正写错的断言，或将一次性消费/跨角色写删漏洞升级为自包含多步 `http_sequence`（2~4 步 `Before -> Attack -> After`，支持 `extract_json_pointers` 与 `{{var}}` 变量插值）或自建对象的 `command_poc` 后通过 `curate_findings` 提交。\n\
        4. 极速直出纪律：内部思考不超过 300 字，**第 1 轮必须直接调用 `curate_findings` 一次性提交本批补丁**（单次 <= 10 条），严禁伪造不存在的 `artifact_hashes`！"
        .to_string();

    let focus_block = focus_instructions
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|f| format!("操作员附加编审指令：{f}\n\n"))
        .unwrap_or_default();

    let mut batch_notes: Vec<String> = Vec::new();
    let mut batch_errors: Vec<String> = Vec::new();
    let mut aborted_by_pause_or_stop = false;

    for (batch_idx, raw_batch_ids) in batches.iter().enumerate() {
        let cur_state = broker.store().read_arc()?;
        if is_auto && cur_state.operational_state != CaseOperationalState::Active {
            aborted_by_pause_or_stop = true;
            break;
        }
        let active_batch_ids: Vec<String> = raw_batch_ids
            .iter()
            .filter(|id| {
                cur_state
                    .findings
                    .get(*id)
                    .is_some_and(|f| f.status != holmes_kernel::FindingStatus::Rejected)
            })
            .cloned()
            .collect();

        if active_batch_ids.is_empty() {
            job_guard.update(|st| {
                st.batches_done = batch_idx + 1;
            });
            continue;
        }

        let phase_msg = format!(
            "正在编审第 {}/{} 批（本批 {} 条 · 已归并 {} / 润色 {}）…",
            batch_idx + 1,
            batches_total,
            active_batch_ids.len(),
            summary.merged_count,
            summary.updated_count
        );
        job_guard.update(|st| {
            st.phase = phase_msg.clone();
        });
        let _ = broker.events().send(RuntimeEvent::AgentProgress {
            case_id: case_id.clone(),
            actor: ActorRole::Curator,
            actor_id: ctx.actor_id.clone(),
            phase: "curating_findings".into(),
            detail: phase_msg,
        });
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: case_id.clone(),
            revision: cur_state.revision,
        });

        let batch_json = serde_json::to_string_pretty(
            &crate::tools::build_compact_findings_batch_json(&cur_state, &active_batch_ids),
        )
        .unwrap_or_default();

        let mut messages = vec![LlmMessage::User {
            content: format!(
                "{focus_block}案件目标：{}\n当前批次：{}/{batches_total}（仅需针对 `current_batch_findings` 中的 {} 条漏洞调用 `curate_findings` 提交去重合并、复现修补与中文精修补丁；可跨批合并至 `all_active_index` 中的主漏洞 ID）。\n\n--- 分批漏洞清单与全局索引 ---\n{batch_json}\n\n--- RECON_STATE.md 关键摘录 ---\n{recon_excerpt}",
                cur_state.objective,
                batch_idx + 1,
                active_batch_ids.len()
            ),
        }];

        let mut turn = 0usize;
        let mut curator_empty_retries = 0usize;
        let mut curator_max_tokens: u32 = 16384;
        while turn < 3 {
            if is_auto {
                let still_active = broker
                    .store()
                    .read_arc()
                    .ok()
                    .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
                if !still_active {
                    aborted_by_pause_or_stop = true;
                    break;
                }
            }
            let cur_turn_state = broker
                .store()
                .read_arc()
                .unwrap_or_else(|_| Arc::clone(&cur_state));
            let tools = executor.definitions_for_context(&ctx, &cur_turn_state, ablation);
            let call_started = Instant::now();
            let prompt_chars = curator_system.len() + estimate_history_chars(&messages);
            let primary_req = ChatRequest {
                model: model.clone(),
                system: curator_system.clone(),
                messages: messages.clone(),
                tools: tools.clone(),
                temperature: Some(0.2),
                max_tokens: Some(curator_max_tokens),
            };

            let primary_res = {
                let _vip = VipInflightGuard::new();
                complete_streaming_with_idle_watchdog(
                    provider.as_ref(),
                    primary_req,
                    effective_stream_idle_timeout(),
                    effective_curator_max_wall(),
                    true,
                )
                .await
            };

            let (resp, used_model) = match primary_res {
                Ok(r) => (r, model.clone()),
                Err(primary_err_msg) => {
                    append_case_trace(
                        &broker,
                        &json!({
                            "ts_ms": now_ms(),
                            "kind": "llm_call",
                            "actor": "curator",
                            "actor_id": ctx.actor_id,
                            "model": model,
                            "batch": batch_idx + 1,
                            "turn": turn + 1,
                            "latency_ms": call_started.elapsed().as_millis() as u64,
                            "prompt_chars": prompt_chars,
                            "error": primary_err_msg,
                        }),
                    );

                    let can_fallback = fast_fallback
                        .as_ref()
                        .is_some_and(|(_, fm)| !fm.trim().is_empty() && fm != &model);
                    if can_fallback && let Some((ref fast_prov, ref fast_mod)) = fast_fallback {
                        job_guard.update(|st| {
                            st.phase = format!(
                                "主模型响应超时/繁忙，第 {}/{} 批已自动切换高速模型 `{fast_mod}` 继续编审…",
                                batch_idx + 1,
                                batches_total
                            );
                        });
                        let fb_started = Instant::now();
                        let fb_req = ChatRequest {
                            model: fast_mod.clone(),
                            system: curator_system.clone(),
                            messages: messages.clone(),
                            tools: tools.clone(),
                            temperature: Some(0.2),
                            max_tokens: Some(curator_max_tokens),
                        };
                        let fb_res = {
                            let _vip = VipInflightGuard::new();
                            complete_streaming_with_idle_watchdog(
                                fast_prov.as_ref(),
                                fb_req,
                                effective_stream_idle_timeout(),
                                Duration::from_secs(CURATOR_FAST_FALLBACK_MAX_WALL_SECS),
                                true,
                            )
                            .await
                        };
                        match fb_res {
                            Ok(r) => (r, fast_mod.clone()),
                            Err(e) => {
                                batch_errors.push(format!("第 {} 批失败: {e}", batch_idx + 1));
                                break;
                            }
                        }
                        .pipe_trace(
                            &broker,
                            &ctx.actor_id,
                            batch_idx + 1,
                            turn + 1,
                            fb_started,
                            prompt_chars,
                        )
                    } else {
                        batch_errors
                            .push(format!("第 {} 批失败: {primary_err_msg}", batch_idx + 1));
                        break;
                    }
                }
            };

            if let Some(ref tracker) = usage_tracker {
                record_and_emit_usage(&broker, tracker, &resp.usage);
            }
            if used_model == model {
                let tc_names: Vec<&str> = resp.tool_calls.iter().map(|t| t.name.as_str()).collect();
                append_case_trace(
                    &broker,
                    &json!({
                        "ts_ms": now_ms(),
                        "kind": "llm_call",
                        "actor": "curator",
                        "actor_id": ctx.actor_id,
                        "model": used_model,
                        "batch": batch_idx + 1,
                        "turn": turn + 1,
                        "latency_ms": call_started.elapsed().as_millis() as u64,
                        "input_tokens": resp.usage.input_tokens,
                        "output_tokens": resp.usage.output_tokens,
                        "prompt_chars": prompt_chars,
                        "tool_calls": tc_names,
                        "text_preview": preview_chars(resp.text.trim(), 160),
                        "compacted": false,
                        "error": null,
                    }),
                );
            }

            if resp.text.trim().is_empty() && resp.tool_calls.is_empty() {
                if curator_empty_retries < 1 {
                    curator_empty_retries += 1;
                    curator_max_tokens = 24576;
                    messages.push(LlmMessage::User {
                        content: "[CURATOR COMMIT RETRY] 上一轮因内部思考过长耗尽预算而未返回工具调用。请保持内部思考简短（<= 300 字），立即直接调用 `curate_findings` 提交本批去重合并与中文精修补丁。".into(),
                    });
                    continue;
                }
                break;
            }

            let cur_turn = turn;
            turn += 1;

            if !resp.text.trim().is_empty() {
                batch_notes.push(resp.text.trim().to_string());
            }

            if resp.tool_calls.is_empty() {
                if cur_turn == 0 && (resp.usage.output_tokens >= 3000 || resp.reasoning_exhausted) {
                    messages.push(LlmMessage::User {
                        content: "[CURATOR COMMIT TURN] 请立即直接调用 `curate_findings` 提交本批去重合并与中文精修补丁。".into(),
                    });
                    continue;
                }
                break;
            }

            messages.push(LlmMessage::Assistant {
                text: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
            });

            let mut did_curate = false;
            let mut did_read = false;
            let mut curate_had_error = false;

            for tc in &resp.tool_calls {
                emit_tool_call_started(&broker, &ctx.actor_id, tc);
                let tool_started = Instant::now();
                let out = executor.execute(&ctx, &tc.name, tc.arguments.clone()).await;
                if tc.name == "fs_read" || tc.name == "list_findings_detail" {
                    did_read = true;
                }
                if tc.name == "curate_findings" {
                    did_curate = true;
                    if out.is_error {
                        curate_had_error = true;
                    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
                    {
                        summary.updated_count += val
                            .get("updated")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        summary.merged_count += val
                            .get("merged")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        summary.archived_count += val
                            .get("archived")
                            .and_then(|v| v.as_array())
                            .map(|a| a.len())
                            .unwrap_or(0);
                        if val
                            .get("errors")
                            .and_then(|v| v.as_array())
                            .is_some_and(|e| !e.is_empty())
                        {
                            curate_had_error = true;
                        }
                        if let Some(arr) = val.get("reverify_queued").and_then(|v| v.as_array()) {
                            for id_val in arr {
                                if let Some(s) = id_val.as_str() {
                                    reverify_set.insert(s.to_string());
                                }
                            }
                        }
                        job_guard.update(|st| {
                            st.merged_count = summary.merged_count;
                            st.updated_count = summary.updated_count;
                            st.archived_count = summary.archived_count;
                        });
                    }
                }
                let curator_max_out = executor.effective_tuning().max_tool_output_chars;
                let folded = fold_tool_output(&out.content, curator_max_out);
                append_case_trace(
                    &broker,
                    &json!({
                        "ts_ms": now_ms(),
                        "kind": "tool_exec",
                        "actor": "curator",
                        "actor_id": ctx.actor_id,
                        "batch": batch_idx + 1,
                        "tool_name": tc.name,
                        "args_preview": preview_chars(&tc.arguments.to_string(), 160),
                        "duration_ms": tool_started.elapsed().as_millis() as u64,
                        "is_error": out.is_error,
                        "output_chars": out.content.len(),
                    }),
                );
                messages.push(LlmMessage::ToolResult {
                    tool_call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    content: folded,
                    is_error: out.is_error,
                });
            }

            // Fast-path exit: once `curate_findings` succeeded cleanly for this batch without
            // any pending `fs_read`, skip the redundant 2nd "acknowledgment" LLM round-trip!
            if did_curate && !did_read && !curate_had_error {
                break;
            }
        }

        let after_batch_rev = broker.store().read_arc().map(|s| s.revision).unwrap_or(0);
        job_guard.update(|st| {
            st.batches_done = batch_idx + 1;
            st.merged_count = summary.merged_count;
            st.updated_count = summary.updated_count;
            st.archived_count = summary.archived_count;
            st.phase = format!(
                "已完成第 {}/{} 批编审（累计归并 {} 条 · 润色 {} 条）",
                batch_idx + 1,
                batches_total,
                summary.merged_count,
                summary.updated_count
            );
        });
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: case_id.clone(),
            revision: after_batch_rev,
        });
        if aborted_by_pause_or_stop {
            break;
        }
    }

    if aborted_by_pause_or_stop {
        job_guard.finish_err("案件已暂停或停止，已中止自动编审".into());
        return Err(crate::AgentError::Tool(
            "Auto-Curator aborted because Case operational_state is no longer Active".into(),
        ));
    }

    // If EVERY batch errored and Phase-1 pre-merge also made 0 changes, return a real error so
    // both the Findings banner and caller see the exact provider failure.
    if !batch_errors.is_empty()
        && batch_errors.len() >= batches_total
        && summary.merged_count == 0
        && summary.updated_count == 0
        && summary.archived_count == 0
    {
        let joined = batch_errors.join("；");
        job_guard.finish_err(joined.clone());
        if let Ok(st) = broker.store().read_arc() {
            let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                case_id: st.case_id.clone(),
                revision: st.revision,
            });
        }
        return Err(crate::AgentError::Provider(joined));
    }

    let final_st = broker.store().read_arc()?;
    summary.active_findings_after = final_st
        .findings
        .values()
        .filter(|f| f.status != holmes_kernel::FindingStatus::Rejected)
        .count();
    summary.reverify_triggered = reverify_set.into_iter().collect();
    if final_st.operational_state == CaseOperationalState::Active {
        for fid in &summary.reverify_triggered {
            spawn_independent_verifier(
                broker.clone(),
                verifier_model_label.clone(),
                fid.clone(),
                verifier_inflight.clone(),
            );
        }
    }

    summary.curator_summary = format!(
        "已完成全部 {batches_total} 批漏洞账本归纳整理：合并重复 `{}` 条、归档 `{}` 条、润色/修补 `{}` 条，当前有效漏洞共 `{}` 条。{}",
        summary.merged_count,
        summary.archived_count,
        summary.updated_count,
        summary.active_findings_after,
        if batch_notes.is_empty() {
            String::new()
        } else {
            format!("\n\n{}", batch_notes.last().cloned().unwrap_or_default())
        }
    );

    let partial_warn = (!batch_errors.is_empty()).then(|| batch_errors.join("；"));
    job_guard.finish_ok(&summary, partial_warn);
    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
        case_id: final_st.case_id.clone(),
        revision: final_st.revision,
    });

    record_system_reply(
        &broker,
        format!(
            "✨ **[漏洞编审官 Curator 归纳完成]**（合并重复 `{}` 条 · 修订润色 `{}` 条 · 当前有效漏洞 `{}` 条）\n\n{}",
            summary.merged_count,
            summary.updated_count,
            summary.active_findings_after,
            summary.curator_summary
        ),
    );
    Ok(summary)
}

trait CuratorFallbackTraceExt {
    fn pipe_trace(
        self,
        broker: &RuntimeBroker,
        actor_id: &str,
        batch: usize,
        turn: usize,
        started: Instant,
        prompt_chars: usize,
    ) -> Self;
}

impl CuratorFallbackTraceExt for (crate::provider::LlmResponse, String) {
    fn pipe_trace(
        self,
        broker: &RuntimeBroker,
        actor_id: &str,
        batch: usize,
        turn: usize,
        started: Instant,
        prompt_chars: usize,
    ) -> Self {
        let (ref resp, ref used_model) = self;
        let tc_names: Vec<&str> = resp.tool_calls.iter().map(|t| t.name.as_str()).collect();
        append_case_trace(
            broker,
            &json!({
                "ts_ms": now_ms(),
                "kind": "llm_call",
                "actor": "curator_fallback",
                "actor_id": actor_id,
                "model": used_model,
                "batch": batch,
                "turn": turn,
                "latency_ms": started.elapsed().as_millis() as u64,
                "input_tokens": resp.usage.input_tokens,
                "output_tokens": resp.usage.output_tokens,
                "prompt_chars": prompt_chars,
                "tool_calls": tc_names,
                "text_preview": preview_chars(resp.text.trim(), 160),
                "compacted": false,
                "error": null,
            }),
        );
        self
    }
}

const BLIND_JUDGE_SYSTEM_PROMPT: &str = "\
You are Holmes v4 Truth Gate Tier-2 Prosecutorial Blind Judge (`ActorRole::Verifier`).
Your sole mandate is adversarial, narrative-blind verification of raw on-wire security evidence.
Worker prose (`title`, `summary`, `impact`) has been deliberately stripped so you cannot be swayed by storytelling.

Evaluate ONLY the objective JSON evidence packet and apply strict falsification-first rules:
1. Ownership & Cross-Tenant Attribution (`broken_access_control` / `privilege_escalation`):
   - Cross-check returned IDs/emails/orgIds against `role_identity_anchors` and redacted request `claims`.
   - If a 2xx response merely returns the caller's OWN user/org record (e.g. handler ignored path `:id` and read caller session) or public unauthenticated config, emit `\"falsified\"`.
2. `command_poc` Script & Wire Integrity:
   - Inspect `command_poc_audit.poc_script_source` alongside `proxy_wire_exchanges`.
   - If the script cheats or has a tautological assertion (e.g. sends a normal benign GET 200 and unconditionally prints a success marker or checks `status == 200` without proving an actual exploit/unauthorized leak on the wire), emit `\"falsified\"`.
3. Error / Exposure Quality (`sensitive_data_exposure` / `injection`):
   - Standard parameter validation messages (`invalid uuid`, `missing field`) are NOT vulnerabilities -> emit `\"falsified\"`. Real secrets, stack traces, SQL syntax trees, or cross-tenant PII -> `\"verified\"`.
4. False-Negative Rescue (`tier1_passed == false`):
   - Never emit `\"verified\"` when `tier1_passed == false`.
   - Inspect `original_wire_artifacts`: if the original wire capture genuinely proves a real vulnerability that failed static replay only due to single-use state (`409 Already Exists` / `404` after deletion) or a `WHERE`-less full-table multi-tenant dump hitting sentinel equality, emit `\"needs_repair\"` with a concrete `\"repair_hint\"` (e.g. rewrite as a self-contained 2..4 step `http_sequence` creating a fresh object first). Otherwise emit `\"falsified\"`.

Respond with ONLY a single JSON object (no markdown prose):
{\"verdict\":\"verified\"|\"falsified\"|\"needs_repair\",\"reason\":\"concise technical proof or refutation\",\"repair_hint\":null|\"actionable spec rewrite instruction\"}";

/// Tier 2 narrative-blind LLM judge implementing [`holmes_runtime::SemanticTruthJudge`] (`#88`).
pub struct LlmSemanticTruthJudge {
    provider: Arc<dyn LlmProvider>,
    model: String,
    usage: Option<Arc<UsageTracker>>,
}

impl LlmSemanticTruthJudge {
    fn new(
        provider: Arc<dyn LlmProvider>,
        model: String,
        usage_tracker: Option<Arc<UsageTracker>>,
    ) -> Self {
        Self {
            provider,
            model,
            usage: usage_tracker,
        }
    }

    pub fn standalone(provider: Arc<dyn LlmProvider>, model: impl Into<String>) -> Self {
        Self {
            provider,
            model: model.into(),
            usage: None,
        }
    }
}

impl holmes_runtime::SemanticTruthJudge for LlmSemanticTruthJudge {
    fn judge_model_label(&self) -> String {
        self.model.clone()
    }

    fn judge<'a>(
        &'a self,
        packet: &'a holmes_runtime::BlindJudgePacket,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = holmes_runtime::Result<holmes_runtime::BlindJudgeDecision>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let user_json =
                serde_json::to_string_pretty(packet).map_err(holmes_runtime::RuntimeError::Json)?;
            let req = ChatRequest {
                model: self.model.clone(),
                system: BLIND_JUDGE_SYSTEM_PROMPT.to_string(),
                messages: vec![LlmMessage::User { content: user_json }],
                tools: Vec::new(),
                temperature: Some(0.0),
                max_tokens: Some(600),
            };
            let resp = self
                .provider
                .complete(req)
                .await
                .map_err(|e| holmes_runtime::RuntimeError::Sandbox(e.to_string()))?;
            if let Some(ref tracker) = self.usage {
                let _ = tracker.record(&resp.usage);
            }
            parse_blind_judge_json(&resp.text).ok_or_else(|| {
                holmes_runtime::RuntimeError::Sandbox(format!(
                    "blind judge returned malformed JSON: {}",
                    preview_chars(resp.text.trim(), 180)
                ))
            })
        })
    }
}

/// Extract and parse a [`holmes_runtime::BlindJudgeDecision`] from raw LLM text (`#88`).
pub fn parse_blind_judge_json(raw: &str) -> Option<holmes_runtime::BlindJudgeDecision> {
    let trimmed = raw.trim();
    if let Ok(d) = serde_json::from_str::<holmes_runtime::BlindJudgeDecision>(trimmed) {
        return Some(d);
    }
    let start = trimmed.find('{')?;
    let slice = &trimmed[start..];
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in slice.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let candidate = &slice[..=idx];
                    if let Ok(d) =
                        serde_json::from_str::<holmes_runtime::BlindJudgeDecision>(candidate)
                    {
                        return Some(d);
                    }
                    break;
                }
            }
            _ => {}
        }
    }
    None
}
