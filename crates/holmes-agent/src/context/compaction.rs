//! Sliding-window conversation compaction, tool output folding, and shared
//! workspace / `AssetProgram` snapshot loaders (`#101`).

use std::borrow::Cow;
use std::collections::HashSet;

use holmes_kernel::{
    ActorRole, AssetProgramStore, CaseState, EstateNodeKind, EstateScopeFilter, Finding, TargetSpec,
};
use holmes_runtime::RuntimeBroker;

use crate::provider::LlmMessage;
use crate::trace::extract_artifact_hash;

pub const COMPACTION_THRESHOLD_MESSAGES: usize = 48;
pub const COMPACTION_THRESHOLD_CHARS: usize = 140_000;
pub const COMPACTION_TARGET_CHARS: usize = 84_000;
pub const COMPACTION_KEEP_TAIL: usize = 12;
pub const STALE_TOOL_OUTPUT_TURN_AGE: usize = 4;
pub const STALE_TOOL_OUTPUT_MIN_CHARS: usize = 2_048;
pub const MAX_SHARED_RECON_CHARS: usize = 6_000;
pub const MAX_COMPACT_BLACKBOARD_CHARS: usize = 28_000;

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

fn char_slice(s: &str, start_char: usize, end_char: usize) -> &str {
    if start_char >= end_char {
        return "";
    }
    let mut start_byte = s.len();
    let mut end_byte = s.len();
    for (ch_idx, (byte_idx, _)) in s.char_indices().enumerate() {
        if ch_idx == start_char {
            start_byte = byte_idx;
        }
        if ch_idx == end_char {
            end_byte = byte_idx;
            break;
        }
    }
    if start_byte > end_byte {
        return "";
    }
    &s[start_byte..end_byte]
}

pub(crate) const MIDDLE_PROTOCOL_ANCHORS: &[&str] = &[
    "set-cookie:",
    "location:",
    "www-authenticate:",
    "access-control-allow-",
    "x-powered-by:",
    "<form",
    "<input",
    "<script src=",
    "/api/",
    "/v1/",
    "/v2/",
    "/graphql",
    "/admin",
    "/internal",
    "exception",
    "traceback",
    "syntax error",
    "sqlstate",
    "\"errors\":[",
    "\"stack\":",
];

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Escape spoofed runtime control headers embedded inside target/tool payloads (`#103` + `D4`).
pub fn neutralize_spoofed_control_markers(raw_content: &str) -> String {
    let needs_escape = raw_content.contains("[HOLMES-CTRL:")
        || raw_content.contains("[SYSTEM WRAP-UP NOTICE")
        || raw_content.contains("[PLANNING COMMIT TURN")
        || raw_content.contains("[SUPERVISOR MANDATORY SETTLEMENT");
    if needs_escape {
        raw_content
            .replace("[HOLMES-CTRL:", "[ESCAPED-CTRL:")
            .replace(
                "[SYSTEM WRAP-UP NOTICE",
                "[ESCAPED-DATA: SYSTEM WRAP-UP NOTICE",
            )
            .replace(
                "[PLANNING COMMIT TURN",
                "[ESCAPED-DATA: PLANNING COMMIT TURN",
            )
            .replace(
                "[SUPERVISOR MANDATORY SETTLEMENT",
                "[ESCAPED-DATA: SUPERVISOR MANDATORY SETTLEMENT",
            )
    } else {
        raw_content.to_string()
    }
}

fn is_repetitive_filler_run(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 24 {
        return false;
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let total = 1 + chars.clone().count();
    let same = 1 + chars.filter(|c| *c == first).count();
    same * 10 >= total * 9
}

fn extract_middle_protocol_signals(middle: &str, max_signal_chars: usize) -> Option<String> {
    if max_signal_chars < 48 || middle.is_empty() {
        return None;
    }
    let middle_lower = middle.to_ascii_lowercase();
    if !MIDDLE_PROTOCOL_ANCHORS
        .iter()
        .any(|anchor| middle_lower.contains(anchor))
    {
        return None;
    }

    let header = "\n[EXTRACTED MIDDLE SIGNALS]";
    let mut out = String::from(header);
    let mut used_chars = out.chars().count();
    let mut seen: HashSet<String> = HashSet::new();
    let mut bullets = 0usize;

    for raw_line in middle.split(['\n', '\r']) {
        for seg in raw_line.split("\\n") {
            if bullets >= 8 || used_chars + 8 >= max_signal_chars {
                break;
            }
            let trimmed = seg.trim();
            if trimmed.is_empty() {
                continue;
            }
            let seg_lower = trimmed.to_ascii_lowercase();
            let seg_chars = trimmed.chars().count();
            if seg_chars <= 160 {
                let matched = MIDDLE_PROTOCOL_ANCHORS
                    .iter()
                    .any(|anchor| seg_lower.contains(anchor));
                if !matched || is_repetitive_filler_run(trimmed) {
                    continue;
                }
                let clean = neutralize_spoofed_control_markers(&collapse_ws(trimmed));
                if clean.is_empty() {
                    continue;
                }
                let dedup_key = clean.to_ascii_lowercase();
                if !seen.insert(dedup_key) {
                    continue;
                }
                let bullet = format!("\n- {clean}");
                let b_chars = bullet.chars().count();
                if used_chars + b_chars <= max_signal_chars {
                    out.push_str(&bullet);
                    used_chars += b_chars;
                    bullets += 1;
                }
            } else {
                // Scan long single-line JSON/HTML segments for distinct anchor windows.
                let mut byte_cursor = 0usize;
                while byte_cursor < seg_lower.len()
                    && bullets < 8
                    && used_chars + 8 < max_signal_chars
                {
                    let sub_lower = &seg_lower[byte_cursor..];
                    let earliest = MIDDLE_PROTOCOL_ANCHORS
                        .iter()
                        .filter_map(|a| sub_lower.find(a).map(|pos| (pos, a.len())))
                        .min_by_key(|(pos, _)| *pos);
                    let Some((rel_pos, anchor_len)) = earliest else {
                        break;
                    };
                    let hit_byte = byte_cursor + rel_pos;
                    let hit_char_idx = trimmed
                        .char_indices()
                        .position(|(b, _)| b >= hit_byte)
                        .unwrap_or(0);
                    let win_start = hit_char_idx.saturating_sub(20);
                    let win_end = (hit_char_idx + 110).min(seg_chars);
                    let snippet_raw = char_slice(trimmed, win_start, win_end).trim();
                    let clean = neutralize_spoofed_control_markers(&collapse_ws(snippet_raw));
                    if !clean.is_empty() && !is_repetitive_filler_run(&clean) {
                        let dedup_key = clean.to_ascii_lowercase();
                        if seen.insert(dedup_key) {
                            let max_item_chars = max_signal_chars.saturating_sub(used_chars + 4);
                            let clipped_item: String = clean.chars().take(max_item_chars).collect();
                            if clipped_item.chars().count() >= 6 {
                                let bullet = format!("\n- {clipped_item}");
                                let b_chars = bullet.chars().count();
                                if used_chars + b_chars <= max_signal_chars {
                                    out.push_str(&bullet);
                                    used_chars += b_chars;
                                    bullets += 1;
                                }
                            }
                        }
                    }
                    let next_char = (hit_char_idx + anchor_len.max(48)).min(seg_chars);
                    let next_byte = trimmed
                        .char_indices()
                        .nth(next_char)
                        .map_or(seg_lower.len(), |(b, _)| b);
                    byte_cursor = next_byte.max(hit_byte + anchor_len);
                }
            }
        }
    }

    (bullets > 0).then_some(out)
}

/// Fold oversized tool outputs before appending them to LLM context, preserving
/// head + tail excerpts, middle protocol/security signals, and any captured `artifact_hash`
/// so agents can inspect full outputs on demand without blowing the context window.
pub fn fold_tool_output(content: &str, max_chars: usize) -> String {
    let total_chars = content.chars().count();
    if total_chars <= max_chars || max_chars < 256 {
        return content.to_string();
    }
    let base_head_len = ((max_chars * 7) / 12).max(64);
    let tail_len = ((max_chars * 3) / 12).max(32);
    let artifact_hint = extract_artifact_hash(content)
        .map(|h| {
            format!(
                "; full output preserved in artifact_hash={h}. Use fs_read(path=\"artifact:{h}\", start_line=1, end_line=200) to paginate locally from CAS without re-requesting over the network."
            )
        })
        .unwrap_or_default();

    let middle_end = total_chars.saturating_sub(tail_len);
    let middle = char_slice(content, base_head_len, middle_end);
    let max_signal_chars = if max_chars >= 1_200 {
        (max_chars / 6).min(600)
    } else {
        0
    };
    let tail = char_slice(content, middle_end, total_chars);

    if let Some(signal_section) = extract_middle_protocol_signals(middle, max_signal_chars) {
        let sig_chars = signal_section.chars().count();
        let mut head_len = base_head_len.saturating_sub(sig_chars).max(64);
        let non_head_budget = tail_len + artifact_hint.chars().count() + sig_chars + 98;
        if head_len + non_head_budget >= max_chars {
            head_len = max_chars.saturating_sub(non_head_budget + 1).max(64);
        }
        let head = char_slice(content, 0, head_len);
        let omitted = total_chars.saturating_sub(head_len + tail_len);
        format!(
            "{head}\n\n... [TRUNCATED {omitted} chars of tool output to stay within context budget{artifact_hint}{signal_section}] ...\n\n{tail}"
        )
    } else {
        let head = char_slice(content, 0, base_head_len);
        let omitted = total_chars.saturating_sub(base_head_len + tail_len);
        format!(
            "{head}\n\n... [TRUNCATED {omitted} chars of tool output to stay within context budget{artifact_hint}] ...\n\n{tail}"
        )
    }
}

/// Summarize a bulky tool output into a single-line `[art:<hash> | status | bytes | key_skeleton]`
/// capsule (`v4.1`) once it ages past `recent_turns_to_keep` turns.
pub fn summarize_tool_output_one_line(content: &str, is_error: bool) -> String {
    let total_bytes = content.len();
    let art_tag = extract_artifact_hash(content).unwrap_or_else(|| "none".to_string());
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(content)
        && let Some(obj) = val.as_object()
    {
        let status_label = if let Some(code) = obj.get("status").and_then(|v| v.as_u64()) {
            format!("HTTP {code}")
        } else if let Some(ec) = obj.get("exit_code").and_then(|v| v.as_i64()) {
            format!("exit={ec}")
        } else if obj.get("error").is_some() || is_error {
            "err".to_string()
        } else {
            "ok".to_string()
        };
        let byte_len = obj
            .get("body_len")
            .or_else(|| obj.get("bytes"))
            .and_then(|v| v.as_u64())
            .unwrap_or(total_bytes as u64);
        let top_keys: Vec<&str> = obj.keys().take(6).map(String::as_str).collect();
        let mut inner_keys: Vec<String> = Vec::new();
        if let Some(body_str) = obj
            .get("body_preview")
            .or_else(|| obj.get("body"))
            .and_then(|v| v.as_str())
            && let Ok(body_json) = serde_json::from_str::<serde_json::Value>(body_str)
            && let Some(bobj) = body_json.as_object()
        {
            inner_keys.extend(bobj.keys().take(6).cloned());
        }
        let skeleton = if inner_keys.is_empty() {
            format!("{{{}}}", top_keys.join(","))
        } else {
            format!(
                "{{{} | body:{{{} }}}}",
                top_keys.join(","),
                inner_keys.join(",")
            )
        };
        return format!("[art:{art_tag} | {status_label} | {byte_len}B | {skeleton}]");
    }
    let status_label = if is_error { "err" } else { "ok" };
    let preview: String = collapse_ws(char_slice(content, 0, 72))
        .chars()
        .take(64)
        .collect();
    format!("[art:{art_tag} | {status_label} | {total_bytes}B | {preview}]")
}

/// Fold bulky `LlmMessage::ToolResult` payloads older than `recent_turns_to_keep` Assistant turns
/// into single-line `[art:<hash> | status | bytes | key_skeleton]` summaries (`v4.1`).
pub fn fold_stale_tool_outputs_in_history(
    messages: &mut [LlmMessage],
    recent_turns_to_keep: usize,
) -> usize {
    let assistant_positions: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| matches!(m, LlmMessage::Assistant { .. }).then_some(idx))
        .collect();
    if assistant_positions.len() <= recent_turns_to_keep {
        return 0;
    }
    let cutoff_idx = assistant_positions[assistant_positions.len() - recent_turns_to_keep];
    let mut folded_count = 0usize;
    for msg in &mut messages[..cutoff_idx] {
        if let LlmMessage::ToolResult {
            name,
            content,
            is_error,
            ..
        } = msg
        {
            let min_chars = if name == "http_batch" {
                STALE_TOOL_OUTPUT_MIN_CHARS * 3
            } else {
                STALE_TOOL_OUTPUT_MIN_CHARS
            };
            if content.len() > min_chars && !content.starts_with("[art:") {
                *content = summarize_tool_output_one_line(content, *is_error);
                folded_count += 1;
            }
        }
    }
    folded_count
}

/// Budget parameters governing sliding-window compaction (`D3`: `M3` + `S2`).
#[derive(Clone, Copy, Debug)]
pub struct CompactionBudget {
    pub keep_tail: usize,
    pub target_chars: usize,
    pub max_blackboard_chars: usize,
    pub max_recon_chars: usize,
    pub system_and_tools_chars: usize,
}

impl CompactionBudget {
    pub fn standard(keep_tail: usize, system_and_tools_chars: usize) -> Self {
        Self {
            keep_tail,
            target_chars: COMPACTION_TARGET_CHARS,
            max_blackboard_chars: MAX_COMPACT_BLACKBOARD_CHARS,
            max_recon_chars: MAX_SHARED_RECON_CHARS,
            system_and_tools_chars,
        }
    }

    pub fn max_mandate_chars(&self) -> usize {
        ((self
            .target_chars
            .saturating_sub(self.system_and_tools_chars / 3))
            / 12)
            .clamp(600, 2_400)
    }
}

const TRAJECTORY_HEADER: &str = "Prior Executed Tool Trajectory (Cite exact 64-hex art hashes for propose_finding / upsert_product_model):";
pub const MAX_DROPPED_TRAJECTORY_CAPSULES: usize = 40;

fn extract_brief_tool_call_arg(args: &serde_json::Value) -> String {
    let Some(obj) = args.as_object() else {
        return String::new();
    };
    for key in [
        "url",
        "origin",
        "target",
        "path",
        "id",
        "finding_id",
        "query",
        "command",
        "start_url",
    ] {
        if let Some(val_str) = obj.get(key).and_then(serde_json::Value::as_str) {
            let clean = collapse_ws(val_str.trim());
            if !clean.is_empty() {
                let clipped: String = clean.chars().take(72).collect();
                return clipped;
            }
        }
    }
    if let Some(reqs) = obj.get("requests").and_then(serde_json::Value::as_array) {
        return format!("{} reqs", reqs.len());
    }
    String::new()
}

fn harvest_prior_trajectory_lines_from_text(text: &str, out: &mut Vec<String>) {
    let Some(pos) = text.find(TRAJECTORY_HEADER) else {
        return;
    };
    let after = &text[pos + TRAJECTORY_HEADER.len()..];
    for line in after.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- ") {
            if rest.contains("-> [art:") {
                out.push(format!("- {rest}"));
            }
        } else if trimmed.ends_with(':') || trimmed.starts_with('[') {
            break;
        }
    }
}

/// Deterministically extract `<= max_lines` one-line `[art:<64-hex> | status | B]` tool receipts
/// from messages about to be dropped by compaction or emergency shrink (`D3` / `M4`), merging any
/// capsules already recorded in an earlier compacted summary message.
pub fn extract_dropped_tool_trajectory_capsules(
    dropped_slice: &[LlmMessage],
    max_lines: usize,
) -> Vec<String> {
    if max_lines == 0 || dropped_slice.is_empty() {
        return Vec::new();
    }
    let mut raw_lines: Vec<String> = Vec::new();
    let mut call_arg_by_id: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    for msg in dropped_slice {
        match msg {
            LlmMessage::User { content } => {
                harvest_prior_trajectory_lines_from_text(content, &mut raw_lines);
            }
            LlmMessage::Assistant { tool_calls, .. } => {
                for tc in tool_calls {
                    call_arg_by_id
                        .insert(tc.id.clone(), extract_brief_tool_call_arg(&tc.arguments));
                }
            }
            LlmMessage::ToolResult {
                tool_call_id,
                name,
                content,
                is_error,
            } => {
                let capsule = if content.trim_start().starts_with("[art:") {
                    collapse_ws(content.trim())
                } else {
                    summarize_tool_output_one_line(content, *is_error)
                };
                let arg = call_arg_by_id
                    .get(tool_call_id)
                    .map(String::as_str)
                    .unwrap_or("");
                raw_lines.push(format!("- {name}({arg}) -> {capsule}"));
            }
        }
    }

    let mut deduped: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut seen: HashSet<String> = HashSet::new();
    for line in raw_lines {
        if seen.insert(line.clone()) {
            deduped.push(line);
        }
    }
    if deduped.len() <= max_lines {
        return deduped;
    }

    // Prioritize lines carrying real `[art:<hex>` hashes while preserving chronological order.
    let mut keep_indices: Vec<usize> = Vec::with_capacity(max_lines);
    for (idx, line) in deduped.iter().enumerate().rev() {
        if !line.contains("[art:none ") {
            keep_indices.push(idx);
            if keep_indices.len() >= max_lines {
                break;
            }
        }
    }
    if keep_indices.len() < max_lines {
        for idx in (0..deduped.len()).rev() {
            if !keep_indices.contains(&idx) {
                keep_indices.push(idx);
                if keep_indices.len() >= max_lines {
                    break;
                }
            }
        }
    }
    keep_indices.sort_unstable();
    keep_indices
        .into_iter()
        .map(|idx| deduped[idx].clone())
        .collect()
}

/// Compute a message-aligned tail start index that never orphans `ToolResult` messages and always
/// includes at least the complete last `(Assistant + paired ToolResults)` turn unit (`D3` / `S3`).
pub fn aligned_tail_start_preserving_last_turn_unit(
    history: &[LlmMessage],
    desired_keep_messages: usize,
    only_last_turn_unit: bool,
) -> usize {
    if history.is_empty() {
        return 0;
    }
    let last_asst_idx = history
        .iter()
        .rposition(|m| matches!(m, LlmMessage::Assistant { .. }));
    if only_last_turn_unit {
        return last_asst_idx.unwrap_or_else(|| history.len().saturating_sub(1));
    }
    let mut start = history.len().saturating_sub(desired_keep_messages);
    if let Some(last_a) = last_asst_idx {
        start = start.min(last_a);
    }
    while start < history.len() && matches!(history[start], LlmMessage::ToolResult { .. }) {
        start += 1;
    }
    start
}

/// Emergency in-place history shrinker for overflow recovery (`retry_attempt = 1` or `2`):
/// preserves `messages[0]` (folding oversized content), replaces dropped middle turns with
/// `<= 40` `[art:<64-hex> | status | B]` receipt capsules (`M4`), and on `retry_attempt >= 2`
/// retains the complete last `(Assistant + paired ToolResults)` atomic turn unit (`S3`).
pub fn emergency_shrink_history_in_place(history: &mut Vec<LlmMessage>, retry_attempt: usize) {
    if history.is_empty() {
        return;
    }
    let first_cap = if retry_attempt >= 2 { 2_800 } else { 5_600 };
    if let LlmMessage::User { content } = &mut history[0]
        && content.chars().count() > first_cap
    {
        // Preserve any embedded `TRAJECTORY_HEADER` lines at the bottom of `messages[0]` before clipping!
        let mut prior_caps = Vec::new();
        harvest_prior_trajectory_lines_from_text(content, &mut prior_caps);
        let mut clipped = clip_head_tail(content, first_cap);
        if !prior_caps.is_empty() && !clipped.contains(TRAJECTORY_HEADER) {
            clipped.push('\n');
            clipped.push_str(TRAJECTORY_HEADER);
            for line in prior_caps.into_iter().take(MAX_DROPPED_TRAJECTORY_CAPSULES) {
                clipped.push('\n');
                clipped.push_str(&line);
            }
        }
        *content = clipped;
    }

    if history.len() > 2 {
        let raw_tail_start = if retry_attempt >= 2 {
            aligned_tail_start_preserving_last_turn_unit(history, 0, true).max(1)
        } else {
            aligned_tail_start_preserving_last_turn_unit(history, 6, false).max(1)
        };
        if raw_tail_start > 1 && raw_tail_start < history.len() {
            let capsules = extract_dropped_tool_trajectory_capsules(
                &history[..raw_tail_start],
                MAX_DROPPED_TRAJECTORY_CAPSULES,
            );
            let mut tail = history.split_off(raw_tail_start);
            history.truncate(1);
            let mut trim_notice =
                String::from("[CONTEXT EMERGENCY TRIMMED — DROPPED TURN RECEIPTS PRESERVED]");
            if !capsules.is_empty() {
                trim_notice.push('\n');
                trim_notice.push_str(TRAJECTORY_HEADER);
                for line in capsules {
                    trim_notice.push('\n');
                    trim_notice.push_str(&line);
                }
            }
            history.push(LlmMessage::User {
                content: trim_notice,
            });
            history.append(&mut tail);
        }
    }

    let per_tool_cap = if retry_attempt >= 2 { 1_200 } else { 2_400 };
    for msg in history.iter_mut().skip(1) {
        if let LlmMessage::ToolResult { content, .. } = msg
            && content.chars().count() > per_tool_cap
        {
            *content = fold_tool_output(content, per_tool_cap);
        }
    }
}

/// Sliding-window context compaction with dynamic `Initial Mandate` budget (`M3`, `S2`) and
/// `<= 40` preserved `[art:<64-hex> | status | B]` tool trajectory capsules (`M4`).
pub fn compact_history_sliding_with_options(
    history: &mut Vec<LlmMessage>,
    anchor_json: &str,
    blackboard_json: &str,
    shared_recon: &str,
    initial_mandate: Option<&str>,
    budget: CompactionBudget,
) {
    let _ = fold_stale_tool_outputs_in_history(history, STALE_TOOL_OUTPUT_TURN_AGE);
    let mut start = aligned_tail_start_preserving_last_turn_unit(history, budget.keep_tail, false);

    let bb_clipped = fold_tool_output(blackboard_json, budget.max_blackboard_chars);
    let recon_clipped = clip_head_tail(shared_recon, budget.max_recon_chars);
    let mandate_clipped = initial_mandate
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|m| clip_head_tail(m, budget.max_mandate_chars()));

    let build_summary = |capsules: &[String]| -> String {
        let mut summary = format!(
            "[CONTEXT COMPACTED — RECENT TAIL PRESERVED + AUTHORITATIVE STATE]\n\
             Anchor:\n{anchor_json}"
        );
        if let Some(ref mandate) = mandate_clipped {
            summary.push_str("\nInitial Mandate:\n");
            summary.push_str(mandate);
        }
        if !capsules.is_empty() {
            summary.push('\n');
            summary.push_str(TRAJECTORY_HEADER);
            for line in capsules {
                summary.push('\n');
                summary.push_str(line);
            }
        }
        summary.push_str("\nBlackboard:\n");
        summary.push_str(&bb_clipped);
        if !recon_clipped.trim().is_empty() {
            summary.push_str("\nShared Workspace Recon:\n");
            summary.push_str(&recon_clipped);
        }
        summary
    };

    // Advance `start` further if retained tail + summary would still exceed `budget.target_chars`,
    // while never breaking the last atomic `(Assistant + paired ToolResults)` turn unit when possible.
    let last_unit_start = aligned_tail_start_preserving_last_turn_unit(history, 0, true);
    loop {
        let cand_capsules = extract_dropped_tool_trajectory_capsules(
            &history[..start],
            MAX_DROPPED_TRAJECTORY_CAPSULES,
        );
        let cand_summary = build_summary(&cand_capsules);
        let tail_slice = if start < history.len() {
            &history[start..]
        } else {
            &[]
        };
        if tail_slice.len() <= 2
            || start >= last_unit_start
            || cand_summary.len() + estimate_history_chars(tail_slice) <= budget.target_chars
        {
            let tail = if start < history.len() {
                history.split_off(start)
            } else {
                Vec::new()
            };
            history.clear();
            history.push(LlmMessage::User {
                content: cand_summary,
            });
            history.extend(tail);
            return;
        }
        start += 1;
        while start < history.len() && matches!(history[start], LlmMessage::ToolResult { .. }) {
            start += 1;
        }
    }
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
    compact_history_sliding_with_options(
        history,
        anchor_json,
        blackboard_json,
        shared_recon,
        None,
        CompactionBudget::standard(keep_tail, 0),
    );
}

pub fn clip_head_tail(text: &str, max_chars: usize) -> String {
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

fn extract_focus_host_needles(focus_seeds: &[String]) -> Vec<String> {
    let mut needles: Vec<String> = Vec::new();
    let mut push_needle = |cand: &str| {
        let c = cand
            .trim()
            .trim_matches(['[', ']'])
            .trim_start_matches("*.")
            .trim_end_matches(['/', '.'])
            .to_ascii_lowercase();
        if c.len() >= 2 && c != "*" && !needles.iter().any(|existing| existing == &c) {
            needles.push(c);
        }
    };

    for raw in focus_seeds {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "*" {
            continue;
        }
        let stripped = lower
            .strip_prefix("web_origin:")
            .or_else(|| lower.strip_prefix("domain:"))
            .or_else(|| lower.strip_prefix("host_port:"))
            .unwrap_or(lower.as_str())
            .trim()
            .trim_start_matches("*.");
        if stripped.is_empty() || stripped == "*" {
            continue;
        }
        if stripped.starts_with("http://") || stripped.starts_with("https://") {
            if let Ok(u) = url::Url::parse(stripped) {
                if let Some(h) = u.host_str() {
                    push_needle(h);
                    if let Some(port) = u.port() {
                        let clean_h = h.trim_matches(['[', ']']);
                        push_needle(&format!("{clean_h}:{port}"));
                    }
                }
            } else if let Some(after_scheme) = stripped.split("://").nth(1) {
                let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
                push_needle(authority);
                if let Some((h, _)) = authority.split_once(':') {
                    push_needle(h);
                }
            }
        } else {
            let authority = stripped.split('/').next().unwrap_or(stripped);
            push_needle(authority);
            if authority.matches(':').count() == 1
                && let Some((h, _)) = authority.split_once(':')
            {
                push_needle(h);
            }
        }
    }
    needles
}

/// Section- and Origin-aware recon excerpt compiler (`#103`).
///
/// Preserves Markdown section headings, `[LEAD-FOR-PLANNER]` / `[VULN]` / `[LEAK]` /
/// `[OBSERVED]` markers, credential/auth lines anywhere in `raw` (including the middle),
/// target-scoped lines matching `focus_seeds` (`±1` line of context), and recent tail +
/// initial header lines within `max_chars`.
pub fn compile_scoped_recon_excerpt(raw: &str, focus_seeds: &[String], max_chars: usize) -> String {
    let total_chars = raw.chars().count();
    if total_chars <= max_chars || max_chars < 256 {
        return raw.to_string();
    }
    let raw_lines: Vec<&str> = raw.lines().collect();
    let n = raw_lines.len();
    if n <= 1 {
        return clip_head_tail(raw, max_chars);
    }

    let needles = extract_focus_host_needles(focus_seeds);
    let per_line_cap = (max_chars / 2).max(160);
    let lines: Vec<Cow<'_, str>> = raw_lines
        .iter()
        .map(|l| {
            if l.chars().count() > per_line_cap {
                Cow::Owned(clip_head_tail(l, per_line_cap))
            } else {
                Cow::Borrowed(*l)
            }
        })
        .collect();
    let line_lens: Vec<usize> = lines.iter().map(|l| l.chars().count()).collect();

    const AUTH_KEYWORDS: &[&str] = &[
        "cookie",
        "token",
        "bearer",
        "password",
        "secret",
        "api_key",
        "session",
        "authorization",
    ];
    const SIGNAL_TAGS: &[&str] = &["[lead-for-planner]", "[vuln]", "[leak]"];

    let mut is_p1 = vec![false; n];
    let mut direct_p2 = vec![false; n];
    for (i, line) in raw_lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let lower = line.to_ascii_lowercase();
        if trimmed.starts_with('#')
            || SIGNAL_TAGS.iter().any(|t| lower.contains(t))
            || AUTH_KEYWORDS.iter().any(|kw| lower.contains(kw))
        {
            is_p1[i] = true;
        }
        if !needles.is_empty() && needles.iter().any(|nd| lower.contains(nd.as_str())) {
            direct_p2[i] = true;
        }
    }
    let mut is_p2 = vec![false; n];
    for i in 0..n {
        if !is_p1[i]
            && (direct_p2[i] || (i > 0 && direct_p2[i - 1]) || (i + 1 < n && direct_p2[i + 1]))
        {
            is_p2[i] = true;
        }
    }

    let marker_max_len = format!("... [+{n} lower-priority/off-target lines omitted] ...")
        .chars()
        .count();
    let mut selected = vec![false; n];
    let mut selected_count = 0usize;
    let mut selected_chars = 0usize;
    let mut gap_count = 1usize;

    let current_upper_bound = |sel_chars: usize, sel_count: usize, gaps: usize| -> usize {
        let items = sel_count + gaps;
        sel_chars + gaps * marker_max_len + items.saturating_sub(1)
    };

    let try_select = |idx: usize,
                      selected: &mut [bool],
                      selected_count: &mut usize,
                      selected_chars: &mut usize,
                      gap_count: &mut usize|
     -> Option<usize> {
        if selected[idx] {
            return Some(0);
        }
        let was_idx_start = idx == 0 || selected[idx - 1];
        let will_next_start = idx + 1 < n && !selected[idx + 1];
        let new_gaps = *gap_count - usize::from(was_idx_start) + usize::from(will_next_start);
        let new_sel_chars = *selected_chars + line_lens[idx];
        let new_sel_count = *selected_count + 1;
        if current_upper_bound(new_sel_chars, new_sel_count, new_gaps) <= max_chars {
            selected[idx] = true;
            *selected_chars = new_sel_chars;
            *selected_count = new_sel_count;
            *gap_count = new_gaps;
            Some(line_lens[idx])
        } else {
            None
        }
    };

    // Priority 1: top heading (if P1) + all high-signal anchors (newest-first if tight).
    if is_p1[0] {
        let _ = try_select(
            0,
            &mut selected,
            &mut selected_count,
            &mut selected_chars,
            &mut gap_count,
        );
    }
    for i in (1..n).rev() {
        if is_p1[i] {
            let _ = try_select(
                i,
                &mut selected,
                &mut selected_count,
                &mut selected_chars,
                &mut gap_count,
            );
        }
    }

    // Priority 2: target-scoped direct hits first, then +-1 adjacent context lines.
    for i in (0..n).rev() {
        if direct_p2[i] && !selected[i] {
            let _ = try_select(
                i,
                &mut selected,
                &mut selected_count,
                &mut selected_chars,
                &mut gap_count,
            );
        }
    }
    for i in (0..n).rev() {
        if is_p2[i] && !selected[i] {
            let _ = try_select(
                i,
                &mut selected,
                &mut selected_count,
                &mut selected_chars,
                &mut gap_count,
            );
        }
    }

    // Priority 3: newest tail lines first, then initial header lines, then any remaining slack.
    let used_before_p3 = current_upper_bound(selected_chars, selected_count, gap_count);
    let rem_p3 = max_chars.saturating_sub(used_before_p3);
    let tail_cap = if rem_p3 < 320 {
        rem_p3
    } else {
        (rem_p3 * 7) / 10
    };
    let mut tail_added = 0usize;
    for i in (0..n).rev() {
        if tail_added >= tail_cap {
            break;
        }
        if !selected[i]
            && let Some(added) = try_select(
                i,
                &mut selected,
                &mut selected_count,
                &mut selected_chars,
                &mut gap_count,
            )
        {
            tail_added += added + 1;
        }
    }
    for i in 0..n {
        if !selected[i] {
            let _ = try_select(
                i,
                &mut selected,
                &mut selected_count,
                &mut selected_chars,
                &mut gap_count,
            );
        }
    }
    for i in (0..n).rev() {
        if !selected[i] {
            let _ = try_select(
                i,
                &mut selected,
                &mut selected_count,
                &mut selected_chars,
                &mut gap_count,
            );
        }
    }

    if selected_count == 0 {
        return clip_head_tail(raw, max_chars);
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(selected_count + gap_count);
    let mut skipped = 0usize;
    for i in 0..n {
        if selected[i] {
            if skipped > 0 {
                out_lines.push(format!(
                    "... [+{skipped} lower-priority/off-target lines omitted] ..."
                ));
                skipped = 0;
            }
            out_lines.push(lines[i].as_ref().to_string());
        } else {
            skipped += 1;
        }
    }
    if skipped > 0 {
        out_lines.push(format!(
            "... [+{skipped} lower-priority/off-target lines omitted] ..."
        ));
    }

    let rendered = out_lines.join("\n");
    let annotated = annotate_unverified_defended_lines(&rendered);
    if annotated.chars().count() <= max_chars {
        annotated
    } else {
        clip_head_tail(&annotated, max_chars)
    }
}

fn line_has_hex_evidence_hash(line: &str) -> bool {
    if line.to_ascii_lowercase().contains("artifact:") {
        return true;
    }
    let mut run = 0usize;
    for b in line.bytes() {
        if b.is_ascii_hexdigit() {
            run += 1;
            if run >= 12 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Tag `[DEFENDED]` lines lacking a concrete evidence artifact hash with read-only
/// ` [unverified sample]` in projected workspace excerpts (`v4.2.2` `P1.3`).
pub fn annotate_unverified_defended_lines(raw: &str) -> String {
    if !raw.to_ascii_uppercase().contains("[DEFENDED]") {
        return raw.to_string();
    }
    raw.lines()
        .map(|line| {
            if line.to_ascii_uppercase().contains("[DEFENDED]")
                && !line.contains("[unverified sample]")
                && !line_has_hex_evidence_hash(line)
            {
                format!("{line} [unverified sample]")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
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
            let prepared = if candidate.ends_with(".md") {
                annotate_unverified_defended_lines(raw.trim())
            } else {
                raw.trim().to_string()
            };
            let clipped = clip_head_tail(&prepared, remaining_budget);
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
        let holds: Vec<String> = st
            .policy
            .pending_chat_holds
            .iter()
            .filter(|hold| hold.active)
            .map(|hold| {
                if hold.is_broad_root_prefix {
                    format!(
                        "{} (id={}, broad_root_prefix=true — Operator confirm required)",
                        hold.label, hold.id
                    )
                } else {
                    format!("{} (id={})", hold.label, hold.id)
                }
            })
            .collect();
        if !holds.is_empty() {
            sections.push(format!(
                "[OPERATOR PENDING BAN HOLDS (TRANSIENT — DO NOT TOUCH UNTIL CONFIRMED OR RELEASED)]\n{}",
                holds.join(", ")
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

/// Scoped, deduplicated read-only workspace + `AssetProgram` cognition loader for Swarm Workers (`#103`):
/// - Uses `compile_scoped_recon_excerpt` for `RECON_STATE.md` / `recon_*.md` within `recon_budget_chars`;
/// - When `skip_structured_program_entities == true` (because `EstateGraphStore` already produced
///   an `estate_prior`), omits duplicate structured `AssetProgram` entities (`format_shared_cognition_prompt`)
///   and only emits fallback `shared_recon` / `redacted_auth_for_prompt` if local files are absent.
pub fn load_worker_workspace_snapshot_scoped(
    state_r: &CaseState,
    broker: &RuntimeBroker,
    focus_seeds: &[String],
    skip_structured_program_entities: bool,
    recon_budget_chars: usize,
) -> String {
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

    let mut remaining_budget = recon_budget_chars;
    let mut recon_files: Vec<String> = Vec::new();
    for primary in ["RECON_STATE.md", "recon_state.json"] {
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
            // `v4.4` `A7` (`Safeguard #11`): Watermarked `RECON_STATE.md` is a materialized view of
            // `CaseState.notes` whose 4 targeted slots (`<= 5,800` chars) are ALREADY projected into
            // `ScopedContextLens` — skip duplicate file injection and eliminate `omitted` re-read bait!
            // Unwatermarked raw files (e.g. direct `RuntimeBroker::fs_write` fixtures) fall back cleanly.
            if candidate.eq_ignore_ascii_case("RECON_STATE.md")
                && raw.starts_with(holmes_kernel::RECON_VIEW_WATERMARK_PREFIX)
            {
                continue;
            }
            let clipped = if candidate.ends_with(".md") {
                compile_scoped_recon_excerpt(raw.trim(), focus_seeds, remaining_budget)
            } else {
                clip_head_tail(raw.trim(), remaining_budget)
            };
            remaining_budget = remaining_budget.saturating_sub(clipped.chars().count());
            sections.push(format!("--- {candidate} ---\n{clipped}"));
        }
    }

    let has_local_recon = files.iter().any(|f| f == "RECON_STATE.md");
    let has_local_auth = files.iter().any(|f| f == "auth_profiles.json");
    if !state_r.policy.isolate_case_scope
        && let Some(program_id) = state_r
            .program_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && !holmes_kernel::is_dedicated_isolated_program_prefix(program_id)
        && let Some(root_dir) = broker.store().directory().parent()
    {
        let prog_store = AssetProgramStore::new(root_dir.join("platform/programs"));
        let shared_recon = (!has_local_recon)
            .then(|| prog_store.read_shared_file(program_id, "RECON_STATE.md"))
            .flatten();
        let redacted_auth_for_prompt = if !has_local_auth {
            prog_store
                .read_shared_file(program_id, "auth_profiles.json")
                .as_deref()
                .and_then(|sa| filter_shared_vault_json_for_case_scope(sa, &state_r))
                .and_then(|filtered| serde_json::from_str::<serde_json::Value>(&filtered).ok())
                .and_then(|v| holmes_runtime::normalize_vault_profiles_json(&v).ok())
                .filter(|entries| !entries.is_empty())
                .and_then(|entries| {
                    serde_json::to_string_pretty(&holmes_runtime::build_redacted_projection_array(
                        &entries,
                    ))
                    .ok()
                })
        } else {
            None
        };

        if skip_structured_program_entities {
            if let Some(auth) = redacted_auth_for_prompt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "[]")
            {
                let clipped: String = auth.chars().take(2_400).collect();
                sections.push(format!(
                    "--- Program Shared Auth Profiles (auth_profiles.json) ---\n{clipped}"
                ));
            }
            if let Some(recon) = shared_recon
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let fallback_budget = remaining_budget.clamp(512, 3_200);
                let clipped = compile_scoped_recon_excerpt(recon, focus_seeds, fallback_budget);
                sections.push(format!(
                    "--- Program Shared Recon Board (RECON_STATE.md) ---\n{clipped}"
                ));
            }
        } else if let Ok(prog) = prog_store.load(program_id) {
            let scoped_shared_recon = shared_recon
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|r| compile_scoped_recon_excerpt(r, focus_seeds, 3_200));
            let prog_ctx = prog.format_shared_cognition_prompt(
                Some(&state_r.case_id),
                &state_r.focus_targets,
                scoped_shared_recon.as_deref(),
                redacted_auth_for_prompt.as_deref(),
            );
            if !prog_ctx.trim().is_empty() {
                sections.push(prog_ctx);
            }
        }
    }

    sections.join("\n")
}

/// Pure read-only workspace + `AssetProgram` cognition snapshot for Swarm Workers (`#102`).
pub fn load_worker_workspace_snapshot(state_r: &CaseState, broker: &RuntimeBroker) -> String {
    load_worker_workspace_snapshot_scoped(
        state_r,
        broker,
        &state_r.focus_targets,
        false,
        MAX_SHARED_RECON_CHARS,
    )
}

/// Incremental `<= 2_200` char workspace & war-board delta for `LeadSession` turns (`#103`).
///
/// Returns `None` when neither `CaseState.revision` nor `RECON_STATE.md` byte length changed
/// since the previous Lead snapshot.
pub fn build_lead_incremental_delta_snapshot(
    broker: &RuntimeBroker,
    prev_rev: u64,
    prev_recon_len: usize,
) -> Option<(u64, usize, String)> {
    let state = broker.store().read_arc().ok()?;
    let cur_rev = state.revision;
    let recon_raw = broker.fs_read("RECON_STATE.md", None, None).ok();
    let cur_recon_len = recon_raw.as_ref().map_or(0, String::len);
    if cur_rev == prev_rev && cur_recon_len == prev_recon_len {
        return None;
    }

    let mut sections: Vec<String> = Vec::new();
    if let Some(ref raw) = recon_raw {
        if cur_recon_len > prev_recon_len {
            let mut start_byte = prev_recon_len.min(raw.len());
            while start_byte < raw.len() && !raw.is_char_boundary(start_byte) {
                start_byte += 1;
            }
            let appended = raw[start_byte..].trim();
            if !appended.is_empty() {
                let excerpt = compile_scoped_recon_excerpt(appended, &state.focus_targets, 1_200);
                sections.push(format!(
                    "--- RECON_STATE.md (+{}B appended) ---\n{excerpt}",
                    cur_recon_len - prev_recon_len
                ));
            }
        } else if cur_recon_len < prev_recon_len && cur_recon_len > 0 && !raw.trim().is_empty() {
            let excerpt = compile_scoped_recon_excerpt(raw.trim(), &state.focus_targets, 1_200);
            sections.push(format!(
                "--- RECON_STATE.md (updated, {cur_recon_len}B) ---\n{excerpt}"
            ));
        }
    }

    let bans: Vec<&str> = state
        .policy
        .deny_rules
        .iter()
        .filter(|rule| rule.active)
        .map(|rule| rule.label.as_str())
        .collect();
    if !bans.is_empty() {
        sections.push(format!("[Operator Scope Exclusions] {}", bans.join(", ")));
    }
    let holds: Vec<String> = state
        .policy
        .pending_chat_holds
        .iter()
        .filter(|h| h.active)
        .map(|h| format!("{} (id={})", h.label, h.id))
        .collect();
    if !holds.is_empty() {
        sections.push(format!(
            "[OPERATOR PENDING BAN HOLDS (TRANSIENT — DO NOT TOUCH UNTIL CONFIRMED OR RELEASED)] {}",
            holds.join(", ")
        ));
    }

    let wb = state.war_board_summary();
    if !wb.trim().is_empty() {
        sections.push(wb);
    }

    let mut new_findings: Vec<&Finding> = state
        .findings
        .values()
        .filter(|f| f.proposed_at_revision > prev_rev)
        .collect();
    if !new_findings.is_empty() {
        new_findings.sort_by(|a, b| {
            b.proposed_at_revision
                .cmp(&a.proposed_at_revision)
                .then_with(|| a.id.cmp(&b.id))
        });
        let finding_lines: Vec<String> = new_findings
            .into_iter()
            .take(6)
            .map(|f| {
                format!(
                    "- `{}` [{:?}]: {}",
                    f.id,
                    f.status,
                    crate::trace::preview_chars(&f.title, 88)
                )
            })
            .collect();
        sections.push(format!(
            "New/Updated Findings:\n{}",
            finding_lines.join("\n")
        ));
    }

    let mut delta_text = sections.join("\n");
    if delta_text.chars().count() > 2_200 {
        delta_text = clip_head_tail(&delta_text, 2_200);
    }
    Some((cur_rev, cur_recon_len, delta_text))
}

/// Bidirectionally syncs a Case's discovered assets, Scope targets, ProductModels, Invariants,
/// Primitives, DeadEnds, and shared credentials/recon with its parent `AssetProgram` (if linked),
/// returning a compact prompt overlay so sibling Cases under the same Asset share cognition live.
pub fn sync_and_load_program_context(
    broker: &RuntimeBroker,
    include_shared_recon: bool,
    include_shared_auth: bool,
) -> Option<String> {
    let state = broker.store().read_arc().ok()?;
    if state.policy.isolate_case_scope {
        return None;
    }
    let program_id = state.program_id.as_deref()?;
    if holmes_kernel::is_dedicated_isolated_program_prefix(program_id) {
        return None;
    }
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
    if let Some(ref lv) = local_vault
        && !lv.trim().is_empty()
        && let Some(merged_shared) = merge_local_vault_into_program_shared(shared_auth.as_deref(), lv)
        && shared_auth.as_deref() != Some(merged_shared.as_str())
    {
        let _ = prog_store.write_shared_file(program_id, "auth_profiles.json", &merged_shared);
        shared_auth = Some(merged_shared);
    } else if let Some(ref sa) = shared_auth
        && !sa.trim().is_empty()
        && local_vault.is_none()
        && let Some(scoped_sa) = filter_shared_vault_json_for_case_scope(sa, &state)
    {
        let _ = broker.write_vault_auth_profiles(
            ActorRole::Runtime,
            "program-sync",
            &scoped_sa,
            false,
        );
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
                    .and_then(|sa| filter_shared_vault_json_for_case_scope(sa, &state))
                    .and_then(|scoped| serde_json::from_str::<serde_json::Value>(&scoped).ok())
                    .and_then(|v| holmes_runtime::normalize_vault_profiles_json(&v).ok())
                    .filter(|entries| !entries.is_empty())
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
    let mut prompt = prog.format_shared_cognition_prompt(
        Some(&state.case_id),
        &state.focus_targets,
        shared_recon.as_deref(),
        redacted_auth_for_prompt.as_deref(),
    );
    if let Some(estate_prior) =
        compile_estate_neighborhood_prior(&state, broker, &state.focus_targets, 2_800)
    {
        if !prompt.is_empty() {
            prompt.push_str("\n\n");
        }
        prompt.push_str(&estate_prior);
    }
    Some(prompt)
}

/// Filter Program-level `shared/auth_profiles.json` strictly to profiles whose `allowed_origins`
/// or `cookie_domains` intersect the current Case's `in_scope` network targets, excluding ephemeral
/// `browser_worker-*` scratch sessions and non-HTTP `loot` records (`v4.6.9`).
pub(crate) fn filter_shared_vault_json_for_case_scope(
    raw_shared_json: &str,
    state: &CaseState,
) -> Option<String> {
    let val = serde_json::from_str::<serde_json::Value>(raw_shared_json).ok()?;
    let entries = holmes_runtime::normalize_vault_profiles_json(&val).ok()?;
    let kept: Vec<serde_json::Value> = entries
        .into_iter()
        .filter(|entry| {
            let Some(obj) = entry.as_object() else {
                return false;
            };
            let id_or_role = obj
                .get("id")
                .or_else(|| obj.get("role"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if id_or_role.is_empty() || id_or_role.starts_with("browser_worker-") {
                return false;
            }
            if obj
                .get("credential_kind")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|k| k.eq_ignore_ascii_case("loot"))
            {
                return false;
            }
            let origins: Vec<&str> = obj
                .get("allowed_origins")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .collect()
                })
                .unwrap_or_default();
            let cookie_domains: Vec<&str> = obj
                .get("cookie_domains")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .collect()
                })
                .unwrap_or_default();
            let matches_origin = origins.iter().any(|ao| {
                if let Some(rest) = ao.strip_prefix("https://*.").or_else(|| ao.strip_prefix("http://*.")) {
                    let dom = rest.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
                    !dom.is_empty()
                        && state.targets.values().any(|t| {
                            t.primary_host().is_some_and(|th| {
                                let th_lc = th.to_ascii_lowercase();
                                th_lc == dom || th_lc.ends_with(&format!(".{dom}"))
                            })
                        })
                } else if let Ok(u) = url::Url::parse(ao)
                    && let Some(h) = u.host_str()
                {
                    state.is_network_in_scope(&h.to_ascii_lowercase(), u.port_or_known_default())
                } else {
                    false
                }
            });
            let matches_cd = cookie_domains.iter().any(|cd| {
                let dom = cd.trim().trim_start_matches('.').to_ascii_lowercase();
                !dom.is_empty()
                    && state.targets.values().any(|t| {
                        t.primary_host().is_some_and(|th| {
                            let th_lc = th.to_ascii_lowercase();
                            th_lc == dom || th_lc.ends_with(&format!(".{dom}"))
                        })
                    })
            });
            matches_origin || matches_cd
        })
        .collect();
    if kept.is_empty() {
        return None;
    }
    serde_json::to_string_pretty(&kept).ok()
}

fn primary_origin_host_for_entry(entry: &serde_json::Value) -> Option<String> {
    entry
        .get("allowed_origins")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(serde_json::Value::as_str)
        .and_then(|raw| {
            let trimmed = raw.trim();
            if let Some(rest) = trimmed
                .strip_prefix("https://*.")
                .or_else(|| trimmed.strip_prefix("http://*."))
            {
                return Some(rest.split(':').next().unwrap_or("").to_ascii_lowercase());
            }
            url::Url::parse(trimmed)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        })
}

fn merge_local_vault_into_program_shared(
    existing_shared_raw: Option<&str>,
    local_vault_raw: &str,
) -> Option<String> {
    let local_val = serde_json::from_str::<serde_json::Value>(local_vault_raw).ok()?;
    let local_entries = holmes_runtime::normalize_vault_profiles_json(&local_val).ok()?;
    let shareable: Vec<serde_json::Value> = local_entries
        .into_iter()
        .filter(|e| {
            let Some(obj) = e.as_object() else {
                return false;
            };
            let role = obj
                .get("role")
                .or_else(|| obj.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let verified = obj
                .get("verified")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let is_loot = obj
                .get("credential_kind")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|k| k.eq_ignore_ascii_case("loot"));
            !role.is_empty()
                && !role.starts_with("browser_worker-")
                && !is_loot
                && verified
                && primary_origin_host_for_entry(e).is_some()
        })
        .collect();
    if shareable.is_empty() {
        return None;
    }
    let mut merged: Vec<serde_json::Value> = existing_shared_raw
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|v| holmes_runtime::normalize_vault_profiles_json(&v).ok())
        .unwrap_or_default();
    for mut inc in shareable {
        let Some(inc_host) = primary_origin_host_for_entry(&inc) else {
            continue;
        };
        let inc_role = inc
            .get("role")
            .or_else(|| inc.get("id"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if let Some(slot) = merged.iter_mut().find(|ex| {
            let ex_role = ex
                .get("role")
                .or_else(|| ex.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            ex_role.eq_ignore_ascii_case(&inc_role)
                && primary_origin_host_for_entry(ex).as_deref() == Some(inc_host.as_str())
        }) {
            *slot = inc;
        } else {
            let role_collides_other_host = merged.iter().any(|ex| {
                let ex_role = ex
                    .get("role")
                    .or_else(|| ex.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                ex_role.eq_ignore_ascii_case(&inc_role)
                    && primary_origin_host_for_entry(ex).as_deref() != Some(inc_host.as_str())
            });
            if role_collides_other_host && let Some(obj) = inc.as_object_mut() {
                let ns_role = format!("{inc_role}@{inc_host}");
                obj.insert("id".into(), serde_json::Value::String(ns_role.clone()));
                obj.insert("role".into(), serde_json::Value::String(ns_role.clone()));
                obj.insert("name".into(), serde_json::Value::String(ns_role));
            }
            merged.push(inc);
        }
    }
    serde_json::to_string_pretty(&merged).ok()
}

fn parent_domain_seed(host: &str) -> Option<String> {
    let h = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty() || h.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = h.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() >= 3 {
        Some(labels[1..].join("."))
    } else if labels.len() == 2 {
        Some(h)
    } else {
        None
    }
}

/// Sub-2ms cross-Case $k$-hop Estate Graph neighborhood prior compiler (`#101` Slice 6).
///
/// Returns `None` immediately when no `EstateGraphStore` is attached on `broker` or when
/// `state_r.program_id` is `None`, preserving 100% byte-identical prompts for standalone Cases.
pub fn compile_estate_neighborhood_prior(
    state_r: &CaseState,
    broker: &RuntimeBroker,
    focus_seeds: &[String],
    max_chars: usize,
) -> Option<String> {
    if state_r.policy.isolate_case_scope {
        return None;
    }
    let estate = broker.estate_graph()?;
    let program_id = state_r
        .program_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    if holmes_kernel::is_dedicated_isolated_program_prefix(program_id) {
        return None;
    }
    if max_chars == 0 {
        return None;
    }

    let mut seeds: Vec<String> = Vec::new();
    let mut domain_seeds: Vec<String> = Vec::new();
    let push_unique = |vec: &mut Vec<String>, val: String| {
        let trimmed = val.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() && trimmed != "*" && !vec.iter().any(|x| x == &trimmed) {
            vec.push(trimmed);
        }
    };

    let raw_iter: Vec<&str> = if focus_seeds
        .iter()
        .any(|s| !s.trim().is_empty() && s.trim() != "*")
    {
        focus_seeds.iter().map(String::as_str).collect()
    } else if !state_r.focus_targets.is_empty() {
        state_r.focus_targets.iter().map(String::as_str).collect()
    } else {
        state_r.targets.keys().map(String::as_str).collect()
    };

    for raw in raw_iter {
        let stripped = raw
            .trim()
            .strip_prefix("web_origin:")
            .or_else(|| raw.trim().strip_prefix("domain:"))
            .or_else(|| raw.trim().strip_prefix("host_port:"))
            .unwrap_or(raw.trim());
        push_unique(&mut seeds, stripped.to_string());
        if (stripped.starts_with("http://") || stripped.starts_with("https://"))
            && let Ok(mut u) = url::Url::parse(stripped)
        {
            if let Some(h) = u.host_str()
                && let Some(dom) = parent_domain_seed(h)
            {
                push_unique(&mut domain_seeds, dom);
            }
            u.set_path("");
            u.set_query(None);
            u.set_fragment(None);
            push_unique(&mut seeds, u.to_string());
        } else if let Some(dom) = parent_domain_seed(stripped.trim_start_matches("*.")) {
            push_unique(&mut domain_seeds, dom);
        }
    }
    for spec in state_r.targets.values() {
        if let Some(h) = spec.primary_host()
            && let Some(dom) = parent_domain_seed(&h)
        {
            push_unique(&mut domain_seeds, dom);
        }
    }

    push_unique(&mut seeds, program_id.to_string());
    for dom in domain_seeds {
        push_unique(&mut seeds, dom);
    }

    let scope = EstateScopeFilter::new(
        program_id,
        Some(state_r.case_id.clone()),
        holmes_kernel::unix_millis(),
    );
    let subgraph = estate.query_neighborhood(&scope, &seeds, 2, 28).ok()?;
    if subgraph.nodes.is_empty() {
        return None;
    }

    let cur_cid = state_r.case_id.trim();
    let own_origins: Vec<String> = state_r
        .targets
        .values()
        .filter_map(|t| match t {
            TargetSpec::WebOrigin { origin, .. } => {
                Some(origin.trim().trim_end_matches('/').to_ascii_lowercase())
            }
            _ => None,
        })
        .collect();

    let has_foreign_case = subgraph
        .nodes
        .iter()
        .any(|n| n.kind == EstateNodeKind::Case && n.canonical_key != cur_cid)
        || subgraph.edges.iter().any(|e| {
            e.provenance_case_id
                .as_deref()
                .is_some_and(|cid| cid != cur_cid)
        });
    let has_program_or_sibling_prior = subgraph.nodes.iter().any(|n| match n.kind {
        EstateNodeKind::EpisodicMechanism => true,
        EstateNodeKind::WebOrigin => !own_origins
            .iter()
            .any(|o| o == &n.canonical_key.to_ascii_lowercase()),
        EstateNodeKind::FindingRootCause
        | EstateNodeKind::DeadEnd
        | EstateNodeKind::Primitive
        | EstateNodeKind::AuthBoundary
        | EstateNodeKind::EndpointTemplate
        | EstateNodeKind::ProductModel
        | EstateNodeKind::Invariant
        | EstateNodeKind::TechComponent => subgraph.edges.iter().any(|e| {
            (e.src_key == n.canonical_key || e.dst_key == n.canonical_key)
                && e.provenance_case_id.as_deref() != Some(cur_cid)
        }),
        _ => false,
    });

    if !has_foreign_case && !has_program_or_sibling_prior {
        return None;
    }

    let brief = subgraph.formatted_prior_brief(max_chars);
    (!brief.is_empty()).then_some(brief)
}

pub fn sync_and_load_program_context_for_test(broker: &RuntimeBroker) -> Option<String> {
    sync_and_load_program_context(broker, true, true)
}
