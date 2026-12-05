//! Sliding-window conversation compaction, tool output folding, and shared
//! workspace / `AssetProgram` snapshot loaders (`#101`).

use holmes_kernel::{
    ActorRole, AssetProgramStore, CaseState, EstateNodeKind, EstateScopeFilter, TargetSpec,
};
use holmes_runtime::RuntimeBroker;

use crate::provider::LlmMessage;
use crate::trace::extract_artifact_hash;

pub const COMPACTION_THRESHOLD_MESSAGES: usize = 48;
pub const COMPACTION_THRESHOLD_CHARS: usize = 140_000;
pub const COMPACTION_TARGET_CHARS: usize = 84_000;
pub const COMPACTION_KEEP_TAIL: usize = 12;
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

/// Pure read-only workspace + `AssetProgram` cognition snapshot for Swarm Workers (`#102`):
/// - Lists workspace files (`<= 40`) and clips `RECON_STATE.md` / `recon_state.json` /
///   `auth_profiles.json` within `MAX_SHARED_RECON_CHARS`;
/// - Reads shared `AssetProgram` cognition overlay strictly read-only (`AssetProgramStore::load`
///   + `format_shared_cognition_prompt`) WITHOUT writing files to disk or mutating Case scope;
/// - Omits `compile_estate_neighborhood_prior` (compiled once in `compile_worker_turn` with
///   `worker_seeds`), duplicate `[OPERATOR HARD BANS]`, and global `war_board_summary()`.
pub fn load_worker_workspace_snapshot(state_r: &CaseState, broker: &RuntimeBroker) -> String {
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
    if let Some(program_id) = state_r
        .program_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some(root_dir) = broker.store().directory().parent()
    {
        let prog_store = AssetProgramStore::new(root_dir.join("platform/programs"));
        if let Ok(prog) = prog_store.load(program_id) {
            let shared_recon = (!has_local_recon)
                .then(|| prog_store.read_shared_file(program_id, "RECON_STATE.md"))
                .flatten();
            let redacted_auth_for_prompt = if !has_local_auth {
                prog_store
                    .read_shared_file(program_id, "auth_profiles.json")
                    .as_deref()
                    .and_then(|sa| serde_json::from_str::<serde_json::Value>(sa).ok())
                    .and_then(|v| holmes_runtime::normalize_vault_profiles_json(&v).ok())
                    .and_then(|entries| {
                        serde_json::to_string_pretty(
                            &holmes_runtime::build_redacted_projection_array(&entries),
                        )
                        .ok()
                    })
            } else {
                None
            };
            let prog_ctx = prog.format_shared_cognition_prompt(
                Some(&state_r.case_id),
                &state_r.focus_targets,
                shared_recon.as_deref(),
                redacted_auth_for_prompt.as_deref(),
            );
            if !prog_ctx.trim().is_empty() {
                sections.push(prog_ctx);
            }
        }
    }

    sections.join("\n")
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
    let estate = broker.estate_graph()?;
    let program_id = state_r
        .program_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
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
