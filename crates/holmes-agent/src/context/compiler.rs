//! Single-snapshot `ContextCompiler` assembling Worker and Strategist turns without
//! redundant `CaseStore::read_arc()` lock cycles (`#101`).

use std::collections::BTreeMap;

use holmes_kernel::{
    ActorRole, CaseState, EvolutionSnapshot, Intent, IntentKind, PenetrationDepth, RequiredAxis,
};
use holmes_runtime::RuntimeBroker;

use crate::context::compaction::{
    MAX_SHARED_RECON_CHARS, clip_head_tail, compile_estate_neighborhood_prior,
    compile_scoped_recon_excerpt, load_worker_workspace_snapshot_scoped,
};
use crate::context::digest::{
    StickyBranchState, build_strategist_compact_digest, build_strategist_risk_briefing,
    build_worker_origin_findings_index, build_worker_tactical_playbook_and_context_with_evolution,
    is_sticky_continuation,
};
use crate::engine::AblationSwitches;
use crate::prompts::strategist::build_strategist_system_prompt;
use crate::prompts::worker::{
    WORKER_WEB_INTEL_EXEC_GATE_NOTE, build_worker_static_system_prompt_with_switches,
};
use crate::provider::LlmMessage;
use crate::trace::preview_chars;

pub const MAX_WORKER_INITIAL_USER_CHARS: usize = 24_000;

pub struct WorkerCompileParams<'a> {
    pub worker_id: &'a str,
    pub intent: &'a Intent,
    pub intent_ws_rel: &'a str,
    pub evolution: &'a EvolutionSnapshot,
    pub max_mounted_playbooks: usize,
    pub ablation: AblationSwitches,
    pub appendix: Option<&'a str>,
    pub sticky_branch: Option<&'a StickyBranchState>,
}

pub struct CompiledWorkerContext {
    pub system: String,
    pub initial_messages: Vec<LlmMessage>,
    pub lens_json: String,
}

pub struct CompiledStrategistContext {
    pub system: String,
    pub initial_messages: Vec<LlmMessage>,
}

pub struct ContextCompiler;

impl ContextCompiler {
    /// Compile the full Worker `system` prompt, `initial_messages`, and `ScopedContextLens` JSON
    /// from a **single** `state_r: &CaseState` snapshot (using `broker` strictly for workspace
    /// file reads and CAS lineage capsule resolution).
    pub fn compile_worker_turn(
        state_r: &CaseState,
        broker: &RuntimeBroker,
        params: WorkerCompileParams<'_>,
    ) -> CompiledWorkerContext {
        let lens_target = params.intent.target.as_deref().unwrap_or("*");
        let scoped_lens = state_r.scoped_lens(lens_target);
        let lens_json = serde_json::to_string(&scoped_lens).unwrap_or_else(|_| "{}".into());

        let worker_seeds: Vec<String> = params
            .intent
            .target
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != "*")
            .map(|t| vec![t.to_string()])
            .unwrap_or_else(|| state_r.focus_targets.clone());
        let startup_capsule = build_worker_inline_startup_capsule(state_r, broker);
        let objective_delta_block =
            build_five_dim_objective_coverage_delta(state_r, lens_target, &worker_seeds);
        let estate_prior = compile_estate_neighborhood_prior(state_r, broker, &worker_seeds, 2_400);

        let mut playbook_and_handoff = build_worker_tactical_playbook_and_context_with_evolution(
            state_r,
            params.intent,
            params.evolution,
            params.max_mounted_playbooks,
        );

        let endpoint_brief = params
            .ablation
            .endpoint_ledger
            .then(|| {
                let todo = state_r.endpoint_coverage_brief(Some(lens_target));
                let probed = state_r.tested_surface_matrix_brief(Some(lens_target), &worker_seeds);
                match (todo.is_empty(), probed.is_empty()) {
                    (true, true) => String::new(),
                    (false, true) => todo,
                    (true, false) => probed,
                    (false, false) => format!("{todo}\n\n{probed}"),
                }
            })
            .filter(|brief| !brief.is_empty());

        let lineage_capsule = params
            .ablation
            .lineage_capsule
            .then(|| crate::lineage::lineage_prompt(broker, params.intent))
            .flatten();

        let intel_available = params.ablation.web_intel && state_r.policy.web_intel.enabled;
        let exec_gate_active = state_r.web_intel_exec_gate_active_for(
            ActorRole::Worker,
            params.worker_id,
            Some(&params.intent.id),
        );

        let system = build_worker_static_system_prompt_with_switches(
            params.ablation.http_batch,
            intel_available,
            params.ablation.falsification_gate,
            params.appendix.filter(|s| !s.trim().is_empty()),
        );

        let sticky_note = if params.ablation.lineage_capsule
            && let Some(prev) = params.sticky_branch
            && (is_sticky_continuation(prev, params.intent)
                || (prev.target.is_some()
                    && params.intent.target == prev.target
                    && matches!(
                        params.intent.kind,
                        IntentKind::DeepDive | IntentKind::Chain | IntentKind::ProbeSynthesis
                    ))) {
            let calls_block = if lineage_capsule.is_some() || prev.recent_calls.is_empty() {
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

        let origin_findings_block = build_worker_origin_findings_index(state_r, params.intent);

        let header_block = format!(
            "Worker Slot: `{}`\nExecute intent `{}` ({:?}): {}\nDetails: {}\nIsolated scratch dir: `{}/`\nSource primitives: {:?}\nFills gaps: {:?}",
            params.worker_id,
            params.intent.id,
            params.intent.kind,
            params.intent.title,
            params.intent.description,
            params.intent_ws_rel,
            params.intent.source_primitive_ids,
            params.intent.fills_gap_ids
        );
        let mut lens_body = lens_json.clone();
        let mut lineage_body = lineage_capsule
            .as_deref()
            .map(|c| c.trim_end().to_string())
            .unwrap_or_default();
        let mut endpoint_body = endpoint_brief.unwrap_or_default();

        let assemble_user = |lens_s: &str,
                             lineage_s: &str,
                             playbook_s: &str,
                             ws_s: &str,
                             endpoint_s: &str|
         -> String {
            let mut out = header_block.clone();
            out.push_str("\n\n[INLINE STARTUP CAPSULE]\n");
            out.push_str(&startup_capsule);
            if !objective_delta_block.is_empty() {
                out.push_str("\n\n[5-D OBJECTIVE COVERAGE DELTA]\n");
                out.push_str(&objective_delta_block);
            }
            out.push_str("\n\nFocused ScopedContextLens:\n");
            out.push_str(lens_s);
            if !lineage_s.is_empty() {
                out.push_str(
                    "\n\n[LINEAGE CAPSULE — what earlier attempts on this line already did; do not repeat it]\n",
                );
                out.push_str(lineage_s);
            }
            if !playbook_s.is_empty() {
                out.push_str("\n\n");
                out.push_str(playbook_s);
            }
            if let Some(ref ep) = estate_prior {
                out.push_str("\n\n");
                out.push_str(ep);
            }
            if !ws_s.is_empty() {
                out.push_str("\n\nShared Workspace State:\n");
                out.push_str(ws_s);
            }
            if !endpoint_s.is_empty() {
                out.push_str(
                    "\n\nEndpoint coverage ledger (structured, costs no tokens to build):\n",
                );
                out.push_str(endpoint_s);
            }
            if exec_gate_active {
                out.push_str("\n\n");
                out.push_str(WORKER_WEB_INTEL_EXEC_GATE_NOTE);
            }
            out.push_str(&sticky_note);
            out.push_str(&origin_findings_block);
            out
        };

        let base_without_ws_chars = assemble_user(
            &lens_body,
            &lineage_body,
            &playbook_and_handoff,
            "",
            &endpoint_body,
        )
        .chars()
        .count();
        let ws_headroom = MAX_WORKER_INITIAL_USER_CHARS.saturating_sub(base_without_ws_chars + 32);
        let recon_budget = ws_headroom.clamp(1_200, MAX_SHARED_RECON_CHARS);
        let mut shared_workspace = load_worker_workspace_snapshot_scoped(
            state_r,
            broker,
            &worker_seeds,
            estate_prior.is_some(),
            recon_budget,
        );

        let mut user_content = assemble_user(
            &lens_body,
            &lineage_body,
            &playbook_and_handoff,
            &shared_workspace,
            &endpoint_body,
        );

        // Enforce `MAX_WORKER_INITIAL_USER_CHARS` across elastic P2 sections while keeping
        // P0/P1 markers (`Worker Slot:`, `Execute intent`, `Focused ScopedContextLens:`,
        // `[STICKY BRANCH HOT CONTEXT`, `ESTATE_PRIOR_BANNER`, `[ACTIVE FINDINGS ON TARGET ORIGIN`) intact.
        if user_content.chars().count() > MAX_WORKER_INITIAL_USER_CHARS
            && !shared_workspace.is_empty()
        {
            let excess = user_content.chars().count() - MAX_WORKER_INITIAL_USER_CHARS;
            let cur_ws = shared_workspace.chars().count();
            if cur_ws > excess + 280 {
                shared_workspace =
                    compile_scoped_recon_excerpt(&shared_workspace, &worker_seeds, cur_ws - excess);
            } else {
                shared_workspace.clear();
            }
            user_content = assemble_user(
                &lens_body,
                &lineage_body,
                &playbook_and_handoff,
                &shared_workspace,
                &endpoint_body,
            );
        }
        if user_content.chars().count() > MAX_WORKER_INITIAL_USER_CHARS
            && !playbook_and_handoff.is_empty()
        {
            let excess = user_content.chars().count() - MAX_WORKER_INITIAL_USER_CHARS;
            let cur_pb = playbook_and_handoff.chars().count();
            if cur_pb > excess + 280 {
                let keep = cur_pb.saturating_sub(excess + 32);
                let head: String = playbook_and_handoff.chars().take(keep).collect();
                playbook_and_handoff = format!("{head}\n... [playbooks clipped]");
            } else {
                playbook_and_handoff.clear();
            }
            user_content = assemble_user(
                &lens_body,
                &lineage_body,
                &playbook_and_handoff,
                &shared_workspace,
                &endpoint_body,
            );
        }
        if user_content.chars().count() > MAX_WORKER_INITIAL_USER_CHARS && !endpoint_body.is_empty()
        {
            let excess = user_content.chars().count() - MAX_WORKER_INITIAL_USER_CHARS;
            let cur_ep = endpoint_body.chars().count();
            if cur_ep > excess + 280 {
                endpoint_body =
                    compile_scoped_recon_excerpt(&endpoint_body, &worker_seeds, cur_ep - excess);
            } else {
                endpoint_body.clear();
            }
            user_content = assemble_user(
                &lens_body,
                &lineage_body,
                &playbook_and_handoff,
                &shared_workspace,
                &endpoint_body,
            );
        }
        if user_content.chars().count() > MAX_WORKER_INITIAL_USER_CHARS {
            let excess = user_content.chars().count() - MAX_WORKER_INITIAL_USER_CHARS;
            let cur_lens = lens_body.chars().count();
            if cur_lens > excess + 160 {
                lens_body = clip_head_tail(&lens_body, cur_lens - excess);
                user_content = assemble_user(
                    &lens_body,
                    &lineage_body,
                    &playbook_and_handoff,
                    &shared_workspace,
                    &endpoint_body,
                );
            }
        }
        // Lineage capsule (`R2.9`) is clipped LAST so continuation Workers never lose parent wire history
        // before generic playbooks or ScopedContextLens JSON.
        if user_content.chars().count() > MAX_WORKER_INITIAL_USER_CHARS && !lineage_body.is_empty()
        {
            let excess = user_content.chars().count() - MAX_WORKER_INITIAL_USER_CHARS;
            let cur_lin = lineage_body.chars().count();
            if cur_lin > excess + 256 {
                lineage_body = clip_head_tail(&lineage_body, cur_lin - excess);
            } else {
                lineage_body.clear();
            }
            user_content = assemble_user(
                &lens_body,
                &lineage_body,
                &playbook_and_handoff,
                &shared_workspace,
                &endpoint_body,
            );
        }

        let initial_messages = vec![LlmMessage::User {
            content: user_content,
        }];

        CompiledWorkerContext {
            system,
            initial_messages,
            lens_json,
        }
    }

    /// Compile the Strategist `system` prompt and deduplicated ~15KB user digest from a
    /// **single** `state_r: &CaseState` snapshot.
    pub fn compile_strategist_turn(
        state_r: &CaseState,
        broker: &RuntimeBroker,
        ablation: AblationSwitches,
        appendix: Option<&str>,
    ) -> CompiledStrategistContext {
        let compact_digest = build_strategist_compact_digest(
            state_r,
            ablation.endpoint_ledger,
            ablation.stall_guard,
        );
        let risk_briefing = if ablation.risk_coverage_ledger {
            build_strategist_risk_briefing(state_r)
        } else {
            String::new()
        };
        let lean_recon = broker
            .fs_read("RECON_STATE.md", None, None)
            .ok()
            .map(|r| compile_scoped_recon_excerpt(r.trim(), &state_r.focus_targets, 10_000))
            .unwrap_or_default();
        let war_board = state_r.war_board_summary();
        let system = build_strategist_system_prompt(ablation, appendix);
        let risk_section = if risk_briefing.is_empty() {
            String::new()
        } else {
            format!("\n\n{risk_briefing}")
        };
        let estate_section =
            compile_estate_neighborhood_prior(state_r, broker, &state_r.focus_targets, 3_200)
                .map(|brief| format!("\n\n--- Cross-Case Estate Graph Prior ---\n{brief}"))
                .unwrap_or_default();
        let initial_messages = vec![LlmMessage::User {
            content: format!(
                "--- RECON_STATE.md ---\n{lean_recon}\n\n--- Live War-Board ---\n{war_board}\n\n--- Compact Case Digest ---\n{compact_digest}{risk_section}{estate_section}"
            ),
        }];

        CompiledStrategistContext {
            system,
            initial_messages,
        }
    }
}

/// Build the 3-Line Inline Startup Capsule (`Active Vault Roles` + `Workspace Top Files` +
/// `DomainFixtureBag` verified entity IDs & internal target candidates) inside the dynamic user
/// message so Workers never waste Turn 0 reading `auth_profiles.json` or running `fs_list`.
fn build_worker_inline_startup_capsule(state_r: &CaseState, broker: &RuntimeBroker) -> String {
    // Line 1: Active Vault Roles with header names & redacted secret fingerprints.
    let roles_line = if let Ok(entries) = broker.ensure_vault_synced()
        && !entries.is_empty()
    {
        let mut items = Vec::new();
        for val in entries.iter().take(8) {
            let Some(obj) = val.as_object() else {
                continue;
            };
            let role = obj
                .get("role")
                .or_else(|| obj.get("id"))
                .or_else(|| obj.get("name"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let mut hdr_names: Vec<String> = obj
                .get("headers")
                .and_then(serde_json::Value::as_object)
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            if hdr_names.is_empty()
                && let Some(hn) = obj
                    .get("header_name")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                hdr_names.push(hn.to_string());
            }
            hdr_names.sort();
            hdr_names.dedup();
            let fp_raw = holmes_runtime::compute_vault_entry_secret_fingerprint(obj);
            let fp = if fp_raw.is_empty() {
                "no-secret".to_string()
            } else {
                fp_raw.chars().take(12).collect::<String>()
            };
            items.push(format!(
                "{role}(headers=[{}], fp={fp})",
                hdr_names.join(",")
            ));
        }
        if items.is_empty() {
            "none".to_string()
        } else {
            items.join("; ")
        }
    } else {
        "none (unauthenticated only)".to_string()
    };

    // Line 2: Workspace Top Files (top-level entries + tools, skipping per-intent scratch clutter).
    let top_files_line = match broker.fs_list(None) {
        Ok(files) if !files.is_empty() => {
            let mut top: Vec<String> = Vec::new();
            for f in files {
                let norm = f.trim_start_matches("./");
                if norm.starts_with("intents/")
                    || norm.starts_with("logs/")
                    || norm.starts_with("tmp/")
                {
                    continue;
                }
                let entry = match norm.split_once('/') {
                    Some((dir, rest)) if dir == "tools" => {
                        if rest.contains('/') {
                            format!("{dir}/{}/", rest.split('/').next().unwrap_or(""))
                        } else {
                            norm.to_string()
                        }
                    }
                    Some((dir, _)) => format!("{dir}/"),
                    None => norm.to_string(),
                };
                if !top.contains(&entry) {
                    top.push(entry);
                    if top.len() >= 12 {
                        break;
                    }
                }
            }
            if top.is_empty() {
                "RECON_STATE.md".to_string()
            } else {
                top.join(", ")
            }
        }
        _ => "empty".to_string(),
    };

    // Line 3: DomainFixtureBag verified entity IDs & internal target candidates.
    let mut by_entity_role: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for fx in state_r.fixture_bag.verified_fixtures() {
        let bucket = by_entity_role
            .entry((fx.entity_type.clone(), fx.owner_role.clone()))
            .or_default();
        if bucket.len() < 4 && !bucket.contains(&fx.id_value) {
            bucket.push(fx.id_value.clone());
        }
    }
    let mut fx_parts: Vec<String> = by_entity_role
        .into_iter()
        .take(10)
        .map(|((ent, owner), ids)| format!("{ent}@{owner}=[{}]", ids.join(",")))
        .collect();
    if !state_r.fixture_bag.internal_target_candidates.is_empty() {
        let cands: Vec<&str> = state_r
            .fixture_bag
            .internal_target_candidates
            .iter()
            .take(6)
            .map(String::as_str)
            .collect();
        fx_parts.push(format!("internal_candidates=[{}]", cands.join(",")));
    }
    let fixtures_line = if fx_parts.is_empty() {
        "none harvested yet".to_string()
    } else {
        fx_parts.join("; ")
    };

    format!(
        "1. Active Vault Roles: {roles_line}\n\
         2. Workspace Top Files: {top_files_line}\n\
         3. Domain Fixtures: {fixtures_line}"
    )
}

/// Project the 5-D Objective Coverage Delta (`PenetrationDepth`, `evaluated_axes`, and remaining
/// `RequiredAxes`) for operations matching `lens_target` / `worker_seeds`, replacing free-text
/// `[VERIFIED CELL GUARD MECHANISMS]` broadcasts.
fn build_five_dim_objective_coverage_delta(
    state_r: &CaseState,
    lens_target: &str,
    worker_seeds: &[String],
) -> String {
    if state_r.penetration_ledger.is_empty() {
        return String::new();
    }
    let target_origins = if lens_target != "*" && !lens_target.trim().is_empty() {
        holmes_kernel::extract_target_web_origins(lens_target)
    } else {
        let mut s = std::collections::BTreeSet::new();
        for seed in worker_seeds {
            s.extend(holmes_kernel::extract_target_web_origins(seed));
        }
        s
    };

    let mut unprobed = 0usize;
    let mut outer_gated = 0usize;
    let mut schema_rejected = 0usize;
    let mut handler_reached = 0usize;
    let mut evaluated = 0usize;
    let mut delta_rows: Vec<(u8, String)> = Vec::new();

    for (op_key, rec) in &state_r.penetration_ledger {
        if !target_origins.is_empty()
            && !target_origins
                .iter()
                .any(|o| o.eq_ignore_ascii_case(&op_key.origin))
        {
            continue;
        }
        match rec.depth {
            PenetrationDepth::Unprobed => unprobed += 1,
            PenetrationDepth::OuterGated => outer_gated += 1,
            PenetrationDepth::SchemaRejected => schema_rejected += 1,
            PenetrationDepth::HandlerReached => handler_reached += 1,
            PenetrationDepth::Evaluated => evaluated += 1,
        }
        let remaining: Vec<String> = rec
            .required_axes
            .difference(&rec.evaluated_axes)
            .map(format_required_axis_short)
            .collect();
        let suggested_remaining: Vec<String> = rec
            .suggested_axes
            .difference(&rec.evaluated_axes)
            .map(format_required_axis_short)
            .collect();
        if rec.depth == PenetrationDepth::Evaluated
            && remaining.is_empty()
            && suggested_remaining.is_empty()
        {
            continue;
        }
        let evaluated_list: Vec<String> = rec
            .evaluated_axes
            .iter()
            .map(format_required_axis_short)
            .collect();
        let rank = match rec.depth {
            PenetrationDepth::HandlerReached => 0,
            PenetrationDepth::SchemaRejected => 1,
            PenetrationDepth::Unprobed => 2,
            PenetrationDepth::OuterGated => 3,
            PenetrationDepth::Evaluated => 4,
        };
        let suggested_suffix = if suggested_remaining.is_empty() {
            String::new()
        } else {
            format!(" | suggested=[{}]", suggested_remaining.join(","))
        };
        delta_rows.push((
            rank,
            format!(
                "- {} | depth={:?} | evaluated=[{}] | remaining=[{}]{suggested_suffix}",
                op_key.surface_label(),
                rec.depth,
                evaluated_list.join(","),
                remaining.join(",")
            ),
        ));
    }

    if unprobed + outer_gated + schema_rejected + handler_reached + evaluated == 0 {
        return String::new();
    }
    delta_rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut lines = vec![format!(
        "Summary (5-D operations): HandlerReached={handler_reached}, SchemaRejected={schema_rejected}, Unprobed={unprobed}, OuterGated={outer_gated}, Evaluated={evaluated}"
    )];
    for (_, row) in delta_rows.into_iter().take(16) {
        lines.push(row);
    }
    lines.join("\n")
}

fn format_required_axis_short(axis: &RequiredAxis) -> String {
    format!("{axis:?}")
}
