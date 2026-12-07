//! Single-snapshot `ContextCompiler` assembling Worker and Strategist turns without
//! redundant `CaseStore::read_arc()` lock cycles (`#101`).

use holmes_kernel::{ActorRole, CaseState, EvolutionSnapshot, Intent, IntentKind};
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
        let verified_guards_block = if scoped_lens.verified_guard_mechanisms.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = scoped_lens
                .verified_guard_mechanisms
                .iter()
                .take(12)
                .map(|g| format!("- {g}"))
                .collect();
            format!("\n\n[VERIFIED CELL GUARD MECHANISMS]\n{}", items.join("\n"))
        };
        let lens_json = serde_json::to_string(&scoped_lens).unwrap_or_else(|_| "{}".into());

        let worker_seeds: Vec<String> = params
            .intent
            .target
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != "*")
            .map(|t| vec![t.to_string()])
            .unwrap_or_else(|| state_r.focus_targets.clone());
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
            out.push_str("\n\nFocused ScopedContextLens:\n");
            out.push_str(lens_s);
            if !verified_guards_block.is_empty() {
                out.push_str(&verified_guards_block);
            }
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
