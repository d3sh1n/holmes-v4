//! Single-snapshot `ContextCompiler` assembling Worker and Strategist turns without
//! redundant `CaseStore::read_arc()` lock cycles (`#101`).

use holmes_kernel::{ActorRole, CaseState, EvolutionSnapshot, Intent, IntentKind};
use holmes_runtime::RuntimeBroker;

use crate::context::compaction::{
    clip_head_tail, compile_estate_neighborhood_prior, load_worker_workspace_snapshot,
};
use crate::context::digest::{
    StickyBranchState, build_strategist_compact_digest, build_strategist_risk_briefing,
    build_worker_origin_findings_index, build_worker_switch_tools_note,
    build_worker_tactical_playbook_and_context_with_evolution, is_sticky_continuation,
};
use crate::engine::AblationSwitches;
use crate::prompts::strategist::build_strategist_system_prompt;
use crate::prompts::worker::{WORKER_WEB_INTEL_EXEC_GATE_NOTE, build_worker_static_system_prompt};
use crate::provider::LlmMessage;
use crate::trace::preview_chars;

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
        let lens_json = serde_json::to_string(&state_r.scoped_lens(lens_target))
            .unwrap_or_else(|_| "{}".into());

        let shared_workspace = load_worker_workspace_snapshot(state_r, broker);
        let mut playbook_and_handoff = build_worker_tactical_playbook_and_context_with_evolution(
            state_r,
            params.intent,
            params.evolution,
            params.max_mounted_playbooks,
        );
        let switch_tools_note = build_worker_switch_tools_note(params.ablation);
        if !switch_tools_note.is_empty() {
            if !playbook_and_handoff.is_empty() {
                playbook_and_handoff.push_str("\n\n");
            }
            playbook_and_handoff.push_str(&switch_tools_note);
        }
        let worker_seeds: Vec<String> = params
            .intent
            .target
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != "*")
            .map(|t| vec![t.to_string()])
            .unwrap_or_else(|| state_r.focus_targets.clone());
        if let Some(estate_prior) =
            compile_estate_neighborhood_prior(state_r, broker, &worker_seeds, 2_400)
        {
            if !playbook_and_handoff.is_empty() {
                playbook_and_handoff.push_str("\n\n");
            }
            playbook_and_handoff.push_str(&estate_prior);
        }

        let endpoint_brief = params
            .ablation
            .endpoint_ledger
            .then(|| state_r.endpoint_coverage_brief(Some(lens_target)))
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

        let system = build_worker_static_system_prompt(
            params.ablation.http_batch,
            intel_available,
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

        let origin_findings_block = build_worker_origin_findings_index(state_r, params.intent);

        let mut user_content = format!(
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
        user_content.push_str("\n\nFocused ScopedContextLens:\n");
        user_content.push_str(&lens_json);
        if let Some(ref capsule) = lineage_capsule {
            user_content.push_str(
                "\n\n[LINEAGE CAPSULE — what earlier attempts on this line already did; do not repeat it]\n",
            );
            user_content.push_str(capsule.trim_end());
        }
        if !playbook_and_handoff.is_empty() {
            user_content.push_str("\n\n");
            user_content.push_str(&playbook_and_handoff);
        }
        if !shared_workspace.is_empty() {
            user_content.push_str("\n\nShared Workspace State:\n");
            user_content.push_str(&shared_workspace);
        }
        if let Some(ref brief) = endpoint_brief {
            user_content
                .push_str("\n\nEndpoint coverage ledger (structured, costs no tokens to build):\n");
            user_content.push_str(brief);
        }
        if exec_gate_active {
            user_content.push_str("\n\n");
            user_content.push_str(WORKER_WEB_INTEL_EXEC_GATE_NOTE);
        }
        user_content.push_str(&sticky_note);
        user_content.push_str(&origin_findings_block);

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
            .map(|r| clip_head_tail(r.trim(), 10_000))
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
