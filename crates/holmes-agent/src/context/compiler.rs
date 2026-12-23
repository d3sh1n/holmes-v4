//! Single-snapshot `ContextCompiler` assembling Worker and Strategist turns without
//! redundant `CaseStore::read_arc()` lock cycles (`#101`).

use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

use holmes_kernel::{
    ActorRole, CaseState, EvolutionSnapshot, Intent, IntentKind, PenetrationDepth, RequiredAxis,
};
use holmes_runtime::RuntimeBroker;
use serde::{Deserialize, Serialize};

use crate::context::compaction::{
    MAX_SHARED_RECON_CHARS, clip_head_tail, compile_estate_neighborhood_prior,
    compile_scoped_recon_excerpt, load_worker_workspace_snapshot_scoped,
};
use crate::context::digest::{
    StickyBranchState, build_strategist_compact_digest, build_strategist_risk_briefing,
    build_worker_origin_findings_index, build_worker_steering_and_deferrals_block,
    build_worker_tactical_playbook_and_context_with_evolution_meta, is_sticky_continuation,
};
use crate::engine::AblationSwitches;
use crate::prompts::strategist::build_strategist_system_prompt;
use crate::prompts::worker::{
    WORKER_WEB_INTEL_EXEC_GATE_NOTE, build_worker_static_system_prompt_with_switches,
};
use crate::provider::LlmMessage;
use crate::trace::preview_chars;

pub const MAX_WORKER_INITIAL_USER_CHARS: usize = 24_000;
const MAX_CONTENT_ADDRESSED_PREFIX_CACHE_ENTRIES: usize = 256;

/// Content-addressed 2-block prefix cache key (`v4.5` Wave 1C `Review §4.7`).
///
/// Keyed strictly by canonical stable prefix content, route, tool schema, protocol extractor,
/// and policy/taint context — NEVER by a coarse fixed `revision / stride` bucket that could serve
/// stale prefix content after a stable-section mutation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PrefixCacheAddress {
    pub origin: String,
    pub domain_cell: String,
    pub canonical_prefix_content_hash: String,
    pub model_route: String,
    pub tool_schema_hash: String,
    pub protocol_extractor_hash: String,
    pub policy_taint_context_hash: String,
}

impl PrefixCacheAddress {
    /// Deterministic <=64-char content-addressed prompt cache key suitable for OpenAI-compatible
    /// `prompt_cache_key` and caching gateways (`v4.5` Wave 1C `Review §4.7`).
    pub fn to_cache_key_string(&self) -> String {
        let raw = serde_json::to_vec(self).unwrap_or_default();
        format!("holmes-pfx-{}", &blake3::hash(&raw).to_hex()[..32])
    }
}

static CONTENT_ADDRESSED_PREFIX_CACHE: LazyLock<Mutex<BTreeMap<PrefixCacheAddress, String>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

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
    pub mounted_playbooks: Vec<(String, String)>,
    pub prefix_cache_key: PrefixCacheAddress,
    pub prefix_cache_hit: bool,
    pub stable_prefix_block: String,
    pub dynamic_delta_block: String,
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
        Self::compile_worker_turn_with_route(state_r, broker, params, None, None)
    }

    /// Content-addressed 2-block prefix Worker compilation (`v4.5` Wave 1C `Review §4.7`).
    ///
    /// Splits `initial_messages[0]` into:
    /// - **Block 1 (`stable_prefix_block`)** at byte `0` (stable origin/domain architecture
    ///   contracts, product models, invariants, operator pinned recon, estate neighborhood prior,
    ///   and shared workspace recon — identical across sibling Attempts on `(origin, domain_cell)`),
    /// - **Block 2 (`dynamic_delta_block`)** (Worker slot/intent header, `ScopedContextLens` with
    ///   `<= 1.5 KiB` `typed_dataflow_slice` + `inflight_sibling_intents`, lineage capsule,
    ///   5-D coverage delta, endpoint brief, sticky branch, and active origin findings).
    pub fn compile_worker_turn_with_route(
        state_r: &CaseState,
        broker: &RuntimeBroker,
        params: WorkerCompileParams<'_>,
        model_route_override: Option<&str>,
        tool_schema_hash_override: Option<&str>,
    ) -> CompiledWorkerContext {
        let lens_target = params.intent.target.as_deref().unwrap_or("*");
        let exec_gate_active = state_r.web_intel_exec_gate_active_for(
            ActorRole::Worker,
            params.worker_id,
            Some(&params.intent.id),
        );
        let lens_hint = params
            .intent
            .domain_cell
            .as_deref()
            .or(params.intent.target.as_deref());
        let scoped_lens = state_r.scoped_lens_for_intent(lens_target, lens_hint, exec_gate_active);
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

        let (mut playbook_and_handoff, mounted_playbooks) =
            build_worker_tactical_playbook_and_context_with_evolution_meta(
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
        let is_pure_whitebox = state_r.is_pure_whitebox();

        let system = if is_pure_whitebox {
            crate::prompts::build_worker_whitebox_system_prompt(
                params.ablation.falsification_gate,
                params.appendix.filter(|s| !s.trim().is_empty()),
            )
        } else {
            build_worker_static_system_prompt_with_switches(
                params.ablation.http_batch,
                intel_available,
                params.ablation.falsification_gate,
                params.appendix.filter(|s| !s.trim().is_empty()),
            )
        };
        let (whitebox_profile_block, whitebox_coverage_block) = if state_r.has_repo_target() {
            let target_repo = lens_target
                .strip_prefix("repo:")
                .map(|r| r.split('/').next().unwrap_or(r).trim().to_string())
                .filter(|s| !s.is_empty());
            let profiles = broker.build_or_load_all_whitebox_profiles(state_r);
            let mut p_text = String::new();
            let per_repo_budget = if target_repo.is_some() {
                3_800
            } else {
                (3_800 / profiles.len().max(1)).max(800)
            };
            for p in &profiles {
                if let Some(ref tr) = target_repo
                    && p.repo_id != *tr
                {
                    continue;
                }
                if !p_text.is_empty() {
                    p_text.push('\n');
                }
                p_text.push_str(&p.render_compact_summary(per_repo_budget));
            }
            if p_text.is_empty() && !profiles.is_empty() {
                let b = (3_800 / profiles.len()).max(800);
                for p in &profiles {
                    if !p_text.is_empty() {
                        p_text.push('\n');
                    }
                    p_text.push_str(&p.render_compact_summary(b));
                }
            }
            let cov = broker.compute_whitebox_coverage(state_r);
            let mut c_text = cov.render_compact_delta(target_repo.as_deref(), 1_400);
            let rt_line = broker.render_host_runtimes_summary();
            if !rt_line.is_empty() {
                if !c_text.is_empty() {
                    c_text.push('\n');
                }
                c_text.push_str(&rt_line);
            }
            (p_text, c_text)
        } else {
            (String::new(), String::new())
        };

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
        let steering_deferrals_block = build_worker_steering_and_deferrals_block(state_r);
        let active_capabilities_block = {
            let now_ts = holmes_kernel::unix_millis();
            let target_origins =
                crate::graph::triggers::extract_intent_lease_origins(state_r, params.intent);
            let mut entries: Vec<String> = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            for orig in &target_origins {
                for (pid, cc) in
                    state_r.active_verified_capabilities_for_origin(orig, None, now_ts, 3)
                {
                    if cc.family == holmes_kernel::CapabilityFamily::AuthSession
                        || !seen.insert(pid.to_string())
                    {
                        continue;
                    }
                    let layer = cc.effective_layer();
                    let auto_mounted = cc.is_safe_ambient_perimeter();
                    let recipe = cc
                        .tactical_recipe
                        .as_deref()
                        .map(|r| preview_chars(r, 220))
                        .unwrap_or_else(|| {
                            serde_json::to_string(cc.wire_ops())
                                .map(|s| preview_chars(&s, 220))
                                .unwrap_or_else(|_| "[]".into())
                        });
                    entries.push(format!(
                        "- `{pid}` ({orig}) layer={layer:?} auto_mounted={auto_mounted} ops/recipe={recipe}"
                    ));
                    if entries.len() >= 3 {
                        break;
                    }
                }
                if entries.len() >= 3 {
                    break;
                }
            }
            if entries.is_empty() {
                String::new()
            } else {
                let raw = format!(
                    "\n\n[ACTIVE ORIGIN BYPASSES & CAPABILITY CONTRACTS]\n{}",
                    entries.join("\n")
                );
                if raw.chars().count() > 1_600 {
                    let clipped: String = raw.chars().take(1_597).collect();
                    format!("{clipped}...")
                } else {
                    raw
                }
            }
        };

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
        let mut dynamic_lens = scoped_lens.clone();
        dynamic_lens.product_models.clear();
        dynamic_lens.invariants.clear();
        dynamic_lens.verified_guard_mechanisms.clear();
        dynamic_lens.architecture_contracts.clear();
        dynamic_lens.operator_pinned_recon = None;
        let mut lens_body = serde_json::to_string(&dynamic_lens).unwrap_or_else(|_| "{}".into());
        let mut lineage_body = lineage_capsule
            .as_deref()
            .map(|c| c.trim_end().to_string())
            .unwrap_or_default();
        let mut endpoint_body = endpoint_brief.unwrap_or_default();

        let origin_key = holmes_kernel::extract_target_web_origins(lens_target)
            .into_iter()
            .next()
            .unwrap_or_else(|| lens_target.trim().to_string());
        let domain_cell_key = params
            .intent
            .domain_cell
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("*")
            .to_string();
        let protocol_extractor_hash = {
            let ext_opt = state_r.origin_protocol_extractors.get(&origin_key);
            let ext_bytes = serde_json::to_vec(&ext_opt).unwrap_or_default();
            blake3::hash(&ext_bytes).to_hex()[..16].to_string()
        };
        let policy_taint_context_hash = {
            let raw = format!(
                "sandbox={:?}|exec_gate={exec_gate_active}|intel={intel_available}|batch={}|false_gate={}|ep={}|lin={}",
                state_r.policy.sandbox,
                params.ablation.http_batch,
                params.ablation.falsification_gate,
                params.ablation.endpoint_ledger,
                params.ablation.lineage_capsule
            );
            blake3::hash(raw.as_bytes()).to_hex()[..16].to_string()
        };
        let model_route = model_route_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default_worker_route")
            .to_string();
        let tool_schema_hash = tool_schema_hash_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                let avail_bytes =
                    serde_json::to_vec(&scoped_lens.available_tools).unwrap_or_default();
                blake3::hash(&avail_bytes).to_hex()[..16].to_string()
            });

        let build_stable_prefix_block = |ws_s: &str| -> String {
            let stable_contracts_json = serde_json::json!({
                "case_id": &scoped_lens.case_id,
                "objective": &scoped_lens.objective,
                "origin": &origin_key,
                "domain_cell": &domain_cell_key,
                "architecture_contracts": &scoped_lens.architecture_contracts,
                "product_models": &scoped_lens.product_models,
                "invariants": &scoped_lens.invariants,
                "verified_guard_mechanisms": &scoped_lens.verified_guard_mechanisms,
                "operator_pinned_recon": &scoped_lens.operator_pinned_recon,
            });
            let mut blk = format!(
                "[STABLE ORIGIN/DOMAIN PREFIX]\n{}",
                serde_json::to_string(&stable_contracts_json).unwrap_or_else(|_| "{}".into())
            );
            if let Some(ref ep) = estate_prior {
                blk.push_str("\n\n");
                blk.push_str(ep);
            }
            if !whitebox_profile_block.is_empty() {
                blk.push_str("\n\n[WHITEBOX REPOSITORY PROFILE]\n");
                blk.push_str(&whitebox_profile_block);
            }
            if !ws_s.is_empty() {
                blk.push_str("\n\nShared Workspace State:\n");
                blk.push_str(ws_s);
            }
            blk
        };

        let build_dynamic_delta_block = |lens_s: &str,
                                         lineage_s: &str,
                                         playbook_s: &str,
                                         endpoint_s: &str|
         -> String {
            let mut out = String::from("[VOLATILE ATTEMPT DELTA]\n");
            out.push_str(&header_block);
            out.push_str("\n\n[INLINE STARTUP CAPSULE]\n");
            out.push_str(&startup_capsule);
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
            if !objective_delta_block.is_empty() {
                out.push_str("\n\n[5-D OBJECTIVE COVERAGE DELTA]\n");
                out.push_str(&objective_delta_block);
            }
            if !whitebox_coverage_block.is_empty() {
                out.push_str("\n\n[WHITEBOX COVERAGE DELTA]\n");
                out.push_str(&whitebox_coverage_block);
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
            out.push_str(&steering_deferrals_block);
            out.push_str(&active_capabilities_block);
            let op_inbox = crate::context::digest::build_operator_action_inbox_digest(state_r);
            if !op_inbox.is_empty() {
                out.push_str("\n\n");
                out.push_str(&op_inbox);
            }
            out
        };

        let assemble_user = |lens_s: &str,
                             lineage_s: &str,
                             playbook_s: &str,
                             ws_s: &str,
                             endpoint_s: &str|
         -> String {
            let blk1 = build_stable_prefix_block(ws_s);
            let blk2 = build_dynamic_delta_block(lens_s, lineage_s, playbook_s, endpoint_s);
            format!("{blk1}\n\n{blk2}")
        };

        // Compute `shared_workspace` in `stable_prefix_block` using a fixed deterministic budget
        // (`MAX_SHARED_RECON_CHARS.min(4_800)`) BEFORE clipping volatile delta fields (`Review §4.7`),
        // so minor `lineage_body` / `endpoint_body` differences across sibling Attempts on
        // `(origin, domain_cell)` never mutate `stable_prefix_block` or invalidate
        // `canonical_prefix_content_hash`!
        let recon_budget = MAX_SHARED_RECON_CHARS.min(4_800);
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

        // Enforce `MAX_WORKER_INITIAL_USER_CHARS` by clipping volatile delta sections FIRST
        // (`playbook_and_handoff` -> `endpoint_body` -> `lens_body` -> `lineage_body`), while keeping
        // P0/P1 markers (`Worker Slot:`, `Execute intent`, `Focused ScopedContextLens:`,
        // `[STICKY BRANCH HOT CONTEXT`, `ESTATE_PRIOR_BANNER`, `[ACTIVE FINDINGS ON TARGET ORIGIN`) intact.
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
        // Lineage capsule (`R2.9`) is clipped after generic playbooks, endpoint brief, and ScopedContextLens JSON.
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
        // Last resort only: clip `shared_workspace` in `stable_prefix_block` ONLY if volatile
        // clipping alone still exceeds `MAX_WORKER_INITIAL_USER_CHARS`.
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
        }

        let candidate_stable_prefix = build_stable_prefix_block(&shared_workspace);
        let canonical_prefix_content_hash = {
            let mut hasher = blake3::Hasher::new();
            hasher.update(system.as_bytes());
            hasher.update(b"\0");
            hasher.update(candidate_stable_prefix.as_bytes());
            hasher.finalize().to_hex()[..24].to_string()
        };
        let prefix_cache_key = PrefixCacheAddress {
            origin: origin_key,
            domain_cell: domain_cell_key,
            canonical_prefix_content_hash,
            model_route,
            tool_schema_hash,
            protocol_extractor_hash,
            policy_taint_context_hash,
        };
        let (stable_prefix_block, prefix_cache_hit) = {
            let mut guard = CONTENT_ADDRESSED_PREFIX_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&prefix_cache_key).cloned() {
                (cached, true)
            } else {
                if guard.len() >= MAX_CONTENT_ADDRESSED_PREFIX_CACHE_ENTRIES
                    && let Some(first_k) = guard.keys().next().cloned()
                {
                    guard.remove(&first_k);
                }
                guard.insert(prefix_cache_key.clone(), candidate_stable_prefix.clone());
                (candidate_stable_prefix, false)
            }
        };
        let dynamic_delta_block = build_dynamic_delta_block(
            &lens_body,
            &lineage_body,
            &playbook_and_handoff,
            &endpoint_body,
        );
        user_content = format!("{stable_prefix_block}\n\n{dynamic_delta_block}");

        let initial_messages = vec![LlmMessage::User {
            content: user_content,
        }];

        CompiledWorkerContext {
            system,
            initial_messages,
            lens_json,
            mounted_playbooks,
            prefix_cache_key,
            prefix_cache_hit,
            stable_prefix_block,
            dynamic_delta_block,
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
        let mut compact_digest = build_strategist_compact_digest(
            state_r,
            ablation.endpoint_ledger,
            ablation.stall_guard,
        );
        if let Ok(vault_entries) = broker.ensure_vault_synced()
            && !vault_entries.is_empty()
            && let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&compact_digest)
            && let Some(obj) = parsed.as_object_mut()
        {
            let projected_roles =
                crate::context::digest::build_active_vault_roles_summary(&vault_entries);
            if !projected_roles.is_empty() {
                obj.insert(
                    "active_vault_roles".into(),
                    serde_json::Value::Array(projected_roles),
                );
                if let Ok(re_ser) = serde_json::to_string_pretty(&parsed) {
                    compact_digest = re_ser;
                }
            }
        }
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
        let mut system = build_strategist_system_prompt(ablation, appendix);
        let mut risk_section = if risk_briefing.is_empty() {
            String::new()
        } else {
            format!("\n\n{risk_briefing}")
        };
        if state_r.is_pure_whitebox() {
            system.push_str("\n\n");
            system.push_str(crate::prompts::STRATEGIST_WHITEBOX_ADDENDUM);
        } else if state_r.has_repo_target() {
            system.push_str("\n\n");
            system.push_str(crate::prompts::STRATEGIST_GREYBOX_ADDENDUM);
        }
        if state_r.has_repo_target() {
            let cov = broker.compute_whitebox_coverage(state_r);
            let delta = cov.render_compact_delta(None, 1_500);
            if !delta.is_empty() {
                risk_section.push_str("\n\n");
                risk_section.push_str(&delta);
            }
            let rt_line = broker.render_host_runtimes_summary();
            if !rt_line.is_empty() {
                risk_section.push_str("\n\n");
                risk_section.push_str(&rt_line);
            }
        }
        let estate_section =
            compile_estate_neighborhood_prior(state_r, broker, &state_r.focus_targets, 3_200)
                .map(|brief| format!("\n\n--- Cross-Case Estate Graph Prior ---\n{brief}"))
                .unwrap_or_default();
        let backward_subgoals =
            state_r.project_backward_missing_subgoals(holmes_kernel::unix_millis(), 3);
        let backward_section = if backward_subgoals.is_empty() {
            String::new()
        } else {
            let lines: Vec<String> = backward_subgoals
                .iter()
                .enumerate()
                .map(|(idx, sg)| format!("{}. {}", idx + 1, sg.formatted_hint))
                .collect();
            format!(
                "\n\n[BACKWARD SEARCH MISSING SUBGOALS]\n{}",
                lines.join("\n")
            )
        };
        let cap = crate::graph::triggers::compute_planner_capacity_snapshot(state_r);
        let zero_slot_banner = if cap.remaining_new_intent_slots == 0 {
            format!(
                "[0-SLOT BACKLOG DRAIN MODE: claimable queue is at capacity (`open_ready={}`); `upsert_intent` is unmounted — ONLY reprioritize, merge, or prune existing intents via `govern_existing_intent`]\n\n",
                cap.open_ready_count
            )
        } else {
            String::new()
        };
        let op_inbox_digest = crate::context::digest::build_operator_action_inbox_digest(state_r);
        let op_inbox_section = if op_inbox_digest.is_empty() {
            String::new()
        } else {
            format!("\n\n{op_inbox_digest}")
        };
        let initial_messages = vec![LlmMessage::User {
            content: format!(
                "{zero_slot_banner}--- RECON_STATE.md ---\n{lean_recon}\n\n--- Live War-Board ---\n{war_board}\n\n--- Compact Case Digest ---\n{compact_digest}{risk_section}{backward_section}{estate_section}{op_inbox_section}"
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
            let tier = obj
                .get("role_tier")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            let status = obj
                .get("status")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("active");
            let origins: Vec<String> = obj
                .get("allowed_origins")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .take(4)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let origins_str = if origins.is_empty() {
                "*".to_string()
            } else {
                origins.join(",")
            };
            let notes_part = obj
                .get("notes")
                .and_then(serde_json::Value::as_str)
                .map(|n| n.split_whitespace().collect::<Vec<_>>().join(" "))
                .filter(|n| !n.is_empty())
                .map(|n| {
                    let clipped: String = n.chars().take(140).collect();
                    format!(", notes=\"{clipped}\"")
                })
                .unwrap_or_default();
            let env_prov = holmes_runtime::format_vault_envelope_provenance(obj);
            items.push(format!(
                "{role}(tier={tier}, status={status}, headers=[{}], origins=[{origins_str}], fp={fp}, {env_prov}{notes_part})",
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
        let is_uncovered = matches!(
            rec.depth,
            PenetrationDepth::Unprobed
                | PenetrationDepth::OuterGated
                | PenetrationDepth::SchemaRejected
        ) || !remaining.is_empty();
        if !is_uncovered {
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
    for (_, row) in delta_rows.into_iter().take(8) {
        lines.push(row);
    }
    lines.join("\n")
}

fn format_required_axis_short(axis: &RequiredAxis) -> String {
    format!("{axis:?}")
}
