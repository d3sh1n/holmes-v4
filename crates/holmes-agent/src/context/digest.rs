//! Compact Case / Origin digests, Worker playbook mounting, sticky-branch affinity
//! helpers, and Strategist cognitive signatures (`#101`).

use std::collections::BTreeSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use holmes_kernel::{
    CaseState, ChatRole, CognitionNote, CrystallizedTool, DeadEnd, DiscoveredAsset,
    EndpointCoverageNode, EndpointRoleOutcome, EvolutionSnapshot, Finding, FindingGranularity,
    FindingStatus, Hypothesis, HypothesisStatus, Intent, IntentStatus, Primitive, TargetSpec,
};
use serde_json::json;

use crate::engine::AblationSwitches;
use crate::trace::preview_chars;

/// Bounded per-worker hot-branch state (`P4-STICKY-WORKER`) so a Worker that unlocks a
/// `Primitive`, spawns a continuation, or advances a multi-step chain (`G3` bundle crypto ->
/// login -> API, `G2 -> G7` config leak -> SSRF) preferentially claims the downstream intent
/// with warm context and warm browser session slots.
#[derive(Clone, Debug)]
pub struct StickyBranchState {
    pub intent_id: String,
    pub intent_title: String,
    pub target: Option<String>,
    pub primitive_ids: BTreeSet<String>,
    pub takeaway: String,
    pub recent_calls: Vec<String>,
}

pub fn is_sticky_continuation(prev: &StickyBranchState, cand: &Intent) -> bool {
    cand.id == prev.intent_id
        || cand.parent_intent_id.as_deref() == Some(prev.intent_id.as_str())
        || cand.depends_on_intent_ids.contains(&prev.intent_id)
        || (!prev.primitive_ids.is_empty()
            && cand
                .source_primitive_ids
                .iter()
                .any(|p| prev.primitive_ids.contains(p)))
}

pub fn strategist_cognitive_signature(state: &CaseState) -> u64 {
    let mut h = DefaultHasher::new();
    for (id, intent) in &state.intents {
        id.hash(&mut h);
        // Ignore noisy Claimed <-> Open lease transitions when status hasn't produced an outcome;
        // collapse Open and Claimed into the same pre-outcome bucket so merely claiming a seed intent
        // doesn't wake Strategist before any discovery occurs.
        let status_bucket: u8 = match intent.status {
            IntentStatus::Open | IntentStatus::Claimed => 0,
            IntentStatus::Parked | IntentStatus::HoldDeferred => 1,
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
        std::mem::discriminant(&finding.granularity).hash(&mut h);
        finding.root_cause_key.hash(&mut h);
        finding.instances.len().hash(&mut h);
    }
    for (id, asset) in &state.discovered_assets {
        id.hash(&mut h);
        std::mem::discriminant(&asset.status).hash(&mut h);
    }
    for k in state.dead_ends.keys() {
        k.hash(&mut h);
    }
    for (id, note) in &state.notes {
        if holmes_kernel::is_adhoc_takeaway_note_id(id) {
            continue;
        }
        id.hash(&mut h);
        std::mem::discriminant(&note.kind).hash(&mut h);
        note.target.hash(&mut h);
        note.content.hash(&mut h);
    }
    for (id, goal) in &state.goals {
        id.hash(&mut h);
        std::mem::discriminant(&goal.status).hash(&mut h);
        goal.title.hash(&mut h);
    }
    for (id, opact) in &state.operator_actions {
        id.hash(&mut h);
        std::mem::discriminant(&opact.status).hash(&mut h);
        opact.updated_at_revision.hash(&mut h);
    }
    let op_chat_count = state
        .chat_messages
        .iter()
        .filter(|m| m.role == ChatRole::Operator)
        .count();
    op_chat_count.hash(&mut h);
    for (id, pm) in &state.product_models {
        id.hash(&mut h);
        if let Some(cur) = pm.current() {
            cur.version.hash(&mut h);
            cur.entries.len().hash(&mut h);
        } else {
            pm.current_version.hash(&mut h);
        }
    }
    for (id, inv) in &state.invariants {
        id.hash(&mut h);
        if let Some(cur) = inv.current() {
            cur.version.hash(&mut h);
            cur.statement.hash(&mut h);
        } else {
            inv.current_version.hash(&mut h);
        }
    }
    for (id, hyp) in &state.hypotheses {
        id.hash(&mut h);
        std::mem::discriminant(&hyp.status).hash(&mut h);
        hyp.supporting_artifacts.len().hash(&mut h);
        hyp.contrary_artifacts.len().hash(&mut h);
        hyp.mechanism.hash(&mut h);
    }
    for (key, rc) in &state.risk_coverage {
        key.hash(&mut h);
        std::mem::discriminant(&rc.outcome).hash(&mut h);
        rc.artifact_hashes.len().hash(&mut h);
    }
    state.stale_references().len().hash(&mut h);
    state.deferred_directions.len().hash(&mut h);
    h.finish()
}

/// Compact per-Origin active findings index injected into each Worker's initial User message
/// (`#84` Step 1): keeps the static Worker System Prompt 100% cache-stable, emits empty string
/// when no active findings exist on the target Origin (byte-identical baseline), and caps at
/// 16 lines (`id | status | granularity | root_cause_key | title`).
pub fn build_worker_origin_findings_index(state: &CaseState, intent: &Intent) -> String {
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
    let target_repos = crate::graph::nodes::worker::extract_intent_target_repos(state, intent);
    let primary_intent_repo: Option<String> = intent
        .target
        .as_deref()
        .map(str::trim)
        .and_then(|t| t.strip_prefix("repo:").or_else(|| t.strip_prefix("REPO:")))
        .and_then(|rest| {
            rest.split(|c: char| c == '/' || c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';'))
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });
    if target_origins.is_empty() && target_repos.is_empty() {
        return String::new();
    }

    let mut matching: Vec<(&Finding, bool)> = state
        .findings
        .values()
        .filter_map(|f| {
            if f.status == FindingStatus::Rejected {
                return None;
            }
            let matches_origin = !target_origins.is_empty()
                && holmes_kernel::extract_finding_origins(f)
                    .iter()
                    .any(|o| target_origins.contains(o));
            let repo_opt = holmes_kernel::extract_single_finding_repo_id(f);
            let matches_repo = !target_repos.is_empty()
                && repo_opt
                    .as_deref()
                    .is_some_and(|r| target_repos.contains(r));
            if !matches_origin && !matches_repo {
                return None;
            }
            let is_primary_repo = primary_intent_repo
                .as_deref()
                .is_some_and(|pr| repo_opt.as_deref() == Some(pr));
            Some((f, matches_origin || is_primary_repo))
        })
        .collect();
    if matching.is_empty() {
        return String::new();
    }
    matching.sort_by(|(a, a_prim), (b, b_prim)| {
        b_prim
            .cmp(a_prim)
            .then_with(|| b.proposed_at_revision.cmp(&a.proposed_at_revision))
            .then_with(|| a.id.cmp(&b.id))
    });
    let is_whitebox_view = target_origins.is_empty() && !target_repos.is_empty();
    let lines: Vec<String> = matching
        .into_iter()
        .take(20)
        .map(|(f, _)| {
            let status_s = match f.status {
                FindingStatus::Signed => "signed",
                FindingStatus::Verified => "verified",
                FindingStatus::Candidate => "candidate",
                FindingStatus::Rejected => "rejected",
            };
            let extra = if f.instances.is_empty() && f.primitive_ids.is_empty() {
                String::new()
            } else {
                let mut tags = Vec::new();
                if !f.primitive_ids.is_empty() {
                    let ps: Vec<&str> =
                        f.primitive_ids.iter().take(3).map(String::as_str).collect();
                    tags.push(format!("prims=[{}]", ps.join(",")));
                }
                if !f.instances.is_empty() {
                    tags.push(format!("+{} instances", f.instances.len()));
                }
                format!(" ({})", tags.join(", "))
            };
            if let Some((repo_id, rel_path, range)) = holmes_kernel::extract_finding_code_location(f)
            {
                let loc = match range {
                    Some((s, e)) => format!("repo:{repo_id}/{rel_path}:{s}-{e}"),
                    None => format!("repo:{repo_id}/{rel_path}"),
                };
                let rck = f.root_cause_key.as_deref().unwrap_or("-");
                format!(
                    "- `{}` | {} | {:?} | {} | {} | {}{}",
                    f.id,
                    status_s,
                    f.class,
                    loc,
                    rck,
                    preview_chars(&f.title, 90),
                    extra
                )
            } else {
                let gran_s = match f.granularity {
                    FindingGranularity::OriginConfig => "origin_config",
                    FindingGranularity::NamespacePolicy => "namespace_policy",
                    FindingGranularity::SharedAsset => "shared_asset",
                    FindingGranularity::EndpointLogic => "endpoint_logic",
                };
                let rck = f.root_cause_key.as_deref().unwrap_or("-");
                format!(
                    "- `{}` | {} | {:?} | {} | {} | {}{}",
                    f.id,
                    status_s,
                    f.class,
                    gran_s,
                    rck,
                    preview_chars(&f.title, 90),
                    extra
                )
            }
        })
        .collect();
    if is_whitebox_view {
        format!(
            "\n\n[ACTIVE FINDINGS ON TARGET & SIBLING REPOS — DO NOT re-file already-covered source files/root causes; pass `append_to_finding_id` only to attach a new copied-file sibling repo instance, or skip]\n{}",
            lines.join("\n")
        )
    } else {
        format!(
            "\n\n[ACTIVE FINDINGS ON TARGET ORIGIN — Single-Fix consolidation: pass matching granularity + root_cause_key to append new route instances to an existing root cause]\n{}",
            lines.join("\n")
        )
    }
}

/// Compact Turn-0 projection of active Operator steering directives and Lead/Strategist/Operator
/// direction deferrals/deprioritizations so newly spawned Workers never re-explore stopped tracks.
pub fn build_worker_steering_and_deferrals_block(state: &CaseState) -> String {
    let mut steering_lines: Vec<String> = state
        .chat_messages
        .iter()
        .filter(|m| {
            m.role == holmes_kernel::ChatRole::Operator
                && m.steering
                && !m.content.trim().is_empty()
        })
        .rev()
        .take(5)
        .map(|m| format!("- Operator: {}", preview_chars(m.content.trim(), 220)))
        .collect();
    steering_lines.reverse();

    let mut active_defs: Vec<&holmes_kernel::DeferredDirection> = state
        .deferred_directions
        .values()
        .filter(|d| {
            !d.resolved
                && !d.id.starts_with("def-stalled-")
                && !d.id.starts_with("def-opaque-")
                && matches!(
                    d.actor,
                    holmes_kernel::ActorRole::Operator
                        | holmes_kernel::ActorRole::Lead
                        | holmes_kernel::ActorRole::Strategist
                )
        })
        .collect();
    active_defs.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms).then_with(|| a.id.cmp(&b.id)));
    let deferral_lines: Vec<String> = active_defs
        .into_iter()
        .take(5)
        .map(|d| {
            format!(
                "- `{}` — {}",
                preview_chars(d.workstream.trim(), 96),
                preview_chars(d.reason.trim(), 160)
            )
        })
        .collect();

    if steering_lines.is_empty() && deferral_lines.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "\n\n[ACTIVE OPERATOR STEERING & DEPRIORITIZED DIRECTIONS — OBEY STRICTLY; DO NOT RE-FILE OR DEEP-DIVE STOPPED TRACKS]",
    );
    for l in steering_lines {
        out.push('\n');
        out.push_str(&l);
    }
    for l in deferral_lines {
        out.push('\n');
        out.push_str(&l);
    }
    out
}

pub fn build_worker_switch_tools_note(switches: AblationSwitches) -> String {
    let mut parts = Vec::new();
    if switches.traffic_search {
        parts.push(
            "- `search_traffic`: query captured HTTP/HAR responses locally by path/method/status/header/param/body substring (`artifact:<hash>` refs) before resending network requests.",
        );
    }
    if switches.risk_coverage_ledger {
        parts.push(
            "- `record_anomaly_lead` & flat `complete_intent(disposition, summary)`: physical wire reach, `ParamErrorOracle`, and concrete-object-ID symmetric `AuthzCrossRole` pairs fold automatically from on-wire exchanges (pass `not_applicable_axes=[\"authz_cross_role\"]` for public/single-principal surfaces, and queue Stage-2 escalation leads via `record_anomaly_lead`).",
        );
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("[2D RISK LEDGER & TRAFFIC INDEX]\n{}", parts.join("\n"))
    }
}

/// Build compact zero-secret `active_vault_roles` summary for Strategist `Compact Case Digest` (`v4.2.2` `P1.2`).
pub(crate) fn build_active_vault_roles_summary(
    vault_entries: &[serde_json::Value],
) -> Vec<serde_json::Value> {
    let projected = holmes_runtime::build_redacted_projection_array(vault_entries);
    let Some(arr) = projected.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .take(12)
        .filter_map(|item| {
            let obj = item.as_object()?;
            if obj.get("status").and_then(serde_json::Value::as_str) == Some("expired") {
                return None;
            }
            Some(json!({
                "role": obj.get("role").cloned().unwrap_or_else(|| json!("unknown")),
                "role_tier": obj.get("role_tier").cloned().unwrap_or_else(|| json!("unknown")),
                "auth_kind": obj.get("auth_kind").cloned().unwrap_or_else(|| json!("none")),
                "allowed_origins": obj.get("allowed_origins").cloned().unwrap_or_else(|| json!([])),
                "token_structure": obj.get("token_structure").cloned().unwrap_or_else(|| json!("none")),
                "source_artifact_hash": obj.get("source_artifact_hash").cloned().unwrap_or(serde_json::Value::Null),
                "self_issuable": obj.get("self_issuable").cloned().unwrap_or(serde_json::Value::Null),
                "verified": obj.get("verified").cloned().unwrap_or(serde_json::Value::Bool(false)),
            }))
        })
        .collect()
}

pub fn build_worker_origin_baseline_artifacts_block(state: &CaseState, intent: &Intent) -> String {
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
            if method == EndpointCoverageNode::DISCOVERED_METHOD {
                continue;
            }
            let mut best: Option<&EndpointRoleOutcome> = None;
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
                    "- [OriginFaultSignature] {} status={} len={}B{} — uniform error shell baseline",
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
        "[MEASURED ORIGIN BASELINE ARTIFACTS — inspect locally via fs_read(path=\"artifact:<12-hex>\", start_line=1, end_line=200)]",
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

pub fn build_worker_tactical_playbook_and_context(state: &CaseState, intent: &Intent) -> String {
    let default_evo = EvolutionSnapshot::default_seeded();
    build_worker_tactical_playbook_and_context_with_evolution(
        state,
        intent,
        &default_evo,
        holmes_kernel::DEFAULT_MAX_MOUNTED_PLAYBOOKS,
    )
}

pub fn build_worker_tactical_playbook_and_context_with_evolution(
    state: &CaseState,
    intent: &Intent,
    evo: &EvolutionSnapshot,
    max_mounted_playbooks: usize,
) -> String {
    build_worker_tactical_playbook_and_context_with_evolution_meta(
        state,
        intent,
        evo,
        max_mounted_playbooks,
    )
    .0
}

pub fn build_worker_tactical_playbook_and_context_with_evolution_meta(
    state: &CaseState,
    intent: &Intent,
    evo: &EvolutionSnapshot,
    max_mounted_playbooks: usize,
) -> (String, Vec<(String, String)>) {
    let mut blocks = Vec::new();
    let (op_directives, op_bans) = crate::tools::extract_operator_directives_and_bans(state);
    if !op_directives.is_empty() || !op_bans.is_empty() {
        let ban_labels: Vec<&str> = op_bans.iter().map(|(l, _)| *l).collect();
        blocks.push(format!(
            "[PINNED OPERATOR DIRECTIVES & BANS]\n- Active Operator Directives: {:?}\n- Excluded Scopes: {:?}",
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
            "[REGISTERED CRYSTALLIZED TOOLS — reusable in workspace/tools/]\n{}",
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

    let mut mounted_meta = Vec::new();
    let attempt_seq = state
        .attempts_by_intent
        .get(&intent.id)
        .map_or(1, |v| v.len() + 1);
    let seed_id = format!("{}:{attempt_seq}", intent.id);
    let bandit_sel = holmes_kernel::select_playbooks_for_attempt_with_bandit(
        &evo.playbooks,
        &hay,
        max_mounted_playbooks,
        evo.bandit_snapshot.as_ref(),
        &state.case_id,
        &seed_id,
    );
    for (card_id, card_digest, card_content) in bandit_sel.mounted {
        mounted_meta.push((card_id, card_digest));
        blocks.push(card_content);
    }

    let baseline_artifacts = build_worker_origin_baseline_artifacts_block(state, intent);
    if !baseline_artifacts.is_empty() {
        blocks.push(baseline_artifacts);
    }
    (blocks.join("\n\n"), mounted_meta)
}

pub fn build_strategist_compact_digest(
    state: &CaseState,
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
    let mut active_prims: Vec<&Primitive> = state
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
    let mut sorted_tools: Vec<&CrystallizedTool> = state.crystallized_tools.values().collect();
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
    let mut sorted_dead_ends: Vec<&DeadEnd> = state.dead_ends.values().collect();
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
    let mut sorted_assets: Vec<&DiscoveredAsset> = state.discovered_assets.values().collect();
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
    let mut active_findings: Vec<&Finding> = state
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .collect();
    active_findings.sort_by(|a, b| {
        b.proposed_at_revision
            .cmp(&a.proposed_at_revision)
            .then_with(|| a.id.cmp(&b.id))
    });
    let findings_digest: Vec<serde_json::Value> = active_findings
        .into_iter()
        .take(20)
        .map(|f| {
            json!({
                "id": f.id,
                "status": f.status,
                "severity": f.severity_candidate,
                "class": f.class,
                "granularity": f.granularity,
                "target": preview_chars(&f.target, 96),
                "root_cause_key": f.root_cause_key,
                "primitive_ids": f.primitive_ids,
                "instances_count": f.instances.len(),
                "title": preview_chars(&f.title, 96),
            })
        })
        .collect();
    let mut digest = json!({
        "operator_directives": operator_directives,
        "operator_bans": operator_bans,
        "goals": goals,
        "findings": findings_digest,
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
            "open_hypotheses": state.hypotheses.values().filter(|h| matches!(h.status, HypothesisStatus::Open | HypothesisStatus::Active)).count(),
            "auth_roles_count": auth_roles_count,
        });

        let mut active_hyps: Vec<&Hypothesis> = state
            .hypotheses
            .values()
            .filter(|h| h.status != HypothesisStatus::DeadEnd)
            .collect();
        let hyp_status_rank = |s: HypothesisStatus| -> u8 {
            match s {
                HypothesisStatus::Supported => 0,
                HypothesisStatus::Active => 1,
                HypothesisStatus::Open => 2,
                HypothesisStatus::Inconclusive => 3,
                HypothesisStatus::Parked => 4,
                HypothesisStatus::Refuted => 5,
                HypothesisStatus::DeadEnd => 6,
            }
        };
        active_hyps.sort_by(|a, b| {
            hyp_status_rank(a.status)
                .cmp(&hyp_status_rank(b.status))
                .then_with(|| a.id.cmp(&b.id))
        });
        let active_hypotheses: Vec<serde_json::Value> = active_hyps
            .into_iter()
            .take(12)
            .map(|h| {
                json!({
                    "id": h.id,
                    "target": h.target,
                    "status": h.status,
                    "title": preview_chars(&h.title, 96),
                    "mechanism": preview_chars(&h.mechanism, 160),
                    "supporting": h.supporting_artifacts.len(),
                    "contrary": h.contrary_artifacts.len(),
                })
            })
            .collect();
        if !active_hypotheses.is_empty() {
            digest["active_hypotheses"] = json!(active_hypotheses);
        }

        let mut sorted_notes: Vec<&CognitionNote> = state
            .notes
            .values()
            .filter(|n| !holmes_kernel::is_a7_structured_recon_note_id(&n.id))
            .collect();
        sorted_notes.sort_by(|a, b| {
            b.recorded_at_revision
                .cmp(&a.recorded_at_revision)
                .then_with(|| a.id.cmp(&b.id))
        });
        let recent_cognition_notes: Vec<serde_json::Value> = sorted_notes
            .into_iter()
            .take(10)
            .map(|n| {
                json!({
                    "id": n.id,
                    "kind": n.kind,
                    "target": n.target,
                    "content": preview_chars(&n.content, 160),
                })
            })
            .collect();
        if !recent_cognition_notes.is_empty() {
            digest["recent_cognition_notes"] = json!(recent_cognition_notes);
        }

        let mut settled_surface_idx = build_strategist_settled_surface_index(state);
        // Large-case context diet (`v4.6.9`): when historical settled intents exceed 60, keep
        // the digest concise (top 16 surface groups) plus an origin-level rollup to prevent 135s
        // Strategist timeouts on massive 60k-event Cases.
        let total_settled_intents = state
            .intents
            .values()
            .filter(|i| {
                matches!(
                    i.status,
                    IntentStatus::Completed
                        | IntentStatus::Exhausted
                        | IntentStatus::Merged
                        | IntentStatus::Pruned
                )
            })
            .count();
        if total_settled_intents > 60 {
            settled_surface_idx.truncate(16);
            let mut by_orig: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for it in state.intents.values() {
                if matches!(
                    it.status,
                    IntentStatus::Completed
                        | IntentStatus::Exhausted
                        | IntentStatus::Merged
                        | IntentStatus::Pruned
                ) {
                    let orig = it
                        .target
                        .as_deref()
                        .and_then(|t| {
                            holmes_kernel::normalize_web_origin_url(t).or_else(|| {
                                holmes_kernel::extract_target_web_origins(t)
                                    .into_iter()
                                    .next()
                            })
                        })
                        .unwrap_or_else(|| "other".to_string());
                    *by_orig.entry(orig).or_insert(0) += 1;
                }
            }
            digest["settled_intents_by_origin"] = json!(by_orig);
        }
        if !settled_surface_idx.is_empty() {
            digest["settled_surface_index"] = json!(settled_surface_idx);
        }

        let invariants: Vec<serde_json::Value> = state
            .invariants
            .values()
            .filter_map(|v| v.current())
            .take(8)
            .map(|inv| {
                json!({
                    "id": inv.id,
                    "target": inv.target,
                    "statement": preview_chars(&inv.statement, 140),
                })
            })
            .collect();
        if !invariants.is_empty() {
            digest["invariants"] = json!(invariants);
        }
    }
    // Ablation baseline: the key is absent when the switch is off.
    if stall_guard {
        digest["stall_guard"] =
            json!({ "tripped": state.intents.values().any(crate::stall_guard::is_guard_parked) });
    }
    digest.to_string()
}

pub fn build_strategist_risk_briefing(state: &CaseState) -> String {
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
    let open_deferrals: Vec<&holmes_kernel::DeferredDirection> = state
        .deferred_directions
        .values()
        .filter(|d| !d.resolved)
        .collect();
    let saturated_origins = detect_diminishing_returns_origins(state);
    if state.risk_coverage.is_empty()
        && follow_ups.is_empty()
        && unexamined.is_empty()
        && open_deferrals.is_empty()
        && saturated_origins.is_empty()
    {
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
    if !open_deferrals.is_empty() {
        lines.push("Unresolved Deferred Directions:".into());
        for def in open_deferrals.iter().take(6) {
            lines.push(format!(
                "- `{}` on `{}`: {}",
                def.id,
                preview_chars(&def.affected_scope, 64),
                preview_chars(&def.reason, 88)
            ));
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
    if !saturated_origins.is_empty() {
        lines.push(
            "[DIMINISHING-RETURNS ORIGIN SATURATION] Stop grinding repetitive Low/Info error-page or redirect probes on these saturated origins; escalate MFA/second-account blockers via `upsert_operator_action` and pivot Worker slots to unsampled in-scope origins:".into(),
        );
        for (orig, settled_cnt, low_cnt, inst_cnt) in saturated_origins.iter().take(6) {
            lines.push(format!(
                "- `{orig}` (settled_intents={settled_cnt}, low_or_info_findings={low_cnt}, instances={inst_cnt}, high_or_critical=0, never_requested=0)"
            ));
        }
    }
    let mut out = String::new();
    for line in lines {
        let sep = if out.is_empty() { "" } else { "\n" };
        if out.len() + sep.len() + line.len() > 1_900 {
            break;
        }
        out.push_str(sep);
        out.push_str(&line);
    }
    out
}

/// Detect concrete Web Origins exhibiting severe diminishing returns (`v4.6.9`):
/// `>= 8` settled (`Completed` + `Exhausted`) intents, `0` High/Critical findings,
/// `>= 2` Low/Info findings (or `>= 5` total instances), and `0` `never_requested` endpoints.
pub(crate) fn detect_diminishing_returns_origins(
    state: &CaseState,
) -> Vec<(String, usize, usize, usize)> {
    let mut settled_by_orig: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for it in state.intents.values() {
        if !matches!(it.status, IntentStatus::Completed | IntentStatus::Exhausted) {
            continue;
        }
        if let Some(orig) = it.target.as_deref().and_then(|t| {
            holmes_kernel::normalize_web_origin_url(t)
                .or_else(|| holmes_kernel::extract_target_web_origins(t).into_iter().next())
        }) {
            *settled_by_orig.entry(orig).or_insert(0) += 1;
        }
    }
    let mut out = Vec::new();
    for (orig, settled_cnt) in settled_by_orig {
        if settled_cnt < 8 {
            continue;
        }
        let mut high_crit = 0usize;
        let mut low_info = 0usize;
        let mut inst_total = 0usize;
        for f in state.findings.values() {
            if f.status == FindingStatus::Rejected {
                continue;
            }
            if holmes_kernel::extract_single_finding_origin(f).as_deref() != Some(orig.as_str()) {
                continue;
            }
            inst_total += f.instances.len();
            match f.severity_candidate {
                holmes_kernel::SeverityCandidate::High
                | holmes_kernel::SeverityCandidate::Critical => high_crit += 1,
                holmes_kernel::SeverityCandidate::Low
                | holmes_kernel::SeverityCandidate::Info => low_info += 1,
                holmes_kernel::SeverityCandidate::Medium => {}
            }
        }
        if high_crit > 0 || (low_info < 2 && inst_total < 5) {
            continue;
        }
        let never_req = state
            .endpoints
            .values()
            .filter(|n| {
                n.origins.iter().any(|o| {
                    holmes_kernel::normalize_web_origin_url(o)
                        .unwrap_or_else(|| o.trim_end_matches('/').to_string())
                        .eq_ignore_ascii_case(&orig)
                }) && !n.methods.values().any(|mc| {
                    mc.vectors
                        .values()
                        .any(|v| v.roles.values().any(|obs| obs.on_wire))
                })
            })
            .count();
        if never_req == 0 {
            out.push((orig, settled_cnt, low_info, inst_total));
        }
    }
    out
}

pub fn active_primitive_count(state: &CaseState) -> usize {
    state.primitives.values().filter(|p| !p.invalidated).count()
}

pub fn operator_chat_cursor(state: &CaseState) -> usize {
    state
        .chat_messages
        .iter()
        .filter(|m| m.role == ChatRole::Operator)
        .count()
}

/// Global settled surface summary (`v4.4` `A7` `B5`, `<= 28` groups, `<= 3,200` chars) giving
/// Strategist O(1) visibility into historical tested surfaces even after 500 settled Intents.
pub(crate) fn build_strategist_settled_surface_index(state: &CaseState) -> Vec<serde_json::Value> {
    #[derive(Default)]
    struct SurfaceGroupAcc {
        settled_intents: usize,
        risk_closed: Vec<String>,
        dead_ends: usize,
        takeaway_count: usize,
        latest_rev: u64,
        latest_takeaway: String,
    }

    let mut groups: std::collections::BTreeMap<(String, String), SurfaceGroupAcc> =
        std::collections::BTreeMap::new();
    let default_orig = state
        .targets
        .values()
        .find_map(holmes_kernel::canonical_origin_dedup_key)
        .unwrap_or_else(|| "*".to_string());

    let extract_group_key =
        |raw_target: Option<&str>, domain_cell: Option<&str>| -> (String, String) {
            let orig = raw_target
                .and_then(|t| {
                    holmes_kernel::normalize_web_origin_url(t).or_else(|| {
                        holmes_kernel::extract_target_web_origins(t)
                            .into_iter()
                            .next()
                    })
                })
                .unwrap_or_else(|| default_orig.clone());
            let mod_slug = holmes_kernel::extract_module_slug_hint(domain_cell)
                .or_else(|| holmes_kernel::extract_module_slug_hint(raw_target))
                .unwrap_or_else(|| "root".to_string());
            (orig, mod_slug)
        };

    for intent in state.intents.values() {
        if !matches!(
            intent.status,
            IntentStatus::Completed | IntentStatus::Exhausted
        ) {
            continue;
        }
        let key = extract_group_key(intent.target.as_deref(), intent.domain_cell.as_deref());
        let acc = groups.entry(key).or_default();
        acc.settled_intents += 1;
        if intent.updated_at_revision >= acc.latest_rev {
            acc.latest_rev = intent.updated_at_revision;
            if acc.latest_takeaway.is_empty()
                && let Some(ref sum) = intent.outcome_summary
            {
                acc.latest_takeaway = holmes_kernel::clip_unicode_chars(sum.trim(), 110);
            }
        }
    }

    for note in state.notes.values() {
        if !holmes_kernel::is_settled_takeaway_note_id(&note.id) || note.taint_carrying {
            continue;
        }
        let linked_intent = note
            .id
            .strip_prefix("note-takeaway-")
            .and_then(|iid| state.intents.get(iid));
        let key = match linked_intent {
            Some(it) => extract_group_key(
                it.target.as_deref().or(note.target.as_deref()),
                it.domain_cell.as_deref(),
            ),
            None => extract_group_key(note.target.as_deref(), note.target.as_deref()),
        };
        let acc = groups.entry(key).or_default();
        acc.takeaway_count += 1;
        if note.recorded_at_revision >= acc.latest_rev {
            acc.latest_rev = note.recorded_at_revision;
            acc.latest_takeaway = holmes_kernel::clip_unicode_chars(note.content.trim(), 110);
        }
    }

    for rc in state.risk_coverage.values() {
        let key = extract_group_key(Some(&rc.surface_key), Some(&rc.surface_key));
        let acc = groups.entry(key).or_default();
        let tag = format!("{}:{:?}", rc.risk_area, rc.outcome);
        if acc.risk_closed.len() < 6 && !acc.risk_closed.contains(&tag) {
            acc.risk_closed.push(tag);
        }
        acc.latest_rev = acc.latest_rev.max(rc.updated_at_revision);
    }

    for de in state.dead_ends.values() {
        let key = extract_group_key(Some(&de.target), Some(&de.fingerprint));
        let acc = groups.entry(key).or_default();
        acc.dead_ends += 1;
        acc.latest_rev = acc.latest_rev.max(de.recorded_at_revision);
    }

    let mut ordered: Vec<((String, String), SurfaceGroupAcc)> = groups.into_iter().collect();
    ordered.sort_by(|a, b| {
        b.1.latest_rev
            .cmp(&a.1.latest_rev)
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut out = Vec::new();
    let mut used_chars = 0usize;
    for ((orig, module), acc) in ordered.into_iter().take(28) {
        let entry = json!({
            "origin": orig,
            "surface_group": module,
            "settled_intents": acc.settled_intents,
            "takeaways": acc.takeaway_count,
            "dead_ends": acc.dead_ends,
            "risk_coverage": acc.risk_closed,
            "latest_takeaway": acc.latest_takeaway,
        });
        let entry_chars = entry.to_string().chars().count();
        if !out.is_empty() && used_chars + entry_chars > 3_200 {
            break;
        }
        used_chars += entry_chars;
        out.push(entry);
    }
    out
}

/// Compact Operator Action Inbox digest (`<= 1,200` chars) injected into Block 2 (`dynamic_delta_block`)
/// for Workers and live turns for Lead & Strategist. Returns an empty string when no cards exist so
/// cases without operator actions incur 0-byte prompt overhead.
pub fn build_operator_action_inbox_digest(state: &CaseState) -> String {
    if state.operator_actions.is_empty() {
        return String::new();
    }
    let mut items: Vec<&holmes_kernel::OperatorActionItem> =
        state.operator_actions.values().collect();
    items.sort_by(|a, b| {
        let bucket = |s: holmes_kernel::OperatorActionStatus| match s {
            holmes_kernel::OperatorActionStatus::Open
            | holmes_kernel::OperatorActionStatus::NeedsRetry
            | holmes_kernel::OperatorActionStatus::Expired => 0u8,
            holmes_kernel::OperatorActionStatus::Submitted
            | holmes_kernel::OperatorActionStatus::Verifying => 1u8,
            holmes_kernel::OperatorActionStatus::Verified => 2u8,
            holmes_kernel::OperatorActionStatus::Declined
            | holmes_kernel::OperatorActionStatus::Obsolete => 3u8,
        };
        bucket(a.status)
            .cmp(&bucket(b.status))
            .then_with(|| b.priority.rank().cmp(&a.priority.rank()))
            .then_with(|| b.updated_at_revision.cmp(&a.updated_at_revision))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut lines = vec![format!(
        "[OPERATOR ACTION INBOX] (pending={})",
        state.pending_operator_actions_count()
    )];
    let mut chars_used = lines[0].chars().count();
    for item in items.into_iter().take(10) {
        let prio = match item.priority {
            holmes_kernel::OperatorActionPriority::Critical => "P0",
            holmes_kernel::OperatorActionPriority::High => "P1",
            holmes_kernel::OperatorActionPriority::Medium => "P2",
        };
        let extra = match item.status {
            holmes_kernel::OperatorActionStatus::Declined => format!(
                " — DECLINED (do NOT re-request): {}",
                preview_chars(
                    item.close_or_expiry_reason.as_deref().unwrap_or("operator declined"),
                    80
                )
            ),
            holmes_kernel::OperatorActionStatus::Expired => format!(
                " — EXPIRED (awaiting operator refresh): {}",
                preview_chars(
                    item.close_or_expiry_reason.as_deref().unwrap_or("expired"),
                    80
                )
            ),
            holmes_kernel::OperatorActionStatus::NeedsRetry => format!(
                " — NEEDS_RETRY: {}",
                preview_chars(
                    item.close_or_expiry_reason.as_deref().unwrap_or("verification failed"),
                    80
                )
            ),
            holmes_kernel::OperatorActionStatus::Verified => {
                if let Some(ref sub) = item.submission {
                    if let Some(ref sp) = sub.slim_profile_name {
                        format!(" — VERIFIED (use Vault role `{sp}` or `{}`)", sub.vault_profile_name.as_deref().unwrap_or(sp))
                    } else if let Some(ref vp) = sub.vault_profile_name {
                        format!(" — VERIFIED (Vault role `{vp}` ready)")
                    } else if let Some(ref path) = sub.saved_workspace_path {
                        format!(" — VERIFIED (file `{path}` ready)")
                    } else {
                        " — VERIFIED".to_string()
                    }
                } else {
                    " — VERIFIED".to_string()
                }
            }
            _ => String::new(),
        };
        let line = format!(
            "- [{} {:?} {}] `{}` ({}): {}{}",
            prio,
            item.status,
            item.kind.kind_slug(),
            item.id,
            item.dedup_key,
            preview_chars(&item.title, 72),
            extra
        );
        let len = line.chars().count() + 1;
        if chars_used + len > 1_200 && lines.len() > 1 {
            break;
        }
        chars_used += len;
        lines.push(line);
    }
    lines.join("\n")
}
