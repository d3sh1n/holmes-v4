//! Single-attempt `WorkerNode` (`#101` Slice 3).
//!
//! Executes ONE claimed `Intent` attempt (Active, Settlement, CAS finalize, `LineageCapsule`,
//! and `StickyBranchState` update) and returns `WorkerAttemptOutcome` to `GraphReactor`.
//! Reactive verification of proposed findings is handled declaratively by `GraphReactor` `E3`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, CaseState, Event, FindingGranularity, FindingStatus, Intent, IntentKind,
    IntentStatus, Primitive, TargetSpec,
};
use holmes_runtime::RuntimeBroker;
use tokio::sync::watch;

use super::lead::record_system_reply;
use super::tier0::now_ms;
use crate::context::{
    CompiledWorkerContext, ContextCompiler, StickyBranchState, WorkerCompileParams,
    is_sticky_continuation, load_shared_workspace_snapshot,
};
use crate::engine::{AblationSwitches, MissionConfig};
use crate::loop_engine::{
    AfterBatchAction, AfterToolAction, BeforeTurnContext, BeforeTurnFlow, CompactionSnapshot,
    InFlightGuard, IntentLeaseGuard, LoopPhase, ModelRoute, NoToolCallsDecision, OperationalGate,
    PhaseSpec, PhaseStopReason, PriorityLane, SettlementSpec, TokenEscalationPolicy, TurnHooks,
    TurnRunner, TurnRunnerConfig, TurnToolContext, WORKER_INTENT_LEASE_MS, WorkerCleanupOnAbort,
    effective_stream_idle_timeout, effective_worker_max_wall,
};
use crate::provider::{LlmMessage, LlmResponse, ToolCall, ToolChoicePolicy, ToolDefinition};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use crate::trace::{TraceRecorder, UsageTracker, preview_chars};

pub struct WorkerAttemptOutcome {
    pub worker_id: String,
    pub intent_id: String,
    pub intent_kind: IntentKind,
    pub sticky_branch: Option<StickyBranchState>,
    pub consecutive_errors: u32,
    pub backoff: Option<Duration>,
}

fn is_active_auth_session_primitive(prim: &Primitive) -> bool {
    !prim.invalidated && prim.kind.eq_ignore_ascii_case("auth_session")
}

pub(crate) fn collect_live_capability_broadcast_lines(
    state: &CaseState,
    target_origins: &BTreeSet<String>,
    seen_capability_contracts: &mut BTreeSet<String>,
    now_ts: u64,
) -> Vec<String> {
    if target_origins.is_empty() {
        return Vec::new();
    }
    let mut candidates: Vec<(&str, &holmes_kernel::CapabilityContract)> = Vec::new();
    for orig in target_origins {
        for (pid, cc) in state.active_verified_capabilities_for_origin(orig, None, now_ts, 6) {
            if cc.family != holmes_kernel::CapabilityFamily::AuthSession
                && !candidates.iter().any(|(id, _)| *id == pid)
            {
                candidates.push((pid, cc));
            }
        }
    }
    let mut out = Vec::new();
    for (pid, cc) in candidates {
        if out.len() >= 3 {
            break;
        }
        if seen_capability_contracts.insert(pid.to_string()) {
            let layer = cc.effective_layer();
            let auto_mounted = cc.is_safe_ambient_perimeter();
            let proof_preview: Vec<String> = cc
                .proof_artifacts
                .iter()
                .take(2)
                .map(|h| h.chars().take(12).collect())
                .collect();
            let recipe = cc
                .tactical_recipe
                .as_deref()
                .map(|r| preview_chars(r, 140))
                .unwrap_or_else(|| {
                    serde_json::to_string(cc.wire_ops())
                        .map(|s| preview_chars(&s, 140))
                        .unwrap_or_else(|_| "[]".into())
                });
            out.push(format!(
                "`{pid}` | layer={layer:?} | auto_mounted={auto_mounted} | proof=[{}] | recipe={recipe}",
                proof_preview.join(",")
            ));
        }
    }
    out
}

fn extract_intent_target_origins(state: &CaseState, intent: &Intent) -> BTreeSet<String> {
    let mut target_origins = BTreeSet::new();
    if let Some(ref tgt_key) = intent.target
        && tgt_key.trim() != "*"
    {
        target_origins.extend(holmes_kernel::extract_target_web_origins(tgt_key));
        if let Some(TargetSpec::WebOrigin { origin, .. }) = state.targets.get(tgt_key)
            && let Some(norm) = holmes_kernel::normalize_web_origin_url(origin)
        {
            target_origins.insert(norm);
        }
        if let Some(spec) = state.targets.get(tgt_key)
            && let Some(orig) = holmes_kernel::canonical_origin_dedup_key(spec)
        {
            target_origins.insert(orig);
        }
    }
    target_origins
}

pub(crate) fn extract_intent_target_repos(state: &CaseState, intent: &Intent) -> BTreeSet<String> {
    let mut repos = BTreeSet::new();
    let mut is_repo_intent = state.is_pure_whitebox();
    if let Some(ref tgt_key) = intent.target {
        let trimmed = tgt_key.trim();
        if trimmed == "*" {
            is_repo_intent = true;
        } else if let Some(rest) = trimmed
            .strip_prefix("repo:")
            .or_else(|| trimmed.strip_prefix("REPO:"))
        {
            is_repo_intent = true;
            let repo_id = rest
                .split(|c: char| c == '/' || c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';'))
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(id) = repo_id {
                repos.insert(id.to_string());
            }
        } else if let Some(TargetSpec::RepoPath { id, .. }) = state.targets.get(trimmed) {
            is_repo_intent = true;
            repos.insert(id.clone());
        }
    }
    // In pure white-box / multi-repo audits, watch ALL mounted sibling repos too so copied shared
    // service files filed by a sibling worker broadcast immediately across concurrent workers.
    if is_repo_intent {
        for spec in state.targets.values() {
            if let TargetSpec::RepoPath { id, .. } = spec {
                repos.insert(id.clone());
            }
        }
    }
    repos
}

pub(crate) fn collect_live_worker_steering_and_finding_lines(
    state: &CaseState,
    target_origins: &BTreeSet<String>,
    target_repos: &BTreeSet<String>,
    seen_origin_findings: &mut BTreeSet<String>,
    seen_operator_steering_ids: &mut BTreeSet<String>,
    seen_deferred_direction_keys: &mut BTreeSet<(String, u64)>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut new_finding_items: Vec<String> = Vec::new();
    if !target_origins.is_empty() || !target_repos.is_empty() {
        for (fid, f) in &state.findings {
            if f.status == FindingStatus::Rejected || seen_origin_findings.contains(fid) {
                continue;
            }
            let matches_origin = !target_origins.is_empty()
                && holmes_kernel::extract_finding_origins(f)
                    .iter()
                    .any(|o| target_origins.contains(o));
            let matches_repo = !target_repos.is_empty()
                && holmes_kernel::extract_single_finding_repo_id(f)
                    .as_deref()
                    .is_some_and(|r| target_repos.contains(r));
            if !matches_origin && !matches_repo {
                continue;
            }
            seen_origin_findings.insert(fid.clone());
            if let Some((repo_id, rel_path, range)) = holmes_kernel::extract_finding_code_location(f)
            {
                let loc = match range {
                    Some((s, e)) => format!("repo:{repo_id}/{rel_path}:{s}-{e}"),
                    None => format!("repo:{repo_id}/{rel_path}"),
                };
                new_finding_items.push(format!(
                    "`{}` | {} | {}",
                    f.id,
                    loc,
                    preview_chars(&f.title, 72)
                ));
            } else {
                let gran = finding_granularity_label(f.granularity);
                let rck = f.root_cause_key.as_deref().unwrap_or("-");
                new_finding_items.push(format!(
                    "`{}` | {} | {} | {}",
                    f.id,
                    gran,
                    rck,
                    preview_chars(&f.title, 72)
                ));
            }
        }
    }

    let mut new_steering_items: Vec<String> = Vec::new();
    for msg in &state.chat_messages {
        if msg.role == holmes_kernel::ChatRole::Operator
            && msg.steering
            && !msg.content.trim().is_empty()
            && seen_operator_steering_ids.insert(msg.id.clone())
        {
            new_steering_items.push(preview_chars(msg.content.trim(), 220));
        }
    }

    let mut new_deferral_items: Vec<String> = Vec::new();
    for def in state.deferred_directions.values() {
        if def.resolved
            || def.id.starts_with("def-stalled-")
            || def.id.starts_with("def-opaque-")
            || !matches!(
                def.actor,
                ActorRole::Operator | ActorRole::Lead | ActorRole::Strategist
            )
        {
            continue;
        }
        let key = (def.id.clone(), def.updated_at_ms);
        if seen_deferred_direction_keys.insert(key) {
            new_deferral_items.push(format!(
                "`{}` — {}",
                preview_chars(def.workstream.trim(), 96),
                preview_chars(def.reason.trim(), 160)
            ));
        }
    }

    (new_finding_items, new_steering_items, new_deferral_items)
}

fn finding_granularity_label(granularity: FindingGranularity) -> &'static str {
    match granularity {
        FindingGranularity::OriginConfig => "origin_config",
        FindingGranularity::NamespacePolicy => "namespace_policy",
        FindingGranularity::SharedAsset => "shared_asset",
        FindingGranularity::EndpointLogic => "endpoint_logic",
    }
}

fn extract_json_skeleton_keys(raw_body: &str) -> String {
    let trimmed = raw_body.trim();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(obj) = val.as_object()
    {
        let mut keys: Vec<&str> = obj.keys().take(12).map(String::as_str).collect();
        keys.sort_unstable();
        return format!("json:{}", keys.join(","));
    }
    format!("len_bucket:{}", trimmed.len() / 32)
}

fn is_valid_64_hex_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn build_deep_strike_setup_chain_block(
    state: &CaseState,
    broker: &RuntimeBroker,
    intent: &Intent,
) -> Option<String> {
    if intent.setup_chain.is_empty() {
        return None;
    }
    let mut lines =
        vec!["[CAUSAL SETUP CHAIN — REPLAY PREREQUISITE STEPS BEFORE STRIKE]".to_string()];
    for (idx, step_ref) in intent.setup_chain.iter().take(12).enumerate() {
        let trimmed = step_ref.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(obs) = state.resolve_observation_by_artifact(trimmed) {
            let snippet = broker
                .store()
                .read_artifact(trimmed)
                .ok()
                .map(|bytes| {
                    let text = if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                    {
                        val.pointer("/response/body")
                            .or_else(|| val.pointer("/response/body_preview"))
                            .and_then(serde_json::Value::as_str)
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned())
                    } else {
                        String::from_utf8_lossy(&bytes).into_owned()
                    };
                    let clean = holmes_kernel::strip_ansi_and_control_chars(&text);
                    let redacted = holmes_kernel::redact_with_extra_secrets(&clean, &[]);
                    preview_chars(redacted.trim(), 220)
                })
                .unwrap_or_default();
            let req_keys: Vec<&str> = obs
                .req_body_keys
                .iter()
                .take(8)
                .map(String::as_str)
                .collect();
            lines.push(format!(
                "{}. artifact `{}` — `{} {}{}` (role=`{}`, status={}, req_body_keys=[{}]){}",
                idx + 1,
                trimmed,
                obs.method,
                obs.origin,
                obs.path,
                obs.role,
                obs.status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".into()),
                req_keys.join(","),
                if snippet.is_empty() {
                    String::new()
                } else {
                    format!(" -> resp: {snippet}")
                }
            ));
        } else if is_valid_64_hex_hash(trimmed)
            && let Ok(bytes) = broker.store().read_artifact(trimmed)
        {
            let text = String::from_utf8_lossy(&bytes);
            let clean = holmes_kernel::strip_ansi_and_control_chars(&text);
            let redacted = holmes_kernel::redact_with_extra_secrets(&clean, &[]);
            lines.push(format!(
                "{}. artifact `{}` -> {}",
                idx + 1,
                trimmed,
                preview_chars(redacted.trim(), 220)
            ));
        } else {
            lines.push(format!("{}. {}", idx + 1, trimmed));
        }
    }
    (lines.len() > 1).then(|| lines.join("\n"))
}

async fn run_stage1_module_read_prebatch(
    broker: &RuntimeBroker,
    worker_id: &str,
    intent: &Intent,
    target_origins: &BTreeSet<String>,
) {
    let Ok(state) = broker.store().read_arc() else {
        return;
    };
    if state.endpoints.is_empty() || target_origins.is_empty() {
        return;
    }
    let mut concrete_urls: Vec<String> = Vec::new();
    for node in state.endpoints.values() {
        if concrete_urls.len() >= 4 {
            break;
        }
        if !target_origins.contains(&node.origin)
            || holmes_kernel::is_static_asset_path(&node.path_template)
        {
            continue;
        }
        if !(node.methods.contains_key("GET")
            || node
                .methods
                .contains_key(holmes_kernel::EndpointCoverageNode::DISCOVERED_METHOD))
            || node.method_probed("GET")
        {
            continue;
        }
        let probe_intent = Intent {
            target: Some(format!("{}{}", node.origin, node.path_template)),
            ..Intent::default()
        };
        if crate::graph::triggers::is_session_mutating_intent(&probe_intent) {
            continue;
        }
        let resolved_path = if node.path_template.contains('{') || node.path_template.contains("/:")
        {
            let segs: Vec<&str> = node
                .path_template
                .split('/')
                .filter(|s| !s.is_empty())
                .collect();
            let mut entity_hint: Option<&str> = None;
            for win in segs.windows(2) {
                if win[1].starts_with('{') || win[1].starts_with(':') {
                    entity_hint = Some(win[0]);
                    break;
                }
            }
            let Some(hint) = entity_hint else {
                continue;
            };
            let hint_singular = hint.trim_end_matches('s').to_ascii_lowercase();
            let Some(fx) = state.fixture_bag.verified_fixtures().find(|f| {
                let et = f.entity_type.trim_end_matches('s').to_ascii_lowercase();
                et == hint_singular || f.entity_type.eq_ignore_ascii_case(hint)
            }) else {
                continue;
            };
            let mut replaced = String::new();
            let mut substituted = false;
            for seg in segs {
                replaced.push('/');
                if !substituted && (seg.starts_with('{') || seg.starts_with(':')) {
                    replaced.push_str(&fx.id_value);
                    substituted = true;
                } else {
                    replaced.push_str(seg);
                }
            }
            if replaced.contains('{') || replaced.contains("/:") {
                continue;
            }
            replaced
        } else {
            node.path_template.clone()
        };
        concrete_urls.push(format!("{}{}", node.origin, resolved_path));
    }
    if concrete_urls.is_empty() {
        return;
    }

    let mut role_profiles: Vec<(String, std::collections::BTreeMap<String, String>)> =
        vec![("none".to_string(), std::collections::BTreeMap::new())];
    if let Ok(entries) = broker.ensure_vault_synced() {
        for entry in entries.iter().take(2) {
            let role_opt = entry
                .get("role")
                .or_else(|| entry.get("id"))
                .or_else(|| entry.get("name"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(role) = role_opt {
                let hdrs = holmes_runtime::extract_profile_headers(entry);
                if !hdrs.is_empty() && !role_profiles.iter().any(|(r, _)| r == role) {
                    role_profiles.push((role.to_string(), hdrs));
                }
            }
        }
    }

    let mut batch_items = Vec::new();
    for url in &concrete_urls {
        for (role, hdrs) in &role_profiles {
            if batch_items.len() >= 12 {
                break;
            }
            batch_items.push((
                Some(format!("prebatch:{role}:{url}")),
                holmes_runtime::HttpProbeRequest {
                    method: "GET".into(),
                    url: url.clone(),
                    headers: hdrs.clone(),
                    body: None,
                    timeout_secs: Some(4),
                    intent_id: Some(intent.id.clone()),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: Some(role.clone()),
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            ));
        }
    }
    if !batch_items.is_empty() {
        let _ = broker
            .http_batch(ActorRole::Worker, worker_id, batch_items, 4, true)
            .await;
    }
}

struct WorkerTurnHooks<'a> {
    broker: &'a RuntimeBroker,
    executor: &'a ToolExecutor,
    ctx: &'a ToolContext,
    intent: &'a Intent,
    lens_json: &'a str,
    ablation: AblationSwitches,
    consecutive_errors: &'a mut u32,
    intent_failures: &'a Arc<std::sync::Mutex<HashMap<String, u32>>>,
    aborted_by_error: bool,
    stopped_externally_flag: bool,
    last_llm_error: Option<String>,
    final_worker_text: String,
    settlement_summary: Option<String>,
    worker_finished_cleanly: bool,
    escalated_early: bool,
    aborted_by_ban: Option<String>,
    aborted_by_hold: Option<String>,
    seen_auth_prims: BTreeSet<String>,
    seen_capability_contracts: BTreeSet<String>,
    target_origins: BTreeSet<String>,
    target_repos: BTreeSet<String>,
    seen_origin_findings: BTreeSet<String>,
    seen_operator_steering_ids: BTreeSet<String>,
    seen_deferred_direction_keys: BTreeSet<(String, u64)>,
    seen_operator_action_states: BTreeMap<String, (holmes_kernel::OperatorActionStatus, u64)>,
    self_recorded_prims: BTreeSet<String>,
    attempt_proposed_finding_ids: BTreeSet<String>,
    attempt_trace: crate::lineage::AttemptTrace,
    attempt_metrics: crate::lineage::ActiveAttemptMetrics,
    attempt_stall: crate::stall_guard::AttemptStall,
    stall_break: Option<String>,
    control_nonce: String,
    prompt_cache_key: Option<String>,
    last_web_intel_enabled: bool,
    deep_strike_seen_skeletons: BTreeSet<(u16, String)>,
    deep_strike_seen_exec_ids: BTreeSet<String>,
    deep_strike_no_new_skeleton_streak: usize,
    deep_strike_turn_made_wire_probe: bool,
    deep_strike_turn_new_signal: bool,
    deep_strike_last_findings_count: usize,
    deep_strike_last_prims_count: usize,
    case_usage: Option<&'a UsageTracker>,
    portfolio_budget: crate::loop_engine::PortfolioBudgetController,
    portfolio_seen_5d_skeletons: BTreeSet<(u16, String)>,
    portfolio_last_finding_units: usize,
    portfolio_last_prim_gap_units: usize,
    portfolio_seen_hyp_states: BTreeMap<String, (holmes_kernel::HypothesisStatus, usize, usize)>,
    portfolio_seen_wf_cov: BTreeMap<String, holmes_kernel::TransitionCoverageStatus>,
    non_idempotent_denied_count: u32,
}

#[async_trait]
impl TurnHooks for WorkerTurnHooks<'_> {
    fn on_control_nonce(&mut self, nonce: &str) {
        self.control_nonce = nonce.to_string();
    }

    fn prompt_cache_key(&self) -> Option<String> {
        self.prompt_cache_key.clone()
    }

    async fn before_turn(
        &mut self,
        bt: &mut BeforeTurnContext,
        messages: &mut Vec<LlmMessage>,
    ) -> BeforeTurnFlow {
        if bt.phase == LoopPhase::Active
            && let Ok(st_now) = self.broker.store().read_arc()
        {
            if let Some(reason) = crate::tools::operator_ban_reason_for_intent(&st_now, self.intent)
            {
                self.aborted_by_ban = Some(reason);
                return BeforeTurnFlow::AbortPhase;
            }
            if let Some(reason) =
                crate::tools::pending_chat_hold_reason_for_intent(&st_now, self.intent)
            {
                self.aborted_by_hold = Some(reason);
                return BeforeTurnFlow::AbortPhase;
            }
            if bt.turn_index > 0 {
                let mut new_auth_items: Vec<String> = Vec::new();
                for (pid, prim) in &st_now.primitives {
                    if is_active_auth_session_primitive(prim)
                        && self.seen_auth_prims.insert(pid.clone())
                    {
                        if let Some(role) = pid.strip_prefix("prim-auth-") {
                            new_auth_items.push(format!(
                                "`{role}` (`{pid}` on `{}`, verified={}: {})",
                                prim.target,
                                prim.verified,
                                preview_chars(&prim.summary, 96)
                            ));
                        } else {
                            new_auth_items.push(format!(
                                "`{pid}` (`{}`, verified={}: {})",
                                prim.target,
                                prim.verified,
                                preview_chars(&prim.summary, 96)
                            ));
                        }
                    }
                }
                let (new_finding_items, new_steering_items, new_deferral_items) =
                    collect_live_worker_steering_and_finding_lines(
                        &st_now,
                        &self.target_origins,
                        &self.target_repos,
                        &mut self.seen_origin_findings,
                        &mut self.seen_operator_steering_ids,
                        &mut self.seen_deferred_direction_keys,
                    );
                let new_cap_items = collect_live_capability_broadcast_lines(
                    &st_now,
                    &self.target_origins,
                    &mut self.seen_capability_contracts,
                    now_ms(),
                );
                let mut new_opact_items: Vec<String> = Vec::new();
                for (aid, item) in &st_now.operator_actions {
                    let cur_sig = (item.status, item.updated_at_revision);
                    let prev_sig = self.seen_operator_action_states.insert(aid.clone(), cur_sig);
                    if prev_sig != Some(cur_sig)
                        && matches!(
                            item.status,
                            holmes_kernel::OperatorActionStatus::Verified
                                | holmes_kernel::OperatorActionStatus::Declined
                                | holmes_kernel::OperatorActionStatus::Expired
                        )
                    {
                        let detail = match item.status {
                            holmes_kernel::OperatorActionStatus::Verified => {
                                let sum = item
                                    .verification_history
                                    .last()
                                    .map(|v| preview_chars(&v.summary, 110))
                                    .unwrap_or_else(|| "verified".into());
                                format!("VERIFIED `{aid}` ({}) — {sum}", preview_chars(&item.title, 64))
                            }
                            holmes_kernel::OperatorActionStatus::Declined => format!(
                                "DECLINED `{aid}` ({}) — {}; DO NOT re-request this prerequisite",
                                preview_chars(&item.title, 64),
                                preview_chars(
                                    item.close_or_expiry_reason.as_deref().unwrap_or("operator declined"),
                                    80
                                )
                            ),
                            holmes_kernel::OperatorActionStatus::Expired => format!(
                                "EXPIRED `{aid}` ({}) — awaiting operator credential/grant refresh",
                                preview_chars(&item.title, 64)
                            ),
                            _ => continue,
                        };
                        new_opact_items.push(detail);
                    }
                }
                if !new_auth_items.is_empty()
                    || !new_finding_items.is_empty()
                    || !new_cap_items.is_empty()
                    || !new_steering_items.is_empty()
                    || !new_deferral_items.is_empty()
                    || !new_opact_items.is_empty()
                {
                    let mut lines = vec![format!(
                        "[HOLMES-CTRL:{}] [LIVE SIBLING UPDATE]",
                        self.control_nonce
                    )];
                    if !new_steering_items.is_empty() {
                        lines.push("[LIVE OPERATOR STEERING — OBEY IMMEDIATELY]".into());
                        for item in new_steering_items.iter().rev().take(3).rev() {
                            lines.push(format!("- Operator: {item}"));
                        }
                        lines.push(
                            "  Do NOT propose findings or spend further turns on directions the operator asked to stop or deprioritize; pivot immediately or settle cleanly."
                                .into(),
                        );
                    }
                    if !new_deferral_items.is_empty() {
                        lines.push("[LIVE DIRECTION DEFERRED / DEPRIORITIZED]".into());
                        for item in new_deferral_items.iter().rev().take(3).rev() {
                            lines.push(format!("- {item}"));
                        }
                        lines.push(
                            "  Do NOT propose new findings in these deprioritized/deferred workstreams."
                                .into(),
                        );
                    }
                    if !new_auth_items.is_empty() {
                        let shown: Vec<&str> =
                            new_auth_items.iter().take(4).map(String::as_str).collect();
                        lines.push(format!(
                            "- Unlocked `auth_profiles.json` role(s): {} — pass `auth_role` on HTTP tools or inspect `fs_read(\"auth_profiles.json\")`.",
                            shown.join(", ")
                        ));
                    }
                    if !new_cap_items.is_empty() {
                        lines.push("[LIVE BREAKTHROUGH CAPABILITY UNLOCKED]".into());
                        for item in &new_cap_items {
                            lines.push(format!("- {item}"));
                        }
                        lines.push(
                            "  (Only `auto_mounted=true` `AmbientPerimeter` contracts apply automatically; `RoutingAndAcl`/`ParserAndFilter`/`StateAndPrivilegePivot` contracts mount strictly on explicit `source_primitive_ids` chains.)".into(),
                        );
                    }
                    if !new_opact_items.is_empty() {
                        lines.push("[LIVE OPERATOR ACTION INBOX UPDATE]".into());
                        for item in new_opact_items.iter().take(4) {
                            lines.push(format!("- {item}"));
                        }
                    }
                    if !new_finding_items.is_empty() {
                        let shown: Vec<&str> = new_finding_items
                            .iter()
                            .take(4)
                            .map(String::as_str)
                            .collect();
                        lines.push(format!(
                            "- Newly registered sibling finding(s): {} (DO NOT re-propose already-covered files/root causes; use `append_to_finding_id` only for genuinely new sibling instances, or skip).",
                            shown.join("; ")
                        ));
                    }
                    messages.push(LlmMessage::User {
                        content: lines.join("\n"),
                    });
                }
            }
        } else if bt.phase == LoopPhase::Settlement
            && let Ok(st_now) = self.broker.store().read_arc()
        {
            let (new_finding_items, new_steering_items, new_deferral_items) =
                collect_live_worker_steering_and_finding_lines(
                    &st_now,
                    &self.target_origins,
                    &self.target_repos,
                    &mut self.seen_origin_findings,
                    &mut self.seen_operator_steering_ids,
                    &mut self.seen_deferred_direction_keys,
                );
            if !new_steering_items.is_empty() || !new_deferral_items.is_empty() {
                let mut lines = vec![format!(
                    "[HOLMES-CTRL:{}] [LIVE STEERING BEFORE SETTLEMENT]",
                    self.control_nonce
                )];
                for item in new_steering_items.iter().rev().take(3).rev() {
                    lines.push(format!("- Operator: {item}"));
                }
                for item in new_deferral_items.iter().rev().take(3).rev() {
                    lines.push(format!("- Deferred/Deprioritized: {item}"));
                }
                if !new_finding_items.is_empty() {
                    let shown: Vec<&str> = new_finding_items
                        .iter()
                        .take(3)
                        .map(String::as_str)
                        .collect();
                    lines.push(format!(
                        "- Newly registered sibling finding(s): {}",
                        shown.join("; ")
                    ));
                }
                lines.push(
                    "Obey the live steering/deprioritization above and do NOT propose duplicate or deprioritized findings during settlement."
                        .into(),
                );
                messages.push(LlmMessage::User {
                    content: lines.join("\n"),
                });
            }
        }
        BeforeTurnFlow::Continue
    }

    fn compaction_snapshot(&mut self, phase: LoopPhase) -> Option<CompactionSnapshot> {
        if !matches!(phase, LoopPhase::Active | LoopPhase::Settlement) {
            return None;
        }
        let anchor_json = serde_json::json!({
            "intent_id": self.intent.id,
            "title": self.intent.title,
            "kind": self.intent.kind,
            "target": self.intent.target,
        })
        .to_string();
        let lens_target = self.intent.target.as_deref().unwrap_or("*");
        let (state_digest_json, shared_recon) = match self.broker.store().read_arc() {
            Ok(st_now) => {
                let fresh_lens = serde_json::to_string(&st_now.scoped_lens(lens_target))
                    .unwrap_or_else(|_| self.lens_json.to_string());
                let worker_seeds: Vec<String> = self
                    .intent
                    .target
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && *t != "*")
                    .map(|t| vec![t.to_string()])
                    .unwrap_or_else(|| {
                        if !self.target_origins.is_empty() {
                            self.target_origins.iter().cloned().collect()
                        } else {
                            st_now.focus_targets.clone()
                        }
                    });
                let scoped_recon = crate::context::load_worker_workspace_snapshot_scoped(
                    &st_now,
                    self.broker,
                    &worker_seeds,
                    false,
                    crate::context::MAX_SHARED_RECON_CHARS,
                );
                (fresh_lens, scoped_recon)
            }
            Err(_) => (
                self.lens_json.to_string(),
                load_shared_workspace_snapshot(self.broker),
            ),
        };
        let initial_mandate = (!self.intent.description.trim().is_empty()).then(|| {
            format!(
                "[Intent `{}` ({:?}) — {}]\n{}",
                self.intent.id, self.intent.kind, self.intent.title, self.intent.description
            )
        });
        Some(CompactionSnapshot {
            anchor_json,
            state_digest_json,
            shared_recon,
            initial_mandate,
        })
    }

    fn progress_event(&self, phase: LoopPhase, turn_index: usize) -> Option<(String, String)> {
        match phase {
            LoopPhase::Active => Some((
                format!("intent:{}:turn_{}", self.intent.id, turn_index + 1),
                self.intent.title.clone(),
            )),
            LoopPhase::Settlement => Some((
                format!("intent:{}:settlement_{}", self.intent.id, turn_index + 1),
                format!("Mandatory settlement write-back for {}", self.intent.title),
            )),
        }
    }

    async fn initial_tools(&mut self) -> Vec<ToolDefinition> {
        let cur_tools_state = self.broker.store().read_arc().unwrap_or_default();
        self.last_web_intel_enabled = cur_tools_state.policy.web_intel.enabled;
        self.executor
            .definitions_for_context(self.ctx, &cur_tools_state, self.ablation)
    }

    async fn refresh_tools(&mut self, tctx: TurnToolContext) -> Option<Vec<ToolDefinition>> {
        if tctx.phase != LoopPhase::Active || !self.ablation.web_intel {
            return None;
        }
        let cur_tools_state = self.broker.store().read_arc().ok()?;
        if cur_tools_state.policy.web_intel.enabled == self.last_web_intel_enabled {
            return None;
        }
        self.last_web_intel_enabled = cur_tools_state.policy.web_intel.enabled;
        Some(
            self.executor
                .definitions_for_context(self.ctx, &cur_tools_state, self.ablation),
        )
    }

    async fn prepare_turn(
        &mut self,
        tctx: TurnToolContext,
        messages: &mut Vec<LlmMessage>,
    ) -> ToolChoicePolicy {
        if tctx.phase == LoopPhase::Active
            && tctx.empty_retries == 0
            && tctx.turn_budget >= 4
            && tctx.turn_index + 2 == tctx.turn_budget
        {
            let content = if self.intent.kind == IntentKind::ModuleMap {
                format!(
                    "[HOLMES-CTRL:{}] [SYSTEM WRAP-UP NOTICE: 2 turns remaining in ModuleMap budget] Register any multi-step, encrypted, or stateful leads via `record_anomaly_lead`, finish remaining module endpoints, file confirmed 1-2 step flaws via `propose_finding`, and close with flat `complete_intent(disposition=\"recon_mapped\", summary=...)`.",
                    self.control_nonce
                )
            } else {
                format!(
                    "[HOLMES-CTRL:{}] [SYSTEM WRAP-UP NOTICE: 2 turns remaining in this intent budget] Consolidate confirmed defects via `propose_finding` and close in ONE call via `complete_intent(disposition=..., summary=..., takeaways=[...], anomaly_leads=[...], recon_contracts=[...])` (the kernel automatically updates structured recon memory).",
                    self.control_nonce
                )
            };
            messages.push(LlmMessage::User { content });
        } else if tctx.phase == LoopPhase::Settlement
            && tctx.empty_retries == 0
            && tctx.turn_budget >= 2
            && tctx.turn_index + 1 == tctx.turn_budget
        {
            messages.push(LlmMessage::User {
                content: format!(
                    "[HOLMES-CTRL:{}] [FINAL SETTLEMENT TURN] This is your LAST settlement turn — call `complete_intent` (plus `propose_finding` / `record_anomaly_lead` if needed) in this response NOW; do NOT spend this turn on read-only lookups alone.",
                    self.control_nonce
                ),
            });
        }
        ToolChoicePolicy::Auto
    }

    fn on_llm_success(
        &mut self,
        phase: LoopPhase,
        _turn_index: usize,
        resp: &LlmResponse,
        _used_model: &str,
    ) {
        self.attempt_metrics.add_llm_usage(
            resp.usage.input_tokens,
            resp.usage.output_tokens,
            resp.usage.cached_input_tokens,
        );
        if phase == LoopPhase::Active {
            *self.consecutive_errors = 0;
            if let Ok(mut g) = self.intent_failures.lock() {
                g.remove(&self.intent.id);
            }
        }
    }

    fn on_llm_error(&mut self, phase: LoopPhase, _turn_index: usize, err: &str) {
        match phase {
            LoopPhase::Active => {
                self.last_llm_error = Some(err.to_string());
                self.aborted_by_error = true;
            }
            LoopPhase::Settlement => {
                tracing::warn!(
                    worker = %self.ctx.actor_id,
                    intent_id = %self.intent.id,
                    error = %err,
                    "Worker settlement LLM call failed"
                );
            }
        }
    }

    fn on_non_empty_turn(&mut self, phase: LoopPhase, _turn_index: usize, _resp: &LlmResponse) {
        if phase == LoopPhase::Active {
            self.attempt_trace.turns += 1;
        }
    }

    fn on_no_tool_calls(
        &mut self,
        phase: LoopPhase,
        _turn_index: usize,
        resp: &LlmResponse,
        messages: &mut Vec<LlmMessage>,
    ) -> NoToolCallsDecision {
        match phase {
            LoopPhase::Active => {
                messages.push(LlmMessage::Assistant {
                    text: resp.text.clone(),
                    tool_calls: Vec::new(),
                });
                self.final_worker_text = resp.text.trim().to_string();
                let still_claimed_by_self = self
                    .broker
                    .store()
                    .read_arc()
                    .ok()
                    .and_then(|st| st.intents.get(&self.intent.id).cloned())
                    .is_some_and(|ci| {
                        ci.status == IntentStatus::Claimed
                            && ci.claimed_by.as_deref() == Some(self.ctx.actor_id.as_str())
                    });
                if !self.ablation.falsification_gate || !still_claimed_by_self {
                    self.worker_finished_cleanly = true;
                }
            }
            LoopPhase::Settlement => {
                if !resp.text.trim().is_empty() {
                    self.settlement_summary = Some(resp.text.clone());
                    self.final_worker_text = resp.text.clone();
                }
            }
        }
        NoToolCallsDecision::FinishPhase
    }

    fn on_assistant_tool_turn(&mut self, phase: LoopPhase, _turn_index: usize, resp: &LlmResponse) {
        if phase == LoopPhase::Settlement && !resp.text.trim().is_empty() {
            self.settlement_summary = Some(resp.text.clone());
            self.final_worker_text = resp.text.clone();
        }
    }

    async fn execute_tool(&mut self, phase: LoopPhase, tc: &ToolCall) -> ToolExecutionOutput {
        match phase {
            LoopPhase::Active => {
                self.executor
                    .execute(self.ctx, &tc.name, tc.arguments.clone())
                    .await
            }
            LoopPhase::Settlement => {
                self.executor
                    .execute_settlement_only(self.ctx, &tc.name, tc.arguments.clone())
                    .await
            }
        }
    }

    fn after_tool_call(
        &mut self,
        phase: LoopPhase,
        tc: &ToolCall,
        out: &ToolExecutionOutput,
        duration_ms: u64,
    ) -> AfterToolAction {
        self.attempt_metrics.inc_tool_call();
        self.attempt_trace.record(
            &tc.name,
            &tc.arguments,
            &out.content,
            out.is_error,
            duration_ms,
        );
        if !out.is_error {
            if tc.name == "complete_intent"
                && tc.arguments.get("outcome").and_then(|v| v.as_str()) == Some("escalate")
            {
                self.escalated_early = true;
                self.worker_finished_cleanly = true;
            }
            if tc.name == "propose_finding" {
                if let Some(ref fid) = out.proposed_finding_id {
                    let base_id = fid.split('#').next().unwrap_or(fid).to_string();
                    self.seen_origin_findings.insert(base_id.clone());
                    self.attempt_proposed_finding_ids.insert(base_id);
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
                    && let Some(fid) = val.get("finding_id").and_then(|v| v.as_str())
                {
                    let base_id = fid.split('#').next().unwrap_or(fid).to_string();
                    self.seen_origin_findings.insert(base_id.clone());
                    self.attempt_proposed_finding_ids.insert(base_id);
                }
            } else if tc.name == "save_auth_profile" {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
                    && let Some(role) = val.get("saved_role").and_then(|v| v.as_str())
                {
                    let pid = format!("prim-auth-{role}");
                    self.seen_auth_prims.insert(pid.clone());
                    self.self_recorded_prims.insert(pid);
                }
            } else if tc.name == "record_primitive" {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
                    && let Some(rev) = val.get("revision").and_then(|v| v.as_u64())
                    && let Ok(st_cur) = self.broker.store().read_arc()
                {
                    for (pid, prim) in &st_cur.primitives {
                        if prim.recorded_at_revision == rev {
                            self.self_recorded_prims.insert(pid.clone());
                            if is_active_auth_session_primitive(prim) {
                                self.seen_auth_prims.insert(pid.clone());
                            }
                        }
                    }
                }
            } else if (tc.name.starts_with("browser_") || tc.name.starts_with("mcp__chrome-hook__"))
                && let Ok(st_cur) = self.broker.store().read_arc()
            {
                for (pid, prim) in &st_cur.primitives {
                    if is_active_auth_session_primitive(prim)
                        && pid.contains(self.ctx.actor_id.as_str())
                    {
                        self.seen_auth_prims.insert(pid.clone());
                    }
                }
            }
        }
        if phase == LoopPhase::Active {
            let mut turn_delta_y = 0u32;
            if let Ok(st_cur) = self.broker.store().read_arc() {
                let cur_finding_units: usize = st_cur
                    .findings
                    .values()
                    .filter(|f| f.status != FindingStatus::Rejected)
                    .map(|f| 1 + f.instances.len())
                    .sum();
                if cur_finding_units > self.portfolio_last_finding_units {
                    let diff = (cur_finding_units - self.portfolio_last_finding_units) as u32;
                    self.portfolio_last_finding_units = cur_finding_units;
                    turn_delta_y = turn_delta_y.saturating_add(diff);
                    self.deep_strike_turn_new_signal = true;
                }
                let cur_prim_gap_units = st_cur
                    .primitives
                    .values()
                    .filter(|p| !p.invalidated && (p.verified || !p.artifact_hashes.is_empty()))
                    .count()
                    + st_cur
                        .gaps
                        .values()
                        .filter(|g| g.status == holmes_kernel::GapStatus::Bridged)
                        .count();
                if cur_prim_gap_units > self.portfolio_last_prim_gap_units {
                    let diff = (cur_prim_gap_units - self.portfolio_last_prim_gap_units) as u32;
                    self.portfolio_last_prim_gap_units = cur_prim_gap_units;
                    turn_delta_y = turn_delta_y.saturating_add(diff);
                    self.deep_strike_turn_new_signal = true;
                }
                if st_cur.findings.len() > self.deep_strike_last_findings_count
                    || st_cur.primitives.len() > self.deep_strike_last_prims_count
                {
                    self.deep_strike_last_findings_count = st_cur.findings.len();
                    self.deep_strike_last_prims_count = st_cur.primitives.len();
                    self.deep_strike_turn_new_signal = true;
                }
                for (hid, hyp) in &st_cur.hypotheses {
                    let has_backed_evidence = (!hyp.supporting_artifacts.is_empty()
                        || !hyp.contrary_artifacts.is_empty())
                        && hyp
                            .validate_evidence_backing(&st_cur.evidence_links)
                            .is_ok();
                    if !has_backed_evidence {
                        continue;
                    }
                    let cur_sig = (
                        hyp.status,
                        hyp.supporting_artifacts.len(),
                        hyp.contrary_artifacts.len(),
                    );
                    if self.portfolio_seen_hyp_states.get(hid) != Some(&cur_sig) {
                        self.portfolio_seen_hyp_states.insert(hid.clone(), cur_sig);
                        turn_delta_y = turn_delta_y.saturating_add(1);
                        self.deep_strike_turn_new_signal = true;
                    }
                }
                for (ckey, cov) in &st_cur.workflow_transition_coverage {
                    if matches!(
                        cov.status,
                        holmes_kernel::TransitionCoverageStatus::Untested
                    ) {
                        continue;
                    }
                    if self.portfolio_seen_wf_cov.get(ckey) != Some(&cov.status) {
                        self.portfolio_seen_wf_cov
                            .insert(ckey.clone(), cov.status.clone());
                        turn_delta_y = turn_delta_y.saturating_add(1);
                        self.deep_strike_turn_new_signal = true;
                    }
                }
                for (eid, rec) in &st_cur.executions {
                    if rec.intent_id.as_deref() != Some(self.intent.id.as_str())
                        && rec.actor_id != self.ctx.actor_id
                    {
                        continue;
                    }
                    if !self.deep_strike_seen_exec_ids.insert(eid.clone()) {
                        continue;
                    }
                    if rec.status == holmes_kernel::ExecutionStatus::Denied {
                        let is_mutating_or_exec = matches!(
                            rec.tool.as_str(),
                            "shell_exec"
                                | "crystallize_tool"
                                | "run_crystallized_tool"
                                | "http_workflow"
                                | "run_differential_experiment"
                        ) || rec.endpoint.as_ref().is_some_and(|ep| {
                            !matches!(ep.method.as_str(), "GET" | "HEAD" | "OPTIONS")
                        });
                        if rec.denial_kind == Some(holmes_kernel::DenialKind::RiskGateDenied) {
                            self.non_idempotent_denied_count =
                                self.non_idempotent_denied_count.saturating_add(2);
                            self.portfolio_budget.trip_hazard();
                        } else if is_mutating_or_exec {
                            self.non_idempotent_denied_count =
                                self.non_idempotent_denied_count.saturating_add(1);
                            if self.non_idempotent_denied_count >= 2 {
                                self.portfolio_budget.trip_hazard();
                            }
                        }
                    }
                    let Some(ref ep) = rec.endpoint else {
                        continue;
                    };
                    if !ep.on_wire {
                        continue;
                    }
                    self.deep_strike_turn_made_wire_probe = true;
                    let status = ep.status.unwrap_or(0);
                    let coarse_skel = format!(
                        "{:?}:{}:{}",
                        ep.signal,
                        ep.response_envelope_deny_hint,
                        ep.body_len / 32
                    );
                    if self
                        .deep_strike_seen_skeletons
                        .insert((status, coarse_skel))
                    {
                        self.deep_strike_turn_new_signal = true;
                    }
                    let five_dim_skel = format!(
                        "{}:{}:{}:{}:{}:{:?}:{}:{}",
                        ep.origin,
                        ep.path_template,
                        ep.method,
                        ep.effective_operation(),
                        ep.role,
                        ep.signal,
                        ep.response_envelope_deny_hint,
                        ep.body_len / 32
                    );
                    if self
                        .portfolio_seen_5d_skeletons
                        .insert((status, five_dim_skel))
                    {
                        turn_delta_y = turn_delta_y.saturating_add(1);
                        if self.intent.kind != IntentKind::DeepStrike {
                            self.deep_strike_turn_new_signal = true;
                        }
                    }
                }
            }
            if !out.is_error
                && matches!(
                    tc.name.as_str(),
                    "propose_finding" | "record_primitive" | "save_auth_profile"
                )
            {
                self.deep_strike_turn_new_signal = true;
            }
            if !out.is_error
                && matches!(
                    tc.name.as_str(),
                    "http_request"
                        | "http_batch"
                        | "http_workflow"
                        | "run_differential_experiment"
                        | "auth_diff_probe"
                )
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&out.content)
            {
                if let Some(st_code) = val.get("status").and_then(serde_json::Value::as_u64) {
                    self.deep_strike_turn_made_wire_probe = true;
                    let skel = val
                        .get("body_preview")
                        .and_then(serde_json::Value::as_str)
                        .map(extract_json_skeleton_keys)
                        .unwrap_or_else(|| {
                            let bl = val
                                .get("body_len")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0);
                            format!("len_bucket:{}", bl / 32)
                        });
                    if self
                        .deep_strike_seen_skeletons
                        .insert((st_code as u16, skel))
                    {
                        self.deep_strike_turn_new_signal = true;
                    }
                } else if let Some(arr) = val.get("outcomes").and_then(serde_json::Value::as_array)
                {
                    for item in arr {
                        if let Some(st_code) =
                            item.get("status").and_then(serde_json::Value::as_u64)
                        {
                            self.deep_strike_turn_made_wire_probe = true;
                            let bl = item
                                .get("body_len")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0);
                            let sig = item
                                .get("signal")
                                .and_then(serde_json::Value::as_str)
                                .unwrap_or("-");
                            let skel = format!("{sig}:{}", bl / 32);
                            if self
                                .deep_strike_seen_skeletons
                                .insert((st_code as u16, skel))
                            {
                                self.deep_strike_turn_new_signal = true;
                            }
                        }
                    }
                }
            }
            self.portfolio_budget.record_wire_yield(turn_delta_y);
        }
        if phase == LoopPhase::Settlement {
            if tc.name == "complete_intent" && !out.is_error {
                self.worker_finished_cleanly = true;
            }
            return AfterToolAction::Continue;
        }
        if self.ablation.stall_guard
            && let Some(reason) = crate::stall_guard::note_tool_result(
                Some(self.broker),
                &tc.name,
                &out.content,
                out.is_error,
                &mut self.attempt_stall,
            )
        {
            let prompt = format!(
                "[STALLGUARD] {reason} Do not repeat this line: move to something different or wrap up."
            );
            self.stall_break = Some(reason);
            return AfterToolAction::AbortBatchAndPhase {
                skipped_tool_error_json: "{\"error\":\"skipped: StallGuard tripped earlier in batch\"}",
                trailing_user_message: Some(prompt),
            };
        }
        AfterToolAction::Continue
    }

    fn after_tool_batch(&mut self, phase: LoopPhase, _turn_index: usize) -> AfterBatchAction {
        if self.escalated_early {
            return AfterBatchAction::FinishPhase;
        }
        if phase == LoopPhase::Active
            && matches!(
                self.intent.kind,
                IntentKind::DeepStrike
                    | IntentKind::DeepDive
                    | IntentKind::Chain
                    | IntentKind::ProbeSynthesis
            )
        {
            let already_settled = self
                .broker
                .store()
                .read_arc()
                .ok()
                .and_then(|st| st.intents.get(&self.intent.id).cloned())
                .is_some_and(|ci| ci.status != IntentStatus::Claimed);
            if already_settled {
                self.worker_finished_cleanly = true;
                return AfterBatchAction::FinishPhase;
            }
            if self.deep_strike_turn_made_wire_probe {
                if self.deep_strike_turn_new_signal {
                    self.deep_strike_no_new_skeleton_streak = 0;
                } else {
                    self.deep_strike_no_new_skeleton_streak += 1;
                }
            } else if self.deep_strike_turn_new_signal {
                self.deep_strike_no_new_skeleton_streak = 0;
            }
            self.deep_strike_turn_made_wire_probe = false;
            self.deep_strike_turn_new_signal = false;
            if self.intent.kind == IntentKind::DeepStrike {
                if self.deep_strike_no_new_skeleton_streak >= 4 {
                    self.stall_break = Some(
                        "DeepStrike Valve 5: 4 consecutive active wire-probing turns observed zero new HTTP status/response skeletons, findings, or primitives — wrapping up early into Mandatory Settlement.".into(),
                    );
                    return AfterBatchAction::FinishPhase;
                }
            } else if self.deep_strike_no_new_skeleton_streak >= 6 {
                self.stall_break = Some(format!(
                    "Portfolio Stagnant-Wire Valve: {} consecutive active wire-probing turns on {:?} produced zero wire-grounded cognitive yield (delta_Y == 0) — wrapping up early into Mandatory Settlement.",
                    self.deep_strike_no_new_skeleton_streak, self.intent.kind
                ));
                return AfterBatchAction::FinishPhase;
            }
        }
        if phase == LoopPhase::Settlement {
            let transitioned = self
                .broker
                .store()
                .read_arc()
                .ok()
                .and_then(|st| st.intents.get(&self.intent.id).cloned())
                .is_some_and(|ci| ci.status != IntentStatus::Claimed);
            if transitioned {
                self.worker_finished_cleanly = true;
                return AfterBatchAction::FinishPhase;
            }
        }
        AfterBatchAction::Continue
    }

    fn maybe_extend_active_slice(
        &mut self,
        _turn_index: usize,
        current_turn_budget: usize,
        used_tokens: u64,
        _current_token_budget: Option<u64>,
    ) -> Option<crate::loop_engine::SliceExtensionGrant> {
        if self.aborted_by_error
            || self.stopped_externally_flag
            || self.aborted_by_ban.is_some()
            || self.aborted_by_hold.is_some()
            || self.stall_break.is_some()
        {
            return None;
        }
        let tracker_case_tokens = self.case_usage.map_or(0, |u| {
            let s = u.snapshot();
            s.input_tokens.saturating_add(s.output_tokens)
        });
        let ledger_case_tokens = self
            .broker
            .store()
            .read_arc()
            .ok()
            .map(|st| {
                st.attempts
                    .values()
                    .map(|a| a.tokens_used.total_tokens)
                    .sum::<u64>()
            })
            .unwrap_or(0);
        let case_tokens_used = tracker_case_tokens
            .max(ledger_case_tokens.saturating_add(used_tokens))
            .max(used_tokens);
        self.portfolio_budget
            .evaluate_slice_boundary(current_turn_budget, case_tokens_used)
    }

    async fn prepare_settlement(
        &mut self,
        active_stop: &PhaseStopReason,
        _final_turn_budget: usize,
        messages: &mut Vec<LlmMessage>,
    ) -> bool {
        if matches!(
            active_stop,
            PhaseStopReason::Cancelled | PhaseStopReason::OperationalNotActive(_)
        ) {
            self.stopped_externally_flag = true;
            return false;
        }
        let still_claimed_by_self = self
            .broker
            .store()
            .read_arc()
            .ok()
            .and_then(|st| st.intents.get(&self.intent.id).cloned())
            .is_some_and(|ci| {
                ci.status == IntentStatus::Claimed
                    && ci.claimed_by.as_deref() == Some(self.ctx.actor_id.as_str())
            });
        if self.worker_finished_cleanly
            || self.aborted_by_error
            || self.aborted_by_ban.is_some()
            || self.aborted_by_hold.is_some()
            || !still_claimed_by_self
        {
            return false;
        }
        // `v4.5` Wave 1B: If `AttemptWireReceipt` already guarantees a strictly mechanical 0-token
        // terminal verdict (already-proposed Broken finding, completed RefutesHypothesis
        // DifferentialExperiment, 100% ownerless 403/422 MissingOwnerControl, or 100% outer-gate
        // 429/503 WafOrRateLimit), skip the 2-turn settlement LLM call and commit deterministically
        // post-run with 0 settlement tokens!
        if self.ablation.falsification_gate
            && let Some(aid) = holmes_runtime::current_active_attempt_id()
            && let Ok(cur_st) = self.broker.store().read_arc()
            && let Some(cur_int) = cur_st.intents.get(&self.intent.id)
        {
            let wire_receipt = holmes_kernel::AttemptWireReceipt::from_case_state(
                &cur_st,
                &aid,
                &self.intent.id,
                &self.attempt_proposed_finding_ids,
            );
            if let Some((ref mech_verdict, _, _)) =
                wire_receipt.try_mechanical_zero_token_verdict(&cur_st, cur_int)
            {
                let can_skip_settlement_llm = match mech_verdict {
                    holmes_kernel::SettlementVerdict::Broken { .. }
                    | holmes_kernel::SettlementVerdict::Narrowed { .. } => true,
                    holmes_kernel::SettlementVerdict::Opaque {
                        blocker:
                            holmes_kernel::OpaqueBlockerKind::WafOrRateLimit
                            | holmes_kernel::OpaqueBlockerKind::MissingOwnerControl,
                        ..
                    } => {
                        self.stall_break.is_none()
                            && self.intent.setup_chain.is_empty()
                            && self.intent.prerequisite_plan_id.is_none()
                    }
                    _ => false,
                };
                if can_skip_settlement_llm {
                    return false;
                }
            }
        }
        let stall_prefix = self
            .stall_break
            .as_deref()
            .map(|reason| format!("[STALLGUARD] Probing was stopped early: {reason}\n"))
            .unwrap_or_default();
        let is_http_core_only =
            self.ctx.surface_profile == Some(holmes_kernel::SurfaceProfile::HttpCore);
        let is_whitebox_only =
            self.ctx.surface_profile == Some(holmes_kernel::SurfaceProfile::WhiteboxCode);
        let available_settle_tools = if is_whitebox_only {
            "`propose_finding`, `record_primitive`, `record_dead_end`, `upsert_hypothesis`, `record_cognition_note`, `code_graph_query`, `fs_list`, `fs_search`, `fs_read`, `complete_intent`"
        } else if is_http_core_only {
            "`propose_finding`, `record_anomaly_lead`, `record_primitive`, `save_auth_profile`, `upsert_product_model`, `upsert_invariant`, `calibrate_origin_baseline`, `search_traffic`, `fs_list`, `fs_search`, `fs_read`, `complete_intent`"
        } else if self.ablation.falsification_gate {
            "`propose_finding`, `record_anomaly_lead`, `record_primitive`, `invalidate_primitive`, `discover_asset`, `record_dead_end`, `calibrate_origin_baseline`, `upsert_hypothesis`, `record_cognition_note`, `search_traffic`, `fs_list`, `fs_search`, `fs_read`, `complete_intent`"
        } else {
            "`propose_finding`, `record_anomaly_lead`, `record_primitive`, `invalidate_primitive`, `discover_asset`, `record_dead_end`, `calibrate_origin_baseline`, `search_traffic`, `fs_list`, `fs_search`, `fs_read`, `complete_intent`"
        };
        let step2_tools_note = if is_http_core_only {
            "Call `record_anomaly_lead` for unresolved multi-step/encrypted/cross-module anomalies, or `record_primitive` / `upsert_product_model` / `upsert_invariant` for verified capabilities and contracts."
        } else {
            "Call `record_anomaly_lead` for unresolved multi-step/encrypted/cross-module anomalies, or `discover_asset` / `record_primitive` / `upsert_hypothesis` / `record_cognition_note` for verified capabilities and notes."
        };
        let settlement_content = if self.ablation.falsification_gate {
            format!(
                "[HOLMES-CTRL:{}] {}[MANDATORY SETTLEMENT PHASE — execution and network tools disabled]\n\
                 Active probing has ended for this attempt. Use the settlement write-back & read-only lookup tools ({available_settle_tools}) to persist verified results:\n\
                 1. Call `propose_finding` for each reproducible security defect confirmed so far that is not yet logged.\n\
                 2. {step2_tools_note}\n\
                 3. Settle your intent in ONE step via `complete_intent(disposition=\"recon_mapped\" | \"finding_logged\" | \"defended\" | \"business_rule_verified\" | \"lead_escalated\" | \"blocked\", summary=..., takeaway=..., evidence_hashes=[...])` (include optional `recon_contracts`, `env_status`, or `anomaly_leads` directly on `complete_intent`).",
                self.control_nonce, stall_prefix
            )
        } else {
            format!(
                "[HOLMES-CTRL:{}] {}[MANDATORY SETTLEMENT PHASE — execution and network tools disabled]\n\
                 Active probing has ended for this attempt. Use the settlement write-back & read-only lookup tools ({available_settle_tools}) to persist verified results:\n\
                 1. Call `propose_finding` for each reproducible security defect confirmed so far that is not yet logged.\n\
                 2. {step2_tools_note}\n\
                 3. Call `complete_intent` if verification for this intent is finished; otherwise return a 1-sentence checkpoint summary of coverage and remaining work.",
                self.control_nonce, stall_prefix
            )
        };
        messages.push(LlmMessage::User {
            content: settlement_content,
        });
        true
    }
}

pub(crate) fn effective_worker_sticky_branch<'a>(
    intent: &Intent,
    sticky_branch: Option<&'a StickyBranchState>,
) -> Option<&'a StickyBranchState> {
    let sb = sticky_branch?;
    if intent.escalation_tier == 1 && sb.intent_id != intent.id {
        None
    } else {
        Some(sb)
    }
}

pub(crate) fn open_projection_sqlite_if_fresh(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
) -> Option<holmes_kernel::ProjectionSqliteIndex> {
    holmes_kernel::ProjectionSqliteIndex::open_if_fresh_for_state(store, state)
}

pub(crate) fn query_attempt_executions_fast(
    store: &holmes_kernel::CaseStore,
    state: &CaseState,
    attempt_id: &str,
) -> Vec<holmes_kernel::ExecutionRecord> {
    if let Some(idx) = open_projection_sqlite_if_fresh(store, state)
        && let Ok(rows) = idx.query_executions_for_attempt(attempt_id)
    {
        return rows;
    }
    let mut fallback: Vec<holmes_kernel::ExecutionRecord> = state
        .executions_by_attempt
        .get(attempt_id)
        .map(|ids| {
            ids.iter()
                .filter_map(|eid| state.executions.get(eid).cloned())
                .collect()
        })
        .unwrap_or_default();
    fallback.sort_by(|a, b| {
        a.started_at_ms
            .cmp(&b.started_at_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    fallback
}

pub(crate) fn compute_worker_active_turn_budget(
    intent: &Intent,
    max_worker_turns_per_intent: usize,
    recon_seed_turn_budget: usize,
) -> usize {
    let is_fast_oracle_verify =
        intent.kind == IntentKind::Verify && intent.id.starts_with("int-oracle-verify-");
    let is_repo_whitebox_slice = intent
        .target
        .as_deref()
        .is_some_and(|t| t.trim().starts_with("repo:"))
        && matches!(intent.kind, IntentKind::ModuleMap | IntentKind::DeepDive);
    let base_turn_budget = if intent.fast_settlement_only {
        2
    } else if intent.id.starts_with("int-seed-recon-") {
        max_worker_turns_per_intent.min(recon_seed_turn_budget.max(1))
    } else if is_fast_oracle_verify {
        if intent.tactical_phase == holmes_kernel::TacticalPhase::Phase3PerimeterHygiene {
            max_worker_turns_per_intent.clamp(1, 3)
        } else {
            max_worker_turns_per_intent.clamp(1, 4)
        }
    } else if is_repo_whitebox_slice {
        max_worker_turns_per_intent.max(16)
    } else if intent.kind == IntentKind::ModuleMap {
        max_worker_turns_per_intent.clamp(1, 10)
    } else if intent.kind == IntentKind::DeepStrike {
        max_worker_turns_per_intent.clamp(1, 12)
    } else {
        max_worker_turns_per_intent
    };
    if !intent.fast_settlement_only && intent.escalation_tier == 1 {
        base_turn_budget.saturating_add(4)
    } else {
        base_turn_budget
    }
}

/// Execute ONE already-claimed `Intent` attempt inside `GraphReactor`'s `JoinSet`.
#[allow(clippy::too_many_arguments)]
pub async fn execute_worker_attempt(
    worker_id: String,
    intent: Intent,
    mut sticky_branch: Option<StickyBranchState>,
    mut consecutive_errors: u32,
    executor: ToolExecutor,
    config: MissionConfig,
    mut cancel_rx: watch::Receiver<bool>,
    usage: Arc<UsageTracker>,
    intent_failures: Arc<std::sync::Mutex<HashMap<String, u32>>>,
    lead_inflight: Arc<AtomicUsize>,
    worker_inflight: Arc<AtomicUsize>,
    pre_acquired_inflight: bool,
) -> WorkerAttemptOutcome {
    let broker = executor.broker().clone();
    let _worker_busy_guard = if pre_acquired_inflight {
        InFlightGuard::from_acquired(worker_inflight)
    } else {
        InFlightGuard::acquire(&worker_inflight)
    };
    let mut abort_cleanup_guard = WorkerCleanupOnAbort::new(
        broker.clone(),
        executor.mcp().clone(),
        worker_id.clone(),
        intent.id.clone(),
    );
    let lease_guard = IntentLeaseGuard::spawn(
        broker.store().clone(),
        intent.id.clone(),
        worker_id.clone(),
        WORKER_INTENT_LEASE_MS,
    );

    let use_strong = matches!(
        intent.kind,
        IntentKind::DeepDive
            | IntentKind::DeepStrike
            | IntentKind::Chain
            | IntentKind::ProbeSynthesis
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

    let is_fast_oracle_verify = (intent.kind == IntentKind::Verify
        && intent.id.starts_with("int-oracle-verify-"))
        || intent.fast_settlement_only;
    let is_pure_whitebox = broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|st| st.is_pure_whitebox());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: worker_id.clone(),
        active_intent_id: Some(intent.id.clone()),
        surface_profile: if is_pure_whitebox {
            Some(holmes_kernel::SurfaceProfile::WhiteboxCode)
        } else if is_fast_oracle_verify {
            Some(holmes_kernel::SurfaceProfile::HttpCore)
        } else {
            None
        },
        ..ToolContext::default()
    };
    let intent_ws_rel = broker.ensure_intent_workspace(&intent.id);
    let _ = executor.mcp().all_tools().await;
    let frozen_evo = executor.effective_evolution_snapshot();
    let worker_tuning = frozen_evo.tuning.resolve_for_model(&model);
    let mut state_r = broker.store().read_arc().unwrap_or_default();
    let attempt_start_rev = state_r.revision;
    let target_origins = extract_intent_target_origins(&state_r, &intent);
    let target_repos = extract_intent_target_repos(&state_r, &intent);
    if intent.kind == IntentKind::ModuleMap && config.ablation.http_batch {
        run_stage1_module_read_prebatch(&broker, &worker_id, &intent, &target_origins).await;
        state_r = broker.store().read_arc().unwrap_or_default();
    }
    let seen_auth_prims: BTreeSet<String> = state_r
        .primitives
        .iter()
        .filter(|(_, prim)| is_active_auth_session_primitive(prim))
        .map(|(pid, _)| pid.clone())
        .collect();
    let seen_capability_contracts: BTreeSet<String> = {
        let now_ts = now_ms();
        let mut s = BTreeSet::new();
        for orig in &target_origins {
            for (pid, cc) in state_r.active_verified_capabilities_for_origin(orig, None, now_ts, 32)
            {
                if cc.family != holmes_kernel::CapabilityFamily::AuthSession {
                    s.insert(pid.to_string());
                }
            }
        }
        s
    };
    let seen_origin_findings: BTreeSet<String> = if target_origins.is_empty() && target_repos.is_empty() {
        BTreeSet::new()
    } else {
        state_r
            .findings
            .iter()
            .filter(|(_, f)| {
                f.status != FindingStatus::Rejected
                    && ((!target_origins.is_empty()
                        && holmes_kernel::extract_finding_origins(f)
                            .iter()
                            .any(|o| target_origins.contains(o)))
                        || (!target_repos.is_empty()
                            && holmes_kernel::extract_single_finding_repo_id(f)
                                .as_deref()
                                .is_some_and(|r| target_repos.contains(r))))
            })
            .map(|(fid, _)| fid.clone())
            .collect()
    };
    let seen_operator_steering_ids: BTreeSet<String> = state_r
        .chat_messages
        .iter()
        .filter(|m| m.role == holmes_kernel::ChatRole::Operator && m.steering)
        .map(|m| m.id.clone())
        .collect();
    let seen_deferred_direction_keys: BTreeSet<(String, u64)> = state_r
        .deferred_directions
        .values()
        .filter(|d| !d.resolved)
        .map(|d| (d.id.clone(), d.updated_at_ms))
        .collect();
    let seen_operator_action_states: BTreeMap<String, (holmes_kernel::OperatorActionStatus, u64)> =
        state_r
            .operator_actions
            .iter()
            .map(|(aid, item)| (aid.clone(), (item.status, item.updated_at_revision)))
            .collect();
    let init_findings_count = state_r.findings.len();
    let init_prims_count = state_r.primitives.len();
    let init_exec_ids: BTreeSet<String> = state_r.executions.keys().cloned().collect();
    let init_finding_units: usize = state_r
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .map(|f| 1 + f.instances.len())
        .sum();
    let init_prim_gap_units: usize = state_r
        .primitives
        .values()
        .filter(|p| !p.invalidated && (p.verified || !p.artifact_hashes.is_empty()))
        .count()
        + state_r
            .gaps
            .values()
            .filter(|g| g.status == holmes_kernel::GapStatus::Bridged)
            .count();
    let init_hyp_states: BTreeMap<String, (holmes_kernel::HypothesisStatus, usize, usize)> =
        state_r
            .hypotheses
            .iter()
            .filter(|(_, h)| {
                (!h.supporting_artifacts.is_empty() || !h.contrary_artifacts.is_empty())
                    && h.validate_evidence_backing(&state_r.evidence_links).is_ok()
            })
            .map(|(hid, h)| {
                (
                    hid.clone(),
                    (
                        h.status,
                        h.supporting_artifacts.len(),
                        h.contrary_artifacts.len(),
                    ),
                )
            })
            .collect();
    let init_wf_cov: BTreeMap<String, holmes_kernel::TransitionCoverageStatus> = state_r
        .workflow_transition_coverage
        .iter()
        .filter(|(_, cov)| {
            !matches!(
                cov.status,
                holmes_kernel::TransitionCoverageStatus::Untested
            )
        })
        .map(|(k, cov)| (k.clone(), cov.status.clone()))
        .collect();
    let setup_chain_block = build_deep_strike_setup_chain_block(&state_r, &broker, &intent);
    let pre_risk_coverage_len = state_r.risk_coverage.len();
    let pre_penetration_evaluated = state_r
        .penetration_ledger
        .values()
        .filter(|r| {
            matches!(
                r.depth,
                holmes_kernel::PenetrationDepth::HandlerReached
                    | holmes_kernel::PenetrationDepth::Evaluated
            )
        })
        .count();
    let pre_bridged_gaps = state_r
        .gaps
        .values()
        .filter(|g| g.status == holmes_kernel::GapStatus::Bridged)
        .count();
    let pre_imported_cards: BTreeSet<String> = state_r.imported_cards.keys().cloned().collect();
    let (attempt_seq, parent_attempt_id) = match state_r.attempts_by_intent.get(&intent.id) {
        Some(prior) => (prior.len() + 1, prior.last().cloned()),
        None => (1, None),
    };
    let worker_route_tag = format!("{}:{}", provider.provider_name(), model);
    let CompiledWorkerContext {
        system,
        initial_messages: mut messages,
        lens_json,
        mounted_playbooks,
        mut prefix_cache_key,
        ..
    } = ContextCompiler::compile_worker_turn_with_route(
        &state_r,
        &broker,
        WorkerCompileParams {
            worker_id: &worker_id,
            intent: &intent,
            intent_ws_rel: &intent_ws_rel,
            evolution: &frozen_evo,
            max_mounted_playbooks: worker_tuning.max_mounted_playbooks,
            ablation: config.ablation,
            appendix: config.system_prompt_appendix.as_deref(),
            sticky_branch: effective_worker_sticky_branch(&intent, sticky_branch.as_ref()),
        },
        Some(&worker_route_tag),
        None,
    );
    if let Some(ref sc_block) = setup_chain_block
        && let Some(LlmMessage::User { content }) = messages.first_mut()
    {
        content.push_str("\n\n");
        content.push_str(sc_block);
    }
    drop(state_r);
    let worker_trace =
        TraceRecorder::new(broker.clone(), "worker", worker_id.clone()).with_intent_id(&intent.id);

    let attempt_started_at_ms = now_ms();
    let attempt_metrics = crate::lineage::ActiveAttemptMetrics::new();
    let computed_turn_budget = compute_worker_active_turn_budget(
        &intent,
        config.max_worker_turns_per_intent,
        frozen_evo.tuning.recon_seed_turn_budget,
    );
    let is_fast_oracle_verify =
        intent.kind == IntentKind::Verify && intent.id.starts_with("int-oracle-verify-");
    let max_intent_turn_cap = if intent.fast_settlement_only || is_fast_oracle_verify {
        computed_turn_budget
    } else {
        computed_turn_budget.max(config.max_worker_turns_per_intent)
    };
    let active_turn_budget = if !intent.fast_settlement_only
        && !is_fast_oracle_verify
        && matches!(
            intent.kind,
            IntentKind::DeepDive | IntentKind::Chain | IntentKind::ProbeSynthesis
        )
        && computed_turn_budget >= 16
    {
        12
    } else {
        computed_turn_budget
    };
    let mut hooks = WorkerTurnHooks {
        broker: &broker,
        executor: &executor,
        ctx: &ctx,
        intent: &intent,
        lens_json: &lens_json,
        ablation: config.ablation,
        consecutive_errors: &mut consecutive_errors,
        intent_failures: &intent_failures,
        aborted_by_error: false,
        stopped_externally_flag: false,
        last_llm_error: None,
        final_worker_text: String::new(),
        settlement_summary: None,
        worker_finished_cleanly: false,
        escalated_early: false,
        aborted_by_ban: None,
        aborted_by_hold: None,
        seen_auth_prims,
        seen_capability_contracts,
        target_origins,
        target_repos,
        seen_origin_findings,
        seen_operator_steering_ids,
        seen_deferred_direction_keys,
        seen_operator_action_states,
        self_recorded_prims: BTreeSet::new(),
        attempt_proposed_finding_ids: BTreeSet::new(),
        attempt_trace: crate::lineage::AttemptTrace::start(attempt_started_at_ms),
        attempt_metrics: attempt_metrics.clone(),
        attempt_stall: crate::stall_guard::AttemptStall::default(),
        stall_break: None,
        control_nonce: String::new(),
        prompt_cache_key: Some(prefix_cache_key.to_cache_key_string()),
        last_web_intel_enabled: false,
        deep_strike_seen_skeletons: BTreeSet::new(),
        deep_strike_seen_exec_ids: init_exec_ids,
        deep_strike_no_new_skeleton_streak: 0,
        deep_strike_turn_made_wire_probe: false,
        deep_strike_turn_new_signal: false,
        deep_strike_last_findings_count: init_findings_count,
        deep_strike_last_prims_count: init_prims_count,
        case_usage: Some(usage.as_ref()),
        portfolio_budget: crate::loop_engine::PortfolioBudgetController::new(max_intent_turn_cap),
        portfolio_seen_5d_skeletons: BTreeSet::new(),
        portfolio_last_finding_units: init_finding_units,
        portfolio_last_prim_gap_units: init_prim_gap_units,
        portfolio_seen_hyp_states: init_hyp_states,
        portfolio_seen_wf_cov: init_wf_cov,
        non_idempotent_denied_count: 0,
    };
    let worker_token_budget = (active_turn_budget as u64)
        .saturating_mul(32_000)
        .max(64_000);
    let sanitized_iid: String = intent
        .id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    let safe_iid = if sanitized_iid.is_empty() {
        "intent"
    } else {
        sanitized_iid.as_str()
    };
    let hex8 = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let attempt_id = format!("att-{safe_iid}-{attempt_seq}-{hex8}");
    let mounted_card_ids: BTreeSet<String> =
        mounted_playbooks.iter().map(|(id, _)| id.clone()).collect();
    let model_route_label = model.clone();
    if let Err(err) = broker.store().start_attempt(
        ActorRole::Worker,
        &worker_id,
        holmes_kernel::Attempt {
            id: attempt_id.clone(),
            intent_id: intent.id.clone(),
            hypothesis_id: intent.hypothesis_id.clone(),
            parent_attempt_id,
            worker_id: worker_id.clone(),
            actor: ActorRole::Worker,
            model_route: model_route_label.clone(),
            started_at_ms: attempt_started_at_ms,
            status: holmes_kernel::AttemptStatus::Running,
            turn_budget: active_turn_budget as u32,
            token_budget: Some(worker_token_budget),
            mounted_card_ids: mounted_card_ids.clone(),
            ..holmes_kernel::Attempt::default()
        },
    ) {
        tracing::warn!(
            worker_id = %worker_id,
            intent_id = %intent.id,
            attempt_id = %attempt_id,
            error = %err,
            "Failed to append AttemptStarted before worker execution"
        );
    }

    // `v4.5` Wave 1B: `Stage 0..k-1` 0-Token Prerequisite State Hydration!
    // Executes `intent.prerequisite_plan_id` deterministically in Rust BEFORE spending 1 LLM token,
    // stamping an intent-scoped idempotency key so retries reuse succeeded setup executions.
    if let Some(ref prereq_plan_id) = intent.prerequisite_plan_id
        && let Ok(st_pre) = broker.store().read_arc()
    {
        if let Some(mut prereq_plan) = st_pre.crystallized_wire_plans.get(prereq_plan_id).cloned() {
            if prereq_plan.idempotency_key.is_none() {
                prereq_plan.idempotency_key =
                    Some(format!("prereq:{}:{prereq_plan_id}", intent.id));
            }
            match holmes_runtime::with_active_attempt_id(
                attempt_id.clone(),
                broker.execute_wire_plan(
                    ActorRole::Worker,
                    &worker_id,
                    Some(intent.id.clone()),
                    prereq_plan,
                    None,
                ),
            )
            .await
            {
                Ok(hydrated) => {
                    if let Some(LlmMessage::User { content }) = messages.first_mut() {
                        content.push_str(&format!(
                            "\n\n[PREREQUISITE_HYDRATION — 0-TOKEN RUNTIME]\nplan_id: `{prereq_plan_id}`\nwire_plan_execution_id: `{}`\nstatus: `{:?}`\nfrozen_bindings: {}\nsummary: {}",
                            hydrated.execution.id,
                            hydrated.execution.status,
                            serde_json::to_string(&hydrated.execution.frozen_bindings)
                                .unwrap_or_default(),
                            hydrated.folded_summary
                        ));
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        worker_id = %worker_id,
                        intent_id = %intent.id,
                        attempt_id = %attempt_id,
                        plan_id = %prereq_plan_id,
                        error = %err,
                        "Stage 0..k-1 prerequisite_plan_id hydration failed"
                    );
                    if let Some(LlmMessage::User { content }) = messages.first_mut() {
                        content.push_str(&format!(
                            "\n\n[PREREQUISITE_HYDRATION — FAILED]\nplan_id: `{prereq_plan_id}`\nerror: {err}"
                        ));
                    }
                }
            }
        } else {
            tracing::warn!(
                worker_id = %worker_id,
                intent_id = %intent.id,
                attempt_id = %attempt_id,
                plan_id = %prereq_plan_id,
                "Stage 0..k-1 prerequisite_plan_id references unknown crystallized_wire_plans entry"
            );
            if let Some(LlmMessage::User { content }) = messages.first_mut() {
                content.push_str(&format!(
                    "\n\n[PREREQUISITE_HYDRATION — FAILED]\nplan_id: `{prereq_plan_id}`\nerror: prerequisite plan `{prereq_plan_id}` not found in `crystallized_wire_plans`"
                ));
            }
        }
    }

    let runner_cfg = TurnRunnerConfig {
        broker: broker.clone(),
        usage: Some(usage.clone()),
        actor_role: ActorRole::Worker,
        actor_id: worker_id.clone(),
        system: system.clone(),
        priority_lane: PriorityLane::BackgroundYielding {
            lead_inflight: Arc::clone(&lead_inflight),
        },
        model_route: ModelRoute::Single { provider, model },
        operational_gate: OperationalGate::WaitWhilePaused,
        trace: worker_trace.clone(),
        fallback_trace: None,
        lease_lost: Some(lease_guard.lease_lost_flag()),
        max_tool_output_chars: worker_tuning.max_tool_output_chars,
        batch_cancel_error_json: "{\"error\":\"skipped: mission stopped or lease lost\"}",
        active_phase: PhaseSpec {
            initial_turn_budget: active_turn_budget,
            token_budget: Some(worker_token_budget),
            temperature: Some(0.2),
            token_policy: TokenEscalationPolicy::worker_active(),
            rate_limit_retry: None,
            idle_timeout: effective_stream_idle_timeout(),
            max_wall: effective_worker_max_wall(),
            enable_sliding_compaction: true,
            user_delta_cb: None,
        },
        settlement_phase: (worker_tuning.enable_two_stage_settlement
            || config.ablation.falsification_gate
            || matches!(intent.kind, IntentKind::ModuleMap | IntentKind::DeepStrike))
        .then(|| SettlementSpec {
            turn_budget: 2,
            temperature: Some(0.1),
            token_policy: TokenEscalationPolicy::worker_settlement(),
            idle_timeout: effective_stream_idle_timeout(),
            max_wall: effective_worker_max_wall(),
            trace_phase_label: Some("settlement"),
        }),
    };
    let mut outcome = holmes_runtime::with_active_attempt_id(
        attempt_id.clone(),
        crate::lineage::with_active_attempt_metrics(
            attempt_metrics.clone(),
            Box::pin(TurnRunner::run(
                runner_cfg,
                &mut messages,
                &mut cancel_rx,
                &mut hooks,
            )),
        ),
    )
    .await;

    // `v4.5` Wave 1B: In-Place `T1 -> T2` Promotion on warm `messages` when Tier-1 explicitly
    // requests escalation (`escalated_early`) and a distinct Tier-2 model is configured, avoiding
    // cold-restart context loss!
    let mut promoted_in_place_t2 = false;
    if hooks.escalated_early
        && !hooks.aborted_by_error
        && !hooks.stopped_externally_flag
        && hooks.aborted_by_ban.is_none()
        && hooks.aborted_by_hold.is_none()
        && !use_strong
        && intent.escalation_tier < 2
        && config.models.strong_model != config.models.fast_model
        && let Ok(st_cur) = broker.store().read_arc()
        && let Some(cur_ci) = st_cur.intents.get(&intent.id).cloned()
        && cur_ci.status == IntentStatus::Open
        && cur_ci.escalation_tier == 2
    {
        // Re-claim immediately on the same worker & attempt for warm in-place T2 continuation,
        // persisting the Tier-1 `LineageCapsule` onto the ledger and surfacing it in `messages[0]`!
        let mut reclaimed = cur_ci;
        if config.ablation.lineage_capsule
            && let Some(cap_hash) = crate::lineage::persist_capsule_for_attempt(
                &broker,
                &worker_id,
                &reclaimed,
                Some(&attempt_id),
                &hooks.attempt_trace,
                IntentStatus::Open,
                &hooks.final_worker_text,
                hooks.settlement_summary.as_deref(),
                now_ms(),
            )
        {
            reclaimed.lineage_capsule_hash = Some(cap_hash);
        }
        reclaimed.status = IntentStatus::Claimed;
        reclaimed.claimed_by = Some(worker_id.clone());
        reclaimed.active_attempt_id = Some(attempt_id.clone());
        reclaimed.fast_settlement_only = false;
        reclaimed.lease_expires_at_ms = Some(now_ms().saturating_add(WORKER_INTENT_LEASE_MS));
        if broker
            .store()
            .upsert_intent(ActorRole::Runtime, &worker_id, reclaimed.clone())
            .is_ok()
        {
            promoted_in_place_t2 = true;
            hooks.escalated_early = false;
            hooks.worker_finished_cleanly = false;
            if config.ablation.lineage_capsule
                && let Some(cap_prompt) = crate::lineage::lineage_prompt(&broker, &reclaimed)
                && let Some(LlmMessage::User { content }) = messages.first_mut()
                && !content.contains("[LINEAGE CAPSULE")
            {
                content.push_str(&format!(
                    "\n\n[LINEAGE CAPSULE — what earlier attempts on this line already did; do not repeat it]\n{cap_prompt}"
                ));
            }
            messages.push(LlmMessage::User {
                content: format!(
                    "[HOLMES-CTRL:{}] [IN-PLACE TIER-2 PROMOTION — WARM CONTEXT PRESERVED]\n\
                     Escalated in-place to Tier-2 specialist (`{}`) with full multi-turn wire history intact. Execute up to 4 decisive verification/experiment turns and settle via `complete_intent`.",
                    hooks.control_nonce, config.models.strong_model
                ),
            });
            prefix_cache_key.model_route = format!(
                "{}:{}",
                config.models.strong_provider.provider_name(),
                config.models.strong_model
            );
            hooks.prompt_cache_key = Some(prefix_cache_key.to_cache_key_string());
            let t2_cfg = TurnRunnerConfig {
                broker: broker.clone(),
                usage: Some(Arc::clone(&usage)),
                actor_role: ActorRole::Worker,
                actor_id: worker_id.clone(),
                system,
                priority_lane: PriorityLane::BackgroundYielding { lead_inflight },
                model_route: ModelRoute::Single {
                    provider: Arc::clone(&config.models.strong_provider),
                    model: config.models.strong_model.clone(),
                },
                operational_gate: OperationalGate::WaitWhilePaused,
                trace: worker_trace,
                fallback_trace: None,
                lease_lost: Some(lease_guard.lease_lost_flag()),
                max_tool_output_chars: worker_tuning.max_tool_output_chars,
                batch_cancel_error_json: "{\"error\":\"skipped: mission stopped or lease lost\"}",
                active_phase: PhaseSpec {
                    initial_turn_budget: 4,
                    token_budget: Some(worker_token_budget),
                    temperature: Some(0.2),
                    token_policy: TokenEscalationPolicy::worker_active(),
                    rate_limit_retry: None,
                    idle_timeout: effective_stream_idle_timeout(),
                    max_wall: effective_worker_max_wall(),
                    enable_sliding_compaction: true,
                    user_delta_cb: None,
                },
                settlement_phase: Some(SettlementSpec {
                    turn_budget: 2,
                    temperature: Some(0.1),
                    token_policy: TokenEscalationPolicy::worker_settlement(),
                    idle_timeout: effective_stream_idle_timeout(),
                    max_wall: effective_worker_max_wall(),
                    trace_phase_label: Some("settlement"),
                }),
            };
            outcome = holmes_runtime::with_active_attempt_id(
                attempt_id.clone(),
                crate::lineage::with_active_attempt_metrics(
                    attempt_metrics.clone(),
                    Box::pin(TurnRunner::run(
                        t2_cfg,
                        &mut messages,
                        &mut cancel_rx,
                        &mut hooks,
                    )),
                ),
            )
            .await;
        }
    }
    let use_strong = use_strong || promoted_in_place_t2;
    if matches!(
        outcome.active_stop,
        PhaseStopReason::Cancelled | PhaseStopReason::OperationalNotActive(_)
    ) || matches!(
        outcome.settlement_stop,
        Some(PhaseStopReason::Cancelled | PhaseStopReason::OperationalNotActive(_))
    ) {
        hooks.stopped_externally_flag = true;
    }

    let aborted_by_error = hooks.aborted_by_error;
    let stopped_externally_flag = hooks.stopped_externally_flag;
    let last_llm_error = hooks.last_llm_error;
    let final_worker_text = hooks.final_worker_text;
    let settlement_summary = hooks.settlement_summary;
    let worker_finished_cleanly = hooks.worker_finished_cleanly;
    let escalated_early = hooks.escalated_early;
    let aborted_by_ban = hooks.aborted_by_ban;
    let aborted_by_hold = hooks.aborted_by_hold;
    let self_recorded_prims = hooks.self_recorded_prims;
    let attempt_proposed_finding_ids = hooks.attempt_proposed_finding_ids;
    let attempt_trace = hooks.attempt_trace;

    let attach_capsule = |target: &mut Intent, status: IntentStatus, summary: Option<&str>| {
        if config.ablation.lineage_capsule
            && let Some(hash) = crate::lineage::persist_capsule_for_attempt(
                &broker,
                &worker_id,
                target,
                Some(&attempt_id),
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
                    *ci = build_next(ci);
                }),
            Ok(Some(_))
        )
    };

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
    } else if let Some(ref reason) = aborted_by_hold
        && let Ok(cur_st) = broker.store().read_arc()
        && let Some(cur_int) = cur_st.intents.get(&intent.id)
        && cur_int.status == IntentStatus::Claimed
        && cur_int.claimed_by.as_deref() == Some(worker_id.as_str())
        && settle_with_cas(Box::new(move |ci| {
            let mut held = ci.clone();
            held.status = IntentStatus::HoldDeferred;
            held.deferred_by_focus = false;
            held.hold_reason = Some(
                "Deferred by transient PendingChatHold; auto-reopens if hold is released".into(),
            );
            held.claimed_by = None;
            held.lease_expires_at_ms = None;
            held.parked_by_guard = false;
            held.fast_settlement_only = false;
            held
        }))
    {
        record_system_reply(
            &broker,
            format!(
                "⏸️ Worker `{worker_id}` deferred intent `{}` under PendingChatHold: {reason}",
                intent.id
            ),
        );
    }

    abort_cleanup_guard.clear_active_intent();
    if *cancel_rx.borrow() || stopped_externally_flag {
        let _ = settle_with_cas(Box::new(|ci| {
            let mut reopened = ci.clone();
            reopened.status = IntentStatus::Open;
            reopened.claimed_by = None;
            reopened.lease_expires_at_ms = None;
            reopened.parked_by_guard = false;
            reopened
        }));
        let (attempt_usage, _) = attempt_metrics.snapshot();
        if let Ok(st) = broker.store().read_arc()
            && let Some(att) = st.attempts.get(&attempt_id)
            && !att.status.is_terminal()
        {
            let attributed = query_attempt_executions_fast(broker.store(), &st, &attempt_id);
            let tool_call_count = attempt_trace.calls().len().max(attributed.len()) as u32;
            let _ = broker.store().finish_attempt(
                ActorRole::Worker,
                &worker_id,
                &attempt_id,
                holmes_kernel::AttemptOutcome::Aborted,
                attempt_usage,
                tool_call_count,
                None,
            );
        }
        abort_cleanup_guard.disarm();
        return WorkerAttemptOutcome {
            worker_id,
            intent_id: intent.id,
            intent_kind: intent.kind,
            sticky_branch,
            consecutive_errors,
            backoff: None,
        };
    }

    let mut backoff = None;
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
        backoff = Some(Duration::from_millis(backoff_ms));
    } else if let Ok(cur_st) = broker.store().read_arc()
        && let Some(cur_int) = cur_st.intents.get(&intent.id)
        && cur_int.status == IntentStatus::Claimed
        && cur_int.claimed_by.as_deref() == Some(worker_id.as_str())
    {
        if crate::tools::intent_should_settle_as_hold_deferred(
            &cur_st,
            cur_int,
            &worker_id,
            Some(attempt_start_rev),
            Some(&attempt_proposed_finding_ids),
        ) {
            let _ = settle_with_cas(Box::new(move |ci| {
                let mut held = ci.clone();
                held.status = IntentStatus::HoldDeferred;
                held.deferred_by_focus = false;
                held.hold_reason = Some(
                    "Deferred by transient PendingChatHold; auto-reopens if hold is released"
                        .into(),
                );
                held.claimed_by = None;
                held.lease_expires_at_ms = None;
                held.parked_by_guard = false;
                held.fast_settlement_only = false;
                held
            }));
        } else if config.ablation.falsification_gate {
            // Layer 1 (#108): If this worker attempt recorded or appended at least one live,
            // non-falsified on-chain Finding backed by registered artifacts, synthesize a
            // kernel-validated `SettlementVerdict::Broken` instead of mislabeling the productive
            // attempt `Exhausted` (which would trigger redundant Strategist continuation churn).
            let auto_broken = {
                let resolve_live_primary = |start_id: &str| -> Option<String> {
                    let mut cur = start_id;
                    for _ in 0..4 {
                        let f = cur_st.findings.get(cur)?;
                        if f.status != FindingStatus::Rejected {
                            return Some(f.id.clone());
                        }
                        cur = f.signoff.as_ref()?.merged_into.as_deref()?;
                    }
                    None
                };

                let mut matched_fids = BTreeSet::new();
                for raw_id in &attempt_proposed_finding_ids {
                    if let Some(live_id) = resolve_live_primary(raw_id) {
                        matched_fids.insert(live_id);
                    }
                }
                for f in cur_st.findings.values() {
                    let created_in_attempt =
                        f.proposed_at_revision > attempt_start_rev && f.proposed_by == worker_id;
                    let appended_in_attempt = f.instances.iter().any(|inst| {
                        inst.proposed_at_revision > attempt_start_rev
                            && inst.proposed_by == worker_id
                    });
                    if (created_in_attempt || appended_in_attempt)
                        && let Some(live_id) = resolve_live_primary(&f.id)
                    {
                        matched_fids.insert(live_id);
                    }
                }

                let mut valid_fids = BTreeSet::new();
                let mut ev_hashes = BTreeSet::new();
                let mut verified_prim_candidates = BTreeSet::new();
                let mut any_verified_finding = false;
                for fid in matched_fids {
                    let Some(f) = cur_st.findings.get(&fid) else {
                        continue;
                    };
                    if f.status == FindingStatus::Rejected {
                        continue;
                    }
                    let last_falsified = f.verifications.last().is_some_and(|r| {
                        r.outcome == holmes_kernel::VerificationOutcome::Falsified
                    });
                    if f.status == FindingStatus::Candidate && last_falsified {
                        continue;
                    }
                    if matches!(f.status, FindingStatus::Verified | FindingStatus::Signed) {
                        any_verified_finding = true;
                        verified_prim_candidates.extend(f.primitive_ids.iter().cloned());
                    }
                    for h in &f.artifact_hashes {
                        if ev_hashes.len() < 32 && cur_st.artifacts.contains_key(h) {
                            ev_hashes.insert(h.clone());
                        }
                    }
                    for inst in &f.instances {
                        if inst.proposed_at_revision > attempt_start_rev
                            && inst.proposed_by == worker_id
                        {
                            for h in &inst.artifact_hashes {
                                if ev_hashes.len() < 32 && cur_st.artifacts.contains_key(h) {
                                    ev_hashes.insert(h.clone());
                                }
                            }
                        }
                    }
                    valid_fids.insert(fid);
                }
                if any_verified_finding {
                    verified_prim_candidates.extend(self_recorded_prims.iter().cloned());
                }

                if !valid_fids.is_empty() && !ev_hashes.is_empty() {
                    let cand_verdict = holmes_kernel::SettlementVerdict::Broken {
                        finding_ids: valid_fids.clone(),
                        evidence_hashes: ev_hashes.clone(),
                    };
                    cur_st
                        .validate_settlement_verdict(
                            ActorRole::Worker,
                            cur_int,
                            &cand_verdict,
                            worker_tuning.max_open_seams_per_verdict,
                        )
                        .ok()
                        .map(|_| {
                            (
                                cand_verdict,
                                None,
                                valid_fids,
                                ev_hashes,
                                verified_prim_candidates,
                            )
                        })
                } else {
                    // `v4.5` Wave 1B: Evaluate non-Broken mechanical 0-token `AttemptWireReceipt`
                    // outcomes (completed RefutesHypothesis DifferentialExperiment -> Narrowed,
                    // 100% ownerless 403/422 -> Opaque(MissingOwnerControl), or 100% outer-gate
                    // 429/503 -> Opaque(WafOrRateLimit)).
                    let wire_receipt = holmes_kernel::AttemptWireReceipt::from_case_state(
                        &cur_st,
                        &attempt_id,
                        &intent.id,
                        &attempt_proposed_finding_ids,
                    );
                    wire_receipt
                        .try_mechanical_zero_token_verdict(&cur_st, cur_int)
                        .and_then(|(mech_verdict, mech_summary, mech_hashes)| {
                            cur_st
                                .validate_settlement_verdict(
                                    ActorRole::Worker,
                                    cur_int,
                                    &mech_verdict,
                                    worker_tuning.max_open_seams_per_verdict,
                                )
                                .ok()
                                .map(|_| {
                                    (
                                        mech_verdict,
                                        Some(mech_summary),
                                        BTreeSet::new(),
                                        mech_hashes,
                                        BTreeSet::new(),
                                    )
                                })
                        })
                }
            };

            if let Some((
                auto_verdict,
                mech_custom_summary,
                valid_fids,
                ev_hashes,
                prims_to_verify,
            )) = auto_broken
            {
                for pid in prims_to_verify {
                    if let Some(existing_p) = cur_st.primitives.get(&pid)
                        && !existing_p.invalidated
                        && !existing_p.verified
                    {
                        let mut upgraded = existing_p.clone();
                        upgraded.verified = true;
                        let _ = broker.store().record_primitive(
                            ActorRole::Worker,
                            &worker_id,
                            upgraded,
                        );
                    }
                }
                let joined = valid_fids
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let auto_summary = if let Some(ms) = mech_custom_summary {
                    ms
                } else {
                    match settlement_summary
                        .as_deref()
                        .or_else(|| {
                            (!final_worker_text.trim().is_empty())
                                .then_some(final_worker_text.as_str())
                        })
                        .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                        .map(|l| preview_chars(l.trim(), 200))
                    {
                        Some(cp) => format!(
                            "[AUTO-SETTLED Broken: {joined}] {cp} (residual surfaces tracked by EndpointCoverage)"
                        ),
                        None => format!(
                            "[AUTO-SETTLED Broken: {joined}] Confirmed on-chain finding(s); residual unprobed surfaces remain tracked by EndpointCoverage."
                        ),
                    }
                };
                let target_auto_status = match &auto_verdict {
                    holmes_kernel::SettlementVerdict::Opaque { blocker, .. } => {
                        if blocker.is_transient() && cur_int.attempt_count < 2 {
                            IntentStatus::Open
                        } else {
                            IntentStatus::Exhausted
                        }
                    }
                    holmes_kernel::SettlementVerdict::GateBlocked { .. } => IntentStatus::Parked,
                    _ => IntentStatus::Completed,
                };
                let mut probe_done = cur_int.clone();
                attach_capsule(&mut probe_done, target_auto_status, Some(&auto_summary));
                let cap_hash = probe_done.lineage_capsule_hash.clone();
                let (mech_usage, mech_tools) = attempt_metrics.snapshot();
                let mech_tool_calls = (attempt_trace.calls().len() as u32).max(mech_tools).max(1);
                let fallback_surf = cur_int.target.clone().unwrap_or_default();
                let fallback_ra = cur_int.risk_area.clone();
                let auto_verdict_cas = auto_verdict.clone();
                let ev_hashes_cas = ev_hashes.clone();
                let auto_summary_cas = auto_summary.clone();
                let cap_hash_cas = cap_hash.clone();
                let attempt_id_cas = attempt_id.clone();
                let intent_id_cas = intent.id.clone();
                let worker_id_cas = worker_id.clone();
                let committed_atomically = matches!(
                    broker.store().commit_attempt_settlement_cas(
                        ActorRole::Worker,
                        &worker_id,
                        |live_st| {
                            let ci = live_st.intents.get(&intent_id_cas)?;
                            let mut next = ci.clone();
                            let (next_status, att_outcome) = match &auto_verdict_cas {
                                holmes_kernel::SettlementVerdict::Opaque { blocker, .. } => {
                                    if blocker.is_transient() && ci.attempt_count < 2 {
                                        next.escalation_tier = ci.escalation_tier.max(1);
                                        (
                                            IntentStatus::Open,
                                            holmes_kernel::AttemptOutcome::Escalated,
                                        )
                                    } else {
                                        (
                                            IntentStatus::Exhausted,
                                            holmes_kernel::AttemptOutcome::Exhausted,
                                        )
                                    }
                                }
                                holmes_kernel::SettlementVerdict::GateBlocked { .. } => {
                                    (IntentStatus::Parked, holmes_kernel::AttemptOutcome::Parked)
                                }
                                _ => (
                                    IntentStatus::Completed,
                                    holmes_kernel::AttemptOutcome::Completed,
                                ),
                            };
                            next.status = next_status;
                            next.claimed_by = None;
                            next.lease_expires_at_ms = None;
                            next.parked_by_guard = false;
                            next.fast_settlement_only = false;
                            next.attempt_count = ci.attempt_count.saturating_add(1);
                            next.settlement_verdict = Some(auto_verdict_cas.clone());
                            next.evidence_artifact_hashes
                                .extend(ev_hashes_cas.iter().cloned());
                            next.outcome_summary = Some(preview_chars(&auto_summary_cas, 460));
                            if cap_hash_cas.is_some() {
                                next.lineage_capsule_hash = cap_hash_cas.clone();
                            }
                            next.tactical_phase = live_st.derive_tactical_phase(&next);
                            let evidence_links = crate::tools::derive_settlement_evidence_links(
                                live_st,
                                &attempt_id_cas,
                                Some(&auto_verdict_cas),
                                &[],
                                &fallback_surf,
                                fallback_ra.as_deref(),
                            );
                            Some(holmes_kernel::AttemptSettlementCommit {
                                attempt_id: attempt_id_cas.clone(),
                                intent_id: intent_id_cas.clone(),
                                lease_owner: worker_id_cas.clone(),
                                intent_after: next,
                                attempt_outcome: att_outcome,
                                usage: mech_usage,
                                tool_call_count: mech_tool_calls,
                                capsule_hash: cap_hash_cas.clone(),
                                risk_coverage: Vec::new(),
                                axes_evaluated: Vec::new(),
                                dead_ends: Vec::new(),
                                gaps: Vec::new(),
                                deferred_directions: Vec::new(),
                                blocked_edges: Vec::new(),
                                anomaly_leads: Vec::new(),
                                recon_notes: Vec::new(),
                                evidence_links,
                            })
                        },
                    ),
                    Ok(Some(_))
                );
                if !committed_atomically {
                    let _ = settle_with_cas(Box::new(move |ci| {
                        let mut next = ci.clone();
                        next.status = match &auto_verdict {
                            holmes_kernel::SettlementVerdict::Opaque { blocker, .. } => {
                                if blocker.is_transient() && ci.attempt_count < 2 {
                                    next.escalation_tier = ci.escalation_tier.max(1);
                                    IntentStatus::Open
                                } else {
                                    IntentStatus::Exhausted
                                }
                            }
                            holmes_kernel::SettlementVerdict::GateBlocked { .. } => {
                                IntentStatus::Parked
                            }
                            _ => IntentStatus::Completed,
                        };
                        next.claimed_by = None;
                        next.lease_expires_at_ms = None;
                        next.parked_by_guard = false;
                        next.fast_settlement_only = false;
                        next.attempt_count = ci.attempt_count.saturating_add(1);
                        next.settlement_verdict = Some(auto_verdict.clone());
                        next.evidence_artifact_hashes
                            .extend(ev_hashes.iter().cloned());
                        next.outcome_summary = Some(preview_chars(&auto_summary, 460));
                        if cap_hash.is_some() {
                            next.lineage_capsule_hash = cap_hash.clone();
                        }
                        next
                    }));
                }
            } else {
                let mut probe_next = cur_int.clone();
                let planned_status = if !use_strong && cur_int.escalation_tier < 2 {
                    IntentStatus::Open
                } else {
                    IntentStatus::Exhausted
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
                let budget_turns = active_turn_budget;
                let _ = settle_with_cas(Box::new(move |ci| {
                    let mut next = ci.clone();
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;
                    next.parked_by_guard = false;
                    if !use_strong && ci.escalation_tier < 2 {
                        next.status = IntentStatus::Open;
                        next.attempt_count = ci.attempt_count.saturating_add(1);
                        next.escalation_tier = 2;
                        next.fast_settlement_only = false;
                        let checkpoint = settle_sum_cl
                            .as_deref()
                            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                            .map(|l| preview_chars(l.trim(), 180));
                        next.outcome_summary = Some(match checkpoint {
                            Some(cp) => format!(
                                "Tier-1 worker `{worker_id_cl}` exited without valid SettlementVerdict after {budget_turns}-turn budget ({cp}); escalated to Tier-2 specialist."
                            ),
                            None => format!(
                                "Tier-1 worker `{worker_id_cl}` exited without valid SettlementVerdict; escalated to Tier-2 specialist."
                            ),
                        });
                    } else {
                        next.status = IntentStatus::Exhausted;
                        next.attempt_count = ci.attempt_count.saturating_add(1);
                        next.fast_settlement_only = false;
                        let checkpoint = settle_sum_cl
                            .as_deref()
                            .or_else(|| {
                                (!final_txt_cl.trim().is_empty()).then_some(final_txt_cl.as_str())
                            })
                            .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
                            .map(|l| preview_chars(l.trim(), 240));
                        next.outcome_summary = Some(match checkpoint {
                            Some(cp) => format!(
                                "[EXHAUSTED after {budget_turns} turns without valid SettlementVerdict] {cp}"
                            ),
                            None => {
                                "Worker exited without valid SettlementVerdict under falsification_gate"
                                    .into()
                            }
                        });
                    }
                    if cap_hash.is_some() {
                        next.lineage_capsule_hash = cap_hash.clone();
                    }
                    next
                }));
            }
        } else {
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
            let budget_turns = active_turn_budget;
            let _ = settle_with_cas(Box::new(move |ci| {
                let mut next = ci.clone();
                next.claimed_by = None;
                next.lease_expires_at_ms = None;
                next.parked_by_guard = false;
                if !worker_finished_cleanly && !use_strong && ci.escalation_tier < 2 {
                    next.status = IntentStatus::Open;
                    next.attempt_count = ci.attempt_count.saturating_add(1);
                    next.escalation_tier = 2;
                    next.fast_settlement_only = false;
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

    if config.ablation.lineage_capsule && !attempt_trace.is_empty() {
        let capsule_target = broker.store().read_arc().ok().and_then(|cur_st| {
            let cur_int = cur_st.intents.get(&intent.id)?;
            let untouched = cur_int.lineage_capsule_hash == intent.lineage_capsule_hash;
            let is_closed = !matches!(
                cur_int.status,
                IntentStatus::Open | IntentStatus::Claimed | IntentStatus::HoldDeferred
            );
            let is_escalated_open = escalated_early
                && cur_int.status == IntentStatus::Open
                && cur_int.escalation_tier >= 2
                && cur_int.claimed_by.is_none();
            (untouched && (is_closed || is_escalated_open)).then(|| cur_int.clone())
        });
        if let Some(capsule_target) = capsule_target
            && let Some(hash) = crate::lineage::persist_capsule_for_attempt(
                &broker,
                &worker_id,
                &capsule_target,
                Some(&attempt_id),
                &attempt_trace,
                capsule_target.status,
                &final_worker_text,
                settlement_summary.as_deref(),
                now_ms(),
            )
        {
            for _ in 0..6 {
                let Ok(cur_st) = broker.store().read_arc() else {
                    break;
                };
                let Some(cur_int) = cur_st.intents.get(&intent.id) else {
                    break;
                };
                let is_closed = !matches!(
                    cur_int.status,
                    IntentStatus::Open | IntentStatus::Claimed | IntentStatus::HoldDeferred
                );
                let is_escalated_open = escalated_early
                    && cur_int.status == IntentStatus::Open
                    && cur_int.escalation_tier >= 2
                    && cur_int.claimed_by.is_none();
                if cur_int.lineage_capsule_hash != intent.lineage_capsule_hash
                    || !(is_closed || is_escalated_open)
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

    let (attempt_usage, _) = attempt_metrics.snapshot();
    if let Ok(st_check) = broker.store().read_arc()
        && let Some(att) = st_check.attempts.get(&attempt_id)
        && !att.status.is_terminal()
    {
        let attributed = query_attempt_executions_fast(broker.store(), &st_check, &attempt_id);
        let tool_call_count = attempt_trace.calls().len().max(attributed.len()) as u32;
        let cur_int_opt = st_check.intents.get(&intent.id);
        let final_capsule_hash = cur_int_opt
            .and_then(|ci| ci.lineage_capsule_hash.clone())
            .filter(|ch| Some(ch.as_str()) != intent.lineage_capsule_hash.as_deref());
        let attempt_outcome = if aborted_by_ban.is_some() || aborted_by_hold.is_some() {
            holmes_kernel::AttemptOutcome::Aborted
        } else if aborted_by_error {
            holmes_kernel::AttemptOutcome::Failed
        } else if escalated_early {
            holmes_kernel::AttemptOutcome::Escalated
        } else {
            match cur_int_opt.map(|ci| (ci.status, ci.escalation_tier > intent.escalation_tier)) {
                Some((
                    IntentStatus::Completed | IntentStatus::Merged | IntentStatus::Pruned,
                    _,
                )) => holmes_kernel::AttemptOutcome::Completed,
                Some((IntentStatus::Parked | IntentStatus::HoldDeferred, _)) => {
                    holmes_kernel::AttemptOutcome::Parked
                }
                Some((IntentStatus::Open, true)) => holmes_kernel::AttemptOutcome::Escalated,
                Some((IntentStatus::Exhausted, _)) => holmes_kernel::AttemptOutcome::Exhausted,
                _ => holmes_kernel::AttemptOutcome::OutcomeUnknown,
            }
        };
        let _ = broker.store().finish_attempt(
            ActorRole::Worker,
            &worker_id,
            &attempt_id,
            attempt_outcome,
            attempt_usage,
            tool_call_count,
            final_capsule_hash,
        );
    }

    if let Ok(st_after) = broker.store().read_arc() {
        record_worker_attempt_experience_telemetry(
            &broker,
            &st_after,
            &attempt_id,
            &intent,
            &model_route_label,
            &mounted_playbooks,
            &mounted_card_ids,
            &pre_imported_cards,
            &final_worker_text,
            settlement_summary.as_deref(),
            &attempt_proposed_finding_ids,
            &attempt_trace,
            attempt_usage,
            attempt_started_at_ms,
            pre_risk_coverage_len,
            pre_penetration_evaluated,
            pre_bridged_gaps,
        );
        let made_prim_call = attempt_trace
            .calls()
            .iter()
            .any(|c| c.ok && matches!(c.tool.as_str(), "record_primitive" | "save_auth_profile"));
        let unlocked_prims = st_after
            .primitives
            .iter()
            .filter(|(pid, prim)| {
                !prim.invalidated
                    && (self_recorded_prims.contains(pid.as_str())
                        || (made_prim_call
                            && prim.recorded_at_revision > attempt_start_rev
                            && intent.target.as_deref().is_none_or(|it| {
                                prim.target == it
                                    || it == "*"
                                    || prim.target == "*"
                                    || prim
                                        .target
                                        .trim_end_matches('/')
                                        .eq_ignore_ascii_case(it.trim_end_matches('/'))
                            }))
                        || attempt_trace.calls().iter().any(|c| {
                            c.tool == "record_primitive"
                                && (c.args.contains(pid.as_str()) || c.gist.contains(pid.as_str()))
                        }))
            })
            .map(|(pid, _)| pid.clone())
            .collect();
        let recent_calls = attempt_trace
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
        let has_sticky_seam_child = st_after.intents.values().any(|cand| {
            cand.status == IntentStatus::Open
                && cand.parent_intent_id.as_deref() == Some(intent.id.as_str())
                && matches!(
                    &cand.affinity,
                    holmes_kernel::IntentAffinity::Sticky { worker_id: wid } if wid == &worker_id
                )
        });
        let keep_browser_warm = has_sticky_seam_child
            || (config.ablation.lineage_capsule
                && next_sticky.target.is_some()
                && st_after
                    .next_claimable_intents(&worker_id, now_ms(), 8)
                    .iter()
                    .any(|cand| {
                        cand.target == next_sticky.target
                            && is_sticky_continuation(&next_sticky, cand)
                    }));
        sticky_branch = Some(next_sticky);
        if !keep_browser_warm {
            broker.browser_manager().close_actor_slots(&worker_id).await;
            executor
                .mcp()
                .close_actor_chrome_hook_slots(&st_after.case_id, &worker_id)
                .await;
        }
    }
    abort_cleanup_guard.disarm();

    WorkerAttemptOutcome {
        worker_id,
        intent_id: intent.id,
        intent_kind: intent.kind,
        sticky_branch,
        consecutive_errors,
        backoff,
    }
}

fn extract_palace_citations(text: &str, out: &mut BTreeSet<String>) {
    let mut rest = text;
    while let Some(idx) = rest.find("[palace:") {
        let after = &rest[idx + "[palace:".len()..];
        if let Some(end) = after.find(']') {
            let cid = after[..end].trim();
            if !cid.is_empty()
                && cid.len() <= 128
                && cid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
            {
                out.insert(cid.to_string());
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_worker_attempt_experience_telemetry(
    broker: &RuntimeBroker,
    st_after: &CaseState,
    attempt_id: &str,
    intent: &Intent,
    model_route: &str,
    mounted_playbooks: &[(String, String)],
    mounted_card_ids: &BTreeSet<String>,
    pre_imported_cards: &BTreeSet<String>,
    final_worker_text: &str,
    settlement_summary: Option<&str>,
    attempt_proposed_finding_ids: &BTreeSet<String>,
    attempt_trace: &crate::lineage::AttemptTrace,
    attempt_usage: holmes_kernel::AttemptTokenUsage,
    attempt_started_at_ms: u64,
    pre_risk_coverage_len: usize,
    pre_penetration_evaluated: usize,
    pre_bridged_gaps: usize,
) {
    let Some(evo_store) = broker.evolution_store() else {
        return;
    };
    let mut explicitly_cited_card_ids: BTreeSet<String> = st_after
        .imported_cards
        .keys()
        .filter(|cid| !pre_imported_cards.contains(*cid))
        .cloned()
        .collect();
    extract_palace_citations(final_worker_text, &mut explicitly_cited_card_ids);
    if let Some(ss) = settlement_summary {
        extract_palace_citations(ss, &mut explicitly_cited_card_ids);
    }
    if let Some(ci) = st_after.intents.get(&intent.id)
        && let Some(ref os) = ci.outcome_summary
    {
        extract_palace_citations(os, &mut explicitly_cited_card_ids);
    }
    if let Some(att) = st_after.attempts.get(attempt_id) {
        explicitly_cited_card_ids.extend(att.explicitly_cited_card_ids.iter().cloned());
    }

    let attributed_execs = query_attempt_executions_fast(broker.store(), st_after, attempt_id);
    let attributed_art_hashes: BTreeSet<String> = attributed_execs
        .iter()
        .flat_map(|e| e.artifact_hashes.iter().cloned())
        .collect();

    let post_risk_cov = st_after.risk_coverage.len();
    let post_pen_eval = st_after
        .penetration_ledger
        .values()
        .filter(|r| {
            matches!(
                r.depth,
                holmes_kernel::PenetrationDepth::HandlerReached
                    | holmes_kernel::PenetrationDepth::Evaluated
            )
        })
        .count();
    let coverage_delta = (post_risk_cov.saturating_sub(pre_risk_coverage_len)
        + post_pen_eval.saturating_sub(pre_penetration_evaluated)) as u32;
    let post_bridged_gaps = st_after
        .gaps
        .values()
        .filter(|g| g.status == holmes_kernel::GapStatus::Bridged)
        .count();
    let unlocked_gap_count = post_bridged_gaps.saturating_sub(pre_bridged_gaps) as u32;
    let duplicate_probe_count = attempt_trace
        .calls()
        .iter()
        .filter(|c| c.gist.contains("dedup_cached"))
        .count() as u32;
    let elapsed_ms = now_ms().saturating_sub(attempt_started_at_ms);

    let mut any_signed = false;
    let mut any_verified = false;
    let mut any_candidate = false;
    let mut any_falsified = false;
    let mut pending_async = false;
    for f in st_after.findings.values() {
        let belongs = f.attempt_id.as_deref() == Some(attempt_id)
            || attempt_proposed_finding_ids.contains(&f.id)
            || (f.attempt_id.is_none()
                && !attributed_art_hashes.is_empty()
                && !f.artifact_hashes.is_disjoint(&attributed_art_hashes));
        if !belongs {
            continue;
        }
        if matches!(
            f.verification,
            holmes_kernel::VerificationSpec::AsyncOob { .. }
                | holmes_kernel::VerificationSpec::AsyncStatePoll { .. }
        ) || f
            .verifications
            .last()
            .is_some_and(|r| r.outcome == holmes_kernel::VerificationOutcome::PendingAsyncOob)
        {
            pending_async = true;
        }
        match f.status {
            FindingStatus::Signed => any_signed = true,
            FindingStatus::Verified => any_verified = true,
            FindingStatus::Candidate => {
                if f.verifications
                    .last()
                    .is_some_and(|r| r.outcome == holmes_kernel::VerificationOutcome::Falsified)
                {
                    any_falsified = true;
                } else {
                    any_candidate = true;
                }
            }
            FindingStatus::Rejected => {}
        }
    }
    let verified_signed_outcome = if any_signed {
        Some("signed".to_string())
    } else if any_verified {
        Some("verified".to_string())
    } else if !pending_async && !any_candidate && any_falsified {
        Some("falsified".to_string())
    } else {
        None
    };

    let mut target_features = std::collections::BTreeMap::new();
    target_features.insert(
        "intent_kind".into(),
        format!("{:?}", intent.kind).to_ascii_lowercase(),
    );
    if let Some(ref ra) = intent.risk_area {
        target_features.insert("risk_area".into(), ra.clone());
    }
    // `WS3`: Record calibrated Bandit treatment/control propensity score whenever Bandit holdout is active.
    let evo_snap_opt = evo_store.load_snapshot().ok();
    let bandit_pinned = evo_snap_opt
        .as_ref()
        .and_then(|s| s.bandit_snapshot.as_ref())
        .map(|b| &b.pinned_playbook_ids);
    let bandit_active = evo_snap_opt
        .as_ref()
        .and_then(|s| s.bandit_snapshot.as_ref())
        .is_some_and(|b| b.mature_attempts > 0);
    if bandit_active {
        let prop = if mounted_playbooks.is_empty() {
            holmes_kernel::BANDIT_EPSILON_HOLDOUT
        } else if mounted_playbooks
            .iter()
            .all(|(pid, _)| bandit_pinned.is_some_and(|set| set.contains(pid)))
        {
            1.0
        } else {
            1.0 - holmes_kernel::BANDIT_EPSILON_HOLDOUT
        };
        target_features.insert("propensity_score".into(), format!("{prop:.4}"));
    }

    let mut assets_to_emit: Vec<(String, String)> = mounted_playbooks.to_vec();
    for cid in &explicitly_cited_card_ids {
        if assets_to_emit.iter().any(|(id, _)| id == cid) {
            continue;
        }
        let digest = st_after
            .imported_cards
            .get(cid)
            .map(|card| {
                let bytes = serde_json::to_vec(card).unwrap_or_default();
                blake3::hash(&bytes).to_hex().to_string()
            })
            .unwrap_or_else(|| blake3::hash(cid.as_bytes()).to_hex().to_string());
        assets_to_emit.push((cid.clone(), digest));
    }
    if assets_to_emit.is_empty() {
        assets_to_emit.push((
            holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.to_string(),
            blake3::hash(holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.as_bytes())
                .to_hex()
                .to_string(),
        ));
    }

    let telem_store = holmes_kernel::ExperienceTelemetryStore::new(evo_store.directory());
    let recorded_at_ms = now_ms();
    let mission_phase = format!("{:?}", intent.kind).to_ascii_lowercase();
    for (asset_id, content_digest) in assets_to_emit {
        let rec = holmes_kernel::ExperienceTelemetry {
            asset_id,
            content_digest,
            case_id: st_after.case_id.clone(),
            attempt_id: attempt_id.to_string(),
            intent_id: intent.id.clone(),
            model_route: model_route.to_string(),
            target_features: target_features.clone(),
            mission_phase: mission_phase.clone(),
            mounted_card_ids: mounted_card_ids.clone(),
            explicitly_cited_card_ids: explicitly_cited_card_ids.clone(),
            coverage_delta,
            unlocked_gap_count,
            duplicate_probe_count,
            token_cost: attempt_usage.total_tokens,
            elapsed_ms,
            verified_signed_outcome: verified_signed_outcome.clone(),
            false_narrowed: false,
            pending_async,
            stage: "attempt_settled".into(),
            idempotency_key: None,
            recorded_at_ms,
        };
        let _ = telem_store.record_live(rec, false);
    }
    // Incrementally refresh SoftQuarantine / Bandit estimates on attempt settlement (`WS3`).
    let _ = evo_store
        .refresh_bandit_snapshot(recorded_at_ms, holmes_kernel::DEFAULT_DR_MATURITY_WINDOW_MS);
}
