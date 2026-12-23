//! Comprehensive native research toolset + MCP tool dispatch for `holmes-agent`.
//!
//! Every side-effecting tool executes through `RuntimeBroker` so Scope, Risk
//! Gate #1 approvals, and immutable BLAKE3 artifact capture are guaranteed
//! automatically without forcing the LLM to fill ceremony forms.

mod browser_auth;
mod cognition;
mod findings;
mod network;
mod policy_intel;
mod schemas;
mod web_surface;
mod workspace_exec;

pub use browser_auth::is_native_browser_tool;
pub use cognition::{
    build_risk_coverage_summary_json, contains_hard_captcha_solver_library,
    detect_semantic_duplicate_intent, is_prohibited_captcha_solver_execution,
    is_prohibited_captcha_solver_text,
};
#[cfg(test)]
pub(crate) use cognition::try_short_circuit_swarm_lead_probe;
pub use policy_intel::{
    detect_targetless_emergency_pause_chat, enforce_hygiene_and_operator_bans_on_open_queue,
    sync_operator_ban_rules,
};

pub(crate) use cognition::derive_settlement_evidence_links;
#[cfg(test)]
pub(crate) use cognition::detect_omnibus_exploitation_intent;
pub(crate) use findings::{
    auto_merge_duplicate_findings_in_ledger, build_compact_findings_batch_json,
    try_extract_step0_original_artifact_replay,
};
pub(crate) use policy_intel::{
    extract_operator_directives_and_bans, intent_should_settle_as_hold_deferred,
    operator_ban_reason_for_intent, pending_chat_hold_reason_for_intent,
    target_or_active_intent_under_pending_hold,
};
#[cfg(test)]
pub(crate) use web_surface::{discover_dynamic_frontend_chunks, extract_api_base_prefixes};

use crate::mcp::McpRegistry;
use crate::provider::ToolDefinition;
use crate::web_intel::WebIntelBackend;
use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, DenialKind, ExecutionRecord, ExecutionStatus, SurfaceProfile, VersionedObjectRef,
};
use holmes_runtime::RuntimeBroker;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex, OnceLock};
use uuid::Uuid;

/// Curated 13-tool offensive SPA + JS hook + HuntProxy subset exposed from embedded `chrome-hook`
/// to keep per-turn LLM tool schemas lean (~70% smaller than all 35 raw browser tools),
/// while `execute_mcp` still allows invoking any `chrome-hook` tool on demand.
pub const CURATED_CHROME_HOOK_TOOLS: &[&str] = &[
    "browser_launch",
    "browser_open_real",
    "browser_attach",
    "browser_navigate",
    "browser_snapshot_actions",
    "browser_action",
    "browser_eval",
    "browser_cookies_set",
    "browser_sitemap",
    "browser_network_dump",
    "browser_replay",
    "browser_request_dual",
    "browser_close",
];

#[derive(Clone, Debug)]
pub struct ToolContext {
    pub actor: ActorRole,
    pub actor_id: String,
    pub active_intent_id: Option<String>,
    pub surface_profile: Option<SurfaceProfile>,
    pub in_settlement_phase: bool,
    pub swarm_probe_count: Arc<AtomicUsize>,
}

impl Default for ToolContext {
    fn default() -> Self {
        Self {
            actor: ActorRole::Worker,
            actor_id: String::new(),
            active_intent_id: None,
            surface_profile: None,
            in_settlement_phase: false,
            swarm_probe_count: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ToolContext {
    pub fn new(
        actor: ActorRole,
        actor_id: impl Into<String>,
        active_intent_id: Option<String>,
    ) -> Self {
        Self {
            actor,
            actor_id: actor_id.into(),
            active_intent_id,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug)]
pub struct ToolExecutionOutput {
    pub content: String,
    pub is_error: bool,
    /// Set when `propose_finding` succeeded so the engine can trigger Independent Verifier.
    pub proposed_finding_id: Option<String>,
}

/// Optional mission-scoped custom tool extension (used e.g. by external
/// benchmark runners without polluting core security research toolsets).
#[async_trait]
pub trait ExtraToolHandler: Send + Sync {
    fn definition(&self) -> ToolDefinition;
    async fn execute(&self, ctx: &ToolContext, args: Value) -> ToolExecutionOutput;
}

#[derive(Clone)]
pub struct ToolExecutor {
    pub(super) broker: RuntimeBroker,
    pub(super) mcp: McpRegistry,
    pub(super) extra_tools: Vec<Arc<dyn ExtraToolHandler>>,
    /// Which Phase 4 subsystems this mission may use. A switched-off tool is absent
    /// from the toolset AND refused at execution time, so an ablation arm cannot reach
    /// it from memory.
    pub(super) ablation: crate::engine::AblationSwitches,
    /// Server-side search backend for `web_search` (`#90`). `None` means the key-free
    /// OSV / GitHub Advisories / NVD channel; the Case policy gates the tool either way.
    pub(super) web_intel: Option<Arc<dyn WebIntelBackend>>,
    /// When `true` inside `run_curator_pass_internal`, `execute_curate_findings` returns
    /// `reverify_queued` without spawning immediate verifiers so the pass dispatches stamped
    /// `verifier_model_label` verifiers once at pass end.
    pub(super) defer_curator_reverify: bool,
    /// When `true` inside `MissionEngine::start`, `GraphReactor` `E3` dispatches verifiers
    /// reactively via `subscribe_revision()`, suppressing detached `tokio::spawn` in `tools.rs`.
    pub(super) reactor_managed_verifiers: bool,
    /// Frozen per-mission `EvolutionSnapshot` (`#83`: tuning, playbooks, and global operators).
    pub(super) evolution_snapshot: Option<Arc<holmes_kernel::EvolutionSnapshot>>,
    /// Per-mission frozen & deterministically sorted `McpToolInfo` snapshot (`S2.2`): enabled only
    /// on mission-scoped `ToolExecutor` instances constructed in `GraphReactor::launch` so async MCP
    /// arrivals never mutate `[System + Tools]` KV Cache prefixes mid-mission, while reloading MCP
    /// takes effect on the next `MissionEngine::start`.
    pub(super) frozen_mcp_tools: Option<Arc<OnceLock<Vec<crate::mcp::McpToolInfo>>>>,
    /// Tracks intents that already received the 1-shot active-turn symmetric anti-masking nudge.
    pub(super) anti_masking_nudged_intents: Arc<Mutex<BTreeSet<String>>>,
    /// Tracks intents that already received the 1-shot mandatory physical axis reminder on `complete_intent`.
    pub(super) mandatory_axis_nudged_intents: Arc<Mutex<BTreeSet<String>>>,
    /// Tracks `(actor_id, finding_id)` pairs that already received the 1-shot dry-run body preview diagnostic.
    pub(super) dry_run_nudged_findings: Arc<Mutex<BTreeSet<String>>>,
    /// Tracks `(actor_id, finding_id)` pairs that already received the 1-shot endpoint/root-cause collision reminder.
    pub(super) finding_collision_nudges: Arc<Mutex<BTreeSet<String>>>,
}

pub const CANONICAL_RISK_AREAS: &[&str] = &[
    "idor_bac",
    "authn_session",
    "sqli",
    "xss",
    "ssrf",
    "cmdi",
    "path_traversal",
    "mass_assignment",
    "business_logic",
    "file_upload",
    "cors_misconfig",
    "info_leak",
    "crypto_protocol",
];

impl ToolExecutor {
    pub fn new(broker: RuntimeBroker, mcp: McpRegistry) -> Self {
        Self {
            broker,
            mcp,
            extra_tools: Vec::new(),
            ablation: crate::engine::AblationSwitches::v4_baseline(),
            web_intel: None,
            defer_curator_reverify: false,
            reactor_managed_verifiers: false,
            evolution_snapshot: None,
            frozen_mcp_tools: None,
            anti_masking_nudged_intents: Arc::new(Mutex::new(BTreeSet::new())),
            mandatory_axis_nudged_intents: Arc::new(Mutex::new(BTreeSet::new())),
            dry_run_nudged_findings: Arc::new(Mutex::new(BTreeSet::new())),
            finding_collision_nudges: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    pub fn with_evolution_snapshot(
        mut self,
        snapshot: Option<Arc<holmes_kernel::EvolutionSnapshot>>,
    ) -> Self {
        self.evolution_snapshot = snapshot;
        self
    }

    pub fn frozen_evolution_snapshot(&self) -> Option<&Arc<holmes_kernel::EvolutionSnapshot>> {
        self.evolution_snapshot.as_ref()
    }

    pub fn effective_evolution_snapshot(&self) -> holmes_kernel::EvolutionSnapshot {
        if let Some(ref snap) = self.evolution_snapshot {
            return (**snap).clone();
        }
        self.broker
            .evolution_store()
            .and_then(|es| es.load_snapshot().ok())
            .unwrap_or_else(holmes_kernel::EvolutionSnapshot::default_seeded)
    }

    pub fn effective_tuning(&self) -> holmes_kernel::EvolutionTuning {
        self.effective_evolution_snapshot().tuning
    }

    pub fn with_deferred_curator_reverify(mut self, defer: bool) -> Self {
        self.defer_curator_reverify = defer;
        self
    }

    pub fn with_reactor_managed_verifiers(mut self, managed: bool) -> Self {
        self.reactor_managed_verifiers = managed;
        self
    }

    /// Enable per-mission deterministic MCP tool-list freezing on this local `ToolExecutor`
    /// instance (pre-populating immediately if `self.mcp.all_tools_sync()` is already non-empty).
    pub fn with_per_mission_mcp_freeze(mut self) -> Self {
        let cell = OnceLock::new();
        let mut cur = self.mcp.all_tools_sync();
        if !cur.is_empty() {
            cur.sort_by(|a, b| (&a.server, &a.name).cmp(&(&b.server, &b.name)));
            let _ = cell.set(cur);
        }
        self.frozen_mcp_tools = Some(Arc::new(cell));
        self
    }

    /// Return deterministically sorted `(server, name)` MCP tools, freezing the first non-empty
    /// snapshot for the lifetime of a mission when `with_per_mission_mcp_freeze` is active.
    pub(super) fn effective_mcp_tools(&self) -> Vec<crate::mcp::McpToolInfo> {
        if let Some(ref cell) = self.frozen_mcp_tools {
            if let Some(frozen) = cell.get() {
                return frozen.clone();
            }
            let mut cur = self.mcp.all_tools_sync();
            if !cur.is_empty() {
                cur.sort_by(|a, b| (&a.server, &a.name).cmp(&(&b.server, &b.name)));
                let _ = cell.set(cur);
                if let Some(frozen) = cell.get() {
                    return frozen.clone();
                }
            }
            return Vec::new();
        }
        let mut cur = self.mcp.all_tools_sync();
        cur.sort_by(|a, b| (&a.server, &a.name).cmp(&(&b.server, &b.name)));
        cur
    }

    pub fn with_extra_tools(mut self, extra_tools: Vec<Arc<dyn ExtraToolHandler>>) -> Self {
        self.extra_tools = extra_tools;
        self
    }

    pub fn with_ablation(mut self, ablation: crate::engine::AblationSwitches) -> Self {
        self.ablation = ablation;
        self
    }

    /// Give `web_search` a provider-backed search channel (`#90`).
    pub fn with_web_intel(mut self, backend: Option<Arc<dyn WebIntelBackend>>) -> Self {
        self.web_intel = backend;
        self
    }

    pub fn broker(&self) -> &RuntimeBroker {
        &self.broker
    }

    pub fn mcp(&self) -> &McpRegistry {
        &self.mcp
    }

    /// Execution-layer role permission matrix (enforced fail-closed before MCP, extra tools, or native dispatch).
    pub fn is_tool_permitted_for_role(&self, role: ActorRole, tool_name: &str) -> bool {
        if matches!(role, ActorRole::Operator | ActorRole::Runtime) {
            return true;
        }
        if tool_name.starts_with("mcp__") {
            return matches!(
                role,
                ActorRole::Lead | ActorRole::Worker | ActorRole::Verifier
            );
        }
        if self
            .extra_tools
            .iter()
            .any(|extra| extra.definition().name == tool_name)
        {
            return matches!(role, ActorRole::Lead | ActorRole::Worker);
        }
        match role {
            ActorRole::Curator => {
                matches!(
                    tool_name,
                    "list_findings_detail"
                        | "fs_read"
                        | "curate_findings"
                        | "calibrate_origin_baseline"
                        | "record_risk_coverage"
                        | "code_graph_query"
                )
            }
            ActorRole::Strategist => matches!(
                tool_name,
                "fs_read"
                    | "read_endpoint_coverage"
                    | "dns_lookup"
                    | "calibrate_origin_baseline"
                    | "record_risk_coverage"
                    | "record_anomaly_lead"
                    | "search_traffic"
                    | "discover_asset"
                    | "record_primitive"
                    | "invalidate_primitive"
                    | "record_dead_end"
                    | "record_cognition_note"
                    | "upsert_intent"
                    | "govern_existing_intent"
                    | "dismiss_anomaly_lead"
                    | "upsert_goal"
                    | "upsert_gap"
                    | "upsert_product_model"
                    | "upsert_invariant"
                    | "upsert_hypothesis"
                    | "upsert_workflow_state_graph"
                    | "bind_capability_contract"
                    | "bind_prerequisite_set"
                    | "upsert_cross_origin_trust_edge"
                    | "defer_direction"
                    | "upsert_operator_action"
                    | "close_operator_action"
                    | "search_mind_palace"
                    | "query_estate_graph"
                    | "code_graph_query"
                    | "web_search"
                    | "web_fetch"
            ),
            ActorRole::Worker => {
                matches!(
                    tool_name,
                    "web_surface_probe"
                        | "http_request"
                        | "http_batch"
                        | "http_workflow"
                        | "crystallize_wire_plan"
                        | "run_differential_experiment"
                        | "auth_diff_probe"
                        | "browser_render"
                        | "diff_browser_wire_headers"
                        | "upsert_origin_transport_profile"
                        | "oob_probe"
                        | "dns_lookup"
                        | "calibrate_origin_baseline"
                        | "record_risk_coverage"
                        | "record_anomaly_lead"
                        | "dismiss_anomaly_lead"
                        | "search_traffic"
                        | "shell_exec"
                        | "fs_read"
                        | "fs_write"
                        | "fs_list"
                        | "fs_search"
                        | "crystallize_tool"
                        | "run_crystallized_tool"
                        | "run_global_operator"
                        | "nominate_global_operator"
                        | "read_endpoint_coverage"
                        | "discover_asset"
                        | "complete_intent"
                        | "record_primitive"
                        | "invalidate_primitive"
                        | "record_dead_end"
                        | "record_cognition_note"
                        | "upsert_product_model"
                        | "upsert_invariant"
                        | "upsert_hypothesis"
                        | "upsert_workflow_state_graph"
                        | "bind_capability_contract"
                        | "save_auth_profile"
                        | "upsert_operator_action"
                        | "search_mind_palace"
                        | "query_estate_graph"
                        | "code_graph_query"
                        | "manage_fuzz_campaign"
                        | "propose_finding"
                        | "web_search"
                        | "web_fetch"
                ) || is_native_browser_tool(tool_name)
            }
            ActorRole::Verifier => matches!(
                tool_name,
                "http_request"
                    | "http_batch"
                    | "http_workflow"
                    | "browser_render"
                    | "shell_exec"
                    | "fs_read"
                    | "fs_list"
                    | "fs_search"
                    | "code_graph_query"
                    | "manage_fuzz_campaign"
                    | "run_crystallized_tool"
                    | "run_global_operator"
            ),
            ActorRole::Lead => true,
            ActorRole::Operator | ActorRole::Runtime => true,
        }
    }

    pub async fn execute(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        // Surface malformed/truncated LLM JSON arguments clearly instead of misreporting missing fields.
        if let Some(raw_bad) = args.get("__malformed_json_args").and_then(Value::as_str) {
            let parse_err = args
                .get("__parse_error")
                .and_then(Value::as_str)
                .unwrap_or("invalid JSON");
            let hit_max_tokens = args
                .get("__truncated_by_max_tokens")
                .and_then(Value::as_bool)
                == Some(true);
            let err_msg = if hit_max_tokens {
                format!(
                    "Malformed or truncated JSON arguments for tool '{tool_name}' because generation hit the `max_tokens` output limit (`finish_reason=\"length\"`: {parse_err}). 因输出超限被截断，请勿原样重发超大参数：请将 `http_batch` 拆分为 `<= 6` 条且使用 `auth_profile` 引用凭证（勿在多条请求中重复内联数 KB 原始 Cookie/JWT），或先用 `fs_write` 将脚本落盘（一次性运行直接传 `fs_write(..., run_now_args=[...])`，通用工具再用 `crystallize_tool(source_path=...)` 注册）。"
                )
            } else {
                format!(
                    "Malformed or truncated JSON arguments for tool '{tool_name}': {parse_err}. Re-invoke with valid JSON arguments."
                )
            };
            return ToolExecutionOutput {
                content: json!({
                    "error": err_msg,
                    "truncated_by_max_tokens": hit_max_tokens,
                    "raw_arguments_preview": raw_bad,
                })
                .to_string(),
                is_error: true,
                proposed_finding_id: None,
            };
        }

        // Enforce strict per-role permission matrix BEFORE MCP, extra_tools, or native dispatch.
        if !self.is_tool_permitted_for_role(ctx.actor, tool_name) {
            let msg = if ctx.actor == ActorRole::Worker && tool_name == "upsert_intent" {
                "Single-Planner Authority: Workers cannot spawn or mutate Intents via `upsert_intent`. Finish your current Intent and append `[LEAD-FOR-PLANNER] <1-line clue>` to `RECON_STATE.md` (`mode=\"append\"`) so Strategist/Lead schedules follow-up work!".to_string()
            } else {
                format!(
                    "Role permission denied: actor `{:?}` is not permitted to invoke tool `{tool_name}`.",
                    ctx.actor
                )
            };
            return ToolExecutionOutput {
                content: json!({ "error": msg }).to_string(),
                is_error: true,
                proposed_finding_id: None,
            };
        }

        // Unified top-level fail-closed `web_intel_exec_gate` check BEFORE MCP, extra_tools, or
        // native dispatch (`S2.1` / `N4`): blocks all `Zone C` exec-gated tools, all non-`browser_close`
        // `mcp__*` tools, AND `fs_write` with `run_now_args` (before writing any script to disk!).
        if is_exec_gated_invocation(tool_name, &args)
            && let Ok(state) = self.broker.store().read_arc()
            && let Some(reason) = self.broker.web_intel_exec_gate_reason_for(
                &state,
                ctx.actor,
                &ctx.actor_id,
                ctx.active_intent_id.as_deref(),
            )
        {
            let started = now_ms();
            let _ = self.broker.record_execution_attributed(ExecutionRecord {
                id: format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]),
                actor: ctx.actor,
                actor_id: ctx.actor_id.clone(),
                tool: tool_name.to_string(),
                target: None,
                args_preview: args.to_string().chars().take(400).collect(),
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: started,
                finished_at_ms: Some(started),
                intent_id: ctx.active_intent_id.clone(),
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return ToolExecutionOutput {
                content: json!({ "error": reason }).to_string(),
                is_error: true,
                proposed_finding_id: None,
            };
        }

        // External MCP bridge (`mcp__<server>__<tool>`).
        if let Some(rest) = tool_name.strip_prefix("mcp__")
            && let Some((server, remote_tool)) = rest.split_once("__")
        {
            return self.execute_mcp(ctx, server, remote_tool, args).await;
        }

        // Optional mission-scoped extra tools (e.g., benchmark runners).
        for extra in &self.extra_tools {
            if extra.definition().name == tool_name {
                return extra.execute(ctx, args).await;
            }
        }

        match self.execute_native(ctx, tool_name, args).await {
            Ok((val, proposed_id)) => {
                let content = if tool_name == "http_batch" {
                    let compact = format_compact_http_batch_json(&val);
                    crate::engine::fold_tool_output(
                        &compact,
                        self.effective_tuning().max_tool_output_chars,
                    )
                } else {
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
                };
                ToolExecutionOutput {
                    content,
                    is_error: false,
                    proposed_finding_id: proposed_id,
                }
            }
            Err(err) => ToolExecutionOutput {
                content: json!({ "error": err }).to_string(),
                is_error: true,
                proposed_finding_id: None,
            },
        }
    }

    async fn execute_native(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        match tool_name {
            "http_batch" if !self.ablation.http_batch => {
                Err("http_batch is switched off for this mission".into())
            }
            "read_endpoint_coverage" if !self.ablation.endpoint_ledger => {
                Err("read_endpoint_coverage is switched off for this mission".into())
            }
            "record_risk_coverage" if !self.ablation.risk_coverage_ledger => {
                Err("record_risk_coverage is switched off for this mission".into())
            }
            "search_traffic" if !self.ablation.traffic_search => {
                Err("search_traffic is switched off for this mission".into())
            }
            "web_search" | "web_fetch" if !self.ablation.web_intel => Err(format!(
                "{tool_name} is switched off for this mission (ablation: --no-web-intel)"
            )),
            "web_search" | "web_fetch" if !self.web_intel_enabled() => Err(
                "web_intel is disabled by Case policy; ask the Operator to enable BoundaryPolicy.web_intel first"
                    .into(),
            ),
            "web_search" => return self.execute_web_search(ctx, args).await,
            name if is_native_browser_tool(name) => {
                let val = self.execute_native_browser_tool(ctx, name, args).await?;
                Ok((val, None))
            }
            "web_fetch" => return self.execute_web_fetch(ctx, args).await,

            "dns_lookup"
            | "calibrate_origin_baseline"
            | "search_traffic"
            | "http_batch"
            | "http_workflow"
            | "crystallize_wire_plan"
            | "run_differential_experiment"
            | "read_endpoint_coverage"
            | "auth_diff_probe"
            | "diff_browser_wire_headers"
            | "upsert_origin_transport_profile"
            | "oob_probe"
            | "http_request" => self.execute_network_tool(ctx, tool_name, args).await,

            "browser_render" | "save_auth_profile" => {
                self.execute_browser_or_auth_tool(ctx, tool_name, args).await
            }

            "shell_exec"
            | "fs_read"
            | "fs_write"
            | "fs_list"
            | "fs_search"
            | "crystallize_tool"
            | "run_crystallized_tool"
            | "run_global_operator"
            | "nominate_global_operator"
            | "read_blackboard"
            | "read_scoped_lens" => self.execute_workspace_tool(ctx, tool_name, args).await,

            "web_surface_probe" => {
                let res = web_surface::execute_web_surface_probe(&self.broker, ctx, &args).await?;
                Ok((res, None))
            }

            "record_risk_coverage"
            | "record_anomaly_lead"
            | "dismiss_anomaly_lead"
            | "upsert_product_model"
            | "upsert_invariant"
            | "upsert_assumption"
            | "upsert_hypothesis"
            | "upsert_goal"
            | "discover_asset"
            | "upsert_intent"
            | "govern_existing_intent"
            | "complete_intent"
            | "record_primitive"
            | "invalidate_primitive"
            | "upsert_gap"
            | "upsert_workflow_state_graph"
            | "bind_capability_contract"
            | "bind_prerequisite_set"
            | "upsert_cross_origin_trust_edge"
            | "record_dead_end"
            | "record_cognition_note"
            | "record_note"
            | "set_focus_targets"
            | "defer_direction"
            | "upsert_operator_action"
            | "close_operator_action" => self.execute_cognition_tool(ctx, tool_name, args).await,

            "propose_finding" | "list_findings_detail" | "curate_findings" => {
                self.execute_finding_tool(ctx, tool_name, args).await
            }

            "search_mind_palace" | "query_estate_graph" => {
                self.execute_intel_graph_tool(ctx, tool_name, args)
            }

            "manage_scope_ban" => self.execute_manage_scope_ban(ctx, args).await,

            "code_graph_query" => {
                let req: holmes_runtime::CodeGraphQueryRequest =
                    serde_json::from_value(args)
                        .map_err(|e| format!("invalid `code_graph_query` arguments: {e}"))?;
                let val = self
                    .broker
                    .query_code_graph(
                        ctx.actor,
                        &ctx.actor_id,
                        ctx.active_intent_id.clone(),
                        req,
                    )
                    .map_err(|e| e.to_string())?;
                Ok((val, None))
            }

            "manage_fuzz_campaign" => {
                let req: holmes_runtime::FuzzCampaignRequest = serde_json::from_value(args)
                    .map_err(|e| format!("invalid `manage_fuzz_campaign` arguments: {e}"))?;
                let val = self
                    .broker
                    .manage_fuzz_campaign(
                        ctx.actor,
                        &ctx.actor_id,
                        ctx.active_intent_id.clone(),
                        req,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((val, None))
            }

            other => Err(format!("unknown tool '{other}'")),
        }
    }
}

pub(crate) fn is_exec_gated_tool_name(tool_name: &str) -> bool {
    if matches!(
        tool_name,
        "shell_exec"
            | "crystallize_tool"
            | "run_crystallized_tool"
            | "run_global_operator"
            | "nominate_global_operator"
            | "browser_open_real"
            | "browser_attach"
            | "manage_fuzz_campaign"
    ) {
        return true;
    }
    if tool_name.starts_with("mcp__") {
        return tool_name != "mcp__chrome-hook__browser_close"
            && !tool_name.ends_with("__browser_close");
    }
    false
}

fn is_exec_gated_invocation(tool_name: &str, args: &Value) -> bool {
    if is_exec_gated_tool_name(tool_name) {
        return true;
    }
    if tool_name == "fs_write" {
        return args.get("run_now_args").is_some_and(|v| !v.is_null());
    }
    false
}

pub(super) fn req_str(args: &Value, key: &str) -> std::result::Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("missing string argument '{key}'"))
}

pub(super) fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub(super) fn opt_str_vec(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| match v {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn opt_str_set(args: &Value, key: &str) -> BTreeSet<String> {
    opt_str_vec(args, key).into_iter().collect()
}

pub(super) fn opt_ver_ref(args: &Value, id_key: &str, ver_key: &str) -> Option<VersionedObjectRef> {
    let id = opt_str(args, id_key)?;
    let ver = args.get(ver_key).and_then(Value::as_u64).unwrap_or(1);
    Some(VersionedObjectRef {
        object_id: id,
        version: ver,
    })
}

pub(crate) fn clip_utf8_bytes_public(s: &str, max_bytes: usize) -> String {
    clip_utf8_bytes(s, max_bytes)
}

pub(super) fn clip_utf8_bytes(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &trimmed[..end])
}

pub(super) fn sanitize_slug_id(raw: &str, fallback_prefix: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(96)
        .collect();
    if clean.is_empty() {
        format!(
            "{fallback_prefix}-{}",
            &Uuid::new_v4().simple().to_string()[..8]
        )
    } else {
        clean
    }
}

/// Resolve `artifact:<hash>`, `artifacts/<hash>`, or unique >=8-char hex prefixes
/// (commonly written in `RECON_STATE.md`) against actually registered Case artifacts,
/// while leaving unknown/ambiguous strings untouched so kernel anti-hallucination checks
/// remain strictly fail-closed.
pub(super) fn resolve_artifact_hashes(
    state: &holmes_kernel::CaseState,
    raw_set: BTreeSet<String>,
) -> BTreeSet<String> {
    let mapped: BTreeSet<String> = raw_set
        .into_iter()
        .map(|raw| {
            let t = raw.trim();
            let lc = t.to_ascii_lowercase();
            let stripped = lc
                .strip_prefix("artifact:")
                .or_else(|| lc.strip_prefix("artifacts/"))
                .or_else(|| lc.strip_prefix("blake3:"))
                .unwrap_or(&lc)
                .trim()
                .to_string();
            if stripped.len() == 64 {
                return stripped;
            }
            if (8..64).contains(&stripped.len())
                && stripped
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                let mut matches = state.artifacts.keys().filter(|k| k.starts_with(&stripped));
                if let Some(first) = matches.next()
                    && matches.next().is_none()
                {
                    return first.clone();
                }
            }
            stripped
        })
        .collect();
    let registered_only: BTreeSet<String> = mapped
        .iter()
        .filter(|h| state.artifacts.contains_key(*h))
        .cloned()
        .collect();
    if registered_only.is_empty() {
        mapped
    } else {
        registered_only
    }
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn resolve_single_artifact_hash(state: &holmes_kernel::CaseState, raw: &str) -> String {
    let lc = raw.trim().to_ascii_lowercase();
    let stripped = lc
        .strip_prefix("artifact:")
        .or_else(|| lc.strip_prefix("artifacts/"))
        .or_else(|| lc.strip_prefix("blake3:"))
        .unwrap_or(&lc)
        .trim()
        .to_string();
    if stripped.len() == 64 {
        return stripped;
    }
    if (8..64).contains(&stripped.len())
        && stripped
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        let mut matches = state.artifacts.keys().filter(|k| k.starts_with(&stripped));
        if let Some(first) = matches.next()
            && matches.next().is_none()
        {
            return first.clone();
        }
    }
    stripped
}

/// Render `http_batch` JSON compactly (1 single-line JSON object per row in `results`)
/// so a full 16-item batch with CJK previews stays `< 7,000` chars (`< 12,000` fold threshold,
/// zero head-tail folding) while remaining 100% valid `serde_json` JSON.
pub(crate) fn format_compact_http_batch_json(val: &Value) -> String {
    let Some(obj) = val.as_object() else {
        return serde_json::to_string(val).unwrap_or_else(|_| val.to_string());
    };
    let mut lines: Vec<String> = Vec::new();
    lines.push("{".to_string());
    let total_keys = obj.len();
    for (idx, (k, v)) in obj.iter().enumerate() {
        let comma = if idx + 1 < total_keys { "," } else { "" };
        let key_json = serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\""));
        if k == "results"
            && let Some(arr) = v.as_array()
        {
            if arr.is_empty() {
                lines.push(format!("  {key_json}: []{comma}"));
            } else {
                lines.push(format!("  {key_json}: ["));
                let n = arr.len();
                for (r_idx, row) in arr.iter().enumerate() {
                    let r_comma = if r_idx + 1 < n { "," } else { "" };
                    let row_s = serde_json::to_string(row).unwrap_or_else(|_| row.to_string());
                    lines.push(format!("    {row_s}{r_comma}"));
                }
                lines.push(format!("  ]{comma}"));
            }
        } else {
            let v_s = serde_json::to_string(v).unwrap_or_else(|_| v.to_string());
            lines.push(format!("  {key_json}: {v_s}{comma}"));
        }
    }
    lines.push("}".to_string());
    lines.join("\n")
}
