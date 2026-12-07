//! Comprehensive native research toolset + MCP tool dispatch for `holmes-agent`.
//!
//! Every side-effecting tool executes through `RuntimeBroker` so Scope, Risk
//! Gate #1 approvals, and immutable BLAKE3 artifact capture are guaranteed
//! automatically without forcing the LLM to fill ceremony forms.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, AssetConfidence, AssetPromotionStatus, CaseOperationalState, CaseState, ChatMessage,
    ChatRole, CognitionNote, CognitiveBasis, DeadEnd, DenyRule, DiscoveredAsset,
    EndpointCoverageFilter, EndpointCoverageNode, EndpointObservation, EndpointSignal, Event,
    ExecutionRecord, ExecutionStatus, Finding, FindingClass, FindingCurationPatch, FindingStatus,
    Gap, GapStatus, Goal, GoalStatus, Hypothesis, HypothesisStatus, ImplementationAssumption,
    Intent, IntentAffinity, IntentKind, IntentStatus, Invariant, MindPalaceSearchQuery,
    MindPalaceStore, NoteKind, Primitive, ProductModel, ProductModelEntry, RequirementSource,
    RiskActionClass, RiskCoverageEntry, RiskCoverageOutcome, SeverityCandidate, TargetSpec,
    VerificationSpec, VersionedObjectRef, WebIntelUsage, endpoint_path_template,
};
use holmes_runtime::{
    DEFAULT_TRAFFIC_SEARCH_LIMIT, DnsLookupRequest, HttpProbeRequest, MAX_HTTP_BATCH_ITEMS,
    MAX_TRAFFIC_SEARCH_LIMIT, RuntimeBroker, RuntimeEvent, ShellExecRequest, StructuredIntelQuery,
    TrafficSearchQuery, WebFetchRequest,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::mcp::McpRegistry;
use crate::provider::ToolDefinition;
use crate::web_intel::{
    MAX_FOCUS_TOPIC_BYTES, MAX_SEARCH_QUERY_BYTES, UNTRUSTED_INTEL_MARKER, WebIntelBackend,
    WebIntelError, WebSearchRequest, filter_citations, web_fetch_definition, web_search_definition,
};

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
    broker: RuntimeBroker,
    mcp: McpRegistry,
    extra_tools: Vec<Arc<dyn ExtraToolHandler>>,
    /// Which Phase 4 subsystems this mission may use. A switched-off tool is absent
    /// from the toolset AND refused at execution time, so an ablation arm cannot reach
    /// it from memory.
    ablation: crate::engine::AblationSwitches,
    /// Server-side search backend for `web_search` (`#90`). `None` means the key-free
    /// OSV / GitHub Advisories / NVD channel; the Case policy gates the tool either way.
    web_intel: Option<Arc<dyn WebIntelBackend>>,
    /// When `true` inside `run_curator_pass_internal`, `execute_curate_findings` returns
    /// `reverify_queued` without spawning immediate verifiers so the pass dispatches stamped
    /// `verifier_model_label` verifiers once at pass end.
    defer_curator_reverify: bool,
    /// When `true` inside `MissionEngine::start`, `GraphReactor` `E3` dispatches verifiers
    /// reactively via `subscribe_revision()`, suppressing detached `tokio::spawn` in `tools.rs`.
    reactor_managed_verifiers: bool,
    /// Frozen per-mission `EvolutionSnapshot` (`#83`: tuning, playbooks, and global operators).
    evolution_snapshot: Option<Arc<holmes_kernel::EvolutionSnapshot>>,
}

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

    /// ARTEX-style Mandatory Settlement Phase toolset: physically strips ALL execution & network
    /// probing tools (`shell_exec`, `http_request`, `web_surface_probe`, etc.) when a Worker hits
    /// its turn budget, leaving ONLY write-back tools so identified findings/facts/assets are
    /// guaranteed to be persisted rather than lost to truncation!
    pub async fn settlement_definitions_for_worker(&self) -> Vec<ToolDefinition> {
        self.definitions_for(ActorRole::Worker)
            .await
            .into_iter()
            .filter(|d| {
                matches!(
                    d.name.as_str(),
                    "propose_finding"
                        | "record_primitive"
                        | "invalidate_primitive"
                        | "discover_asset"
                        | "record_dead_end"
                        | "calibrate_origin_baseline"
                        | "record_risk_coverage"
                        | "upsert_hypothesis"
                        | "record_cognition_note"
                        | "fs_write"
                        | "fs_read"
                        | "complete_intent"
                )
            })
            .collect()
    }

    /// Enforce Settlement Phase tool allowlist at execution time even if the model attempts
    /// to call a disabled probing tool from memory.
    pub async fn execute_settlement_only(
        &self,
        ctx: &ToolContext,
        name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        if !matches!(
            name,
            "propose_finding"
                | "record_primitive"
                | "invalidate_primitive"
                | "discover_asset"
                | "record_dead_end"
                | "calibrate_origin_baseline"
                | "record_risk_coverage"
                | "upsert_hypothesis"
                | "record_cognition_note"
                | "fs_write"
                | "fs_read"
                | "complete_intent"
        ) || (name == "fs_write" && args.get("run_now_args").is_some())
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Probing and execution tools are disabled during Mandatory Settlement Phase. Immediately persist confirmed findings via `propose_finding`, capabilities via `record_primitive`, and takeaways via `fs_write(path=\\\"RECON_STATE.md\\\", mode=\\\"append\\\")`, then call `complete_intent`.\"}"
                    .into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        self.execute(ctx, name, args).await
    }

    /// CyberStrikeAI `Supervisor` / ARTEX `Planner` hard-isolated toolset for `Lead` when
    /// `enable_swarm == true`: physically strips all direct network/shell/browser execution tools
    /// (`shell_exec`, `http_request`, `web_surface_probe`, `auth_diff_probe`, `mcp__chrome-hook__*`,
    /// `fs_write`, `fs_list`, `fs_search`, `crystallize_tool`) so `Lead` NEVER burns 40 turns doing
    /// local file archaeology or single-threaded scanning, and instead dispatches high-priority
    /// `upsert_intent` tasks + replies to the Operator in 1–3 turns!
    pub async fn definitions_for_swarm_supervisor(&self) -> Vec<ToolDefinition> {
        let _ = self.mcp.all_tools().await;
        let state = self.broker.store().read_arc().unwrap_or_default();
        let ctx = ToolContext {
            actor: ActorRole::Lead,
            actor_id: "lead-1".into(),
            active_intent_id: None,
        };
        self.definitions_for_swarm_supervisor_context(&ctx, &state, self.ablation)
    }

    pub fn definitions_for_swarm_supervisor_context(
        &self,
        ctx: &ToolContext,
        state: &CaseState,
        switches: crate::engine::AblationSwitches,
    ) -> Vec<ToolDefinition> {
        let mut defs = self
            .definitions_for_context(ctx, state, switches)
            .into_iter()
            .filter(|d| {
                !matches!(
                    d.name.as_str(),
                    "web_surface_probe"
                        | "http_request"
                        | "http_batch"
                        | "auth_diff_probe"
                        | "browser_render"
                        | "oob_probe"
                        | "dns_lookup"
                        | "shell_exec"
                        | "fs_write"
                        | "fs_list"
                        | "fs_search"
                        | "crystallize_tool"
                        | "run_crystallized_tool"
                        | "run_global_operator"
                        | "nominate_global_operator"
                ) && !is_native_browser_tool(&d.name)
                    && !d.name.starts_with("mcp__")
            })
            .collect::<Vec<_>>();
        for d in &mut defs {
            if d.name == "fs_read" {
                d.description = "Read `RECON_STATE.md`, `auth_profiles.json`, or `artifact:<blake3_hash>` for concise supervisor status framing; delegate bundle or JSON dump analysis to Workers via `upsert_intent`.".into();
            }
        }
        defs
    }

    /// Enforce Swarm Supervisor hard tool boundary at execution time even if the model attempts
    /// to invoke an execution tool from memory when `enable_swarm == true`.
    pub async fn execute_swarm_supervisor_only(
        &self,
        ctx: &ToolContext,
        name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        if matches!(
            name,
            "web_surface_probe"
                | "http_request"
                | "http_batch"
                | "auth_diff_probe"
                | "browser_render"
                | "oob_probe"
                | "dns_lookup"
                | "shell_exec"
                | "fs_write"
                | "fs_list"
                | "fs_search"
                | "crystallize_tool"
                | "run_crystallized_tool"
                | "run_global_operator"
                | "nominate_global_operator"
        ) || is_native_browser_tool(name)
            || name.starts_with("mcp__")
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Direct probing/shell/browser tools are physically disabled on Lead in Swarm Supervisor mode (`enable_swarm=true`). Immediately delegate this task to the parallel Worker pool via `upsert_intent` (auto-boosted to P0 priority >= 400) and reply concisely to the Operator!\"}"
                    .into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        if name == "fs_read"
            && let Some(p) = args.get("path").and_then(Value::as_str)
        {
            let lc = holmes_runtime::normalize_workspace_rel_path(p).to_ascii_lowercase();
            if lc.ends_with(".js")
                || lc.ends_with(".map")
                || lc.ends_with(".wasm")
                || (lc.ends_with(".json") && !lc.ends_with("auth_profiles.json"))
            {
                return ToolExecutionOutput {
                    content: "{\"error\":\"Supervisor `Lead` must NOT perform local `.js`/`.json` file archaeology. Delegate bundle/export inspection to a Swarm Worker via `upsert_intent`!\"}"
                        .into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
        }
        self.execute(ctx, name, args).await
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
                )
            }
            ActorRole::Strategist => matches!(
                tool_name,
                "fs_read"
                    | "read_endpoint_coverage"
                    | "dns_lookup"
                    | "calibrate_origin_baseline"
                    | "record_risk_coverage"
                    | "search_traffic"
                    | "discover_asset"
                    | "record_primitive"
                    | "invalidate_primitive"
                    | "record_dead_end"
                    | "record_cognition_note"
                    | "upsert_intent"
                    | "upsert_goal"
                    | "upsert_gap"
                    | "upsert_product_model"
                    | "upsert_invariant"
                    | "upsert_hypothesis"
                    | "defer_direction"
                    | "search_mind_palace"
                    | "query_estate_graph"
                    | "web_search"
                    | "web_fetch"
            ),
            ActorRole::Worker => {
                matches!(
                    tool_name,
                    "web_surface_probe"
                        | "http_request"
                        | "http_batch"
                        | "auth_diff_probe"
                        | "browser_render"
                        | "oob_probe"
                        | "dns_lookup"
                        | "calibrate_origin_baseline"
                        | "record_risk_coverage"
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
                        | "upsert_hypothesis"
                        | "save_auth_profile"
                        | "search_mind_palace"
                        | "query_estate_graph"
                        | "propose_finding"
                        | "web_search"
                        | "web_fetch"
                ) || is_native_browser_tool(tool_name)
            }
            ActorRole::Verifier => matches!(
                tool_name,
                "http_request"
                    | "http_batch"
                    | "browser_render"
                    | "shell_exec"
                    | "fs_read"
                    | "fs_list"
                    | "fs_search"
                    | "run_crystallized_tool"
                    | "run_global_operator"
            ),
            ActorRole::Lead => true,
            ActorRole::Operator | ActorRole::Runtime => true,
        }
    }

    /// Return role-appropriate, de-academicized veteran tool definitions:
    /// - `Worker`: slimmed high-signal execution + veteran Web/IDOR recon (`web_surface_probe`,
    ///   `auth_diff_probe`, `http_request` w/ `auth_profile`, `save_auth_profile`) + 4 core write-back
    ///   actions (`complete_intent`, `record_primitive`, `discover_asset`, `record_dead_end` — NO `upsert_intent`!).
    /// - `Lead`: execution (Solo mode) or pure Supervisor orchestration (`definitions_for_swarm_supervisor`).
    /// - `Strategist`: read-only `fs_read` + Attack Graph planning/pruning/chaining.
    pub async fn definitions_for(&self, role: ActorRole) -> Vec<ToolDefinition> {
        let _ = self.mcp.all_tools().await;
        let state = self.broker.store().read_arc().unwrap_or_default();
        let ctx = ToolContext {
            actor: role,
            actor_id: String::new(),
            active_intent_id: None,
        };
        self.definitions_for_context(&ctx, &state, self.ablation)
    }

    /// Per-turn dynamic tool capability projection (`#94` Item 1): filters out ghost execution
    /// tools (`shell_exec`, `crystallize_tool`, `run_crystallized_tool`, and external `mcp__*`
    /// except `browser_close`) whenever `(actor_id, active_intent_id)` is gated by external intel,
    /// while respecting `AblationSwitches` (`risk_coverage_ledger`, `traffic_search`, etc.).
    pub fn definitions_for_context(
        &self,
        ctx: &ToolContext,
        state: &CaseState,
        switches: crate::engine::AblationSwitches,
    ) -> Vec<ToolDefinition> {
        let role = ctx.actor;
        if role == ActorRole::Curator {
            let mut cdefs = curator_tool_definitions();
            cdefs.push(calibrate_origin_baseline_tool_def());
            if switches.risk_coverage_ledger {
                cdefs.push(record_risk_coverage_tool_def());
            }
            return cdefs;
        }
        let mut defs = Vec::new();
        let allow_exec = matches!(
            role,
            ActorRole::Lead | ActorRole::Worker | ActorRole::Verifier
        );
        let allow_readonly_fs = matches!(role, ActorRole::Strategist);
        let allow_propose = matches!(role, ActorRole::Lead | ActorRole::Worker);
        let allow_deep_modeling = matches!(role, ActorRole::Lead | ActorRole::Strategist);
        let has_mind_palace = state.mind_palace_directory.is_some();

        if allow_exec {
            defs.extend([
                ToolDefinition {
                    name: "web_surface_probe".into(),
                    description: "1-call Web/SPA surface triage: establishes a Soft-404 baseline, fingerprints WAF/CDN/SSO, checks SourceMaps, resolves 2-hop dynamic JS chunks, and extracts HTTP methods, API prefixes, payload keys, hosts, auth headers, and leaked secrets.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "origin": { "type": "string", "description": "Target web origin or URL (e.g. 'https://portal.example.com')" },
                            "auth_profile": { "type": "string", "description": "Optional role from workspace/auth_profiles.json" },
                            "max_scripts": { "type": "integer", "minimum": 1, "maximum": 12, "description": "Max entry JS bundles from root HTML to inspect (default 6)" },
                            "max_dynamic_chunks": { "type": "integer", "minimum": 0, "maximum": 24, "description": "Max 2nd-hop lazy-loaded SPA chunks to inspect (default 12)" },
                            "check_cors": { "type": "boolean", "description": "Send a gated Origin reflection probe to characterize origin-wide CORS policy" }
                        },
                        "required": ["origin"]
                    }),
                },
                ToolDefinition {
                    name: "http_request".into(),
                    description: "Send a gated HTTP/HTTPS request via `RuntimeBroker` with optional `auth_profile` injection (`'none'` for unauthenticated control), `waf_warning`, and `soft_404_hint` classification.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "method": { "type": "string" },
                            "url": { "type": "string" },
                            "auth_profile": { "type": "string", "description": "Profile role from workspace/auth_profiles.json (e.g. 'user_a', 'user_b', or 'none')" },
                            "headers": { "type": "object" },
                            "body": { "type": "string", "description": "Request body string (serialized JSON for JSON payloads)" },
                            "follow_redirects": { "type": "boolean", "description": "Follow up to 5 in-scope 3xx redirects (default false)" },
                            "session_slot": { "type": "string", "description": "Named session slot persisting Set-Cookie jars across requests" },
                            "force": { "type": "boolean", "description": "Bypass byte-exact 401/403/404/405 repeat cache when re-testing after an out-of-band state change (default false)" }
                        },
                        "required": ["method", "url"]
                    }),
                },
                ToolDefinition {
                    name: "auth_diff_probe".into(),
                    description: "Replay an HTTP request across multiple `auth_profiles.json` roles (plus `'none'`) and return a side-by-side status, length, Soft-404, and snippet differential matrix with `artifact_hashes`.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "method": { "type": "string" },
                            "url": { "type": "string" },
                            "profiles": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Profile names to compare (defaults to ['none', ...all roles in auth_profiles.json])"
                            },
                            "headers": { "type": "object" },
                            "body": { "type": "string", "description": "Optional serialized request body string" }
                        },
                        "required": ["method", "url"]
                    }),
                },
                ToolDefinition {
                    name: "browser_render".into(),
                    description: "Render a dynamic Web/SPA page via headless Chromium and return post-JS DOM preview, extracted `/api/...` routes, and `artifact_hash`.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "url": { "type": "string", "description": "In-scope http/https URL to render" },
                            "wait_ms": { "type": "integer", "minimum": 500, "maximum": 12000, "description": "JS virtual time budget in ms (default 3500)" }
                        },
                        "required": ["url"]
                    }),
                },
                ToolDefinition {
                    name: "oob_probe".into(),
                    description: "Out-of-Band callback verifier: `start_local` opens a Case HTTP listener (`callback_url` + `token`, auto-recording `ssrf_pivot` on hit); `poll_local` reads hits; `poll_external` queries approved OOB endpoints.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["start_local", "poll_local", "poll_external"] },
                            "token": { "type": "string", "description": "Token from `start_local` (for `poll_local`)" },
                            "allow_lan": { "type": "boolean", "description": "Bind `0.0.0.0:0` instead of `127.0.0.1:0` (default false)" },
                            "poll_url": { "type": "string", "description": "External OOB polling URL for `poll_external`" }
                        },
                        "required": ["action"]
                    }),
                },
                ToolDefinition {
                    name: "shell_exec".into(),
                    description: "Execute a command or script inside the Case sandbox with automatic EgressProxy env wiring and immutable artifact capture.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "command": { "type": "string" },
                            "args": { "type": "array", "items": { "type": "string" } },
                            "cwd": { "type": "string", "description": "Optional relative subdir inside workspace/" },
                            "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 600 },
                            "action_class": { "type": "string", "enum": ["local_analysis", "network_read", "network_write", "exploit_delivery", "credential_use"] },
                            "target": { "type": "string" },
                            "session_slot": { "type": "string" }
                        },
                        "required": ["command"]
                    }),
                },
                ToolDefinition {
                    name: "fs_read".into(),
                    description: "Read a workspace file, mounted repo file (`repo:<id>/path`), or captured artifact (`artifact:<blake3_hash>`), with optional 1-based line bounds.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "start_line": { "type": "integer", "minimum": 1 },
                            "end_line": { "type": "integer", "minimum": 1 }
                        },
                        "required": ["path"]
                    }),
                },
                ToolDefinition {
                    name: "fs_write".into(),
                    description: "Write or append a workspace file, script, or note (`mode=\"append\"` for concise `RECON_STATE.md` bullets). Pass `run_now_args` to write and run a task-local `.py`/`.sh`/`.js` probe in one step.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "content": { "type": "string" },
                            "mode": { "type": "string", "enum": ["overwrite", "append"], "description": "Default 'overwrite'; use 'append' for RECON_STATE.md" },
                            "run_now_args": { "type": "array", "items": { "type": "string" }, "description": "CLI args to execute the written `.py`/`.sh`/`.js` script immediately inside your Intent workspace" },
                            "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 300 }
                        },
                        "required": ["path", "content"]
                    }),
                },
                ToolDefinition {
                    name: "fs_list".into(),
                    description: "List files in the Case workspace or inside a mounted repo (`repo:<id>`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" }
                        }
                    }),
                },
                ToolDefinition {
                    name: "fs_search".into(),
                    description: "Regex search across the Case workspace or a mounted repo (`repo:<id>`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "pattern": { "type": "string" },
                            "scope": { "type": "string" },
                            "max_hits": { "type": "integer", "minimum": 1, "maximum": 200 }
                        },
                        "required": ["pattern"]
                    }),
                },
                ToolDefinition {
                    name: "crystallize_tool".into(),
                    description: "Register a reusable cross-Intent tool (e.g. custom signer, protocol client, surface mapper) under `workspace/tools/` (up to 2 per Intent). Pass `source_path` to promote an existing workspace script, or `run_now_args` to execute immediately.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Lowercase tool slug (e.g. 'kk-route-enum')" },
                            "name": { "type": "string" },
                            "description": { "type": "string" },
                            "target": { "type": "string" },
                            "entrypoint": { "type": "string", "description": "Filename under workspace/tools/ (e.g. 'kk_route_enum.py')" },
                            "script": { "type": "string", "description": "Inline Python/Bash/Node script source (optional when `source_path` is set)" },
                            "source_path": { "type": "string", "description": "Workspace-relative script path to promote instead of inline `script`" },
                            "usage": { "type": "string" },
                            "run_now_args": { "type": "array", "items": { "type": "string" }, "description": "Optional CLI arguments to execute the registered tool immediately" },
                            "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 300 }
                        },
                        "required": ["id", "name", "description", "entrypoint", "usage"]
                    }),
                },
                ToolDefinition {
                    name: "run_crystallized_tool".into(),
                    description: "Run a registered `crystallize_tool` by `id` with CLI `args`, returning output and `artifact_hash`.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Registered crystallized tool ID" },
                            "args": { "type": "array", "items": { "type": "string" } },
                            "stdin": { "type": "string" },
                            "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 300 },
                            "action_class": { "type": "string", "enum": ["local_analysis", "network_read", "network_write", "credential_use"] }
                        },
                        "required": ["id"]
                    }),
                },
            ]);
            let evo_snap = self.effective_evolution_snapshot();
            if evo_snap.has_enabled_global_operators() {
                defs.push(ToolDefinition {
                    name: "run_global_operator".into(),
                    description: "Execute an Operator-audited read-only global operator (`operators/`) by `id` with CLI `args` inside the Case sandbox.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Enabled global operator ID listed under [GLOBAL REUSABLE OPERATORS]" },
                            "args": { "type": "array", "items": { "type": "string" }, "description": "CLI arguments passed after `-` / `--`" },
                            "target": { "type": "string" },
                            "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 300 }
                        },
                        "required": ["id"]
                    }),
                });
            }
            if allow_propose && self.broker.evolution_store().is_some() {
                defs.push(ToolDefinition {
                    name: "nominate_global_operator".into(),
                    description: "Nominate a single-file read-only (`local_analysis` or `network_read`) Python/Bash helper into `operators/nominations.jsonl` for manual Operator review.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Proposed lowercase operator slug (e.g. 'oidc-wellknown-audit')" },
                            "language": { "type": "string", "enum": ["python", "bash"] },
                            "action_class": { "type": "string", "enum": ["local_analysis", "network_read"] },
                            "rationale": { "type": "string", "description": "Why this read-only operator compounds across Cases" },
                            "script": { "type": "string", "description": "Self-contained single-file read-only script source" },
                            "source_path": { "type": "string", "description": "Optional workspace-relative script path to nominate" }
                        },
                        "required": ["id", "language", "rationale"]
                    }),
                });
            }
        } else if allow_readonly_fs {
            // Keep Strategist's read surface surgical (`artifact:<hash>` / small notes).
            defs.push(ToolDefinition {
                name: "fs_read".into(),
                description: "Read a specific `artifact:<blake3_hash>` or small workspace note when raw evidence beyond the Case Digest is needed.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "start_line": { "type": "integer", "minimum": 1 },
                        "end_line": { "type": "integer", "minimum": 1 }
                    },
                    "required": ["path"]
                }),
            });
        }

        // Phase 4 subsystems, each behind its ablation switch.
        if allow_exec && switches.http_batch {
            defs.push(http_batch_tool_def());
        }
        // `#90` / `#102`: web intel needs the mission switch AND the Operator's Case-level opt-in.
        if switches.web_intel
            && matches!(
                role,
                ActorRole::Lead | ActorRole::Strategist | ActorRole::Worker
            )
            && state.policy.web_intel.enabled
        {
            defs.push(web_search_definition());
            defs.push(web_fetch_definition());
        }
        if switches.endpoint_ledger
            && matches!(
                role,
                ActorRole::Lead | ActorRole::Worker | ActorRole::Strategist
            )
        {
            defs.push(endpoint_coverage_tool_def());
        }
        if matches!(
            role,
            ActorRole::Lead | ActorRole::Strategist | ActorRole::Worker
        ) {
            defs.push(dns_lookup_tool_def());
            defs.push(calibrate_origin_baseline_tool_def());
            if switches.risk_coverage_ledger {
                defs.push(record_risk_coverage_tool_def());
            }
            if switches.traffic_search {
                defs.push(search_traffic_tool_def());
            }
        }

        // Core Field Attack-Graph Actions (lean field kit; Strategist plans via upsert_intent, never complete_intent).
        if matches!(
            role,
            ActorRole::Lead | ActorRole::Worker | ActorRole::Strategist
        ) {
            defs.push(ToolDefinition {
                name: "discover_asset".into(),
                description: "Record an OSINT-discovered network asset (web_origin, domain_wildcard, host_port, or cidr) tied to a declared Organization/Wildcard target. High-confidence assets auto-promote into active Case Scope.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Optional lowercase slug ID (auto-generated if omitted)" },
                        "source_target_key": { "type": "string", "description": "Originating target key (e.g. 'org:acme-src' or '*.acme.com')" },
                        "kind": { "type": "string", "enum": ["web_origin", "domain_wildcard", "host_port", "cidr"] },
                        "value": { "type": "string", "description": "Asset value (e.g. 'https://portal.acme.com', '*.acme.cn', 'api.acme.com:8443', or '203.0.113.0/24')" },
                        "exclude_hosts": { "type": "array", "items": { "type": "string" } },
                        "confidence": { "type": "string", "enum": ["high", "medium", "low"] },
                        "source": { "type": "string", "description": "OSINT source (e.g. 'crt.sh', 'dns_cname', 'rdap', 'js_bundle')" },
                        "attribution_evidence": { "type": "string", "description": "Concrete attribution proof linking this asset to the declared company/target" },
                        "artifact_hashes": { "type": "array", "items": { "type": "string" } }
                    },
                    "required": ["source_target_key", "value", "confidence", "source", "attribution_evidence"]
                }),
            });
            if matches!(role, ActorRole::Lead | ActorRole::Worker) {
                let complete_required = if switches.falsification_gate {
                    json!(["verdict"])
                } else {
                    json!(["outcome", "summary"])
                };
                defs.push(ToolDefinition {
                    name: "complete_intent".into(),
                    description: "Finish, park, or escalate an Intent with structured settlement evidence (`verdict` with `kind` in `recon_mapped | broken | narrowed | opaque | gate_blocked`, or legacy `outcome` + `summary` when falsification_gate is disabled).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "intent_id": { "type": "string", "description": "Defaults to your active Intent ID if omitted" },
                            "outcome": { "type": "string", "enum": ["completed", "parked", "dead_end", "escalate"] },
                            "summary": { "type": "string", "description": "1-sentence takeaway of discovered routes, behavior, blocker, or Tier-2 handoff checkpoint" },
                            "blocker_capability": { "type": "string", "description": "Missing capability tag when parked/gate_blocked (e.g. 'auth_session', 'ssrf_pivot', 'request_signer')" },
                            "artifact_hashes": { "type": "array", "items": { "type": "string" } },
                            "domain_cell": { "type": "string", "description": "Optional business domain cell identifier" },
                            "risk_area": {
                                "type": "string",
                                "enum": [
                                    "idor_bac", "authn_session", "sqli", "xss", "ssrf", "cmdi",
                                    "path_traversal", "mass_assignment", "business_logic", "cors_misconfig", "info_leak"
                                ]
                            },
                            "verdict": {
                                "type": "object",
                                "description": "Structured 5-state falsification verdict (`recon_mapped | broken | narrowed | opaque | gate_blocked`)",
                                "properties": {
                                    "kind": {
                                        "type": "string",
                                        "enum": ["recon_mapped", "broken", "narrowed", "opaque", "gate_blocked"]
                                    },
                                    "summary": { "type": "string" },
                                    "surface_artifact_hashes": { "type": "array", "items": { "type": "string" } },
                                    "finding_ids": { "type": "array", "items": { "type": "string" } },
                                    "evidence_hashes": { "type": "array", "items": { "type": "string" } },
                                    "inferred_guard_mechanism": { "type": "string" },
                                    "open_seams": { "type": "array", "items": { "type": "string" } },
                                    "guard_evidence_hashes": { "type": "array", "items": { "type": "string" } },
                                    "owner_control_artifact_hash": { "type": "string" },
                                    "canary_artifact_hash": { "type": "string" },
                                    "readback_artifact_hash": { "type": "string" },
                                    "blocker": {
                                        "type": "string",
                                        "enum": [
                                            "auth_401_expired", "redirect_3xx_login", "csrf_or_signature",
                                            "waf_or_rate_limit", "soft_404_or_fault", "transport_timeout",
                                            "encrypted_payload", "blind_async", "missing_owner_control", "unknown_dialect"
                                        ]
                                    },
                                    "pivot_plan": { "type": "string" },
                                    "raw_hashes": { "type": "array", "items": { "type": "string" } },
                                    "blocker_capability": { "type": "string" },
                                    "reason": { "type": "string" },
                                    "domain_cell": { "type": "string" },
                                    "risk_area": { "type": "string" }
                                },
                                "required": ["kind"]
                            }
                        },
                        "required": complete_required
                    }),
                });
            }
            defs.extend([
                ToolDefinition {
                    name: "record_primitive".into(),
                    description: "Record an acquired capability Primitive (e.g. `auth_session`, `ssrf_pivot`, `file_read`, `request_signer`, `sql_injection`) citing `artifact_hashes`; bridges matching Gaps and wakes Parked Intents.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Lowercase slug ID (e.g. 'prim-ssrf-1')" },
                            "kind": { "type": "string" },
                            "target": { "type": "string" },
                            "summary": { "type": "string" },
                            "artifact_hashes": { "type": "array", "items": { "type": "string" } },
                            "reusable_tool_id": { "type": "string" },
                            "verified": { "type": "boolean" }
                        },
                        "required": ["id", "kind", "target", "summary", "artifact_hashes"]
                    }),
                },
                ToolDefinition {
                    name: "invalidate_primitive".into(),
                    description: "Revoke a falsified capability Primitive citing `artifact_hashes`, unbridging dependent Gaps and pruning unstarted auto-chain intents.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "primitive_id": { "type": "string", "description": "ID of the primitive to revoke (e.g. 'auto-prim-auth-58-34-165-76')" },
                            "reason": { "type": "string", "description": "Concrete falsification reason" },
                            "artifact_hashes": { "type": "array", "items": { "type": "string" }, "description": "BLAKE3 artifact hash(es) proving the primitive is invalid" }
                        },
                        "required": ["primitive_id", "reason", "artifact_hashes"]
                    }),
                },
                ToolDefinition {
                    name: "record_dead_end".into(),
                    description: "Record a verified negative-feedback DeadEnd fingerprint (auto-pruning matching Open intents) once differential checks across methods, Content-Types, headers, encodings, or roles confirm a static or non-exploitable surface.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "fingerprint": { "type": "string" },
                            "target": { "type": "string" },
                            "reason": { "type": "string" },
                            "artifact_hashes": { "type": "array", "items": { "type": "string" } }
                        },
                        "required": ["fingerprint", "target", "reason"]
                    }),
                },
                ToolDefinition {
                    name: "record_cognition_note".into(),
                    description: "Persist a structured cognition note (`strategy`, `modeling`, or `learning`) on the Case ledger (e.g. parser/gateway models, assumption audits, or protocol quirks) grounded in `artifact_hashes`.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Optional lowercase slug ID (auto-generated if omitted)" },
                            "kind": { "type": "string", "enum": ["strategy", "modeling", "learning"], "description": "Note category (`modeling` by default)" },
                            "target": { "type": "string", "description": "Optional target origin, endpoint, or component" },
                            "content": { "type": "string", "description": "Concise analytical observation, assumption audit, or behavioral model" },
                            "artifact_hashes": { "type": "array", "items": { "type": "string" }, "description": "Optional BLAKE3 artifact hashes (64-hex or >=12-hex prefix)" }
                        },
                        "required": ["content"]
                    }),
                },
                ToolDefinition {
                    name: "upsert_hypothesis".into(),
                    description: "Record or update a concrete exploit or mechanism Hypothesis with expected observations, falsification conditions, and supporting/contrary artifact hashes.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "target": { "type": "string" },
                            "title": { "type": "string" },
                            "mechanism": { "type": "string" },
                            "status": { "type": "string", "enum": ["open", "active", "supported", "refuted", "parked", "dead_end"] },
                            "competing_hypothesis_ids": { "type": "array", "items": { "type": "string" } },
                            "expected_observations": { "type": "array", "items": { "type": "string" } },
                            "falsification_conditions": { "type": "array", "items": { "type": "string" } },
                            "supporting_artifacts": { "type": "array", "items": { "type": "string" } },
                            "contrary_artifacts": { "type": "array", "items": { "type": "string" } }
                        },
                        "required": ["id", "target", "title", "mechanism"]
                    }),
                },
            ]);
        }

        if allow_propose {
            defs.push(ToolDefinition {
                name: "save_auth_profile".into(),
                description: "Save or update an authenticated role (`user_a`, `user_b`, `admin`, etc.) in the Case Credential Vault, pin `allowed_origins`, sync redacted metadata to `workspace/auth_profiles.json`, and register an `auth_session` Primitive (`verified=true` with `proof_artifact_hash`).".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "role": { "type": "string", "description": "Role/profile identifier (e.g. 'user_a', 'user_b', 'store_op_a')" },
                        "header_name": { "type": "string", "description": "Primary auth header name (e.g. 'Cookie' or 'Authorization')" },
                        "header_value": { "type": "string", "description": "Primary auth header value (e.g. 'SESSION=...' or 'Bearer eyJ...')" },
                        "headers": { "type": "object", "description": "Optional additional headers required alongside the session" },
                        "allowed_origins": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Origin-Pinning allowlist of Web Origins permitted to receive this profile"
                        },
                        "origin": { "type": "string", "description": "Single Web Origin alias when `allowed_origins` is omitted" },
                        "username": { "type": "string", "description": "Optional login username/account/email" },
                        "secret": { "type": "string", "description": "Optional login password/secret stored in the out-of-workspace vault" },
                        "login_url": { "type": "string", "description": "Optional login endpoint URL" },
                        "role_tier": { "type": "string", "enum": ["anon", "user", "admin", "cross_tenant"], "description": "Optional privilege tier" },
                        "proof_artifact_hash": { "type": "string", "description": "BLAKE3 artifact hash of a live authenticated HTTP exchange proving this session works" },
                        "notes": { "type": "string", "description": "Optional principal/userId/tenantId note for multi-account IDOR tracking" }
                    },
                    "required": ["role"]
                }),
            });
        }

        // High-level orchestration & architecture tools ONLY for Lead / Strategist (kept off Workers!).
        if role == ActorRole::Lead {
            defs.push(ToolDefinition {
                name: "read_blackboard".into(),
                description: "Read the global cognitive blackboard (ProductModels, Invariants, Hypotheses, Primitives, Gaps, Intents, DeadEnds).".into(),
                parameters: json!({ "type": "object", "properties": {} }),
            });
        }
        if allow_deep_modeling {
            defs.extend([
                ToolDefinition {
                    name: "upsert_intent".into(),
                    description: "Create, reprioritize, park, merge, prune, or chain an Intent on the Attack Graph (`title`/`description` optional on updates; Lead Open intents auto-boost to `priority >= 400`). Format `description` as `[Known Facts & Tool/Session] | [Single Mandate] | [Scope] | [Deliverable]`.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "title": { "type": "string" },
                            "description": { "type": "string" },
                            "kind": { "type": "string", "enum": ["explore", "deep_dive", "chain", "probe_synthesis", "verify"] },
                            "target": { "type": "string" },
                            "goal_id": { "type": "string", "description": "Optional Goal ID that this Intent advances (e.g. 'goal-1')" },
                            "priority": { "type": "integer" },
                            "status": { "type": "string", "enum": ["open", "claimed", "parked", "exhausted", "completed", "pruned", "merged"] },
                            "depends_on_intent_ids": { "type": "array", "items": { "type": "string" } },
                            "required_capabilities": { "type": "array", "items": { "type": "string" } },
                            "source_primitive_ids": { "type": "array", "items": { "type": "string" } },
                            "fills_gap_ids": { "type": "array", "items": { "type": "string" } },
                            "escalation_tier": { "type": "integer", "minimum": 0, "maximum": 2 },
                            "outcome_summary": { "type": "string" },
                            "merged_into": { "type": "string" },
                            "prune_reason": { "type": "string" },
                            "delta": {
                                "type": "string",
                                "enum": [
                                    "initial",
                                    "new_role",
                                    "new_primitive",
                                    "new_mechanism",
                                    "state_change",
                                    "transient",
                                    "operator",
                                    "verification"
                                ],
                                "description": "Optional explicit re-test change reason when revisiting a previously covered surface"
                            },
                            "delta_reason": { "type": "string", "description": "Optional rationale or mechanism key for `delta`" }
                        },
                        "required": ["id"]
                    }),
                },
                ToolDefinition {
                    name: "upsert_goal".into(),
                    description: "Create or update a high-level investigation Goal (`title` is optional when updating an existing goal's `status`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "parent_id": { "type": "string" },
                            "title": { "type": "string" },
                            "target": { "type": "string" },
                            "assigned_to": { "type": "string" },
                            "status": { "type": "string", "enum": ["open", "in_progress", "completed", "abandoned"] },
                            "priority": { "type": "integer" }
                        },
                        "required": ["id"]
                    }),
                },
                ToolDefinition {
                    name: "upsert_gap".into(),
                    description: "Record or update a backward target Gap naming the missing capability needed to reach a high-value target.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "target": { "type": "string" },
                            "target_invariant_id": { "type": "string" },
                            "description": { "type": "string" },
                            "required_capability": { "type": "string" },
                            "status": { "type": "string", "enum": ["open", "bridged", "closed"] },
                            "bridged_by_primitive_ids": { "type": "array", "items": { "type": "string" } }
                        },
                        "required": ["id", "target", "description", "required_capability"]
                    }),
                },
                ToolDefinition {
                    name: "upsert_product_model".into(),
                    description: "Optional: record or update a high-level business-logic ProductModel for complex multi-step workflows (version auto-increments on update).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "target": { "type": "string" },
                            "version": { "type": "integer", "minimum": 1 },
                            "entries": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "id": { "type": "string" },
                                        "kind": { "type": "string", "enum": ["entity", "operation", "state_transition", "authority_source", "trust_boundary", "unknown"] },
                                        "statement": { "type": "string" },
                                        "basis": { "type": "string", "enum": ["observed", "inferred", "unknown"] },
                                        "artifact_hashes": { "type": "array", "items": { "type": "string" } }
                                    },
                                    "required": ["id", "kind", "statement", "basis"]
                                }
                            }
                        },
                        "required": ["id", "target", "entries"]
                    }),
                },
                ToolDefinition {
                    name: "upsert_invariant".into(),
                    description: "Optional: record a critical business-logic Invariant (e.g. tenant isolation, payment state order) worth targeted testing.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "target": { "type": "string" },
                            "version": { "type": "integer", "minimum": 1 },
                            "product_model_id": { "type": "string" },
                            "product_model_version": { "type": "integer", "minimum": 1 },
                            "subjects": { "type": "array", "items": { "type": "string" } },
                            "statement": { "type": "string" },
                            "conditions": { "type": "array", "items": { "type": "string" } }
                        },
                        "required": ["id", "target", "product_model_id", "statement"]
                    }),
                },
                ToolDefinition {
                    name: "defer_direction".into(),
                    description: "Record and notify the Operator when deprioritizing, deferring, or pausing an in-scope testing direction (`Event::DirectionDeferred`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Optional stable slug ID (e.g. 'def-primary-cve')" },
                            "workstream": { "type": "string", "description": "Name of the deprioritized/deferred testing direction" },
                            "kind": {
                                "type": "string",
                                "enum": ["deprioritized", "deferred", "stalled"],
                                "description": "Classification (`deprioritized`, `deferred`, or `stalled`)"
                            },
                            "reason": { "type": "string", "description": "Concrete reason for deferral or deprioritization" },
                            "affected_scope": { "type": "string", "description": "Affected targets, endpoints, or Intent IDs" },
                            "related_intent_ids": { "type": "array", "items": { "type": "string" } },
                            "resolved": { "type": "boolean", "description": "Set `true` to mark a deferred direction as resumed/resolved" }
                        },
                        "required": ["workstream", "reason", "affected_scope"]
                    }),
                },
            ]);
        }

        if matches!(
            role,
            ActorRole::Lead | ActorRole::Operator | ActorRole::Runtime
        ) {
            defs.push(ToolDefinition {
                name: "set_focus_targets".into(),
                description: "Focus Swarm scheduling onto a subset of authorized `CaseState.targets` (and optionally defer unclaimed out-of-focus `Open` intents). Pass `targets: []` to clear the focus filter.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "targets": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Authorized target hostnames, origins, wildcards, or target keys to focus on (`[]` clears restriction)"
                        },
                        "pause_out_of_focus_intents": {
                            "type": "boolean",
                            "description": "Defer unclaimed `Open` intents outside `targets` (default `true` when non-empty)"
                        },
                        "reason": {
                            "type": "string",
                            "description": "Reason for updating `focus_targets`"
                        }
                    },
                    "required": ["targets", "reason"]
                }),
            });
        }

        // Lineage is part of the capsule subsystem: switched off, the schema is exactly
        // what it was before Phase 4.
        if allow_deep_modeling
            && (switches.lineage_capsule || switches.falsification_gate)
            && let Some(def) = defs.iter_mut().find(|d| d.name == "upsert_intent")
            && let Some(props) = def
                .parameters
                .get_mut("properties")
                .and_then(Value::as_object_mut)
        {
            props.insert(
                "parent_intent_id".into(),
                json!({
                    "type": "string",
                    "description": "The intent this one continues (typically an `Exhausted` one). The next worker inherits a capsule of what that intent already tried, so it starts from the checkpoint instead of from zero."
                }),
            );
        }
        if allow_deep_modeling
            && (switches.falsification_gate || switches.tactical_priority)
            && let Some(def) = defs.iter_mut().find(|d| d.name == "upsert_intent")
            && let Some(props) = def
                .parameters
                .get_mut("properties")
                .and_then(Value::as_object_mut)
        {
            props.insert("domain_cell".into(), json!({ "type": "string" }));
            props.insert(
                "risk_area".into(),
                json!({
                    "type": "string",
                    "enum": [
                        "idor_bac", "authn_session", "sqli", "xss", "ssrf", "cmdi",
                        "path_traversal", "mass_assignment", "business_logic", "cors_misconfig", "info_leak"
                    ]
                }),
            );
        }

        if has_mind_palace {
            defs.push(ToolDefinition {
                name: "search_mind_palace".into(),
                description: "Search the operator-linked Mind Palace for cross-Case mechanism priors (EpisodicCards).".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "text": { "type": "string" },
                        "tag": { "type": "string" },
                        "limit": { "type": "integer" }
                    }
                }),
            });
        }

        if self.broker.estate_graph().is_some()
            && state
                .program_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            && matches!(
                role,
                ActorRole::Lead | ActorRole::Strategist | ActorRole::Worker
            )
        {
            defs.push(query_estate_graph_tool_def());
        }

        if allow_propose {
            let verification_schema = json!({
                "type": "object",
                "description": "Deterministic verification spec (`http_replay`, `http_sequence`, `command_poc`, `static_code_proof`, `crash_trace`, or `browser_check`). Use `http_sequence` (2..=4 steps `Before -> Attack -> After` with `extract_json_pointers` & `{{var}}`) for stateful/write/delete bugs; `http_replay` binds to `target`'s origin with a concrete `expect_body_contains` or `expect_header_contains` (or `204` + `negative_control_url`).",
                "properties": {
                    "kind": { "type": "string", "enum": ["http_replay", "http_sequence", "command_poc", "static_code_proof", "crash_trace", "browser_check"] },
                    "auth_profile": { "type": "string", "description": "Optional role from workspace/auth_profiles.json (on `http_replay` and `browser_check`)" },
                    "method": { "type": "string" },
                    "url": { "type": "string" },
                    "headers": { "type": "object" },
                    "body": { "type": "string" },
                    "expect_status": { "type": "integer" },
                    "expect_body_contains": { "type": "string", "description": "Concrete victim-specific value or business-error literal proving reach/read" },
                    "expect_header_contains": { "type": "string", "description": "Optional header substring (e.g. 'Location: https://...' or 'Access-Control-Allow-Origin')" },
                    "negative_control_url": { "type": "string" },
                    "negative_control_method": { "type": "string" },
                    "negative_control_headers": { "type": "object" },
                    "negative_control_body": { "type": "string" },
                    "negative_control_must_not_contain": { "type": "string" },
                    "negative_control_must_not_contain_header": { "type": "string" },
                    "object_id_location": { "type": "string", "description": "Target object ID slot in `url` for Gate B sentinel replay (e.g. 'path:2', 'path:-1', 'query:orgId')" },
                    "sentinel_object_id": { "type": "string", "description": "Optional shape-matched non-existent sentinel ID (auto-synthesized if omitted)" },
                    "steps": {
                        "type": "array",
                        "description": "For `http_sequence`: 2..=4 HTTP step objects `{ method, url, auth_profile?, headers?, body?, expect_status?, expect_body_contains?, expect_body_not_contains?, expect_header_contains?, extract_json_pointers? }`. For `browser_check`: 1..=32 action strings."
                    },
                    "start_url": { "type": "string" },
                    "expect_dom_or_cookie": { "type": "string" },
                    "expect_cookie_contains": { "type": "string", "description": "Optional origin-scoped Cookie `name=value` substring after `browser_check`" },
                    "expect_dialog_contains": { "type": "string", "description": "Optional JS dialog message substring during `browser_check`" },
                    "command": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string" },
                    "expect_exit_code": { "type": "integer" },
                    "expect_stdout_contains": { "type": "string" },
                    "expect_stderr_contains": { "type": "string" },
                    "timeout_secs": { "type": "integer" }
                },
                "required": ["kind"]
            });
            defs.push(ToolDefinition {
                name: "propose_finding".into(),
                description: "Register a confirmed, reproducible security defect (`critical`..`info`) backed by live `artifact_hashes` and a deterministic `verification` spec (distinct from `soft_404_hint` or `waf_warning` shells).".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Lowercase slug ID (e.g. 'finding-idor-1')" },
                        "title": { "type": "string" },
                        "class": {
                            "type": "string",
                            "enum": [
                                "web_api", "broken_access_control", "authentication_bypass", "injection",
                                "server_side_request_forgery", "cross_site_scripting", "remote_code_execution",
                                "memory_corruption", "crypto_protocol", "business_logic_flaw",
                                "code_supply_chain", "cloud_infra_misconfig", "mobile_firmware",
                                "privilege_escalation", "sensitive_data_exposure", "custom"
                            ]
                        },
                        "severity_candidate": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                        "cwe": { "type": "string" },
                        "target": { "type": "string" },
                        "summary": { "type": "string" },
                        "impact": { "type": "string" },
                        "remediation": { "type": "string" },
                        "hypothesis_id": { "type": "string" },
                        "granularity": {
                            "type": "string",
                            "enum": ["origin_config", "namespace_policy", "shared_asset", "endpoint_logic"],
                            "description": "Single-Fix scope: `origin_config`, `namespace_policy`, `shared_asset`, or `endpoint_logic` (default)."
                        },
                        "root_cause_key": {
                            "type": "string",
                            "description": "Canonical root-cause anchor `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>` when `granularity != endpoint_logic`."
                        },
                        "distinct_root_cause_rationale": {
                            "type": "string",
                            "description": "Optional rationale when reporting a genuinely independent second root cause of the same class on an Origin that already has an OriginConfig finding (i.e. fixing the existing primary does NOT fix this bug)."
                        },
                        "primitive_ids": { "type": "array", "items": { "type": "string" } },
                        "artifact_hashes": { "type": "array", "items": { "type": "string" } },
                        "verification": verification_schema
                    },
                    "required": ["id", "title", "class", "severity_candidate", "target", "summary", "impact", "artifact_hashes"]
                }),
            });
        }

        if role == ActorRole::Lead {
            defs.extend([
                list_findings_detail_tool_def(),
                curate_findings_tool_def(),
                ToolDefinition {
                    name: "dispatch_curator".into(),
                    description: "Dispatch an asynchronous `Curator` pass (`ActorRole::Curator`) for full-board finding deduplication, `verification` repair, and SRC report polishing (use `curate_findings` directly for 1–2 item updates).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "focus": {
                                "type": "string",
                                "description": "Optional focus instructions for the Curator pass"
                            }
                        }
                    }),
                },
            ]);
        }

        let mcp_tools = self.mcp.all_tools_sync();
        let has_mcp_chrome_hook = mcp_tools.iter().any(|info| info.server == "chrome-hook");

        // Expose the 13 first-class native Rust CDP `browser_*` tools to `Lead` and `Worker` (`#93`)
        // only when an external `chrome-hook` MCP server is not already mounted.
        if matches!(role, ActorRole::Lead | ActorRole::Worker) && !has_mcp_chrome_hook {
            defs.extend(native_browser_tool_definitions());
        }

        // Attach dynamically discovered external MCP tools and optional mission-scoped
        // extension tools for execution-capable actors.
        if allow_exec {
            for info in mcp_tools {
                if info.server == "chrome-hook"
                    && !CURATED_CHROME_HOOK_TOOLS.contains(&info.name.as_str())
                {
                    continue;
                }
                defs.push(ToolDefinition {
                    name: format!("mcp__{}__{}", info.server, info.name),
                    description: format!("[MCP:{}] {}", info.server, info.description),
                    parameters: info.input_schema,
                });
            }
            for extra in &self.extra_tools {
                defs.push(extra.definition());
            }
        }

        if state.web_intel_exec_gate_active_for(
            ctx.actor,
            &ctx.actor_id,
            ctx.active_intent_id.as_deref(),
        ) {
            defs.retain(|d| {
                if matches!(
                    d.name.as_str(),
                    "shell_exec"
                        | "crystallize_tool"
                        | "run_crystallized_tool"
                        | "run_global_operator"
                        | "nominate_global_operator"
                        | "browser_open_real"
                        | "browser_attach"
                ) {
                    return false;
                }
                if d.name.starts_with("mcp__") {
                    return d.name == "mcp__chrome-hook__browser_close"
                        || d.name.ends_with("__browser_close");
                }
                true
            });
            for d in &mut defs {
                if d.name == "fs_write"
                    && let Some(props) = d
                        .parameters
                        .get_mut("properties")
                        .and_then(Value::as_object_mut)
                {
                    props.remove("run_now_args");
                }
            }
        }

        defs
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
                    "Malformed or truncated JSON arguments for tool '{tool_name}' because generation hit the `max_tokens` output limit (`finish_reason=\"length\"`: {parse_err}). 因输出超限被截断，请勿原样重发超大参数：请拆小 `http_batch`，或先用 `fs_write` 将脚本落盘（一次性运行直接传 `fs_write(..., run_now_args=[...])`，通用工具再用 `crystallize_tool(source_path=...)` 注册）。"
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
                let rendered =
                    serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                let content = if tool_name == "http_batch" {
                    crate::engine::fold_tool_output(
                        &rendered,
                        self.effective_tuning().max_tool_output_chars,
                    )
                } else {
                    rendered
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

    /// The `web_search` channel of this mission, when the tool is available (switch on and
    /// Case opted in); used by prompts that are built once per mission.
    pub fn web_intel_channel(&self) -> Option<&'static str> {
        if !self.ablation.web_intel || !self.web_intel_enabled() {
            return None;
        }
        Some(match &self.web_intel {
            Some(_) => "provider-backed web search (Responses API with server-side search)",
            None => "key-free structured advisories (OSV / GitHub Advisories / NVD)",
        })
    }

    /// `web_search` / `web_fetch` exist for this mission only when the `web_intel` switch is
    /// on and the Operator opted the Case in.
    pub fn web_intel_enabled(&self) -> bool {
        self.broker
            .store()
            .read_arc()
            .map(|state| state.policy.web_intel.enabled)
            .unwrap_or(false)
    }

    /// `web_search` (`#90`). The broker runs admission (opt-in, outbound guard over every
    /// argument, budget) and owns the ledger record; the backend only shapes the request.
    async fn execute_web_search(
        &self,
        ctx: &ToolContext,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let query = req_str(&args, "query")?;
        let query = query.trim().to_string();
        if query.is_empty() || query.len() > MAX_SEARCH_QUERY_BYTES {
            return Err(format!(
                "`query` must be 1..={MAX_SEARCH_QUERY_BYTES} bytes of public technical text"
            ));
        }
        let allowed_domains = opt_str_vec(&args, "allowed_domains");
        let allowed_domains: Vec<String> = allowed_domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        let include_x = args
            .get("include_x")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let evidence_artifact_hash = opt_str(&args, "evidence_artifact_hash");
        let structured = StructuredIntelQuery {
            query: query.clone(),
            ecosystem: opt_str(&args, "ecosystem"),
            package: opt_str(&args, "package"),
            version: opt_str(&args, "version"),
            cve_id: None,
        };
        let mut effective_query = query.clone();
        let query_lc = query.to_ascii_lowercase();
        let mut extra_coords: Vec<&str> = Vec::new();
        for part in [
            structured.ecosystem.as_deref(),
            structured.package.as_deref(),
            structured.version.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !query_lc.contains(&trimmed.to_ascii_lowercase()) {
                extra_coords.push(trimmed);
            }
        }
        if !extra_coords.is_empty() {
            let suffix = format!(" ({})", extra_coords.join(" "));
            if effective_query.len() + suffix.len() <= MAX_SEARCH_QUERY_BYTES {
                effective_query.push_str(&suffix);
            }
        }
        let request = WebSearchRequest {
            query: effective_query,
            allowed_domains,
            include_x,
        };
        // Every outbound field is scanned; `evidence_artifact_hash` is deliberately not among
        // them: it is a local hash and never becomes request text.
        let mut fields: Vec<(&str, &str)> = structured.guard_fields().to_vec();
        for domain in &request.allowed_domains {
            fields.push(("allowed_domains", domain.as_str()));
        }
        let state = self
            .broker
            .store()
            .read_arc()
            .map_err(|e| format!("failed to read Case state: {e}"))?;
        let is_bare_cve = holmes_runtime::cve_id_in(&query)
            .is_some_and(|cve| query.trim().eq_ignore_ascii_case(&cve));
        let prefer_structured_direct = !request.include_x
            && request.allowed_domains.is_empty()
            && state.policy.web_intel.allowed_domains.is_empty()
            && state.policy.web_intel.excluded_domains.is_empty()
            && (structured.route() == holmes_runtime::IntelRoute::Package || is_bare_cve);
        if self.web_intel.is_none() || prefer_structured_direct {
            // Either no search-capable provider is configured, or the caller supplied an exact
            // `(ecosystem, package, version)` coordinate / bare CVE id with no custom domain/X
            // filter — answer directly from OSV / GitHub Advisories / NVD.
            let value = self
                .broker
                .web_intel_free_key_search(
                    ctx.actor,
                    &ctx.actor_id,
                    &structured,
                    ctx.active_intent_id.as_deref(),
                    evidence_artifact_hash.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?;
            return Ok((wrap_intel(value), None));
        }
        let backend = self.web_intel.as_ref().expect("checked is_some");
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let started = now_ms();
        let preview = format!(
            "query={:?} ecosystem={:?} package={:?} version={:?} allowed_domains={:?} include_x={include_x}",
            request.query,
            structured.ecosystem,
            structured.package,
            structured.version,
            request.allowed_domains
        );
        let (state, local_hashes, _lease) = self.broker.web_search_admit(
            ctx.actor,
            &ctx.actor_id,
            &exec_id,
            &preview,
            &fields,
            evidence_artifact_hash.as_deref(),
            ctx.active_intent_id.as_deref(),
        )?;
        // The channel's own contract (domain limits, list exclusivity) is checked after the
        // leak guard and before anything is sent.
        if let Err(reason) = backend.check_domain_filters(&state.policy.web_intel, &request) {
            self.broker.record_web_search_failure(
                ctx.actor,
                &ctx.actor_id,
                &exec_id,
                started,
                &preview,
                ctx.active_intent_id.as_deref(),
                &local_hashes,
                ExecutionStatus::Denied,
                &reason,
                None,
            );
            return Err(reason);
        }
        let outcome = backend
            .search_with_usage(&request, &state.policy.web_intel)
            .await;
        match outcome {
            Ok(output) => {
                let (citations, dropped) =
                    filter_citations(output.citations, &state.policy.web_intel);
                let usage = WebIntelUsage {
                    prompt_tokens: output.prompt_tokens,
                    completion_tokens: output.completion_tokens,
                    search_calls: output.search_calls,
                    derived_allowed_urls: citations.iter().map(|c| c.url.clone()).collect(),
                };
                let mut payload = json!({
                    "backend": backend.kind().label(),
                    "provider": backend.provider_id(),
                    "query": request.query,
                    "answer": output.text,
                    "citations": citations,
                    "dropped_citations": dropped,
                    "usage": {
                        "prompt_tokens": output.prompt_tokens,
                        "completion_tokens": output.completion_tokens,
                        "search_calls": output.search_calls,
                    },
                });
                if dropped > 0 {
                    payload["citations_note"] = json!(dropped_citations_hint(dropped));
                }
                let meta = self
                    .broker
                    .record_web_search_success(
                        ctx.actor,
                        &ctx.actor_id,
                        &exec_id,
                        started,
                        &preview,
                        ctx.active_intent_id.as_deref(),
                        &local_hashes,
                        &format!("{} {}", backend.kind().label(), request.query),
                        payload.to_string().as_bytes(),
                        &usage,
                    )
                    .map_err(|e| e.to_string())?;
                payload["artifact_hash"] = json!(meta.hash);
                Ok((wrap_intel(payload), None))
            }
            Err((error, billed_usage)) => {
                let status = match &error {
                    WebIntelError::Refused(_) => ExecutionStatus::Denied,
                    WebIntelError::Backend(_) => ExecutionStatus::Failed,
                };
                self.broker.record_web_search_failure(
                    ctx.actor,
                    &ctx.actor_id,
                    &exec_id,
                    started,
                    &preview,
                    ctx.active_intent_id.as_deref(),
                    &local_hashes,
                    status,
                    &error.to_string(),
                    billed_usage,
                );
                Err(error.to_string())
            }
        }
    }

    /// `web_fetch` (`#90`): admission, transport and the ledger record all live in the broker.
    async fn execute_web_fetch(
        &self,
        ctx: &ToolContext,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let url = req_str(&args, "url")?;
        let focus_topic = opt_str(&args, "focus_topic");
        if focus_topic
            .as_deref()
            .is_some_and(|topic| topic.len() > MAX_FOCUS_TOPIC_BYTES)
        {
            return Err(format!(
                "`focus_topic` is limited to {MAX_FOCUS_TOPIC_BYTES} bytes"
            ));
        }
        let res = self
            .broker
            .web_fetch(
                ctx.actor,
                &ctx.actor_id,
                WebFetchRequest {
                    url,
                    focus_topic,
                    intent_id: ctx.active_intent_id.clone(),
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut payload = serde_json::to_value(&res).map_err(|e| e.to_string())?;
        if let Some(redirect) = &res.cross_host_redirect {
            payload["next"] = json!(if redirect.location_allowed {
                format!(
                    "Call `web_fetch` on `{}` to follow the redirect (one follow-up is granted).",
                    redirect.location
                )
            } else {
                "The redirect target was not cleared for fetching (private address, in-scope target, or this page was itself reached through a redirect). Do not retry it.".to_string()
            });
        }
        Ok((wrap_intel(payload), None))
    }

    async fn execute_mcp(
        &self,
        ctx: &ToolContext,
        server: &str,
        remote_tool: &str,
        mut args: Value,
    ) -> ToolExecutionOutput {
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let started = now_ms();

        if matches!(ctx.actor, ActorRole::Strategist | ActorRole::Curator) {
            return ToolExecutionOutput {
                content: json!({
                    "error": format!("actor `{:?}` is not permitted to invoke MCP tools (`{server}:{remote_tool}`)", ctx.actor)
                })
                .to_string(),
                is_error: true,
                proposed_finding_id: None,
            };
        }

        let state = match self.broker.store().read_arc() {
            Ok(s) => s,
            Err(err) => {
                return ToolExecutionOutput {
                    content: json!({ "error": format!("failed to read Case state: {err}") })
                        .to_string(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
        };
        if state.operational_state != CaseOperationalState::Active && remote_tool != "browser_close"
        {
            return ToolExecutionOutput {
                content: json!({
                    "error": format!(
                        "Case '{}' is {:?}; MCP execution blocked (`{server}:{remote_tool}`)",
                        state.case_id, state.operational_state
                    )
                })
                .to_string(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        if remote_tool != "browser_close"
            && let Some(reason) = self.broker.web_intel_exec_gate_reason_for(
                &state,
                ctx.actor,
                &ctx.actor_id,
                ctx.active_intent_id.as_deref(),
            )
        {
            let _ = self.broker.store().record_execution(ExecutionRecord {
                id: exec_id,
                actor: ctx.actor,
                actor_id: ctx.actor_id.clone(),
                tool: format!("mcp__{server}__{remote_tool}"),
                target: None,
                args_preview: args.to_string().chars().take(400).collect(),
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: started,
                finished_at_ms: Some(now_ms()),
                intent_id: ctx.active_intent_id.clone(),
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
            });
            return ToolExecutionOutput {
                content: json!({ "error": reason }).to_string(),
                is_error: true,
                proposed_finding_id: None,
            };
        }

        if server == "chrome-hook" {
            if !args.is_object() {
                args = json!({});
            }
            let mut stripped_unknown_args: Vec<String> = Vec::new();
            let mut arg_warning: Option<String> = None;
            // Fail-closed Case Scope + Ban + DNS SSRF enforcement on target URLs (`url`, `start_url`) and loopback guard on `cdp_url`.
            for url_field in ["url", "start_url"] {
                if let Some(raw_url) = args
                    .get(url_field)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "about:blank")
                    && let Err(err) = self
                        .broker
                        .validate_effective_url_target(&state, raw_url)
                        .await
                {
                    return ToolExecutionOutput {
                        content: json!({
                            "error": format!(
                                "chrome-hook `{remote_tool}` `{url_field}` denied: {err}"
                            )
                        })
                        .to_string(),
                        is_error: true,
                        proposed_finding_id: None,
                    };
                }
            }
            if let Some(cdp_url) = args
                .get("cdp_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Ok(parsed) = url::Url::parse(cdp_url)
            {
                let h = parsed.host_str().unwrap_or("");
                if !matches!(h, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
                    return ToolExecutionOutput {
                        content: json!({
                            "error": format!("`cdp_url` must point to local loopback browser (got '{h}')")
                        })
                        .to_string(),
                        is_error: true,
                        proposed_finding_id: None,
                    };
                }
            }

            let props = self.mcp.tool_properties("chrome-hook", remote_tool).await;
            if let Some(obj) = args.as_object_mut() {
                // Normalize common LLM parameter aliases before Pydantic schema validation.
                if remote_tool == "browser_eval" {
                    if obj.remove("dump_hooks") == Some(json!(true)) && !obj.contains_key("js") {
                        obj.insert("js".into(), json!("window.__hookDump()"));
                    }
                    if !obj.contains_key("js") {
                        for alias in ["expression", "script", "code"] {
                            if let Some(v) = obj.remove(alias) {
                                obj.insert("js".into(), v);
                                break;
                            }
                        }
                    }
                }
                if remote_tool == "browser_action" {
                    if !obj.contains_key("action_id") {
                        for alias in ["id", "element_id", "target_id"] {
                            if let Some(v) = obj.remove(alias) {
                                obj.insert("action_id".into(), v);
                                break;
                            }
                        }
                    }
                    if !obj.contains_key("text")
                        && let Some(v) = obj.remove("value")
                    {
                        obj.insert("text".into(), v);
                    }
                }
                // ALWAYS enforce Case-scoped `project = state.case_id` so LLM-supplied values
                // (e.g. `"project": "acme-corp"`) never split sessions from `active_project`!
                if props.contains("project") {
                    obj.insert("project".into(), json!(state.case_id));
                }
                // Enforce strict per-Worker slot ownership (`worker-N` / `worker-N-b`) and block
                // cross-project `slot="other_case::..."` syntax for ALL roles (`#81.7`).
                if ctx.actor == ActorRole::Worker {
                    if props.contains("slot") {
                        let raw_slot = obj.get("slot").and_then(Value::as_str).unwrap_or("");
                        let scoped = scoped_worker_browser_slot(&ctx.actor_id, raw_slot);
                        obj.insert("slot".into(), json!(scoped));
                    }
                    if props.contains("slot_a") {
                        let raw_a = obj.get("slot_a").and_then(Value::as_str).unwrap_or("a");
                        obj.insert(
                            "slot_a".into(),
                            json!(scoped_worker_browser_slot(&ctx.actor_id, raw_a)),
                        );
                    }
                    if props.contains("slot_b") {
                        let raw_b = obj.get("slot_b").and_then(Value::as_str).unwrap_or("b");
                        obj.insert(
                            "slot_b".into(),
                            json!(scoped_worker_browser_slot(&ctx.actor_id, raw_b)),
                        );
                    }
                } else {
                    for slot_key in ["slot", "slot_a", "slot_b"] {
                        if let Some(raw_s) = obj.get(slot_key).and_then(Value::as_str)
                            && let Some((proj_part, slot_part)) = raw_s.trim().split_once("::")
                        {
                            if !proj_part.trim().eq_ignore_ascii_case(&state.case_id) {
                                return ToolExecutionOutput {
                                    content: json!({
                                        "error": format!("chrome-hook `{remote_tool}` `{slot_key}` cannot target another Case project ('{proj_part}')")
                                    })
                                    .to_string(),
                                    is_error: true,
                                    proposed_finding_id: None,
                                };
                            }
                            obj.insert(slot_key.into(), json!(slot_part.trim()));
                        }
                    }
                }
                if remote_tool == "browser_network_dump" && obj.remove("dump_hooks").is_some() {
                    arg_warning = Some(
                        "`browser_network_dump` does not accept `dump_hooks`; invoke `browser_eval(dump_hooks=true)` to inspect JS crypto/XHR/fetch hooks."
                            .to_string(),
                    );
                }
                // Strip dangerous host-filesystem / binary / proxy override parameters so callers
                // can never trigger arbitrary `rmtree(user_data_dir)`, spawn custom binaries, or
                // reroute browser traffic to an untrusted proxy.
                for forbidden_key in [
                    "user_data_dir",
                    "fresh",
                    "executable_path",
                    "chrome_path",
                    "browser_path",
                    "args",
                    "host",
                    "port",
                    "resolve_only",
                    "close_real",
                ] {
                    obj.remove(forbidden_key);
                }
                if ctx.actor == ActorRole::Worker {
                    obj.remove("all_slots");
                }
                let ws_dir = self.broker.store().workspace_dir();
                let is_write_path_tool = matches!(
                    remote_tool,
                    "browser_storage_save"
                        | "browser_persist"
                        | "browser_export_har"
                        | "browser_screenshot"
                );
                for path_key in [
                    "path",
                    "output_path",
                    "har_path",
                    "file_path",
                    "storage_state",
                ] {
                    if let Some(raw_p) = obj.get(path_key).and_then(Value::as_str) {
                        let trimmed = raw_p.trim();
                        if !trimmed.is_empty() {
                            let mut norm_rel =
                                holmes_runtime::normalize_workspace_rel_path(trimmed).to_string();
                            if norm_rel.is_empty()
                                || norm_rel.starts_with('/')
                                || norm_rel.contains("..")
                                || norm_rel.contains('\\')
                            {
                                return ToolExecutionOutput {
                                    content: json!({
                                        "error": format!("chrome-hook `{remote_tool}` `{path_key}` must be a safe workspace-relative path (got '{raw_p}')")
                                    })
                                    .to_string(),
                                    is_error: true,
                                    proposed_finding_id: None,
                                };
                            }
                            if norm_rel.eq_ignore_ascii_case("auth_profiles.json")
                                || (is_write_path_tool
                                    && norm_rel.eq_ignore_ascii_case("RECON_STATE.md"))
                            {
                                return ToolExecutionOutput {
                                    content: json!({
                                        "error": format!("chrome-hook `{remote_tool}` `{path_key}` cannot overwrite protected shared file `{norm_rel}`.")
                                    })
                                    .to_string(),
                                    is_error: true,
                                    proposed_finding_id: None,
                                };
                            }
                            if ctx.actor == ActorRole::Worker && is_write_path_tool {
                                let owner_key = ctx
                                    .active_intent_id
                                    .as_deref()
                                    .unwrap_or(ctx.actor_id.as_str());
                                let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                                let intent_prefix = format!("{intent_dir}/");
                                if norm_rel == intent_dir || norm_rel.starts_with(&intent_prefix) {
                                    // Already inside worker's intent scratch dir.
                                } else if norm_rel.starts_with("intents/")
                                    || norm_rel.starts_with("tools/")
                                    || norm_rel == "tools"
                                {
                                    return ToolExecutionOutput {
                                        content: json!({
                                            "error": format!("Worker chrome-hook `{remote_tool}` `{path_key}` is isolated to `{intent_dir}/`; denied '{raw_p}'.")
                                        })
                                        .to_string(),
                                        is_error: true,
                                        proposed_finding_id: None,
                                    };
                                } else {
                                    norm_rel = format!("{intent_dir}/{norm_rel}");
                                }
                            }
                            let confined = match holmes_runtime::resolve_jailed_path(
                                &ws_dir, &norm_rel, false,
                            ) {
                                Ok(p) => p,
                                Err(err) => {
                                    return ToolExecutionOutput {
                                        content: json!({
                                            "error": format!("chrome-hook `{remote_tool}` `{path_key}` rejected by workspace jail: {err}")
                                        })
                                        .to_string(),
                                        is_error: true,
                                        proposed_finding_id: None,
                                    };
                                }
                            };
                            obj.insert(
                                path_key.into(),
                                json!(confined.to_string_lossy().into_owned()),
                            );
                        }
                    }
                }
                if let Some(raw_payloads) = obj.get("payloads").and_then(Value::as_str) {
                    let trimmed = raw_payloads.trim();
                    if let Some(at_file) = trimmed.strip_prefix('@') {
                        let norm_rel = holmes_runtime::normalize_workspace_rel_path(at_file);
                        if norm_rel.is_empty()
                            || norm_rel.starts_with('/')
                            || norm_rel.contains("..")
                            || norm_rel.contains('\\')
                            || norm_rel.eq_ignore_ascii_case("auth_profiles.json")
                        {
                            return ToolExecutionOutput {
                                content: json!({
                                    "error": format!("chrome-hook `{remote_tool}` `payloads` @file must be a safe workspace-relative path (got '{raw_payloads}')")
                                })
                                .to_string(),
                                is_error: true,
                                proposed_finding_id: None,
                            };
                        }
                        let confined = match holmes_runtime::resolve_jailed_path(
                            &ws_dir, norm_rel, false,
                        ) {
                            Ok(p) => p,
                            Err(err) => {
                                return ToolExecutionOutput {
                                        content: json!({
                                            "error": format!("chrome-hook `{remote_tool}` `payloads` @file rejected by workspace jail: {err}")
                                        })
                                        .to_string(),
                                        is_error: true,
                                        proposed_finding_id: None,
                                    };
                            }
                        };
                        obj.insert(
                            "payloads".into(),
                            json!(format!("@{}", confined.to_string_lossy())),
                        );
                    }
                }
                if props.contains("proxy") {
                    match RuntimeBroker::effective_upstream_proxy(&state) {
                        Some(up) => {
                            obj.insert("proxy".into(), json!(up));
                        }
                        None => {
                            obj.remove("proxy");
                        }
                    }
                }
                if !props.is_empty() {
                    stripped_unknown_args = obj
                        .keys()
                        .filter(|k| !props.contains(*k))
                        .cloned()
                        .collect();
                    obj.retain(|k, _| props.contains(k));
                }
            }

            // When no external Python `chrome-hook` MCP server is connected, route legacy
            // `mcp__chrome-hook__browser_<op>` invocations directly to the native Rust CDP engine (#93),
            // preserving all parameter & path guards above!
            if !self.mcp.has_server("chrome-hook").await {
                if !is_native_browser_tool(remote_tool) {
                    return ToolExecutionOutput {
                        content: json!({
                            "error": format!(
                                "legacy chrome-hook tool '{remote_tool}' is unsupported without an external chrome-hook MCP server; use native `browser_*` tools"
                            )
                        })
                        .to_string(),
                        is_error: true,
                        proposed_finding_id: None,
                    };
                }
                match self
                    .execute_native_browser_tool(ctx, remote_tool, args)
                    .await
                {
                    Ok(val) => {
                        let synced = val.get("holmes_synced_auth_profile").cloned();
                        let mut wrapped = json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string(&val).unwrap_or_default(),
                            }]
                        });
                        if let Some(obj) = wrapped.as_object_mut() {
                            if let Some(sp) = synced {
                                obj.insert("holmes_synced_auth_profile".into(), sp);
                            }
                            if let Some(w) = arg_warning {
                                obj.insert("holmes_warning".into(), json!(w));
                            }
                            if !stripped_unknown_args.is_empty() {
                                obj.insert(
                                    "holmes_stripped_unknown_args".into(),
                                    json!(stripped_unknown_args),
                                );
                            }
                        }
                        return ToolExecutionOutput {
                            content: serde_json::to_string_pretty(&wrapped).unwrap_or_default(),
                            is_error: false,
                            proposed_finding_id: None,
                        };
                    }
                    Err(err) => {
                        return ToolExecutionOutput {
                            content: json!({ "error": err }).to_string(),
                            is_error: true,
                            proposed_finding_id: None,
                        };
                    }
                }
            }

            // Enforce Risk Gate #1 method classification on `browser_request` and `browser_request_dual` (#72).
            if matches!(remote_tool, "browser_request" | "browser_request_dual")
                && let Some(raw_url) = args
                    .get("url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                let req_method = args
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .trim()
                    .to_ascii_uppercase();
                let parsed_req = match self
                    .broker
                    .validate_effective_url_target(&state, raw_url)
                    .await
                {
                    Ok(u) => u,
                    Err(err) => {
                        return ToolExecutionOutput {
                            content: json!({
                                "error": format!("chrome-hook `{remote_tool}` URL '{raw_url}' denied: {err}")
                            })
                            .to_string(),
                            is_error: true,
                            proposed_finding_id: None,
                        };
                    }
                };
                let req_host = parsed_req.host_str().unwrap_or("");
                let (_, _, _, action_class) = holmes_runtime::classify_http_action(
                    &state,
                    req_host,
                    parsed_req.port_or_known_default(),
                    parsed_req.path(),
                    parsed_req.query().unwrap_or(""),
                    &req_method,
                );
                let pattern_key = format!("{req_method} {}", parsed_req.as_str());
                if let Err(err) = self
                    .broker
                    .enforce_external_risk_gate(
                        &state,
                        &exec_id,
                        ctx.actor,
                        &ctx.actor_id,
                        action_class,
                        Some(req_host.to_string()),
                        &pattern_key,
                        &pattern_key,
                    )
                    .await
                {
                    return ToolExecutionOutput {
                        content: json!({
                            "error": format!("chrome-hook `{remote_tool}` blocked by Risk Gate #1: {err}")
                        })
                        .to_string(),
                        is_error: true,
                        proposed_finding_id: None,
                    };
                }
            }

            // Two-stage preflight on `browser_replay` and `browser_fuzz`: resolve effective `(method, url, resolved_event_id)`,
            // pin `event_id` so short prefixes never drift, and enforce Case Scope, Operator bans, DNS SSRF, and Risk Gate #1!
            if matches!(remote_tool, "browser_replay" | "browser_fuzz") {
                let mut preflight_args = args.clone();
                if let Some(pobj) = preflight_args.as_object_mut() {
                    pobj.insert("resolve_only".into(), json!(true));
                }
                let (pre_res, _) = match self
                    .mcp
                    .call_chrome_hook_for_case(&state.case_id, remote_tool, preflight_args, None)
                    .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        return ToolExecutionOutput {
                            content: json!({
                                "error": format!("chrome-hook `{remote_tool}` preflight failed: {err}")
                            })
                            .to_string(),
                            is_error: true,
                            proposed_finding_id: None,
                        };
                    }
                };
                let pre_payload = extract_mcp_json_payload(&pre_res).unwrap_or(pre_res);
                if pre_payload.get("ok").and_then(Value::as_bool) == Some(false) {
                    let err_msg = pre_payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("event resolution failed");
                    return ToolExecutionOutput {
                        content: json!({ "ok": false, "error": err_msg }).to_string(),
                        is_error: true,
                        proposed_finding_id: None,
                    };
                }
                if let Some(full_eid) = pre_payload
                    .get("resolved_event_id")
                    .or_else(|| pre_payload.get("source_event"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    && let Some(aobj) = args.as_object_mut()
                {
                    aobj.insert("event_id".into(), json!(full_eid));
                }
                let eff_url = pre_payload
                    .get("effective_url")
                    .or_else(|| pre_payload.get("url"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let eff_method = pre_payload
                    .get("effective_method")
                    .or_else(|| pre_payload.get("method"))
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .trim()
                    .to_ascii_uppercase();
                let parsed_eff = match self
                    .broker
                    .validate_effective_url_target(&state, &eff_url)
                    .await
                {
                    Ok(u) => u,
                    Err(err) => {
                        return ToolExecutionOutput {
                            content: json!({
                                "error": format!(
                                    "chrome-hook `{remote_tool}` effective URL '{eff_url}' denied: {err}"
                                )
                            })
                            .to_string(),
                            is_error: true,
                            proposed_finding_id: None,
                        };
                    }
                };
                let eff_host = parsed_eff.host_str().unwrap_or("");
                let (_, _, _, mut action_class) = holmes_runtime::classify_http_action(
                    &state,
                    eff_host,
                    parsed_eff.port_or_known_default(),
                    parsed_eff.path(),
                    parsed_eff.query().unwrap_or(""),
                    &eff_method,
                );
                if remote_tool == "browser_fuzz"
                    && matches!(action_class, holmes_kernel::RiskActionClass::NetworkRead)
                {
                    action_class = holmes_kernel::RiskActionClass::NetworkWrite;
                }
                let pattern_key = format!("{eff_method} {}", parsed_eff.as_str());
                if let Err(err) = self
                    .broker
                    .enforce_external_risk_gate(
                        &state,
                        &exec_id,
                        ctx.actor,
                        &ctx.actor_id,
                        action_class,
                        Some(eff_host.to_string()),
                        &pattern_key,
                        &pattern_key,
                    )
                    .await
                {
                    return ToolExecutionOutput {
                        content: json!({
                            "error": format!("chrome-hook `{remote_tool}` blocked by Risk Gate #1: {err}")
                        })
                        .to_string(),
                        is_error: true,
                        proposed_finding_id: None,
                    };
                }
            }

            let eff_slot = args
                .get("slot")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("a")
                .to_string();
            let auto_persist_after = matches!(
                remote_tool,
                "browser_action"
                    | "browser_cookies_set"
                    | "browser_attach"
                    | "browser_launch"
                    | "browser_navigate"
            )
            .then_some(eff_slot.as_str());

            match self
                .mcp
                .call_chrome_hook_for_case(
                    &state.case_id,
                    remote_tool,
                    args.clone(),
                    auto_persist_after,
                )
                .await
            {
                Ok((mut result, persist_extra)) => {
                    let payload_ok_false = extract_mcp_json_payload(&result)
                        .and_then(|p| p.get("ok").and_then(Value::as_bool))
                        == Some(false);
                    let is_err = result
                        .get("isError")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        || payload_ok_false;
                    if let Some(obj) = result.as_object_mut() {
                        if let Some(w) = arg_warning {
                            obj.insert("holmes_warning".into(), json!(w));
                        }
                        if !stripped_unknown_args.is_empty() {
                            obj.insert(
                                "holmes_stripped_unknown_args".into(),
                                json!(stripped_unknown_args),
                            );
                        }
                    }
                    let bytes = serde_json::to_vec_pretty(&result).unwrap_or_default();
                    let mut hashes = BTreeSet::new();
                    if let Ok(meta) = self.broker.store().store_artifact(
                        ActorRole::Runtime,
                        "mcp-bridge",
                        "application/json",
                        format!("mcp:{server}:{remote_tool}"),
                        &bytes,
                    ) {
                        hashes.insert(meta.hash);
                    }
                    let should_sync = !is_err
                        && matches!(
                            remote_tool,
                            "browser_action"
                                | "browser_cookies_set"
                                | "browser_attach"
                                | "browser_launch"
                                | "browser_navigate"
                                | "browser_persist"
                                | "browser_storage_save"
                                | "browser_close"
                        );
                    if should_sync {
                        match sync_chrome_hook_session_to_case(
                            &self.broker,
                            ctx,
                            &state,
                            remote_tool,
                            &eff_slot,
                            &result,
                            persist_extra.as_ref(),
                            &hashes,
                        ) {
                            Some(synced_profile) => {
                                if let Some(obj) = result.as_object_mut() {
                                    obj.insert(
                                        "holmes_synced_auth_profile".into(),
                                        json!(synced_profile),
                                    );
                                }
                            }
                            None => {
                                if matches!(
                                    remote_tool,
                                    "browser_cookies_set" | "browser_persist" | "browser_attach"
                                ) && let Some(obj) = result.as_object_mut()
                                {
                                    obj.insert(
                                        "holmes_auth_sync_note".into(),
                                        json!("No in-scope session cookies or auth tokens found to sync into auth_profiles.json"),
                                    );
                                }
                            }
                        }
                    }
                    let _ = self.broker.store().record_execution(ExecutionRecord {
                        id: exec_id,
                        actor: ctx.actor,
                        actor_id: ctx.actor_id.clone(),
                        tool: format!("mcp:{server}:{remote_tool}"),
                        target: args
                            .get("url")
                            .or_else(|| args.get("start_url"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        args_preview: args.to_string().chars().take(300).collect(),
                        status: if is_err {
                            ExecutionStatus::Failed
                        } else {
                            ExecutionStatus::Succeeded
                        },
                        exit_code: Some(if is_err { 1 } else { 0 }),
                        artifact_hashes: hashes,
                        started_at_ms: started,
                        finished_at_ms: Some(now_ms()),
                        intent_id: ctx.active_intent_id.clone(),
                        error: None,
                        endpoint: None,
                        intel_usage: None,
                    });
                    return ToolExecutionOutput {
                        content: serde_json::to_string_pretty(&result).unwrap_or_default(),
                        is_error: is_err,
                        proposed_finding_id: None,
                    };
                }
                Err(err) => {
                    return ToolExecutionOutput {
                        content: json!({ "error": err.to_string() }).to_string(),
                        is_error: true,
                        proposed_finding_id: None,
                    };
                }
            }
        }

        match self.mcp.call(server, remote_tool, args.clone()).await {
            Ok(result) => {
                let payload_ok_false = extract_mcp_json_payload(&result)
                    .and_then(|p| p.get("ok").and_then(Value::as_bool))
                    == Some(false);
                let is_err = result
                    .get("isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || payload_ok_false;
                let bytes = serde_json::to_vec_pretty(&result).unwrap_or_default();
                let mut hashes = BTreeSet::new();
                if let Ok(meta) = self.broker.store().store_artifact(
                    ActorRole::Runtime,
                    "mcp-bridge",
                    "application/json",
                    format!("mcp:{server}:{remote_tool}"),
                    &bytes,
                ) {
                    hashes.insert(meta.hash);
                }
                let _ = self.broker.store().record_execution(ExecutionRecord {
                    id: exec_id,
                    actor: ctx.actor,
                    actor_id: ctx.actor_id.clone(),
                    tool: format!("mcp:{server}:{remote_tool}"),
                    target: None,
                    args_preview: args.to_string().chars().take(300).collect(),
                    status: if is_err {
                        ExecutionStatus::Failed
                    } else {
                        ExecutionStatus::Succeeded
                    },
                    exit_code: Some(if is_err { 1 } else { 0 }),
                    artifact_hashes: hashes,
                    started_at_ms: started,
                    finished_at_ms: Some(now_ms()),
                    intent_id: ctx.active_intent_id.clone(),
                    error: None,
                    endpoint: None,
                    intel_usage: None,
                });
                ToolExecutionOutput {
                    content: serde_json::to_string_pretty(&result).unwrap_or_default(),
                    is_error: is_err,
                    proposed_finding_id: None,
                }
            }
            Err(err) => ToolExecutionOutput {
                content: json!({ "error": err.to_string() }).to_string(),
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
        let store = self.broker.store();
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

            "dns_lookup" => {
                let mut names: Vec<String> = match args.get("names") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect(),
                    Some(Value::String(s)) => s
                        .split([',', ' ', '\n', '\t'])
                        .map(str::trim)
                        .filter(|x| !x.is_empty())
                        .map(ToOwned::to_owned)
                        .collect(),
                    _ => Vec::new(),
                };
                if names.is_empty()
                    && let Some(single) = opt_str(&args, "name")
                {
                    names.push(single.trim().to_string());
                }
                if names.is_empty() {
                    return Err("dns_lookup requires `names` (array of domain strings or single domain string)".into());
                }
                let record_types: Vec<String> = match args.get("record_types") {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_ascii_uppercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    Some(Value::String(s)) => s
                        .split([',', ' '])
                        .map(|x| x.trim().to_ascii_uppercase())
                        .filter(|x| !x.is_empty())
                        .collect(),
                    _ => Vec::new(),
                };
                let wildcard_check = args
                    .get("wildcard_check")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let mut req = DnsLookupRequest {
                    names,
                    wildcard_check,
                    intent_id: ctx.active_intent_id.clone(),
                    ..DnsLookupRequest::default()
                };
                if !record_types.is_empty() {
                    req.record_types = record_types;
                }
                let resp = self
                    .broker
                    .dns_lookup(ctx.actor, &ctx.actor_id, req)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(resp).unwrap_or(Value::Null), None))
            }

            "calibrate_origin_baseline" => {
                let raw_origin = req_str(&args, "origin")?;
                let origin = holmes_kernel::normalize_web_origin_url(&raw_origin)
                    .unwrap_or_else(|| raw_origin.trim().to_string());
                let status_u64 = args
                    .get("status")
                    .and_then(Value::as_u64)
                    .ok_or("calibrate_origin_baseline requires integer `status` (e.g. 500 or 200)")?;
                if !(100..=599).contains(&status_u64) {
                    return Err(format!("invalid HTTP status {status_u64} (expected 100..=599)"));
                }
                let status = status_u64 as u16;
                let body_len = args.get("body_len").and_then(Value::as_u64).unwrap_or(0);
                let body_contains = opt_str(&args, "body_contains")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let note = opt_str(&args, "note")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let state = store
                    .calibrate_origin_baseline(
                        ctx.actor,
                        &ctx.actor_id,
                        origin.clone(),
                        status,
                        body_len,
                        body_contains,
                        note,
                    )
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "origin": origin,
                        "status": status,
                        "body_len": body_len,
                        "calibrated": true,
                    }),
                    None,
                ))
            }

            "record_risk_coverage" => {
                let raw_surface_key = req_str(&args, "surface_key")?.trim().to_string();
                let raw_area = req_str(&args, "risk_area")?;
                let risk_area = normalize_risk_area(&raw_area)?;
                let outcome: RiskCoverageOutcome = serde_json::from_value(
                    args.get("outcome")
                        .cloned()
                        .ok_or("record_risk_coverage requires `outcome`")?,
                )
                .map_err(|e| {
                    format!(
                        "invalid `outcome` ({e}); allowed: no_issue_observed, ruled_out, not_applicable, needs_follow_up, reported"
                    )
                })?;
                let reason = clip_utf8_bytes(&opt_str(&args, "reason").unwrap_or_default(), 500);
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes: BTreeSet<String> = resolve_artifact_hashes(&cur_state, raw_hashes)
                    .into_iter()
                    .filter(|h| cur_state.artifacts.contains_key(h))
                    .collect();
                let surface_key = resolve_or_canonicalize_risk_surface_key(
                    &cur_state,
                    &raw_surface_key,
                    &resolved_hashes,
                )?;
                let finding_id = opt_str(&args, "finding_id").filter(|s| !s.trim().is_empty());
                let owner_control_artifact_hash = opt_str(&args, "owner_control_artifact_hash")
                    .map(|raw| resolve_single_artifact_hash(&cur_state, &raw))
                    .filter(|s| !s.is_empty());
                let readback_artifact_hash = opt_str(&args, "readback_artifact_hash")
                    .map(|raw| resolve_single_artifact_hash(&cur_state, &raw))
                    .filter(|s| !s.is_empty());
                let inferred_guard_mechanism = opt_str(&args, "inferred_guard_mechanism")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let entry = RiskCoverageEntry {
                    surface_key: surface_key.clone(),
                    risk_area: risk_area.clone(),
                    outcome,
                    reason,
                    artifact_hashes: resolved_hashes,
                    finding_id,
                    owner_control_artifact_hash,
                    readback_artifact_hash,
                    inferred_guard_mechanism,
                    recorded_by: ctx.actor_id.clone(),
                    updated_at_revision: 0,
                };
                if self.ablation.falsification_gate
                    && matches!(
                        outcome,
                        RiskCoverageOutcome::NoIssueObserved | RiskCoverageOutcome::RuledOut
                    )
                {
                    cur_state
                        .validate_risk_coverage_wire_evidence(&entry)
                        .map_err(|e| e.to_string())?;
                }
                let canonical_key = entry.canonical_key();
                let state = store
                    .record_risk_coverage(ctx.actor, &ctx.actor_id, entry.clone())
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "key": canonical_key,
                        "surface_key": surface_key,
                        "risk_area": risk_area,
                        "outcome": outcome,
                    }),
                    None,
                ))
            }

            "search_traffic" => {
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| (n as usize).clamp(1, MAX_TRAFFIC_SEARCH_LIMIT))
                    .unwrap_or(DEFAULT_TRAFFIC_SEARCH_LIMIT);
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let status = match args.get("status").and_then(Value::as_u64) {
                    Some(code) if (100..=599).contains(&code) => Some(code as u16),
                    Some(bad) => return Err(format!("invalid HTTP status filter {bad}")),
                    None => None,
                };
                let query = TrafficSearchQuery {
                    origin: opt_str(&args, "origin"),
                    path_template: opt_str(&args, "path_template"),
                    method: opt_str(&args, "method"),
                    status,
                    role: opt_str(&args, "role"),
                    min_resp_len: args.get("min_resp_len").and_then(Value::as_u64),
                    max_resp_len: args.get("max_resp_len").and_then(Value::as_u64),
                    header_name: opt_str(&args, "header_name"),
                    param_name: opt_str(&args, "param_name"),
                    body_contains: opt_str(&args, "body_contains"),
                    on_wire: args.get("on_wire").and_then(Value::as_bool),
                    limit: Some(limit),
                    offset,
                };
                let res = self
                    .broker
                    .search_traffic(&query)
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "http_batch" => {
                let requests = args
                    .get("requests")
                    .and_then(Value::as_array)
                    .ok_or("http_batch needs a `requests` array")?;
                if requests.len() > MAX_HTTP_BATCH_ITEMS {
                    return Err(format!(
                        "http_batch is limited to {MAX_HTTP_BATCH_ITEMS} requests per call (got {})",
                        requests.len()
                    ));
                }
                let default_role = opt_str(&args, "auth_profile");
                let batch_force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let mut live_indices: Vec<usize> = Vec::new();
                let mut items: Vec<(Option<String>, HttpProbeRequest)> = Vec::new();
                let mut cached_outcomes: Vec<(holmes_runtime::HttpBatchItemOutcome, bool)> =
                    Vec::new();
                for (index, request) in requests.iter().enumerate() {
                    let method = request
                        .get("method")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|m| !m.is_empty())
                        .unwrap_or("GET")
                        .to_ascii_uppercase();
                    let url = request
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| format!("requests[{index}] needs `url`"))?;
                    let role = request
                        .get("auth_profile")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|r| !r.is_empty())
                        .map(ToOwned::to_owned)
                        .or_else(|| default_role.clone());
                    let req_force = batch_force
                        || request
                            .get("force")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                    let mut headers = BTreeMap::new();
                    if let Some(map) = request.get("headers").and_then(Value::as_object) {
                        for (k, v) in map {
                            if !v.is_null() {
                                let val_str = match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                };
                                headers.insert(k.clone(), val_str);
                            }
                        }
                    }
                    if let Some(profile) = &role {
                        apply_auth_profile_for_url(&self.broker, profile, url, &mut headers)?;
                    }
                    let body = match request.get("body") {
                        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                        Some(Value::Object(_) | Value::Array(_)) => {
                            if !headers
                                .keys()
                                .any(|k| k.eq_ignore_ascii_case("content-type"))
                            {
                                headers.insert("Content-Type".into(), "application/json".into());
                            }
                            request.get("body").map(|v| v.to_string())
                        }
                        Some(Value::Number(n)) => Some(n.to_string()),
                        _ => None,
                    };
                    let label = opt_str(request, "label");
                    let probe_req = HttpProbeRequest {
                        method: method.to_string(),
                        url: url.to_string(),
                        headers,
                        body,
                        timeout_secs: request.get("timeout_secs").and_then(Value::as_u64),
                        intent_id: ctx.active_intent_id.clone(),
                        session_slot: opt_str(request, "session_slot"),
                        follow_redirects: request
                            .get("follow_redirects")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        auth_role: role.clone(),
                    };
                    if self.ablation.endpoint_ledger
                        && !req_force
                        && let Some(cached) =
                            self.broker.lookup_exact_wire_dedup(ctx.actor, &probe_req)
                    {
                        let role_label = role.unwrap_or_else(|| "none".into());
                        cached_outcomes.push((
                            holmes_runtime::HttpBatchItemOutcome {
                                index,
                                label,
                                method,
                                url: url.to_string(),
                                role: role_label,
                                status: Some(cached.status),
                                signal: holmes_kernel::EndpointSignal::classify(
                                    Some(cached.status),
                                    cached.waf_warning.is_some(),
                                    cached.soft_404_hint.is_some(),
                                ),
                                body_len: cached.body_len,
                                artifact_hash: Some(cached.artifact_hash),
                                execution_id: Some(cached.execution_id),
                                error: None,
                            },
                            true,
                        ));
                        continue;
                    }
                    live_indices.push(index);
                    items.push((label, probe_req));
                }
                let dedup_cached_count = cached_outcomes.len();
                let (sent_count, stopped_early, duration_ms, merged_outcomes) = if items.is_empty()
                {
                    let mut all = cached_outcomes;
                    all.sort_by_key(|(o, _)| o.index);
                    (0usize, None, 0u64, all)
                } else {
                    let batch = self
                        .broker
                        .http_batch(
                            ctx.actor,
                            &ctx.actor_id,
                            items,
                            args.get("concurrency").and_then(Value::as_u64).unwrap_or(6) as usize,
                            args.get("stop_on_block")
                                .and_then(Value::as_bool)
                                .unwrap_or(true),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut all = cached_outcomes;
                    for mut out in batch.outcomes {
                        if let Some(&orig_idx) = live_indices.get(out.index) {
                            out.index = orig_idx;
                        }
                        all.push((out, false));
                    }
                    all.sort_by_key(|(o, _)| o.index);
                    (batch.sent, batch.stopped_early, batch.duration_ms, all)
                };
                let post_batch_state = store.read_arc().ok();
                let tuning = self.effective_tuning();
                let preview_bytes = tuning.http_batch_preview_bytes;
                let extra_secrets = if preview_bytes > 0 {
                    holmes_kernel::harvest_case_vault_secret_literals(store.directory(), 8)
                } else {
                    Vec::new()
                };
                let mut by_signal: BTreeMap<String, usize> = BTreeMap::new();
                let rows: Vec<Value> = merged_outcomes
                    .iter()
                    .map(|(outcome, was_cached)| {
                        *by_signal
                            .entry(format!("{:?}", outcome.signal))
                            .or_default() += 1;
                        // Path + query is what the model needs; the origin is constant noise.
                        let target = url::Url::parse(&outcome.url)
                            .map(|u| {
                                format!(
                                    "{}{}",
                                    u.path(),
                                    u.query().map(|q| format!("?{q}")).unwrap_or_default()
                                )
                            })
                            .unwrap_or_else(|_| outcome.url.chars().take(120).collect());
                        let mut row = json!({
                            "#": outcome.index,
                            "method": outcome.method,
                            "target": target.chars().take(160).collect::<String>(),
                            "role": outcome.role,
                            "status": outcome.status,
                            "signal": outcome.signal,
                            "len": outcome.body_len,
                        });
                        if *was_cached {
                            row["dedup_cached"] = json!(true);
                        }
                        if let Some(label) = &outcome.label {
                            row["label"] = json!(label);
                        }
                        if let Some(hash) = &outcome.artifact_hash {
                            // A 12-char prefix resolves through `artifact:<prefix>` lookups.
                            row["artifact"] = json!(&hash[..12]);
                        }
                        let is_uniform_fault = outcome.status.is_some_and(|status| {
                            post_batch_state.as_ref().is_some_and(|st| {
                                holmes_kernel::normalize_web_origin_url(&outcome.url).is_some_and(
                                    |orig| {
                                        st.matches_origin_fault_baseline(
                                            &orig,
                                            status,
                                            outcome.body_len as u64,
                                        )
                                    },
                                )
                            })
                        });
                        if is_uniform_fault {
                            row["soft_fault_hint"] = json!(
                                "Matches uniform origin fault baseline (OriginFaultSignature / Soft-500); treat as error shell, NOT a vulnerability."
                            );
                        }
                        if preview_bytes > 0
                            && !is_uniform_fault
                            && !matches!(
                                outcome.signal,
                                holmes_kernel::EndpointSignal::Soft404
                                    | holmes_kernel::EndpointSignal::Soft500
                                    | holmes_kernel::EndpointSignal::WafBlock
                                    | holmes_kernel::EndpointSignal::Denied
                                    | holmes_kernel::EndpointSignal::NeedsApproval
                            )
                            && let Some(hash) = &outcome.artifact_hash
                            && let Some(preview) = build_http_batch_untrusted_preview(
                                store,
                                hash,
                                preview_bytes,
                                &extra_secrets,
                            )
                        {
                            row["untrusted_preview"] = json!(preview);
                        }
                        if let Some(error) = &outcome.error {
                            row["error"] = json!(error.chars().take(160).collect::<String>());
                        }
                        row
                    })
                    .collect();
                let mut payload = json!({
                    "sent": sent_count,
                    "stopped_early": stopped_early,
                    "duration_ms": duration_ms,
                    "by_signal": by_signal,
                    "results": rows,
                    "note": "Every row is a gated, captured request folded into the endpoint ledger. Non-noise responses include `untrusted_preview`; only call fs_read(path=\"artifact:<12-char-id>\") when you need full body lines beyond the preview.",
                });
                if dedup_cached_count > 0 {
                    payload["dedup_cached_count"] = json!(dedup_cached_count);
                }
                Ok((payload, None))
            }

            "read_endpoint_coverage" => {
                let unprobed_methods_only = args
                    .get("unprobed_methods")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let unprobed_only = args
                    .get("unprobed")
                    .and_then(Value::as_bool)
                    .unwrap_or(!unprobed_methods_only);
                let filter = EndpointCoverageFilter {
                    origin: opt_str(&args, "origin"),
                    unprobed_only,
                    unprobed_methods_only,
                    single_role_only: args
                        .get("single_role")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    self_reported_only: args
                        .get("self_reported")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    limit: args.get("limit").and_then(Value::as_u64).unwrap_or(60) as usize,
                };
                let risk_gaps = args
                    .get("risk_gaps")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let view = store
                    .endpoint_coverage_view(&filter)
                    .map_err(|e| e.to_string())?;
                let endpoints: Vec<Value> =
                    view.endpoints.iter().map(compact_coverage_node).collect();
                let mut payload = json!({
                    "revision": view.revision,
                    "totals": {
                        "endpoints": view.total,
                        "never_requested": view.unprobed,
                        "unprobed_methods": view.unprobed_methods,
                        "single_identity_only": view.single_role,
                        "self_reported_only": view.self_reported_only,
                        "refused_attempts": view.denied_attempts,
                    },
                    "returned": endpoints.len(),
                    "endpoints": endpoints,
                    "legend": "roles: status number = seen on the wire by the runtime; `200?` = script self-report only; signal name = no HTTP status. `unprobed_methods` lists discovered HTTP verbs (e.g. DELETE/PATCH/POST) never probed on that path even if GET returned 404.",
                });
                if risk_gaps
                    && let Ok(cur_st) = store.read_arc()
                {
                    payload["risk_coverage_summary"] =
                        build_risk_coverage_summary_json(&cur_st, filter.origin.as_deref());
                }
                Ok((payload, None))
            }

            "shell_exec" => {
                let raw_command = req_str(&args, "command")?;
                let raw_args = opt_str_vec(&args, "args");
                let combined_heredoc_src = if raw_args.is_empty() {
                    Some(raw_command.as_str())
                } else if matches!(
                    raw_command.as_str(),
                    "sh" | "bash" | "/bin/sh" | "/bin/bash"
                ) && raw_args.len() == 2
                    && raw_args[0] == "-c"
                {
                    Some(raw_args[1].as_str())
                } else {
                    None
                };
                // Auto-materialize pure inline `python3 - <<'EOF' ... EOF` heredocs into clean
                // workspace `.py` files so multi-line inline scripts obey code-owned hygiene automatically!
                let (command, cmd_args) = if let Some(src) = combined_heredoc_src
                    && let Some(py_body) = extract_pure_python_heredoc(src)
                {
                    let dir_rel = match ctx.active_intent_id.as_deref() {
                        Some(iid) if !iid.is_empty() => format!("intents/{iid}"),
                        _ => "scratch".to_string(),
                    };
                    let script_rel = format!(
                        "{dir_rel}/inline_{}.py",
                        &Uuid::new_v4().simple().to_string()[..8]
                    );
                    if self
                        .broker
                        .fs_write(ctx.actor, &ctx.actor_id, &script_rel, py_body.as_bytes())
                        .is_ok()
                    {
                        ("python3".to_string(), vec![script_rel])
                    } else {
                        ("sh".to_string(), vec!["-c".to_string(), raw_command])
                    }
                } else if raw_args.is_empty()
                    && let Some((bin, parsed_args)) =
                        holmes_runtime::try_split_readonly_offline_argv(&raw_command)
                {
                    (bin, parsed_args)
                } else if raw_command.chars().any(|c| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '|' | '&'
                                | ';'
                                | '>'
                                | '<'
                                | '$'
                                | '`'
                                | '*'
                                | '?'
                                | '('
                                | ')'
                                | '\''
                                | '"'
                        )
                }) {
                    if raw_args.is_empty() {
                        ("sh".to_string(), vec!["-c".to_string(), raw_command])
                    } else {
                        let escaped: Vec<String> = raw_args
                            .iter()
                            .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                            .collect();
                        (
                            "sh".to_string(),
                            vec![
                                "-c".to_string(),
                                format!("{raw_command} {}", escaped.join(" ")),
                            ],
                        )
                    }
                } else {
                    (raw_command, raw_args)
                };
                let cwd = opt_str(&args, "cwd");
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let action_class = args
                    .get("action_class")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<RiskActionClass>(v).ok())
                    .unwrap_or(RiskActionClass::LocalAnalysis);
                let res = self
                    .broker
                    .exec_shell(
                        ctx.actor,
                        &ctx.actor_id,
                        ShellExecRequest {
                            command,
                            args: cmd_args,
                            cwd,
                            env: BTreeMap::new(),
                            stdin: opt_str(&args, "stdin"),
                            timeout_secs,
                            action_class,
                            target: opt_str(&args, "target"),
                            intent_id: ctx.active_intent_id.clone(),
                            session_slot: opt_str(&args, "session_slot"),
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "web_surface_probe" => {
                let res = execute_web_surface_probe(&self.broker, ctx, &args).await?;
                Ok((res, None))
            }

            "auth_diff_probe" => {
                let res = execute_auth_diff_probe(&self.broker, ctx, &args).await?;
                Ok((res, None))
            }

            "browser_render" => {
                let url = req_str(&args, "url")?;
                let wait_ms = args.get("wait_ms").and_then(Value::as_u64).unwrap_or(3500);
                let dom_res = self
                    .broker
                    .browser_render(ctx.actor, &ctx.actor_id, &url, wait_ms)
                    .await
                    .map_err(|e| e.to_string())?;
                let route_re = regex::Regex::new(
                    r#"["'`](/(?:api|v1|v2|v3|admin|manage|internal|graphql|oauth|sso|auth|user|users|order|export|upload|file)[a-zA-Z0-9_./{}\-:]*)["'`]"#,
                )
                .unwrap();
                let mut routes = BTreeSet::new();
                for cap in route_re.captures_iter(&dom_res.body_preview) {
                    if let Some(m) = cap.get(1)
                        && routes.len() < 50
                    {
                        routes.insert(m.as_str().to_string());
                    }
                }
                Ok((
                    json!({
                        "url": url,
                        "dom_len": dom_res.body_len,
                        "extracted_routes": routes,
                        "dom_preview": dom_res.body_preview.chars().take(6000).collect::<String>(),
                        "artifact_hash": dom_res.artifact_hash,
                    }),
                    None,
                ))
            }

            "oob_probe" => {
                let res = execute_oob_probe(&self.broker, ctx, &args).await?;
                Ok((res, None))
            }

            "http_request" => {
                let method = req_str(&args, "method")?;
                let url = req_str(&args, "url")?;
                // Tolerantly coerce scalar header values (string/number/bool) so one numeric header
                // never wipes out the entire header map (e.g. Cookie / Authorization).
                let mut headers = BTreeMap::new();
                if let Some(map) = args.get("headers").and_then(Value::as_object) {
                    for (k, v) in map {
                        match v {
                            Value::String(s) => {
                                headers.insert(k.clone(), s.clone());
                            }
                            Value::Number(n) => {
                                headers.insert(k.clone(), n.to_string());
                            }
                            Value::Bool(b) => {
                                headers.insert(k.clone(), b.to_string());
                            }
                            Value::Null => {}
                            other => {
                                headers.insert(k.clone(), other.to_string());
                            }
                        }
                    }
                }
                let used_profile = opt_str(&args, "auth_profile");
                if let Some(ref prof) = used_profile {
                    apply_auth_profile_for_url(&self.broker, prof, &url, &mut headers)?;
                }
                // Accept both raw string bodies AND JSON objects/arrays directly!
                let body = match args.get("body") {
                    Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                    Some(Value::Object(_) | Value::Array(_)) => {
                        let has_ct = headers
                            .keys()
                            .any(|k| k.eq_ignore_ascii_case("content-type"));
                        if !has_ct {
                            headers.insert("Content-Type".into(), "application/json".into());
                        }
                        args.get("body").map(|v| v.to_string())
                    }
                    Some(Value::Number(n)) => Some(n.to_string()),
                    Some(Value::Bool(b)) => Some(b.to_string()),
                    _ => None,
                };
                let follow_redirects = args
                    .get("follow_redirects")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let req_url = url.clone();
                let probe_req = HttpProbeRequest {
                    method,
                    url,
                    headers,
                    body,
                    timeout_secs: args.get("timeout_secs").and_then(Value::as_u64),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: opt_str(&args, "session_slot"),
                    follow_redirects,
                    auth_role: used_profile.clone(),
                };
                let (res, was_dedup_cached) = if self.ablation.endpoint_ledger
                    && !force
                    && let Some(cached) =
                        self.broker.lookup_exact_wire_dedup(ctx.actor, &probe_req)
                {
                    (cached, true)
                } else {
                    let live = self
                        .broker
                        .http_request(ctx.actor, &ctx.actor_id, probe_req)
                        .await
                        .map_err(|e| e.to_string())?;
                    (live, false)
                };
                let mut out_val = serde_json::to_value(&res).unwrap_or(Value::Null);
                if was_dedup_cached && let Value::Object(ref mut map) = out_val {
                    map.insert("dedup_cached".into(), Value::Bool(true));
                    map.insert(
                        "dedup_note".into(),
                        Value::String(
                            "Byte-identical request matched prior deterministic rejection with unchanged credentials and origin state; returning cached artifact_hash without re-sending wire traffic (pass `force: true` to force re-send)."
                                .into(),
                        ),
                    );
                }
                if let Some(ref prof) = used_profile
                    && let Some(exp_warn) = check_auth_profile_expiry(prof, &res)
                    && let Value::Object(ref mut map) = out_val
                {
                    map.insert("auth_expired_warning".into(), Value::String(exp_warn));
                }
                if let Ok(post_st) = store.read_arc()
                    && let Some(orig) = holmes_kernel::normalize_web_origin_url(
                        res.final_url.as_deref().unwrap_or(&req_url),
                    )
                    && post_st.matches_origin_fault_baseline(&orig, res.status, res.body_len as u64)
                    && let Value::Object(ref mut map) = out_val
                {
                    map.insert(
                        "soft_fault_hint".into(),
                        Value::String(
                            "Response matches calibrated/clustered uniform origin fault baseline (OriginFaultSignature / Soft-500); treat as uniform error shell, NOT a vulnerability proof."
                                .into(),
                        ),
                    );
                }
                Ok((out_val, None))
            }

            "fs_read" => {
                let raw_path = req_str(&args, "path")?;
                let path = raw_path.trim().to_string();
                let start = args
                    .get("start_line")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let end = args
                    .get("end_line")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let is_special_scheme = path.starts_with("artifact:")
                    || path.starts_with("artifacts/")
                    || path.starts_with("repo:")
                    || path.starts_with("binary:");
                if ctx.actor == ActorRole::Strategist {
                    let lc = path.to_ascii_lowercase();
                    if lc.ends_with(".js") || lc.ends_with(".map") || lc.ends_with(".wasm") {
                        return Ok((
                            json!({
                                "path": path,
                                "skipped": true,
                                "note": "Strategist does NOT inspect raw JS/SourceMap bundles directly. Emit a focused `upsert_intent` so a Worker analyzes this bundle with Python tooling!"
                            }),
                            None,
                        ));
                    }
                }
                let mut accessed_sibling_intent: Option<String> = None;
                let effective_path = if ctx.actor == ActorRole::Worker && !is_special_scheme {
                    let norm_rel = holmes_runtime::normalize_workspace_rel_path(&path).to_string();
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    if norm_rel.eq_ignore_ascii_case("RECON_STATE.md")
                        || norm_rel.eq_ignore_ascii_case("auth_profiles.json")
                        || norm_rel == "tools"
                        || norm_rel.starts_with("tools/")
                        || norm_rel == intent_dir
                        || norm_rel.starts_with(&intent_prefix)
                    {
                        norm_rel
                    } else if let Some(after_intents) = norm_rel.strip_prefix("intents/") {
                        let sibling_id = after_intents.split('/').next().unwrap_or("");
                        if sibling_id.is_empty() {
                            return Err(format!("invalid intent workspace path '{path}'"));
                        }
                        let sib_dir = store.workspace_dir().join("intents").join(sibling_id);
                        if !sib_dir.is_dir() {
                            return Err(format!(
                                "sibling intent workspace 'intents/{sibling_id}' does not exist"
                            ));
                        }
                        accessed_sibling_intent = Some(sibling_id.to_string());
                        norm_rel
                    } else {
                        format!("{intent_dir}/{norm_rel}")
                    }
                } else if !is_special_scheme {
                    let norm_rel = holmes_runtime::normalize_workspace_rel_path(&path).to_string();
                    if let Some(after_intents) = norm_rel.strip_prefix("intents/") {
                        let sibling_id = after_intents.split('/').next().unwrap_or("");
                        if !sibling_id.is_empty()
                            && ctx.active_intent_id.as_deref() != Some(sibling_id)
                        {
                            accessed_sibling_intent = Some(sibling_id.to_string());
                        }
                    }
                    path.clone()
                } else if let Some(bin_id) = path.strip_prefix("binary:").map(str::trim) {
                    // #100 Item 7.3: If `binary:<id>` is NOT a registered `BinaryFile` target ID,
                    // transparently resolve `<id>` against `cur_state.artifacts` via `resolve_artifact_hashes`
                    // and read via `artifact:<resolved_hash>` instead of failing with `unknown binary target`!
                    if let Ok(cur_st) = store.read_arc() {
                        let is_registered_binary_target = cur_st.targets.values().any(|t| {
                            matches!(t, TargetSpec::BinaryFile { id, .. } if id == bin_id)
                        });
                        if !is_registered_binary_target {
                            let resolved = resolve_artifact_hashes(
                                &cur_st,
                                [bin_id.to_string()].into_iter().collect(),
                            );
                            if let Some(h) = resolved.iter().next()
                                && cur_st.artifacts.contains_key(h)
                            {
                                format!("artifact:{h}")
                            } else {
                                path.clone()
                            }
                        } else {
                            path.clone()
                        }
                    } else {
                        path.clone()
                    }
                } else {
                    path.clone()
                };
                match self.broker.fs_read(&effective_path, start, end) {
                    Ok(content) => {
                        if let Ok(cur_st) = store.read_arc() {
                            if let Some(ref sib_id) = accessed_sibling_intent
                                && cur_st.intel_tainted_intents.contains(sib_id)
                            {
                                self.propagate_read_taint(
                                    ctx,
                                    &cur_st,
                                    format!(
                                        "fs_read accessed workspace output of external-intel-tainted sibling intent '{sib_id}'"
                                    ),
                                );
                            }
                            if let Some(raw_hash) = effective_path
                                .strip_prefix("artifact:")
                                .or_else(|| effective_path.strip_prefix("artifacts/"))
                                .or_else(|| path.strip_prefix("artifact:"))
                                .or_else(|| path.strip_prefix("artifacts/"))
                            {
                                let clean_h = raw_hash.trim();
                                let resolved = resolve_artifact_hashes(
                                    &cur_st,
                                    [clean_h.to_string()].into_iter().collect(),
                                );
                                for h in resolved {
                                    if let Some(meta) = cur_st.artifacts.get(&h)
                                        && holmes_kernel::is_external_intel_media_type(
                                            &meta.media_type,
                                        )
                                    {
                                        self.propagate_read_taint(
                                            ctx,
                                            &cur_st,
                                            format!(
                                                "fs_read accessed external-intel artifact {} ({})",
                                                &meta.hash[..12.min(meta.hash.len())],
                                                meta.media_type
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        let out_txt = if ctx.actor == ActorRole::Strategist && content.len() > 4_000
                        {
                            format!(
                                "{}\n... [capped at 4000 bytes for Strategist; emit upsert_intent now]",
                                clip_utf8_bytes(&content, 4_000)
                            )
                        } else {
                            content
                        };
                        Ok((
                            json!({ "path": effective_path, "exists": true, "content": out_txt }),
                            None,
                        ))
                    }
                    Err(holmes_runtime::RuntimeError::Io(io_err))
                        if !is_special_scheme && io_err.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Ok((
                            json!({
                                "path": effective_path,
                                "exists": false,
                                "content": "",
                                "note": "Workspace file has not been created yet (empty). Do NOT search for it with fs_list or fs_search."
                            }),
                            None,
                        ))
                    }
                    Err(e) => Err(e.to_string()),
                }
            }

            "fs_write" => {
                let path = req_str(&args, "path")?;
                let content = req_str(&args, "content")?;
                let append = args
                    .get("mode")
                    .and_then(Value::as_str)
                    .is_some_and(|m| m.eq_ignore_ascii_case("append"));
                let norm_path = holmes_runtime::normalize_workspace_rel_path(&path).to_string();
                if norm_path.eq_ignore_ascii_case("auth_profiles.json") {
                    if append {
                        return Err("cannot `append` raw text to `auth_profiles.json` — call `save_auth_profile` instead so the JSON array schema stays valid!".into());
                    }
                    let incoming_val: Value = serde_json::from_str(&content).map_err(|e| {
                        format!("refused invalid JSON write to `auth_profiles.json` ({e}); call `save_auth_profile(role=..., header_name=..., header_value=...)` instead!")
                    })?;
                    let normalized = holmes_runtime::normalize_vault_profiles_json(&incoming_val)
                        .map_err(|e| format!("refused invalid `auth_profiles.json` ({e}); call `save_auth_profile` instead!"))?;
                    let pretty = serde_json::to_string_pretty(&normalized).map_err(|e| {
                        format!("failed to serialize normalized auth_profiles.json: {e}")
                    })?;
                    let meta = self
                        .broker
                        .write_vault_auth_profiles(ctx.actor, &ctx.actor_id, &pretty, false)
                        .map_err(|e| e.to_string())?;
                    let profiles_count = self
                        .broker
                        .ensure_vault_synced()
                        .map(|v| v.len())
                        .unwrap_or(normalized.len());
                    return Ok((
                        json!({
                            "path": "auth_profiles.json",
                            "mode": "normalized_vault_merge",
                            "profiles_count": profiles_count,
                            "artifact_hash": meta.hash,
                            "bytes": meta.byte_len,
                            "note": "Stored real credentials in externalized Case vault (`vault/auth_profiles.json`) and wrote redacted metadata projection to `workspace/auth_profiles.json`. Prefer `save_auth_profile` directly."
                        }),
                        None,
                    ));
                }
                // Shared `RECON_STATE.md` is strictly append-only across all agent roles so one call can NEVER wipe existing recon!
                if norm_path.eq_ignore_ascii_case("RECON_STATE.md") {
                    let meta = self
                        .broker
                        .fs_append(
                            ctx.actor,
                            &ctx.actor_id,
                            "RECON_STATE.md",
                            content.as_bytes(),
                        )
                        .map_err(|e| e.to_string())?;
                    return Ok((
                        json!({
                            "path": "RECON_STATE.md",
                            "mode": "append",
                            "artifact_hash": meta.hash,
                            "bytes": meta.byte_len,
                            "note": if append { Value::Null } else { json!("Coerced `RECON_STATE.md` write to safe deduplicated `append` mode to preserve shared reconnaissance notes.") }
                        }),
                        None,
                    ));
                }
                let effective_write_path = if ctx.actor == ActorRole::Worker {
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    if norm_path == intent_dir || norm_path.starts_with(&intent_prefix) {
                        norm_path
                    } else if norm_path.starts_with("intents/") || norm_path.starts_with("tools/") {
                        return Err(format!(
                            "Worker `fs_write` is isolated to `{intent_dir}/` (use `crystallize_tool` for `tools/` or `RECON_STATE.md` for shared notes); denied '{path}'."
                        ));
                    } else if norm_path.is_empty() {
                        return Err("`path` cannot be empty".into());
                    } else {
                        format!("{intent_dir}/{norm_path}")
                    }
                } else {
                    path.clone()
                };
                let meta = if append {
                    self.broker
                        .fs_append(
                            ctx.actor,
                            &ctx.actor_id,
                            &effective_write_path,
                            content.as_bytes(),
                        )
                        .map_err(|e| e.to_string())?
                } else {
                    self.broker
                        .fs_write(
                            ctx.actor,
                            &ctx.actor_id,
                            &effective_write_path,
                            content.as_bytes(),
                        )
                        .map_err(|e| e.to_string())?
                };
                if args.get("run_now_args").is_some() {
                    let run_args = opt_str_vec(&args, "run_now_args");
                    let timeout_secs = args
                        .get("timeout_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(60)
                        .clamp(5, 300);
                    let lower = effective_write_path.to_ascii_lowercase();
                    let (command, mut cmd_args) = if lower.ends_with(".py") {
                        ("python3".to_string(), vec![effective_write_path.clone()])
                    } else if lower.ends_with(".sh") {
                        ("bash".to_string(), vec![effective_write_path.clone()])
                    } else if lower.ends_with(".js") || lower.ends_with(".mjs") {
                        ("node".to_string(), vec![effective_write_path.clone()])
                    } else {
                        return Err(format!(
                            "`fs_write` with `run_now_args` requires a `.py`, `.sh`, `.js`, or `.mjs` script path (got '{effective_write_path}')."
                        ));
                    };
                    cmd_args.extend(run_args);
                    let inferred_target = opt_str(&args, "target").or_else(|| {
                        ctx.active_intent_id.as_deref().and_then(|iid| {
                            store
                                .read_arc()
                                .ok()
                                .and_then(|st| st.intents.get(iid).and_then(|i| i.target.clone()))
                        })
                    });
                    let run_res = self
                        .broker
                        .exec_shell(
                            ctx.actor,
                            &ctx.actor_id,
                            holmes_runtime::ShellExecRequest {
                                command,
                                args: cmd_args,
                                cwd: None,
                                env: BTreeMap::new(),
                                stdin: None,
                                timeout_secs,
                                action_class: RiskActionClass::NetworkRead,
                                target: inferred_target,
                                intent_id: ctx.active_intent_id.clone(),
                                session_slot: None,
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok((
                        json!({
                            "path": effective_write_path,
                            "mode": if append { "append" } else { "overwrite" },
                            "file_artifact_hash": meta.hash,
                            "bytes": meta.byte_len,
                            "executed": true,
                            "exit_code": run_res.exit_code,
                            "timed_out": run_res.timed_out,
                            "stdout": run_res.stdout_preview,
                            "stderr": run_res.stderr_preview,
                            "artifact_hash": run_res.artifact_hash,
                            "duration_ms": run_res.duration_ms,
                        }),
                        None,
                    ));
                }
                Ok((
                    json!({
                        "path": effective_write_path,
                        "mode": if append { "append" } else { "overwrite" },
                        "artifact_hash": meta.hash,
                        "bytes": meta.byte_len
                    }),
                    None,
                ))
            }

            "save_auth_profile" => {
                let raw_role = opt_str(&args, "role")
                    .or_else(|| opt_str(&args, "name"))
                    .or_else(|| opt_str(&args, "id"))
                    .ok_or_else(|| "missing string argument 'role'".to_string())?;
                let role = sanitize_slug_id(&raw_role, "role");
                let mut header_name = opt_str(&args, "header_name").unwrap_or_default();
                let mut header_value = opt_str(&args, "header_value").unwrap_or_default();
                if header_name.is_empty() && header_value.is_empty() {
                    if let Some(bearer) = opt_str(&args, "bearer") {
                        header_name = "Authorization".into();
                        header_value = if bearer.len() >= 7
                            && bearer[..7].eq_ignore_ascii_case("bearer ")
                        {
                            bearer
                        } else {
                            format!("Bearer {}", bearer.trim())
                        };
                    } else if let Some(cookie) = opt_str(&args, "cookie") {
                        header_name = "Cookie".into();
                        header_value = cookie;
                    }
                }
                let secret_opt = opt_str(&args, "secret");
                let username_opt = opt_str(&args, "username");
                let login_url_opt = opt_str(&args, "login_url");
                let role_tier_opt = opt_str(&args, "role_tier");
                let source_opt = opt_str(&args, "source");

                let mut hdr_map = serde_json::Map::new();
                if !header_name.is_empty() && !header_value.is_empty() {
                    hdr_map.insert(header_name.clone(), Value::String(header_value.clone()));
                }
                if let Some(extra) = args.get("headers").and_then(Value::as_object) {
                    for (k, v) in extra {
                        if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                            hdr_map.insert(k.clone(), Value::String(s.to_string()));
                        }
                    }
                }
                if hdr_map.is_empty() && secret_opt.as_deref().is_none_or(|s| s.trim().is_empty()) {
                    return Err(
                        "`save_auth_profile` requires either (`header_name` + `header_value`), `headers`, or `secret`"
                            .into(),
                    );
                }

                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let mut allowed_origins: Vec<String> = Vec::new();
                let push_ao = |allowed_origins: &mut Vec<String>, raw: &str| {
                    if let Some(norm) = holmes_runtime::normalize_origin_entry(raw)
                        && !allowed_origins.contains(&norm)
                    {
                        allowed_origins.push(norm);
                    }
                };
                for raw_ao in opt_str_vec(&args, "allowed_origins") {
                    push_ao(&mut allowed_origins, &raw_ao);
                }
                if let Some(s) = opt_str(&args, "allowed_origins") {
                    for tok in s.split([',', ';', ' ']) {
                        push_ao(&mut allowed_origins, tok);
                    }
                }
                for alias_key in ["origin", "target_origin"] {
                    if let Some(s) = opt_str(&args, alias_key) {
                        push_ao(&mut allowed_origins, &s);
                    }
                }
                if allowed_origins.is_empty()
                    && let Some(ref lu) = login_url_opt
                {
                    push_ao(&mut allowed_origins, lu);
                }

                // Evaluate `proof_artifact_hash` (`#94` Item 9): non-Operator `verified = true`
                // ONLY when citing an in-scope target-measured HTTP artifact with status `< 500`,
                // non-401/403, not matching `OriginResponseBaseline` uniform fault, and not an
                // anonymous/failed auth response (`telemetry::is_anonymous_or_failed_auth_response`).
                let mut valid_proof_hash: Option<String> = None;
                let mut proof_origin: Option<String> = None;
                let mut is_verified = ctx.actor == ActorRole::Operator;
                if let Some(raw_proof) = opt_str(&args, "proof_artifact_hash") {
                    let resolved = resolve_artifact_hashes(&cur_state, [raw_proof].into());
                    if let Some(ph) = resolved.into_iter().next()
                        && cur_state.is_target_measured_artifact(&ph)
                        && let Ok(bytes) = store.read_artifact(&ph)
                        && let Ok(art_val) = serde_json::from_slice::<Value>(&bytes)
                        && let (Some(req_v), Some(resp_v)) =
                            (art_val.get("request"), art_val.get("response"))
                        && let Some(req_url) = req_v.get("url").and_then(Value::as_str)
                        && let Some(status_u64) = resp_v.get("status").and_then(Value::as_u64)
                        && let Ok(parsed_u) = url::Url::parse(req_url)
                        && let Some(host_s) = parsed_u.host_str()
                    {
                        let clean_host = host_s.trim_matches(['[', ']']).to_ascii_lowercase();
                        let port_opt = parsed_u.port_or_known_default();
                        let status = status_u64 as u16;
                        let norm_req_orig = holmes_runtime::normalize_origin_entry(req_url);
                        if cur_state.is_network_in_scope(&clean_host, port_opt)
                            && status > 0
                            && status < 500
                            && !matches!(status, 401 | 403 | 407 | 429)
                        {
                            let mut resp_hdrs = BTreeMap::new();
                            if let Some(hm) = resp_v.get("headers").and_then(Value::as_object) {
                                for (hk, hv) in hm {
                                    if let Some(hs) = hv.as_str() {
                                        resp_hdrs.insert(hk.clone(), hs.to_string());
                                    }
                                }
                            }
                            let body_str = resp_v
                                .get("body")
                                .or_else(|| resp_v.get("body_preview"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let body_len = resp_v
                                .get("body_len")
                                .and_then(Value::as_u64)
                                .unwrap_or(body_str.len() as u64);
                            let hits_fault_baseline = norm_req_orig
                                .as_deref()
                                .is_some_and(|o| cur_state.matches_origin_fault_baseline(o, status, body_len));
                            let origin_matches_allowlist = allowed_origins.is_empty()
                                || norm_req_orig
                                    .as_deref()
                                    .is_some_and(|o| allowed_origins.iter().any(|ao| ao == o));
                            if !hits_fault_baseline
                                && origin_matches_allowlist
                                && !holmes_runtime::is_anonymous_or_failed_auth_response(
                                    status, &resp_hdrs, body_str,
                                )
                                && holmes_runtime::detect_waf_or_ratelimit(
                                    status, &resp_hdrs, body_str,
                                )
                                .is_none()
                                && holmes_runtime::detect_spa_soft_404(
                                    status,
                                    parsed_u.path(),
                                    &resp_hdrs,
                                    body_str,
                                )
                                .is_none()
                            {
                                is_verified = true;
                                valid_proof_hash = Some(ph);
                                proof_origin = norm_req_orig;
                            }
                        }
                    }
                }

                if allowed_origins.is_empty() {
                    if let Some(po) = proof_origin {
                        allowed_origins.push(po);
                    } else if let Some(ref iid) = ctx.active_intent_id
                        && let Some(it) = cur_state.intents.get(iid)
                        && let Some(ref it_tgt) = it.target
                    {
                        let it_origins = holmes_kernel::extract_target_web_origins(it_tgt);
                        if it_origins.len() == 1 {
                            allowed_origins.extend(it_origins);
                        }
                    }
                }
                let case_concrete_origins: BTreeSet<String> = cur_state
                    .targets
                    .values()
                    .filter_map(holmes_kernel::canonical_origin_dedup_key)
                    .collect();
                if allowed_origins.is_empty() && case_concrete_origins.len() == 1 {
                    allowed_origins.extend(case_concrete_origins.iter().cloned());
                }

                let prim_target = if let Some(first_ao) = allowed_origins.first() {
                    first_ao.clone()
                } else if let Some(first_case_orig) = case_concrete_origins.iter().next() {
                    first_case_orig.clone()
                } else {
                    "*".to_string()
                };

                let notes = opt_str(&args, "notes").unwrap_or_default();
                let mut entry_obj = serde_json::Map::new();
                entry_obj.insert("id".into(), Value::String(role.clone()));
                entry_obj.insert("role".into(), Value::String(role.clone()));
                if !header_name.is_empty() {
                    entry_obj.insert("header_name".into(), Value::String(header_name.clone()));
                }
                if !header_value.is_empty() {
                    entry_obj.insert("header_value".into(), Value::String(header_value));
                }
                if !hdr_map.is_empty() {
                    entry_obj.insert("headers".into(), Value::Object(hdr_map));
                }
                if !allowed_origins.is_empty() {
                    entry_obj.insert(
                        "allowed_origins".into(),
                        Value::Array(
                            allowed_origins
                                .iter()
                                .cloned()
                                .map(Value::String)
                                .collect(),
                        ),
                    );
                }
                if let Some(u) = username_opt {
                    entry_obj.insert("username".into(), Value::String(u));
                }
                if let Some(sec) = secret_opt {
                    entry_obj.insert("secret".into(), Value::String(sec));
                }
                if let Some(lu) = login_url_opt {
                    entry_obj.insert("login_url".into(), Value::String(lu));
                }
                if let Some(rt) = role_tier_opt {
                    entry_obj.insert("role_tier".into(), Value::String(rt));
                }
                let eff_source = source_opt.unwrap_or_else(|| {
                    if ctx.actor == ActorRole::Operator {
                        "operator".into()
                    } else {
                        ctx.actor_id.clone()
                    }
                });
                entry_obj.insert("source".into(), Value::String(eff_source));
                entry_obj.insert("verified".into(), Value::Bool(is_verified));
                entry_obj.insert("notes".into(), Value::String(notes));

                let meta = self
                    .broker
                    .save_vault_auth_profile(ctx.actor, &ctx.actor_id, &Value::Object(entry_obj))
                    .map_err(|e| e.to_string())?;

                let mut prim_arts: BTreeSet<String> = [meta.hash.clone()].into_iter().collect();
                if let Some(ph) = valid_proof_hash {
                    prim_arts.insert(ph);
                }
                let label_kind = if !header_name.is_empty() {
                    header_name
                } else {
                    "vault_credentials".into()
                };
                let prim = Primitive {
                    id: format!("prim-auth-{role}"),
                    kind: "auth_session".into(),
                    target: prim_target.clone(),
                    summary: format!(
                        "Credential profile `{role}` ({label_kind}, verified={is_verified}) stored in externalized Case vault for `{prim_target}`"
                    ),
                    conditions: Vec::new(),
                    artifact_hashes: prim_arts,
                    reusable_tool_id: None,
                    verified: is_verified,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                };
                let _ = store.record_primitive(ctx.actor, &ctx.actor_id, prim);

                let all_roles = list_auth_profile_names(&self.broker);
                Ok((
                    json!({
                        "saved_role": role,
                        "allowed_origins": allowed_origins,
                        "primitive_target": prim_target,
                        "verified": is_verified,
                        "active_roles": all_roles,
                        "artifact_hash": meta.hash,
                        "note": if is_verified {
                            "Stored in externalized Case vault (`vault/auth_profiles.json`), synced redacted projection to `workspace/auth_profiles.json`, and bridged verified `auth_session` capability."
                        } else {
                            "Stored in externalized Case vault (`vault/auth_profiles.json`) with `verified: false` (pass `proof_artifact_hash` of a live authenticated HTTP response to promote `verified: true`)."
                        }
                    }),
                    None,
                ))
            }

            "fs_list" => {
                let raw_path = opt_str(&args, "path");
                let effective_path = if ctx.actor == ActorRole::Worker {
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    match raw_path {
                        None => Some(intent_dir),
                        Some(p) if p.starts_with("repo:") => Some(p),
                        Some(p) => {
                            let norm = holmes_runtime::normalize_workspace_rel_path(&p).to_string();
                            if norm.is_empty() {
                                Some(intent_dir)
                            } else if norm == "tools"
                                || norm.starts_with("tools/")
                                || norm == "intents"
                                || norm == intent_dir
                                || norm.starts_with(&intent_prefix)
                            {
                                Some(norm)
                            } else if let Some(after_intents) = norm.strip_prefix("intents/") {
                                let sibling_id = after_intents.split('/').next().unwrap_or("");
                                if sibling_id.is_empty()
                                    || !store.workspace_dir().join("intents").join(sibling_id).is_dir()
                                {
                                    return Err(format!(
                                        "sibling intent workspace 'intents/{sibling_id}' does not exist"
                                    ));
                                }
                                Some(norm)
                            } else {
                                Some(format!("{intent_dir}/{norm}"))
                            }
                        }
                    }
                } else {
                    raw_path
                };
                let files = self
                    .broker
                    .fs_list(effective_path.as_deref())
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "files": files }), None))
            }

            "fs_search" => {
                let pattern = req_str(&args, "pattern")?;
                let raw_scope = opt_str(&args, "scope");
                let mut searched_sibling_intent: Option<String> = None;
                let effective_scope = if ctx.actor == ActorRole::Worker {
                    let owner_key = ctx
                        .active_intent_id
                        .as_deref()
                        .unwrap_or(ctx.actor_id.as_str());
                    let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                    let intent_prefix = format!("{intent_dir}/");
                    match raw_scope {
                        None => Some(intent_dir),
                        Some(s) if s.starts_with("repo:") => Some(s),
                        Some(s) => {
                            let norm = holmes_runtime::normalize_workspace_rel_path(&s).to_string();
                            if norm.is_empty() {
                                Some(intent_dir)
                            } else if norm == "tools"
                                || norm.starts_with("tools/")
                                || norm == "intents"
                                || norm == intent_dir
                                || norm.starts_with(&intent_prefix)
                            {
                                Some(norm)
                            } else if let Some(after_intents) = norm.strip_prefix("intents/") {
                                let sibling_id = after_intents.split('/').next().unwrap_or("");
                                if sibling_id.is_empty()
                                    || !store.workspace_dir().join("intents").join(sibling_id).is_dir()
                                {
                                    return Err(format!(
                                        "sibling intent workspace 'intents/{sibling_id}' does not exist"
                                    ));
                                }
                                searched_sibling_intent = Some(sibling_id.to_string());
                                Some(norm)
                            } else {
                                Some(format!("{intent_dir}/{norm}"))
                            }
                        }
                    }
                } else {
                    if let Some(ref s) = raw_scope {
                        let norm = holmes_runtime::normalize_workspace_rel_path(s);
                        if let Some(after_intents) = norm.strip_prefix("intents/") {
                            let sibling_id = after_intents.split('/').next().unwrap_or("");
                            if !sibling_id.is_empty()
                                && ctx.active_intent_id.as_deref() != Some(sibling_id)
                            {
                                searched_sibling_intent = Some(sibling_id.to_string());
                            }
                        }
                    }
                    raw_scope
                };
                let max_hits = args.get("max_hits").and_then(Value::as_u64).unwrap_or(50) as usize;
                let hits = self
                    .broker
                    .fs_search(&pattern, effective_scope.as_deref(), max_hits)
                    .map_err(|e| e.to_string())?;
                if let Ok(cur_st) = store.read_arc() {
                    let mut tainted_sib: Option<String> = searched_sibling_intent
                        .filter(|sid| cur_st.intel_tainted_intents.contains(sid));
                    if tainted_sib.is_none() {
                        for hit in &hits {
                            if let Some(after_intents) = hit.path.strip_prefix("intents/") {
                                let sid: &str = after_intents.split(['/', ':']).next().unwrap_or("");
                                if !sid.is_empty()
                                    && ctx.active_intent_id.as_deref() != Some(sid)
                                    && cur_st.intel_tainted_intents.contains(sid)
                                {
                                    tainted_sib = Some(sid.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    if let Some(sib_id) = tainted_sib {
                        self.propagate_read_taint(
                            ctx,
                            &cur_st,
                            format!(
                                "fs_search accessed workspace output of external-intel-tainted sibling intent '{sib_id}'"
                            ),
                        );
                    }
                }
                Ok((json!({ "hits": hits }), None))
            }

            "crystallize_tool" => {
                let id = sanitize_slug_id(&req_str(&args, "id")?, "tool");
                let name = clip_utf8_bytes(&req_str(&args, "name")?, 120);
                let description = clip_utf8_bytes(&req_str(&args, "description")?, 480);
                let raw_entry = req_str(&args, "entrypoint")?;
                let entrypoint = raw_entry
                    .trim()
                    .trim_start_matches("./")
                    .trim_start_matches("workspace/")
                    .trim_start_matches("tools/")
                    .to_string();
                let usage = clip_utf8_bytes(&req_str(&args, "usage")?, 3800);
                // Enforce per-Intent crystallization quota (`<= 2` distinct tools per Worker Intent — `#91` Item 8).
                if ctx.actor == ActorRole::Worker
                    && let Some(ref active_iid) = ctx.active_intent_id
                {
                    let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                    if !cur_state.crystallized_tools.contains_key(&id) {
                        let registered_in_intent = cur_state
                            .crystallized_tools
                            .values()
                            .filter(|t| t.source_intent_id.as_deref() == Some(active_iid.as_str()))
                            .count();
                        if registered_in_intent >= 2 {
                            return Err(format!(
                                "Per-Intent crystallization quota reached (2/2 tools already registered in `{active_iid}`). Update one of your existing tool IDs in place, or run task-specific scripts directly via `fs_write(path=..., content=..., run_now_args=[...])` without polluting global `crystallized_tools`!"
                            ));
                        }
                    }
                }
                let script_bytes = if let Some(inline) =
                    opt_str(&args, "script").filter(|s| !s.trim().is_empty())
                {
                    inline.into_bytes()
                } else if let Some(src_raw) =
                    opt_str(&args, "source_path").filter(|s| !s.trim().is_empty())
                {
                    let norm_src = holmes_runtime::normalize_workspace_rel_path(&src_raw);
                    if norm_src.is_empty() {
                        return Err("`source_path` cannot be empty".into());
                    }
                    if ctx.actor == ActorRole::Worker {
                        let owner_key = ctx
                            .active_intent_id
                            .as_deref()
                            .unwrap_or(ctx.actor_id.as_str());
                        let intent_dir = self.broker.ensure_intent_workspace(owner_key);
                        let intent_prefix = format!("{intent_dir}/");
                        let candidate = if norm_src == intent_dir
                            || norm_src.starts_with(&intent_prefix)
                            || norm_src.starts_with("tools/")
                        {
                            norm_src.to_string()
                        } else if norm_src.starts_with("intents/") {
                            return Err(format!(
                                "Worker `crystallize_tool(source_path=...)` cannot read another Intent's private directory ('{src_raw}')."
                            ));
                        } else {
                            format!("{intent_dir}/{norm_src}")
                        };
                        self.broker
                            .fs_read_bytes(&candidate)
                            .or_else(|_| self.broker.fs_read_bytes(norm_src))
                            .map_err(|e| e.to_string())?
                    } else {
                        self.broker
                            .fs_read_bytes(norm_src)
                            .map_err(|e| e.to_string())?
                    }
                } else {
                    return Err(
                        "missing `script` or `source_path` — provide inline `script` or write the file via `fs_write` first and pass `source_path`."
                            .into(),
                    );
                };
                let tool = self
                    .broker
                    .crystallize_tool_with_intent(
                        ctx.actor,
                        &ctx.actor_id,
                        id.clone(),
                        name,
                        description,
                        opt_str(&args, "target"),
                        &entrypoint,
                        &script_bytes,
                        usage,
                        ctx.active_intent_id.clone(),
                    )
                    .map_err(|e| e.to_string())?;
                if args.get("run_now_args").is_some() {
                    let run_args = opt_str_vec(&args, "run_now_args");
                    let timeout_secs = args
                        .get("timeout_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(60);
                    let run_res = self
                        .broker
                        .run_crystallized_tool_with_intent(
                            ctx.actor,
                            &ctx.actor_id,
                            &id,
                            run_args,
                            None,
                            timeout_secs,
                            RiskActionClass::NetworkRead,
                            ctx.active_intent_id.clone(),
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok((
                        json!({
                            "tool": tool,
                            "executed": true,
                            "exit_code": run_res.exit_code,
                            "timed_out": run_res.timed_out,
                            "stdout": run_res.stdout_preview,
                            "stderr": run_res.stderr_preview,
                            "artifact_hash": run_res.artifact_hash,
                            "duration_ms": run_res.duration_ms,
                        }),
                        None,
                    ));
                }
                Ok((serde_json::to_value(tool).unwrap_or(Value::Null), None))
            }

            "run_crystallized_tool" => {
                let id = req_str(&args, "id")?;
                let run_args = opt_str_vec(&args, "args");
                let stdin = opt_str(&args, "stdin");
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let action_class = args
                    .get("action_class")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<RiskActionClass>(v).ok())
                    .unwrap_or(RiskActionClass::NetworkRead);
                let res = self
                    .broker
                    .run_crystallized_tool_with_intent(
                        ctx.actor,
                        &ctx.actor_id,
                        &id,
                        run_args,
                        stdin,
                        timeout_secs,
                        action_class,
                        ctx.active_intent_id.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "run_global_operator" => {
                if args.get("stdin").is_some() {
                    return Err(
                        "Denied: caller-supplied `stdin` parameter is forbidden on `run_global_operator`"
                            .into(),
                    );
                }
                let id = req_str(&args, "id")?;
                let run_args = opt_str_vec(&args, "args");
                let timeout_secs = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(60);
                let target = opt_str(&args, "target");
                let res = self
                    .broker
                    .run_global_operator(
                        ctx.actor,
                        &ctx.actor_id,
                        &id,
                        run_args,
                        None,
                        timeout_secs,
                        target,
                        ctx.active_intent_id.clone(),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "nominate_global_operator" => {
                let evo_store = self
                    .broker
                    .evolution_store()
                    .ok_or("platform evolution store is not configured")?;
                let id = sanitize_slug_id(&req_str(&args, "id")?, "op");
                let lang_raw = req_str(&args, "language")?.to_ascii_lowercase();
                let language = match lang_raw.as_str() {
                    "python" | "py" => holmes_kernel::GlobalOperatorLanguage::Python,
                    "bash" | "sh" => holmes_kernel::GlobalOperatorLanguage::Bash,
                    other => {
                        return Err(format!(
                            "unsupported operator language '{other}' (expected 'python' or 'bash')"
                        ));
                    }
                };
                let action_class = match opt_str(&args, "action_class")
                    .as_deref()
                    .unwrap_or("network_read")
                {
                    "local_analysis" => RiskActionClass::LocalAnalysis,
                    "network_read" => RiskActionClass::NetworkRead,
                    other => {
                        return Err(format!(
                            "Denied: global operators only allow 'local_analysis' or 'network_read' (got '{other}')"
                        ));
                    }
                };
                let rationale = req_str(&args, "rationale")?;
                let script_text = if let Some(inline) =
                    opt_str(&args, "script").filter(|s| !s.trim().is_empty())
                {
                    inline
                } else if let Some(src_raw) =
                    opt_str(&args, "source_path").filter(|s| !s.trim().is_empty())
                {
                    let norm_src = holmes_runtime::normalize_workspace_rel_path(&src_raw);
                    let bytes = self
                        .broker
                        .fs_read_bytes(norm_src)
                        .map_err(|e| e.to_string())?;
                    String::from_utf8(bytes)
                        .map_err(|_| "nominated source_path is not valid UTF-8".to_string())?
                } else {
                    return Err(
                        "missing `script` or `source_path` for `nominate_global_operator`".into(),
                    );
                };
                let case_id = store
                    .read_arc()
                    .map(|s| s.case_id.clone())
                    .unwrap_or_else(|_| "unknown-case".into());
                let nom = evo_store
                    .submit_nomination(
                        ctx.actor,
                        &ctx.actor_id,
                        &case_id,
                        &id,
                        language,
                        action_class,
                        &rationale,
                        &script_text,
                    )
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "nominated": true,
                        "nomination_id": nom.id,
                        "proposed_operator_id": nom.proposed_operator_id,
                        "blake3_hash": nom.blake3_hash,
                        "enabled": false,
                        "note": "Recorded in operators/nominations.jsonl for Operator diff review; inactive until promoted and enabled by Operator.",
                    }),
                    None,
                ))
            }

            "read_blackboard" => {
                let bb = store.blackboard().map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(bb).unwrap_or(Value::Null), None))
            }

            "read_scoped_lens" => {
                let target = req_str(&args, "target")?;
                let lens = store.scoped_lens(&target).map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(lens).unwrap_or(Value::Null), None))
            }

            "upsert_product_model" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let raw_entries = args
                    .get("entries")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut normalized_entries = Vec::with_capacity(raw_entries.len());
                for (idx, item) in raw_entries.into_iter().enumerate() {
                    if let Ok(mut parsed) =
                        serde_json::from_value::<ProductModelEntry>(item.clone())
                    {
                        parsed.artifact_hashes =
                            resolve_artifact_hashes(&cur_state, parsed.artifact_hashes);
                        normalized_entries.push(parsed);
                        continue;
                    }
                    // Tolerantly accept common LLM field aliases (type/entry_type -> kind,
                    // description/name -> statement, default basis -> observed) so valid modeling
                    // calls succeed on the first attempt.
                    let Some(obj) = item.as_object() else {
                        return Err(format!("invalid entries[{idx}]: expected object"));
                    };
                    let mut patched = obj.clone();
                    if !patched.contains_key("id") {
                        patched.insert("id".into(), json!(format!("entry-{}", idx + 1)));
                    }
                    if !patched.contains_key("kind") {
                        let fallback_kind = patched
                            .get("type")
                            .or_else(|| patched.get("entry_type"))
                            .and_then(Value::as_str)
                            .unwrap_or("unknown")
                            .to_ascii_lowercase();
                        patched.insert("kind".into(), json!(fallback_kind));
                    }
                    if !patched.contains_key("statement") {
                        let fallback_stmt = patched
                            .get("description")
                            .or_else(|| patched.get("summary"))
                            .or_else(|| patched.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        patched.insert("statement".into(), json!(fallback_stmt));
                    }
                    if !patched.contains_key("basis") {
                        patched.insert("basis".into(), json!("observed"));
                    }
                    let mut parsed: ProductModelEntry =
                        serde_json::from_value(Value::Object(patched)).map_err(|e| {
                            format!(
                                "invalid entries[{idx}]: {e} (required: id, kind in [entity|operation|state_transition|authority_source|trust_boundary|unknown], statement, basis in [observed|inferred|unknown])"
                            )
                        })?;
                    parsed.artifact_hashes =
                        resolve_artifact_hashes(&cur_state, parsed.artifact_hashes);
                    normalized_entries.push(parsed);
                }
                let pm_id = req_str(&args, "id")?;
                let next_ver = store
                    .read_arc()
                    .ok()
                    .and_then(|s| s.product_models.get(&pm_id).map(|c| c.current_version + 1))
                    .unwrap_or_else(|| args.get("version").and_then(Value::as_u64).unwrap_or(1));
                let model = ProductModel {
                    id: pm_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    entries: normalized_entries,
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_product_model(ctx.actor, &ctx.actor_id, model)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver, "stale_references": state.stale_references() }),
                    None,
                ))
            }

            "upsert_invariant" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let inv_id = req_str(&args, "id")?;
                let pm_id = req_str(&args, "product_model_id")?;
                let (next_ver, pm_ver) = {
                    let iv = cur_state
                        .invariants
                        .get(&inv_id)
                        .map(|c| c.current_version + 1)
                        .unwrap_or_else(|| args.get("version").and_then(Value::as_u64).unwrap_or(1));
                    let pv = args
                        .get("product_model_version")
                        .and_then(Value::as_u64)
                        .or_else(|| cur_state.product_models.get(&pm_id).map(|c| c.current_version))
                        .unwrap_or(1);
                    (iv, pv)
                };
                let inv = Invariant {
                    id: inv_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    product_model_ref: VersionedObjectRef {
                        object_id: pm_id,
                        version: pm_ver,
                    },
                    subjects: opt_str_vec(&args, "subjects"),
                    statement: req_str(&args, "statement")?,
                    conditions: opt_str_vec(&args, "conditions"),
                    requirement_source: RequirementSource::InferredExpectation,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_invariant(ctx.actor, &ctx.actor_id, inv)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver }),
                    None,
                ))
            }

            "upsert_assumption" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let basis = args
                    .get("basis")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<CognitiveBasis>(v).ok())
                    .unwrap_or(CognitiveBasis::Inferred);
                let asm_id = req_str(&args, "id")?;
                let inv_id = req_str(&args, "invariant_id")?;
                let (next_ver, inv_ver) = {
                    let av = cur_state
                        .assumptions
                        .get(&asm_id)
                        .map(|c| c.current_version + 1)
                        .unwrap_or_else(|| args.get("version").and_then(Value::as_u64).unwrap_or(1));
                    let iv = args
                        .get("invariant_version")
                        .and_then(Value::as_u64)
                        .or_else(|| cur_state.invariants.get(&inv_id).map(|c| c.current_version))
                        .unwrap_or(1);
                    (av, iv)
                };
                let asm = ImplementationAssumption {
                    id: asm_id,
                    target: req_str(&args, "target")?,
                    version: next_ver,
                    invariant_ref: VersionedObjectRef {
                        object_id: inv_id,
                        version: inv_ver,
                    },
                    statement: req_str(&args, "statement")?,
                    basis,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_assumption(ctx.actor, &ctx.actor_id, asm)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "version": next_ver }),
                    None,
                ))
            }

            "upsert_hypothesis" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<HypothesisStatus>(v).ok())
                    .unwrap_or(HypothesisStatus::Active);
                let hyp = Hypothesis {
                    id: req_str(&args, "id")?,
                    target: req_str(&args, "target")?,
                    title: req_str(&args, "title")?,
                    mechanism: req_str(&args, "mechanism")?,
                    conditions: opt_str_vec(&args, "conditions"),
                    status,
                    competing_hypothesis_ids: opt_str_set(&args, "competing_hypothesis_ids"),
                    expected_observations: opt_str_vec(&args, "expected_observations"),
                    falsification_conditions: opt_str_vec(&args, "falsification_conditions"),
                    product_model_ref: opt_ver_ref(
                        &args,
                        "product_model_id",
                        "product_model_version",
                    ),
                    invariant_ref: opt_ver_ref(&args, "invariant_id", "invariant_version"),
                    assumption_ref: opt_ver_ref(&args, "assumption_id", "assumption_version"),
                    supporting_artifacts: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "supporting_artifacts"),
                    ),
                    contrary_artifacts: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "contrary_artifacts"),
                    ),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_hypothesis(ctx.actor, &ctx.actor_id, hyp)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "upsert_goal" => {
                let goal_id = req_str(&args, "id")?;
                let existing = store
                    .read_arc()
                    .ok()
                    .and_then(|s| s.goals.get(&goal_id).cloned());
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<GoalStatus>(v).ok())
                    .or_else(|| existing.as_ref().map(|g| g.status))
                    .unwrap_or(GoalStatus::Open);
                let title = match opt_str(&args, "title").filter(|s| !s.trim().is_empty()) {
                    Some(t) => t,
                    None => existing.as_ref().map(|g| g.title.clone()).ok_or_else(|| {
                        "missing string argument 'title' for new goal".to_string()
                    })?,
                };
                let goal = Goal {
                    id: goal_id,
                    parent_id: opt_str(&args, "parent_id")
                        .or_else(|| existing.as_ref().and_then(|g| g.parent_id.clone())),
                    title,
                    target: opt_str(&args, "target")
                        .or_else(|| existing.as_ref().and_then(|g| g.target.clone())),
                    status,
                    assigned_to: opt_str(&args, "assigned_to")
                        .or_else(|| existing.as_ref().and_then(|g| g.assigned_to.clone())),
                    priority: args
                        .get("priority")
                        .and_then(Value::as_i64)
                        .map(|p| p as i32)
                        .or_else(|| existing.as_ref().map(|g| g.priority))
                        .unwrap_or(0),
                    created_by_role: existing
                        .as_ref()
                        .and_then(|g| g.created_by_role)
                        .or(Some(ctx.actor)),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_goal(ctx.actor, &ctx.actor_id, goal)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((json!({ "revision": state.revision }), None))
            }

            "discover_asset" => {
                let source_target_key = req_str(&args, "source_target_key")?;
                let value = req_str(&args, "value")?.trim().to_string();
                let kind_hint = opt_str(&args, "kind").map(|s| s.to_ascii_lowercase());
                let exclude_hosts: Vec<String> = args
                    .get("exclude_hosts")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                let target = parse_discovered_target(&value, kind_hint.as_deref(), exclude_hosts)?;
                let confidence = args
                    .get("confidence")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<AssetConfidence>(v).ok())
                    .unwrap_or(AssetConfidence::Medium);
                let source = req_str(&args, "source")?;
                let attribution_evidence = req_str(&args, "attribution_evidence")?;
                let cur_state = store.read_arc().unwrap_or_default();
                let artifact_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let asset_id = opt_str(&args, "id").unwrap_or_else(|| {
                    format!("asset-{}", &Uuid::new_v4().simple().to_string()[..10])
                });
                let asset = DiscoveredAsset {
                    id: asset_id.clone(),
                    source_target_key,
                    target: target.clone(),
                    confidence,
                    attribution_evidence,
                    source: source.clone(),
                    artifact_hashes,
                    status: AssetPromotionStatus::Pending,
                    discovered_by: ctx.actor_id.clone(),
                    discovered_at_revision: 0,
                    decision_reason: None,
                };
                let state = store
                    .record_discovered_asset(ctx.actor, &ctx.actor_id, asset)
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                let stored = state.discovered_assets.get(&asset_id);
                let status = stored
                    .map(|a| a.status)
                    .unwrap_or(AssetPromotionStatus::Pending);
                let decision_reason = stored.and_then(|a| a.decision_reason.clone());
                let target_key = target.canonical_key();

                // Automatically spawn an Explore intent for newly promoted network assets so Swarm
                // workers immediately enumerate endpoints & business logic on discovered SRC domains!
                if status == AssetPromotionStatus::Promoted {
                    let already_queued = state.intents.values().any(|i| {
                        i.target.as_deref() == Some(target_key.as_str())
                            && matches!(i.status, IntentStatus::Open | IntentStatus::Claimed)
                    });
                    if !already_queued {
                        let _ = store.upsert_intent(
                            ActorRole::Runtime,
                            "osint-promoter",
                            Intent {
                                id: format!(
                                    "int-osint-{}",
                                    &Uuid::new_v4().simple().to_string()[..8]
                                ),
                                title: format!("Full-spectrum security audit of {target_key}"),
                                description: format!(
                                    "Asset `{target_key}` was promoted via OSINT (`{source}`). Conduct a full-spectrum audit across ALL severity tiers (config/info/SourceMap leaks, hardcoded JS secrets/ciphers, auth/enumeration/session flaws, CORS/open-redirect, injection/XSS/SSRF, and access-control/business logic); immediately submit EVERY confirmed defect via `propose_finding` and append takeaways to `RECON_STATE.md`."
                                ),
                                kind: IntentKind::Explore,
                                affinity: IntentAffinity::Stateless,
                                target: Some(target_key.clone()),
                                priority: 70,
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
                    }
                }

                Ok((
                    json!({
                        "asset_id": asset_id,
                        "target_key": target_key,
                        "status": status,
                        "promoted_to_scope": status == AssetPromotionStatus::Promoted,
                        "decision_reason": decision_reason,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }

            "upsert_intent" => {
                if ctx.actor == ActorRole::Worker {
                    return Err(
                        "Single-Planner Authority: Workers cannot spawn or mutate Intents via `upsert_intent`. Finish your current Intent and append `[LEAD-FOR-PLANNER] <1-line clue>` to `RECON_STATE.md` (`mode=\"append\"`) so Strategist/Lead schedules follow-up work!"
                            .into(),
                    );
                }
                let explicit_status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentStatus>(v).ok());
                let intent_id = req_str(&args, "id")?;
                let cur_state_opt = store.read_arc().ok();
                let existing = cur_state_opt
                    .as_ref()
                    .and_then(|s| s.intents.get(&intent_id).cloned());
                let raw_desc_opt = opt_str(&args, "description").filter(|s| !s.trim().is_empty());
                let title = opt_str(&args, "title")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing.as_ref().map(|e| e.title.clone()))
                    .unwrap_or_else(|| {
                        synthesize_intent_title(&intent_id, raw_desc_opt.as_deref())
                    });
                let description = raw_desc_opt
                    .or_else(|| existing.as_ref().map(|e| e.description.clone()))
                    .unwrap_or_else(|| title.clone());
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentKind>(v).ok())
                    .or_else(|| existing.as_ref().map(|e| e.kind))
                    .unwrap_or(IntentKind::Explore);
                let mut status = explicit_status
                    .or_else(|| existing.as_ref().map(|e| e.status))
                    .unwrap_or(IntentStatus::Open);
                let merged_into = opt_str(&args, "merged_into")
                    .or_else(|| existing.as_ref().and_then(|e| e.merged_into.clone()));
                let prune_reason = opt_str(&args, "prune_reason")
                    .or_else(|| existing.as_ref().and_then(|e| e.prune_reason.clone()));
                let domain_cell = opt_str(&args, "domain_cell")
                    .map(|s| clip_utf8_bytes(s.trim(), 128))
                    .filter(|s| !s.is_empty())
                    .or_else(|| existing.as_ref().and_then(|e| e.domain_cell.clone()));
                let risk_area = match opt_str(&args, "risk_area").filter(|s| !s.trim().is_empty()) {
                    Some(raw_ra) => Some(normalize_risk_area(&raw_ra)?),
                    None => existing.as_ref().and_then(|e| e.risk_area.clone()),
                };
                if self.ablation.falsification_gate {
                    if ctx.actor != ActorRole::Runtime
                        && (matches!(
                            explicit_status,
                            Some(IntentStatus::Completed | IntentStatus::Exhausted)
                        ) || (existing.is_none()
                            && matches!(status, IntentStatus::Completed | IntentStatus::Exhausted)))
                    {
                        return Err(
                            "falsification_gate forbids setting terminal status completed/exhausted via upsert_intent; execute probes and call complete_intent with a structured verdict"
                                .into(),
                        );
                    }
                    if status == IntentStatus::Merged {
                        let valid_merge = merged_into.as_deref().is_some_and(|mid| {
                            mid != intent_id
                                && cur_state_opt
                                    .as_ref()
                                    .and_then(|st| st.intents.get(mid))
                                    .is_some_and(|t| {
                                        matches!(t.status, IntentStatus::Open | IntentStatus::Claimed)
                                    })
                        });
                        if !valid_merge {
                            return Err(
                                "falsification_gate requires status='merged' to set `merged_into` referencing an existing Open or Claimed intent"
                                    .into(),
                            );
                        }
                    }
                    if status == IntentStatus::Pruned {
                        if !matches!(
                            ctx.actor,
                            ActorRole::Operator | ActorRole::Lead | ActorRole::Runtime
                        ) {
                            return Err(
                                "falsification_gate allows status='pruned' only for Operator, Lead, or Runtime"
                                    .into(),
                            );
                        }
                        if prune_reason
                            .as_deref()
                            .is_none_or(|pr| pr.trim().is_empty())
                        {
                            return Err(
                                "falsification_gate requires a non-empty `prune_reason` when setting status='pruned'"
                                    .into(),
                            );
                        }
                    }
                }
                let affinity = existing
                    .as_ref()
                    .map(|e| e.affinity.clone())
                    .unwrap_or(IntentAffinity::Stateless);
                let resolved_target = opt_str(&args, "target")
                    .or_else(|| existing.as_ref().and_then(|e| e.target.clone()));
                let resolved_source_primitive_ids = if args.get("source_primitive_ids").is_some() {
                    opt_str_set(&args, "source_primitive_ids")
                } else {
                    existing
                        .as_ref()
                        .map(|e| e.source_primitive_ids.clone())
                        .unwrap_or_default()
                };

                let text_mutated = existing.is_none()
                    || args.get("title").is_some()
                    || args.get("description").is_some();
                let explicit_delta = opt_str(&args, "delta")
                    .map(|d| d.trim().to_ascii_lowercase())
                    .filter(|d| !d.is_empty());
                let explicit_delta_reason = opt_str(&args, "delta_reason")
                    .map(|d| d.trim().to_string())
                    .filter(|d| !d.is_empty());
                if status == IntentStatus::Open {
                    if ctx.actor == ActorRole::Strategist
                        && text_mutated
                        && let Some(reason) =
                            detect_census_or_retest_churn_intent(&intent_id, &title, &description)
                    {
                        return Err(reason);
                    }
                    if ctx.actor == ActorRole::Strategist
                        && existing.is_none()
                        && let Some(ref st) = cur_state_opt
                    {
                        // 1. Backlog Starvation Drain Guard (`R4.1`): block fresh Strategist pile-on
                        //    when older unattempted business intents are starving in the queue.
                        if crate::graph::triggers::has_starved_claimable_intent(st, now_ms())
                            && resolved_source_primitive_ids.is_empty()
                            && !matches!(
                                explicit_delta.as_deref(),
                                Some("operator" | "new_primitive")
                            )
                        {
                            return Err(
                                "Backlog drain guard: claimable queue already has starved unattempted business intents; reprioritize/merge existing intents or return 0 new intents until Workers drain the backlog."
                                    .into(),
                            );
                        }
                        // 2. Same-Key Active Intent Coalescing (`R3.3` Step 2): merge duplicate queued
                        //    route-level intents sharing `(canonical_target_atoms, kind, risk_area, source_primitive_ids)`
                        //    into the existing active intent instead of enqueuing a clone.
                        if let Some(existing_active_id) = find_coalescable_active_intent(
                            st,
                            &intent_id,
                            kind,
                            resolved_target.as_deref(),
                            risk_area.as_deref(),
                            &resolved_source_primitive_ids,
                            explicit_delta.as_deref(),
                        ) {
                            let existing_prio = st
                                .intents
                                .get(&existing_active_id)
                                .map(|i| i.priority)
                                .unwrap_or(50);
                            return Ok((
                                json!({
                                    "revision": st.revision,
                                    "deduplicated": true,
                                    "merged_into_existing_intent_id": existing_active_id,
                                    "effective_priority": existing_prio,
                                }),
                                None,
                            ));
                        }
                        // 3. Evidenced Closed-Surface Guard (`R3.3` Step 3): reject re-testing route
                        //    cells that already have evidenced negative/reported risk conclusions when
                        //    neither kernel state nor `delta` supplies a post-closure change reason.
                        if (self.ablation.risk_coverage_ledger || self.ablation.falsification_gate)
                            && let Some(closed_err) = check_closed_surface_intent_guard(
                                st,
                                kind,
                                resolved_target.as_deref(),
                                risk_area.as_deref(),
                                &title,
                                &resolved_source_primitive_ids,
                                explicit_delta.as_deref(),
                                explicit_delta_reason.as_deref(),
                            )
                        {
                            return Err(closed_err);
                        }
                    }
                    if let Some(ref st) = cur_state_opt
                        && let Some(dup_reason) = detect_semantic_duplicate_intent(
                            st,
                            ctx.actor,
                            &intent_id,
                            kind,
                            resolved_target.as_deref(),
                            &title,
                            &description,
                            &resolved_source_primitive_ids,
                        )
                    {
                        return Err(dup_reason);
                    }
                    if ctx.actor != ActorRole::Operator
                        && let Some(ref st) = cur_state_opt
                        && let Some(ban_reason) =
                            violates_operator_ban_directives(st, &intent_id, &title, &description)
                                .or_else(|| {
                                    hard_ban_reason_in_text(
                                        st,
                                        &format!(
                                            "{intent_id} {title} {}",
                                            resolved_target.clone().unwrap_or_default()
                                        ),
                                    )
                                })
                    {
                        return Err(ban_reason);
                    }
                }

                // Zero-Touch Seed Guard (`#91` Item 5): non-Operator actors cannot prune an untouched
                // initial seed or root `Explore` intent before any on-wire execution or same-target
                // DeadEnd evidence exists (unless explicitly covered by an Operator hard ban).
                if status == IntentStatus::Pruned
                    && ctx.actor != ActorRole::Operator
                    && let Some(ref st) = cur_state_opt
                    && let Some(ref ex) = existing
                    && let Some(refuse_msg) = zero_touch_seed_prune_violation(
                        st,
                        ex,
                        &title,
                        &description,
                        resolved_target.as_deref(),
                    )
                {
                    return Err(refuse_msg);
                }

                let parent_intent_id = if self.ablation.lineage_capsule
                    || self.ablation.falsification_gate
                {
                    match opt_str(&args, "parent_intent_id") {
                        Some(parent) => {
                            if cur_state_opt
                                .as_ref()
                                .is_none_or(|st| !st.intents.contains_key(&parent))
                            {
                                return Err(format!(
                                    "parent_intent_id '{parent}' is not an intent on this Case's blackboard"
                                ));
                            }
                            Some(parent)
                        }
                        None if existing.is_none() && self.ablation.lineage_capsule => {
                            auto_link_parent(
                                cur_state_opt.as_deref(),
                                &intent_id,
                                &title,
                                &description,
                            )
                        }
                        None => existing.as_ref().and_then(|e| e.parent_intent_id.clone()),
                    }
                } else {
                    None
                };
                let seam_depth: u8 = if let Some(ref pid) = parent_intent_id
                    && let Some(parent) = cur_state_opt.as_ref().and_then(|st| st.intents.get(pid))
                {
                    parent.seam_depth.saturating_add(1)
                } else {
                    existing.as_ref().map(|e| e.seam_depth).unwrap_or(0)
                };
                if self.ablation.falsification_gate
                    && existing.is_none()
                    && status == IntentStatus::Open
                {
                    let tuning = self.effective_tuning();
                    if seam_depth > tuning.max_seam_depth {
                        return Err(format!(
                            "seam_depth exceeds max_seam_depth ({}); consolidate into a hypothesis or escalate to Operator",
                            tuning.max_seam_depth
                        ));
                    }
                    // Covered-Parent Subset Continuation Guard (`R3.3` Step 5): block Strategist
                    // continuations (`seam_depth >= 1`) when the target route already has 0 unprobed
                    // methods / single-role gaps / follow-ups and no new Primitive or delta applies.
                    if ctx.actor == ActorRole::Strategist
                        && seam_depth >= 1
                        && let Some(ref st) = cur_state_opt
                        && let Some(ref pid) = parent_intent_id
                        && let Some(parent) = st.intents.get(pid)
                        && let Some(rem) =
                            st.unclosed_surface_items_for_target(resolved_target.as_deref())
                        && rem.is_empty()
                    {
                        let parent_rev = parent.updated_at_revision;
                        let has_new_verified_prim = st.primitives.values().any(|p| {
                            !p.invalidated
                                && p.verified
                                && (p.recorded_at_revision > parent_rev
                                    || (!parent.source_primitive_ids.contains(&p.id)
                                        && resolved_source_primitive_ids.contains(&p.id)))
                        });
                        let has_allowed_continuation_delta = matches!(
                            explicit_delta.as_deref(),
                            Some(
                                "new_primitive"
                                    | "new_mechanism"
                                    | "new_role"
                                    | "state_change"
                                    | "operator"
                            )
                        );
                        if !has_new_verified_prim && !has_allowed_continuation_delta {
                            return Err(format!(
                                "Continuation blocked: parent intent '{}' surface ({:?}) already has 0 unprobed methods, single-role gaps, or open follow-ups, and no new verified Primitive or `delta` (`new_primitive | new_mechanism | new_role | state_change`) was supplied.",
                                pid, resolved_target
                            ));
                        }
                    }
                    if let Some(ref st) = cur_state_opt {
                        for surf_key in candidate_surface_keys_for_intent(
                            st,
                            resolved_target.as_deref(),
                            &title,
                        ) {
                            if st.opaque_pivot_count_for_surface(&surf_key)
                                >= tuning.max_opaque_pivots_per_surface
                            {
                                let now = holmes_kernel::unix_millis();
                                let def_id =
                                    format!("def-opaque-{}", sanitize_slug_id(&surf_key, "surf"));
                                let deferral = holmes_kernel::DeferredDirection {
                                    id: def_id,
                                    workstream: clip_utf8_bytes(
                                        &format!("Opaque surface retry cap on {surf_key}"),
                                        240,
                                    ),
                                    kind: holmes_kernel::DeferralKind::Deferred,
                                    reason: clip_utf8_bytes(
                                        &format!(
                                            "Surface '{surf_key}' reached max_opaque_pivots_per_surface ({}); external prerequisite or operator guidance needed before spawning another retry.",
                                            tuning.max_opaque_pivots_per_surface
                                        ),
                                        480,
                                    ),
                                    affected_scope: clip_utf8_bytes(&surf_key, 480),
                                    related_intent_ids: vec![intent_id.clone()],
                                    actor: ActorRole::Runtime,
                                    created_at_ms: now,
                                    updated_at_ms: now,
                                    resolved: false,
                                };
                                let _ = store.record_deferred_direction(
                                    ActorRole::Runtime,
                                    "convergence-guard",
                                    deferral,
                                );
                                return Err(format!(
                                    "surface '{surf_key}' reached max_opaque_pivots_per_surface ({}); recorded DeferredDirection instead of spawning a 3rd blind retry intent",
                                    tuning.max_opaque_pivots_per_surface
                                ));
                            }
                        }
                    }
                }
                if let Some(ref ex) = existing
                    && ex.status == IntentStatus::Claimed
                    && ex.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && ex.lease_expires_at_ms.unwrap_or(0) > now_ms()
                    && ctx.actor != ActorRole::Operator
                {
                    if status == IntentStatus::Open {
                        // Conservatively preserve the active Worker's `Claimed` lease when Strategist/Lead
                        // updates priority/description while still passing `status: "open"` (`#91` Item 7.4).
                        status = IntentStatus::Claimed;
                    } else if !matches!(
                        status,
                        IntentStatus::Claimed | IntentStatus::Pruned | IntentStatus::Merged
                    ) {
                        return Err(format!(
                            "intent '{intent_id}' is actively claimed by '{}' — cannot revoke active lease via `upsert_intent` (omit `status` to update priority/description in place).",
                            ex.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                }
                let (claimed_by, lease_expires_at_ms) = if status == IntentStatus::Claimed {
                    existing
                        .as_ref()
                        .map(|e| (e.claimed_by.clone(), e.lease_expires_at_ms))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let goal_id = opt_str(&args, "goal_id")
                    .or_else(|| existing.as_ref().and_then(|e| e.goal_id.clone()));
                let raw_prio = args
                    .get("priority")
                    .and_then(Value::as_i64)
                    .map(|n| n as i32)
                    .or_else(|| existing.as_ref().map(|e| e.priority))
                    .unwrap_or(50);
                // Operator / Lead P0 Preemption (`R3.6`): intents dispatched by `Lead` on behalf of
                // the Operator jump straight to the front of the Swarm queue (`>= 400`), and non-Operator
                // actors (`Strategist`) can NEVER demote an existing `>= 400` Lead/Operator intent!
                let existing_p0_floor = existing
                    .as_ref()
                    .filter(|e| e.priority >= 400 && ctx.actor != ActorRole::Operator)
                    .map(|e| e.priority);
                let effective_prio = if let Some(floor) = existing_p0_floor {
                    raw_prio.max(floor)
                } else if ctx.actor == ActorRole::Lead
                    && matches!(status, IntentStatus::Open | IntentStatus::Claimed)
                {
                    raw_prio.max(400)
                } else if self.ablation.tactical_priority && ctx.actor == ActorRole::Strategist {
                    let is_op_or_lead_goal = goal_id.as_deref().is_some_and(|gid| {
                        cur_state_opt
                            .as_ref()
                            .is_some_and(|st| st.is_operator_or_lead_goal(gid))
                    });
                    if is_op_or_lead_goal {
                        raw_prio
                    } else {
                        raw_prio.clamp(40, 110)
                    }
                } else {
                    raw_prio
                };
                // #100 Item 7.1: Spill > 4KB `Intent.description` losslessly to
                // `workspace/intents/<sanitized_intent_id>/brief.md` via `broker.fs_write`!
                let mut description = description;
                let mut spilled_brief_path: Option<String> = None;
                let mut spilled_brief_hash: Option<String> = None;
                if description.len() > holmes_kernel::MAX_TEXT_BYTES {
                    let intent_ws_rel = self.broker.ensure_intent_workspace(&intent_id);
                    let brief_rel = format!("{intent_ws_rel}/brief.md");
                    let meta = self
                        .broker
                        .fs_write(ctx.actor, &ctx.actor_id, &brief_rel, description.as_bytes())
                        .map_err(|e| {
                            format!(
                                "failed to spill oversized intent description to '{brief_rel}': {e}"
                            )
                        })?;
                    let suffix =
                        format!("\n\n[Full brief spilled to {brief_rel} — read via fs_read]");
                    let max_prefix = holmes_kernel::MAX_TEXT_BYTES.saturating_sub(suffix.len());
                    let mut cut = max_prefix.min(description.len());
                    while cut > 0 && !description.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    description = format!("{}{suffix}", description[..cut].trim_end());
                    spilled_brief_path = Some(brief_rel);
                    spilled_brief_hash = Some(meta.hash);
                }
                let resolved_ev_hashes = if args.get("evidence_artifact_hashes").is_some() {
                    let raw_ev = opt_str_set(&args, "evidence_artifact_hashes");
                    match cur_state_opt.as_deref() {
                        Some(st) => resolve_artifact_hashes(st, raw_ev),
                        None => raw_ev,
                    }
                } else {
                    existing
                        .as_ref()
                        .map(|e| e.evidence_artifact_hashes.clone())
                        .unwrap_or_default()
                };
                let mut intent = Intent {
                    id: intent_id,
                    title,
                    description,
                    kind,
                    affinity,
                    target: resolved_target,
                    domain_cell,
                    risk_area,
                    tactical_phase: existing
                        .as_ref()
                        .map(|e| e.tactical_phase)
                        .unwrap_or_default(),
                    seam_depth,
                    fast_settlement_only: existing
                        .as_ref()
                        .is_some_and(|e| e.fast_settlement_only),
                    goal_id,
                    priority: effective_prio,
                    status,
                    depends_on_intent_ids: if args.get("depends_on_intent_ids").is_some() {
                        opt_str_set(&args, "depends_on_intent_ids")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.depends_on_intent_ids.clone())
                            .unwrap_or_default()
                    },
                    required_capabilities: if args.get("required_capabilities").is_some() {
                        opt_str_set(&args, "required_capabilities")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.required_capabilities.clone())
                            .unwrap_or_default()
                    },
                    source_primitive_ids: resolved_source_primitive_ids,
                    fills_gap_ids: if args.get("fills_gap_ids").is_some() {
                        opt_str_set(&args, "fills_gap_ids")
                    } else {
                        existing
                            .as_ref()
                            .map(|e| e.fills_gap_ids.clone())
                            .unwrap_or_default()
                    },
                    hypothesis_id: opt_str(&args, "hypothesis_id")
                        .or_else(|| existing.as_ref().and_then(|e| e.hypothesis_id.clone())),
                    claimed_by,
                    lease_expires_at_ms,
                    merged_into,
                    parent_intent_id,
                    prune_reason,
                    outcome_summary: opt_str(&args, "outcome_summary")
                        .or_else(|| existing.as_ref().and_then(|e| e.outcome_summary.clone())),
                    settlement_verdict: existing
                        .as_ref()
                        .and_then(|e| e.settlement_verdict.clone()),
                    parked_by_guard: existing
                        .as_ref()
                        .is_some_and(|e| e.parked_by_guard && status == IntentStatus::Parked),
                    // Preserve engine-attached capsule on existing intent; caller never forges one.
                    lineage_capsule_hash: existing
                        .as_ref()
                        .and_then(|e| e.lineage_capsule_hash.clone()),
                    evidence_artifact_hashes: resolved_ev_hashes,
                    attempt_count: existing.as_ref().map(|e| e.attempt_count).unwrap_or(0),
                    escalation_tier: args
                        .get("escalation_tier")
                        .and_then(Value::as_u64)
                        .map(|n| n.min(2) as u8)
                        .or_else(|| existing.as_ref().map(|e| e.escalation_tier))
                        .unwrap_or(0),
                    created_at_ms: existing.as_ref().map(|e| e.created_at_ms).unwrap_or(0),
                    updated_at_revision: 0,
                };
                if let Some(ref st) = cur_state_opt {
                    intent.tactical_phase = st.derive_tactical_phase(&intent);
                }
                let state = store
                    .upsert_intent(ctx.actor, &ctx.actor_id, intent)
                    .map_err(|e| e.to_string())?;
                let mut out_obj =
                    json!({ "revision": state.revision, "effective_priority": effective_prio });
                if let Some(p) = spilled_brief_path {
                    out_obj["spilled_brief_path"] = Value::String(p);
                }
                if let Some(h) = spilled_brief_hash {
                    out_obj["spilled_brief_artifact_hash"] = Value::String(h);
                }
                Ok((out_obj, None))
            }

            "complete_intent" => {
                let intent_id = opt_str(&args, "intent_id")
                    .or_else(|| opt_str(&args, "id"))
                    .or_else(|| ctx.active_intent_id.clone())
                    .ok_or_else(|| "missing intent_id".to_string())?;
                let top_summary = opt_str(&args, "summary")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let blocker_cap = opt_str(&args, "blocker_capability");
                let art_hashes = opt_str_set(&args, "artifact_hashes");

                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(cur_intent_init) = cur_state.intents.get(&intent_id).cloned() else {
                    return Err(format!("unknown intent '{intent_id}'"));
                };
                if ctx.actor == ActorRole::Worker {
                    let is_active_self =
                        ctx.active_intent_id.as_deref() == Some(intent_id.as_str());
                    let holds_live_lease = cur_intent_init.status == IntentStatus::Claimed
                        && cur_intent_init.claimed_by.as_deref() == Some(ctx.actor_id.as_str())
                        && cur_intent_init.lease_expires_at_ms.unwrap_or(0) > now_ms();
                    if !is_active_self && !holds_live_lease {
                        return Err(format!(
                            "Worker '{}' may only call `complete_intent` on its own actively claimed intent (got '{intent_id}')",
                            ctx.actor_id
                        ));
                    }
                }
                if cur_intent_init.status == IntentStatus::Claimed
                    && cur_intent_init.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && cur_intent_init.lease_expires_at_ms.unwrap_or(0) > now_ms()
                {
                    return Err(format!(
                        "intent '{intent_id}' is actively claimed by '{}' — do not close another worker's active lease",
                        cur_intent_init.claimed_by.as_deref().unwrap_or("worker")
                    ));
                }
                let target_str = cur_intent_init
                    .target
                    .clone()
                    .or_else(|| cur_state.targets.keys().next().cloned())
                    .unwrap_or_else(|| "unknown".into());
                let resolved_art_hashes = resolve_artifact_hashes(&cur_state, art_hashes);

                let merge_domain_cell = opt_str(&args, "domain_cell")
                    .or_else(|| {
                        args.get("verdict")
                            .and_then(|v| v.get("domain_cell"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .map(|s| clip_utf8_bytes(s.trim(), 128))
                    .filter(|s| !s.is_empty());
                let merge_risk_area = match opt_str(&args, "risk_area")
                    .or_else(|| {
                        args.get("verdict")
                            .and_then(|v| v.get("risk_area"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(raw_ra) => Some(normalize_risk_area(&raw_ra)?),
                    None => None,
                };

                if self.ablation.falsification_gate {
                    let raw_verdict_val = args
                        .get("verdict")
                        .filter(|v| !v.is_null())
                        .cloned()
                        .ok_or_else(|| {
                            "falsification_gate requires `complete_intent` to supply a structured `verdict` (`kind` = recon_mapped | broken | narrowed | opaque | gate_blocked)".to_string()
                        })?;
                    let resolved_verdict_val = resolve_verdict_json_with_fallbacks(
                        &cur_state,
                        raw_verdict_val,
                        &resolved_art_hashes,
                    );
                    let verdict: holmes_kernel::SettlementVerdict =
                        parse_settlement_verdict_value(resolved_verdict_val)?;

                    let mut validation_intent = cur_intent_init.clone();
                    if let Some(ref dc) = merge_domain_cell {
                        validation_intent.domain_cell = Some(dc.clone());
                    }
                    if let Some(ref ra) = merge_risk_area {
                        validation_intent.risk_area = Some(ra.clone());
                    }
                    for h in &resolved_art_hashes {
                        if cur_state.artifacts.contains_key(h) {
                            validation_intent.evidence_artifact_hashes.insert(h.clone());
                        }
                    }
                    validation_intent.tactical_phase =
                        cur_state.derive_tactical_phase(&validation_intent);

                    let tuning = self.effective_tuning();
                    let resolved_surfaces = cur_state
                        .validate_settlement_verdict(
                            ctx.actor,
                            &validation_intent,
                            &verdict,
                            tuning.max_open_seams_per_verdict,
                        )
                        .map_err(|e| e.to_string())?;

                    if let holmes_kernel::SettlementVerdict::GateBlocked {
                        ref blocker_capability,
                        ref reason,
                        ..
                    } = verdict
                    {
                        let eff_cap = blocker_capability
                            .clone()
                            .or_else(|| blocker_cap.clone())
                            .filter(|c| !c.trim().is_empty());
                        if let Some(ref cap) = eff_cap {
                            let gap_id = format!(
                                "gap-{}-{}",
                                intent_id
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(18)
                                    .collect::<String>(),
                                cap.chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(14)
                                    .collect::<String>()
                                    .to_ascii_lowercase()
                            );
                            let _ = store.upsert_gap(
                                ctx.actor,
                                &ctx.actor_id,
                                Gap {
                                    id: gap_id,
                                    target: target_str.clone(),
                                    target_invariant_id: None,
                                    description: clip_utf8_bytes(reason, 4000),
                                    required_capability: cap.clone(),
                                    status: GapStatus::Open,
                                    bridged_by_primitive_ids: BTreeSet::new(),
                                    updated_at_revision: 0,
                                },
                            );
                        }
                    }

                    let mut settled_rev = 0u64;
                    let mut settled = false;
                    let mut outcome_label = "completed";
                    for _ in 0..8 {
                        let latest = store.read_arc().map_err(|e| e.to_string())?;
                        let Some(mut cur_intent) = latest.intents.get(&intent_id).cloned() else {
                            return Err(format!("unknown intent '{intent_id}'"));
                        };
                        if cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                            && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                        {
                            return Err(format!(
                                "intent '{intent_id}' was reclaimed by '{}' before settlement",
                                cur_intent.claimed_by.as_deref().unwrap_or("worker")
                            ));
                        }
                        let was_claimed_by_self = cur_intent.status == IntentStatus::Claimed
                            && cur_intent.claimed_by.as_deref() == Some(ctx.actor_id.as_str());
                        if let Some(ref dc) = merge_domain_cell {
                            cur_intent.domain_cell = Some(dc.clone());
                        }
                        if let Some(ref ra) = merge_risk_area {
                            cur_intent.risk_area = Some(ra.clone());
                        }
                        cur_intent.parked_by_guard = false;
                        cur_intent.fast_settlement_only = false;
                        for h in &resolved_art_hashes {
                            if latest.artifacts.contains_key(h) {
                                cur_intent.evidence_artifact_hashes.insert(h.clone());
                            }
                        }
                        cur_intent.claimed_by = None;
                        cur_intent.lease_expires_at_ms = None;

                        match verdict {
                            holmes_kernel::SettlementVerdict::ReconMapped {
                                ref summary, ..
                            } => {
                                outcome_label = "recon_mapped";
                                cur_intent.status = IntentStatus::Completed;
                                let eff_sum = top_summary
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(summary.as_str());
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Broken {
                                ref finding_ids,
                                ..
                            } => {
                                outcome_label = "broken";
                                cur_intent.status = IntentStatus::Completed;
                                let joined = finding_ids
                                    .iter()
                                    .map(String::as_str)
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let eff_sum = top_summary.clone().unwrap_or_else(|| {
                                    format!("Confirmed broken invariant(s): {joined}")
                                });
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(&eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Narrowed {
                                ref inferred_guard_mechanism,
                                ref open_seams,
                                ref guard_evidence_hashes,
                                ref owner_control_artifact_hash,
                                ref readback_artifact_hash,
                                ..
                            } => {
                                outcome_label = "narrowed";
                                cur_intent.status = IntentStatus::Completed;
                                for h in guard_evidence_hashes.iter() {
                                    if latest.artifacts.contains_key(h) {
                                        cur_intent.evidence_artifact_hashes.insert(h.clone());
                                    }
                                }
                                if let Some(h) = owner_control_artifact_hash.as_ref()
                                    && latest.artifacts.contains_key(h)
                                {
                                    cur_intent.evidence_artifact_hashes.insert(h.clone());
                                }
                                if let Some(h) = readback_artifact_hash.as_ref()
                                    && latest.artifacts.contains_key(h)
                                {
                                    cur_intent.evidence_artifact_hashes.insert(h.clone());
                                }
                                let seams_vec: Vec<&str> =
                                    open_seams.iter().map(String::as_str).collect();
                                let eff_sum = top_summary.clone().unwrap_or_else(|| {
                                    if seams_vec.is_empty() {
                                        inferred_guard_mechanism.clone()
                                    } else {
                                        format!(
                                            "{inferred_guard_mechanism} (open_seams: {})",
                                            seams_vec.join("; ")
                                        )
                                    }
                                });
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(&eff_sum, 480));
                            }
                            holmes_kernel::SettlementVerdict::Opaque {
                                ref blocker,
                                ref pivot_plan,
                                ref raw_hashes,
                                ..
                            } => {
                                outcome_label = "opaque";
                                for h in raw_hashes.iter() {
                                    if latest.artifacts.contains_key(h) {
                                        cur_intent.evidence_artifact_hashes.insert(h.clone());
                                    }
                                }
                                if blocker.is_transient() && cur_intent.attempt_count < 2 {
                                    cur_intent.status = IntentStatus::Open;
                                    cur_intent.attempt_count =
                                        cur_intent.attempt_count.saturating_add(1);
                                    cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                        &format!(
                                            "[TRANSIENT OPAQUE {:?}] {}",
                                            blocker, pivot_plan
                                        ),
                                        480,
                                    ));
                                } else {
                                    cur_intent.status = IntentStatus::Exhausted;
                                    cur_intent.attempt_count =
                                        cur_intent.attempt_count.saturating_add(1);
                                    cur_intent.outcome_summary = Some(clip_utf8_bytes(
                                        &format!("[OPAQUE {:?}] {}", blocker, pivot_plan),
                                        480,
                                    ));
                                }
                            }
                            holmes_kernel::SettlementVerdict::GateBlocked {
                                ref blocker_capability,
                                ref reason,
                                ..
                            } => {
                                outcome_label = "gate_blocked";
                                cur_intent.status = IntentStatus::Parked;
                                cur_intent.outcome_summary = Some(clip_utf8_bytes(reason, 480));
                                let eff_cap = blocker_capability
                                    .clone()
                                    .or_else(|| blocker_cap.clone())
                                    .filter(|c| !c.trim().is_empty());
                                if let Some(cap) = eff_cap {
                                    let gap_id = format!(
                                        "gap-{}-{}",
                                        intent_id
                                            .chars()
                                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                            .take(18)
                                            .collect::<String>(),
                                        cap.chars()
                                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                            .take(14)
                                            .collect::<String>()
                                            .to_ascii_lowercase()
                                    );
                                    cur_intent.required_capabilities.insert(cap);
                                    cur_intent.fills_gap_ids.insert(gap_id);
                                }
                            }
                        }
                        cur_intent.settlement_verdict = Some(verdict.clone());
                        cur_intent.tactical_phase = latest.derive_tactical_phase(&cur_intent);

                        if was_claimed_by_self {
                            let target_next = cur_intent.clone();
                            match store.settle_claimed_intent_cas(
                                &ctx.actor_id,
                                &intent_id,
                                |next| {
                                    *next = target_next.clone();
                                },
                            ) {
                                Ok(Some(st)) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Ok(None) => {
                                    return Err(format!(
                                        "intent '{intent_id}' is no longer claimed by '{}'",
                                        ctx.actor_id
                                    ));
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        } else {
                            match store.append_event(
                                latest.revision,
                                ctx.actor,
                                &ctx.actor_id,
                                Event::IntentUpserted { intent: cur_intent },
                            ) {
                                Ok(st) => {
                                    settled_rev = st.revision;
                                    settled = true;
                                    break;
                                }
                                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                    }
                    if !settled {
                        return Err(format!(
                            "failed to settle intent '{intent_id}' due to concurrent ledger contention"
                        ));
                    }

                    // Post-settlement ledger projections (`Narrowed` RiskCoverageEntry & `Opaque` DeferredDirection).
                    let eff_risk_area = merge_risk_area.or(cur_intent_init.risk_area);
                    if let holmes_kernel::SettlementVerdict::Narrowed {
                        ref inferred_guard_mechanism,
                        ref guard_evidence_hashes,
                        ref owner_control_artifact_hash,
                        ref readback_artifact_hash,
                        ..
                    } = verdict
                        && self.ablation.risk_coverage_ledger
                        && let Some(ra) = eff_risk_area
                    {
                        let mut surface_keys: BTreeSet<String> = resolved_surfaces
                            .iter()
                            .map(|(orig, path_tmpl, _)| {
                                clip_utf8_bytes(&format!("{orig}{path_tmpl}"), 256)
                            })
                            .filter(|s| !s.is_empty() && !s.contains('#'))
                            .collect();
                        if surface_keys.is_empty()
                            && !target_str.is_empty()
                            && target_str != "unknown"
                            && !target_str.contains('#')
                        {
                            surface_keys.insert(clip_utf8_bytes(&target_str, 256));
                        }
                        let art_set: BTreeSet<String> = guard_evidence_hashes
                            .iter()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .cloned()
                            .collect();
                        let owner_h = owner_control_artifact_hash
                            .as_ref()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .cloned();
                        let readback_h = readback_artifact_hash
                            .as_ref()
                            .filter(|h| cur_state.artifacts.contains_key(*h))
                            .cloned();
                        for sk in surface_keys {
                            let rc_entry = RiskCoverageEntry {
                                surface_key: sk,
                                risk_area: ra.clone(),
                                outcome: RiskCoverageOutcome::NoIssueObserved,
                                reason: clip_utf8_bytes(inferred_guard_mechanism, 500),
                                artifact_hashes: art_set.clone(),
                                finding_id: None,
                                owner_control_artifact_hash: owner_h.clone(),
                                readback_artifact_hash: readback_h.clone(),
                                inferred_guard_mechanism: Some(clip_utf8_bytes(
                                    inferred_guard_mechanism,
                                    256,
                                )),
                                recorded_by: ctx.actor_id.clone(),
                                updated_at_revision: 0,
                            };
                            if let Ok(st_rc) =
                                store.record_risk_coverage(ctx.actor, &ctx.actor_id, rc_entry)
                            {
                                settled_rev = st_rc.revision;
                            }
                        }
                    }

                    if let holmes_kernel::SettlementVerdict::Opaque {
                        ref blocker,
                        ref pivot_plan,
                        ..
                    } = verdict
                        && !blocker.is_transient()
                    {
                        let mut surf_candidates: Vec<String> = resolved_surfaces
                            .iter()
                            .map(|(orig, path_tmpl, _)| format!("{orig}{path_tmpl}"))
                            .collect();
                        if let Some(ref tgt) = cur_intent_init.target
                            && !tgt.trim().is_empty()
                            && !surf_candidates.contains(&tgt.trim().to_string())
                        {
                            surf_candidates.push(tgt.trim().to_string());
                        }
                        for surf_key in surf_candidates {
                            let prev_count = cur_state.opaque_pivot_count_for_surface(&surf_key);
                            if prev_count.saturating_add(1) >= tuning.max_opaque_pivots_per_surface
                            {
                                let now = holmes_kernel::unix_millis();
                                let def_id =
                                    format!("def-opaque-{}", sanitize_slug_id(&surf_key, "surf"));
                                let deferral = holmes_kernel::DeferredDirection {
                                    id: def_id,
                                    workstream: clip_utf8_bytes(
                                        &format!("External/opaque blocker on {surf_key}"),
                                        240,
                                    ),
                                    kind: holmes_kernel::DeferralKind::Deferred,
                                    reason: clip_utf8_bytes(
                                        &format!(
                                            "Surface '{surf_key}' accumulated >= {} Opaque settlements ({:?}: {}).",
                                            tuning.max_opaque_pivots_per_surface,
                                            blocker,
                                            pivot_plan
                                        ),
                                        480,
                                    ),
                                    affected_scope: clip_utf8_bytes(&surf_key, 480),
                                    related_intent_ids: vec![intent_id.clone()],
                                    actor: ActorRole::Runtime,
                                    created_at_ms: now,
                                    updated_at_ms: now,
                                    resolved: false,
                                };
                                if let Ok(st_def) = store.record_deferred_direction(
                                    ActorRole::Runtime,
                                    "opaque-blocker-guard",
                                    deferral,
                                ) {
                                    settled_rev = st_def.revision;
                                }
                                break;
                            }
                        }
                    }

                    return Ok((
                        json!({
                            "intent_id": intent_id,
                            "outcome": outcome_label,
                            "revision": settled_rev,
                        }),
                        None,
                    ));
                }

                let outcome = req_str(&args, "outcome")?;
                let summary = req_str(&args, "summary")?;

                match outcome.as_str() {
                    "parked" => {
                        if let Some(ref cap) = blocker_cap
                            && !cap.trim().is_empty()
                        {
                            let gap_id = format!(
                                "gap-{}-{}",
                                intent_id
                                    .chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(18)
                                    .collect::<String>(),
                                cap.chars()
                                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                    .take(14)
                                    .collect::<String>()
                                    .to_ascii_lowercase()
                            );
                            let _ = store.upsert_gap(
                                ctx.actor,
                                &ctx.actor_id,
                                Gap {
                                    id: gap_id,
                                    target: target_str.clone(),
                                    target_invariant_id: None,
                                    description: summary.clone(),
                                    required_capability: cap.clone(),
                                    status: GapStatus::Open,
                                    bridged_by_primitive_ids: BTreeSet::new(),
                                    updated_at_revision: 0,
                                },
                            );
                        }
                    }
                    "dead_end" => {
                        let _ = store.record_dead_end(
                            ctx.actor,
                            &ctx.actor_id,
                            DeadEnd {
                                fingerprint: format!("intent:{intent_id}"),
                                target: target_str.clone(),
                                reason: summary.chars().take(240).collect(),
                                artifact_hashes: resolved_art_hashes.clone(),
                                recorded_at_revision: 0,
                            },
                        );
                    }
                    _ => {}
                }

                // Settle with CAS retry so concurrent non-conflicting events don't fail,
                // while a reclaimed lease by another worker is NEVER clobbered (#55.8).
                let mut settled_rev = 0u64;
                let mut settled = false;
                for _ in 0..8 {
                    let latest = store.read_arc().map_err(|e| e.to_string())?;
                    let Some(mut cur_intent) = latest.intents.get(&intent_id).cloned() else {
                        return Err(format!("unknown intent '{intent_id}'"));
                    };
                    if cur_intent.status == IntentStatus::Claimed
                        && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                        && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                    {
                        return Err(format!(
                            "intent '{intent_id}' was reclaimed by '{}' before settlement",
                            cur_intent.claimed_by.as_deref().unwrap_or("worker")
                        ));
                    }
                    let was_claimed_by_self = cur_intent.status == IntentStatus::Claimed
                        && cur_intent.claimed_by.as_deref() == Some(ctx.actor_id.as_str());
                    cur_intent.outcome_summary = Some(summary.chars().take(480).collect());
                    cur_intent.parked_by_guard = false;
                    for h in &resolved_art_hashes {
                        if latest.artifacts.contains_key(h) {
                            cur_intent.evidence_artifact_hashes.insert(h.clone());
                        }
                    }
                    cur_intent.claimed_by = None;
                    cur_intent.lease_expires_at_ms = None;
                    match outcome.as_str() {
                        "parked" => {
                            cur_intent.status = IntentStatus::Parked;
                            if let Some(ref cap) = blocker_cap
                                && !cap.trim().is_empty()
                            {
                                cur_intent.required_capabilities.insert(cap.clone());
                                let gap_id = format!(
                                    "gap-{}-{}",
                                    intent_id
                                        .chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .take(18)
                                        .collect::<String>(),
                                    cap.chars()
                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                                        .take(14)
                                        .collect::<String>()
                                        .to_ascii_lowercase()
                                );
                                cur_intent.fills_gap_ids.insert(gap_id);
                            }
                        }
                        "escalate" => {
                            let cp: String = summary.chars().take(420).collect();
                            if cur_intent.escalation_tier < 2 {
                                cur_intent.status = IntentStatus::Open;
                                cur_intent.escalation_tier = 2;
                                cur_intent.attempt_count =
                                    cur_intent.attempt_count.saturating_add(1);
                                cur_intent.outcome_summary =
                                    Some(format!("[ESCALATED TO TIER-2] {cp}"));
                            } else {
                                cur_intent.status = IntentStatus::Exhausted;
                                cur_intent.attempt_count =
                                    cur_intent.attempt_count.saturating_add(1);
                                cur_intent.outcome_summary =
                                    Some(format!("[TIER-2 CHECKPOINT] {cp}"));
                            }
                        }
                        _ => {
                            cur_intent.status = IntentStatus::Completed;
                        }
                    }
                    if was_claimed_by_self {
                        let target_next = cur_intent.clone();
                        match store.settle_claimed_intent_cas(&ctx.actor_id, &intent_id, |next| {
                            *next = target_next.clone();
                        }) {
                            Ok(Some(st)) => {
                                settled_rev = st.revision;
                                settled = true;
                                break;
                            }
                            Ok(None) => {
                                return Err(format!(
                                    "intent '{intent_id}' is no longer claimed by '{}'",
                                    ctx.actor_id
                                ));
                            }
                            Err(holmes_kernel::Error::Conflict { .. }) => continue,
                            Err(e) => return Err(e.to_string()),
                        }
                    } else {
                        match store.append_event(
                            latest.revision,
                            ctx.actor,
                            &ctx.actor_id,
                            Event::IntentUpserted { intent: cur_intent },
                        ) {
                            Ok(st) => {
                                settled_rev = st.revision;
                                settled = true;
                                break;
                            }
                            Err(holmes_kernel::Error::Conflict { .. }) => continue,
                            Err(e) => return Err(e.to_string()),
                        }
                    }
                }
                if !settled {
                    return Err(format!(
                        "failed to settle intent '{intent_id}' due to concurrent ledger contention"
                    ));
                }
                Ok((
                    json!({
                        "intent_id": intent_id,
                        "outcome": outcome,
                        "revision": settled_rev,
                    }),
                    None,
                ))
            }

            "record_primitive" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                // Agent-supplied `verified: true` is ONLY honored when grounded in real Case artifacts (#54.15).
                let verified = args
                    .get("verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    && !resolved_hashes.is_empty()
                    && matches!(ctx.actor, ActorRole::Operator | ActorRole::Runtime);
                let prim = Primitive {
                    id: sanitize_slug_id(&req_str(&args, "id")?, "prim"),
                    kind: clip_utf8_bytes(&req_str(&args, "kind")?, 120),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    summary: clip_utf8_bytes(&req_str(&args, "summary")?, 500),
                    conditions: opt_str_vec(&args, "conditions"),
                    artifact_hashes: resolved_hashes,
                    reusable_tool_id: opt_str(&args, "reusable_tool_id"),
                    verified,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                };
                let state = store
                    .record_primitive(ctx.actor, &ctx.actor_id, prim)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "invalidate_primitive" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let primitive_id = opt_str(&args, "primitive_id")
                    .or_else(|| opt_str(&args, "id"))
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| "missing required string field 'primitive_id'".to_string())?;
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 500);
                let resolved_hashes =
                    resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                if resolved_hashes.is_empty() {
                    return Err(
                        "`invalidate_primitive` requires at least one valid 64-char Case `artifact_hashes` entry proving the primitive is falsified."
                            .into(),
                    );
                }
                let pre_bridged: BTreeSet<String> = cur_state
                    .gaps
                    .values()
                    .filter(|g| g.status == GapStatus::Bridged)
                    .map(|g| g.id.clone())
                    .collect();
                let pre_open_autochains: BTreeSet<String> = cur_state
                    .intents
                    .values()
                    .filter(|i| i.id.starts_with("int-autochain-") && i.status == IntentStatus::Open)
                    .map(|i| i.id.clone())
                    .collect();
                let state = store
                    .invalidate_primitive(
                        ctx.actor,
                        &ctx.actor_id,
                        &primitive_id,
                        reason,
                        resolved_hashes,
                    )
                    .map_err(|e| e.to_string())?;
                let reopened_gaps: Vec<String> = pre_bridged
                    .into_iter()
                    .filter(|gid| {
                        state
                            .gaps
                            .get(gid)
                            .is_some_and(|g| g.status == GapStatus::Open)
                    })
                    .collect();
                let pruned_autochains: Vec<String> = pre_open_autochains
                    .into_iter()
                    .filter(|iid| {
                        state
                            .intents
                            .get(iid)
                            .is_some_and(|i| i.status == IntentStatus::Pruned)
                    })
                    .collect();
                let _ = self.broker.events().send(holmes_runtime::RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "primitive_id": primitive_id,
                        "invalidated": true,
                        "reopened_gaps": reopened_gaps,
                        "pruned_autochains": pruned_autochains,
                    }),
                    None,
                ))
            }

            "upsert_gap" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let _ = resolve_artifact_hashes(&cur_state, opt_str_set(&args, "artifact_hashes"));
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<GapStatus>(v).ok())
                    .unwrap_or(GapStatus::Open);
                let gap = Gap {
                    id: sanitize_slug_id(&req_str(&args, "id")?, "gap"),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    target_invariant_id: opt_str(&args, "target_invariant_id"),
                    description: clip_utf8_bytes(&req_str(&args, "description")?, 4000),
                    required_capability: clip_utf8_bytes(
                        &req_str(&args, "required_capability")?,
                        500,
                    ),
                    status,
                    bridged_by_primitive_ids: opt_str_set(&args, "bridged_by_primitive_ids"),
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_gap(ctx.actor, &ctx.actor_id, gap)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "record_dead_end" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                let raw_fp = clip_utf8_bytes(&req_str(&args, "fingerprint")?, 250);
                let raw_target = clip_utf8_bytes(&req_str(&args, "target")?, 250);
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 500);
                let norm_target = holmes_kernel::normalize_web_origin_url(&raw_target)
                    .unwrap_or_else(|| raw_target.clone());
                let incoming_sig =
                    structured_dead_end_signature(&norm_target, &raw_fp, &reason, &cur_state, &resolved_hashes);
                if let Some(existing_de) = cur_state.dead_ends.values().find(|d| {
                    d.fingerprint.eq_ignore_ascii_case(&raw_fp)
                        || (incoming_sig.is_some()
                            && structured_dead_end_signature(
                                &holmes_kernel::normalize_web_origin_url(&d.target)
                                    .unwrap_or_else(|| d.target.clone()),
                                &d.fingerprint,
                                &d.reason,
                                &cur_state,
                                &d.artifact_hashes,
                            ) == incoming_sig)
                }) {
                    let existing_fp = existing_de.fingerprint.clone();
                    let mut merged_arts = existing_de.artifact_hashes.clone();
                    let prev_len = merged_arts.len();
                    merged_arts.extend(resolved_hashes);
                    let final_rev = if merged_arts.len() > prev_len {
                        let mut updated_de = existing_de.clone();
                        updated_de.artifact_hashes = merged_arts;
                        store
                            .record_dead_end(ctx.actor, &ctx.actor_id, updated_de)
                            .map(|s| s.revision)
                            .unwrap_or(cur_state.revision)
                    } else {
                        cur_state.revision
                    };
                    return Ok((
                        json!({
                            "revision": final_rev,
                            "deduplicated": true,
                            "existing_fingerprint": existing_fp,
                            "auto_pruned_intents": Vec::<String>::new(),
                        }),
                        None,
                    ));
                }
                let de = DeadEnd {
                    fingerprint: raw_fp,
                    target: norm_target,
                    reason,
                    artifact_hashes: resolved_hashes,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_dead_end(ctx.actor, &ctx.actor_id, de.clone())
                    .map_err(|e| e.to_string())?;
                let pruned_intents = auto_prune_open_intents_for_dead_end(
                    store,
                    &de,
                    self.ablation.falsification_gate,
                );
                let final_rev = store
                    .read_arc()
                    .map(|s| s.revision)
                    .unwrap_or(state.revision);
                Ok((
                    json!({
                        "revision": final_rev,
                        "auto_pruned_intents": pruned_intents,
                    }),
                    None,
                ))
            }

            "record_cognition_note" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<NoteKind>(v).ok())
                    .filter(|k| match k {
                        NoteKind::OperatorHint => ctx.actor == ActorRole::Operator,
                        NoteKind::Strategy | NoteKind::Modeling | NoteKind::Learning => true,
                        NoteKind::IntentCalibration => false,
                    })
                    .unwrap_or(NoteKind::Modeling);
                let note_id = opt_str(&args, "id")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|raw| sanitize_slug_id(&raw, "note"))
                    .unwrap_or_else(|| {
                        format!("note-{}", &Uuid::new_v4().simple().to_string()[..10])
                    });
                let target = opt_str(&args, "target")
                    .map(|s| clip_utf8_bytes(s.trim(), 256))
                    .filter(|s| !s.is_empty());
                let raw_content = req_str(&args, "content")?;
                let content = clip_utf8_bytes(raw_content.trim(), holmes_kernel::MAX_TEXT_BYTES);
                if content.is_empty() {
                    return Err("record_cognition_note `content` cannot be empty".into());
                }
                let artifact_hashes = resolve_artifact_hashes(
                    &cur_state,
                    opt_str_set(&args, "artifact_hashes"),
                );
                let note = CognitionNote {
                    id: note_id.clone(),
                    kind,
                    target,
                    content,
                    artifact_hashes,
                    calibrated_confirmed: None,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_note(ctx.actor, &ctx.actor_id, note)
                    .map_err(|e| e.to_string())?;
                let _ = self
                    .broker
                    .events()
                    .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                        case_id: state.case_id.clone(),
                        revision: state.revision,
                    });
                Ok((
                    json!({
                        "revision": state.revision,
                        "id": note_id,
                    }),
                    None,
                ))
            }

            "record_note" => {
                let cur_state = store.read_arc().unwrap_or_default();
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<NoteKind>(v).ok())
                    .filter(|k| !matches!(k, NoteKind::OperatorHint | NoteKind::IntentCalibration))
                    .unwrap_or(NoteKind::Learning);
                let note = CognitionNote {
                    id: opt_str(&args, "id").unwrap_or_else(|| {
                        format!("note-{}", &Uuid::new_v4().simple().to_string()[..10])
                    }),
                    kind,
                    target: opt_str(&args, "target"),
                    content: req_str(&args, "content")?,
                    artifact_hashes: resolve_artifact_hashes(
                        &cur_state,
                        opt_str_set(&args, "artifact_hashes"),
                    ),
                    calibrated_confirmed: None,
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_note(ctx.actor, &ctx.actor_id, note)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "search_mind_palace" => {
                let state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(dir) = state.mind_palace_directory.as_deref() else {
                    return Ok((
                        json!({ "hits": [], "note": "no Mind Palace linked to this Case" }),
                        None,
                    ));
                };
                let query = MindPalaceSearchQuery {
                    text: opt_str(&args, "text"),
                    tag: opt_str(&args, "tag"),
                    class: None,
                    limit: args.get("limit").and_then(Value::as_u64).unwrap_or(10) as usize,
                };
                let res = MindPalaceStore::new(dir)
                    .search_for_case(&state.case_id, &query)
                    .map_err(|e| e.to_string())?;
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "query_estate_graph" => {
                let state = store.read_arc().map_err(|e| e.to_string())?;
                let res = self.execute_query_estate_graph(&state, &args)?;
                Ok((res, None))
            }

            "propose_finding" => {
                let class: FindingClass = serde_json::from_value(
                    args.get("class")
                        .cloned()
                        .unwrap_or_else(|| json!("custom")),
                )
                .map_err(|e| format!("invalid finding class: {e}"))?;
                let severity: SeverityCandidate = serde_json::from_value(
                    args.get("severity_candidate")
                        .cloned()
                        .unwrap_or_else(|| json!("medium")),
                )
                .map_err(|e| format!("invalid severity_candidate: {e}"))?;
                let target_input = req_str(&args, "target")?;
                let brace_expansion = expand_brace_url_target(&target_input);
                let target_raw = brace_expansion
                    .as_ref()
                    .map(|(primary, _, _)| primary.clone())
                    .unwrap_or(target_input);
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                // Explicit `verification` spec is mandatory (never synthesize generic HTML/JSON
                // lines from arbitrary HTTP captures, #59), enforced after the negative-result
                // and duplicate gates below.
                let derived_verification: Option<VerificationSpec> =
                    match args.get("verification").cloned() {
                        Some(v) if !v.is_null() => {
                            let spec = normalize_verification_spec_json(
                                &self.broker,
                                &cur_state,
                                v,
                                &target_raw,
                            )?;
                            validate_verification_target_binding(&cur_state, &target_raw, &spec)?;
                            Some(spec)
                        }
                        _ => None,
                    };
                let has_replayable_spec = derived_verification.is_some();
                let finding_id = sanitize_slug_id(&req_str(&args, "id")?, "finding");
                let finding_title = clip_utf8_bytes(&req_str(&args, "title")?, 240);
                if is_negative_non_vulnerability_finding(&finding_id, &finding_title) {
                    return Err(
                        "Rejected by Negative-Result Gate: non-vulnerabilities / enforced security controls (e.g. `-negative`, `bounded-negative`, `无 ATO`, `确实被强校验`) MUST NOT be filed via `propose_finding`. Record negative test results via `record_dead_end` or `[OBSERVED]` notes in `RECON_STATE.md` instead!"
                            .into(),
                    );
                }
                // Truth Gate #2 pre-check (#85 / #87): validate declared object_id_location /
                // sentinel_object_id shape, victim-specific BAC needle quality, and error-status
                // differential criteria (`expect_status >= 400` requires `negative_control_url` +
                // business-layer 4xx + `expect_body_contains`).
                if let Some(ref spec) = derived_verification {
                    validate_http_replay_truth_gate_precheck(class, spec)?;
                }
                let verification =
                    derived_verification.unwrap_or_else(|| dedup_only_probe(&target_raw));
                let explicit_granularity: Option<holmes_kernel::FindingGranularity> =
                    match args.get("granularity").cloned() {
                        Some(v) if !v.is_null() => Some(
                            serde_json::from_value::<holmes_kernel::FindingGranularity>(v)
                                .map_err(|e| format!("invalid granularity: {e}"))?,
                        ),
                        _ => None,
                    };
                let raw_root_cause_key = opt_str(&args, "root_cause_key");
                let distinct_root_cause_rationale = opt_str(&args, "distinct_root_cause_rationale")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let inferred_granularity =
                    match (explicit_granularity, raw_root_cause_key.as_deref().map(str::trim)) {
                        (Some(g), _) => g,
                        (None, Some(k)) if k.starts_with("origin://") => {
                            holmes_kernel::FindingGranularity::OriginConfig
                        }
                        (None, Some(k)) if k.starts_with("ns://") => {
                            holmes_kernel::FindingGranularity::NamespacePolicy
                        }
                        (None, Some(k)) if k.starts_with("asset://") => {
                            holmes_kernel::FindingGranularity::SharedAsset
                        }
                        (None, _)
                            if brace_expansion
                                .as_ref()
                                .and_then(|(_, _, ns)| ns.as_deref())
                                .is_some() =>
                        {
                            holmes_kernel::FindingGranularity::NamespacePolicy
                        }
                        (None, _) => holmes_kernel::FindingGranularity::EndpointLogic,
                    };
                let mut raw_summary = req_str(&args, "summary")?;
                if let Some((_, ref all_routes, ref ns_prefix)) = brace_expansion {
                    let routes_line = format!(
                        "\n\n[Brace-expanded routes{}: {}]",
                        ns_prefix
                            .as_deref()
                            .map(|ns| format!(" under namespace {ns}"))
                            .unwrap_or_default(),
                        all_routes.join(", ")
                    );
                    if !raw_summary.contains(&all_routes[0]) || all_routes.len() > 1 {
                        let max_base = 4000usize.saturating_sub(routes_line.len());
                        raw_summary = format!(
                            "{}{routes_line}",
                            clip_utf8_bytes(&raw_summary, max_base)
                        );
                    }
                }
                let mut finding = Finding {
                    id: finding_id.clone(),
                    title: finding_title,
                    class,
                    severity_candidate: severity,
                    cwe: opt_str(&args, "cwe"),
                    target: clip_utf8_bytes(&target_raw, 250),
                    summary: clip_utf8_bytes(&raw_summary, 4000),
                    impact: clip_utf8_bytes(&req_str(&args, "impact")?, 4000),
                    remediation: opt_str(&args, "remediation").map(|r| clip_utf8_bytes(&r, 4000)),
                    hypothesis_id: opt_str(&args, "hypothesis_id"),
                    primitive_ids: opt_str_set(&args, "primitive_ids"),
                    artifact_hashes: resolved_hashes,
                    verification,
                    status: FindingStatus::Candidate,
                    proposed_by: ctx.actor_id.clone(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: inferred_granularity,
                    root_cause_key: None,
                    appends_to: None,
                    instances: Vec::new(),
                    base_severity_candidate: Some(severity),
                };
                if let Some(ref raw_k) = raw_root_cause_key {
                    let single_orig = holmes_kernel::extract_single_finding_origin(&finding);
                    if finding.granularity != holmes_kernel::FindingGranularity::EndpointLogic
                        && single_orig.is_none()
                    {
                        return Err(
                            "root_cause_key requires a single concrete Web Origin target (`target` cannot be `*`, a bare path, `org:`, `cidr:`, `repo:`, `binary:`, or a multi-host list)."
                                .into(),
                        );
                    }
                    let canonical_key = normalize_agent_root_cause_key(
                        raw_k,
                        finding.granularity,
                        single_orig.as_deref(),
                    )?;
                    finding.root_cause_key = Some(canonical_key);
                }

                // 1. Exact ID retry deduplication (idempotent re-submission of the exact same finding ID
                //    when no distinct replayable instance vector is introduced).
                if let Some(exact) = cur_state.findings.get(&finding.id)
                    && exact.status != FindingStatus::Rejected
                {
                    let cand_loc = instance_location_for_finding(&finding);
                    let cand_hash = finding.verification.canonical_hash();
                    let exact_loc = instance_location_for_finding(exact);
                    let same_spec = !has_replayable_spec
                        || (exact.verification.canonical_hash() == cand_hash
                            && (exact.target == cand_loc || exact_loc == cand_loc));
                    if same_spec {
                        let reverify_id =
                            (exact.status == FindingStatus::Candidate).then(|| exact.id.clone());
                        return Ok((
                            json!({
                                "finding_id": exact.id,
                                "deduplicated": true,
                                "status": exact.status,
                                "revision": cur_state.revision,
                                "note": format!(
                                    "Finding '{}' is already registered on the ledger; skipped duplicate creation.",
                                    exact.id
                                ),
                            }),
                            reverify_id,
                        ));
                    }
                }

                // 2. Proposal-Time Consolidation (`#84` + `#98`):
                //    - Consolidates matching `root_cause_key` (including normalized `{id}` path templates
                //      and same-app-family host aliases) AND same-vuln-concept findings across distinct
                //      query/body parameters, concrete path IDs (`/items/101` vs `/items/202`), and
                //      same-app-family host aliases (`https://app-a.corp.test/login` vs `https://app-b.corp.test/login`).
                //    - Preserves `Signed` immutability (`appends_to = Some(signed_id)`) and `instances.len() < 64` cap.
                let explicit_rck_primary = find_matching_root_cause_primary(&cur_state, &finding);
                let surface_primary = if explicit_rck_primary.is_none() {
                    find_matching_surface_primary(&cur_state, &finding)
                } else {
                    None
                };
                let origin_mechanism_primary =
                    if explicit_rck_primary.is_none() && surface_primary.is_none() {
                        find_matching_origin_wide_mechanism_primary(
                            &cur_state,
                            &finding,
                            ctx.active_intent_id.as_deref(),
                            distinct_root_cause_rationale.as_deref(),
                        )
                    } else {
                        None
                    };
                if let Some(primary) = explicit_rck_primary
                    .or(surface_primary)
                    .or(origin_mechanism_primary)
                {
                    let matched_via_explicit_rck =
                        explicit_rck_primary.is_some() || origin_mechanism_primary.is_some();
                    if !has_replayable_spec && !matched_via_explicit_rck {
                        let reverify_id = (primary.status == FindingStatus::Candidate)
                            .then(|| primary.id.clone());
                        return Ok((
                            json!({
                                "finding_id": primary.id,
                                "deduplicated": true,
                                "status": primary.status,
                                "revision": cur_state.revision,
                                "note": format!(
                                    "Equivalent finding '{}' is already registered on the ledger; skipped duplicate creation.",
                                    primary.id
                                ),
                            }),
                            reverify_id,
                        ));
                    }
                    if primary.status == FindingStatus::Signed {
                        if !has_replayable_spec {
                            return Err(
                                "verification is required when proposing an `appends_to` candidate for an Operator-Signed finding."
                                    .to_string(),
                            );
                        }
                        if let Some(existing_pending) = cur_state.findings.values().find(|ex| {
                            ex.status == FindingStatus::Candidate
                                && ex.appends_to.as_deref() == Some(primary.id.as_str())
                                && ex.target == finding.target
                                && (ex.root_cause_key == finding.root_cause_key
                                    || ex.verification.canonical_hash()
                                        == finding.verification.canonical_hash())
                        }) {
                            let existing_id = existing_pending.id.clone();
                            let add_hashes: BTreeSet<String> = finding
                                .artifact_hashes
                                .iter()
                                .filter(|h| !existing_pending.artifact_hashes.contains(*h))
                                .cloned()
                                .collect();
                            let add_prims: BTreeSet<String> = finding
                                .primitive_ids
                                .iter()
                                .filter(|p| !existing_pending.primitive_ids.contains(*p))
                                .cloned()
                                .collect();
                            let mut rev_out = cur_state.revision;
                            if !add_hashes.is_empty() || !add_prims.is_empty() {
                                let patch = holmes_kernel::FindingCurationPatch {
                                    finding_id: existing_id.clone(),
                                    add_artifact_hashes: add_hashes,
                                    add_primitive_ids: add_prims,
                                    ..holmes_kernel::FindingCurationPatch::default()
                                };
                                if let Ok(st) = store.curate_finding_cas(
                                    cur_state.revision,
                                    ActorRole::Curator,
                                    "auto-dedup",
                                    patch,
                                ) {
                                    rev_out = st.revision;
                                }
                            }
                            return Ok((
                                json!({
                                    "finding_id": existing_id,
                                    "status": "candidate",
                                    "deduplicated": true,
                                    "appends_to": primary.id,
                                    "revision": rev_out,
                                    "note": format!(
                                        "Deduplicated retry onto existing pending `appends_to` candidate '{}' for Signed root cause '{}'.",
                                        existing_id, primary.id
                                    )
                                }),
                                Some(existing_id),
                            ));
                        }
                        finding.appends_to = Some(primary.id.clone());
                        let state = store
                            .propose_finding(ctx.actor, &ctx.actor_id, finding)
                            .map_err(|e| e.to_string())?;
                        return Ok((
                            json!({
                                "finding_id": finding_id,
                                "status": "candidate",
                                "appends_to": primary.id,
                                "revision": state.revision,
                                "note": format!(
                                    "Matched Operator-Signed root cause '{}'; preserved Signed finding untouched and registered pending `appends_to` candidate for Operator confirmation.",
                                    primary.id
                                )
                            }),
                            Some(finding_id),
                        ));
                    }
                    if !has_replayable_spec {
                        return Err(
                            "verification is required: pass an explicit `verification` spec so this consolidated child instance can be independently verified under Truth Gate #2."
                                .to_string(),
                        );
                    }
                    let inst_location = instance_location_for_finding(&finding);
                    let primary_inst_location = instance_location_for_finding(primary);
                    let spec_hash = finding.verification.canonical_hash();
                    let already_covered = (primary.verification.canonical_hash() == spec_hash
                        && (primary.target == inst_location
                            || primary_inst_location == inst_location))
                        || primary.instances.iter().any(|inst| {
                            inst.location == inst_location
                                && inst
                                    .verification
                                    .as_ref()
                                    .is_some_and(|s| s.canonical_hash() == spec_hash)
                        });
                    if already_covered {
                        let add_hashes: BTreeSet<String> = finding
                            .artifact_hashes
                            .iter()
                            .filter(|h| !primary.artifact_hashes.contains(*h))
                            .cloned()
                            .collect();
                        let mut rev_out = cur_state.revision;
                        if !add_hashes.is_empty() {
                            let patch = holmes_kernel::FindingCurationPatch {
                                finding_id: primary.id.clone(),
                                add_artifact_hashes: add_hashes,
                                ..holmes_kernel::FindingCurationPatch::default()
                            };
                            if let Ok(st) = store.curate_finding_cas(
                                cur_state.revision,
                                ActorRole::Curator,
                                "auto-dedup",
                                patch,
                            ) {
                                rev_out = st.revision;
                            }
                        }
                        let reverify_id = (primary.status == FindingStatus::Candidate)
                            .then(|| primary.id.clone());
                        return Ok((
                            json!({
                                "finding_id": primary.id,
                                "deduplicated": true,
                                "status": primary.status,
                                "revision": rev_out,
                                "note": format!(
                                    "Exact same instance location & verification spec already recorded under finding '{}'.",
                                    primary.id
                                )
                            }),
                            reverify_id,
                        ));
                    }
                    let inst_hashes: BTreeSet<String> = finding
                        .artifact_hashes
                        .iter()
                        .take(holmes_kernel::MAX_INSTANCE_ARTIFACTS)
                        .cloned()
                        .collect();
                    if inst_hashes.is_empty() {
                        return Err(
                            "finding must cite at least one registered artifact hash".into()
                        );
                    }
                    let slug_tail: String = sanitize_slug_id(&finding.id, "inst")
                        .chars()
                        .take(48)
                        .collect();
                    let mut inst_id = format!("inst-{}-{slug_tail}", primary.instances.len() + 1);
                    if primary.instances.iter().any(|i| i.id == inst_id) {
                        inst_id = format!(
                            "inst-{}-{}",
                            primary.instances.len() + 1,
                            &Uuid::new_v4().simple().to_string()[..8]
                        );
                    }
                    let instance = holmes_kernel::FindingInstance {
                        id: inst_id.clone(),
                        location: inst_location,
                        symptom: clip_utf8_bytes(
                            &format!("{}: {}", finding.title, finding.summary),
                            500,
                        ),
                        artifact_hashes: inst_hashes,
                        verification: Some(finding.verification.clone()),
                        status: holmes_kernel::InstanceVerificationStatus::Unverified,
                        severity_candidate: Some(finding.severity_candidate),
                        proposed_by: ctx.actor_id.clone(),
                        proposed_at_revision: 0,
                        proposed_at_ms: holmes_kernel::unix_millis(),
                        verifications: Vec::new(),
                    };
                    let state = store
                        .append_finding_instance(ctx.actor, &ctx.actor_id, &primary.id, instance)
                        .map_err(|e| e.to_string())?;
                    let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: state.case_id.clone(),
                        revision: state.revision,
                    });
                    let verify_token = format!("{}#{}", primary.id, inst_id);
                    return Ok((
                        json!({
                            "finding_id": primary.id,
                            "instance_id": inst_id,
                            "consolidated": true,
                            "parent_status": primary.status,
                            "instance_status": "unverified",
                            "revision": state.revision,
                            "note": format!(
                                "Appended as Unverified child instance '{}' onto primary finding '{}'; queued independent instance verification.",
                                inst_id, primary.id
                            ),
                        }),
                        Some(verify_token),
                    ));
                }

                if let Some(existing) = find_equivalent_existing_finding(&cur_state, &finding) {
                    let reverify_id =
                        (existing.status == FindingStatus::Candidate).then(|| existing.id.clone());
                    return Ok((
                        json!({
                            "finding_id": existing.id,
                            "deduplicated": true,
                            "status": existing.status,
                            "revision": cur_state.revision,
                            "note": format!(
                                "Equivalent finding '{}' is already registered on the ledger; skipped duplicate creation.",
                                existing.id
                            ),
                        }),
                        reverify_id,
                    ));
                }
                // Not a duplicate and nothing replayable was cited: refuse instead of filing an
                // unverifiable claim.
                if !has_replayable_spec {
                    return Err(
                        "verification is required: pass an explicit `verification` spec (`http_replay` with a vulnerability-specific `expect_body_contains` on the same origin/target, `command_poc` with `expect_stdout_contains`, `static_code_proof`, `crash_trace`, or `browser_check`). Generic auto-synthesis from captured artifacts is disabled so unverified captures cannot self-promote."
                            .to_string(),
                    );
                }
                let state = store
                    .propose_finding(ctx.actor, &ctx.actor_id, finding)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "finding_id": finding_id,
                        "status": "candidate",
                        "revision": state.revision,
                        "note": "Submitted to Truth Gate #2 for independent verification."
                    }),
                    Some(finding_id),
                ))
            }

            "list_findings_detail" => {
                let st = store.read_arc().map_err(|e| e.to_string())?;
                let include_rejected = args
                    .get("include_rejected")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Ok((build_findings_detail_json(&st, include_rejected), None))
            }

            "curate_findings" => {
                let res = self.execute_curate_findings(ctx, &args)?;
                Ok((res, None))
            }

            "set_focus_targets" => {
                if !matches!(
                    ctx.actor,
                    ActorRole::Lead | ActorRole::Operator | ActorRole::Runtime
                ) {
                    return Err(
                        "only Lead or Operator may update Case focus_targets via `set_focus_targets`"
                            .into(),
                    );
                }
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 480);
                let raw_targets: Vec<String> = args
                    .get("targets")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "missing array argument 'targets'".to_string())?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();

                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                for ft in &raw_targets {
                    if !cur_state.is_focus_target_within_scope(ft) {
                        return Err(format!(
                            "focus target '{ft}' is outside authorized Case Scope (set_focus_targets can ONLY narrow/re-focus within already-authorized Case targets: {:?})",
                            cur_state.targets.keys().collect::<Vec<_>>()
                        ));
                    }
                }

                let mut state = store
                    .update_focus_targets(ctx.actor, &ctx.actor_id, raw_targets, &reason)
                    .map_err(|e| e.to_string())?;

                let pause_out_of_focus = args
                    .get("pause_out_of_focus_intents")
                    .and_then(Value::as_bool)
                    .unwrap_or(!state.focus_targets.is_empty());

                let mut deferred_intent_ids = Vec::new();
                let mut deferred_scopes = BTreeSet::new();
                if pause_out_of_focus && !state.focus_targets.is_empty() {
                    let out_of_focus_open: Vec<Intent> = state
                        .intents
                        .values()
                        .filter(|i| {
                            i.status == IntentStatus::Open && state.is_intent_out_of_focus(i)
                        })
                        .cloned()
                        .collect();
                    for mut intent in out_of_focus_open {
                        if let Some(ref t) = intent.target {
                            deferred_scopes.insert(t.clone());
                        }
                        intent.status = IntentStatus::Pruned;
                        intent.claimed_by = None;
                        intent.lease_expires_at_ms = None;
                        intent.prune_reason = Some(clip_utf8_bytes(
                            &format!(
                                "Deferred by set_focus_targets ({}): outside active focus [{}]",
                                reason,
                                state.focus_targets.join(", ")
                            ),
                            480,
                        ));
                        if let Ok(next_st) =
                            store.upsert_intent(ctx.actor, &ctx.actor_id, intent.clone())
                        {
                            deferred_intent_ids.push(intent.id);
                            state = next_st;
                        }
                    }
                }

                let mut recorded_deferral_id: Option<String> = None;
                if !deferred_intent_ids.is_empty() {
                    let now = holmes_kernel::unix_millis();
                    let def_id = format!(
                        "def-focus-{}",
                        sanitize_slug_id(&state.focus_targets.join("-"), "scope")
                    );
                    let affected_scope = if deferred_scopes.is_empty() {
                        format!("{} intent(s) outside focus", deferred_intent_ids.len())
                    } else {
                        clip_utf8_bytes(
                            &deferred_scopes.into_iter().collect::<Vec<_>>().join(", "),
                            480,
                        )
                    };
                    let deferral = holmes_kernel::DeferredDirection {
                        id: def_id.clone(),
                        workstream: clip_utf8_bytes(
                            &format!(
                                "Out-of-focus target intents (focused onto [{}])",
                                state.focus_targets.join(", ")
                            ),
                            240,
                        ),
                        kind: holmes_kernel::DeferralKind::Deprioritized,
                        reason: reason.clone(),
                        affected_scope,
                        related_intent_ids: deferred_intent_ids.clone(),
                        actor: ctx.actor,
                        created_at_ms: now,
                        updated_at_ms: now,
                        resolved: false,
                    };
                    if let Ok(next_st) =
                        store.record_deferred_direction(ctx.actor, &ctx.actor_id, deferral)
                    {
                        recorded_deferral_id = Some(def_id);
                        state = next_st;
                    }
                }

                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                Ok((
                    json!({
                        "revision": state.revision,
                        "focus_targets": state.focus_targets,
                        "pause_out_of_focus_intents": pause_out_of_focus,
                        "deferred_intents": deferred_intent_ids,
                        "deferral_id": recorded_deferral_id,
                    }),
                    None,
                ))
            }

            "defer_direction" => {
                let workstream = clip_utf8_bytes(&req_str(&args, "workstream")?, 240);
                let reason = clip_utf8_bytes(&req_str(&args, "reason")?, 480);
                let affected_scope = clip_utf8_bytes(&req_str(&args, "affected_scope")?, 480);
                let kind: holmes_kernel::DeferralKind = match args.get("kind").cloned() {
                    Some(v) if !v.is_null() => serde_json::from_value(v)
                        .map_err(|e| format!("invalid deferral kind: {e}"))?,
                    _ => holmes_kernel::DeferralKind::Deprioritized,
                };
                let resolved = args
                    .get("resolved")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let related_intent_ids: Vec<String> = opt_str_vec(&args, "related_intent_ids")
                    .into_iter()
                    .filter(|id| !id.trim().is_empty() && id.len() <= 128)
                    .take(128)
                    .collect();
                let id = opt_str(&args, "id")
                    .map(|raw| sanitize_slug_id(&raw, "def"))
                    .unwrap_or_else(|| format!("def-{}", sanitize_slug_id(&workstream, "dir")));
                let now = holmes_kernel::unix_millis();
                let deferral = holmes_kernel::DeferredDirection {
                    id: id.clone(),
                    workstream: workstream.clone(),
                    kind,
                    reason: reason.clone(),
                    affected_scope: affected_scope.clone(),
                    related_intent_ids,
                    actor: ctx.actor,
                    created_at_ms: now,
                    updated_at_ms: now,
                    resolved,
                };
                let state = store
                    .record_deferred_direction(ctx.actor, &ctx.actor_id, deferral.clone())
                    .map_err(|e| e.to_string())?;
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: state.case_id.clone(),
                    revision: state.revision,
                });
                let mut chat_notified = false;
                if !resolved {
                    let chat_role = if ctx.actor == ActorRole::Lead {
                        holmes_kernel::ChatRole::Lead
                    } else {
                        holmes_kernel::ChatRole::System
                    };
                    let notice_text = format!(
                        "⏸ **【方向搁置/降级通告】**\n- **决定**：将「{}」标记为 `{}`（`{}`）\n- **原因**：{}\n- **影响范围**：{}\n如需立即恢复或优先推进该方向，请随时在对话中指示。",
                        deferral.workstream,
                        deferral.kind.zh_label(),
                        deferral.kind.as_str(),
                        deferral.reason,
                        deferral.affected_scope
                    );
                    let msg = holmes_kernel::ChatMessage {
                        id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
                        role: chat_role,
                        content: notice_text,
                        steering: false,
                        timestamp_ms: now,
                        artifact_hashes: BTreeSet::new(),
                    };
                    if let Ok(st_chat) = store.record_chat(ctx.actor, &ctx.actor_id, msg.clone()) {
                        let _ = self.broker.events().send(RuntimeEvent::ChatMessage {
                            case_id: st_chat.case_id.clone(),
                            message: msg,
                        });
                        chat_notified = true;
                    }
                }
                Ok((
                    json!({
                        "deferred_id": id,
                        "workstream": workstream,
                        "kind": kind,
                        "resolved": resolved,
                        "operator_notified": chat_notified,
                        "revision": state.revision,
                    }),
                    None,
                ))
            }

            other => Err(format!("unknown tool '{other}'")),
        }
    }
}

/// Add the fixed untrusted-content marker as the outer `notice` of everything a model reads
/// from the web.
fn wrap_intel(mut value: Value) -> Value {
    let mut wrapped = json!({ "notice": UNTRUSTED_INTEL_MARKER });
    if let Some(obj) = value.as_object_mut()
        && let Some(target) = wrapped.as_object_mut()
    {
        for (key, item) in obj {
            target.insert(key.clone(), item.clone());
        }
    }
    wrapped
}

fn dropped_citations_hint(dropped: usize) -> String {
    format!(
        "{dropped} citation(s) were removed: their domains are outside web_intel.allowed_domains or inside excluded_domains."
    )
}

fn req_str(args: &Value, key: &str) -> std::result::Result<String, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| format!("missing string argument '{key}'"))
}

fn opt_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn opt_str_vec(args: &Value, key: &str) -> Vec<String> {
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

fn opt_str_set(args: &Value, key: &str) -> BTreeSet<String> {
    opt_str_vec(args, key).into_iter().collect()
}

fn opt_ver_ref(args: &Value, id_key: &str, ver_key: &str) -> Option<VersionedObjectRef> {
    let id = opt_str(args, id_key)?;
    let ver = args.get(ver_key).and_then(Value::as_u64).unwrap_or(1);
    Some(VersionedObjectRef {
        object_id: id,
        version: ver,
    })
}

fn clip_utf8_bytes(s: &str, max_bytes: usize) -> String {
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

fn instance_location_for_finding(f: &Finding) -> String {
    let seq_sanitized = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps
            .get(1)
            .or_else(|| steps.first())
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url)),
        _ => None,
    };
    let ver_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::HttpSequence { .. } => seq_sanitized.as_deref(),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    };
    if let Some(u) = ver_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        if !parsed.path().trim_matches('/').is_empty() || parsed.query().is_some() {
            return clip_utf8_bytes(u, 250);
        }
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(u) {
            return clip_utf8_bytes(&norm, 250);
        }
    }
    clip_utf8_bytes(&f.target, 250)
}

fn normalize_agent_root_cause_key(
    raw: &str,
    granularity: holmes_kernel::FindingGranularity,
    single_origin: Option<&str>,
) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    let (prefix, rest) = if let Some(r) = trimmed.strip_prefix("origin://") {
        ("origin://", r)
    } else if let Some(r) = trimmed.strip_prefix("ns://") {
        ("ns://", r)
    } else if let Some(r) = trimmed.strip_prefix("asset://") {
        ("asset://", r)
    } else {
        return Err(
            "root_cause_key must start with `origin://`, `ns://`, or `asset://` followed by `<normalized_origin>[/path_prefix]#<slug>`"
                .into(),
        );
    };
    let Some((raw_url_part, raw_slug)) = rest.split_once('#') else {
        return Err("root_cause_key must end with `#<slug>`".into());
    };
    let slug: String = raw_slug
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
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
    if slug.is_empty() {
        return Err("root_cause_key `#<slug>` cannot be empty".into());
    }

    // Canonicalize the URL/origin portion (supporting explicit `http(s)://...` or expanding bare
    // matching `host[:port][/path]` against `single_origin`).
    let url_candidate = if raw_url_part.starts_with("http://")
        || raw_url_part.starts_with("https://")
        || raw_url_part.to_ascii_lowercase().starts_with("http://")
        || raw_url_part.to_ascii_lowercase().starts_with("https://")
    {
        raw_url_part.to_string()
    } else if let Some(exp_orig) = single_origin {
        let exp_parsed =
            reqwest::Url::parse(exp_orig).map_err(|e| format!("invalid origin: {e}"))?;
        format!("{}://{}", exp_parsed.scheme(), raw_url_part)
    } else {
        raw_url_part.to_string()
    };

    let parsed = reqwest::Url::parse(&url_candidate)
        .map_err(|_| "root_cause_key must contain a valid http(s) origin before `#`".to_string())?;
    let Some(norm_orig) = holmes_kernel::normalize_web_origin_url(&url_candidate) else {
        return Err("root_cause_key origin failed canonical Web Origin normalization".into());
    };
    let canonical_url_part = if prefix == "origin://" {
        // `#94` Item 6: automatically strip any `/sub/path` on `origin://` keys down to canonical `origin://https://host#slug`.
        norm_orig
    } else {
        let raw_path = parsed.path().trim_end_matches('/');
        let clean_path = endpoint_path_template(raw_path);
        if clean_path.is_empty() || clean_path == "/" {
            return Err(format!(
                "`{prefix}` root_cause_key requires a non-empty `/path_prefix` before `#`"
            ));
        }
        format!("{norm_orig}{clean_path}")
    };

    let candidate_key = format!("{prefix}{canonical_url_part}#{slug}");
    holmes_kernel::validate_root_cause_key(&candidate_key, Some(granularity), single_origin)
        .map_err(|e| e.to_string())?;
    Ok(candidate_key)
}

fn find_matching_root_cause_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    if cand.granularity == holmes_kernel::FindingGranularity::EndpointLogic
        || cand.root_cause_key.is_none()
    {
        return None;
    }
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| {
            if ex.status == FindingStatus::Signed {
                ex.instances.len() < holmes_kernel::MAX_FINDING_INSTANCES
                    && holmes_kernel::matches_same_root_cause_in_state(Some(state), ex, cand)
            } else {
                holmes_kernel::can_auto_append_to_primary_in_state(Some(state), ex, cand)
                    && ex.instances.len() < holmes_kernel::MAX_FINDING_INSTANCES
            }
        })
        .collect();
    matches.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

fn extract_finding_surface_signature(f: &Finding) -> Option<(String, String, String, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(f)?;
    let seq_step = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps.get(1).or_else(|| steps.first()),
        _ => None,
    };
    let seq_sanitized = seq_step.map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url));
    let (method_raw, raw_url) = match &f.verification {
        VerificationSpec::HttpReplay { method, url, .. } => (method.as_str(), Some(url.as_str())),
        VerificationSpec::HttpSequence { .. } => (
            seq_step.map(|s| s.method.as_str()).unwrap_or("GET"),
            seq_sanitized.as_deref(),
        ),
        VerificationSpec::BrowserCheck { start_url, .. } => ("GET", Some(start_url.as_str())),
        _ => (
            "GET",
            (f.target.starts_with("http://") || f.target.starts_with("https://"))
                .then_some(f.target.as_str()),
        ),
    };
    let method = {
        let m = method_raw.trim().to_ascii_uppercase();
        if m.is_empty() { "GET".to_string() } else { m }
    };
    if let Some(u) = raw_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        let trimmed_path = parsed.path().trim_end_matches('/');
        if !trimmed_path.is_empty() {
            let exact = trimmed_path.to_string();
            let tpl = endpoint_path_template(&exact);
            return Some((origin, method, exact, tpl));
        } else if parsed.query().is_some() {
            return Some((origin, method, "/".to_string(), "/".to_string()));
        }
    }
    if let Some(route) =
        extract_route_from_text(&f.title).or_else(|| extract_route_from_text(&f.summary))
    {
        let tpl = endpoint_path_template(&route);
        return Some((origin, method, route, tpl));
    }
    None
}

fn matches_surface_consolidation(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
) -> bool {
    if primary.status == FindingStatus::Rejected
        || primary.appends_to.is_some()
        || primary.instances.len() >= holmes_kernel::MAX_FINDING_INSTANCES
    {
        return false;
    }
    let Some((orig_p, meth_p, exact_p, tpl_p)) = extract_finding_surface_signature(primary) else {
        return false;
    };
    let Some((orig_c, meth_c, exact_c, tpl_c)) = extract_finding_surface_signature(cand) else {
        return false;
    };
    if meth_p != meth_c || tpl_p != tpl_c || tpl_p.is_empty() {
        return false;
    }
    if orig_p == orig_c {
        if exact_p == exact_c {
            return shares_vuln_concept(primary, cand);
        }
        // Parameterized path IDs sharing the same template (e.g. `/api/v1/items/101` vs `/api/v1/items/202`):
        return (primary.class == cand.class
            && !matches!(primary.class, FindingClass::Custom | FindingClass::WebApi))
            || shares_concept_keyword_group(primary, cand);
    }
    // Cross-host-alias consolidation within the same app family (e.g. `https://app-a.corp.test/login`
    // and `https://app-b.corp.test/login`, or `/api/v1/version` across host aliases, #98):
    if tpl_p != "/"
        && holmes_kernel::hosts_belong_to_same_app_family(Some(state), &orig_p, &orig_c)
        && holmes_kernel::finding_classes_compatible_for_consolidation(primary.class, cand.class)
    {
        return (primary.class == cand.class && !matches!(primary.class, FindingClass::Custom))
            || shares_concept_keyword_group(primary, cand);
    }
    false
}

fn find_matching_surface_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| ex.id != cand.id && matches_surface_consolidation(state, ex, cand))
        .collect();
    matches.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

fn extract_route_from_text(text: &str) -> Option<String> {
    for tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';' | '：' | ':'
            )
    }) {
        if let Some(u) = tok
            .strip_prefix("https://")
            .or_else(|| tok.strip_prefix("http://"))
            && let Some((_, rest)) = u.split_once('/')
        {
            let p = format!("/{}", rest.split('?').next().unwrap_or(rest))
                .trim_end_matches('/')
                .to_string();
            if p.len() > 1 {
                return Some(p);
            }
        }
        if (tok.starts_with("/api/")
            || tok.starts_with("/sso/")
            || tok.starts_with("/k/")
            || tok.starts_with("/ajax/")
            || tok.starts_with("/custom/")
            || tok.starts_with("/v1/")
            || tok.starts_with("/v2/"))
            && !tok.contains('*')
        {
            let p = tok
                .split('?')
                .next()
                .unwrap_or(tok)
                .trim_end_matches('/')
                .to_string();
            if p.len() > 1 {
                return Some(p);
            }
        }
    }
    None
}

fn extract_specific_finding_endpoint(f: &Finding) -> Option<(String, String)> {
    let origin = holmes_kernel::extract_single_finding_origin(f)?;
    let seq_sanitized = match &f.verification {
        VerificationSpec::HttpSequence { steps } => steps
            .get(1)
            .or_else(|| steps.first())
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url)),
        _ => None,
    };
    let raw_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::HttpSequence { .. } => seq_sanitized.as_deref(),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    }
    .or_else(|| {
        (f.target.starts_with("http://") || f.target.starts_with("https://"))
            .then_some(f.target.as_str())
    });
    if let Some(u) = raw_url
        && let Ok(parsed) = reqwest::Url::parse(u)
    {
        let path = parsed.path().trim_end_matches('/').to_string();
        if !path.is_empty() {
            return Some((origin, path));
        }
    }
    if let Some(route) =
        extract_route_from_text(&f.title).or_else(|| extract_route_from_text(&f.summary))
    {
        return Some((origin, route));
    }
    None
}

fn shares_concept_keyword_group(a: &Finding, b: &Finding) -> bool {
    let hay_a = format!("{} {}", a.id, a.title).to_ascii_lowercase();
    let hay_b = format!("{} {}", b.id, b.title).to_ascii_lowercase();
    const CONCEPTS: &[&[&str]] = &[
        &["captcha", "验证码"],
        &["phone", "手机号", "sms", "短信"],
        &["tenant", "租户"],
        &["redirect", "重定向"],
        &["aes", "key", "硬编码", "密钥", "httpencrypt"],
        &[
            "jwt",
            "jws",
            "hs256",
            "rs256",
            "alg:none",
            "hmac",
            "empty-secret",
            "empty secret",
            "weak-secret",
            "空密钥",
            "空字符串",
        ],
        &["cors", "跨域"],
        &["idor", "越权", "bola", "unauthorized", "未授权"],
        &["xss", "跨站脚本"],
        &["sqli", "sql", "注入"],
        &["ssrf", "服务端请求伪造"],
        &["sourcemap", ".js.map", "源码映射"],
        &["swagger", "openapi", "actuator", "graphql"],
        &[
            "postgres",
            "postgresql",
            "prisma",
            "typeorm",
            "stack trace",
            "堆栈",
        ],
        &["confluence", "192.168.", "internal", "内网"],
    ];
    CONCEPTS.iter().any(|group| {
        group.iter().any(|kw| hay_a.contains(kw)) && group.iter().any(|kw| hay_b.contains(kw))
    })
}

fn shares_high_specificity_origin_mechanism(a: &Finding, b: &Finding) -> bool {
    let hay_a = format!("{} {} {}", a.id, a.title, a.summary).to_ascii_lowercase();
    let hay_b = format!("{} {} {}", b.id, b.title, b.summary).to_ascii_lowercase();
    const MECHANISMS: &[&[&str]] = &[
        &[
            "jwt",
            "jws",
            "hs256",
            "rs256",
            "alg:none",
            "empty-secret",
            "empty secret",
            "weak-secret",
            "空密钥",
            "空字符串",
        ],
        &["cors", "access-control-allow-origin", "跨域"],
        &["sourcemap", "source map", ".js.map", "源码映射"],
        &[
            "postgreserror",
            "postgresql",
            "prismaclient",
            "异常过滤器",
            "驱动报错",
            "driver error",
        ],
    ];
    MECHANISMS.iter().any(|group| {
        group.iter().any(|kw| hay_a.contains(kw)) && group.iter().any(|kw| hay_b.contains(kw))
    })
}

fn is_forged_or_bypass_primitive(state: &holmes_kernel::CaseState, prim_id: &str) -> bool {
    let lc = prim_id.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "prim-auth-user_a"
            | "prim-auth-user_b"
            | "prim-auth-user_c"
            | "prim-auth-admin"
            | "prim-auth-owner"
    ) {
        return false;
    }
    if lc.contains("forge")
        || lc.contains("jwt")
        || lc.contains("jws")
        || lc.contains("bypass")
        || lc.contains("empty-secret")
        || lc.contains("weaksecret")
    {
        return true;
    }
    state.primitives.get(prim_id).is_some_and(|p| {
        let s = format!("{} {}", p.kind, p.summary).to_ascii_lowercase();
        s.contains("forge")
            || s.contains("empty-secret")
            || s.contains("empty secret")
            || s.contains("unsigned")
            || s.contains("伪造")
            || s.contains("空密钥")
    })
}

fn finding_uses_forged_credential_or_jws(state: &holmes_kernel::CaseState, cand: &Finding) -> bool {
    let spec_uses_forged = match &cand.verification {
        VerificationSpec::HttpReplay {
            url, headers, body, ..
        } => {
            url.contains("eyJ")
                || headers
                    .values()
                    .any(|v| v.contains("eyJ") || v.to_ascii_lowercase().contains("forge"))
                || body.as_deref().is_some_and(|b| b.contains("eyJ"))
        }
        VerificationSpec::HttpSequence { steps } => steps.iter().any(|s| {
            s.auth_profile
                .as_deref()
                .is_some_and(|r| r.to_ascii_lowercase().contains("forge"))
                || s.url.contains("eyJ")
                || s.headers
                    .values()
                    .any(|v| v.contains("eyJ") || v.to_ascii_lowercase().contains("forge"))
                || s.body.as_deref().is_some_and(|b| b.contains("eyJ"))
        }),
        _ => false,
    };
    if spec_uses_forged {
        return true;
    }
    cand.artifact_hashes.iter().any(|h| {
        state.resolve_observation_by_artifact(h).is_some_and(|obs| {
            obs.role.to_ascii_lowercase().contains("forge") || obs.path.contains("eyJ")
        })
    })
}

/// Layer 3 (#108): Cross-granularity & forged-primitive-lineage absorption onto an existing
/// same-origin primary when a downstream Worker proposes a default `EndpointLogic` (`root_cause_key == None`)
/// finding that merely demonstrates another blast-radius symptom of the same single-fix root cause.
///
/// Enforces 4 strict recall-safety invariants:
/// 1. Same Web Origin / same-app-family host alias (plus namespace prefix match for `NamespacePolicy`).
/// 2. Exact `FindingClass` equality (`Injection`, `Ssrf`, `BrokenAccessControl` are NEVER absorbed into `AuthenticationBypass`).
/// 3. High-specificity origin mechanism match OR direct forged-credential / auth-bypass `Primitive` lineage.
/// 4. Escape hatch: bypassed whenever the caller provides a distinct `root_cause_key` or `distinct_root_cause_rationale`.
fn matches_origin_wide_mechanism_consolidation(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
    active_intent_id: Option<&str>,
    distinct_root_cause_rationale: Option<&str>,
) -> bool {
    if distinct_root_cause_rationale.is_some_and(|r| !r.trim().is_empty()) {
        return false;
    }
    if primary.id == cand.id
        || primary.status == FindingStatus::Rejected
        || primary.appends_to.is_some()
        || primary.instances.len() >= holmes_kernel::MAX_FINDING_INSTANCES
    {
        return false;
    }
    if cand.granularity != holmes_kernel::FindingGranularity::EndpointLogic
        || cand.root_cause_key.is_some()
    {
        return false;
    }
    // Guard 2: Hard red line — never absorb across distinct vulnerability classes!
    if primary.class != cand.class {
        return false;
    }
    // Guard 1: Same Web Origin / same-app-family host alias.
    let (Some(orig_p), Some(orig_c)) = (
        holmes_kernel::extract_single_finding_origin(primary),
        holmes_kernel::extract_single_finding_origin(cand),
    ) else {
        return false;
    };
    if !holmes_kernel::hosts_belong_to_same_app_family(Some(state), &orig_p, &orig_c) {
        return false;
    }
    if primary.granularity == holmes_kernel::FindingGranularity::NamespacePolicy
        && let Some(ref rck) = primary.root_cause_key
        && let Some(hash_idx) = rck.find('#')
        && let Some(ns_after_scheme) = rck[..hash_idx].strip_prefix("ns://")
        && let Some(slash_idx) = ns_after_scheme.find('/')
    {
        let ns_path = &ns_after_scheme[slash_idx..];
        if ns_path.len() > 1
            && let Some((_, cand_path)) = extract_specific_finding_endpoint(cand)
            && cand_path != ns_path
            && !cand_path.starts_with(&format!("{}/", ns_path.trim_end_matches('/')))
        {
            return false;
        }
    }

    let primary_is_broad = primary.granularity != holmes_kernel::FindingGranularity::EndpointLogic;
    // Guard 3(a): High-specificity origin-wide mechanism match against a broad-granularity primary.
    if primary_is_broad && shares_high_specificity_origin_mechanism(primary, cand) {
        return true;
    }

    // Guard 3(b): Forged-credential / auth-bypass primitive lineage (`AuthenticationBypass` only).
    if primary.class == FindingClass::AuthenticationBypass {
        let mut prim_forged_ids: BTreeSet<&str> = primary
            .primitive_ids
            .iter()
            .map(String::as_str)
            .filter(|pid| is_forged_or_bypass_primitive(state, pid))
            .collect();
        if primary_is_broad && prim_forged_ids.is_empty() {
            for (pid, p) in &state.primitives {
                if !p.invalidated
                    && is_forged_or_bypass_primitive(state, pid)
                    && holmes_kernel::normalize_web_origin_url(&p.target)
                        .is_some_and(|po| po.eq_ignore_ascii_case(&orig_p))
                    && p.artifact_hashes
                        .iter()
                        .any(|h| primary.artifact_hashes.contains(h))
                {
                    prim_forged_ids.insert(pid.as_str());
                }
            }
        }
        if !prim_forged_ids.is_empty() {
            let cand_cites_forged_prim = cand
                .primitive_ids
                .iter()
                .any(|pid| prim_forged_ids.contains(pid.as_str()));
            if cand_cites_forged_prim {
                return true;
            }
            let intent_cites_forged_prim = active_intent_id
                .and_then(|iid| state.intents.get(iid))
                .is_some_and(|it| {
                    it.source_primitive_ids
                        .iter()
                        .any(|pid| prim_forged_ids.contains(pid.as_str()))
                });
            if intent_cites_forged_prim
                && (finding_uses_forged_credential_or_jws(state, cand)
                    || shares_high_specificity_origin_mechanism(primary, cand))
            {
                return true;
            }
        }
    }
    false
}

fn find_matching_origin_wide_mechanism_primary<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
    active_intent_id: Option<&str>,
    distinct_root_cause_rationale: Option<&str>,
) -> Option<&'a Finding> {
    let mut matches: Vec<&'a Finding> = state
        .findings
        .values()
        .filter(|ex| {
            matches_origin_wide_mechanism_consolidation(
                state,
                ex,
                cand,
                active_intent_id,
                distinct_root_cause_rationale,
            )
        })
        .collect();
    matches.sort_by(|a, b| {
        let broad_a = u8::from(a.granularity != holmes_kernel::FindingGranularity::EndpointLogic);
        let broad_b = u8::from(b.granularity != holmes_kernel::FindingGranularity::EndpointLogic);
        broad_b
            .cmp(&broad_a)
            .then_with(|| finding_primary_rank(b).cmp(&finding_primary_rank(a)))
            .then_with(|| a.id.cmp(&b.id))
    });
    matches.into_iter().next()
}

fn shares_vuln_concept(a: &Finding, b: &Finding) -> bool {
    if a.class == b.class {
        return true;
    }
    shares_concept_keyword_group(a, b)
}

fn find_equivalent_existing_finding<'a>(
    state: &'a holmes_kernel::CaseState,
    cand: &Finding,
) -> Option<&'a Finding> {
    if let Some(exact) = state.findings.get(&cand.id) {
        return Some(exact);
    }
    let cand_ep = extract_specific_finding_endpoint(cand);
    state.findings.values().find(|ex| {
        if ex.status == FindingStatus::Rejected {
            return false;
        }
        if let Some(ref ep) = cand_ep
            && extract_specific_finding_endpoint(ex).as_ref() == Some(ep)
            && shares_vuln_concept(ex, cand)
        {
            return true;
        }
        false
    })
}

fn sanitize_slug_id(raw: &str, fallback_prefix: &str) -> String {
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

/// Deterministically expand single-level brace-grouped route sets in `propose_finding.target`
/// (e.g. `https://host/app.php/{oauth,api,test}/` -> primary `https://host/app.php/oauth/`,
/// full route list, and optional common namespace prefix `/app.php`) (`#100` Item 7.4).
fn expand_brace_url_target(raw_target: &str) -> Option<(String, Vec<String>, Option<String>)> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.contains(char::is_whitespace) || trimmed.contains("{{") {
        return None;
    }
    let open = trimmed.find('{')?;
    let rel_close = trimmed[open + 1..].find('}')?;
    let close = open + 1 + rel_close;
    let inner = &trimmed[open + 1..close];
    if !inner.contains(',') {
        return None;
    }
    let prefix = &trimmed[..open];
    let suffix = &trimmed[close + 1..];
    if prefix.contains(',') || suffix.contains(',') {
        return None;
    }
    let items: Vec<&str> = inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(32)
        .collect();
    if items.is_empty() {
        return None;
    }
    let expanded: Vec<String> = items
        .into_iter()
        .map(|seg| format!("{prefix}{seg}{suffix}"))
        .collect();
    let primary = expanded.first()?.clone();
    if primary.contains(',') || primary.contains(char::is_whitespace) {
        return None;
    }
    let ns_prefix = url::Url::parse(prefix)
        .ok()
        .map(|u| u.path().trim_end_matches('/').to_string())
        .filter(|p| p.starts_with('/') && p.len() > 1);
    Some((primary, expanded, ns_prefix))
}

/// Resolve `artifact:<hash>`, `artifacts/<hash>`, or unique >=8-char hex prefixes
/// (commonly written in `RECON_STATE.md`) against actually registered Case artifacts,
/// while leaving unknown/ambiguous strings untouched so kernel anti-hallucination checks
/// remain strictly fail-closed.
fn resolve_artifact_hashes(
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

fn scoped_worker_browser_slot(worker_id: &str, raw_slot: &str) -> String {
    let wid = worker_id.trim().to_ascii_lowercase();
    let s = raw_slot.trim().to_ascii_lowercase();
    if s.is_empty() || s == "a" || s == "default" || s == wid || s.starts_with("worker-") {
        if s == format!("{wid}-b") {
            return s;
        }
        return wid;
    }
    if s == "b" || s == "2" || s == "user_b" || s.ends_with("-b") || s.ends_with("_b") {
        return format!("{wid}-b");
    }
    wid
}

fn extract_pure_python_heredoc(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    let lines: Vec<&str> = trimmed.lines().collect();
    if lines.len() < 3 {
        return None;
    }
    let first = lines[0].trim();
    let (_, after_heredoc) = first.rsplit_once("<<")?;
    if !first.contains("python") || first.contains('|') {
        return None;
    }
    let delim = after_heredoc
        .trim()
        .trim_start_matches('-')
        .trim()
        .trim_matches('\'')
        .trim_matches('"');
    if delim.is_empty() || !delim.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let last = lines.last()?.trim();
    if last != delim {
        return None;
    }
    Some(lines[1..lines.len() - 1].join("\n") + "\n")
}

fn normalize_verification_spec_json(
    broker: &RuntimeBroker,
    cur_state: &CaseState,
    mut v: Value,
    target_raw: &str,
) -> std::result::Result<VerificationSpec, String> {
    let Some(obj) = v.as_object_mut() else {
        return serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"));
    };
    if obj.is_empty() {
        return Err(
            "verification spec cannot be an empty `{}` object; supply `kind` plus concrete replay/assertion fields (`url` + `expect_body_contains`, `command` + `expect_stdout_contains`, etc.)"
                .into(),
        );
    }
    let has_object_steps = obj
        .get("steps")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.first().is_some_and(Value::is_object));
    let has_repo_target = cur_state
        .targets
        .values()
        .any(|t| matches!(t, TargetSpec::RepoPath { .. }));
    let has_explicit_repo_id = obj
        .get("repo_target_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let inferred_kind = match obj.get("kind").and_then(Value::as_str).map(str::trim) {
        Some(k) if !k.is_empty() => k.to_string(),
        _ if has_object_steps => "http_sequence".to_string(),
        _ if obj.contains_key("command") => "command_poc".to_string(),
        _ if obj.contains_key("start_url")
            || obj.contains_key("expect_dom_or_cookie")
            || obj.contains_key("expect_dom_contains") =>
        {
            "browser_check".to_string()
        }
        _ if has_explicit_repo_id || (obj.contains_key("file_path") && has_repo_target) => {
            "static_code_proof".to_string()
        }
        _ if obj.contains_key("runner_command") => "crash_trace".to_string(),
        _ => "http_replay".to_string(),
    };
    obj.insert("kind".into(), json!(inferred_kind));

    match inferred_kind.as_str() {
        "http_replay" => {
            if let Some(m) = obj
                .get("method")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
            {
                obj.insert("method".into(), json!(m));
            } else {
                obj.insert("method".into(), json!("GET"));
            }
            let has_nonempty_url = obj
                .get("url")
                .and_then(Value::as_str)
                .is_some_and(|u| !u.trim().is_empty());
            if !has_nonempty_url {
                let resolved_origin = holmes_kernel::normalize_web_origin_url(target_raw)
                    .or_else(|| {
                        cur_state
                            .targets
                            .get(target_raw)
                            .and_then(holmes_kernel::canonical_origin_dedup_key)
                    })
                    .or_else(|| {
                        holmes_kernel::extract_target_web_origins(target_raw)
                            .into_iter()
                            .next()
                    })
                    .unwrap_or_else(|| {
                        if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                            target_raw.trim_end_matches('/').to_string()
                        } else {
                            format!("https://{}", target_raw.trim_start_matches("*."))
                        }
                    });
                let fallback_url = if let Some(fp_val) = obj.remove("file_path")
                    && let Some(fp) = fp_val.as_str()
                    && !fp.trim().is_empty()
                {
                    let fp_trimmed = fp.trim();
                    if fp_trimmed.starts_with("http://") || fp_trimmed.starts_with("https://") {
                        fp_trimmed.to_string()
                    } else {
                        let clean_path = fp_trimmed.trim_start_matches('/');
                        if clean_path.is_empty() {
                            resolved_origin
                        } else {
                            format!("{resolved_origin}/{clean_path}")
                        }
                    }
                } else if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                    target_raw.to_string()
                } else {
                    resolved_origin
                };
                obj.insert("url".into(), json!(fallback_url));
            } else {
                obj.remove("file_path");
            }
            if !obj.contains_key("expect_body_contains")
                && !obj.contains_key("expected_body_contains")
                && !obj.contains_key("body_contains")
                && let Some(alias) = obj.remove("must_contain").or_else(|| obj.remove("pattern"))
                && let Some(s) = alias.as_str()
                && !s.trim().is_empty()
            {
                obj.insert("expect_body_contains".into(), json!(s));
            }
            if let Some(prof) = obj
                .remove("auth_profile")
                .and_then(|x| x.as_str().map(ToOwned::to_owned))
                && !prof.trim().is_empty()
            {
                let mut hdrs: BTreeMap<String, String> = obj
                    .get("headers")
                    .cloned()
                    .and_then(|h| serde_json::from_value(h).ok())
                    .unwrap_or_default();
                let u_str = obj
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or(target_raw)
                    .to_string();
                apply_auth_profile_for_url(broker, &prof, &u_str, &mut hdrs)?;
                obj.insert(
                    "headers".into(),
                    serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                );
            }
        }
        "http_sequence" => {
            if let Some(arr) = obj.get_mut("steps").and_then(Value::as_array_mut) {
                for step_val in arr {
                    let Some(sobj) = step_val.as_object_mut() else {
                        continue;
                    };
                    let method_up = sobj
                        .get("method")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_ascii_uppercase())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "GET".to_string());
                    sobj.insert("method".into(), json!(method_up));
                    if let Some(prof) = sobj
                        .get("auth_profile")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                        .map(ToOwned::to_owned)
                    {
                        let mut hdrs: BTreeMap<String, String> = sobj
                            .get("headers")
                            .cloned()
                            .and_then(|h| serde_json::from_value(h).ok())
                            .unwrap_or_default();
                        let step_u = sobj
                            .get("url")
                            .and_then(Value::as_str)
                            .map(holmes_kernel::sanitize_sequence_template_url)
                            .unwrap_or_else(|| target_raw.to_string());
                        apply_auth_profile_for_url(broker, &prof, &step_u, &mut hdrs)?;
                        sobj.insert(
                            "headers".into(),
                            serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                        );
                    }
                }
            }
        }
        "browser_check" => {
            if !obj.contains_key("start_url") {
                let u = obj
                    .remove("url")
                    .and_then(|x| x.as_str().map(ToOwned::to_owned))
                    .unwrap_or_else(|| {
                        if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                            target_raw.to_string()
                        } else {
                            format!("https://{}", target_raw.trim_start_matches("*."))
                        }
                    });
                obj.insert("start_url".into(), json!(u));
            }
            if !obj.contains_key("steps")
                || obj
                    .get("steps")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
            {
                obj.insert("steps".into(), json!(["navigate_and_dump_dom"]));
            }
            if let Some(prof) = obj
                .get("auth_profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                .map(ToOwned::to_owned)
            {
                let mut hdrs: BTreeMap<String, String> = obj
                    .get("headers")
                    .cloned()
                    .and_then(|h| serde_json::from_value(h).ok())
                    .unwrap_or_default();
                let start_u = obj
                    .get("start_url")
                    .and_then(Value::as_str)
                    .unwrap_or(target_raw)
                    .to_string();
                apply_auth_profile_for_url(broker, &prof, &start_u, &mut hdrs)?;
                obj.insert(
                    "headers".into(),
                    serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                );
            }
            if !obj.contains_key("expect_dom_or_cookie")
                && let Some(alias_val) = obj.remove("expect_dom_contains")
            {
                obj.insert("expect_dom_or_cookie".into(), alias_val);
            }
            let has_dom_exp = obj
                .get("expect_dom_or_cookie")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_cookie_exp = obj
                .get("expect_cookie_contains")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_dialog_exp = obj
                .get("expect_dialog_contains")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !has_dom_exp && !has_cookie_exp && !has_dialog_exp {
                // A generic marker such as `<html` holds on any page: not evidence.
                return Err(
                    "browser_check needs `expect_dom_or_cookie` (or `expect_cookie_contains` / `expect_dialog_contains`): the exact DOM text, cookie, or JS dialog the vulnerable page must exhibit."
                        .into(),
                );
            }
        }
        "command_poc" => {
            if !obj.contains_key("args") {
                obj.insert("args".into(), json!([]));
            }
        }
        _ => {}
    }
    serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"))
}

/// Verify that `HttpReplay` / `BrowserCheck` URLs belong to Case Scope and match the host/origin
/// claimed in `finding.target` so unrelated page captures cannot verify another target (#59).
fn validate_verification_target_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    spec: &VerificationSpec,
) -> std::result::Result<(), String> {
    let urls_to_check: Vec<String> = match spec {
        VerificationSpec::HttpReplay { url, .. } => vec![url.clone()],
        VerificationSpec::HttpSequence { steps } => steps
            .iter()
            .map(|s| holmes_kernel::sanitize_sequence_template_url(&s.url))
            .collect(),
        VerificationSpec::BrowserCheck { start_url, .. } => vec![start_url.clone()],
        _ => Vec::new(),
    };
    if urls_to_check.is_empty() {
        return Ok(());
    }
    for raw_u in &urls_to_check {
        validate_single_verification_url_binding(state, target_raw, raw_u)?;
    }
    Ok(())
}

fn validate_single_verification_url_binding(
    state: &holmes_kernel::CaseState,
    target_raw: &str,
    raw_u: &str,
) -> std::result::Result<(), String> {
    let parsed_spec = url::Url::parse(raw_u.trim())
        .map_err(|e| format!("verification URL '{raw_u}' is invalid: {e}"))?;
    let spec_host = parsed_spec
        .host_str()
        .ok_or_else(|| format!("verification URL '{raw_u}' has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let spec_port = parsed_spec.port_or_known_default();
    let has_cidr_scope = state
        .targets
        .values()
        .any(|t| matches!(t, holmes_kernel::TargetSpec::Cidr { .. }));
    let host_is_ip = spec_host.parse::<std::net::IpAddr>().is_ok();
    if !state.targets.is_empty()
        && !state.is_network_in_scope(&spec_host, spec_port)
        && (!has_cidr_scope || host_is_ip)
    {
        return Err(format!(
            "verification URL '{raw_u}' is outside authorized Case Scope"
        ));
    }
    let ft = target_raw.trim();
    if ft.is_empty()
        || ft == "*"
        || ft.starts_with("org:")
        || ft.starts_with("cidr:")
        || ft.starts_with("lab:")
        || ft.starts_with("repo:")
        || ft.starts_with("binary:")
    {
        return Ok(());
    }
    if ft.contains(char::is_whitespace) || ft.contains(',') {
        return Err(format!(
            "finding target '{ft}' must be a single canonical origin, hostname, or target key without spaces or commas"
        ));
    }
    if ft.starts_with("*.") {
        if !holmes_kernel::model::host_matches_domain_rule(&spec_host, ft) {
            return Err(format!(
                "verification URL host '{spec_host}' does not match finding target '{ft}'"
            ));
        }
        return Ok(());
    }
    if ft.starts_with("http://") || ft.starts_with("https://") {
        if let Ok(parsed_ft) = url::Url::parse(ft)
            && let Some(fh) = parsed_ft.host_str()
        {
            let fh_clean = fh
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
            let fp = parsed_ft.port_or_known_default();
            if fh_clean != spec_host || fp != spec_port {
                return Err(format!(
                    "verification URL '{raw_u}' origin ({spec_host}:{spec_port:?}) does not match finding target '{ft}' ({fh_clean}:{fp:?})"
                ));
            }
        }
        return Ok(());
    }
    if (!ft.contains(':') || !ft.starts_with("repo:") && !ft.starts_with("binary:"))
        && let Ok(parsed_ft) = url::Url::parse(&format!("http://{ft}"))
        && let Some(fh) = parsed_ft.host_str()
    {
        let fh_clean = fh
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if fh_clean != spec_host
            && !holmes_kernel::model::host_matches_domain_rule(&spec_host, &format!("*.{fh_clean}"))
        {
            return Err(format!(
                "verification URL host '{spec_host}' does not match finding target '{ft}'"
            ));
        }
    }
    Ok(())
}

fn http_batch_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "http_batch".into(),
        description: format!(
            "Send up to {MAX_HTTP_BATCH_ITEMS} gated HTTP requests concurrently via `RuntimeBroker` for route sweeps, parameter permutations, and role matrices; deduplicates identical requests, stops early on WAF/rate-limit signals, and folds every exchange into the endpoint ledger."
        ),
        parameters: json!({
            "type": "object",
            "properties": {
                "requests": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_HTTP_BATCH_ITEMS,
                    "description": "Requests in priority order.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "method": { "type": "string", "description": "HTTP method (default 'GET')" },
                            "url": { "type": "string" },
                            "auth_profile": { "type": "string", "description": "Per-request credential-vault role (overrides batch `auth_profile`)" },
                            "headers": { "type": "object" },
                            "body": { "type": "string", "description": "Request body string (serialized JSON)" },
                            "label": { "type": "string", "description": "Short label echoed in result row" },
                            "follow_redirects": { "type": "boolean" },
                            "timeout_secs": { "type": "integer" },
                            "force": { "type": "boolean", "description": "Bypass byte-exact 401/403/404/405 repeat cache for this item (default false)" }
                        },
                        "required": ["url"]
                    }
                },
                "auth_profile": { "type": "string", "description": "Default credential-vault role" },
                "concurrency": { "type": "integer", "minimum": 1, "maximum": 8, "description": "Max in-flight requests (default 6)" },
                "stop_on_block": { "type": "boolean", "description": "Stop on WAF / rate-limit response (default true)" },
                "force": { "type": "boolean", "description": "Bypass byte-exact 401/403/404/405 repeat cache for all items in this batch (default false)" }
            },
            "required": ["requests"]
        }),
    }
}

fn endpoint_coverage_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "read_endpoint_coverage".into(),
        description: "Query the structured endpoint ledger (`origin + path_template`), surfacing unprobed routes, discovered HTTP verbs (`DELETE`/`PATCH`/`POST`) not yet tested, single-role endpoints needing cross-role differential checks, and script self-reports.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "origin": { "type": "string", "description": "Restrict to one in-scope target (origin, host, or host:port)" },
                "unprobed": { "type": "boolean", "description": "Only endpoints never requested yet (default true unless unprobed_methods=true)" },
                "unprobed_methods": { "type": "boolean", "description": "Only endpoints with discovered HTTP methods not yet probed (default false)" },
                "single_role": { "type": "boolean", "description": "Only endpoints returning 2xx for a single credential role (default false)" },
                "self_reported": { "type": "boolean", "description": "Only endpoints backed solely by script self-reports (default false)" },
                "risk_gaps": { "type": "boolean", "description": "Include 2D `risk_coverage_summary` of open follow-ups and unexamined priority `risk_area`s (default false)" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
            }
        }),
    }
}

fn dns_lookup_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "dns_lookup".into(),
        description: "Resolve DNS records over DoH with wildcard canary filtering, dangling CNAME takeover hints, and secret-leak protection.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "names": {
                    "oneOf": [
                        { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 32 },
                        { "type": "string" }
                    ],
                    "description": "Domain hostname(s) to resolve (up to 32)"
                },
                "record_types": {
                    "type": "array",
                    "items": { "type": "string", "enum": ["A", "AAAA", "CNAME", "TXT", "NS", "MX", "CAA"] },
                    "description": "Optional DNS record types (default: ['A', 'AAAA', 'CNAME', 'TXT'])"
                },
                "wildcard_check": {
                    "type": "boolean",
                    "description": "Filter wildcard DNS IPs via canary probe (default true)"
                }
            },
            "required": ["names"]
        }),
    }
}

fn calibrate_origin_baseline_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "calibrate_origin_baseline".into(),
        description: "Register a uniform fault/error shell baseline (`OriginFaultSignature`) on an in-scope Web Origin so `http_request`/`http_batch` emit `soft_fault_hint`.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "origin": { "type": "string", "description": "Target Web Origin (e.g. 'https://api.example.com')" },
                "status": { "type": "integer", "minimum": 100, "maximum": 599, "description": "HTTP status code of the uniform fault response" },
                "body_len": { "type": "integer", "minimum": 0, "description": "Exact byte length of the uniform response (0 matches any length)" },
                "body_contains": { "type": "string", "description": "Characteristic substring of the uniform error shell" },
                "note": { "type": "string", "description": "Optional diagnostic note" }
            },
            "required": ["origin", "status"]
        }),
    }
}

fn record_risk_coverage_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "record_risk_coverage".into(),
        description: "Record empirical 2D risk-area coverage (`surface_key` x `risk_area`) citing on-wire `artifact_hashes` and optional differential control hashes.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "surface_key": { "type": "string", "description": "Endpoint or surface identifier without '#' (e.g. 'POST https://api.example.com/v1/orders')" },
                "risk_area": {
                    "type": "string",
                    "enum": [
                        "idor_bac", "authn_session", "sqli", "xss", "ssrf", "cmdi",
                        "path_traversal", "mass_assignment", "business_logic", "cors_misconfig", "info_leak"
                    ]
                },
                "outcome": {
                    "type": "string",
                    "enum": ["no_issue_observed", "ruled_out", "not_applicable", "needs_follow_up", "reported"]
                },
                "reason": { "type": "string", "description": "Concise empirical observation or follow-up blocker" },
                "artifact_hashes": { "type": "array", "items": { "type": "string" }, "description": "Supporting artifact hashes (64-hex or >=12-hex prefix)" },
                "finding_id": { "type": "string", "description": "Optional Finding ID when outcome='reported'" },
                "owner_control_artifact_hash": { "type": "string", "description": "Optional owner/positive baseline artifact hash proving business-layer control parity" },
                "readback_artifact_hash": { "type": "string", "description": "Optional post-mutation readback artifact hash confirming state was not altered" },
                "inferred_guard_mechanism": { "type": "string", "description": "Optional concise description of the observed server-side guard mechanism" }
            },
            "required": ["surface_key", "risk_area", "outcome", "reason"]
        }),
    }
}

fn search_traffic_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "search_traffic".into(),
        description: "Search captured Case HTTP/HAR traffic by origin, path_template, method, status, role, length, header/param name, or body substring, returning redacted snippets with `artifact:<hash>`.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "origin": { "type": "string" },
                "path_template": { "type": "string" },
                "method": { "type": "string" },
                "status": { "type": "integer", "minimum": 100, "maximum": 599 },
                "role": { "type": "string" },
                "min_resp_len": { "type": "integer", "minimum": 0 },
                "max_resp_len": { "type": "integer", "minimum": 0 },
                "header_name": { "type": "string" },
                "param_name": { "type": "string" },
                "body_contains": { "type": "string" },
                "on_wire": { "type": "boolean" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "description": "Max hits (default 20, max 50)" },
                "offset": { "type": "integer", "minimum": 0 }
            }
        }),
    }
}

/// Compact, token-cheap rendering of one coverage node for an LLM tool result.
fn compact_coverage_node(node: &EndpointCoverageNode) -> Value {
    let methods: Vec<Value> = node
        .methods
        .iter()
        .map(|(method, coverage)| {
            let vectors: Vec<Value> = coverage
                .vectors
                .iter()
                .map(|(vector, vc)| {
                    let roles: serde_json::Map<String, Value> = vc
                        .roles
                        .iter()
                        .map(|(role, outcome)| {
                            (
                                role.clone(),
                                match outcome.status {
                                    Some(status) if outcome.on_wire => json!(status),
                                    Some(status) => json!(format!("{status}?")),
                                    None => json!(format!("{:?}", outcome.signal)),
                                },
                            )
                        })
                        .collect();
                    json!({ "vector": vector, "roles": roles })
                })
                .collect();
            json!({ "method": method, "requests": coverage.request_count, "vectors": vectors })
        })
        .collect();
    let unprobed_methods = node.unprobed_methods();
    let origins = if node.origins.is_empty() {
        vec![node.origin.clone()]
    } else {
        node.origins.clone()
    };
    json!({
        "endpoint": node.path_template,
        "origin": node.origin,
        "origins": origins,
        "probed": node.probed(),
        "unprobed_methods": unprobed_methods,
        "self_reported_only": node.self_reported_only(),
        "denied_attempts": node.denied_attempts,
        "methods": methods,
    })
}

fn is_weak_structural_bac_needle(raw: &str) -> bool {
    holmes_kernel::is_weak_structural_bac_needle(raw)
}

fn validate_http_replay_truth_gate_precheck(
    class: FindingClass,
    spec: &VerificationSpec,
) -> std::result::Result<(), String> {
    if let VerificationSpec::HttpSequence { steps } = spec {
        if matches!(
            class,
            FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
        ) {
            for (idx, step) in steps.iter().enumerate() {
                if let Some(needle) = step.expect_body_contains.as_deref()
                    && is_weak_structural_bac_needle(needle)
                {
                    return Err(format!(
                        "Rejected by Truth Gate #2: `{class:?}` http_sequence step {idx} `expect_body_contains` ('{needle}') is a generic JSON key or structural token. Supply a victim-specific literal, `{{{{extracted_var}}}}`, or status transition (e.g. 200 -> 204 -> 404)."
                    ));
                }
            }
        }
        return Ok(());
    }
    let VerificationSpec::HttpReplay {
        url,
        expect_status,
        expect_body_contains,
        negative_control_url,
        object_id_location,
        sentinel_object_id,
        ..
    } = spec
    else {
        return Ok(());
    };

    if let Some(loc) = object_id_location
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (_, orig_id) = holmes_kernel::resolve_url_object_id_slot(url, loc)
            .map_err(|e| format!("Rejected by Truth Gate #2: {e}"))?;
        if let Some(sid) = sentinel_object_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !holmes_kernel::sentinel_matches_id_shape(&orig_id, sid)
        {
            return Err(format!(
                "Rejected by Truth Gate #2: `sentinel_object_id` ('{sid}') must differ from original ID ('{orig_id}') and preserve its exact shape (UUID / positive INT4 digits / fixed-length hex / ULID / prefixed ID) so parameter validators do not reject the sentinel before business logic. Omit `sentinel_object_id` to let Verifier synthesize a random shape-matched sentinel automatically."
            ));
        }
    } else if let Some(sid) = sentinel_object_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Err(format!(
            "Rejected by Truth Gate #2: `sentinel_object_id` ('{sid}') requires `object_id_location` (e.g. 'path:2', 'path:-1', or 'query:orgId') so Verifier knows which URL parameter to substitute."
        ));
    }

    if matches!(
        class,
        FindingClass::BrokenAccessControl | FindingClass::PrivilegeEscalation
    ) {
        if let Some(needle) = expect_body_contains.as_deref()
            && is_weak_structural_bac_needle(needle)
        {
            return Err(format!(
                "Rejected by Truth Gate #2: `{class:?}` `expect_body_contains` ('{needle}') is a generic JSON key or structural token. Supply a victim-specific value (e.g. victim's actual email/UUID/secret) or specific business validation error pair (e.g. `\"field\":\"name\"`)."
            ));
        }
        if let Some(status) = expect_status
            && *status >= 400
        {
            let has_neg_url = negative_control_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty());
            let has_needle = expect_body_contains
                .as_deref()
                .is_some_and(|n| !n.trim().is_empty());
            let valid_4xx =
                (400..500).contains(status) && !matches!(*status, 401 | 403 | 404 | 405 | 429);
            if !valid_4xx || !has_neg_url || !has_needle {
                return Err(format!(
                    "Rejected by Truth Gate #2: `{class:?}` with error-status `http_replay` (`expect_status: {status}`) is only permitted for auth-middleware bypass proven by negative-control differential. Verifier asserts ALL 4 conditions: (1) positive status is a business-layer 4xx (`400..500` excluding `401/403/404/405/429`, never 5xx); (2) `negative_control_url` is declared and returns `401` or `403` (`!= pos.status`); (3) non-empty `expect_body_contains` matches positive response (business error signature) and does NOT match negative control; (4) `GET`/`HEAD` URLs with an object ID still pass Gate B sentinel check. Otherwise prove 2xx/3xx unauthorized access or file pure error leakage under `sensitive_data_exposure`."
                ));
            }
        }
    }
    Ok(())
}

/// Stand-in spec for running dedup on a proposal that carries no replayable evidence.
/// It is never stored: the proposal is either folded into an existing finding or refused.
fn dedup_only_probe(target_raw: &str) -> VerificationSpec {
    let url = if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
        target_raw.to_string()
    } else {
        format!("https://{}", target_raw.trim_start_matches("*."))
    };
    VerificationSpec::HttpReplay {
        method: "GET".into(),
        url,
        headers: BTreeMap::new(),
        body: None,
        expect_status: None,
        expect_body_contains: None,
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    }
}

fn list_findings_detail_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "list_findings_detail".into(),
        description: "Return a complete inventory of Case findings (`id`, `status`, `severity_candidate`, `class`, `cwe`, `target`, `title`, `summary`, `impact`, `remediation`, `artifact_hashes`, `verification`, and last `Verifier` outcome/summary).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "include_rejected": { "type": "boolean", "description": "Include already-merged/rejected findings (default false)" }
            }
        }),
    }
}

fn curate_findings_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "curate_findings".into(),
        description: "Batch-curate Case findings (`<= 10` patches): merge duplicates via `merged_into`, archive false-positive Candidates via `archive_reason`, polish `title`/`summary`/`impact`/`remediation`/`granularity`/`root_cause_key`, and repair `verification` specs (re-queuing Verifier when Active).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "patches": {
                    "type": "array",
                    "description": "Finding curation patches (field updates apply prior to `merged_into`)",
                    "items": {
                        "type": "object",
                        "properties": {
                            "finding_id": { "type": "string", "description": "Existing finding ID on the ledger" },
                            "title": { "type": "string" },
                            "class": {
                                "type": "string",
                                "enum": [
                                    "web_api", "broken_access_control", "authentication_bypass", "injection",
                                    "server_side_request_forgery", "cross_site_scripting", "remote_code_execution",
                                    "memory_corruption", "crypto_protocol", "business_logic_flaw",
                                    "code_supply_chain", "cloud_infra_misconfig", "mobile_firmware",
                                    "privilege_escalation", "sensitive_data_exposure", "custom"
                                ]
                            },
                            "severity_candidate": { "type": "string", "enum": ["critical", "high", "medium", "low", "info"] },
                            "cwe": { "type": "string" },
                            "target": { "type": "string" },
                            "summary": { "type": "string" },
                            "impact": { "type": "string" },
                            "remediation": { "type": "string" },
                            "add_artifact_hashes": { "type": "array", "items": { "type": "string" } },
                            "add_primitive_ids": { "type": "array", "items": { "type": "string" } },
                            "verification": {
                                "type": "object",
                                "description": "Repaired VerificationSpec (`http_replay`, `http_sequence`, `command_poc`, or `browser_check`; supports `auth_profile`)."
                            },
                            "granularity": {
                                "type": "string",
                                "enum": ["origin_config", "namespace_policy", "shared_asset", "endpoint_logic"]
                            },
                            "root_cause_key": {
                                "type": "string",
                                "description": "Canonical root-cause key `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>`"
                            },
                            "appends_to": {
                                "type": "string",
                                "description": "Pending link to a `Signed` root-cause finding ID for Operator confirmation"
                            },
                            "merged_into": { "type": "string", "description": "Primary `Candidate`/`Verified` `finding_id` to merge into (converts to `appends_to` if target is `Signed`)" },
                            "archive_reason": { "type": "string", "description": "Reason for duplicate merge or false-positive Candidate archival" }
                        },
                        "required": ["finding_id"]
                    }
                }
            },
            "required": ["patches"]
        }),
    }
}

fn curator_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        list_findings_detail_tool_def(),
        ToolDefinition {
            name: "fs_read".into(),
            description: "Read `artifact:<blake3_hash>`, `RECON_STATE.md`, or workspace notes to verify raw HTTP evidence while curating findings.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["path"]
            }),
        },
        curate_findings_tool_def(),
    ]
}

pub(crate) fn build_findings_detail_json(
    state: &holmes_kernel::CaseState,
    include_rejected: bool,
) -> Value {
    let mut items = Vec::new();
    for f in state.findings.values() {
        if !include_rejected && f.status == FindingStatus::Rejected {
            continue;
        }
        let last_rec = f.verifications.last();
        items.push(json!({
            "id": f.id,
            "status": f.status,
            "severity_candidate": f.severity_candidate,
            "class": f.class,
            "cwe": f.cwe,
            "target": f.target,
            "title": f.title,
            "summary": clip_utf8_bytes(&f.summary, 900),
            "impact": clip_utf8_bytes(&f.impact, 450),
            "remediation": f.remediation.as_deref().map(|r| clip_utf8_bytes(r, 350)),
            "artifact_hashes": f.artifact_hashes,
            "verification": f.verification,
            "verifications_count": f.verifications.len(),
            "last_verification_outcome": last_rec.map(|r| r.outcome),
            "last_verification_summary": last_rec.map(|r| clip_utf8_bytes(&r.summary, 280)),
            "last_verification_repair_hint": last_rec.and_then(|r| r.repair_hint.as_deref()).map(|h| clip_utf8_bytes(h, 320)),
            "granularity": f.granularity,
            "root_cause_key": f.root_cause_key,
            "appends_to": f.appends_to,
            "instances_count": f.instances.len(),
            "instances": f.instances,
            "merged_into": f.signoff.as_ref().and_then(|s| s.merged_into.clone()),
        }));
    }
    json!({
        "active_count": state.findings.values().filter(|f| f.status != FindingStatus::Rejected).count(),
        "total_ledger_count": state.findings.len(),
        "findings": items,
    })
}

/// Compact per-batch payload for `ActorRole::Curator` (`<= 8` detailed findings + lightweight
/// 1-line index of all active findings so cross-batch `merged_into` remains 100% accurate
/// while keeping every single LLM turn under ~8KB instead of >100KB).
pub(crate) fn build_compact_findings_batch_json(
    state: &holmes_kernel::CaseState,
    batch_ids: &[String],
) -> Value {
    let batch_set: BTreeSet<&str> = batch_ids.iter().map(String::as_str).collect();
    let mut all_active_index = Vec::new();
    let mut batch_details = Vec::new();

    for f in state.findings.values() {
        if f.status == FindingStatus::Rejected {
            continue;
        }
        all_active_index.push(json!({
            "id": f.id,
            "status": f.status,
            "sev": f.severity_candidate,
            "granularity": f.granularity,
            "root_cause_key": f.root_cause_key,
            "appends_to": f.appends_to,
            "instances_count": f.instances.len(),
            "target": clip_utf8_bytes(&f.target, 96),
            "title": clip_utf8_bytes(&f.title, 110),
        }));
        if batch_set.contains(f.id.as_str()) {
            let last_rec = f.verifications.last();
            let capped_hashes: Vec<&String> = f.artifact_hashes.iter().take(4).collect();
            batch_details.push(json!({
                "id": f.id,
                "status": f.status,
                "severity_candidate": f.severity_candidate,
                "class": f.class,
                "cwe": f.cwe,
                "granularity": f.granularity,
                "root_cause_key": f.root_cause_key,
                "appends_to": f.appends_to,
                "instances_count": f.instances.len(),
                "target": f.target,
                "title": f.title,
                "summary": clip_utf8_bytes(&f.summary, 600),
                "impact": clip_utf8_bytes(&f.impact, 300),
                "remediation": f.remediation.as_deref().map(|r| clip_utf8_bytes(r, 240)),
                "artifact_hashes": capped_hashes,
                "artifact_total": f.artifact_hashes.len(),
                "verification": f.verification,
                "last_verification_outcome": last_rec.map(|r| r.outcome),
                "last_verification_summary": last_rec.map(|r| clip_utf8_bytes(&r.summary, 220)),
                "last_verification_repair_hint": last_rec.and_then(|r| r.repair_hint.as_deref()).map(|h| clip_utf8_bytes(h, 240)),
            }));
        }
    }

    json!({
        "active_total": all_active_index.len(),
        "all_active_index": all_active_index,
        "current_batch_count": batch_details.len(),
        "current_batch_findings": batch_details,
    })
}

fn finding_primary_rank(f: &Finding) -> (u8, u8, u8, usize, usize) {
    let status_rank = match f.status {
        FindingStatus::Signed => 3,
        FindingStatus::Verified => 2,
        FindingStatus::Candidate => 1,
        FindingStatus::Rejected => 0,
    };
    let ver_rank = match f.verifications.last().map(|r| r.outcome) {
        Some(holmes_kernel::VerificationOutcome::Verified) => 3,
        Some(holmes_kernel::VerificationOutcome::NeedsRepair) => 2,
        Some(holmes_kernel::VerificationOutcome::Falsified) => 0,
        _ => 1,
    };
    let sev_rank = match f.severity_candidate {
        SeverityCandidate::Critical => 5,
        SeverityCandidate::High => 4,
        SeverityCandidate::Medium => 3,
        SeverityCandidate::Low => 2,
        SeverityCandidate::Info => 1,
    };
    (
        status_rank,
        ver_rank,
        sev_rank,
        f.artifact_hashes.len(),
        f.summary.len(),
    )
}

fn is_deterministic_duplicate_finding_in_state(
    state: &holmes_kernel::CaseState,
    primary: &Finding,
    cand: &Finding,
) -> bool {
    if holmes_kernel::matches_same_root_cause_in_state(Some(state), primary, cand) {
        return true;
    }
    if matches_surface_consolidation(state, primary, cand) {
        return true;
    }
    if matches_origin_wide_mechanism_consolidation(state, primary, cand, None, None) {
        return true;
    }
    let Some(ep_a) = extract_specific_finding_endpoint(primary) else {
        return false;
    };
    let Some(ep_b) = extract_specific_finding_endpoint(cand) else {
        return false;
    };
    if ep_a != ep_b {
        return false;
    }
    if shares_concept_keyword_group(primary, cand) {
        return true;
    }
    primary.class == cand.class
        && !matches!(
            primary.class,
            FindingClass::WebApi
                | FindingClass::Custom
                | FindingClass::BusinessLogicFlaw
                | FindingClass::SensitiveDataExposure
        )
}

/// Phase-1 deterministic pre-deduplication (`< 20ms`, 0 LLM tokens): consolidates obvious
/// same-root-cause / same-endpoint duplicate findings onto `Candidate` or `Verified` primaries
/// via snapshot-aware CAS, while preserving `Signed` immutability (`appends_to` instead of merge).
pub(crate) fn auto_merge_duplicate_findings_in_ledger(broker: &RuntimeBroker) -> usize {
    let Ok(state0) = broker.store().read_arc() else {
        return 0;
    };
    let mut active: Vec<Finding> = state0
        .findings
        .values()
        .filter(|f| f.status != FindingStatus::Rejected)
        .cloned()
        .collect();
    if active.len() < 2 {
        return 0;
    }
    active.sort_by(|a, b| {
        finding_primary_rank(b)
            .cmp(&finding_primary_rank(a))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut primaries: Vec<Finding> = Vec::with_capacity(active.len());
    let mut merged = 0usize;

    for cand in active {
        if cand.status == FindingStatus::Signed || cand.appends_to.is_some() {
            primaries.push(cand);
            continue;
        }
        if let Some(prim) = primaries
            .iter()
            .find(|p| is_deterministic_duplicate_finding_in_state(&state0, p, &cand))
        {
            if matches!(cand.status, FindingStatus::Verified | FindingStatus::Signed)
                && prim.status == FindingStatus::Candidate
            {
                primaries.push(cand);
                continue;
            }
            let expected_rev = broker
                .store()
                .read_arc()
                .map(|s| s.revision)
                .unwrap_or(state0.revision);
            if prim.status == FindingStatus::Signed {
                // Never mutate an Operator-Signed primary: link via `appends_to` for Operator review.
                let patch = FindingCurationPatch {
                    finding_id: cand.id.clone(),
                    appends_to: Some(prim.id.clone()),
                    ..FindingCurationPatch::default()
                };
                if let Ok(new_st) = broker.store().curate_finding_cas(
                    expected_rev,
                    ActorRole::Curator,
                    "curator-1",
                    patch,
                ) {
                    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: new_st.case_id.clone(),
                        revision: new_st.revision,
                    });
                }
                primaries.push(cand);
                continue;
            }
            let patch = FindingCurationPatch {
                finding_id: cand.id.clone(),
                merged_into: Some(prim.id.clone()),
                archive_reason: Some(format!(
                    "Curator 规则预去重：同源/同根因重复项已自动归并至主漏洞 `{}`（子实例与证据已无损保留）",
                    prim.id
                )),
                ..FindingCurationPatch::default()
            };
            if let Ok(new_st) = broker.store().curate_finding_cas(
                expected_rev,
                ActorRole::Curator,
                "curator-1",
                patch,
            ) {
                let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: new_st.case_id.clone(),
                    revision: new_st.revision,
                });
                merged += 1;
                continue;
            }
        }
        primaries.push(cand);
    }
    merged
}

impl ToolExecutor {
    fn execute_curate_findings(
        &self,
        ctx: &ToolContext,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        let store = self.broker.store();
        let raw_items: Vec<Value> = if let Some(arr) = args.get("patches").and_then(Value::as_array)
        {
            arr.clone()
        } else if args.get("finding_id").is_some() {
            vec![args.clone()]
        } else {
            return Err("missing `patches` array in `curate_findings`".into());
        };
        if raw_items.is_empty() {
            return Err("`patches` array cannot be empty".into());
        }

        // Apply content/spec updates BEFORE `merged_into` merges so updating a primary finding
        // and merging duplicates into it in the same batch always succeeds cleanly!
        let (merges, updates): (Vec<Value>, Vec<Value>) = raw_items.into_iter().partition(|item| {
            item.get("merged_into")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        });

        let mut updated_ids = Vec::new();
        let mut merged_pairs = Vec::new();
        let mut pending_appends = Vec::new();
        let mut archived_ids = Vec::new();
        let mut reverify_ids = BTreeSet::new();
        let mut errors = Vec::new();

        for item in updates.into_iter().chain(merges.into_iter()) {
            let Ok(fid) = req_str(&item, "finding_id") else {
                errors.push("entry missing `finding_id`".to_string());
                continue;
            };
            let cur_state = match store.read_arc() {
                Ok(s) => s,
                Err(e) => return Err(e.to_string()),
            };
            let Some(existing) = cur_state.findings.get(&fid).cloned() else {
                errors.push(format!("unknown finding_id '{fid}'"));
                continue;
            };
            let target_for_ver =
                opt_str(&item, "target").unwrap_or_else(|| existing.target.clone());
            let parsed_ver = match item.get("verification").cloned() {
                Some(v) if !v.is_null() => {
                    match normalize_verification_spec_json(
                        &self.broker,
                        &cur_state,
                        v,
                        &target_for_ver,
                    ) {
                        Ok(spec) => Some(spec),
                        Err(e) => {
                            errors.push(format!("{fid}: {e}"));
                            continue;
                        }
                    }
                }
                _ => None,
            };
            let parsed_class = item
                .get("class")
                .cloned()
                .and_then(|v| serde_json::from_value::<FindingClass>(v).ok());
            if let Some(ref spec) = parsed_ver
                && let Err(e) = validate_http_replay_truth_gate_precheck(
                    parsed_class.unwrap_or(existing.class),
                    spec,
                )
            {
                errors.push(format!("{fid}: {e}"));
                continue;
            }
            let parsed_sev = item
                .get("severity_candidate")
                .cloned()
                .and_then(|v| serde_json::from_value::<SeverityCandidate>(v).ok());
            let parsed_granularity = item
                .get("granularity")
                .cloned()
                .and_then(|v| serde_json::from_value::<holmes_kernel::FindingGranularity>(v).ok());
            let raw_add_hashes = opt_str_set(&item, "add_artifact_hashes");
            let add_hashes: BTreeSet<String> = resolve_artifact_hashes(&cur_state, raw_add_hashes)
                .into_iter()
                .filter(|h| cur_state.artifacts.contains_key(h))
                .collect();

            let mut merged_into = opt_str(&item, "merged_into").map(|s| s.trim().to_string());
            let mut appends_to = opt_str(&item, "appends_to").map(|s| s.trim().to_string());
            if existing.status == FindingStatus::Rejected
                && merged_into.is_some()
                && existing
                    .signoff
                    .as_ref()
                    .and_then(|s| s.merged_into.as_deref())
                    == merged_into.as_deref()
            {
                continue;
            }
            let mut archive_reason =
                opt_str(&item, "archive_reason").map(|r| clip_utf8_bytes(&r, 480));

            // Enforce `Signed` immutability: if an agent (`ctx.actor != Operator`) tries to merge
            // a finding into an Operator-Signed primary, convert `merged_into` into `appends_to`
            // without touching the Signed finding!
            let mut converted_to_append: Option<String> = None;
            if ctx.actor != ActorRole::Operator
                && let Some(ref into_id) = merged_into.clone()
                && cur_state
                    .findings
                    .get(into_id)
                    .is_some_and(|p| p.status == FindingStatus::Signed)
            {
                converted_to_append = Some(into_id.clone());
                appends_to = Some(into_id.clone());
                merged_into = None;
                archive_reason = None;
            }

            let mut effective_granularity = parsed_granularity;
            let parsed_root_cause_key = match opt_str(&item, "root_cause_key") {
                Some(raw_k) => {
                    let trimmed_k = raw_k.trim();
                    if effective_granularity.is_none() {
                        effective_granularity = if trimmed_k.starts_with("origin://") {
                            Some(holmes_kernel::FindingGranularity::OriginConfig)
                        } else if trimmed_k.starts_with("ns://") {
                            Some(holmes_kernel::FindingGranularity::NamespacePolicy)
                        } else if trimmed_k.starts_with("asset://") {
                            Some(holmes_kernel::FindingGranularity::SharedAsset)
                        } else {
                            None
                        };
                    }
                    let eff_gran = effective_granularity.unwrap_or(existing.granularity);
                    let mut probe_f = existing.clone();
                    if let Some(t) = opt_str(&item, "target") {
                        probe_f.target = clip_utf8_bytes(&t, 250);
                    }
                    if let Some(ref pv) = parsed_ver {
                        probe_f.verification = pv.clone();
                    }
                    let single_orig = holmes_kernel::extract_single_finding_origin(&probe_f);
                    match normalize_agent_root_cause_key(&raw_k, eff_gran, single_orig.as_deref()) {
                        Ok(k) => Some(k),
                        Err(e) => {
                            errors.push(format!("{fid}: {e}"));
                            continue;
                        }
                    }
                }
                None => None,
            };

            // Guard: prevent non-Operator Curator from escalating a Verified finding's severity directly!
            let effective_sev =
                if ctx.actor != ActorRole::Operator && existing.status == FindingStatus::Verified {
                    None
                } else {
                    parsed_sev
                };

            let ver_changed = parsed_ver
                .as_ref()
                .is_some_and(|nv| nv != &existing.verification);

            let patch = FindingCurationPatch {
                finding_id: fid.clone(),
                title: opt_str(&item, "title").map(|t| clip_utf8_bytes(&t, 240)),
                class: parsed_class,
                severity_candidate: effective_sev,
                cwe: opt_str(&item, "cwe").map(|c| clip_utf8_bytes(&c, 64)),
                target: opt_str(&item, "target").map(|t| clip_utf8_bytes(&t, 250)),
                summary: opt_str(&item, "summary").map(|s| clip_utf8_bytes(&s, 4000)),
                impact: opt_str(&item, "impact").map(|i| clip_utf8_bytes(&i, 4000)),
                remediation: opt_str(&item, "remediation").map(|r| clip_utf8_bytes(&r, 4000)),
                add_artifact_hashes: add_hashes,
                add_primitive_ids: opt_str_set(&item, "add_primitive_ids"),
                verification: parsed_ver,
                merged_into: merged_into.clone(),
                archive_reason: archive_reason.clone(),
                granularity: effective_granularity,
                root_cause_key: parsed_root_cause_key,
                appends_to: appends_to.clone(),
            };

            match store.curate_finding_cas(cur_state.revision, ctx.actor, &ctx.actor_id, patch) {
                Ok(new_state) => {
                    let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: new_state.case_id.clone(),
                        revision: new_state.revision,
                    });
                    let committed = new_state.findings.get(&fid);
                    if let Some(into) = merged_into.filter(|_| {
                        committed.is_some_and(|cf| cf.status == FindingStatus::Rejected)
                    }) {
                        merged_pairs.push(json!({ "duplicate": fid, "merged_into": into }));
                    } else if let Some(signed_id) = converted_to_append.or_else(|| {
                        committed.and_then(|cf| cf.appends_to.clone()).filter(|_| {
                            item.get("merged_into").is_some() || item.get("appends_to").is_some()
                        })
                    }) {
                        pending_appends.push(json!({
                            "finding_id": fid,
                            "appends_to": signed_id,
                        }));
                    } else if archive_reason.is_some() {
                        archived_ids.push(fid);
                    } else {
                        if (ver_changed
                            || (existing.status == FindingStatus::Candidate
                                && item.get("verification").is_some()))
                            && committed.is_some_and(|cf| cf.status == FindingStatus::Candidate)
                        {
                            reverify_ids.insert(fid.clone());
                        }
                        updated_ids.push(fid);
                    }
                }
                Err(err) => {
                    errors.push(format!("{fid}: {err}"));
                }
            }
        }

        // Automatically trigger Independent Verifier for repaired Candidate specs when Case is Active
        // unless running inside `run_curator_pass_internal` (`defer_curator_reverify == true`), which
        // dispatches stamped `verifier_model_label` verifiers once at pass end.
        if !self.defer_curator_reverify
            && !self.reactor_managed_verifiers
            && let Ok(final_st) = store.read_arc()
            && final_st.operational_state == CaseOperationalState::Active
        {
            for fid in &reverify_ids {
                let broker_bg = self.broker.clone();
                let fid_owned = fid.clone();
                tokio::spawn(async move {
                    let vid = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
                    let _ = broker_bg
                        .run_background_verification(&vid, None, &fid_owned)
                        .await;
                });
            }
        }

        let final_rev = store.read_arc().map(|s| s.revision).unwrap_or(0);
        Ok(json!({
            "revision": final_rev,
            "updated": updated_ids,
            "merged": merged_pairs,
            "pending_appends": pending_appends,
            "archived": archived_ids,
            "reverify_queued": reverify_ids,
            "errors": errors,
        }))
    }
}

fn parse_discovered_target(
    raw: &str,
    kind_hint: Option<&str>,
    exclude_hosts: Vec<String>,
) -> std::result::Result<TargetSpec, String> {
    let val = raw.trim();
    if val.is_empty() {
        return Err("discovered asset value cannot be empty".into());
    }
    let kind = match kind_hint {
        Some(k) => k,
        None if val.starts_with("http://") || val.starts_with("https://") => "web_origin",
        None if val.starts_with("*.") => "domain_wildcard",
        None if val.contains('/') => "cidr",
        None => "host_port",
    };
    let target = match kind {
        "web_origin" => {
            let normalized = if val.starts_with("http://") || val.starts_with("https://") {
                val.trim_end_matches('/').to_string()
            } else {
                format!("https://{}", val.trim_end_matches('/'))
            };
            // Strip any accidental path/query down to pure origin so validation succeeds cleanly.
            let parsed = reqwest::Url::parse(&normalized)
                .map_err(|e| format!("invalid web_origin '{val}': {e}"))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| format!("missing host in web_origin '{val}'"))?;
            let origin = match parsed.port() {
                Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
                None => format!("{}://{host}", parsed.scheme()),
            };
            TargetSpec::WebOrigin {
                origin,
                notes: None,
            }
        }
        "domain_wildcard" => {
            let pattern = if val.starts_with("*.") {
                val.to_ascii_lowercase()
            } else {
                format!("*.{}", val.trim_start_matches('.').to_ascii_lowercase())
            };
            TargetSpec::DomainWildcard {
                pattern,
                exclude_hosts,
                notes: None,
            }
        }
        "cidr" => TargetSpec::Cidr {
            cidr: val.to_string(),
            notes: None,
        },
        "host_port" => {
            if let Some(rest) = val.strip_prefix('[')
                && let Some(end) = rest.find(']')
            {
                let host = rest[..end].to_string();
                let port = rest[end + 1..]
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok());
                TargetSpec::HostPort {
                    host,
                    port,
                    protocol: None,
                }
            } else if let Some((h, p)) = val.rsplit_once(':')
                && !h.contains(':')
                && let Ok(port) = p.parse::<u16>()
            {
                TargetSpec::HostPort {
                    host: h.to_string(),
                    port: Some(port),
                    protocol: None,
                }
            } else {
                TargetSpec::HostPort {
                    host: val.to_string(),
                    port: None,
                    protocol: None,
                }
            }
        }
        other => {
            return Err(format!(
                "unsupported discovered asset kind '{other}' (allowed: web_origin, domain_wildcard, host_port, cidr)"
            ));
        }
    };
    target.validate().map_err(|e| e.to_string())?;
    Ok(target)
}

/// Resolve `profile_name` from the externalized Case Credential Vault with HTTP Origin Pinning
/// (`#95` Step 1; `"none"` / `"unauth"` strips Cookie & Authorization for negative controls).
fn apply_auth_profile_for_url(
    broker: &RuntimeBroker,
    profile_name: &str,
    target_url: &str,
    headers: &mut BTreeMap<String, String>,
) -> std::result::Result<(), String> {
    let state = broker.store().read_arc().map_err(|e| e.to_string())?;
    broker
        .resolve_auth_profile_headers_for_url(profile_name, target_url, &state, headers)
        .map_err(|e| e.to_string())
}

fn list_auth_profile_names(broker: &RuntimeBroker) -> Vec<String> {
    if let Ok(entries) = broker.ensure_vault_synced()
        && !entries.is_empty()
    {
        let mut names = Vec::new();
        for entry in &entries {
            if let Some(r) = entry
                .get("role")
                .or_else(|| entry.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('_'))
                && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(r))
            {
                names.push(r.to_string());
            }
        }
        return names;
    }
    let Ok(raw) = broker.fs_read("auth_profiles.json", None, None) else {
        return Vec::new();
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    if let Some(arr) = parsed.as_array() {
        for entry in arr {
            if let Some(r) = entry
                .get("role")
                .or_else(|| entry.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('_'))
                && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(r))
            {
                names.push(r.to_string());
            }
        }
    } else if let Some(obj) = parsed.as_object() {
        for (k, v) in obj {
            let kt = k.trim();
            if kt.is_empty() || kt.starts_with('_') {
                continue;
            }
            let has_hdr = v.as_str().is_some_and(|s| !s.trim().is_empty())
                || v.as_object().is_some_and(|sub| {
                    sub.iter().any(|(hk, hv)| {
                        !hk.starts_with('_')
                            && !hk.eq_ignore_ascii_case("notes")
                            && hv.as_str().is_some_and(|s| !s.trim().is_empty())
                    })
                });
            if has_hdr && !names.iter().any(|n: &String| n.eq_ignore_ascii_case(kt)) {
                names.push(kt.to_string());
            }
        }
    }
    names
}

fn detect_census_or_retest_churn_intent(id: &str, title: &str, desc: &str) -> Option<String> {
    let id_title_lc = format!("{id} {title}").to_ascii_lowercase();
    let full_lc = format!("{id_title_lc} {desc}").to_ascii_lowercase();

    // 1. Block Strategist from asking exploratory Workers to promote existing Candidate findings to Verified!
    let is_retest_promote = id_title_lc.contains("promote-verify")
        || id_title_lc.contains("promote-artifact")
        || id_title_lc.contains("promote-ledger")
        || id_title_lc.contains("status-promote")
        || full_lc.contains("candidate→verified")
        || full_lc.contains("candidate->verified")
        || (id_title_lc.contains("promote") && id_title_lc.contains("finding-"));
    if is_retest_promote {
        return Some(
            "Rejected by Retest-Isolation Gate: Swarm Workers cannot promote existing `Candidate` findings to `Verified` (Truth Gate #2 `Verifier` & `Curator` own finding verification/repair). Schedule net-new attack surfaces or emit 0 intents instead!"
                .into(),
        );
    }

    // 2. Block academic population census / statistical quantification / offline set-join churn on known bugs!
    let is_census = id_title_lc.contains("census")
        || id_title_lc.contains("普查")
        || id_title_lc.contains("offline quantification")
        || id_title_lc.contains("离线量化")
        || id_title_lc.contains("offline join")
        || id_title_lc.contains("离线关联")
        || id_title_lc.contains("cost-factor census")
        || id_title_lc.contains("quantify admin-class");
    if is_census {
        return Some(
            "Rejected by Anti-Census Gate (One-Proof-Per-Root-Cause): once a vulnerability class/endpoint is proven with a reproducible sample, do NOT schedule statistical census, population counting, or offline set-join tasks. Pivot to untested endpoints, deeper exploitation chains, or unmet Operator Goals!"
                .into(),
        );
    }
    None
}

fn intent_semantic_tokens(title: &str, description: &str) -> BTreeSet<String> {
    const BOILERPLATE: &[&str] = &[
        "known",
        "facts",
        "tool",
        "session",
        "tool/session",
        "single",
        "mandate",
        "scope",
        "deliverable",
        "verify",
        "test",
        "probe",
        "check",
        "endpoint",
        "endpoints",
        "target",
        "intent",
        "artifact",
        "propose_finding",
        "hypothesis",
    ];
    let combined = format!("{title} {description}").to_lowercase();
    let mut out = BTreeSet::new();
    for raw in combined.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '|' | ',' | ';' | '(' | ')' | '[' | ']' | '\'' | '"' | '`'
            )
    }) {
        let tok = raw
            .trim_start_matches([':', '.', '!', '?', '#', '-', '='])
            .trim_end_matches([':', '.', '!', '?', '#', '-', '=', '/']);
        if tok.is_empty() || BOILERPLATE.contains(&tok) {
            continue;
        }
        if !tok.chars().any(|c| c.is_alphanumeric()) {
            continue;
        }
        let is_route_path = tok.starts_with('/') && tok.len() >= 2;
        if is_route_path || tok.len() >= 4 {
            out.insert(tok.to_string());
        }
    }
    out
}

fn jaccard_similarity(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count();
    let union = a.union(b).count();
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn resolve_or_canonicalize_risk_surface_key(
    state: &CaseState,
    raw_surface_key: &str,
    artifact_hashes: &BTreeSet<String>,
) -> std::result::Result<String, String> {
    let trimmed = raw_surface_key.trim();
    if trimmed.is_empty() {
        return Err("record_risk_coverage requires a non-empty `surface_key`".into());
    }
    if let Some(canon) = state.canonicalize_surface_spec(trimmed, None) {
        return Ok(canon);
    }
    // Auto-snap from cited wire observation(s) when all cited artifacts point to one endpoint!
    let mut obs_surfaces: BTreeSet<String> = BTreeSet::new();
    for h in artifact_hashes {
        if let Some(obs) = state.obs_by_artifact.get(h) {
            obs_surfaces.insert(format!("{}{}", obs.origin, obs.path_template));
        }
    }
    if obs_surfaces.len() == 1 {
        return Ok(obs_surfaces.pop_first().unwrap());
    }
    // Support explicit origin-wide scope slugs (`cors`, `jwt`, `headers`, `graphql`, `tls`, `bundle`).
    let lc = trimmed.to_ascii_lowercase();
    let is_origin_scope_slug = [
        "cors",
        "jwt",
        "authn",
        "session",
        "tls",
        "header",
        "csp",
        "graphql",
        "bundle",
        "sourcemap",
        "origin",
        "global",
    ]
    .iter()
    .any(|kw| lc.contains(kw));
    if is_origin_scope_slug {
        let slug: String = lc
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(48)
            .collect();
        if let Some(orig) = state
            .focus_targets
            .iter()
            .find_map(|ft| holmes_kernel::normalize_web_origin_url(ft))
            .or_else(|| state.endpoints.values().next().map(|n| n.origin.clone()))
        {
            return Ok(format!("{orig}::{}", slug.trim_matches('_')));
        }
    }
    // Preserve compatibility when no endpoint ledger routes exist yet on the Case (e.g. cold unit tests),
    // provided the key is a clean slug/identifier without whitespace prose.
    if state.endpoints.is_empty() || !trimmed.contains(char::is_whitespace) {
        return Ok(trimmed.to_string());
    }
    let suggestions: Vec<String> = state
        .endpoints
        .values()
        .take(6)
        .map(|n| format!("{}{}", n.origin, n.path_template))
        .collect();
    Err(format!(
        "record_risk_coverage `surface_key` '{}' could not be resolved to an endpoint template (`[METHOD ]http(s)://origin/path_template`) or origin scope (`http(s)://origin::scope`). Known endpoints include: [{}]",
        trimmed,
        suggestions.join(", ")
    ))
}

fn structured_dead_end_signature(
    norm_target: &str,
    fingerprint: &str,
    reason: &str,
    state: &CaseState,
    artifact_hashes: &BTreeSet<String>,
) -> Option<(String, String, &'static str)> {
    let combined_lc = format!("{fingerprint} {reason}").to_ascii_lowercase();
    let blocker = if combined_lc.contains("waf")
        || combined_lc.contains("429")
        || combined_lc.contains("rate limit")
    {
        "waf_or_ratelimit"
    } else if combined_lc.contains("405") || combined_lc.contains("method not allowed") {
        "http_405"
    } else if combined_lc.contains("404") || combined_lc.contains("not found") {
        "http_404"
    } else if combined_lc.contains("401")
        || combined_lc.contains("403")
        || combined_lc.contains("auth wall")
        || combined_lc.contains("unauthenticated")
        || combined_lc.contains("unauthorized")
        || combined_lc.contains("前置认证")
    {
        "auth_wall"
    } else {
        return None;
    };

    // Extract canonical path template from cited wire observation first, else from `/path` token in text,
    // else collapse origin-wide pre-auth walls onto `origin::auth_wall`.
    for h in artifact_hashes {
        if let Some(obs) = state.obs_by_artifact.get(h) {
            return Some((
                obs.origin.to_ascii_lowercase(),
                obs.path_template.to_ascii_lowercase(),
                blocker,
            ));
        }
    }
    for tok in fingerprint
        .split_whitespace()
        .chain(reason.split_whitespace())
    {
        let clean = tok.trim_matches(|c: char| {
            matches!(c, '\'' | '"' | '`' | ',' | ';' | '(' | ')' | '[' | ']')
        });
        if clean.starts_with('/') && clean.len() > 1 {
            let path_only = clean
                .split('?')
                .next()
                .unwrap_or(clean)
                .trim_end_matches('/');
            let tmpl = holmes_kernel::endpoint_path_template(path_only).to_ascii_lowercase();
            return Some((norm_target.to_ascii_lowercase(), tmpl, blocker));
        }
    }
    if blocker == "auth_wall" {
        return Some((
            norm_target.to_ascii_lowercase(),
            "origin::auth_wall".to_string(),
            blocker,
        ));
    }
    None
}

fn canonical_route_atoms_for_intent(state: &CaseState, target: Option<&str>) -> BTreeSet<String> {
    let Some(raw) = target.map(str::trim).filter(|s| !s.is_empty() && *s != "*") else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for atom in holmes_kernel::projection::split_target_spec_atoms(raw) {
        if let Some(canon) = state.canonicalize_surface_spec(atom, None) {
            // Only treat atoms containing a concrete route path (beyond bare `scheme://host[:port]`)
            // as route-level keys so broad origin-wide Explore/Chain intents are not falsely merged.
            let has_route_path = if let Some(idx) = canon.find("://") {
                canon[idx + 3..].contains('/')
            } else {
                canon.contains('/')
            };
            if has_route_path {
                out.insert(canon);
            }
        }
    }
    out
}

fn infer_intent_risk_area<'a>(explicit_risk_area: Option<&'a str>, title: &str) -> Option<&'a str> {
    if let Some(ra) = explicit_risk_area {
        return Some(ra);
    }
    let t = title.to_ascii_lowercase();
    if t.contains("idor") || t.contains("bola") || t.contains("bac") || t.contains("cross-tenant") {
        Some("idor_bac")
    } else if t.contains("sqli") || t.contains("sql injection") {
        Some("sqli")
    } else if t.contains("xss") {
        Some("xss")
    } else if t.contains("ssrf") {
        Some("ssrf")
    } else if t.contains("mass assignment") {
        Some("mass_assignment")
    } else if t.contains("cors") {
        Some("cors_misconfig")
    } else {
        None
    }
}

fn find_coalescable_active_intent(
    state: &CaseState,
    incoming_id: &str,
    kind: IntentKind,
    target: Option<&str>,
    risk_area: Option<&str>,
    source_primitive_ids: &BTreeSet<String>,
    explicit_delta: Option<&str>,
) -> Option<String> {
    if matches!(kind, IntentKind::Explore | IntentKind::Verify) {
        return None;
    }
    if matches!(
        explicit_delta,
        Some("new_role" | "new_mechanism" | "state_change" | "operator")
    ) {
        return None;
    }
    let cand_atoms = canonical_route_atoms_for_intent(state, target);
    if cand_atoms.is_empty() {
        return None;
    }
    for ex in state.intents.values() {
        if ex.id == incoming_id
            || !matches!(ex.status, IntentStatus::Open | IntentStatus::Claimed)
            || ex.kind != kind
            || ex.source_primitive_ids != *source_primitive_ids
            || ex.risk_area.as_deref() != risk_area
        {
            continue;
        }
        let ex_atoms = canonical_route_atoms_for_intent(state, ex.target.as_deref());
        if ex_atoms == cand_atoms {
            return Some(ex.id.clone());
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn check_closed_surface_intent_guard(
    state: &CaseState,
    kind: IntentKind,
    target: Option<&str>,
    explicit_risk_area: Option<&str>,
    title: &str,
    source_primitive_ids: &BTreeSet<String>,
    explicit_delta: Option<&str>,
    explicit_delta_reason: Option<&str>,
) -> Option<String> {
    if matches!(kind, IntentKind::Explore | IntentKind::Verify) {
        return None;
    }
    if matches!(
        explicit_delta,
        Some(
            "new_role"
                | "new_primitive"
                | "new_mechanism"
                | "state_change"
                | "transient"
                | "operator"
                | "verification"
        )
    ) {
        // Require `new_primitive` to actually reference at least one active verified primitive;
        // other non-initial deltas (`new_mechanism`, `new_role`, `state_change`, `transient`, `operator`) pass.
        if explicit_delta != Some("new_primitive")
            || source_primitive_ids.iter().any(|pid| {
                state
                    .primitives
                    .get(pid)
                    .is_some_and(|p| !p.invalidated && p.verified)
            })
            || explicit_delta_reason.is_some()
        {
            return None;
        }
    }
    let area = infer_intent_risk_area(explicit_risk_area, title)?;
    let cand_atoms = canonical_route_atoms_for_intent(state, target);
    if cand_atoms.is_empty() {
        return None;
    }

    let mut max_closed_rev = 0u64;
    let mut closing_evidence: BTreeSet<String> = BTreeSet::new();
    let mut closing_keys: Vec<String> = Vec::new();

    for atom in &cand_atoms {
        let stripped_atom = atom
            .split_once(char::is_whitespace)
            .map(|(_, rest)| rest)
            .unwrap_or(atom.as_str());
        let matched_rc = state.risk_coverage.values().find(|rc| {
            if !rc.risk_area.eq_ignore_ascii_case(area)
                || !matches!(
                    rc.outcome,
                    RiskCoverageOutcome::NoIssueObserved
                        | RiskCoverageOutcome::RuledOut
                        | RiskCoverageOutcome::NotApplicable
                        | RiskCoverageOutcome::Reported
                )
                || (rc.artifact_hashes.is_empty() && rc.finding_id.is_none())
            {
                return false;
            }
            let rc_canon = state
                .canonicalize_surface_spec(&rc.surface_key, None)
                .unwrap_or_else(|| rc.surface_key.trim().to_string());
            let rc_stripped = rc_canon
                .split_once(char::is_whitespace)
                .map(|(_, rest)| rest)
                .unwrap_or(rc_canon.as_str());
            rc_canon.eq_ignore_ascii_case(atom) || rc_stripped.eq_ignore_ascii_case(stripped_atom)
        })?;
        max_closed_rev = max_closed_rev.max(matched_rc.updated_at_revision);
        closing_keys.push(matched_rc.canonical_key());
        for h in matched_rc.artifact_hashes.iter().take(2) {
            closing_evidence.insert(h.chars().take(12).collect());
        }
        if let Some(ref fid) = matched_rc.finding_id {
            closing_evidence.insert(format!("finding:{fid}"));
        }
    }

    // Kernel auto-delta check: did any verified Primitive or new authenticated wire role appear AFTER `max_closed_rev`?
    let has_newer_verified_prim = state.primitives.values().any(|p| {
        !p.invalidated
            && p.verified
            && (p.recorded_at_revision > max_closed_rev
                || source_primitive_ids.contains(&p.id) && p.recorded_at_revision >= max_closed_rev)
    });
    if has_newer_verified_prim {
        return None;
    }
    let has_newer_auth_role = state.endpoints.values().any(|n| {
        n.methods.values().any(|m| {
            m.vectors.values().any(|v| {
                v.roles.iter().any(|(r, out)| {
                    !holmes_kernel::is_synthetic_role(r)
                        && out.on_wire
                        && out.first_seen_revision > max_closed_rev
                })
            })
        })
    });
    if has_newer_auth_role {
        return None;
    }

    let ev_list: Vec<String> = closing_evidence.into_iter().collect();
    Some(format!(
        "Closed-surface duplicate blocked: target surface(s) [{}] are already closed with evidenced conclusions (rev r{}, evidence=[{}]) and no newer verified Primitive or new role appeared since closure. Supply `delta` (`new_mechanism | state_change | new_role | new_primitive`) only if testing a distinct mechanism or state mutation.",
        closing_keys.join(", "),
        max_closed_rev,
        ev_list.join(", ")
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn detect_semantic_duplicate_intent(
    state: &CaseState,
    actor: ActorRole,
    intent_id: &str,
    kind: IntentKind,
    target: Option<&str>,
    title: &str,
    description: &str,
    source_primitive_ids: &BTreeSet<String>,
) -> Option<String> {
    if actor != ActorRole::Strategist || state.intents.contains_key(intent_id) {
        return None;
    }
    let cand_tokens = intent_semantic_tokens(title, description);
    if cand_tokens.len() < 3 {
        return None;
    }
    let normalize_target = |raw_opt: Option<&str>| -> String {
        let raw = raw_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("*");
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            "*".to_string()
        } else {
            trimmed.to_ascii_lowercase()
        }
    };
    let cand_tgt = normalize_target(target);

    let mut settled_same_surface = 0usize;
    let mut no_verdict_exhausted = 0usize;
    let mut sample_settled_id = String::new();
    for ex in state.intents.values() {
        if ex.status == IntentStatus::Pruned {
            continue;
        }
        if normalize_target(ex.target.as_deref()) != cand_tgt {
            continue;
        }
        if ex.source_primitive_ids != *source_primitive_ids {
            continue;
        }
        let ex_tokens = intent_semantic_tokens(&ex.title, &ex.description);
        if ex_tokens.is_empty() {
            continue;
        }
        let sim = jaccard_similarity(&cand_tokens, &ex_tokens);
        if sim < 0.72 {
            continue;
        }
        match ex.status {
            IntentStatus::Open | IntentStatus::Claimed if ex.kind == kind => {
                return Some(format!(
                    "Semantic duplicate intent blocked: active intent '{}' ({:?}) already covers this target surface with identical capabilities.",
                    ex.id, ex.status
                ));
            }
            IntentStatus::Completed | IntentStatus::Exhausted => {
                if let Some(ref sv) = ex.settlement_verdict {
                    if matches!(
                        sv,
                        holmes_kernel::SettlementVerdict::Narrowed { .. }
                            | holmes_kernel::SettlementVerdict::Broken { .. }
                    ) {
                        if sample_settled_id.is_empty() {
                            sample_settled_id = ex.id.clone();
                        }
                        settled_same_surface += 1;
                    }
                } else if ex.status == IntentStatus::Completed {
                    if sample_settled_id.is_empty() {
                        sample_settled_id = ex.id.clone();
                    }
                    settled_same_surface += 1;
                } else {
                    if sample_settled_id.is_empty() {
                        sample_settled_id = ex.id.clone();
                    }
                    no_verdict_exhausted += 1;
                }
            }
            _ => {}
        }
    }
    if settled_same_surface >= 2
        || no_verdict_exhausted >= 2
        || (settled_same_surface + no_verdict_exhausted) >= 2
    {
        return Some(format!(
            "Diminishing-returns churn guard: >= 2 prior settled intents (e.g. '{}') already tested this exact surface without new source_primitive_ids; pivot to a distinct attack surface or new hypothesis.",
            sample_settled_id
        ));
    }
    None
}

pub(crate) fn extract_operator_directives_and_bans(
    state: &holmes_kernel::CaseState,
) -> (Vec<String>, Vec<(&'static str, &'static [&'static str])>) {
    let mut directives = Vec::new();
    let mut active_bans: Vec<(&'static str, &'static [&'static str])> = Vec::new();

    for msg in state
        .chat_messages
        .iter()
        .filter(|m| m.role == holmes_kernel::ChatRole::Operator)
        .rev()
        .take(12)
    {
        let txt = msg.content.trim();
        if txt.is_empty() || txt == "继续" || txt.eq_ignore_ascii_case("continue") {
            continue;
        }
        directives.push(clip_utf8_bytes(txt, 240));
        let clauses = ban_clauses(txt);
        let explicit_captcha_ban = clauses.iter().any(|c| {
            let clc = c.to_ascii_lowercase();
            (clc.contains("验证码") || clc.contains("captcha"))
                && !clc.contains("并发")
                && !clc.contains("concurrent")
                && !clc.contains("rate")
        });
        if explicit_captcha_ban {
            let cap_kw: &'static [&'static str] = &[
                "captcha",
                "验证码",
                "checkcode",
                "loginsendcheckcode",
                "sendcheckcode",
            ];
            if !active_bans
                .iter()
                .any(|(label, _)| *label == "captcha/验证码")
            {
                active_bans.push(("captcha/验证码", cap_kw));
            }
        }
    }
    directives.reverse();
    (directives, active_bans)
}

fn violates_operator_ban_directives(
    state: &holmes_kernel::CaseState,
    id: &str,
    title: &str,
    desc: &str,
) -> Option<String> {
    let (_, bans) = extract_operator_directives_and_bans(state);
    if bans.is_empty() {
        return None;
    }
    let hay = format!("{id} {title}").to_ascii_lowercase();
    for (ban_label, kws) in bans {
        if kws.iter().any(|kw| hay.contains(kw)) {
            let _ = desc;
            return Some(format!(
                "Rejected by Operator Negative-Scope Ban: the Operator explicitly instructed to STOP testing `{ban_label}`. Respect Operator bans and focus on active Mission Goals instead!"
            ));
        }
    }
    None
}

/// Active host-wide deny rule whose path literally appears in `text`.
fn hard_ban_reason_in_text(state: &holmes_kernel::CaseState, text: &str) -> Option<String> {
    state.policy.deny_rule_mentioned_in(text).map(|rule| {
        format!(
            "Rejected by Operator Endpoint Ban: the Operator banned `{}`. The runtime refuses every request to it, so do not schedule or describe work on that path.",
            rule.label
        )
    })
}

/// Why an intent is covered by an operator ban: a topic ban (captcha keywords in its
/// id/title) or a hard deny rule named in its id/title/target. The description is
/// deliberately excluded — handoff packets legitimately say "do not touch `/banned`".
pub(crate) fn operator_ban_reason_for_intent(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> Option<String> {
    if let Some(reason) =
        violates_operator_ban_directives(state, &intent.id, &intent.title, &intent.description)
    {
        return Some(reason);
    }
    hard_ban_reason_in_text(
        state,
        &format!(
            "{} {} {}",
            intent.id,
            intent.title,
            intent.target.as_deref().unwrap_or("")
        ),
    )
}

const BAN_CUES: &[&str] = &[
    "不要",
    "请勿",
    "切勿",
    "不得",
    "勿碰",
    "别再",
    "别测",
    "别碰",
    "别打",
    "别去",
    "别调",
    "别发",
    "别动",
    "别访问",
    "禁止",
    "停止",
    "停掉",
    "暂停测试",
    "不准",
    "不许",
    "严禁",
    "do not",
    "don't",
    "dont",
    "stop ",
    "no longer",
    "must not",
    "mustn't",
    "should not test",
    "shouldn't test",
    "should not touch",
    "shouldn't touch",
    "no requests to",
    "avoid ",
    "never ",
    "is banned",
    "are banned",
    "forbidden",
    "prohibited",
    "off-limits",
    "off limits",
];

const NON_BAN_NEGATION_PATTERNS: &[&str] = &[
    "不要错过",
    "别错过",
    "不要忘",
    "不要漏",
    "不要跳",
    "不要停",
    "不要暂停",
    "不要放过",
    "不要忽略",
    "不要落",
    "别忘",
    "别漏",
    "别跳",
    "别停",
    "别放过",
    "别忽略",
    "不要求",
    "不需要",
    "无需",
    "不必",
    "并不禁止",
    "不禁止",
    "并非禁止",
    "不是禁止",
    "没有说不要",
    "没说不要",
    "没有说禁止",
    "没说禁止",
    "没有说别",
    "没说别",
    "没有禁止",
    "并未禁止",
    "没禁止",
    "不是不要",
    "不要并发",
    "别并发",
    "禁止并发",
    "不要多线程",
    "别多线程",
    "禁止多线程",
    "不要高频",
    "不要太快",
    "别太快",
    "do not forget",
    "don't forget",
    "dont forget",
    "do not skip",
    "don't skip",
    "dont skip",
    "do not miss",
    "don't miss",
    "dont miss",
    "do not hesitate",
    "don't hesitate",
    "dont hesitate",
    "not forbidden",
    "isn't forbidden",
    "is not forbidden",
    "never forbidden",
    "not prohibited",
    "isn't prohibited",
    "is not prohibited",
    "not banned",
    "isn't banned",
    "is not banned",
    "did not say",
    "didn't say",
    "dont say",
    "did not tell",
    "didn't tell",
    "never said",
    "nobody said",
    "no one said",
    "never tested",
    "haven't tested",
    "have not tested",
    "do not flood",
    "don't flood",
];

fn normalize_chat_ban_input(raw: &str) -> String {
    let mut s = raw
        .replace(['’', '‘'], "'")
        .replace(['“', '”'], "\"")
        .replace('：', ": ");
    for scheme in ["https://", "http://"] {
        let mut idx = 0usize;
        while let Some(rel) = s[idx..].find(scheme) {
            let abs = idx + rel;
            if abs > 0 {
                let prev = s[..abs].chars().next_back().unwrap_or(' ');
                if !prev.is_whitespace() && !matches!(prev, '\'' | '"' | '`' | '(') {
                    s.insert(abs, ' ');
                    idx = abs + 1 + scheme.len();
                    continue;
                }
            }
            idx = abs + scheme.len();
        }
    }
    s
}

fn strip_trailing_tag_question(raw: &str) -> &str {
    let trimmed = raw.trim();
    const TAG_QUESTIONS: &[&str] = &[
        "，明白吗？",
        "，明白吗?",
        "，懂吗？",
        "，懂吗?",
        "，好吗？",
        "，好吗?",
        "，收到吗？",
        "，收到吗?",
        "，可以吗？",
        "，可以吗?",
        "，清楚吗？",
        "，清楚吗?",
        ", okay?",
        ", ok?",
        ", right?",
        ", got it?",
        ", clear?",
        ", understood?",
    ];
    let lc = trimmed.to_ascii_lowercase();
    for tq in TAG_QUESTIONS {
        if lc.ends_with(tq) && trimmed.len() > tq.len() {
            let cut = trimmed.len() - tq.len();
            if trimmed.is_char_boundary(cut) {
                return trimmed[..cut].trim();
            }
        }
    }
    trimmed
}

fn mask_urls_and_paths_for_prose_check(clause: &str) -> String {
    let mut out = String::with_capacity(clause.len());
    for tok in clause.split_whitespace() {
        let clean = tok.trim_matches(['\'', '"', '`', '(', ')', ',', '.', ';', ':']);
        if clean.starts_with("http://")
            || clean.starts_with("https://")
            || clean.starts_with('/')
            || (clean.contains('/') && clean.contains(':'))
        {
            out.push(' ');
        } else {
            out.push_str(tok);
            out.push(' ');
        }
    }
    out
}

fn prose_has_rate_limit_cue(prose_lc: &str) -> bool {
    if prose_lc.contains("并发")
        || prose_lc.contains("多线程")
        || prose_lc.contains("concurrent")
        || prose_lc.contains("multithread")
        || prose_lc.contains("req/s")
        || prose_lc.contains("requests/s")
    {
        return true;
    }
    prose_lc
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| matches!(w, "rps" | "qps"))
}

fn is_genuine_ban_clause(raw_clause: &str) -> bool {
    let trimmed = strip_trailing_tag_question(raw_clause);
    if trimmed.is_empty() || trimmed.ends_with('?') || trimmed.ends_with('？') {
        return false;
    }
    let lc = trimmed.to_ascii_lowercase();
    if NON_BAN_NEGATION_PATTERNS.iter().any(|p| lc.contains(p)) {
        return false;
    }
    let prose_lc = mask_urls_and_paths_for_prose_check(trimmed).to_ascii_lowercase();
    if prose_has_rate_limit_cue(&prose_lc) {
        return false;
    }
    BAN_CUES.iter().any(|cue| prose_lc.contains(cue))
}

fn is_coordinate_target_continuation(fragment: &str) -> bool {
    let mut rest = fragment.trim();
    for prefix in ["or ", "and ", "以及", "或者", "和", "与", "、"] {
        if let Some(after) = rest.strip_prefix(prefix) {
            rest = after.trim();
            break;
        }
        let lc = rest.to_ascii_lowercase();
        if lc.starts_with(prefix) && rest.is_char_boundary(prefix.len()) {
            rest = rest[prefix.len()..].trim();
            break;
        }
    }
    if rest.is_empty() {
        return false;
    }
    !extract_ban_targets(rest).is_empty()
        && mask_urls_and_paths_for_prose_check(rest)
            .split_whitespace()
            .all(|w| {
                matches!(
                    w.to_ascii_lowercase().as_str(),
                    "and" | "or" | "和" | "与" | "以及" | "、"
                )
            })
}

/// Split an operator message into independent subclauses (splitting compound conjunctions like
/// `也不要` / `但不要` / `所以` while preserving coordinate path lists like `Do not test /a, /b or /c`)
/// and keep only genuine ban directives (#28, #63, #77).
fn ban_clauses(message: &str) -> Vec<String> {
    const CONJUNCTION_SPLITS: &[(&str, &str)] = &[
        ("也不要", "\x1F不要"),
        ("也别", "\x1F别"),
        ("但不要", "\x1F不要"),
        ("但别", "\x1F别"),
        ("而且不要", "\x1F不要"),
        ("并且不要", "\x1F不要"),
        ("所以", "\x1F"),
        ("因此", "\x1F"),
        (" and do not ", "\x1Fdo not "),
        (" and don't ", "\x1Fdon't "),
        (" and dont ", "\x1Fdont "),
        (" and never ", "\x1Fnever "),
        (" and remember ", "\x1Fremember "),
        (" and make sure ", "\x1Fmake sure "),
        (" but do not ", "\x1Fdo not "),
        (" but don't ", "\x1Fdon't "),
        (" so ", "\x1F"),
        (" therefore ", "\x1F"),
        ("但是", "\x1F"),
        ("不过", "\x1F"),
        ("同时", "\x1F"),
        (". ", "\x1F"),
        ("? ", "?\x1F"),
        ("？", "？\x1F"),
        (" but ", "\x1F"),
        (" except ", "\x1F"),
        (" however ", "\x1F"),
    ];
    let mut unified = normalize_chat_ban_input(message);
    for (pat, rep) in CONJUNCTION_SPLITS {
        unified = unified.replace(pat, rep);
    }
    let mut out = Vec::new();
    for sentence in unified.split(['。', ';', '；', '\n', '！', '!']) {
        let st = strip_trailing_tag_question(sentence);
        if st.is_empty() {
            continue;
        }
        let mut prev_was_ban = false;
        for sub in st.split('\x1F') {
            let sub_trimmed = strip_trailing_tag_question(sub);
            if sub_trimmed.is_empty() || sub_trimmed.ends_with('?') || sub_trimmed.ends_with('？')
            {
                prev_was_ban = false;
                continue;
            }
            for comma_part in sub_trimmed.split(['，', ',']) {
                let part = strip_trailing_tag_question(comma_part);
                if part.is_empty() {
                    continue;
                }
                if is_genuine_ban_clause(part) {
                    out.push(part.to_string());
                    prev_was_ban = true;
                } else if prev_was_ban && is_coordinate_target_continuation(part) {
                    out.push(part.to_string());
                } else {
                    prev_was_ban = false;
                }
            }
        }
    }
    out
}

/// Extract `(optional_host, path)` ban targets from anywhere in a genuine ban subclause (both
/// `不要碰 /sso/sendSms` and `/sso/sendSms 停止测试`), preserving IPv6 `[::1]:8080`, single-label
/// `localhost:8080/path`, pure host `https://evil.example.com`, and trailing `:` punctuation (#28, #63, #77).
fn extract_ban_targets(clause: &str) -> Vec<(Option<String>, String)> {
    let mut targets: Vec<(Option<String>, String)> = Vec::new();
    let mut scrubbed = clause.to_string();

    // 1. Parse full `http(s)://` URLs (including IPv6 `http://[::1]:8080/...`) and schemeless
    //    `host[:port]/path` tokens BEFORE scanning bare `/path` tokens.
    for raw_tok in clause.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '(' | ')' | '，' | '。' | '；')
    }) {
        let tok = raw_tok.trim_end_matches(['.', ',', ';', ':', '!', '?', '：']);
        if tok.starts_with("http://") || tok.starts_with("https://") {
            if let Ok(parsed) = url::Url::parse(tok)
                && let Some(host) = parsed.host_str()
            {
                let clean_host = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase();
                let raw_path = parsed.path();
                if raw_path.contains('<') || raw_path.contains('>') {
                    scrubbed = scrubbed.replacen(raw_tok, " ", 1);
                    continue;
                }
                let clean_path = raw_path.trim_end_matches('/');
                let norm_path = if clean_path.is_empty() {
                    "/*".to_string()
                } else {
                    clean_path.to_string()
                };
                targets.push((Some(clean_host), norm_path));
                scrubbed = scrubbed.replacen(raw_tok, " ", 1);
            }
            continue;
        }
        // Schemeless `host.tld[:port]/path`, `localhost:8080/path`, or `[::1]:8080/path`
        if !tok.starts_with('/')
            && let Some(slash_idx) = tok.find('/')
        {
            let authority = &tok[..slash_idx];
            let has_explicit_port = authority
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
            let looks_like_host = (authority.starts_with('[') && authority.contains(']'))
                || ((authority.contains('.') || has_explicit_port)
                    && authority
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':')));
            if looks_like_host
                && let Ok(parsed) = url::Url::parse(&format!("http://{tok}"))
                && let Some(host) = parsed.host_str()
            {
                let clean_host = host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase();
                let raw_path = parsed.path();
                if raw_path.contains('<') || raw_path.contains('>') {
                    scrubbed = scrubbed.replacen(raw_tok, " ", 1);
                    continue;
                }
                let clean_path = raw_path.trim_end_matches('/');
                let norm_path = if clean_path.is_empty() {
                    "/*".to_string()
                } else {
                    clean_path.to_string()
                };
                targets.push((Some(clean_host), norm_path));
                scrubbed = scrubbed.replacen(raw_tok, " ", 1);
            }
        }
    }

    // 2. Scan remaining bare `/path` route tokens anywhere in the subclause.
    fn is_route_char(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'{' | b'}' | b'$')
    }
    fn starts_segment(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'*' | b'{' | b'$')
    }
    let bytes = scrubbed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'/' || i + 1 >= bytes.len() || !starts_segment(bytes[i + 1]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut j = i + 1;
        while j < bytes.len()
            && (is_route_char(bytes[j])
                || (bytes[j] == b'/' && j + 1 < bytes.len() && starts_segment(bytes[j + 1])))
        {
            j += 1;
        }
        // Skip templated `/api/v2/<id>/refund` tokens rather than truncating to `/api/v2` (#77.2)!
        if bytes.get(j..j + 2) == Some(b"/<") || bytes.get(j) == Some(&b'<') {
            i = j + 1;
            continue;
        }
        let mut end = j;
        while end > start + 1 && matches!(bytes[end - 1], b'.' | b'/') {
            end -= 1;
        }
        let token = &scrubbed[start..end];
        if token.len() >= 3 {
            targets.push((None, token.to_string()));
        }
        i = j;
    }
    targets
}

/// A chat message only bans paths with at least two segments (`/sso/sendSms`), OR a host-scoped
/// single-segment path from an explicit full URL (`https://app.example.com/admin`).
fn is_specific_enough_for_chat(host: Option<&str>, pattern: &str) -> bool {
    if host.is_some() {
        return pattern.len() >= 2 && pattern != "/";
    }
    pattern.len() >= 3 && pattern.trim_start_matches('/').contains('/')
}

/// Register endpoint paths named in operator ban messages as hard `deny_rules`.
/// Returns the labels registered on this call.
pub fn sync_operator_ban_rules(broker: &RuntimeBroker) -> Vec<String> {
    let Ok(state) = broker.store().read_arc() else {
        return Vec::new();
    };
    let mut candidates: Vec<DenyRule> = Vec::new();
    for msg in state
        .chat_messages
        .iter()
        .rev()
        .filter(|m| m.role == ChatRole::Operator)
        .take(24)
    {
        for clause in ban_clauses(&msg.content) {
            for (host_opt, path) in extract_ban_targets(&clause) {
                let rule = holmes_kernel::normalize_deny_rule(DenyRule {
                    id: String::new(),
                    label: String::new(),
                    host: host_opt,
                    path_pattern: path,
                    reason: format!("Operator: {}", clip_utf8_bytes(&clause, 200)),
                    source: "chat".into(),
                    created_at_ms: msg.timestamp_ms,
                    active: true,
                });
                let pattern = rule.path_pattern.clone();
                if !is_specific_enough_for_chat(rule.host.as_deref(), &pattern)
                    || candidates
                        .iter()
                        .any(|c| c.host == rule.host && c.path_pattern == pattern)
                {
                    continue;
                }
                let label = match &rule.host {
                    Some(h) => format!("{h}{pattern}"),
                    None => pattern.clone(),
                };
                candidates.push(DenyRule {
                    id: sanitize_slug_id(&label, "ban"),
                    label,
                    ..rule
                });
            }
        }
    }
    drop(state);

    let mut registered = Vec::new();
    let mut registered_details = Vec::new();
    for rule in candidates {
        for _ in 0..5 {
            let Ok(rev) = broker.store().read_arc().map(|s| s.revision) else {
                break;
            };
            match broker.store().add_deny_rule_from_chat(rev, rule.clone()) {
                Ok(Some(updated)) => {
                    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: updated.case_id.clone(),
                        revision: updated.revision,
                    });
                    registered.push(rule.label.clone());
                    registered_details.push(format!(
                        "`{}` (host={}, path={})",
                        rule.label,
                        rule.host.as_deref().unwrap_or("*"),
                        rule.path_pattern
                    ));
                    break;
                }
                Ok(None) => break,
                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                Err(_) => break,
            }
        }
    }
    if !registered_details.is_empty() {
        let msg = ChatMessage {
            id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
            role: ChatRole::System,
            content: format!(
                "🚫 已登记硬禁令: {}。运行时会拒绝发往这些路径的所有出站请求（含 Verifier 重放与在途 Worker）；如需恢复，请在「策略与审批」中解除。",
                registered_details.join(", ")
            ),
            steering: false,
            timestamp_ms: now_ms(),
            artifact_hashes: BTreeSet::new(),
        };
        if let Ok(updated) = broker
            .store()
            .record_chat(ActorRole::Runtime, "ban-sync", msg.clone())
        {
            let _ = broker.events().send(RuntimeEvent::ChatMessage {
                case_id: updated.case_id.clone(),
                message: msg,
            });
        }
    }
    registered
}

/// Deterministic 0-token queue & vault hygiene sweep invoked on mission start and on every
/// Operator chat/steering turn:
/// 1) Auto-heals any legacy Object-format `workspace/auth_profiles.json` into canonical JSON Array;
/// 2) Auto-prunes already-queued `Open` intents that violate `detect_census_or_retest_churn_intent`
///    or `violates_operator_ban_directives` (so an Operator saying "不要再去爆破验证码了" immediately
///    purges pending CAPTCHA intents from the queue!);
/// 3) Auto-boosts `Open` intents linked to active Operator `Goal`s (`goal-*`) to `priority >= 450`.
pub fn enforce_hygiene_and_operator_bans_on_open_queue(broker: &RuntimeBroker) {
    // Endpoint paths named in operator ban messages become hard deny rules first, so the
    // sweep below can prune against them.
    sync_operator_ban_rules(broker);

    if let Ok(raw_ap) = broker.fs_read("auth_profiles.json", None, None)
        && let Ok(parsed_ap) = serde_json::from_str::<Value>(&raw_ap)
        && parsed_ap.is_object()
        && let Ok(norm_arr) = merge_and_normalize_auth_profiles_value(None, &parsed_ap)
        && let Ok(pretty) = serde_json::to_string_pretty(&norm_arr)
    {
        let _ = broker.fs_write(
            ActorRole::Runtime,
            "vault-normalizer",
            "auth_profiles.json",
            pretty.as_bytes(),
        );
    }

    let Ok(state) = broker.store().read_arc() else {
        return;
    };
    let active_custom_goal_ids: Vec<String> = state
        .goals
        .values()
        .filter(|g| {
            matches!(
                g.status,
                holmes_kernel::GoalStatus::Open | holmes_kernel::GoalStatus::InProgress
            ) && !matches!(g.id.as_str(), "goal-1" | "goal-2" | "goal-3")
        })
        .map(|g| g.id.clone())
        .collect();

    let open_intents: Vec<Intent> = state
        .intents
        .values()
        .filter(|i| i.status == IntentStatus::Open)
        .cloned()
        .collect();

    for mut it in open_intents {
        if let Some(reason) =
            detect_census_or_retest_churn_intent(&it.id, &it.title, &it.description)
                .or_else(|| operator_ban_reason_for_intent(&state, &it))
        {
            it.status = IntentStatus::Pruned;
            it.prune_reason = Some(clip_utf8_bytes(&reason, 240));
            let _ = broker
                .store()
                .upsert_intent(ActorRole::Runtime, "queue-hygiene", it);
            continue;
        }
        if it.priority < 450
            && active_custom_goal_ids
                .iter()
                .any(|gid| it.description.contains(gid) || it.title.contains(gid))
        {
            it.priority = 450;
            let _ = broker
                .store()
                .upsert_intent(ActorRole::Runtime, "queue-hygiene", it);
        }
    }
}

/// The first finished intent that a new intent's handoff names by id. Planners are
/// told to dispatch continuations for `Exhausted` intents and routinely quote the id
/// in the description; linking it here means the capsule follows even when the model
/// forgets `parent_intent_id`.
fn auto_link_parent(
    state: Option<&holmes_kernel::CaseState>,
    intent_id: &str,
    title: &str,
    description: &str,
) -> Option<String> {
    let state = state?;
    let hay = format!("{title} {description}");
    hay.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
        .filter(|token| token.len() >= 6 && *token != intent_id)
        .find_map(|token| {
            state.intents.get(token).and_then(|target| {
                matches!(
                    target.status,
                    IntentStatus::Exhausted
                        | IntentStatus::Completed
                        | IntentStatus::Pruned
                        | IntentStatus::Merged
                )
                .then(|| token.to_string())
            })
        })
}

fn is_negative_non_vulnerability_finding(id: &str, title: &str) -> bool {
    let id_lc = id.to_ascii_lowercase();
    let title_lc = title.to_ascii_lowercase();
    id_lc.ends_with("-negative")
        || id_lc.contains("bounded-negative")
        || title_lc.contains("无 ato")
        || title_lc.contains("（无 ato）")
        || title_lc.contains("(no ato)")
        || title_lc.contains("确实被强校验")
        || title_lc.contains("not vulnerable")
        || title_lc.contains("不存在漏洞")
}

/// Convert any incoming JSON Array or Object map (filtering out `_comment` / `_login_contract`
/// metadata keys) into the canonical Web Console / `auth_diff_probe` JSON Array format, while
/// preserving existing non-overwritten roles in `existing_raw`!
pub(crate) fn merge_and_normalize_auth_profiles_value(
    existing_raw: Option<&str>,
    incoming: &Value,
) -> std::result::Result<Value, String> {
    fn value_to_entries(val: &Value) -> Vec<Value> {
        let mut out = Vec::new();
        match val {
            Value::Array(arr) => {
                for item in arr {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let Some(role) = obj
                        .get("role")
                        .or_else(|| obj.get("id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('_'))
                    else {
                        continue;
                    };
                    let id = obj
                        .get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(role);
                    let mut hdr_map = serde_json::Map::new();
                    if let Some(sub) = obj.get("headers").and_then(Value::as_object) {
                        for (k, v) in sub {
                            if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                                hdr_map.insert(k.clone(), Value::String(s.to_string()));
                            }
                        }
                    }
                    let mut hn = obj
                        .get("header_name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let mut hv = obj
                        .get("header_value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if (hn.is_empty() || hv.is_empty())
                        && let Some((first_k, first_v)) = hdr_map.iter().next()
                        && let Some(first_s) = first_v.as_str()
                    {
                        hn = first_k.clone();
                        hv = first_s.to_string();
                    }
                    if hn.is_empty() || hv.is_empty() {
                        continue;
                    }
                    hdr_map
                        .entry(hn.clone())
                        .or_insert_with(|| Value::String(hv.clone()));
                    let notes = obj
                        .get("notes")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    out.push(json!({
                        "id": id,
                        "role": role,
                        "header_name": hn,
                        "header_value": hv,
                        "headers": hdr_map,
                        "notes": notes,
                    }));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let role = k.trim();
                    if role.is_empty() || role.starts_with('_') {
                        continue;
                    }
                    if matches!(
                        role.to_ascii_lowercase().as_str(),
                        "profiles" | "roles" | "accounts"
                    ) && (v.is_object() || v.is_array())
                    {
                        out.extend(value_to_entries(v));
                        continue;
                    }
                    let mut hdr_map = serde_json::Map::new();
                    let mut notes = String::new();
                    if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                        hdr_map.insert("Cookie".into(), Value::String(s.to_string()));
                    } else if let Some(sub) = v.as_object() {
                        if let Some(n) = sub.get("notes").and_then(Value::as_str) {
                            notes = n.to_string();
                        }
                        if let Some(nested_hdrs) = sub.get("headers").and_then(Value::as_object) {
                            for (nhk, nhv) in nested_hdrs {
                                if let Some(s) = nhv.as_str().filter(|s| !s.trim().is_empty()) {
                                    hdr_map.insert(nhk.clone(), Value::String(s.to_string()));
                                }
                            }
                        }
                        if let (Some(hn), Some(hv)) = (
                            sub.get("header_name").and_then(Value::as_str),
                            sub.get("header_value").and_then(Value::as_str),
                        ) && !hn.trim().is_empty()
                            && !hv.trim().is_empty()
                        {
                            hdr_map.insert(
                                hn.trim().to_string(),
                                Value::String(hv.trim().to_string()),
                            );
                        }
                        for (hk, hv) in sub {
                            if hk.starts_with('_')
                                || matches!(
                                    hk.to_ascii_lowercase().as_str(),
                                    "id" | "role"
                                        | "notes"
                                        | "headers"
                                        | "header_name"
                                        | "header_value"
                                )
                            {
                                continue;
                            }
                            if let Some(s) = hv.as_str().filter(|s| !s.trim().is_empty()) {
                                hdr_map.insert(hk.clone(), Value::String(s.to_string()));
                            }
                        }
                    }
                    let Some((primary_k, primary_v)) = hdr_map
                        .get_key_value("Cookie")
                        .or_else(|| hdr_map.get_key_value("Authorization"))
                        .or_else(|| hdr_map.iter().next())
                    else {
                        continue;
                    };
                    let hn = primary_k.clone();
                    let hv = primary_v.as_str().unwrap_or_default().to_string();
                    out.push(json!({
                        "id": role,
                        "role": role,
                        "header_name": hn,
                        "header_value": hv,
                        "headers": hdr_map,
                        "notes": notes,
                    }));
                }
            }
            _ => {}
        }
        out
    }

    if !incoming.is_array() && !incoming.is_object() {
        return Err("`auth_profiles.json` must be a JSON array of role objects (or use `save_auth_profile`)".into());
    }
    let mut merged: Vec<Value> = existing_raw
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| value_to_entries(&v))
        .unwrap_or_default();

    for new_entry in value_to_entries(incoming) {
        let new_role = new_entry
            .get("role")
            .or_else(|| new_entry.get("id"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Some(pos) = merged.iter().position(|e| {
            e.get("role")
                .or_else(|| e.get("id"))
                .and_then(Value::as_str)
                .is_some_and(|r| r.eq_ignore_ascii_case(new_role))
        }) {
            merged[pos] = new_entry;
        } else {
            merged.push(new_entry);
        }
    }
    Ok(Value::Array(merged))
}

fn extract_mcp_json_payload(mcp_val: &Value) -> Option<Value> {
    if let Some(arr) = mcp_val.get("content").and_then(Value::as_array) {
        for item in arr {
            if let Some(txt) = item.get("text").and_then(Value::as_str)
                && let Ok(parsed) = serde_json::from_str::<Value>(txt)
            {
                return Some(parsed);
            }
        }
    }
    mcp_val.is_object().then(|| mcp_val.clone())
}

fn is_anonymous_noise_cookie_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    lc.contains("csrf")
        || lc.contains("xsrf")
        || lc.contains("anon")
        || lc.contains("guest")
        || lc.contains("locale")
        || lc.contains("lang")
        || lc.contains("theme")
        || lc.contains("pref")
        || lc == "uuid"
        || lc.ends_with("_uuid")
        || lc == "device_id"
        || lc == "deviceid"
        || lc.starts_with("_ga")
        || lc.starts_with("_gid")
        || lc.starts_with("hm_lvt")
}

fn is_login_or_blank_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("about:blank") {
        return true;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    let path_lc = parsed.path().to_ascii_lowercase();
    path_lc == "/login"
        || path_lc.ends_with("/login")
        || path_lc.contains("/login/")
        || path_lc == "/signin"
        || path_lc.ends_with("/signin")
        || path_lc.contains("/sso/login")
        || path_lc.contains("/auth/login")
}

/// Inspect Playwright `storage_state` saved by `chrome-hook` (`auth/<case_id>/<slot>.json`)
/// and sync in-scope session cookies / bearer tokens into `workspace/auth_profiles.json`
/// (grouped per domain so IdP/cross-subdomain cookies are not leaked across unrelated origins),
/// registering a verified `auth_session` Primitive ONLY when genuine post-login evidence exists (#15, #35.2)!
#[allow(clippy::too_many_arguments)]
fn sync_chrome_hook_session_to_case(
    broker: &RuntimeBroker,
    _ctx: &ToolContext,
    state: &holmes_kernel::CaseState,
    remote_tool: &str,
    slot: &str,
    main_res: &Value,
    persist_extra: Option<&Value>,
    exec_hashes: &BTreeSet<String>,
) -> Option<String> {
    let main_payload = extract_mcp_json_payload(main_res);
    let payload = persist_extra
        .and_then(extract_mcp_json_payload)
        .or_else(|| main_payload.clone())?;
    let primary_path = payload
        .get("primary")
        .and_then(Value::as_str)
        .or_else(|| payload.pointer("/persist/primary").and_then(Value::as_str))?;
    let raw_storage = std::fs::read_to_string(primary_path).ok()?;
    let storage: Value = serde_json::from_str(&raw_storage).ok()?;

    let current_page_url = main_payload
        .as_ref()
        .and_then(|p| {
            p.get("url")
                .or_else(|| p.get("final_url"))
                .or_else(|| p.pointer("/page/url"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    let current_page_host = url::Url::parse(current_page_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));

    // Group cookies by matched in-scope domain so cookies from distinct domains stay separated (#35.2).
    let mut cookies_by_domain: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut has_authenticated_cookie = false;
    if let Some(cookies) = storage.get("cookies").and_then(Value::as_array) {
        for c in cookies {
            let Some(name) = c
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(val) = c
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let raw_dom = c.get("domain").and_then(Value::as_str).unwrap_or("");
            let Some(matched_target_host) = cookie_domain_for_case(state, raw_dom) else {
                continue;
            };
            if !is_anonymous_noise_cookie_name(name) {
                let looks_jwt = val.split('.').count() == 3 && val.starts_with("eyJ");
                let lc_name = name.to_ascii_lowercase();
                let explicit_auth_cookie = matches!(
                    lc_name.as_str(),
                    "access_token"
                        | "id_token"
                        | "auth_token"
                        | "authtoken"
                        | "jwt"
                        | "sso_token"
                        | "ssosessionid"
                        | "remember_token"
                );
                let interactive_session_cookie = remote_tool == "browser_action"
                    && !is_login_or_blank_url(current_page_url)
                    && [
                        "sess", "sid", "token", "jwt", "sso", "auth", "ticket", "remember",
                    ]
                    .iter()
                    .any(|k| lc_name.contains(k));
                if looks_jwt || explicit_auth_cookie || interactive_session_cookie {
                    has_authenticated_cookie = true;
                }
            }
            let entry = cookies_by_domain.entry(matched_target_host).or_default();
            let pair = format!("{name}={val}");
            if !entry.contains(&pair) {
                entry.push(pair);
            }
        }
    }

    let mut bearer_by_domain: BTreeMap<String, String> = BTreeMap::new();
    if let Some(origins) = storage.get("origins").and_then(Value::as_array) {
        for orig in origins {
            let orig_str = orig.get("origin").and_then(Value::as_str).unwrap_or("");
            let Ok(parsed_orig) = url::Url::parse(orig_str) else {
                continue;
            };
            let host = parsed_orig.host_str().unwrap_or("");
            let port = parsed_orig.port_or_known_default();
            if host.is_empty()
                || (!state.is_network_in_scope(host, port)
                    && cookie_domain_for_case(state, host).is_none())
            {
                continue;
            }
            let host_lc = host.to_ascii_lowercase();
            if let Some(ls) = orig.get("localStorage").and_then(Value::as_array) {
                for item in ls {
                    let k = item.get("name").and_then(Value::as_str).unwrap_or("");
                    let v = item
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .trim();
                    if v.is_empty() || v.len() > 4096 {
                        continue;
                    }
                    let kl = k.to_ascii_lowercase();
                    if !kl.contains("csrf")
                        && !kl.contains("xsrf")
                        && !bearer_by_domain.contains_key(&host_lc)
                        && (kl == "token"
                            || kl == "jwt"
                            || kl == "access_token"
                            || kl == "id_token"
                            || kl == "authorization"
                            || kl == "ssosessionid"
                            || kl.ends_with("_token")
                            || kl.ends_with("authtoken"))
                    {
                        bearer_by_domain.insert(host_lc.clone(), v.to_string());
                    }
                }
            }
        }
    }

    if cookies_by_domain.is_empty() && bearer_by_domain.is_empty() {
        return None;
    }

    let clean_slot: String = slot
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let clean_slot = if clean_slot.is_empty() {
        "a".to_string()
    } else {
        clean_slot
    };

    let mut all_domains: BTreeSet<String> = cookies_by_domain.keys().cloned().collect();
    all_domains.extend(bearer_by_domain.keys().cloned());
    let primary_domain = current_page_host
        .as_ref()
        .and_then(|ph| {
            all_domains
                .iter()
                .find(|d| *d == ph || ph.ends_with(&format!(".{d}")))
                .cloned()
        })
        .or_else(|| all_domains.iter().next().cloned())?;

    let primary_profile_id = format!("browser_{clean_slot}");
    let mut entries = Vec::new();
    for dom in &all_domains {
        let is_primary = dom == &primary_domain;
        let prof_id = if is_primary {
            primary_profile_id.clone()
        } else {
            format!(
                "browser_{clean_slot}_{}",
                sanitize_slug_id(dom, "host").replace('-', "_")
            )
        };
        let mut hdr_map = serde_json::Map::new();
        let mut primary_hn = "Cookie".to_string();
        let mut primary_hv = String::new();
        if let Some(pairs) = cookies_by_domain.get(dom)
            && !pairs.is_empty()
        {
            let joined = pairs.join("; ");
            primary_hv = joined.clone();
            hdr_map.insert("Cookie".into(), json!(joined));
        }
        if let Some(tok) = bearer_by_domain.get(dom) {
            let auth_val = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
                tok.clone()
            } else {
                format!("Bearer {tok}")
            };
            if primary_hv.is_empty() {
                primary_hn = "Authorization".into();
                primary_hv = auth_val.clone();
            }
            hdr_map.insert("Authorization".into(), json!(auth_val));
        }
        if primary_hv.is_empty() {
            continue;
        }
        let mut dom_origins: Vec<String> = Vec::new();
        if let Some(po) = holmes_runtime::normalize_origin_entry(current_page_url)
            && po.contains(dom)
        {
            dom_origins.push(po);
        }
        if let Some(origins_arr) = storage.get("origins").and_then(Value::as_array) {
            for orig in origins_arr {
                if let Some(os) = orig.get("origin").and_then(Value::as_str)
                    && let Some(no) = holmes_runtime::normalize_origin_entry(os)
                    && no.contains(dom)
                    && !dom_origins.contains(&no)
                {
                    dom_origins.push(no);
                }
            }
        }
        entries.push(json!({
            "id": prof_id,
            "role": prof_id,
            "domain": dom,
            "allowed_origins": dom_origins,
            "source": "chrome-hook",
            "header_name": primary_hn,
            "header_value": primary_hv,
            "headers": hdr_map,
            "notes": format!("Auto-synced from bundled chrome-hook slot '{clean_slot}' for domain '{dom}'")
        }));
    }
    if entries.is_empty() {
        return None;
    }

    // Upsert into externalized Case vault (`vault/auth_profiles.json`) + redacted workspace projection!
    let incoming_entry = Value::Array(entries);
    if let Ok(pretty) = serde_json::to_string_pretty(&incoming_entry) {
        let _ = broker.write_vault_auth_profiles(
            ActorRole::Runtime,
            "chrome-hook-sync",
            &pretty,
            false,
        );
    }

    // Only emit a verified `auth_session` Primitive (which wakes Parked post-auth intents) when
    // genuine authenticated evidence is present (#35.2)!
    let is_genuinely_authenticated = !bearer_by_domain.is_empty() || has_authenticated_cookie;
    if is_genuinely_authenticated {
        let mut prim_hashes = exec_hashes.clone();
        if prim_hashes.is_empty()
            && let Ok(meta) = broker.store().store_artifact(
                ActorRole::Runtime,
                "chrome-hook-sync",
                "application/json",
                format!("auth_session:{primary_profile_id}"),
                raw_storage.as_bytes(),
            )
        {
            prim_hashes.insert(meta.hash);
        }
        if !prim_hashes.is_empty() {
            let prim_id = format!("prim-browser-session-{clean_slot}");
            let prim_target = if all_domains.len() > 1 {
                "*".to_string()
            } else {
                primary_domain
            };
            let _ = broker.store().record_primitive(
                ActorRole::Runtime,
                "chrome-hook-sync",
                Primitive {
                    id: prim_id,
                    kind: "auth_session".into(),
                    target: prim_target,
                    summary: format!(
                        "Live authenticated browser session synced from chrome-hook slot '{clean_slot}' into `auth_profiles.json` role `{primary_profile_id}`"
                    ),
                    conditions: Vec::new(),
                    artifact_hashes: prim_hashes,
                    reusable_tool_id: None,
                    verified: true,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                },
            );
        }
    }

    Some(primary_profile_id)
}

/// Match a cookie `Domain` attribute (including parent-domain `.example.com` cookies and
/// non-80/443 `HostPort` / `Cidr` targets) against authorized Case Scope (#15).
fn cookie_domain_for_case(state: &holmes_kernel::CaseState, raw_domain: &str) -> Option<String> {
    let trimmed = raw_domain.trim();
    let dom = trimmed.trim_start_matches('.').to_ascii_lowercase();
    if dom.is_empty() {
        return None;
    }
    if state.is_network_in_scope(&dom, None)
        || state.is_network_in_scope(&dom, Some(80))
        || state.is_network_in_scope(&dom, Some(443))
    {
        return Some(dom);
    }

    let check_spec = |spec: &TargetSpec| -> Option<String> {
        match spec {
            TargetSpec::WebOrigin { origin, .. } => {
                let u = url::Url::parse(origin).ok()?;
                let th = u.host_str()?.to_ascii_lowercase();
                if th == dom || th.ends_with(&format!(".{dom}")) {
                    Some(th)
                } else {
                    None
                }
            }
            TargetSpec::DomainWildcard {
                pattern,
                exclude_hosts,
                ..
            } => {
                let base = pattern.trim().trim_start_matches("*.").to_ascii_lowercase();
                let excluded = exclude_hosts.iter().any(|ex| {
                    let ex_lc = ex.trim().to_ascii_lowercase();
                    if let Some(suf) = ex_lc.strip_prefix("*.") {
                        dom == suf || dom.ends_with(&format!(".{suf}"))
                    } else {
                        dom == ex_lc
                    }
                });
                if excluded {
                    return None;
                }
                if dom == base
                    || dom.ends_with(&format!(".{base}"))
                    || base.ends_with(&format!(".{dom}"))
                {
                    Some(base)
                } else {
                    None
                }
            }
            TargetSpec::HostPort { host, .. } => {
                let th = host.trim().to_ascii_lowercase();
                if th == dom || th.ends_with(&format!(".{dom}")) {
                    Some(th)
                } else {
                    None
                }
            }
            TargetSpec::Cidr { .. } => {
                if state.is_network_in_scope(&dom, None) {
                    Some(dom.clone())
                } else {
                    None
                }
            }
            _ => None,
        }
    };

    for spec in state.targets.values() {
        if let Some(matched) = check_spec(spec) {
            return Some(matched);
        }
    }
    for asset in state.discovered_assets.values() {
        if asset.status == AssetPromotionStatus::Promoted
            && let Some(matched) = check_spec(&asset.target)
        {
            return Some(matched);
        }
    }
    None
}

/// Veteran 1-call Web/SPA Triage: Soft-404 canary baseline, WAF/stack fingerprint,
/// exposed `.js.map` SourceMap detection, and JS bundle API/secret extraction.
async fn execute_web_surface_probe(
    broker: &RuntimeBroker,
    ctx: &ToolContext,
    args: &Value,
) -> std::result::Result<Value, String> {
    let raw_origin = req_str(args, "origin")?;
    let normalized = if raw_origin.starts_with("http://") || raw_origin.starts_with("https://") {
        raw_origin
    } else {
        format!("https://{}", raw_origin.trim_start_matches('/'))
    };
    let base_url = url::Url::parse(&normalized).map_err(|e| format!("invalid origin URL: {e}"))?;
    let origin_str = match base_url.port() {
        Some(p) => format!(
            "{}://{}:{}",
            base_url.scheme(),
            base_url.host_str().unwrap_or(""),
            p
        ),
        None => format!(
            "{}://{}",
            base_url.scheme(),
            base_url.host_str().unwrap_or("")
        ),
    };
    let probe_role = opt_str(args, "auth_profile");
    let mut base_headers = BTreeMap::new();
    if let Some(prof) = &probe_role {
        apply_auth_profile_for_url(broker, prof, &origin_str, &mut base_headers)?;
    }
    let max_scripts = args
        .get("max_scripts")
        .and_then(Value::as_u64)
        .unwrap_or(6)
        .clamp(1, 12) as usize;
    let max_dynamic_chunks = args
        .get("max_dynamic_chunks")
        .and_then(Value::as_u64)
        .unwrap_or(12)
        .clamp(0, 24) as usize;

    // 1. Fetch `/` (follow in-scope redirects to catch SSO portals).
    let root_res = broker
        .http_request(
            ctx.actor,
            &ctx.actor_id,
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_str}/"),
                headers: base_headers.clone(),
                body: None,
                timeout_secs: Some(15),
                intent_id: ctx.active_intent_id.clone(),
                session_slot: None,
                follow_redirects: true,
                auth_role: probe_role.clone(),
            },
        )
        .await
        .map_err(|e| e.to_string())?;

    // 2. Fetch random canary paths to fingerprint SPA Soft-404 catch-all behavior!
    let canary_slug = &Uuid::new_v4().simple().to_string()[..8];
    let canary_web = broker
        .http_request(
            ctx.actor,
            &ctx.actor_id,
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_str}/holmes-canary-404-{canary_slug}"),
                headers: base_headers.clone(),
                body: None,
                timeout_secs: Some(10),
                intent_id: ctx.active_intent_id.clone(),
                session_slot: None,
                follow_redirects: false,
                auth_role: probe_role.clone(),
            },
        )
        .await
        .ok();
    let canary_api = broker
        .http_request(
            ctx.actor,
            &ctx.actor_id,
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_str}/api/holmes-canary-404-{canary_slug}"),
                headers: base_headers.clone(),
                body: None,
                timeout_secs: Some(10),
                intent_id: ctx.active_intent_id.clone(),
                session_slot: None,
                follow_redirects: false,
                auth_role: probe_role.clone(),
            },
        )
        .await
        .ok();

    let spa_catch_all_200 = canary_web.as_ref().is_some_and(|c| {
        c.status == 200
            && (c.soft_404_hint.is_some()
                || root_res.body_len.abs_diff(c.body_len) <= (root_res.body_len / 5).max(128))
    });

    // 3. Extract tech stack, SSO redirect hints, and `<script src="...">` bundles.
    let mut tech_stack = BTreeSet::new();
    for (hk, hv) in &root_res.headers {
        let kl = hk.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "server" | "x-powered-by" | "via" | "x-aspnet-version"
        ) && !hv.trim().is_empty()
        {
            tech_stack.insert(format!("{hk}: {}", hv.lines().next().unwrap_or("")));
        }
    }
    for ck in &root_res.set_cookies {
        let cl = ck.to_ascii_lowercase();
        if cl.contains("shiro") {
            tech_stack.insert("Apache Shiro (check RememberMe key)".into());
        } else if cl.contains("jsessionid") {
            tech_stack.insert("Java Servlet / Spring".into());
        } else if cl.contains("phpsessid") {
            tech_stack.insert("PHP".into());
        } else if cl.contains("laravel") {
            tech_stack.insert("Laravel".into());
        }
    }

    let script_re =
        regex::Regex::new(r#"(?i)<script[^>]+src=["']([^"']+\.js(?:\?[^"']*)?)["']"#).unwrap();
    let route_re = regex::Regex::new(
        r#"["'`](/(?:api|v1|v2|v3|admin|manage|internal|graphql|oauth|sso|auth|user|users|account|accounts|order|orders|project|projects|org|orgs|organization|organizations|team|teams|dataset|datasets|billing|subscription|subscriptions|invite|invites|join|reset-password|run|runs|template|templates|radar|radars|webhook|webhooks|key|keys|token|tokens|export|import|upload|download|file|files|actuator|swagger|openapi|system|tenant|tenants|role|roles|config|debug)(?:[a-zA-Z0-9_./{}\-:]|\$\{[^}`"'\s]{1,40}\})*)["'`]"#,
    )
    .unwrap();
    let url_re =
        regex::Regex::new(r#"https?://[a-zA-Z0-9.-]+(?::\d+)?(?:/[a-zA-Z0-9_./-]*)?"#).unwrap();
    let signer_re = regex::Regex::new(
        r#"(?i)\b(x-sign|x-signature|x-token|x-access-token|x-csrf-token|appsecret|appkey|secretkey|jsencrypt|cryptojs|hmacsha256)\b"#,
    )
    .unwrap();
    let secret_re = regex::Regex::new(
        r#"(?:AKIA[0-9A-Z]{16}|LTAI[a-zA-Z0-9]{12,24}|eyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{10,})"#,
    )
    .unwrap();

    const MAX_BUNDLE_SCAN_BYTES: usize = 5 * 1024 * 1024;
    const MAX_TOTAL_CORPUS_BYTES: usize = 6 * 1024 * 1024;
    const MAX_INLINE_SOURCEMAP_BUDGET: usize = 512 * 1024;

    let mut combined_corpus =
        load_http_artifact_body(broker, &root_res.artifact_hash, MAX_BUNDLE_SCAN_BYTES)
            .unwrap_or_else(|| root_res.body_preview.clone());
    let mut manifest_script_urls = Vec::new();
    let mut app_script_urls = Vec::new();
    let mut skipped_runtime_shells = Vec::new();
    let effective_base = root_res
        .final_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .unwrap_or_else(|| base_url.clone());

    let mut has_next_dev_assets = combined_corpus.contains("/_next/static/development/");
    for cap in script_re.captures_iter(&combined_corpus) {
        if let Some(src) = cap.get(1).map(|m| m.as_str())
            && let Ok(joined) = effective_base.join(src)
        {
            let u = joined.to_string();
            if u.contains("/_next/static/development/") {
                has_next_dev_assets = true;
            }
            if is_runtime_shell_script(&u) {
                if !skipped_runtime_shells.contains(&u) {
                    skipped_runtime_shells.push(u);
                }
                continue;
            }
            if is_manifest_script(&u) {
                if !manifest_script_urls.contains(&u) {
                    manifest_script_urls.push(u);
                }
            } else if !app_script_urls.contains(&u) {
                app_script_urls.push(u);
            }
        }
    }

    // Prioritize manifest/runtime scripts first (for 2nd-hop chunk discovery) without letting
    // them starve entry app bundles.
    let mut hop1_urls: Vec<String> = Vec::new();
    for u in manifest_script_urls.into_iter().take(4) {
        hop1_urls.push(u);
    }
    for u in app_script_urls.into_iter().take(max_scripts) {
        if !hop1_urls.contains(&u) {
            hop1_urls.push(u);
        }
    }

    let mut inspected_scripts = Vec::new();
    let mut hop1_bodies: Vec<(String, String)> = Vec::new();
    let mut exposed_sourcemaps = Vec::new();
    let mut artifact_hashes = vec![root_res.artifact_hash.clone()];
    let mut inline_sourcemap_budget = MAX_INLINE_SOURCEMAP_BUDGET;
    let mut waf_halted = root_res.waf_warning.is_some() || root_res.status == 429;
    let mut external_map_probes = 0usize;

    for js_url in &hop1_urls {
        if waf_halted {
            break;
        }
        if let Ok(js_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: js_url.clone(),
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
                },
            )
            .await
        {
            if js_res.waf_warning.is_some() || js_res.status == 429 {
                waf_halted = true;
                break;
            }
            if js_res.status == 200 && js_res.soft_404_hint.is_none() {
                inspected_scripts.push(js_url.clone());
                artifact_hashes.push(js_res.artifact_hash.clone());
                let js_body =
                    load_http_artifact_body(broker, &js_res.artifact_hash, MAX_BUNDLE_SCAN_BYTES)
                        .unwrap_or_else(|| js_res.body_preview.clone());
                let non_vendor_js = strip_webpack_vendor_eval_lines(&js_body);
                if combined_corpus.len() < MAX_TOTAL_CORPUS_BYTES {
                    let remain = MAX_TOTAL_CORPUS_BYTES - combined_corpus.len();
                    combined_corpus.push('\n');
                    combined_corpus.push_str(&clip_utf8_bytes(&non_vendor_js, remain));
                }

                if inline_sourcemap_budget > 0 {
                    let inline_maps =
                        extract_inline_sourcemap_sources(&js_body, &mut inline_sourcemap_budget);
                    if !inline_maps.sources_text.is_empty() {
                        combined_corpus.push('\n');
                        combined_corpus.push_str(&inline_maps.sources_text);
                    }
                    if inline_maps.map_count > 0 && exposed_sourcemaps.len() < 12 {
                        exposed_sourcemaps.push(json!({
                            "map_url": format!("{js_url}#inline-sourcemap"),
                            "inline_maps": inline_maps.map_count,
                            "extracted_source_files": inline_maps.source_names,
                            "artifact_hash": js_res.artifact_hash,
                        }));
                    }
                }
                hop1_bodies.push((js_url.clone(), non_vendor_js));

                // Check `.map` SourceMap exposure on up to 2 primary non-manifest app bundles.
                if !is_manifest_script(js_url) && external_map_probes < 2 {
                    external_map_probes += 1;
                    let clean_js = js_url.split('?').next().unwrap_or(js_url);
                    let map_url = format!("{clean_js}.map");
                    if let Ok(map_res) = broker
                        .http_request(
                            ctx.actor,
                            &ctx.actor_id,
                            HttpProbeRequest {
                                method: "GET".into(),
                                url: map_url.clone(),
                                headers: base_headers.clone(),
                                body: None,
                                timeout_secs: Some(10),
                                intent_id: ctx.active_intent_id.clone(),
                                session_slot: None,
                                follow_redirects: false,
                                auth_role: probe_role.clone(),
                            },
                        )
                        .await
                        && map_res.status == 200
                        && map_res.soft_404_hint.is_none()
                        && map_res.body_preview.trim_start().starts_with('{')
                        && map_res.body_preview.contains("\"sources\"")
                    {
                        exposed_sourcemaps.push(json!({
                            "map_url": map_url,
                            "bytes": map_res.body_len,
                            "artifact_hash": map_res.artifact_hash,
                        }));
                    }
                }
            }
        }
    }

    // 2nd-hop dynamic chunk discovery & bounded fetch (#86):
    // Dynamically reads Next.js `_devPagesManifest.json` / `_buildManifest.js`, Webpack chunk
    // hash tables, and Vite ESM imports, joins same-origin URLs, and fetches highest-value
    // business chunks through RuntimeBroker (respecting Scope, deny_rules, rate limit, and WAF).
    let mut dev_pages_manifest_body: Option<String> = None;
    if has_next_dev_assets && !waf_halted && max_dynamic_chunks > 0 {
        let dev_manifest_url =
            format!("{origin_str}/_next/static/development/_devPagesManifest.json");
        if let Ok(m_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: dev_manifest_url,
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(10),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
                },
            )
            .await
        {
            if m_res.waf_warning.is_some() || m_res.status == 429 {
                waf_halted = true;
            } else if m_res.status == 200 && m_res.soft_404_hint.is_none() {
                artifact_hashes.push(m_res.artifact_hash.clone());
                let body = load_http_artifact_body(broker, &m_res.artifact_hash, 128 * 1024)
                    .unwrap_or_else(|| m_res.body_preview.clone());
                dev_pages_manifest_body = Some(body);
            }
        }
    }

    let already_fetched: BTreeSet<String> = inspected_scripts.iter().cloned().collect();
    let discovered_dynamic_chunks = discover_dynamic_frontend_chunks(
        &effective_base,
        &origin_str,
        &hop1_bodies,
        dev_pages_manifest_body.as_deref(),
        &already_fetched,
    );
    let mut inspected_dynamic_chunks = Vec::new();
    for chunk_url in discovered_dynamic_chunks.iter().take(max_dynamic_chunks) {
        if waf_halted {
            break;
        }
        if let Ok(ch_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: chunk_url.clone(),
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
                },
            )
            .await
        {
            if ch_res.waf_warning.is_some() || ch_res.status == 429 {
                waf_halted = true;
                break;
            }
            if ch_res.status == 200 && ch_res.soft_404_hint.is_none() {
                inspected_dynamic_chunks.push(chunk_url.clone());
                artifact_hashes.push(ch_res.artifact_hash.clone());
                let ch_body =
                    load_http_artifact_body(broker, &ch_res.artifact_hash, MAX_BUNDLE_SCAN_BYTES)
                        .unwrap_or_else(|| ch_res.body_preview.clone());
                let non_vendor_ch = strip_webpack_vendor_eval_lines(&ch_body);
                if combined_corpus.len() < MAX_TOTAL_CORPUS_BYTES {
                    let remain = MAX_TOTAL_CORPUS_BYTES - combined_corpus.len();
                    combined_corpus.push('\n');
                    combined_corpus.push_str(&clip_utf8_bytes(&non_vendor_ch, remain));
                }
                if inline_sourcemap_budget > 0 {
                    let inline_maps =
                        extract_inline_sourcemap_sources(&ch_body, &mut inline_sourcemap_budget);
                    if !inline_maps.sources_text.is_empty() {
                        combined_corpus.push('\n');
                        combined_corpus.push_str(&inline_maps.sources_text);
                    }
                    if inline_maps.map_count > 0 && exposed_sourcemaps.len() < 12 {
                        exposed_sourcemaps.push(json!({
                            "map_url": format!("{chunk_url}#inline-sourcemap"),
                            "inline_maps": inline_maps.map_count,
                            "extracted_source_files": inline_maps.source_names,
                            "artifact_hash": ch_res.artifact_hash,
                        }));
                    }
                }
            }
        }
    }

    let mut api_routes = BTreeSet::new();
    for cap in route_re.captures_iter(&combined_corpus) {
        if let Some(raw) = cap.get(1).map(|m| m.as_str())
            && let Some(norm) = normalize_discovered_route(raw)
            && api_routes.len() < 160
        {
            api_routes.insert(norm);
        }
    }

    // Harvest concrete HTTP verb + route + body parameter / enum hints + call-site target origin
    // from JS & SourceMap call sites, and append detected frontend API base prefixes (`#85`, `#86`, `#87`, `#89`).
    let detected_api_prefixes = extract_api_base_prefixes(&combined_corpus);
    let (_, declared_base_origins) = extract_declared_api_base_origins(&combined_corpus);
    let raw_contracts = extract_frontend_api_contracts(&combined_corpus);
    let api_contracts = expand_contracts_with_api_prefixes(raw_contracts, &detected_api_prefixes);
    if !detected_api_prefixes.is_empty() {
        let base_routes: Vec<String> = api_routes.iter().cloned().collect();
        for r in base_routes {
            if !is_already_api_prefixed_route(&r) {
                for prefix in &detected_api_prefixes {
                    if api_routes.len() < 192 {
                        api_routes.insert(format!("{prefix}{r}"));
                    }
                }
            }
        }
    }
    for c in &api_contracts {
        if api_routes.len() < 192 {
            api_routes.insert(c.path.clone());
        }
    }
    let api_call_anchor_windows = extract_api_anchor_windows(&combined_corpus);

    let base_host = base_url.host_str().unwrap_or("");
    let is_ip_host = base_host.parse::<std::net::IpAddr>().is_ok();
    let root_domain: String = if is_ip_host {
        base_host.to_string()
    } else {
        let parts: Vec<&str> = base_host.split('.').collect();
        if parts.len() >= 2 {
            parts[parts.len() - 2..].join(".")
        } else {
            base_host.to_string()
        }
    };
    let dot_root_domain = format!(".{root_domain}");
    let mut related_origins = BTreeSet::new();
    for m in url_re.find_iter(&combined_corpus) {
        if let Ok(u) = url::Url::parse(m.as_str())
            && let Some(h) = u.host_str()
            && !root_domain.is_empty()
            && (if is_ip_host {
                h == root_domain
            } else {
                h == root_domain || h.ends_with(&dot_root_domain)
            })
            && related_origins.len() < 30
        {
            let orig = match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), h, p),
                None => format!("{}://{}", u.scheme(), h),
            };
            related_origins.insert(orig);
        }
    }

    let state_snapshot = broker.store().read_arc().ok();
    let is_in_scope_origin = |candidate: &str| -> bool {
        if candidate.eq_ignore_ascii_case(&origin_str) {
            return true;
        }
        let Some(state) = state_snapshot.as_ref() else {
            return false;
        };
        if state.targets.values().any(|t| match t {
            TargetSpec::WebOrigin { origin, .. } => holmes_kernel::normalize_web_origin_url(origin)
                .as_deref()
                .unwrap_or_else(|| origin.trim_end_matches('/'))
                .eq_ignore_ascii_case(candidate),
            _ => false,
        }) {
            return true;
        }
        if let Ok(u) = url::Url::parse(candidate)
            && let Some(h) = u.host_str()
        {
            return state.is_network_in_scope(h, u.port_or_known_default());
        }
        false
    };
    let in_scope_declared_bases: Vec<String> = declared_base_origins
        .iter()
        .filter(|o| is_in_scope_origin(o))
        .cloned()
        .collect();

    let is_banned = |target_origin: &str, route: &str| -> bool {
        let Some(state) = state_snapshot.as_ref() else {
            return false;
        };
        url::Url::parse(target_origin)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .is_some_and(|host| state.policy.denied_by(&host, route).is_some())
    };

    let mut discovered: Vec<EndpointObservation> = Vec::new();
    let mut seen_obs: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut push_discovered = |target_origin: &str, method: &str, route: &str| {
        if discovered.len() >= 320
            || !route.starts_with('/')
            || route.chars().any(char::is_whitespace)
            || holmes_kernel::is_static_asset_path(route)
            || is_banned(target_origin, route)
        {
            return;
        }
        let template = endpoint_path_template(route);
        if !seen_obs.insert((
            target_origin.to_string(),
            method.to_string(),
            template.clone(),
        )) {
            return;
        }
        let observation = EndpointObservation {
            method: method.into(),
            origin: target_origin.into(),
            path: route.into(),
            path_template: template,
            role: "none".into(),
            vector: String::new(),
            status: None,
            signal: EndpointSignal::Discovered,
            content_type: None,
            body_len: 0,
            actor: ctx.actor,
            execution_id: None,
            artifact_hash: None,
            intent_id: ctx.active_intent_id.clone(),
            on_wire: false,
            observed_at_ms: now_ms(),
            req_header_names: BTreeSet::new(),
            req_body_keys: BTreeSet::new(),
            response_envelope_deny_hint: false,
        };
        if observation.validate().is_ok() {
            discovered.push(observation);
        }
    };

    // Declaration-first origin binding (`#87` Item 4.1, `#89.5d`):
    // - Contracts bound via explicit URL, `${BASE_URL}`, or HTTP client wrapper (`axios`/`fetcher`/`apiFetch`)
    //   register ONLY to that target origin (when in scope);
    // - Bare browser `fetch("/...")` and frontend-local routes (`target_origin == None`) stay on `origin_str`
    //   instead of being hijacked onto an external API host!
    let contract_templates: BTreeSet<String> = api_contracts
        .iter()
        .map(|c| endpoint_path_template(&c.path))
        .collect();
    for contract in &api_contracts {
        let dest_orig = contract
            .target_origin
            .as_deref()
            .filter(|o| is_in_scope_origin(o))
            .unwrap_or(origin_str.as_str());
        push_discovered(dest_orig, &contract.method, &contract.path);
    }
    for route in &api_routes {
        let tmpl = endpoint_path_template(route);
        if contract_templates.contains(&tmpl) {
            continue;
        }
        let is_fe_local = route.starts_with("/_next/") || route.starts_with("/__nextjs");
        let matches_api_prefix = !is_fe_local
            && !detected_api_prefixes.is_empty()
            && detected_api_prefixes
                .iter()
                .any(|p| route == p || route.starts_with(&format!("{p}/")));
        let route_dest = if matches_api_prefix && in_scope_declared_bases.len() == 1 {
            in_scope_declared_bases[0].as_str()
        } else {
            origin_str.as_str()
        };
        push_discovered(route_dest, EndpointCoverageNode::DISCOVERED_METHOD, route);
    }
    if !discovered.is_empty() {
        let _ = broker.store().append_latest(
            ctx.actor,
            &ctx.actor_id,
            Event::EndpointsObserved {
                observations: discovered,
                source: "discovered".into(),
            },
        );
    }

    let mut auth_and_signing_hints = BTreeSet::new();
    for cap in signer_re.captures_iter(&combined_corpus) {
        if let Some(m) = cap.get(1) {
            auth_and_signing_hints.insert(m.as_str().to_string());
        }
    }

    let mut potential_secrets = BTreeSet::new();
    for m in secret_re.find_iter(&combined_corpus) {
        if potential_secrets.len() < 15 {
            potential_secrets.insert(m.as_str().chars().take(80).collect::<String>());
        }
    }

    let extracted_api_contracts_json: Vec<Value> = api_contracts
        .iter()
        .take(64)
        .map(|c| {
            let resolved_origin = c
                .target_origin
                .as_deref()
                .filter(|o| is_in_scope_origin(o))
                .unwrap_or(origin_str.as_str());
            json!({
                "method": c.method,
                "path": c.path,
                "path_template": endpoint_path_template(&c.path),
                "target_origin": resolved_origin,
                "body_keys": c.body_keys,
                "enum_hints": c.enum_hints,
            })
        })
        .collect();

    // Optional gated CORS origin-reflection baseline probe via `RuntimeBroker` (`#84` Step 3):
    // strictly traverses Risk Gate #1 (Scope, deny_rules, rate_limit_ms, and EgressProxy/upstream_proxy).
    let cors_baseline = if args
        .get("check_cors")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let canary_origin = "https://cors-canary.holmes.invalid";
        let mut cors_headers = base_headers.clone();
        cors_headers.insert("Origin".into(), canary_origin.into());
        match broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin_str}/"),
                    headers: cors_headers,
                    body: None,
                    timeout_secs: Some(10),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
                },
            )
            .await
        {
            Ok(cors_res) => {
                artifact_hashes.push(cors_res.artifact_hash.clone());
                let acao = cors_res
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
                    .map(|(_, v)| v.trim().to_string());
                let acac = cors_res
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-credentials"))
                    .map(|(_, v)| v.trim().to_string());
                let credentialed_reflection = acao
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case(canary_origin))
                    && acac
                        .as_deref()
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                Some(json!({
                    "probed_origin_header": canary_origin,
                    "access_control_allow_origin": acao,
                    "access_control_allow_credentials": acac,
                    "credentialed_origin_reflection": credentialed_reflection,
                    "recommended_granularity": if credentialed_reflection { Some("origin_config") } else { None },
                    "recommended_root_cause_key": if credentialed_reflection {
                        Some(format!("origin://{origin_str}#cors-credentialed-reflection"))
                    } else {
                        None
                    },
                    "artifact_hash": cors_res.artifact_hash,
                }))
            }
            Err(err) => Some(json!({ "error": err.to_string() })),
        }
    } else {
        None
    };

    let mut report = json!({
        "origin": origin_str,
        "root_status": root_res.status,
        "final_url": root_res.final_url,
        "redirect_location": root_res.redirect_location,
        "waf_warning": root_res.waf_warning,
        "waf_halted": waf_halted,
        "spa_catch_all_200": spa_catch_all_200,
        "soft_404_baseline": {
            "web_canary_status": canary_web.as_ref().map(|c| c.status),
            "web_canary_len": canary_web.as_ref().map(|c| c.body_len),
            "api_canary_status": canary_api.as_ref().map(|c| c.status),
            "api_canary_len": canary_api.as_ref().map(|c| c.body_len),
            "guidance": if spa_catch_all_200 {
                "CRITICAL: Frontend SPA catch-all returns HTTP 200 HTML shell on random paths! Ignore HTML 200 responses near canary length; only trust JSON/API responses or distinct status/body."
            } else {
                "Random canary did NOT return a catch-all 200 HTML shell."
            }
        },
        "tech_stack": tech_stack,
        "inspected_js_bundles": inspected_scripts,
        "skipped_runtime_shells": skipped_runtime_shells,
        "discovered_dynamic_chunks": discovered_dynamic_chunks,
        "inspected_dynamic_chunks": inspected_dynamic_chunks,
        "detected_api_prefixes": detected_api_prefixes,
        "declared_api_base_origins": declared_base_origins,
        "exposed_sourcemaps": exposed_sourcemaps,
        "extracted_api_routes": api_routes,
        "extracted_api_contracts": extracted_api_contracts_json,
        "api_call_anchor_windows": api_call_anchor_windows,
        "related_in_domain_origins": related_origins,
        "auth_and_signing_hints": auth_and_signing_hints,
        "potential_hardcoded_secrets": potential_secrets,
        "available_auth_profiles": list_auth_profile_names(broker),
        "evidence_artifact_hashes": artifact_hashes,
    });
    if let Some(cb) = cors_baseline
        && let Value::Object(ref mut map) = report
    {
        map.insert("cors_baseline".into(), cb);
    }

    if let Ok(bytes) = serde_json::to_vec_pretty(&report)
        && let Ok(meta) = broker.store().store_artifact(
            ctx.actor,
            &ctx.actor_id,
            "application/json",
            format!("web_surface_probe {origin_str}"),
            &bytes,
        )
        && let Value::Object(mut map) = report
    {
        map.insert("summary_artifact_hash".into(), Value::String(meta.hash));
        return Ok(Value::Object(map));
    }

    Ok(report)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrontendApiContract {
    pub method: String,
    pub path: String,
    pub target_origin: Option<String>,
    pub body_keys: BTreeSet<String>,
    pub enum_hints: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InlineSourceMapExtraction {
    pub map_count: usize,
    pub source_names: Vec<String>,
    pub sources_text: String,
}

fn load_http_artifact_body(
    broker: &RuntimeBroker,
    artifact_hash: &str,
    max_bytes: usize,
) -> Option<String> {
    let raw = broker.store().read_artifact(artifact_hash).ok()?;
    let val: Value = serde_json::from_slice(&raw).ok()?;
    let body = val.pointer("/response/body")?.as_str()?;
    Some(clip_utf8_bytes(body, max_bytes))
}

fn decode_base64_bounded(input: &str, max_out_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4 * 3).min(max_out_bytes));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= max_out_bytes {
                break;
            }
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Detect and bounded-decode inline base64 SourceMaps embedded in JS bundles
/// (e.g. Next.js / Webpack dev `eval(...//# sourceMappingURL=data:application/json;...base64,...)`).
/// Vendor `node_modules/` / `webpack/` modules never consume the non-vendor `app_maps_scanned` quota (`#87`).
pub(crate) fn extract_inline_sourcemap_sources(
    js_body: &str,
    remaining_budget: &mut usize,
) -> InlineSourceMapExtraction {
    const MARKER: &str = "sourceMappingURL=data:application/json";
    const MAX_APP_MAPS_PER_BUNDLE: usize = 256;
    const MAX_TOTAL_MAPS_VISITED: usize = 4096;
    const MAX_SINGLE_MAP_DECODE_BYTES: usize = 192 * 1024;

    let mut result = InlineSourceMapExtraction::default();
    let mut app_maps_scanned = 0usize;
    let mut total_visited = 0usize;
    let mut search_from = 0usize;
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    while app_maps_scanned < MAX_APP_MAPS_PER_BUNDLE
        && total_visited < MAX_TOTAL_MAPS_VISITED
        && *remaining_budget > 0
        && search_from < js_body.len()
    {
        let Some(rel) = js_body[search_from..].find(MARKER) else {
            break;
        };
        let marker_pos = search_from + rel;
        let marker_end = marker_pos + MARKER.len();
        let header_end = (marker_end + 80).min(js_body.len());
        let mut header_slice_end = header_end;
        while header_slice_end > marker_end && !js_body.is_char_boundary(header_slice_end) {
            header_slice_end -= 1;
        }
        let Some(b64_rel) = js_body[marker_end..header_slice_end].find("base64,") else {
            search_from = marker_end;
            continue;
        };
        let b64_start = marker_end + b64_rel + "base64,".len();
        let b64_len = js_body.as_bytes()[b64_start..]
            .iter()
            .take_while(|b| {
                b.is_ascii_alphanumeric() || matches!(**b, b'+' | b'/' | b'=' | b'-' | b'_')
            })
            .count();
        search_from = b64_start + b64_len;
        if b64_len < 16 {
            continue;
        }
        total_visited += 1;

        // Fast skip for Webpack `eval-source-map` vendor lines tagged with `sourceURL=...node_modules/`
        // right after the base64 payload so vendor modules cost zero base64 decode / JSON parse budget.
        let mut tail_end = (search_from + 240).min(js_body.len());
        while tail_end > search_from && !js_body.is_char_boundary(tail_end) {
            tail_end -= 1;
        }
        let tail_hint = js_body[search_from..tail_end].to_ascii_lowercase();
        if tail_hint.contains("sourceurl=")
            && (tail_hint.contains("node_modules/")
                || tail_hint.contains("webpack/runtime/")
                || tail_hint.contains("next/dist/"))
        {
            continue;
        }

        let b64_str = &js_body[b64_start..b64_start + b64_len];
        let Some(decoded) = decode_base64_bounded(b64_str, MAX_SINGLE_MAP_DECODE_BYTES) else {
            continue;
        };
        let Ok(map_json) = serde_json::from_slice::<Value>(&decoded) else {
            continue;
        };
        let sources = map_json
            .get("sources")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let contents = map_json
            .get("sourcesContent")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut had_app_source = false;
        for (i, content_val) in contents.iter().enumerate() {
            if *remaining_budget == 0 {
                break;
            }
            let src_name = sources
                .get(i)
                .and_then(Value::as_str)
                .unwrap_or("inline-source");
            let lower_name = src_name.to_ascii_lowercase();
            if lower_name.contains("node_modules/")
                || lower_name.contains("webpack/")
                || lower_name.contains("next/dist/")
            {
                continue;
            }
            had_app_source = true;
            if seen_names.insert(src_name.to_string()) && result.source_names.len() < 24 {
                result.source_names.push(clip_utf8_bytes(src_name, 120));
            }
            if let Some(src_text) = content_val.as_str() {
                let take = clip_utf8_bytes(src_text, (*remaining_budget).min(24 * 1024));
                if !take.is_empty() {
                    *remaining_budget = remaining_budget.saturating_sub(take.len());
                    result.sources_text.push('\n');
                    result.sources_text.push_str(&take);
                }
            }
        }
        if had_app_source {
            app_maps_scanned += 1;
            result.map_count += 1;
        }
    }
    result
}

/// Strip bulky Webpack `node_modules/` eval lines and `/*! ./node_modules/... */` blocks from a
/// monolithic JS bundle so vendor dependencies do not consume regex / anchor-window budgets (`#87`).
pub(crate) fn strip_webpack_vendor_eval_lines(js_body: &str) -> String {
    if !js_body.contains("node_modules/") {
        return js_body.to_string();
    }
    let mut out = String::with_capacity(js_body.len().min(512 * 1024));
    let mut skip_next_eval = false;
    for line in js_body.lines() {
        let trimmed = line.trim_start();
        if (trimmed.starts_with("/*! ./node_modules/")
            || trimmed.starts_with("\"./node_modules/")
            || trimmed.starts_with("'./node_modules/"))
            && !trimmed.contains("fetch(")
        {
            skip_next_eval = true;
            continue;
        }
        if skip_next_eval {
            if trimmed.starts_with("eval(") || trimmed.starts_with("/***/") {
                if trimmed.starts_with("eval(") {
                    skip_next_eval = false;
                }
                continue;
            }
            skip_next_eval = false;
        }
        if trimmed.starts_with("eval(")
            && (line.contains("webpack-internal:///./node_modules/")
                || line.contains("webpack:///./node_modules/"))
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn normalize_discovered_route(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 240 {
        return None;
    }
    // Strip leading template base URL interpolation `${API_URL}/v1/...` -> `/v1/...`
    let after_base = if let Some(rest) = trimmed.strip_prefix("${") {
        let close = rest.find('}')?;
        &rest[close + 1..]
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        // Handle literal URL paths like `http://127.0.0.1:3333/v1/projects/${id}`
        let scheme_end = trimmed.find("://")? + 3;
        let slash = trimmed[scheme_end..].find('/')?;
        &trimmed[scheme_end + slash..]
    } else {
        trimmed
    };
    let no_query = after_base
        .split(['?', '#'])
        .next()
        .unwrap_or(after_base)
        .trim();
    if !no_query.starts_with('/') || no_query.starts_with("//") || no_query.len() < 2 {
        return None;
    }
    // Replace `${expr}` interpolations with `{id}` so template routes match on-wire paths.
    let mut normalized = String::with_capacity(no_query.len());
    let mut cursor = 0usize;
    while cursor < no_query.len() {
        if no_query[cursor..].starts_with("${") {
            if let Some(end) = no_query[cursor + 2..].find('}') {
                normalized.push_str("{id}");
                cursor += 2 + end + 1;
                continue;
            }
            return None;
        }
        let ch = no_query[cursor..].chars().next()?;
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '<' | '>' | '\\') {
            return None;
        }
        normalized.push(ch);
        cursor += ch.len_utf8();
    }
    let clean = if normalized.len() > 1 {
        normalized.trim_end_matches('/').to_string()
    } else {
        normalized
    };
    if clean.len() < 2
        || clean.len() > 200
        || holmes_kernel::is_static_asset_path(&clean)
        || clean.ends_with(".map")
        || clean.starts_with("/_next/")
    {
        return None;
    }
    Some(clean)
}

fn harvest_payload_hints(
    window: &str,
    body_keys: &mut BTreeSet<String>,
    enum_hints: &mut BTreeSet<String>,
) {
    const SKIP_KEYS: &[&str] = &[
        "method",
        "headers",
        "credentials",
        "mode",
        "cache",
        "signal",
        "redirect",
        "referrer",
        "body",
        "json",
        "params",
        "data",
        "timeout",
        "url",
        "path",
        "endpoint",
        "Authorization",
        "authorization",
        "Accept",
        "accept",
        "return",
        "const",
        "let",
        "var",
        "true",
        "false",
        "null",
        "undefined",
        "await",
        "async",
        "function",
        "try",
        "catch",
        "if",
        "else",
        "new",
        "typeof",
        "void",
        "JSON",
        "stringify",
        "console",
        "error",
        "window",
        "localStorage",
    ];
    let Some(obj_start) = window.find('{') else {
        return;
    };
    let slice = &window[obj_start..];
    // Find balanced first object or cap at slice end.
    let mut depth = 0i32;
    let mut obj_end = slice.len();
    for (idx, ch) in slice.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth <= 0 {
                    obj_end = idx + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    let obj = &slice[..obj_end];
    let enum_re = regex::Regex::new(
        r#"["']?([a-zA-Z_][a-zA-Z0-9_]{1,32})["']?\s*:\s*["']([a-zA-Z0-9_.\-]{1,32})["']"#,
    )
    .unwrap();
    let key_re =
        regex::Regex::new(r#"(?:[{,]\s*)["']?([a-zA-Z_][a-zA-Z0-9_]{1,32})["']?\s*(?::|,|\})"#)
            .unwrap();
    for cap in enum_re.captures_iter(obj) {
        if let (Some(k), Some(v)) = (
            cap.get(1).map(|m| m.as_str()),
            cap.get(2).map(|m| m.as_str()),
        ) && !SKIP_KEYS.contains(&k)
            && !v.starts_with("application/")
            && !v.starts_with("text/")
            && !v.eq_ignore_ascii_case("GET")
            && !v.eq_ignore_ascii_case("POST")
            && !v.eq_ignore_ascii_case("PUT")
            && !v.eq_ignore_ascii_case("PATCH")
            && !v.eq_ignore_ascii_case("DELETE")
        {
            if body_keys.len() < 16 {
                body_keys.insert(k.to_string());
            }
            if enum_hints.len() < 12 {
                enum_hints.insert(format!("{k}=\"{v}\""));
            }
        }
    }
    for cap in key_re.captures_iter(obj) {
        if let Some(k) = cap.get(1).map(|m| m.as_str())
            && !SKIP_KEYS.contains(&k)
            && body_keys.len() < 16
        {
            body_keys.insert(k.to_string());
        }
    }
}

/// Extract declared API base origins (`BASE_URL`, `VITE_API_BASE`, `NEXT_PUBLIC_API_URL`,
/// `baseURL: "https://..."`, etc.) from JS/SourceMap text for context-aware origin binding (`#87`).
pub(crate) fn extract_declared_api_base_origins(
    corpus: &str,
) -> (BTreeMap<String, String>, Vec<String>) {
    let assign_re = regex::Regex::new(
        r#"(?i)\b([a-zA-Z0-9_$]*(?:BASE_?URL|API_?(?:URL|BASE|HOST|ORIGIN|ROOT|ENDPOINT)|BACKEND_?(?:URL|HOST|ORIGIN)|SERVER_?URL)[a-zA-Z0-9_$]*)\s*[:=]\s*["'`](https?://[^/"'`\s]+(?:/[^"'`\s]*)?)["'`]"#,
    )
    .unwrap();
    let prop_re = regex::Regex::new(
        r#"(?i)\b(?:baseURL|baseUrl|apiBase|apiUrl|apiOrigin|backendUrl)\s*:\s*["'`](https?://[^/"'`\s]+(?:/[^"'`\s]*)?)["'`]"#,
    )
    .unwrap();

    let mut var_map = BTreeMap::new();
    let mut unique_origins = Vec::new();
    let mut push_orig = |raw_u: &str, var_name: Option<&str>| {
        if let Some(norm) = holmes_kernel::normalize_web_origin_url(raw_u) {
            if let Some(vn) = var_name {
                var_map.insert(vn.to_string(), norm.clone());
            }
            if !unique_origins.contains(&norm) && unique_origins.len() < 8 {
                unique_origins.push(norm);
            }
        }
    };
    for cap in assign_re.captures_iter(corpus) {
        if let (Some(v), Some(u)) = (cap.get(1), cap.get(2)) {
            push_orig(u.as_str(), Some(v.as_str()));
        }
    }
    for cap in prop_re.captures_iter(corpus) {
        if let Some(u) = cap.get(1) {
            push_orig(u.as_str(), None);
        }
    }
    (var_map, unique_origins)
}

/// Extract bounded call-site context windows around `fetch(`, `axios`, `.get/.post/.put/.patch/.delete(`,
/// `baseURL`, and `/api/` / `/v1/` anchors so the Worker LLM can inspect unconventional wrappers
/// directly from `web_surface_probe` without extra LLM calls (`#87` Item 4.3).
pub(crate) fn extract_api_anchor_windows(corpus: &str) -> Vec<Value> {
    let anchor_re = regex::Regex::new(
        r#"(?i)(?:\b(?:fetch|axios|apiFetch|useSWRMutation|useMutation|baseURL)\b|\b[A-Z0-9_]*(?:API_BASE|API_URL|BACKEND_URL)[A-Z0-9_]*\b|\.(?:get|post|put|patch|delete|request)\s*\(\s*["'`]|["'`]/(?:api|v1|v2|v3|graphql)/)"#,
    )
    .unwrap();
    let mut windows = Vec::new();
    let mut next_min_pos = 0usize;
    let mut total_bytes = 0usize;

    for m in anchor_re.find_iter(corpus) {
        if windows.len() >= 24 || total_bytes >= 4096 {
            break;
        }
        if m.start() < next_min_pos {
            continue;
        }
        let mut start = m.start().saturating_sub(60);
        while start > 0 && !corpus.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (m.end() + 180).min(corpus.len());
        while end > m.end() && !corpus.is_char_boundary(end) {
            end -= 1;
        }
        let raw_win = &corpus[start..end];
        if raw_win.contains("sourceMappingURL=data:") || raw_win.contains("node_modules/") {
            continue;
        }
        let compact: String = raw_win.split_whitespace().collect::<Vec<_>>().join(" ");
        let clipped = clip_utf8_bytes(&compact, 240);
        if clipped.len() < 8 {
            continue;
        }
        total_bytes += clipped.len();
        next_min_pos = end;
        windows.push(json!({
            "anchor": m.as_str(),
            "snippet": clipped,
        }));
    }
    windows
}

/// Deterministically extract concrete `(HTTP method, normalized route, target_origin, body_keys, enum_hints)`
/// API contracts from frontend JS bundles and decoded inline SourceMaps (`#85`, `#87`).
pub(crate) fn extract_frontend_api_contracts(corpus: &str) -> Vec<FrontendApiContract> {
    let (var_origins, global_base_origins) = extract_declared_api_base_origins(corpus);
    let local_base_re = regex::Regex::new(
        r#"(?i)\b(?:baseURL|baseUrl|apiBase|apiUrl|BASE_URL|API_URL)\s*[:=]\s*["'`](https?://[^/"'`\s]+)"#,
    )
    .unwrap();

    // 1. `.get/.post/.put/.patch/.delete("/route" | `/route/${id}` | "/route/".concat(id))`
    let helper_re = regex::Regex::new(
        r#"(?i)\.(get|post|put|patch|delete)\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`](\s*\.concat\s*\([^)]{1,80}\))?"#,
    )
    .unwrap();
    // 2. `fetch/fetcher/apiFetch/request("/route", { ... method: "POST" ... })`
    let fetch_re = regex::Regex::new(
        r#"(?i)\b(fetch|fetcher|apiFetch|request)\s*\(\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`]\s*,\s*\{"#,
    )
    .unwrap();
    let method_prop_re =
        regex::Regex::new(r#"(?i)\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]"#).unwrap();
    // 3. Config object `{ method: "DELETE", url: "/v1/projects/${id}" }` and reversed order
    let obj_m_u_re = regex::Regex::new(
        r#"(?i)\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`][^}]{0,200}?\b(?:url|path|endpoint)\s*:\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`]"#,
    )
    .unwrap();
    let obj_u_m_re = regex::Regex::new(
        r#"(?i)\b(?:url|path|endpoint)\s*:\s*["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`][^}]{0,200}?\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]"#,
    )
    .unwrap();
    // 4. Callback/hook style (React SWR `useSWRMutation` / `useProjectMutation` / React-Query)
    let callback_re = regex::Regex::new(
        r#"(?i)["'`]((?:/|\$\{[^}`"'\s]{1,40}\}/|https?://[^/"'`\s]+/)[^"'`\s?#]{1,180})["'`](\s*\.concat\s*\([^)]{1,80}\))?\s*,\s*[a-zA-Z0-9_$.]{1,40}\.(get|post|put|patch|delete)\b"#,
    )
    .unwrap();

    let infer_origin = |match_start: usize,
                        route_raw: &str,
                        norm_path: &str,
                        uses_client_wrapper: bool|
     -> Option<String> {
        let trimmed = route_raw.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return holmes_kernel::normalize_web_origin_url(trimmed);
        }
        if let Some(rest) = trimmed.strip_prefix("${")
            && let Some(close) = rest.find('}')
        {
            let expr = rest[..close].trim();
            let ident = expr.rsplit('.').next().unwrap_or(expr);
            if let Some(orig) = var_origins.get(ident) {
                return Some(orig.clone());
            }
        }
        if norm_path.starts_with("/_next/") || norm_path.starts_with("/__nextjs") {
            return None;
        }
        if !uses_client_wrapper {
            return None;
        }
        let mut ctx_start = match_start.saturating_sub(320);
        while ctx_start > 0 && !corpus.is_char_boundary(ctx_start) {
            ctx_start -= 1;
        }
        let mut ctx_end = (match_start + 320).min(corpus.len());
        while ctx_end > match_start && !corpus.is_char_boundary(ctx_end) {
            ctx_end -= 1;
        }
        if let Some(cap) = local_base_re.captures(&corpus[ctx_start..ctx_end])
            && let Some(m) = cap.get(1)
            && let Some(norm) = holmes_kernel::normalize_web_origin_url(m.as_str())
        {
            return Some(norm);
        }
        if global_base_origins.len() == 1 {
            return Some(global_base_origins[0].clone());
        }
        None
    };

    let mut merged: BTreeMap<(String, String, Option<String>), FrontendApiContract> =
        BTreeMap::new();
    let mut record = |match_start: usize,
                      method_raw: &str,
                      route_raw: &str,
                      tail_window: &str,
                      uses_client_wrapper: bool| {
        let method = method_raw.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return;
        }
        let Some(path) = normalize_discovered_route(route_raw) else {
            return;
        };
        let target_origin = infer_origin(match_start, route_raw, &path, uses_client_wrapper);
        let template = endpoint_path_template(&path);
        let key = (method.clone(), template, target_origin.clone());
        if merged.len() >= 128 && !merged.contains_key(&key) {
            return;
        }
        let entry = merged.entry(key).or_insert_with(|| FrontendApiContract {
            method: method.clone(),
            path,
            target_origin,
            body_keys: BTreeSet::new(),
            enum_hints: BTreeSet::new(),
        });
        if matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            harvest_payload_hints(tail_window, &mut entry.body_keys, &mut entry.enum_hints);
        }
    };

    let safe_tail = |start: usize, max_len: usize| -> &str {
        let end = (start + max_len).min(corpus.len());
        let mut clamped = end;
        while clamped > start && !corpus.is_char_boundary(clamped) {
            clamped -= 1;
        }
        &corpus[start..clamped]
    };

    for cap in helper_re.captures_iter(corpus) {
        if let (Some(full), Some(m), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            let route = if cap.get(3).is_some() && r.as_str().ends_with('/') {
                format!("{}{{id}}", r.as_str())
            } else {
                r.as_str().to_string()
            };
            record(
                full.start(),
                m.as_str(),
                &route,
                safe_tail(full.end(), 360),
                true,
            );
        }
    }
    for cap in fetch_re.captures_iter(corpus) {
        if let (Some(full), Some(callee), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            let opt_window = safe_tail(full.end().saturating_sub(1), 420);
            if let Some(mcap) = method_prop_re.captures(opt_window)
                && let Some(m) = mcap.get(1)
            {
                // Native `fetch("/...")` hits same-origin in the browser; `fetcher`/`apiFetch`/`request`
                // are configured HTTP client wrappers (`#89.5d`).
                let is_wrapper = !callee.as_str().eq_ignore_ascii_case("fetch");
                record(full.start(), m.as_str(), r.as_str(), opt_window, is_wrapper);
            }
        }
    }
    for cap in obj_m_u_re.captures_iter(corpus) {
        if let (Some(full), Some(m), Some(r)) = (cap.get(0), cap.get(1), cap.get(2)) {
            record(
                full.start(),
                m.as_str(),
                r.as_str(),
                safe_tail(full.start(), 360),
                true,
            );
        }
    }
    for cap in obj_u_m_re.captures_iter(corpus) {
        if let (Some(full), Some(r), Some(m)) = (cap.get(0), cap.get(1), cap.get(2)) {
            record(
                full.start(),
                m.as_str(),
                r.as_str(),
                safe_tail(full.start(), 360),
                true,
            );
        }
    }
    for cap in callback_re.captures_iter(corpus) {
        if let (Some(full), Some(r), Some(m)) = (cap.get(0), cap.get(1), cap.get(3)) {
            let route = if cap.get(2).is_some() && r.as_str().ends_with('/') {
                format!("{}{{id}}", r.as_str())
            } else {
                r.as_str().to_string()
            };
            record(
                full.start(),
                m.as_str(),
                &route,
                safe_tail(full.end(), 240),
                true,
            );
        }
    }

    let mut out: Vec<FrontendApiContract> = merged.into_values().collect();
    out.sort_by(|a, b| {
        let rank = |m: &str| match m {
            "DELETE" => 0u8,
            "PATCH" | "PUT" => 1,
            "POST" => 2,
            _ => 3,
        };
        rank(&a.method)
            .cmp(&rank(&b.method))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.target_origin.cmp(&b.target_origin))
    });
    out
}

/// Pure runtime/vendor JS shells that carry no business API routes and should not
/// consume `web_surface_probe` script budgets (`#86`).
pub(crate) fn is_runtime_shell_script(url: &str) -> bool {
    let base = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base.starts_with("polyfills")
        || base.starts_with("react-refresh")
        || base.starts_with("framework")
        || base.starts_with("chunk-vendors")
        || base.starts_with("vendors~")
        || base.starts_with("vendor.")
        || base.starts_with("vendor-")
        || base.starts_with("dll.")
        || base.starts_with("runtime-dom")
}

/// Manifest / loader scripts fetched first in Hop 1 solely to unlock 2nd-hop chunk discovery.
/// Intentionally specific so business chunks like `shipping-manifest.js` or `runtime-config.js`
/// are never filtered out.
fn is_manifest_script(url: &str) -> bool {
    let base = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    base.contains("_buildmanifest")
        || base.contains("_ssgmanifest")
        || base.contains("_devpagesmanifest")
        || base.contains("_devmiddlewaremanifest")
        || base.contains("asset-manifest")
        || base.starts_with("webpack")
        || base == "runtime.js"
        || base.starts_with("runtime.")
        || base.starts_with("runtime~")
        || base.starts_with("runtime-main")
        || base == "manifest.js"
        || base.starts_with("manifest.")
        || base.starts_with("manifest-")
}

fn chunk_security_priority_score(url: &str) -> i32 {
    let lc = url.to_ascii_lowercase();
    let mut score = 0i32;
    for kw in [
        "auth", "login", "signup", "register", "join", "invite", "reset", "password", "sso",
        "oauth",
    ] {
        if lc.contains(kw) {
            score += 50;
        }
    }
    for kw in [
        "setting",
        "project",
        "org",
        "team",
        "user",
        "admin",
        "role",
        "permission",
        "billing",
        "payment",
        "upgrade",
        "key",
        "token",
    ] {
        if lc.contains(kw) {
            score += 40;
        }
    }
    for kw in [
        "dataset",
        "order",
        "account",
        "template",
        "prompt",
        "radar",
        "evaluation",
        "checklist",
        "export",
        "import",
        "upload",
        "webhook",
        "file",
    ] {
        if lc.contains(kw) {
            score += 30;
        }
    }
    for low in [
        "thank-you",
        "maintenance",
        "not-found",
        "404",
        "500",
        "error",
        "privacy",
        "terms",
        "about",
    ] {
        if lc.contains(low) {
            score -= 20;
        }
    }
    score
}

fn same_origin_str(u: &url::Url) -> String {
    match u.port() {
        Some(p) => format!("{}://{}:{}", u.scheme(), u.host_str().unwrap_or(""), p),
        None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
    }
}

fn parse_js_object_kv(body: &str) -> BTreeMap<String, String> {
    let kv_re = regex::Regex::new(
        r#"["']?([a-zA-Z0-9_\-]{1,48})["']?\s*:\s*["']([a-zA-Z0-9_.\-/]{1,80})["']"#,
    )
    .unwrap();
    let mut out = BTreeMap::new();
    for cap in kv_re.captures_iter(body) {
        if let (Some(k), Some(v)) = (cap.get(1), cap.get(2)) {
            out.insert(k.as_str().to_string(), v.as_str().to_string());
        }
        if out.len() >= 256 {
            break;
        }
    }
    out
}

/// 2nd-hop dynamic chunk URL discovery & assembly across Next.js (dev/prod), Webpack 4/5,
/// and Vite/Rollup ESM bundles (`#86`). Strictly same-origin and filtered against runtime shells.
pub(crate) fn discover_dynamic_frontend_chunks(
    base_url: &url::Url,
    origin_str: &str,
    hop1_bodies: &[(String, String)],
    dev_pages_manifest_json: Option<&str>,
    already_fetched: &BTreeSet<String>,
) -> Vec<String> {
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    let mut push_candidate = |candidate_url: url::Url| {
        if same_origin_str(&candidate_url) != origin_str {
            return;
        }
        let s = candidate_url.to_string();
        if already_fetched.contains(&s) || is_runtime_shell_script(&s) || is_manifest_script(&s) {
            return;
        }
        if !s.split(['?', '#']).next().unwrap_or("").ends_with(".js") {
            return;
        }
        candidates.insert(s);
    };

    // 1. Next.js dev mode: `/_next/static/development/_devPagesManifest.json` -> page chunks
    if let Some(manifest_raw) = dev_pages_manifest_json
        && let Ok(val) = serde_json::from_str::<Value>(manifest_raw)
        && let Some(pages) = val.get("pages").and_then(Value::as_array)
    {
        for p in pages {
            let Some(route) = p.as_str() else {
                continue;
            };
            if route == "/"
                || route.starts_with("/_")
                || route.starts_with("/api/")
                || route == "/api"
            {
                continue;
            }
            let encoded = route.replace('[', "%5B").replace(']', "%5D");
            let chunk_path = format!("/_next/static/chunks/pages{encoded}.js");
            if let Ok(u) = base_url.join(&chunk_path) {
                push_candidate(u);
            }
        }
    }

    let next_chunk_re = regex::Regex::new(
        r#"["'`](/?(?:_next/)?static/chunks/(?:pages/)?[a-zA-Z0-9_./\-%\[\]]+\.js)["'`]"#,
    )
    .unwrap();
    let wp_public_path_re =
        regex::Regex::new(r#"\.p\s*=\s*["']((?:/|https?://[^"'\s]+/)[^"'\s]{0,100})["']"#).unwrap();
    // Use `[^{}]+` instead of `{1,6000}` so the NFA compiles in ~1 KB (avoiding `CompiledTooBig`),
    // and bound matched map sizes to <=16 KiB in Rust below.
    let wp_dual_map_re = regex::Regex::new(
        r#"(?:["']([a-zA-Z0-9_./\-]{0,40})["']\s*\+\s*)?\(?\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\](?:\s*\|\|\s*[a-zA-Z_$][a-zA-Z0-9_$]*)?\)?\s*\+\s*["']([.\-_][^"']{0,12})["']\s*\+\s*\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\]\s*\+\s*["']([^"']{0,24}\.js)["']"#,
    )
    .unwrap();
    let wp_id_hash_map_re = regex::Regex::new(
        r#"["']([a-zA-Z0-9_./\-]{0,40})["']\s*\+\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\+\s*["']([.\-_][^"']{0,12})["']\s*\+\s*\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\]\s*\+\s*["']([^"']{0,24}\.js)["']"#,
    )
    .unwrap();
    let wp_single_map_re = regex::Regex::new(
        r#"["']([a-zA-Z0-9_./\-]{0,40})["']\s*\+\s*\{([^{}]+)\}\s*\[[a-zA-Z_$][a-zA-Z0-9_$]*\]\s*\+\s*["']([^"']{0,24}\.js)["']"#,
    )
    .unwrap();
    let wp_explicit_chunk_re =
        regex::Regex::new(r#"["']((?:/|\./)?(?:static/js|js)/[a-zA-Z0-9_.\-/]+\.js)["']"#).unwrap();
    let vite_import_re =
        regex::Regex::new(r#"\bimport\s*\(\s*["'](\.{1,2}/[^"'\s?#]{1,180}\.js)["']\s*\)"#)
            .unwrap();
    let vite_asset_re =
        regex::Regex::new(r#"["']((?:\.{1,2}/|/)?assets/[a-zA-Z0-9_.\-/]+\.js)["']"#).unwrap();

    for (script_url_str, raw_body) in hop1_bodies {
        let script_url = url::Url::parse(script_url_str).unwrap_or_else(|_| base_url.clone());
        // Unescape Next.js `_buildManifest.js` `\u002F` / `\/` slashes so paths parse directly.
        let unescaped = raw_body
            .replace("\\u002F", "/")
            .replace("\\u002f", "/")
            .replace("\\/", "/");

        // 2. Next.js prod `_buildManifest.js` & inline `/_next/static/chunks/...` refs
        for cap in next_chunk_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str()) {
                let trimmed = rel
                    .trim_start_matches('/')
                    .replace('[', "%5B")
                    .replace(']', "%5D");
                let full_path = if trimmed.starts_with("_next/") {
                    format!("/{trimmed}")
                } else {
                    format!("/_next/{trimmed}")
                };
                if let Ok(u) = base_url.join(&full_path) {
                    push_candidate(u);
                }
            }
        }

        // 3. Webpack 4/5 `publicPath` + chunk maps
        let public_base = wp_public_path_re
            .captures(&unescaped)
            .and_then(|c| c.get(1))
            .and_then(|m| base_url.join(m.as_str()).ok())
            .unwrap_or_else(|| base_url.clone());
        for cap in wp_dual_map_re.captures_iter(&unescaped) {
            if let (Some(m1), Some(sep), Some(m2), Some(suffix)) =
                (cap.get(2), cap.get(3), cap.get(4), cap.get(5))
                && m1.as_str().len() <= 16_384
                && m2.as_str().len() <= 16_384
            {
                let prefix = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let names = parse_js_object_kv(m1.as_str());
                let hashes = parse_js_object_kv(m2.as_str());
                for (id, hash) in &hashes {
                    let name = names.get(id).map(String::as_str).unwrap_or(id.as_str());
                    let rel = format!("{prefix}{name}{}{hash}{}", sep.as_str(), suffix.as_str());
                    if let Ok(u) = public_base.join(&rel) {
                        push_candidate(u);
                    }
                }
            }
        }
        for cap in wp_id_hash_map_re.captures_iter(&unescaped) {
            if let (Some(prefix), Some(sep), Some(m1), Some(suffix)) =
                (cap.get(1), cap.get(2), cap.get(3), cap.get(4))
                && m1.as_str().len() <= 16_384
            {
                for (id, hash) in parse_js_object_kv(m1.as_str()) {
                    let rel = format!(
                        "{}{id}{}{hash}{}",
                        prefix.as_str(),
                        sep.as_str(),
                        suffix.as_str()
                    );
                    if let Ok(u) = public_base.join(&rel) {
                        push_candidate(u);
                    }
                }
            }
        }
        for cap in wp_single_map_re.captures_iter(&unescaped) {
            if let (Some(prefix), Some(m1), Some(suffix)) = (cap.get(1), cap.get(2), cap.get(3))
                && m1.as_str().len() <= 16_384
            {
                let p = prefix.as_str();
                // Skip separator fragments from dual/id-hash expressions like `"." + {0:"aa11"}[e] + ".chunk.js"`.
                if p == "." || p == "-" || p == "_" || (p.starts_with('.') && !p.starts_with("./"))
                {
                    continue;
                }
                for val in parse_js_object_kv(m1.as_str()).values() {
                    let rel = format!("{p}{val}{}", suffix.as_str());
                    if let Ok(u) = public_base.join(&rel) {
                        push_candidate(u);
                    }
                }
            }
        }
        for cap in wp_explicit_chunk_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str())
                && let Ok(u) = public_base.join(rel)
            {
                push_candidate(u);
            }
        }

        // 4. Vite / Rollup ESM `import("./chunks/...")` & `assets/*.js`
        for cap in vite_import_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str())
                && let Ok(u) = script_url.join(rel)
            {
                push_candidate(u);
            }
        }
        for cap in vite_asset_re.captures_iter(&unescaped) {
            if let Some(rel) = cap.get(1).map(|m| m.as_str())
                && let Ok(u) = script_url.join(rel)
            {
                push_candidate(u);
            }
        }
    }

    let mut ranked: Vec<(i32, String)> = candidates
        .into_iter()
        .map(|u| (chunk_security_priority_score(&u), u))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked.into_iter().take(64).map(|(_, u)| u).collect()
}

/// Detect versioned/API base prefixes configured in frontend HTTP wrappers (`#86`),
/// e.g. `` `${BASE_URL}/v1${path}` ``, `BASE_URL + "/api/v1"`, or `baseURL: "/api/v1"`.
pub(crate) fn extract_api_base_prefixes(corpus: &str) -> Vec<String> {
    let tpl_re = regex::Regex::new(
        r#"(?i)\$\{[a-zA-Z0-9_.]*(?:BASE|API|HOST|ORIGIN|BACKEND|SERVER)[a-zA-Z0-9_.]*\}(/(?:api(?:/v\d+)?|v\d+))\$\{"#,
    )
    .unwrap();
    let prop_re = regex::Regex::new(
        r#"(?i)\b(?:base_?url|api_?(?:base|url|prefix|root))\s*(?:[:=]|\+)\s*["'`](?:https?://[^/"'`\s]+)?(/(?:api(?:/v\d+)?|v\d+))/?["'`]"#,
    )
    .unwrap();
    let concat_re = regex::Regex::new(
        r#"(?i)\b(?:BASE_URL|API_URL|API_BASE)\s*\+\s*["'`](/(?:api(?:/v\d+)?|v\d+))/?["'`]"#,
    )
    .unwrap();
    let concat_call_re = regex::Regex::new(
        r#"(?i)\.concat\s*\(\s*[a-zA-Z0-9_.]*(?:BASE|API|HOST|ORIGIN|BACKEND|SERVER)[a-zA-Z0-9_.]*\s*,\s*["'`](/(?:api(?:/v\d+)?|v\d+))/?["'`]"#,
    )
    .unwrap();

    let mut prefixes = BTreeSet::new();
    for re in [&tpl_re, &prop_re, &concat_re, &concat_call_re] {
        for cap in re.captures_iter(corpus) {
            if let Some(p) = cap.get(1).map(|m| m.as_str().trim_end_matches('/'))
                && !p.is_empty()
                && prefixes.len() < 3
            {
                prefixes.insert(p.to_string());
            }
        }
    }
    prefixes.into_iter().collect()
}

fn is_already_api_prefixed_route(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/api/")
        || lower == "/api"
        || lower.starts_with("/v1/")
        || lower == "/v1"
        || lower.starts_with("/v2/")
        || lower == "/v2"
        || lower.starts_with("/v3/")
        || lower == "/v3"
        || lower.starts_with("/auth/")
        || lower == "/auth"
        || lower.starts_with("/oauth/")
        || lower.starts_with("/sso/")
        || lower.starts_with("/webhooks/")
        || lower.starts_with("/_next/")
}

/// Expand prefix-less frontend business contracts (e.g. `DELETE /projects/{id}`) with detected
/// frontend API base prefixes (e.g. `/v1` -> `DELETE /v1/projects/{id}`), **appending** prefixed
/// variants while retaining original root-mounted routes such as `/graphql`, `/ws`, `/rpc` (`#86`, `#89`).
pub(crate) fn expand_contracts_with_api_prefixes(
    contracts: Vec<FrontendApiContract>,
    prefixes: &[String],
) -> Vec<FrontendApiContract> {
    if prefixes.is_empty() {
        return contracts;
    }
    let mut merged: BTreeMap<(String, String, Option<String>), FrontendApiContract> =
        BTreeMap::new();
    for c in &contracts {
        let orig_key = (
            c.method.clone(),
            endpoint_path_template(&c.path),
            c.target_origin.clone(),
        );
        if merged.len() < 192 || merged.contains_key(&orig_key) {
            let entry = merged.entry(orig_key).or_insert_with(|| c.clone());
            for k in &c.body_keys {
                entry.body_keys.insert(k.clone());
            }
            for h in &c.enum_hints {
                entry.enum_hints.insert(h.clone());
            }
        }
        if is_already_api_prefixed_route(&c.path) {
            continue;
        }
        for prefix in prefixes {
            let joined = format!("{prefix}{}", c.path);
            let tmpl = endpoint_path_template(&joined);
            let key = (c.method.clone(), tmpl, c.target_origin.clone());
            if merged.len() >= 192 && !merged.contains_key(&key) {
                continue;
            }
            let entry = merged.entry(key).or_insert_with(|| FrontendApiContract {
                method: c.method.clone(),
                path: joined,
                target_origin: c.target_origin.clone(),
                body_keys: BTreeSet::new(),
                enum_hints: BTreeSet::new(),
            });
            for k in &c.body_keys {
                entry.body_keys.insert(k.clone());
            }
            for h in &c.enum_hints {
                entry.enum_hints.insert(h.clone());
            }
        }
    }
    let mut out: Vec<FrontendApiContract> = merged.into_values().collect();
    out.sort_by(|a, b| {
        let rank = |m: &str| match m {
            "DELETE" => 0u8,
            "PATCH" | "PUT" => 1,
            "POST" => 2,
            _ => 3,
        };
        rank(&a.method)
            .cmp(&rank(&b.method))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.target_origin.cmp(&b.target_origin))
    });
    out
}

/// Veteran 1-call Multi-Role Access Control / IDOR Differential Probe.
async fn execute_auth_diff_probe(
    broker: &RuntimeBroker,
    ctx: &ToolContext,
    args: &Value,
) -> std::result::Result<Value, String> {
    let method = req_str(args, "method")?;
    let url = req_str(args, "url")?;
    let mut base_headers = BTreeMap::new();
    if let Some(map) = args.get("headers").and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                base_headers.insert(k.clone(), s.to_string());
            }
        }
    }
    let body = match args.get("body") {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Object(_) | Value::Array(_)) => {
            if !base_headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
            {
                base_headers.insert("Content-Type".into(), "application/json".into());
            }
            args.get("body").map(|v| v.to_string())
        }
        _ => None,
    };

    let mut profiles: Vec<String> = opt_str_vec(args, "profiles");
    if profiles.is_empty() {
        profiles.push("none".into());
        for p in list_auth_profile_names(broker) {
            if !profiles.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                profiles.push(p);
            }
        }
    }

    let mut matrix = Vec::new();
    for prof in &profiles {
        let mut h = base_headers.clone();
        apply_auth_profile_for_url(broker, prof, &url, &mut h)?;
        let res = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: method.clone(),
                    url: url.clone(),
                    headers: h,
                    body: body.clone(),
                    timeout_secs: Some(15),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: Some(prof.clone()),
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        let ct = res
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        matrix.push(json!({
            "profile": prof,
            "status": res.status,
            "body_len": res.body_len,
            "content_type": ct,
            "waf_warning": res.waf_warning,
            "soft_404_hint": res.soft_404_hint,
            "auth_expired_warning": check_auth_profile_expiry(prof, &res),
            "body_snippet": res.body_preview.chars().take(280).collect::<String>(),
            "artifact_hash": res.artifact_hash,
        }));
    }

    let mut alerts = Vec::new();
    let unauth_200 = matrix.iter().find(|r| {
        r["profile"].as_str() == Some("none")
            && r["status"].as_u64() == Some(200)
            && r["soft_404_hint"].is_null()
            && r["body_len"].as_u64().unwrap_or(0) > 2
    });
    if let Some(u) = unauth_200 {
        alerts.push(format!(
            "Unauthenticated ('none') request returned HTTP 200 ({} bytes, non-Soft-404) — inspect `body_snippet` to verify whether sensitive data or unauthorized state change leaked without auth!",
            u["body_len"]
        ));
    }
    let authed_200s: Vec<&Value> = matrix
        .iter()
        .filter(|r| {
            r["profile"].as_str() != Some("none")
                && r["status"].as_u64() == Some(200)
                && r["soft_404_hint"].is_null()
        })
        .collect();
    if authed_200s.len() >= 2 {
        alerts.push(format!(
            "{} distinct authenticated profiles received HTTP 200 on `{url}` — compare returned user/tenant/object fields across profiles for horizontal/vertical IDOR (BOLA)!",
            authed_200s.len()
        ));
    }

    if let Some(exp) = matrix
        .iter()
        .find_map(|r| r["auth_expired_warning"].as_str().map(ToOwned::to_owned))
    {
        alerts.push(exp);
    }

    Ok(json!({
        "method": method,
        "url": url,
        "profiles_tested": profiles,
        "results": matrix,
        "differential_alerts": alerts,
    }))
}

fn check_auth_profile_expiry(
    profile_name: &str,
    res: &holmes_runtime::HttpProbeResponse,
) -> Option<String> {
    let p = profile_name.trim();
    if p.is_empty()
        || p.eq_ignore_ascii_case("none")
        || p.eq_ignore_ascii_case("unauth")
        || p.eq_ignore_ascii_case("anonymous")
    {
        return None;
    }
    let login_redir = (300..400).contains(&res.status)
        && res.redirect_location.as_deref().is_some_and(|loc| {
            let l = loc.to_ascii_lowercase();
            l.contains("/login")
                || l.contains("/sso")
                || l.contains("/oauth")
                || l.contains("signin")
        });
    if res.status == 401 || login_redir {
        Some(format!(
            "Auth profile '{p}' received HTTP {} (login/SSO rejection) — session cookie/JWT may have expired! Ask the Operator to refresh '{p}' in `auth_profiles.json` (Auth Credential Vault).",
            res.status
        ))
    } else {
        None
    }
}

#[derive(Clone, serde::Serialize)]
struct OobHit {
    ts_ms: u64,
    peer: String,
    request_line: String,
    raw_preview: String,
    artifact_hash: String,
}

type OobRegistryMap =
    std::collections::HashMap<String, (String, Arc<std::sync::Mutex<Vec<OobHit>>>)>;

fn oob_registry() -> &'static std::sync::Mutex<OobRegistryMap> {
    static REG: std::sync::OnceLock<std::sync::Mutex<OobRegistryMap>> = std::sync::OnceLock::new();
    REG.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

async fn execute_oob_probe(
    broker: &RuntimeBroker,
    ctx: &ToolContext,
    args: &Value,
) -> std::result::Result<Value, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let action = req_str(args, "action")?;
    match action.as_str() {
        "start_local" => {
            let allow_lan = args
                .get("allow_lan")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let bind_addr = if allow_lan {
                "0.0.0.0:0"
            } else {
                "127.0.0.1:0"
            };
            let listener = tokio::net::TcpListener::bind(bind_addr)
                .await
                .map_err(|e| format!("failed to bind local OOB listener: {e}"))?;
            let local_addr = listener
                .local_addr()
                .map_err(|e| format!("failed to inspect OOB listener addr: {e}"))?;
            let token = format!("oob-{}", &Uuid::new_v4().simple().to_string()[..10]);
            let port = local_addr.port();
            let loopback_url = format!("http://127.0.0.1:{port}/cb/{token}");
            let docker_host_url = format!("http://host.docker.internal:{port}/cb/{token}");
            let lan_ip = if allow_lan {
                detect_local_lan_ip()
            } else {
                None
            };
            let lan_url = lan_ip
                .as_ref()
                .map(|ip| format!("http://{ip}:{port}/cb/{token}"));
            let primary_url = if allow_lan {
                lan_url.clone().unwrap_or_else(|| docker_host_url.clone())
            } else {
                loopback_url.clone()
            };
            let hits: Arc<std::sync::Mutex<Vec<OobHit>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));
            oob_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(token.clone(), (primary_url.clone(), Arc::clone(&hits)));

            let store = broker.store().clone();
            let tok_clone = token.clone();
            tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(600);
                while tokio::time::Instant::now() < deadline {
                    let accept_fut = listener.accept();
                    let Ok(Ok((mut stream, peer))) =
                        tokio::time::timeout(std::time::Duration::from_secs(10), accept_fut).await
                    else {
                        continue;
                    };
                    let mut buf = [0u8; 8192];
                    let n = match tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => continue,
                    };
                    let raw_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let req_line = raw_txt.lines().next().unwrap_or("").to_string();
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        ),
                    )
                    .await;
                    // Require the Case-unique callback token in the HTTP request line / body before
                    // recording an OOB hit or `ssrf_pivot` primitive so port scanners never trigger false wakes (#52.1)!
                    if !req_line.contains(&tok_clone) && !raw_txt.contains(&tok_clone) {
                        continue;
                    }
                    let payload = json!({
                        "token": tok_clone,
                        "peer": peer.to_string(),
                        "request_line": req_line,
                        "raw_http": raw_txt,
                    });
                    if let Ok(meta) = store.store_artifact(
                        ActorRole::Runtime,
                        "oob-listener",
                        "application/json",
                        format!("OOB hit {tok_clone}"),
                        &serde_json::to_vec_pretty(&payload).unwrap_or_default(),
                    ) {
                        if let Ok(st) = store.read_arc() {
                            let prim_id = format!("prim-{tok_clone}");
                            if !st.primitives.contains_key(&prim_id) {
                                let _ = store.record_primitive(
                                    ActorRole::Runtime,
                                    "oob-listener",
                                    Primitive {
                                        id: prim_id,
                                        kind: "ssrf_pivot".into(),
                                        target: "*".into(),
                                        summary: format!(
                                            "Verified Out-of-Band HTTP callback `{req_line}` from `{peer}`"
                                        ),
                                        conditions: Vec::new(),
                                        artifact_hashes: [meta.hash.clone()].into(),
                                        reusable_tool_id: None,
                                        verified: true,
                                        recorded_at_revision: 0,
                                        ..Primitive::default()
                                    },
                                );
                            }
                        }
                        let mut guard = hits.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.len() < 64 {
                            guard.push(OobHit {
                                ts_ms: now_ms(),
                                peer: peer.to_string(),
                                request_line: req_line,
                                raw_preview: raw_txt.chars().take(500).collect(),
                                artifact_hash: meta.hash,
                            });
                        }
                    }
                }
                // Evict expired listener entries once no hits arrived, keeping hit-bearing tokens readable briefly (#52.1).
                let should_remove = hits.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
                if should_remove {
                    oob_registry()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&tok_clone);
                } else {
                    let mut reg = oob_registry().lock().unwrap_or_else(|e| e.into_inner());
                    if reg.len() > 256 {
                        reg.remove(&tok_clone);
                    }
                }
            });

            Ok(json!({
                "token": token,
                "port": port,
                "callback_url": primary_url,
                "loopback_url": loopback_url,
                "docker_host_url": if allow_lan { Some(docker_host_url) } else { None },
                "lan_url": lan_url,
                "ttl_secs": 600,
                "usage": "Inject `callback_url` (or `docker_host_url` / `lan_url` for container/LAN targets when `allow_lan=true`), then call `oob_probe(action=\"poll_local\", token=...)`.",
            }))
        }

        "poll_local" => {
            let token = req_str(args, "token")?;
            let entry = oob_registry()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&token)
                .cloned();
            let Some((cb_url, hits_arc)) = entry else {
                return Err(format!("unknown OOB token '{token}'"));
            };
            let list = hits_arc.lock().unwrap_or_else(|e| e.into_inner()).clone();
            Ok(json!({
                "token": token,
                "callback_url": cb_url,
                "hit_count": list.len(),
                "hits": list,
            }))
        }

        "poll_external" => {
            let poll_url = req_str(args, "poll_url")?;
            let res = broker
                .http_request(
                    ctx.actor,
                    &ctx.actor_id,
                    HttpProbeRequest {
                        method: "GET".into(),
                        url: poll_url.clone(),
                        headers: BTreeMap::new(),
                        body: None,
                        timeout_secs: Some(15),
                        intent_id: ctx.active_intent_id.clone(),
                        session_slot: None,
                        follow_redirects: false,
                        auth_role: None,
                    },
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "poll_url": poll_url,
                "status": res.status,
                "body_preview": res.body_preview.chars().take(4000).collect::<String>(),
                "artifact_hash": res.artifact_hash,
            }))
        }

        other => Err(format!(
            "unsupported oob_probe action '{other}' (expected start_local | poll_local | poll_external)"
        )),
    }
}

fn detect_local_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn contains_exact_host_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let hay = haystack.to_ascii_lowercase();
    let ndl = needle.to_ascii_lowercase();
    let hb = hay.as_bytes();
    let nb = ndl.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let is_host_char = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-';
    let mut pos = 0usize;
    while let Some(rel) = hay[pos..].find(&ndl) {
        let idx = pos + rel;
        let end = idx + nb.len();
        let left_ok = idx == 0 || !is_host_char(hb[idx - 1]);
        let right_ok = end == hb.len() || !is_host_char(hb[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn parse_ipv4_cidr_spec(raw: &str) -> Option<(u32, u8)> {
    let trimmed = raw.trim().strip_prefix("cidr:").unwrap_or(raw.trim());
    let (ip_str, pref_str) = trimmed.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix: u8 = pref_str.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((u32::from(ip) & mask, prefix))
}

fn extract_ipv4_tokens(text: &str) -> Vec<std::net::Ipv4Addr> {
    let mut out = Vec::new();
    for tok in text.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let trimmed = tok.trim_matches('.');
        if trimmed.matches('.').count() == 3
            && let Ok(ip) = trimmed.parse::<std::net::Ipv4Addr>()
        {
            out.push(ip);
        }
    }
    out
}

fn state_has_host_touch(st: &holmes_kernel::CaseState, host_or_ip: &str) -> bool {
    st.executions.values().any(|r| {
        matches!(
            r.status,
            holmes_kernel::ExecutionStatus::Succeeded | holmes_kernel::ExecutionStatus::Failed
        ) && (r
            .target
            .as_deref()
            .is_some_and(|t| contains_exact_host_token(t, host_or_ip))
            || contains_exact_host_token(&r.args_preview, host_or_ip))
    }) || st.endpoints.values().any(|n| {
        n.methods.values().any(|m| m.request_count > 0)
            && contains_exact_host_token(&n.origin, host_or_ip)
    }) || st
        .dead_ends
        .values()
        .any(|d| contains_exact_host_token(&d.target, host_or_ip))
}

/// Enforce `#91` Item 5: refuse non-Operator `status="pruned"` on an untouched initial seed
/// (`int-seed-*` / `int-origin-baseline-*`) or zero-attempt root `Explore` intent when no
/// on-wire execution, endpoint observation, or same-target `DeadEnd` exists yet.
fn zero_touch_seed_prune_violation(
    st: &holmes_kernel::CaseState,
    ex: &Intent,
    title: &str,
    description: &str,
    target_opt: Option<&str>,
) -> Option<String> {
    let is_protected_seed = ex.id.starts_with("int-seed-")
        || ex.id.starts_with("int-origin-baseline-")
        || (ex.attempt_count == 0
            && ex.kind == IntentKind::Explore
            && ex.parent_intent_id.is_none());
    if !is_protected_seed {
        return None;
    }
    let tgt_key = target_opt.map(str::trim).filter(|s| !s.is_empty())?;
    // Operator hard bans are always allowed to prune immediately.
    if violates_operator_ban_directives(st, &ex.id, title, description).is_some()
        || hard_ban_reason_in_text(st, &format!("{} {title} {tgt_key}", ex.id)).is_some()
    {
        return None;
    }
    if ex.attempt_count > 0 || !ex.evidence_artifact_hashes.is_empty() {
        return None;
    }
    if st.executions.values().any(|r| {
        matches!(
            r.status,
            holmes_kernel::ExecutionStatus::Succeeded | holmes_kernel::ExecutionStatus::Failed
        ) && r.intent_id.as_deref() == Some(ex.id.as_str())
    }) {
        return None;
    }
    if st
        .dead_ends
        .values()
        .any(|d| d.target.eq_ignore_ascii_case(tgt_key))
    {
        return None;
    }

    let cidr_str_opt = match st.targets.get(tgt_key) {
        Some(TargetSpec::Cidr { cidr, .. }) => Some(cidr.as_str()),
        _ => None,
    }
    .or(Some(tgt_key));

    if let Some((net_base, prefix)) = cidr_str_opt.and_then(parse_ipv4_cidr_spec) {
        if prefix >= 31 {
            // Small `/31` or `/32` CIDR (`#91` Item 5 `58.34.165.76/31`): neighbor `.77` alone
            // must NEVER justify pruning `.76` without touching `.76`!
            let count = 1u32 << (32 - prefix);
            let mut untouched_ips = Vec::new();
            for offset in 0..count {
                let ip = std::net::Ipv4Addr::from(net_base.wrapping_add(offset)).to_string();
                if !state_has_host_touch(st, &ip) {
                    untouched_ips.push(ip);
                }
            }
            if untouched_ips.is_empty() {
                return None;
            }
            return Some(format!(
                "Zero-Touch Seed Guard: refusing to prune authorized seed '{}' (`{tgt_key}`) because host(s) [{}] have ZERO on-wire probes or DeadEnd evidence yet (neighbor host inference is prohibited — complete a minimal first-touch probe first).",
                ex.id,
                untouched_ips.join(", ")
            ));
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefix)
        };
        let in_cidr = |text: &str| -> bool {
            extract_ipv4_tokens(text)
                .into_iter()
                .any(|ip| (u32::from(ip) & mask) == net_base)
        };
        let touched = st.executions.values().any(|r| {
            matches!(
                r.status,
                holmes_kernel::ExecutionStatus::Succeeded | holmes_kernel::ExecutionStatus::Failed
            ) && (r.target.as_deref().is_some_and(&in_cidr) || in_cidr(&r.args_preview))
        }) || st
            .endpoints
            .values()
            .any(|n| n.methods.values().any(|m| m.request_count > 0) && in_cidr(&n.origin))
            || st.dead_ends.values().any(|d| in_cidr(&d.target));
        if touched {
            return None;
        }
        return Some(format!(
            "Zero-Touch Seed Guard: refusing to prune authorized CIDR seed '{}' (`{tgt_key}`) with zero on-wire probes or DeadEnds inside `{tgt_key}`.",
            ex.id
        ));
    }

    let mut host_tokens: Vec<String> = Vec::new();
    match st.targets.get(tgt_key) {
        Some(TargetSpec::WebOrigin { origin, .. }) => {
            if let Ok(u) = reqwest::Url::parse(origin)
                && let Some(h) = u.host_str()
            {
                host_tokens.push(h.to_string());
            }
        }
        Some(TargetSpec::HostPort { host, .. }) => host_tokens.push(host.clone()),
        Some(TargetSpec::DomainWildcard { pattern, .. }) => {
            let root = pattern.trim_start_matches("*.");
            if !root.is_empty() {
                host_tokens.push(root.to_string());
            }
        }
        Some(TargetSpec::Organization { name, .. }) => {
            if st
                .discovered_assets
                .values()
                .any(|a| a.source_target_key.eq_ignore_ascii_case(tgt_key))
            {
                return None;
            }
            host_tokens.push(name.clone());
        }
        Some(TargetSpec::RepoPath { id, .. })
        | Some(TargetSpec::BinaryFile { id, .. })
        | Some(TargetSpec::ContainerLab { id, .. }) => {
            host_tokens.push(id.clone());
        }
        _ => {}
    }
    if host_tokens.is_empty() {
        if let Ok(u) = reqwest::Url::parse(tgt_key)
            && let Some(h) = u.host_str()
        {
            host_tokens.push(h.to_string());
        } else {
            let stripped = tgt_key
                .strip_prefix("host:")
                .or_else(|| tgt_key.strip_prefix("web:"))
                .unwrap_or(tgt_key);
            let host_only = stripped.split(':').next().unwrap_or(stripped).trim();
            if !host_only.is_empty() {
                host_tokens.push(host_only.to_string());
            }
        }
    }

    if host_tokens.iter().any(|tok| state_has_host_touch(st, tok)) {
        return None;
    }

    Some(format!(
        "Zero-Touch Seed Guard: refusing to prune authorized seed '{}' (`{tgt_key}`) before any minimal first-touch probe, EndpointObservation, or same-target DeadEnd is recorded in the Case ledger.",
        ex.id
    ))
}

impl ToolExecutor {
    fn propagate_read_taint(&self, ctx: &ToolContext, cur_state: &CaseState, reason: String) {
        if ctx.actor == ActorRole::Operator {
            return;
        }
        let actor_missing =
            !ctx.actor_id.is_empty() && !cur_state.intel_tainted_actors.contains(&ctx.actor_id);
        let intent_missing = ctx
            .active_intent_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .is_some_and(|iid| !cur_state.intel_tainted_intents.contains(iid));
        if actor_missing || intent_missing {
            let _ = self.broker.store().propagate_intel_taint(
                ActorRole::Runtime,
                "runtime-fs",
                (!ctx.actor_id.is_empty()).then(|| ctx.actor_id.clone()),
                ctx.active_intent_id.clone().filter(|s| !s.is_empty()),
                reason,
            );
        }
    }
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
];

fn normalize_risk_area(raw: &str) -> std::result::Result<String, String> {
    holmes_kernel::normalize_risk_area(raw)
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            format!(
                "invalid `risk_area` '{raw}'; allowed values: {}",
                CANONICAL_RISK_AREAS.join(", ")
            )
        })
}

fn infer_priority_risk_areas(path_template: &str, on_wire_methods: &[&str]) -> Vec<&'static str> {
    let lc = path_template.to_ascii_lowercase();
    let has_write = on_wire_methods
        .iter()
        .any(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"));
    let has_id = path_template.contains("{id}")
        || path_template.contains("{uuid}")
        || lc.contains("/:")
        || lc.ends_with("/id");
    let mut areas = Vec::new();
    let mut push_unique = |a: &'static str| {
        if !areas.contains(&a) {
            areas.push(a);
        }
    };
    if has_id || has_write {
        push_unique("idor_bac");
    }
    if on_wire_methods
        .iter()
        .any(|m| matches!(*m, "POST" | "PUT" | "PATCH"))
    {
        push_unique("mass_assignment");
    }
    if lc.contains("login")
        || lc.contains("auth")
        || lc.contains("token")
        || lc.contains("session")
        || lc.contains("sso")
        || lc.contains("signup")
        || lc.contains("register")
        || lc.contains("reset")
        || lc.contains("invite")
    {
        push_unique("authn_session");
        push_unique("business_logic");
    } else if has_write {
        push_unique("business_logic");
    }
    if lc.contains("url")
        || lc.contains("webhook")
        || lc.contains("avatar")
        || lc.contains("fetch")
        || lc.contains("import")
        || lc.contains("callback")
    {
        push_unique("ssrf");
    }
    if lc.contains("file")
        || lc.contains("download")
        || lc.contains("export")
        || lc.contains("template")
    {
        push_unique("path_traversal");
    }
    if lc.contains("search")
        || lc.contains("query")
        || lc.contains("filter")
        || lc.contains("graphql")
    {
        push_unique("sqli");
    }
    areas
}

fn surface_has_recorded_risk_area(
    state: &CaseState,
    origin: &str,
    path_template: &str,
    methods: &[&str],
    risk_area: &str,
) -> bool {
    let full_endpoint = format!("{origin}{path_template}");
    for entry in state.risk_coverage.values() {
        if !entry.risk_area.eq_ignore_ascii_case(risk_area) {
            continue;
        }
        let sk = entry.surface_key.trim();
        if sk.eq_ignore_ascii_case(&full_endpoint)
            || sk.eq_ignore_ascii_case(path_template)
            || methods.iter().any(|m| {
                sk.eq_ignore_ascii_case(&format!("{m} {full_endpoint}"))
                    || sk.eq_ignore_ascii_case(&format!("{m} {path_template}"))
            })
        {
            return true;
        }
    }
    false
}

/// Build a structured 2D empirical risk coverage summary (`#95` Step 2) for `read_endpoint_coverage(risk_gaps=true)`,
/// `GET /api/cases/{id}/risk-coverage`, and the Strategist planning digest.
pub fn build_risk_coverage_summary_json(state: &CaseState, origin_filter: Option<&str>) -> Value {
    let clean_orig = origin_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            holmes_kernel::normalize_web_origin_url(s).unwrap_or_else(|| s.to_ascii_lowercase())
        });
    let matches_origin = |candidate: &str| -> bool {
        let Some(ref want) = clean_orig else {
            return true;
        };
        candidate
            .to_ascii_lowercase()
            .contains(&want.to_ascii_lowercase())
    };

    let mut reported = 0usize;
    let mut needs_follow_up_cnt = 0usize;
    let mut no_issue_observed = 0usize;
    let mut ruled_out = 0usize;
    let mut not_applicable = 0usize;
    let mut follow_ups = Vec::new();

    for entry in state.risk_coverage.values() {
        if !matches_origin(&entry.surface_key) {
            continue;
        }
        match entry.outcome {
            RiskCoverageOutcome::Reported => reported += 1,
            RiskCoverageOutcome::NeedsFollowUp => {
                needs_follow_up_cnt += 1;
                if follow_ups.len() < 32 {
                    follow_ups.push(json!({
                        "surface_key": entry.surface_key,
                        "risk_area": entry.risk_area,
                        "reason": entry.reason,
                        "artifact_hashes": entry.artifact_hashes,
                        "recorded_by": entry.recorded_by,
                    }));
                }
            }
            RiskCoverageOutcome::NoIssueObserved => no_issue_observed += 1,
            RiskCoverageOutcome::RuledOut => ruled_out += 1,
            RiskCoverageOutcome::NotApplicable => not_applicable += 1,
        }
    }

    let mut high_value_unexamined = Vec::new();
    for node in state.endpoints.values() {
        if !matches_origin(&node.origin) {
            continue;
        }
        let mut wire_methods: Vec<&str> = Vec::new();
        for (method, cov) in &node.methods {
            if method == EndpointCoverageNode::DISCOVERED_METHOD {
                continue;
            }
            let has_substantive_wire = cov.vectors.values().any(|vec_cov| {
                vec_cov.roles.values().any(|ro| {
                    ro.on_wire
                        && !matches!(
                            ro.signal,
                            EndpointSignal::Denied
                                | EndpointSignal::NotFound
                                | EndpointSignal::Soft404
                                | EndpointSignal::TransportError
                        )
                })
            });
            if has_substantive_wire {
                wire_methods.push(method.as_str());
            }
        }
        if wire_methods.is_empty() {
            continue;
        }
        let is_high_value = wire_methods
            .iter()
            .any(|m| matches!(*m, "POST" | "PUT" | "PATCH" | "DELETE"))
            || node.path_template.contains("{id}")
            || node.path_template.contains("{uuid}");
        if !is_high_value {
            continue;
        }
        let priority_areas = infer_priority_risk_areas(&node.path_template, &wire_methods);
        let unexamined: Vec<&str> = priority_areas
            .into_iter()
            .filter(|area| {
                !surface_has_recorded_risk_area(
                    state,
                    &node.origin,
                    &node.path_template,
                    &wire_methods,
                    area,
                )
            })
            .collect();
        if !unexamined.is_empty() && high_value_unexamined.len() < 24 {
            high_value_unexamined.push(json!({
                "surface_key": format!("{}{}", node.origin, node.path_template),
                "origin": node.origin,
                "path_template": node.path_template,
                "methods": wire_methods,
                "unexamined_risk_areas": unexamined,
            }));
        }
    }

    json!({
        "total_recorded": reported + needs_follow_up_cnt + no_issue_observed + ruled_out + not_applicable,
        "counts_by_outcome": {
            "reported": reported,
            "needs_follow_up": needs_follow_up_cnt,
            "no_issue_observed": no_issue_observed,
            "ruled_out": ruled_out,
            "not_applicable": not_applicable,
        },
        "needs_follow_up": follow_ups,
        "high_value_unexamined": high_value_unexamined,
    })
}

fn synthesize_intent_title(intent_id: &str, description: Option<&str>) -> String {
    if let Some(desc) = description {
        let mut candidate = desc.trim();
        // If description starts with a `[Section Header]` tag, strip the bracket tag to surface the real mandate.
        if let Some(rest) = candidate.strip_prefix('[')
            && let Some((_, after_bracket)) = rest.split_once(']')
        {
            let trimmed_after = after_bracket.trim();
            if !trimmed_after.is_empty() {
                candidate = trimmed_after;
            }
        }
        let first_clause = candidate
            .split(['\n', '\r', '|', '。', '；'])
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(candidate);
        let first_sentence = first_clause
            .split(". ")
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or(first_clause);
        let clipped = clip_utf8_bytes(first_sentence.trim(), 96)
            .trim()
            .to_string();
        if !clipped.is_empty() {
            return clipped;
        }
    }
    let from_id = intent_id
        .trim()
        .trim_start_matches("int-")
        .trim_start_matches("intent-")
        .replace(['-', '_'], " ");
    let clean = clip_utf8_bytes(from_id.trim(), 96).trim().to_string();
    if clean.is_empty() {
        clip_utf8_bytes(intent_id.trim(), 96)
    } else {
        clean
    }
}

fn extract_concrete_dead_end_paths(text: &str) -> Vec<String> {
    const GENERIC_ROOT_PREFIXES: &[&str] = &[
        "/", "/api", "/app", "/web", "/v1", "/v2", "/v3", "/src", "/public", "/static", "/assets",
    ];
    let mut out = Vec::new();
    for raw_tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '(' | ')' | '[' | ']' | ',' | ';')
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let maybe_path = if tok.starts_with("http://") || tok.starts_with("https://") {
            reqwest::Url::parse(tok).ok().map(|u| u.path().to_string())
        } else if let Some(idx) = tok.find('/') {
            let candidate = &tok[idx..];
            (idx == 0 || tok[..idx].ends_with(':')).then(|| candidate.to_string())
        } else {
            None
        };
        let Some(raw_p) = maybe_path else {
            continue;
        };
        let clean_p = raw_p
            .split(['?', '#'])
            .next()
            .unwrap_or(&raw_p)
            .trim_end_matches('/')
            .to_string();
        if !clean_p.starts_with('/')
            || clean_p.len() < 4
            || clean_p.contains('*')
            || clean_p.contains('{')
            || clean_p.contains('}')
            || GENERIC_ROOT_PREFIXES
                .iter()
                .any(|g| clean_p.eq_ignore_ascii_case(g))
        {
            continue;
        }
        if !out
            .iter()
            .any(|ex: &String| ex.eq_ignore_ascii_case(&clean_p))
        {
            out.push(clean_p);
        }
    }
    out
}

fn extract_host_tokens_from_spec(state: &CaseState, spec: &str) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for orig in holmes_kernel::extract_target_web_origins(spec) {
        if let Ok(u) = reqwest::Url::parse(&orig)
            && let Some(h) = u.host_str()
        {
            hosts.insert(h.to_ascii_lowercase());
            if let Some(port) = u.port() {
                hosts.insert(format!("{}:{port}", h.to_ascii_lowercase()));
            }
        }
    }
    if let Some(t) = state.targets.get(spec)
        && let Some(h) = t.primary_host()
    {
        hosts.insert(h.to_ascii_lowercase());
    }
    if let Ok(u) = reqwest::Url::parse(spec.trim())
        && let Some(h) = u.host_str()
    {
        hosts.insert(h.to_ascii_lowercase());
        if let Some(port) = u.port() {
            hosts.insert(format!("{}:{port}", h.to_ascii_lowercase()));
        }
    } else {
        let trimmed = spec
            .trim()
            .trim_start_matches("host:")
            .trim_start_matches("web:");
        if !trimmed.is_empty()
            && !trimmed.starts_with('/')
            && !trimmed.contains(' ')
            && trimmed.contains('.')
        {
            let hp = trimmed
                .split('/')
                .next()
                .unwrap_or(trimmed)
                .to_ascii_lowercase();
            hosts.insert(hp.clone());
            if let Some((h, _)) = hp.split_once(':') {
                hosts.insert(h.to_string());
            }
        }
    }
    hosts
}

fn text_targets_dead_end_path(hay: &str, dead_path: &str) -> bool {
    let hay_lc = hay.to_ascii_lowercase();
    let needle_lc = dead_path.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel_pos) = hay_lc[search_from..].find(&needle_lc) {
        let start = search_from + rel_pos;
        let end = start + needle_lc.len();
        let left_ok = if start == 0 {
            true
        } else {
            let prev = hay_lc[..start].chars().next_back().unwrap_or(' ');
            if prev.is_whitespace() || matches!(prev, '\'' | '"' | '`' | '(' | '[' | ':' | ',') {
                true
            } else {
                // Allow `http(s)://host[:port]/dead_path` where `start` is the `/` right after authority.
                let prefix_slice = &hay_lc[..start];
                prefix_slice
                    .rsplit_once("://")
                    .is_some_and(|(_, authority)| !authority.is_empty() && !authority.contains('/'))
            }
        };
        let right_ok = if end >= hay_lc.len() {
            true
        } else {
            let next = hay_lc[end..].chars().next().unwrap_or(' ');
            next.is_whitespace()
                || matches!(
                    next,
                    '/' | '?' | '#' | '\'' | '"' | '`' | ')' | ']' | ',' | ';' | ':'
                )
        };
        if left_ok && right_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

fn resolve_single_artifact_hash(state: &holmes_kernel::CaseState, raw: &str) -> String {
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

fn normalize_opaque_blocker_spelling(raw: &str) -> String {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "auth_401_expired" | "auth401expired" => "auth401_expired".into(),
        "redirect_3xx_login" | "redirect3xxlogin" => "redirect3xx_login".into(),
        "soft_404_or_fault" | "soft404orfault" | "soft_404" | "soft404" => {
            "soft404_or_fault".into()
        }
        "waf" | "rate_limit" | "ratelimit" | "waf_block" => "waf_or_rate_limit".into(),
        "csrf" | "signature" => "csrf_or_signature".into(),
        "timeout" | "transport_error" => "transport_timeout".into(),
        _ => norm,
    }
}

fn resolve_verdict_json_artifact_hashes(state: &holmes_kernel::CaseState, mut val: Value) -> Value {
    if let Some(obj) = val.as_object_mut() {
        if let Some(kind_slot) = obj.get_mut("kind")
            && let Some(ks) = kind_slot.as_str()
        {
            *kind_slot = Value::String(ks.trim().to_ascii_lowercase().replace('-', "_"));
        }
        if let Some(blocker_slot) = obj.get_mut("blocker")
            && let Some(bs) = blocker_slot.as_str()
        {
            *blocker_slot = Value::String(normalize_opaque_blocker_spelling(bs));
        }
        let keys: Vec<String> = obj.keys().cloned().collect();
        for key in keys {
            if key.ends_with("_hashes") {
                if let Some(arr) = obj.get_mut(&key).and_then(Value::as_array_mut) {
                    for item in arr.iter_mut() {
                        if let Some(s) = item.as_str() {
                            *item = Value::String(resolve_single_artifact_hash(state, s));
                        }
                    }
                }
            } else if key.ends_with("_hash")
                && let Some(slot) = obj.get_mut(&key)
                && let Some(s) = slot.as_str()
            {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    *slot = Value::Null;
                } else {
                    *slot = Value::String(resolve_single_artifact_hash(state, trimmed));
                }
            }
        }
    }
    val
}

fn resolve_verdict_json_with_fallbacks(
    state: &holmes_kernel::CaseState,
    raw_val: Value,
    top_level_resolved_hashes: &BTreeSet<String>,
) -> Value {
    let mut val = resolve_verdict_json_artifact_hashes(state, raw_val);
    let Some(obj) = val.as_object_mut() else {
        return val;
    };
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if kind == "broken" {
        // Redirect any Curator-merged secondary finding IDs (`status == Rejected` with `merged_into`)
        // to their live active primary so concurrent E4 curation never breaks Worker settlement (#108).
        let mut canonical_fids = Vec::new();
        if let Some(farr) = obj.get("finding_ids").and_then(Value::as_array) {
            for item in farr {
                if let Some(fid) = item.as_str() {
                    let mut cur = fid;
                    let mut resolved = fid.to_string();
                    for _ in 0..4 {
                        let Some(f) = state.findings.get(cur) else {
                            break;
                        };
                        if f.status != FindingStatus::Rejected {
                            resolved = f.id.clone();
                            break;
                        }
                        let Some(next_id) =
                            f.signoff.as_ref().and_then(|s| s.merged_into.as_deref())
                        else {
                            break;
                        };
                        cur = next_id;
                    }
                    if !canonical_fids.contains(&resolved) {
                        canonical_fids.push(resolved);
                    }
                }
            }
        }
        if !canonical_fids.is_empty() {
            obj.insert("finding_ids".into(), json!(canonical_fids));
        }

        let needs_ev_fallback = obj
            .get("evidence_hashes")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if needs_ev_fallback {
            let mut fallback: Vec<String> = top_level_resolved_hashes.iter().cloned().collect();
            if fallback.is_empty() {
                for fid in &canonical_fids {
                    if let Some(f) = state.findings.get(fid) {
                        for h in &f.artifact_hashes {
                            if fallback.len() < 32 && !fallback.contains(h) {
                                fallback.push(h.clone());
                            }
                        }
                        for inst in &f.instances {
                            for h in &inst.artifact_hashes {
                                if fallback.len() < 32 && !fallback.contains(h) {
                                    fallback.push(h.clone());
                                }
                            }
                        }
                    }
                }
            }
            if !fallback.is_empty() {
                obj.insert("evidence_hashes".into(), json!(fallback));
            }
        }
    } else if kind == "recon_mapped" {
        let needs_surf_fallback = obj
            .get("surface_artifact_hashes")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty);
        if needs_surf_fallback && !top_level_resolved_hashes.is_empty() {
            let surf: Vec<String> = top_level_resolved_hashes.iter().cloned().collect();
            obj.insert("surface_artifact_hashes".into(), json!(surf));
        }
    }
    val
}

fn parse_settlement_verdict_value(
    val: Value,
) -> std::result::Result<holmes_kernel::SettlementVerdict, String> {
    match serde_json::from_value::<holmes_kernel::SettlementVerdict>(val.clone()) {
        Ok(v) => Ok(v),
        Err(first_err) => {
            if let Value::Object(mut map) = val
                && (map.remove("domain_cell").is_some() || map.remove("risk_area").is_some())
                && let Ok(v) =
                    serde_json::from_value::<holmes_kernel::SettlementVerdict>(Value::Object(map))
            {
                return Ok(v);
            }
            Err(format!(
                "invalid `verdict` payload for `complete_intent`: {first_err} (expected object with `kind` in [recon_mapped, broken, narrowed, opaque, gate_blocked])"
            ))
        }
    }
}

fn candidate_surface_keys_for_intent(
    state: &CaseState,
    target: Option<&str>,
    title: &str,
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_unique = |s: String| {
        let t = s.trim().to_string();
        if !t.is_empty() && !keys.contains(&t) {
            keys.push(t);
        }
    };
    let raw_tgt = target.map(str::trim).unwrap_or("");
    let tgt_paths = extract_concrete_dead_end_paths(raw_tgt);
    let title_paths = extract_concrete_dead_end_paths(title);
    let origins = {
        let mut origs = holmes_kernel::extract_target_web_origins(raw_tgt);
        if origs.is_empty() {
            origs = holmes_kernel::extract_target_web_origins(title);
        }
        if origs.is_empty()
            && state.targets.len() == 1
            && let Some((_, spec)) = state.targets.iter().next()
            && let Some(dedup) = holmes_kernel::canonical_origin_dedup_key(spec)
        {
            origs.insert(dedup);
        }
        origs
    };

    if !raw_tgt.is_empty() && (!tgt_paths.is_empty() || title_paths.is_empty()) {
        push_unique(raw_tgt.to_string());
    }
    for p in tgt_paths.iter().chain(title_paths.iter()) {
        let tmpl = endpoint_path_template(p);
        for orig in &origins {
            push_unique(format!("{orig}{tmpl}"));
            if tmpl != *p {
                push_unique(format!("{orig}{p}"));
            }
        }
    }
    keys
}

fn extract_explicit_http_methods(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tok in text.split(|c: char| !c.is_ascii_alphabetic()) {
        let up = tok.to_ascii_uppercase();
        if matches!(
            up.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            out.insert(up);
        }
    }
    out
}

fn auto_prune_open_intents_for_dead_end(
    store: &holmes_kernel::CaseStore,
    de: &DeadEnd,
    falsification_gate: bool,
) -> Vec<String> {
    let Ok(cur_state) = store.read_arc() else {
        return Vec::new();
    };
    if falsification_gate {
        let verified_surfaces = cur_state.validate_dead_end_wire_evidence(&de.artifact_hashes);
        if verified_surfaces.is_empty() {
            return Vec::new();
        }
        let candidates: Vec<Intent> = cur_state
            .intents
            .values()
            .filter(|i| i.status == IntentStatus::Open && i.claimed_by.is_none())
            .cloned()
            .collect();

        let mut pruned_ids = Vec::new();
        let reason_str = clip_utf8_bytes(
            &format!("Auto-pruned by wire-verified DeadEnd {}", de.fingerprint),
            480,
        );
        for mut intent in candidates {
            if intent.id.starts_with("int-seed-") || intent.id.starts_with("int-origin-baseline-") {
                continue;
            }
            let target_str = intent.target.as_deref().unwrap_or("");
            let mut intent_hosts = extract_host_tokens_from_spec(&cur_state, target_str);
            if intent_hosts.is_empty() {
                intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, &intent.title));
            }
            if intent_hosts.is_empty()
                && cur_state.targets.len() == 1
                && let Some(only_key) = cur_state.targets.keys().next()
            {
                intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, only_key));
            }
            let mut intent_paths = extract_concrete_dead_end_paths(target_str);
            for p in extract_concrete_dead_end_paths(&intent.title) {
                if !intent_paths.iter().any(|ex| ex.eq_ignore_ascii_case(&p)) {
                    intent_paths.push(p);
                }
            }
            if intent_paths.is_empty() {
                continue;
            }
            let mut intent_methods = extract_explicit_http_methods(target_str);
            intent_methods.extend(extract_explicit_http_methods(&intent.title));

            let matched =
                verified_surfaces
                    .iter()
                    .any(|(v_origin, v_path_tmpl, v_method, v_role)| {
                        let v_hosts = extract_host_tokens_from_spec(&cur_state, v_origin);
                        if !intent_hosts.iter().any(|h| v_hosts.contains(h)) {
                            return false;
                        }
                        let path_ok = intent_paths.iter().any(|ip| {
                            endpoint_path_template(ip).eq_ignore_ascii_case(v_path_tmpl)
                                || ip.eq_ignore_ascii_case(v_path_tmpl)
                        });
                        if !path_ok {
                            return false;
                        }
                        let v_meth_up = v_method.trim().to_ascii_uppercase();
                        let method_ok = intent_methods.is_empty()
                            || v_meth_up == "*"
                            || v_meth_up == EndpointCoverageNode::DISCOVERED_METHOD
                            || intent_methods.contains(&v_meth_up);
                        if !method_ok {
                            return false;
                        }
                        intent.required_capabilities.is_empty()
                            || intent.required_capabilities.iter().any(|cap| {
                                cap.eq_ignore_ascii_case(v_role)
                                    || (cap.eq_ignore_ascii_case("auth_session")
                                        && !matches!(
                                            v_role.trim().to_ascii_lowercase().as_str(),
                                            "" | "none"
                                                | "anon"
                                                | "anonymous"
                                                | "unauth"
                                                | "unauthenticated"
                                        ))
                            })
                    });
            if !matched {
                continue;
            }
            intent.status = IntentStatus::Pruned;
            intent.prune_reason = Some(reason_str.clone());
            intent.outcome_summary = Some(clip_utf8_bytes(
                &format!("{} ({})", reason_str, de.reason),
                480,
            ));
            if store
                .upsert_intent(ActorRole::Runtime, "dead-end-pruner", intent.clone())
                .is_ok()
            {
                pruned_ids.push(intent.id);
            }
        }
        return pruned_ids;
    }

    let mut dead_paths = extract_concrete_dead_end_paths(&de.fingerprint);
    for p in extract_concrete_dead_end_paths(&de.target) {
        if !dead_paths.iter().any(|ex| ex.eq_ignore_ascii_case(&p)) {
            dead_paths.push(p);
        }
    }
    if dead_paths.is_empty() {
        return Vec::new();
    }
    let mut de_hosts = extract_host_tokens_from_spec(&cur_state, &de.target);
    de_hosts.extend(extract_host_tokens_from_spec(&cur_state, &de.fingerprint));
    if de_hosts.is_empty() {
        return Vec::new();
    }

    let candidates: Vec<Intent> = cur_state
        .intents
        .values()
        .filter(|i| i.status == IntentStatus::Open && i.claimed_by.is_none())
        .cloned()
        .collect();

    let mut pruned_ids = Vec::new();
    let tag = format!("[Auto-Pruned by DeadEnd {}]", de.fingerprint);

    for mut intent in candidates {
        // Never auto-prune initial seed or origin-wide baseline intents unless their target/title
        // explicitly focuses on the dead-end path itself.
        if intent.id.starts_with("int-seed-") || intent.id.starts_with("int-origin-baseline-") {
            continue;
        }
        let mut intent_hosts = intent
            .target
            .as_deref()
            .map(|t| extract_host_tokens_from_spec(&cur_state, t))
            .unwrap_or_default();
        if intent_hosts.is_empty() {
            intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, &intent.title));
            intent_hosts.extend(extract_host_tokens_from_spec(
                &cur_state,
                &intent.description,
            ));
        }
        if intent_hosts.is_empty()
            && cur_state.targets.len() == 1
            && let Some(only_key) = cur_state.targets.keys().next()
        {
            intent_hosts.extend(extract_host_tokens_from_spec(&cur_state, only_key));
        }
        if !intent_hosts.iter().any(|h| de_hosts.contains(h)) {
            continue;
        }
        let target_str = intent.target.as_deref().unwrap_or("");
        let matches_specific_path = dead_paths.iter().any(|dp| {
            text_targets_dead_end_path(target_str, dp)
                || text_targets_dead_end_path(&intent.title, dp)
        });
        if !matches_specific_path {
            continue;
        }
        intent.status = IntentStatus::Completed;
        if !intent.description.contains(&tag) {
            intent.description =
                clip_utf8_bytes(&format!("{} {tag}", intent.description.trim_end()), 3900);
        }
        intent.outcome_summary = Some(clip_utf8_bytes(&format!("{tag} {}", de.reason), 480));
        if store
            .upsert_intent(ActorRole::Runtime, "dead-end-pruner", intent.clone())
            .is_ok()
        {
            pruned_ids.push(intent.id);
        }
    }
    pruned_ids
}

fn build_http_batch_untrusted_preview(
    store: &holmes_kernel::CaseStore,
    artifact_hash: &str,
    preview_bytes: usize,
    extra_secrets: &[String],
) -> Option<String> {
    if preview_bytes == 0 {
        return None;
    }
    let bytes = store.read_artifact(artifact_hash).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let raw_body = val
        .pointer("/response/body")
        .or_else(|| val.pointer("/response/body_preview"))
        .and_then(Value::as_str)?;
    if raw_body.trim().is_empty() || raw_body.starts_with("[BINARY RESPONSE") {
        return None;
    }
    let pre_slice = clip_utf8_bytes(raw_body, preview_bytes.saturating_mul(4).max(512));
    let sanitized = holmes_kernel::strip_ansi_and_control_chars(&pre_slice);
    let redacted = holmes_kernel::redact_with_extra_secrets(&sanitized, extra_secrets);
    let trimmed = redacted.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(clip_utf8_bytes(trimmed, preview_bytes))
}

// ---------------------------------------------------------------------------
// Native Cross-Platform Browser Engine Tools (`#93`)
// ---------------------------------------------------------------------------

pub fn is_native_browser_tool(name: &str) -> bool {
    CURATED_CHROME_HOOK_TOOLS.contains(&name)
}

fn native_browser_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "browser_launch".into(),
            description: "Launch or reuse an isolated headless Chromium slot routed via `EgressProxy` with JS crypto/XHR/fetch hooks preloaded and optional origin-pinned `auth_profile`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "start_url": { "type": "string", "description": "Optional initial in-scope HTTP(S) URL" },
                    "slot": { "type": "string", "description": "Slot alias ('a' primary or 'b' secondary)" },
                    "auth_profile": { "type": "string", "description": "Optional role from auth_profiles.json pinned to start_url's origin" },
                    "headers": { "type": "object", "description": "Optional extra headers pinned to start_url's origin" },
                    "wait_ms": { "type": "integer", "minimum": 100, "maximum": 12000 }
                }
            }),
        },
        ToolDefinition {
            name: "browser_open_real".into(),
            description: "Launch an isolated headed Chromium window via `EgressProxy` for interactive SSO/CAPTCHA flows.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "start_url": { "type": "string" },
                    "slot": { "type": "string" },
                    "wait_ms": { "type": "integer", "minimum": 100, "maximum": 12000 }
                }
            }),
        },
        ToolDefinition {
            name: "browser_attach".into(),
            description: "Attach a browser slot to a local loopback CDP endpoint (`ws://` or `http://`) with Case Scope guards.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "cdp_url": { "type": "string", "description": "Loopback CDP WebSocket or HTTP endpoint" },
                    "start_url": { "type": "string" },
                    "slot": { "type": "string" }
                },
                "required": ["cdp_url"]
            }),
        },
        ToolDefinition {
            name: "browser_navigate".into(),
            description: "Navigate the browser slot to an in-scope HTTP(S) `url` with optional origin-pinned `auth_profile` or `headers`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "In-scope HTTP(S) URL" },
                    "slot": { "type": "string" },
                    "auth_profile": { "type": "string", "description": "Optional role from auth_profiles.json pinned to url's origin" },
                    "headers": { "type": "object" },
                    "wait_ms": { "type": "integer", "minimum": 100, "maximum": 12000 }
                },
                "required": ["url"]
            }),
        },
        ToolDefinition {
            name: "browser_snapshot_actions".into(),
            description: "Capture an indexed JEV interactive DOM snapshot (`e1..eN` controls, visible text, and JS dialogs) for `browser_action`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "slot": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "browser_action".into(),
            description: "Perform a UI action (`click`, `fill`, `type`, `press`, `select`, `scroll`, `wait`, `reload`, `click_xy`) by `action_id`, `selector`, or `(x, y)`, syncing acquired session tokens to the Case Vault.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "action_id": { "type": "string", "description": "JEV element ID from `browser_snapshot_actions` (e.g. 'e1', 'scroll_down')" },
                    "kind": { "type": "string", "enum": ["click", "fill", "type", "press", "select", "scroll", "wait", "reload", "goto", "click_xy"] },
                    "selector": { "type": "string", "description": "Optional CSS selector when not using `action_id`" },
                    "text": { "type": "string", "description": "Text to fill/type or option value" },
                    "key": { "type": "string", "description": "Key name for `press` (e.g. 'Enter', 'Tab', 'Escape')" },
                    "x": { "type": "number" },
                    "y": { "type": "number" },
                    "submit": { "type": "boolean", "description": "Press Enter after filling (default false)" },
                    "observe": { "type": "boolean", "description": "Return updated JEV snapshot after action (default true)" },
                    "wait_ms": { "type": "integer", "minimum": 50, "maximum": 5000 },
                    "slot": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "browser_eval".into(),
            description: "Evaluate JavaScript in page context (`js`) or set `dump_hooks=true` to drain captured crypto/XHR/fetch hook events.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "js": { "type": "string", "description": "JavaScript expression or async IIFE" },
                    "dump_hooks": { "type": "boolean", "description": "Drain `window.__hookDump()` buffer when true" },
                    "slot": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "browser_cookies_set".into(),
            description: "Inject in-scope cookies (`{ name, value, url?, domain?, path?, secure?, httpOnly?, sameSite? }`) into the browser slot and sync to the Case Vault.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "cookies": {
                        "type": "array",
                        "items": { "type": "object" }
                    },
                    "slot": { "type": "string" }
                },
                "required": ["cookies"]
            }),
        },
        ToolDefinition {
            name: "browser_sitemap".into(),
            description: "Summarize in-scope origins, SPA routes, and XHR/Fetch endpoints captured in the browser slot's network ring.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "slot": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "browser_network_dump".into(),
            description: "Query recent HTTP/XHR/Fetch exchanges in the browser slot (`id`, `method`, `url`, `status`, headers, body previews) for `browser_replay`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "contains": { "type": "string", "description": "Case-insensitive substring filter across URL and bodies" },
                    "method": { "type": "string" },
                    "status": { "type": "integer" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 256 },
                    "slot": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "browser_replay".into(),
            description: "Replay a captured browser exchange (`event_id`) with optional parameter/header/body/URL overrides or `find`/`replace_with` via `RuntimeBroker`, returning `artifact_hash`.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "event_id": { "type": "string", "description": "Captured exchange ID (e.g. 'ev-0002')" },
                    "method": { "type": "string" },
                    "url": { "type": "string" },
                    "headers": { "type": "object" },
                    "body": { "type": "string" },
                    "find": { "type": "string", "description": "Optional substring to replace across URL, headers, and body" },
                    "replace_with": { "type": "string", "description": "Replacement string for `find`" },
                    "slot": { "type": "string" }
                },
                "required": ["event_id"]
            }),
        },
        ToolDefinition {
            name: "browser_request_dual".into(),
            description: "Send an HTTP request across two browser session slots (`slot_a` vs `slot_b` or `'anon'`) via `RuntimeBroker` to compare cross-role BOLA/IDOR responses.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "method": { "type": "string", "description": "HTTP method (default GET)" },
                    "url": { "type": "string", "description": "Target in-scope HTTP(S) URL" },
                    "slot_a": { "type": "string", "description": "Primary authenticated slot (default 'a')" },
                    "slot_b": { "type": "string", "description": "Secondary slot ('b' or 'anon')" },
                    "headers": { "type": "object" },
                    "body": { "type": "string" }
                },
                "required": ["url"]
            }),
        },
        ToolDefinition {
            name: "browser_close".into(),
            description: "Sync active in-scope cookies and `localStorage` tokens into `auth_profiles.json` and close the browser slot.".into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "slot": { "type": "string" }
                }
            }),
        },
    ]
}

fn collect_browser_intel_guard_fields<'a>(args: &'a Value, scratch: &'a mut Vec<(String, String)>) {
    const SKIP_META_KEYS: &[&str] = &[
        "slot",
        "slot_a",
        "slot_b",
        "project",
        "auth_profile",
        "auth_role",
        "event_id",
        "action_id",
        "kind",
        "wait_ms",
        "limit",
        "status",
        "submit",
        "observe",
        "dump_hooks",
        "headless",
    ];
    let Some(obj) = args.as_object() else {
        return;
    };
    for (k, v) in obj {
        if SKIP_META_KEYS.contains(&k.as_str()) {
            continue;
        }
        match v {
            Value::String(s) if !s.trim().is_empty() => {
                scratch.push((k.clone(), s.clone()));
            }
            Value::Array(_) | Value::Object(_) => {
                let ser = v.to_string();
                if !ser.is_empty() && ser != "{}" && ser != "[]" {
                    scratch.push((k.clone(), ser));
                }
            }
            _ => {}
        }
    }
}

fn json_obj_to_header_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            } else if !v.is_null() {
                out.insert(k.clone(), v.to_string());
            }
        }
    }
    out
}

impl ToolExecutor {
    async fn execute_native_browser_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        mut args: Value,
    ) -> std::result::Result<Value, String> {
        if !args.is_object() {
            args = json!({});
        }
        let started = now_ms();
        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let state = self
            .broker
            .store()
            .read_arc()
            .map_err(|e| format!("failed to read Case state: {e}"))?;

        if state.operational_state != CaseOperationalState::Active && tool_name != "browser_close" {
            return Err(format!(
                "Case '{}' is {:?}; browser execution blocked (`{tool_name}`)",
                state.case_id, state.operational_state
            ));
        }

        // `#90`: Host-window / external-CDP attachment (`browser_open_real`, `browser_attach`) are
        // strictly blocked when external web intel taint is active!
        if matches!(tool_name, "browser_open_real" | "browser_attach")
            && let Some(reason) = self.broker.web_intel_exec_gate_reason_for(
                &state,
                ctx.actor,
                &ctx.actor_id,
                ctx.active_intent_id.as_deref(),
            )
        {
            let _ = self.broker.store().record_execution(ExecutionRecord {
                id: exec_id,
                actor: ctx.actor,
                actor_id: ctx.actor_id.clone(),
                tool: tool_name.to_string(),
                target: None,
                args_preview: args.to_string().chars().take(300).collect(),
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: started,
                finished_at_ms: Some(now_ms()),
                intent_id: ctx.active_intent_id.clone(),
                error: Some(reason.clone()),
                endpoint: None,
                intel_usage: None,
            });
            return Err(reason);
        }

        // `#90` IntelGuard Synergy: scan EVERY input parameter (`url`, `selector`, `value`/`text`,
        // `js`/`expression`/`script`, `headers`, `body`, `cookies`, `find`/`replace_with`) for
        // Case vault secrets / harvested tokens BEFORE touching CDP!
        if ctx.actor != ActorRole::Operator {
            let mut pairs_owned = Vec::new();
            collect_browser_intel_guard_fields(&args, &mut pairs_owned);
            let field_refs: Vec<(&str, &str)> = pairs_owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if !field_refs.is_empty()
                && let Err(leak_err) = self.broker.intel_guard_dns_check(&state, &field_refs)
            {
                let msg = format!("IntelGuard blocked `{tool_name}`: {leak_err}");
                let _ = self.broker.store().record_execution(ExecutionRecord {
                    id: exec_id,
                    actor: ctx.actor,
                    actor_id: ctx.actor_id.clone(),
                    tool: tool_name.to_string(),
                    target: args
                        .get("url")
                        .or_else(|| args.get("start_url"))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    args_preview: "[redacted by IntelGuard]".into(),
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: started,
                    finished_at_ms: Some(now_ms()),
                    intent_id: ctx.active_intent_id.clone(),
                    error: Some(msg.clone()),
                    endpoint: None,
                    intel_usage: None,
                });
                return Err(msg);
            }
        }

        // Resolve per-actor isolated slot ownership (`worker-N` / `worker-N-b` vs `lead` / `operator`).
        let resolve_slot =
            |raw: Option<&str>, default_alias: &str| -> std::result::Result<String, String> {
                let raw_s = raw.unwrap_or(default_alias).trim();
                if let Some((proj_part, slot_part)) = raw_s.split_once("::") {
                    if !proj_part.trim().eq_ignore_ascii_case(&state.case_id)
                        && ctx.actor != ActorRole::Worker
                    {
                        return Err(format!(
                            "`{tool_name}` slot cannot target another Case project ('{proj_part}')"
                        ));
                    }
                    if ctx.actor == ActorRole::Worker {
                        return Ok(scoped_worker_browser_slot(&ctx.actor_id, slot_part));
                    }
                    return Ok(holmes_runtime::sanitize_slot_name(slot_part));
                }
                if ctx.actor == ActorRole::Worker {
                    Ok(scoped_worker_browser_slot(&ctx.actor_id, raw_s))
                } else {
                    let fallback = if ctx.actor == ActorRole::Lead {
                        "lead"
                    } else {
                        "operator"
                    };
                    if raw_s.is_empty() || raw_s == "default" || raw_s == "a" {
                        Ok(fallback.to_string())
                    } else {
                        Ok(holmes_runtime::sanitize_slot_name(raw_s))
                    }
                }
            };

        let eff_slot = resolve_slot(args.get("slot").and_then(Value::as_str), "a")?;

        // Pre-validate `url` / `start_url` against Case Scope, operator bans, and DNS SSRF BEFORE touching CDP!
        for url_field in ["url", "start_url"] {
            if let Some(raw_u) = args
                .get(url_field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "about:blank")
            {
                self.broker
                    .validate_effective_url_target(&state, raw_u)
                    .await
                    .map_err(|e| format!("`{tool_name}` `{url_field}` denied: {e}"))?;
            }
        }

        let wait_ms = args
            .get("wait_ms")
            .and_then(Value::as_u64)
            .unwrap_or(900)
            .clamp(50, 12_000);

        let mut arg_warning: Option<String> = None;
        let result_res: std::result::Result<(Value, bool), String> = match tool_name {
            "browser_launch" => {
                let egress = self
                    .broker
                    .ensure_proxy()
                    .await
                    .map_err(|e| e.to_string())?;
                let slot = self
                    .broker
                    .browser_manager()
                    .get_or_create_slot(&eff_slot, &egress)
                    .await
                    .map_err(|e| e.to_string())?;
                let start_url = opt_str(&args, "start_url");
                if let Some(ref u) = start_url
                    && u.trim() != "about:blank"
                    && !u.trim().is_empty()
                {
                    if let Some(prof) =
                        opt_str(&args, "auth_profile").or_else(|| opt_str(&args, "auth_role"))
                    {
                        slot.apply_vault_auth_role(&prof, u)
                            .map_err(|e| e.to_string())?;
                    }
                    let extra_hdrs = json_obj_to_header_map(args.get("headers"));
                    if !extra_hdrs.is_empty() {
                        slot.pin_headers_for_origin(u, extra_hdrs);
                    }
                    let mut nav = slot.navigate(u, wait_ms).await.map_err(|e| e.to_string())?;
                    if let Some(obj) = nav.as_object_mut() {
                        obj.insert("project".into(), json!(state.case_id));
                        obj.insert("slot".into(), json!(eff_slot));
                    }
                    Ok((nav, true))
                } else {
                    let sum = slot.summary().await;
                    Ok((
                        json!({
                            "ok": true,
                            "project": state.case_id,
                            "slot": eff_slot,
                            "url": sum.url,
                            "title": sum.title,
                        }),
                        false,
                    ))
                }
            }

            "browser_open_real" => {
                let egress = self
                    .broker
                    .ensure_proxy()
                    .await
                    .map_err(|e| e.to_string())?;
                let slot = self
                    .broker
                    .browser_manager()
                    .open_real_slot(&eff_slot, &egress)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(u) = opt_str(&args, "start_url")
                    .filter(|s| !s.trim().is_empty() && s.trim() != "about:blank")
                {
                    let mut nav = slot
                        .navigate(&u, wait_ms)
                        .await
                        .map_err(|e| e.to_string())?;
                    if let Some(obj) = nav.as_object_mut() {
                        obj.insert("mode".into(), json!("headed_real"));
                        obj.insert("project".into(), json!(state.case_id));
                    }
                    Ok((nav, true))
                } else {
                    Ok((
                        json!({
                            "ok": true,
                            "mode": "headed_real",
                            "project": state.case_id,
                            "slot": eff_slot,
                        }),
                        false,
                    ))
                }
            }

            "browser_attach" => {
                let cdp_url = req_str(&args, "cdp_url")?;
                let parsed_cdp = url::Url::parse(cdp_url.trim())
                    .map_err(|e| format!("invalid `cdp_url`: {e}"))?;
                let host = parsed_cdp.host_str().unwrap_or("");
                if !matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
                    return Err(format!(
                        "`cdp_url` must point to local loopback browser (got '{host}')"
                    ));
                }
                let egress = self
                    .broker
                    .ensure_proxy()
                    .await
                    .map_err(|e| e.to_string())?;
                let slot = self
                    .broker
                    .browser_manager()
                    .attach_external_slot(&eff_slot, &cdp_url, &egress)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(u) = opt_str(&args, "start_url")
                    .filter(|s| !s.trim().is_empty() && s.trim() != "about:blank")
                {
                    let _ = slot
                        .navigate(&u, wait_ms)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                let sum = slot.summary().await;
                Ok((
                    json!({
                        "ok": true,
                        "mode": "attached",
                        "project": state.case_id,
                        "slot": eff_slot,
                        "url": sum.url,
                        "title": sum.title,
                    }),
                    true,
                ))
            }

            "browser_navigate" => {
                let url = req_str(&args, "url")?;
                let egress = self
                    .broker
                    .ensure_proxy()
                    .await
                    .map_err(|e| e.to_string())?;
                let slot = self
                    .broker
                    .browser_manager()
                    .get_or_create_slot(&eff_slot, &egress)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(prof) =
                    opt_str(&args, "auth_profile").or_else(|| opt_str(&args, "auth_role"))
                {
                    slot.apply_vault_auth_role(&prof, &url)
                        .map_err(|e| e.to_string())?;
                }
                let extra_hdrs = json_obj_to_header_map(args.get("headers"));
                if !extra_hdrs.is_empty() {
                    slot.pin_headers_for_origin(&url, extra_hdrs);
                }
                let mut nav = slot
                    .navigate(&url, wait_ms)
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(obj) = nav.as_object_mut() {
                    obj.insert("project".into(), json!(state.case_id));
                }
                Ok((nav, true))
            }

            "browser_snapshot_actions" => {
                let slot = self
                    .broker
                    .browser_manager()
                    .get_slot(&eff_slot)
                    .await
                    .ok_or_else(|| {
                        format!("browser slot '{eff_slot}' is not open — call `browser_launch` or `browser_navigate` first")
                    })?;
                let snap = slot.snapshot_actions().await.map_err(|e| e.to_string())?;
                Ok((snap, false))
            }

            "browser_action" => {
                let slot = self
                    .broker
                    .browser_manager()
                    .get_slot(&eff_slot)
                    .await
                    .ok_or_else(|| {
                        format!("browser slot '{eff_slot}' is not open — call `browser_launch` or `browser_navigate` first")
                    })?;
                let action_id = opt_str(&args, "action_id")
                    .or_else(|| opt_str(&args, "id"))
                    .or_else(|| opt_str(&args, "element_id"))
                    .or_else(|| opt_str(&args, "target_id"));
                let text = opt_str(&args, "text").or_else(|| opt_str(&args, "value"));
                let req = holmes_runtime::BrowserActionRequest {
                    action_id,
                    kind: opt_str(&args, "kind"),
                    selector: opt_str(&args, "selector"),
                    text,
                    key: opt_str(&args, "key"),
                    url: opt_str(&args, "url"),
                    x: args.get("x").and_then(Value::as_f64),
                    y: args.get("y").and_then(Value::as_f64),
                    submit: args.get("submit").and_then(Value::as_bool).unwrap_or(false),
                    observe: args.get("observe").and_then(Value::as_bool).unwrap_or(true),
                    wait_ms: args.get("wait_ms").and_then(Value::as_u64),
                };
                let out = slot.perform_action(req).await.map_err(|e| e.to_string())?;
                Ok((out, true))
            }

            "browser_eval" => {
                let slot = self
                    .broker
                    .browser_manager()
                    .get_slot(&eff_slot)
                    .await
                    .ok_or_else(|| {
                        format!("browser slot '{eff_slot}' is not open — call `browser_launch` or `browser_navigate` first")
                    })?;
                let dump_hooks = args
                    .get("dump_hooks")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let expr = opt_str(&args, "js")
                    .or_else(|| opt_str(&args, "expression"))
                    .or_else(|| opt_str(&args, "script"))
                    .or_else(|| opt_str(&args, "code"));
                let out = slot
                    .eval_js(expr.as_deref(), dump_hooks)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((out, false))
            }

            "browser_cookies_set" => {
                let cookies = args
                    .get("cookies")
                    .and_then(Value::as_array)
                    .ok_or("browser_cookies_set requires a `cookies` array")?
                    .clone();
                let egress = self
                    .broker
                    .ensure_proxy()
                    .await
                    .map_err(|e| e.to_string())?;
                let slot = self
                    .broker
                    .browser_manager()
                    .get_or_create_slot(&eff_slot, &egress)
                    .await
                    .map_err(|e| e.to_string())?;
                let out = slot
                    .set_cookies(&cookies)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((out, true))
            }

            "browser_sitemap" => {
                let slot = self
                    .broker
                    .browser_manager()
                    .get_slot(&eff_slot)
                    .await
                    .ok_or_else(|| {
                        format!("browser slot '{eff_slot}' is not open — call `browser_launch` or `browser_navigate` first")
                    })?;
                Ok((slot.build_sitemap(), false))
            }

            "browser_network_dump" => {
                if args.get("dump_hooks").is_some() {
                    arg_warning = Some(
                        "`browser_network_dump` does not accept `dump_hooks`; invoke `browser_eval(dump_hooks=true)` to inspect JS crypto/XHR/fetch hooks."
                            .into(),
                    );
                }
                let slot = self
                    .broker
                    .browser_manager()
                    .get_slot(&eff_slot)
                    .await
                    .ok_or_else(|| {
                        format!("browser slot '{eff_slot}' is not open — call `browser_launch` or `browser_navigate` first")
                    })?;
                let contains = opt_str(&args, "contains");
                let method = opt_str(&args, "method");
                let status = args.get("status").and_then(Value::as_u64).map(|n| n as u16);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
                Ok((
                    slot.dump_network(contains.as_deref(), method.as_deref(), status, limit),
                    false,
                ))
            }

            "browser_replay" => {
                let event_id = req_str(&args, "event_id")?;
                let overrides = holmes_runtime::ReplayOverrides {
                    method: opt_str(&args, "method"),
                    url: opt_str(&args, "url"),
                    headers: json_obj_to_header_map(args.get("headers")),
                    body: args
                        .get("body")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    find: opt_str(&args, "find"),
                    replace_with: args
                        .get("replace_with")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                };
                // `broker.browser_replay` records its own wire HTTP execution & Risk Gate #1 check!
                return self
                    .broker
                    .browser_replay(
                        ctx.actor,
                        &ctx.actor_id,
                        ctx.active_intent_id.clone(),
                        &eff_slot,
                        &event_id,
                        overrides,
                    )
                    .await
                    .map_err(|e| e.to_string());
            }

            "browser_request_dual" => {
                let url = req_str(&args, "url")?;
                let method = opt_str(&args, "method").unwrap_or_else(|| "GET".into());
                let slot_a = resolve_slot(args.get("slot_a").and_then(Value::as_str), "a")?;
                let raw_b = args.get("slot_b").and_then(Value::as_str).unwrap_or("b");
                let slot_b = if matches!(
                    raw_b.trim().to_ascii_lowercase().as_str(),
                    "anon" | "anonymous" | "none" | "unauth"
                ) {
                    "anon".into()
                } else {
                    resolve_slot(Some(raw_b), "b")?
                };
                let extra_headers = json_obj_to_header_map(args.get("headers"));
                let body = args
                    .get("body")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                return self
                    .broker
                    .browser_request_dual(
                        ctx.actor,
                        &ctx.actor_id,
                        ctx.active_intent_id.clone(),
                        &slot_a,
                        &slot_b,
                        &method,
                        &url,
                        extra_headers,
                        body,
                    )
                    .await
                    .map_err(|e| e.to_string());
            }

            "browser_close" => {
                let mut synced_prof: Option<String> = None;
                if let Some(slot) = self.broker.browser_manager().get_slot(&eff_slot).await {
                    synced_prof = slot
                        .sync_slot_to_vault(ctx.actor, &ctx.actor_id, &BTreeSet::new(), false)
                        .await
                        .ok()
                        .flatten();
                }
                let closed = self.broker.browser_manager().close_slot(&eff_slot).await;
                let mut res = json!({
                    "ok": true,
                    "slot": eff_slot,
                    "closed": closed,
                });
                if let Some(sp) = synced_prof
                    && let Some(obj) = res.as_object_mut()
                {
                    obj.insert("holmes_synced_auth_profile".into(), json!(sp));
                    if let Ok(cur) = self.broker.store().read_arc() {
                        let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                            case_id: cur.case_id.clone(),
                            revision: cur.revision,
                        });
                    }
                }
                Ok((res, false))
            }

            other => Err(format!("unsupported native browser tool '{other}'")),
        };

        let (mut payload, should_sync_vault) = result_res?;
        if let Some(w) = arg_warning
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("holmes_warning".into(), json!(w));
        }

        let mut hashes = BTreeSet::new();
        if let Ok(bytes) = serde_json::to_vec_pretty(&payload)
            && let Ok(meta) = self.broker.store().store_artifact(
                ActorRole::Runtime,
                "native-browser",
                "application/json",
                format!("browser:{tool_name}:{eff_slot}"),
                &bytes,
            )
        {
            hashes.insert(meta.hash);
        }

        if should_sync_vault
            && let Some(slot) = self.broker.browser_manager().get_slot(&eff_slot).await
        {
            match slot
                .sync_slot_to_vault(ctx.actor, &ctx.actor_id, &hashes, false)
                .await
            {
                Ok(Some(prof_id)) => {
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("holmes_synced_auth_profile".into(), json!(prof_id));
                    }
                    if let Ok(cur) = self.broker.store().read_arc() {
                        let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                            case_id: cur.case_id.clone(),
                            revision: cur.revision,
                        });
                    }
                }
                Ok(None) if matches!(tool_name, "browser_cookies_set" | "browser_attach") => {
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert(
                            "holmes_auth_sync_note".into(),
                            json!("No in-scope session cookies or auth tokens found to sync into auth_profiles.json"),
                        );
                    }
                }
                _ => {}
            }
        }

        let _ = self.broker.store().record_execution(ExecutionRecord {
            id: exec_id,
            actor: ctx.actor,
            actor_id: ctx.actor_id.clone(),
            tool: tool_name.to_string(),
            target: args
                .get("url")
                .or_else(|| args.get("start_url"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            args_preview: args.to_string().chars().take(300).collect(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: hashes,
            started_at_ms: started,
            finished_at_ms: Some(now_ms()),
            intent_id: ctx.active_intent_id.clone(),
            error: None,
            endpoint: None,
            intel_usage: None,
        });

        Ok(payload)
    }

    fn execute_query_estate_graph(
        &self,
        state: &CaseState,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        let estate = self
            .broker
            .estate_graph()
            .ok_or_else(|| "estate graph store is not attached to this runtime".to_string())?;
        // HARD TENANT ISOLATION: derive `program_id` strictly from the Case ledger;
        // NEVER read or accept `program_id` from LLM tool arguments.
        let program_id = state
            .program_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "this Case is not linked to an AssetProgram; query_estate_graph is unavailable"
                    .to_string()
            })?;
        let scope = holmes_kernel::EstateScopeFilter::new(
            program_id,
            Some(state.case_id.clone()),
            now_ms(),
        );
        let strip_prefix = |raw: &str| -> String {
            let t = raw.trim();
            t.strip_prefix("web_origin:")
                .or_else(|| t.strip_prefix("domain:"))
                .or_else(|| t.strip_prefix("host_port:"))
                .unwrap_or(t)
                .trim_end_matches('/')
                .to_string()
        };
        let mode = opt_str(args, "mode")
            .unwrap_or_else(|| "neighborhood".into())
            .trim()
            .to_ascii_lowercase();
        match mode.as_str() {
            "" | "neighborhood" => {
                let mut seeds: Vec<String> = match args.get("seeds") {
                    Some(Value::String(s)) => {
                        let cleaned = strip_prefix(s);
                        if cleaned.is_empty() {
                            Vec::new()
                        } else {
                            vec![cleaned]
                        }
                    }
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(strip_prefix)
                        .filter(|s| !s.is_empty())
                        .collect(),
                    _ => Vec::new(),
                };
                if seeds.is_empty() {
                    let fallback_src: Vec<&str> = if !state.focus_targets.is_empty() {
                        state.focus_targets.iter().map(String::as_str).collect()
                    } else {
                        state.targets.keys().map(String::as_str).collect()
                    };
                    for raw in fallback_src {
                        let cleaned = strip_prefix(raw);
                        if !cleaned.is_empty() && !seeds.iter().any(|x| x == &cleaned) {
                            seeds.push(cleaned.clone());
                        }
                        if let Ok(u) = url::Url::parse(&cleaned)
                            && let Some(h) = u.host_str()
                        {
                            let labels: Vec<&str> =
                                h.split('.').filter(|p: &&str| !p.is_empty()).collect();
                            let dom = if labels.len() >= 3 {
                                Some(labels[1..].join("."))
                            } else if labels.len() == 2 {
                                Some(h.to_ascii_lowercase())
                            } else {
                                None
                            };
                            if let Some(d) = dom
                                && !seeds.iter().any(|x| x == &d)
                            {
                                seeds.push(d);
                            }
                        }
                    }
                    if !seeds.iter().any(|x| x == program_id) {
                        seeds.push(program_id.to_string());
                    }
                }
                let max_hops = args
                    .get("max_hops")
                    .and_then(Value::as_u64)
                    .unwrap_or(2)
                    .clamp(1, 6) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(24)
                    .clamp(1, 64) as usize;
                let sub = estate
                    .query_neighborhood(&scope, &seeds, max_hops, limit)
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "prior_notice": holmes_kernel::ESTATE_PRIOR_BANNER,
                    "program_id": program_id,
                    "mode": "neighborhood",
                    "seeds": seeds,
                    "max_hops": max_hops,
                    "nodes": sub.nodes,
                    "edges": sub.edges,
                }))
            }
            "shortest_path" => {
                let from = strip_prefix(&req_str(args, "from")?);
                let to = strip_prefix(&req_str(args, "to")?);
                let max_hops = args
                    .get("max_hops")
                    .and_then(Value::as_u64)
                    .unwrap_or(5)
                    .clamp(1, 8) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(8)
                    .clamp(1, 16) as usize;
                let paths = estate
                    .shortest_attack_paths(&scope, &from, &to, max_hops, limit)
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "prior_notice": holmes_kernel::ESTATE_PRIOR_BANNER,
                    "program_id": program_id,
                    "mode": "shortest_path",
                    "from": from,
                    "to": to,
                    "paths": paths,
                }))
            }
            "shared_siblings" => {
                let target = strip_prefix(&req_str(args, "target")?);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(20)
                    .clamp(1, 48) as usize;
                let siblings = estate
                    .find_shared_boundary_siblings(&scope, &target, limit)
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "prior_notice": holmes_kernel::ESTATE_PRIOR_BANNER,
                    "program_id": program_id,
                    "mode": "shared_siblings",
                    "target": target,
                    "siblings": siblings,
                }))
            }
            "search" => {
                let query = req_str(args, "query")?;
                let kind = match opt_str(args, "kind").filter(|s| !s.trim().is_empty()) {
                    Some(raw_k) => Some(
                        holmes_kernel::EstateNodeKind::parse(&raw_k)
                            .ok_or_else(|| format!("unknown estate node kind '{raw_k}'"))?,
                    ),
                    None => None,
                };
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(20)
                    .clamp(1, 48) as usize;
                let hits = estate
                    .search_estate(&scope, &query, kind, limit)
                    .map_err(|e| e.to_string())?;
                Ok(json!({
                    "prior_notice": holmes_kernel::ESTATE_PRIOR_BANNER,
                    "program_id": program_id,
                    "mode": "search",
                    "query": query,
                    "kind": kind.map(|k| k.as_str()),
                    "hits": hits,
                }))
            }
            other => Err(format!(
                "unsupported query_estate_graph mode '{other}' (expected 'neighborhood', 'shortest_path', 'shared_siblings', or 'search')"
            )),
        }
    }
}

fn query_estate_graph_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "query_estate_graph".into(),
        description: "Query the tenant-isolated Cross-Case Estate Graph (`AssetProgram` scope) for sibling origins sharing an `AuthBoundary`/`Domain`, cross-Case `EndpointTemplate`s, verified `FindingRootCause` mechanisms, and `DeadEnd` exclusions. Treat results as cross-Case priors to verify on in-scope targets with fresh artifacts.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["neighborhood", "shortest_path", "shared_siblings", "search"],
                    "description": "Traversal mode (default 'neighborhood')"
                },
                "seeds": {
                    "oneOf": [
                        { "type": "string" },
                        { "type": "array", "items": { "type": "string" } }
                    ],
                    "description": "Seed origin/domain/key(s) for `neighborhood` (defaults to current Case `focus_targets` / `targets`)"
                },
                "from": {
                    "type": "string",
                    "description": "Source node key/substring for `shortest_path`"
                },
                "to": {
                    "type": "string",
                    "description": "Destination node key/substring for `shortest_path`"
                },
                "target": {
                    "type": "string",
                    "description": "Origin or hostname for `shared_siblings` (discovers sibling origins sharing an AuthBoundary, TechComponent, or parent Domain)"
                },
                "query": {
                    "type": "string",
                    "description": "Full-text search query for `search` mode"
                },
                "kind": {
                    "type": "string",
                    "enum": [
                        "program", "case", "organization", "domain", "host_port", "web_origin",
                        "endpoint_template", "auth_boundary", "tech_component", "product_model",
                        "invariant", "primitive", "finding_root_cause", "dead_end", "episodic_mechanism"
                    ],
                    "description": "Optional vertex kind filter for `search` mode"
                },
                "max_hops": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 8,
                    "description": "Max BFS hops (`1..=6` default 2 for `neighborhood`; `1..=8` default 5 for `shortest_path`)"
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 64,
                    "description": "Max returned items"
                }
            }
        }),
    }
}
