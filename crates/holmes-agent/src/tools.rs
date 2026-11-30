//! Comprehensive native research toolset + MCP tool dispatch for `holmes-agent`.
//!
//! Every side-effecting tool executes through `RuntimeBroker` so Scope, Risk
//! Gate #1 approvals, and immutable BLAKE3 artifact capture are guaranteed
//! automatically without forcing the LLM to fill ceremony forms.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, AssetConfidence, AssetPromotionStatus, CaseOperationalState, ChatMessage, ChatRole,
    CognitionNote, CognitiveBasis, DeadEnd, DenyRule, DiscoveredAsset, EndpointCoverageFilter,
    EndpointCoverageNode, EndpointObservation, EndpointSignal, Event, ExecutionRecord,
    ExecutionStatus, Finding, FindingClass, FindingCurationPatch, FindingStatus, Gap, GapStatus,
    Goal, GoalStatus, Hypothesis, HypothesisStatus, ImplementationAssumption, Intent,
    IntentAffinity, IntentKind, IntentStatus, Invariant, MindPalaceSearchQuery, MindPalaceStore,
    NoteKind, Primitive, ProductModel, ProductModelEntry, RequirementSource, RiskActionClass,
    SeverityCandidate, TargetSpec, VerificationSpec, VersionedObjectRef, endpoint_path_template,
};
use holmes_runtime::{
    HttpProbeRequest, MAX_HTTP_BATCH_ITEMS, RuntimeBroker, RuntimeEvent, ShellExecRequest,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::mcp::McpRegistry;
use crate::provider::ToolDefinition;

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
}

impl ToolExecutor {
    pub fn new(broker: RuntimeBroker, mcp: McpRegistry) -> Self {
        Self {
            broker,
            mcp,
            extra_tools: Vec::new(),
            ablation: crate::engine::AblationSwitches::all_on(),
        }
    }

    pub fn with_extra_tools(mut self, extra_tools: Vec<Arc<dyn ExtraToolHandler>>) -> Self {
        self.extra_tools = extra_tools;
        self
    }

    pub fn with_ablation(mut self, ablation: crate::engine::AblationSwitches) -> Self {
        self.ablation = ablation;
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
                        | "discover_asset"
                        | "record_dead_end"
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
                | "discover_asset"
                | "record_dead_end"
                | "fs_write"
                | "fs_read"
                | "complete_intent"
        ) {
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
        let mut defs = self
            .definitions_for(ActorRole::Lead)
            .await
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
                        | "shell_exec"
                        | "fs_write"
                        | "fs_list"
                        | "fs_search"
                        | "crystallize_tool"
                        | "run_crystallized_tool"
                ) && !d.name.starts_with("mcp__")
            })
            .collect::<Vec<_>>();
        for d in &mut defs {
            if d.name == "fs_read" {
                d.description = "Read `RECON_STATE.md`, `auth_profiles.json`, or a specific `artifact:<blake3_hash>` ONLY for quick status framing. NEVER read `.js`/`.map` bundles or large workspace JSON dumps — delegate deep analysis to Swarm Workers via `upsert_intent`!".into();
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
                | "shell_exec"
                | "fs_write"
                | "fs_list"
                | "fs_search"
                | "crystallize_tool"
                | "run_crystallized_tool"
        ) || name.starts_with("mcp__")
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
            let lc = p.to_ascii_lowercase();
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

    /// Return role-appropriate, de-academicized veteran tool definitions:
    /// - `Worker`: slimmed high-signal execution + veteran Web/IDOR recon (`web_surface_probe`,
    ///   `auth_diff_probe`, `http_request` w/ `auth_profile`, `save_auth_profile`) + 4 core write-back
    ///   actions (`complete_intent`, `record_primitive`, `discover_asset`, `record_dead_end` — NO `upsert_intent`!).
    /// - `Lead`: execution (Solo mode) or pure Supervisor orchestration (`definitions_for_swarm_supervisor`).
    /// - `Strategist`: read-only `fs_read` + Attack Graph planning/pruning/chaining.
    pub async fn definitions_for(&self, role: ActorRole) -> Vec<ToolDefinition> {
        if role == ActorRole::Curator {
            return curator_tool_definitions();
        }
        let mut defs = Vec::new();
        let allow_exec = matches!(
            role,
            ActorRole::Lead | ActorRole::Worker | ActorRole::Verifier
        );
        let allow_readonly_fs = matches!(role, ActorRole::Strategist);
        let allow_propose = matches!(role, ActorRole::Lead | ActorRole::Worker);
        let allow_deep_modeling = matches!(role, ActorRole::Lead | ActorRole::Strategist);
        let has_mind_palace = self
            .broker
            .store()
            .read_arc()
            .ok()
            .and_then(|s| s.mind_palace_directory.clone())
            .is_some();

        if allow_exec {
            defs.extend([
                ToolDefinition {
                    name: "web_surface_probe".into(),
                    description: "Veteran 1-call Web/SPA Triage: probes `/` plus random canary paths to establish a deterministic Soft-404 / SPA catch-all baseline, fingerprints WAF/CDN/SSO, checks `.js.map` SourceMap exposure, and extracts hidden `/api/...` routes, backend hosts, auth/signing headers, and leaked secrets from frontend JS bundles.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "origin": { "type": "string", "description": "Target web origin or URL (e.g. 'https://portal.example.com')" },
                            "auth_profile": { "type": "string", "description": "Optional role from workspace/auth_profiles.json" },
                            "max_scripts": { "type": "integer", "minimum": 1, "maximum": 8, "description": "Max same-origin JS bundles to inspect (default 5)" }
                        },
                        "required": ["origin"]
                    }),
                },
                ToolDefinition {
                    name: "http_request".into(),
                    description: "Send a structured HTTP/HTTPS request through the scope-enforcing RuntimeBroker. Supports `auth_profile` (auto-injects credentials from `workspace/auth_profiles.json`, or `'none'` for unauthenticated control), automatic WAF detection (`waf_warning`), and SPA Soft-404 shell detection (`soft_404_hint`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "method": { "type": "string" },
                            "url": { "type": "string" },
                            "auth_profile": { "type": "string", "description": "Optional profile id/role from workspace/auth_profiles.json (e.g. 'user_a', 'user_b', or 'none')" },
                            "headers": { "type": "object" },
                            "body": { "type": "string", "description": "Request body string (for JSON payloads, pass serialized JSON string)" },
                            "follow_redirects": { "type": "boolean", "description": "Optionally follow up to 5 in-scope HTTP 3xx redirects (default false)." },
                            "session_slot": { "type": "string", "description": "Named stateful session slot — automatically persists and replays Set-Cookie jars across multi-step requests!" }
                        },
                        "required": ["method", "url"]
                    }),
                },
                ToolDefinition {
                    name: "auth_diff_probe".into(),
                    description: "Veteran 1-call Multi-Role IDOR / BOLA Differential Probe: replays the same HTTP request across multiple `auth_profiles.json` roles (plus `'none'` unauthenticated control) and returns a side-by-side status, body-length, Soft-404, and snippet comparison matrix with `artifact_hashes`.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "method": { "type": "string" },
                            "url": { "type": "string" },
                            "profiles": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional profile names to compare (defaults to ['none', ...all roles in workspace/auth_profiles.json])"
                            },
                            "headers": { "type": "object" },
                            "body": { "type": "string", "description": "Optional serialized request body string" }
                        },
                        "required": ["method", "url"]
                    }),
                },
                ToolDefinition {
                    name: "browser_render".into(),
                    description: "Render a JS-heavy SPA / dynamic Web page using local headless Chrome/Chromium (`--headless=new --dump-dom`), returning the post-JS live DOM, dynamically rendered `/api/...` routes, forms, and an immutable `artifact_hash`.".into(),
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
                    description: "Out-of-Band (OOB) callback verifier for blind SSRF, XXE, blind RCE, and webhook flaws. `start_local` spawns a Case-scoped HTTP callback listener returning `callback_url` + `token` (incoming hits auto-record a verified `ssrf_pivot` Primitive + BLAKE3 `artifact_hash`); `poll_local` retrieves hits for `token`; `poll_external` polls an approved external OOB API (`webhook.site`, `*.oast.*`, `api.ceye.io`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["start_local", "poll_local", "poll_external"] },
                            "token": { "type": "string", "description": "Token returned by `start_local` (required for `poll_local`)" },
                            "allow_lan": { "type": "boolean", "description": "Bind `0.0.0.0:0` instead of `127.0.0.1:0` for Docker/LAN targets (default false)" },
                            "poll_url": { "type": "string", "description": "External OOB polling URL for `poll_external`" }
                        },
                        "required": ["action"]
                    }),
                },
                ToolDefinition {
                    name: "shell_exec".into(),
                    description: "Run any command, shell pipeline, script, debugger, decompiler, or probe inside the isolated Case sandbox. Output is captured as an immutable artifact (when Case EgressProxy is active, `HTTP_PROXY`/`HTTPS_PROXY` are set automatically).".into(),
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
                    description: "Read a workspace file, mounted repo file (`repo:<id>/path`), binary target, or captured artifact (`artifact:<blake3_hash>`). Optional 1-based line range.".into(),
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
                    description: "Write or append to a script, PoC, harness, or shared state file in the Case workspace. Use `mode=\"append\"` for `RECON_STATE.md` (structured 1-line bullets only; never dump raw HTML/JS).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "content": { "type": "string" },
                            "mode": { "type": "string", "enum": ["overwrite", "append"], "description": "Default 'overwrite'. Use 'append' for shared notes like RECON_STATE.md." }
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
                    description: "Write & register a target-tailored automated tool / concurrent enumerator / custom crypto signer / fuzz script into `workspace/tools/` (e.g. `kk_enum.py`). Pass `run_now_args` to execute it immediately in the SAME turn! ALWAYS build an automated tool here instead of sending >4 repetitive `http_request` calls by hand.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Lowercase tool slug (e.g. 'kk-route-enum')" },
                            "name": { "type": "string" },
                            "description": { "type": "string" },
                            "target": { "type": "string" },
                            "entrypoint": { "type": "string", "description": "Filename under workspace/tools/ (e.g. 'kk_route_enum.py')" },
                            "script": { "type": "string", "description": "Full Python/Bash/Node script source code" },
                            "usage": { "type": "string" },
                            "run_now_args": { "type": "array", "items": { "type": "string" }, "description": "Optional CLI arguments — when provided, executes the crystallized tool immediately and returns stdout + artifact_hash in one call!" },
                            "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 300 }
                        },
                        "required": ["id", "name", "description", "entrypoint", "script", "usage"]
                    }),
                },
                ToolDefinition {
                    name: "run_crystallized_tool".into(),
                    description: "Execute a previously registered `crystallize_tool` by `id` with CLI `args`, returning deduplicated output and an immutable `artifact_hash`.".into(),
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
        } else if allow_readonly_fs {
            // Keep Strategist's read surface surgical (`artifact:<hash>` / small notes ONLY):
            // `war_board`, `RECON_STATE.md`, `auth_profiles.json`, `Workspace files`, and `BlackboardView`
            // are ALREADY injected in Strategist's initial prompt, so removing `fs_list`/`fs_search`
            // prevents 3-turn read-only research paralysis over multi-MB JS bundles!
            defs.push(ToolDefinition {
                name: "fs_read".into(),
                description: "Read a specific `artifact:<blake3_hash>` or small workspace note ONLY if essential detail is missing from the prompt. NEVER read `.js`/`.map` bundles or re-read `RECON_STATE.md`.".into(),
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
        if allow_exec && self.ablation.http_batch {
            defs.push(http_batch_tool_def());
        }
        if self.ablation.endpoint_ledger
            && matches!(
                role,
                ActorRole::Lead | ActorRole::Worker | ActorRole::Strategist
            )
        {
            defs.push(endpoint_coverage_tool_def());
        }

        // Core Field Attack-Graph Actions (lean 5-tool kit shared across field roles).
        if matches!(
            role,
            ActorRole::Lead | ActorRole::Worker | ActorRole::Strategist
        ) {
            defs.extend([
                ToolDefinition {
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
                },
                ToolDefinition {
                    name: "complete_intent".into(),
                    description: "Finish or park an Intent with a 1-sentence `summary` + optional `artifact_hashes`. Pass `outcome=\"parked\"` + `blocker_capability` (e.g. 'auth_session', 'ssrf_pivot', 'request_signer') when blocked by missing prerequisites so Reactive Graph Search wakes it automatically once acquired.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "intent_id": { "type": "string", "description": "Defaults to your active Intent ID if omitted" },
                            "outcome": { "type": "string", "enum": ["completed", "parked", "dead_end"] },
                            "summary": { "type": "string", "description": "1-sentence takeaway of discovered routes, behavior, or blocker" },
                            "blocker_capability": { "type": "string", "description": "When outcome='parked', missing capability tag (e.g. 'auth_session', 'ssrf_pivot', 'request_signer')" },
                            "artifact_hashes": { "type": "array", "items": { "type": "string" } }
                        },
                        "required": ["outcome", "summary"]
                    }),
                },
                ToolDefinition {
                    name: "record_primitive".into(),
                    description: "Record an acquired capability Primitive (e.g. `auth_session`, `ssrf_pivot`, `file_read`, `request_signer`, `sql_injection`) citing 64-char hex `artifact_hashes`. Automatically bridges matching Gaps and wakes Parked Intents!".into(),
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
                    name: "record_dead_end".into(),
                    description: "Broadcast a negative-feedback DeadEnd fingerprint to prevent sibling workers from repeating a falsified path or WAF block.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "fingerprint": { "type": "string" },
                            "target": { "type": "string" },
                            "reason": { "type": "string" }
                        },
                        "required": ["fingerprint", "target", "reason"]
                    }),
                },
            ]);
        }

        if allow_propose {
            defs.push(ToolDefinition {
                name: "save_auth_profile".into(),
                description: "Controlled Credential Vault API: save or update an authenticated test role (`user_a`, `user_b`, `admin`, etc.) in `workspace/auth_profiles.json` using canonical schema (preserving all other roles) and automatically register an `auth_session` Primitive so `auth_diff_probe`, `http_request(auth_profile=...)`, and `Parked` intents can use it immediately. ALWAYS use `save_auth_profile` instead of manually editing `auth_profiles.json` with `fs_write`!".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "role": { "type": "string", "description": "Role/profile identifier (e.g. 'user_a', 'user_b', 'store_op_a')" },
                        "header_name": { "type": "string", "description": "Primary auth header name (e.g. 'Cookie' or 'Authorization')" },
                        "header_value": { "type": "string", "description": "Primary auth header value (e.g. 'SESSION=...; token=...' or 'Bearer eyJ...')" },
                        "headers": { "type": "object", "description": "Optional additional headers required alongside the session (e.g. {'X-Tenant-Id': '10001'})" },
                        "notes": { "type": "string", "description": "Optional principal/userId/tenantId note for multi-account IDOR tracking" }
                    },
                    "required": ["role", "header_name", "header_value"]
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
                    description: "Single-Planner Authority: publish, re-prioritize, park, merge, prune, or chain an Intent on the shared Attack Graph (Lead-created Open intents are automatically promoted to P0 priority >= 400). `description` SHOULD carry a compact 4-part Handoff Packet: `[Known Facts] ... | [Single Mandate & Do-Not-Repeat] ... | [Scope] ... | [Deliverable] ...`. NEVER schedule statistical census/population sweeps on already-confirmed findings or ask Workers to promote existing Candidate findings.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "title": { "type": "string" },
                            "description": { "type": "string" },
                            "kind": { "type": "string", "enum": ["explore", "deep_dive", "chain", "probe_synthesis", "verify"] },
                            "target": { "type": "string" },
                            "priority": { "type": "integer" },
                            "status": { "type": "string", "enum": ["open", "claimed", "parked", "exhausted", "completed", "pruned", "merged"] },
                            "depends_on_intent_ids": { "type": "array", "items": { "type": "string" } },
                            "required_capabilities": { "type": "array", "items": { "type": "string" } },
                            "sticky_worker_id": { "type": "string" },
                            "source_primitive_ids": { "type": "array", "items": { "type": "string" } },
                            "fills_gap_ids": { "type": "array", "items": { "type": "string" } },
                            "escalation_tier": { "type": "integer", "minimum": 0, "maximum": 2 },
                            "outcome_summary": { "type": "string" },
                            "merged_into": { "type": "string" },
                            "prune_reason": { "type": "string" }
                        },
                        "required": ["id", "title", "description"]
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
                    name: "upsert_hypothesis".into(),
                    description: "Optional: record a concrete exploit Hypothesis with falsification conditions.".into(),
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

        // Lineage is part of the capsule subsystem: switched off, the schema is exactly
        // what it was before Phase 4.
        if allow_deep_modeling
            && self.ablation.lineage_capsule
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

        if allow_propose {
            defs.push(ToolDefinition {
                name: "propose_finding".into(),
                description: "Immediately register ANY confirmed, reproducible security defect across ALL severity tiers (`critical`, `high`, `medium`, `low`, `info`) — including unauthenticated config/version/metadata leaks, hardcoded JS keys/ciphers, missing-CAPTCHA username/tenant enumeration, session-in-URL, CORS/open-redirect, injection/XSS/SSRF, IDOR, and business logic. NEVER withhold confirmed Medium/Low/Pre-Auth issues while waiting on credentials! NEVER submit SPA Soft-404 HTML shells (`soft_404_hint`) or WAF block pages; cite registered `artifact_hashes` and a deterministic `VerificationSpec`.".into(),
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
                        "primitive_ids": { "type": "array", "items": { "type": "string" } },
                        "artifact_hashes": { "type": "array", "items": { "type": "string" } },
                        "verification": {
                            "type": "object",
                            "description": "Optional on HTTP targets (auto-synthesizes `http_replay` from referenced HTTP artifact if omitted). Tagged verification contract (`kind`: 'http_replay', 'command_poc', 'static_code_proof', 'crash_trace', or 'browser_check').",
                            "properties": {
                                "kind": { "type": "string", "enum": ["http_replay", "command_poc", "static_code_proof", "crash_trace", "browser_check"] },
                                "auth_profile": { "type": "string", "description": "Optional role from workspace/auth_profiles.json (e.g. 'browser_a')" },
                                "method": { "type": "string" },
                                "url": { "type": "string" },
                                "headers": { "type": "object" },
                                "body": { "type": "string" },
                                "expect_status": { "type": "integer" },
                                "expect_body_contains": { "type": "string" },
                                "negative_control_url": { "type": "string" },
                                "negative_control_method": { "type": "string" },
                                "negative_control_headers": { "type": "object" },
                                "negative_control_body": { "type": "string" },
                                "negative_control_must_not_contain": { "type": "string" },
                                "command": { "type": "string" },
                                "args": { "type": "array", "items": { "type": "string" } },
                                "cwd": { "type": "string" },
                                "expect_exit_code": { "type": "integer" },
                                "expect_stdout_contains": { "type": "string" },
                                "expect_stderr_contains": { "type": "string" },
                                "timeout_secs": { "type": "integer" }
                            },
                            "required": ["kind"]
                        }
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
                    description: "Delegate full-board Finding Triage, Deduplication, VerificationSpec Repair, and SRC-grade Report Polishing to an asynchronous `Curator` specialist running in its own isolated context window (`ActorRole::Curator`). Use this whenever the Operator asks to organize/consolidate/deduplicate/polish all issues (`findings`), while using `curate_findings` directly for quick 1-2 item edits!".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "focus": {
                                "type": "string",
                                "description": "Optional specific operator instructions or focus areas for the Curator (e.g. '合并重复漏洞、统一中文 SRC 报告格式并修复候选漏洞验证规约')"
                            }
                        }
                    }),
                },
            ]);
        }

        // Attach dynamically discovered external MCP tools and optional mission-scoped
        // extension tools for execution-capable actors.
        if allow_exec {
            for info in self.mcp.all_tools().await {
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
            return ToolExecutionOutput {
                content: json!({
                    "error": format!(
                        "Malformed or truncated JSON arguments for tool '{tool_name}': {parse_err}. Re-invoke with valid JSON arguments."
                    ),
                    "raw_arguments_preview": raw_bad,
                })
                .to_string(),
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
            Ok((val, proposed_id)) => ToolExecutionOutput {
                content: serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()),
                is_error: false,
                proposed_finding_id: proposed_id,
            },
            Err(err) => ToolExecutionOutput {
                content: json!({ "error": err }).to_string(),
                is_error: true,
                proposed_finding_id: None,
            },
        }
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

        if server == "chrome-hook" {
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
            if !args.is_object() {
                args = json!({});
            }
            // Fail-closed Case Scope enforcement on target URLs (`url`, `start_url`) and loopback guard on `cdp_url`.
            for url_field in ["url", "start_url"] {
                if let Some(raw_url) = args
                    .get(url_field)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "about:blank")
                {
                    let parsed = match url::Url::parse(raw_url) {
                        Ok(u) => u,
                        Err(e) => {
                            return ToolExecutionOutput {
                                content: json!({
                                    "error": format!("invalid `{url_field}` '{raw_url}': {e}")
                                })
                                .to_string(),
                                is_error: true,
                                proposed_finding_id: None,
                            };
                        }
                    };
                    if !matches!(parsed.scheme(), "http" | "https") {
                        return ToolExecutionOutput {
                            content: json!({
                                "error": format!("unsupported URL scheme '{}' in `{url_field}` (only http/https allowed)", parsed.scheme())
                            })
                            .to_string(),
                            is_error: true,
                            proposed_finding_id: None,
                        };
                    }
                    let host = parsed.host_str().unwrap_or("");
                    let port = parsed.port_or_known_default();
                    if host.is_empty() || !state.is_network_in_scope(host, port) {
                        return ToolExecutionOutput {
                            content: json!({
                                "error": format!(
                                    "chrome-hook `{remote_tool}` denied: target '{host}' is outside authorized Case Scope"
                                )
                            })
                            .to_string(),
                            is_error: true,
                            proposed_finding_id: None,
                        };
                    }
                    // Operator bans bind on browser traffic exactly like on native requests.
                    if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
                        return ToolExecutionOutput {
                            content: json!({
                                "error": format!(
                                    "chrome-hook `{remote_tool}` blocked by operator ban `{}` ({})",
                                    rule.label, rule.reason
                                )
                            })
                            .to_string(),
                            is_error: true,
                            proposed_finding_id: None,
                        };
                    }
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
                // Enforce strict per-Worker slot ownership (`worker-N` / `worker-N-b`) so
                // `slot="a"` + omitted `slot` never mismatch AND workers cannot hijack each other's tabs!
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
                ] {
                    obj.remove(forbidden_key);
                }
                for path_key in ["path", "output_path", "har_path", "file_path"] {
                    if let Some(raw_p) = obj.get(path_key).and_then(Value::as_str) {
                        let trimmed = raw_p.trim();
                        if trimmed.starts_with('/')
                            || trimmed.contains("..")
                            || trimmed.contains('\\')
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
                        if !trimmed.is_empty() {
                            let confined = self.broker.store().workspace_dir().join(trimmed);
                            obj.insert(
                                path_key.into(),
                                json!(confined.to_string_lossy().into_owned()),
                            );
                        }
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
                    obj.retain(|k, _| props.contains(k));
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
                    let is_err = result
                        .get("isError")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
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
                    if should_sync
                        && let Some(synced_profile) = sync_chrome_hook_session_to_case(
                            &self.broker,
                            ctx,
                            &state,
                            &eff_slot,
                            &result,
                            persist_extra.as_ref(),
                            &hashes,
                        )
                        && let Some(obj) = result.as_object_mut()
                    {
                        obj.insert("holmes_synced_auth_profile".into(), json!(synced_profile));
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
                let is_err = result
                    .get("isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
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
                return Err("http_batch is switched off for this mission".into());
            }
            "read_endpoint_coverage" if !self.ablation.endpoint_ledger => {
                return Err("read_endpoint_coverage is switched off for this mission".into());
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
                let mut items: Vec<(Option<String>, HttpProbeRequest)> = Vec::new();
                for (index, request) in requests.iter().enumerate() {
                    let method = request
                        .get("method")
                        .and_then(Value::as_str)
                        .ok_or_else(|| format!("requests[{index}] needs `method`"))?;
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
                        apply_auth_profile(&self.broker, profile, &mut headers)?;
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
                    items.push((
                        opt_str(request, "label"),
                        HttpProbeRequest {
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
                            auth_role: role,
                        },
                    ));
                }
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
                let mut by_signal: BTreeMap<String, usize> = BTreeMap::new();
                let rows: Vec<Value> = batch
                    .outcomes
                    .iter()
                    .map(|outcome| {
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
                        if let Some(label) = &outcome.label {
                            row["label"] = json!(label);
                        }
                        if let Some(hash) = &outcome.artifact_hash {
                            // A 12-char prefix resolves through `artifact:<prefix>` lookups.
                            row["artifact"] = json!(&hash[..12]);
                        }
                        if let Some(error) = &outcome.error {
                            row["error"] = json!(error.chars().take(160).collect::<String>());
                        }
                        row
                    })
                    .collect();
                Ok((
                    json!({
                        "sent": batch.sent,
                        "stopped_early": batch.stopped_early,
                        "duration_ms": batch.duration_ms,
                        "by_signal": by_signal,
                        "results": rows,
                        "note": "Every row is a gated, captured request already folded into the endpoint ledger. Open a body with fs_read(path=\"artifact:<12-char-id>\").",
                    }),
                    None,
                ))
            }

            "read_endpoint_coverage" => {
                let filter = EndpointCoverageFilter {
                    origin: opt_str(&args, "origin"),
                    unprobed_only: args
                        .get("unprobed")
                        .and_then(Value::as_bool)
                        .unwrap_or(true),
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
                let view = store
                    .endpoint_coverage_view(&filter)
                    .map_err(|e| e.to_string())?;
                let endpoints: Vec<Value> =
                    view.endpoints.iter().map(compact_coverage_node).collect();
                Ok((
                    json!({
                        "revision": view.revision,
                        "totals": {
                            "endpoints": view.total,
                            "never_requested": view.unprobed,
                            "single_identity_only": view.single_role,
                            "self_reported_only": view.self_reported_only,
                            "refused_attempts": view.denied_attempts,
                        },
                        "returned": endpoints.len(),
                        "endpoints": endpoints,
                        "legend": "roles: status number = seen on the wire by the runtime; `200?` = script self-report only; signal name = no HTTP status.",
                    }),
                    None,
                ))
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
                    apply_auth_profile(&self.broker, prof, &mut headers)?;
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
                let res = self
                    .broker
                    .http_request(
                        ctx.actor,
                        &ctx.actor_id,
                        HttpProbeRequest {
                            method,
                            url,
                            headers,
                            body,
                            timeout_secs: args.get("timeout_secs").and_then(Value::as_u64),
                            intent_id: ctx.active_intent_id.clone(),
                            session_slot: opt_str(&args, "session_slot"),
                            follow_redirects,
                            auth_role: used_profile.clone(),
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let mut out_val = serde_json::to_value(&res).unwrap_or(Value::Null);
                if let Some(ref prof) = used_profile
                    && let Some(exp_warn) = check_auth_profile_expiry(prof, &res)
                    && let Value::Object(ref mut map) = out_val
                {
                    map.insert("auth_expired_warning".into(), Value::String(exp_warn));
                }
                Ok((out_val, None))
            }

            "fs_read" => {
                let path = req_str(&args, "path")?;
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
                match self.broker.fs_read(&path, start, end) {
                    Ok(content) => {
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
                            json!({ "path": path, "exists": true, "content": out_txt }),
                            None,
                        ))
                    }
                    Err(holmes_runtime::RuntimeError::Io(io_err))
                        if !is_special_scheme && io_err.kind() == std::io::ErrorKind::NotFound =>
                    {
                        Ok((
                            json!({
                                "path": path,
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
                let norm_path = path
                    .trim()
                    .trim_start_matches("./")
                    .trim_start_matches("workspace/");
                if norm_path.eq_ignore_ascii_case("auth_profiles.json") {
                    if append {
                        return Err("cannot `append` raw text to `auth_profiles.json` — call `save_auth_profile` instead so the JSON array schema stays valid!".into());
                    }
                    let incoming_val: Value = serde_json::from_str(&content).map_err(|e| {
                        format!("refused invalid JSON write to `auth_profiles.json` ({e}); call `save_auth_profile(role=..., header_name=..., header_value=...)` instead!")
                    })?;
                    let merged_arr = merge_and_normalize_auth_profiles_value(
                        self.broker
                            .fs_read("auth_profiles.json", None, None)
                            .ok()
                            .as_deref(),
                        &incoming_val,
                    )?;
                    let pretty = serde_json::to_string_pretty(&merged_arr).map_err(|e| {
                        format!("failed to serialize normalized auth_profiles.json: {e}")
                    })?;
                    let meta = self
                        .broker
                        .fs_write(
                            ctx.actor,
                            &ctx.actor_id,
                            "auth_profiles.json",
                            pretty.as_bytes(),
                        )
                        .map_err(|e| e.to_string())?;
                    return Ok((
                        json!({
                            "path": "auth_profiles.json",
                            "mode": "normalized_vault_merge",
                            "profiles_count": merged_arr.as_array().map(|a| a.len()).unwrap_or(0),
                            "artifact_hash": meta.hash,
                            "bytes": meta.byte_len,
                            "note": "Normalized into canonical JSON array preserving existing roles. Prefer `save_auth_profile` directly."
                        }),
                        None,
                    ));
                }
                let meta = if append {
                    self.broker
                        .fs_append(ctx.actor, &ctx.actor_id, &path, content.as_bytes())
                        .map_err(|e| e.to_string())?
                } else {
                    self.broker
                        .fs_write(ctx.actor, &ctx.actor_id, &path, content.as_bytes())
                        .map_err(|e| e.to_string())?
                };
                Ok((
                    json!({
                        "path": path,
                        "mode": if append { "append" } else { "overwrite" },
                        "artifact_hash": meta.hash,
                        "bytes": meta.byte_len
                    }),
                    None,
                ))
            }

            "save_auth_profile" => {
                let role = sanitize_slug_id(&req_str(&args, "role")?, "role");
                let header_name = req_str(&args, "header_name")?.trim().to_string();
                let header_value = req_str(&args, "header_value")?.trim().to_string();
                if header_name.is_empty() || header_value.is_empty() {
                    return Err("`header_name` and `header_value` cannot be empty".into());
                }
                let mut hdr_map = serde_json::Map::new();
                hdr_map.insert(header_name.clone(), Value::String(header_value.clone()));
                if let Some(extra) = args.get("headers").and_then(Value::as_object) {
                    for (k, v) in extra {
                        if let Some(s) = v.as_str().filter(|s| !s.trim().is_empty()) {
                            hdr_map.insert(k.clone(), Value::String(s.to_string()));
                        }
                    }
                }
                let notes = opt_str(&args, "notes").unwrap_or_default();
                let single_entry = json!([{
                    "id": role,
                    "role": role,
                    "header_name": header_name,
                    "header_value": header_value,
                    "headers": hdr_map,
                    "notes": notes,
                }]);
                let merged_arr = merge_and_normalize_auth_profiles_value(
                    self.broker
                        .fs_read("auth_profiles.json", None, None)
                        .ok()
                        .as_deref(),
                    &single_entry,
                )?;
                let pretty = serde_json::to_string_pretty(&merged_arr)
                    .map_err(|e| format!("failed to serialize auth_profiles.json: {e}"))?;
                let meta = self
                    .broker
                    .fs_write(
                        ctx.actor,
                        &ctx.actor_id,
                        "auth_profiles.json",
                        pretty.as_bytes(),
                    )
                    .map_err(|e| e.to_string())?;
                if let Ok(cur_state) = store.read_arc() {
                    let target_label = cur_state
                        .targets
                        .keys()
                        .next()
                        .cloned()
                        .unwrap_or_else(|| cur_state.case_id.clone());
                    let prim = Primitive {
                        id: format!("prim-auth-{role}"),
                        kind: "auth_session".into(),
                        target: target_label,
                        summary: format!(
                            "Authenticated credential profile `{role}` ({header_name}) stored in `workspace/auth_profiles.json`"
                        ),
                        conditions: Vec::new(),
                        artifact_hashes: [meta.hash.clone()].into_iter().collect(),
                        reusable_tool_id: None,
                        verified: true,
                        recorded_at_revision: 0,
                    };
                    let _ = store.record_primitive(ctx.actor, &ctx.actor_id, prim);
                }
                let all_roles = list_auth_profile_names(&self.broker);
                Ok((
                    json!({
                        "saved_role": role,
                        "active_roles": all_roles,
                        "artifact_hash": meta.hash,
                        "note": "Stored in canonical `auth_profiles.json` array and bridged `auth_session` capability."
                    }),
                    None,
                ))
            }

            "fs_list" => {
                let path = opt_str(&args, "path");
                let files = self
                    .broker
                    .fs_list(path.as_deref())
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "files": files }), None))
            }

            "fs_search" => {
                let pattern = req_str(&args, "pattern")?;
                let scope = opt_str(&args, "scope");
                let max_hits = args.get("max_hits").and_then(Value::as_u64).unwrap_or(50) as usize;
                let hits = self
                    .broker
                    .fs_search(&pattern, scope.as_deref(), max_hits)
                    .map_err(|e| e.to_string())?;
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
                let script = req_str(&args, "script")?;
                let usage = clip_utf8_bytes(&req_str(&args, "usage")?, 3800);
                let tool = self
                    .broker
                    .crystallize_tool(
                        ctx.actor,
                        &ctx.actor_id,
                        id.clone(),
                        name,
                        description,
                        opt_str(&args, "target"),
                        &entrypoint,
                        script.as_bytes(),
                        usage,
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
                let raw_entries = args
                    .get("entries")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut normalized_entries = Vec::with_capacity(raw_entries.len());
                for (idx, item) in raw_entries.into_iter().enumerate() {
                    if let Ok(parsed) = serde_json::from_value::<ProductModelEntry>(item.clone()) {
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
                    let parsed: ProductModelEntry = serde_json::from_value(Value::Object(patched))
                        .map_err(|e| {
                            format!(
                                "invalid entries[{idx}]: {e} (required: id, kind in [entity|operation|state_transition|authority_source|trust_boundary|unknown], statement, basis in [observed|inferred|unknown])"
                            )
                        })?;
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
                let inv_id = req_str(&args, "id")?;
                let pm_id = req_str(&args, "product_model_id")?;
                let (next_ver, pm_ver) = store
                    .read_arc()
                    .ok()
                    .map(|s| {
                        let iv = s
                            .invariants
                            .get(&inv_id)
                            .map(|c| c.current_version + 1)
                            .unwrap_or_else(|| {
                                args.get("version").and_then(Value::as_u64).unwrap_or(1)
                            });
                        let pv = args
                            .get("product_model_version")
                            .and_then(Value::as_u64)
                            .or_else(|| s.product_models.get(&pm_id).map(|c| c.current_version))
                            .unwrap_or(1);
                        (iv, pv)
                    })
                    .unwrap_or((1, 1));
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
                    artifact_hashes: opt_str_set(&args, "artifact_hashes"),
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
                let basis = args
                    .get("basis")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<CognitiveBasis>(v).ok())
                    .unwrap_or(CognitiveBasis::Inferred);
                let asm_id = req_str(&args, "id")?;
                let inv_id = req_str(&args, "invariant_id")?;
                let (next_ver, inv_ver) = store
                    .read_arc()
                    .ok()
                    .map(|s| {
                        let av = s
                            .assumptions
                            .get(&asm_id)
                            .map(|c| c.current_version + 1)
                            .unwrap_or_else(|| {
                                args.get("version").and_then(Value::as_u64).unwrap_or(1)
                            });
                        let iv = args
                            .get("invariant_version")
                            .and_then(Value::as_u64)
                            .or_else(|| s.invariants.get(&inv_id).map(|c| c.current_version))
                            .unwrap_or(1);
                        (av, iv)
                    })
                    .unwrap_or((1, 1));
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
                    artifact_hashes: opt_str_set(&args, "artifact_hashes"),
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
                    supporting_artifacts: opt_str_set(&args, "supporting_artifacts"),
                    contrary_artifacts: opt_str_set(&args, "contrary_artifacts"),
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
                let artifact_hashes = opt_str_set(&args, "artifact_hashes");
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
                let kind = args
                    .get("kind")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentKind>(v).ok())
                    .unwrap_or(IntentKind::Explore);
                let status = args
                    .get("status")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<IntentStatus>(v).ok())
                    .unwrap_or(IntentStatus::Open);
                let affinity = match opt_str(&args, "sticky_worker_id") {
                    Some(w) => IntentAffinity::Sticky { worker_id: w },
                    None => IntentAffinity::Stateless,
                };
                let intent_id = req_str(&args, "id")?;
                let title = req_str(&args, "title")?;
                let description = req_str(&args, "description")?;
                let cur_state_opt = store.read_arc().ok();

                if status == IntentStatus::Open {
                    if ctx.actor == ActorRole::Strategist
                        && let Some(reason) =
                            detect_census_or_retest_churn_intent(&intent_id, &title, &description)
                    {
                        return Err(reason);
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
                                            opt_str(&args, "target").unwrap_or_default()
                                        ),
                                    )
                                })
                    {
                        return Err(ban_reason);
                    }
                }

                let existing = cur_state_opt
                    .as_ref()
                    .and_then(|s| s.intents.get(&intent_id).cloned());
                let parent_intent_id = if self.ablation.lineage_capsule {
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
                        None if existing.is_none() => auto_link_parent(
                            cur_state_opt.as_deref(),
                            &intent_id,
                            &title,
                            &description,
                        ),
                        None => existing.as_ref().and_then(|e| e.parent_intent_id.clone()),
                    }
                } else {
                    None
                };
                let (claimed_by, lease_expires_at_ms) = if status == IntentStatus::Claimed {
                    existing
                        .map(|e| (e.claimed_by, e.lease_expires_at_ms))
                        .unwrap_or((None, None))
                } else {
                    (None, None)
                };
                let raw_prio = args.get("priority").and_then(Value::as_i64).unwrap_or(50) as i32;
                // Operator / Lead P0 Preemption: intents dispatched by `Lead` on behalf of the
                // Operator jump straight to the front of the Swarm queue (`>= 400`)!
                let effective_prio = if ctx.actor == ActorRole::Lead && status == IntentStatus::Open
                {
                    raw_prio.max(400)
                } else {
                    raw_prio
                };
                let intent = Intent {
                    id: intent_id,
                    title,
                    description,
                    kind,
                    affinity,
                    target: opt_str(&args, "target"),
                    priority: effective_prio,
                    status,
                    depends_on_intent_ids: opt_str_set(&args, "depends_on_intent_ids"),
                    required_capabilities: opt_str_set(&args, "required_capabilities"),
                    source_primitive_ids: opt_str_set(&args, "source_primitive_ids"),
                    fills_gap_ids: opt_str_set(&args, "fills_gap_ids"),
                    hypothesis_id: opt_str(&args, "hypothesis_id"),
                    claimed_by,
                    lease_expires_at_ms,
                    merged_into: opt_str(&args, "merged_into"),
                    parent_intent_id,
                    prune_reason: opt_str(&args, "prune_reason"),
                    outcome_summary: opt_str(&args, "outcome_summary"),
                    // Only the engine may attach a capsule; an upsert never forges one.
                    lineage_capsule_hash: None,
                    evidence_artifact_hashes: opt_str_set(&args, "evidence_artifact_hashes"),
                    attempt_count: 0,
                    escalation_tier: args
                        .get("escalation_tier")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        .min(2) as u8,
                    updated_at_revision: 0,
                };
                let state = store
                    .upsert_intent(ctx.actor, &ctx.actor_id, intent)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({ "revision": state.revision, "effective_priority": effective_prio }),
                    None,
                ))
            }

            "complete_intent" => {
                let intent_id = opt_str(&args, "intent_id")
                    .or_else(|| ctx.active_intent_id.clone())
                    .ok_or_else(|| "missing intent_id".to_string())?;
                let outcome = req_str(&args, "outcome")?;
                let summary = req_str(&args, "summary")?;
                let blocker_cap = opt_str(&args, "blocker_capability");
                let art_hashes = opt_str_set(&args, "artifact_hashes");

                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let Some(mut cur_intent) = cur_state.intents.get(&intent_id).cloned() else {
                    return Err(format!("unknown intent '{intent_id}'"));
                };
                if cur_intent.status == IntentStatus::Claimed
                    && cur_intent.claimed_by.as_deref() != Some(ctx.actor_id.as_str())
                    && cur_intent.lease_expires_at_ms.unwrap_or(0) > now_ms()
                {
                    return Err(format!(
                        "intent '{intent_id}' is actively claimed by '{}' — do not close another worker's active lease",
                        cur_intent.claimed_by.as_deref().unwrap_or("worker")
                    ));
                }
                let target_str = cur_intent
                    .target
                    .clone()
                    .or_else(|| cur_state.targets.keys().next().cloned())
                    .unwrap_or_else(|| "unknown".into());

                cur_intent.outcome_summary = Some(summary.chars().take(480).collect());
                let art_hashes = resolve_artifact_hashes(&cur_state, art_hashes);
                for h in &art_hashes {
                    if cur_state.artifacts.contains_key(h) {
                        cur_intent.evidence_artifact_hashes.insert(h.clone());
                    }
                }
                cur_intent.claimed_by = None;
                cur_intent.lease_expires_at_ms = None;

                match outcome.as_str() {
                    "parked" => {
                        cur_intent.status = IntentStatus::Parked;
                        if let Some(cap) = blocker_cap.filter(|s| !s.trim().is_empty()) {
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
                            cur_intent.fills_gap_ids.insert(gap_id.clone());
                            let _ = store.upsert_gap(
                                ctx.actor,
                                &ctx.actor_id,
                                Gap {
                                    id: gap_id,
                                    target: target_str,
                                    target_invariant_id: None,
                                    description: summary.clone(),
                                    required_capability: cap,
                                    status: GapStatus::Open,
                                    bridged_by_primitive_ids: BTreeSet::new(),
                                    updated_at_revision: 0,
                                },
                            );
                        }
                    }
                    "dead_end" => {
                        cur_intent.status = IntentStatus::Completed;
                        let _ = store.record_dead_end(
                            ctx.actor,
                            &ctx.actor_id,
                            DeadEnd {
                                fingerprint: format!("intent:{intent_id}"),
                                target: target_str,
                                reason: summary.chars().take(240).collect(),
                                artifact_hashes: art_hashes,
                                recorded_at_revision: 0,
                            },
                        );
                    }
                    _ => {
                        cur_intent.status = IntentStatus::Completed;
                    }
                }
                let updated = store
                    .upsert_intent(ctx.actor, &ctx.actor_id, cur_intent)
                    .map_err(|e| e.to_string())?;
                Ok((
                    json!({
                        "intent_id": intent_id,
                        "outcome": outcome,
                        "revision": updated.revision,
                    }),
                    None,
                ))
            }

            "record_primitive" => {
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let prim = Primitive {
                    id: sanitize_slug_id(&req_str(&args, "id")?, "prim"),
                    kind: clip_utf8_bytes(&req_str(&args, "kind")?, 120),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    summary: clip_utf8_bytes(&req_str(&args, "summary")?, 500),
                    conditions: opt_str_vec(&args, "conditions"),
                    artifact_hashes: resolve_artifact_hashes(&cur_state, raw_hashes),
                    reusable_tool_id: opt_str(&args, "reusable_tool_id"),
                    verified: args
                        .get("verified")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_primitive(ctx.actor, &ctx.actor_id, prim)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "upsert_gap" => {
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
                let de = DeadEnd {
                    fingerprint: clip_utf8_bytes(&req_str(&args, "fingerprint")?, 250),
                    target: clip_utf8_bytes(&req_str(&args, "target")?, 250),
                    reason: clip_utf8_bytes(&req_str(&args, "reason")?, 500),
                    artifact_hashes: resolve_artifact_hashes(&cur_state, raw_hashes),
                    recorded_at_revision: 0,
                };
                let state = store
                    .record_dead_end(ctx.actor, &ctx.actor_id, de)
                    .map_err(|e| e.to_string())?;
                Ok((json!({ "revision": state.revision }), None))
            }

            "record_note" => {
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
                    artifact_hashes: opt_str_set(&args, "artifact_hashes"),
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
                let target_raw = req_str(&args, "target")?;
                let cur_state = store.read_arc().map_err(|e| e.to_string())?;
                let raw_hashes = opt_str_set(&args, "artifact_hashes");
                let resolved_hashes = resolve_artifact_hashes(&cur_state, raw_hashes);
                // A spec is mandatory for anything that becomes a NEW finding. It is derived
                // here but only enforced after the negative-result and duplicate gates below
                // had their say, so those keep returning their own (more useful) reasons.
                let derived_verification: Option<VerificationSpec> =
                    match args.get("verification").cloned() {
                        Some(v) if !v.is_null() => Some(normalize_verification_spec_json(
                            &self.broker,
                            v,
                            &target_raw,
                        )?),
                        _ => synthesize_verification_from_artifacts(
                            &self.broker,
                            &cur_state,
                            &resolved_hashes,
                        ),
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
                let verification =
                    derived_verification.unwrap_or_else(|| dedup_only_probe(&target_raw));
                let finding = Finding {
                    id: finding_id.clone(),
                    title: finding_title,
                    class,
                    severity_candidate: severity,
                    cwe: opt_str(&args, "cwe"),
                    target: clip_utf8_bytes(&target_raw, 250),
                    summary: clip_utf8_bytes(&req_str(&args, "summary")?, 4000),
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
                };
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
                        "verification is required: no `verification` spec was supplied and none can be derived from the cited artifacts (only a captured HTTP exchange or shell run can be replayed). An artifact you wrote yourself is not proof. Supply a spec asserting something a NON-vulnerable target would not return — e.g. `http_replay` with `expect_status`/`expect_body_contains` (ideally plus a `negative_control_url`), or `command_poc` with `expect_stdout_contains`."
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

            other => Err(format!("unknown tool '{other}'")),
        }
    }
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

fn extract_finding_host(f: &Finding) -> Option<String> {
    let raw = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
        VerificationSpec::BrowserCheck { start_url, .. } => Some(start_url.as_str()),
        _ => None,
    }
    .or_else(|| {
        (f.target.starts_with("http://") || f.target.starts_with("https://"))
            .then_some(f.target.as_str())
    });
    if let Some(u) = raw
        && let Ok(parsed) = reqwest::Url::parse(u)
        && let Some(h) = parsed.host_str()
    {
        return Some(h.to_ascii_lowercase());
    }
    let trimmed = f.target.trim().trim_start_matches("*.");
    (!trimmed.is_empty() && !trimmed.contains(' ')).then(|| trimmed.to_ascii_lowercase())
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
    let host = extract_finding_host(f)?;
    let raw_url = match &f.verification {
        VerificationSpec::HttpReplay { url, .. } => Some(url.as_str()),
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
            return Some((host, path));
        }
    }
    if let Some(route) =
        extract_route_from_text(&f.title).or_else(|| extract_route_from_text(&f.summary))
    {
        return Some((host, route));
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
        &["cors", "跨域"],
        &["idor", "越权", "bola", "unauthorized", "未授权"],
        &["xss", "跨站脚本"],
        &["sqli", "sql", "注入"],
        &["ssrf", "服务端请求伪造"],
        &["sourcemap", ".js.map", "源码映射"],
        &["swagger", "openapi", "actuator", "graphql"],
        &["confluence", "192.168.", "internal", "内网"],
    ];
    CONCEPTS.iter().any(|group| {
        group.iter().any(|kw| hay_a.contains(kw)) && group.iter().any(|kw| hay_b.contains(kw))
    })
}

fn shares_vuln_concept(a: &Finding, b: &Finding) -> bool {
    if a.class == b.class {
        return true;
    }
    shares_concept_keyword_group(a, b)
}

fn shares_host_singleton_defect(a: &Finding, b: &Finding) -> bool {
    let Some(ha) = extract_finding_host(a) else {
        return false;
    };
    let Some(hb) = extract_finding_host(b) else {
        return false;
    };
    if ha != hb {
        return false;
    }
    let ta = format!("{} {}", a.id, a.title).to_ascii_lowercase();
    let tb = format!("{} {}", b.id, b.title).to_ascii_lowercase();
    let is_aes_a = (ta.contains("aes") || ta.contains("httpencrypt"))
        && (ta.contains("hardcoded")
            || ta.contains("硬编码")
            || ta.contains("key")
            || ta.contains("密钥"));
    let is_aes_b = (tb.contains("aes") || tb.contains("httpencrypt"))
        && (tb.contains("hardcoded")
            || tb.contains("硬编码")
            || tb.contains("key")
            || tb.contains("密钥"));
    if is_aes_a && is_aes_b {
        return true;
    }
    let is_cap_a = (ta.contains("captcha") || ta.contains("验证码"))
        && (ta.contains("not-enforced")
            || ta.contains("not enforced")
            || ta.contains("未强制")
            || ta.contains("跳过"));
    let is_cap_b = (tb.contains("captcha") || tb.contains("验证码"))
        && (tb.contains("not-enforced")
            || tb.contains("not enforced")
            || tb.contains("未强制")
            || tb.contains("跳过"));
    if is_cap_a && is_cap_b {
        return true;
    }
    let is_int_a = (ta.contains("internal") || ta.contains("内网") || ta.contains("confluence"))
        && (ta.contains("bundle")
            || ta.contains("js")
            || ta.contains("host")
            || ta.contains("地址"));
    let is_int_b = (tb.contains("internal") || tb.contains("内网") || tb.contains("confluence"))
        && (tb.contains("bundle")
            || tb.contains("js")
            || tb.contains("host")
            || tb.contains("地址"));
    is_int_a && is_int_b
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
        shares_host_singleton_defect(ex, cand)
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
            let stripped = raw
                .trim()
                .strip_prefix("artifact:")
                .or_else(|| raw.trim().strip_prefix("artifacts/"))
                .unwrap_or(raw.trim())
                .to_ascii_lowercase();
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
    mut v: Value,
    target_raw: &str,
) -> std::result::Result<VerificationSpec, String> {
    let Some(obj) = v.as_object_mut() else {
        return serde_json::from_value(v).map_err(|e| format!("invalid verification spec: {e}"));
    };
    let inferred_kind = match obj.get("kind").and_then(Value::as_str).map(str::trim) {
        Some(k) if !k.is_empty() => k.to_string(),
        _ if obj.contains_key("command") => "command_poc".to_string(),
        _ if obj.contains_key("start_url")
            || obj.contains_key("expect_dom_or_cookie")
            || obj.contains_key("expect_dom_contains") =>
        {
            "browser_check".to_string()
        }
        _ if obj.contains_key("repo_target_id") || obj.contains_key("file_path") => {
            "static_code_proof".to_string()
        }
        _ if obj.contains_key("runner_command") => "crash_trace".to_string(),
        _ => "http_replay".to_string(),
    };
    obj.insert("kind".into(), json!(inferred_kind));

    match inferred_kind.as_str() {
        "http_replay" => {
            if !obj.contains_key("method") {
                obj.insert("method".into(), json!("GET"));
            }
            if !obj.contains_key("url") {
                let fallback_url =
                    if target_raw.starts_with("http://") || target_raw.starts_with("https://") {
                        target_raw.to_string()
                    } else {
                        format!("https://{}", target_raw.trim_start_matches("*."))
                    };
                obj.insert("url".into(), json!(fallback_url));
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
                let _ = apply_auth_profile(broker, &prof, &mut hdrs);
                obj.insert(
                    "headers".into(),
                    serde_json::to_value(hdrs).unwrap_or_else(|_| json!({})),
                );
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
            if !obj.contains_key("steps") {
                obj.insert("steps".into(), json!([]));
            }
            if !obj.contains_key("expect_dom_or_cookie") {
                // A generic marker such as `<html` holds on any page: not evidence.
                return Err(
                    "browser_check needs `expect_dom_or_cookie`: the exact DOM text or cookie the vulnerable page must exhibit."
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

/// Derive a replayable spec from the cited evidence; `None` when nothing replayable was
/// cited. There is deliberately NO fallback: an earlier version synthesised
/// `GET <target>` expecting 200, which turned any artifact — including a note the agent
/// wrote itself — into a `Verified` finding on a site whose homepage simply loads.
fn synthesize_verification_from_artifacts(
    broker: &RuntimeBroker,
    state: &holmes_kernel::CaseState,
    artifact_hashes: &BTreeSet<String>,
) -> Option<VerificationSpec> {
    for h in artifact_hashes {
        let Some(meta) = state.artifacts.get(h) else {
            continue;
        };
        let Ok(bytes) = broker.store().read_artifact(h) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if meta.media_type == "application/vnd.holmes.http+json"
            && let Some(url) = val.pointer("/request/url").and_then(Value::as_str)
        {
            let method = val
                .pointer("/request/method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_string();
            let headers: BTreeMap<String, String> = val
                .pointer("/request/headers")
                .cloned()
                .and_then(|x| serde_json::from_value(x).ok())
                .unwrap_or_default();
            let body = val
                .pointer("/request/body")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let expect_status = val
                .pointer("/response/status")
                .and_then(Value::as_u64)
                .map(|s| s as u16);
            return Some(VerificationSpec::HttpReplay {
                method,
                url: url.to_string(),
                headers,
                body,
                expect_status,
                expect_body_contains: None,
                negative_control_url: None,
                negative_control_method: None,
                negative_control_headers: BTreeMap::new(),
                negative_control_body: None,
                negative_control_must_not_contain: None,
            });
        }
        if meta.media_type == "application/vnd.holmes.shell+json"
            && let Some(cmd) = val.get("command").and_then(Value::as_str)
        {
            let args: Vec<String> = val
                .get("args")
                .cloned()
                .and_then(|x| serde_json::from_value(x).ok())
                .unwrap_or_default();
            let cwd = val
                .get("cwd")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let code = val
                .get("exit_code")
                .and_then(Value::as_i64)
                .map(|c| c as i32)
                .or(Some(0));
            return Some(VerificationSpec::CommandPoC {
                command: cmd.to_string(),
                args,
                cwd,
                expect_exit_code: code,
                expect_stdout_contains: None,
                expect_stderr_contains: None,
                script_artifact_hash: Some(h.clone()),
                timeout_secs: 60,
            });
        }
    }
    None
}

fn http_batch_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "http_batch".into(),
        description: format!(
            "Send up to {MAX_HTTP_BATCH_ITEMS} HTTP requests with bounded concurrency through the same scope-enforcing RuntimeBroker as `http_request`: every request is gated, captured as its own artifact, and folded into the endpoint ledger. Use it for route sweeps and role matrices instead of clicking 1-by-1 or writing a throwaway script. Exact duplicates are skipped. A batch never waits on an interactive approval (a gated request rejects the whole batch up front) and stops early once a WAF / rate-limit response appears. Returns one compact row per request; full bodies live in the cited artifacts."
        ),
        parameters: json!({
            "type": "object",
            "properties": {
                "requests": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_HTTP_BATCH_ITEMS,
                    "description": "Requests to send, in priority order (earlier ones are sent first if the batch stops early).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "method": { "type": "string" },
                            "url": { "type": "string" },
                            "auth_profile": { "type": "string", "description": "Credential-vault role for this request (e.g. 'user_a'); overrides the batch-level `auth_profile`" },
                            "headers": { "type": "object" },
                            "body": { "type": "string", "description": "Request body string (pass serialized JSON string)" },
                            "label": { "type": "string", "description": "Short note echoed back in the result row" },
                            "follow_redirects": { "type": "boolean" },
                            "timeout_secs": { "type": "integer" }
                        },
                        "required": ["method", "url"]
                    }
                },
                "auth_profile": { "type": "string", "description": "Default credential-vault role for requests that do not set their own" },
                "concurrency": { "type": "integer", "minimum": 1, "maximum": 8, "description": "Max requests in flight (default 6)" },
                "stop_on_block": { "type": "boolean", "description": "Stop sending once a WAF / rate-limit response appears (default true)" }
            },
            "required": ["requests"]
        }),
    }
}

fn endpoint_coverage_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "read_endpoint_coverage".into(),
        description: "Read the Case's structured endpoint ledger: every endpoint is keyed by origin + path template, with the HTTP methods, GraphQL operations / id parameters, and credential roles it was requested under. Lists what is known but never requested, and what was only ever tried under a single identity (a cross-role IDOR/BOLA comparison was never made). Self-reported script requests are flagged: the runtime did not see them on the wire.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "origin": { "type": "string", "description": "Restrict to one in-scope target (origin, host, or host:port)" },
                "unprobed": { "type": "boolean", "description": "Only endpoints no request has reached yet (default true)" },
                "single_role": { "type": "boolean", "description": "Only endpoints that returned 2xx for exactly one credential role (default false)" },
                "self_reported": { "type": "boolean", "description": "Only endpoints whose evidence is entirely script self-reports (default false)" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 500 }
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
    json!({
        "endpoint": node.path_template,
        "origin": node.origin,
        "probed": node.probed(),
        "self_reported_only": node.self_reported_only(),
        "denied_attempts": node.denied_attempts,
        "methods": methods,
    })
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
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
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
        description: "Batch-curate existing Case findings while preserving Truth Gate #2: (1) consolidate duplicate findings via `merged_into` (`finding_id` is archived as `Rejected` and its `artifact_hashes`/`primitive_ids` merge automatically into `merged_into`), (2) archive unverified false-positive Candidates via `archive_reason`, (3) upgrade `title`, `summary`, `impact`, `remediation`, `severity_candidate`, `cwe`, `class`, `add_artifact_hashes`, and repair broken `verification` specs (which automatically queues fresh Independent Verifier execution when the Case is Active). Keep batches <= 10 patches per call.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "patches": {
                    "type": "array",
                    "description": "List of finding curation patches (updates are applied before `merged_into` merges automatically)",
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
                                "description": "Optional repaired VerificationSpec (`http_replay` / `command_poc` / `browser_check`); supports `auth_profile`."
                            },
                            "merged_into": { "type": "string", "description": "Primary `finding_id` to consolidate this duplicate finding into (transfers artifacts & archives duplicate)" },
                            "archive_reason": { "type": "string", "description": "Reason when merging duplicate or archiving an unverified false-positive Candidate" }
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
            description: "Read `artifact:<blake3_hash>`, `RECON_STATE.md`, or small workspace notes to verify exact HTTP request/response evidence when polishing findings or repairing `verification` specs.".into(),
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
        Some(holmes_kernel::VerificationOutcome::Verified) => 2,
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

fn is_deterministic_duplicate_finding(primary: &Finding, cand: &Finding) -> bool {
    if shares_host_singleton_defect(primary, cand) {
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
    // Specific vulnerability classes on the exact same `(host, route)` are safe to deduplicate,
    // whereas catch-all classes (`WebApi`, `Custom`, `BusinessLogicFlaw`, `SensitiveDataExposure`)
    // require shared concept keywords or let Phase-2 LLM Curator inspect semantically.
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
/// same-endpoint / host-singleton duplicate findings immediately on the ledger, always keeping
/// `Signed > Verified > Candidate` as the canonical primary and losslessly merging artifacts.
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
        if let Some(prim) = primaries
            .iter()
            .find(|p| is_deterministic_duplicate_finding(p, &cand))
        {
            let patch = FindingCurationPatch {
                finding_id: cand.id.clone(),
                merged_into: Some(prim.id.clone()),
                archive_reason: Some(format!(
                    "Curator 规则预去重：同源重复项已自动归并至主漏洞 `{}`（证据产物已无损合并）",
                    prim.id
                )),
                ..FindingCurationPatch::default()
            };
            if let Ok(new_st) =
                broker
                    .store()
                    .curate_finding(ActorRole::Curator, "curator-1", patch)
            {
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
                    match normalize_verification_spec_json(&self.broker, v, &target_for_ver) {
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
            let parsed_sev = item
                .get("severity_candidate")
                .cloned()
                .and_then(|v| serde_json::from_value::<SeverityCandidate>(v).ok());
            let raw_add_hashes = opt_str_set(&item, "add_artifact_hashes");
            let add_hashes: BTreeSet<String> = resolve_artifact_hashes(&cur_state, raw_add_hashes)
                .into_iter()
                .filter(|h| cur_state.artifacts.contains_key(h))
                .collect();

            let merged_into = opt_str(&item, "merged_into").map(|s| s.trim().to_string());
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
            let archive_reason = opt_str(&item, "archive_reason").map(|r| clip_utf8_bytes(&r, 480));
            let ver_changed = parsed_ver
                .as_ref()
                .is_some_and(|nv| nv != &existing.verification);

            let patch = FindingCurationPatch {
                finding_id: fid.clone(),
                title: opt_str(&item, "title").map(|t| clip_utf8_bytes(&t, 240)),
                class: parsed_class,
                severity_candidate: parsed_sev,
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
            };

            match store.curate_finding(ctx.actor, &ctx.actor_id, patch) {
                Ok(new_state) => {
                    let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: new_state.case_id.clone(),
                        revision: new_state.revision,
                    });
                    if let Some(into) = merged_into {
                        merged_pairs.push(json!({ "duplicate": fid, "merged_into": into }));
                    } else if archive_reason.is_some() {
                        archived_ids.push(fid);
                    } else {
                        if ver_changed
                            || (existing.status == FindingStatus::Candidate
                                && item.get("verification").is_some())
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
        // and `curate_findings` was called directly outside `run_curator_pass` (`Curator` dispatches
        // stamped `verifier_model_label` verifiers itself at pass end).
        if ctx.actor != ActorRole::Curator
            && let Ok(final_st) = store.read_arc()
            && final_st.operational_state == CaseOperationalState::Active
        {
            for fid in &reverify_ids {
                let broker_bg = self.broker.clone();
                let fid_owned = fid.clone();
                tokio::spawn(async move {
                    let vid = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
                    let _ = broker_bg.run_verification(&vid, None, &fid_owned).await;
                });
            }
        }

        let final_rev = store.read_arc().map(|s| s.revision).unwrap_or(0);
        Ok(json!({
            "revision": final_rev,
            "updated": updated_ids,
            "merged": merged_pairs,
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

/// Load `workspace/auth_profiles.json` and inject headers for `profile_name`
/// (`"none"` / `"unauth"` strips Cookie & Authorization for clean negative-control probes).
fn apply_auth_profile(
    broker: &RuntimeBroker,
    profile_name: &str,
    headers: &mut BTreeMap<String, String>,
) -> std::result::Result<(), String> {
    let trimmed = profile_name.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.eq_ignore_ascii_case("none")
        || trimmed.eq_ignore_ascii_case("unauth")
        || trimmed.eq_ignore_ascii_case("anonymous")
    {
        headers.retain(|k, _| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !k.eq_ignore_ascii_case("x-token")
                && !k.eq_ignore_ascii_case("x-access-token")
        });
        return Ok(());
    }

    let raw = broker
        .fs_read("auth_profiles.json", None, None)
        .map_err(|_| {
            format!(
                "workspace/auth_profiles.json not found while resolving auth_profile '{trimmed}'"
            )
        })?;
    let parsed: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in auth_profiles.json: {e}"))?;

    // Format 1: Web Console array `[{"id":"user_a","role":"user_a","header_name":"Cookie","header_value":"..."}]`
    if let Some(arr) = parsed.as_array() {
        let mut matched = false;
        for entry in arr {
            let id_match = entry
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case(trimmed));
            let role_match = entry
                .get("role")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case(trimmed));
            if id_match || role_match {
                if let (Some(hn), Some(hv)) = (
                    entry.get("header_name").and_then(Value::as_str),
                    entry.get("header_value").and_then(Value::as_str),
                ) {
                    headers.insert(hn.to_string(), hv.to_string());
                    matched = true;
                }
                if let Some(hmap) = entry.get("headers").and_then(Value::as_object) {
                    for (k, v) in hmap {
                        if let Some(s) = v.as_str() {
                            headers.insert(k.clone(), s.to_string());
                            matched = true;
                        }
                    }
                }
            }
        }
        if matched {
            return Ok(());
        }
    }

    // Format 2: Object map `{"user_a": {"Cookie": "...", "Authorization": "..."}}` (ignore `_`-prefixed metadata!)
    if let Some(obj) = parsed.as_object()
        && !trimmed.starts_with('_')
        && let Some((_, val)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(trimmed))
    {
        if let Some(s) = val.as_str() {
            headers.insert("Cookie".into(), s.to_string());
            return Ok(());
        }
        if let Some(sub) = val.as_object() {
            for (k, v) in sub {
                if k.starts_with('_')
                    || k.eq_ignore_ascii_case("notes")
                    || k.eq_ignore_ascii_case("id")
                    || k.eq_ignore_ascii_case("role")
                {
                    continue;
                }
                if let Some(s) = v.as_str() {
                    headers.insert(k.clone(), s.to_string());
                }
            }
            return Ok(());
        }
    }

    Err(format!(
        "auth_profile '{trimmed}' not found in workspace/auth_profiles.json"
    ))
}

fn list_auth_profile_names(broker: &RuntimeBroker) -> Vec<String> {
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
        let lc = txt.to_ascii_lowercase();
        let has_neg = lc.contains("不要")
            || lc.contains("别再")
            || lc.contains("禁止")
            || lc.contains("停止")
            || lc.contains("do not")
            || lc.contains("don't")
            || lc.contains("stop ");
        if has_neg && (lc.contains("验证码") || lc.contains("captcha")) {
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
    "别再",
    "别测",
    "别碰",
    "别打",
    "别去",
    "禁止",
    "停止",
    "停掉",
    "不准",
    "不许",
    "严禁",
    "do not",
    "don't",
    "dont",
    "stop ",
    "no longer",
    "must not",
    "never ",
    "forbidden",
];

/// Split an operator message into clauses and keep those carrying a negation cue, so
/// "继续测 /api/orders，但不要碰 /sso/sendSms" bans only the second path.
fn ban_clauses(message: &str) -> Vec<String> {
    const SEPARATORS: &[&str] = &["但是", "但", "不过", ". ", " but ", " except ", " however "];
    let unified = SEPARATORS
        .iter()
        .fold(message.to_string(), |acc, sep| acc.replace(sep, "\x1F"));
    unified
        .split(|c: char| {
            c == '\x1F'
                || matches!(
                    c,
                    '，' | ',' | '。' | ';' | '；' | '\n' | '！' | '!' | '？' | '?'
                )
        })
        .filter(|clause| {
            let lc = clause.to_ascii_lowercase();
            BAN_CUES.iter().any(|cue| lc.contains(cue))
        })
        .map(ToOwned::to_owned)
        .collect()
}

/// Route-like path tokens in a clause (`/sso/sendSms`, `/api/orders/{id}`).
fn extract_ban_paths(clause: &str) -> Vec<String> {
    fn is_route_char(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'{' | b'}' | b'$')
    }
    fn starts_segment(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'*' | b'{' | b'$')
    }
    let bytes = clause.as_bytes();
    let mut out = Vec::new();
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
        let mut end = j;
        while end > start + 1 && matches!(bytes[end - 1], b'.' | b'/') {
            end -= 1;
        }
        let token = &clause[start..end];
        if token.len() >= 3 {
            out.push(token.to_string());
        }
        i = j;
    }
    out
}

/// A chat message only bans paths with at least two segments (`/sso/sendSms`). A single
/// segment such as `/api` would silently close the whole API surface off the back of one
/// casual remark; that breadth is reserved for an explicit ban from the console or the API.
fn is_specific_enough_for_chat(pattern: &str) -> bool {
    pattern.len() >= 3 && pattern.trim_start_matches('/').contains('/')
}

/// Register endpoint paths named in operator ban messages as hard `deny_rules`.
///
/// Before this, "stop touching `/sso/sendSms`" was not a ban at all: the only recognised
/// ban was the captcha topic. Paths are taken from negated clauses only, and a lifted
/// rule is never resurrected by old chat (see `CaseStore::add_deny_rule_from_chat`).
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
            for path in extract_ban_paths(&clause) {
                let rule = holmes_kernel::normalize_deny_rule(DenyRule {
                    id: String::new(),
                    label: String::new(),
                    host: None,
                    path_pattern: path,
                    reason: format!("Operator: {}", clip_utf8_bytes(&clause, 200)),
                    source: "chat".into(),
                    created_at_ms: msg.timestamp_ms,
                    active: true,
                });
                let pattern = rule.path_pattern.clone();
                if !is_specific_enough_for_chat(&pattern)
                    || candidates.iter().any(|c| c.path_pattern == pattern)
                {
                    continue;
                }
                candidates.push(DenyRule {
                    id: sanitize_slug_id(&pattern, "ban"),
                    label: pattern,
                    ..rule
                });
            }
        }
    }
    drop(state);

    let mut registered = Vec::new();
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
                    break;
                }
                Ok(None) => break,
                Err(holmes_kernel::Error::Conflict { .. }) => continue,
                Err(_) => break,
            }
        }
    }
    if !registered.is_empty() {
        let msg = ChatMessage {
            id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
            role: ChatRole::System,
            content: format!(
                "🚫 已登记硬禁令: {}。运行时会拒绝发往这些路径的所有出站请求（含 Verifier 重放与在途 Worker）；如需恢复，请在「策略与审批」中解除。",
                registered.join(", ")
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

/// Inspect Playwright `storage_state` saved by `chrome-hook` (`auth/<case_id>/<slot>.json`)
/// and sync in-scope session cookies / bearer tokens into `workspace/auth_profiles.json`
/// (`browser_<slot>`) plus a verified `auth_session` Primitive!
fn sync_chrome_hook_session_to_case(
    broker: &RuntimeBroker,
    ctx: &ToolContext,
    state: &holmes_kernel::CaseState,
    slot: &str,
    main_res: &Value,
    persist_extra: Option<&Value>,
    exec_hashes: &BTreeSet<String>,
) -> Option<String> {
    let payload = persist_extra
        .and_then(extract_mcp_json_payload)
        .or_else(|| extract_mcp_json_payload(main_res))?;
    let primary_path = payload
        .get("primary")
        .and_then(Value::as_str)
        .or_else(|| payload.pointer("/persist/primary").and_then(Value::as_str))?;
    let raw_storage = std::fs::read_to_string(primary_path).ok()?;
    let storage: Value = serde_json::from_str(&raw_storage).ok()?;

    let mut cookie_pairs: Vec<String> = Vec::new();
    let mut matched_host: Option<String> = None;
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
            let dom = c
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim_start_matches('.');
            if dom.is_empty() || !is_domain_relevant_to_case(state, dom) {
                continue;
            }
            if matched_host.is_none() {
                matched_host = Some(dom.to_string());
            }
            cookie_pairs.push(format!("{name}={val}"));
        }
    }

    let mut bearer_token: Option<String> = None;
    if let Some(origins) = storage.get("origins").and_then(Value::as_array) {
        for orig in origins {
            let orig_str = orig.get("origin").and_then(Value::as_str).unwrap_or("");
            let Ok(parsed_orig) = url::Url::parse(orig_str) else {
                continue;
            };
            let host = parsed_orig.host_str().unwrap_or("");
            let port = parsed_orig.port_or_known_default();
            if host.is_empty() || !state.is_network_in_scope(host, port) {
                continue;
            }
            if matched_host.is_none() {
                matched_host = Some(host.to_string());
            }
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
                    if bearer_token.is_none()
                        && (kl == "token"
                            || kl == "jwt"
                            || kl == "access_token"
                            || kl == "id_token"
                            || kl == "authorization"
                            || kl == "ssosessionid"
                            || kl.ends_with("_token")
                            || kl.ends_with("authtoken"))
                    {
                        bearer_token = Some(v.to_string());
                    }
                }
            }
        }
    }

    if cookie_pairs.is_empty() && bearer_token.is_none() {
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
    let profile_id = format!("browser_{clean_slot}");

    let mut hdr_map = serde_json::Map::new();
    let mut primary_hn = "Cookie".to_string();
    let mut primary_hv = String::new();
    if !cookie_pairs.is_empty() {
        let joined = cookie_pairs.join("; ");
        primary_hv = joined.clone();
        hdr_map.insert("Cookie".into(), json!(joined));
    }
    if let Some(tok) = bearer_token {
        let auth_val = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
            tok
        } else {
            format!("Bearer {tok}")
        };
        if primary_hv.is_empty() {
            primary_hn = "Authorization".into();
            primary_hv = auth_val.clone();
        }
        hdr_map.insert("Authorization".into(), json!(auth_val));
    }

    // Upsert into `workspace/auth_profiles.json` always using canonical JSON Array schema!
    let existing_raw = broker.fs_read("auth_profiles.json", None, None).ok();
    let incoming_entry = json!([{
        "id": profile_id,
        "role": profile_id,
        "header_name": primary_hn,
        "header_value": primary_hv,
        "headers": hdr_map,
        "notes": format!("Auto-synced from bundled chrome-hook slot '{clean_slot}'")
    }]);
    let updated_json =
        merge_and_normalize_auth_profiles_value(existing_raw.as_deref(), &incoming_entry)
            .unwrap_or(incoming_entry);
    if let Ok(pretty) = serde_json::to_string_pretty(&updated_json) {
        let _ = broker.fs_write(
            ActorRole::Runtime,
            "chrome-hook-sync",
            "auth_profiles.json",
            pretty.as_bytes(),
        );
    }

    let target_label = matched_host
        .or_else(|| state.targets.keys().next().cloned())
        .unwrap_or_else(|| state.case_id.clone());
    let mut prim_hashes = exec_hashes.clone();
    if prim_hashes.is_empty()
        && let Ok(meta) = broker.store().store_artifact(
            ActorRole::Runtime,
            "chrome-hook-sync",
            "application/json",
            format!("auth_session:{profile_id}"),
            raw_storage.as_bytes(),
        )
    {
        prim_hashes.insert(meta.hash);
    }
    if !prim_hashes.is_empty() {
        let prim_id = format!("prim-browser-session-{clean_slot}");
        let _ = broker.store().record_primitive(
            ctx.actor,
            &ctx.actor_id,
            Primitive {
                id: prim_id,
                kind: "auth_session".into(),
                target: target_label,
                summary: format!(
                    "Live authenticated browser session synced from chrome-hook slot '{clean_slot}' into `auth_profiles.json` role `{profile_id}`"
                ),
                conditions: Vec::new(),
                artifact_hashes: prim_hashes,
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
            },
        );
    }

    Some(profile_id)
}

fn is_domain_relevant_to_case(state: &holmes_kernel::CaseState, domain: &str) -> bool {
    if state.is_network_in_scope(domain, None)
        || state.is_network_in_scope(domain, Some(80))
        || state.is_network_in_scope(domain, Some(443))
    {
        return true;
    }
    if matches!(domain, "127.0.0.1" | "localhost") {
        return state.targets.values().any(|t| match t {
            TargetSpec::WebOrigin { origin, .. } => {
                origin.contains("127.0.0.1") || origin.contains("localhost")
            }
            TargetSpec::HostPort { host, .. } => host == "127.0.0.1" || host == "localhost",
            _ => false,
        });
    }
    false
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
        apply_auth_profile(broker, prof, &mut base_headers)?;
    }
    let max_scripts = args
        .get("max_scripts")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .clamp(1, 8) as usize;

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
        r#"["'`](/(?:api|v1|v2|v3|admin|manage|internal|graphql|oauth|sso|auth|user|users|account|order|orders|export|import|upload|download|file|actuator|swagger|openapi|system|tenant|org|role|config|debug)[a-zA-Z0-9_./{}\-:]*)["'`]"#,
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

    let mut combined_corpus = root_res.body_preview.clone();
    let mut script_urls = Vec::new();
    let effective_base = root_res
        .final_url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .unwrap_or_else(|| base_url.clone());

    for cap in script_re.captures_iter(&root_res.body_preview) {
        if let Some(src) = cap.get(1).map(|m| m.as_str())
            && let Ok(joined) = effective_base.join(src)
        {
            let u = joined.to_string();
            if !script_urls.contains(&u) {
                script_urls.push(u);
            }
        }
    }

    let mut inspected_scripts = Vec::new();
    let mut exposed_sourcemaps = Vec::new();
    let mut artifact_hashes = vec![root_res.artifact_hash.clone()];

    for (idx, js_url) in script_urls.into_iter().take(max_scripts).enumerate() {
        if let Ok(js_res) = broker
            .http_request(
                ctx.actor,
                &ctx.actor_id,
                HttpProbeRequest {
                    method: "GET".into(),
                    url: js_url.clone(),
                    headers: base_headers.clone(),
                    body: None,
                    timeout_secs: Some(12),
                    intent_id: ctx.active_intent_id.clone(),
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: probe_role.clone(),
                },
            )
            .await
            && js_res.status == 200
            && js_res.soft_404_hint.is_none()
        {
            inspected_scripts.push(js_url.clone());
            artifact_hashes.push(js_res.artifact_hash.clone());
            combined_corpus.push('\n');
            combined_corpus.push_str(&js_res.body_preview);

            // Check `.map` SourceMap exposure on primary bundles (verify genuine JSON source map, NOT SPA HTML!).
            if idx < 2 {
                let clean_js = js_url.split('?').next().unwrap_or(&js_url);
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

    let mut api_routes = BTreeSet::new();
    for cap in route_re.captures_iter(&combined_corpus) {
        if let Some(r) = cap.get(1).map(|m| m.as_str())
            && !r.ends_with(".js")
            && !r.ends_with(".css")
            && !r.ends_with(".png")
            && !r.ends_with(".svg")
            && api_routes.len() < 80
        {
            api_routes.insert(r.to_string());
        }
    }

    // Routes quoted in the bundles enter the endpoint ledger as known-but-unrequested,
    // so the planner can see what is left to test. One event for the whole set.
    // An operator-banned route is not something to "still test": leave it out.
    let banned_routes: BTreeSet<String> = broker
        .store()
        .read_arc()
        .ok()
        .map(|state| {
            api_routes
                .iter()
                .filter(|route| {
                    base_url
                        .host_str()
                        .is_some_and(|host| state.policy.denied_by(host, route).is_some())
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let discovered: Vec<EndpointObservation> = api_routes
        .iter()
        .filter(|route| {
            route.starts_with('/')
                && !route.chars().any(char::is_whitespace)
                && !holmes_kernel::is_static_asset_path(route)
                && !banned_routes.contains(*route)
        })
        .filter_map(|route| {
            let observation = EndpointObservation {
                method: EndpointCoverageNode::DISCOVERED_METHOD.into(),
                origin: origin_str.clone(),
                path: route.clone(),
                path_template: endpoint_path_template(route),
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
            };
            observation.validate().ok()?;
            Some(observation)
        })
        .collect();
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

    let base_host = base_url.host_str().unwrap_or("");
    let root_domain: String = {
        let parts: Vec<&str> = base_host.split('.').collect();
        if parts.len() >= 2 {
            parts[parts.len() - 2..].join(".")
        } else {
            base_host.to_string()
        }
    };
    let mut related_origins = BTreeSet::new();
    for m in url_re.find_iter(&combined_corpus) {
        if let Ok(u) = url::Url::parse(m.as_str())
            && let Some(h) = u.host_str()
            && !root_domain.is_empty()
            && h.ends_with(&root_domain)
            && related_origins.len() < 30
        {
            let orig = match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), h, p),
                None => format!("{}://{}", u.scheme(), h),
            };
            related_origins.insert(orig);
        }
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

    let report = json!({
        "origin": origin_str,
        "root_status": root_res.status,
        "final_url": root_res.final_url,
        "redirect_location": root_res.redirect_location,
        "waf_warning": root_res.waf_warning,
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
        "exposed_sourcemaps": exposed_sourcemaps,
        "extracted_api_routes": api_routes,
        "related_in_domain_origins": related_origins,
        "auth_and_signing_hints": auth_and_signing_hints,
        "potential_hardcoded_secrets": potential_secrets,
        "available_auth_profiles": list_auth_profile_names(broker),
        "evidence_artifact_hashes": artifact_hashes,
    });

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
        apply_auth_profile(broker, prof, &mut h)?;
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

fn oob_registry() -> &'static std::sync::Mutex<
    std::collections::HashMap<String, (String, Arc<std::sync::Mutex<Vec<OobHit>>>)>,
> {
    static REG: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<String, (String, Arc<std::sync::Mutex<Vec<OobHit>>>)>,
        >,
    > = std::sync::OnceLock::new();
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
                        tokio::time::timeout(std::time::Duration::from_secs(30), accept_fut).await
                    else {
                        continue;
                    };
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let raw_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let req_line = raw_txt.lines().next().unwrap_or("").to_string();
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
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
                            let target_key = st
                                .targets
                                .keys()
                                .next()
                                .cloned()
                                .unwrap_or_else(|| "oob".into());
                            let prim_id = format!("prim-{tok_clone}");
                            if !st.primitives.contains_key(&prim_id) {
                                let _ = store.record_primitive(
                                    ActorRole::Runtime,
                                    "oob-listener",
                                    Primitive {
                                        id: prim_id,
                                        kind: "ssrf_pivot".into(),
                                        target: target_key,
                                        summary: format!(
                                            "Verified Out-of-Band HTTP callback `{req_line}` from `{peer}`"
                                        ),
                                        conditions: Vec::new(),
                                        artifact_hashes: [meta.hash.clone()].into(),
                                        reusable_tool_id: None,
                                        verified: true,
                                        recorded_at_revision: 0,
                                    },
                                );
                            }
                        }
                        hits.lock().unwrap_or_else(|e| e.into_inner()).push(OobHit {
                            ts_ms: now_ms(),
                            peer: peer.to_string(),
                            request_line: req_line,
                            raw_preview: raw_txt.chars().take(500).collect(),
                            artifact_hash: meta.hash,
                        });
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
