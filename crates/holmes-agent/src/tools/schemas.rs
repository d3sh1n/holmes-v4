//! Tool ABI contracts and JSON Schema definitions per actor role and mission context.

use super::browser_auth::is_native_browser_tool;
use super::network::MAX_AGENT_HTTP_BATCH_ITEMS;
use super::{
    CANONICAL_RISK_AREAS, CURATED_CHROME_HOOK_TOOLS, ToolContext, ToolExecutor,
    is_exec_gated_tool_name,
};
use crate::provider::ToolDefinition;
use crate::web_intel::{web_fetch_definition, web_search_definition};
use holmes_kernel::{ActorRole, CaseState, SurfaceProfile};
use serde_json::{Value, json};

impl ToolExecutor {
    /// ARTEX-style Mandatory Settlement Phase toolset: physically strips ALL execution & network
    /// probing tools (`shell_exec`, `http_request`, `web_surface_probe`, etc.) when a Worker hits
    /// its turn budget, leaving ONLY write-back and read-only lookup tools so identified
    /// findings/facts/leads/assets are persisted without deadlocking!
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
                        | "record_anomaly_lead"
                        | "upsert_hypothesis"
                        | "upsert_product_model"
                        | "upsert_invariant"
                        | "record_cognition_note"
                        | "search_traffic"
                        | "fs_write"
                        | "fs_read"
                        | "fs_list"
                        | "fs_search"
                        | "upsert_operator_action"
                        | "complete_intent"
                )
            })
            .collect()
    }

    /// Swarm `Supervisor` toolset for `Lead` when `enable_swarm == true`: exposes bounded
    /// read-only direct recon (`web_surface_probe`, `dns_lookup`, `search_traffic`, `fs_read`,
    /// and read-only `http_request` capped at `<= 4` probes per wakeup) plus evidence-backed
    /// `propose_finding` (subject to all truth gates & independent verification), while stripping
    /// bulk/mutating execution tools (`shell_exec`, `http_batch`, `browser_*`, `fs_write`,
    /// `crystallize_tool`).
    pub async fn definitions_for_swarm_supervisor(&self) -> Vec<ToolDefinition> {
        let _ = self.mcp.all_tools().await;
        let state = self.broker.store().read_arc().unwrap_or_default();
        let ctx = ToolContext {
            actor: ActorRole::Lead,
            actor_id: "lead-1".into(),
            active_intent_id: None,
            ..ToolContext::default()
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
                    "http_batch"
                        | "http_workflow"
                        | "crystallize_wire_plan"
                        | "run_differential_experiment"
                        | "auth_diff_probe"
                        | "browser_render"
                        | "oob_probe"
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
            } else if d.name == "http_request" {
                d.description = "Bounded Swarm Lead read-only HTTP probe (`<= 4` network probes per wakeup; `GET`/`HEAD`/`OPTIONS`, or empty-body canary `POST` to a nonexistent/404 path for `405` falsification). Delegate mutating or multi-route testing via `upsert_intent`.".into();
            }
        }
        defs
    }

    /// Return role-appropriate, de-academicized veteran tool definitions:
    /// - `Worker`: slimmed high-signal execution + veteran Web/IDOR recon (`web_surface_probe`,
    ///   `auth_diff_probe`, `http_request` w/ `auth_profile`, `save_auth_profile`) + core write-back
    ///   actions (`complete_intent`, `record_anomaly_lead`, `record_primitive` — NO `upsert_intent`!).
    /// - `Lead`: execution (Solo mode) or Supervisor orchestration with bounded direct recon (`definitions_for_swarm_supervisor`).
    /// - `Strategist`: read-only `fs_read` + Attack Graph planning/pruning/chaining.
    pub async fn definitions_for(&self, role: ActorRole) -> Vec<ToolDefinition> {
        let _ = self.mcp.all_tools().await;
        let state = self.broker.store().read_arc().unwrap_or_default();
        let enable_web_intel = self.ablation.web_intel && state.policy.web_intel.enabled;
        self.definitions_for_with_profile(role, enable_web_intel, None)
    }

    /// 3-Tier Frozen Tool Mounting (`SurfaceProfile`): deterministically builds byte-frozen
    /// tool definitions for `role` under `profile` (`HttpCore`, `BrowserDom`, `ScriptCrypto`, or `None` full).
    pub fn definitions_for_with_profile(
        &self,
        role: ActorRole,
        enable_web_intel: bool,
        profile: Option<SurfaceProfile>,
    ) -> Vec<ToolDefinition> {
        let state = self.broker.store().read_arc().unwrap_or_default();
        let ctx = ToolContext {
            actor: role,
            actor_id: String::new(),
            active_intent_id: None,
            surface_profile: profile,
            ..ToolContext::default()
        };
        self.definitions_for_context_inner(&ctx, &state, self.ablation, Some(enable_web_intel))
    }

    /// Per-turn dynamic tool capability projection (`#94` Item 1): filters out ghost execution
    /// tools (`shell_exec`, `crystallize_tool`, `run_crystallized_tool`, and external `mcp__*`
    /// except `browser_close`) whenever `(actor_id, active_intent_id)` is gated by external intel,
    /// while respecting `AblationSwitches` and `ctx.surface_profile`.
    pub fn definitions_for_context(
        &self,
        ctx: &ToolContext,
        state: &CaseState,
        switches: crate::engine::AblationSwitches,
    ) -> Vec<ToolDefinition> {
        self.definitions_for_context_inner(ctx, state, switches, None)
    }

    fn definitions_for_context_inner(
        &self,
        ctx: &ToolContext,
        state: &CaseState,
        switches: crate::engine::AblationSwitches,
        web_intel_override: Option<bool>,
    ) -> Vec<ToolDefinition> {
        let role = ctx.actor;
        let has_repo_target = state.has_repo_target();
        let is_pure_whitebox = state.is_pure_whitebox();
        if role == ActorRole::Curator {
            let mut cdefs = curator_tool_definitions(has_repo_target);
            if !is_pure_whitebox {
                cdefs.push(calibrate_origin_baseline_tool_def());
            }
            return cdefs;
        }
        let mut defs = Vec::new();
        let allow_exec = matches!(role, ActorRole::Lead | ActorRole::Worker);
        let allow_readonly_fs = matches!(role, ActorRole::Strategist);
        let allow_propose = matches!(role, ActorRole::Lead | ActorRole::Worker);
        let allow_deep_modeling = matches!(
            role,
            ActorRole::Lead | ActorRole::Strategist | ActorRole::Operator
        );
        let allow_domain_modeling = matches!(
            role,
            ActorRole::Lead | ActorRole::Strategist | ActorRole::Worker | ActorRole::Operator
        );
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
                            "multipart_parts": {
                                "type": "array",
                                "description": "Optional structured multipart/form-data parts (`[{name, filename?, content_type?, value?, value_base64?}]`, mutually exclusive with `body`); orders non-file fields ahead of file streams (RFC 7578 §4.3), preserves `filename` encoding verbatim, and supports macros `{{random_uuid}}`, `{{random_slug}}`, `{{random_ipv4}}`, and `{{minimal_png_base64}}`.",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "name": { "type": "string" },
                                        "filename": { "type": "string" },
                                        "content_type": { "type": "string" },
                                        "value": { "type": "string" },
                                        "value_base64": { "type": "string", "description": "Optional Base64 binary payload (or `{{minimal_png_base64}}` for valid 1x1 PNG image bytes)." }
                                    },
                                    "required": ["name"]
                                }
                            },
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
                    name: "diff_browser_wire_headers".into(),
                    description: "Compare wire request headers of a blocked raw HTTP capture (`blocked_artifact_hash`) against live Chromium `BrowserSlot` headers (`User-Agent`, `Origin`, `Sec-Fetch-*`) to isolate perimeter/anti-bot block triggers.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "blocked_artifact_hash": { "type": "string", "description": "64-hex artifact hash of the blocked raw HTTP exchange" },
                            "browser_probe_url": { "type": "string", "description": "Optional same-origin URL to open in Chromium (defaults to blocked request URL)" }
                        },
                        "required": ["blocked_artifact_hash"]
                    }),
                },
                ToolDefinition {
                    name: "upsert_origin_transport_profile".into(),
                    description: "Persist verified non-credential ambient browser/wire headers (`Origin`, `Referer`, `Sec-Fetch-*`, `pinned_user_agent`, `min_pacing_ms`) for an in-scope Origin onto the Case ledger so all Workers, `OriginSessionBus`, and `Verifier` inherit them and clear `OriginPerimeterState::Blocked`.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "origin": { "type": "string", "description": "Target Web Origin (e.g. 'http://127.0.0.1:3080')" },
                            "pinned_user_agent": { "type": "string" },
                            "default_headers": { "type": "object", "description": "Non-sensitive baseline headers (never Authorization/Cookie)" },
                            "min_pacing_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
                            "ip_rotation_mode": { "type": "string", "enum": ["disabled", "per_attempt", "per_request"] },
                            "ip_rotation_header": { "type": "string" },
                            "anchor_artifact_hash": { "type": "string", "description": "64-hex on-wire http+json artifact hash proving a non-blocked response on `origin`" }
                        },
                        "required": ["origin", "anchor_artifact_hash"]
                    }),
                },
                http_workflow_tool_def(),
                crystallize_wire_plan_tool_def(),
                run_differential_experiment_tool_def(),
                ToolDefinition {
                    name: "oob_probe".into(),
                    description: "Out-of-Band callback verifier: `start_local` / `mint_canary` mints a persistent causal canary (`callback_url` + `token`) when `PersistentOobDaemon` is attached (or opens an in-memory Case HTTP listener); `poll_local` reads callback hits; `poll_external` queries approved OOB endpoints.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "action": { "type": "string", "enum": ["start_local", "mint_canary", "poll_local", "poll_external"] },
                            "token": { "type": "string", "description": "Token from `start_local` / `mint_canary` (for `poll_local`)" },
                            "allow_lan": { "type": "boolean", "description": "Bind `0.0.0.0:0` instead of `127.0.0.1:0` for local fallback listener (default false)" },
                            "sink_url": { "type": "string", "description": "Optional target endpoint URL where the OOB canary will be injected" },
                            "sink_method": { "type": "string", "description": "Optional HTTP method of the sink request (e.g. 'POST')" },
                            "sink_param": { "type": "string", "description": "Optional parameter or JSON field carrying the canary URL" },
                            "hypothesis_id": { "type": "string", "description": "Optional Hypothesis ID linked to this canary" },
                            "finding_id": { "type": "string", "description": "Optional Finding ID linked to this canary" },
                            "ttl_secs": { "type": "integer", "minimum": 1, "maximum": 604800, "description": "Optional persistent canary TTL in seconds (default 86400)" },
                            "poll_url": { "type": "string", "description": "External OOB polling URL for `poll_external`" }
                        },
                        "required": ["action"]
                    }),
                },
                ToolDefinition {
                    name: "shell_exec".into(),
                    description: "Execute a command or script inside the Case sandbox with automatic EgressProxy env wiring and immutable artifact capture (`command` defaults to `\"sh\"` if omitted when `args` is provided).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "command": { "type": "string", "description": "Binary or shell command (defaults to 'sh' when `args` is non-empty)" },
                            "args": { "type": "array", "items": { "type": "string" } },
                            "cwd": { "type": "string", "description": "Optional relative subdir inside workspace/" },
                            "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 600 },
                            "action_class": { "type": "string", "enum": ["local_analysis", "network_read", "network_write", "exploit_delivery", "credential_use"] },
                            "target": { "type": "string" },
                            "session_slot": { "type": "string" }
                        }
                    }),
                },
                ToolDefinition {
                    name: "fs_read".into(),
                    description: "Read a workspace file, mounted repo file (`repo:<id>/path`), or captured artifact (`artifact:<blake3_hash>`), supporting 1-based line bounds or `5 MiB` windowed `byte_offset` / `max_chars` / `around_match` slicing for minified JS bundles.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "start_line": { "type": "integer", "minimum": 1 },
                            "end_line": { "type": "integer", "minimum": 1 },
                            "byte_offset": { "type": "integer", "minimum": 0, "description": "0-based UTF-8 byte offset for paginating large/minified files up to 5 MiB" },
                            "max_chars": { "type": "integer", "minimum": 128, "maximum": 10800, "description": "Window size in characters (default 10800)" },
                            "around_match": { "type": "string", "description": "Case-insensitive keyword/route to center the read window around inside large/minified bundles" }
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
        // `#90` / `#102`: web intel needs the mission switch AND the Operator's Case-level opt-in
        // (or explicit `enable_web_intel` passed via `definitions_for_with_profile`).
        let web_intel_on =
            web_intel_override.unwrap_or(switches.web_intel && state.policy.web_intel.enabled);
        if web_intel_on
            && matches!(
                role,
                ActorRole::Lead | ActorRole::Strategist | ActorRole::Worker
            )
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
            defs.push(record_anomaly_lead_tool_def());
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
                const PHYSICAL_AXES_ENUM: &[&str] = &[
                    "param_error_oracle",
                    "authz_cross_role",
                    "input_injection_or_traversal",
                    "outbound_url_fetch",
                    "mass_assignment_echo",
                    "numeric_sign_boundary",
                    "token_or_crypto_integrity",
                ];
                defs.push(ToolDefinition {
                    name: "complete_intent".into(),
                    description: "Settle your active Intent cleanly with a flat `disposition` (`recon_mapped | finding_logged | defended | business_rule_verified | lead_escalated | blocked`) and concise `summary`; `ParamErrorOracle` folds on handler reach while tested risk areas and physical axes are declared explicitly.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "disposition": {
                                "type": "string",
                                "enum": [
                                    "recon_mapped",
                                    "finding_logged",
                                    "defended",
                                    "business_rule_verified",
                                    "lead_escalated",
                                    "blocked"
                                ],
                                "description": "Flat settlement outcome: `recon_mapped` (Stage-1/Explore surface mapped), `finding_logged` (confirmed vulnerability filed via propose_finding), `defended` (cross-role/guard defense verified with symmetric headers/body keys), `business_rule_verified` (business invariant verified on-wire), `lead_escalated` (escalated anomaly lead via record_anomaly_lead), or `blocked` (external auth/WAF/contract prerequisite)"
                            },
                            "summary": {
                                "type": "string",
                                "description": "Concise 1-2 sentence summary of verified behavior, findings, leads, non-applicable axis rationale, or blocker"
                            },
                            "evidence_hashes": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional BLAKE3 on-wire artifact hashes backing the disposition"
                            },
                            "operation_axes": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "surface_key": {
                                            "type": "string",
                                            "description": "Concrete 5-D operation surface label (e.g. 'PATCH http://127.0.0.1:3333/v1/projects/{id}')"
                                        },
                                        "satisfied_axes": {
                                            "type": "array",
                                            "items": {
                                                "type": "string",
                                                "enum": PHYSICAL_AXES_ENUM
                                            }
                                        },
                                        "not_applicable_axes": {
                                            "type": "array",
                                            "items": {
                                                "type": "string",
                                                "enum": PHYSICAL_AXES_ENUM
                                            }
                                        },
                                        "evidence_hashes": {
                                            "type": "array",
                                            "items": { "type": "string" }
                                        }
                                    },
                                    "required": ["surface_key"]
                                },
                                "description": "Optional per-operation physical axis evaluations paired with operation-specific on-wire `evidence_hashes`"
                            },
                            "satisfied_axes": {
                                "type": "array",
                                "items": {
                                    "type": "string",
                                    "enum": PHYSICAL_AXES_ENUM
                                },
                                "description": "Physical inspection axes empirically exercised and evaluated on-wire during this Intent"
                            },
                            "not_applicable_axes": {
                                "type": "array",
                                "items": {
                                    "type": "string",
                                    "enum": PHYSICAL_AXES_ENUM
                                },
                                "description": "Mandatory physical axes structurally not applicable to the touched route(s) (e.g. `authz_cross_role` on a public/shared route), backed by `summary`"
                            },
                            "blocker": {
                                "type": "string",
                                "description": "Optional missing capability tag (e.g. 'auth_session', 'request_signer') or barrier kind when `disposition == 'blocked'`"
                            },
                            "takeaway": {
                                "type": "string",
                                "description": "Optional concise surface/mechanism takeaway (<= 360 chars; defaults to `summary`) persisted atomically into structured recon memory"
                            },
                            "recon_contracts": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "facet": {
                                            "type": "string",
                                            "enum": [
                                                "js_bundle",
                                                "api_routing",
                                                "auth_session",
                                                "csrf_signing",
                                                "schema_serialization",
                                                "edge_gateway"
                                            ]
                                        },
                                        "summary": { "type": "string" }
                                    },
                                    "required": ["facet", "summary"]
                                },
                                "description": "Optional reusable architectural contracts (<= 4) stored under deterministic Rust keys"
                            },
                            "env_status": {
                                "type": "string",
                                "description": "Optional live origin/role reachability or session-liveness status (<= 200 chars; auto-expired by newer on-wire HTTP evidence)"
                            },
                            "anomaly_leads": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "kind": { "type": "string" },
                                        "surface_key": { "type": "string" },
                                        "summary": { "type": "string" },
                                        "active_role": { "type": "string" },
                                        "risk_area": { "type": "string" },
                                        "evidence_hashes": {
                                            "type": "array",
                                            "items": { "type": "string" }
                                        }
                                    },
                                    "required": ["surface_key", "summary"]
                                },
                                "description": "Optional inline follow-up anomaly leads (<= 3) persisted with deterministic ID `lead-settle-<12hex>`"
                            },
                            "open_seams": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "title": { "type": "string" },
                                        "target": { "type": "string" },
                                        "hypothesis_mechanism": { "type": "string" },
                                        "prerequisite_plan_id": { "type": "string" },
                                        "priority": { "type": "integer" }
                                    },
                                    "required": ["title", "target"]
                                },
                                "description": "Optional bounded follow-up seams (<= 2 per attempt, materialized into child Intents when `seam_depth < 3`)"
                            },
                            "intent_id": {
                                "type": "string",
                                "description": "Defaults to your active Intent ID if omitted"
                            }
                        },
                        "required": ["disposition", "summary"]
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
                            "artifact_hashes": if has_repo_target {
                            json!({ "type": "array", "items": { "type": "string" }, "description": "Supporting artifact hashes (may be empty `[]` for `static_code_proof`; Tier-1 automatically stores extracted source slices as `application/vnd.holmes.code-slice+json`)." })
                        } else {
                            json!({ "type": "array", "items": { "type": "string" } })
                        },
                            "reusable_tool_id": { "type": "string" },
                            "verified": { "type": "boolean" },
                            "capability_contract": {
                                "type": "object",
                                "description": "Optional inline `CapabilityContract` (`{ family, target_scope, attributes?, material_ref?, verified?, credential_epoch?, expires_at_ms? }`) atomically bound to this primitive."
                            },
                            "bypass_proof": {
                                "type": "object",
                                "description": "Optional measured differential proof (`{ blocked_artifact_hash, bypassed_artifact_hash, bypass_layer: 'ambient_perimeter'|'routing_and_acl'|'parser_and_filter'|'state_and_privilege_pivot', wire_ops?: [...], tactical_recipe?: string }`) staging a Candidate `CapabilityContract` for deterministic independent verification before team broadcast and Band-1 promotion."
                            }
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
                            "status": { "type": "string", "enum": ["open", "active", "supported", "refuted", "inconclusive", "parked", "dead_end"] },
                            "deep_required": { "type": "boolean", "description": "Require empirical artifact or EvidenceLink backing before setting status to `supported` or `refuted`" },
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
                        "query_params": { "type": "object", "description": "Optional URL query-parameter credential carrier (e.g. {\"token\": \"...\"}), injected automatically into authorized URLs without dummy headers" },
                        "curl_command": { "type": "string", "description": "Optional raw `curl` command (e.g. Copy-as-cURL) to parse URL, Cookie/Authorization headers, and origin automatically while guarding against third-party telemetry beacons" },
                        "cookie_domains": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional RFC 6265 parent SSO cookie domains (e.g. ['.enterprise.test']) allowing in-scope sibling subdomains"
                        },
                        "credential_kind": { "type": "string", "enum": ["http_session", "loot"], "description": "Optional credential plane: 'http_session' (default web session in auth_profiles.json) or 'loot' (non-HTTP DB/MQTT/cloud secrets stored in workspace/loot_credentials.json)" },
                        "allowed_origins": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Origin-Pinning allowlist of Web Origins (or wildcard origins like 'https://*.enterprise.test') permitted to receive this profile"
                        },
                        "origin": { "type": "string", "description": "Single Web Origin alias when `allowed_origins` is omitted" },
                        "username": { "type": "string", "description": "Optional login username/account/email" },
                        "secret": { "type": "string", "description": "Optional login password/secret stored in the out-of-workspace vault" },
                        "login_url": { "type": "string", "description": "Optional login endpoint URL" },
                        "role_tier": { "type": "string", "enum": ["anon", "user", "admin", "cross_tenant", "unknown"], "description": "Optional privilege tier" },
                        "proof_artifact_hash": { "type": "string", "description": "BLAKE3 artifact hash of a live authenticated HTTP exchange proving this session works" },
                        "notes": { "type": "string", "description": "Optional principal/userId/tenantId note for multi-account IDOR tracking" }
                    },
                    "required": ["role"]
                }),
            });
        }

        // High-level orchestration & architecture tools ONLY for Lead / Strategist (kept off Workers!).
        if allow_domain_modeling {
            defs.push(upsert_operator_action_tool_def());
        }
        if allow_deep_modeling {
            defs.push(close_operator_action_tool_def());
        }

        if role == ActorRole::Lead {
            defs.push(ToolDefinition {
                name: "read_blackboard".into(),
                description: "Read the global cognitive blackboard (ProductModels, Invariants, Hypotheses, Primitives, Gaps, Intents, DeadEnds).".into(),
                parameters: json!({ "type": "object", "properties": {} }),
            });
        }
        if matches!(role, ActorRole::Lead | ActorRole::Operator) {
            defs.push(ToolDefinition {
                name: "manage_scope_ban".into(),
                description: "Confirm or release a transient `PendingChatHold` created from Operator negative-scope chat (`confirm_ban` promotes the hold to a permanent `DenyRule`, while `release_hold` lifts a false-positive hold and reopens `HoldDeferred` intents). Broad root prefixes (e.g. `/api`, `/v1`) require Operator confirmation in the UI.".into(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["confirm_ban", "release_hold"],
                            "description": "Whether to confirm the transient hold into a permanent endpoint ban (`confirm_ban`) or release a false-positive hold (`release_hold`)."
                        },
                        "hold_id_or_path": {
                            "type": "string",
                            "description": "The `PendingChatHold` id, label, or normalized `path_pattern` (e.g. `/sso/sendsms` or `app.example.com/admin`)."
                        },
                        "host": {
                            "type": "string",
                            "description": "Optional host qualifier when disambiguating host-scoped holds."
                        },
                        "reason": {
                            "type": "string",
                            "description": "Audit rationale explaining why the hold is being confirmed or released."
                        }
                    },
                    "required": ["action", "hold_id_or_path", "reason"]
                }),
            });
        }
        if allow_deep_modeling {
            let strategist_zero_slots = role == ActorRole::Strategist
                && crate::graph::triggers::compute_planner_capacity_snapshot(state)
                    .remaining_new_intent_slots
                    == 0;
            if strategist_zero_slots {
                defs.push(ToolDefinition {
                    name: "govern_existing_intent".into(),
                    description: "Reprioritize, park, hold-defer, merge, or prune an EXISTING Intent on the Attack Graph while Worker queue slots are full (`remaining_new_intent_slots == 0`; cannot create brand-new intents).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "ID of an existing Intent on the blackboard" },
                            "priority": { "type": "integer" },
                            "status": {
                                "type": "string",
                                "enum": ["open", "parked", "hold_deferred", "pruned", "merged"]
                            },
                            "merged_into": {
                                "type": "string",
                                "description": "Required when `status == \"merged\"`: existing non-self, non-Pruned target Intent ID"
                            },
                            "prune_reason": {
                                "type": "string",
                                "description": "Required when `status == \"pruned\"`: concrete reason for pruning"
                            },
                            "hold_reason": { "type": "string" },
                            "depends_on_intent_ids": { "type": "array", "items": { "type": "string" } },
                            "escalation_tier": { "type": "integer", "minimum": 0, "maximum": 2 },
                            "resolves_anomaly_lead_ids": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional AnomalyLead IDs explicitly bound to this existing intent"
                            }
                        },
                        "required": ["id"]
                    }),
                });
            } else {
                defs.push(ToolDefinition {
                    name: "upsert_intent".into(),
                    description: "Create, reprioritize, park, merge, prune, or chain an Intent on the Attack Graph (`title`/`description` optional on updates; Lead Open intents auto-boost to `priority >= 400`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "title": { "type": "string" },
                            "description": { "type": "string" },
                            "kind": { "type": "string", "enum": ["explore", "module_map", "deep_strike", "deep_dive", "chain", "probe_synthesis", "verify"] },
                            "surface_profile": { "type": "string", "enum": ["http_core", "browser_dom", "script_crypto"] },
                            "target": if has_repo_target {
                                json!({
                                    "type": "string",
                                    "description": "Anchor target: for repositories use `repo:<repo_id>` or a single `repo:<repo_id>/<rel_path>` (put extra file lists or notes in `description`, not in `target`)."
                                })
                            } else {
                                json!({ "type": "string" })
                            },
                            "goal_id": { "type": "string", "description": "Optional Goal ID that this Intent advances (e.g. 'goal-1')" },
                            "priority": { "type": "integer" },
                            "status": { "type": "string", "enum": ["open", "claimed", "parked", "hold_deferred", "exhausted", "completed", "pruned", "merged"] },
                            "depends_on_intent_ids": { "type": "array", "items": { "type": "string" } },
                            "required_capabilities": if has_repo_target {
                                json!({
                                    "type": "array",
                                    "items": { "type": "string" },
                                    "description": "ONLY unlocked target-side security primitives (e.g. `auth_session`, `admin_privilege`, `ssrf_pivot`) that must exist on the ledger BEFORE a worker may claim this intent. Leave empty `[]` for built-in source-audit tools/proof modes such as `repo_read`, `fs_read`, or `static_code_proof` (they are always available)."
                                })
                            } else {
                                json!({ "type": "array", "items": { "type": "string" } })
                            },
                            "source_primitive_ids": { "type": "array", "items": { "type": "string" } },
                            "fills_gap_ids": { "type": "array", "items": { "type": "string" } },
                            "resolves_anomaly_lead_ids": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional AnomalyLead IDs explicitly addressed by this intent"
                            },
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
                            "delta_reason": { "type": "string", "description": "Optional rationale or mechanism key for `delta`" },
                            "mutates_shared_session": {
                                "type": "boolean",
                                "description": "Set true when this intent invokes a custom RPC or action that invalidates shared auth sessions, rotates passwords/tokens, or kicks active logins on the origin."
                            }
                        },
                        "required": ["id"]
                    }),
                });
            }
            defs.extend([
                ToolDefinition {
                    name: "dismiss_anomaly_lead".into(),
                    description: "Explicitly resolve and dismiss a benign, out-of-scope, or duplicate `AnomalyLead` on the blackboard with an audit `reason` (and optional `evidence_hashes`).".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "lead_id": { "type": "string", "description": "ID of the AnomalyLead to dismiss" },
                            "reason": { "type": "string", "description": "Concrete falsification or benign-behavior rationale" },
                            "evidence_hashes": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Optional BLAKE3 artifact hashes supporting dismissal"
                            }
                        },
                        "required": ["lead_id", "reason"]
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
                            "bridged_by_primitive_ids": { "type": "array", "items": { "type": "string" } },
                            "prerequisites": {
                                "type": "object",
                                "description": "Optional inline conjunctive `PrerequisiteSet` (`{ all_of: [{ family, target_scope?, required_attributes?, require_verified? }] }`) bound to this Gap."
                            }
                        },
                        "required": ["id", "target", "description", "required_capability"]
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
                bind_prerequisite_set_tool_def(),
                upsert_cross_origin_trust_edge_tool_def(),
            ]);
        }

        if allow_domain_modeling {
            defs.extend([
                upsert_workflow_state_graph_tool_def(),
                bind_capability_contract_tool_def(),
                ToolDefinition {
                    name: "upsert_product_model".into(),
                    description: "Record or update an empirical business-logic ProductModel (entities, URL construction/operations, state transitions, authority sources, trust boundaries; `observed` entries require target-sourced non-AuthWall `artifact_hashes`).".into(),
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
                    description: "Record a critical business-logic Invariant (e.g. tenant isolation, quota/price state order) tied to a ProductModel.".into(),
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
                            "conditions": { "type": "array", "items": { "type": "string" } },
                            "artifact_hashes": { "type": "array", "items": { "type": "string" } }
                        },
                        "required": ["id", "target", "product_model_id", "statement"]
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
                    "enum": CANONICAL_RISK_AREAS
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
            let mut verification_props = serde_json::Map::new();
            if let Value::Object(m) = json!({
                "kind": { "type": "string", "enum": ["http_replay", "http_sequence", "http_race", "async_oob", "async_state_poll", "command_poc", "static_code_proof", "crash_trace", "browser_check"] },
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
                "sentinel_object_id": { "type": "string", "description": "Optional shape-matched non-existent sentinel ID (auto-synthesized if omitted)" }
            }) {
                verification_props.extend(m);
            }
            if let Value::Object(m) = json!({
                "steps": {
                    "type": "array",
                    "description": "For `http_sequence`: 2..=4 HTTP step objects `{ method, url, auth_profile?, headers?, body?, expect_status?, expect_body_contains?, expect_body_not_contains?, expect_header_contains?, extract_json_pointers?, expect_json_pointer_equals?, expect_json_pointer_ne_var? }` (supports run-scoped `{{random_slug}}` and `{{random_uuid}}`). For `browser_check`: 1..=32 action strings."
                },
                "setup_steps": { "type": "array", "description": "Optional 0..=4 setup HTTP steps before `http_race`" },
                "race_requests": { "type": "array", "description": "2..=32 concurrent HTTP step objects for `http_race`" },
                "verify_steps": { "type": "array", "description": "1..=4 persistent-state readback HTTP steps after `http_race`" },
                "race_mode": { "type": "string", "enum": ["concurrent_burst", "h2_single_packet", "h1_last_byte"] },
                "repeat": { "type": "integer", "minimum": 1, "maximum": 10 },
                "settle_ms": { "type": "integer", "minimum": 0, "maximum": 30000 },
                "min_winning_responses": { "type": "integer", "minimum": 2, "maximum": 32 },
                "token": { "type": "string", "description": "Registered `oob-<24hex>` canary token for `async_oob`" },
                "trigger_spec": { "type": "object", "description": "Trigger verification spec (`http_replay`, `http_sequence`, `command_poc`, etc.) for `async_oob`" },
                "min_hits": { "type": "integer", "minimum": 1, "maximum": 16 },
                "sync_wait_secs": { "type": "integer", "minimum": 0, "maximum": 300 },
                "trigger_steps": { "type": "array", "description": "For `async_state_poll`: 1..=3 trigger HTTP steps fired strictly once before non-blocking backoff polling" },
                "witness_steps": { "type": "array", "description": "For `async_state_poll`: 1..=2 read-only GET/HEAD HTTP steps polled across `poll_intervals_secs`" },
                "poll_intervals_secs": { "type": "array", "items": { "type": "integer" }, "description": "Optional 1..=8 backoff intervals in seconds for `async_state_poll` (default [15, 45, 120, 300], total <= 3600s)" },
                "negative_control_step": { "type": "object", "description": "Optional read-only negative control HTTP step for `async_state_poll`" },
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
            }) {
                verification_props.extend(m);
            }
            if has_repo_target {
                append_static_code_proof_verification_props(&mut verification_props);
            }
            let verification_schema = json!({
                "type": "object",
                "description": "Deterministic verification spec (`http_replay`, `http_sequence`, `http_race`, `async_oob`, `async_state_poll`, `command_poc`, `static_code_proof`, `crash_trace`, or `browser_check`). Use `http_sequence` (2..=4 steps `Before -> Attack -> After` with `extract_json_pointers` & `{{var}}`) for stateful/write/delete bugs; `http_race` for client-coordinated concurrency cohorts; `async_oob` for persistent causal OOB callback verification; `async_state_poll` for delayed in-app second-order state transitions without outbound callbacks; `http_replay` binds to `target`'s origin with a concrete `expect_body_contains` or `expect_header_contains` (or `204` + `negative_control_url`).",
                "properties": Value::Object(verification_props),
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
                        "claim_kind": {
                            "type": "string",
                            "enum": ["read", "mutate", "config"],
                            "description": "Explicit claim semantics: `read` (unauthorized data disclosure/read/enumeration), `mutate` (unauthorized state write/update/delete/privilege change — requires mutation witness for access-control/business-logic claims), or `config` (origin/protocol/crypto configuration flaw)."
                        },
                        "claim": {
                            "type": "string",
                            "description": "Optional concise falsifiable security claim directly tested by `verification`"
                        },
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
                            "description": if has_repo_target {
                                "Canonical root-cause anchor `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>` when `granularity != endpoint_logic`, or `repo://<repo_id>[/rel_path]#<slug>` for repository source-code findings sharing a single fix point."
                            } else {
                                "Canonical root-cause anchor `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>` when `granularity != endpoint_logic`."
                            }
                        },
                        "distinct_root_cause_rationale": {
                            "type": "string",
                            "description": "Optional rationale when reporting a genuinely independent second root cause of the same class on an Origin that already has an OriginConfig finding (i.e. fixing the existing primary does NOT fix this bug)."
                        },
                        "sensitivity_rationale": {
                            "type": "string",
                            "description": "Required ONLY when reporting an exposure on a static asset URL (.js/.css/.map/media): explain what concrete non-public credential, private backend logic, internal endpoint map, or privileged debug control is exposed in the cited artifact body."
                        },
                        "append_to_finding_id": {
                            "type": "string",
                            "description": "Explicit primary finding ID to append this vector onto as a child FindingInstance (or pending appends_to candidate if Signed) when sharing the exact same single-fix root cause."
                        },
                        "is_security_defect": {
                            "type": "boolean",
                            "description": "Default true. Must be true for real security vulnerabilities; never file enforced controls / negative test results via propose_finding."
                        },
                        "primitive_ids": { "type": "array", "items": { "type": "string" } },
                        "artifact_hashes": if has_repo_target {
                            json!({ "type": "array", "items": { "type": "string" }, "description": "Supporting artifact hashes (may be empty `[]` for `static_code_proof`; Tier-1 automatically stores extracted source slices as `application/vnd.holmes.code-slice+json`)." })
                        } else {
                            json!({ "type": "array", "items": { "type": "string" } })
                        },
                        "from_wire_plan_execution_id": {
                            "type": "string",
                            "description": "Optional `wire_plan_execution_id` (`wpe-...`) from `http_workflow`: automatically harvests all `on_wire` step/cohort/readback `artifact_hashes` and compiles a 1:1 frozen `VerificationSpec` (freezing entity/graph IDs while preserving refreshable CSRF/nonce extractors)."
                        },
                        "from_differential_experiment_id": {
                            "type": "string",
                            "description": "Optional `differential_experiment_id` (`dexp-...`) from `run_differential_experiment`: automatically grounds `artifact_hashes` and compiles a frozen `VerificationSpec` from its underlying wire plan execution."
                        },
                        "verification": verification_schema
                    },
                    "required": if has_repo_target {
                        json!(["id", "title", "class", "claim_kind", "severity_candidate", "target", "summary", "impact"])
                    } else {
                        json!(["id", "title", "class", "claim_kind", "severity_candidate", "target", "summary", "impact", "artifact_hashes"])
                    }
                }),
            });
        }

        if allow_domain_modeling {
            defs.push(upsert_operator_action_tool_def());
        }
        if allow_deep_modeling {
            defs.push(close_operator_action_tool_def());
        }

        if role == ActorRole::Lead {
            defs.extend([
                list_findings_detail_tool_def(),
                curate_findings_tool_def(has_repo_target),
                ToolDefinition {
                    name: "dispatch_curator".into(),
                    description: "Dispatch an asynchronous `Curator` pass (`ActorRole::Curator`) for finding deduplication, `verification` repair, and SRC report polishing (required for `Lead` while the Case is `Active`; direct `curate_findings` is blocked while `Active` and only allowed when `Paused`).".into(),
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

        let mcp_tools = self.effective_mcp_tools();
        let has_mcp_chrome_hook = mcp_tools.iter().any(|info| info.server == "chrome-hook");

        // Expose the 13 first-class native Rust CDP `browser_*` tools to `Lead` and `Worker` (`#93`)
        // only when an external `chrome-hook` MCP server is not already mounted.
        if matches!(role, ActorRole::Lead | ActorRole::Worker)
            && !has_mcp_chrome_hook
            && !is_pure_whitebox
        {
            defs.extend(native_browser_tool_definitions());
        }

        // `WS4.1` & `WS4.2`: On-demand whitebox `code_graph_query` and binary `manage_fuzz_campaign`
        // sidecar operators — mounted STRICTLY when `RepoPath` / `BinaryFile` targets exist in Scope,
        // preserving 0-byte schema overhead and exact KV-cache prefix invariance on blackbox Web Cases!
        if matches!(
            role,
            ActorRole::Lead | ActorRole::Worker | ActorRole::Strategist
        ) {
            let has_repo_target = state
                .targets
                .values()
                .any(|t| matches!(t, holmes_kernel::TargetSpec::RepoPath { .. }));
            let has_binary_target = state
                .targets
                .values()
                .any(|t| matches!(t, holmes_kernel::TargetSpec::BinaryFile { .. }));
            if has_repo_target {
                defs.push(code_graph_query_tool_def());
            }
            if has_binary_target
                && allow_exec
                && matches!(role, ActorRole::Lead | ActorRole::Worker)
            {
                defs.push(manage_fuzz_campaign_tool_def());
            }
        }

        // Attach deterministically sorted/frozen external MCP tools and optional mission-scoped
        // extension tools for execution-capable actors.
        if allow_exec {
            for info in mcp_tools {
                if info.server == "chrome-hook"
                    && (is_pure_whitebox
                        || !CURATED_CHROME_HOOK_TOOLS.contains(&info.name.as_str()))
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

        // `#94` Item 1 + `S2.1`: In tainted contexts, truncate ONLY `Zone C` exec-gated tools at the
        // tail without mutating `fs_write`'s schema in `Zone A` (execution-layer `ToolExecutor::execute`
        // hard-blocks `fs_write(run_now_args)` before writing to disk), keeping `Zone A + Zone B`
        // 100% byte-identical across tainted and untainted Intents!
        if state.web_intel_exec_gate_active_for(
            ctx.actor,
            &ctx.actor_id,
            ctx.active_intent_id.as_deref(),
        ) {
            defs.retain(|d| !is_exec_gated_tool_name(d.name.as_str()));
        }

        let extra_order: std::collections::HashMap<String, usize> = self
            .extra_tools
            .iter()
            .enumerate()
            .map(|(idx, e)| (e.definition().name, idx))
            .collect();

        if role == ActorRole::Worker
            && let Some(profile) = ctx.surface_profile
        {
            defs.retain(|d| {
                let n = d.name.as_str();
                if extra_order.contains_key(n) {
                    return true;
                }
                let is_http_core = is_zone_a_http_core_tool(n, web_intel_on);
                match profile {
                    SurfaceProfile::HttpCore => is_http_core,
                    SurfaceProfile::BrowserDom => {
                        is_http_core
                            || matches!(
                                n,
                                "http_workflow"
                                    | "crystallize_wire_plan"
                                    | "run_differential_experiment"
                                    | "upsert_workflow_state_graph"
                                    | "bind_capability_contract"
                                    | "browser_render"
                                    | "upsert_operator_action"
                            )
                            || is_native_browser_tool(n)
                            || n.starts_with("mcp__chrome-hook__")
                    }
                    SurfaceProfile::ScriptCrypto => {
                        is_http_core
                            || matches!(
                                n,
                                "http_workflow"
                                    | "crystallize_wire_plan"
                                    | "run_differential_experiment"
                                    | "upsert_workflow_state_graph"
                                    | "bind_capability_contract"
                                    | "shell_exec"
                                    | "fs_list"
                                    | "fs_search"
                                    | "crystallize_tool"
                                    | "run_crystallized_tool"
                                    | "run_global_operator"
                                    | "code_graph_query"
                                    | "manage_fuzz_campaign"
                                    | "upsert_operator_action"
                            )
                    }
                    SurfaceProfile::WhiteboxCode => !is_whitebox_excluded_network_tool(n),
                }
            });
        }

        if is_pure_whitebox
            && matches!(
                role,
                ActorRole::Lead | ActorRole::Worker | ActorRole::Strategist
            )
        {
            defs.retain(|d| {
                let n = d.name.as_str();
                extra_order.contains_key(n) || !is_whitebox_excluded_network_tool(n)
            });
        }

        // `S2.1`: Deterministically order tools into `Zone A (HttpCore) -> Zone B (Non-Gated) ->
        // Zone C (ExecGatedSuffix + sorted MCP) -> extra_tools`, guaranteeing `[System + Zone A]`
        // and `[System + Zone A + Zone B]` exact KV Cache prefix sharing across all Worker & Lead runs!
        if matches!(role, ActorRole::Worker | ActorRole::Lead) {
            defs.sort_by(|a, b| {
                let ka = tool_three_zone_sort_key(
                    a.name.as_str(),
                    web_intel_on,
                    extra_order.get(a.name.as_str()).copied(),
                );
                let kb = tool_three_zone_sort_key(
                    b.name.as_str(),
                    web_intel_on,
                    extra_order.get(b.name.as_str()).copied(),
                );
                ka.cmp(&kb)
            });
            defs.dedup_by(|a, b| a.name == b.name);
        }

        defs
    }
}

fn is_zone_a_http_core_tool(name: &str, web_intel_on: bool) -> bool {
    zone_a_tool_slot(name, web_intel_on).is_some()
}

fn zone_a_tool_slot(name: &str, web_intel_on: bool) -> Option<usize> {
    match name {
        "web_surface_probe" => Some(0),
        "http_request" => Some(1),
        "http_batch" => Some(2),
        "auth_diff_probe" => Some(3),
        "search_traffic" => Some(4),
        "read_endpoint_coverage" => Some(5),
        "calibrate_origin_baseline" => Some(6),
        "fs_read" => Some(7),
        "fs_write" => Some(8),
        "propose_finding" => Some(9),
        "record_primitive" => Some(10),
        "save_auth_profile" => Some(11),
        "record_anomaly_lead" => Some(12),
        "complete_intent" => Some(13),
        "upsert_product_model" => Some(14),
        "upsert_invariant" => Some(15),
        "web_search" if web_intel_on => Some(16),
        "web_fetch" if web_intel_on => Some(17),
        "fs_list" => Some(18),
        "fs_search" => Some(19),
        _ => None,
    }
}

fn tool_three_zone_sort_key(
    name: &str,
    web_intel_on: bool,
    extra_idx: Option<usize>,
) -> (u8, usize, &str) {
    // Mission-scoped `extra_tools` always stay pinned strictly after `Zone C`.
    if let Some(idx) = extra_idx {
        return (3, idx, name);
    }
    // `Zone A`: Fixed 14 `HttpCore` tools (+ `web_search` / `web_fetch` when `web_intel_on`).
    if let Some(slot) = zone_a_tool_slot(name, web_intel_on) {
        return (0, slot, name);
    }
    // `Zone C`: `ExecGatedSuffix` (7 exec-gated built-ins in fixed order + sorted external `mcp__*`).
    if is_exec_gated_tool_name(name) {
        let slot = match name {
            "shell_exec" => 0,
            "crystallize_tool" => 1,
            "run_crystallized_tool" => 2,
            "run_global_operator" => 3,
            "nominate_global_operator" => 4,
            "browser_open_real" => 5,
            "browser_attach" => 6,
            "manage_fuzz_campaign" => 7,
            _ => 100, // External non-`browser_close` `mcp__*` sorted deterministically by `name`
        };
        return (2, slot, name);
    }
    // `Zone B`: Non-gated extended tools in deterministic fixed order (`browser_close` MCP at end of Zone B).
    let zone_b_slot = match name {
        "http_workflow" => 0,
        "crystallize_wire_plan" => 1,
        "browser_render" => 2,
        "browser_launch" => 3,
        "browser_navigate" => 4,
        "browser_snapshot_actions" => 5,
        "browser_action" => 6,
        "browser_eval" => 7,
        "browser_cookies_set" => 8,
        "browser_network_dump" => 9,
        "browser_replay" => 10,
        "browser_screenshot" => 11,
        "browser_sessions" => 12,
        "browser_close" => 13,
        "oob_probe" => 14,
        "dns_lookup" => 15,
        "discover_asset" => 16,
        "invalidate_primitive" => 17,
        "record_dead_end" => 18,
        "record_cognition_note" => 19,
        "upsert_hypothesis" => 20,
        "search_mind_palace" => 21,
        "query_estate_graph" => 22,
        "record_risk_coverage" => 23,
        "read_blackboard" => 24,
        "manage_scope_ban" => 25,
        "upsert_intent" => 26,
        "upsert_goal" => 27,
        "upsert_gap" => 28,
        "run_differential_experiment" => 29,
        "defer_direction" => 31,
        "set_focus_targets" => 32,
        "list_findings_detail" => 33,
        "curate_findings" => 34,
        "dispatch_curator" => 35,
        "upsert_workflow_state_graph" => 36,
        "bind_capability_contract" => 37,
        "bind_prerequisite_set" => 38,
        "upsert_cross_origin_trust_edge" => 39,
        "code_graph_query" => 40,
        "upsert_operator_action" => 41,
        "close_operator_action" => 42,
        _ if name.starts_with("mcp__") => 90,
        _ => 80,
    };
    (1, zone_b_slot, name)
}

pub(super) fn upsert_operator_action_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "upsert_operator_action".into(),
        description: "Register or update a verifiable human-in-the-loop prerequisite card in the Operator Action Inbox (待人工协助清单) when testing hits a real human-only blocker (second-role credentials/MFA, test objects/fixtures, explicit billable/write grant, scope/greybox expansion, manual CAPTCHA/MFA challenge, or missing architecture context/files). Deduplicates canonically by `(kind, target)` and automatically verifies & unparks blocked intents once the Operator submits.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "dedup_key": { "type": "string", "description": "Optional short hint; canonicalized deterministically by the kernel from `kind`" },
                "priority": { "type": "string", "enum": ["critical", "high", "medium"] },
                "title": { "type": "string", "description": "Concise actionable card title (<= 200 bytes)" },
                "why_blocked": { "type": "string", "description": "Concrete observed blocker reason" },
                "expected_unlock_value": { "type": "string", "description": "What high-value vulnerability class or test path this unlocks" },
                "instructions": {
                    "type": "array",
                    "items": { "type": "string" },
                    "minItems": 1,
                    "maxItems": 8,
                    "description": "1..=8 concrete step-by-step instructions for the Operator"
                },
                "kind": {
                    "type": "object",
                    "description": "Tagged enum by `kind`. Required fields per variant: `credential_delivery` => {kind, role_name, target_origin, login_url?, required_privilege?, header_hint?, browser_slot_hint?}; `data_or_env_prep` => {kind, target_origin, expected_object_kind, fixture_keys?, owner_role?}; `explicit_grant` => {kind, grant_key, capability_name, target_scope_hint, cost_or_risk_note, cleanup_plan?, max_uses?}; `scope_expansion` => {kind, proposed_targets, justification, allow_greybox_online_upgrade?}; `manual_challenge` => {kind, target_origin, challenge_url?, browser_slot_hint?}; `context_or_file_delivery` => {kind, target, question_or_file_spec, target_workspace_path?}.",
                    "properties": {
                        "kind": {
                            "type": "string",
                            "enum": [
                                "credential_delivery",
                                "data_or_env_prep",
                                "explicit_grant",
                                "scope_expansion",
                                "manual_challenge",
                                "context_or_file_delivery"
                            ]
                        },
                        "role_name": { "type": "string", "description": "Required for `credential_delivery` (e.g. 'user_a', 'user_b', 'admin')" },
                        "target_origin": { "type": "string", "description": "Required for `credential_delivery`, `data_or_env_prep`, and `manual_challenge` (e.g. 'https://app.example.test')" },
                        "login_url": { "type": "string" },
                        "required_privilege": { "type": "string" },
                        "header_hint": { "type": "string" },
                        "browser_slot_hint": { "type": "string" },
                        "expected_object_kind": { "type": "string", "description": "Required for `data_or_env_prep`" },
                        "fixture_keys": { "type": "array", "items": { "type": "string" } },
                        "owner_role": { "type": "string" },
                        "grant_key": { "type": "string", "description": "Required for `explicit_grant`" },
                        "capability_name": { "type": "string", "description": "Required for `explicit_grant`" },
                        "target_scope_hint": { "type": "string", "description": "Required for `explicit_grant`" },
                        "cost_or_risk_note": { "type": "string", "description": "Required for `explicit_grant`" },
                        "cleanup_plan": { "type": "string" },
                        "max_uses": { "type": "integer", "minimum": 1 },
                        "proposed_targets": { "type": "array", "items": { "type": "object" }, "description": "Required for `scope_expansion` (1..=16 TargetSpec objects)" },
                        "justification": { "type": "string", "description": "Required for `scope_expansion`" },
                        "allow_greybox_online_upgrade": { "type": "boolean" },
                        "challenge_url": { "type": "string" },
                        "target": { "type": "string", "description": "Required for `context_or_file_delivery`" },
                        "question_or_file_spec": { "type": "string", "description": "Required for `context_or_file_delivery`" },
                        "target_workspace_path": { "type": "string" }
                    },
                    "required": ["kind"]
                },
                "verify_spec": {
                    "type": "object",
                    "description": "Optional tagged verification spec by `mode` (smart default synthesized from `kind` when omitted). Required fields per mode: `vault_role_active` => {mode, role_name, target_origin, check_url?, expected_status_in?, must_not_contain?}; `http_probe` => {mode, method, url, auth_profile?, expected_status_in?, must_contain?, must_not_contain?}; `browser_slot_sync_and_check` => {mode, slot_name, role_name, target_origin, check_url?}; `scope_contains_targets` | `grant_immediate` | `context_accepted_immediate` => {mode}; `agent_verify` => {mode, instructions, max_turns?}.",
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": [
                                "http_probe",
                                "vault_role_active",
                                "browser_slot_sync_and_check",
                                "scope_contains_targets",
                                "grant_immediate",
                                "context_accepted_immediate",
                                "agent_verify"
                            ]
                        },
                        "method": { "type": "string" },
                        "url": { "type": "string" },
                        "auth_profile": { "type": "string" },
                        "expected_status_in": { "type": "array", "items": { "type": "integer" } },
                        "must_contain": { "type": "string" },
                        "must_not_contain": { "type": "string" },
                        "role_name": { "type": "string" },
                        "target_origin": { "type": "string" },
                        "check_url": { "type": "string" },
                        "slot_name": { "type": "string" },
                        "instructions": { "type": "string" },
                        "max_turns": { "type": "integer", "minimum": 1, "maximum": 4 }
                    }
                },
                "blocked_intent_ids": { "type": "array", "items": { "type": "string" } },
                "blocked_goal_ids": { "type": "array", "items": { "type": "string" } },
                "blocked_gap_ids": { "type": "array", "items": { "type": "string" } },
                "evidence_artifact_hashes": { "type": "array", "items": { "type": "string" }, "description": "64-hex artifact hashes proving the observed blocker (required for Workers on credential_delivery / manual_challenge / scope_expansion)" }
            },
            "required": ["kind", "title", "why_blocked", "expected_unlock_value", "instructions"]
        }),
    }
}

pub(super) fn close_operator_action_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "close_operator_action".into(),
        description: "Close an obsolete or superseded Operator Action Inbox card (`status=\"obsolete\"`; only the human Operator may mark a card `declined`).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "action_id": { "type": "string" },
                "status": { "type": "string", "enum": ["obsolete", "declined"] },
                "reason": { "type": "string" }
            },
            "required": ["action_id", "reason"]
        }),
    }
}

pub(super) fn code_graph_query_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "code_graph_query".into(),
        description: "Query the on-demand cached whitebox structural code graph (`<case_dir>/index/code_graph_<repo>.json`, `<= 4 KiB` bounded untrusted-isolated slices) for `TargetSpec::RepoPath` targets (`WS4.1`): `call_chain_slice`, `source_to_sink_paths` (including external SARIF/CPG dataflows), or `sibling_guard_anomaly` (locating sibling route handlers missing peer auth/orgId guards).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["call_chain_slice", "source_to_sink_paths", "sibling_guard_anomaly"]
                },
                "repo_target_id": { "type": "string", "description": "Optional RepoPath target ID when multiple repos exist" },
                "symbol": { "type": "string", "description": "Function/handler symbol name for `call_chain_slice`" },
                "direction": { "type": "string", "enum": ["callees", "callers", "both"] },
                "max_depth": { "type": "integer", "minimum": 1, "maximum": 4 },
                "entry_pattern": { "type": "string", "description": "Optional route/symbol substring filter for `source_to_sink_paths`" },
                "sink_class": {
                    "type": "string",
                    "enum": ["sql", "command", "deserialization", "path_traversal", "ssrf", "jwt_verify", "raw_eval", "file_upload", "xss_dom"]
                },
                "router_or_module": { "type": "string", "description": "Optional file/route prefix filter for `sibling_guard_anomaly`" }
            },
            "required": ["action"]
        }),
    }
}

pub(super) fn manage_fuzz_campaign_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "manage_fuzz_campaign".into(),
        description: "Manage an asynchronous non-blocking coverage-guided binary fuzzing campaign (`WS4.2`) against an authorized `TargetSpec::BinaryFile`: launch background iterations with LLM-authored semantic `seeds` and `dictionary` tokens without blocking turns, inject new seeds on coverage plateaus, and automatically distill deduplicated crashes into `VerificationSpec::CrashTrace` findings.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["start", "status", "inject_seeds", "stop"]
                },
                "campaign_id": { "type": "string" },
                "binary_target_id": { "type": "string" },
                "engine": {
                    "type": "string",
                    "enum": ["standalone_file", "standalone_stdin", "libfuzzer"]
                },
                "extra_args": { "type": "array", "items": { "type": "string" } },
                "seeds": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "UTF-8 or `base64:<...>` seed payloads (`1..=32` per call)"
                },
                "dictionary": {
                    "type": "array",
                    "items": { "type": "string" }
                },
                "max_duration_secs": { "type": "integer", "minimum": 1, "maximum": 600 },
                "max_iterations": { "type": "integer", "minimum": 1, "maximum": 50000 }
            },
            "required": ["action"]
        }),
    }
}

pub(super) fn http_workflow_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "http_workflow".into(),
        description: "Execute a declarative Turing-incomplete multi-step `WirePlanSpec` (1..=12 steps with `{{step_id.var}}` & `{{graph:param_key@role}}` interpolation, native HTML CSRF / Header / Cookie / JSON Pointer extractors, forward-only `StepGuard`s, per-step role switching, and optional `terminal_concurrency_cohort`) inside a single runtime turn (`v4.5`), returning a compact folded summary and `wire_plan_execution_id` directly usable in `propose_finding(from_wire_plan_execution_id=...)`.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "plan_id": {
                    "type": "string",
                    "description": "Either the ID of an existing crystallized plan in `CaseState.crystallized_wire_plans`, or the `plan_id` when passing `steps` inline."
                },
                "spec": {
                    "type": "object",
                    "description": "Full `WirePlanSpec` object (`{ plan_id, steps: [{ step_id, request: { method, url, headers?, body? }, auth_profile?, via_browser_slot?, when?, extractors?, assertions? }], terminal_concurrency_cohort?, session_slot?, idempotency_key? }`)."
                },
                "resume_from_execution_id": {
                    "type": "string",
                    "description": "Optional `wire_plan_execution_id` (`wpe-...`) in `PartiallyExecuted` state to resume without re-running non-idempotent prefix mutations."
                }
            }
        }),
    }
}

pub(super) fn crystallize_wire_plan_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "crystallize_wire_plan".into(),
        description: "Crystallize chronological `on_wire` HTTP `ExecutionRecord`s from the current Attempt (or explicit `execution_ids`) into a reusable declarative `WirePlanSpec` (`v4.5`), automatically parameterizing cross-step CSRF tokens, headers, and JSON entity IDs as `{{s0.var}}` extractors.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "plan_id": {
                    "type": "string",
                    "description": "Optional slug identifier for the crystallized `WirePlanSpec` (e.g. 'plan-checkout-flow')."
                },
                "execution_ids": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional ordered list of `exec-...` IDs to crystallize; defaults to all chronological `on_wire` HTTP executions in the active Attempt."
                }
            }
        }),
    }
}

pub(super) fn run_differential_experiment_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "run_differential_experiment".into(),
        description: "Run a Symmetry-by-Construction `DifferentialExperiment` (`v4.5`): clones `baseline_arm` (inheriting 100% of non-auth business headers and JSON body skeleton), mutates ONLY the single declared `perturbation` axis (`cross_role`, `cross_object`, `state_order`, `boundary_mutation`, or `concurrent_race`), optionally checks persistent state via `readback_arm`, and automatically records dual `EvidenceLink`s onto `hypothesis_id` and `competing_hypothesis_ids`.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "experiment": {
                    "type": "object",
                    "description": "`DifferentialExperiment` object (`{ id, hypothesis_id, competing_hypothesis_ids?, setup_steps?, baseline_arm, perturbation, readback_arm? }`)."
                }
            },
            "required": ["experiment"]
        }),
    }
}

pub(super) fn http_batch_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "http_batch".into(),
        description: format!(
            "Send up to {MAX_AGENT_HTTP_BATCH_ITEMS} gated HTTP requests concurrently (`<= 16 KiB` total JSON, `<= 4096` bytes per item body) via `RuntimeBroker` for route sweeps, parameter permutations, and role matrices; deduplicates identical requests, stops early on WAF/rate-limit signals, and folds every exchange into the endpoint ledger."
        ),
        parameters: json!({
            "type": "object",
            "properties": {
                "requests": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_AGENT_HTTP_BATCH_ITEMS,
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
                "force": { "type": "boolean", "description": "Bypass byte-exact 401/403/404/405 repeat cache for all items in this batch (default false)" },
                "race_mode": {
                    "type": "string",
                    "enum": ["none", "concurrent_burst", "h2_single_packet", "h1_last_byte"],
                    "description": "Optional client-coordinated concurrency cohort mode (default 'none'; requires `allow_http_race` policy when != 'none')"
                },
                "repeat": {
                    "type": "integer",
                    "minimum": 2,
                    "maximum": 20,
                    "description": "Template repeat count (2..=20) when running a single-request concurrency cohort (`race_mode != 'none'`)"
                },
                "settle_ms": {
                    "type": "integer",
                    "minimum": 10,
                    "maximum": 250,
                    "description": "Warmup gate settle pause in milliseconds (10..=250, default 50) when `race_mode != 'none'`"
                }
            },
            "required": ["requests"]
        }),
    }
}

pub(super) fn endpoint_coverage_tool_def() -> ToolDefinition {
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

pub(super) fn dns_lookup_tool_def() -> ToolDefinition {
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

pub(super) fn calibrate_origin_baseline_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "calibrate_origin_baseline".into(),
        description: "Register a uniform fault/error shell baseline (`OriginFaultSignature`) and/or per-origin RPC operation & response business-code extractors (`OriginProtocolExtractors`) on an in-scope Web Origin.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "origin": { "type": "string", "description": "Target Web Origin (e.g. 'https://api.example.com')" },
                "status": { "type": "integer", "minimum": 100, "maximum": 599, "description": "HTTP status code of the uniform fault response (optional when `operation_extractors` or `code_pointer` is supplied)" },
                "body_len": { "type": "integer", "minimum": 0, "description": "Exact byte length of the uniform response (0 matches any length)" },
                "body_contains": { "type": "string", "description": "Characteristic substring of the uniform error shell" },
                "operation_extractors": {
                    "type": "array",
                    "maxItems": 4,
                    "description": "Optional per-origin RPC/action operation extraction rules (`header`, `query_param`, or `json_pointer`)",
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": { "type": "string", "enum": ["header", "query_param", "json_pointer"] },
                            "name": { "type": "string", "description": "Header or query parameter name when `kind` is `header` or `query_param`" },
                            "pointer": { "type": "string", "description": "RFC 6901 JSON pointer when `kind` is `json_pointer` (e.g. '/action')" }
                        },
                        "required": ["kind"]
                    }
                },
                "code_pointer": { "type": "string", "description": "Optional RFC 6901 JSON pointer to the response business status/error code field (e.g. '/code')" },
                "evidence_hashes": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Same-origin on-wire HTTP artifact hashes physically anchoring `operation_extractors` / `code_pointer`"
                },
                "note": { "type": "string", "description": "Optional diagnostic note" }
            },
            "required": ["origin"]
        }),
    }
}

pub(super) fn record_anomaly_lead_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "record_anomaly_lead".into(),
        description: "Register a high-signal Stage-1 anomaly or hypothesis lead for targeted Stage-2 `DeepStrike` escalation (`<= 3` manual leads per `ModuleMap` intent; wire `setup_chain` and `active_role` attach automatically).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "surface_key": {
                    "type": "string",
                    "description": "5-D operation surface key or endpoint URL (e.g. 'POST https://host/api/orders/{id}/cancel [*]')"
                },
                "summary": {
                    "type": "string",
                    "description": "Concise anomaly signal, differential observation, or falsifiable attack hypothesis"
                },
                "kind": {
                    "type": "string",
                    "enum": [
                        "error_oracle_fast_verify",
                        "cross_role_business_leak",
                        "auth_5xx_vs_anon_4xx",
                        "state_transition_anomaly",
                        "capability_unlock",
                        "hypothesis_driven",
                        "cross_module_dataflow"
                    ]
                },
                "evidence_hashes": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional BLAKE3 on-wire artifact hashes demonstrating the anomaly"
                },
                "suggested_profile": {
                    "type": "string",
                    "enum": ["http_core", "browser_dom", "script_crypto"],
                    "description": "Suggested Stage-2 tool surface profile (`http_core` default)"
                },
                "root_cause_prefix": {
                    "type": "string",
                    "description": "Optional deduplication prefix (e.g. 'ns://https://host/api/orders#cancel-authz')"
                },
                "observed_status": { "type": "integer" },
                "risk_area": { "type": "string" }
            },
            "required": ["surface_key", "summary"]
        }),
    }
}

pub(super) fn search_traffic_tool_def() -> ToolDefinition {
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

pub(super) fn list_findings_detail_tool_def() -> ToolDefinition {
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

pub(super) fn append_static_code_proof_verification_props(
    props: &mut serde_json::Map<String, Value>,
) {
    if let Value::Object(m) = json!({
        "repo_target_id": { "type": "string", "description": "For `static_code_proof`: repository target ID without `repo:` prefix (e.g. `sample-app`)." },
        "commit": { "type": "string", "description": "Optional commit SHA / ref for `static_code_proof`." },
        "file_path": { "type": "string", "description": "For `static_code_proof`: repository-relative POSIX file path (no `..`, no `repo:` prefix)." },
        "start_line": { "type": "integer", "minimum": 1, "description": "For `static_code_proof`: 1-based inclusive start line." },
        "end_line": { "type": "integer", "minimum": 1, "description": "For `static_code_proof`: 1-based inclusive end line (`end_line - start_line < 120`)." },
        "dataflow_summary": { "type": "string", "description": "For `static_code_proof`: concise technical summary of the source-to-sink dataflow chain (or flaw mechanics)." },
        "harness_command": { "type": "string", "description": "Optional offline local command (`<= 1024` bytes, e.g. `php -r '...'` or `python3 scratch/poc.py`) that loads/exercises the repository code and exits 0." },
        "expect_harness_stdout_contains": { "type": "string", "description": "Optional expected stdout substring when `harness_command` runs (`<= 512` bytes; self-echoing commands without touching the repo are rejected)." },
        "trace_spans": {
            "type": "array",
            "maxItems": 8,
            "description": "Optional up to 8 supplementary cross-file spans (`Source -> Propagator -> GuardCheck -> Sink`) verified by Tier-1.",
            "items": {
                "type": "object",
                "properties": {
                    "role": { "type": "string", "enum": ["source", "propagator", "guard_check", "sink", "config"] },
                    "repo_target_id": { "type": "string", "description": "Optional repo target ID (defaults to parent `repo_target_id`)." },
                    "file_path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 },
                    "note": { "type": "string", "description": "Optional <= 200-byte objective locator note." }
                },
                "required": ["role", "file_path", "start_line", "end_line"]
            }
        },
        "preconditions": {
            "type": "array",
            "maxItems": 8,
            "items": { "type": "string" },
            "description": "Optional up to 8 explicit deployment/runtime/DB preconditions (`<= 160` bytes each, e.g. `authenticated_user`, `missing_unique_index_on_voucher_code`)."
        }
    }) {
        props.extend(m);
    }
}

fn is_whitebox_excluded_network_tool(name: &str) -> bool {
    matches!(
        name,
        "web_surface_probe"
            | "http_request"
            | "http_batch"
            | "http_workflow"
            | "crystallize_wire_plan"
            | "run_differential_experiment"
            | "upsert_workflow_state_graph"
            | "bind_capability_contract"
            | "browser_render"
            | "allocate_oob_canary"
            | "read_endpoint_coverage"
            | "search_traffic"
            | "calibrate_origin_baseline"
            | "save_auth_profile"
    ) || is_native_browser_tool(name)
        || name.starts_with("mcp__chrome-hook__")
}

pub(super) fn curate_findings_tool_def(has_repo_target: bool) -> ToolDefinition {
    let verification_schema = if has_repo_target {
        let mut props = serde_json::Map::new();
        if let Value::Object(m) = json!({
            "kind": { "type": "string", "enum": ["http_replay", "http_sequence", "http_race", "async_oob", "async_state_poll", "command_poc", "static_code_proof", "crash_trace", "browser_check"] },
            "command": { "type": "string" },
            "args": { "type": "array", "items": { "type": "string" } },
            "cwd": { "type": "string" },
            "expect_exit_code": { "type": "integer" },
            "expect_stdout_contains": { "type": "string" },
            "expect_stderr_contains": { "type": "string" },
            "timeout_secs": { "type": "integer" }
        }) {
            props.extend(m);
        }
        append_static_code_proof_verification_props(&mut props);
        json!({
            "type": "object",
            "description": "Repaired VerificationSpec (`static_code_proof`, `command_poc`, `crash_trace`, or web specs when network targets exist; in pure white-box Cases use `static_code_proof` with `repo_target_id`/`file_path`/`start_line`/`end_line`/`dataflow_summary`/`trace_spans` or offline `command_poc`).",
            "properties": Value::Object(props),
            "required": ["kind"]
        })
    } else {
        json!({
            "type": "object",
            "description": "Repaired VerificationSpec (`http_replay`, `http_sequence`, `command_poc`, or `browser_check`; supports `auth_profile`)."
        })
    };
    let rck_desc = if has_repo_target {
        "Canonical root-cause key `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>` or `repo://<repo_id>[/rel_path]#<slug>`"
    } else {
        "Canonical root-cause key `(origin|ns|asset)://<normalized_origin>[/path_prefix]#<slug>`"
    };
    ToolDefinition {
        name: "curate_findings".into(),
        description: "Batch-curate Case findings (`<= 4` patches per call to prevent output truncation): merge duplicates via `merged_into`, archive false-positive Candidates via `archive_reason`, polish `title`/`summary`/`impact`/`remediation`/`granularity`/`root_cause_key`, and repair `verification` specs (re-queuing Verifier when Active). For `Lead`: allowed only when the Case is `Paused`; while `Active`, call `dispatch_curator` instead.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "patches": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 4,
                    "description": "Finding curation patches (max 4 per call; field updates apply prior to `merged_into`)",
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
                            "claim": { "type": "string", "description": "Optional narrowed falsifiable claim (<= 512 bytes, Candidate findings only; ignored on Verified findings)" },
                            "cwe": { "type": "string" },
                            "target": { "type": "string" },
                            "summary": { "type": "string" },
                            "impact": { "type": "string" },
                            "remediation": { "type": "string" },
                            "add_artifact_hashes": { "type": "array", "items": { "type": "string" } },
                            "add_primitive_ids": { "type": "array", "items": { "type": "string" } },
                            "verification": verification_schema,
                            "granularity": {
                                "type": "string",
                                "enum": ["origin_config", "namespace_policy", "shared_asset", "endpoint_logic"]
                            },
                            "root_cause_key": {
                                "type": "string",
                                "description": rck_desc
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

pub(super) fn curator_tool_definitions(has_repo_target: bool) -> Vec<ToolDefinition> {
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
        curate_findings_tool_def(has_repo_target),
    ]
}

pub(super) fn native_browser_tool_definitions() -> Vec<ToolDefinition> {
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

pub(super) fn query_estate_graph_tool_def() -> ToolDefinition {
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

pub(super) fn upsert_workflow_state_graph_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "upsert_workflow_state_graph".into(),
        description: "Register or update an on-demand Tier-1 `WorkflowStateGraph` (`v4.5`): binds entity lifecycle states (each anchored to an authoritative `readback_op` + `state_json_pointer`), mutating `transitions` (`via_op`), and `CrossEndpointInvariant`s (`conservation_of_value`, `monotonic_state_order`, `single_use_idempotency`, `cross_actor_isolation`), seeding 5-perturbation `WorkflowTransitionCoverage` slots.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "workflow_id": { "type": "string", "description": "Stable workflow identifier (e.g. 'wf-checkout-refund')" },
                "origin": { "type": "string", "description": "In-scope Web Origin (e.g. 'https://api.example.com')" },
                "entity_family": { "type": "string", "description": "Domain entity family (e.g. 'order', 'payout', 'coupon_wallet')" },
                "states": {
                    "type": "object",
                    "description": "Map of `state_name -> { state_name?, readback_op: { origin, path_template, method, operation? }, state_json_pointer }`"
                },
                "transitions": {
                    "type": "array",
                    "items": { "type": "object" },
                    "description": "Lifecycle edges `[{ from_state, to_state, via_op: { origin, path_template, method, operation? }, required_handles? }]`"
                },
                "invariants": {
                    "type": "array",
                    "items": { "type": "object" },
                    "description": "Cross-endpoint invariants (`invariant_kind` in `conservation_of_value` | `monotonic_state_order` | `single_use_idempotency` | `cross_actor_isolation`)"
                },
                "graph": {
                    "type": "object",
                    "description": "Optional wrapped `WorkflowStateGraph` object when passing nested payload."
                }
            }
        }),
    }
}

pub(super) fn bind_capability_contract_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "bind_capability_contract".into(),
        description: "Bind a strongly-typed `CapabilityContract` (`family`, `target_scope`, `attributes`, `material_ref`, `expires_at_ms`) to an existing `Primitive` (`v4.5`), triggering reactive `PrerequisiteSet` evaluation across `BlockedEdge`s, `Gap`s, and `Parked` Intents.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "primitive_id": { "type": "string", "description": "ID of an existing Primitive on the Case ledger" },
                "family": {
                    "description": "`CapabilityFamily` string (`auth_session`, `admin_privilege`, `request_signer`, `cipher_info_leak`, `ssrf_pivot`, `arbitrary_file_read`, `sql_injection`, `code_execution`, `workflow_handle`) or `{ family, name? }` object"
                },
                "target_scope": {
                    "type": "object",
                    "description": "`TargetScope` (`{ scope_kind: 'exact_origin', origin, path_prefix? }` | `{ scope_kind: 'origin_set', origins }` | `{ scope_kind: 'internal_host_or_cidr', target }`)"
                },
                "attributes": {
                    "type": "object",
                    "description": "Structured orthogonal capability attributes (e.g. `{\"role\": \"tenant_a_owner\", \"alg\": \"hmac-sha256\"}`)"
                },
                "material_ref": {
                    "type": "object",
                    "description": "Optional `CapabilityMaterialRef` (`session_bus_slot`, `vault_profile`, `crystallized_tool`, or `secret_material`)"
                },
                "verified": { "type": "boolean" },
                "expires_at_ms": { "type": "integer", "minimum": 0 },
                "contract": {
                    "type": "object",
                    "description": "Optional nested `CapabilityContract` object"
                }
            },
            "required": ["primitive_id"]
        }),
    }
}

pub(super) fn bind_prerequisite_set_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "bind_prerequisite_set".into(),
        description: "Bind a conjunctive (`AND`) typed `PrerequisiteSet` (`all_of` `CapabilityPredicate`s) to a `gap`, `intent`, or `blocked_edge`/`surface` (`v4.5`).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "subject_kind": {
                    "type": "string",
                    "enum": ["gap", "intent", "blocked_edge", "surface"],
                    "description": "Target blackboard entity kind"
                },
                "subject_id": {
                    "type": "string",
                    "description": "ID or surface key of the Gap, Intent, or BlockedEdge"
                },
                "prerequisites": {
                    "type": "object",
                    "description": "`PrerequisiteSet` (`{ all_of: [{ family, target_scope?, required_attributes?, require_verified? }] }`)"
                }
            },
            "required": ["subject_kind", "subject_id", "prerequisites"]
        }),
    }
}

pub(super) fn upsert_cross_origin_trust_edge_tool_def() -> ToolDefinition {
    ToolDefinition {
        name: "upsert_cross_origin_trust_edge".into(),
        description: "Register a scope-bounded single-hop `CrossOriginTrustEdge` (`idp_to_relying_party`, `presigned_storage`, `ssrf_reachability`, or `shared_auth_boundary`) within already-authorized Case targets (`v4.5`).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "edge_id": { "type": "string", "description": "Stable slug ID for the trust edge (e.g. 'edge-sso-admin')" },
                "trust_kind": {
                    "type": "string",
                    "enum": ["idp_to_relying_party", "presigned_storage", "ssrf_reachability", "shared_auth_boundary"]
                },
                "idp_origin": { "type": "string" },
                "relying_origins": { "type": "array", "items": { "type": "string" } },
                "issuer_origin": { "type": "string" },
                "storage_origin": { "type": "string" },
                "sink_op": { "type": "object" },
                "reachable_targets": { "type": "array", "items": { "type": "string" } },
                "boundary_id": { "type": "string" },
                "member_origins": { "type": "array", "items": { "type": "string" } },
                "edge": { "type": "object", "description": "Optional nested `CrossOriginTrustEdge` object" }
            },
            "required": ["edge_id"]
        }),
    }
}
