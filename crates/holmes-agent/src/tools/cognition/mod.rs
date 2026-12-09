//! Intent scheduling, verdict settlement, risk/dead-end memory, and Attack Graph state mutations.

mod blackboard;
mod coverage_view;
mod goals_intents;
mod hygiene;
mod settlement;

pub use coverage_view::build_risk_coverage_summary_json;
pub use hygiene::{detect_semantic_duplicate_intent, is_prohibited_captcha_solver_text};

pub(in crate::tools) use hygiene::{detect_retest_promote_churn_intent, is_census_or_sweep_intent};

use crate::tools::browser_auth::is_native_browser_tool;
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use serde_json::Value;
use std::sync::atomic::Ordering;

pub const MAX_SWARM_LEAD_DIRECT_PROBES: usize = 4;
pub const MAX_MANUAL_LEADS_PER_MODULE_MAP: usize = 3;

fn url_looks_like_canary_404_probe(url: &str) -> bool {
    let lc = url.to_ascii_lowercase();
    [
        "canary",
        "nonexistent",
        "non-existent",
        "notfound",
        "not-found",
        "404",
        "__holmes_",
        "probe_405",
        "probe-405",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

impl ToolExecutor {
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
                | "record_anomaly_lead"
                | "upsert_hypothesis"
                | "record_cognition_note"
                | "search_traffic"
                | "fs_write"
                | "fs_read"
                | "fs_list"
                | "fs_search"
                | "complete_intent"
        ) || (name == "fs_write" && args.get("run_now_args").is_some())
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Probing and execution tools are disabled during Mandatory Settlement Phase. Look up hashes via `search_traffic`/`fs_list`/`fs_search` if needed, persist findings via `propose_finding`, leads via `record_anomaly_lead`, capabilities via `record_primitive`, and takeaways via `fs_write(path=\\\"RECON_STATE.md\\\", mode=\\\"append\\\")`, then call `complete_intent`.\"}"
                    .into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        let mut settle_ctx = ctx.clone();
        settle_ctx.in_settlement_phase = true;
        self.execute(&settle_ctx, name, args).await
    }

    /// Enforce Swarm Supervisor hard tool boundary at execution time even if the model attempts
    /// to invoke an execution tool from memory when `enable_swarm == true`.
    ///
    /// Permits `<= 4` bounded read-only direct network probes (`web_surface_probe`, `dns_lookup`,
    /// and read-only `http_request`), plus local `search_traffic` and guarded `fs_read`, while
    /// blocking `shell_exec`, `http_batch`, `browser_*`, `fs_write`, and `crystallize_tool`.
    pub async fn execute_swarm_supervisor_only(
        &self,
        ctx: &ToolContext,
        name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        if matches!(
            name,
            "http_batch"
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
        ) || is_native_browser_tool(name)
            || name.starts_with("mcp__")
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Direct bulk/shell/browser/write tools are physically disabled on Lead in Swarm Supervisor mode (`enable_swarm=true`). Use bounded read-only `http_request`/`web_surface_probe`/`dns_lookup` (`<= 4` probes/turn) or delegate to the parallel Worker pool via `upsert_intent` (auto-boosted to P0 priority >= 400)!\"}"
                    .into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        if name == "http_request" {
            let method = args
                .get("method")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let url = args.get("url").and_then(Value::as_str).unwrap_or("");
            let has_nonempty_body = match args.get("body") {
                None | Some(Value::Null) => false,
                Some(Value::String(s)) => !s.trim().is_empty(),
                _ => true,
            };
            let allowed_readonly = matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
                || (method == "POST" && !has_nonempty_body && url_looks_like_canary_404_probe(url));
            if !allowed_readonly {
                return ToolExecutionOutput {
                    content: "{\"error\":\"Mutating `http_request` methods (`POST`/`PUT`/`PATCH`/`DELETE`) are disabled on Lead in Swarm Supervisor mode (except empty-body canary/404 `POST` probes for `405` falsification). Delegate mutating tests to Swarm Workers via `upsert_intent`!\"}"
                        .into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
        }
        if matches!(name, "http_request" | "web_surface_probe" | "dns_lookup") {
            let used = ctx.swarm_probe_count.fetch_add(1, Ordering::SeqCst);
            if used >= MAX_SWARM_LEAD_DIRECT_PROBES {
                ctx.swarm_probe_count
                    .store(MAX_SWARM_LEAD_DIRECT_PROBES, Ordering::SeqCst);
                return ToolExecutionOutput {
                    content: "{\"error\":\"Swarm Supervisor `Lead` direct probe cap reached (`4/4` read-only network probes used in this wakeup). Delegate further endpoint testing to the parallel Worker pool via `upsert_intent` and reply to the Operator!\"}"
                        .into(),
                    is_error: true,
                    proposed_finding_id: None,
                };
            }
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

    pub(super) async fn execute_cognition_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
            "upsert_product_model"
            | "upsert_invariant"
            | "upsert_assumption"
            | "upsert_hypothesis"
            | "record_primitive"
            | "invalidate_primitive"
            | "upsert_gap"
            | "record_cognition_note"
            | "record_note"
            | "defer_direction" => {
                self.execute_blackboard_cognition_tool(ctx, store, tool_name, args)
            }
            "upsert_goal" | "discover_asset" | "upsert_intent" | "set_focus_targets" => {
                self.execute_goals_intents_cognition_tool(ctx, store, tool_name, args)
            }
            "record_anomaly_lead"
            | "record_risk_coverage"
            | "complete_intent"
            | "record_dead_end" => {
                self.execute_settlement_cognition_tool(ctx, store, tool_name, args)
            }
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}
