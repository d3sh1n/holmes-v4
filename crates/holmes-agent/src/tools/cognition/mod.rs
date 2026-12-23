//! Intent scheduling, verdict settlement, risk/dead-end memory, and Attack Graph state mutations.

mod blackboard;
mod coverage_view;
mod goals_intents;
mod hygiene;
mod operator_actions;
mod physical_derivation;
mod settlement;

pub use coverage_view::build_risk_coverage_summary_json;
pub use hygiene::{
    contains_hard_captcha_solver_library, detect_semantic_duplicate_intent,
    is_prohibited_captcha_solver_execution, is_prohibited_captcha_solver_text,
};

#[cfg(test)]
pub(crate) use goals_intents::detect_omnibus_exploitation_intent;
pub(in crate::tools) use hygiene::{detect_retest_promote_churn_intent, is_census_or_sweep_intent};
pub(crate) use settlement::derive_settlement_evidence_links;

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

fn split_url_origin_and_path_template(raw_url: &str) -> Option<(String, String)> {
    let trimmed = raw_url
        .trim()
        .trim_matches(|c: char| matches!(c, '`' | '\'' | '"'));
    let orig = holmes_kernel::normalize_web_origin_url(trimmed)?;
    let after_scheme = trimmed
        .find("://")
        .map(|idx| &trimmed[idx + 3..])
        .unwrap_or(trimmed);
    let raw_path = match after_scheme.find('/') {
        Some(slash) => {
            let p = &after_scheme[slash..];
            p.split(['?', '#']).next().unwrap_or("/")
        }
        None => "/",
    };
    let tmpl = holmes_kernel::endpoint_path_template(raw_path);
    Some((orig, tmpl))
}

fn intent_covers_origin_and_path_template(
    intent: &holmes_kernel::Intent,
    norm_origin: &str,
    path_tmpl: &str,
) -> bool {
    let mut matched_origin = false;
    let mut matched_path = false;
    for candidate in [
        intent.target.as_deref().unwrap_or(""),
        intent.domain_cell.as_deref().unwrap_or(""),
        intent.title.as_str(),
    ] {
        for tok in candidate.split_whitespace() {
            if let Some((o, p)) = split_url_origin_and_path_template(tok) {
                if o.eq_ignore_ascii_case(norm_origin) {
                    matched_origin = true;
                    if p.eq_ignore_ascii_case(path_tmpl) {
                        matched_path = true;
                    }
                }
            } else {
                let clean = tok.trim_matches(|c: char| {
                    matches!(c, '`' | '\'' | '"' | '(' | ')' | '[' | ']' | ',' | ';')
                });
                if clean.starts_with('/') {
                    let path_only = clean.split(['?', '#']).next().unwrap_or(clean);
                    if holmes_kernel::endpoint_path_template(path_only)
                        .eq_ignore_ascii_case(path_tmpl)
                    {
                        matched_path = true;
                    }
                }
            }
        }
    }
    matched_origin && matched_path
}

pub(crate) fn try_short_circuit_swarm_lead_probe(
    state: &holmes_kernel::CaseState,
    name: &str,
    args: &Value,
) -> Option<Value> {
    use serde_json::json;
    // Never short-circuit when the caller explicitly passes `force: true` (`v4.6.9`).
    if args.get("force").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    match name {
        "http_request" => {
            // Never short-circuit differential probes with custom headers (e.g. `Host` injection),
            // explicit query parameters, or explicit body payloads (`v4.6.9`).
            if args
                .get("headers")
                .and_then(Value::as_object)
                .is_some_and(|m| !m.is_empty())
            {
                return None;
            }
            let method = args
                .get("method")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let url = args.get("url").and_then(Value::as_str)?;
            if url.contains('?') {
                return None;
            }
            let requested_role = args
                .get("auth_profile")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));
            let (norm_origin, path_tmpl) = split_url_origin_and_path_template(url)?;
            for node in state.endpoints.values() {
                let on_orig = holmes_kernel::normalize_web_origin_url(&node.origin)
                    .unwrap_or_else(|| node.origin.trim_end_matches('/').to_string())
                    .eq_ignore_ascii_case(&norm_origin)
                    || node.origins.iter().any(|o| {
                        holmes_kernel::normalize_web_origin_url(o)
                            .unwrap_or_else(|| o.trim_end_matches('/').to_string())
                            .eq_ignore_ascii_case(&norm_origin)
                    });
                if !on_orig || !node.path_template.eq_ignore_ascii_case(&path_tmpl) {
                    continue;
                }
                if let Some(mc) = node.methods.get(&method) {
                    let wire_roles: std::collections::BTreeSet<String> = mc
                        .vectors
                        .values()
                        .flat_map(|v| {
                            v.roles
                                .iter()
                                .filter(|(_, o)| o.on_wire)
                                .map(|(r, _)| r.clone())
                        })
                        .collect();
                    if let Some(req_r) = requested_role
                        && !wire_roles.iter().any(|r| r.eq_ignore_ascii_case(req_r))
                    {
                        return None;
                    }
                    if !wire_roles.is_empty() {
                        return Some(json!({
                            "short_circuited_from_ledger": true,
                            "reason": "endpoint_already_probed_on_wire",
                            "origin": norm_origin,
                            "method": method,
                            "path_template": node.path_template,
                            "last_status": mc.last_status,
                            "roles_seen": wire_roles.into_iter().collect::<Vec<_>>(),
                            "note": "Route already probed on-wire in Case endpoint ledger; returning ledger snapshot without duplicate network hit. Use `read_endpoint_coverage` / `search_traffic` or delegate deeper testing via `upsert_intent`."
                        }));
                    }
                }
            }
            if let Some(claimed) = state.intents.values().find(|i| {
                i.status == holmes_kernel::IntentStatus::Claimed
                    && intent_covers_origin_and_path_template(i, &norm_origin, &path_tmpl)
            }) {
                return Some(json!({
                    "short_circuited_from_ledger": true,
                    "reason": "route_actively_claimed_by_worker",
                    "origin": norm_origin,
                    "method": method,
                    "path_template": path_tmpl,
                    "claimed_intent_id": claimed.id,
                    "claimed_by": claimed.claimed_by,
                    "note": "An active Swarm Worker currently holds a live lease covering this route; skipping duplicate Lead probe."
                }));
            }
            None
        }
        "web_surface_probe" => {
            let raw_orig = args
                .get("origin")
                .or_else(|| args.get("url"))
                .and_then(Value::as_str)?;
            let norm_origin = holmes_kernel::normalize_web_origin_url(raw_orig)?;
            let mapped_on_wire = state
                .endpoints
                .values()
                .filter(|n| {
                    n.methods.values().any(|mc| {
                        mc.vectors
                            .values()
                            .any(|v| v.roles.values().any(|o| o.on_wire))
                    }) && (holmes_kernel::normalize_web_origin_url(&n.origin)
                        .unwrap_or_else(|| n.origin.trim_end_matches('/').to_string())
                        .eq_ignore_ascii_case(&norm_origin)
                        || n.origins.iter().any(|o| {
                            holmes_kernel::normalize_web_origin_url(o)
                                .unwrap_or_else(|| o.trim_end_matches('/').to_string())
                                .eq_ignore_ascii_case(&norm_origin)
                        }))
                })
                .count();
            let already_ran_surface_probe = state.executions.values().any(|ex| {
                ex.tool == "web_surface_probe"
                    && ex.status == holmes_kernel::ExecutionStatus::Succeeded
                    && ex.target.as_deref().is_some_and(|t| {
                        holmes_kernel::normalize_web_origin_url(t)
                            .is_some_and(|no| no.eq_ignore_ascii_case(&norm_origin))
                    })
            });
            if already_ran_surface_probe || mapped_on_wire >= 8 {
                return Some(json!({
                    "short_circuited_from_ledger": true,
                    "reason": "origin_surface_already_mapped_on_ledger",
                    "origin": norm_origin,
                    "mapped_endpoints_on_wire": mapped_on_wire,
                    "note": "Origin surface has already been probed on the Case ledger; skipping duplicate Lead `web_surface_probe`."
                }));
            }
            if let Some(claimed) = state.intents.values().find(|i| {
                i.status == holmes_kernel::IntentStatus::Claimed
                    && matches!(
                        i.kind,
                        holmes_kernel::IntentKind::Explore | holmes_kernel::IntentKind::ModuleMap
                    )
                    && i.target.as_deref().is_some_and(|t| {
                        holmes_kernel::normalize_web_origin_url(t)
                            .is_some_and(|no| no.eq_ignore_ascii_case(&norm_origin))
                    })
            }) {
                return Some(json!({
                    "short_circuited_from_ledger": true,
                    "reason": "origin_surface_actively_claimed_by_worker",
                    "origin": norm_origin,
                    "claimed_intent_id": claimed.id,
                    "claimed_by": claimed.claimed_by,
                    "note": "An active Swarm Worker is currently mapping this origin; skipping duplicate Lead `web_surface_probe`."
                }));
            }
            None
        }
        _ => None,
    }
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
        ) || (name == "fs_write" && args.get("run_now_args").is_some())
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Probing and execution tools are disabled during Mandatory Settlement Phase. Look up hashes via `search_traffic`/`fs_list`/`fs_search` if needed, persist findings via `propose_finding` and capabilities via `record_primitive`, then settle in ONE call via `complete_intent(disposition=..., summary=..., takeaway=..., recon_contracts=[...], anomaly_leads=[...])`.\"}"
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
    /// and read-only `http_request`), evidence-backed `propose_finding` (enforcing all truth gates
    /// and independent verification), plus local `search_traffic` and guarded `fs_read`, while
    /// blocking `shell_exec`, `http_batch`, `browser_*`, `fs_write`, and `crystallize_tool`.
    pub async fn execute_swarm_supervisor_only(
        &self,
        ctx: &ToolContext,
        name: &str,
        args: Value,
    ) -> ToolExecutionOutput {
        if name == "curate_findings"
            && let Ok(state) = self.broker.store().read_arc()
            && state.operational_state == holmes_kernel::CaseOperationalState::Active
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Direct `curate_findings` is blocked on Swarm Supervisor `Lead` while the mission is `Active` to prevent colliding with live Worker/Verifier waves. Call `dispatch_curator` to run the dedicated Curator asynchronously (direct `curate_findings` remains enabled when the Case is `Paused`).\"}"
                    .into(),
                is_error: true,
                proposed_finding_id: None,
            };
        }
        if matches!(
            name,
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
        ) || is_native_browser_tool(name)
            || name.starts_with("mcp__")
        {
            return ToolExecutionOutput {
                content: "{\"error\":\"Direct bulk/shell/browser/write tools are physically disabled on Lead in Swarm Supervisor mode (`enable_swarm=true`). Use bounded read-only `http_request`/`web_surface_probe`/`dns_lookup` (`<= 4` probes/turn) or delegate to the parallel Worker pool via `upsert_intent` (`priority` in `120..=160`)!\"}"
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
            // Check 0-packet local ledger short-circuit BEFORE burning Lead's `4/4` live network
            // probe cap (`v4.6.9`).
            if matches!(name, "http_request" | "web_surface_probe")
                && let Ok(state) = self.broker.store().read_arc()
                && let Some(short_circuit) = try_short_circuit_swarm_lead_probe(&state, name, &args)
            {
                return ToolExecutionOutput {
                    content: serde_json::to_string_pretty(&short_circuit)
                        .unwrap_or_else(|_| short_circuit.to_string()),
                    is_error: false,
                    proposed_finding_id: None,
                };
            }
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
            | "upsert_workflow_state_graph"
            | "bind_capability_contract"
            | "bind_prerequisite_set"
            | "upsert_cross_origin_trust_edge"
            | "record_cognition_note"
            | "record_note"
            | "defer_direction" => {
                self.execute_blackboard_cognition_tool(ctx, store, tool_name, args)
            }
            "upsert_goal"
            | "discover_asset"
            | "upsert_intent"
            | "govern_existing_intent"
            | "set_focus_targets" => {
                self.execute_goals_intents_cognition_tool(ctx, store, tool_name, args)
            }
            "record_anomaly_lead"
            | "dismiss_anomaly_lead"
            | "record_risk_coverage"
            | "complete_intent"
            | "record_dead_end" => {
                Box::pin(self.execute_settlement_cognition_tool(ctx, store, tool_name, args)).await
            }
            "upsert_operator_action" => self.execute_upsert_operator_action(ctx, args),
            "close_operator_action" => self.execute_close_operator_action(ctx, args),
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}
