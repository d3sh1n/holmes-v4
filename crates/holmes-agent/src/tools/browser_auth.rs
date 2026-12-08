//! Native headless browser tools, MCP bridge (`chrome-hook`), and credential/session profiles.

use super::{
    CURATED_CHROME_HOOK_TOOLS, ToolContext, ToolExecutionOutput, ToolExecutor, now_ms, opt_str,
    opt_str_vec, req_str, resolve_artifact_hashes, sanitize_slug_id,
};
use holmes_kernel::{
    ActorRole, AssetPromotionStatus, CaseOperationalState, ExecutionRecord, ExecutionStatus,
    Primitive, TargetSpec,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

impl ToolExecutor {
    pub(super) async fn execute_mcp(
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
                    let effective_mcp_proxy = if let Some(cfg) =
                        RuntimeBroker::effective_upstream_proxy_config_for(&self.broker, &state)
                    {
                        if cfg.has_credentials()
                            || matches!(cfg.normalized_scheme().as_str(), "https")
                        {
                            // Chromium `--proxy-server` rejects embedded auth credentials (`ERR_PROXY_AUTH_UNSUPPORTED`).
                            // Route through local unauthenticated `EgressProxy` which injects upstream Basic / SOCKS5 auth!
                            self.broker
                                .ensure_proxy()
                                .await
                                .ok()
                                .or_else(|| cfg.to_proxy_url())
                        } else {
                            cfg.to_proxy_url()
                        }
                    } else {
                        None
                    };
                    match effective_mcp_proxy {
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

    pub(super) async fn execute_browser_or_auth_tool(
        &self,
        ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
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
                        header_value =
                            if bearer.len() >= 7 && bearer[..7].eq_ignore_ascii_case("bearer ") {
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
                            let hits_fault_baseline = norm_req_orig.as_deref().is_some_and(|o| {
                                cur_state.matches_origin_fault_baseline(o, status, body_len)
                            });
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
                        Value::Array(allowed_origins.iter().cloned().map(Value::String).collect()),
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
            other => Err(format!("unknown tool '{other}'")),
        }
    }

    pub(super) async fn execute_native_browser_tool(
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
}

pub(super) fn scoped_worker_browser_slot(worker_id: &str, raw_slot: &str) -> String {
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

/// Resolve `profile_name` from the externalized Case Credential Vault with HTTP Origin Pinning
/// (`#95` Step 1; `"none"` / `"unauth"` strips Cookie & Authorization for negative controls).
pub(super) fn apply_auth_profile_for_url(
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

pub(super) fn list_auth_profile_names(broker: &RuntimeBroker) -> Vec<String> {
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

pub(super) fn extract_mcp_json_payload(mcp_val: &Value) -> Option<Value> {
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

pub(super) fn is_anonymous_noise_cookie_name(name: &str) -> bool {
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

pub(super) fn is_login_or_blank_url(raw_url: &str) -> bool {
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
pub(super) fn sync_chrome_hook_session_to_case(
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
pub(super) fn cookie_domain_for_case(
    state: &holmes_kernel::CaseState,
    raw_domain: &str,
) -> Option<String> {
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

pub fn is_native_browser_tool(name: &str) -> bool {
    CURATED_CHROME_HOOK_TOOLS.contains(&name)
}

pub(super) fn collect_browser_intel_guard_fields<'a>(
    args: &'a Value,
    scratch: &'a mut Vec<(String, String)>,
) {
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

pub(super) fn json_obj_to_header_map(val: Option<&Value>) -> BTreeMap<String, String> {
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
