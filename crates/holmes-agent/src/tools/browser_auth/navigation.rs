use super::auth_capture::sync_chrome_hook_session_to_case;
use super::dom_actions::is_native_browser_tool;
use super::{extract_mcp_json_payload, scoped_worker_browser_slot};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor, now_ms, req_str};
use holmes_kernel::{ActorRole, CaseOperationalState, ExecutionRecord, ExecutionStatus};
use holmes_runtime::RuntimeBroker;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

impl ToolExecutor {
    pub(in crate::tools) async fn execute_mcp(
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
                denial_kind: None,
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
                        denial_kind: None,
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
                    denial_kind: None,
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

    pub(super) async fn execute_browser_render(
        &self,
        ctx: &ToolContext,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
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
}
