use super::{
    collect_browser_intel_guard_fields, json_obj_to_header_map, scoped_worker_browser_slot,
};
use crate::tools::web_surface::{
    bind_placeholder_url_templates, chunk_security_priority_score, extract_frontend_api_contracts,
    extract_structural_app_routes, extract_unescaped_html_embedded_configs,
    is_runtime_shell_script,
};
use crate::tools::{
    CURATED_CHROME_HOOK_TOOLS, ToolContext, ToolExecutor, clip_utf8_bytes, now_ms, opt_str, req_str,
};
use holmes_kernel::{
    ActorRole, CaseOperationalState, CaseState, EndpointCoverageNode, EndpointObservation,
    EndpointSignal, Event, ExecutionRecord, ExecutionStatus, TargetSpec, endpoint_path_template,
};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

impl ToolExecutor {
    pub(in crate::tools) async fn execute_native_browser_tool(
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
            let _ = self.broker.record_execution_attributed(ExecutionRecord {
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
                denial_kind: None,
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(reason);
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

        // `#90` & `WS1.2` Trust-Boundary IntelGuard:
        // - When the actor/intent is tainted by external OSINT (`web_intel_exec_gate_active_for`),
        //   OR the destination/active browser tab is NOT an authorized in-scope network target,
        //   OR any argument references an out-of-scope URL literal, run full `intel_guard_dns_check`
        //   (blocking both Vault secrets and wire-harvested tokens BEFORE CDP).
        // - When an untainted actor interacts strictly with an authorized in-scope target page
        //   with zero out-of-scope URL literals, check strictly raw opaque Operator Vault secrets
        //   (`intel_guard_vault_only_check`) so self-harvested target session tokens can be tested
        //   against the in-scope frontend itself while `EgressProxy` enforces socket-level scope!
        if ctx.actor != ActorRole::Operator {
            let mut pairs_owned = Vec::new();
            collect_browser_intel_guard_fields(&args, &mut pairs_owned);
            let field_refs: Vec<(&str, &str)> = pairs_owned
                .iter()
                // On `browser_replay`, `find` is strictly a local in-memory search-and-remove
                // pattern (`str::replace(find, replace_with)`) and NEVER leaves the host;
                // `replace_with`, `url`, `headers`, and `body` remain scanned verbatim.
                .filter(|(k, _)| !(tool_name == "browser_replay" && k == "find"))
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if !field_refs.is_empty() {
                let is_intel_tainted = state.web_intel_exec_gate_active_for(
                    ctx.actor,
                    &ctx.actor_id,
                    ctx.active_intent_id.as_deref(),
                );
                let url_is_in_authorized_scope = |raw_u: &str| -> bool {
                    if state.targets.is_empty() {
                        return false;
                    }
                    let Ok(parsed) = url::Url::parse(raw_u.trim()) else {
                        return false;
                    };
                    if !matches!(parsed.scheme(), "http" | "https") {
                        return false;
                    }
                    let Some(h) = parsed.host_str() else {
                        return false;
                    };
                    let h_clean = h.trim_start_matches('[').trim_end_matches(']');
                    state.is_network_in_scope(h_clean, parsed.port_or_known_default())
                };
                let arg_contains_out_of_scope_url = |val: &str| -> bool {
                    for scheme in ["http://", "https://", "ws://", "wss://"] {
                        let mut rest = val;
                        while let Some(pos) = rest.find(scheme) {
                            let sub = &rest[pos..];
                            let end = sub
                                .find(|c: char| {
                                    c.is_whitespace()
                                        || matches!(c, '"' | '\'' | '`' | ')' | '>' | ']' | '}')
                                })
                                .unwrap_or(sub.len());
                            let candidate = &sub[..end];
                            let Ok(parsed) = url::Url::parse(candidate) else {
                                return true;
                            };
                            let Some(h) = parsed.host_str() else {
                                return true;
                            };
                            let h_clean = h.trim_start_matches('[').trim_end_matches(']');
                            if state.targets.is_empty()
                                || !state
                                    .is_network_in_scope(h_clean, parsed.port_or_known_default())
                            {
                                return true;
                            }
                            rest = &sub[end..];
                        }
                    }
                    for quote_proto in ["\"//", "'//", "`//"] {
                        let mut rest = val;
                        while let Some(pos) = rest.find(quote_proto) {
                            let sub = &rest[pos + 1..];
                            let end = sub
                                .find(|c: char| {
                                    c.is_whitespace()
                                        || matches!(c, '"' | '\'' | '`' | ')' | '>' | ']' | '}')
                                })
                                .unwrap_or(sub.len());
                            let candidate = format!("https:{}", &sub[..end]);
                            let Ok(parsed) = url::Url::parse(&candidate) else {
                                return true;
                            };
                            let Some(h) = parsed.host_str() else {
                                return true;
                            };
                            let h_clean = h.trim_start_matches('[').trim_end_matches(']');
                            if state.targets.is_empty()
                                || !state
                                    .is_network_in_scope(h_clean, parsed.port_or_known_default())
                            {
                                return true;
                            }
                            rest = &sub[end..];
                        }
                    }
                    false
                };

                let explicit_dest = args
                    .get("url")
                    .or_else(|| args.get("start_url"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "about:blank");
                let dest_is_strictly_in_scope = match explicit_dest {
                    Some(u) => url_is_in_authorized_scope(u),
                    None => {
                        if let Some(slot) = self.broker.browser_manager().get_slot(&eff_slot).await
                        {
                            let cur_u = slot.summary().await.url;
                            url_is_in_authorized_scope(&cur_u)
                        } else {
                            false
                        }
                    }
                };
                let any_out_of_scope_literal = field_refs
                    .iter()
                    .any(|(_, v)| arg_contains_out_of_scope_url(v));

                let guard_res = if !is_intel_tainted
                    && dest_is_strictly_in_scope
                    && !any_out_of_scope_literal
                {
                    // For an authorized in-scope destination URL, strip `scheme://authority` so an
                    // in-scope hostname itself can never false-positive against vault metadata while
                    // path, query, fragment, JS, and all other fields are still scanned verbatim.
                    let scoped_fields_owned: Vec<(&str, String)> = field_refs
                        .iter()
                        .map(|(k, v)| {
                            if matches!(*k, "url" | "start_url")
                                && let Ok(parsed) = url::Url::parse(v.trim())
                            {
                                let mut tail = parsed.path().to_string();
                                if let Some(q) = parsed.query() {
                                    tail.push('?');
                                    tail.push_str(q);
                                }
                                if let Some(frag) = parsed.fragment() {
                                    tail.push('#');
                                    tail.push_str(frag);
                                }
                                (*k, tail)
                            } else {
                                (*k, (*v).to_string())
                            }
                        })
                        .collect();
                    let scoped_refs: Vec<(&str, &str)> = scoped_fields_owned
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect();
                    self.broker
                        .intel_guard_vault_only_check(&state, &scoped_refs)
                } else {
                    self.broker.intel_guard_dns_check(&state, &field_refs)
                };

                if let Err(leak_err) = guard_res {
                    let hint = if tool_name == "browser_cookies_set" {
                        " Hint: do NOT pass raw Vault cookie/token values in `browser_cookies_set`; call `browser_launch` or `browser_navigate` with `auth_profile=\"<vault_role>\"` so Holmes injects Vault cookies directly."
                    } else {
                        " Hint: never inline raw Vault secrets in browser tool arguments; reference Vault sessions via `auth_profile=\"<vault_role>\"`."
                    };
                    let msg = format!("IntelGuard blocked `{tool_name}`: {leak_err}{hint}");
                    let _ = self.broker.record_execution_attributed(ExecutionRecord {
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
                        denial_kind: None,
                        attempt_id: None,
                        capability_receipts: Vec::new(),
                    });
                    return Err(msg);
                }
            }
        }

        // Pre-validate `url` / `start_url` against Zero-Trust Navigation (`v4.2.2` `P4.2`), Case Scope,
        // operator bans, and DNS SSRF BEFORE touching CDP!
        let allows_native_ephemeral = !matches!(tool_name, "browser_open_real" | "browser_attach");
        for url_field in ["url", "start_url"] {
            if let Some(raw_u) = args
                .get(url_field)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "about:blank")
            {
                let nav_url = self
                    .broker
                    .validate_browser_navigation_url(raw_u, allows_native_ephemeral)
                    .map_err(|e| format!("`{tool_name}` `{url_field}` denied: {e}"))?;
                if !(allows_native_ephemeral && nav_url.path().starts_with("/__holmes_poc/")) {
                    self.broker
                        .validate_effective_url_target(&state, raw_u)
                        .await
                        .map_err(|e| format!("`{tool_name}` `{url_field}` denied: {e}"))?;
                }
            }
        }

        let wait_ms = args
            .get("wait_ms")
            .and_then(Value::as_u64)
            .unwrap_or(900)
            .clamp(50, 12_000);

        let mut arg_warning: Option<String> = None;
        let mut pre_close_harvest: Option<(Value, BTreeSet<String>)> = None;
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
                // `v4.3` §4.1: Drain & await in-flight CDP response bodies (bounded <= 800ms)
                // BEFORE destroying the slot via `close_slot`!
                pre_close_harvest = self
                    .sync_browser_slot_to_case_ledger(ctx, &eff_slot, true)
                    .await;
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
        let harvest_outcome = if tool_name == "browser_close" {
            pre_close_harvest
        } else if matches!(
            tool_name,
            "browser_launch"
                | "browser_open_real"
                | "browser_attach"
                | "browser_navigate"
                | "browser_action"
                | "browser_eval"
                | "browser_sitemap"
                | "browser_network_dump"
        ) {
            self.sync_browser_slot_to_case_ledger(ctx, &eff_slot, false)
                .await
        } else {
            None
        };
        if let Some((harvest_summary, minted_wire_hashes)) = harvest_outcome {
            hashes.extend(minted_wire_hashes);
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("_holmes_surface_harvest".into(), harvest_summary);
            }
        }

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

        let _ = self.broker.record_execution_attributed(ExecutionRecord {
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
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        });

        Ok(payload)
    }

    /// Dual-watermark Browser CDP -> Case Ledger bridge (`v4.3` §4.1):
    /// - Path 1 (`wire_cursor`): Ingests ready non-static in-scope HTTP exchanges into
    ///   `application/vnd.holmes.http+json` content-addressed artifacts + `EndpointsObserved`
    ///   (`on_wire: true, source: "browser-cdp"`), waiting for async `Network.getResponseBody`
    ///   within `3.5s` and NEVER minting fake empty-body artifacts on timeout/flush;
    /// - Path 2 (`body_cursor`): Harvests in-memory `200 OK` `Script`/`Document` source bodies
    ///   (zero extra outbound requests) into unconfirmed `source: "browser-cdp-js"` candidates.
    pub(crate) async fn sync_browser_slot_to_case_ledger(
        &self,
        ctx: &ToolContext,
        slot_name: &str,
        await_inflight_bodies: bool,
    ) -> Option<(Value, BTreeSet<String>)> {
        let slot = self.broker.browser_manager().get_slot(slot_name).await?;
        if await_inflight_bodies {
            for _ in 0..16 {
                if !slot.has_inflight_ledger_bodies(now_ms()) {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        let ts = now_ms();
        let wire_ready = slot.drain_ready_for_wire_ledger(ts, await_inflight_bodies);
        let body_ready = slot.drain_ready_for_body_harvest(ts, await_inflight_bodies);
        if wire_ready.is_empty() && body_ready.is_empty() {
            return None;
        }
        let active_prof = slot.active_auth_profile();
        self.sync_drained_browser_captures_to_case_ledger(
            ctx,
            active_prof.as_deref(),
            wire_ready,
            body_ready,
            ts,
        )
    }

    pub(crate) fn sync_drained_browser_captures_to_case_ledger(
        &self,
        ctx: &ToolContext,
        active_auth_profile: Option<&str>,
        wire_ready: Vec<(holmes_runtime::CapturedNetworkExchange, bool)>,
        body_ready: Vec<holmes_runtime::CapturedNetworkExchange>,
        ts: u64,
    ) -> Option<(Value, BTreeSet<String>)> {
        if wire_ready.is_empty() && body_ready.is_empty() {
            return None;
        }
        let wire_res = self.broker.ingest_attributed_wire_exchanges(
            &holmes_runtime::AttributedWireIngestContext {
                actor: ctx.actor,
                actor_id: ctx.actor_id.clone(),
                active_intent_id: ctx.active_intent_id.clone(),
                active_auth_profile: active_auth_profile.map(ToOwned::to_owned),
                source: "browser-cdp".into(),
                observed_at_ms: ts,
            },
            wire_ready,
        );
        let wire_ingested_count = wire_res.ingested_wire_count;
        let ingested_wire_summaries = wire_res.ingested_wire_summaries;
        let minted_wire_hashes = wire_res.minted_wire_hashes;

        let state = self.broker.store().read_arc().ok()?;
        let eff_attempt = self
            .broker
            .resolve_effective_attempt_id(ctx.active_intent_id.as_deref());

        // Path 2: Dynamic in-memory `200 OK` Script/Document source contract harvesting (`<= 2 MiB` per origin).
        const MAX_ORIGIN_JS_HARVEST_BYTES: usize = 2 * 1024 * 1024;
        let mut per_origin_corpus: BTreeMap<String, String> = BTreeMap::new();
        let mut ranked_scripts: Vec<(i32, String)> = Vec::new();
        let mut seen_script_urls = BTreeSet::new();
        for ex in body_ready {
            let Some(body) = ex.response_body.as_deref() else {
                continue;
            };
            if body.trim().is_empty() || is_runtime_shell_script(&ex.url) {
                continue;
            }
            let Ok(parsed) = url::Url::parse(&ex.url) else {
                continue;
            };
            let Some(canon_origin) = resolve_in_scope_browser_origin(&state, &parsed) else {
                continue;
            };
            if ex.resource_type.eq_ignore_ascii_case("Script") {
                let score = chunk_security_priority_score(&ex.url);
                if score < 0 {
                    continue;
                }
                if seen_script_urls.insert(ex.url.clone()) {
                    ranked_scripts.push((score, ex.url.clone()));
                }
            }
            let buf = per_origin_corpus.entry(canon_origin).or_default();
            if buf.len() < MAX_ORIGIN_JS_HARVEST_BYTES {
                let remain = MAX_ORIGIN_JS_HARVEST_BYTES - buf.len();
                buf.push('\n');
                buf.push_str(&clip_utf8_bytes(body, remain));
                if ex.resource_type.eq_ignore_ascii_case("Document")
                    && buf.len() < MAX_ORIGIN_JS_HARVEST_BYTES
                {
                    let decoded_cfg = extract_unescaped_html_embedded_configs(body, 256 * 1024);
                    if !decoded_cfg.is_empty() {
                        let rem2 = MAX_ORIGIN_JS_HARVEST_BYTES - buf.len();
                        buf.push('\n');
                        buf.push_str(&clip_utf8_bytes(&decoded_cfg, rem2));
                    }
                }
            }
        }
        ranked_scripts.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let top_scripts: Vec<String> = ranked_scripts
            .into_iter()
            .take(12)
            .map(|(_, u)| u)
            .collect();

        let latest_state = self.broker.store().read_arc().ok().unwrap_or(state);
        let mut js_observations = Vec::new();
        let mut discovered_js_routes = Vec::new();
        let mut all_detected_templates = BTreeSet::new();
        let mut seen_js: BTreeSet<(String, String, String)> = BTreeSet::new();

        for (canon_origin, corpus) in &per_origin_corpus {
            if js_observations.len() >= 40 {
                break;
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
            let contracts = extract_frontend_api_contracts(corpus);
            let structural = extract_structural_app_routes(corpus, canon_origin, 40, deadline);
            let (tpls, bound) = bind_placeholder_url_templates(corpus, canon_origin, 24, deadline);
            for t in tpls {
                if all_detected_templates.len() < 12 {
                    all_detected_templates.insert(t);
                }
            }

            let mut candidates: Vec<(String, String, String)> = Vec::new();
            for c in &contracts {
                let dest_orig = c
                    .target_origin
                    .as_deref()
                    .and_then(|raw_o| url::Url::parse(raw_o).ok())
                    .and_then(|u| resolve_in_scope_browser_origin(&latest_state, &u))
                    .unwrap_or_else(|| canon_origin.clone());
                candidates.push((dest_orig, c.method.clone(), c.path.clone()));
            }
            for r in structural.into_iter().chain(bound.into_iter()) {
                candidates.push((
                    canon_origin.clone(),
                    EndpointCoverageNode::DISCOVERED_METHOD.to_string(),
                    r,
                ));
            }

            for (dest_orig, method, path) in candidates {
                if js_observations.len() >= 40 {
                    break;
                }
                if !path.starts_with('/')
                    || path.chars().any(char::is_whitespace)
                    || holmes_kernel::is_static_asset_path(&path)
                {
                    continue;
                }
                if url::Url::parse(&dest_orig)
                    .ok()
                    .and_then(|u| u.host_str().map(ToOwned::to_owned))
                    .is_some_and(|h| latest_state.policy.denied_by(&h, &path).is_some())
                {
                    continue;
                }
                let tmpl = endpoint_path_template(&path);
                let already_on_wire = latest_state.endpoints.values().any(|node| {
                    (node.origin.eq_ignore_ascii_case(&dest_orig)
                        || node
                            .origins
                            .iter()
                            .any(|o| o.eq_ignore_ascii_case(&dest_orig)))
                        && node.path_template == tmpl
                        && if method == EndpointCoverageNode::DISCOVERED_METHOD {
                            node.methods.keys().any(|m| node.method_probed(m))
                        } else {
                            node.methods
                                .keys()
                                .any(|m| m.eq_ignore_ascii_case(&method) && node.method_probed(m))
                        }
                });
                if already_on_wire
                    || !seen_js.insert((dest_orig.clone(), method.clone(), tmpl.clone()))
                {
                    continue;
                }
                let obs = EndpointObservation {
                    method: method.clone(),
                    origin: dest_orig.clone(),
                    path: path.clone(),
                    path_template: tmpl,
                    operation: EndpointObservation::extract_operation_with_spec(
                        &method,
                        &path,
                        None,
                        None,
                        latest_state.origin_protocol_extractors.get(&dest_orig),
                    ),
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
                    observed_at_ms: ts,
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: eff_attempt.clone(),
                    explicit_ban_signature: false,
                };
                if obs.validate().is_ok() {
                    if discovered_js_routes.len() < 20 {
                        discovered_js_routes.push(format!("{method} {dest_orig}{path}"));
                    }
                    js_observations.push(obs);
                }
            }
        }

        let js_discovered_count = js_observations.len();
        if !js_observations.is_empty() {
            let _ = self.broker.store().append_latest(
                ActorRole::Runtime,
                "browser-cdp-js",
                Event::EndpointsObserved {
                    observations: js_observations,
                    source: "browser-cdp-js".into(),
                },
            );
        }

        if wire_ingested_count == 0 && js_discovered_count == 0 && top_scripts.is_empty() {
            return None;
        }

        let summary = json!({
            "ingested_wire_count": wire_ingested_count,
            "ingested_wire_endpoints": ingested_wire_summaries,
            "discovered_js_route_count": js_discovered_count,
            "discovered_js_routes": discovered_js_routes,
            "high_priority_app_scripts": top_scripts,
            "detected_url_templates": all_detected_templates,
        });
        Some((summary, minted_wire_hashes))
    }
}

pub(super) fn resolve_in_scope_browser_origin(
    state: &CaseState,
    parsed: &url::Url,
) -> Option<String> {
    if !matches!(parsed.scheme(), "http" | "https") || parsed.path().starts_with("/__holmes_poc/") {
        return None;
    }
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default();
    if state.policy.denied_by(host, parsed.path()).is_some() {
        return None;
    }
    let cand = holmes_kernel::normalize_web_origin_url(parsed.as_str())
        .unwrap_or_else(|| parsed.origin().ascii_serialization());
    let is_loopback = |h: &str| {
        matches!(
            h.trim()
                .trim_matches(['[', ']'])
                .to_ascii_lowercase()
                .as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
    };
    for t in state.targets.values() {
        if let TargetSpec::WebOrigin { origin, .. } = t {
            let norm_t = holmes_kernel::normalize_web_origin_url(origin)
                .unwrap_or_else(|| origin.trim_end_matches('/').to_string());
            if norm_t.eq_ignore_ascii_case(&cand) {
                return Some(norm_t);
            }
            if is_loopback(host)
                && let Ok(tu) = url::Url::parse(&norm_t)
                && let Some(th) = tu.host_str()
                && is_loopback(th)
                && tu.scheme().eq_ignore_ascii_case(parsed.scheme())
                && tu.port_or_known_default() == port
            {
                return Some(norm_t);
            }
        }
    }
    state.is_network_in_scope(host, port).then_some(cand)
}

pub fn is_native_browser_tool(name: &str) -> bool {
    CURATED_CHROME_HOOK_TOOLS.contains(&name)
}
