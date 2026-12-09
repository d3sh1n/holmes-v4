use super::{
    collect_browser_intel_guard_fields, json_obj_to_header_map, scoped_worker_browser_slot,
};
use crate::tools::{
    CURATED_CHROME_HOOK_TOOLS, ToolContext, ToolExecutor, now_ms, opt_str, req_str,
};
use holmes_kernel::{ActorRole, CaseOperationalState, ExecutionRecord, ExecutionStatus};
use holmes_runtime::RuntimeEvent;
use serde_json::{Value, json};
use std::collections::BTreeSet;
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
                denial_kind: None,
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
                    denial_kind: None,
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
            denial_kind: None,
        });

        Ok(payload)
    }
}

pub fn is_native_browser_tool(name: &str) -> bool {
    CURATED_CHROME_HOOK_TOOLS.contains(&name)
}
