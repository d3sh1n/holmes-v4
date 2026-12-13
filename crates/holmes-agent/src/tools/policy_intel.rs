//! Operator natural-language ban enforcement, external web intel (`#90`), Mind Palace, and Estate Graph.

use super::browser_auth::merge_and_normalize_auth_profiles_value;
use super::cognition::{detect_retest_promote_churn_intent, is_census_or_sweep_intent};
use super::{
    ToolContext, ToolExecutor, clip_utf8_bytes, now_ms, opt_str, opt_str_vec, req_str,
    sanitize_slug_id,
};
use crate::web_intel::{
    MAX_FOCUS_TOPIC_BYTES, MAX_SEARCH_QUERY_BYTES, UNTRUSTED_INTEL_MARKER, WebIntelError,
    WebSearchRequest, filter_citations,
};
use holmes_kernel::{
    ActorRole, CaseOperationalState, CaseState, ChatMessage, ChatRole, DenialKind, Event,
    ExecutionStatus, FindingStatus, Intent, IntentStatus, MindPalaceSearchQuery, MindPalaceStore,
    PendingChatHold, WebIntelUsage, is_broad_root_ban_prefix, normalize_pending_chat_hold,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent, StructuredIntelQuery, WebFetchRequest};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use uuid::Uuid;

impl ToolExecutor {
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
    pub(super) async fn execute_web_search(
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
    pub(super) async fn execute_web_fetch(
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

    pub(super) fn execute_intel_graph_tool(
        &self,
        _ctx: &ToolContext,
        tool_name: &str,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        let store = self.broker.store();
        match tool_name {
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
                let telem_sum = holmes_kernel::PlatformEvolutionStore::discover_for_case_dir(
                    self.broker.store().directory(),
                )
                .and_then(|evo| {
                    holmes_kernel::ExperienceTelemetryStore::new(evo.directory())
                        .summarize_experience_telemetry()
                        .ok()
                });
                let mut res = MindPalaceStore::new(dir)
                    .search_for_case_with_telemetry(&state.case_id, &query, telem_sum.as_ref())
                    .map_err(|e| e.to_string())?;
                if state.policy.isolate_case_scope {
                    res.hits.retain(|hit| {
                        let src = hit.source_case_id.trim();
                        src == state.case_id
                            || src.is_empty()
                            || matches!(src, "manual" | "operator-manual")
                    });
                }
                Ok((serde_json::to_value(res).unwrap_or(Value::Null), None))
            }

            "query_estate_graph" => {
                let state = store.read_arc().map_err(|e| e.to_string())?;
                let res = self.execute_query_estate_graph(&state, &args)?;
                Ok((res, None))
            }
            other => Err(format!("unknown tool '{other}'")),
        }
    }

    pub(super) fn execute_query_estate_graph(
        &self,
        state: &CaseState,
        args: &Value,
    ) -> std::result::Result<Value, String> {
        if state.policy.isolate_case_scope {
            return Ok(json!({
                "isolated_case_scope": true,
                "nodes": [],
                "edges": [],
                "hits": [],
                "paths": [],
                "note": "query_estate_graph is disabled in single-point isolated scope mode (isolate_case_scope=true) to prevent cross-Case asset and cognition bleed."
            }));
        }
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

    pub(super) async fn execute_manage_scope_ban(
        &self,
        ctx: &ToolContext,
        args: Value,
    ) -> std::result::Result<(Value, Option<String>), String> {
        if !matches!(
            ctx.actor,
            ActorRole::Lead | ActorRole::Operator | ActorRole::Runtime
        ) {
            return Err("manage_scope_ban is only permitted for Lead and Operator".into());
        }
        let action = req_str(&args, "action")?.trim().to_ascii_lowercase();
        let hold_id_or_path = req_str(&args, "hold_id_or_path")?.trim().to_string();
        if hold_id_or_path.is_empty() {
            return Err("`hold_id_or_path` must not be empty".into());
        }
        let host_opt = opt_str(&args, "host")
            .map(|h| {
                h.trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase()
            })
            .filter(|h| !h.is_empty());
        let reason = req_str(&args, "reason")?.trim().to_string();
        if reason.is_empty() {
            return Err("`reason` must not be empty".into());
        }

        match action.as_str() {
            "confirm_ban" => {
                let before_state = self.broker.store().read_arc().map_err(|e| e.to_string())?;
                let matched_hold = resolve_matching_pending_chat_hold(
                    &before_state,
                    &hold_id_or_path,
                    host_opt.as_deref(),
                );
                if let Some(ref hold) = matched_hold
                    && hold.is_broad_root_prefix
                    && ctx.actor != ActorRole::Operator
                {
                    let kernel_err = self
                        .broker
                        .store()
                        .confirm_pending_chat_hold(ctx.actor, &ctx.actor_id, &hold.id, &reason)
                        .err()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default();
                    return Err(format!(
                        "Cannot confirm broad root prefix hold `{}` (`{}`) as {:?}{kernel_err}: broad root prefixes require explicit Operator confirmation. Please ask the Operator to click Confirm Ban in the console UI (or call `manage_scope_ban(action=\"release_hold\", ...)` if it was a false positive).",
                        hold.label, hold.path_pattern, ctx.actor
                    ));
                }
                let target_lookup = matched_hold
                    .as_ref()
                    .map(|h| h.id.as_str())
                    .unwrap_or(hold_id_or_path.as_str());
                let updated = self
                    .broker
                    .store()
                    .confirm_pending_chat_hold(ctx.actor, &ctx.actor_id, target_lookup, &reason)
                    .map_err(|e| {
                        let msg = e.to_string();
                        if ctx.actor != ActorRole::Operator
                            && (msg.contains("broad") || msg.contains("Operator"))
                        {
                            format!(
                                "{msg} — ask the Operator to click Confirm Ban in the console UI."
                            )
                        } else {
                            msg
                        }
                    })?;
                for rule in &updated.policy.deny_rules {
                    if rule.active {
                        self.broker.abort_proxy_for_ban(rule).await;
                    }
                }
                enforce_hygiene_and_operator_bans_on_open_queue(&self.broker);
                let final_st = self.broker.store().read_arc().unwrap_or(updated);
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: final_st.case_id.clone(),
                    revision: final_st.revision,
                });
                Ok((
                    json!({
                        "action": "confirm_ban",
                        "confirmed": matched_hold
                            .as_ref()
                            .map(|h| h.label.clone())
                            .unwrap_or(hold_id_or_path),
                        "revision": final_st.revision,
                    }),
                    None,
                ))
            }
            "release_hold" => {
                let before_state = self.broker.store().read_arc().map_err(|e| e.to_string())?;
                let before_hold_deferred: BTreeSet<String> = before_state
                    .intents
                    .values()
                    .filter(|i| i.status == IntentStatus::HoldDeferred && !i.deferred_by_focus)
                    .map(|i| i.id.clone())
                    .collect();
                let Some(hold) = resolve_matching_pending_chat_hold(
                    &before_state,
                    &hold_id_or_path,
                    host_opt.as_deref(),
                ) else {
                    return Err(format!(
                        "no active PendingChatHold matching '{}' (host={:?})",
                        hold_id_or_path, host_opt
                    ));
                };
                let updated = self
                    .broker
                    .store()
                    .release_pending_chat_hold(
                        ctx.actor,
                        &ctx.actor_id,
                        &hold.path_pattern,
                        hold.host.clone(),
                        &hold.msg_blake3,
                        before_state.revision,
                        "lead_or_operator",
                        "explicit",
                    )
                    .map_err(|e| e.to_string())?;

                let mut reopened_ids: BTreeSet<String> = before_hold_deferred
                    .into_iter()
                    .filter(|id| {
                        updated
                            .intents
                            .get(id)
                            .is_some_and(|i| i.status == IntentStatus::Open)
                    })
                    .collect();

                // Also reopen any prose-matched or execution-deferred `HoldDeferred` intents that
                // are no longer covered by any active PendingChatHold or permanent DenyRule.
                let remaining_candidates: Vec<Intent> = updated
                    .intents
                    .values()
                    .filter(|i| i.status == IntentStatus::HoldDeferred && !i.deferred_by_focus)
                    .cloned()
                    .collect();
                for mut it in remaining_candidates {
                    let latest = self
                        .broker
                        .store()
                        .read_arc()
                        .unwrap_or_else(|_| updated.clone());
                    if pending_chat_hold_reason_for_intent(&latest, &it).is_none()
                        && operator_ban_reason_for_intent(&latest, &it).is_none()
                        && !intent_has_still_active_hold_denial(&latest, &it.id)
                    {
                        let reopened_id = it.id.clone();
                        it.status = IntentStatus::Open;
                        it.deferred_by_focus = false;
                        it.hold_reason = None;
                        if self
                            .broker
                            .store()
                            .upsert_intent(ActorRole::Runtime, "release-hold", it)
                            .is_ok()
                        {
                            reopened_ids.insert(reopened_id);
                        }
                    }
                }

                let final_st = self.broker.store().read_arc().unwrap_or(updated);
                let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                    case_id: final_st.case_id.clone(),
                    revision: final_st.revision,
                });
                Ok((
                    json!({
                        "action": "release_hold",
                        "released": hold.label,
                        "hold_id": hold.id,
                        "reason": clip_utf8_bytes(&reason, 240),
                        "reopened_intent_ids": reopened_ids.into_iter().collect::<Vec<_>>(),
                        "revision": final_st.revision,
                    }),
                    None,
                ))
            }
            other => Err(format!(
                "unsupported manage_scope_ban action '{other}' (expected 'confirm_ban' or 'release_hold')"
            )),
        }
    }
}

/// Add the fixed untrusted-content marker as the outer `notice` of everything a model reads
/// from the web.
pub(super) fn wrap_intel(mut value: Value) -> Value {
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

pub(super) fn dropped_citations_hint(dropped: usize) -> String {
    format!(
        "{dropped} citation(s) were removed: their domains are outside web_intel.allowed_domains or inside excluded_domains."
    )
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

pub(super) fn violates_operator_ban_directives(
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
pub(crate) fn hard_ban_reason_in_text(
    state: &holmes_kernel::CaseState,
    text: &str,
) -> Option<String> {
    state.policy.deny_rule_mentioned_in(text).map(|rule| {
        format!(
            "Rejected by Operator Endpoint Ban: the Operator banned `{}`. The runtime refuses every request to it, so do not schedule or describe work on that path.",
            rule.label
        )
    })
}

/// Active transient `PendingChatHold` matching `target_url` (`held_by` / `holds_host`) or literally
/// mentioned in `text` (`pending_hold_mentioned_in`).
pub(crate) fn pending_hold_reason_in_text(
    state: &holmes_kernel::CaseState,
    text: &str,
    target_url: Option<&str>,
) -> Option<String> {
    let matched = target_url
        .and_then(|t| {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                return None;
            }
            url::Url::parse(trimmed)
                .ok()
                .and_then(|parsed| {
                    let host = parsed.host_str()?;
                    state.policy.held_by(host, parsed.path())
                })
                .or_else(|| state.policy.holds_host(trimmed))
        })
        .or_else(|| state.policy.pending_hold_mentioned_in(text));
    matched.map(|hold| {
        format!(
            "Rejected by Operator Endpoint Ban Hold: `{}` is under a transient PendingChatHold (awaiting confirm_ban or release_hold). Do not schedule or probe work on that path while held.",
            hold.label
        )
    })
}

pub(crate) fn pending_chat_hold_reason_for_intent(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> Option<String> {
    pending_hold_reason_in_text(
        state,
        &format!(
            "{} {} {}",
            intent.id,
            intent.title,
            intent.target.as_deref().unwrap_or("")
        ),
        intent.target.as_deref(),
    )
}

#[allow(clippy::useless_conversion)]
fn build_probe_pending_chat_hold(host: Option<String>, path_pattern: String) -> PendingChatHold {
    normalize_pending_chat_hold(PendingChatHold {
        id: String::new(),
        label: String::new(),
        host,
        path_pattern,
        reason: String::new(),
        msg_blake3: String::new(),
        msg_path_count: 1usize.try_into().unwrap_or_default(),
        is_broad_root_prefix: false,
        created_at_ms: 0,
        active: true,
    })
}

fn resolve_matching_pending_chat_hold(
    state: &CaseState,
    hold_id_or_path: &str,
    host_opt: Option<&str>,
) -> Option<PendingChatHold> {
    let q = hold_id_or_path.trim();
    if q.is_empty() {
        return None;
    }
    let q_lc = q.to_ascii_lowercase();
    let norm_path_opt = if q.starts_with('/') {
        Some(
            build_probe_pending_chat_hold(host_opt.map(ToOwned::to_owned), q.to_string())
                .path_pattern,
        )
    } else if q.starts_with("http://") || q.starts_with("https://") {
        url::Url::parse(q).ok().map(|u| {
            build_probe_pending_chat_hold(u.host_str().map(ToOwned::to_owned), u.path().to_string())
                .path_pattern
        })
    } else {
        None
    };

    let matches_query = |h: &PendingChatHold, require_exact_host: bool| -> bool {
        if !h.active {
            return false;
        }
        if let Some(qh) = host_opt {
            if require_exact_host && h.host.as_deref() != Some(qh) {
                return false;
            }
            if !require_exact_host && h.host.is_some() && h.host.as_deref() != Some(qh) {
                return false;
            }
        }
        if h.id.eq_ignore_ascii_case(&q_lc)
            || h.label.eq_ignore_ascii_case(&q_lc)
            || h.path_pattern.eq_ignore_ascii_case(&q_lc)
        {
            return true;
        }
        if let Some(ref np) = norm_path_opt {
            if h.path_pattern.eq_ignore_ascii_case(np) {
                return true;
            }
            if let Some(qh) = host_opt
                && h.label.eq_ignore_ascii_case(&format!("{qh}{np}"))
            {
                return true;
            }
        }
        false
    };

    state
        .policy
        .pending_chat_holds
        .iter()
        .find(|h| matches_query(h, true))
        .or_else(|| {
            host_opt.and_then(|_| {
                state
                    .policy
                    .pending_chat_holds
                    .iter()
                    .find(|h| matches_query(h, false))
            })
        })
        .cloned()
}

fn intent_has_still_active_hold_denial(state: &CaseState, intent_id: &str) -> bool {
    state.executions.values().any(|rec| {
        if rec.intent_id.as_deref() != Some(intent_id)
            || rec.denial_kind != Some(DenialKind::PendingChatHold)
        {
            return false;
        }
        if let Some(ref ep) = rec.endpoint
            && let Ok(parsed) = url::Url::parse(&ep.origin)
            && let Some(host) = parsed.host_str()
        {
            return state.policy.held_by(host, &ep.path).is_some();
        }
        if let Some(ref tgt) = rec.target {
            if let Ok(parsed) = url::Url::parse(tgt)
                && let Some(host) = parsed.host_str()
            {
                return state.policy.held_by(host, parsed.path()).is_some();
            }
            if state.policy.holds_host(tgt).is_some()
                || state.policy.pending_hold_mentioned_in(tgt).is_some()
            {
                return true;
            }
        }
        state
            .policy
            .pending_hold_mentioned_in(&rec.args_preview)
            .is_some()
    })
}

/// True when `record_dead_end` targets a path/host currently under a transient `PendingChatHold`
/// or cites an active intent's `DenialKind::PendingChatHold` execution.
pub(crate) fn target_or_active_intent_under_pending_hold(
    state: &CaseState,
    active_intent_id: Option<&str>,
    raw_target: &str,
    norm_target: &str,
    raw_fp: &str,
    reason: &str,
    artifact_hashes: &BTreeSet<String>,
) -> bool {
    for cand in [raw_target, norm_target] {
        let trimmed = cand.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = url::Url::parse(trimmed)
            && let Some(host) = parsed.host_str()
            && state.policy.held_by(host, parsed.path()).is_some()
        {
            return true;
        }
        if state.policy.holds_host(trimmed).is_some() {
            return true;
        }
    }
    if state
        .policy
        .pending_hold_mentioned_in(&format!("{raw_target} {norm_target} {raw_fp} {reason}"))
        .is_some()
    {
        return true;
    }
    let Some(iid) = active_intent_id else {
        return false;
    };
    let mut saw_intent_hold_denial = false;
    let mut saw_intent_succeeded_wire = false;
    for rec in state.executions.values() {
        if rec.intent_id.as_deref() != Some(iid) {
            continue;
        }
        if rec.status == ExecutionStatus::Succeeded
            && rec.denial_kind.is_none()
            && rec.endpoint.as_ref().is_some_and(|ep| ep.on_wire)
        {
            saw_intent_succeeded_wire = true;
        }
        if rec.denial_kind == Some(DenialKind::PendingChatHold) {
            saw_intent_hold_denial = true;
            if !artifact_hashes.is_empty() && !rec.artifact_hashes.is_disjoint(artifact_hashes) {
                return true;
            }
            if let Some(ref rt) = rec.target {
                let norm_rt =
                    holmes_kernel::normalize_web_origin_url(rt).unwrap_or_else(|| rt.clone());
                if rt.eq_ignore_ascii_case(raw_target)
                    || norm_rt.eq_ignore_ascii_case(norm_target)
                    || rt.starts_with(norm_target)
                {
                    return true;
                }
            }
            if let Some(ref ep) = rec.endpoint {
                let full_ep = format!("{}{}", ep.origin.trim_end_matches('/'), ep.path);
                if full_ep.eq_ignore_ascii_case(raw_target)
                    || ep.origin.eq_ignore_ascii_case(norm_target)
                    || raw_fp.contains(&ep.path)
                    || reason.contains(&ep.path)
                {
                    return true;
                }
            }
        }
    }
    saw_intent_hold_denial && !saw_intent_succeeded_wire
}

/// Typed `DenialKind::PendingChatHold` settlement check (zero error-string parsing!):
/// returns `true` when the intent has `0` live proposed findings AND either:
/// - its own `intent.target` / title is currently held by an active `PendingChatHold`, OR
/// - it experienced `>= 1` `DenialKind::PendingChatHold` denial and `0` non-denied on-wire `Succeeded` HTTP probes.
pub(crate) fn intent_should_settle_as_hold_deferred(
    state: &CaseState,
    intent: &Intent,
    actor_id: &str,
    attempt_start_rev: Option<u64>,
    extra_proposed_fids: Option<&BTreeSet<String>>,
) -> bool {
    let has_hold_denial = state.executions.values().any(|rec| {
        rec.intent_id.as_deref() == Some(intent.id.as_str())
            && rec.denial_kind == Some(DenialKind::PendingChatHold)
    });
    let own_target_held = pending_chat_hold_reason_for_intent(state, intent).is_some();
    if !has_hold_denial && !own_target_held {
        return false;
    }

    let intent_artifact_hashes: BTreeSet<String> = state
        .executions
        .values()
        .filter(|rec| rec.intent_id.as_deref() == Some(intent.id.as_str()))
        .flat_map(|rec| rec.artifact_hashes.iter().cloned())
        .chain(intent.evidence_artifact_hashes.iter().cloned())
        .collect();
    let min_rev = attempt_start_rev.unwrap_or(intent.updated_at_revision);
    let has_proposed_finding = extra_proposed_fids.is_some_and(|ids| {
        ids.iter().any(|fid| {
            state
                .findings
                .get(fid)
                .is_some_and(|f| f.status != FindingStatus::Rejected)
        })
    }) || state.findings.values().any(|f| {
        if f.status == FindingStatus::Rejected {
            return false;
        }
        let proposed_in_attempt = !actor_id.is_empty()
            && ((f.proposed_by == actor_id && f.proposed_at_revision >= min_rev)
                || f.instances.iter().any(|inst| {
                    inst.proposed_by == actor_id && inst.proposed_at_revision >= min_rev
                }));
        let cites_intent_artifacts = !intent_artifact_hashes.is_empty()
            && (!f.artifact_hashes.is_disjoint(&intent_artifact_hashes)
                || f.instances
                    .iter()
                    .any(|inst| !inst.artifact_hashes.is_disjoint(&intent_artifact_hashes)));
        proposed_in_attempt || cites_intent_artifacts
    });
    if has_proposed_finding {
        return false;
    }

    if own_target_held {
        return true;
    }
    let has_succeeded_wire_http = state.executions.values().any(|rec| {
        rec.intent_id.as_deref() == Some(intent.id.as_str())
            && rec.status == ExecutionStatus::Succeeded
            && rec.denial_kind.is_none()
            && rec.endpoint.as_ref().is_some_and(|ep| ep.on_wire)
    });
    has_hold_denial && !has_succeeded_wire_http
}

/// Why an intent is covered by an operator ban: a topic ban (captcha keywords in its
/// id/title) or a hard deny rule named in its id/title/target. The description is
/// deliberately excluded — handoff packets legitimately say "do not touch `/banned`".
pub(crate) fn operator_ban_reason_for_intent(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> Option<String> {
    if super::cognition::contains_hard_captcha_solver_library(&format!(
        "{} {}",
        intent.title, intent.description
    )) {
        return Some(
            "Platform Anti-CAPTCHA Hard Gate: CAPTCHA/Turnstile OCR or solver intents are prohibited; pivot to captcha-free APIs or Operator credential injection."
                .into(),
        );
    }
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

pub(super) const BAN_CUES: &[&str] = &[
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

pub(super) const NON_BAN_NEGATION_PATTERNS: &[&str] = &[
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

pub(super) fn normalize_chat_ban_input(raw: &str) -> String {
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

pub(super) fn strip_trailing_tag_question(raw: &str) -> &str {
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

pub(super) fn mask_urls_and_paths_for_prose_check(clause: &str) -> String {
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

pub(super) fn prose_has_rate_limit_cue(prose_lc: &str) -> bool {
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

pub(super) fn is_genuine_ban_clause(raw_clause: &str) -> bool {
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

pub(super) fn is_coordinate_target_continuation(fragment: &str) -> bool {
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
pub(super) fn ban_clauses(message: &str) -> Vec<String> {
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
pub(super) fn extract_ban_targets(clause: &str) -> Vec<(Option<String>, String)> {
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
        let preceded_by_token_char =
            i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'>');
        if bytes[i] != b'/'
            || preceded_by_token_char
            || i + 1 >= bytes.len()
            || !starts_segment(bytes[i + 1])
        {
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
        // Skip entire templated `/api/v2/<id>/refund` token rather than truncating to `/api/v2` or `/refund` (#77.2)!
        if bytes.get(j..j + 2) == Some(b"/<") || bytes.get(j) == Some(&b'<') {
            let mut skip = j + 1;
            while skip < bytes.len()
                && !bytes[skip].is_ascii_whitespace()
                && !matches!(bytes[skip], b'\'' | b'"' | b'`' | b'(' | b')' | b',' | b';')
            {
                skip += 1;
            }
            i = skip;
            continue;
        }
        let mut end = j;
        while end > start + 1 && matches!(bytes[end - 1], b'.' | b'/') {
            end -= 1;
        }
        let token = &scrubbed[start..end];
        if token.len() >= 2 && token != "/" {
            targets.push((None, token.to_string()));
        }
        i = j;
    }
    targets
}

/// Both multi-segment (`/sso/sendSms`) and single-segment (`/admin`, `/graphql`, `/pay`, `/api`)
/// endpoint paths named in operator negative-scope chat are captured as `PendingChatHold`.
pub(super) fn is_specific_enough_for_chat(_host: Option<&str>, pattern: &str) -> bool {
    pattern.len() >= 2 && pattern != "/"
}

/// Detect target-less, non-interrogative global emergency pause directives in Operator chat
/// (e.g. `"暂停"`, `"先停一下"`, `"停止所有测试"`, `"pause testing"`, `"stop all testing"`),
/// returning the matched directive phrase while rejecting questions, negations (`"不要停止"` /
/// `"don't stop"`), topic-scoped remarks (CAPTCHA), and any message bearing a URL or `/path`.
pub fn detect_targetless_emergency_pause_chat(message: &str) -> Option<String> {
    let stripped = strip_trailing_tag_question(message.trim());
    if stripped.is_empty()
        || stripped.ends_with('?')
        || stripped.ends_with('？')
        || message.contains('/')
        || !extract_ban_targets(message).is_empty()
    {
        return None;
    }
    let lc = stripped.to_ascii_lowercase();
    if NON_BAN_NEGATION_PATTERNS.iter().any(|p| lc.contains(p)) {
        return None;
    }
    const ANTI_PAUSE_OR_INTERROGATIVE_PATTERNS: &[&str] = &[
        "不要停止",
        "别停止",
        "不用停止",
        "无需停止",
        "不必停止",
        "不要停",
        "别停",
        "不用停",
        "不必停",
        "不要暂停",
        "别暂停",
        "不用暂停",
        "无需暂停",
        "不必暂停",
        "未暂停",
        "没暂停",
        "没有暂停",
        "并未暂停",
        "要不要",
        "是否",
        "能不能",
        "可不可以",
        "为什么暂停",
        "怎么暂停",
        "何时暂停",
        "don't stop",
        "dont stop",
        "do not stop",
        "don't pause",
        "dont pause",
        "do not pause",
        "don't halt",
        "do not halt",
        "don't hold",
        "do not hold",
        "never stop",
        "never pause",
        "not stop",
        "not pause",
        "without stopping",
        "without pausing",
        "why pause",
        "how to pause",
        "should we pause",
        "can we pause",
        "captcha",
        "验证码",
        "图形码",
        "滑块",
        "turnstile",
        "recaptcha",
        "hcaptcha",
    ];
    if ANTI_PAUSE_OR_INTERROGATIVE_PATTERNS
        .iter()
        .any(|p| lc.contains(p))
    {
        return None;
    }

    const ZH_EXACT_PAUSES: &[&str] = &[
        "暂停",
        "停",
        "停下",
        "停下来",
        "停止",
        "停一停",
        "全部停止",
        "全部暂停",
        "全停",
        "都停下",
        "停止所有",
        "暂停所有",
        "停止测试",
        "暂停测试",
        "停止任务",
        "暂停任务",
        "停止所有测试",
        "停止全部测试",
        "暂停所有测试",
        "暂停全部测试",
        "停止所有任务",
        "暂停所有任务",
        "别测了",
        "不要测了",
        "不测了",
        "停止发包",
        "暂停发包",
        "停止扫描",
        "暂停扫描",
    ];
    const EN_EXACT_PAUSES: &[&str] = &[
        "pause",
        "stop",
        "hold",
        "halt",
        "pause testing",
        "pause all",
        "pause all testing",
        "pause the mission",
        "pause mission",
        "stop testing",
        "stop all",
        "stop all testing",
        "stop the mission",
        "stop mission",
        "hold testing",
        "hold all",
        "hold all testing",
        "hold the mission",
        "hold mission",
        "emergency stop",
        "emergency pause",
        "abort testing",
        "halt testing",
        "halt all testing",
    ];

    for raw_clause in stripped.split(['，', ',', '。', ';', '；', '\n', '！', '!', '.']) {
        let clause = raw_clause
            .trim()
            .trim_matches(['\'', '"', '`', '“', '”', '‘', '’', '~', '～']);
        if clause.is_empty() || clause.ends_with('?') || clause.ends_with('？') {
            continue;
        }
        // Normalize Chinese clause by stripping polite/temporal wrappers.
        let mut zh = clause.trim();
        loop {
            let prev = zh;
            for pfx in [
                "请", "麻烦", "帮我", "立刻", "马上", "立即", "现在", "赶紧", "先", "暂时",
            ] {
                if let Some(rest) = zh.strip_prefix(pfx) {
                    zh = rest.trim();
                }
            }
            for sfx in ["一下", "一会", "一会儿", "吧", "哈", "啊", "了", "先"] {
                if let Some(rest) = zh.strip_suffix(sfx) {
                    zh = rest.trim();
                }
            }
            if zh == prev {
                break;
            }
        }
        if ZH_EXACT_PAUSES.contains(&zh) {
            return Some(clause.to_string());
        }

        // Normalize English clause by collapsing ASCII whitespace and stripping polite/temporal wrappers.
        let collapsed = clause
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let mut en = collapsed.as_str();
        loop {
            let prev = en;
            for pfx in ["please ", "immediately ", "right now ", "now ", "first "] {
                if let Some(rest) = en.strip_prefix(pfx) {
                    en = rest.trim();
                }
            }
            for sfx in [
                " please",
                " right now",
                " immediately",
                " for a moment",
                " for a second",
                " for a bit",
                " for now",
                " a moment",
                " a second",
                " a bit",
                " now",
            ] {
                if let Some(rest) = en.strip_suffix(sfx) {
                    en = rest.trim();
                }
            }
            if en == prev {
                break;
            }
        }
        if EN_EXACT_PAUSES.contains(&en) {
            return Some(clause.to_string());
        }
    }
    None
}

fn maybe_trigger_emergency_pause_from_chat(broker: &RuntimeBroker, state: &CaseState) {
    if state.operational_state != CaseOperationalState::Active {
        return;
    }
    // Determine which Operator chat messages were appended AFTER the latest lifecycle transition
    // (`CasePaused | CaseResumed | CaseReopened | CaseStopped`) so resuming a Case never re-pauses
    // on an older emergency-pause message!
    let entries = broker.store().read_events_since(0).unwrap_or_default();
    let last_lifecycle_idx = entries.iter().rposition(|e| {
        matches!(
            e.event,
            Event::CasePaused { .. }
                | Event::CaseResumed { .. }
                | Event::CaseReopened { .. }
                | Event::CaseStopped { .. }
        )
    });
    let post_lifecycle_serialized: Option<Vec<String>> = last_lifecycle_idx.map(|idx| {
        entries[idx + 1..]
            .iter()
            .filter_map(|e| serde_json::to_string(&e.event).ok())
            .collect()
    });

    let mut candidate_msg: Option<&ChatMessage> = None;
    for msg in state.chat_messages.iter().rev().take(24) {
        if msg.role == ChatRole::System
            && msg.content.contains("⏸️")
            && msg.content.contains("紧急暂停")
        {
            break;
        }
        if msg.role != ChatRole::Operator {
            continue;
        }
        if let Some(ref post_jsons) = post_lifecycle_serialized {
            let id_needle = format!("\"id\":\"{}\"", msg.id);
            if !post_jsons.iter().any(|s| s.contains(&id_needle)) {
                break;
            }
        }
        if detect_targetless_emergency_pause_chat(&msg.content).is_some() {
            candidate_msg = Some(msg);
            break;
        }
    }

    let Some(msg) = candidate_msg else {
        return;
    };
    let pause_reason = format!(
        "Operator chat emergency pause: {}",
        clip_utf8_bytes(&msg.content, 160)
    );
    if let Ok(updated) = broker.store().append_latest(
        ActorRole::Operator,
        "operator",
        Event::CasePaused {
            reason: pause_reason,
        },
    ) {
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        let notice = ChatMessage {
            id: format!("msg-{}", &Uuid::new_v4().simple().to_string()[..12]),
            role: ChatRole::System,
            content: format!(
                "⏸️ 已根据对话指令触发全局紧急暂停 (CasePaused): `{}`。在途请求与后续调度已立即挂起；点击「继续 (Resume)」即可恢复运行。",
                clip_utf8_bytes(&msg.content, 120)
            ),
            steering: false,
            timestamp_ms: now_ms(),
            artifact_hashes: BTreeSet::new(),
        };
        if let Ok(st_chat) =
            broker
                .store()
                .record_chat(ActorRole::Runtime, "ban-sync", notice.clone())
        {
            let _ = broker.events().send(RuntimeEvent::ChatMessage {
                case_id: st_chat.case_id.clone(),
                message: notice,
            });
        }
    }
}

/// Register endpoint paths named in operator negative-scope chat messages as `0ms` transient
/// `PendingChatHold` gates (and trigger immediate `CasePaused` on target-less emergency pause chat).
/// Returns the `PendingChatHold` labels newly registered on this call.
#[allow(clippy::useless_conversion)]
pub fn sync_operator_ban_rules(broker: &RuntimeBroker) -> Vec<String> {
    let Ok(state) = broker.store().read_arc() else {
        return Vec::new();
    };
    maybe_trigger_emergency_pause_from_chat(broker, &state);

    let Ok(state) = broker.store().read_arc() else {
        return Vec::new();
    };
    let mut candidates: Vec<PendingChatHold> = Vec::new();
    for msg in state
        .chat_messages
        .iter()
        .rev()
        .filter(|m| m.role == ChatRole::Operator)
        .take(24)
    {
        let msg_blake3 = blake3::hash(msg.content.as_bytes()).to_hex().to_string();
        let mut per_msg_holds: Vec<PendingChatHold> = Vec::new();
        for clause in ban_clauses(&msg.content) {
            for (host_opt, path) in extract_ban_targets(&clause) {
                let hold = normalize_pending_chat_hold(PendingChatHold {
                    id: String::new(),
                    label: String::new(),
                    host: host_opt,
                    path_pattern: path,
                    reason: format!("Operator: {}", clip_utf8_bytes(&clause, 200)),
                    msg_blake3: msg_blake3.clone(),
                    msg_path_count: 1usize.try_into().unwrap_or_default(),
                    is_broad_root_prefix: false,
                    created_at_ms: msg.timestamp_ms,
                    active: true,
                });
                let pattern = hold.path_pattern.clone();
                if !is_specific_enough_for_chat(hold.host.as_deref(), &pattern)
                    || per_msg_holds
                        .iter()
                        .any(|c| c.host == hold.host && c.path_pattern == pattern)
                {
                    continue;
                }
                let label = match &hold.host {
                    Some(h) => format!("{h}{pattern}"),
                    None => pattern.clone(),
                };
                let broad = is_broad_root_ban_prefix(&pattern);
                per_msg_holds.push(PendingChatHold {
                    id: sanitize_slug_id(&label, "hold"),
                    label,
                    is_broad_root_prefix: broad,
                    ..hold
                });
            }
        }
        let total_targets_in_msg = per_msg_holds.len();
        for mut hold in per_msg_holds {
            hold.msg_path_count = total_targets_in_msg.try_into().unwrap_or_default();
            if !candidates
                .iter()
                .any(|c| c.host == hold.host && c.path_pattern == hold.path_pattern)
            {
                candidates.push(hold);
            }
        }
    }
    drop(state);

    let mut registered = Vec::new();
    let mut registered_details = Vec::new();
    for hold in candidates {
        for _ in 0..5 {
            let Ok(rev) = broker.store().read_arc().map(|s| s.revision) else {
                break;
            };
            match broker
                .store()
                .add_pending_chat_hold_from_chat(rev, hold.clone())
            {
                Ok(Some(updated)) => {
                    let _ = broker.events().send(RuntimeEvent::CaseUpdated {
                        case_id: updated.case_id.clone(),
                        revision: updated.revision,
                    });
                    registered.push(hold.label.clone());
                    registered_details.push(format!(
                        "`{}` (host={}, path={}{})",
                        hold.label,
                        hold.host.as_deref().unwrap_or("*"),
                        hold.path_pattern,
                        if hold.is_broad_root_prefix {
                            ", broad_root_prefix=true"
                        } else {
                            ""
                        }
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
                "⏸️ 已登记快速暂挂门禁 (PendingChatHold): {}。运行时已即时暂挂发往这些路径的请求并将相关待执行任务转入 HoldDeferred；可由主控或操作员通过 `manage_scope_ban` / 控制台确认永久禁令 (confirm_ban) 或解除暂挂 (release_hold)。",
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
/// 2) Auto-prunes `Open` / non-focus `HoldDeferred` intents covered by permanent `DenyRule`s or
///    anti-CAPTCHA / churn directives, while deferring `Open` intents covered by transient
///    `PendingChatHold`s into `IntentStatus::HoldDeferred` (`deferred_by_focus = false`);
/// 3) Auto-boosts `Open` intents linked to active Operator `Goal`s (`goal-*`) to `priority >= 450`.
pub fn enforce_hygiene_and_operator_bans_on_open_queue(broker: &RuntimeBroker) {
    // Endpoint paths named in operator ban messages become `PendingChatHold`s first (and
    // target-less emergency pause chat triggers `CasePaused`), so the sweep below can act on them.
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

    let sweep_intents: Vec<Intent> = state
        .intents
        .values()
        .filter(|i| {
            i.status == IntentStatus::Open
                || (i.status == IntentStatus::HoldDeferred && !i.deferred_by_focus)
        })
        .cloned()
        .collect();

    for mut it in sweep_intents {
        let was_open = it.status == IntentStatus::Open;
        let is_captcha_solver = super::cognition::contains_hard_captcha_solver_library(&format!(
            "{} {}",
            it.title, it.description
        ));
        let permanent_prune_reason = if was_open {
            detect_retest_promote_churn_intent(&it.id, &it.title, &it.description)
                .or_else(|| operator_ban_reason_for_intent(&state, &it))
        } else {
            operator_ban_reason_for_intent(&state, &it)
        };
        if let Some(reason) = permanent_prune_reason {
            if is_captcha_solver {
                let surf = it
                    .target
                    .clone()
                    .or_else(|| state.targets.keys().next().cloned())
                    .unwrap_or_else(|| "auth_captcha_gate".into());
                let _ = broker.store().upsert_blocked_edge(
                    ActorRole::Runtime,
                    "queue-hygiene",
                    holmes_kernel::BlockedEdge {
                        surface_key: clip_utf8_bytes(&surf, 512),
                        required_capability: "auth_session".into(),
                        reason: clip_utf8_bytes(&reason, 500),
                        credential_epoch: state.credential_epoch,
                        waived: false,
                    },
                );
            }
            it.status = IntentStatus::Pruned;
            it.deferred_by_focus = false;
            it.hold_reason = None;
            it.prune_reason = Some(clip_utf8_bytes(&reason, 240));
            let _ = broker
                .store()
                .upsert_intent(ActorRole::Runtime, "queue-hygiene", it);
            continue;
        }
        if !was_open {
            continue;
        }
        if let Some(hold_reason) = pending_chat_hold_reason_for_intent(&state, &it) {
            it.status = IntentStatus::HoldDeferred;
            it.deferred_by_focus = false;
            it.hold_reason = Some(clip_utf8_bytes(&hold_reason, 240));
            let _ = broker
                .store()
                .upsert_intent(ActorRole::Runtime, "queue-hygiene", it);
            continue;
        }
        if was_open
            && it.created_by_role != Some(ActorRole::Operator)
            && it.system1_origin.is_none()
            && it.priority > 25
            && it.priority < 260
            && is_census_or_sweep_intent(it.kind, &it.id, &it.title, &it.description)
        {
            it.priority = 25;
            let _ = broker
                .store()
                .upsert_intent(ActorRole::Runtime, "queue-hygiene", it);
        }
    }
}
