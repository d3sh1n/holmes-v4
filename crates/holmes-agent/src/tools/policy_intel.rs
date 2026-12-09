//! Operator natural-language ban enforcement, external web intel (`#90`), Mind Palace, and Estate Graph.

use super::browser_auth::merge_and_normalize_auth_profiles_value;
use super::cognition::detect_census_or_retest_churn_intent;
use super::{
    ToolContext, ToolExecutor, clip_utf8_bytes, now_ms, opt_str, opt_str_vec, req_str,
    sanitize_slug_id,
};
use crate::web_intel::{
    MAX_FOCUS_TOPIC_BYTES, MAX_SEARCH_QUERY_BYTES, UNTRUSTED_INTEL_MARKER, WebIntelError,
    WebSearchRequest, filter_citations,
};
use holmes_kernel::{
    ActorRole, CaseState, ChatMessage, ChatRole, DenyRule, ExecutionStatus, Intent, IntentStatus,
    MindPalaceSearchQuery, MindPalaceStore, WebIntelUsage,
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
            other => Err(format!("unknown tool '{other}'")),
        }
    }

    pub(super) fn execute_query_estate_graph(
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
pub(super) fn hard_ban_reason_in_text(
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

/// Why an intent is covered by an operator ban: a topic ban (captcha keywords in its
/// id/title) or a hard deny rule named in its id/title/target. The description is
/// deliberately excluded — handoff packets legitimately say "do not touch `/banned`".
pub(crate) fn operator_ban_reason_for_intent(
    state: &holmes_kernel::CaseState,
    intent: &Intent,
) -> Option<String> {
    if super::cognition::is_prohibited_captcha_solver_text(&format!(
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
pub(super) fn is_specific_enough_for_chat(host: Option<&str>, pattern: &str) -> bool {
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
                && state.is_operator_or_lead_goal(&g.id)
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
        let is_captcha_solver = super::cognition::is_prohibited_captcha_solver_text(&format!(
            "{} {}",
            it.title, it.description
        ));
        if let Some(reason) =
            detect_census_or_retest_churn_intent(&it.id, &it.title, &it.description)
                .or_else(|| operator_ban_reason_for_intent(&state, &it))
        {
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
            it.prune_reason = Some(clip_utf8_bytes(&reason, 240));
            let _ = broker
                .store()
                .upsert_intent(ActorRole::Runtime, "queue-hygiene", it);
            continue;
        }
        if it.priority < 450
            && active_custom_goal_ids.iter().any(|gid| {
                it.goal_id.as_deref() == Some(gid.as_str())
                    || it.description.contains(gid)
                    || it.title.contains(gid)
            })
        {
            it.priority = 450;
            let _ = broker
                .store()
                .upsert_intent(ActorRole::Runtime, "queue-hygiene", it);
        }
    }
}
