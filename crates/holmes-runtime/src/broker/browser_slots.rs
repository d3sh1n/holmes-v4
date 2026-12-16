//! Headless browser rendering, fast-path non-HTML probing, and multi-slot CDP replay/dual-request wrappers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use holmes_kernel::{
    ActorRole, CaseState, DenialKind, EndpointSignal, ExecutionRecord, ExecutionStatus,
    RiskActionClass,
};
use url::Url;
use uuid::Uuid;

use super::http_client::{denied_observation_with_state, wire_observation_with_state};
use super::{
    HttpProbeRequest, HttpProbeResponse, MAX_HTTP_CAPTURE_BYTES, RuntimeBroker,
    detect_binary_response, operator_ban_error, pending_chat_hold_error,
    read_bounded_response_body, resolve_and_validate_target_addrs_with_proxy,
};
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

impl RuntimeBroker {
    /// Render a scope-validated Web/SPA page via local headless Chromium/Chrome (`--headless=new --dump-dom`),
    /// routing all browser navigations & subresources through the Case `EgressProxy` (#29) and resolving
    /// the browser binary strictly from `<platform_root>` (never inside writable `workspace/`, #30).
    pub async fn browser_render(
        &self,
        actor: ActorRole,
        actor_id: &str,
        url_str: &str,
        wait_ms: u64,
    ) -> Result<HttpProbeResponse> {
        self.browser_render_with_headers(actor, actor_id, url_str, wait_ms, &BTreeMap::new())
            .await
    }

    /// Render a scope-validated Web/SPA page with optional origin-scoped request headers (`#88`
    /// authenticated `BrowserCheck`), injecting credentials strictly for `url_str`'s origin while
    /// routing every hop through the Case `EgressProxy`.
    pub async fn browser_render_with_headers(
        &self,
        actor: ActorRole,
        actor_id: &str,
        url_str: &str,
        wait_ms: u64,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<HttpProbeResponse> {
        let state = self.ensure_runnable(actor)?;
        let parsed = Url::parse(url_str)
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{url_str}': {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(RuntimeError::Denied(
                "only http/https URLs are supported".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?
            .to_string();
        let port = parsed.port_or_known_default();
        let canonical_url = parsed.as_str().to_string();
        let pattern_key = format!("BROWSER_RENDER {canonical_url}");
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            let err = operator_ban_error(rule);
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation_with_state(
                Some(&state),
                &denied_id,
                "GET",
                &parsed,
                None,
                &BTreeMap::new(),
                None,
                None,
                actor,
            );
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "browser_render".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
                denial_kind: Some(DenialKind::HardDenyRule),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }
        if let Some(hold) = state.policy.held_by(&host, parsed.path()) {
            let err = pending_chat_hold_error(hold);
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation_with_state(
                Some(&state),
                &denied_id,
                "GET",
                &parsed,
                None,
                &BTreeMap::new(),
                None,
                None,
                actor,
            );
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "browser_render".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: None,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
                denial_kind: Some(DenialKind::PendingChatHold),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }
        if !state.is_network_in_scope(&host, port) {
            return Err(RuntimeError::Denied(format!(
                "browser_render target '{host}' is out of Case Scope"
            )));
        }
        let up_cfg = self.effective_upstream_proxy_config_checked(&state)?;
        let target_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let initial_addrs = resolve_and_validate_target_addrs_with_proxy(
            &state,
            &host,
            target_port,
            &self.dns_overrides,
            up_cfg.as_ref(),
        )
        .await?;

        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
        self.enforce_risk_gate(
            &state,
            &exec_id,
            actor,
            actor_id,
            None,
            RiskActionClass::NetworkRead,
            Some(host.clone()),
            &pattern_key,
            &pattern_key,
            true,
        )
        .await?;

        // Re-read fresh Case state after approval wait (#53.6).
        let state = self.ensure_runnable(actor)?;
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            return Err(operator_ban_error(rule));
        }
        if let Some(hold) = state.policy.held_by(&host, parsed.path()) {
            return Err(pending_chat_hold_error(hold));
        }
        if !state.is_network_in_scope(&host, port) {
            return Err(RuntimeError::Denied(format!(
                "browser_render target '{host}' is no longer in Case Scope"
            )));
        }

        let sanitized_extra: BTreeMap<String, String> = extra_headers
            .iter()
            .filter_map(|(k, v)| {
                let ck: String = k
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                let cv: String = v
                    .chars()
                    .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                    .collect();
                (!ck.trim().is_empty() && !cv.trim().is_empty()).then_some((ck, cv))
            })
            .collect();

        // #94 Item 5: Pre-flight HTTP Content-Type fast-path BEFORE locating or spawning headless
        // Chrome! Non-HTML/XHTML/SVG endpoints (`application/json`, `text/plain`, binary, etc.)
        // short-circuit immediately (< 1s) even on hosts without Chromium installed, persisting a
        // target-measured `application/vnd.holmes.http+json` artifact.
        let started_at_ms = now_ms();
        let started_inst = Instant::now();
        if let Some(fast_resp) = self
            .try_browser_render_non_html_fast_path(
                &state,
                actor,
                actor_id,
                &exec_id,
                &parsed,
                &host,
                &canonical_url,
                &pattern_key,
                &initial_addrs,
                &sanitized_extra,
                started_at_ms,
                started_inst,
            )
            .await?
        {
            return Ok(fast_resp);
        }

        // Route headless Chromium through the Case `EgressProxy` (`<-loopback>` disables Chrome's
        // default loopback/link-local bypass) via `BrowserManager` ephemeral `BrowserContext` (#93):
        // `--use-mock-keychain` + `--password-store=basic` are always enforced, and `sanitized_extra`
        // headers are injected strictly onto `canonical_url`'s normalized Web Origin via CDP `Fetch` (#89).
        let egress_proxy_url = self.ensure_proxy().await?;
        let budget = wait_ms.clamp(250, 12_000);
        let mut origin_pinned_headers = BTreeMap::new();
        if !sanitized_extra.is_empty()
            && let Some(norm_orig) = crate::vault::normalize_origin_entry(&canonical_url)
        {
            origin_pinned_headers.insert(norm_orig, sanitized_extra.clone());
        }

        let slot = self
            .browser_manager
            .create_ephemeral_slot("render", &egress_proxy_url, origin_pinned_headers)
            .await?;

        let render_res: Result<(
            String,
            Option<String>,
            Vec<crate::browser::CapturedJsDialog>,
        )> = async {
            let nav = slot.navigate(&canonical_url, budget).await?;
            let final_u = nav
                .get("url")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned);
            let dom = slot.outer_html().await?;
            let dialogs = slot.dialogs();
            Ok((dom, final_u, dialogs))
        }
        .await;

        let slot_blocked_kind = slot.last_blocked_denial_kind();
        let _ = slot.close().await;

        let (dom, final_url, dialogs) = match render_res {
            Ok(v) => v,
            Err(RuntimeError::Denied(msg)) => {
                let denial_kind = slot_blocked_kind.unwrap_or_else(|| {
                    if state.policy.denied_by(&host, parsed.path()).is_some() {
                        DenialKind::HardDenyRule
                    } else if state.policy.held_by(&host, parsed.path()).is_some() {
                        DenialKind::PendingChatHold
                    } else if !state.is_network_in_scope(&host, port) {
                        DenialKind::OutOfScope
                    } else {
                        DenialKind::RiskGateDenied
                    }
                });
                let err = RuntimeError::Denied(msg);
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "browser_render".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms,
                    finished_at_ms: Some(now_ms()),
                    intent_id: None,
                    error: Some(err.to_string()),
                    endpoint: None,
                    intel_usage: None,
                    denial_kind: Some(denial_kind),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
            Err(err) => return Err(err),
        };

        let dom_len = dom.len();
        let capture = serde_json::json!({
            "url": canonical_url,
            "final_url": final_url,
            "engine": "native-cdp-cft",
            "virtual_time_budget_ms": budget,
            "dialogs": dialogs,
            "rendered_dom": dom,
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.dom+json",
            format!("DOM {url_str}"),
            &serde_json::to_vec_pretty(&capture)?,
        )?;
        let updated = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "browser_render".into(),
            target: Some(host),
            args_preview: pattern_key,
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: None,
            error: None,
            endpoint: None,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })?;
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_inst.elapsed().as_millis() as u64,
        });

        Ok(HttpProbeResponse {
            execution_id: exec_id,
            status: 200,
            final_url,
            redirect_location: None,
            headers: BTreeMap::from([("content-type".into(), "text/html".into())]),
            set_cookies: Vec::new(),
            is_binary: false,
            body_preview: dom.chars().take(16_000).collect(),
            body_len: dom_len,
            artifact_hash: meta.hash,
            waf_warning: None,
            soft_404_hint: None,
        })
    }

    /// Native `browser_replay` execution inside `RuntimeBroker`: resolves captured event from `slot`,
    /// merges live origin-scoped cookies, and executes through `http_request` (enforcing Case Scope,
    /// `denied_by`, DNS SSRF, and `Risk Gate #1` `NetworkRead`/`NetworkWrite`).
    pub async fn browser_replay(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        slot_name: &str,
        event_id: &str,
        overrides: crate::browser::ReplayOverrides,
    ) -> Result<serde_json::Value> {
        let state = self.ensure_runnable(actor)?;
        let slot = self
            .browser_manager
            .get_slot(slot_name)
            .await
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "browser slot '{slot_name}' is not active — call `browser_launch` first"
                ))
            })?;

        let resolved = slot.resolve_replay(event_id, &overrides)?;
        let validated_url = self
            .validate_effective_url_target(&state, &resolved.url)
            .await?;

        let mut headers = resolved.headers;
        if !headers.keys().any(|k| k.eq_ignore_ascii_case("cookie")) {
            let cookies = extract_slot_origin_cookies(&slot, &validated_url).await;
            if !cookies.is_empty() {
                headers.insert("Cookie".into(), cookies);
            }
        }

        let probe = self
            .http_request(
                actor,
                actor_id,
                HttpProbeRequest {
                    method: resolved.method.clone(),
                    url: validated_url.as_str().to_string(),
                    headers,
                    body: resolved.body,
                    timeout_secs: Some(30),
                    intent_id,
                    session_slot: Some(format!("browser:{slot_name}")),
                    follow_redirects: false,
                    auth_role: Some(format!(
                        "browser_{}",
                        crate::browser::sanitize_slot_name(slot_name)
                    )),
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await?;

        Ok(serde_json::json!({
            "ok": true,
            "slot": slot_name,
            "source_event": resolved.resolved_event_id,
            "method": resolved.method,
            "url": validated_url.as_str(),
            "status": probe.status,
            "headers": probe.headers,
            "body_preview": probe.body_preview,
            "body_len": probe.body_len,
            "artifact_hash": probe.artifact_hash,
            "execution_id": probe.execution_id,
        }))
    }

    /// Native `browser_request_dual` execution inside `RuntimeBroker`: compares the same HTTP request
    /// across `slot_a` and `slot_b` (or `"anon"`), enforcing Case Scope, `denied_by`, and `Risk Gate #1`.
    #[allow(clippy::too_many_arguments)]
    pub async fn browser_request_dual(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        slot_a_name: &str,
        slot_b_name: &str,
        method: &str,
        url_str: &str,
        extra_headers: BTreeMap<String, String>,
        body: Option<String>,
    ) -> Result<serde_json::Value> {
        let state = self.ensure_runnable(actor)?;
        let validated_url = self.validate_effective_url_target(&state, url_str).await?;
        let method_upper = method.trim().to_ascii_uppercase();

        let slot_a = self
            .browser_manager
            .get_slot(slot_a_name)
            .await
            .ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "browser `slot_a` '{slot_a_name}' is not active — call `browser_launch` first"
                ))
            })?;
        let slot_a_bus = format!(
            "browser:{}",
            crate::browser::sanitize_slot_name(slot_a_name)
        );
        let hdrs_a = build_slot_request_headers(
            &slot_a,
            &validated_url,
            &extra_headers,
            Some((&self.session_bus, &slot_a_bus, state.credential_epoch)),
        )
        .await;

        let is_b_anon = matches!(
            slot_b_name.trim().to_ascii_lowercase().as_str(),
            "anon" | "anonymous" | "none" | "unauth"
        );
        let hdrs_b = if is_b_anon {
            let mut stripped = extra_headers.clone();
            stripped.retain(|k, _| {
                !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "cookie" | "authorization" | "x-api-key" | "x-auth-token"
                )
            });
            stripped
        } else if let Some(slot_b) = self.browser_manager.get_slot(slot_b_name).await {
            let slot_b_bus = format!(
                "browser:{}",
                crate::browser::sanitize_slot_name(slot_b_name)
            );
            build_slot_request_headers(
                &slot_b,
                &validated_url,
                &extra_headers,
                Some((&self.session_bus, &slot_b_bus, state.credential_epoch)),
            )
            .await
        } else {
            return Err(RuntimeError::Denied(format!(
                "browser `slot_b` '{slot_b_name}' is not active (pass `slot_b=\"anon\"` for unauthenticated comparison or launch `{slot_b_name}` first)"
            )));
        };

        let resp_a = self
            .http_request(
                actor,
                actor_id,
                HttpProbeRequest {
                    method: method_upper.clone(),
                    url: validated_url.as_str().to_string(),
                    headers: hdrs_a,
                    body: body.clone(),
                    timeout_secs: Some(30),
                    intent_id: intent_id.clone(),
                    session_slot: Some(format!("browser:{slot_a_name}")),
                    follow_redirects: false,
                    auth_role: Some(format!(
                        "browser_{}",
                        crate::browser::sanitize_slot_name(slot_a_name)
                    )),
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await?;

        let resp_b = self
            .http_request(
                actor,
                actor_id,
                HttpProbeRequest {
                    method: method_upper.clone(),
                    url: validated_url.as_str().to_string(),
                    headers: hdrs_b,
                    body,
                    timeout_secs: Some(30),
                    intent_id,
                    session_slot: Some(format!("browser:{slot_b_name}")),
                    follow_redirects: false,
                    auth_role: Some(if is_b_anon {
                        "anon".into()
                    } else {
                        format!(
                            "browser_{}",
                            crate::browser::sanitize_slot_name(slot_b_name)
                        )
                    }),
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                },
            )
            .await?;

        Ok(serde_json::json!({
            "ok": true,
            "method": method_upper,
            "url": validated_url.as_str(),
            "slot_a": {
                "slot": slot_a_name,
                "status": resp_a.status,
                "body_len": resp_a.body_len,
                "body_preview": resp_a.body_preview,
                "artifact_hash": resp_a.artifact_hash,
            },
            "slot_b": {
                "slot": slot_b_name,
                "status": resp_b.status,
                "body_len": resp_b.body_len,
                "body_preview": resp_b.body_preview,
                "artifact_hash": resp_b.artifact_hash,
            },
            "diff": {
                "same_status": resp_a.status == resp_b.status,
                "len_delta": resp_a.body_len as isize - resp_b.body_len as isize,
                "identical_preview": resp_a.body_preview == resp_b.body_preview,
            }
        }))
    }

    /// Compare wire request headers of a blocked raw HTTP artifact (`blocked_artifact_hash`)
    /// against live CDP Chromium `Network.requestWillBeSent` headers on the same in-scope Origin
    /// (`v4.6.1` `VC3`). Falls back gracefully to canonical desktop Chromium 131 headers if
    /// no local browser binary is installed on the host.
    pub async fn diff_browser_wire_headers(
        &self,
        actor: ActorRole,
        actor_id: &str,
        blocked_artifact_hash: &str,
        browser_probe_url: Option<&str>,
    ) -> Result<serde_json::Value> {
        let state = self.ensure_runnable(actor)?;
        let raw_bytes = self.store.read_artifact(blocked_artifact_hash).map_err(|_| {
            RuntimeError::Denied(format!(
                "diff_browser_wire_headers: unknown blocked_artifact_hash '{blocked_artifact_hash}'"
            ))
        })?;
        let blocked_json: serde_json::Value = serde_json::from_slice(&raw_bytes).map_err(|e| {
            RuntimeError::Denied(format!(
                "diff_browser_wire_headers: artifact '{blocked_artifact_hash}' is not valid http+json: {e}"
            ))
        })?;
        let blocked_url = blocked_json
            .get("request")
            .and_then(|r| r.get("url"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                RuntimeError::Denied(
                    "diff_browser_wire_headers: artifact missing request.url".into(),
                )
            })?
            .to_string();
        let blocked_status = blocked_json
            .get("response")
            .and_then(|r| r.get("status"))
            .and_then(serde_json::Value::as_u64)
            .map(|c| c as u16);
        let mut raw_headers: BTreeMap<String, String> = BTreeMap::new();
        if let Some(hmap) = blocked_json
            .get("request")
            .and_then(|r| r.get("headers"))
            .and_then(serde_json::Value::as_object)
        {
            for (k, v) in hmap {
                if let Some(s) = v.as_str() {
                    raw_headers.insert(k.clone(), s.to_string());
                }
            }
        }

        let target_url_str = browser_probe_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&blocked_url);
        let validated_url = self
            .validate_effective_url_target(&state, target_url_str)
            .await?;
        let host = validated_url
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?;
        if let Some(rule) = state.policy.denied_by(host, validated_url.path()) {
            return Err(operator_ban_error(rule));
        }
        if let Some(hold) = state.policy.held_by(host, validated_url.path()) {
            return Err(pending_chat_hold_error(hold));
        }
        let norm_origin = holmes_kernel::normalize_web_origin_url(validated_url.as_str())
            .unwrap_or_else(|| validated_url.origin().ascii_serialization());

        // Attempt live CDP Chromium capture via ephemeral slot; fall back to canonical Chromium 131
        // baseline headers when headless browser binary is absent on minimal hosts.
        let mut browser_headers: BTreeMap<String, String> = BTreeMap::new();
        let mut browser_status: Option<u16> = None;
        let mut capture_source = "canonical_chromium_131_baseline_fallback";

        if let Ok(egress_proxy_url) = self.ensure_proxy().await
            && let Ok(slot) = self
                .browser_manager
                .create_ephemeral_slot("header-diff", &egress_proxy_url, BTreeMap::new())
                .await
        {
            let _ = slot.navigate(validated_url.as_str(), 2_500).await;
            let dump = slot.dump_network(Some(&norm_origin), None, None, 16);
            let _ = slot.close().await;
            if let Some(entries) = dump.get("exchanges").and_then(serde_json::Value::as_array)
                && let Some(first) = entries.first()
            {
                if let Some(rh) = first
                    .get("request_headers")
                    .and_then(serde_json::Value::as_object)
                {
                    for (k, v) in rh {
                        if let Some(s) = v.as_str() {
                            browser_headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
                browser_status = first
                    .get("status")
                    .and_then(serde_json::Value::as_u64)
                    .map(|c| c as u16);
                if !browser_headers.is_empty() {
                    capture_source = "live_cdp_chromium";
                }
            }
        }

        if browser_headers.is_empty() {
            browser_headers.insert(
                "User-Agent".into(),
                super::DEFAULT_BROWSER_USER_AGENT.to_string(),
            );
            browser_headers.insert("Accept".into(), "application/json, text/plain, */*".into());
            browser_headers.insert("Accept-Language".into(), "en-US,en;q=0.9".into());
            browser_headers.insert("Origin".into(), norm_origin.clone());
            browser_headers.insert("Referer".into(), format!("{norm_origin}/"));
            browser_headers.insert("Sec-Fetch-Dest".into(), "empty".into());
            browser_headers.insert("Sec-Fetch-Mode".into(), "cors".into());
            browser_headers.insert("Sec-Fetch-Site".into(), "same-origin".into());
        } else if let Some((_, ua)) = browser_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        {
            self.session_bus
                .pin_slot_user_agent(&norm_origin, "default", ua);
        }

        let mut missing_in_raw_client: BTreeMap<String, String> = BTreeMap::new();
        let mut mismatched_values: Vec<serde_json::Value> = Vec::new();
        let mut recommended_transport_headers: BTreeMap<String, String> = BTreeMap::new();

        for (bk, bv) in &browser_headers {
            let bk_trim = bk.trim();
            if bk_trim.starts_with(':')
                || matches!(
                    bk_trim.to_ascii_lowercase().as_str(),
                    "host" | "content-length" | "content-type" | "connection" | "accept-encoding"
                )
                || holmes_kernel::is_sensitive_header_name(bk_trim)
            {
                continue;
            }
            match raw_headers
                .iter()
                .find(|(rk, _)| rk.eq_ignore_ascii_case(bk_trim))
            {
                None => {
                    missing_in_raw_client.insert(bk_trim.to_string(), bv.clone());
                    recommended_transport_headers.insert(bk_trim.to_string(), bv.clone());
                }
                Some((_, rv)) if rv.trim() != bv.trim() => {
                    mismatched_values.push(serde_json::json!({
                        "header": bk_trim,
                        "raw_client_value": rv,
                        "browser_value": bv,
                    }));
                    if bk_trim.eq_ignore_ascii_case("user-agent")
                        || bk_trim.eq_ignore_ascii_case("origin")
                        || bk_trim.to_ascii_lowercase().starts_with("sec-")
                    {
                        recommended_transport_headers.insert(bk_trim.to_string(), bv.clone());
                    }
                }
                _ => {}
            }
        }

        let report = serde_json::json!({
            "ok": true,
            "origin": norm_origin,
            "blocked_artifact_hash": blocked_artifact_hash,
            "blocked_url": blocked_url,
            "blocked_status": blocked_status,
            "browser_probe_url": validated_url.as_str(),
            "browser_capture_source": capture_source,
            "browser_status": browser_status,
            "missing_in_raw_client": missing_in_raw_client,
            "mismatched_values": mismatched_values,
            "recommended_transport_headers": recommended_transport_headers,
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            actor_id,
            "application/json",
            format!("diff_browser_wire_headers {norm_origin}"),
            &serde_json::to_vec_pretty(&report)?,
        )?;
        let mut out = report;
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "diff_artifact_hash".into(),
                serde_json::Value::String(meta.hash),
            );
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_browser_render_non_html_fast_path(
        &self,
        state: &CaseState,
        actor: ActorRole,
        actor_id: &str,
        exec_id: &str,
        parsed: &Url,
        host: &str,
        canonical_url: &str,
        pattern_key: &str,
        initial_addrs: &[SocketAddr],
        sanitized_extra: &BTreeMap<String, String>,
        started_at_ms: u64,
        started_inst: Instant,
    ) -> Result<Option<HttpProbeResponse>> {
        let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
        let up_cfg_opt = if is_loopback {
            None
        } else {
            self.effective_upstream_proxy_config_checked(state)?
                .filter(|cfg| !cfg.should_bypass_host(host))
        };
        let tls_insecure = up_cfg_opt.as_ref().is_none_or(|c| c.tls_insecure);
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(tls_insecure)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(8));
        if let Some(ref cfg) = up_cfg_opt {
            let px = Self::build_reqwest_proxy_from_config(cfg)?;
            builder = builder.proxy(px);
        } else {
            builder = builder.no_proxy();
        }
        if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err() && !initial_addrs.is_empty() {
            builder = builder.resolve_to_addrs(host.trim_matches(['[', ']']), initial_addrs);
        }
        let Ok(client) = builder.build() else {
            return Ok(None);
        };
        let mut req_builder = client.get(canonical_url);
        for (k, v) in sanitized_extra {
            req_builder = req_builder.header(k.as_str(), v.as_str());
        }
        let Ok(resp) = req_builder.send().await else {
            return Ok(None);
        };
        let status_code = resp.status().as_u16();
        // Do not short-circuit 3xx redirects; let Chrome + EgressProxy follow/gate navigation.
        if (300..400).contains(&status_code) {
            return Ok(None);
        }
        let ct_opt = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(ref ct_raw) = ct_opt else {
            return Ok(None);
        };
        let ct_lc = ct_raw.to_ascii_lowercase();
        if ct_lc.contains("text/html")
            || ct_lc.contains("application/xhtml")
            || ct_lc.contains("image/svg")
        {
            return Ok(None);
        }

        let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
        let mut set_cookies: Vec<String> = Vec::new();
        for (k, v) in resp.headers().iter() {
            let name = k.as_str().to_string();
            let val = v.to_str().unwrap_or("").to_string();
            if name.eq_ignore_ascii_case("set-cookie") {
                set_cookies.push(val.clone());
            }
            resp_headers
                .entry(name)
                .and_modify(|existing| {
                    existing.push('\n');
                    existing.push_str(&val);
                })
                .or_insert(val);
        }
        let Ok((resp_bytes, total_body_len, _)) =
            read_bounded_response_body(resp, MAX_HTTP_CAPTURE_BYTES).await
        else {
            return Ok(None);
        };
        let is_binary = detect_binary_response(&resp_headers, &resp_bytes);
        let body_full = if is_binary {
            format!(
                "[BINARY RESPONSE: {} bytes, content-type={}; raw bytes preserved in artifact — use shell_exec/curl to download to workspace for binary analysis]",
                total_body_len, ct_raw
            )
        } else {
            let clean_bytes = resp_bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(&resp_bytes);
            String::from_utf8_lossy(&clean_bytes[..clean_bytes.len().min(MAX_HTTP_CAPTURE_BYTES)])
                .into_owned()
        };
        let capture = serde_json::json!({
            "request": {
                "method": "GET",
                "url": canonical_url,
                "headers": sanitized_extra,
                "body": serde_json::Value::Null,
                "follow_redirects": false,
            },
            "response": {
                "status": status_code,
                "final_url": serde_json::Value::Null,
                "redirect_location": serde_json::Value::Null,
                "headers": resp_headers,
                "set_cookies": set_cookies,
                "is_binary": is_binary,
                "body_len": total_body_len,
                "body": body_full,
            }
        });
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("GET {}", parsed.path()),
            &serde_json::to_vec_pretty(&capture)?,
        )?;
        let body_preview: String = body_full.chars().take(16_000).collect();
        let telemetry = crate::telemetry::harvest_http_telemetry(
            &self.store,
            actor,
            actor_id,
            "GET",
            canonical_url,
            status_code,
            &resp_headers,
            &set_cookies,
            &body_preview,
            Some(&meta.hash),
        );
        let content_type = Some(ct_raw.chars().take(128).collect::<String>());
        let eff_origin = holmes_kernel::normalize_web_origin_url(canonical_url)
            .unwrap_or_else(|| parsed.origin().ascii_serialization());
        let render_slot_id = format!("browser:{}", crate::browser::sanitize_slot_name(actor_id));
        let _ = self.sync_exchange_headers_to_session_bus(
            &eff_origin,
            &render_slot_id,
            None,
            state.credential_epoch,
            &set_cookies,
            &resp_headers,
            Some(exec_id),
        );
        let hard_soft_404 = !is_binary
            && crate::telemetry::is_calibrated_hard_spa_soft_404(
                state,
                &eff_origin,
                status_code,
                parsed.path(),
                &resp_headers,
                &resp_bytes,
            );
        let endpoint = wire_observation_with_state(
            Some(state),
            exec_id,
            "GET",
            parsed,
            None,
            sanitized_extra,
            None,
            None,
            actor,
            Some(status_code),
            EndpointSignal::classify(
                Some(status_code),
                telemetry.waf_warning.is_some(),
                hard_soft_404,
            ),
            content_type,
            total_body_len as u64,
            if is_binary { &[] } else { &resp_bytes },
            Some(meta.hash.clone()),
        );
        let updated = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.to_string(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "browser_render".into(),
            target: Some(host.to_string()),
            args_preview: pattern_key.to_string(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: None,
            error: None,
            endpoint,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })?;
        let _ = self.sync_traffic_index();
        let _ = self.events.send(RuntimeEvent::TrafficCaptured {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.to_string(),
            method: "GET".into(),
            url: canonical_url.to_string(),
            status: status_code,
            artifact_hash: meta.hash.clone(),
        });
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.to_string(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_inst.elapsed().as_millis() as u64,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });
        Ok(Some(HttpProbeResponse {
            execution_id: exec_id.to_string(),
            status: status_code,
            final_url: None,
            redirect_location: None,
            headers: resp_headers,
            set_cookies,
            is_binary,
            body_preview,
            body_len: total_body_len,
            artifact_hash: meta.hash,
            waf_warning: telemetry.waf_warning,
            soft_404_hint: telemetry.soft_404_hint,
        }))
    }
}

#[allow(dead_code)]
fn locate_headless_browser_binary(hint_dir: Option<&Path>) -> Option<String> {
    crate::browser_bundle::locate_best_browser_binary(hint_dir)
}

pub(crate) fn split_selector_and_value(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if let Some((lhs, rhs)) = trimmed.split_once(char::is_whitespace) {
        let sel = lhs.trim();
        let val = rhs.trim().trim_matches(['"', '\'']);
        if !sel.is_empty() {
            return Some((sel.to_string(), val.to_string()));
        }
    }
    if let Some((lhs, rhs)) = trimmed.split_once('=')
        && !lhs.contains('[')
        && !lhs.trim().is_empty()
    {
        return Some((
            lhs.trim().to_string(),
            rhs.trim().trim_matches(['"', '\'']).to_string(),
        ));
    }
    None
}

async fn extract_slot_origin_cookies(
    slot: &crate::browser::BrowserSlot,
    target_url: &Url,
) -> String {
    let Ok(cookies) = slot.get_cookies().await else {
        return String::new();
    };
    let host_lc = target_url.host_str().unwrap_or("").to_ascii_lowercase();
    let mut pairs = Vec::new();
    for c in &cookies {
        let Some(name) = c
            .get("name")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(val) = c.get("value").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let dom = c
            .get("domain")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if dom.is_empty() || dom == host_lc || host_lc.ends_with(&format!(".{dom}")) {
            pairs.push(format!("{name}={val}"));
        }
    }
    pairs.join("; ")
}

pub(super) async fn build_slot_request_headers(
    slot: &crate::browser::BrowserSlot,
    target_url: &Url,
    extra: &BTreeMap<String, String>,
    session_bus_sync: Option<(&crate::session_bus::OriginSessionBus, &str, u64)>,
) -> BTreeMap<String, String> {
    let mut out = extra.clone();
    let slot_cookie_str = extract_slot_origin_cookies(slot, target_url).await;
    let mut merged_cookies: BTreeMap<String, String> = BTreeMap::new();
    if let Some((bus, bus_slot_id, epoch)) = session_bus_sync {
        if let Some(existing_bus_jar) = bus.slot_cookies(target_url.as_str(), bus_slot_id) {
            merged_cookies.extend(existing_bus_jar);
        }
        if !slot_cookie_str.is_empty() {
            let synthetic_set_cookies: Vec<String> = slot_cookie_str
                .split(';')
                .map(str::trim)
                .filter(|s| s.contains('='))
                .map(ToOwned::to_owned)
                .collect();
            if !synthetic_set_cookies.is_empty() {
                let _ = bus.store_set_cookies(
                    target_url.as_str(),
                    bus_slot_id,
                    None,
                    epoch,
                    &synthetic_set_cookies,
                    None,
                );
            }
        }
    }
    for pair in slot_cookie_str.split(';') {
        if let Some((ck, cv)) = pair.trim().split_once('=')
            && !ck.trim().is_empty()
        {
            merged_cookies.insert(ck.trim().to_string(), cv.trim().to_string());
        }
    }
    if !out.keys().any(|k| k.eq_ignore_ascii_case("cookie")) && !merged_cookies.is_empty() {
        let cookie_str = merged_cookies
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        out.insert("Cookie".into(), cookie_str);
    }
    if !out.keys().any(|k| k.eq_ignore_ascii_case("authorization"))
        && let Ok(res) = slot
            .eval_js(
                Some(
                    "(() => { try { for (const k of ['jwt','token','access_token','id_token','authorization']) { const v = localStorage.getItem(k); if (v) return v; } } catch (_) {} return null; })()",
                ),
                false,
            )
            .await
        && let Some(tok) = res
            .get("result")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let auth_v = if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
            tok.to_string()
        } else {
            format!("Bearer {tok}")
        };
        out.insert("Authorization".into(), auth_v);
    }
    out
}
