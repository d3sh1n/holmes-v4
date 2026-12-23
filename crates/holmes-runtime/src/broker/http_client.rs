//! `http_request`, `http_batch`, byte-exact wire deduplication, and Origin-Pinned Credential Vault header injection.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use holmes_kernel::{
    ActorRole, ArtifactMeta, CaseState, DenialKind, EndpointObservation, EndpointSignal, Event,
    ExecutionRecord, ExecutionStatus, RiskActionClass, RiskTier, endpoint_path_template,
    endpoint_vector,
};
use reqwest::Method;
use url::Url;
use uuid::Uuid;

use super::{
    HttpBatchItemOutcome, HttpBatchResponse, HttpProbeRequest, HttpProbeResponse,
    MAX_HTTP_BATCH_CONCURRENCY, MAX_HTTP_BATCH_ITEMS, MAX_HTTP_CAPTURE_BYTES,
    MAX_JS_BUNDLE_CAPTURE_BYTES, MAX_REDIRECT_HOPS, RuntimeBroker, check_sms_flood_guard,
    classify_http_action, commit_sms_dispatch, operator_ban_error, pending_chat_hold_error,
    resolve_and_validate_target_addrs_with_proxy,
};
use crate::sandbox::LocalWorkspaceSandbox;
use crate::{Result, RuntimeError, RuntimeEvent, now_ms};

impl RuntimeBroker {
    // -----------------------------------------------------------------------
    // 2. Structured HTTP Probe (with Scope, Rate Limit, Slot Lock & Risk Gate)
    // -----------------------------------------------------------------------

    /// Side-effect-free safe preflight probe (`GET | HEAD | OPTIONS`) for `web_surface_probe`
    /// canary-differential `StaticConfirmed` promotion (`v4.2.2` `P4.1`).
    ///
    /// Enforces Case active state, `validate_effective_url_target` (Case Scope, Operator bans,
    /// pending chat holds, DNS SSRF pinning), upstream proxy, and host rate limits, without
    /// appending `ExecutionRecorded` wire observations that would prematurely mark static routes
    /// as already probed.
    pub async fn preflight_canary_probe(
        &self,
        actor: ActorRole,
        method_str: &str,
        url_str: &str,
    ) -> Result<(u16, bool, u64)> {
        self.preflight_canary_probe_with_headers(actor, method_str, url_str, &BTreeMap::new())
            .await
    }

    pub async fn preflight_canary_probe_with_headers(
        &self,
        actor: ActorRole,
        method_str: &str,
        url_str: &str,
        extra_headers: &BTreeMap<String, String>,
    ) -> Result<(u16, bool, u64)> {
        let state = self.ensure_runnable(actor)?;
        let method_upper = method_str.trim().to_ascii_uppercase();
        if !matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS") {
            return Err(RuntimeError::Denied(
                "preflight_canary_probe permits only GET, HEAD, or OPTIONS".into(),
            ));
        }
        let method = Method::from_bytes(method_upper.as_bytes())
            .map_err(|_| RuntimeError::Denied("invalid preflight HTTP method".into()))?;
        let parsed = self.validate_effective_url_target(&state, url_str).await?;
        let host = parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("URL is missing host".into()))?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let is_loopback = matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");
        let up_cfg_opt = if is_loopback {
            None
        } else {
            self.effective_upstream_proxy_config_checked(&state)?
        };
        let pinned_addrs = resolve_and_validate_target_addrs_with_proxy(
            &state,
            &host,
            port,
            &self.dns_overrides,
            up_cfg_opt.as_ref(),
        )
        .await?;
        self.enforce_rate_limit(&host, state.policy.rate_limit_ms)
            .await;

        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(1_500))
            .timeout(Duration::from_millis(2_500));
        let bypassed = up_cfg_opt
            .as_ref()
            .is_none_or(|cfg| cfg.should_bypass_host(&host));
        if !bypassed && let Some(ref up_cfg) = up_cfg_opt {
            let px = Self::build_reqwest_proxy_from_config(up_cfg)?;
            builder = builder
                .danger_accept_invalid_certs(up_cfg.tls_insecure)
                .proxy(px);
            let use_remote_dns = up_cfg.trust_proxy_dns || up_cfg.normalized_scheme() == "socks5h";
            if !use_remote_dns
                && host.trim_matches(['[', ']']).parse::<IpAddr>().is_err()
                && !pinned_addrs.is_empty()
            {
                builder = builder.resolve_to_addrs(host.trim_matches(['[', ']']), &pinned_addrs);
            }
        } else if host.trim_matches(['[', ']']).parse::<IpAddr>().is_err()
            && !pinned_addrs.is_empty()
        {
            builder = builder.resolve_to_addrs(host.trim_matches(['[', ']']), &pinned_addrs);
        }
        let client = builder.build().map_err(RuntimeError::from)?;
        let mut merged_canary_hdrs = extra_headers.clone();
        if let Some(norm_orig) = holmes_kernel::normalize_web_origin_url(parsed.as_str())
            && let Some(prof) = state.origin_transport_profiles.get(&norm_orig)
        {
            for (dk, dv) in &prof.default_headers {
                if !merged_canary_hdrs
                    .keys()
                    .any(|ek| ek.eq_ignore_ascii_case(dk))
                {
                    merged_canary_hdrs.insert(dk.clone(), dv.clone());
                }
            }
            if let Some(ref p_ua) = prof.pinned_user_agent
                && !merged_canary_hdrs
                    .keys()
                    .any(|ek| ek.eq_ignore_ascii_case("user-agent"))
            {
                merged_canary_hdrs.insert("User-Agent".into(), p_ua.clone());
            }
        }
        if !merged_canary_hdrs
            .keys()
            .any(|ek| ek.eq_ignore_ascii_case("user-agent"))
        {
            merged_canary_hdrs.insert(
                "User-Agent".into(),
                super::DEFAULT_BROWSER_USER_AGENT.to_string(),
            );
        }
        let mut req_builder = client.request(method, parsed);
        for (hk, hv) in &merged_canary_hdrs {
            if let (Ok(hname), Ok(hval)) = (
                reqwest::header::HeaderName::from_bytes(hk.trim().as_bytes()),
                reqwest::header::HeaderValue::from_str(hv),
            ) {
                req_builder = req_builder.header(hname, hval);
            }
        }
        let resp = req_builder.send().await.map_err(RuntimeError::from)?;
        let status = resp.status().as_u16();
        let has_allow = resp.headers().contains_key(reqwest::header::ALLOW)
            || resp
                .headers()
                .contains_key(reqwest::header::ACCESS_CONTROL_ALLOW_METHODS);
        let bytes = resp.bytes().await.unwrap_or_default();
        Ok((status, has_allow, bytes.len() as u64))
    }

    pub async fn http_request(
        &self,
        actor: ActorRole,
        actor_id: &str,
        req: HttpProbeRequest,
    ) -> Result<HttpProbeResponse> {
        let state = self.ensure_runnable(actor)?;
        let mut parsed = Url::parse(&req.url)
            .map_err(|e| RuntimeError::Denied(format!("invalid URL '{}': {e}", req.url)))?;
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
        let method_upper = req.method.to_ascii_uppercase();
        let method = Method::from_bytes(method_upper.as_bytes())
            .map_err(|_| RuntimeError::Denied(format!("invalid HTTP method '{}'", req.method)))?;
        let canonical_req_url = parsed.as_str().to_string();
        let pattern_key = format!("{method_upper} {canonical_req_url}");

        // Operator bans come before scope and risk tiers and bind on every actor, so a
        // `Verifier` replay or the operator's own repeater cannot reach a banned endpoint.
        if let Some(rule) = state.policy.denied_by(&host, parsed.path()) {
            let err = operator_ban_error(rule);
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation_with_state(
                Some(&state),
                &denied_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                &req.headers,
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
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
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                &req.headers,
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
                denial_kind: Some(DenialKind::PendingChatHold),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }

        // #95 Step 1: Validate Origin-Pinned vault credential injection BEFORE Risk Gate or network I/O!
        let mut vault_injected_headers = req.headers.clone();
        if let Some(ref auth_role) = req.auth_role
            && let Err(err) = self.inject_optional_vault_role_headers_for_url(
                auth_role,
                &canonical_req_url,
                &state,
                &mut vault_injected_headers,
            )
        {
            let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
            let endpoint = denied_observation_with_state(
                Some(&state),
                &denied_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                &req.headers,
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: denied_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
                denial_kind: Some(DenialKind::RiskGateDenied),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }
        if let Some(ref auth_role) = req.auth_role {
            let qp = self.resolve_optional_vault_role_query_params_for_url(
                auth_role,
                &canonical_req_url,
                &state,
            );
            if !qp.is_empty() {
                let updated_u = crate::vault::apply_query_params_to_url(&canonical_req_url, &qp);
                if let Ok(new_parsed) = Url::parse(&updated_u) {
                    parsed = new_parsed;
                }
            }
        }

        let (in_scope, is_osint, is_sms_endpoint, action_class) = classify_http_action(
            &state,
            &host,
            port,
            parsed.path(),
            parsed.query().unwrap_or(""),
            &method_upper,
        );

        // Real-phone SMS/OTP flood guard: check BEFORE risk gate, commit AFTER risk gate + DNS check,
        // binding on ALL actors (including Verifier) and persisted per Case (#39).
        let pending_sms_key = check_sms_flood_guard(
            self.store.directory(),
            &self.sms_real_phone_dispatches,
            in_scope,
            is_sms_endpoint,
            &parsed,
            req.body.as_deref(),
        )?;

        let exec_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);

        let _slot_guard = if let Some(slot) = &req.session_slot {
            let lock = self.slot_mutex(&format!("{host}:{slot}"));
            Some(lock.lock_owned().await)
        } else {
            None
        };

        // Only idempotent non-SMS reads may skip interactive approval when replayed by a Verifier.
        let verifier_bypass_allowed =
            matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS") && !is_sms_endpoint;
        let gate_summary = if actor == ActorRole::Verifier {
            format!("verification replay {pattern_key}")
        } else {
            pattern_key.clone()
        };
        let preauthorized_write = self.is_mutating_http_preauthorized(
            &state,
            in_scope,
            is_sms_endpoint,
            action_class,
            &method_upper,
            &parsed,
            req.body.as_deref(),
        );
        if let Err(err) = self
            .enforce_http_risk_gate(
                &state,
                &exec_id,
                actor,
                actor_id,
                req.intent_id.as_deref(),
                action_class,
                Some(host.clone()),
                &pattern_key,
                &gate_summary,
                verifier_bypass_allowed,
                preauthorized_write,
            )
            .await
        {
            let endpoint = denied_observation_with_state(
                Some(&state),
                &exec_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                &vault_injected_headers,
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let denial_kind = if action_class == RiskActionClass::OutOfScopeEgress {
                DenialKind::OutOfScope
            } else {
                DenialKind::RiskGateDenied
            };
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Denied,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now_ms(),
                finished_at_ms: Some(now_ms()),
                intent_id: req.intent_id,
                error: Some(err.to_string()),
                endpoint,
                intel_usage: None,
                denial_kind: Some(denial_kind),
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(err);
        }

        // Re-read fresh Case state after slot-lock and approval wait (#53.6).
        let state = match self.ensure_runnable_typed(actor).and_then(|fresh| {
            if let Some(rule) = fresh.policy.denied_by(&host, parsed.path()) {
                return Err((operator_ban_error(rule), DenialKind::HardDenyRule));
            }
            if let Some(hold) = fresh.policy.held_by(&host, parsed.path()) {
                return Err((pending_chat_hold_error(hold), DenialKind::PendingChatHold));
            }
            if !fresh.is_network_in_scope(&host, port) && !fresh.policy.is_osint_host(&host) {
                return Err((
                    RuntimeError::Denied(format!("target '{host}' is no longer in Case Scope")),
                    DenialKind::OutOfScope,
                ));
            }
            Ok(fresh)
        }) {
            Ok(fresh) => fresh,
            Err((err, denial_kind)) => {
                let endpoint = denied_observation_with_state(
                    Some(&state),
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    &vault_injected_headers,
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                    intel_usage: None,
                    denial_kind: Some(denial_kind),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
        };

        let is_loopback_literal =
            matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]");

        // #94 Item 2: External OSINT Host Transport Circuit Breaker — fail fast (< 5ms, 0 sockets)
        // when an external passive OSINT host has repeatedly timed out / reset.
        if !in_scope
            && is_osint
            && !is_loopback_literal
            && let Some((failures, remaining_ms)) = self.check_osint_circuit_open(&host)
        {
            let msg = format!(
                "OSINT host '{host}' is temporarily circuit-broken after {failures} consecutive transport timeouts/resets (cooldown remaining: {remaining_ms}ms); use native `dns_lookup` or reachable OSINT alternatives instead of retrying '{host}'"
            );
            let now = now_ms();
            let endpoint = transport_error_observation_with_state(
                Some(&state),
                &exec_id,
                &method_upper,
                &parsed,
                req.auth_role.as_deref(),
                &vault_injected_headers,
                req.body.as_deref(),
                req.intent_id.clone(),
                actor,
            );
            let _ = self.record_execution_attributed(ExecutionRecord {
                id: exec_id,
                actor,
                actor_id: actor_id.to_string(),
                tool: "http_request".into(),
                target: Some(host),
                args_preview: pattern_key,
                status: ExecutionStatus::Failed,
                exit_code: None,
                artifact_hashes: BTreeSet::new(),
                started_at_ms: now,
                finished_at_ms: Some(now),
                intent_id: req.intent_id,
                error: Some(msg.clone()),
                endpoint,
                intel_usage: None,
                denial_kind: None,
                attempt_id: None,
                capability_receipts: Vec::new(),
            });
            return Err(RuntimeError::Http(msg));
        }

        let up_cfg_opt = if is_loopback_literal {
            None
        } else {
            self.effective_upstream_proxy_config_checked(&state)?
        };

        let initial_port = port.unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
        let mut current_pinned_addrs = match resolve_and_validate_target_addrs_with_proxy(
            &state,
            &host,
            initial_port,
            &self.dns_overrides,
            up_cfg_opt.as_ref(),
        )
        .await
        {
            Ok(addrs) => addrs,
            Err(RuntimeError::Denied(msg)) => {
                let err = RuntimeError::Denied(msg);
                let endpoint = denied_observation_with_state(
                    Some(&state),
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    &vault_injected_headers,
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                    intel_usage: None,
                    denial_kind: Some(DenialKind::RiskGateDenied),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
            Err(err) => {
                if !in_scope && is_osint && !is_loopback_literal {
                    self.record_osint_circuit_failure(&host);
                }
                let endpoint = transport_error_observation_with_state(
                    Some(&state),
                    &exec_id,
                    &method_upper,
                    &parsed,
                    req.auth_role.as_deref(),
                    &vault_injected_headers,
                    req.body.as_deref(),
                    req.intent_id.clone(),
                    actor,
                );
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: exec_id,
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_request".into(),
                    target: Some(host),
                    args_preview: pattern_key,
                    status: ExecutionStatus::Failed,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: req.intent_id,
                    error: Some(err.to_string()),
                    endpoint,
                    intel_usage: None,
                    denial_kind: None,
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                return Err(err);
            }
        };

        if let Some(ref sms_key) = pending_sms_key {
            commit_sms_dispatch(
                self.store.directory(),
                &self.sms_real_phone_dispatches,
                sms_key,
                parsed.path(),
            )?;
        }

        // VC4: Pre-expiry 0-Token single-flight JWT renewal when `expires_at_ms <= now + 60s`.
        let caller_overrode_auth_hdr = req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie"));
        if !caller_overrode_auth_hdr && let Some(ref auth_role) = req.auth_role {
            let _ = self
                .maybe_refresh_vault_profile_singleflight(
                    &state,
                    auth_role,
                    &parsed,
                    &mut vault_injected_headers,
                    false,
                )
                .await;
        }

        let mut effective_url = parsed.clone();
        let mut effective_body = req.body.clone();
        let mut ambient_outcome = self.apply_ambient_transport_and_primitive_transforms(
            &state,
            &method_upper,
            &mut effective_url,
            &mut vault_injected_headers,
            &mut effective_body,
            req.intent_id.as_deref(),
            req.session_slot.as_deref(),
            req.auth_role.as_deref(),
            &req.suppress_ambient_headers,
        );
        let effective_rate_limit_ms = ambient_outcome.effective_pacing_ms;
        let pending_capability_receipts = std::mem::take(&mut ambient_outcome.pending_receipts);
        let effective_method =
            Method::from_bytes(ambient_outcome.effective_method.as_bytes()).unwrap_or(method);

        self.enforce_rate_limit(&host, effective_rate_limit_ms)
            .await;

        let started_at_ms = now_ms();
        let started_instant = Instant::now();
        let _ = self.events.send(RuntimeEvent::ExecutionStarted {
            case_id: state.case_id.clone(),
            execution_id: exec_id.clone(),
            actor_id: actor_id.to_string(),
            tool: "http_request".into(),
            target: Some(host.clone()),
            args_preview: pattern_key.clone(),
        });

        let mut current_url = effective_url.clone();
        let mut current_method = effective_method;
        let mut initial_sent_headers = vault_injected_headers.clone();
        let mut current_headers = vault_injected_headers;
        let mut current_body = effective_body.clone();
        let mut hops = 0usize;
        let mut did_reactive_auth_refresh = false;

        let proxied_client_opt = if let Some(ref up_cfg) = up_cfg_opt {
            let px = Self::build_reqwest_proxy_from_config(up_cfg)?;
            let c = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(up_cfg.tls_insecure)
                .proxy(px)
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| {
                    RuntimeError::Denied(format!(
                        "upstream proxy client build failed (fail-closed): {e}"
                    ))
                })?;
            Some(c)
        } else {
            None
        };

        let (
            status_code,
            resp_headers,
            set_cookies,
            resp_bytes,
            total_body_len,
            redirect_location,
            final_url,
        ) = loop {
            let cur_host_str = current_url.host_str().unwrap_or(&host).to_string();
            let cur_is_loopback = matches!(
                cur_host_str.as_str(),
                "127.0.0.1" | "localhost" | "::1" | "[::1]"
            );
            if let Some(ref slot) = req.session_slot {
                self.inject_slot_cookies(&cur_host_str, slot, &mut current_headers);
            }

            let cur_bypassed = up_cfg_opt
                .as_ref()
                .is_none_or(|cfg| cfg.should_bypass_host(&cur_host_str));
            let hop_client = if !cur_bypassed && let Some(ref pc) = proxied_client_opt {
                let use_remote_dns = up_cfg_opt
                    .as_ref()
                    .is_some_and(|cfg| cfg.trust_proxy_dns || cfg.normalized_scheme() == "socks5h");
                if !use_remote_dns
                    && cur_host_str
                        .trim_matches(['[', ']'])
                        .parse::<IpAddr>()
                        .is_err()
                    && !current_pinned_addrs.is_empty()
                    && let Some(ref up_cfg) = up_cfg_opt
                    && let Ok(px) = Self::build_reqwest_proxy_from_config(up_cfg)
                {
                    reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .danger_accept_invalid_certs(up_cfg.tls_insecure)
                        .proxy(px)
                        .resolve_to_addrs(
                            cur_host_str.trim_matches(['[', ']']),
                            &current_pinned_addrs,
                        )
                        .connect_timeout(Duration::from_secs(15))
                        .timeout(Duration::from_secs(30))
                        .build()
                        .map_err(RuntimeError::from)?
                } else {
                    pc.clone()
                }
            } else if cur_host_str
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok()
                || current_pinned_addrs.is_empty()
            {
                self.http_client.clone()
            } else {
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .danger_accept_invalid_certs(true)
                    .no_proxy()
                    .resolve_to_addrs(cur_host_str.trim_matches(['[', ']']), &current_pinned_addrs)
                    .connect_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(30))
                    .build()
                    .map_err(RuntimeError::from)?
            };

            let mut builder = hop_client.request(current_method.clone(), current_url.as_str());
            if let Some(secs) = req.timeout_secs {
                builder = builder.timeout(Duration::from_secs(secs.clamp(1, 120)));
            }
            for (k, v) in &current_headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if let Some(body) = &current_body {
                if let Some(b64_payload) = body.strip_prefix(RAW_WIRE_BYTES_B64_PREFIX) {
                    use base64::Engine as _;
                    let raw_bytes = base64::engine::general_purpose::STANDARD
                        .decode(b64_payload.trim())
                        .map_err(|e| {
                            RuntimeError::Denied(format!("invalid raw base64 wire body: {e}"))
                        })?;
                    builder = builder.body(raw_bytes);
                } else {
                    builder = builder.body(body.clone());
                }
            }

            let resp = match builder.send().await {
                Ok(r) => {
                    if !in_scope && is_osint && !cur_is_loopback {
                        self.record_osint_circuit_success(&cur_host_str);
                    }
                    r
                }
                Err(e) => {
                    if !in_scope && is_osint && !cur_is_loopback {
                        self.record_osint_circuit_failure(&cur_host_str);
                    }
                    let err_msg = e.to_string();
                    let endpoint = transport_error_observation_with_state(
                        Some(&state),
                        &exec_id,
                        current_method.as_str(),
                        &current_url,
                        req.auth_role.as_deref(),
                        &current_headers,
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                    );
                    let active_aid = super::current_active_attempt_id().or_else(|| {
                        super::resolve_effective_attempt_id_in_state(
                            &state,
                            req.intent_id.as_deref(),
                        )
                    });
                    let err_receipts = super::ambient_wire::finalize_capability_receipts(
                        &pending_capability_receipts,
                        &exec_id,
                        active_aid.as_deref(),
                        super::ambient_wire::ReceiptExecOutcome::TransportError,
                    );
                    let _ = self.record_execution_attributed(ExecutionRecord {
                        id: exec_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "http_request".into(),
                        target: Some(cur_host_str),
                        args_preview: pattern_key,
                        status: ExecutionStatus::Failed,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms,
                        finished_at_ms: Some(now_ms()),
                        intent_id: req.intent_id,
                        error: Some(err_msg.clone()),
                        endpoint,
                        intel_usage: None,
                        denial_kind: None,
                        attempt_id: None,
                        capability_receipts: err_receipts,
                    });
                    return Err(RuntimeError::Http(err_msg));
                }
            };
            let status_code = resp.status().as_u16();
            let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
            let mut set_cookies: Vec<String> = Vec::new();
            let mut location: Option<String> = None;
            for (k, v) in resp.headers().iter() {
                let name = k.as_str().to_string();
                let val = v.to_str().unwrap_or("").to_string();
                if name.eq_ignore_ascii_case("set-cookie") {
                    set_cookies.push(val.clone());
                } else if name.eq_ignore_ascii_case("location") && location.is_none() {
                    location = Some(val.clone());
                }
                resp_headers
                    .entry(name)
                    .and_modify(|existing| {
                        existing.push('\n');
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }

            if let Some(ref slot) = req.session_slot {
                self.store_slot_exchange_headers(
                    &cur_host_str,
                    slot,
                    req.auth_role.as_deref(),
                    &set_cookies,
                    &resp_headers,
                    Some(&exec_id),
                );
            }

            // VC4: Reactive 0-Token single-flight refresh on unexpected 401 when using a Vault profile.
            if status_code == 401
                && hops == 0
                && !did_reactive_auth_refresh
                && !caller_overrode_auth_hdr
                && let Some(ref auth_role) = req.auth_role
                && self
                    .maybe_refresh_vault_profile_singleflight(
                        &state,
                        auth_role,
                        &current_url,
                        &mut current_headers,
                        true,
                    )
                    .await
                    .unwrap_or(false)
            {
                did_reactive_auth_refresh = true;
                initial_sent_headers = current_headers.clone();
                drop(resp);
                continue;
            }

            // Follow redirects only when explicitly requested AND every hop passes full gates (#1, #8).
            if req.follow_redirects
                && matches!(status_code, 301 | 302 | 303 | 307 | 308)
                && hops < MAX_REDIRECT_HOPS
                && let Some(ref loc) = location
                && let Ok(next_url) = current_url.join(loc)
                && matches!(next_url.scheme(), "http" | "https")
                && let Some(next_host_ref) = next_url.host_str()
            {
                let next_host = next_host_ref.to_string();
                let next_port = next_url.port_or_known_default();
                let fresh_state = self.ensure_runnable(actor)?;

                if let Some(rule) = fresh_state.policy.denied_by(&next_host, next_url.path()) {
                    let err = operator_ban_error(rule);
                    let hop_denied_id =
                        format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                    let endpoint = denied_observation_with_state(
                        Some(&fresh_state),
                        &hop_denied_id,
                        current_method.as_str(),
                        &next_url,
                        req.auth_role.as_deref(),
                        &current_headers,
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                    );
                    let _ = self.record_execution_attributed(ExecutionRecord {
                        id: hop_denied_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "http_request".into(),
                        target: Some(next_host),
                        args_preview: format!("{} {}", current_method.as_str(), next_url.as_str()),
                        status: ExecutionStatus::Denied,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms: now_ms(),
                        finished_at_ms: Some(now_ms()),
                        intent_id: req.intent_id,
                        error: Some(err.to_string()),
                        endpoint,
                        intel_usage: None,
                        denial_kind: Some(DenialKind::HardDenyRule),
                        attempt_id: None,
                        capability_receipts: Vec::new(),
                    });
                    return Err(err);
                }
                if let Some(hold) = fresh_state.policy.held_by(&next_host, next_url.path()) {
                    let err = pending_chat_hold_error(hold);
                    let hop_denied_id =
                        format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                    let endpoint = denied_observation_with_state(
                        Some(&fresh_state),
                        &hop_denied_id,
                        current_method.as_str(),
                        &next_url,
                        req.auth_role.as_deref(),
                        &current_headers,
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                    );
                    let _ = self.record_execution_attributed(ExecutionRecord {
                        id: hop_denied_id,
                        actor,
                        actor_id: actor_id.to_string(),
                        tool: "http_request".into(),
                        target: Some(next_host),
                        args_preview: format!("{} {}", current_method.as_str(), next_url.as_str()),
                        status: ExecutionStatus::Denied,
                        exit_code: None,
                        artifact_hashes: BTreeSet::new(),
                        started_at_ms: now_ms(),
                        finished_at_ms: Some(now_ms()),
                        intent_id: req.intent_id,
                        error: Some(err.to_string()),
                        endpoint,
                        intel_usage: None,
                        denial_kind: Some(DenialKind::PendingChatHold),
                        attempt_id: None,
                        capability_receipts: Vec::new(),
                    });
                    return Err(err);
                }

                let mut next_method = current_method.clone();
                let mut next_body = current_body.clone();
                if matches!(status_code, 301..=303)
                    && next_method != Method::GET
                    && next_method != Method::HEAD
                {
                    next_method = Method::GET;
                    next_body = None;
                }
                let same_origin = next_url.scheme() == current_url.scheme()
                    && next_url.host_str() == current_url.host_str()
                    && next_url.port_or_known_default() == current_url.port_or_known_default();
                if !same_origin {
                    next_body = None;
                }
                let next_method_upper = next_method.as_str().to_ascii_uppercase();
                let (next_in_scope, next_is_osint, next_is_sms, next_action_class) =
                    classify_http_action(
                        &fresh_state,
                        &next_host,
                        next_port,
                        next_url.path(),
                        next_url.query().unwrap_or(""),
                        &next_method_upper,
                    );

                // Out-of-scope hostname redirects stop cleanly at the 3xx response.
                if next_in_scope || (is_osint && next_is_osint) {
                    // Record intermediate redirect hop observation before advancing (#8).
                    if let Some(mut hop_obs) = wire_observation_with_state(
                        Some(&fresh_state),
                        &exec_id,
                        current_method.as_str(),
                        &current_url,
                        req.auth_role.as_deref(),
                        &current_headers,
                        current_body.as_deref(),
                        req.intent_id.clone(),
                        actor,
                        Some(status_code),
                        EndpointSignal::classify(Some(status_code), false, false),
                        resp_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                            .map(|(_, v)| v.chars().take(128).collect()),
                        0,
                        &[],
                        None,
                    ) {
                        hop_obs.attempt_id =
                            self.resolve_effective_attempt_id(req.intent_id.as_deref());
                        let _ = self.store.append_latest(
                            ActorRole::Runtime,
                            "runtime-broker",
                            Event::EndpointsObserved {
                                observations: vec![hop_obs],
                                source: "redirect-hop".into(),
                            },
                        );
                    }

                    // Drop redirect response stream immediately without buffering unbounded body (#7).
                    drop(resp);

                    let record_hop_denied = |err_msg: String, kind: DenialKind| {
                        let endpoint = denied_observation_with_state(
                            Some(&fresh_state),
                            &exec_id,
                            &next_method_upper,
                            &next_url,
                            req.auth_role.as_deref(),
                            &current_headers,
                            next_body.as_deref(),
                            req.intent_id.clone(),
                            actor,
                        );
                        let _ = self.record_execution_attributed(ExecutionRecord {
                            id: exec_id.clone(),
                            actor,
                            actor_id: actor_id.to_string(),
                            tool: "http_request".into(),
                            target: Some(next_host.clone()),
                            args_preview: format!("{next_method_upper} {}", next_url.as_str()),
                            status: ExecutionStatus::Denied,
                            exit_code: None,
                            artifact_hashes: BTreeSet::new(),
                            started_at_ms,
                            finished_at_ms: Some(now_ms()),
                            intent_id: req.intent_id.clone(),
                            error: Some(err_msg),
                            endpoint,
                            intel_usage: None,
                            denial_kind: Some(kind),
                            attempt_id: None,
                            capability_receipts: Vec::new(),
                        });
                    };

                    let hop_sms_key = match check_sms_flood_guard(
                        self.store.directory(),
                        &self.sms_real_phone_dispatches,
                        next_in_scope,
                        next_is_sms,
                        &next_url,
                        next_body.as_deref(),
                    ) {
                        Ok(k) => k,
                        Err(err) => {
                            record_hop_denied(err.to_string(), DenialKind::RiskGateDenied);
                            return Err(err);
                        }
                    };

                    let hop_pattern_key = format!("{next_method_upper} {}", next_url.as_str());
                    let hop_verifier_bypass =
                        matches!(next_method_upper.as_str(), "GET" | "HEAD" | "OPTIONS")
                            && !next_is_sms;
                    let hop_summary = format!("redirect hop {hop_pattern_key}");
                    let hop_preauthorized_write = self.is_mutating_http_preauthorized(
                        &fresh_state,
                        next_in_scope,
                        next_is_sms,
                        next_action_class,
                        &next_method_upper,
                        &next_url,
                        next_body.as_deref(),
                    );
                    if let Err(err) = self
                        .enforce_http_risk_gate(
                            &fresh_state,
                            &exec_id,
                            actor,
                            actor_id,
                            req.intent_id.as_deref(),
                            next_action_class,
                            Some(next_host.clone()),
                            &hop_pattern_key,
                            &hop_summary,
                            hop_verifier_bypass,
                            hop_preauthorized_write,
                        )
                        .await
                    {
                        let hop_kind = if next_action_class == RiskActionClass::OutOfScopeEgress {
                            DenialKind::OutOfScope
                        } else {
                            DenialKind::RiskGateDenied
                        };
                        record_hop_denied(err.to_string(), hop_kind);
                        return Err(err);
                    }

                    let hop_target_port = next_port.unwrap_or(if next_url.scheme() == "https" {
                        443
                    } else {
                        80
                    });
                    let hop_is_loopback = matches!(
                        next_host.as_str(),
                        "127.0.0.1" | "localhost" | "::1" | "[::1]"
                    );
                    let hop_up_cfg = up_cfg_opt
                        .as_ref()
                        .filter(|cfg| !hop_is_loopback && !cfg.should_bypass_host(&next_host));
                    current_pinned_addrs = match resolve_and_validate_target_addrs_with_proxy(
                        &fresh_state,
                        &next_host,
                        hop_target_port,
                        &self.dns_overrides,
                        hop_up_cfg,
                    )
                    .await
                    {
                        Ok(addrs) => addrs,
                        Err(err) => {
                            record_hop_denied(err.to_string(), DenialKind::RiskGateDenied);
                            return Err(err);
                        }
                    };

                    if let Some(ref sk) = hop_sms_key
                        && let Err(err) = commit_sms_dispatch(
                            self.store.directory(),
                            &self.sms_real_phone_dispatches,
                            sk,
                            next_url.path(),
                        )
                    {
                        record_hop_denied(err.to_string(), DenialKind::RiskGateDenied);
                        return Err(err);
                    }

                    if !same_origin {
                        // Use a strict safe-header allowlist on cross-origin redirects so custom
                        // credentials (`X-Access-Key`, `X-App-Key`, `X-Password`, `Host`, etc.)
                        // are never leaked across origins (`#69.2`).
                        current_headers.retain(|k, _| is_safe_cross_origin_redirect_header(k));
                    }
                    if next_body.is_none() {
                        current_headers.retain(|k, _| {
                            !k.eq_ignore_ascii_case("content-length")
                                && !k.eq_ignore_ascii_case("content-type")
                        });
                    }
                    self.enforce_rate_limit(&next_host, fresh_state.policy.rate_limit_ms)
                        .await;
                    current_method = next_method;
                    current_body = next_body;
                    current_url = next_url;
                    hops += 1;
                    continue;
                }
            }

            let is_js_bundle = current_method == "GET"
                && {
                    let path_lc = current_url.path().to_ascii_lowercase();
                    path_lc.ends_with(".js") || path_lc.ends_with(".mjs")
                }
                && resp_headers.iter().any(|(k, v)| {
                    if !k.eq_ignore_ascii_case("content-type") {
                        return false;
                    }
                    let ct = v.to_ascii_lowercase();
                    ct.contains("javascript")
                        || ct.contains("ecmascript")
                        || ct.starts_with("text/plain")
                });
            let capture_limit = if is_js_bundle {
                MAX_JS_BUNDLE_CAPTURE_BYTES
            } else {
                MAX_HTTP_CAPTURE_BYTES
            };
            let (resp_bytes, total_body_len, _truncated) =
                match read_bounded_response_body(resp, capture_limit).await {
                    Ok(res) => res,
                    Err(e) => {
                        let endpoint = transport_error_observation_with_state(
                            Some(&state),
                            &exec_id,
                            current_method.as_str(),
                            &current_url,
                            req.auth_role.as_deref(),
                            &current_headers,
                            current_body.as_deref(),
                            req.intent_id.clone(),
                            actor,
                        );
                        let active_aid = super::current_active_attempt_id().or_else(|| {
                            super::resolve_effective_attempt_id_in_state(
                                &state,
                                req.intent_id.as_deref(),
                            )
                        });
                        let err_receipts = super::ambient_wire::finalize_capability_receipts(
                            &pending_capability_receipts,
                            &exec_id,
                            active_aid.as_deref(),
                            super::ambient_wire::ReceiptExecOutcome::TransportError,
                        );
                        let _ = self.record_execution_attributed(ExecutionRecord {
                            id: exec_id,
                            actor,
                            actor_id: actor_id.to_string(),
                            tool: "http_request".into(),
                            target: Some(cur_host_str),
                            args_preview: pattern_key,
                            status: ExecutionStatus::Failed,
                            exit_code: None,
                            artifact_hashes: BTreeSet::new(),
                            started_at_ms,
                            finished_at_ms: Some(now_ms()),
                            intent_id: req.intent_id,
                            error: Some(e.to_string()),
                            endpoint,
                            intel_usage: None,
                            denial_kind: None,
                            attempt_id: None,
                            capability_receipts: err_receipts,
                        });
                        return Err(RuntimeError::Http(e.to_string()));
                    }
                };
            let redir = if (300..400).contains(&status_code) {
                location
            } else {
                None
            };
            let final_u = if hops > 0 {
                Some(current_url.to_string())
            } else {
                None
            };
            break (
                status_code,
                resp_headers,
                set_cookies,
                resp_bytes,
                total_body_len,
                redir,
                final_u,
            );
        };

        let body_len = total_body_len;
        let is_binary = detect_binary_response(&resp_headers, &resp_bytes);
        let body_full = if is_binary {
            format!(
                "[BINARY RESPONSE: {} bytes, content-type={}; raw bytes preserved in artifact — use shell_exec/curl to download to workspace for binary analysis]",
                body_len,
                resp_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("unknown")
            )
        } else {
            let clean_bytes = resp_bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(&resp_bytes);
            String::from_utf8_lossy(
                &clean_bytes[..clean_bytes.len().min(MAX_JS_BUNDLE_CAPTURE_BYTES)],
            )
            .into_owned()
        };

        let capture = serde_json::json!({
            "request": {
                "method": method_upper,
                "url": effective_url.as_str(),
                "headers": initial_sent_headers,
                "body": effective_body,
                "follow_redirects": req.follow_redirects,
            },
            "response": {
                "status": status_code,
                "final_url": final_url,
                "redirect_location": redirect_location,
                "headers": resp_headers,
                "set_cookies": set_cookies,
                "is_binary": is_binary,
                "body_len": body_len,
                "body": body_full,
            }
        });

        self.harvest_session_refresh_recipe_from_exchange(
            &effective_url,
            &method_upper,
            status_code,
            &initial_sent_headers,
            effective_body.as_deref(),
            &set_cookies,
            &body_full,
            req.auth_role.as_deref(),
        );
        if status_code == 403
            && let Some(ref auth_role) = req.auth_role
        {
            self.mark_burner_profile_banned_if_applicable(auth_role, &body_full);
        }
        let meta = self.store.store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("{method_upper} {}", parsed.path()),
            &serde_json::to_vec_pretty(&capture)?,
        )?;

        let body_preview: String = body_full.chars().take(16_000).collect();
        let telemetry = crate::telemetry::harvest_http_telemetry(
            &self.store,
            actor,
            actor_id,
            &method_upper,
            final_url.as_deref().unwrap_or(parsed.as_str()),
            status_code,
            &resp_headers,
            &set_cookies,
            &body_preview,
            Some(&meta.hash),
        );

        // The structured observation rides on the execution record. A ledger append
        // already costs a state clone and an fsync; coverage is not worth a second one.
        let content_type = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.chars().take(128).collect::<String>());
        let eff_url_for_sig = final_url
            .as_deref()
            .and_then(|u| Url::parse(u).ok())
            .unwrap_or_else(|| parsed.clone());
        let eff_origin_for_sig = holmes_kernel::normalize_web_origin_url(eff_url_for_sig.as_str())
            .unwrap_or_else(|| eff_url_for_sig.origin().ascii_serialization());
        let latest_state_for_sig = self.store.read_arc().unwrap_or_else(|_| state.clone());
        let hard_soft_404 = !is_binary
            && crate::telemetry::is_calibrated_hard_spa_soft_404(
                &latest_state_for_sig,
                &eff_origin_for_sig,
                status_code,
                eff_url_for_sig.path(),
                &resp_headers,
                &resp_bytes,
            );
        let obs_signal = EndpointSignal::classify(
            Some(status_code),
            telemetry.waf_warning.is_some(),
            hard_soft_404,
        );
        let explicit_ban = super::ambient_wire::detect_explicit_ban_signature(
            Some(status_code),
            &resp_headers,
            if is_binary { &[] } else { &resp_bytes },
        );
        let mut endpoint = wire_observation_with_state(
            Some(&latest_state_for_sig),
            &exec_id,
            &method_upper,
            &parsed,
            req.auth_role.as_deref(),
            &current_headers,
            current_body.as_deref(),
            req.intent_id.clone(),
            actor,
            Some(status_code),
            obs_signal,
            content_type,
            body_len as u64,
            if is_binary { &[] } else { &resp_bytes },
            Some(meta.hash.clone()),
        );
        if let Some(ref mut ep) = endpoint {
            ep.explicit_ban_signature = explicit_ban;
        }
        let active_aid = super::current_active_attempt_id().or_else(|| {
            super::resolve_effective_attempt_id_in_state(
                &latest_state_for_sig,
                req.intent_id.as_deref(),
            )
        });
        let capability_receipts = super::ambient_wire::finalize_capability_receipts(
            &pending_capability_receipts,
            &exec_id,
            active_aid.as_deref(),
            super::ambient_wire::ReceiptExecOutcome::Response {
                status: status_code,
                signal: obs_signal,
                explicit_ban,
            },
        );

        let recorded_obs = endpoint.clone();
        let mut updated = self.record_execution_attributed(ExecutionRecord {
            id: exec_id.clone(),
            actor,
            actor_id: actor_id.to_string(),
            tool: "http_request".into(),
            target: Some(host),
            args_preview: pattern_key,
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms,
            finished_at_ms: Some(now_ms()),
            intent_id: req.intent_id,
            error: None,
            endpoint,
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts,
        })?;

        if in_scope
            && let Some(ref obs) = recorded_obs
            && updated.is_obs_default_business_success(obs)
        {
            let eff_url = final_url
                .as_deref()
                .and_then(|u| Url::parse(u).ok())
                .unwrap_or_else(|| parsed.clone());
            if let Some(next_state) = self.harvest_passive_fixtures_and_login_session(
                &updated,
                obs,
                &eff_url,
                &method_upper,
                req.auth_role.as_deref(),
                &initial_sent_headers,
                req.body.as_deref(),
                status_code,
                &resp_headers,
                &set_cookies,
                if is_binary { "" } else { &body_full },
                &body_preview,
                &meta.hash,
            ) {
                updated = next_state;
            }
        }
        let _ = self.sync_traffic_index();

        let _ = self.events.send(RuntimeEvent::TrafficCaptured {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            method: method_upper.clone(),
            url: req.url,
            status: status_code,
            artifact_hash: meta.hash.clone(),
        });
        let _ = self.events.send(RuntimeEvent::ExecutionFinished {
            case_id: updated.case_id.clone(),
            execution_id: exec_id.clone(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status_code as i32),
            artifact_hashes: vec![meta.hash.clone()],
            duration_ms: started_instant.elapsed().as_millis() as u64,
        });
        let _ = self.events.send(RuntimeEvent::CaseUpdated {
            case_id: updated.case_id.clone(),
            revision: updated.revision,
        });

        let probe_resp = HttpProbeResponse {
            execution_id: exec_id,
            status: status_code,
            final_url,
            redirect_location,
            headers: resp_headers,
            set_cookies,
            is_binary,
            body_preview,
            body_len,
            artifact_hash: meta.hash,
            waf_warning: telemetry.waf_warning,
            soft_404_hint: telemetry.soft_404_hint,
        };
        self.record_wire_exchange_for_exact_dedup(
            actor,
            &method_upper,
            effective_url.as_str(),
            req.auth_role.as_deref(),
            &current_headers,
            effective_body.as_deref(),
            req.follow_redirects,
            &updated,
            &probe_resp,
        );
        Ok(probe_resp)
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_exact_wire_dedup_key(
        method_upper: &str,
        canonical_url: &str,
        auth_role: Option<&str>,
        effective_headers: &BTreeMap<String, String>,
        body: Option<&str>,
        follow_redirects: bool,
        origin_mutation_epoch: u64,
        prim_epoch: u64,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"holmes-exact-wire-v1\0");
        hasher.update(method_upper.as_bytes());
        hasher.update(b"\0");
        hasher.update(canonical_url.as_bytes());
        hasher.update(b"\0");
        hasher.update(auth_role.unwrap_or("none").trim().as_bytes());
        hasher.update(b"\0");
        let mut norm_hdrs: Vec<(String, &str)> = effective_headers
            .iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.as_str()))
            .collect();
        norm_hdrs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        for (k, v) in norm_hdrs {
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update(v.as_bytes());
            hasher.update(b"\n");
        }
        hasher.update(b"\0");
        if let Some(b) = body {
            hasher.update(b.as_bytes());
        }
        hasher.update(b"\0");
        hasher.update(&[u8::from(follow_redirects)]);
        hasher.update(&origin_mutation_epoch.to_le_bytes());
        hasher.update(&prim_epoch.to_le_bytes());
        hasher.finalize().to_hex().to_string()
    }

    fn origin_primitive_epoch(state: &CaseState, norm_origin: &str) -> u64 {
        state
            .primitives
            .values()
            .filter(|p| p.target.eq_ignore_ascii_case(norm_origin))
            .map(|p| {
                p.recorded_at_revision
                    .wrapping_mul(131)
                    .wrapping_add(u64::from(p.verified) * 17)
                    .wrapping_add(u64::from(p.invalidated) * 31)
            })
            .fold(0u64, u64::wrapping_add)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_wire_exchange_for_exact_dedup(
        &self,
        actor: ActorRole,
        method_upper: &str,
        canonical_url: &str,
        auth_role: Option<&str>,
        effective_headers: &BTreeMap<String, String>,
        body: Option<&str>,
        follow_redirects: bool,
        state: &CaseState,
        resp: &HttpProbeResponse,
    ) {
        let Some(norm_origin) = holmes_kernel::normalize_web_origin_url(canonical_url) else {
            return;
        };
        let is_state_mutation = (matches!(method_upper, "POST" | "PUT" | "PATCH" | "DELETE")
            && resp.status < 400)
            || (!resp.set_cookies.is_empty() && (200..400).contains(&resp.status));
        let Ok(mut cache) = self.exact_wire_cache.lock() else {
            return;
        };
        if is_state_mutation {
            let epoch = cache.origin_mutation_epoch.entry(norm_origin).or_insert(0);
            *epoch = epoch.wrapping_add(1);
            return;
        }
        if matches!(actor, ActorRole::Verifier | ActorRole::Operator) {
            return;
        }
        if matches!(resp.status, 401 | 403 | 404 | 405) && resp.waf_warning.is_none() {
            let mut_epoch = cache
                .origin_mutation_epoch
                .get(&norm_origin)
                .copied()
                .unwrap_or(0);
            let prim_epoch = Self::origin_primitive_epoch(state, &norm_origin);
            let key = Self::compute_exact_wire_dedup_key(
                method_upper,
                canonical_url,
                auth_role,
                effective_headers,
                body,
                follow_redirects,
                mut_epoch,
                prim_epoch,
            );
            if cache.entries.len() >= 1024 && !cache.entries.contains_key(&key) {
                cache.entries.clear();
            }
            cache.entries.insert(key, resp.clone());
        }
    }

    /// Look up a byte-identical prior deterministic peripheral rejection (`401/403/404/405`)
    /// under the exact same URL (including concrete path IDs and query), effective credential +
    /// custom headers, request body, origin state-mutation epoch, and origin primitive epoch (`R2.5`).
    ///
    /// Never intercepts `Verifier` (`Truth Gate #2`) or `Operator` requests.
    pub fn lookup_exact_wire_dedup(
        &self,
        actor: ActorRole,
        req: &HttpProbeRequest,
    ) -> Option<HttpProbeResponse> {
        if matches!(actor, ActorRole::Verifier | ActorRole::Operator) {
            return None;
        }
        let state = self.store.read_arc().ok()?;
        let parsed = Url::parse(&req.url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        let host = parsed.host_str()?.to_string();
        if state.policy.denied_by(&host, parsed.path()).is_some()
            || state.policy.held_by(&host, parsed.path()).is_some()
        {
            return None;
        }
        let canonical_url = parsed.as_str().to_string();
        let norm_origin = holmes_kernel::normalize_web_origin_url(&canonical_url)?;
        let method_upper = if req.method.trim().is_empty() {
            "GET".to_string()
        } else {
            req.method.trim().to_ascii_uppercase()
        };
        let mut effective_headers = req.headers.clone();
        if let Some(ref auth_role) = req.auth_role
            && self
                .inject_optional_vault_role_headers_for_url(
                    auth_role,
                    &canonical_url,
                    &state,
                    &mut effective_headers,
                )
                .is_err()
        {
            return None;
        }
        let mut effective_parsed = parsed;
        if let Some(ref auth_role) = req.auth_role {
            let qp = self.resolve_optional_vault_role_query_params_for_url(
                auth_role,
                &canonical_url,
                &state,
            );
            if !qp.is_empty() {
                let updated_u = crate::vault::apply_query_params_to_url(&canonical_url, &qp);
                if let Ok(new_parsed) = Url::parse(&updated_u) {
                    effective_parsed = new_parsed;
                }
            }
        }
        let mut effective_body = req.body.clone();
        let _ = self.apply_ambient_transport_and_primitive_transforms(
            &state,
            &method_upper,
            &mut effective_parsed,
            &mut effective_headers,
            &mut effective_body,
            req.intent_id.as_deref(),
            req.session_slot.as_deref(),
            req.auth_role.as_deref(),
            &req.suppress_ambient_headers,
        );
        if let Some(ref slot) = req.session_slot {
            self.inject_slot_cookies(&host, slot, &mut effective_headers);
        }
        let effective_canonical_url = effective_parsed.as_str().to_string();
        let prim_epoch = Self::origin_primitive_epoch(&state, &norm_origin);
        let mut cache = self.exact_wire_cache.lock().ok()?;
        let mut_epoch = cache
            .origin_mutation_epoch
            .get(&norm_origin)
            .copied()
            .unwrap_or(0);
        let key = Self::compute_exact_wire_dedup_key(
            &method_upper,
            &effective_canonical_url,
            req.auth_role.as_deref(),
            &effective_headers,
            effective_body.as_deref(),
            req.follow_redirects,
            mut_epoch,
            prim_epoch,
        );
        let hit = cache.entries.get(&key).cloned()?;
        if let Some(ref iid) = req.intent_id {
            if cache.dedup_probe_timestamps.len() >= 4096 {
                cache.dedup_probe_timestamps.drain(..2048);
            }
            cache.dedup_probe_timestamps.push((iid.clone(), now_ms()));
        }
        Some(hit)
    }

    /// Return `(intent_id, timestamp_ms)` entries for deduplicated cached probes so `StallGuard`
    /// still counts repeated dead-line probe attempts even when wire sockets were saved.
    pub fn dedup_cached_probe_timestamps(&self) -> Vec<(String, u64)> {
        self.exact_wire_cache
            .lock()
            .map(|c| c.dedup_probe_timestamps.clone())
            .unwrap_or_default()
    }

    /// Run many `http_request`s with bounded concurrency. Every item goes through the
    /// same ban / scope / risk gate, artifact capture, and endpoint observation as a
    /// single `http_request`. Two things a batch will not do: wait on an interactive
    /// approval (a gated item rejects the whole batch up front, naming the item), and
    /// keep firing after the target shows a WAF or rate-limit response.
    pub async fn http_batch(
        &self,
        actor: ActorRole,
        actor_id: &str,
        items: Vec<(Option<String>, HttpProbeRequest)>,
        concurrency: usize,
        stop_on_block: bool,
    ) -> Result<HttpBatchResponse> {
        let started = Instant::now();
        if items.is_empty() {
            return Err(RuntimeError::Denied(
                "http_batch needs at least one request".into(),
            ));
        }
        if items.len() > MAX_HTTP_BATCH_ITEMS {
            return Err(RuntimeError::Denied(format!(
                "http_batch is limited to {MAX_HTTP_BATCH_ITEMS} requests per call (got {})",
                items.len()
            )));
        }
        let state = self.ensure_runnable(actor)?;

        // #94 Item 3: Partition items individually instead of aborting valid siblings when a
        // subset hits Scope, operator bans, Origin-Pinning, or RiskTier::Approve / RiskTier::Deny.
        let mut seen = BTreeSet::new();
        let mut planned = Vec::new();
        let mut partitioned_outcomes: Vec<HttpBatchItemOutcome> = Vec::new();
        let mut first_reject_err: Option<RuntimeError> = None;
        for (index, (label, mut item)) in items.into_iter().enumerate() {
            if item.method.trim().is_empty() {
                item.method = "GET".to_string();
            }
            let method_upper = item.method.trim().to_ascii_uppercase();
            item.method = method_upper.clone();
            let role = endpoint_role(item.auth_role.as_deref(), actor);

            let parsed = match Url::parse(&item.url) {
                Ok(u) => u,
                Err(e) => {
                    let reason = format!(
                        "http_batch request #{index}: invalid URL '{}': {e}",
                        item.url
                    );
                    first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                    partitioned_outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method: method_upper,
                        url: item.url,
                        role,
                        status: None,
                        signal: EndpointSignal::Denied,
                        body_len: 0,
                        artifact_hash: None,
                        execution_id: None,
                        body_preview: None,
                        redirect_location: None,
                        error: Some(reason),
                    });
                    continue;
                }
            };
            if !matches!(parsed.scheme(), "http" | "https") {
                let reason =
                    format!("http_batch request #{index}: only http/https URLs are supported");
                first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    body_preview: None,
                    redirect_location: None,
                    error: Some(reason),
                });
                continue;
            }
            let Some(host) = parsed.host_str() else {
                let reason = format!("http_batch request #{index}: URL is missing host");
                first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    body_preview: None,
                    redirect_location: None,
                    error: Some(reason),
                });
                continue;
            };
            if Method::from_bytes(method_upper.as_bytes()).is_err() {
                let reason = format!(
                    "http_batch request #{index}: invalid HTTP method '{}'",
                    item.method
                );
                first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    body_preview: None,
                    redirect_location: None,
                    error: Some(reason),
                });
                continue;
            }
            if let Some(rule) = state.policy.denied_by(host, parsed.path()) {
                let err = operator_ban_error(rule);
                let reason = err.to_string();
                let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                let endpoint = denied_observation_with_state(
                    Some(&state),
                    &denied_id,
                    &method_upper,
                    &parsed,
                    item.auth_role.as_deref(),
                    &item.headers,
                    item.body.as_deref(),
                    item.intent_id.clone(),
                    actor,
                );
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: denied_id.clone(),
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_batch".into(),
                    target: Some(host.to_string()),
                    args_preview: format!("{method_upper} {}", parsed.as_str()),
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: item.intent_id,
                    error: Some(reason.clone()),
                    endpoint,
                    intel_usage: None,
                    denial_kind: Some(DenialKind::HardDenyRule),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                first_reject_err.get_or_insert(err);
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: Some(denied_id),
                    body_preview: None,
                    redirect_location: None,
                    error: Some(reason),
                });
                continue;
            }
            if let Some(hold) = state.policy.held_by(host, parsed.path()) {
                let err = pending_chat_hold_error(hold);
                let reason = err.to_string();
                let denied_id = format!("exec-{}", &Uuid::new_v4().simple().to_string()[..12]);
                let endpoint = denied_observation_with_state(
                    Some(&state),
                    &denied_id,
                    &method_upper,
                    &parsed,
                    item.auth_role.as_deref(),
                    &item.headers,
                    item.body.as_deref(),
                    item.intent_id.clone(),
                    actor,
                );
                let _ = self.record_execution_attributed(ExecutionRecord {
                    id: denied_id.clone(),
                    actor,
                    actor_id: actor_id.to_string(),
                    tool: "http_batch".into(),
                    target: Some(host.to_string()),
                    args_preview: format!("{method_upper} {}", parsed.as_str()),
                    status: ExecutionStatus::Denied,
                    exit_code: None,
                    artifact_hashes: BTreeSet::new(),
                    started_at_ms: now_ms(),
                    finished_at_ms: Some(now_ms()),
                    intent_id: item.intent_id,
                    error: Some(reason.clone()),
                    endpoint,
                    intel_usage: None,
                    denial_kind: Some(DenialKind::PendingChatHold),
                    attempt_id: None,
                    capability_receipts: Vec::new(),
                });
                first_reject_err.get_or_insert(err);
                partitioned_outcomes.push(HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url: item.url,
                    role,
                    status: None,
                    signal: EndpointSignal::Denied,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: Some(denied_id),
                    body_preview: None,
                    redirect_location: None,
                    error: Some(reason),
                });
                continue;
            }
            let (_in_scope, _is_osint, _is_sms, class) = classify_http_action(
                &state,
                host,
                parsed.port_or_known_default(),
                parsed.path(),
                parsed.query().unwrap_or(""),
                &method_upper,
            );
            if let Some(ref auth_role) = item.auth_role {
                let mut probe_hdrs = BTreeMap::new();
                if let Err(e) = self.inject_optional_vault_role_headers_for_url(
                    auth_role,
                    parsed.as_str(),
                    &state,
                    &mut probe_hdrs,
                ) {
                    let reason = format!(
                        "http_batch request #{index} ({method_upper} {}): {e}",
                        parsed.as_str()
                    );
                    first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                    partitioned_outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method: method_upper,
                        url: item.url,
                        role,
                        status: None,
                        signal: EndpointSignal::Denied,
                        body_len: 0,
                        artifact_hash: None,
                        execution_id: None,
                        body_preview: None,
                        redirect_location: None,
                        error: Some(reason),
                    });
                    continue;
                }
            }
            let pattern_key = format!("{method_upper} {}", parsed.as_str());
            match state.evaluate_risk_for(
                actor,
                actor_id,
                item.intent_id.as_deref(),
                class,
                Some(&pattern_key),
            ) {
                RiskTier::Auto => {}
                RiskTier::Deny => {
                    let reason = format!(
                        "http_batch request #{index} ({pattern_key}) is denied by BoundaryPolicy"
                    );
                    first_reject_err.get_or_insert_with(|| RuntimeError::Denied(reason.clone()));
                    partitioned_outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method: method_upper,
                        url: item.url,
                        role,
                        status: None,
                        signal: EndpointSignal::Denied,
                        body_len: 0,
                        artifact_hash: None,
                        execution_id: None,
                        body_preview: None,
                        redirect_location: None,
                        error: Some(reason),
                    });
                    continue;
                }
                RiskTier::Approve => {
                    if actor != ActorRole::Verifier
                        && self.is_mutating_http_preauthorized(
                            &state,
                            _in_scope,
                            _is_sms,
                            class,
                            &method_upper,
                            &parsed,
                            item.body.as_deref(),
                        )
                    {
                        // Pre-authorized test-role / Holmes-created fixture write probe.
                    } else {
                        let reason = format!(
                            "request #{index} ({pattern_key}) requires interactive approval; submit individually via http_request"
                        );
                        first_reject_err.get_or_insert_with(|| {
                            RuntimeError::Denied(format!("http_batch {reason}"))
                        });
                        partitioned_outcomes.push(HttpBatchItemOutcome {
                            index,
                            label,
                            method: method_upper,
                            url: item.url,
                            role,
                            status: None,
                            signal: EndpointSignal::NeedsApproval,
                            body_len: 0,
                            artifact_hash: None,
                            execution_id: None,
                            body_preview: None,
                            redirect_location: None,
                            error: Some(reason),
                        });
                        continue;
                    }
                }
            }
            let dedup_key = format!(
                "{method_upper} {} {:?} {:?} {:?}",
                item.url, item.auth_role, item.headers, item.body
            );
            if !seen.insert(dedup_key) {
                continue;
            }
            planned.push((index, label, item, method_upper));
        }
        if planned.is_empty() {
            if let Some(err) = first_reject_err {
                return Err(err);
            }
            return Err(RuntimeError::Denied(
                "http_batch: every request was a duplicate".into(),
            ));
        }

        // Bounded concurrency without a semaphore: the in-flight futures are lazy (not
        // spawned), so they only progress while `in_flight` is polled. Refill up to the
        // bound, then always await one completion before refilling again.
        let concurrency = concurrency.clamp(1, MAX_HTTP_BATCH_CONCURRENCY);
        let total = planned.len();
        let mut queue = planned.into_iter();
        let mut in_flight = FuturesUnordered::new();
        let mut executed_outcomes = Vec::new();
        let mut stopped_early: Option<String> = None;
        loop {
            while stopped_early.is_none()
                && in_flight.len() < concurrency
                && let Some((index, label, item, method_upper)) = queue.next()
            {
                let role = endpoint_role(item.auth_role.as_deref(), actor);
                let url = item.url.clone();
                in_flight.push(async move {
                    let result = self.http_request(actor, actor_id, item).await;
                    (index, label, method_upper, url, role, result)
                });
            }
            let Some((index, label, method_upper, url, role, result)) = in_flight.next().await
            else {
                break;
            };
            let outcome = match result {
                Ok(resp) => {
                    let signal = self
                        .store
                        .read_arc()
                        .ok()
                        .and_then(|st| {
                            st.executions
                                .get(&resp.execution_id)
                                .and_then(|ex| ex.endpoint.as_ref())
                                .map(|ep| ep.signal)
                        })
                        .unwrap_or_else(|| {
                            let hard_s404 = if let (Ok(st), Ok(u)) =
                                (self.store.read_arc(), Url::parse(&url))
                            {
                                let orig = holmes_kernel::normalize_web_origin_url(u.as_str())
                                    .unwrap_or_else(|| u.origin().ascii_serialization());
                                !resp.is_binary
                                    && crate::telemetry::is_calibrated_hard_spa_soft_404(
                                        &st,
                                        &orig,
                                        resp.status,
                                        u.path(),
                                        &resp.headers,
                                        resp.body_preview.as_bytes(),
                                    )
                            } else {
                                false
                            };
                            EndpointSignal::classify(
                                Some(resp.status),
                                resp.waf_warning.is_some(),
                                hard_s404,
                            )
                        });
                    let redirect_location = resp
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .map(|(_, v)| v.trim().chars().take(180).collect::<String>())
                        .filter(|s| !s.is_empty());
                    let body_preview = if !resp.is_binary
                        && !resp.body_preview.trim().is_empty()
                        && !resp.body_preview.starts_with("[BINARY RESPONSE")
                    {
                        let clipped: String = resp.body_preview.trim().chars().take(240).collect();
                        (!clipped.is_empty()).then_some(clipped)
                    } else {
                        None
                    };
                    HttpBatchItemOutcome {
                        index,
                        label,
                        method: method_upper,
                        url,
                        role,
                        status: Some(resp.status),
                        signal,
                        body_len: resp.body_len,
                        artifact_hash: Some(resp.artifact_hash),
                        execution_id: Some(resp.execution_id),
                        body_preview,
                        redirect_location,
                        error: None,
                    }
                }
                Err(err) => HttpBatchItemOutcome {
                    index,
                    label,
                    method: method_upper,
                    url,
                    role,
                    status: None,
                    signal: EndpointSignal::TransportError,
                    body_len: 0,
                    artifact_hash: None,
                    execution_id: None,
                    body_preview: None,
                    redirect_location: None,
                    error: Some(err.to_string()),
                },
            };
            let blocked = outcome.signal == EndpointSignal::WafBlock || outcome.status == Some(429);
            if stop_on_block && stopped_early.is_none() && blocked {
                stopped_early = Some(format!(
                    "request #{index} hit a WAF / rate-limit response (status {:?}); the remaining {} request(s) were not sent",
                    outcome.status,
                    total - executed_outcomes.len() - 1 - in_flight.len()
                ));
            }
            executed_outcomes.push(outcome);
        }
        let sent = executed_outcomes.len();
        let mut outcomes = partitioned_outcomes;
        outcomes.extend(executed_outcomes);
        outcomes.sort_by_key(|o| o.index);
        Ok(HttpBatchResponse {
            sent,
            outcomes,
            stopped_early,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    fn inject_slot_cookies(&self, host: &str, slot: &str, headers: &mut BTreeMap<String, String>) {
        let jar = self.session_bus.slot_cookies(host, slot);
        let Some(mut merged) = jar.filter(|m| !m.is_empty()) else {
            return;
        };
        // Explicit caller cookies take precedence on key collisions while inheriting slot cookies.
        let existing_key = headers
            .keys()
            .find(|k| k.eq_ignore_ascii_case("cookie"))
            .cloned();
        if let Some(ref k) = existing_key
            && let Some(raw_existing) = headers.get(k)
        {
            for pair in raw_existing.split(';') {
                if let Some((ck, cv)) = pair.trim().split_once('=')
                    && !ck.trim().is_empty()
                {
                    merged.insert(ck.trim().to_string(), cv.trim().to_string());
                }
            }
            headers.remove(k);
        }
        let cookie_hdr = merged
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie_hdr.is_empty() {
            headers.insert("Cookie".into(), cookie_hdr);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_slot_exchange_headers(
        &self,
        host: &str,
        slot: &str,
        principal: Option<&str>,
        set_cookies: &[String],
        resp_headers: &BTreeMap<String, String>,
        execution_id: Option<&str>,
    ) {
        let epoch = self
            .store
            .read_arc()
            .map(|s| s.credential_epoch)
            .unwrap_or(0);
        let _ = self.sync_exchange_headers_to_session_bus(
            host,
            slot,
            principal,
            epoch,
            set_cookies,
            resp_headers,
            execution_id,
        );
    }

    // -----------------------------------------------------------------------
    // Externalized Origin-Pinned Credential Vault API (`#95` Step 1)
    // -----------------------------------------------------------------------

    pub fn ensure_vault_synced(&self) -> Result<Vec<serde_json::Value>> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        crate::vault::ensure_case_vault_synced(&self.store)
    }

    pub fn read_vault_auth_profiles_raw(&self) -> Option<String> {
        let entries = self.ensure_vault_synced().ok()?;
        let vault_path = self.store.vault_auth_profiles_path();
        if entries.is_empty() && !vault_path.exists() {
            return None;
        }
        serde_json::to_string_pretty(&entries).ok()
    }

    pub fn write_vault_auth_profiles(
        &self,
        actor: ActorRole,
        actor_id: &str,
        raw_json: &str,
        replace: bool,
    ) -> Result<ArtifactMeta> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let sandbox = LocalWorkspaceSandbox::new(self.store.workspace_dir());
        sandbox.prepare()?;
        let (_vault_entries, projected_json) =
            crate::vault::persist_case_vault_and_projection(&self.store, raw_json, replace)?;
        // Store ONLY the redacted metadata projection in `artifacts/` so `artifact:<hash>` reads
        // never expose cleartext session material!
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/json",
            "workspace:auth_profiles.json",
            projected_json.as_bytes(),
        )?;
        Ok(meta)
    }

    pub fn save_vault_auth_profile(
        &self,
        actor: ActorRole,
        actor_id: &str,
        profile_entry: &serde_json::Value,
    ) -> Result<ArtifactMeta> {
        let payload = if profile_entry.is_array() {
            serde_json::to_string(profile_entry)?
        } else {
            serde_json::to_string(&serde_json::json!([profile_entry]))?
        };
        self.write_vault_auth_profiles(actor, actor_id, &payload, false)
    }

    pub fn delete_vault_auth_profile_role(
        &self,
        actor: ActorRole,
        actor_id: &str,
        role: &str,
    ) -> Result<Option<ArtifactMeta>> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(projected_json) = crate::vault::delete_case_vault_role(&self.store, role)? else {
            return Ok(None);
        };
        let meta = self.store.store_artifact(
            actor,
            actor_id,
            "application/json",
            "workspace:auth_profiles.json",
            projected_json.as_bytes(),
        )?;
        Ok(Some(meta))
    }

    pub fn vault_secret_literals(&self) -> Vec<String> {
        let _guard = self.fs_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        crate::vault::extract_vault_secret_literals(&self.store)
    }

    fn strip_all_auth_headers_for_unauth(&self, headers: &mut BTreeMap<String, String>) {
        let mut custom_auth_hdrs: Vec<String> = Vec::new();
        if let Ok(entries) = self.ensure_vault_synced() {
            for e in entries {
                if let Some(obj) = e.as_object()
                    && let Some(hn) = obj
                        .get("header_name")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    custom_auth_hdrs.push(hn.to_string());
                }
            }
        }
        headers.retain(|k, _| {
            !k.eq_ignore_ascii_case("cookie")
                && !k.eq_ignore_ascii_case("authorization")
                && !k.eq_ignore_ascii_case("x-token")
                && !k.eq_ignore_ascii_case("x-access-token")
                && !k.eq_ignore_ascii_case("x-api-key")
                && !custom_auth_hdrs.iter().any(|ch| k.eq_ignore_ascii_case(ch))
        });
    }

    pub fn resolve_auth_profile_headers_for_url(
        &self,
        profile_name: &str,
        target_url: &str,
        state: &CaseState,
        headers: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let trimmed = profile_name.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("unauth")
            || trimmed.eq_ignore_ascii_case("anonymous")
        {
            self.strip_all_auth_headers_for_unauth(headers);
            return Ok(());
        }
        let entries = self.ensure_vault_synced()?;
        if entries.is_empty() && !self.store.vault_auth_profiles_path().exists() {
            return Err(RuntimeError::Denied(format!(
                "workspace/auth_profiles.json not found while resolving auth_profile '{trimmed}'"
            )));
        }
        let resolved_profile = if let Some(exact) =
            crate::vault::find_vault_profile_by_name(&entries, trimmed)
        {
            Some(exact)
        } else if trimmed.eq_ignore_ascii_case("default") {
            let matching: Vec<&serde_json::Value> = entries
                .iter()
                .filter(|entry| {
                    entry
                        .get("status")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("active")
                        .eq_ignore_ascii_case("active")
                        && crate::vault::profile_allows_target_origin(entry, target_url, state)
                            .is_ok()
                })
                .collect();
            if matching.len() == 1 {
                Some(matching[0])
            } else {
                None
            }
        } else {
            None
        };
        let Some(profile) = resolved_profile else {
            let mut matching_roles = Vec::new();
            let mut all_roles = Vec::new();
            for entry in &entries {
                if let Some(rname) = entry
                    .get("role")
                    .or_else(|| entry.get("id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('_'))
                {
                    if crate::vault::profile_allows_target_origin(entry, target_url, state).is_ok()
                    {
                        matching_roles.push(rname.to_string());
                    }
                    let origins = entry
                        .get("allowed_origins")
                        .and_then(serde_json::Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(serde_json::Value::as_str)
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default();
                    if origins.is_empty() {
                        all_roles.push(rname.to_string());
                    } else {
                        all_roles.push(format!("{rname}->{origins}"));
                    }
                }
            }
            let target_orig = holmes_kernel::normalize_web_origin_url(target_url)
                .unwrap_or_else(|| target_url.to_string());
            let hint = if !matching_roles.is_empty() {
                format!(
                    " (vault roles matching '{target_orig}': [{}])",
                    matching_roles.join(", ")
                )
            } else if !all_roles.is_empty() {
                format!(
                    " (no vault role matches '{target_orig}'; available vault roles: [{}] — pass auth_profile='none' for unauthenticated probing on this origin)",
                    all_roles.join("; ")
                )
            } else {
                " (Case vault has no configured roles — pass auth_profile='none' for unauthenticated probing)".to_string()
            };
            return Err(RuntimeError::Denied(format!(
                "auth_profile '{trimmed}' not found in workspace/auth_profiles.json{hint}"
            )));
        };
        crate::vault::profile_allows_target_origin(profile, target_url, state)
            .map_err(RuntimeError::Denied)?;
        let prof_hdrs = crate::vault::extract_profile_headers(profile);
        for (k, v) in prof_hdrs {
            headers.insert(k, v);
        }
        Ok(())
    }

    pub(crate) fn inject_optional_vault_role_headers_for_url(
        &self,
        role_or_profile: &str,
        target_url: &str,
        state: &CaseState,
        headers: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let trimmed = role_or_profile.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("unauth")
            || trimmed.eq_ignore_ascii_case("anonymous")
        {
            self.strip_all_auth_headers_for_unauth(headers);
            return Ok(());
        }
        let entries = self.ensure_vault_synced()?;
        let Some(profile) = crate::vault::find_vault_profile_by_name(&entries, trimmed) else {
            // `auth_role` may be an arbitrary endpoint telemetry label (e.g. `"operator"` or test
            // labels) when no matching vault profile exists.
            return Ok(());
        };
        crate::vault::profile_allows_target_origin(profile, target_url, state)
            .map_err(RuntimeError::Denied)?;
        let prof_hdrs = crate::vault::extract_profile_headers(profile);
        for (k, v) in prof_hdrs {
            if !headers.keys().any(|ek| ek.eq_ignore_ascii_case(&k)) {
                headers.insert(k, v);
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_optional_vault_role_query_params_for_url(
        &self,
        role_or_profile: &str,
        target_url: &str,
        state: &CaseState,
    ) -> BTreeMap<String, String> {
        let trimmed = role_or_profile.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("unauth")
            || trimmed.eq_ignore_ascii_case("anonymous")
        {
            return BTreeMap::new();
        }
        let Ok(entries) = self.ensure_vault_synced() else {
            return BTreeMap::new();
        };
        let Some(profile) = crate::vault::find_vault_profile_by_name(&entries, trimmed) else {
            return BTreeMap::new();
        };
        if crate::vault::profile_allows_target_origin(profile, target_url, state).is_err() {
            return BTreeMap::new();
        }
        crate::vault::extract_profile_query_params(profile)
    }

    pub(crate) fn load_vault_auth_profile_headers_for_url(
        &self,
        target_url: &str,
        state: &CaseState,
    ) -> Vec<(String, BTreeMap<String, String>)> {
        let Ok(entries) = self.ensure_vault_synced() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in &entries {
            if crate::vault::profile_allows_target_origin(entry, target_url, state).is_err() {
                continue;
            }
            let name = entry
                .get("role")
                .or_else(|| entry.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim();
            if name.is_empty() {
                continue;
            }
            let hdrs = crate::vault::extract_profile_headers(entry);
            if !hdrs.is_empty() {
                out.push((name.to_string(), hdrs));
            }
        }
        out.reverse();
        out
    }
}

pub(crate) fn detect_binary_response(headers: &BTreeMap<String, String>, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let ct_lower = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, ct)| ct.to_ascii_lowercase())
        .unwrap_or_default();
    let media = ct_lower.split(';').next().unwrap_or(&ct_lower).trim();

    let raw_sample = &bytes[..bytes.len().min(8192)];
    let has_binary_magic = bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
        || bytes.starts_with(b"GIF87a")
        || bytes.starts_with(b"GIF89a")
        || (bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP")
        || (bytes.starts_with(b"BM") && media.starts_with("image/"))
        || bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
        || bytes.starts_with(b"%PDF-")
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(&[0x1F, 0x8B])
        || bytes.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || bytes.starts_with(b"\x00asm")
        || bytes.starts_with(b"\x7FELF")
        || (bytes.len() >= 4
            && matches!(
                &bytes[..4],
                [0xFE, 0xED, 0xFA, 0xCE]
                    | [0xFE, 0xED, 0xFA, 0xCF]
                    | [0xCE, 0xFA, 0xED, 0xFE]
                    | [0xCF, 0xFA, 0xED, 0xFE]
                    | [0xCA, 0xFE, 0xBA, 0xBE]
            ))
        || bytes.starts_with(b"SQLite format 3\0")
        || bytes.starts_with(b"wOFF")
        || bytes.starts_with(b"wOF2")
        || bytes.starts_with(b"OTTO")
        || raw_sample.contains(&0);

    if has_binary_magic {
        return true;
    }

    // #100 Item 3: Magic-bytes-first printable UTF-8 check BEFORE trusting `Content-Type`, so
    // SSRF / error / misconfigured responses served as `image/jpeg`, `application/pdf`, or
    // `application/octet-stream` preserve full cleartext!
    let sample = raw_sample
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(raw_sample);
    if sample.is_empty() {
        return false;
    }
    let valid_utf8 = match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(err) => {
            bytes.len() > 8192
                && err.error_len().is_none()
                && sample.len().saturating_sub(err.valid_up_to()) <= 3
        }
    };
    if valid_utf8 {
        let ctrl_bytes = sample
            .iter()
            .filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
            .count();
        if ctrl_bytes <= sample.len() / 50 {
            return false;
        }
    }

    if media.starts_with("text/")
        || ct_lower.contains("json")
        || ct_lower.contains("xml")
        || ct_lower.contains("javascript")
        || ct_lower.contains("html")
        || ct_lower.contains("svg")
    {
        return false;
    }
    true
}

/// Uniform error text for a request/command blocked by an operator deny rule.
/// Identity label used in the endpoint ledger for a request.
pub fn endpoint_role(auth_role: Option<&str>, actor: ActorRole) -> String {
    let explicit = auth_role.map(str::trim).filter(|r| !r.is_empty());
    match explicit {
        Some(role)
            if !matches!(
                role.to_ascii_lowercase().as_str(),
                "none" | "unauth" | "anonymous"
            ) =>
        {
            role.chars().take(64).collect()
        }
        Some(_) => "none".into(),
        None if actor == ActorRole::Verifier => "verifier".into(),
        None => "none".into(),
    }
}

pub fn non_auth_request_headers_map(
    headers: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter(|(k, _)| {
            let trimmed = k.trim();
            !trimmed.is_empty()
                && !trimmed.eq_ignore_ascii_case("proxy-authorization")
                && !trimmed.eq_ignore_ascii_case("proxy-connection")
                && !holmes_kernel::OperationExtractorRule::is_forbidden_auth_header(trimmed)
                && !crate::redaction::is_sensitive_header_name(trimmed)
        })
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.clone()))
        .collect()
}

pub fn strict_physical_envelope_calibration(
    state: Option<&CaseState>,
    norm_origin: &str,
) -> Option<holmes_kernel::OriginEnvelopeCalibration> {
    let cal = state?.origin_envelope_calibrations.get(norm_origin)?;
    let mut filtered = cal.clone();
    filtered
        .success_codes
        .retain(|_, src| *src == holmes_kernel::CalibrationSource::PhysicalAnchor);
    Some(filtered)
}

/// Build an on-wire observation using verified `OriginProtocolExtractors` and physical/calibrated
/// envelope classification (`WP8` `14.2`). `None` when the result could not be represented.
#[allow(clippy::too_many_arguments)]
pub(crate) fn wire_observation_with_state(
    state: Option<&CaseState>,
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    req_headers: &BTreeMap<String, String>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
    status: Option<u16>,
    signal: EndpointSignal,
    content_type: Option<String>,
    body_len: u64,
    resp_body_bytes: &[u8],
    artifact_hash: Option<String>,
) -> Option<EndpointObservation> {
    let req_header_names: BTreeSet<String> = req_headers
        .keys()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| {
            !k.is_empty() && k.len() <= 128 && k != "proxy-authorization" && k != "proxy-connection"
        })
        .take(64)
        .collect();
    let non_auth_headers = non_auth_request_headers_map(req_headers);
    let norm_origin = holmes_kernel::normalize_web_origin_url(parsed.as_str())
        .unwrap_or_else(|| parsed.origin().ascii_serialization());
    let proto_spec = state.and_then(|s| s.origin_protocol_extractors.get(&norm_origin));
    let strict_cal = strict_physical_envelope_calibration(state, &norm_origin);
    let req_body_keys = EndpointObservation::extract_json_body_keys(body);
    let (envelope_verdict, business_code) = match status {
        Some(st) if (200..300).contains(&st) => {
            let (v, code) = EndpointObservation::classify_envelope_with_spec(
                st,
                content_type.as_deref(),
                resp_body_bytes,
                proto_spec,
                strict_cal.as_ref(),
            );
            (Some(v), code)
        }
        _ => (None, None),
    };
    let response_envelope_deny_hint = envelope_verdict
        == Some(holmes_kernel::EnvelopeVerdict::BusinessDenied)
        || status.is_some_and(|st| {
            EndpointObservation::detect_response_envelope_deny_hint(
                st,
                content_type.as_deref(),
                resp_body_bytes,
            )
        });
    let observation = EndpointObservation {
        method: method_upper.to_string(),
        origin: parsed.origin().ascii_serialization(),
        path: parsed.path().to_string(),
        path_template: endpoint_path_template(parsed.path()),
        operation: EndpointObservation::extract_operation_with_spec(
            method_upper,
            parsed.as_str(),
            Some(&non_auth_headers),
            body,
            proto_spec,
        ),
        role: endpoint_role(auth_role, actor),
        vector: endpoint_vector(parsed.path(), parsed.query().unwrap_or(""), body),
        status,
        signal,
        content_type,
        body_len,
        actor,
        execution_id: Some(exec_id.to_string()),
        artifact_hash,
        intent_id,
        on_wire: true,
        observed_at_ms: now_ms(),
        req_header_names,
        req_body_keys,
        response_envelope_deny_hint,
        envelope_verdict,
        business_code,
        attempt_id: None,
        explicit_ban_signature: false,
    };
    observation.validate().ok()?;
    Some(observation)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn denied_observation_with_state(
    state: Option<&CaseState>,
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    req_headers: &BTreeMap<String, String>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
) -> Option<EndpointObservation> {
    let mut obs = wire_observation_with_state(
        state,
        exec_id,
        method_upper,
        parsed,
        auth_role,
        req_headers,
        body,
        intent_id,
        actor,
        None,
        EndpointSignal::Denied,
        None,
        0,
        &[],
        None,
    )?;
    obs.on_wire = false;
    obs.envelope_verdict = None;
    obs.business_code = None;
    Some(obs)
}

#[allow(clippy::too_many_arguments)]
fn transport_error_observation_with_state(
    state: Option<&CaseState>,
    exec_id: &str,
    method_upper: &str,
    parsed: &Url,
    auth_role: Option<&str>,
    req_headers: &BTreeMap<String, String>,
    body: Option<&str>,
    intent_id: Option<String>,
    actor: ActorRole,
) -> Option<EndpointObservation> {
    let mut obs = wire_observation_with_state(
        state,
        exec_id,
        method_upper,
        parsed,
        auth_role,
        req_headers,
        body,
        intent_id,
        actor,
        None,
        EndpointSignal::TransportError,
        None,
        0,
        &[],
        None,
    )?;
    obs.on_wire = false;
    Some(obs)
}

pub(crate) async fn read_bounded_response_body(
    resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<(Vec<u8>, usize, bool), reqwest::Error> {
    let declared_len = resp.content_length().map(|n| n as usize);
    let init_cap = declared_len.unwrap_or(4096).min(max_bytes).min(65_536);
    let mut buf = Vec::with_capacity(init_cap);
    let mut seen_bytes = 0usize;
    let mut truncated = false;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res?;
        seen_bytes = seen_bytes.saturating_add(chunk.len());
        let rem = max_bytes.saturating_sub(buf.len());
        if rem > 0 {
            let take = rem.min(chunk.len());
            buf.extend_from_slice(&chunk[..take]);
        }
        if buf.len() >= max_bytes {
            truncated = true;
            break;
        }
    }
    let total_len = declared_len
        .map(|d| d.max(seen_bytes))
        .unwrap_or(seen_bytes);
    Ok((buf, total_len, truncated))
}

pub(crate) fn is_credential_header_name(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "cookie2"
    ) || lc.contains("token")
        || lc.contains("secret")
        || lc.contains("apikey")
        || lc.contains("api-key")
        || lc.contains("api_key")
        || lc.contains("auth")
        || lc.contains("session")
        || lc.contains("jwt")
}

pub(crate) fn is_safe_cross_origin_redirect_header(name: &str) -> bool {
    let lc = name.trim().to_ascii_lowercase();
    if lc.is_empty()
        || matches!(
            lc.as_str(),
            "host"
                | "cookie"
                | "cookie2"
                | "authorization"
                | "proxy-authorization"
                | "origin"
                | "referer"
        )
    {
        return false;
    }
    if matches!(
        lc.as_str(),
        "accept"
            | "accept-encoding"
            | "accept-language"
            | "cache-control"
            | "pragma"
            | "sec-fetch-dest"
            | "sec-fetch-mode"
            | "sec-fetch-site"
            | "sec-fetch-user"
            | "upgrade-insecure-requests"
            | "user-agent"
    ) {
        return true;
    }
    // Preserve custom business/AJAX headers (`X-Tenant-Id`, `X-Requested-With`, `X-Request-Id`, `#76.5`)
    // while stripping any header carrying credential/key/signature tokens (`#69.2`).
    ![
        "key", "token", "secret", "auth", "cookie", "sig", "pass", "pwd", "cred", "session", "jwt",
        "bearer", "csrf", "xsrf",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

pub(crate) fn is_expired_auth_wall_response(
    status: u16,
    body: &str,
    expect_status: Option<u16>,
    expect_body_contains: Option<&str>,
    had_credential_headers: bool,
) -> bool {
    if matches!(expect_status, Some(401 | 403)) {
        return false;
    }
    if let Some(exp) = expect_body_contains
        && (exp.contains("未登录")
            || exp.contains("401")
            || exp.contains("403")
            || exp.to_ascii_lowercase().contains("unauthorized")
            || exp.to_ascii_lowercase().contains("forbidden"))
    {
        return false;
    }
    if status == 401 {
        return true;
    }
    let lc = body
        .chars()
        .take(16_384)
        .collect::<String>()
        .to_ascii_lowercase();
    let has_login_or_expiry_marker = body.contains("用户未登录")
        || body.contains("请先登录")
        || body.contains("登录已过期")
        || body.contains("会话已过期")
        || lc.contains("\"code\":401")
        || lc.contains("\"code\":\"401\"")
        || lc.contains("token expired")
        || lc.contains("invalid token")
        || lc.contains("session expired")
        || lc.contains("please sign in")
        || lc.contains("please log in")
        || (lc.contains("<form") && (lc.contains("password") || lc.contains("login")));
    let _ = had_credential_headers;
    if status == 403 && has_login_or_expiry_marker {
        return true;
    }
    if body.len() <= 512 && has_login_or_expiry_marker {
        return true;
    }
    false
}

pub(crate) fn merge_refreshed_session_headers(
    orig: &BTreeMap<String, String>,
    prof: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = orig.clone();
    let mut cookie_sso_sid: Option<String> = None;
    for (pk, pv) in prof {
        if pk.eq_ignore_ascii_case("cookie") {
            for part in pv.split(';') {
                if let Some((ck, cv)) = part.trim().split_once('=')
                    && ck.trim().eq_ignore_ascii_case("ssosessionid")
                    && !cv.trim().is_empty()
                {
                    cookie_sso_sid = Some(cv.trim().to_string());
                }
            }
        }
        if let Some(existing_key) = out.keys().find(|k| k.eq_ignore_ascii_case(pk)).cloned() {
            out.insert(existing_key, pv.clone());
        } else {
            out.insert(pk.clone(), pv.clone());
        }
    }
    if let Some(sid) = cookie_sso_sid
        && let Some(existing_sid_key) = out
            .keys()
            .find(|k| k.eq_ignore_ascii_case("ssosessionid"))
            .cloned()
    {
        out.insert(existing_sid_key, sid);
    }
    out
}

/// Internal wire-body prefix transporting exact non-UTF-8 binary multipart payloads
/// through `HttpProbeRequest.body` and replay artifacts without corrupting binary headers (`VC5.1`).
pub const RAW_WIRE_BYTES_B64_PREFIX: &str = "__holmes_raw_b64__:";

fn decode_flexible_base64(raw: &str) -> std::result::Result<Vec<u8>, String> {
    use base64::Engine as _;
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&cleaned))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
        .map_err(|e| format!("invalid base64 payload: {e}"))
}

/// Deterministic raw `multipart/form-data` encoder (`v4.6.1` `VC5` / `VC5.1`).
///
/// - Orders all non-file metadata fields (`filename == None`) ahead of file stream parts
///   (`filename == Some(...)`) per RFC 7578 §4.3 so single-pass streaming parsers (`multer`,
///   `busboy`, Go `MultipartReader`) always populate `req.body` before storage/filter callbacks run.
/// - Preserves `part.filename` byte-for-byte without stripping `../` or `%2e%2e%2f` segments.
/// - Supports raw binary payloads (`PNG`/`JPEG`/`PDF`/`ZIP`) via `part.value_base64`.
pub fn encode_multipart_form_data_raw(
    parts: &[holmes_kernel::MultipartPartSpec],
) -> Result<(String, String)> {
    if parts.is_empty() || parts.len() > 32 {
        return Err(RuntimeError::Denied(
            "multipart_parts requires between 1 and 32 parts".into(),
        ));
    }
    for (idx, part) in parts.iter().enumerate() {
        part.validate(&format!("multipart_parts[{idx}]"))
            .map_err(|e| RuntimeError::Denied(e.to_string()))?;
    }
    // RFC 7578 §4.3: non-file form fields precede file stream parts while preserving relative order.
    let ordered_parts: Vec<&holmes_kernel::MultipartPartSpec> = parts
        .iter()
        .filter(|p| p.filename.is_none())
        .chain(parts.iter().filter(|p| p.filename.is_some()))
        .collect();

    let mut decoded_payloads: Vec<Vec<u8>> = Vec::with_capacity(ordered_parts.len());
    for (idx, part) in ordered_parts.iter().enumerate() {
        if let Some(ref b64) = part.value_base64
            && !b64.trim().is_empty()
        {
            let bytes = decode_flexible_base64(b64).map_err(|e| {
                RuntimeError::Denied(format!("multipart_parts[{idx}].value_base64: {e}"))
            })?;
            decoded_payloads.push(bytes);
        } else {
            decoded_payloads.push(part.value.as_bytes().to_vec());
        }
    }

    let boundary = loop {
        let cand = format!(
            "----HolmesFormBoundary{}",
            &Uuid::new_v4().simple().to_string()[..16]
        );
        let cand_bytes = cand.as_bytes();
        let collides = decoded_payloads
            .iter()
            .any(|buf| buf.windows(cand_bytes.len()).any(|w| w == cand_bytes));
        if !collides {
            break cand;
        }
    };

    let mut wire: Vec<u8> = Vec::new();
    for (part, payload_bytes) in ordered_parts.iter().zip(decoded_payloads.iter()) {
        wire.extend_from_slice(b"--");
        wire.extend_from_slice(boundary.as_bytes());
        wire.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        wire.extend_from_slice(part.name.trim().as_bytes());
        wire.push(b'"');
        if let Some(ref fname) = part.filename {
            wire.extend_from_slice(b"; filename=\"");
            wire.extend_from_slice(fname.as_bytes());
            wire.push(b'"');
        }
        wire.extend_from_slice(b"\r\n");
        if let Some(ref ct) = part.content_type {
            wire.extend_from_slice(b"Content-Type: ");
            wire.extend_from_slice(ct.trim().as_bytes());
            wire.extend_from_slice(b"\r\n");
        } else if part.filename.is_some() {
            wire.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
        }
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(payload_bytes);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"--");
    wire.extend_from_slice(boundary.as_bytes());
    wire.extend_from_slice(b"--\r\n");
    if wire.len() > 512 * 1024 {
        return Err(RuntimeError::Denied(
            "encoded multipart_parts body exceeds 512 KiB limit".into(),
        ));
    }
    let encoded_body = match std::str::from_utf8(&wire) {
        Ok(utf8_str) => utf8_str.to_string(),
        Err(_) => {
            use base64::Engine as _;
            format!(
                "{RAW_WIRE_BYTES_B64_PREFIX}{}",
                base64::engine::general_purpose::STANDARD.encode(&wire)
            )
        }
    };
    Ok((
        format!("multipart/form-data; boundary={boundary}"),
        encoded_body,
    ))
}

fn set_json_pointer_value(root: &mut serde_json::Value, pointer: &str, new_val: serde_json::Value) {
    let segs: Vec<&str> = pointer.trim_start_matches('/').split('/').collect();
    if segs.is_empty() || segs[0].is_empty() {
        return;
    }
    let mut cur = root;
    for (idx, raw_seg) in segs.iter().enumerate() {
        let seg = raw_seg.replace("~1", "/").replace("~0", "~");
        if idx + 1 == segs.len() {
            if let serde_json::Value::Object(map) = cur {
                map.insert(seg, new_val);
            }
            return;
        }
        if let serde_json::Value::Object(map) = cur {
            cur = map
                .entry(seg)
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        } else {
            return;
        }
    }
}

impl RuntimeBroker {
    fn resolve_attempt_scoped_ipv4(&self, state: &CaseState, intent_id: Option<&str>) -> String {
        let key = super::current_active_attempt_id()
            .or_else(|| super::resolve_effective_attempt_id_in_state(state, intent_id));
        if let Some(aid) = key {
            let mut guard = self
                .attempt_fresh_ipv4s
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.len() > 512 {
                guard.clear();
            }
            return guard
                .entry(aid)
                .or_insert_with(super::generate_fresh_public_test_ipv4)
                .clone();
        }
        super::generate_fresh_public_test_ipv4()
    }

    fn interpolate_runtime_ip_macros(
        &self,
        raw: &str,
        state: &CaseState,
        intent_id: Option<&str>,
    ) -> String {
        if !raw.contains("{{random_ipv4") {
            return raw.to_string();
        }
        let ip1 = self.resolve_attempt_scoped_ipv4(state, intent_id);
        let ip2 = super::generate_fresh_public_test_ipv4();
        raw.replace("{{random_ipv4}}", &ip1)
            .replace("{{random_ipv4_2}}", &ip2)
    }

    /// Layers active `Intent.source_primitive_ids` `WireTransform`s (`VC1/VC2`, `v4.6.2` `CS2` `AND-2`
    /// compatibility-gated), safe ambient `AmbientPerimeter` contracts, `OriginTransportProfile` (`VC3`),
    /// and `DEFAULT_BROWSER_USER_AGENT` normalization via the unified `AmbientWirePipeline` (`v4.6.3` `BP4`).
    ///
    /// Precedence: explicit caller headers > explicit `source_primitive_ids` > slot UA >
    /// `AmbientPerimeter` / `OriginTransportProfile` > global default UA.
    /// Explicit empty `User-Agent: ""` and explicit custom UAs are preserved verbatim.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_ambient_transport_and_primitive_transforms(
        &self,
        state: &CaseState,
        method_upper: &str,
        target_url: &mut Url,
        headers: &mut BTreeMap<String, String>,
        body: &mut Option<String>,
        intent_id: Option<&str>,
        session_slot: Option<&str>,
        auth_role: Option<&str>,
        suppress_ambient_headers: &BTreeSet<String>,
    ) -> super::ambient_wire::AmbientTransformOutcome {
        let mut effective_method = method_upper.trim().to_ascii_uppercase();
        let mut pending_receipts: Vec<super::ambient_wire::PendingCapabilityReceipt> = Vec::new();
        let norm_origin = holmes_kernel::normalize_web_origin_url(target_url.as_str())
            .unwrap_or_else(|| target_url.origin().ascii_serialization());

        // 1. Active `Intent.source_primitive_ids` `WireTransform` (`VC1/VC2` + `v4.6.2` `CS2` `AND-2` conflict gate)
        if let Some(iid) = intent_id.map(str::trim).filter(|s| !s.is_empty())
            && let Some(intent) = state.intents.get(iid)
            && !intent.source_primitive_ids.is_empty()
        {
            let prim_ids: Vec<String> = intent.source_primitive_ids.iter().cloned().collect();
            let principal_mismatch_ids: Vec<String> = prim_ids
                .iter()
                .filter(|pid| {
                    state.capability_contracts.get(*pid).is_some_and(|cc| {
                        cc.principal.is_some()
                            && !cc.matches_principal(
                                auth_role.map(str::trim).filter(|r| !r.is_empty()),
                            )
                    })
                })
                .cloned()
                .collect();
            if !principal_mismatch_ids.is_empty() {
                for pid in principal_mismatch_ids {
                    let layer = state
                        .capability_contracts
                        .get(&pid)
                        .map(holmes_kernel::CapabilityContract::effective_layer)
                        .unwrap_or(holmes_kernel::BypassLayer::RoutingAndAcl);
                    pending_receipts.push(super::ambient_wire::PendingCapabilityReceipt {
                        capability_id: pid,
                        transform_hash: "rejected".into(),
                        layer,
                        fixed_outcome: Some(holmes_kernel::ConsumptionOutcome::ScopeRejected),
                        error: Some(format!(
                            "principal mismatch for auth_role '{}'",
                            auth_role.unwrap_or("none")
                        )),
                    });
                }
            } else {
                match holmes_kernel::check_primitive_composition_compatibility(
                    &prim_ids,
                    &state.primitives,
                    &state.capability_contracts,
                    &state.targets,
                    &state.cross_origin_trust_edges,
                    target_url.as_str(),
                    &effective_method,
                    state.credential_epoch,
                    now_ms(),
                ) {
                    Ok(composed_ops) => {
                        super::ambient_wire::apply_explicit_wire_ops(
                            &composed_ops,
                            &mut effective_method,
                            target_url,
                            headers,
                            body,
                            suppress_ambient_headers,
                            |tv| self.interpolate_runtime_ip_macros(tv, state, intent_id),
                            set_json_pointer_value,
                        );
                        let thash = holmes_kernel::compute_wire_transform_hash(&composed_ops);
                        for pid in &prim_ids {
                            if let Some(cc) = state.capability_contracts.get(pid) {
                                pending_receipts.push(
                                    super::ambient_wire::PendingCapabilityReceipt {
                                        capability_id: pid.clone(),
                                        transform_hash: thash.clone(),
                                        layer: cc.effective_layer(),
                                        fixed_outcome: None,
                                        error: None,
                                    },
                                );
                            }
                        }
                    }
                    Err(conflict) => {
                        let (outcome, err_pid) = match &conflict {
                            holmes_kernel::CompositionConflict::ExpiredOrStaleEpoch {
                                primitive_id,
                            } => (
                                holmes_kernel::ConsumptionOutcome::EpochRejected,
                                Some(primitive_id.as_str()),
                            ),
                            holmes_kernel::CompositionConflict::OutOfScopeTarget {
                                primitive_id,
                                ..
                            }
                            | holmes_kernel::CompositionConflict::ForeignReadOnlyFixtureInDestructiveSink {
                                primitive_id,
                                ..
                            } => (
                                holmes_kernel::ConsumptionOutcome::ScopeRejected,
                                Some(primitive_id.as_str()),
                            ),
                            holmes_kernel::CompositionConflict::ContextMismatch { .. } => {
                                (holmes_kernel::ConsumptionOutcome::ScopeRejected, None)
                            }
                            holmes_kernel::CompositionConflict::UnverifiedOrInvalidated {
                                primitive_id,
                            } => (
                                holmes_kernel::ConsumptionOutcome::NotApplicable,
                                Some(primitive_id.as_str()),
                            ),
                            holmes_kernel::CompositionConflict::TooManyPrimitives { .. }
                            | holmes_kernel::CompositionConflict::ConflictingHeader { .. }
                            | holmes_kernel::CompositionConflict::ConflictingField { .. }
                            | holmes_kernel::CompositionConflict::ConflictingPathRewrite
                            | holmes_kernel::CompositionConflict::ConflictingMethodOrContentType {
                                ..
                            }
                            | holmes_kernel::CompositionConflict::IncompatibleSideEffectOrNonce {
                                ..
                            } => (holmes_kernel::ConsumptionOutcome::ConflictRejected, None),
                        };
                        let err_msg = conflict.to_string();
                        for pid in &prim_ids {
                            if err_pid.is_none_or(|ep| ep == pid.as_str()) {
                                let layer = state
                                    .capability_contracts
                                    .get(pid)
                                    .map(holmes_kernel::CapabilityContract::effective_layer)
                                    .unwrap_or(holmes_kernel::BypassLayer::RoutingAndAcl);
                                pending_receipts.push(
                                    super::ambient_wire::PendingCapabilityReceipt {
                                        capability_id: pid.clone(),
                                        transform_hash: "rejected".into(),
                                        layer,
                                        fixed_outcome: Some(outcome),
                                        error: Some(err_msg.clone()),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        // 2. Interpolate any `{{random_ipv4}}` macro placed directly in caller headers
        let hdr_keys: Vec<String> = headers.keys().cloned().collect();
        for hk in hdr_keys {
            if let Some(hv) = headers.get(&hk).cloned()
                && hv.contains("{{random_ipv4")
            {
                headers.insert(
                    hk,
                    self.interpolate_runtime_ip_macros(&hv, state, intent_id),
                );
            }
        }

        // 3. Shared ambient layer (`AmbientPerimeter` + `OriginTransportProfile` + slot/default UA)
        let slot_ua = session_slot
            .and_then(|sl| self.session_bus.slot_pinned_user_agent(&norm_origin, sl))
            .or_else(|| {
                self.session_bus
                    .slot_pinned_user_agent(&norm_origin, "default")
            });
        let effective_pacing_ms = super::ambient_wire::apply_ambient_origin_layer(
            state,
            &norm_origin,
            headers,
            suppress_ambient_headers,
            slot_ua.as_deref(),
            |dv| self.interpolate_runtime_ip_macros(dv, state, intent_id),
            || self.resolve_attempt_scoped_ipv4(state, intent_id),
            &mut pending_receipts,
        );

        super::ambient_wire::AmbientTransformOutcome {
            effective_pacing_ms,
            effective_method,
            pending_receipts,
        }
    }

    fn auth_refresh_mutex(&self, key: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .auth_refresh_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Single-flight `0-Token` JWT auto-renewal (`v4.6.1` `VC4`).
    /// Triggered pre-emptively when `expires_at_ms <= now + 60s` or reactively on first `401`.
    pub(crate) async fn maybe_refresh_vault_profile_singleflight(
        &self,
        state: &CaseState,
        role_or_profile: &str,
        target_url: &Url,
        headers: &mut BTreeMap<String, String>,
        force_on_401: bool,
    ) -> Result<bool> {
        let trimmed = role_or_profile.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("unauth")
            || trimmed.eq_ignore_ascii_case("anonymous")
        {
            return Ok(false);
        }
        let norm_origin = holmes_kernel::normalize_web_origin_url(target_url.as_str())
            .unwrap_or_else(|| target_url.origin().ascii_serialization());
        let lock_key = format!("{norm_origin}:{}", trimmed.to_ascii_lowercase());
        let lock = self.auth_refresh_mutex(&lock_key);
        let _guard = lock.lock().await;

        let entries = self.ensure_vault_synced()?;
        let Some(profile) = crate::vault::find_vault_profile_by_name(&entries, trimmed) else {
            return Ok(false);
        };
        let Some(pobj) = profile.as_object() else {
            return Ok(false);
        };
        if crate::vault::profile_allows_target_origin(profile, target_url.as_str(), state).is_err()
        {
            return Ok(false);
        }
        let cur_now = now_ms();
        let cur_exp = crate::vault::extract_profile_jwt_exp_ms(pobj);
        let needs_refresh = if force_on_401 {
            // If another concurrent worker just refreshed this profile >60s into the future,
            // simply adopt the newly refreshed vault headers without hitting `/refresh` twice!
            if let Some(exp) = cur_exp
                && exp > cur_now.saturating_add(65_000)
            {
                let fresh_prof_hdrs = crate::vault::extract_profile_headers(profile);
                let current_auth = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v.clone());
                let vault_auth = fresh_prof_hdrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v.clone());
                if vault_auth.is_some() && vault_auth != current_auth {
                    *headers = merge_refreshed_session_headers(headers, &fresh_prof_hdrs);
                    return Ok(true);
                }
            }
            true
        } else {
            cur_exp.is_some_and(|exp| cur_now.saturating_add(60_000) >= exp)
        };

        if !needs_refresh {
            return Ok(false);
        }

        // Resolve `SessionRefreshRecipe` from `OriginSessionBus` or Vault profile fields!
        let recipe_opt = self
            .session_bus
            .lookup_refresh_recipe(&norm_origin, trimmed)
            .or_else(|| build_refresh_recipe_from_vault_entry(&norm_origin, trimmed, pobj));
        let Some(recipe) = recipe_opt else {
            return Ok(false);
        };

        let mut refresh_parsed = self
            .validate_effective_url_target(state, &recipe.refresh_url)
            .await?;
        let r_host = refresh_parsed
            .host_str()
            .ok_or_else(|| RuntimeError::Denied("refresh URL missing host".into()))?
            .to_string();
        if state
            .policy
            .denied_by(&r_host, refresh_parsed.path())
            .is_some()
            || state
                .policy
                .held_by(&r_host, refresh_parsed.path())
                .is_some()
        {
            return Ok(false);
        }
        let mut r_hdrs = recipe.request_headers.clone();
        let mut r_body = recipe.request_body.clone();
        let empty_suppress = BTreeSet::new();
        let refresh_outcome = self.apply_ambient_transport_and_primitive_transforms(
            state,
            &recipe.method,
            &mut refresh_parsed,
            &mut r_hdrs,
            &mut r_body,
            None,
            None,
            Some(trimmed),
            &empty_suppress,
        );
        let _ = refresh_outcome;
        if r_body.is_some()
            && !r_hdrs
                .keys()
                .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            r_hdrs.insert("Content-Type".into(), "application/json".into());
        }

        let r_method = Method::from_bytes(recipe.method.trim().to_ascii_uppercase().as_bytes())
            .unwrap_or(Method::POST);
        let mut builder = self
            .http_client
            .request(r_method, refresh_parsed.as_str())
            .timeout(Duration::from_secs(10));
        for (k, v) in &r_hdrs {
            builder = builder.header(k.as_str(), v.as_str());
        }
        if let Some(b) = r_body {
            builder = builder.body(b);
        }
        let Ok(resp) = builder.send().await else {
            return Ok(false);
        };
        if !resp.status().is_success() {
            return Ok(false);
        }
        let mut set_cookies = Vec::new();
        for (k, v) in resp.headers().iter() {
            if k.as_str().eq_ignore_ascii_case("set-cookie")
                && let Ok(sv) = v.to_str()
            {
                set_cookies.push(sv.to_string());
            }
        }
        let Ok(body_bytes) = resp.bytes().await else {
            return Ok(false);
        };
        let body_text = String::from_utf8_lossy(&body_bytes);
        let Some((new_jwt, detected_ptr)) =
            extract_jwt_from_auth_json_response(&body_text, recipe.token_json_pointer.as_deref())
        else {
            return Ok(false);
        };
        let bearer_val = if new_jwt.starts_with("Bearer ") || new_jwt.starts_with("bearer ") {
            new_jwt
        } else {
            format!("Bearer {new_jwt}")
        };

        // Update rotated refresh cookie in recipe if server issued a new `refreshToken` cookie.
        if let Some(new_rt_cookie) = extract_refresh_cookie_pair(&set_cookies) {
            let mut updated_recipe = recipe.clone();
            updated_recipe
                .request_headers
                .insert("Cookie".into(), new_rt_cookie.clone());
            if updated_recipe.token_json_pointer.is_none() {
                updated_recipe.token_json_pointer = Some(detected_ptr);
            }
            self.session_bus.register_refresh_recipe(updated_recipe);
        }

        let mut patch = serde_json::json!({
            "role": trimmed,
            "allowed_origins": [norm_origin],
            "header_name": "Authorization",
            "header_value": bearer_val,
            "status": "active",
            "verified": true,
        });
        if let Some(exp_ms) = crate::session_bus::extract_jwt_exp_ms(&bearer_val)
            && let Some(m) = patch.as_object_mut()
        {
            m.insert(
                "expires_at_ms".into(),
                serde_json::Value::Number(exp_ms.into()),
            );
        }
        let _ = self.save_vault_auth_profile(ActorRole::Runtime, "session-bus", &patch);
        let refreshed_map = BTreeMap::from([("Authorization".to_string(), bearer_val)]);
        *headers = merge_refreshed_session_headers(headers, &refreshed_map);
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn harvest_session_refresh_recipe_from_exchange(
        &self,
        url: &Url,
        method_upper: &str,
        status_code: u16,
        req_headers: &BTreeMap<String, String>,
        req_body: Option<&str>,
        set_cookies: &[String],
        resp_body: &str,
        auth_role: Option<&str>,
    ) {
        if !(200..300).contains(&status_code) || !matches!(method_upper, "POST" | "GET") {
            return;
        }
        let path_lc = url.path().to_ascii_lowercase();
        let is_login_or_refresh = [
            "/login",
            "/signin",
            "/sign-in",
            "/auth/login",
            "/auth/refresh",
            "/token/refresh",
            "/oauth/token",
            "/api/auth/",
        ]
        .iter()
        .any(|seg| path_lc.contains(seg));
        if !is_login_or_refresh {
            return;
        }
        let Some((jwt_val, ptr)) = extract_jwt_from_auth_json_response(resp_body, None) else {
            return;
        };
        if crate::session_bus::extract_jwt_exp_ms(&jwt_val).is_none() {
            return;
        }
        let norm_origin = holmes_kernel::normalize_web_origin_url(url.as_str())
            .unwrap_or_else(|| url.origin().ascii_serialization());
        let profile_key = auth_role
            .map(str::trim)
            .filter(|r| {
                !r.is_empty()
                    && !r.eq_ignore_ascii_case("none")
                    && !r.eq_ignore_ascii_case("unauth")
                    && !r.eq_ignore_ascii_case("anonymous")
            })
            .unwrap_or("*");

        // Prefer `/refresh` cookie endpoint if `refreshToken` Set-Cookie was issued alongside login;
        // otherwise keep the login replay recipe in RAM.
        if let Some(rt_cookie) = extract_refresh_cookie_pair(set_cookies)
            && path_lc.contains("login")
        {
            let refresh_path = if path_lc.contains("/api/auth/login") {
                url.path().replace("login", "refresh")
            } else {
                url.path().to_string()
            };
            let mut r_url = url.clone();
            r_url.set_path(&refresh_path);
            r_url.set_query(None);
            self.session_bus
                .register_refresh_recipe(crate::session_bus::SessionRefreshRecipe {
                    origin: norm_origin.clone(),
                    profile_name: profile_key.to_string(),
                    method: "POST".into(),
                    refresh_url: r_url.to_string(),
                    request_headers: BTreeMap::from([("Cookie".into(), rt_cookie)]),
                    request_body: if refresh_path == url.path() {
                        req_body.map(ToOwned::to_owned)
                    } else {
                        None
                    },
                    token_json_pointer: Some(ptr),
                });
        } else {
            let mut safe_hdrs = BTreeMap::new();
            for (k, v) in req_headers {
                if k.eq_ignore_ascii_case("content-type") || k.eq_ignore_ascii_case("cookie") {
                    safe_hdrs.insert(k.clone(), v.clone());
                }
            }
            self.session_bus
                .register_refresh_recipe(crate::session_bus::SessionRefreshRecipe {
                    origin: norm_origin,
                    profile_name: profile_key.to_string(),
                    method: method_upper.to_string(),
                    refresh_url: url.to_string(),
                    request_headers: safe_hdrs,
                    request_body: req_body.map(ToOwned::to_owned),
                    token_json_pointer: Some(ptr),
                });
        }
    }

    pub(crate) fn mark_burner_profile_banned_if_applicable(
        &self,
        auth_role: &str,
        resp_body: &str,
    ) {
        let trimmed = auth_role.trim();
        if trimmed.is_empty() {
            return;
        }
        let lc = resp_body
            .chars()
            .take(4096)
            .collect::<String>()
            .to_ascii_lowercase();
        let is_explicit_account_ban = lc.contains("user is banned")
            || lc.contains("account is banned")
            || lc.contains("account suspended")
            || lc.contains("account disabled")
            || lc.contains("has been banned");
        if !is_explicit_account_ban {
            return;
        }
        let Ok(entries) = self.ensure_vault_synced() else {
            return;
        };
        let Some(prof) = crate::vault::find_vault_profile_by_name(&entries, trimmed) else {
            return;
        };
        let Some(pobj) = prof.as_object() else {
            return;
        };
        let ptier = crate::vault::infer_principal_tier(
            trimmed,
            pobj.get("principal_tier")
                .and_then(serde_json::Value::as_str),
        );
        if ptier == "burner_probe" {
            let patch = serde_json::json!({
                "role": trimmed,
                "tombstoned_banned": true,
                "status": "expired",
            });
            let _ = self.save_vault_auth_profile(ActorRole::Runtime, "session-bus", &patch);
        }
    }
}

fn build_refresh_recipe_from_vault_entry(
    norm_origin: &str,
    profile_name: &str,
    pobj: &serde_json::Map<String, serde_json::Value>,
) -> Option<crate::session_bus::SessionRefreshRecipe> {
    let url_str = pobj
        .get("refresh_url")
        .or_else(|| pobj.get("login_url"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let method = pobj
        .get("refresh_method")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("POST")
        .to_string();
    let mut hdrs = BTreeMap::new();
    if let Some(rc) = pobj
        .get("refresh_cookie")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !crate::vault::is_masked_secret_placeholder(s))
    {
        hdrs.insert("Cookie".into(), rc.to_string());
    } else if let Some(rt) = pobj
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !crate::vault::is_masked_secret_placeholder(s))
    {
        hdrs.insert("Cookie".into(), format!("refreshToken={rt}"));
    }
    let body = if let Some(lb) = pobj
        .get("login_body")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !crate::vault::is_masked_secret_placeholder(s))
    {
        Some(lb.to_string())
    } else if let (Some(u), Some(sec)) = (
        pobj.get("username")
            .or_else(|| pobj.get("email"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty()),
        pobj.get("secret")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !crate::vault::is_masked_secret_placeholder(s)),
    ) {
        let user_field = if u.contains('@') { "email" } else { "username" };
        Some(
            serde_json::json!({
                user_field: u,
                "password": sec,
            })
            .to_string(),
        )
    } else {
        None
    };
    if hdrs.is_empty() && body.is_none() {
        return None;
    }
    Some(crate::session_bus::SessionRefreshRecipe {
        origin: norm_origin.to_string(),
        profile_name: profile_name.to_string(),
        method,
        refresh_url: url_str.to_string(),
        request_headers: hdrs,
        request_body: body,
        token_json_pointer: pobj
            .get("token_json_pointer")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned),
    })
}

fn extract_jwt_from_auth_json_response(
    resp_body: &str,
    explicit_ptr: Option<&str>,
) -> Option<(String, String)> {
    let jval: serde_json::Value = serde_json::from_str(resp_body.trim()).ok()?;
    let candidates: Vec<&str> = if let Some(p) = explicit_ptr.filter(|s| !s.is_empty()) {
        vec![
            p,
            "/token",
            "/accessToken",
            "/access_token",
            "/jwt",
            "/data/token",
            "/data/accessToken",
            "/data/access_token",
        ]
    } else {
        vec![
            "/token",
            "/accessToken",
            "/access_token",
            "/jwt",
            "/id_token",
            "/data/token",
            "/data/accessToken",
            "/data/access_token",
        ]
    };
    for ptr in candidates {
        if let Some(s) = jval.pointer(ptr).and_then(serde_json::Value::as_str) {
            let trimmed = s.trim();
            if trimmed.starts_with("eyJ") && trimmed.split('.').count() == 3 {
                return Some((trimmed.to_string(), ptr.to_string()));
            }
        }
    }
    None
}

fn extract_refresh_cookie_pair(set_cookies: &[String]) -> Option<String> {
    for raw in set_cookies {
        let Some(nv) = raw.split(';').next() else {
            continue;
        };
        let Some((ck, cv)) = nv.trim().split_once('=') else {
            continue;
        };
        let ck_lc = ck.trim().to_ascii_lowercase();
        if (ck_lc.contains("refresh") || ck_lc == "rt") && !cv.trim().is_empty() {
            return Some(format!("{}={}", ck.trim(), cv.trim()));
        }
    }
    None
}
