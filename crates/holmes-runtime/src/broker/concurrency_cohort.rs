//! Client-coordinated concurrency cohort runner (`WP9` `B2a`, `14.5`).
//!
//! Coordinates a bounded set of pre-validated HTTP requests across an explicit
//! readiness gate with fail-closed address pinning and whole-cohort cancellation
//! on warmup errors. `local_write_spread_us` reports the client-side dispatch
//! window only and never claims simultaneous server-side transaction execution.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use holmes_kernel::{ActorRole, EndpointSignal, HttpRaceMode, RiskTier};
use serde::{Deserialize, Serialize};
use tokio::sync::{Barrier, watch};
use url::Url;
use uuid::Uuid;

use crate::broker::http_client::endpoint_role;
use crate::broker::risk_gate::{
    classify_http_action, operator_ban_error, pending_chat_hold_error,
    resolve_and_validate_target_addrs_with_proxy,
};
use crate::broker::{HttpBatchItemOutcome, HttpBatchResponse, HttpProbeRequest, RuntimeBroker};
use crate::{Result, RuntimeError};

pub const MAX_CONCURRENCY_COHORT_STREAMS: usize = 20;
pub const MAX_WORKER_MUTATING_COHORT_STREAMS: usize = 10;

/// Options controlling a client-coordinated HTTP concurrency cohort.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpCohortOptions {
    pub mode: HttpRaceMode,
    /// Optional template repeat count (`1..=20`). When `items.len() == 1` and `repeat > 1`,
    /// the single template item is cloned `repeat` times.
    pub repeat: usize,
    /// Warmup settle pause in milliseconds (`10..=250`) before releasing the cohort gate.
    pub settle_ms: u64,
    /// Optional explicit warmup error hook for deterministic cancellation verification.
    #[serde(skip)]
    pub fail_warmup_at_index: Option<usize>,
}

impl Default for HttpCohortOptions {
    fn default() -> Self {
        Self {
            mode: HttpRaceMode::ConcurrentBurst,
            repeat: 1,
            settle_ms: 50,
            fail_warmup_at_index: None,
        }
    }
}

/// Client-side timing and status distribution telemetry for a coordinated cohort.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpCohortTelemetry {
    pub coordination_mode: String,
    pub stream_count: usize,
    /// Client-side dispatch window in microseconds across cohort tasks.
    pub local_write_spread_us: u64,
    pub response_spread_ms: u64,
    pub status_histogram: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub negotiated_protocol: String,
    #[serde(default)]
    pub coalesced_final_record_bytes: usize,
    #[serde(default)]
    pub single_syscall_release: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_from: Option<String>,
    /// Always `true` (`R3`): client-side single-record or last-byte release never guarantees
    /// simultaneous server-side transaction execution without persistent `verify_steps` readback.
    #[serde(default)]
    pub client_dispatch_only: bool,
}

/// Combined batch response and client-side cohort telemetry.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpCohortResponse {
    pub batch: HttpBatchResponse,
    pub telemetry: HttpCohortTelemetry,
}

#[derive(Clone, Debug)]
enum CohortGateState {
    Warming,
    Aborted(String),
}

struct CohortParticipantGuard {
    aborted: Arc<AtomicBool>,
    armed: bool,
    tx: watch::Sender<CohortGateState>,
}

impl CohortParticipantGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }

    fn abort(&mut self, reason: String) {
        self.armed = false;
        if !self.aborted.swap(true, Ordering::SeqCst) {
            let _ = self.tx.send(CohortGateState::Aborted(reason));
        }
    }
}

impl Drop for CohortParticipantGuard {
    fn drop(&mut self) {
        if self.armed && !self.aborted.swap(true, Ordering::SeqCst) {
            let _ = self.tx.send(CohortGateState::Aborted(
                "cohort participant dropped during warmup".to_string(),
            ));
        }
    }
}

fn substitute_cohort_macros(raw: &str, idx: usize, stream_uuid: &str) -> String {
    if !raw.contains("{{race_") {
        return raw.to_string();
    }
    raw.replace("{{race_idx}}", &idx.to_string())
        .replace("{{race_uuid}}", stream_uuid)
}

fn is_mutating_verb(method_upper: &str) -> bool {
    matches!(method_upper, "POST" | "PUT" | "PATCH" | "DELETE")
}

fn has_tunnel_capable_upstream_proxy(
    up_cfg: Option<&holmes_kernel::UpstreamProxyConfig>,
    host: &str,
) -> bool {
    let Some(cfg) = up_cfg else {
        return false;
    };
    if !cfg.enabled || cfg.should_bypass_host(host) {
        return false;
    }
    matches!(
        cfg.normalized_scheme().as_str(),
        "http" | "https" | "socks5" | "socks5h"
    )
}

impl RuntimeBroker {
    /// Execute a client-coordinated HTTP concurrency cohort (`WP9` `B2a`, `14.5`).
    pub async fn http_concurrency_cohort(
        &self,
        actor: ActorRole,
        actor_id: &str,
        items: Vec<(Option<String>, HttpProbeRequest)>,
        options: HttpCohortOptions,
    ) -> Result<HttpCohortResponse> {
        let started = Instant::now();
        if items.is_empty() {
            return Err(RuntimeError::Denied(
                "concurrency cohort requires at least one request".into(),
            ));
        }
        let state = self.ensure_runnable(actor)?;
        if actor != ActorRole::Verifier && !state.policy.allow_http_race {
            return Err(RuntimeError::Denied(
                "client-coordinated race experiment requires BoundaryPolicy.allow_http_race = true (or Verifier execution)".into(),
            ));
        }

        let repeat = options.repeat.max(1);
        let expanded_raw: Vec<(Option<String>, HttpProbeRequest)> =
            if items.len() == 1 && repeat > 1 {
                let (base_lbl, base_req) = &items[0];
                (0..repeat)
                    .map(|idx| {
                        let lbl = match base_lbl {
                            Some(l) => Some(format!("{l}#{idx}")),
                            None => Some(format!("stream#{idx}")),
                        };
                        (lbl, base_req.clone())
                    })
                    .collect()
            } else {
                items
            };

        if expanded_raw.len() < 2 || expanded_raw.len() > MAX_CONCURRENCY_COHORT_STREAMS {
            return Err(RuntimeError::Denied(format!(
                "concurrency cohort stream count must be in 2..={MAX_CONCURRENCY_COHORT_STREAMS} (got {})",
                expanded_raw.len()
            )));
        }

        type PreparedCohortStream = (
            usize,
            Option<String>,
            HttpProbeRequest,
            Url,
            String,
            String,
            BTreeMap<String, String>,
            Option<std::net::SocketAddr>,
            bool,
        );
        let up_cfg_opt = self.effective_upstream_proxy_config_checked(&state)?;
        let mut prepared: Vec<PreparedCohortStream> = Vec::with_capacity(expanded_raw.len());
        let mut any_mutating = false;

        for (idx, (label, mut req)) in expanded_raw.into_iter().enumerate() {
            let stream_uuid = Uuid::new_v4().simple().to_string();
            req.url = substitute_cohort_macros(&req.url, idx, &stream_uuid);
            if let Some(ref body) = req.body {
                req.body = Some(substitute_cohort_macros(body, idx, &stream_uuid));
            }
            let mut next_headers = BTreeMap::new();
            for (hk, hv) in &req.headers {
                next_headers.insert(hk.clone(), substitute_cohort_macros(hv, idx, &stream_uuid));
            }
            req.headers = next_headers;
            req.follow_redirects = false;
            if req.method.trim().is_empty() {
                req.method = "GET".to_string();
            }
            let method_upper = req.method.trim().to_ascii_uppercase();
            req.method = method_upper.clone();
            if is_mutating_verb(&method_upper) {
                any_mutating = true;
            }

            let parsed = self.validate_effective_url_target(&state, &req.url).await?;
            let host = parsed
                .host_str()
                .ok_or_else(|| RuntimeError::Denied("URL missing host".into()))?
                .to_string();
            let port = parsed
                .port_or_known_default()
                .ok_or_else(|| RuntimeError::Denied("URL missing known port".into()))?;

            if let Some(ban) = state.policy.denied_by(&host, parsed.path()) {
                return Err(operator_ban_error(ban));
            }
            if actor != ActorRole::Operator
                && let Some(hold) = state.policy.held_by(&host, parsed.path())
            {
                return Err(pending_chat_hold_error(hold));
            }

            let (in_scope, _is_osint, is_sms, class) = classify_http_action(
                &state,
                &host,
                Some(port),
                parsed.path(),
                parsed.query().unwrap_or(""),
                &method_upper,
            );
            if !in_scope {
                return Err(RuntimeError::Denied(format!(
                    "cohort request #{idx} target '{}' is outside Case Scope",
                    parsed.as_str()
                )));
            }

            let pattern_key = format!("{method_upper} {}", parsed.as_str());
            match state.evaluate_risk_for(
                actor,
                actor_id,
                req.intent_id.as_deref(),
                class,
                Some(&pattern_key),
            ) {
                RiskTier::Auto => {}
                RiskTier::Deny => {
                    return Err(RuntimeError::Denied(format!(
                        "cohort request #{idx} ({pattern_key}) denied by BoundaryPolicy ({class:?})"
                    )));
                }
                RiskTier::Approve => {
                    let preauthorized = actor == ActorRole::Verifier
                        || self.is_mutating_http_preauthorized(
                            &state,
                            in_scope,
                            is_sms,
                            class,
                            &method_upper,
                            &parsed,
                            req.body.as_deref(),
                        );
                    if !preauthorized {
                        return Err(RuntimeError::Denied(format!(
                            "cohort request #{idx} ({pattern_key}) requires explicit pre-authorization or disposable fixture"
                        )));
                    }
                }
            }

            let mut probe_hdrs = req.headers.clone();
            if let Some(ref role_name) = req.auth_role {
                self.inject_optional_vault_role_headers_for_url(
                    role_name,
                    parsed.as_str(),
                    &state,
                    &mut probe_hdrs,
                )?;
            }

            // Enforce #90 address pinning; fail-closed if proxy-only DNS returns empty addrs
            // without an active CONNECT / SOCKS5h tunnel (`14.5`).
            let use_no_proxy = req.url.starts_with("http://127.0.0.1")
                || req.url.starts_with("http://[::1]")
                || req.url.starts_with("http://localhost");
            let eff_proxy = if use_no_proxy {
                None
            } else {
                up_cfg_opt.as_ref()
            };
            let pinned_addrs = resolve_and_validate_target_addrs_with_proxy(
                &state,
                &host,
                port,
                &self.dns_overrides,
                eff_proxy,
            )
            .await?;
            let has_active_proxy_tunnel = has_tunnel_capable_upstream_proxy(eff_proxy, &host);
            if pinned_addrs.is_empty() && !has_active_proxy_tunnel {
                return Err(RuntimeError::Denied(format!(
                    "cohort request #{idx} ('{host}:{port}') resolved zero pinned addresses without an active CONNECT/SOCKS5h tunnel (fail-closed)"
                )));
            }
            let direct_pinned_addr = if has_active_proxy_tunnel {
                None
            } else {
                pinned_addrs.first().copied()
            };
            let tls_insecure = up_cfg_opt.as_ref().is_some_and(|c| c.tls_insecure);

            let role = endpoint_role(req.auth_role.as_deref(), actor);
            prepared.push((
                idx,
                label,
                req,
                parsed,
                method_upper,
                role,
                probe_hdrs,
                direct_pinned_addr,
                tls_insecure,
            ));
        }

        if any_mutating
            && actor != ActorRole::Verifier
            && prepared.len() > MAX_WORKER_MUTATING_COHORT_STREAMS
        {
            return Err(RuntimeError::Denied(format!(
                "non-Verifier mutating concurrency cohort is capped at {MAX_WORKER_MUTATING_COHORT_STREAMS} streams (got {})",
                prepared.len()
            )));
        }

        let stream_count = prepared.len();
        let settle_ms = options.settle_ms.clamp(10, 250);
        let fail_warmup_idx = options.fail_warmup_at_index;

        // Deterministic pre-dispatch warmup check (`14.5`): cancel whole cohort with zero packets
        // on any warmup error BEFORE opening raw H2/H1 sockets or spawning burst tasks.
        if let Some(bad_idx) = fail_warmup_idx
            && bad_idx < stream_count
        {
            return Err(RuntimeError::Denied(format!(
                "cohort stream #{bad_idx} failed warmup precheck"
            )));
        }

        // `WS2.1` & `R3`: Dispatch physical low-level `H2SinglePacket` / `H1LastByte` wire engine
        // whenever all streams have direct pinned addresses (no active upstream proxy tunnel).
        if matches!(
            options.mode,
            HttpRaceMode::H2SinglePacket | HttpRaceMode::H1LastByte
        ) && prepared.iter().all(|p| p.7.is_some())
        {
            let raw_streams: Vec<crate::broker::raw_race_transport::PreparedRaceStream> = prepared
                .into_iter()
                .map(
                    |(
                        idx,
                        label,
                        req,
                        parsed_url,
                        method_upper,
                        role,
                        sent_headers,
                        addr,
                        tls_insecure,
                    )| {
                        crate::broker::raw_race_transport::PreparedRaceStream {
                            index: idx,
                            label,
                            req,
                            parsed_url,
                            method_upper,
                            role,
                            sent_headers,
                            pinned_addr: addr.expect("checked Some above"),
                            tls_insecure,
                        }
                    },
                )
                .collect();
            let parent_attempt_id = crate::broker::current_active_attempt_id();
            let fut = self.execute_raw_wire_race_cohort(
                actor,
                actor_id,
                options.mode == HttpRaceMode::H2SinglePacket,
                settle_ms,
                started,
                raw_streams,
            );
            return match parent_attempt_id {
                Some(aid) => crate::broker::with_active_attempt_id(aid, fut).await,
                None => fut.await,
            };
        }

        let parent_attempt_id = crate::broker::current_active_attempt_id();
        let barrier = Arc::new(Barrier::new(stream_count));
        let aborted = Arc::new(AtomicBool::new(false));
        let (gate_tx, gate_rx) = watch::channel(CohortGateState::Warming);

        let mut handles = Vec::with_capacity(stream_count);
        for (idx, label, req, _parsed, method_upper, role, _hdrs, _addr, _tls_insec) in prepared {
            let broker = self.clone();
            let actor_id_owned = actor_id.to_string();
            let barrier_cl = Arc::clone(&barrier);
            let mut rx = gate_rx.clone();
            let mut guard = CohortParticipantGuard {
                aborted: Arc::clone(&aborted),
                armed: true,
                tx: gate_tx.clone(),
            };

            let parent_attempt_cl = parent_attempt_id.clone();
            handles.push(tokio::spawn(async move {
                // Warmup stage: validate URL parse and optional deterministic failure hook.
                if fail_warmup_idx == Some(idx) {
                    let msg = format!("cohort stream #{idx} failed warmup precheck");
                    guard.abort(msg.clone());
                    return Err(RuntimeError::Denied(msg));
                }
                if Url::parse(&req.url).is_err() {
                    let msg = format!("cohort stream #{idx} invalid URL during warmup");
                    guard.abort(msg.clone());
                    return Err(RuntimeError::Denied(msg));
                }

                // Wait for all cohort participants or immediate abort signal.
                let wait_fut = barrier_cl.wait();
                let abort_fut = async {
                    loop {
                        if let CohortGateState::Aborted(reason) = rx.borrow().clone() {
                            return reason;
                        }
                        if rx.changed().await.is_err() {
                            return "cohort gate closed".to_string();
                        }
                    }
                };

                tokio::select! {
                    biased;
                    reason = abort_fut => {
                        guard.disarm();
                        return Err(RuntimeError::Denied(format!("cohort cancelled during warmup: {reason}")));
                    }
                    res = tokio::time::timeout(Duration::from_secs(10), wait_fut) => {
                        if res.is_err() {
                            let msg = "cohort warmup barrier timed out after 10s".to_string();
                            guard.abort(msg.clone());
                            return Err(RuntimeError::Denied(msg));
                        }
                    }
                }
                guard.disarm();

                if settle_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(settle_ms)).await;
                }
                if let CohortGateState::Aborted(reason) = rx.borrow().clone() {
                    return Err(RuntimeError::Denied(format!(
                        "cohort cancelled before release: {reason}"
                    )));
                }

                let dispatch_ts = Instant::now();
                let url_copy = req.url.clone();
                let res = match parent_attempt_cl {
                    Some(aid) => {
                        crate::broker::with_active_attempt_id(
                            aid,
                            broker.http_request(actor, &actor_id_owned, req),
                        )
                        .await
                    }
                    None => broker.http_request(actor, &actor_id_owned, req).await,
                };
                let done_ts = Instant::now();
                Ok((idx, label, method_upper, url_copy, role, dispatch_ts, done_ts, res))
            }));
        }

        let mut raw_results = Vec::with_capacity(stream_count);
        let mut first_cohort_err: Option<RuntimeError> = None;
        for handle in handles {
            match handle.await {
                Ok(Ok(tuple)) => raw_results.push(tuple),
                Ok(Err(e)) => {
                    if first_cohort_err.is_none() {
                        first_cohort_err = Some(e);
                    }
                }
                Err(join_err) => {
                    if first_cohort_err.is_none() {
                        first_cohort_err = Some(RuntimeError::Denied(format!(
                            "cohort task join failure: {join_err}"
                        )));
                    }
                }
            }
        }

        if let Some(err) = first_cohort_err {
            return Err(err);
        }

        raw_results.sort_by_key(|t| t.0);
        let min_dispatch = raw_results.iter().map(|t| t.5).min();
        let max_dispatch = raw_results.iter().map(|t| t.5).max();
        let min_done = raw_results.iter().map(|t| t.6).min();
        let max_done = raw_results.iter().map(|t| t.6).max();

        let local_write_spread_us = match (min_dispatch, max_dispatch) {
            (Some(a), Some(b)) => b.saturating_duration_since(a).as_micros() as u64,
            _ => 0,
        };
        let response_spread_ms = match (min_done, max_done) {
            (Some(a), Some(b)) => b.saturating_duration_since(a).as_millis() as u64,
            _ => 0,
        };

        let mut outcomes = Vec::with_capacity(raw_results.len());
        let mut status_histogram: BTreeMap<String, usize> = BTreeMap::new();
        let mut sent = 0usize;

        for (index, label, method, url, role, _d_ts, _f_ts, res) in raw_results {
            match res {
                Ok(resp) => {
                    sent += 1;
                    *status_histogram.entry(resp.status.to_string()).or_insert(0) += 1;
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
                            EndpointSignal::classify(
                                Some(resp.status),
                                resp.waf_warning.is_some(),
                                resp.soft_404_hint.is_some(),
                            )
                        });
                    outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method,
                        url,
                        role,
                        status: Some(resp.status),
                        signal,
                        body_len: resp.body_len,
                        artifact_hash: Some(resp.artifact_hash),
                        execution_id: Some(resp.execution_id),
                        body_preview: Some(resp.body_preview),
                        redirect_location: resp.redirect_location,
                        error: None,
                    });
                }
                Err(err) => {
                    *status_histogram.entry("error".to_string()).or_insert(0) += 1;
                    outcomes.push(HttpBatchItemOutcome {
                        index,
                        label,
                        method,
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
                    });
                }
            }
        }

        let requested_mode_str = match options.mode {
            HttpRaceMode::H2SinglePacket => "h2_single_packet",
            HttpRaceMode::H1LastByte => "h1_last_byte",
            HttpRaceMode::ConcurrentBurst => "concurrent_burst",
        };
        let degraded_from =
            (options.mode != HttpRaceMode::ConcurrentBurst).then(|| requested_mode_str.to_string());

        Ok(HttpCohortResponse {
            batch: HttpBatchResponse {
                outcomes,
                sent,
                stopped_early: None,
                duration_ms: started.elapsed().as_millis() as u64,
            },
            telemetry: HttpCohortTelemetry {
                coordination_mode: "concurrent_burst".to_string(),
                stream_count,
                local_write_spread_us,
                response_spread_ms,
                status_histogram,
                negotiated_protocol: "reqwest_pool".to_string(),
                coalesced_final_record_bytes: 0,
                single_syscall_release: false,
                degraded_from,
                client_dispatch_only: true,
            },
        })
    }
}
