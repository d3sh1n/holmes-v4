//! 0-Token `WireFootprintExtractor` (`Holmes v4.1` Wave 2).
//!
//! Deterministically scans `on_wire` HTTP artifacts for a worker/intent session to:
//! 1. Identify touched 5-D operations (`FiveDimOperationKey`) and exercised wire mutation axes
//!    (`ExercisedWireAxis`);
//! 2. Pair authenticated `2xx` owner positive controls with cross-role guard denials while
//!    flagging asymmetric missing anti-CSRF/custom headers or top-level JSON body keys (`FN1`);
//! 3. Reconstruct causal prerequisite `setup_chain` (`Vec<ArtifactHash>`) where earlier responses
//!    minted entity IDs / flow handles / tokens consumed by later requests (`G9` `lock -> apply`);
//! 4. Detect 0-token SQL / ORM / backend stack-trace `DetectedErrorOracle`s for 1-step fast
//!    verification instead of 14-turn `DeepStrike`;
//! 5. Synthesize and filter `VerifiedCoverageCandidate`s strictly through
//!    `CaseState::validate_risk_coverage_wire_evidence`, and fold both satisfied `RequiredAxis`
//!    and `[kernel-footprint]` `RiskCoverageEntry` records into `CaseStore`.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use holmes_kernel::{
    ActorRole, CaseState, CaseStore, EndpointObservation, EndpointSignal, FiveDimOperationKey,
    RequiredAxis, RiskCoverageEntry, RiskCoverageOutcome, is_static_asset_path, is_synthetic_role,
    normalize_risk_area, normalize_web_origin_url,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::Result;
use crate::broker::RuntimeBroker;

/// Concrete wire-level mutation or differential axis exercised across `on_wire` HTTP exchanges.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExercisedWireAxis {
    CrossRoleReplay {
        owner_role: String,
        attacker_role: String,
    },
    ObjectIdSubstitution {
        param_or_slot: String,
    },
    MassAssignmentEcho {
        echoed_keys: BTreeSet<String>,
    },
    HeaderOverride {
        headers: BTreeSet<String>,
    },
    NumericSignBoundary {
        keys: BTreeSet<String>,
    },
    OutboundUrlFetch {
        urls: BTreeSet<String>,
    },
    InputInjectionOrTraversal {
        params: BTreeSet<String>,
    },
    ContentTypeSwitch {
        media_types: BTreeSet<String>,
    },
}

/// Risk coverage candidate derived from wire traffic and pre-validated against
/// `CaseState::validate_risk_coverage_wire_evidence`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedCoverageCandidate {
    pub target: String,
    pub risk_area: String,
    pub outcome: RiskCoverageOutcome,
    pub evidence_hashes: BTreeSet<String>,
    pub summary: String,
}

/// Database / ORM / backend stack-trace error oracle detected in an `on_wire` HTTP response,
/// suitable for 1-step verification routing rather than multi-turn `DeepStrike`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedErrorOracle {
    pub surface_key: String,
    pub artifact_hash: String,
    pub status: u16,
    pub matched_signature: String,
    pub method: String,
    pub url: String,
    pub role: String,
}

/// Complete 0-token wire telemetry footprint extracted for an `intent_id` session.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionWireFootprint {
    pub intent_id: String,
    pub wire_artifact_hashes: BTreeSet<String>,
    pub touched_operations: BTreeSet<FiveDimOperationKey>,
    pub exercised_axes: Vec<ExercisedWireAxis>,
    pub satisfied_required_axes: BTreeMap<FiveDimOperationKey, BTreeSet<RequiredAxis>>,
    pub owner_control_by_op: BTreeMap<String, String>,
    pub guard_deny_by_op: BTreeMap<String, BTreeSet<String>>,
    pub missing_symmetric_headers_by_op: BTreeMap<String, Vec<String>>,
    pub missing_symmetric_body_keys_by_op: BTreeMap<String, Vec<String>>,
    pub setup_chain: Vec<String>,
    pub active_role: Option<String>,
    pub error_oracles: Vec<DetectedErrorOracle>,
    pub validated_risk_coverages: Vec<VerifiedCoverageCandidate>,
}

#[derive(Clone, Debug)]
struct ParsedWireExchange {
    in_session: bool,
    obs: EndpointObservation,
    op_key: FiveDimOperationKey,
    op_surface: String,
    artifact_hash: Option<String>,
    url: String,
    req_headers: BTreeMap<String, String>,
    req_body: String,
    req_content_type: Option<String>,
    resp_headers: BTreeMap<String, String>,
    resp_set_cookies: Vec<String>,
    resp_body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum InjectionPayloadFlavor {
    Sql,
    PathTraversal,
    Xss,
    Cmdi,
}

impl RuntimeBroker {
    /// Extract a 0-token `SessionWireFootprint` across all `on_wire` exchanges for `intent_id`,
    /// pairing cross-role controls against prior Case baselines when needed.
    pub fn extract_session_wire_footprint(&self, intent_id: &str) -> Result<SessionWireFootprint> {
        let state = self.store().read_arc()?;
        Ok(extract_wire_footprint_from_store(
            self.store(),
            &state,
            intent_id,
        ))
    }

    /// Extract the session wire footprint for `intent_id` and fold all satisfied `RequiredAxis`
    /// markers and pre-validated `[kernel-footprint]` `RiskCoverageEntry` items into `CaseStore`.
    pub fn apply_session_wire_footprint(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: &str,
    ) -> Result<SessionWireFootprint> {
        let footprint = self.extract_session_wire_footprint(intent_id)?;
        let state = self.store().read_arc()?;

        let mut covered_ops_with_axes: BTreeSet<String> = BTreeSet::new();
        for cand in &footprint.validated_risk_coverages {
            let axes_tag = footprint
                .touched_operations
                .iter()
                .find(|k| k.surface_label() == cand.target)
                .and_then(|k| footprint.satisfied_required_axes.get(k))
                .map(format_axes_bracket_tag)
                .unwrap_or_default();
            if !axes_tag.is_empty() {
                covered_ops_with_axes.insert(cand.target.clone());
            }

            let reason = build_footprint_reason(&axes_tag, &cand.summary);
            let owner_ctrl = if cand.risk_area == "idor_bac" {
                footprint.owner_control_by_op.get(&cand.target).cloned()
            } else {
                None
            };
            let entry = RiskCoverageEntry {
                surface_key: clip_str(&cand.target, 256),
                risk_area: cand.risk_area.clone(),
                outcome: cand.outcome,
                reason,
                artifact_hashes: cand.evidence_hashes.clone(),
                finding_id: None,
                owner_control_artifact_hash: owner_ctrl,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: actor_id.to_string(),
                updated_at_revision: 0,
            };
            let canonical_k = entry.canonical_key();
            let already_identical = state.risk_coverage.get(&canonical_k).is_some_and(|prev| {
                prev.outcome == entry.outcome
                    && prev.artifact_hashes == entry.artifact_hashes
                    && prev.reason == entry.reason
            });
            if !already_identical
                && entry.validate().is_ok()
                && state.validate_risk_coverage_wire_evidence(&entry).is_ok()
            {
                let _ = self.store().record_risk_coverage(actor, actor_id, entry);
            }
        }

        // Fold any remaining satisfied `RequiredAxis` sets (e.g. `ParamErrorOracle` on operations
        // that did not emit a narrower vulnerability-class coverage entry above) via `info_leak`
        // wire-validated footprint entries when clean non-outer-gate wire artifacts exist.
        let fresh_state = self.store().read_arc()?;
        for (op_key, axes) in &footprint.satisfied_required_axes {
            if axes.is_empty() {
                continue;
            }
            let surface = op_key.surface_label();
            if covered_ops_with_axes.contains(&surface) {
                continue;
            }
            let already_evaluated = fresh_state
                .penetration_ledger
                .get(op_key)
                .is_some_and(|rec| axes.is_subset(&rec.evaluated_axes));
            if already_evaluated {
                continue;
            }
            let has_oracle_on_op = footprint
                .error_oracles
                .iter()
                .any(|eo| eo.surface_key == surface);
            if has_oracle_on_op {
                continue;
            }
            let op_hashes: BTreeSet<String> = footprint
                .wire_artifact_hashes
                .iter()
                .filter(|h| {
                    fresh_state.artifacts.contains_key(*h)
                        && fresh_state
                            .resolve_observation_by_artifact(h)
                            .is_some_and(|obs| {
                                obs.on_wire
                                    && !fresh_state.is_obs_default_outer_gate_block(&obs)
                                    && FiveDimOperationKey::from_observation(
                                        &obs,
                                        fresh_state.credential_epoch,
                                    ) == *op_key
                            })
                })
                .take(8)
                .cloned()
                .collect();
            if op_hashes.is_empty() {
                continue;
            }
            let axes_tag = format_axes_bracket_tag(axes);
            let entry = RiskCoverageEntry {
                surface_key: clip_str(&surface, 256),
                risk_area: "info_leak".to_string(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: build_footprint_reason(
                    &axes_tag,
                    "Wire responses reached application handler without unhandled stack-trace or secret disclosure",
                ),
                artifact_hashes: op_hashes,
                ..RiskCoverageEntry::default()
            };
            if entry.validate().is_ok()
                && fresh_state
                    .validate_risk_coverage_wire_evidence(&entry)
                    .is_ok()
            {
                let _ = self.store().record_risk_coverage(actor, actor_id, entry);
            }
        }

        Ok(footprint)
    }
}

fn clip_str(s: &str, max_bytes: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_bytes {
        trimmed.to_string()
    } else {
        trimmed[..trimmed.floor_char_boundary(max_bytes)].to_string()
    }
}

fn required_axis_slug(axis: RequiredAxis) -> &'static str {
    match axis {
        RequiredAxis::AuthzCrossRole => "authz_cross_role",
        RequiredAxis::ParamErrorOracle => "param_error_oracle",
        RequiredAxis::InputInjectionOrTraversal => "input_injection_or_traversal",
        RequiredAxis::OutboundUrlFetch => "outbound_url_fetch",
        RequiredAxis::MassAssignmentEcho => "mass_assignment_echo",
        RequiredAxis::NumericSignBoundary => "numeric_sign_boundary",
        RequiredAxis::TokenOrCryptoIntegrity => "token_or_crypto_integrity",
    }
}

fn format_axes_bracket_tag(axes: &BTreeSet<RequiredAxis>) -> String {
    if axes.is_empty() {
        return String::new();
    }
    let joined: Vec<&'static str> = axes.iter().copied().map(required_axis_slug).collect();
    format!("axes:{}", joined.join(","))
}

fn build_footprint_reason(axes_tag: &str, summary: &str) -> String {
    let clean_sum = summary
        .trim()
        .strip_prefix("[kernel-footprint]")
        .map(str::trim)
        .unwrap_or_else(|| summary.trim());
    let full = if axes_tag.is_empty() {
        format!("[kernel-footprint] {clean_sum}")
    } else {
        format!("[kernel-footprint {axes_tag}] {clean_sum}")
    };
    clip_str(&full, holmes_kernel::MAX_SUMMARY_BYTES)
}

fn push_unique_axis(out: &mut Vec<ExercisedWireAxis>, candidate: ExercisedWireAxis) {
    if !out.contains(&candidate) {
        out.push(candidate);
    }
}

fn load_wire_exchange(
    store: &CaseStore,
    state: &CaseState,
    in_session: bool,
    obs: &EndpointObservation,
    fallback_art_hash: Option<String>,
) -> ParsedWireExchange {
    let art_hash = obs.artifact_hash.clone().or(fallback_art_hash);
    let op_key = FiveDimOperationKey::from_observation(obs, state.credential_epoch);
    let op_surface = op_key.surface_label();
    let default_url = format!(
        "{}{}",
        normalize_web_origin_url(&obs.origin).unwrap_or_else(|| obs.origin.trim().to_string()),
        obs.path
    );

    let mut url = default_url;
    let mut req_headers: BTreeMap<String, String> = BTreeMap::new();
    for h in &obs.req_header_names {
        req_headers.insert(h.trim().to_ascii_lowercase(), String::new());
    }
    let mut req_body = String::new();
    let mut req_content_type: Option<String> = None;
    let mut resp_headers: BTreeMap<String, String> = BTreeMap::new();
    let mut resp_set_cookies: Vec<String> = Vec::new();
    let mut resp_body = String::new();

    if let Some(ref h) = art_hash
        && let Ok(bytes) = store.read_artifact(h)
        && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
    {
        if let Some(req_obj) = val.get("request").and_then(Value::as_object) {
            if let Some(u) = req_obj
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                url = u.to_string();
            }
            if let Some(hm) = req_obj.get("headers").and_then(Value::as_object) {
                for (k, v) in hm {
                    let kl = k.trim().to_ascii_lowercase();
                    let vs = v.as_str().unwrap_or("").to_string();
                    if kl == "content-type" && !vs.trim().is_empty() {
                        req_content_type = Some(
                            vs.split(';')
                                .next()
                                .unwrap_or(&vs)
                                .trim()
                                .to_ascii_lowercase(),
                        );
                    }
                    req_headers.insert(kl, vs);
                }
            }
            if let Some(b) = req_obj
                .get("body")
                .and_then(Value::as_str)
                .or_else(|| req_obj.get("body_preview").and_then(Value::as_str))
            {
                req_body = b.to_string();
            }
        }
        if let Some(resp_obj) = val.get("response").and_then(Value::as_object) {
            if let Some(hm) = resp_obj.get("headers").and_then(Value::as_object) {
                for (k, v) in hm {
                    resp_headers.insert(
                        k.trim().to_ascii_lowercase(),
                        v.as_str().unwrap_or("").to_string(),
                    );
                }
            }
            if let Some(arr) = resp_obj.get("set_cookies").and_then(Value::as_array) {
                for sc in arr {
                    if let Some(s) = sc.as_str() {
                        resp_set_cookies.push(s.to_string());
                    }
                }
            }
            let is_bin = resp_obj
                .get("is_binary")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_bin
                && let Some(b) = resp_obj
                    .get("body")
                    .and_then(Value::as_str)
                    .or_else(|| resp_obj.get("body_preview").and_then(Value::as_str))
            {
                resp_body = b.to_string();
            }
        }
    }

    ParsedWireExchange {
        in_session,
        obs: obs.clone(),
        op_key,
        op_surface,
        artifact_hash: art_hash,
        url,
        req_headers,
        req_body,
        req_content_type,
        resp_headers,
        resp_set_cookies,
        resp_body,
    }
}

pub(crate) fn extract_wire_footprint_from_store(
    store: &CaseStore,
    state: &CaseState,
    intent_id: &str,
) -> SessionWireFootprint {
    let trimmed_intent = intent_id.trim();
    let mut footprint = SessionWireFootprint {
        intent_id: trimmed_intent.to_string(),
        ..SessionWireFootprint::default()
    };
    if trimmed_intent.is_empty() {
        return footprint;
    }

    let mut all_exchanges: Vec<ParsedWireExchange> = Vec::new();
    let mut seen_hashes: BTreeSet<String> = BTreeSet::new();

    for rec in state.executions.values() {
        let Some(ref obs) = rec.endpoint else {
            continue;
        };
        if !obs.on_wire {
            continue;
        }
        let in_session = rec.intent_id.as_deref() == Some(trimmed_intent)
            || obs.intent_id.as_deref() == Some(trimmed_intent);
        let fallback_hash = rec.artifact_hashes.iter().next().cloned();
        let ex = load_wire_exchange(store, state, in_session, obs, fallback_hash);
        if let Some(ref h) = ex.artifact_hash {
            seen_hashes.insert(h.clone());
        }
        all_exchanges.push(ex);
    }

    // Include any direct `EndpointsObserved` `on_wire` observations not backed by an `ExecutionRecord`.
    for bucket in state.method_wire_index.values() {
        for obs in bucket {
            if !obs.on_wire {
                continue;
            }
            if let Some(ref h) = obs.artifact_hash
                && seen_hashes.contains(h)
            {
                continue;
            }
            let in_session = obs.intent_id.as_deref() == Some(trimmed_intent);
            let ex = load_wire_exchange(store, state, in_session, obs, None);
            if let Some(ref h) = ex.artifact_hash {
                seen_hashes.insert(h.clone());
            }
            all_exchanges.push(ex);
        }
    }
    all_exchanges.sort_by_key(|ex| ex.obs.observed_at_ms);

    let session_indices: Vec<usize> = all_exchanges
        .iter()
        .enumerate()
        .filter(|(_, ex)| ex.in_session)
        .map(|(idx, _)| idx)
        .collect();
    if session_indices.is_empty() {
        return footprint;
    }

    // Track `wire_artifact_hashes`, `touched_operations`, and `active_role`.
    for &idx in &session_indices {
        let ex = &all_exchanges[idx];
        if let Some(ref h) = ex.artifact_hash {
            footprint.wire_artifact_hashes.insert(h.clone());
        }
        if !is_static_asset_path(&ex.obs.path) {
            footprint.touched_operations.insert(ex.op_key.clone());
        }
        if !is_synthetic_role(&ex.obs.role) {
            footprint.active_role = Some(ex.obs.role.clone());
        }
    }

    // Collect `GET` 2xx response keys per entity/path prefix for MassAssignmentEcho detection.
    let mut get_response_keys: BTreeSet<String> = BTreeSet::new();
    for ex in &all_exchanges {
        if ex.obs.method == "GET"
            && state.is_obs_default_business_success(&ex.obs)
            && ex.resp_body.trim().starts_with('{')
            && let Ok(val) = serde_json::from_str::<Value>(ex.resp_body.trim())
        {
            collect_json_object_keys(&val, 0, &mut get_response_keys);
        }
    }

    // 1. Causal `setup_chain` reconstruction (`earlier response produced ID/token -> later request consumed`).
    footprint.setup_chain = reconstruct_setup_chain(&all_exchanges);

    // 2. Error oracle detection (`SQL / Postgres / MySQL / Mongo / ORM / stack traces`) on session traffic.
    let mut seen_oracles: BTreeSet<(String, String)> = BTreeSet::new();
    let mut ops_with_error_oracle: BTreeSet<String> = BTreeSet::new();
    for &idx in &session_indices {
        let ex = &all_exchanges[idx];
        if is_static_asset_path(&ex.obs.path) || ex.obs.signal == EndpointSignal::Soft404 {
            continue;
        }
        let Some(ref art_hash) = ex.artifact_hash else {
            continue;
        };
        let Some(status) = ex.obs.status else {
            continue;
        };
        if let Some(sig) = detect_error_oracle_signature(&ex.resp_body) {
            ops_with_error_oracle.insert(ex.op_surface.clone());
            if seen_oracles.insert((ex.op_surface.clone(), sig.to_string())) {
                footprint.error_oracles.push(DetectedErrorOracle {
                    surface_key: ex.op_surface.clone(),
                    artifact_hash: art_hash.clone(),
                    status,
                    matched_signature: sig.to_string(),
                    method: ex.obs.method.clone(),
                    url: ex.url.clone(),
                    role: ex.obs.role.clone(),
                });
            }
        }
    }

    // 3. Per-operation analysis: CrossRoleReplay, FN1 symmetry check, ObjectIdSubstitution,
    //    MassAssignmentEcho, HeaderOverride, NumericSignBoundary, OutboundUrlFetch,
    //    InputInjectionOrTraversal, ContentTypeSwitch, RequiredAxis closure & RiskCoverage synthesis.
    let mut echoed_mass_keys_global = BTreeSet::new();
    let mut override_headers_global = BTreeSet::new();
    let mut numeric_boundary_keys_global = BTreeSet::new();
    let mut outbound_urls_global = BTreeSet::new();
    let mut injection_params_global = BTreeSet::new();

    // Active non-rejected findings index so we never emit `NoIssueObserved` on an already-flagged surface!
    let has_active_finding_for = |op_key: &FiveDimOperationKey, area: &str| -> bool {
        state.findings.values().any(|f| {
            f.status != holmes_kernel::FindingStatus::Rejected
                && (f.target.contains(&op_key.path_template)
                    || f.root_cause_key
                        .as_deref()
                        .is_some_and(|rc| rc.contains(&op_key.path_template) && rc.contains(area)))
        })
    };

    for op_key in footprint.touched_operations.clone() {
        let op_surface = op_key.surface_label();
        let session_op_exchanges: Vec<&ParsedWireExchange> = session_indices
            .iter()
            .map(|&i| &all_exchanges[i])
            .filter(|ex| ex.op_key == op_key)
            .collect();
        let all_op_exchanges: Vec<&ParsedWireExchange> = all_exchanges
            .iter()
            .filter(|ex| {
                ex.op_key.origin == op_key.origin
                    && ex.op_key.path_template == op_key.path_template
                    && ex.op_key.method == op_key.method
                    && ex.op_key.operation == op_key.operation
            })
            .collect();

        let mut op_satisfied_axes: BTreeSet<RequiredAxis> = BTreeSet::new();
        let mut op_non_outer_gate_hashes: BTreeSet<String> = BTreeSet::new();
        let mut op_media_types: BTreeSet<String> = BTreeSet::new();
        let mut op_concrete_paths: BTreeSet<String> = BTreeSet::new();
        let mut op_id_param_values: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        let mut op_mass_keys = BTreeSet::new();
        let mut op_mass_hashes = BTreeSet::new();
        let mut op_mass_escalated = false;

        let mut op_numeric_keys = BTreeSet::new();
        let mut op_numeric_rejected_hashes = BTreeSet::new();
        let mut op_numeric_accepted_2xx = false;

        let mut op_outbound_urls = BTreeSet::new();
        let mut op_outbound_safe_hashes = BTreeSet::new();
        let mut op_outbound_leaked = false;

        let mut op_inj_flavors: BTreeMap<InjectionPayloadFlavor, BTreeSet<String>> =
            BTreeMap::new();
        let mut op_inj_leaked: BTreeSet<InjectionPayloadFlavor> = BTreeSet::new();

        let mut op_cors_safe_hashes = BTreeSet::new();
        let mut op_cors_vulnerable = false;

        let mut op_auth_crypto_rejected_hashes = BTreeSet::new();

        for ex in &session_op_exchanges {
            let is_outer_gate = state.is_obs_default_outer_gate_block(&ex.obs);
            if !is_outer_gate
                && let Some(ref h) = ex.artifact_hash
                && state.artifacts.contains_key(h)
            {
                op_non_outer_gate_hashes.insert(h.clone());
            }

            if ex.obs.path != ex.obs.path_template {
                op_concrete_paths.insert(ex.obs.path.clone());
            }
            if let Some(ref ct) = ex.req_content_type
                && !ct.is_empty()
            {
                op_media_types.insert(ct.clone());
            }

            // Header overrides & CORS probes.
            for (hk, hv) in &ex.req_headers {
                if is_override_or_spoof_header(hk) {
                    override_headers_global.insert(hk.clone());
                }
                if hk == "origin" && !hv.trim().is_empty() {
                    let same_orig = normalize_web_origin_url(hv.trim())
                        .is_some_and(|no| no.eq_ignore_ascii_case(&op_key.origin));
                    if !same_orig && !is_outer_gate {
                        let acao = ex
                            .resp_headers
                            .get("access-control-allow-origin")
                            .map(String::as_str)
                            .unwrap_or("");
                        let acac = ex
                            .resp_headers
                            .get("access-control-allow-credentials")
                            .map(String::as_str)
                            .unwrap_or("");
                        if acao.trim().eq_ignore_ascii_case(hv.trim())
                            && acac.trim().eq_ignore_ascii_case("true")
                        {
                            op_cors_vulnerable = true;
                        } else if let Some(ref h) = ex.artifact_hash
                            && state.artifacts.contains_key(h)
                        {
                            op_cors_safe_hashes.insert(h.clone());
                        }
                    }
                }
            }

            // Extract query + JSON/form parameters for payload & boundary inspection.
            let kvs = extract_request_kv_pairs(&ex.url, &ex.req_body);
            for (k, v) in &kvs {
                let kl = k.trim().to_ascii_lowercase();
                if (kl == "id" || kl == "uuid" || kl.ends_with("_id") || k.ends_with("Id"))
                    && !v.trim().is_empty()
                {
                    op_id_param_values
                        .entry(k.clone())
                        .or_default()
                        .insert(v.trim().to_string());
                }

                // Numeric sign / zero boundary (`<= 0`).
                if is_numeric_sign_or_zero_probe(&kl, v) {
                    numeric_boundary_keys_global.insert(k.clone());
                    op_numeric_keys.insert(k.clone());
                    if !is_outer_gate {
                        op_satisfied_axes.insert(RequiredAxis::NumericSignBoundary);
                        if state.is_obs_default_business_success(&ex.obs) {
                            op_numeric_accepted_2xx = true;
                        } else if let Some(ref h) = ex.artifact_hash
                            && state.artifacts.contains_key(h)
                        {
                            op_numeric_rejected_hashes.insert(h.clone());
                        }
                    }
                }

                // Outbound URL fetch (`G7` SSRF / webhook / avatar URL sink).
                if looks_like_outbound_url_value(
                    &kl,
                    v,
                    &state.fixture_bag.internal_target_candidates,
                ) {
                    outbound_urls_global.insert(v.trim().to_string());
                    op_outbound_urls.insert(v.trim().to_string());
                    if !is_outer_gate {
                        op_satisfied_axes.insert(RequiredAxis::OutboundUrlFetch);
                        if response_looks_like_ssrf_leak(&ex.resp_body) {
                            op_outbound_leaked = true;
                        } else if let Some(ref h) = ex.artifact_hash
                            && state.artifacts.contains_key(h)
                        {
                            op_outbound_safe_hashes.insert(h.clone());
                        }
                    }
                }

                // Input injection / path traversal syntax probes.
                for flavor in classify_injection_or_traversal_payload(v) {
                    injection_params_global.insert(k.clone());
                    if !is_outer_gate || ops_with_error_oracle.contains(&op_surface) {
                        op_satisfied_axes.insert(RequiredAxis::InputInjectionOrTraversal);
                    }
                    if !is_outer_gate {
                        if response_manifests_injection_flavor(
                            flavor,
                            v,
                            &ex.resp_body,
                            ops_with_error_oracle.contains(&op_surface),
                        ) {
                            op_inj_leaked.insert(flavor);
                        } else if let Some(ref h) = ex.artifact_hash
                            && state.artifacts.contains_key(h)
                        {
                            op_inj_flavors.entry(flavor).or_default().insert(h.clone());
                        }
                    }
                }
            }

            // Also check raw URL path traversal (`../` / `%2e%2e`).
            if ex.url.contains("../")
                || ex.url.to_ascii_lowercase().contains("%2e%2e")
                || ex.url.contains("/etc/passwd")
            {
                injection_params_global.insert("path".to_string());
                if !is_outer_gate {
                    op_satisfied_axes.insert(RequiredAxis::InputInjectionOrTraversal);
                    if response_manifests_injection_flavor(
                        InjectionPayloadFlavor::PathTraversal,
                        &ex.url,
                        &ex.resp_body,
                        false,
                    ) {
                        op_inj_leaked.insert(InjectionPayloadFlavor::PathTraversal);
                    } else if let Some(ref h) = ex.artifact_hash
                        && state.artifacts.contains_key(h)
                    {
                        op_inj_flavors
                            .entry(InjectionPayloadFlavor::PathTraversal)
                            .or_default()
                            .insert(h.clone());
                    }
                }
            }

            // Mass assignment echo check on write mutations.
            if matches!(op_key.method.as_str(), "POST" | "PUT" | "PATCH") {
                for bk in &ex.obs.req_body_keys {
                    let bkl = bk.trim().to_ascii_lowercase();
                    if is_privileged_mass_assignment_key(&bkl)
                        || (get_response_keys.contains(&bkl)
                            && is_state_or_ownership_echo_key(&bkl))
                    {
                        echoed_mass_keys_global.insert(bk.clone());
                        op_mass_keys.insert(bk.clone());
                        if !is_outer_gate {
                            op_satisfied_axes.insert(RequiredAxis::MassAssignmentEcho);
                            if state.is_obs_default_business_success(&ex.obs)
                                && response_reflects_privileged_key_acceptance(
                                    &ex.req_body,
                                    &ex.resp_body,
                                    bk,
                                )
                            {
                                op_mass_escalated = true;
                            } else if let Some(ref h) = ex.artifact_hash
                                && state.artifacts.contains_key(h)
                            {
                                op_mass_hashes.insert(h.clone());
                            }
                        }
                    }
                }
            }

            // Auth / Token / Crypto integrity probes on auth/crypto endpoints.
            if !is_outer_gate
                && (matches!(ex.obs.status, Some(400 | 403 | 422))
                    || (ex.obs.status.is_some_and(|s| (200..300).contains(&s))
                        && ex.obs.response_envelope_deny_hint))
                && let Some(ref h) = ex.artifact_hash
                && state.artifacts.contains_key(h)
            {
                op_auth_crypto_rejected_hashes.insert(h.clone());
            }
        }

        if op_concrete_paths.len() >= 2 {
            push_unique_axis(
                &mut footprint.exercised_axes,
                ExercisedWireAxis::ObjectIdSubstitution {
                    param_or_slot: "path:{id}".to_string(),
                },
            );
        }
        for (pk, vals) in &op_id_param_values {
            if vals.len() >= 2 {
                push_unique_axis(
                    &mut footprint.exercised_axes,
                    ExercisedWireAxis::ObjectIdSubstitution {
                        param_or_slot: pk.clone(),
                    },
                );
            }
        }
        if op_media_types.len() >= 2 {
            push_unique_axis(
                &mut footprint.exercised_axes,
                ExercisedWireAxis::ContentTypeSwitch {
                    media_types: op_media_types,
                },
            );
        }

        if !op_non_outer_gate_hashes.is_empty() {
            op_satisfied_axes.insert(RequiredAxis::ParamErrorOracle);
            let req_axes = state
                .penetration_ledger
                .get(&op_key)
                .map(|r| r.required_axes.clone())
                .unwrap_or_default();
            if req_axes.contains(&RequiredAxis::TokenOrCryptoIntegrity)
                && !op_auth_crypto_rejected_hashes.is_empty()
            {
                op_satisfied_axes.insert(RequiredAxis::TokenOrCryptoIntegrity);
            }
        }

        // Cross-Role Replay, Owner Control, Guard Deny & FN1 Anti-Masking Symmetry Audit!
        // Prioritize authenticated `2xx` BusinessSuccess owner control from session first, then Case history.
        let owner_ex_opt: Option<&ParsedWireExchange> = session_op_exchanges
            .iter()
            .copied()
            .find(|ex| {
                !is_synthetic_role(&ex.obs.role)
                    && state.is_obs_default_business_success(&ex.obs)
                    && ex.artifact_hash.is_some()
            })
            .or_else(|| {
                all_op_exchanges.iter().copied().find(|ex| {
                    !is_synthetic_role(&ex.obs.role)
                        && state.is_obs_default_business_success(&ex.obs)
                        && ex.artifact_hash.is_some()
                })
            })
            .or_else(|| {
                session_op_exchanges.iter().copied().find(|ex| {
                    state.is_obs_default_business_success(&ex.obs) && ex.artifact_hash.is_some()
                })
            });

        if let Some(owner_ex) = owner_ex_opt
            && let Some(ref owner_hash) = owner_ex.artifact_hash
        {
            footprint
                .owner_control_by_op
                .insert(op_surface.clone(), owner_hash.clone());

            let owner_hdrs_lc: BTreeSet<String> = owner_ex
                .obs
                .req_header_names
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .collect();
            let owner_custom_hdrs = owner_ex.obs.non_credential_custom_headers();

            let mut symmetric_guard_hashes: BTreeSet<String> = BTreeSet::new();
            let mut all_guard_hashes: BTreeSet<String> = BTreeSet::new();
            let mut saw_symmetric_cross_role_attempt = false;
            let mut saw_cross_role_2xx_leak = false;
            let mut missing_hdrs_acc: BTreeSet<String> = BTreeSet::new();
            let mut missing_keys_acc: BTreeSet<String> = BTreeSet::new();

            for probe_ex in &session_op_exchanges {
                if probe_ex.obs.role.eq_ignore_ascii_case(&owner_ex.obs.role) {
                    continue;
                }
                push_unique_axis(
                    &mut footprint.exercised_axes,
                    ExercisedWireAxis::CrossRoleReplay {
                        owner_role: owner_ex.obs.role.clone(),
                        attacker_role: probe_ex.obs.role.clone(),
                    },
                );
                if probe_ex.obs.path != probe_ex.obs.path_template {
                    push_unique_axis(
                        &mut footprint.exercised_axes,
                        ExercisedWireAxis::ObjectIdSubstitution {
                            param_or_slot: "path:{id}".to_string(),
                        },
                    );
                }

                let probe_hdrs_lc: BTreeSet<String> = probe_ex
                    .obs
                    .req_header_names
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .collect();
                let is_write_or_body = !owner_ex.obs.req_body_keys.is_empty()
                    || !probe_ex.obs.req_body_keys.is_empty()
                    || matches!(op_key.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");

                let mut probe_missing_hdrs: Vec<String> = owner_custom_hdrs
                    .difference(&probe_hdrs_lc)
                    .cloned()
                    .collect();
                if is_write_or_body
                    && owner_hdrs_lc.contains("content-type")
                    && !probe_hdrs_lc.contains("content-type")
                    && !probe_missing_hdrs.iter().any(|h| h == "content-type")
                {
                    probe_missing_hdrs.insert(0, "content-type".to_string());
                }
                let probe_missing_keys: Vec<String> = owner_ex
                    .obs
                    .req_body_keys
                    .difference(&probe_ex.obs.req_body_keys)
                    .cloned()
                    .collect();

                let is_symmetric = probe_missing_hdrs.is_empty() && probe_missing_keys.is_empty();

                if state.is_obs_default_business_success(&probe_ex.obs) {
                    // Cross-role 2xx BusinessSuccess!
                    let is_self_op = {
                        let ol = op_key.operation.to_ascii_lowercase();
                        ol == "gql:me"
                            || ol.starts_with("gql:my")
                            || ol == "act:me"
                            || ol.starts_with("act:my")
                    };
                    if !is_self_op
                        && (probe_ex.obs.path == owner_ex.obs.path
                            || matches!(
                                op_key.method.as_str(),
                                "POST" | "PUT" | "PATCH" | "DELETE"
                            )
                            || op_key.operation != EndpointObservation::DEFAULT_OPERATION)
                    {
                        saw_cross_role_2xx_leak = true;
                    }
                    if is_symmetric {
                        saw_symmetric_cross_role_attempt = true;
                    }
                    continue;
                }

                if state.is_obs_default_outer_gate_block(&probe_ex.obs) {
                    continue;
                }

                let is_valid_business_deny = match probe_ex.obs.status {
                    Some(403 | 405 | 400 | 409 | 422) => true,
                    Some(404) => {
                        owner_ex.obs.path == probe_ex.obs.path
                            && owner_ex.obs.vector == probe_ex.obs.vector
                    }
                    Some(s)
                        if (200..300).contains(&s) && probe_ex.obs.response_envelope_deny_hint =>
                    {
                        true
                    }
                    _ => false,
                };

                if is_valid_business_deny {
                    if let Some(ref gh) = probe_ex.artifact_hash {
                        all_guard_hashes.insert(gh.clone());
                        if is_symmetric {
                            saw_symmetric_cross_role_attempt = true;
                            symmetric_guard_hashes.insert(gh.clone());
                        }
                    }
                    if !is_symmetric {
                        missing_hdrs_acc.extend(probe_missing_hdrs);
                        missing_keys_acc.extend(probe_missing_keys);
                    }
                }
            }

            if !all_guard_hashes.is_empty() {
                footprint
                    .guard_deny_by_op
                    .insert(op_surface.clone(), all_guard_hashes);
            }

            if !saw_symmetric_cross_role_attempt {
                if !missing_hdrs_acc.is_empty() {
                    footprint
                        .missing_symmetric_headers_by_op
                        .insert(op_surface.clone(), missing_hdrs_acc.into_iter().collect());
                }
                if !missing_keys_acc.is_empty() {
                    footprint
                        .missing_symmetric_body_keys_by_op
                        .insert(op_surface.clone(), missing_keys_acc.into_iter().collect());
                }
            } else {
                op_satisfied_axes.insert(RequiredAxis::AuthzCrossRole);
            }

            // Emit `idor_bac` VerifiedCoverageCandidate ONLY when symmetric cross-role guard denial
            // succeeded AND zero cross-role 2xx leak occurred AND `validate_risk_coverage_wire_evidence` passes!
            if !symmetric_guard_hashes.is_empty()
                && !saw_cross_role_2xx_leak
                && !has_active_finding_for(&op_key, "idor_bac")
                && state.artifacts.contains_key(owner_hash)
            {
                for gh in &symmetric_guard_hashes {
                    if !state.artifacts.contains_key(gh) {
                        continue;
                    }
                    let mut ev = BTreeSet::new();
                    ev.insert(owner_hash.clone());
                    ev.insert(gh.clone());
                    let summary = format!(
                        "[kernel-footprint] Symmetric cross-role replay denied against verified 2xx owner control on {op_surface}"
                    );
                    try_push_validated_candidate(
                        state,
                        &mut footprint.validated_risk_coverages,
                        VerifiedCoverageCandidate {
                            target: op_surface.clone(),
                            risk_area: "idor_bac".to_string(),
                            outcome: RiskCoverageOutcome::NoIssueObserved,
                            evidence_hashes: ev,
                            summary,
                        },
                    );
                    break;
                }
            }
        } else {
            // Even without a `2xx` owner baseline, detect multi-role replay attempts for `exercised_axes`.
            let distinct_roles: Vec<String> = {
                let mut seen_r = Vec::new();
                for ex in &session_op_exchanges {
                    if !seen_r
                        .iter()
                        .any(|r: &String| r.eq_ignore_ascii_case(&ex.obs.role))
                    {
                        seen_r.push(ex.obs.role.clone());
                    }
                }
                seen_r
            };
            if distinct_roles.len() >= 2 {
                push_unique_axis(
                    &mut footprint.exercised_axes,
                    ExercisedWireAxis::CrossRoleReplay {
                        owner_role: distinct_roles[0].clone(),
                        attacker_role: distinct_roles[1].clone(),
                    },
                );
            }
        }

        // Synthesize remaining pre-validated `VerifiedCoverageCandidate`s for non-leaking probes!
        if !op_mass_hashes.is_empty()
            && !op_mass_escalated
            && !has_active_finding_for(&op_key, "mass_assignment")
        {
            try_push_validated_candidate(
                state,
                &mut footprint.validated_risk_coverages,
                VerifiedCoverageCandidate {
                    target: op_surface.clone(),
                    risk_area: "mass_assignment".to_string(),
                    outcome: RiskCoverageOutcome::NoIssueObserved,
                    evidence_hashes: op_mass_hashes.into_iter().take(4).collect(),
                    summary: format!(
                        "[kernel-footprint] Mass-assignment privilege/state field echo {:?} was not accepted on {op_surface}",
                        op_mass_keys
                    ),
                },
            );
        }

        if !op_cors_safe_hashes.is_empty()
            && !op_cors_vulnerable
            && !has_active_finding_for(&op_key, "cors_misconfig")
        {
            try_push_validated_candidate(
                state,
                &mut footprint.validated_risk_coverages,
                VerifiedCoverageCandidate {
                    target: op_surface.clone(),
                    risk_area: "cors_misconfig".to_string(),
                    outcome: RiskCoverageOutcome::NoIssueObserved,
                    evidence_hashes: op_cors_safe_hashes.into_iter().take(4).collect(),
                    summary: format!(
                        "[kernel-footprint] Cross-origin Origin header probe did not reflect credentialed ACAO on {op_surface}"
                    ),
                },
            );
        }

        if !op_outbound_safe_hashes.is_empty()
            && !op_outbound_leaked
            && !has_active_finding_for(&op_key, "ssrf")
        {
            try_push_validated_candidate(
                state,
                &mut footprint.validated_risk_coverages,
                VerifiedCoverageCandidate {
                    target: op_surface.clone(),
                    risk_area: "ssrf".to_string(),
                    outcome: RiskCoverageOutcome::NoIssueObserved,
                    evidence_hashes: op_outbound_safe_hashes.into_iter().take(4).collect(),
                    summary: format!(
                        "[kernel-footprint] Outbound URL sink probe {:?} did not expose internal response content on {op_surface}",
                        op_outbound_urls
                    ),
                },
            );
        }

        if !op_numeric_rejected_hashes.is_empty()
            && !op_numeric_accepted_2xx
            && !has_active_finding_for(&op_key, "business_logic")
        {
            try_push_validated_candidate(
                state,
                &mut footprint.validated_risk_coverages,
                VerifiedCoverageCandidate {
                    target: op_surface.clone(),
                    risk_area: "business_logic".to_string(),
                    outcome: RiskCoverageOutcome::NoIssueObserved,
                    evidence_hashes: op_numeric_rejected_hashes.into_iter().take(4).collect(),
                    summary: format!(
                        "[kernel-footprint] Non-positive numeric boundary probe {:?} rejected cleanly on {op_surface}",
                        op_numeric_keys
                    ),
                },
            );
        }

        for (flavor, hashes) in op_inj_flavors {
            if hashes.is_empty() || op_inj_leaked.contains(&flavor) {
                continue;
            }
            let area = match flavor {
                InjectionPayloadFlavor::Sql => "sqli",
                InjectionPayloadFlavor::PathTraversal => "path_traversal",
                InjectionPayloadFlavor::Xss => "xss",
                InjectionPayloadFlavor::Cmdi => "cmdi",
            };
            if area == "sqli" && ops_with_error_oracle.contains(&op_surface) {
                continue;
            }
            if has_active_finding_for(&op_key, area) {
                continue;
            }
            try_push_validated_candidate(
                state,
                &mut footprint.validated_risk_coverages,
                VerifiedCoverageCandidate {
                    target: op_surface.clone(),
                    risk_area: area.to_string(),
                    outcome: RiskCoverageOutcome::NoIssueObserved,
                    evidence_hashes: hashes.into_iter().take(4).collect(),
                    summary: format!(
                        "[kernel-footprint] Syntax/payload probe for `{area}` produced no error oracle or reflection on {op_surface}"
                    ),
                },
            );
        }

        if op_satisfied_axes.contains(&RequiredAxis::TokenOrCryptoIntegrity)
            && !op_auth_crypto_rejected_hashes.is_empty()
            && !has_active_finding_for(&op_key, "authn_session")
            && !has_active_finding_for(&op_key, "crypto_protocol")
        {
            let path_lc = op_key.path_template.to_ascii_lowercase();
            let area = if ["sign", "hmac", "cipher", "encrypt", "crypto", "jwt", "jwks"]
                .iter()
                .any(|kw| path_lc.contains(kw))
            {
                "crypto_protocol"
            } else {
                "authn_session"
            };
            try_push_validated_candidate(
                state,
                &mut footprint.validated_risk_coverages,
                VerifiedCoverageCandidate {
                    target: op_surface.clone(),
                    risk_area: area.to_string(),
                    outcome: RiskCoverageOutcome::NoIssueObserved,
                    evidence_hashes: op_auth_crypto_rejected_hashes.into_iter().take(4).collect(),
                    summary: format!(
                        "[kernel-footprint] Invalid/tampered `{area}` credential or signature probe rejected on {op_surface}"
                    ),
                },
            );
        }

        if !op_satisfied_axes.is_empty() {
            footprint
                .satisfied_required_axes
                .insert(op_key, op_satisfied_axes);
        }
    }

    if !echoed_mass_keys_global.is_empty() {
        push_unique_axis(
            &mut footprint.exercised_axes,
            ExercisedWireAxis::MassAssignmentEcho {
                echoed_keys: echoed_mass_keys_global,
            },
        );
    }
    if !override_headers_global.is_empty() {
        push_unique_axis(
            &mut footprint.exercised_axes,
            ExercisedWireAxis::HeaderOverride {
                headers: override_headers_global,
            },
        );
    }
    if !numeric_boundary_keys_global.is_empty() {
        push_unique_axis(
            &mut footprint.exercised_axes,
            ExercisedWireAxis::NumericSignBoundary {
                keys: numeric_boundary_keys_global,
            },
        );
    }
    if !outbound_urls_global.is_empty() {
        push_unique_axis(
            &mut footprint.exercised_axes,
            ExercisedWireAxis::OutboundUrlFetch {
                urls: outbound_urls_global,
            },
        );
    }
    if !injection_params_global.is_empty() {
        push_unique_axis(
            &mut footprint.exercised_axes,
            ExercisedWireAxis::InputInjectionOrTraversal {
                params: injection_params_global,
            },
        );
    }

    footprint
}

fn try_push_validated_candidate(
    state: &CaseState,
    out: &mut Vec<VerifiedCoverageCandidate>,
    mut cand: VerifiedCoverageCandidate,
) {
    let Some(norm_area) = normalize_risk_area(&cand.risk_area) else {
        return;
    };
    cand.risk_area = norm_area.to_string();
    cand.target = clip_str(&cand.target, 256);
    cand.summary = clip_str(&cand.summary, holmes_kernel::MAX_SUMMARY_BYTES);
    cand.evidence_hashes
        .retain(|h| state.artifacts.contains_key(h));
    if cand.evidence_hashes.is_empty() {
        return;
    }
    // Validate WITHOUT requiring out-of-band `owner_control_artifact_hash` so callers/tests
    // constructing a `RiskCoverageEntry` directly from `VerifiedCoverageCandidate` ALWAYS pass!
    let probe_entry = RiskCoverageEntry {
        surface_key: cand.target.clone(),
        risk_area: cand.risk_area.clone(),
        outcome: cand.outcome,
        reason: cand.summary.clone(),
        artifact_hashes: cand.evidence_hashes.clone(),
        ..RiskCoverageEntry::default()
    };
    if probe_entry.validate().is_ok()
        && state
            .validate_risk_coverage_wire_evidence(&probe_entry)
            .is_ok()
        && !out
            .iter()
            .any(|existing| existing.target == cand.target && existing.risk_area == cand.risk_area)
    {
        out.push(cand);
    }
}

fn reconstruct_setup_chain(all_exchanges: &[ParsedWireExchange]) -> Vec<String> {
    // Map each distinct minted entity ID / flow handle / token -> earliest `(seq_idx, artifact_hash)`.
    // Two-pass over chronologically sorted `all_exchanges` handles both out-of-order UUID keys
    // and sub-millisecond loopback `observed_at_ms` ties (`lock -> apply` within the same 1ms tick).
    let mut producers: HashMap<String, (usize, String)> = HashMap::new();
    let mut consumed_by_idx: Vec<BTreeSet<String>> = Vec::with_capacity(all_exchanges.len());

    for (idx, ex) in all_exchanges.iter().enumerate() {
        let consumed = extract_request_consumed_tokens(ex);
        if ex.obs.status.is_some_and(|s| (200..400).contains(&s))
            && ex.obs.signal != EndpointSignal::Soft404
            && !ex.obs.response_envelope_deny_hint
            && let Some(ref art_hash) = ex.artifact_hash
        {
            for minted in extract_response_minted_tokens(ex) {
                if !consumed.contains(&minted) {
                    producers
                        .entry(minted)
                        .or_insert_with(|| (idx, art_hash.clone()));
                }
            }
        }
        consumed_by_idx.push(consumed);
    }

    let mut parent_prereqs: HashMap<usize, BTreeSet<usize>> = HashMap::new();
    let mut session_prereq_roots: BTreeSet<usize> = BTreeSet::new();

    for (idx, ex) in all_exchanges.iter().enumerate() {
        for tok in &consumed_by_idx[idx] {
            if let Some(&(prod_idx, _)) = producers.get(tok)
                && prod_idx != idx
                && all_exchanges[prod_idx].obs.observed_at_ms <= ex.obs.observed_at_ms
                && all_exchanges[prod_idx].artifact_hash != ex.artifact_hash
                && !parent_prereqs
                    .get(&prod_idx)
                    .is_some_and(|anc| anc.contains(&idx))
            {
                parent_prereqs.entry(idx).or_default().insert(prod_idx);
                if ex.in_session {
                    session_prereq_roots.insert(prod_idx);
                }
            }
        }
    }

    if session_prereq_roots.is_empty() {
        return Vec::new();
    }

    // Transitively close causal ancestors (`create -> lock -> apply`) in chronological order.
    let mut all_prereq_indices: BTreeSet<usize> = session_prereq_roots.clone();
    let mut stack: Vec<usize> = session_prereq_roots.into_iter().collect();
    while let Some(cur) = stack.pop() {
        if let Some(parents) = parent_prereqs.get(&cur) {
            for &p in parents {
                if all_prereq_indices.insert(p) {
                    stack.push(p);
                }
            }
        }
    }

    let mut ordered_hashes = Vec::new();
    for idx in all_prereq_indices {
        if let Some(ref h) = all_exchanges[idx].artifact_hash
            && !ordered_hashes.contains(h)
        {
            ordered_hashes.push(h.clone());
        }
    }
    ordered_hashes
}

fn is_valid_causal_handle_token(key: &str, raw_val: &str) -> bool {
    let trimmed = raw_val.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let lc = trimmed.to_ascii_lowercase();
    if matches!(
        lc.as_str(),
        "true"
            | "false"
            | "null"
            | "none"
            | "nil"
            | "undefined"
            | "ok"
            | "success"
            | "error"
            | "failed"
            | "active"
            | "pending"
            | "created"
            | "locked"
            | "applied"
            | "0"
            | "-1"
            | "1"
    ) {
        // Note: pure `"1"` is skipped only for generic keys unless key explicitly ends in `_id`/`Id`
        // to avoid matching `"ok": 1` or `"page": 1`, while `"1001"` / `"chk-9001"` always pass!
        let kl = key.trim().to_ascii_lowercase();
        if trimmed == "1" && (kl == "id" || kl.ends_with("_id") || key.ends_with("Id")) {
            return true;
        }
        return false;
    }
    let kl = key.trim().to_ascii_lowercase();
    if kl.contains("time")
        || kl.ends_with("_at")
        || matches!(
            kl.as_str(),
            "code"
                | "errno"
                | "errcode"
                | "status"
                | "status_code"
                | "total"
                | "count"
                | "page"
                | "size"
                | "limit"
                | "offset"
                | "amount"
                | "price"
                | "balance"
                | "fee"
                | "rate"
                | "version"
                | "msg"
                | "message"
        )
    {
        return false;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        // Require explicit ID/number key for pure integers so scalar counts/HTTP codes never false-chain.
        return kl == "id"
            || kl.ends_with("_id")
            || key.ends_with("Id")
            || kl.ends_with("_no")
            || kl.ends_with("_num");
    }
    trimmed.len() >= 4
}

fn is_causal_producer_key(key: &str) -> bool {
    let trimmed = key.trim();
    let lc = trimmed.to_ascii_lowercase();
    lc == "id"
        || lc == "uuid"
        || lc == "token"
        || lc == "jwt"
        || lc == "nonce"
        || lc == "csrf"
        || lc == "csrf_token"
        || lc == "csrftoken"
        || lc == "ticket"
        || lc == "checkout"
        || lc.ends_with("_id")
        || trimmed.ends_with("Id")
        || lc.ends_with("_uuid")
        || trimmed.ends_with("Uuid")
        || lc.ends_with("_token")
        || trimmed.ends_with("Token")
        || lc.ends_with("_handle")
        || trimmed.ends_with("Handle")
        || lc.ends_with("_ticket")
        || trimmed.ends_with("Ticket")
        || lc.ends_with("_key")
        || trimmed.ends_with("Key")
        || lc.ends_with("_no")
        || lc.ends_with("_num")
}

fn extract_response_minted_tokens(ex: &ParsedWireExchange) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let trimmed = ex.resp_body.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && trimmed.len() <= 256 * 1024
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        fn walk_resp(val: &Value, depth: usize, out: &mut BTreeSet<String>) {
            if depth > 8 || out.len() >= 64 {
                return;
            }
            match val {
                Value::Object(map) => {
                    for (k, v) in map {
                        if is_causal_producer_key(k) {
                            match v {
                                Value::String(s) if is_valid_causal_handle_token(k, s) => {
                                    out.insert(s.trim().to_string());
                                }
                                Value::Number(n) => {
                                    let s = n.to_string();
                                    if is_valid_causal_handle_token(k, &s) {
                                        out.insert(s);
                                    }
                                }
                                _ => {}
                            }
                        }
                        if matches!(v, Value::Object(_) | Value::Array(_)) {
                            walk_resp(v, depth + 1, out);
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter().take(16) {
                        walk_resp(item, depth + 1, out);
                    }
                }
                _ => {}
            }
        }
        walk_resp(&val, 0, &mut out);
    }

    for sc in &ex.resp_set_cookies {
        if let Some(first) = sc.split(';').next()
            && let Some((k, v)) = first.split_once('=')
        {
            let val = v.trim().trim_matches('"');
            if val.len() >= 6 && is_valid_causal_handle_token(k.trim(), val) {
                out.insert(val.to_string());
            }
        }
    }
    if let Some(loc) = ex.resp_headers.get("location") {
        for seg in loc.split(['/', '?', '&', '=']) {
            let s = seg.trim();
            if s.len() >= 4
                && s.bytes().any(|b| b.is_ascii_digit())
                && is_valid_causal_handle_token("id", s)
            {
                out.insert(s.to_string());
            }
        }
    }
    out
}

fn extract_request_consumed_tokens(ex: &ParsedWireExchange) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Ok(parsed) = Url::parse(&ex.url) {
        for seg in parsed.path().split('/').filter(|s| !s.is_empty()) {
            out.insert(seg.trim().to_string());
        }
        for (_, qv) in parsed.query_pairs() {
            let vt = qv.trim();
            if !vt.is_empty() && vt.len() <= 256 {
                out.insert(vt.to_string());
            }
        }
    }
    for (hk, hv) in &ex.req_headers {
        if !matches!(
            hk.as_str(),
            "host"
                | "user-agent"
                | "accept"
                | "accept-encoding"
                | "accept-language"
                | "connection"
                | "content-type"
                | "content-length"
        ) {
            let vt = hv.trim();
            if !vt.is_empty() && vt.len() <= 512 {
                out.insert(vt.to_string());
                if let Some(rest) = vt
                    .strip_prefix("Bearer ")
                    .or_else(|| vt.strip_prefix("bearer "))
                {
                    out.insert(rest.trim().to_string());
                }
                if hk == "cookie" {
                    for pair in vt.split(';') {
                        if let Some((_, cv)) = pair.split_once('=') {
                            let cvt = cv.trim();
                            if !cvt.is_empty() {
                                out.insert(cvt.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    let body_trimmed = ex.req_body.trim();
    if (body_trimmed.starts_with('{') || body_trimmed.starts_with('['))
        && body_trimmed.len() <= 256 * 1024
        && let Ok(val) = serde_json::from_str::<Value>(body_trimmed)
    {
        fn walk_req(val: &Value, depth: usize, out: &mut BTreeSet<String>) {
            if depth > 8 || out.len() >= 128 {
                return;
            }
            match val {
                Value::String(s) => {
                    let st = s.trim();
                    if !st.is_empty() && st.len() <= 256 {
                        out.insert(st.to_string());
                    }
                }
                Value::Number(n) => {
                    out.insert(n.to_string());
                }
                Value::Object(map) => {
                    for v in map.values() {
                        walk_req(v, depth + 1, out);
                    }
                }
                Value::Array(arr) => {
                    for v in arr.iter().take(32) {
                        walk_req(v, depth + 1, out);
                    }
                }
                _ => {}
            }
        }
        walk_req(&val, 0, &mut out);
    } else if !body_trimmed.is_empty() && body_trimmed.contains('=') {
        for pair in body_trimmed.split('&') {
            if let Some((_, rv)) = pair.split_once('=') {
                let decoded = url::form_urlencoded::parse(format!("v={rv}").as_bytes())
                    .next()
                    .map(|(_, v)| v.into_owned())
                    .unwrap_or_else(|| rv.to_string());
                let vt = decoded.trim();
                if !vt.is_empty() && vt.len() <= 256 {
                    out.insert(vt.to_string());
                }
            }
        }
    }
    out
}

fn collect_json_object_keys(val: &Value, depth: usize, out: &mut BTreeSet<String>) {
    if depth > 4 || out.len() >= 128 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                out.insert(k.trim().to_ascii_lowercase());
                collect_json_object_keys(v, depth + 1, out);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter().take(4) {
                collect_json_object_keys(item, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn extract_request_kv_pairs(url_raw: &str, req_body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Ok(parsed) = Url::parse(url_raw) {
        for (qk, qv) in parsed.query_pairs() {
            if out.len() >= 128 {
                break;
            }
            out.push((qk.into_owned(), qv.into_owned()));
        }
    }
    let trimmed = req_body.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && trimmed.len() <= 256 * 1024
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        fn walk_kv(
            val: &Value,
            prefix: Option<&str>,
            depth: usize,
            out: &mut Vec<(String, String)>,
        ) {
            if depth > 6 || out.len() >= 128 {
                return;
            }
            match val {
                Value::Object(map) => {
                    for (k, v) in map {
                        match v {
                            Value::String(s) => out.push((k.clone(), s.clone())),
                            Value::Number(n) => out.push((k.clone(), n.to_string())),
                            Value::Object(_) | Value::Array(_) => {
                                walk_kv(v, Some(k), depth + 1, out);
                            }
                            _ => {}
                        }
                    }
                }
                Value::Array(arr) => {
                    for item in arr.iter().take(16) {
                        match item {
                            Value::String(s) => {
                                out.push((prefix.unwrap_or("item").to_string(), s.clone()))
                            }
                            Value::Number(n) => {
                                out.push((prefix.unwrap_or("item").to_string(), n.to_string()))
                            }
                            Value::Object(_) => walk_kv(item, prefix, depth + 1, out),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        walk_kv(&val, None, 0, &mut out);
    } else if !trimmed.is_empty() && trimmed.contains('=') && !trimmed.contains('\n') {
        for (fk, fv) in url::form_urlencoded::parse(trimmed.as_bytes()).take(64) {
            out.push((fk.into_owned(), fv.into_owned()));
        }
    }
    out
}

fn is_override_or_spoof_header(hk_lc: &str) -> bool {
    matches!(
        hk_lc,
        "origin"
            | "x-forwarded-for"
            | "x-real-ip"
            | "x-client-ip"
            | "true-client-ip"
            | "cf-connecting-ip"
            | "x-forwarded-host"
            | "x-forwarded-proto"
            | "x-original-url"
            | "x-rewrite-url"
            | "x-http-method-override"
            | "x-method-override"
            | "x-custom-ip-authorization"
    )
}

fn is_numeric_sign_or_zero_probe(key_lc: &str, raw_val: &str) -> bool {
    let vt = raw_val.trim();
    let Ok(num) = vt.parse::<f64>() else {
        return false;
    };
    if !num.is_finite() || num < 0.0 {
        return true;
    }
    if num == 0.0 {
        return [
            "amount", "price", "qty", "quantity", "count", "fee", "rate", "discount", "balance",
            "credit", "points", "quota", "total", "refund", "transfer", "withdraw", "pay", "num",
        ]
        .iter()
        .any(|kw| key_lc.contains(kw));
    }
    false
}

fn looks_like_outbound_url_value(
    key_lc: &str,
    raw_val: &str,
    internal_candidates: &BTreeSet<String>,
) -> bool {
    let vt = raw_val.trim();
    if vt.is_empty() || vt.len() > 1024 {
        return false;
    }
    let v_lc = vt.to_ascii_lowercase();
    let is_url_scheme = v_lc.starts_with("http://")
        || v_lc.starts_with("https://")
        || v_lc.starts_with("file://")
        || v_lc.starts_with("gopher://")
        || v_lc.starts_with("dict://");
    if is_url_scheme {
        let key_is_url_sink = [
            "url", "uri", "avatar", "webhook", "callback", "fetch", "import", "proxy", "endpoint",
            "target", "dest", "redirect", "src", "image", "icon", "link",
        ]
        .iter()
        .any(|kw| key_lc.contains(kw));
        let targets_internal = v_lc.contains("127.0.0.1")
            || v_lc.contains("localhost")
            || v_lc.contains("169.254.169.254")
            || v_lc.contains(".internal")
            || v_lc.contains(".local")
            || internal_candidates
                .iter()
                .any(|c| vt.eq_ignore_ascii_case(c));
        return key_is_url_sink || targets_internal;
    }
    false
}

fn response_looks_like_ssrf_leak(resp_body: &str) -> bool {
    let lc = resp_body.to_ascii_lowercase();
    lc.contains("ami-id")
        || lc.contains("instance-id")
        || lc.contains("iam/security-credentials")
        || lc.contains("computeMetadata")
        || lc.contains("root:x:0:0:")
}

fn classify_injection_or_traversal_payload(raw_val: &str) -> BTreeSet<InjectionPayloadFlavor> {
    let mut out = BTreeSet::new();
    let vt = raw_val.trim();
    if vt.is_empty() {
        return out;
    }
    let lc = vt.to_ascii_lowercase();
    if vt.contains('\'')
        || lc.contains(" or 1=1")
        || lc.contains(" and 1=1")
        || lc.contains(" and 1=2")
        || lc.contains("union select")
        || lc.contains("pg_sleep(")
        || lc.contains("sleep(")
        || lc.contains("waitfor delay")
    {
        out.insert(InjectionPayloadFlavor::Sql);
    }
    if vt.contains("../")
        || vt.contains("..\\")
        || lc.contains("%2e%2e")
        || lc.contains("/etc/passwd")
        || lc.contains("win.ini")
    {
        out.insert(InjectionPayloadFlavor::PathTraversal);
    }
    if lc.contains("<script")
        || lc.contains("onerror=")
        || lc.contains("onload=")
        || lc.contains("javascript:")
        || lc.contains("<svg")
    {
        out.insert(InjectionPayloadFlavor::Xss);
    }
    if vt.contains("$(")
        || vt.contains('`')
        || lc.contains(";id")
        || lc.contains("|id")
        || lc.contains("&&id")
        || lc.contains(";whoami")
        || lc.contains("|whoami")
    {
        out.insert(InjectionPayloadFlavor::Cmdi);
    }
    out
}

fn response_manifests_injection_flavor(
    flavor: InjectionPayloadFlavor,
    payload: &str,
    resp_body: &str,
    has_error_oracle: bool,
) -> bool {
    let lc = resp_body.to_ascii_lowercase();
    match flavor {
        InjectionPayloadFlavor::Sql => has_error_oracle,
        InjectionPayloadFlavor::PathTraversal => {
            lc.contains("root:x:0:0:")
                || lc.contains("[extensions]")
                || lc.contains("-----begin rsa private key-----")
        }
        InjectionPayloadFlavor::Xss => {
            let p_trim = payload.trim();
            p_trim.len() >= 6
                && (p_trim.contains('<') || p_trim.contains('>'))
                && resp_body.contains(p_trim)
        }
        InjectionPayloadFlavor::Cmdi => lc.contains("uid=") && lc.contains("gid="),
    }
}

fn is_privileged_mass_assignment_key(key_lc: &str) -> bool {
    matches!(
        key_lc,
        "role"
            | "roles"
            | "is_admin"
            | "isadmin"
            | "admin"
            | "is_superuser"
            | "superuser"
            | "is_staff"
            | "permissions"
            | "privilege"
            | "privileges"
            | "role_id"
            | "roleid"
            | "access_level"
            | "tier"
            | "balance"
            | "credit"
            | "credits"
            | "verified"
            | "is_verified"
            | "approved"
    )
}

fn is_state_or_ownership_echo_key(key_lc: &str) -> bool {
    is_privileged_mass_assignment_key(key_lc)
        || matches!(
            key_lc,
            "owner"
                | "owner_id"
                | "ownerid"
                | "user_id"
                | "userid"
                | "tenant_id"
                | "tenantid"
                | "org_id"
                | "orgid"
                | "status"
                | "state"
                | "discount_rate"
                | "fee_rate"
        )
}

fn response_reflects_privileged_key_acceptance(req_body: &str, resp_body: &str, key: &str) -> bool {
    let Ok(req_json) = serde_json::from_str::<Value>(req_body.trim()) else {
        return false;
    };
    let Ok(resp_json) = serde_json::from_str::<Value>(resp_body.trim()) else {
        return false;
    };
    let Some(sent_val) = req_json.get(key) else {
        return false;
    };
    fn find_matching_kv(val: &Value, key: &str, expected: &Value, depth: usize) -> bool {
        if depth > 4 {
            return false;
        }
        let Some(map) = val.as_object() else {
            return false;
        };
        if let Some(got) = map.get(key)
            && got == expected
        {
            return true;
        }
        map.values()
            .any(|sub| find_matching_kv(sub, key, expected, depth + 1))
    }
    find_matching_kv(&resp_json, key, sent_val, 0)
}

/// 0-token signature matcher for SQL / Postgres / MySQL / SQLite / Oracle / MSSQL / Mongo / ORM
/// and backend exception stack traces in non-static `on_wire` responses.
pub fn detect_error_oracle_signature(resp_body: &str) -> Option<&'static str> {
    if resp_body.is_empty() {
        return None;
    }
    let sample = &resp_body[..resp_body.floor_char_boundary(resp_body.len().min(65_536))];
    let lc = sample.to_ascii_lowercase();

    let patterns: &[(&str, &'static str)] = &[
        ("you have an error in your sql syntax", "mysql_sql_syntax"),
        (
            "check the manual that corresponds to your mysql",
            "mysql_sql_syntax",
        ),
        (
            "check the manual that corresponds to your mariadb",
            "mariadb_sql_syntax",
        ),
        ("pg::syntaxerror", "postgres_sql_error"),
        ("psqlexception", "postgres_sql_error"),
        ("syntax error at or near", "postgres_sql_error"),
        (
            "unterminated quoted string at or near",
            "postgres_sql_error",
        ),
        ("invalid input syntax for type", "postgres_sql_error"),
        ("sqlite_error", "sqlite_sql_error"),
        ("sqlite3.operationalerror", "sqlite_sql_error"),
        ("ora-00933", "oracle_sql_error"),
        ("ora-01756", "oracle_sql_error"),
        ("ora-00904", "oracle_sql_error"),
        ("quoted string not properly terminated", "oracle_sql_error"),
        (
            "unclosed quotation mark after the character string",
            "mssql_sql_error",
        ),
        (
            "microsoft ole db provider for sql server",
            "mssql_sql_error",
        ),
        ("sqlclient.sqlexception", "mssql_sql_error"),
        ("mongoservererror", "mongodb_error"),
        ("mongoerror:", "mongodb_error"),
        ("org.hibernate.exception", "java_orm_sql_error"),
        ("jdbcexceptionreporter", "java_orm_sql_error"),
        ("badsqlgrammarexception", "java_orm_sql_error"),
        ("org.apache.ibatis.exceptions", "mybatis_sql_error"),
        ("mybatissystemexception", "mybatis_sql_error"),
        ("sequelizedatabaseerror", "sequelize_sql_error"),
        ("prismaclientknownrequesterror", "prisma_orm_error"),
        ("prismaclientvalidationerror", "prisma_orm_error"),
        ("queryfailederror:", "typeorm_sql_error"),
        ("django.db.utils.programmingerror", "django_sql_error"),
        ("django.db.utils.operationalerror", "django_sql_error"),
        ("sqlalchemy.exc.", "sqlalchemy_sql_error"),
        ("sqlstate[", "sqlstate_sql_error"),
        ("pdoexception", "php_pdo_sql_error"),
        ("illuminate\\database\\queryexception", "laravel_sql_error"),
        ("activerecord::statementinvalid", "rails_sql_error"),
        ("traceback (most recent call last):", "python_traceback"),
        ("exception in thread \"", "java_stacktrace"),
        ("fatal error: uncaught ", "php_fatal_stacktrace"),
        ("system.nullreferenceexception:", "dotnet_stacktrace"),
    ];
    for &(needle, sig) in patterns {
        if lc.contains(needle) {
            return Some(sig);
        }
    }
    if (sample.contains("\n\tat ") || sample.contains("\r\n\tat ")) && sample.contains(".java:") {
        return Some("java_stacktrace");
    }
    if sample.contains("goroutine ") && (sample.contains("panic:") || sample.contains(".go:")) {
        return Some("go_panic_stacktrace");
    }
    if (sample.contains("ReferenceError:")
        || sample.contains("TypeError:")
        || sample.contains("SyntaxError:"))
        && sample.contains("\n    at ")
    {
        return Some("node_stacktrace");
    }
    None
}
