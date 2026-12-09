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

mod helpers;
mod setup_chain;

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    ActorRole, CaseState, CaseStore, EndpointObservation, EndpointSignal, FiveDimOperationKey,
    RequiredAxis, RiskCoverageEntry, RiskCoverageOutcome, is_static_asset_path, is_synthetic_role,
    normalize_risk_area, normalize_web_origin_url,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Result;
use crate::broker::RuntimeBroker;

pub use helpers::detect_error_oracle_signature;
use helpers::{
    build_footprint_reason, classify_injection_or_traversal_payload, clip_str,
    collect_json_object_keys, extract_request_kv_pairs, format_axes_bracket_tag,
    is_numeric_sign_or_zero_probe, is_override_or_spoof_header, is_privileged_mass_assignment_key,
    is_state_or_ownership_echo_key, load_wire_exchange, looks_like_outbound_url_value,
    push_unique_axis, response_looks_like_ssrf_leak, response_manifests_injection_flavor,
    response_reflects_privileged_key_acceptance,
};
use setup_chain::reconstruct_setup_chain;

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
pub(super) struct ParsedWireExchange {
    pub(super) in_session: bool,
    pub(super) obs: EndpointObservation,
    pub(super) op_key: FiveDimOperationKey,
    pub(super) op_surface: String,
    pub(super) artifact_hash: Option<String>,
    pub(super) url: String,
    pub(super) req_headers: BTreeMap<String, String>,
    pub(super) req_body: String,
    pub(super) req_content_type: Option<String>,
    pub(super) resp_headers: BTreeMap<String, String>,
    pub(super) resp_set_cookies: Vec<String>,
    pub(super) resp_body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum InjectionPayloadFlavor {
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
