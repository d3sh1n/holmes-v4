//! Pure-physical 0-Token `WireTelemetryExtractor` (`Holmes v4.2` Stage 1).
//!
//! Deterministically scans `on_wire` HTTP artifacts for a worker/intent session to:
//! 1. Identify touched 5-D operations (`FiveDimOperationKey`) and purely physical HTTP wire
//!    differential axes (`ExercisedWireAxis`);
//! 2. Pair authenticated `2xx` owner positive controls with cross-role guard denials while
//!    flagging asymmetric missing anti-CSRF/custom headers or top-level JSON body keys (`FN1`);
//! 3. Reconstruct causal prerequisite `setup_chain` (`Vec<ArtifactHash>`) where earlier responses
//!    minted entity IDs / flow handles / tokens consumed by later requests (`G9` `lock -> apply`);
//! 4. Detect concrete SQL / ORM / backend stack-trace `DetectedErrorOracle`s for 1-step fast
//!    verification instead of multi-turn `DeepStrike`;
//! 5. Persist pure physical `ParamErrorOracle` axis evaluations via
//!    `CaseStore::record_operation_axes_evaluated` without ever auto-synthesizing or stamping
//!    `NoIssueObserved` `RiskCoverageEntry` items.

mod helpers;
mod setup_chain;

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    ActorRole, CaseState, CaseStore, EndpointObservation, EndpointSignal, FiveDimOperationKey,
    RequiredAxis, RiskCoverageOutcome, is_static_asset_path, is_synthetic_role,
    normalize_web_origin_url,
};
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::broker::RuntimeBroker;

pub use helpers::detect_error_oracle_signature;
use helpers::{
    extract_request_kv_pairs, is_override_or_spoof_header, load_wire_exchange, push_unique_axis,
};
use setup_chain::reconstruct_setup_chain;

/// Pure physical HTTP wire-level mutation or differential axis exercised across `on_wire` exchanges.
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
    HeaderOverride {
        headers: BTreeSet<String>,
    },
    ContentTypeSwitch {
        media_types: BTreeSet<String>,
    },
    CorsOriginProbe {
        origins: BTreeSet<String>,
        credentialed_reflection: bool,
    },
}

/// Legacy risk coverage candidate carrier retained for downstream type compatibility;
/// Layer-0 `WireTelemetryExtractor` in v4.2 never synthesizes automatic `RiskCoverageEntry` items.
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

/// Complete 0-token physical wire telemetry footprint extracted for an `intent_id` session.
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

    /// Extract the session wire footprint for `intent_id` and record physically satisfied
    /// `RequiredAxis` evaluations into `CaseStore` without stamping any `RiskCoverageEntry`.
    pub fn apply_session_wire_footprint(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: &str,
    ) -> Result<SessionWireFootprint> {
        let footprint = self.extract_session_wire_footprint(intent_id)?;
        let state = self.store().read_arc()?;

        for (op_key, axes) in &footprint.satisfied_required_axes {
            if axes.is_empty() || !state.is_business_operation_eligible_for_axes(op_key) {
                continue;
            }
            let already_evaluated = state
                .penetration_ledger
                .get(op_key)
                .is_some_and(|rec| axes.is_subset(&rec.evaluated_axes));
            if already_evaluated {
                continue;
            }
            let op_hashes: BTreeSet<String> = footprint
                .wire_artifact_hashes
                .iter()
                .filter(|h| {
                    state.artifacts.contains_key(*h)
                        && state.resolve_observation_by_artifact(h).is_some_and(|obs| {
                            obs.on_wire
                                && !state.is_obs_default_outer_gate_block(&obs)
                                && FiveDimOperationKey::from_observation(
                                    &obs,
                                    state.credential_epoch,
                                ) == *op_key
                        })
                })
                .take(8)
                .cloned()
                .collect();
            if !op_hashes.is_empty() {
                let _ = self.store().record_operation_axes_evaluated(
                    actor,
                    actor_id,
                    op_key.clone(),
                    axes.clone(),
                    op_hashes,
                );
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

    // 1. Causal `setup_chain` reconstruction (`earlier response produced ID/token -> later request consumed`).
    footprint.setup_chain = reconstruct_setup_chain(&all_exchanges);

    // 2. Concrete error oracle detection (`SQL / Postgres / MySQL / Mongo / ORM / stack traces`) on session traffic.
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

    // 3. Per-operation physical wire differential analysis:
    //    CrossRoleReplay, FN1 symmetry check, ObjectIdSubstitution, HeaderOverride,
    //    ContentTypeSwitch, CorsOriginProbe, and physical ParamErrorOracle axis evaluation.
    let mut override_headers_global: BTreeSet<String> = BTreeSet::new();
    let mut cors_origins_global: BTreeSet<String> = BTreeSet::new();
    let mut cors_credentialed_reflection_global = false;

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

            // Header overrides & RFC 6454 CORS origin probes.
            for (hk, hv) in &ex.req_headers {
                if is_override_or_spoof_header(hk) {
                    override_headers_global.insert(hk.clone());
                }
                if hk == "origin" && !hv.trim().is_empty() {
                    let req_origin = hv.trim();
                    let same_orig = normalize_web_origin_url(req_origin)
                        .is_some_and(|no| no.eq_ignore_ascii_case(&op_key.origin));
                    if !same_orig {
                        cors_origins_global.insert(req_origin.to_string());
                        let acao = ex
                            .resp_headers
                            .get("access-control-allow-origin")
                            .map(String::as_str)
                            .unwrap_or("")
                            .trim();
                        let acac = ex
                            .resp_headers
                            .get("access-control-allow-credentials")
                            .map(String::as_str)
                            .unwrap_or("")
                            .trim();
                        if !is_outer_gate
                            && req_origin != "*"
                            && acao.eq_ignore_ascii_case(req_origin)
                            && acac.eq_ignore_ascii_case("true")
                        {
                            cors_credentialed_reflection_global = true;
                        }
                    }
                }
            }

            // Extract query + JSON/form parameters strictly for ObjectIdSubstitution differentials.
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

        if !op_non_outer_gate_hashes.is_empty() && !ops_with_error_oracle.contains(&op_surface) {
            op_satisfied_axes.insert(RequiredAxis::ParamErrorOracle);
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

            let mut all_guard_hashes: BTreeSet<String> = BTreeSet::new();
            let mut saw_symmetric_cross_role_attempt = false;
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

        if !op_satisfied_axes.is_empty() && state.is_business_operation_eligible_for_axes(&op_key) {
            footprint
                .satisfied_required_axes
                .insert(op_key, op_satisfied_axes);
        }
    }

    if !override_headers_global.is_empty() {
        push_unique_axis(
            &mut footprint.exercised_axes,
            ExercisedWireAxis::HeaderOverride {
                headers: override_headers_global,
            },
        );
    }
    if !cors_origins_global.is_empty() {
        push_unique_axis(
            &mut footprint.exercised_axes,
            ExercisedWireAxis::CorsOriginProbe {
                origins: cors_origins_global,
                credentialed_reflection: cors_credentialed_reflection_global,
            },
        );
    }

    footprint
}
