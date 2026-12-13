//! Strictly physical on-wire axis auto-derivation during `complete_intent` (`v4.2.2` `P2.1`).
//!
//! Architectural Red Lines:
//! 1. **Never** auto-generates `RiskCoverageEntry(NoIssueObserved)` for semantic risk areas
//!    (`sqli`, `xss`, `ssrf`, `crypto_protocol`, etc.).
//! 2. Auto-derives **exclusively** pure physical wire facts:
//!    - `RequiredAxis::ParamErrorOracle`: non-outer-gate wire touch with zero unhandled error
//!      oracle signatures (`detect_error_oracle_signature`).
//!    - `RequiredAxis::AuthzCrossRole`: strictly paired `owner_obs` (`2xx` physical `BusinessSuccess`)
//!      and distinct-principal `guard_obs` on the **exact same concrete object path & vector**
//!      (`owner_obs.path == guard_obs.path && owner_obs.vector == guard_obs.vector`) with symmetric
//!      custom headers & body keys and authoritative non-owner denial (`401/403/405/400/409/422`,
//!      same-path `404/410`, or `2xx BusinessDenied`).

use std::collections::BTreeSet;

use holmes_kernel::{CaseState, CaseStore, EndpointObservation, FiveDimOperationKey, RequiredAxis};
use serde_json::Value;

use crate::tools::ToolExecutor;

fn obs_matches_op_key(
    state: &CaseState,
    obs: &EndpointObservation,
    op_key: &FiveDimOperationKey,
) -> bool {
    let obs_key = FiveDimOperationKey::from_observation(obs, state.credential_epoch);
    obs_key.origin.eq_ignore_ascii_case(&op_key.origin)
        && obs_key.path_template == op_key.path_template
        && obs_key.method.eq_ignore_ascii_case(&op_key.method)
        && obs_key.operation == op_key.operation
}

fn artifact_has_error_oracle_signature(store: &CaseStore, hash: &str) -> bool {
    let Ok(bytes) = store.read_artifact(hash) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let Some(rb) = val
        .pointer("/response/body")
        .and_then(Value::as_str)
        .or_else(|| {
            val.pointer("/response/body_preview")
                .and_then(Value::as_str)
        })
    else {
        return false;
    };
    holmes_runtime::detect_error_oracle_signature(rb).is_some()
}

impl ToolExecutor {
    /// Read-only staging collector for pure physical wire facts (`ParamErrorOracle` & exact
    /// same-object `AuthzCrossRole` denial pairs) so `complete_intent` bundles them atomically
    /// inside `AttemptSettlementCommitted` without writing partial mutations prior to lease fencing (`WP4`).
    pub(super) fn collect_auto_derived_physical_axes_for_intent(
        &self,
        store: &CaseStore,
        cur_state: &CaseState,
        intent_id: &str,
        footprint: &holmes_runtime::SessionWireFootprint,
        all_valid_hashes: &BTreeSet<String>,
        effective_touched_ops: &BTreeSet<FiveDimOperationKey>,
    ) -> Vec<(
        FiveDimOperationKey,
        BTreeSet<RequiredAxis>,
        BTreeSet<String>,
    )> {
        let mut out = Vec::new();

        // Gather intent-local artifact hashes (explicitly cited + recorded under `intent_id`).
        let mut intent_hashes: BTreeSet<String> = all_valid_hashes
            .iter()
            .filter(|h| cur_state.artifacts.contains_key(*h))
            .cloned()
            .collect();
        for ex in cur_state.executions.values().rev() {
            if ex.intent_id.as_deref() != Some(intent_id) {
                continue;
            }
            if let Some(ref obs) = ex.endpoint
                && let Some(ref ah) = obs.artifact_hash
                && cur_state.artifacts.contains_key(ah)
            {
                intent_hashes.insert(ah.clone());
            }
            for ah in &ex.artifact_hashes {
                if cur_state.artifacts.contains_key(ah) {
                    intent_hashes.insert(ah.clone());
                }
            }
        }

        for op_key in effective_touched_ops {
            if !cur_state.is_business_operation_eligible_for_axes(op_key) {
                continue;
            }
            let op_surface = op_key.surface_label();

            // 1. Physical `ParamErrorOracle` auto-derivation.
            let needs_param_oracle = cur_state
                .penetration_ledger
                .get(op_key)
                .is_none_or(|rec| !rec.evaluated_axes.contains(&RequiredAxis::ParamErrorOracle));
            if needs_param_oracle
                && !footprint
                    .error_oracles
                    .iter()
                    .any(|eo| eo.surface_key == op_surface)
            {
                let mut op_clean_hashes: BTreeSet<String> = BTreeSet::new();
                let mut saw_inline_oracle = false;
                for h in &intent_hashes {
                    if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                        && obs.on_wire
                        && !cur_state.is_obs_default_outer_gate_block(&obs)
                        && obs_matches_op_key(cur_state, &obs, op_key)
                    {
                        if artifact_has_error_oracle_signature(store, h) {
                            saw_inline_oracle = true;
                            break;
                        }
                        if op_clean_hashes.len() < 8 {
                            op_clean_hashes.insert(h.clone());
                        }
                    }
                }
                if !saw_inline_oracle && !op_clean_hashes.is_empty() {
                    out.push((
                        op_key.clone(),
                        BTreeSet::from([RequiredAxis::ParamErrorOracle]),
                        op_clean_hashes,
                    ));
                }
            }

            // 2. Physical `AuthzCrossRole` auto-derivation via exact concrete-object-ID pairing.
            let needs_cross_role = cur_state.penetration_ledger.get(op_key).is_some_and(|rec| {
                rec.required_axes.contains(&RequiredAxis::AuthzCrossRole)
                    && !rec.evaluated_axes.contains(&RequiredAxis::AuthzCrossRole)
            });
            if !needs_cross_role {
                continue;
            }
            let symmetric_headers_ok = footprint
                .missing_symmetric_headers_by_op
                .get(&op_surface)
                .is_none_or(Vec::is_empty);
            let symmetric_body_ok = footprint
                .missing_symmetric_body_keys_by_op
                .get(&op_surface)
                .is_none_or(Vec::is_empty);
            if !symmetric_headers_ok || !symmetric_body_ok {
                continue;
            }

            let mut local_candidates: Vec<(String, EndpointObservation)> = Vec::new();
            let mut case_candidates: Vec<(String, EndpointObservation)> = Vec::new();
            let mut seen_hashes: BTreeSet<String> = BTreeSet::new();

            for h in &intent_hashes {
                if let Some(obs) = cur_state.resolve_observation_by_artifact(h)
                    && obs.on_wire
                    && !cur_state.is_obs_default_outer_gate_block(&obs)
                    && obs_matches_op_key(cur_state, &obs, op_key)
                    && seen_hashes.insert(h.clone())
                {
                    local_candidates.push((h.clone(), obs));
                }
            }
            if let Some(oh) = footprint.owner_control_by_op.get(&op_surface)
                && cur_state.artifacts.contains_key(oh)
                && let Some(obs) = cur_state.resolve_observation_by_artifact(oh)
                && obs.on_wire
                && !cur_state.is_obs_default_outer_gate_block(&obs)
                && obs_matches_op_key(cur_state, &obs, op_key)
                && seen_hashes.insert(oh.clone())
            {
                local_candidates.push((oh.clone(), obs));
            }
            if !local_candidates.is_empty() {
                for (h, obs) in &cur_state.obs_by_artifact {
                    if seen_hashes.len() >= 96 {
                        break;
                    }
                    if obs.on_wire
                        && cur_state.artifacts.contains_key(h)
                        && !cur_state.is_obs_default_outer_gate_block(obs)
                        && obs_matches_op_key(cur_state, obs, op_key)
                        && seen_hashes.insert(h.clone())
                    {
                        case_candidates.push((h.clone(), obs.clone()));
                    }
                }
            }

            let all_pool: Vec<&(String, EndpointObservation)> = local_candidates
                .iter()
                .chain(case_candidates.iter())
                .collect();
            let mut paired_hashes: Option<BTreeSet<String>> = None;
            'pair_search: for (lh, lobs) in &local_candidates {
                for (rh, robs) in &all_pool {
                    if lh == rh {
                        continue;
                    }
                    if cur_state.verify_same_object_cross_role_denial_pair(lobs, robs)
                        || cur_state.verify_same_object_cross_role_denial_pair(robs, lobs)
                    {
                        paired_hashes = Some(BTreeSet::from([lh.clone(), rh.clone()]));
                        break 'pair_search;
                    }
                }
            }

            if let Some(evidence_pair) = paired_hashes {
                out.push((
                    op_key.clone(),
                    BTreeSet::from([RequiredAxis::AuthzCrossRole]),
                    evidence_pair,
                ));
            }
        }
        out
    }
}
