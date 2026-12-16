//! Runtime execution engine for declarative `WirePlanSpec`, exploration-to-plan crystallization
//! (`crystallize_wire_plan`), and symmetry-by-construction `DifferentialExperiment` (`v4.5` Wave 1A & 1B).

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    ActorRole, CaseState, DifferentialExperiment, DifferentialExperimentRecord, EnvelopeVerdict,
    ExperimentVerdict, ParameterValueKind, StepAssertion, StepGuard, TargetSpec, WireExtractor,
    WirePlanExecution, WirePlanExecutionStatus, WirePlanSpec, WirePlanStep, WirePlanStepReceipt,
    extract_cookie_from_headers, extract_header_value_case_insensitive, extract_html_csrf_token,
    is_secret_or_ephemeral_param_name, sanitize_sequence_template_url,
};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use super::browser_slots::build_slot_request_headers;
use super::verifier::http_sequence::{
    extract_json_scalar_by_pointer, interpolate_sequence_vars, json_values_canonically_equal,
    lookup_json_by_pointer, register_extracted_step_var, response_headers_contain,
    seed_run_scoped_random_vars,
};
use super::{
    AttributedWireIngestContext, HttpCohortOptions, HttpProbeRequest, HttpProbeResponse,
    RuntimeBroker, non_auth_request_headers_map,
};
use crate::{Result, RuntimeError, now_ms};

/// Result of executing a `WirePlanSpec` inside `RuntimeBroker`, pairing the full persisted
/// `WirePlanExecution` entity with a compact (`< 1.2 KB`) folded summary for Worker memory (`§3.2`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WirePlanRunOutcome {
    pub execution: WirePlanExecution,
    pub folded_summary: serde_json::Value,
}

#[derive(Clone, Debug)]
struct StepRuntimeSnapshot {
    status: u16,
    full_body: String,
    envelope_verdict: EnvelopeVerdict,
}

impl RuntimeBroker {
    /// Execute a Turing-incomplete `WirePlanSpec` (`1..=12` steps + optional `terminal_concurrency_cohort`)
    /// inside a single runtime boundary (`v4.5` Wave 1A), recording real `on_wire: true` `ExecutionRecord`s
    /// and persisting a first-class `WirePlanExecution` (supporting partial-execution receipts, frozen
    /// verification compilation, and idempotent resumption).
    pub async fn execute_wire_plan(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        spec: WirePlanSpec,
        resume_from_execution_id: Option<&str>,
    ) -> Result<WirePlanRunOutcome> {
        spec.validate()
            .map_err(|e| RuntimeError::Denied(e.to_string()))?;
        let state_init = self.ensure_runnable(actor)?;
        let spec_hash = spec.canonical_spec_hash();
        let eff_attempt_id = self.resolve_effective_attempt_id(intent_id.as_deref());

        // Idempotency key deduplication: if an already-succeeded execution in this Attempt/Case
        // carries the exact same `(spec_hash, idempotency_key)`, return it without double-mutating.
        if resume_from_execution_id.is_none()
            && let Some(ref ikey) = spec.idempotency_key
            && let Some(existing) = state_init.wire_plan_executions.values().find(|w| {
                w.spec_hash == spec_hash
                    && w.idempotency_key.as_deref() == Some(ikey.as_str())
                    && w.status == WirePlanExecutionStatus::Succeeded
            })
        {
            let folded = build_folded_wire_plan_summary(existing);
            return Ok(WirePlanRunOutcome {
                execution: existing.clone(),
                folded_summary: folded,
            });
        }

        let mut live_vars: BTreeMap<String, String> = seed_run_scoped_random_vars();
        let mut live_json_vars: BTreeMap<String, serde_json::Value> = live_vars
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        let mut frozen_bindings: BTreeMap<String, String> = BTreeMap::new();
        let mut refreshable_nonce_vars: BTreeSet<String> = BTreeSet::new();
        let mut step_receipts: Vec<WirePlanStepReceipt> = Vec::new();
        let mut step_snapshots: BTreeMap<String, StepRuntimeSnapshot> = BTreeMap::new();

        // Resume handling (`v4.5` Review §4.1):
        // Hydrate non-secret `frozen_bindings` and preserve receipts of non-idempotent mutating
        // prefix steps that already succeeded, while re-executing idempotent GET/HEAD CSRF/nonce
        // steps so ephemeral tokens are freshly minted.
        let mut prior_succeeded_receipts: BTreeMap<String, WirePlanStepReceipt> = BTreeMap::new();
        let mut resume_cutoff_idx: Option<usize> = None;
        if let Some(prev_id) = resume_from_execution_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let prev = state_init
                .wire_plan_executions
                .get(prev_id)
                .ok_or_else(|| {
                    RuntimeError::Denied(format!(
                        "resume_from_execution_id '{prev_id}' not found in CaseState.wire_plan_executions"
                    ))
                })?;
            if prev.plan_id != spec.plan_id {
                return Err(RuntimeError::Denied(format!(
                    "resume_from_execution_id '{prev_id}' belongs to plan '{}', not '{}'",
                    prev.plan_id, spec.plan_id
                )));
            }
            if prev.status == WirePlanExecutionStatus::OutcomeUnknown {
                let ambig_step = prev
                    .current_step_id
                    .as_deref()
                    .and_then(|sid| spec.steps.iter().find(|s| s.step_id == sid))
                    .or_else(|| {
                        prev.step_receipts.iter().rev().find_map(|r| {
                            (!r.assertions_passed)
                                .then(|| spec.steps.iter().find(|s| s.step_id == r.step_id))
                                .flatten()
                        })
                    });
                if let Some(ambig) = ambig_step
                    && !ambig.request.is_naturally_idempotent()
                    && !ambig.can_replay_on_resume()
                {
                    return Err(RuntimeError::Denied(format!(
                        "cannot blindly resume OutcomeUnknown WirePlanExecution '{prev_id}' (plan '{}') on non-idempotent step '{}' ({} {}): perform a readback state check first to verify whether the prior mutation committed, or explicitly set `allow_mutating_rerun: true` once replay safety is confirmed",
                        spec.plan_id,
                        ambig.step_id,
                        ambig.request.normalized_method(),
                        ambig.request.url
                    )));
                }
            }
            for (k, v) in &prev.frozen_bindings {
                frozen_bindings.insert(k.clone(), v.clone());
                live_vars.insert(k.clone(), v.clone());
                live_json_vars.insert(k.clone(), serde_json::Value::String(v.clone()));
            }
            if let Some(ref cur_sid) = prev.current_step_id {
                resume_cutoff_idx = spec.steps.iter().position(|s| s.step_id == *cur_sid);
            }
            for r in &prev.step_receipts {
                if r.assertions_passed && r.failure_reason.is_none() && !r.skipped_by_guard {
                    prior_succeeded_receipts.insert(r.step_id.clone(), r.clone());
                }
            }
        }

        let exec_entity_id = format!("wpe-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let started_at_ms = now_ms();
        let mut any_wire_executed = !prior_succeeded_receipts.is_empty();
        let mut plan_failed = false;
        let mut outcome_unknown = false;
        let mut failed_step_id: Option<String> = None;

        // Persist pre-execution `Running` snapshot (`v4.5` Review §4.1) when Case is initialized
        // so live status queries and crash recovery observe in-flight execution state before Step 0.
        if let Ok(pre_state) = self.store.read_arc()
            && !pre_state.case_id.is_empty()
        {
            let running_snapshot = WirePlanExecution {
                id: exec_entity_id.clone(),
                attempt_id: eff_attempt_id.clone(),
                intent_id: intent_id.clone(),
                plan_id: spec.plan_id.clone(),
                spec_hash: spec_hash.clone(),
                spec: spec.clone(),
                resolved_bindings_artifact_hash: None,
                frozen_bindings: frozen_bindings.clone(),
                refreshable_nonce_vars: BTreeSet::new(),
                status: WirePlanExecutionStatus::Running,
                current_step_id: spec.steps.first().map(|s| s.step_id.clone()),
                step_receipts: Vec::new(),
                cohort_artifact_hashes: Vec::new(),
                cohort_winning_responses: 0,
                readback_receipts: Vec::new(),
                idempotency_key: spec.idempotency_key.clone(),
                created_at_ms: started_at_ms,
                finished_at_ms: None,
            };
            let _ = self
                .store
                .record_wire_plan_execution(actor, actor_id, running_snapshot);
        }

        for (idx, step) in spec.steps.iter().enumerate() {
            // If resuming and this prefix step (`idx < cutoff`) already succeeded AND is a
            // non-idempotent mutation (`!step.can_replay_on_resume()`), reuse its receipt unless
            // it minted an ephemeral nonce/secret required downstream.
            if let Some(cutoff) = resume_cutoff_idx
                && idx < cutoff
                && !step.can_replay_on_resume()
                && let Some(prev_rec) = prior_succeeded_receipts.get(&step.step_id)
            {
                let minted_ephemeral = step
                    .extractors
                    .iter()
                    .any(WireExtractor::is_ephemeral_nonce_or_secret);
                if minted_ephemeral {
                    return Err(RuntimeError::Denied(format!(
                        "cannot safely resume plan '{}' across non-idempotent step '{}' that mints an ephemeral secret/nonce without `allow_mutating_rerun: true`",
                        spec.plan_id, step.step_id
                    )));
                }
                if let Some(st) = prev_rec.status_code {
                    step_snapshots.insert(
                        step.step_id.clone(),
                        StepRuntimeSnapshot {
                            status: st,
                            full_body: String::new(),
                            envelope_verdict: prev_rec
                                .envelope_verdict
                                .unwrap_or(EnvelopeVerdict::Ambiguous),
                        },
                    );
                }
                step_receipts.push(prev_rec.clone());
                continue;
            }

            // Evaluate forward-only single-hop `StepGuard` (`when`).
            if let Some(ref guard) = step.when
                && !evaluate_step_guard(guard, &step_snapshots)
            {
                step_receipts.push(WirePlanStepReceipt {
                    step_id: step.step_id.clone(),
                    execution_id: None,
                    artifact_hash: None,
                    method: step.request.normalized_method(),
                    resolved_url: step.request.url.clone(),
                    auth_profile: step.auth_profile.clone(),
                    status_code: None,
                    envelope_verdict: None,
                    skipped_by_guard: true,
                    assertions_passed: true,
                    failure_reason: None,
                    extracted_var_names: Vec::new(),
                    idempotent_replay_safe: step.can_replay_on_resume(),
                });
                continue;
            }

            let cur_state = self.store.read_arc()?;
            let step_slot_hint = step
                .via_browser_slot
                .as_deref()
                .map(|b| format!("browser:{}", crate::browser::sanitize_slot_name(b)))
                .or_else(|| spec.session_slot.clone())
                .or_else(|| step.auth_profile.clone());
            // Resolve `{{graph:param_key@role}}`, `{{step_id.var}}`, and `{{var}}`.
            let step_url = match resolve_wire_plan_template(
                &step.request.url,
                &step.request.url,
                step_slot_hint.as_deref(),
                &self.session_bus,
                &cur_state,
                &live_vars,
                &mut frozen_bindings,
                &mut refreshable_nonce_vars,
            ) {
                Ok(u) => u,
                Err(missing) => {
                    plan_failed = true;
                    failed_step_id = Some(step.step_id.clone());
                    step_receipts.push(WirePlanStepReceipt {
                        step_id: step.step_id.clone(),
                        execution_id: None,
                        artifact_hash: None,
                        method: step.request.normalized_method(),
                        resolved_url: step.request.url.clone(),
                        auth_profile: step.auth_profile.clone(),
                        status_code: None,
                        envelope_verdict: None,
                        skipped_by_guard: false,
                        assertions_passed: false,
                        failure_reason: Some(format!("unresolved variable '{missing}' in url")),
                        extracted_var_names: Vec::new(),
                        idempotent_replay_safe: step.can_replay_on_resume(),
                    });
                    break;
                }
            };

            let mut step_body = match step.request.body.as_deref() {
                Some(raw_b) => match resolve_wire_plan_template(
                    raw_b,
                    &step_url,
                    step_slot_hint.as_deref(),
                    &self.session_bus,
                    &cur_state,
                    &live_vars,
                    &mut frozen_bindings,
                    &mut refreshable_nonce_vars,
                ) {
                    Ok(b) => Some(b),
                    Err(missing) => {
                        plan_failed = true;
                        failed_step_id = Some(step.step_id.clone());
                        step_receipts.push(WirePlanStepReceipt {
                            step_id: step.step_id.clone(),
                            execution_id: None,
                            artifact_hash: None,
                            method: step.request.normalized_method(),
                            resolved_url: step_url,
                            auth_profile: step.auth_profile.clone(),
                            status_code: None,
                            envelope_verdict: None,
                            skipped_by_guard: false,
                            assertions_passed: false,
                            failure_reason: Some(format!(
                                "unresolved variable '{missing}' in body"
                            )),
                            extracted_var_names: Vec::new(),
                            idempotent_replay_safe: step.can_replay_on_resume(),
                        });
                        break;
                    }
                },
                None => None,
            };

            let mut interpolated_hdrs = BTreeMap::new();
            let mut hdr_missing = None;
            for (hk, hv) in &step.request.headers {
                match resolve_wire_plan_template(
                    hv,
                    &step_url,
                    step_slot_hint.as_deref(),
                    &self.session_bus,
                    &cur_state,
                    &live_vars,
                    &mut frozen_bindings,
                    &mut refreshable_nonce_vars,
                ) {
                    Ok(rv) => {
                        interpolated_hdrs.insert(hk.clone(), rv);
                    }
                    Err(m) => {
                        hdr_missing = Some(m);
                        break;
                    }
                }
            }
            if let Some(missing) = hdr_missing {
                plan_failed = true;
                failed_step_id = Some(step.step_id.clone());
                step_receipts.push(WirePlanStepReceipt {
                    step_id: step.step_id.clone(),
                    execution_id: None,
                    artifact_hash: None,
                    method: step.request.normalized_method(),
                    resolved_url: step_url,
                    auth_profile: step.auth_profile.clone(),
                    status_code: None,
                    envelope_verdict: None,
                    skipped_by_guard: false,
                    assertions_passed: false,
                    failure_reason: Some(format!("unresolved variable '{missing}' in headers")),
                    extracted_var_names: Vec::new(),
                    idempotent_replay_safe: step.can_replay_on_resume(),
                });
                break;
            }

            if !step.request.multipart_parts.is_empty() {
                let mut rendered_parts = Vec::with_capacity(step.request.multipart_parts.len());
                let mut mp_missing = None;
                for part in &step.request.multipart_parts {
                    let fname = match part.filename.as_deref() {
                        Some(raw_f) => match resolve_wire_plan_template(
                            raw_f,
                            &step_url,
                            step_slot_hint.as_deref(),
                            &self.session_bus,
                            &cur_state,
                            &live_vars,
                            &mut frozen_bindings,
                            &mut refreshable_nonce_vars,
                        ) {
                            Ok(sf) => Some(sf),
                            Err(m) => {
                                mp_missing = Some(m);
                                break;
                            }
                        },
                        None => None,
                    };
                    let val = match resolve_wire_plan_template(
                        &part.value,
                        &step_url,
                        step_slot_hint.as_deref(),
                        &self.session_bus,
                        &cur_state,
                        &live_vars,
                        &mut frozen_bindings,
                        &mut refreshable_nonce_vars,
                    ) {
                        Ok(sv) => sv,
                        Err(m) => {
                            mp_missing = Some(m);
                            break;
                        }
                    };
                    let val_b64 = match part.value_base64.as_deref() {
                        Some(b64) => match resolve_wire_plan_template(
                            b64,
                            &step_url,
                            step_slot_hint.as_deref(),
                            &self.session_bus,
                            &cur_state,
                            &live_vars,
                            &mut frozen_bindings,
                            &mut refreshable_nonce_vars,
                        ) {
                            Ok(sb) => Some(sb),
                            Err(m) => {
                                mp_missing = Some(m);
                                break;
                            }
                        },
                        None => None,
                    };
                    rendered_parts.push(holmes_kernel::MultipartPartSpec {
                        name: part.name.clone(),
                        filename: fname,
                        content_type: part.content_type.clone(),
                        value: val,
                        value_base64: val_b64,
                    });
                }
                if let Some(missing) = mp_missing {
                    plan_failed = true;
                    failed_step_id = Some(step.step_id.clone());
                    step_receipts.push(WirePlanStepReceipt {
                        step_id: step.step_id.clone(),
                        execution_id: None,
                        artifact_hash: None,
                        method: step.request.normalized_method(),
                        resolved_url: step_url,
                        auth_profile: step.auth_profile.clone(),
                        status_code: None,
                        envelope_verdict: None,
                        skipped_by_guard: false,
                        assertions_passed: false,
                        failure_reason: Some(format!(
                            "unresolved variable '{missing}' in multipart_parts"
                        )),
                        extracted_var_names: Vec::new(),
                        idempotent_replay_safe: step.can_replay_on_resume(),
                    });
                    break;
                }
                match super::encode_multipart_form_data_raw(&rendered_parts) {
                    Ok((ct, encoded_body)) => {
                        interpolated_hdrs.retain(|k, _| !k.eq_ignore_ascii_case("content-type"));
                        interpolated_hdrs.insert("Content-Type".into(), ct);
                        step_body = Some(encoded_body);
                    }
                    Err(err) => {
                        plan_failed = true;
                        failed_step_id = Some(step.step_id.clone());
                        step_receipts.push(WirePlanStepReceipt {
                            step_id: step.step_id.clone(),
                            execution_id: None,
                            artifact_hash: None,
                            method: step.request.normalized_method(),
                            resolved_url: step_url,
                            auth_profile: step.auth_profile.clone(),
                            status_code: None,
                            envelope_verdict: None,
                            skipped_by_guard: false,
                            assertions_passed: false,
                            failure_reason: Some(format!("invalid multipart_parts: {err}")),
                            extracted_var_names: Vec::new(),
                            idempotent_replay_safe: step.can_replay_on_resume(),
                        });
                        break;
                    }
                }
            }

            let probe_res = self
                .dispatch_wire_plan_step_request(
                    actor,
                    actor_id,
                    intent_id.clone(),
                    spec.session_slot.clone(),
                    step,
                    &cur_state,
                    &step_url,
                    interpolated_hdrs,
                    step_body,
                )
                .await;

            let resp = match probe_res {
                Ok(r) => {
                    any_wire_executed = true;
                    r
                }
                Err(err) => {
                    plan_failed = true;
                    failed_step_id = Some(step.step_id.clone());
                    if !step.request.is_naturally_idempotent()
                        && is_ambiguous_post_dispatch_transport_error(&err)
                    {
                        outcome_unknown = true;
                        any_wire_executed = true;
                    }
                    step_receipts.push(WirePlanStepReceipt {
                        step_id: step.step_id.clone(),
                        execution_id: None,
                        artifact_hash: None,
                        method: step.request.normalized_method(),
                        resolved_url: step_url,
                        auth_profile: step.auth_profile.clone(),
                        status_code: None,
                        envelope_verdict: None,
                        skipped_by_guard: false,
                        assertions_passed: false,
                        failure_reason: Some(err.to_string()),
                        extracted_var_names: Vec::new(),
                        idempotent_replay_safe: step.can_replay_on_resume(),
                    });
                    break;
                }
            };

            let post_state = self.store.read_arc()?;
            let env_verdict = post_state
                .executions
                .get(&resp.execution_id)
                .and_then(|ex| ex.endpoint.as_ref())
                .and_then(|ep| ep.envelope_verdict)
                .unwrap_or(EnvelopeVerdict::Ambiguous);
            let full_body = self
                .load_captured_json_str(&resp.artifact_hash, "/response/body")
                .unwrap_or_else(|| resp.body_preview.clone());

            step_snapshots.insert(
                step.step_id.clone(),
                StepRuntimeSnapshot {
                    status: resp.status,
                    full_body: full_body.clone(),
                    envelope_verdict: env_verdict,
                },
            );

            // Evaluate step assertions BEFORE extraction so failed steps don't pollute downstream bindings.
            let mut assertion_failure = evaluate_step_assertions(
                &step.assertions,
                resp.status,
                &resp.headers,
                &full_body,
                env_verdict,
                &live_vars,
                &live_json_vars,
            );

            // Run extractors (`JsonPointer`, `Header`, `Cookie`, `HtmlCsrf`).
            let mut extracted_names = Vec::new();
            if assertion_failure.is_none() {
                for ext in &step.extractors {
                    let var_name = ext.var_name().to_string();
                    let qual_key = format!("{}.{var_name}", step.step_id);
                    let step_idx_key = format!("step{idx}.{var_name}");
                    let is_secret = ext.is_ephemeral_nonce_or_secret();

                    match extract_single_wire_value(ext, &resp.headers, &full_body) {
                        Ok((scalar_val, json_val)) => {
                            live_vars.insert(var_name.clone(), scalar_val.clone());
                            live_vars.insert(qual_key.clone(), scalar_val.clone());
                            live_vars.insert(step_idx_key.clone(), scalar_val.clone());
                            live_json_vars.insert(var_name.clone(), json_val.clone());
                            live_json_vars.insert(qual_key.clone(), json_val.clone());
                            live_json_vars.insert(step_idx_key, json_val);
                            if is_secret {
                                refreshable_nonce_vars.insert(var_name.clone());
                                refreshable_nonce_vars.insert(qual_key);
                            } else {
                                frozen_bindings.insert(var_name.clone(), scalar_val.clone());
                                frozen_bindings.insert(qual_key, scalar_val);
                            }
                            extracted_names.push(var_name);
                        }
                        Err(reason) => {
                            assertion_failure = Some(reason);
                            break;
                        }
                    }
                }
            }

            let step_ok = assertion_failure.is_none();
            step_receipts.push(WirePlanStepReceipt {
                step_id: step.step_id.clone(),
                execution_id: Some(resp.execution_id),
                artifact_hash: Some(resp.artifact_hash),
                method: step.request.normalized_method(),
                resolved_url: step_url,
                auth_profile: step.auth_profile.clone(),
                status_code: Some(resp.status),
                envelope_verdict: Some(env_verdict),
                skipped_by_guard: false,
                assertions_passed: step_ok,
                failure_reason: assertion_failure,
                extracted_var_names: extracted_names,
                idempotent_replay_safe: step.can_replay_on_resume(),
            });

            if !step_ok {
                plan_failed = true;
                failed_step_id = Some(step.step_id.clone());
                break;
            }
        }

        // Optional `terminal_concurrency_cohort` + `readback_steps`.
        let mut cohort_artifact_hashes = Vec::new();
        let mut cohort_winning_responses = 0u32;
        let mut readback_receipts = Vec::new();

        if !plan_failed && let Some(ref cohort) = spec.terminal_concurrency_cohort {
            let cur_state = self.store.read_arc()?;
            let cohort_slot_hint = spec
                .session_slot
                .as_deref()
                .or(cohort.auth_profile.as_deref());
            let c_url = resolve_wire_plan_template(
                &cohort.request.url,
                &cohort.request.url,
                cohort_slot_hint,
                &self.session_bus,
                &cur_state,
                &live_vars,
                &mut frozen_bindings,
                &mut refreshable_nonce_vars,
            )
            .map_err(RuntimeError::Denied)?;
            let c_body = match cohort.request.body.as_deref() {
                Some(b) => Some(
                    resolve_wire_plan_template(
                        b,
                        &c_url,
                        cohort_slot_hint,
                        &self.session_bus,
                        &cur_state,
                        &live_vars,
                        &mut frozen_bindings,
                        &mut refreshable_nonce_vars,
                    )
                    .map_err(RuntimeError::Denied)?,
                ),
                None => None,
            };
            let mut c_hdrs = BTreeMap::new();
            for (hk, hv) in &cohort.request.headers {
                c_hdrs.insert(
                    hk.clone(),
                    resolve_wire_plan_template(
                        hv,
                        &c_url,
                        cohort_slot_hint,
                        &self.session_bus,
                        &cur_state,
                        &live_vars,
                        &mut frozen_bindings,
                        &mut refreshable_nonce_vars,
                    )
                    .map_err(RuntimeError::Denied)?,
                );
            }
            let merged_c_hdrs = self.resolve_verifier_headers(
                cohort.auth_profile.as_deref(),
                &c_url,
                &cur_state,
                &c_hdrs,
            )?;
            let cohort_resp = self
                .http_concurrency_cohort(
                    actor,
                    actor_id,
                    vec![(
                        Some(format!("{}:cohort", spec.plan_id)),
                        HttpProbeRequest {
                            method: cohort.request.normalized_method(),
                            url: c_url,
                            headers: merged_c_hdrs,
                            body: c_body,
                            timeout_secs: Some(15),
                            intent_id: intent_id.clone(),
                            session_slot: spec.session_slot.clone(),
                            follow_redirects: cohort.request.follow_redirects,
                            auth_role: cohort.auth_profile.clone(),
                            suppress_ambient_headers: std::collections::BTreeSet::new(),
                        },
                    )],
                    HttpCohortOptions {
                        mode: cohort.race_mode,
                        repeat: cohort.repeat.max(2) as usize,
                        settle_ms: cohort.settle_ms,
                        fail_warmup_at_index: None,
                    },
                )
                .await?;
            any_wire_executed = true;
            for out in &cohort_resp.batch.outcomes {
                if let Some(ref ah) = out.artifact_hash {
                    cohort_artifact_hashes.push(ah.clone());
                }
                if out.status.is_some_and(|st| (200..300).contains(&st)) {
                    cohort_winning_responses = cohort_winning_responses.saturating_add(1);
                }
            }
            if cohort_winning_responses < cohort.min_winning_responses {
                plan_failed = true;
            }

            for rstep in &cohort.readback_steps {
                let rstate = self.store.read_arc()?;
                let rslot_hint = rstep
                    .via_browser_slot
                    .as_deref()
                    .map(|b| format!("browser:{}", crate::browser::sanitize_slot_name(b)))
                    .or_else(|| spec.session_slot.clone())
                    .or_else(|| rstep.auth_profile.clone());
                let rurl = resolve_wire_plan_template(
                    &rstep.request.url,
                    &rstep.request.url,
                    rslot_hint.as_deref(),
                    &self.session_bus,
                    &rstate,
                    &live_vars,
                    &mut frozen_bindings,
                    &mut refreshable_nonce_vars,
                )
                .map_err(RuntimeError::Denied)?;
                let rbody = match rstep.request.body.as_deref() {
                    Some(b) => Some(
                        resolve_wire_plan_template(
                            b,
                            &rurl,
                            rslot_hint.as_deref(),
                            &self.session_bus,
                            &rstate,
                            &live_vars,
                            &mut frozen_bindings,
                            &mut refreshable_nonce_vars,
                        )
                        .map_err(RuntimeError::Denied)?,
                    ),
                    None => None,
                };
                let mut rhdrs = BTreeMap::new();
                for (hk, hv) in &rstep.request.headers {
                    rhdrs.insert(
                        hk.clone(),
                        resolve_wire_plan_template(
                            hv,
                            &rurl,
                            rslot_hint.as_deref(),
                            &self.session_bus,
                            &rstate,
                            &live_vars,
                            &mut frozen_bindings,
                            &mut refreshable_nonce_vars,
                        )
                        .map_err(RuntimeError::Denied)?,
                    );
                }
                let rresp = self
                    .dispatch_wire_plan_step_request(
                        actor,
                        actor_id,
                        intent_id.clone(),
                        spec.session_slot.clone(),
                        rstep,
                        &rstate,
                        &rurl,
                        rhdrs,
                        rbody,
                    )
                    .await?;
                let pstate = self.store.read_arc()?;
                let renv = pstate
                    .executions
                    .get(&rresp.execution_id)
                    .and_then(|ex| ex.endpoint.as_ref())
                    .and_then(|ep| ep.envelope_verdict)
                    .unwrap_or(EnvelopeVerdict::Ambiguous);
                let rfull_body = self
                    .load_captured_json_str(&rresp.artifact_hash, "/response/body")
                    .unwrap_or_else(|| rresp.body_preview.clone());
                let rfail = evaluate_step_assertions(
                    &rstep.assertions,
                    rresp.status,
                    &rresp.headers,
                    &rfull_body,
                    renv,
                    &live_vars,
                    &live_json_vars,
                );
                if rfail.is_some() {
                    plan_failed = true;
                }
                readback_receipts.push(WirePlanStepReceipt {
                    step_id: rstep.step_id.clone(),
                    execution_id: Some(rresp.execution_id),
                    artifact_hash: Some(rresp.artifact_hash),
                    method: rstep.request.normalized_method(),
                    resolved_url: rurl,
                    auth_profile: rstep.auth_profile.clone(),
                    status_code: Some(rresp.status),
                    envelope_verdict: Some(renv),
                    skipped_by_guard: false,
                    assertions_passed: rfail.is_none(),
                    failure_reason: rfail,
                    extracted_var_names: Vec::new(),
                    idempotent_replay_safe: rstep.can_replay_on_resume(),
                });
            }
        }

        // Scrub any key in `refreshable_nonce_vars` from `frozen_bindings` to enforce Vault invariance.
        for nonce_k in &refreshable_nonce_vars {
            frozen_bindings.remove(nonce_k);
        }

        let bindings_hash = if !frozen_bindings.is_empty() {
            let payload = serde_json::to_vec(&frozen_bindings).unwrap_or_default();
            self.store
                .store_artifact(
                    actor,
                    actor_id,
                    "application/json",
                    "wire_plan_bindings",
                    &payload,
                )
                .ok()
                .map(|m| m.hash)
        } else {
            None
        };

        let final_status = if !plan_failed {
            WirePlanExecutionStatus::Succeeded
        } else if outcome_unknown {
            WirePlanExecutionStatus::OutcomeUnknown
        } else if any_wire_executed && failed_step_id.is_some() {
            WirePlanExecutionStatus::PartiallyExecuted
        } else {
            WirePlanExecutionStatus::Failed
        };

        let execution = WirePlanExecution {
            id: exec_entity_id,
            attempt_id: eff_attempt_id,
            intent_id,
            plan_id: spec.plan_id.clone(),
            spec_hash,
            spec,
            resolved_bindings_artifact_hash: bindings_hash,
            frozen_bindings,
            refreshable_nonce_vars,
            status: final_status,
            current_step_id: failed_step_id,
            step_receipts,
            cohort_artifact_hashes,
            cohort_winning_responses,
            readback_receipts,
            idempotency_key: None,
            created_at_ms: started_at_ms,
            finished_at_ms: Some(now_ms()),
        };
        let mut execution = execution;
        execution.idempotency_key = execution.spec.idempotency_key.clone();

        self.store
            .record_wire_plan_execution(actor, actor_id, execution.clone())?;
        let folded_summary = build_folded_wire_plan_summary(&execution);
        Ok(WirePlanRunOutcome {
            execution,
            folded_summary,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_wire_plan_step_request(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        plan_session_slot: Option<String>,
        step: &WirePlanStep,
        state: &CaseState,
        step_url: &str,
        interpolated_hdrs: BTreeMap<String, String>,
        step_body: Option<String>,
    ) -> Result<HttpProbeResponse> {
        let step_timeout_secs = self.wire_plan_step_timeout_secs();
        if let Some(ref bslot_name) = step.via_browser_slot {
            let validated_url = self.validate_effective_url_target(state, step_url).await?;
            let bus_slot_id = format!("browser:{}", crate::browser::sanitize_slot_name(bslot_name));
            let slot = self
                .browser_manager
                .get_slot(bslot_name)
                .await
                .ok_or_else(|| {
                    RuntimeError::Denied(format!(
                        "WirePlanStep '{}' specifies via_browser_slot='{bslot_name}', but that browser slot is not active",
                        step.step_id
                    ))
                })?;

            // Flush stale buffered CDP events before executing in-page fetch (`Review §4.6`).
            let stale = slot.drain_ready_for_wire_ledger(now_ms(), true);
            if !stale.is_empty() {
                self.sync_captured_exchanges_to_browser_slot_bus(
                    &stale,
                    &bus_slot_id,
                    step.auth_profile.as_deref(),
                    state.credential_epoch,
                );
                let _ = self.ingest_attributed_wire_exchanges(
                    &AttributedWireIngestContext {
                        actor,
                        actor_id: actor_id.to_string(),
                        active_intent_id: intent_id.clone(),
                        active_auth_profile: step.auth_profile.clone(),
                        source: "browser-cdp".into(),
                        observed_at_ms: now_ms(),
                    },
                    stale,
                );
            }

            let summary = slot.summary().await;
            let same_origin = Url::parse(&summary.url).ok().is_some_and(|cur| {
                cur.origin().ascii_serialization() == validated_url.origin().ascii_serialization()
            });

            if same_origin {
                let method_js = serde_json::to_string(&step.request.normalized_method())
                    .unwrap_or_else(|_| "\"GET\"".into());
                let url_js =
                    serde_json::to_string(validated_url.as_str()).unwrap_or_else(|_| "\"\"".into());
                let hdrs_js =
                    serde_json::to_string(&interpolated_hdrs).unwrap_or_else(|_| "{}".into());
                let body_js = match step_body.as_deref() {
                    Some(b) => serde_json::to_string(b).unwrap_or_else(|_| "null".into()),
                    None => "undefined".into(),
                };
                let expr = format!(
                    "(async () => {{ const r = await fetch({url_js}, {{ method: {method_js}, headers: {hdrs_js}, body: {body_js}, credentials: 'include' }}); await r.text(); return r.status; }})()"
                );
                let expected_method = step.request.normalized_method();
                let _ = slot.eval_js(Some(&expr), false).await;
                let mut fresh = slot.drain_ready_for_wire_ledger(now_ms(), true);
                if !fresh.is_empty() {
                    self.sync_captured_exchanges_to_browser_slot_bus(
                        &fresh,
                        &bus_slot_id,
                        step.auth_profile.as_deref(),
                        state.credential_epoch,
                    );
                }
                if let Some(match_idx) = fresh.iter().rposition(|(c, _)| {
                    c.url == validated_url.as_str()
                        && c.method.eq_ignore_ascii_case(&expected_method)
                }) {
                    let matched_pair = fresh.remove(match_idx);
                    let matched_cap = matched_pair.0.clone();
                    if !fresh.is_empty() {
                        let _ = self.ingest_attributed_wire_exchanges(
                            &AttributedWireIngestContext {
                                actor,
                                actor_id: actor_id.to_string(),
                                active_intent_id: intent_id.clone(),
                                active_auth_profile: step.auth_profile.clone(),
                                source: "browser-cdp".into(),
                                observed_at_ms: now_ms(),
                            },
                            fresh,
                        );
                    }
                    let ingest = self.ingest_attributed_wire_exchanges(
                        &AttributedWireIngestContext {
                            actor,
                            actor_id: actor_id.to_string(),
                            active_intent_id: intent_id.clone(),
                            active_auth_profile: step.auth_profile.clone(),
                            source: "browser-cdp-verified".into(),
                            observed_at_ms: now_ms(),
                        },
                        vec![matched_pair],
                    );
                    if let Some(hash) = ingest.minted_wire_hashes.iter().next_back().cloned() {
                        let latest = self.store.read_arc()?;
                        let exec_id = latest
                            .executions
                            .values()
                            .rev()
                            .find(|e| e.artifact_hashes.contains(&hash))
                            .map(|e| e.id.clone())
                            .unwrap_or_default();
                        let body_str = matched_cap.response_body.unwrap_or_default();
                        return Ok(HttpProbeResponse {
                            execution_id: exec_id,
                            status: matched_cap.status.unwrap_or(200),
                            final_url: None,
                            redirect_location: None,
                            headers: matched_cap.response_headers,
                            set_cookies: Vec::new(),
                            is_binary: false,
                            body_preview: body_str.chars().take(512).collect(),
                            body_len: body_str.len(),
                            artifact_hash: hash,
                            waf_warning: None,
                            soft_404_hint: None,
                        });
                    }
                }
                return Err(holmes_kernel::Error::Denied(format!(
                    "via_browser_slot('{bslot_name}') in-page fetch '{} {}' was NOT confirmed on CDP Network wire (DOM JS return values are untrusted)",
                    expected_method,
                    validated_url.as_str()
                ))
                .into());
            }

            // Fallback when slot is not currently navigated to same origin or CDP ring didn't emit:
            // bridge slot cookies + Authorization into `RuntimeBroker::http_request`.
            let merged_slot_hdrs = build_slot_request_headers(
                &slot,
                &validated_url,
                &interpolated_hdrs,
                Some((&self.session_bus, &bus_slot_id, state.credential_epoch)),
            )
            .await;
            return self
                .http_request(
                    actor,
                    actor_id,
                    HttpProbeRequest {
                        method: step.request.normalized_method(),
                        url: validated_url.as_str().to_string(),
                        headers: merged_slot_hdrs,
                        body: step_body,
                        timeout_secs: Some(step_timeout_secs),
                        intent_id,
                        session_slot: Some(bus_slot_id),
                        follow_redirects: step.request.follow_redirects,
                        auth_role: step.auth_profile.clone().or_else(|| {
                            Some(format!(
                                "browser_{}",
                                crate::browser::sanitize_slot_name(bslot_name)
                            ))
                        }),
                        suppress_ambient_headers: std::collections::BTreeSet::new(),
                    },
                )
                .await;
        }

        let merged_headers = self.resolve_verifier_headers(
            step.auth_profile.as_deref(),
            step_url,
            state,
            &interpolated_hdrs,
        )?;
        self.http_request(
            actor,
            actor_id,
            HttpProbeRequest {
                method: step.request.normalized_method(),
                url: step_url.to_string(),
                headers: merged_headers,
                body: step_body,
                timeout_secs: Some(step_timeout_secs),
                intent_id,
                session_slot: plan_session_slot,
                follow_redirects: step.request.follow_redirects,
                auth_role: step.auth_profile.clone(),
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
    }

    /// Crystallize real `on_wire` HTTP `ExecutionRecord`s into a reusable declarative `WirePlanSpec`
    /// (`v4.5` Review §4.1 `crystallize_wire_plan` reactive-to-declarative bridge).
    pub fn crystallize_wire_plan_from_executions(
        &self,
        actor: ActorRole,
        actor_id: &str,
        plan_id: Option<String>,
        explicit_execution_ids: &[String],
        attempt_id: Option<&str>,
    ) -> Result<(WirePlanSpec, Vec<String>)> {
        let state = self.store.read_arc()?;
        let selected_ids: Vec<String> = if !explicit_execution_ids.is_empty() {
            explicit_execution_ids.to_vec()
        } else if let Some(aid) = attempt_id.filter(|s| !s.trim().is_empty()) {
            state
                .executions
                .values()
                .filter(|e| {
                    e.attempt_id.as_deref() == Some(aid)
                        && e.endpoint.as_ref().is_some_and(|ep| ep.on_wire)
                })
                .map(|e| e.id.clone())
                .collect()
        } else {
            return Err(RuntimeError::Denied(
                "crystallize_wire_plan requires either explicit `execution_ids` or an active `attempt_id` with `on_wire` HTTP executions".into(),
            ));
        };

        if selected_ids.is_empty() {
            return Err(RuntimeError::Denied(
                "crystallize_wire_plan found 0 eligible `on_wire` HTTP executions".into(),
            ));
        }
        let capped_ids: Vec<String> = if selected_ids.len() > holmes_kernel::MAX_WIRE_PLAN_STEPS {
            selected_ids[selected_ids.len() - holmes_kernel::MAX_WIRE_PLAN_STEPS..].to_vec()
        } else {
            selected_ids
        };

        struct RawCrystallizedExchange {
            exec_id: String,
            method: String,
            url: String,
            non_auth_headers: BTreeMap<String, String>,
            body: Option<String>,
            auth_profile: Option<String>,
            status: Option<u16>,
            resp_headers: BTreeMap<String, String>,
            resp_body: String,
        }

        let mut exchanges: Vec<RawCrystallizedExchange> = Vec::with_capacity(capped_ids.len());
        for eid in &capped_ids {
            let exec = state.executions.get(eid).ok_or_else(|| {
                RuntimeError::Denied(format!(
                    "crystallize_wire_plan references unknown execution_id '{eid}'"
                ))
            })?;
            if !exec.endpoint.as_ref().is_some_and(|ep| ep.on_wire) {
                return Err(RuntimeError::Denied(format!(
                    "execution_id '{eid}' is not an `on_wire` wire exchange"
                )));
            }
            let art_hash = exec
                .endpoint
                .as_ref()
                .and_then(|ep| ep.artifact_hash.as_ref())
                .or_else(|| exec.artifact_hashes.iter().next())
                .ok_or_else(|| {
                    RuntimeError::Denied(format!(
                        "execution_id '{eid}' has no captured wire exchange artifact"
                    ))
                })?;
            let raw_bytes = self.store.read_artifact(art_hash)?;
            let parsed_art: serde_json::Value =
                serde_json::from_slice(&raw_bytes).map_err(|e| {
                    RuntimeError::Denied(format!(
                        "execution_id '{eid}' artifact '{art_hash}' is not valid wire JSON: {e}"
                    ))
                })?;

            let method = parsed_art
                .pointer("/request/method")
                .and_then(serde_json::Value::as_str)
                .or_else(|| exec.endpoint.as_ref().map(|ep| ep.method.as_str()))
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let url = parsed_art
                .pointer("/request/url")
                .and_then(serde_json::Value::as_str)
                .or(exec.target.as_deref())
                .unwrap_or("")
                .to_string();
            let mut raw_req_hdrs = BTreeMap::new();
            if let Some(obj) = parsed_art
                .pointer("/request/headers")
                .and_then(serde_json::Value::as_object)
            {
                for (k, v) in obj {
                    if let Some(sv) = v.as_str() {
                        raw_req_hdrs.insert(k.clone(), sv.to_string());
                    }
                }
            }
            let mut non_auth_headers = non_auth_request_headers_map(&raw_req_hdrs);
            for (rk, rv) in &raw_req_hdrs {
                let rkl = rk.trim().to_ascii_lowercase();
                if rkl.contains("csrf") || rkl.contains("xsrf") || rkl.contains("nonce") {
                    non_auth_headers.insert(rk.clone(), rv.clone());
                }
            }
            let body = parsed_art
                .pointer("/request/body")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let auth_profile = exec
                .endpoint
                .as_ref()
                .map(|ep| ep.role.clone())
                .filter(|r| !r.is_empty() && r != "anonymous" && r != "unauth");
            let status = parsed_art
                .pointer("/response/status")
                .and_then(serde_json::Value::as_u64)
                .map(|n| n as u16)
                .or_else(|| exec.endpoint.as_ref().and_then(|ep| ep.status));
            let mut resp_headers = BTreeMap::new();
            if let Some(obj) = parsed_art
                .pointer("/response/headers")
                .and_then(serde_json::Value::as_object)
            {
                for (k, v) in obj {
                    if let Some(sv) = v.as_str() {
                        resp_headers.insert(k.clone(), sv.to_string());
                    }
                }
            }
            let resp_body = parsed_art
                .pointer("/response/body")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();

            exchanges.push(RawCrystallizedExchange {
                exec_id: eid.clone(),
                method,
                url,
                non_auth_headers,
                body,
                auth_profile,
                status,
                resp_headers,
                resp_body,
            });
        }

        // Discover cross-step dataflow bindings `(producer_idx, var_name, literal_value, WireExtractor)`.
        let mut step_extractors: Vec<Vec<WireExtractor>> = vec![Vec::new(); exchanges.len()];
        let mut steps: Vec<WirePlanStep> = Vec::with_capacity(exchanges.len());

        // Pre-harvest candidate scalars from each step's response.
        let mut step_candidates: Vec<Vec<(String, String, WireExtractor)>> =
            Vec::with_capacity(exchanges.len());
        for (idx, ex) in exchanges.iter().enumerate() {
            let mut cands = Vec::new();
            // 1. HTML CSRF candidates (`_csrf`, `csrf_token`, `csrf-token`, `authenticity_token`)
            for sel in ["csrf-token", "_csrf", "csrf_token", "authenticity_token"] {
                if let Some(val) = extract_html_csrf_token(&ex.resp_body, sel)
                    && val.len() >= 6
                {
                    let vname = sanitize_var_ident(sel);
                    cands.push((
                        vname.clone(),
                        val,
                        WireExtractor::HtmlCsrf {
                            var: vname,
                            selector_name: sel.to_string(),
                        },
                    ));
                }
            }
            // 2. Response header CSRF/nonce/ticket candidates
            for hk in ex.resp_headers.keys() {
                let hlc = hk.to_ascii_lowercase();
                if (hlc.contains("csrf") || hlc.contains("xsrf") || hlc.contains("nonce"))
                    && let Some(hval) = extract_header_value_case_insensitive(&ex.resp_headers, hk)
                    && hval.len() >= 4
                {
                    let vname = sanitize_var_ident(&hlc);
                    cands.push((
                        vname.clone(),
                        hval,
                        WireExtractor::Header {
                            var: vname,
                            header_name: hk.clone(),
                        },
                    ));
                }
            }
            // 3. JSON scalar candidates (up to depth 3, non-trivial IDs/tokens/handles)
            if let Ok(jval) = serde_json::from_str::<serde_json::Value>(&ex.resp_body) {
                harvest_json_crystallization_candidates(&jval, "", 0, idx, &mut cands);
            }
            step_candidates.push(cands);
        }

        for idx in 0..exchanges.len() {
            let mut url = exchanges[idx].url.clone();
            let mut headers = exchanges[idx].non_auth_headers.clone();
            let mut body = exchanges[idx].body.clone();

            // Parameterize against latest prior step `p < idx` whose harvested candidate value appears
            // in this step's URL, headers, or body!
            for p in (0..idx).rev() {
                let p_step_id = format!("s{p}");
                for (vname, lit_val, ext) in &step_candidates[p] {
                    if lit_val.len() < 4 {
                        continue;
                    }
                    let placeholder = format!("{{{{{p_step_id}.{vname}}}}}");
                    let mut matched = false;
                    if url.contains(lit_val) {
                        url = url.replace(lit_val, &placeholder);
                        matched = true;
                    }
                    for (hk, hv) in headers.iter_mut() {
                        let hkl = hk.trim().to_ascii_lowercase();
                        let hdr_is_csrf_or_nonce =
                            hkl.contains("csrf") || hkl.contains("xsrf") || hkl.contains("nonce");
                        let ext_is_csrf_or_nonce = matches!(ext, WireExtractor::HtmlCsrf { .. })
                            || vname.contains("csrf")
                            || vname.contains("xsrf")
                            || vname.contains("nonce");
                        if hv.contains(lit_val) {
                            *hv = hv.replace(lit_val, &placeholder);
                            matched = true;
                        } else if hv.contains("[REDACTED]")
                            && hdr_is_csrf_or_nonce
                            && ext_is_csrf_or_nonce
                        {
                            *hv = placeholder.clone();
                            matched = true;
                        }
                    }
                    if let Some(ref mut b) = body
                        && b.contains(lit_val)
                    {
                        *b = b.replace(lit_val, &placeholder);
                        matched = true;
                    }
                    if matched
                        && !step_extractors[p]
                            .iter()
                            .any(|existing| existing.var_name() == ext.var_name())
                        && step_extractors[p].len() < 16
                    {
                        step_extractors[p].push(ext.clone());
                    }
                }
            }

            // Strip any residual `[REDACTED]` header values that belonged to `auth_profile`
            // rather than cross-step extractors so replay never transmits literal `[REDACTED]`.
            headers.retain(|_, v| !v.contains("[REDACTED]"));

            let assertions = if idx + 1 == exchanges.len() {
                exchanges[idx]
                    .status
                    .map(|st| vec![StepAssertion::StatusIn { statuses: vec![st] }])
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let req_tmpl = holmes_kernel::WireRequestTemplate {
                method: exchanges[idx].method.clone(),
                url,
                headers,
                body,
                follow_redirects: false,
                ..Default::default()
            };
            let is_nat_idem = req_tmpl.is_naturally_idempotent();
            steps.push(WirePlanStep {
                step_id: format!("s{idx}"),
                request: req_tmpl,
                auth_profile: exchanges[idx].auth_profile.clone(),
                via_browser_slot: None,
                when: None,
                extractors: Vec::new(),
                assertions,
                idempotent_replay_safe: is_nat_idem,
                allow_mutating_rerun: false,
            });
        }

        for (idx, exts) in step_extractors.into_iter().enumerate() {
            steps[idx].extractors = exts;
        }

        let resolved_plan_id = plan_id
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
            .unwrap_or_else(|| format!("plan-{}", &Uuid::new_v4().simple().to_string()[..10]));
        let source_ids: Vec<String> = exchanges.into_iter().map(|e| e.exec_id).collect();
        let plan = WirePlanSpec {
            plan_id: resolved_plan_id,
            steps,
            terminal_concurrency_cohort: None,
            session_slot: None,
            idempotency_key: None,
        };
        plan.validate()
            .map_err(|e| RuntimeError::Denied(e.to_string()))?;
        self.store.record_wire_plan_crystallized(
            actor,
            actor_id,
            plan.clone(),
            source_ids.clone(),
        )?;
        Ok((plan, source_ids))
    }

    /// Execute a Symmetry-by-Construction `DifferentialExperiment` (`v4.5` Wave 1B §3.3),
    /// compiling `baseline_arm` + `PerturbationDelta` + optional `readback_arm` into a deterministic
    /// `WirePlanSpec`, running it on the wire, computing `ExperimentVerdict`, and committing
    /// `Event::DifferentialExperimentRecorded` (with automatic dual `EvidenceLink` indexing).
    pub async fn execute_differential_experiment(
        &self,
        actor: ActorRole,
        actor_id: &str,
        intent_id: Option<String>,
        experiment: DifferentialExperiment,
    ) -> Result<(DifferentialExperimentRecord, WirePlanRunOutcome)> {
        let plan = experiment
            .compile_to_wire_plan()
            .map_err(|e| RuntimeError::Denied(e.to_string()))?;
        let run = self
            .execute_wire_plan(actor, actor_id, intent_id, plan, None)
            .await?;

        let base_step_id = if experiment.baseline_arm.step_id.is_empty() {
            "baseline_arm"
        } else {
            experiment.baseline_arm.step_id.as_str()
        };
        let base_rec = run
            .execution
            .step_receipts
            .iter()
            .find(|r| r.step_id == base_step_id);
        let pert_rec = run
            .execution
            .step_receipts
            .iter()
            .find(|r| r.step_id == "perturbation_arm");
        let rb_rec = experiment.readback_arm.as_ref().and_then(|rb| {
            let want_id = if rb.step.step_id.is_empty() {
                "readback_arm"
            } else {
                rb.step.step_id.as_str()
            };
            run.execution
                .readback_receipts
                .iter()
                .chain(run.execution.step_receipts.iter())
                .find(|r| r.step_id == want_id)
        });

        let baseline_ok = base_rec.is_some_and(|r| {
            r.assertions_passed
                && r.status_code.is_some_and(|s| (200..300).contains(&s))
                && r.envelope_verdict != Some(EnvelopeVerdict::BusinessDenied)
        });

        let (verdict, summary) = if !baseline_ok {
            (
                ExperimentVerdict::Inconclusive,
                format!(
                    "baseline arm '{}' did not achieve clean 2xx BusinessSuccess (status={:?}, envelope={:?}); perturbation delta cannot be attributed",
                    base_step_id,
                    base_rec.and_then(|r| r.status_code),
                    base_rec.and_then(|r| r.envelope_verdict)
                ),
            )
        } else if let holmes_kernel::PerturbationDelta::ConcurrentRace { .. } =
            experiment.perturbation
        {
            let min_wins = run
                .execution
                .spec
                .terminal_concurrency_cohort
                .as_ref()
                .map(|c| c.min_winning_responses)
                .unwrap_or(2);
            let race_won = run.execution.cohort_winning_responses >= min_wins;
            let rb_ok = rb_rec.is_none_or(|r| r.assertions_passed);
            if race_won && rb_ok {
                (
                    ExperimentVerdict::SupportsHypothesis,
                    format!(
                        "concurrent race cohort achieved {}/{} winning responses and persistent readback confirmed invariant violation",
                        run.execution.cohort_winning_responses, min_wins
                    ),
                )
            } else {
                (
                    ExperimentVerdict::RefutesHypothesis,
                    format!(
                        "concurrent race cohort achieved {}/{} winning responses (readback_passed={rb_ok}); concurrency invariant held",
                        run.execution.cohort_winning_responses, min_wins
                    ),
                )
            }
        } else if let Some(p) = pert_rec {
            let pert_2xx_success = p.assertions_passed
                && p.status_code.is_some_and(|s| (200..300).contains(&s))
                && p.envelope_verdict != Some(EnvelopeVerdict::BusinessDenied);
            let rb_confirms = match (&experiment.readback_arm, rb_rec) {
                (Some(rb_spec), Some(r)) => {
                    if rb_spec.assertions_confirm_violation {
                        r.assertions_passed
                    } else {
                        !r.assertions_passed
                    }
                }
                (None, _) => true,
                (Some(_), None) => false,
            };
            if pert_2xx_success && rb_confirms {
                (
                    ExperimentVerdict::SupportsHypothesis,
                    format!(
                        "symmetric perturbation arm succeeded (status={:?}, envelope={:?}) while baseline succeeded — authorization/invariant boundary bypassed",
                        p.status_code, p.envelope_verdict
                    ),
                )
            } else if p
                .status_code
                .is_some_and(|s| matches!(s, 401 | 403 | 404 | 409 | 422))
                || p.envelope_verdict == Some(EnvelopeVerdict::BusinessDenied)
                || !rb_confirms
            {
                (
                    ExperimentVerdict::RefutesHypothesis,
                    format!(
                        "symmetric perturbation arm rejected or state unchanged (status={:?}, envelope={:?}, readback_confirms={rb_confirms}) against clean 2xx baseline — boundary enforced",
                        p.status_code, p.envelope_verdict
                    ),
                )
            } else {
                (
                    ExperimentVerdict::Inconclusive,
                    format!(
                        "perturbation arm returned ambiguous response (status={:?}, envelope={:?})",
                        p.status_code, p.envelope_verdict
                    ),
                )
            }
        } else {
            (
                ExperimentVerdict::Inconclusive,
                "perturbation arm did not execute".into(),
            )
        };

        let pert_hash = pert_rec
            .and_then(|r| r.artifact_hash.clone())
            .or_else(|| run.execution.cohort_artifact_hashes.first().cloned());
        let record = DifferentialExperimentRecord {
            id: format!("dexp-{}", &Uuid::new_v4().simple().to_string()[..12]),
            experiment,
            attempt_id: run.execution.attempt_id.clone(),
            wire_plan_execution_id: run.execution.id.clone(),
            baseline_artifact_hash: base_rec.and_then(|r| r.artifact_hash.clone()),
            perturbation_artifact_hash: pert_hash,
            readback_artifact_hash: rb_rec.and_then(|r| r.artifact_hash.clone()),
            verdict,
            summary,
            recorded_at_ms: now_ms(),
        };
        self.store
            .record_differential_experiment(actor, actor_id, record.clone())?;
        Ok((record, run))
    }
}

fn evaluate_step_guard(
    guard: &StepGuard,
    snapshots: &BTreeMap<String, StepRuntimeSnapshot>,
) -> bool {
    let Some(dep) = snapshots.get(&guard.depends_on_step) else {
        return false;
    };
    if !guard.status_in.is_empty() && !guard.status_in.contains(&dep.status) {
        return false;
    }
    if let Some(want_env) = guard.envelope_verdict
        && dep.envelope_verdict != want_env
    {
        return false;
    }
    if let Some((ref ptr, ref expected)) = guard.json_pointer_eq {
        let Ok(jval) = serde_json::from_str::<serde_json::Value>(&dep.full_body) else {
            return false;
        };
        let Some(actual) = lookup_json_by_pointer(&jval, ptr) else {
            return false;
        };
        if !json_values_canonically_equal(actual, expected) {
            return false;
        }
    }
    true
}

fn evaluate_step_assertions(
    assertions: &[StepAssertion],
    status: u16,
    headers: &BTreeMap<String, String>,
    full_body: &str,
    env_verdict: EnvelopeVerdict,
    live_vars: &BTreeMap<String, String>,
    live_json_vars: &BTreeMap<String, serde_json::Value>,
) -> Option<String> {
    for a in assertions {
        match a {
            StepAssertion::StatusIn { statuses } => {
                if !statuses.contains(&status) {
                    return Some(format!(
                        "expected status in {statuses:?}, observed {status}"
                    ));
                }
            }
            StepAssertion::BodyContains { needle } => {
                let rendered = interpolate_live_vars_strict(needle, live_vars).ok()?;
                if !full_body.contains(&rendered) {
                    return Some(format!("response body missing '{rendered}'"));
                }
            }
            StepAssertion::BodyNotContains { needle } => {
                let rendered = interpolate_live_vars_strict(needle, live_vars).ok()?;
                if full_body.contains(&rendered) {
                    return Some(format!("response body unexpectedly contained '{rendered}'"));
                }
            }
            StepAssertion::HeaderContains { needle } => {
                let rendered = interpolate_live_vars_strict(needle, live_vars).ok()?;
                if !response_headers_contain(headers, &rendered) {
                    return Some(format!("response headers missing '{rendered}'"));
                }
            }
            StepAssertion::JsonPointerEquals { pointer, expected } => {
                let Ok(jval) = serde_json::from_str::<serde_json::Value>(full_body) else {
                    return Some(format!(
                        "response body is not JSON for JsonPointerEquals('{pointer}')"
                    ));
                };
                let want = match expected {
                    serde_json::Value::String(s) => {
                        match interpolate_live_vars_strict(s, live_vars) {
                            Ok(r) => serde_json::Value::String(r),
                            Err(m) => return Some(format!("unresolved variable '{m}'")),
                        }
                    }
                    other => other.clone(),
                };
                match lookup_json_by_pointer(&jval, pointer) {
                    Some(actual) if json_values_canonically_equal(actual, &want) => {}
                    Some(actual) => {
                        return Some(format!(
                            "JSON pointer '{pointer}' expected {want}, got {actual}"
                        ));
                    }
                    None => {
                        return Some(format!("JSON pointer '{pointer}' missing in response"));
                    }
                }
            }
            StepAssertion::JsonPointerNeVar { pointer, var } => {
                let Ok(jval) = serde_json::from_str::<serde_json::Value>(full_body) else {
                    return Some(format!(
                        "response body is not JSON for JsonPointerNeVar('{pointer}')"
                    ));
                };
                let Some(prev) = live_json_vars.get(var.trim()) else {
                    return Some(format!(
                        "baseline variable '{var}' missing for JsonPointerNeVar('{pointer}')"
                    ));
                };
                match lookup_json_by_pointer(&jval, pointer) {
                    Some(actual) if !json_values_canonically_equal(actual, prev) => {}
                    Some(actual) => {
                        return Some(format!(
                            "JSON pointer '{pointer}' remained equal to '{var}' ({actual})"
                        ));
                    }
                    None => {
                        return Some(format!("JSON pointer '{pointer}' missing in response"));
                    }
                }
            }
            StepAssertion::EnvelopeVerdict { expected } => {
                if env_verdict != *expected {
                    return Some(format!(
                        "expected EnvelopeVerdict::{expected:?}, got {env_verdict:?}"
                    ));
                }
            }
        }
    }
    None
}

fn extract_single_wire_value(
    ext: &WireExtractor,
    headers: &BTreeMap<String, String>,
    full_body: &str,
) -> std::result::Result<(String, serde_json::Value), String> {
    match ext {
        WireExtractor::JsonPointer { var, pointer } => {
            let jval = serde_json::from_str::<serde_json::Value>(full_body).map_err(|_| {
                format!("extractor '{var}' ('{pointer}'): response is not valid JSON")
            })?;
            let raw = lookup_json_by_pointer(&jval, pointer).ok_or_else(|| {
                format!("extractor '{var}': JSON pointer '{pointer}' missing in response")
            })?;
            let scalar = extract_json_scalar_by_pointer(&jval, pointer)
                .unwrap_or_else(|| serde_json::to_string(raw).unwrap_or_default());
            Ok((scalar, raw.clone()))
        }
        WireExtractor::Header { var, header_name } => {
            let val =
                extract_header_value_case_insensitive(headers, header_name).ok_or_else(|| {
                    format!("extractor '{var}': response header '{header_name}' missing")
                })?;
            Ok((val.clone(), serde_json::Value::String(val)))
        }
        WireExtractor::Cookie { var, cookie_name } => {
            let val = extract_cookie_from_headers(headers, cookie_name)
                .ok_or_else(|| format!("extractor '{var}': Set-Cookie '{cookie_name}' missing"))?;
            Ok((val.clone(), serde_json::Value::String(val)))
        }
        WireExtractor::HtmlCsrf { var, selector_name } => {
            let val = extract_html_csrf_token(full_body, selector_name).ok_or_else(|| {
                format!("extractor '{var}': HTML CSRF token '{selector_name}' missing")
            })?;
            Ok((val.clone(), serde_json::Value::String(val)))
        }
    }
}

fn interpolate_live_vars_strict(
    raw: &str,
    live_vars: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str("{{");
            rest = after;
            break;
        };
        let key = after[..close].trim();
        let val = live_vars.get(key).ok_or_else(|| key.to_string())?;
        out.push_str(val);
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

enum GraphBindingResolution {
    /// Runtime-only secret or CSRF/nonce resolved from `OriginSessionBus` (`Review §4.5`).
    /// MUST be marked refreshable and NEVER inserted into `WirePlanExecution.frozen_bindings`.
    EphemeralSecret(String),
    /// Non-secret entity identifier or verified preview handle safe for `frozen_bindings`.
    NonSecretEntity(String),
}

fn is_ambiguous_post_dispatch_transport_error(err: &RuntimeError) -> bool {
    match err {
        RuntimeError::Http(msg) => {
            let lc = msg.to_ascii_lowercase();
            !(lc.contains("connection refused")
                || lc.contains("dns error")
                || lc.contains("failed to lookup address")
                || lc.contains("builder error")
                || lc.contains("invalid header"))
        }
        RuntimeError::Io(io_err) => !matches!(
            io_err.kind(),
            std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::NotFound
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::InvalidInput
        ),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_wire_plan_template(
    raw: &str,
    url_hint: &str,
    default_slot_or_role: Option<&str>,
    session_bus: &crate::session_bus::OriginSessionBus,
    state: &CaseState,
    live_vars: &BTreeMap<String, String>,
    frozen_bindings: &mut BTreeMap<String, String>,
    refreshable_nonce_vars: &mut BTreeSet<String>,
) -> std::result::Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str("{{");
            rest = after;
            break;
        };
        let key = after[..close].trim();
        if let Some(existing) = live_vars.get(key) {
            out.push_str(existing);
        } else if let Some(graph_spec) = key.strip_prefix("graph:") {
            let resolved = resolve_graph_fixture_binding(
                state,
                session_bus,
                url_hint,
                default_slot_or_role,
                graph_spec,
            )
            .ok_or_else(|| key.to_string())?;
            match resolved {
                GraphBindingResolution::EphemeralSecret(secret_val) => {
                    refreshable_nonce_vars.insert(key.to_string());
                    frozen_bindings.remove(key);
                    out.push_str(&secret_val);
                }
                GraphBindingResolution::NonSecretEntity(entity_val) => {
                    frozen_bindings.insert(key.to_string(), entity_val.clone());
                    out.push_str(&entity_val);
                }
            }
        } else {
            return Err(key.to_string());
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Resolve `{{graph:<entity_or_key>@<role_or_slot>}}` (or `{{graph:<entity_or_key>}}`) across:
/// 1. `OriginSessionBus` ephemeral secrets & CSRF cookies (`Review §4.5` — flagged ephemeral, never frozen),
/// 2. `CaseState.fixture_bag.active_fixtures()`,
/// 3. Non-secret `ParameterValueKind::EntityHandle { non_sensitive_preview }` in `CaseState.parameter_dataflow.edges`.
fn resolve_graph_fixture_binding(
    state: &CaseState,
    session_bus: &crate::session_bus::OriginSessionBus,
    url_hint: &str,
    default_slot_or_role: Option<&str>,
    graph_spec: &str,
) -> Option<GraphBindingResolution> {
    let (param_key, want_role) = match graph_spec.split_once('@') {
        Some((p, r)) => (p.trim(), Some(r.trim())),
        None => (graph_spec.trim(), None),
    };
    if param_key.is_empty() {
        return None;
    }

    let is_secret_key = is_secret_or_ephemeral_param_name(param_key)
        || param_key.eq_ignore_ascii_case("csrf")
        || crate::session_bus::is_csrf_or_nonce_name(param_key);

    if is_secret_key {
        let mut candidate_origins: Vec<String> = Vec::new();
        let sanitized_hint = sanitize_sequence_template_url(url_hint.trim());
        if let Ok(parsed) = Url::parse(&sanitized_hint) {
            candidate_origins.push(parsed.origin().ascii_serialization());
        }
        for t in state.targets.values() {
            if let TargetSpec::WebOrigin { origin, .. } = t
                && !candidate_origins
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(origin))
            {
                candidate_origins.push(origin.clone());
            }
        }

        let mut candidate_slots: Vec<String> = Vec::new();
        let mut push_slot = |raw_s: &str| {
            let trimmed = raw_s.trim();
            if trimmed.is_empty() {
                return;
            }
            if !candidate_slots.iter().any(|s| s == trimmed) {
                candidate_slots.push(trimmed.to_string());
            }
            if !trimmed.starts_with("browser:") {
                let bkey = format!("browser:{}", crate::browser::sanitize_slot_name(trimmed));
                if !candidate_slots.iter().any(|s| s == &bkey) {
                    candidate_slots.push(bkey);
                }
            }
        };
        if let Some(r) = want_role {
            push_slot(r);
        } else {
            if let Some(def_s) = default_slot_or_role {
                push_slot(def_s);
            }
            push_slot("default");
        }

        let is_csrf_lookup = param_key.eq_ignore_ascii_case("csrf")
            || crate::session_bus::is_csrf_or_nonce_name(param_key);
        const CSRF_KEY_ALIASES: &[&str] = &[
            "x-csrf-token",
            "x-xsrf-token",
            "csrf-token",
            "csrftoken",
            "xsrf-token",
            "_csrf",
            "csrf_token",
            "xsrf_token",
            "authenticity_token",
        ];

        for orig in &candidate_origins {
            for slot in &candidate_slots {
                if let Some(val) = session_bus.resolve_ephemeral_secret(orig, slot, param_key) {
                    return Some(GraphBindingResolution::EphemeralSecret(val));
                }
                if param_key.eq_ignore_ascii_case("csrf") {
                    for alias in CSRF_KEY_ALIASES {
                        if let Some(val) = session_bus.resolve_ephemeral_secret(orig, slot, alias) {
                            return Some(GraphBindingResolution::EphemeralSecret(val));
                        }
                    }
                }
                if is_csrf_lookup && let Some(jar) = session_bus.slot_cookies(orig, slot) {
                    if let Some((_, cv)) = jar.iter().find(|(ck, cv)| {
                        !cv.is_empty()
                            && ck.eq_ignore_ascii_case(param_key)
                            && crate::session_bus::is_csrf_or_nonce_name(ck)
                    }) {
                        return Some(GraphBindingResolution::EphemeralSecret(cv.clone()));
                    }
                    if param_key.eq_ignore_ascii_case("csrf")
                        && let Some((_, cv)) = jar.iter().find(|(ck, cv)| {
                            !cv.is_empty() && crate::session_bus::is_csrf_or_nonce_name(ck)
                        })
                    {
                        return Some(GraphBindingResolution::EphemeralSecret(cv.clone()));
                    }
                }
            }
        }
        return None;
    }

    let param_lc = param_key.to_ascii_lowercase();
    let entity_stem = param_lc
        .strip_suffix("_id")
        .or_else(|| param_lc.strip_suffix("id"))
        .unwrap_or(&param_lc);

    // 2. Prefer verified active fixtures matching both `entity_type` and `owner_role`.
    if let Some(fx_val) = state
        .fixture_bag
        .active_fixtures()
        .filter(|f| {
            want_role.is_none_or(|r| f.owner_role.eq_ignore_ascii_case(r))
                && (f.entity_type.eq_ignore_ascii_case(&param_lc)
                    || f.entity_type.eq_ignore_ascii_case(entity_stem)
                    || f.entity_type.to_ascii_lowercase().contains(entity_stem))
        })
        .max_by_key(|f| (f.verified, f.created_by_holmes, f.credential_epoch))
        .map(|f| f.id_value.clone())
    {
        return Some(GraphBindingResolution::NonSecretEntity(fx_val));
    }

    // 3. Fallback to non-secret `EntityHandle.non_sensitive_preview` in `ParameterDataflowGraph.edges`.
    state
        .parameter_dataflow
        .edges
        .iter()
        .filter_map(|edge| {
            if !edge.param_name.eq_ignore_ascii_case(param_key)
                || is_secret_or_ephemeral_param_name(&edge.param_name)
            {
                return None;
            }
            match &edge.value_kind {
                ParameterValueKind::EntityHandle {
                    non_sensitive_preview: Some(preview),
                    ..
                } => {
                    let trimmed = preview.trim();
                    (!trimmed.is_empty()
                        && trimmed.len() <= 64
                        && !trimmed.contains("[REDACTED]")
                        && !trimmed.contains("<redacted>"))
                    .then(|| (edge.last_seen_revision, trimmed.to_string()))
                }
                _ => None,
            }
        })
        .max_by_key(|(rev, _)| *rev)
        .map(|(_, val)| GraphBindingResolution::NonSecretEntity(val))
}

fn sanitize_var_ident(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch.to_ascii_lowercase());
        } else if (ch == '_' || ch == '-') && !s.ends_with('_') {
            s.push('_');
        }
    }
    let trimmed = s.trim_matches('_');
    if trimmed.is_empty() {
        "val".into()
    } else if trimmed.as_bytes()[0].is_ascii_digit() {
        format!("v_{trimmed}")
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn harvest_json_crystallization_candidates(
    val: &serde_json::Value,
    ptr_prefix: &str,
    depth: usize,
    _step_idx: usize,
    out: &mut Vec<(String, String, WireExtractor)>,
) {
    if depth > 3 || out.len() >= 24 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, child) in map {
                let escaped = k.replace('~', "~0").replace('/', "~1");
                let ptr = format!("{ptr_prefix}/{escaped}");
                match child {
                    serde_json::Value::String(s) if (4..=256).contains(&s.len()) => {
                        let klc = k.to_ascii_lowercase();
                        if klc == "id"
                            || klc.ends_with("_id")
                            || klc.ends_with("id")
                            || klc.contains("token")
                            || klc.contains("csrf")
                            || klc.contains("nonce")
                            || klc.contains("ticket")
                            || klc.contains("code")
                            || klc.contains("key")
                        {
                            let vname = sanitize_var_ident(k);
                            out.push((
                                vname.clone(),
                                s.clone(),
                                WireExtractor::JsonPointer {
                                    var: vname,
                                    pointer: ptr,
                                },
                            ));
                        }
                    }
                    serde_json::Value::Number(n) => {
                        let ns = n.to_string();
                        let klc = k.to_ascii_lowercase();
                        if ns.len() >= 2
                            && (klc == "id" || klc.ends_with("_id") || klc.ends_with("id"))
                        {
                            let vname = sanitize_var_ident(k);
                            out.push((
                                vname.clone(),
                                ns,
                                WireExtractor::JsonPointer {
                                    var: vname,
                                    pointer: ptr,
                                },
                            ));
                        }
                    }
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        harvest_json_crystallization_candidates(
                            child,
                            &ptr,
                            depth + 1,
                            _step_idx,
                            out,
                        );
                    }
                    _ => {}
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for (i, child) in arr.iter().take(3).enumerate() {
                let ptr = format!("{ptr_prefix}/{i}");
                harvest_json_crystallization_candidates(child, &ptr, depth + 1, _step_idx, out);
            }
        }
        _ => {}
    }
}

fn build_folded_wire_plan_summary(execution: &WirePlanExecution) -> serde_json::Value {
    let steps_compact: Vec<serde_json::Value> = execution
        .step_receipts
        .iter()
        .map(|r| {
            serde_json::json!({
                "step_id": r.step_id,
                "method": r.method,
                "status": r.status_code,
                "envelope": r.envelope_verdict,
                "skipped": r.skipped_by_guard,
                "ok": r.assertions_passed,
                "artifact_hash": r.artifact_hash,
                "extracted": r.extracted_var_names,
                "error": r.failure_reason,
            })
        })
        .collect();
    let mut summary = serde_json::json!({
        "wire_plan_execution_id": execution.id,
        "plan_id": execution.plan_id,
        "spec_hash": execution.spec_hash,
        "status": execution.status,
        "failed_or_current_step_id": execution.current_step_id,
        "steps": steps_compact,
        "cohort_winning_responses": execution.cohort_winning_responses,
        "cohort_artifact_count": execution.cohort_artifact_hashes.len(),
        "readback_count": execution.readback_receipts.len(),
        "all_artifact_hashes": execution.all_artifact_hashes(),
    });
    if execution.status == WirePlanExecutionStatus::OutcomeUnknown
        && let Some(obj) = summary.as_object_mut()
    {
        obj.insert("readback_required".into(), serde_json::Value::Bool(true));
        obj.insert(
            "resume_guidance".into(),
            serde_json::Value::String(
                "OutcomeUnknown on non-idempotent step: execute a readback state verification before attempting resume.".into(),
            ),
        );
    }
    summary
}

/// Returns `true` iff `spec` is strictly side-effect-free (`GET` / `HEAD` / `OPTIONS` HTTP probes
/// or local `StaticCodeProof`) and therefore safe for synchronous Hot Tier-1 Preflight inside
/// `propose_finding` without risking duplicate state mutation (`v4.5` Wave 1B Review §4.3).
pub fn is_verification_spec_side_effect_free(spec: &holmes_kernel::VerificationSpec) -> bool {
    let is_ro_method = |m: &str| {
        matches!(
            m.trim().to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS"
        )
    };
    match spec {
        holmes_kernel::VerificationSpec::HttpReplay {
            method,
            negative_control_method,
            ..
        } => is_ro_method(method) && negative_control_method.as_deref().is_none_or(is_ro_method),
        holmes_kernel::VerificationSpec::HttpSequence { steps, .. } => {
            !steps.is_empty() && steps.iter().all(|s| is_ro_method(&s.method))
        }
        holmes_kernel::VerificationSpec::StaticCodeProof {
            harness_command, ..
        } => harness_command.is_none(),
        _ => false,
    }
}

struct PreflightReplayMeta {
    auth_profile: Option<String>,
    expect_status: Option<u16>,
    headers: BTreeMap<String, String>,
}

impl RuntimeBroker {
    fn sync_captured_exchanges_to_browser_slot_bus(
        &self,
        captures: &[(crate::browser::CapturedNetworkExchange, bool)],
        bus_slot_id: &str,
        active_auth_profile: Option<&str>,
        credential_epoch: u64,
    ) {
        for (ex, _) in captures {
            let Ok(parsed) = Url::parse(&ex.url) else {
                continue;
            };
            let origin = parsed.origin().ascii_serialization();
            let set_cookies: Vec<String> = ex
                .response_headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .flat_map(|(_, v)| {
                    v.lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                })
                .collect();
            let _ = self.sync_exchange_headers_to_session_bus(
                &origin,
                bus_slot_id,
                active_auth_profile,
                credential_epoch,
                &set_cookies,
                &ex.response_headers,
                None,
            );
            if let Some(prof) = active_auth_profile
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != bus_slot_id)
            {
                let _ = self.sync_exchange_headers_to_session_bus(
                    &origin,
                    prof,
                    active_auth_profile,
                    credential_epoch,
                    &set_cookies,
                    &ex.response_headers,
                    None,
                );
            }
        }
    }

    fn extract_preflight_replay_meta_and_resolve_headers(
        &self,
        state: &CaseState,
        finding: &holmes_kernel::Finding,
        target_url: &str,
        raw_headers: &BTreeMap<String, String>,
        infer_from_artifacts: bool,
    ) -> std::result::Result<PreflightReplayMeta, String> {
        let mut clean_headers = BTreeMap::new();
        let mut explicit_auth_profile: Option<String> = None;
        let mut expect_status_meta: Option<u16> = None;

        for (k, v) in raw_headers {
            let kl = k.trim().to_ascii_lowercase();
            if matches!(kl.as_str(), "auth_profile" | "x-holmes-auth-profile") {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    explicit_auth_profile = Some(trimmed.to_string());
                }
                continue;
            }
            if matches!(
                kl.as_str(),
                "negative_control_expect_status" | "x-holmes-expect-status"
            ) {
                if let Ok(code) = v.trim().parse::<u16>() {
                    expect_status_meta = Some(code);
                }
                continue;
            }
            clean_headers.insert(k.clone(), v.clone());
        }

        let is_cred_hdr = |k: &str| {
            matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "authorization" | "cookie" | "x-api-key" | "x-auth-token" | "x-access-token"
            )
        };
        let has_masked_cred = clean_headers
            .iter()
            .any(|(k, v)| is_cred_hdr(k) && crate::vault::is_masked_secret_placeholder(v));
        if has_masked_cred {
            clean_headers
                .retain(|k, v| !(is_cred_hdr(k) && crate::vault::is_masked_secret_placeholder(v)));
        }
        let has_live_cred = clean_headers.keys().any(|k| is_cred_hdr(k));

        let auth_profile = explicit_auth_profile.or_else(|| {
            if !infer_from_artifacts || has_live_cred {
                return None;
            }
            let entries = self.ensure_vault_synced().ok()?;
            for h in &finding.artifact_hashes {
                if let Some(obs) = state.resolve_observation_by_artifact(h) {
                    let role = obs.role.trim();
                    if !role.is_empty()
                        && !holmes_kernel::is_synthetic_role(role)
                        && crate::vault::find_vault_profile_by_name(&entries, role).is_some()
                    {
                        return Some(role.to_string());
                    }
                }
            }
            None
        });

        let resolved = self
            .resolve_verifier_headers(auth_profile.as_deref(), target_url, state, &clean_headers)
            .map_err(|e| e.to_string())?;
        Ok(PreflightReplayMeta {
            auth_profile,
            expect_status: expect_status_meta,
            headers: resolved,
        })
    }

    /// Side-effect-safe Hot Tier-1 Preflight (`v4.5` Wave 1B Review §4.3).
    ///
    /// Never executes mutating HTTP verbs (`POST`/`PUT`/`PATCH`/`DELETE`), `HttpRace`, `AsyncOob`,
    /// `BrowserCheck`, or `CommandPoC`. Returns `None` when preflight is skipped for side-effect
    /// safety; returns `Some(preflight_report)` for purely idempotent specs.
    pub async fn run_side_effect_safe_tier1_preflight(
        &self,
        _actor_id: &str,
        finding: &holmes_kernel::Finding,
    ) -> Option<serde_json::Value> {
        if !is_verification_spec_side_effect_free(&finding.verification) {
            return None;
        }
        match &finding.verification {
            holmes_kernel::VerificationSpec::StaticCodeProof {
                repo_target_id,
                file_path,
                start_line,
                end_line,
                ..
            } => {
                let spec_path = format!("repo:{repo_target_id}/{file_path}");
                let read_res = self
                    .fs_read(
                        &spec_path,
                        Some((*start_line).max(1) as usize),
                        Some((*end_line).max(1) as usize),
                    )
                    .or_else(|_| {
                        self.fs_read(
                            file_path,
                            Some((*start_line).max(1) as usize),
                            Some((*end_line).max(1) as usize),
                        )
                    });
                match read_res {
                    Ok(content) => {
                        let ok = !content.trim().is_empty();
                        Some(serde_json::json!({
                            "stage": if ok { "tier1_preflight_verified" } else { "tier1_preflight_needs_repair" },
                            "ok": ok,
                            "spec_kind": "static_code_proof",
                            "summary": if ok {
                                format!("StaticCodeProof preflight resolved `{file_path}:{start_line}-{end_line}`")
                            } else {
                                format!("StaticCodeProof preflight got empty span at `{file_path}:{start_line}-{end_line}`")
                            },
                        }))
                    }
                    Err(err) => Some(serde_json::json!({
                        "stage": "tier1_preflight_needs_repair",
                        "ok": false,
                        "spec_kind": "static_code_proof",
                        "summary": format!("StaticCodeProof preflight could not read `{file_path}`: {err}"),
                    })),
                }
            }
            holmes_kernel::VerificationSpec::HttpReplay {
                method,
                url,
                headers,
                expect_status,
                expect_body_contains,
                expect_header_contains,
                negative_control_url,
                negative_control_method,
                negative_control_headers,
                negative_control_must_not_contain,
                negative_control_must_not_contain_header,
                ..
            } => {
                let state = self.store.read_arc().ok()?;
                let PreflightReplayMeta {
                    auth_profile,
                    headers: resolved_headers,
                    ..
                } = match self.extract_preflight_replay_meta_and_resolve_headers(
                    &state, finding, url, headers, true,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        return Some(serde_json::json!({
                            "stage": "tier1_preflight_needs_repair",
                            "ok": false,
                            "spec_kind": "http_replay",
                            "summary": format!("Hot Tier-1 preflight auth_profile resolution error: {err}"),
                        }));
                    }
                };
                let probe = super::HttpProbeRequest {
                    method: method.clone(),
                    url: url.clone(),
                    headers: resolved_headers,
                    body: None,
                    timeout_secs: Some(2),
                    intent_id: None,
                    session_slot: None,
                    follow_redirects: false,
                    auth_role: auth_profile
                        .clone()
                        .or_else(|| Some("tier1_preflight".into())),
                    suppress_ambient_headers: std::collections::BTreeSet::new(),
                };
                match self
                    .http_request(ActorRole::Verifier, "tier1-preflight", probe)
                    .await
                {
                    Ok(resp) => {
                        let body_text = self
                            .load_captured_json_str(&resp.artifact_hash, "/response/body")
                            .unwrap_or_else(|| resp.body_preview.clone());
                        let mut diffs = Vec::new();
                        if let Some(want_st) = expect_status
                            && resp.status != *want_st
                        {
                            diffs.push(format!("expected status {want_st}, got {}", resp.status));
                        }
                        if let Some(needle) =
                            expect_body_contains.as_deref().filter(|s| !s.is_empty())
                            && !body_text.contains(needle)
                        {
                            let preview_needle: String = needle.chars().take(80).collect();
                            diffs.push(format!(
                                "response body ({} bytes) missing expect_body_contains `{preview_needle}`",
                                body_text.len(),
                            ));
                        }
                        if let Some(hneedle) =
                            expect_header_contains.as_deref().filter(|s| !s.is_empty())
                            && !response_headers_contain(&resp.headers, hneedle)
                        {
                            let preview_hneedle: String = hneedle.chars().take(80).collect();
                            diffs.push(format!(
                                "response headers missing expect_header_contains `{preview_hneedle}`",
                            ));
                        }

                        let mut neg_status_obs: Option<u16> = None;
                        let mut neg_artifact_obs: Option<String> = None;
                        let mut wire_diff: Option<serde_json::Value> = None;

                        if let Some(neg_url) = negative_control_url
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let neg_method = negative_control_method
                                .clone()
                                .unwrap_or_else(|| method.clone());
                            match self.extract_preflight_replay_meta_and_resolve_headers(
                                &state,
                                finding,
                                neg_url,
                                negative_control_headers,
                                false,
                            ) {
                                Ok(PreflightReplayMeta {
                                    auth_profile: neg_prof,
                                    expect_status: neg_expect_st,
                                    headers: resolved_neg_hdrs,
                                }) => {
                                    let neg_probe = super::HttpProbeRequest {
                                        method: neg_method.clone(),
                                        url: neg_url.to_string(),
                                        headers: resolved_neg_hdrs,
                                        body: None,
                                        timeout_secs: Some(2),
                                        intent_id: None,
                                        session_slot: None,
                                        follow_redirects: false,
                                        auth_role: neg_prof
                                            .or_else(|| Some("tier1_preflight_neg".into())),
                                        suppress_ambient_headers: std::collections::BTreeSet::new(),
                                    };
                                    match self
                                        .http_request(
                                            ActorRole::Verifier,
                                            "tier1-preflight",
                                            neg_probe,
                                        )
                                        .await
                                    {
                                        Ok(neg_resp) => {
                                            neg_status_obs = Some(neg_resp.status);
                                            neg_artifact_obs = Some(neg_resp.artifact_hash.clone());
                                            let neg_body = self
                                                .load_captured_json_str(
                                                    &neg_resp.artifact_hash,
                                                    "/response/body",
                                                )
                                                .unwrap_or_else(|| neg_resp.body_preview.clone());
                                            let mut nc_reasons = Vec::new();
                                            if let Some(nc_code) = neg_expect_st
                                                && neg_resp.status != nc_code
                                            {
                                                nc_reasons.push(format!(
                                                    "WireDiff: negative_control expected status {nc_code}, got {}",
                                                    neg_resp.status
                                                ));
                                            }
                                            if let Some(forbidden) =
                                                negative_control_must_not_contain
                                                    .as_deref()
                                                    .filter(|s| !s.is_empty())
                                                && neg_body.contains(forbidden)
                                            {
                                                let prev: String =
                                                    forbidden.chars().take(80).collect();
                                                nc_reasons.push(format!(
                                                    "WireDiff: negative_control body ({} bytes) unexpectedly contained `{prev}`",
                                                    neg_body.len()
                                                ));
                                            }
                                            if let Some(forbidden_hdr) =
                                                negative_control_must_not_contain_header
                                                    .as_deref()
                                                    .filter(|s| !s.is_empty())
                                                && response_headers_contain(
                                                    &neg_resp.headers,
                                                    forbidden_hdr,
                                                )
                                            {
                                                let prev: String =
                                                    forbidden_hdr.chars().take(80).collect();
                                                nc_reasons.push(format!(
                                                    "WireDiff: negative_control headers unexpectedly contained `{prev}`"
                                                ));
                                            }
                                            if nc_reasons.is_empty()
                                                && neg_expect_st.is_none()
                                                && negative_control_must_not_contain
                                                    .as_deref()
                                                    .is_none_or(|s| s.is_empty())
                                                && negative_control_must_not_contain_header
                                                    .as_deref()
                                                    .is_none_or(|s| s.is_empty())
                                                && (200..300).contains(&resp.status)
                                                && neg_resp.status == resp.status
                                            {
                                                let same_positive_signal =
                                                    match expect_body_contains
                                                        .as_deref()
                                                        .filter(|s| !s.is_empty())
                                                    {
                                                        Some(n) => neg_body.contains(n),
                                                        None => neg_body == body_text,
                                                    };
                                                if same_positive_signal {
                                                    nc_reasons.push(format!(
                                                        "WireDiff: negative_control ({neg_method} {neg_url}) returned identical status {} without differential denial",
                                                        neg_resp.status
                                                    ));
                                                }
                                            }
                                            if !nc_reasons.is_empty() {
                                                let hint = nc_reasons.join("; ");
                                                wire_diff = Some(serde_json::json!({
                                                    "positive_status": resp.status,
                                                    "positive_body_len": body_text.len(),
                                                    "negative_control_url": neg_url,
                                                    "negative_control_status": neg_resp.status,
                                                    "negative_control_expected_status": neg_expect_st,
                                                    "negative_control_body_len": neg_body.len(),
                                                    "hint": hint,
                                                }));
                                                diffs.extend(nc_reasons);
                                            }
                                        }
                                        Err(nc_err) => {
                                            diffs.push(format!(
                                                "WireDiff: negative_control transport/scope error: {nc_err}"
                                            ));
                                        }
                                    }
                                }
                                Err(nc_hdr_err) => {
                                    diffs.push(format!(
                                        "WireDiff: negative_control auth_profile error: {nc_hdr_err}"
                                    ));
                                }
                            }
                        }

                        let ok = diffs.is_empty();
                        let mut out = serde_json::json!({
                            "stage": if ok { "tier1_preflight_verified" } else { "tier1_preflight_needs_repair" },
                            "ok": ok,
                            "spec_kind": "http_replay",
                            "observed_status": resp.status,
                            "artifact_hash": resp.artifact_hash,
                            "resolved_auth_profile": auth_profile,
                            "diffs": diffs,
                            "summary": if ok {
                                format!("Hot Tier-1 preflight passed ({} {} -> {})", method, url, resp.status)
                            } else {
                                format!("Hot Tier-1 preflight needs repair: {}", diffs.join("; "))
                            },
                        });
                        if let Some(obj) = out.as_object_mut() {
                            if let Some(nst) = neg_status_obs {
                                obj.insert(
                                    "negative_control_status".into(),
                                    serde_json::json!(nst),
                                );
                            }
                            if let Some(nah) = neg_artifact_obs {
                                obj.insert(
                                    "negative_control_artifact_hash".into(),
                                    serde_json::Value::String(nah),
                                );
                            }
                            if let Some(wd) = wire_diff {
                                obj.insert("wire_diff".into(), wd);
                            }
                        }
                        Some(out)
                    }
                    Err(err) => Some(serde_json::json!({
                        "stage": "tier1_preflight_needs_repair",
                        "ok": false,
                        "spec_kind": "http_replay",
                        "summary": format!("Hot Tier-1 preflight transport/scope error: {err}"),
                    })),
                }
            }
            holmes_kernel::VerificationSpec::HttpSequence { steps } => {
                self.run_readonly_http_sequence_tier1_preflight(steps).await
            }
            _ => None,
        }
    }

    async fn run_readonly_http_sequence_tier1_preflight(
        &self,
        steps: &[holmes_kernel::HttpSequenceStep],
    ) -> Option<serde_json::Value> {
        let mut vars: BTreeMap<String, String> = seed_run_scoped_random_vars();
        let mut extracted_json_vars: BTreeMap<String, serde_json::Value> = vars
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        let mut diffs: Vec<String> = Vec::new();
        let mut observed_statuses: Vec<u16> = Vec::new();
        let mut step_artifacts: Vec<String> = Vec::new();

        for (idx, step) in steps.iter().enumerate() {
            let step_url = match interpolate_sequence_vars(&step.url, &vars) {
                Ok(u) => u,
                Err(missing) => {
                    diffs.push(format!(
                        "step {idx}: unresolved template variable '{{{{{missing}}}}}' in url"
                    ));
                    break;
                }
            };
            let mut interpolated_hdrs = BTreeMap::new();
            let mut hdr_missing = None;
            for (hk, hv) in &step.headers {
                match interpolate_sequence_vars(hv, &vars) {
                    Ok(sv) => {
                        interpolated_hdrs.insert(hk.clone(), sv);
                    }
                    Err(missing) => {
                        hdr_missing = Some(missing);
                        break;
                    }
                }
            }
            if let Some(missing) = hdr_missing {
                diffs.push(format!(
                    "step {idx}: unresolved template variable '{{{{{missing}}}}}' in headers"
                ));
                break;
            }

            let Ok(step_state) = self.store.read_arc() else {
                diffs.push(format!("step {idx}: CaseStore unavailable"));
                break;
            };
            let merged_headers = match self.resolve_verifier_headers(
                step.auth_profile.as_deref(),
                &step_url,
                &step_state,
                &interpolated_hdrs,
            ) {
                Ok(h) => h,
                Err(err) => {
                    diffs.push(format!("step {idx}: auth_profile resolution failed: {err}"));
                    break;
                }
            };

            let resp = match self
                .http_request(
                    ActorRole::Verifier,
                    "tier1-preflight",
                    super::HttpProbeRequest {
                        method: step.method.clone(),
                        url: step_url.clone(),
                        headers: merged_headers,
                        body: None,
                        timeout_secs: Some(2),
                        intent_id: None,
                        session_slot: None,
                        follow_redirects: false,
                        auth_role: step
                            .auth_profile
                            .clone()
                            .or_else(|| Some("tier1_preflight".into())),
                        suppress_ambient_headers: std::collections::BTreeSet::new(),
                    },
                )
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    diffs.push(format!("step {idx}: transport/scope error: {err}"));
                    break;
                }
            };

            let full_body = self
                .load_captured_json_str(&resp.artifact_hash, "/response/body")
                .unwrap_or_else(|| resp.body_preview.clone());
            observed_statuses.push(resp.status);
            step_artifacts.push(resp.artifact_hash.clone());

            if let Some(want) = step.expect_status
                && resp.status != want
            {
                diffs.push(format!(
                    "step {idx}: expected status {want}, got {}",
                    resp.status
                ));
            }
            if let Some(raw_needle) = step
                .expect_body_contains
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                match interpolate_sequence_vars(raw_needle, &vars) {
                    Ok(needle) => {
                        if !full_body.contains(&needle) {
                            let prev: String = needle.chars().take(80).collect();
                            diffs.push(format!("step {idx}: body missing `{prev}`"));
                        }
                    }
                    Err(missing) => {
                        diffs.push(format!(
                            "step {idx}: unresolved variable '{{{{{missing}}}}}' in expect_body_contains"
                        ));
                    }
                }
            }
            if let Some(raw_not) = step
                .expect_body_not_contains
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                match interpolate_sequence_vars(raw_not, &vars) {
                    Ok(forbidden) => {
                        if full_body.contains(&forbidden) {
                            let prev: String = forbidden.chars().take(80).collect();
                            diffs.push(format!("step {idx}: body unexpectedly contained `{prev}`"));
                        }
                    }
                    Err(missing) => {
                        diffs.push(format!(
                            "step {idx}: unresolved variable '{{{{{missing}}}}}' in expect_body_not_contains"
                        ));
                    }
                }
            }
            if let Some(raw_hdr) = step
                .expect_header_contains
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                match interpolate_sequence_vars(raw_hdr, &vars) {
                    Ok(h_needle) => {
                        if !response_headers_contain(&resp.headers, &h_needle) {
                            let prev: String = h_needle.chars().take(80).collect();
                            diffs.push(format!("step {idx}: headers missing `{prev}`"));
                        }
                    }
                    Err(missing) => {
                        diffs.push(format!(
                            "step {idx}: unresolved variable '{{{{{missing}}}}}' in expect_header_contains"
                        ));
                    }
                }
            }

            if !step.expect_json_pointer_equals.is_empty()
                || !step.expect_json_pointer_ne_var.is_empty()
            {
                match serde_json::from_str::<serde_json::Value>(&full_body) {
                    Ok(jval) => {
                        for (raw_ptr, raw_expected) in &step.expect_json_pointer_equals {
                            let expected_val = match raw_expected {
                                serde_json::Value::String(s) => {
                                    match interpolate_sequence_vars(s, &vars) {
                                        Ok(rendered) => serde_json::Value::String(rendered),
                                        Err(missing) => {
                                            diffs.push(format!(
                                                "step {idx}: unresolved variable '{{{{{missing}}}}}' in expect_json_pointer_equals['{raw_ptr}']"
                                            ));
                                            break;
                                        }
                                    }
                                }
                                other => other.clone(),
                            };
                            match lookup_json_by_pointer(&jval, raw_ptr) {
                                Some(actual)
                                    if json_values_canonically_equal(actual, &expected_val) => {}
                                Some(actual) => {
                                    diffs.push(format!(
                                        "step {idx}: JSON pointer '{raw_ptr}' expected {expected_val}, got {actual}"
                                    ));
                                }
                                None => {
                                    diffs.push(format!(
                                        "step {idx}: JSON pointer '{raw_ptr}' missing in response"
                                    ));
                                }
                            }
                        }
                        for (raw_ptr, var_name) in &step.expect_json_pointer_ne_var {
                            match extracted_json_vars.get(var_name.trim()) {
                                Some(prev_val) => match lookup_json_by_pointer(&jval, raw_ptr) {
                                    Some(actual)
                                        if !json_values_canonically_equal(actual, prev_val) => {}
                                    Some(actual) => {
                                        diffs.push(format!(
                                            "step {idx}: JSON pointer '{raw_ptr}' remained equal to '{var_name}' ({actual})"
                                        ));
                                    }
                                    None => {
                                        diffs.push(format!(
                                            "step {idx}: JSON pointer '{raw_ptr}' missing for expect_json_pointer_ne_var"
                                        ));
                                    }
                                },
                                None => {
                                    diffs.push(format!(
                                        "step {idx}: unresolved baseline variable '{var_name}' in expect_json_pointer_ne_var"
                                    ));
                                }
                            }
                        }
                    }
                    Err(_) => {
                        diffs.push(format!(
                            "step {idx}: expected JSON response for expect_json_pointer assertions"
                        ));
                    }
                }
            }

            if !diffs.is_empty() {
                break;
            }

            if !step.extract_json_pointers.is_empty() {
                let mut json_ptrs: Vec<(&String, &String)> = Vec::new();
                for (var_name, raw_expr) in &step.extract_json_pointers {
                    let expr = raw_expr.trim();
                    if let Some(sel) = expr.strip_prefix("html_csrf:") {
                        if let Some(tok) = extract_html_csrf_token(&full_body, sel) {
                            register_extracted_step_var(
                                &mut vars,
                                &mut extracted_json_vars,
                                idx,
                                step.step_id.as_deref(),
                                var_name,
                                tok.clone(),
                                serde_json::Value::String(tok),
                            );
                        } else {
                            diffs.push(format!("step {idx}: html_csrf '{sel}' missing"));
                            break;
                        }
                    } else if let Some(hdr) = expr.strip_prefix("header:") {
                        if let Some(hval) =
                            extract_header_value_case_insensitive(&resp.headers, hdr)
                        {
                            register_extracted_step_var(
                                &mut vars,
                                &mut extracted_json_vars,
                                idx,
                                step.step_id.as_deref(),
                                var_name,
                                hval.clone(),
                                serde_json::Value::String(hval),
                            );
                        } else {
                            diffs.push(format!("step {idx}: response header '{hdr}' missing"));
                            break;
                        }
                    } else if let Some(ck) = expr.strip_prefix("cookie:") {
                        if let Some(cval) = extract_cookie_from_headers(&resp.headers, ck) {
                            register_extracted_step_var(
                                &mut vars,
                                &mut extracted_json_vars,
                                idx,
                                step.step_id.as_deref(),
                                var_name,
                                cval.clone(),
                                serde_json::Value::String(cval),
                            );
                        } else {
                            diffs.push(format!("step {idx}: Set-Cookie '{ck}' missing"));
                            break;
                        }
                    } else {
                        json_ptrs.push((var_name, raw_expr));
                    }
                }
                if diffs.is_empty() && !json_ptrs.is_empty() {
                    match serde_json::from_str::<serde_json::Value>(&full_body) {
                        Ok(jval) => {
                            for (var_name, raw_ptr) in json_ptrs {
                                if let Some(raw_val) = lookup_json_by_pointer(&jval, raw_ptr) {
                                    let scalar = extract_json_scalar_by_pointer(&jval, raw_ptr)
                                        .unwrap_or_else(|| {
                                            serde_json::to_string(raw_val).unwrap_or_default()
                                        });
                                    register_extracted_step_var(
                                        &mut vars,
                                        &mut extracted_json_vars,
                                        idx,
                                        step.step_id.as_deref(),
                                        var_name,
                                        scalar,
                                        raw_val.clone(),
                                    );
                                } else {
                                    diffs.push(format!(
                                        "step {idx}: JSON pointer '{raw_ptr}' missing for extractor '{var_name}'"
                                    ));
                                    break;
                                }
                            }
                        }
                        Err(_) => {
                            diffs.push(format!(
                                "step {idx}: expected JSON response for extract_json_pointers"
                            ));
                        }
                    }
                }
                if !diffs.is_empty() {
                    break;
                }
            }
        }

        let ok = diffs.is_empty();
        Some(serde_json::json!({
            "stage": if ok { "tier1_preflight_verified" } else { "tier1_preflight_needs_repair" },
            "ok": ok,
            "spec_kind": "http_sequence",
            "observed_statuses": observed_statuses,
            "step_artifacts": step_artifacts,
            "artifact_hash": step_artifacts.last().cloned(),
            "diffs": diffs,
            "summary": if ok {
                format!(
                    "Hot Tier-1 HttpSequence preflight passed ({} read-only steps -> {:?})",
                    steps.len(),
                    observed_statuses
                )
            } else {
                format!(
                    "Hot Tier-1 HttpSequence preflight needs repair: {}",
                    diffs.join("; ")
                )
            },
        }))
    }
}
