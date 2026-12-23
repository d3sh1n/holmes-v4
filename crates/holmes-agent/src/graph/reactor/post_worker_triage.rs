use super::{CuratorMode, GraphReactor, GraphTaskOutcome, InflightTaskTag, NodeCompletion};
use crate::graph::cursors::compute_lead_signatures;
use crate::graph::nodes::{
    CuratorRunSummary, LeadSession, RESUME_SIGNAL_TOKEN, abort_claimed_curator_job,
    abort_claimed_spec_repair_job, get_curator_status, get_spec_repair_status, record_system_reply,
};
use crate::graph::triggers::{
    TriageSynthesisPlan, max_case_finding_or_instance_rev, plan_post_worker_anomaly_triage,
};
use crate::provider::{AmbiguousEnvelopeClass, HolmesSystem1Engine, WireDistillInput};
use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, BlockedEdge, CalibrationSource, CaseOperationalState,
    CaseState, CaseStore, DeadEnd, EndpointObservation, EndpointSignal, EnvelopeVerdict, Event,
    FiveDimOperationKey, IntentStatus, SettlementVerdict, SurfaceProfile, is_static_asset_path,
    is_synthetic_role, normalize_risk_area, normalize_web_origin_url,
};
use holmes_runtime::{RuntimeBroker, RuntimeEvent};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn extract_artifact_response_body_and_ct(
    store: &CaseStore,
    art_hash: &str,
) -> Option<(String, Option<String>)> {
    let bytes = store.read_artifact(art_hash).ok()?;
    if let Ok(val) = serde_json::from_slice::<Value>(&bytes)
        && let Some(resp_obj) = val.get("response").and_then(Value::as_object)
    {
        let mut resp_ct = None;
        if let Some(hm) = resp_obj.get("headers").and_then(Value::as_object) {
            for (k, v) in hm {
                if k.trim().eq_ignore_ascii_case("content-type")
                    && let Some(vs) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                {
                    resp_ct = Some(vs.to_string());
                    break;
                }
            }
        }
        let is_bin = resp_obj
            .get("is_binary")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let body = if is_bin {
            String::new()
        } else {
            resp_obj
                .get("body")
                .and_then(Value::as_str)
                .or_else(|| resp_obj.get("body_preview").and_then(Value::as_str))
                .unwrap_or("")
                .to_string()
        };
        return Some((body, resp_ct));
    }
    Some((String::from_utf8_lossy(&bytes).into_owned(), None))
}

fn is_high_entropy_scalar_string(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 20 || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !trimmed.contains('?')
        && !trimmed.contains('=')
    {
        return false;
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    for b in trimmed.bytes() {
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        }
    }
    let classes = usize::from(has_lower) + usize::from(has_upper) + usize::from(has_digit);
    classes >= 2 && (has_digit || (has_lower && has_upper))
}

fn scan_json_scalar_features(val: &Value, depth: usize, visited: &mut usize) -> (usize, usize) {
    if depth > 12 || *visited >= 2048 {
        return (0, 0);
    }
    *visited += 1;
    match val {
        Value::Number(_) => (1, 0),
        Value::String(s) => (0, usize::from(is_high_entropy_scalar_string(s))),
        Value::Array(arr) => {
            let mut nums = 0;
            let mut ent = 0;
            for item in arr.iter().take(128) {
                let (n, e) = scan_json_scalar_features(item, depth + 1, visited);
                nums += n;
                ent += e;
            }
            (nums, ent)
        }
        Value::Object(map) => {
            let mut nums = 0;
            let mut ent = 0;
            for v in map.values().take(128) {
                let (n, e) = scan_json_scalar_features(v, depth + 1, visited);
                nums += n;
                ent += e;
            }
            (nums, ent)
        }
        Value::Null | Value::Bool(_) => (0, 0),
    }
}

fn extract_novel_json_keys_and_counts(raw_body: &str) -> (Vec<String>, usize, usize) {
    let trimmed = raw_body.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) || trimmed.len() > 512 * 1024 {
        return (Vec::new(), 0, 0);
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return (Vec::new(), 0, 0);
    };
    let mut visited = 0;
    let (numeric_count, high_entropy_count) = scan_json_scalar_features(&val, 0, &mut visited);

    let mut keys = BTreeSet::new();
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            if keys.len() < 64 {
                keys.insert(k.clone());
            }
            if k == "data" {
                if let Some(dmap) = v.as_object() {
                    for dk in dmap.keys() {
                        if keys.len() < 64 {
                            keys.insert(format!("data.{dk}"));
                        }
                    }
                } else if let Some(first_obj) = v
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(Value::as_object)
                {
                    for dk in first_obj.keys() {
                        if keys.len() < 64 {
                            keys.insert(format!("data.{dk}"));
                        }
                    }
                }
            }
        }
    }
    (
        keys.into_iter().collect(),
        numeric_count,
        high_entropy_count,
    )
}

fn compute_redacted_vault_or_fixture_hit(
    raw_body: &str,
    cur_state: &CaseState,
    vault_secrets: &[String],
) -> (bool, usize) {
    if raw_body.is_empty() {
        return (false, 0);
    }
    let mut matched = BTreeSet::new();
    for secret in vault_secrets {
        let s = secret.trim();
        if s.len() >= 6 && raw_body.contains(s) {
            matched.insert(format!("v:{}", blake3::hash(s.as_bytes()).to_hex()));
        }
    }
    for fx in cur_state.fixture_bag.active_fixtures() {
        let id_val = fx.id_value.trim();
        if id_val.len() >= 4 && raw_body.contains(id_val) {
            matched.insert(format!("f:{}", blake3::hash(id_val.as_bytes()).to_hex()));
        }
    }
    let count = matched.len();
    (count > 0, count)
}

fn build_wire_distill_input(
    store: &CaseStore,
    cur_state: &CaseState,
    norm_origin: &str,
    obs: &EndpointObservation,
    art_hash: &str,
    vault_secrets: &[String],
) -> Option<WireDistillInput> {
    let status = obs.status?;
    let (raw_body, art_ct) = extract_artifact_response_body_and_ct(store, art_hash)?;
    let canary_byte_delta = cur_state
        .origin_fault_baselines
        .get(norm_origin)
        .and_then(|sigs| sigs.iter().find(|s| s.status == status))
        .map(|sig| {
            let eff_len = if obs.body_len > 0 {
                obs.body_len
            } else {
                raw_body.len() as u64
            };
            (eff_len as i64) - (sig.body_len as i64)
        });
    let (novel_json_keys, numeric_field_count, high_entropy_field_count) =
        extract_novel_json_keys_and_counts(&raw_body);
    let vault_or_fixture_hit =
        compute_redacted_vault_or_fixture_hit(&raw_body, cur_state, vault_secrets);
    let auth_class =
        if obs.role.is_empty() || matches!(obs.role.as_str(), "none" | "anon" | "anonymous") {
            "anonymous".to_string()
        } else if is_synthetic_role(&obs.role) {
            obs.role.clone()
        } else {
            format!("authenticated:{}", obs.role)
        };

    Some(WireDistillInput {
        method: obs.method.clone(),
        path_template: obs.path_template.clone(),
        status,
        content_type: obs.content_type.clone().or(art_ct),
        business_code: obs.business_code.clone(),
        raw_body,
        canary_byte_delta,
        novel_json_keys,
        vault_or_fixture_hit,
        numeric_field_count,
        high_entropy_field_count,
        auth_class,
        credential_epoch: cur_state.credential_epoch,
    })
}

fn collect_intent_on_wire_observations(
    state: &CaseState,
    intent_id: &str,
) -> Vec<(EndpointObservation, Option<String>)> {
    let trimmed = intent_id.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut seen_hashes = BTreeSet::new();
    let mut out = Vec::new();

    for rec in state.executions.values() {
        let Some(ref obs) = rec.endpoint else {
            continue;
        };
        if !obs.on_wire {
            continue;
        }
        if rec.intent_id.as_deref() != Some(trimmed) && obs.intent_id.as_deref() != Some(trimmed) {
            continue;
        }
        let art_hash = obs
            .artifact_hash
            .clone()
            .or_else(|| rec.artifact_hashes.iter().next().cloned());
        if let Some(ref h) = art_hash {
            seen_hashes.insert(h.clone());
        }
        out.push((obs.clone(), art_hash));
    }

    for bucket in state.method_wire_index.values() {
        for obs in bucket {
            if !obs.on_wire || obs.intent_id.as_deref() != Some(trimmed) {
                continue;
            }
            if let Some(ref h) = obs.artifact_hash
                && !seen_hashes.insert(h.clone())
            {
                continue;
            }
            out.push((obs.clone(), obs.artifact_hash.clone()));
        }
    }

    out.sort_by_key(|(obs, _)| obs.observed_at_ms);
    out
}

/// Asynchronous Layer-1 System-1 untrusted wire post-worker triage (`Holmes v4.2` Stage 3):
/// - **Part A**: One-way `(origin, business_code)` `Ambiguous -> BusinessSuccess` calibration
///   (`CalibrationSource::System1Advisory`, max 1 representative per intent; NEVER writes
///   `BusinessDenied` and NEVER overrides `CanaryBlacklist` `denied_codes`).
/// - **Part B**: Positive anomaly recall boost (`AnomalyLead` pointing strictly to the full
///   `artifact_hash` when `anomaly_score >= 70`; NEVER writes `NoIssueObserved` or `Defended`).
pub(crate) async fn run_system1_wire_post_triage(
    broker: &RuntimeBroker,
    system1: &HolmesSystem1Engine,
    intent_id: &str,
) {
    if !system1.is_supported() || intent_id.trim().is_empty() {
        return;
    }
    let Ok(cur_state) = broker.store().read_arc() else {
        return;
    };
    if cur_state.operational_state != CaseOperationalState::Active {
        return;
    }

    let session_obs = collect_intent_on_wire_observations(&cur_state, intent_id);
    if session_obs.is_empty() {
        return;
    }
    let vault_secrets = broker.vault_secret_literals();
    let mut last_updated_state: Option<Arc<CaseState>> = None;

    // A. One-Way `(origin, business_code)` `Ambiguous -> BusinessSuccess` Representative Calibration
    //    (at most 1 distinct uncalibrated `(origin, business_code)` per completed worker intent).
    for (obs, maybe_hash) in &session_obs {
        let Some(st) = obs.status else {
            continue;
        };
        if !(200..300).contains(&st)
            || is_static_asset_path(&obs.path)
            || obs.signal == EndpointSignal::Soft404
            || obs.envelope_verdict != Some(EnvelopeVerdict::Ambiguous)
        {
            continue;
        }
        let Some(code) = obs
            .business_code
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty() && c.len() <= 64)
        else {
            continue;
        };
        let Some(norm_origin) = normalize_web_origin_url(&obs.origin) else {
            continue;
        };
        if let Some(cal) = cur_state.origin_envelope_calibrations.get(&norm_origin)
            && (cal.denied_codes.contains(code) || cal.success_codes.contains_key(code))
        {
            continue;
        }
        let Some(art_hash) = maybe_hash.as_deref() else {
            continue;
        };
        if !cur_state.artifacts.contains_key(art_hash)
            && cur_state
                .resolve_observation_by_artifact(art_hash)
                .is_none()
        {
            continue;
        }
        let Some(distill_input) = build_wire_distill_input(
            broker.store(),
            &cur_state,
            &norm_origin,
            obs,
            art_hash,
            &vault_secrets,
        ) else {
            continue;
        };

        let eval = system1
            .evaluate_ambiguous_envelope(&norm_origin, &distill_input)
            .await;
        // One-Way Anti-FlipJev Rule: ONLY promote calibrated high-confidence `BusinessSuccess`;
        // NEVER calibrate `BusinessDenied`!
        if eval.promote_to_business_success
            && eval.class == AmbiguousEnvelopeClass::PositiveBusinessPayload
            && eval.calibrated
            && eval.confidence.meets_high_stakes_gate(true)
            && let Ok(updated_st) = broker.store().record_origin_envelope_calibrated(
                ActorRole::Runtime,
                "system1-envelope",
                &norm_origin,
                code,
                EnvelopeVerdict::BusinessSuccess,
                CalibrationSource::System1Advisory,
                BTreeSet::from([art_hash.to_string()]),
            )
        {
            last_updated_state = Some(updated_st);
        }
        break;
    }

    // B. Positive Anomaly Recall Boost (`AnomalyLead`), skipped on `int-strike-*` / `int-cap-strike-*`
    //    to prevent recursive strike-to-strike chains.
    if !intent_id.starts_with("int-strike-")
        && !intent_id.starts_with("int-cap-strike-")
        && let Ok(latest_state) = broker.store().read_arc()
        && latest_state.operational_state == CaseOperationalState::Active
    {
        for (obs, maybe_hash) in &session_obs {
            let Some(art_hash) = maybe_hash.as_deref() else {
                continue;
            };
            if is_static_asset_path(&obs.path)
                || obs.signal == EndpointSignal::Soft404
                || latest_state.is_obs_default_outer_gate_block(obs)
                || matches!(obs.status, Some(401 | 403 | 404 | 410))
                || obs.response_envelope_deny_hint
                || latest_state.effective_obs_envelope_verdict(obs)
                    == EnvelopeVerdict::BusinessDenied
            {
                continue;
            }
            let op_key = FiveDimOperationKey::from_observation(obs, latest_state.credential_epoch);
            let surface_key = op_key.surface_label();
            let already_has_lead = latest_state.anomaly_leads.values().any(|l| {
                l.surface_key == surface_key || l.evidence_artifact_hashes.contains(art_hash)
            });
            let already_has_finding = latest_state.findings.values().any(|f| {
                f.artifact_hashes.contains(art_hash)
                    || f.instances
                        .iter()
                        .any(|inst| inst.artifact_hashes.contains(art_hash))
            });
            if already_has_lead || already_has_finding {
                continue;
            }

            let norm_origin = normalize_web_origin_url(&obs.origin)
                .unwrap_or_else(|| obs.origin.trim().to_string());
            let Some(distill_input) = build_wire_distill_input(
                broker.store(),
                &latest_state,
                &norm_origin,
                obs,
                art_hash,
                &vault_secrets,
            ) else {
                continue;
            };
            let is_interesting = distill_input.vault_or_fixture_hit.0
                || distill_input.high_entropy_field_count > 0
                || distill_input
                    .canary_byte_delta
                    .is_some_and(|d| d.abs() > 128)
                || distill_input.status >= 500;
            if !is_interesting {
                continue;
            }

            if let Some(triage) = system1.triage_wire_anomaly(&distill_input).await
                && triage.anomaly_score >= 70
            {
                let risk_area = triage
                    .suggested_risk_area
                    .as_deref()
                    .and_then(normalize_risk_area)
                    .unwrap_or("business_logic");
                let axes_suffix = if triage.suggested_axes.is_empty() {
                    String::new()
                } else {
                    let labels: Vec<String> = triage
                        .suggested_axes
                        .iter()
                        .map(|a| format!("{a:?}"))
                        .collect();
                    format!(" [axes: {}]", labels.join(", "))
                };
                let lead_id = format!(
                    "lead-s1-{}-r{}",
                    &blake3::hash(format!("{surface_key}:{art_hash}").as_bytes())
                        .to_hex()
                        .as_str()[..10],
                    latest_state.revision
                );
                let lead = AnomalyLead {
                    id: lead_id,
                    kind: AnomalyLeadKind::HypothesisDriven,
                    surface_key: surface_key.clone(),
                    summary: format!(
                        "System-1 positive wire anomaly recall (score={}, risk={}{} — inspect full raw artifact:{})",
                        triage.anomaly_score, risk_area, axes_suffix, art_hash
                    ),
                    setup_chain: Vec::new(),
                    active_role: (!is_synthetic_role(&obs.role)).then(|| obs.role.clone()),
                    evidence_artifact_hashes: BTreeSet::from([art_hash.to_string()]),
                    response_skeleton_hash: format!("s1-{}", &art_hash[..art_hash.len().min(16)]),
                    root_cause_prefix: format!("{surface_key}#{risk_area}"),
                    suggested_profile: SurfaceProfile::HttpCore,
                    observed_status: obs.status,
                    risk_area: Some(risk_area.to_string()),
                    resolved: false,
                    recorded_at_revision: latest_state.revision,
                    spawned_intent_id: None,
                };
                if let Ok(updated_st) =
                    broker
                        .store()
                        .record_anomaly_lead(ActorRole::Runtime, "system1-anomaly", lead)
                {
                    last_updated_state = Some(updated_st);
                }
            }
            break;
        }
    }

    if let Some(st) = last_updated_state {
        let _ = broker.events().send(RuntimeEvent::CaseUpdated {
            case_id: st.case_id.clone(),
            revision: st.revision,
        });
    }
}

impl GraphReactor {
    /// Asynchronous Layer-1 System-1 untrusted wire post-worker triage (`Holmes v4.2` Stage 3).
    pub async fn run_system1_wire_post_triage(
        broker: &RuntimeBroker,
        system1: &HolmesSystem1Engine,
        intent_id: &str,
    ) {
        run_system1_wire_post_triage(broker, system1, intent_id).await;
    }

    pub(super) fn apply_triage_plan(&self, plan: TriageSynthesisPlan) {
        let mut last_updated_state: Option<Arc<holmes_kernel::CaseState>> = None;
        for edge in plan.blocked_edges_to_upsert {
            match self.broker.store().upsert_blocked_edge(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                edge,
            ) {
                Ok(st) => last_updated_state = Some(st),
                Err(err) => {
                    tracing::warn!(error = %err, "anomaly-triage: upsert_blocked_edge failed");
                }
            }
        }
        let mut failed_intent_ids: std::collections::BTreeSet<String> =
            std::collections::BTreeSet::new();
        for intent in plan.intents_to_upsert {
            let intent_id = intent.id.clone();
            match self.broker.store().upsert_intent(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                intent,
            ) {
                Ok(st) => last_updated_state = Some(st),
                Err(err) => {
                    tracing::warn!(
                        intent_id = %intent_id,
                        error = %err,
                        "anomaly-triage: upsert_intent failed; quarantining dependent anomaly leads to prevent E8 spin"
                    );
                    failed_intent_ids.insert(intent_id);
                }
            }
        }
        for mut lead in plan.resolved_leads {
            if lead
                .spawned_intent_id
                .as_ref()
                .is_some_and(|sid| failed_intent_ids.contains(sid))
            {
                lead.spawned_intent_id = None;
                lead.resolved = true;
            }
            match self.broker.store().record_anomaly_lead(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                lead,
            ) {
                Ok(st) => last_updated_state = Some(st),
                Err(err) => {
                    tracing::warn!(error = %err, "anomaly-triage: record_anomaly_lead failed");
                }
            }
        }
        if let Some(st) = last_updated_state {
            let _ = self
                .broker
                .events()
                .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                    case_id: st.case_id.clone(),
                    revision: st.revision,
                });
        }
    }

    pub(super) fn run_post_worker_zero_token_triage(
        &self,
        intent_id: &str,
        _intent_kind: holmes_kernel::IntentKind,
    ) {
        if let Ok(st) = self.broker.store().read_arc() {
            if st.has_repo_target() {
                self.broker.flush_whitebox_coverage();
            }
            if st.is_pure_whitebox() {
                return;
            }
        }
        let _ = self.broker.apply_session_wire_footprint(
            holmes_kernel::ActorRole::Runtime,
            "wire-footprint",
            intent_id,
        );
        // Prevent recursive `int-strike-* -> int-strike-*` chains while allowing `ModuleMap`,
        // `Explore`, `Chain`, and Lead/Strategist-authored `DeepStrike` intents to promote
        // unresolved `anomaly_leads` and backend `error_oracles` (`v4.1.1`).
        if intent_id.starts_with("int-strike-") || intent_id.starts_with("int-cap-strike-") {
            return;
        }
        let footprint = self.broker.extract_session_wire_footprint(intent_id).ok();
        let Ok(cur_state) = self.broker.store().read_arc() else {
            return;
        };
        let mut plan = plan_post_worker_anomaly_triage(&cur_state, footprint.as_ref());
        defer_band3_anomaly_strikes_when_queue_full(&cur_state, &mut plan);
        if !plan.intents_to_upsert.is_empty()
            || !plan.blocked_edges_to_upsert.is_empty()
            || !plan.resolved_leads.is_empty()
        {
            self.apply_triage_plan(plan);
        }
    }

    pub(super) async fn run_post_worker_triage(
        &self,
        intent_id: &str,
        intent_kind: holmes_kernel::IntentKind,
    ) {
        if !self.system1.is_supported() {
            self.run_post_worker_zero_token_triage(intent_id, intent_kind);
            return;
        }
        if let Ok(st) = self.broker.store().read_arc() {
            if st.has_repo_target() {
                self.broker.flush_whitebox_coverage();
            }
            if st.is_pure_whitebox() {
                return;
            }
        }
        let _ = self.broker.apply_session_wire_footprint(
            ActorRole::Runtime,
            "wire-footprint",
            intent_id,
        );
        run_system1_wire_post_triage(&self.broker, &self.system1, intent_id).await;
        if intent_id.starts_with("int-strike-") || intent_id.starts_with("int-cap-strike-") {
            return;
        }
        let footprint = self.broker.extract_session_wire_footprint(intent_id).ok();
        let Ok(cur_state) = self.broker.store().read_arc() else {
            return;
        };
        let mut plan = plan_post_worker_anomaly_triage(&cur_state, footprint.as_ref());
        defer_band3_anomaly_strikes_when_queue_full(&cur_state, &mut plan);
        if !plan.intents_to_upsert.is_empty()
            || !plan.blocked_edges_to_upsert.is_empty()
            || !plan.resolved_leads.is_empty()
        {
            self.apply_triage_plan(plan);
        }
    }

    pub(super) async fn handle_task_completed(
        &mut self,
        outcome: GraphTaskOutcome,
        tag: Option<InflightTaskTag>,
    ) {
        match outcome {
            GraphTaskOutcome::Lead(mut out) => {
                self.inflight.lead_busy = false;
                if out.reset_auto_wakeups {
                    self.cursors.lead_auto_wakeups_this_cycle = 0;
                }
                if out.ran_llm_turn {
                    self.last_lead_turn_finished_at = Instant::now();
                    if let Ok(st) = self.broker.store().read_arc() {
                        let (b, br) = compute_lead_signatures(&st);
                        self.cursors.lead_blocked_sig = b;
                        self.cursors.lead_breakthrough_sig = br;
                    }
                }
                self.flush_cursors_async();

                // Extract any unconsumed operator chats (`R3`, `F1`, `G1`, `G-2`) under a short sync lock,
                // rolling back any dangling unconsumed `User` prompt from `out.session.history`.
                let (mut leftover, rollback_hist_idx): (Vec<String>, Option<usize>) = match tag {
                    Some(InflightTaskTag::Lead { uncommitted_chats }) => {
                        let taken = std::mem::take(
                            &mut *uncommitted_chats.lock().unwrap_or_else(|e| e.into_inner()),
                        );
                        let mut first_idx: Option<usize> = None;
                        let mut unconsumed = Vec::new();
                        for c in taken {
                            if !c.consumed_by_llm {
                                if first_idx.is_none() {
                                    first_idx = c.history_msg_index;
                                }
                                unconsumed.push(c.text);
                            }
                        }
                        (unconsumed, first_idx)
                    }
                    _ => (Vec::new(), None),
                };
                if let Some(h_idx) = rollback_hist_idx
                    && h_idx <= out.session.history.len()
                {
                    out.session.history.truncate(h_idx);
                }

                if !out.ended_with_llm_error && !out.ended_with_empty_exhausted {
                    self.lead_panic_streak = 0;
                    self.lead_llm_error_streak = 0;
                    self.lead_replay_backoff_until = None;
                    for msg in leftover.into_iter().rev() {
                        self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                        self.lead_overflow_chats.push_front(msg);
                    }
                } else if out.ended_with_empty_exhausted {
                    if !leftover.is_empty() {
                        for msg in leftover.into_iter().rev() {
                            self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                            self.lead_overflow_chats.push_front(msg);
                        }
                        self.lead_replay_backoff_until =
                            Some(tokio::time::Instant::now() + Duration::from_secs(5));
                    }
                } else if out.ended_with_llm_error && !leftover.is_empty() {
                    // `G1`: Increment `lead_llm_error_streak` ONLY when `leftover` is non-empty!
                    self.lead_llm_error_streak = self.lead_llm_error_streak.saturating_add(1);
                    if self.lead_llm_error_streak < 3 {
                        let delay_secs = (5u64 << (self.lead_llm_error_streak - 1)).min(60);
                        for msg in leftover.into_iter().rev() {
                            self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                            self.lead_overflow_chats.push_front(msg);
                        }
                        self.lead_replay_backoff_until =
                            Some(tokio::time::Instant::now() + Duration::from_secs(delay_secs));
                    } else {
                        let dropped = leftover.remove(0);
                        let preview: String = dropped.chars().take(120).collect();
                        record_system_reply(
                            &self.broker,
                            format!(
                                "⚠ **[Lead 消息重试熔断]** 操作员消息 `{preview}` 连续 3 次遭遇 LLM 接口错误，已跳过该条消息以防无限重试热循环。"
                            ),
                        );
                        self.lead_llm_error_streak = 0;
                        if !leftover.is_empty() {
                            for msg in leftover.into_iter().rev() {
                                self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                                self.lead_overflow_chats.push_front(msg);
                            }
                            self.lead_replay_backoff_until =
                                Some(tokio::time::Instant::now() + Duration::from_secs(30));
                        } else {
                            self.lead_replay_backoff_until = None;
                        }
                    }
                }

                // Drain queued chat/steer according to `cur_op_state` & `lead_replay_backoff_until` (`F1`).
                let cur_op_state = self
                    .broker
                    .store()
                    .read_arc()
                    .map(|s| s.operational_state)
                    .unwrap_or(CaseOperationalState::Active);
                if cur_op_state == CaseOperationalState::Stopped {
                    while let Some(chat) = out.session.try_recv_chat() {
                        if chat == RESUME_SIGNAL_TOKEN {
                            self.resume_pending.store(false, Ordering::SeqCst);
                        }
                        self.dec_lead_inflight();
                    }
                    while let Some(overflow) = self.lead_overflow_chats.pop_front() {
                        if overflow == RESUME_SIGNAL_TOKEN {
                            self.resume_pending.store(false, Ordering::SeqCst);
                        }
                        self.dec_lead_inflight();
                    }
                    while out.session.try_recv_steer().is_some() {}
                    self.lead_panic_streak = 0;
                    self.lead_llm_error_streak = 0;
                    self.lead_replay_backoff_until = None;
                    self.lead_session = Some(out.session);
                } else {
                    let backoff_active = self
                        .lead_replay_backoff_until
                        .is_some_and(|due| tokio::time::Instant::now() < due);
                    if cur_op_state == CaseOperationalState::Active && !backoff_active {
                        let mut next_queued: Option<(String, bool)> = None;
                        // Pop `lead_overflow_chats` FIRST so batch-head ordering stays strictly FIFO!
                        if let Some(overflow) = self.lead_overflow_chats.pop_front() {
                            if overflow == RESUME_SIGNAL_TOKEN {
                                self.resume_pending.store(false, Ordering::SeqCst);
                            }
                            next_queued = Some((overflow, false));
                        }
                        if next_queued.is_none()
                            && let Some(chat) = out.session.try_recv_chat()
                        {
                            if chat == RESUME_SIGNAL_TOKEN {
                                self.resume_pending.store(false, Ordering::SeqCst);
                            }
                            next_queued = Some((chat, false));
                        }
                        if next_queued.is_none()
                            && let Some(steer) = out.session.try_recv_steer()
                        {
                            self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                            next_queued = Some((format!("[OPERATOR STEERING] {steer}"), false));
                        }
                        self.lead_session = Some(out.session);
                        if let Some((msg, is_auto)) = next_queued {
                            let rev = self.broker.store().current_revision();
                            self.dispatch_lead(msg, is_auto, "cmd:queued", rev);
                        }
                    } else {
                        self.lead_session = Some(out.session);
                    }
                }
            }
            GraphTaskOutcome::Worker(out) => {
                self.inflight.busy_workers.remove(&out.worker_id);
                self.inflight.active_worker_intents.remove(&out.worker_id);
                if let Some(sb) = out.sticky_branch {
                    self.worker_sticky.insert(out.worker_id.clone(), sb);
                } else {
                    self.worker_sticky.remove(&out.worker_id);
                }
                self.worker_consecutive_errors
                    .insert(out.worker_id.clone(), out.consecutive_errors);
                if let Some(backoff) = out.backoff {
                    self.worker_backoff_until
                        .insert(out.worker_id, tokio::time::Instant::now() + backoff);
                } else {
                    self.worker_backoff_until.remove(&out.worker_id);
                }
                self.maybe_drain_excess_idle_workers().await;
                if !*self.cancel_rx.borrow()
                    && self.config.mission_mode != Some(holmes_kernel::MissionMode::Solo)
                {
                    if self.system1.is_supported() {
                        self.run_post_worker_triage(&out.intent_id, out.intent_kind)
                            .await;
                    } else {
                        self.run_post_worker_zero_token_triage(&out.intent_id, out.intent_kind);
                    }
                    self.maybe_spawn_whitebox_exhausted_continuation(&out.intent_id);
                }
            }
            GraphTaskOutcome::Strategist(out) => {
                self.inflight.strategist_busy = false;
                let mut flush_needed = self.cursors_dirty;
                if let Some(pre_open) = self.pivot_pre_open_intents.take()
                    && let Ok(st) = self.broker.store().read_arc()
                {
                    let pre_rev = self.cursors.last_metacognitive_pivot_rev;
                    let spawned: BTreeSet<String> = st
                        .intents
                        .values()
                        .filter(|i| {
                            i.status == IntentStatus::Open
                                && (!pre_open.contains(&i.id)
                                    || (i.updated_at_revision > pre_rev
                                        && i.escalation_tier >= 2
                                        && matches!(
                                            i.kind,
                                            holmes_kernel::IntentKind::DeepDive
                                                | holmes_kernel::IntentKind::Chain
                                        )))
                        })
                        .map(|i| i.id.clone())
                        .collect();
                    self.cursors.pivot_spawned_intent_ids = spawned;
                    flush_needed = true;
                }
                if out.call_succeeded {
                    self.consecutive_strat_errors = 0;
                    self.strategist_error_backoff_until = None;
                    self.cached_recon_len = Some((out.post_rev, out.post_recon_len));
                    self.cursors.strategist_last_rev = out.post_rev;
                    self.cursors.strategist_last_goal_rev = out.post_rev;
                    self.cursors.strategist_last_prim_count = out.post_prim_count;
                    self.cursors.strategist_seen_op_msgs = out.post_op_msgs;
                    self.last_completion_gate_op_cursor =
                        self.last_completion_gate_op_cursor.max(out.post_op_msgs);
                    self.cursors.strategist_cog_sig = out.post_cog_sig;
                    self.cursors.strategist_recon_len = out.post_recon_len;
                    self.cursors.last_architect_credential_epoch = self
                        .cursors
                        .last_architect_credential_epoch
                        .max(out.compiled_credential_epoch);
                    self.cursors.last_architect_internal_candidates_count = self
                        .cursors
                        .last_architect_internal_candidates_count
                        .max(out.compiled_internal_candidates_count);
                    self.cursors.last_module_batch_drained_count = self
                        .cursors
                        .last_module_batch_drained_count
                        .max(out.compiled_settled_module_maps);
                    self.last_strategist_run_at = Instant::now();
                    flush_needed = true;
                } else if !*self.cancel_rx.borrow() {
                    self.consecutive_strat_errors = self.consecutive_strat_errors.saturating_add(1);
                    if self.consecutive_strat_errors == 2
                        && let Some(ref err_msg) = out.last_err
                    {
                        record_system_reply(
                            &self.broker,
                            format!(
                                "⚠ Async Strategist failed twice consecutively ({err_msg}); retrying with backoff."
                            ),
                        );
                    }
                    let backoff_secs = (4u64 << self.consecutive_strat_errors.min(4)).min(60);
                    self.strategist_error_backoff_until =
                        Some(tokio::time::Instant::now() + Duration::from_secs(backoff_secs));
                }
                if flush_needed {
                    self.flush_cursors_async();
                }
            }
            GraphTaskOutcome::Verifier { key } => {
                self.inflight.active_verifiers.remove(&key);
                if let Ok(st) = self.broker.store().read_arc() {
                    // `v4.6.8`: Clear unfulfilled `dispatched_verifier_specs` token if this verifier
                    // task exited without recording a receipt matching the dispatched token (e.g.
                    // aborted/early-returned), preventing permanent `ver=0:none` starvation.
                    if let Some(dispatched_tok) = self.cursors.dispatched_verifier_specs.get(&key) {
                        let receipt_committed =
                            crate::graph::reactor::verifier_dispatch_token_fulfilled(
                                &st,
                                &key,
                                dispatched_tok,
                            );
                        if !receipt_committed {
                            self.cursors.dispatched_verifier_specs.remove(&key);
                            self.mark_cursors_dirty();
                        }
                    }
                    let retry_backoff_ms: Option<u64> = if let Some((fid, iid)) = key.split_once('#')
                    {
                        st.findings.get(fid).and_then(|f| {
                            let inst = f.instances.iter().find(|inst| inst.id == iid)?;
                            if let Some((_, sh)) = f
                                .instances_needing_verification()
                                .into_iter()
                                .find(|(id, _)| id == iid)
                                && crate::graph::triggers::inconclusive_receipt_count_for_spec(
                                    &inst.verifications,
                                    &sh,
                                ) == 1
                            {
                                return Some(
                                    crate::graph::triggers::VERIFIER_INCONCLUSIVE_RETRY_BACKOFF_MS,
                                );
                            }
                            if inst.status == holmes_kernel::InstanceVerificationStatus::Unverified
                                && let Some(ref ispec) = inst.verification
                                && crate::graph::triggers::pending_review_recoverable_for_spec(
                                    ispec,
                                    &inst.verifications,
                                    &ispec.canonical_hash(),
                                )
                                .is_some()
                            {
                                return Some(
                                    crate::graph::triggers::VERIFIER_PENDING_REVIEW_RECOVERY_BACKOFF_MS,
                                );
                            }
                            None
                        })
                    } else {
                        st.findings.get(&key).and_then(|f| {
                            if let Some(sh) = f.needs_verification_for_current_spec()
                                && crate::graph::triggers::inconclusive_receipt_count_for_spec(
                                    &f.verifications,
                                    &sh,
                                ) == 1
                            {
                                return Some(
                                    crate::graph::triggers::VERIFIER_INCONCLUSIVE_RETRY_BACKOFF_MS,
                                );
                            }
                            if f.status == holmes_kernel::FindingStatus::Candidate
                                && crate::graph::triggers::pending_review_recoverable_for_spec(
                                    &f.verification,
                                    &f.verifications,
                                    &f.verification.canonical_hash(),
                                )
                                .is_some()
                            {
                                return Some(
                                    crate::graph::triggers::VERIFIER_PENDING_REVIEW_RECOVERY_BACKOFF_MS,
                                );
                            }
                            None
                        })
                    };
                    if let Some(backoff_ms) = retry_backoff_ms {
                        let due_ms = crate::graph::nodes::now_ms().saturating_add(backoff_ms);
                        self.cursors
                            .verifier_retry_not_before_ms
                            .insert(key.clone(), due_ms);
                        self.mark_cursors_dirty();
                        let broker_wake = self.broker.clone();
                        let cancel_wake = self.cancel_rx.clone();
                        let case_id = st.case_id.clone();
                        let rev = st.revision;
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                            if !*cancel_wake.borrow() {
                                let _ = broker_wake.events().send(
                                    holmes_runtime::RuntimeEvent::CaseUpdated {
                                        case_id,
                                        revision: rev,
                                    },
                                );
                            }
                        });
                    }
                    // `v4.6.9`: Post-verifier deterministic lifecycle closure on top-level findings:
                    // 1. Auto-archive substantively falsified Candidates (`[tier2_blind_judge=falsified]`
                    //    without repair_hint, or >= 2 failed verifications) to `Rejected`.
                    // 2. Escalate transport circuit-broken findings (2 consecutive transport failures)
                    //    and exhausted `Tier1ReplayedPendingReview` findings to Operator Action Inbox.
                    if !key.contains('#')
                        && let Some(f) = st.findings.get(&key)
                    {
                        if let Some(reason) =
                            crate::graph::triggers::should_auto_archive_falsified_candidate(f)
                        {
                            let patch = holmes_kernel::FindingCurationPatch {
                                finding_id: f.id.clone(),
                                archive_reason: Some(reason),
                                ..Default::default()
                            };
                            if let Ok(next_st) = self.broker.store().curate_finding_cas(
                                st.revision,
                                ActorRole::Curator,
                                "reactor-falsified-gc",
                                patch,
                            ) {
                                let _ = self.broker.events().send(
                                    holmes_runtime::RuntimeEvent::CaseUpdated {
                                        case_id: next_st.case_id.clone(),
                                        revision: next_st.revision,
                                    },
                                );
                            }
                        } else if f.status == holmes_kernel::FindingStatus::Candidate {
                            let sh = f.verification.canonical_hash();
                            let transport_cnt =
                                crate::graph::triggers::consecutive_transport_inconclusive_count_for_spec(
                                    &f.verifications,
                                    &sh,
                                );
                            let pr_cnt =
                                crate::graph::triggers::pending_review_judge_error_count_for_spec(
                                    &f.verifications,
                                    &sh,
                                );
                            if transport_cnt
                                == crate::graph::triggers::VERIFIER_TRANSPORT_CIRCUIT_BREAKER_THRESHOLD
                            {
                                let orig = holmes_kernel::extract_single_finding_origin(f)
                                    .unwrap_or_else(|| f.target.clone());
                                let h12 = blake3::hash(orig.as_bytes()).to_hex()[..12].to_string();
                                let item = holmes_kernel::OperatorActionItem {
                                    id: format!("opact-egress-{h12}"),
                                    dedup_key: format!("verifier-egress-{h12}"),
                                    kind: holmes_kernel::OperatorActionKind::ContextOrFileDelivery {
                                        target: orig.clone(),
                                        question_or_file_spec: format!(
                                            "Verifier replay to `{orig}` failed {transport_cnt} times with transport errors (VPN/proxy/target unreachable). Restore connectivity and confirm to resume verification for `{}`.",
                                            f.id
                                        ),
                                        target_workspace_path: None,
                                    },
                                    priority: holmes_kernel::OperatorActionPriority::High,
                                    title: format!("恢复验证目标网络连通性：{orig}"),
                                    why_blocked: format!(
                                        "独立 Verifier 重放 `{}` 时连续 {transport_cnt} 次遭遇传输层连接失败，已熔断自动重试。",
                                        f.id
                                    ),
                                    expected_unlock_value: format!(
                                        "恢复连通性或调整全局上游代理后，立即复验 `{}` 等挂起候选漏洞。",
                                        f.id
                                    ),
                                    instructions: vec![
                                        format!("确认本机 VPN / 上游代理可访问 `{orig}`"),
                                        "点击确认后重新触发独立复现验证".into(),
                                    ],
                                    blocked_intent_ids: std::collections::BTreeSet::new(),
                                    blocked_goal_ids: std::collections::BTreeSet::new(),
                                    blocked_gap_ids: std::collections::BTreeSet::new(),
                                    evidence_artifact_hashes: std::collections::BTreeSet::new(),
                                    verify_spec:
                                        holmes_kernel::OperatorActionVerifySpec::ContextAcceptedImmediate,
                                    status: holmes_kernel::OperatorActionStatus::Open,
                                    submission: None,
                                    verification_history: Vec::new(),
                                    granted_primitive_ids: std::collections::BTreeSet::new(),
                                    unparked_intent_ids: std::collections::BTreeSet::new(),
                                    close_or_expiry_reason: None,
                                    created_by: "reactor-verifier-breaker".into(),
                                    created_at_revision: 0,
                                    updated_at_revision: 0,
                                };
                                let _ = self.broker.store().upsert_operator_action(
                                    ActorRole::Runtime,
                                    "reactor-verifier-breaker",
                                    item,
                                );
                            } else if pr_cnt
                                > crate::graph::triggers::MAX_PENDING_REVIEW_RECOVERY_RETRIES
                            {
                                let h12 = blake3::hash(f.id.as_bytes()).to_hex()[..12].to_string();
                                let item = holmes_kernel::OperatorActionItem {
                                    id: format!("opact-judge-{h12}"),
                                    dedup_key: format!("judge-review-{h12}"),
                                    kind: holmes_kernel::OperatorActionKind::ContextOrFileDelivery {
                                        target: holmes_kernel::clip_unicode_chars(&f.target, 200),
                                        question_or_file_spec: format!(
                                            "Finding `{}` passed Tier-1 replay/slice verification but Tier-2 Blind Judge errored/timed out {pr_cnt} times. Please manually review and Sign or Reject.",
                                            f.id
                                        ),
                                        target_workspace_path: None,
                                    },
                                    priority: holmes_kernel::OperatorActionPriority::Medium,
                                    title: format!("人工复核盲审超时候选漏洞：{}", f.id),
                                    why_blocked: format!(
                                        "候选漏洞 `{}` 已通过 Tier-1 切片/重放校验，但 Tier-2 盲审连续 {pr_cnt} 次超时/异常，已停止自动重试。",
                                        f.id
                                    ),
                                    expected_unlock_value: format!(
                                        "人工审阅证据后直接签收或驳回 `{}`，完成案件收口。",
                                        f.id
                                    ),
                                    instructions: vec![
                                        format!("在漏洞面板查看 `{}` 的 Tier-1 证据切片与上下文", f.id),
                                        "确认有效请直接签收，误报请驳回".into(),
                                    ],
                                    blocked_intent_ids: std::collections::BTreeSet::new(),
                                    blocked_goal_ids: std::collections::BTreeSet::new(),
                                    blocked_gap_ids: std::collections::BTreeSet::new(),
                                    evidence_artifact_hashes: std::collections::BTreeSet::new(),
                                    verify_spec:
                                        holmes_kernel::OperatorActionVerifySpec::ContextAcceptedImmediate,
                                    status: holmes_kernel::OperatorActionStatus::Open,
                                    submission: None,
                                    verification_history: Vec::new(),
                                    granted_primitive_ids: std::collections::BTreeSet::new(),
                                    unparked_intent_ids: std::collections::BTreeSet::new(),
                                    close_or_expiry_reason: None,
                                    created_by: "reactor-judge-escalation".into(),
                                    created_at_revision: 0,
                                    updated_at_revision: 0,
                                };
                                let _ = self.broker.store().upsert_operator_action(
                                    ActorRole::Runtime,
                                    "reactor-judge-escalation",
                                    item,
                                );
                            }
                        }
                    }
                }
            }
            GraphTaskOutcome::Curator { res, mode } => {
                self.handle_curator_completion(mode, res);
            }
            GraphTaskOutcome::Critic => {
                self.inflight.critic_busy = false;
            }
            NodeCompletion::PerimeterReflex { origin } => {
                self.e74_inflight_origins.remove(&origin);
            }
            NodeCompletion::CandidateCapVerify { primitive_id } => {
                self.e74_inflight_candidates.remove(&primitive_id);
            }
            NodeCompletion::OperatorActionVerify { action_id, passed } => {
                self.active_opact_verifiers.remove(&action_id);
                if passed {
                    self.reset_completion_gate_cycle();
                }
            }
            NodeCompletion::EstateProjected { projected_rev } => {
                self.inflight.estate_busy = false;
                self.sqlite_sync_busy = false;
                if let Some(rev) = projected_rev {
                    self.cursors.last_estate_projected_rev =
                        self.cursors.last_estate_projected_rev.max(rev);
                    self.estate_checked_rev = self.estate_checked_rev.max(rev);
                    self.flush_cursors_async();
                    if self.config.enable_swarm {
                        let spawned_e75 =
                            crate::graph::triggers::run_e75_estate_chain_synthesizer(&self.broker);
                        if !spawned_e75.is_empty() {
                            self.emit_dispatch_trace(
                                "E7.5:estate_chain_synthesizer",
                                "estate_chain_synthesizer",
                                rev,
                            );
                            if let Ok(s) = self.broker.store().read_arc() {
                                self.last_e75_synthesized_rev =
                                    self.last_e75_synthesized_rev.max(s.revision);
                            }
                        }
                    }
                } else {
                    self.estate_checked_rev = self.cursors.last_estate_projected_rev;
                    self.estate_pending_from_rev = Some(self.cursors.last_estate_projected_rev);
                    self.estate_debounce_deadline = Some(
                        tokio::time::Instant::now()
                            + crate::graph::triggers::ESTATE_PROJECTION_DEBOUNCE,
                    );
                }
            }
        }
    }

    pub(crate) fn handle_curator_completion(
        &mut self,
        mode: CuratorMode,
        res: crate::Result<CuratorRunSummary>,
    ) {
        self.inflight.curator_busy = false;
        self.curator_busy_atomic.store(false, Ordering::SeqCst);
        let case_active = !*self.cancel_rx.borrow()
            && self
                .broker
                .store()
                .read_arc()
                .ok()
                .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
        let aborted_by_pause_or_cancel = !case_active
            || match &res {
                Ok(sum) => sum.aborted_by_pause_or_cancel,
                Err(e) => {
                    let msg = e.to_string();
                    msg.contains("aborted because Case operational_state")
                        || msg.contains("cancelled on mission stop")
                }
            };

        match mode {
            CuratorMode::UrgentSpecRepair { repair_triggers } => {
                if !aborted_by_pause_or_cancel {
                    let repair_succeeded = res
                        .as_ref()
                        .is_ok_and(|sum| !sum.had_batch_errors && sum.updated_count > 0);
                    if repair_succeeded {
                        for (fid, ver_cnt) in &repair_triggers {
                            let next = self
                                .cursors
                                .auto_repair_counts
                                .get(fid)
                                .copied()
                                .unwrap_or(0)
                                .saturating_add(1);
                            self.cursors.auto_repair_counts.insert(fid.clone(), next);
                            self.cursors
                                .last_repaired_ver_counts
                                .insert(fid.clone(), *ver_cnt);
                            self.cursors.spec_repair_error_counts.remove(fid);
                            self.cursors.spec_repair_backoff_until_ms.remove(fid);
                        }
                        if let Ok(mut g) = self.shared_auto_repair_counts.lock() {
                            *g = self.cursors.auto_repair_counts.clone();
                        }
                    } else {
                        let err_note = match &res {
                            Ok(_) => "未生成有效 verification 规约补丁".to_string(),
                            Err(e) => e.to_string(),
                        };
                        let mut exhausted_ids = Vec::new();
                        let due_ms = crate::graph::nodes::now_ms().saturating_add(
                            crate::graph::triggers::verify_curate::SPEC_REPAIR_ERROR_BACKOFF_MS,
                        );
                        for (fid, ver_cnt) in &repair_triggers {
                            let errs = self
                                .cursors
                                .spec_repair_error_counts
                                .get(fid)
                                .copied()
                                .unwrap_or(0)
                                .saturating_add(1);
                            if errs
                                >= crate::graph::triggers::verify_curate::MAX_SPEC_REPAIR_CONSECUTIVE_ERRORS
                            {
                                self.cursors.spec_repair_error_counts.remove(fid);
                                self.cursors.spec_repair_backoff_until_ms.remove(fid);
                                self.cursors
                                    .last_repaired_ver_counts
                                    .insert(fid.clone(), *ver_cnt);
                                exhausted_ids.push(fid.clone());
                            } else {
                                self.cursors
                                    .spec_repair_error_counts
                                    .insert(fid.clone(), errs);
                                self.cursors
                                    .spec_repair_backoff_until_ms
                                    .insert(fid.clone(), due_ms);
                            }
                        }
                        if !exhausted_ids.is_empty() {
                            record_system_reply(
                                &self.broker,
                                format!(
                                    "⚠ **[Spec-Repair 自动修补止损]** 候选漏洞 `{}` 连续 2 次规约修补未收敛（{}），已暂停对该轮回执的自动修补并保留待收尾 E6 / 人工复核。",
                                    exhausted_ids.join(", "),
                                    err_note
                                ),
                            );
                        }
                    }
                }
            }
            CuratorMode::ActiveVerifiedMerge | CuratorMode::DrainAuto { .. } => {
                if !aborted_by_pause_or_cancel {
                    let trigger_rev_opt = match mode {
                        CuratorMode::DrainAuto { trigger_rev } => Some(trigger_rev),
                        _ => None,
                    };
                    let now_epoch_ms = crate::graph::nodes::now_ms();
                    match &res {
                        Ok(sum) if !sum.had_batch_errors => {
                            self.cursors.curator_error_count = 0;
                            self.cursors.curator_backoff_until_ms = None;
                            self.cursors.last_curator_finished_ms = now_epoch_ms;
                            self.cursors.curator_runs_done += 1;
                            self.curator_watermark_dirty = true;
                            if let Some(trigger_rev) = trigger_rev_opt {
                                let post_max_rev = self
                                    .broker
                                    .store()
                                    .read_arc()
                                    .ok()
                                    .map(|s| max_case_finding_or_instance_rev(&s))
                                    .unwrap_or(trigger_rev);
                                self.cursors.last_curated_finding_rev = self
                                    .cursors
                                    .last_curated_finding_rev
                                    .max(trigger_rev)
                                    .max(post_max_rev);
                            }
                        }
                        _ => {
                            if let Ok(sum) = &res
                                && sum.updated_count + sum.merged_count + sum.archived_count > 0
                            {
                                self.cursors.curator_runs_done += 1;
                                self.curator_watermark_dirty = true;
                            }
                            let errs = self.cursors.curator_error_count.saturating_add(1);
                            if errs
                                < crate::graph::triggers::verify_curate::MAX_AUTO_CURATOR_CONSECUTIVE_ERRORS
                            {
                                self.cursors.curator_error_count = errs;
                                self.cursors.curator_backoff_until_ms = Some(
                                    now_epoch_ms.saturating_add(
                                        crate::graph::triggers::verify_curate::AUTO_CURATOR_ERROR_BACKOFF_MS,
                                    ),
                                );
                            } else {
                                let err_note = match &res {
                                    Ok(_) => "部分批次存在 LLM / 校验错误".to_string(),
                                    Err(e) => e.to_string(),
                                };
                                self.cursors.curator_error_count = 0;
                                self.cursors.curator_backoff_until_ms = None;
                                self.cursors.last_curator_finished_ms = now_epoch_ms;
                                self.cursors.curator_runs_done =
                                    crate::graph::triggers::MAX_AUTO_CURATOR_RUNS_PER_MISSION;
                                self.curator_watermark_dirty = true;
                                record_system_reply(
                                    &self.broker,
                                    format!(
                                        "⚠ **[Auto-Curator 自动编审熔断]** 自动编审连续 2 次失败（{err_note}），已跳过本轮自动归并以放行完成审计。"
                                    ),
                                );
                            }
                        }
                    }
                }
            }
            CuratorMode::Manual => {
                if let Ok(ref sum) = res
                    && !sum.aborted_by_pause_or_cancel
                {
                    self.cursors.last_curator_finished_ms = crate::graph::nodes::now_ms();
                }
            }
        }
        self.flush_cursors_async();
    }

    pub(super) async fn handle_task_panicked(
        &mut self,
        tag: Option<InflightTaskTag>,
        panic_msg: &str,
    ) {
        let Some(tag) = tag else {
            return;
        };
        match tag {
            InflightTaskTag::Lead { uncommitted_chats } => {
                self.inflight.lead_busy = false;
                self.lead_checkpoint_timer = None;
                self.last_lead_turn_finished_at = Instant::now();
                self.resume_pending.store(false, Ordering::SeqCst);

                let mut new_session = LeadSession::new_shared(
                    &self.broker,
                    &self.executor,
                    &self.config,
                    Arc::clone(&self.shared_lead_chat_rx),
                    Arc::clone(&self.shared_lead_steer_rx),
                );
                new_session.has_engaged = true;
                self.lead_session = Some(new_session);

                // Extract uncommitted chats synchronously and drop MutexGuard BEFORE any `.await` (`R4`).
                let mut recovered: Vec<String> = {
                    let taken = std::mem::take(
                        &mut *uncommitted_chats.lock().unwrap_or_else(|e| e.into_inner()),
                    );
                    taken.into_iter().map(|c| c.text).collect()
                };

                if recovered.is_empty() {
                    self.lead_panic_streak = 0;
                    record_system_reply(
                        &self.broker,
                        format!(
                            "⚠ **[Lead 会话自动恢复]** Lead 任务异常中止（{panic_msg}），已原地重建会话。"
                        ),
                    );
                } else if self.lead_panic_streak == 0 {
                    self.lead_panic_streak = 1;
                    for msg in recovered.into_iter().rev() {
                        self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                        self.lead_overflow_chats.push_front(msg);
                    }
                } else {
                    // `R2`: Strip ONLY the batch head poison candidate, preserving innocent tail messages!
                    let dropped_head = recovered.remove(0);
                    let preview: String = dropped_head.chars().take(120).collect();
                    record_system_reply(
                        &self.broker,
                        format!(
                            "⚠ **[Lead 毒丸消息隔离]** 操作员消息 `{preview}` 连续触发内部异常（{panic_msg}），已隔离跳过该条消息并继续处理后续排队指令。"
                        ),
                    );
                    if !recovered.is_empty() {
                        self.lead_panic_streak = 1;
                        for msg in recovered.into_iter().rev() {
                            self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                            self.lead_overflow_chats.push_front(msg);
                        }
                    } else {
                        self.lead_panic_streak = 0;
                    }
                }

                // `R4`: Explicit 3-state post-panic dispatch / retention / drain.
                let (cur_op_state, cur_rev) = self
                    .broker
                    .store()
                    .read_arc()
                    .map(|s| (s.operational_state, s.revision))
                    .unwrap_or((CaseOperationalState::Active, 0));
                match cur_op_state {
                    CaseOperationalState::Active => {
                        let backoff_active = self
                            .lead_replay_backoff_until
                            .is_some_and(|due| tokio::time::Instant::now() < due);
                        if !backoff_active
                            && self.lead_session.is_some()
                            && let Some(next_chat) = self.lead_overflow_chats.pop_front()
                        {
                            if next_chat == RESUME_SIGNAL_TOKEN {
                                self.resume_pending.store(false, Ordering::SeqCst);
                            }
                            self.dispatch_lead(next_chat, false, "lead:panic-replay", cur_rev);
                        }
                    }
                    CaseOperationalState::Paused => {
                        // Retained in `lead_overflow_chats` until `CaseResumed`.
                    }
                    CaseOperationalState::Stopped => {
                        if let Some(ref ses) = self.lead_session {
                            while let Some(chat) = ses.try_recv_chat() {
                                if chat == RESUME_SIGNAL_TOKEN {
                                    self.resume_pending.store(false, Ordering::SeqCst);
                                }
                                self.dec_lead_inflight();
                            }
                            while ses.try_recv_steer().is_some() {}
                        }
                        while let Some(overflow) = self.lead_overflow_chats.pop_front() {
                            if overflow == RESUME_SIGNAL_TOKEN {
                                self.resume_pending.store(false, Ordering::SeqCst);
                            }
                            self.dec_lead_inflight();
                        }
                        self.lead_panic_streak = 0;
                        self.lead_llm_error_streak = 0;
                        self.lead_replay_backoff_until = None;
                    }
                }
            }

            InflightTaskTag::Strategist { _inflight_guard } => {
                drop(_inflight_guard);
                self.inflight.strategist_busy = false;
                self.pivot_pre_open_intents = None;
                self.strategist_cooldown_timer = None;
                self.consecutive_strat_errors = self.consecutive_strat_errors.saturating_add(1);
                let backoff_secs = (4u64 << self.consecutive_strat_errors.min(4)).min(60);
                self.strategist_error_backoff_until =
                    Some(tokio::time::Instant::now() + Duration::from_secs(backoff_secs));
                if self.consecutive_strat_errors >= 2 {
                    record_system_reply(
                        &self.broker,
                        format!(
                            "⚠ **[Strategist 异常退避]** 规划器子任务异常中止（{panic_msg}），已自动进入 {backoff_secs}s 退避恢复。"
                        ),
                    );
                }
            }

            InflightTaskTag::Worker {
                worker_id,
                intent_id,
                _inflight_guard,
            } => {
                drop(_inflight_guard);
                self.inflight.busy_workers.remove(&worker_id);
                self.inflight.active_worker_intents.remove(&worker_id);
                self.worker_sticky.remove(&worker_id);
                self.broker
                    .browser_manager()
                    .close_actor_slots(&worker_id)
                    .await;

                let in_mem_panics = {
                    let mut g = self
                        .intent_failures
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let entry = g.entry(intent_id.clone()).or_insert(0);
                    *entry = entry.saturating_add(1);
                    *entry
                };

                let store = self.broker.store();
                let mut settled_terminal = false;
                let mut final_panics = in_mem_panics;
                for _ in 0..6 {
                    let Ok(st) = store.read_arc() else {
                        break;
                    };
                    let Some(cur_intent) = st.intents.get(&intent_id) else {
                        break;
                    };
                    let next_panics = cur_intent.panic_count.saturating_add(1).max(in_mem_panics);
                    final_panics = next_panics;
                    let mut next = cur_intent.clone();
                    next.panic_count = next_panics;
                    next.claimed_by = None;
                    next.lease_expires_at_ms = None;

                    let clean_panic = if panic_msg.trim().is_empty() {
                        "task panicked"
                    } else {
                        panic_msg.trim()
                    };
                    let clipped_reason = crate::tools::clip_utf8_bytes_public(
                        &format!("[WORKER PANIC x{next_panics}] {clean_panic}"),
                        1_024,
                    );

                    if next_panics < 3 {
                        next.status = IntentStatus::Open;
                        next.attempt_count = next.attempt_count.saturating_add(1);
                        next.escalation_tier = next.escalation_tier.saturating_add(1).min(2);
                    } else {
                        next.status = IntentStatus::Exhausted;
                        next.parked_by_guard = false;
                        next.outcome_summary = Some(clipped_reason.clone());
                        next.settlement_verdict = Some(SettlementVerdict::GateBlocked {
                            blocker_capability: Some("runtime_panic_recovery".to_string()),
                            reason: clipped_reason,
                        });
                        settled_terminal = true;
                    }

                    let (reopen_actor, reopen_actor_id): (ActorRole, &str) = if next_panics < 3
                        && cur_intent.claimed_by.as_deref() == Some(worker_id.as_str())
                    {
                        (ActorRole::Worker, worker_id.as_str())
                    } else {
                        (ActorRole::Runtime, "reactor-panic-guard")
                    };
                    if let Ok(updated) = store.append_event(
                        st.revision,
                        reopen_actor,
                        reopen_actor_id,
                        Event::IntentUpserted { intent: next },
                    ) {
                        let _ = self.broker.events().send(RuntimeEvent::CaseUpdated {
                            case_id: updated.case_id.clone(),
                            revision: updated.revision,
                        });
                        break;
                    }
                }

                if settled_terminal {
                    let clean_panic = if panic_msg.trim().is_empty() {
                        "task panicked"
                    } else {
                        panic_msg.trim()
                    };
                    let clipped_summary_reason = crate::tools::clip_utf8_bytes_public(
                        &format!("[WORKER PANIC x{final_panics}] {clean_panic}"),
                        480,
                    );
                    let (intent_target_opt, cur_cred_epoch) = store
                        .read_arc()
                        .ok()
                        .map(|s| {
                            let tgt = s.intents.get(&intent_id).and_then(|i| i.target.clone());
                            (tgt, s.credential_epoch)
                        })
                        .unwrap_or((None, 0));
                    let safe_target = crate::tools::clip_utf8_bytes_public(
                        &intent_target_opt.unwrap_or_else(|| "*".to_string()),
                        240,
                    );
                    let _ = store.record_dead_end(
                        ActorRole::Runtime,
                        "reactor-panic-guard",
                        DeadEnd {
                            fingerprint: format!("worker-panic:{intent_id}"),
                            target: safe_target,
                            reason: clipped_summary_reason.clone(),
                            artifact_hashes: BTreeSet::new(),
                            recorded_at_revision: 0,
                        },
                    );
                    let _ = store.append_latest(
                        ActorRole::Runtime,
                        "reactor-panic-guard",
                        Event::BlockedEdgeUpserted {
                            edge: BlockedEdge {
                                surface_key: format!("intent://{intent_id}"),
                                required_capability: "runtime_panic_recovery".to_string(),
                                reason: clipped_summary_reason,
                                credential_epoch: cur_cred_epoch,
                                waived: false,
                            },
                        },
                    );
                    record_system_reply(
                        &self.broker,
                        format!(
                            "⚠ **[Worker 崩溃止损与诚实阻断]** 工单 `{intent_id}` 累计发生 {final_panics} 次运行时崩溃（`{clean_panic}`），已标记为 `Exhausted (GateBlocked: runtime_panic_recovery)` 并阻断下游依赖工单，待完成闸门转入人工复核。"
                        ),
                    );
                } else {
                    let consec_entry = self
                        .worker_consecutive_errors
                        .entry(worker_id.clone())
                        .or_insert(0);
                    *consec_entry = consec_entry.saturating_add(1);
                    let backoff_secs = 5u64.saturating_mul(u64::from(final_panics.clamp(1, 4)));
                    self.worker_backoff_until.insert(
                        worker_id,
                        tokio::time::Instant::now() + Duration::from_secs(backoff_secs),
                    );
                }
                self.maybe_drain_excess_idle_workers().await;
            }

            InflightTaskTag::Verifier { key } => {
                self.inflight.active_verifiers.remove(&key);
                let due_ms = crate::graph::nodes::now_ms().saturating_add(30_000);
                self.cursors
                    .verifier_retry_not_before_ms
                    .insert(key.clone(), due_ms);
                self.mark_cursors_dirty();
                record_system_reply(
                    &self.broker,
                    format!(
                        "⚠ **[Verifier 异常冷却]** 复核任务 `{key}` 异常中止（{panic_msg}），已进入 30s 重试冷却。"
                    ),
                );
            }

            InflightTaskTag::Curator {
                mode,
                claimed_case_id,
            } => {
                if let Some(ref cid) = claimed_case_id
                    && get_curator_status(cid).running
                {
                    abort_claimed_curator_job(cid, "Curator 子任务异常中止，已自动释放编审锁");
                }
                self.handle_curator_completion(
                    mode,
                    Err(crate::AgentError::Provider(format!(
                        "curator task panicked: {panic_msg}"
                    ))),
                );
            }

            InflightTaskTag::SpecRepair {
                repair_triggers,
                claimed_case_id,
            } => {
                if let Some(ref cid) = claimed_case_id
                    && get_spec_repair_status(cid).running
                {
                    abort_claimed_spec_repair_job(
                        cid,
                        "Spec-Repair 子任务异常中止，已自动释放修补锁",
                    );
                }
                self.handle_curator_completion(
                    CuratorMode::UrgentSpecRepair { repair_triggers },
                    Err(crate::AgentError::Provider(format!(
                        "spec-repair task panicked: {panic_msg}"
                    ))),
                );
            }

            InflightTaskTag::Critic => {
                self.inflight.critic_busy = false;
            }

            InflightTaskTag::PerimeterReflex { origin } => {
                self.e74_inflight_origins.remove(&origin);
            }
            InflightTaskTag::CandidateCapVerify { primitive_id } => {
                self.e74_inflight_candidates.remove(&primitive_id);
            }
            InflightTaskTag::OperatorActionVerify { action_id } => {
                self.active_opact_verifiers.remove(&action_id);
                if let Ok(st) = self.broker.store().read_arc()
                    && st
                        .operator_actions
                        .get(&action_id)
                        .is_some_and(|i| i.status == holmes_kernel::OperatorActionStatus::Verifying)
                {
                    let _ = self.broker.store().record_operator_action_verify_result(
                        holmes_kernel::ActorRole::Runtime,
                        "opact-verifier",
                        &action_id,
                        false,
                        format!("Operator action verifier panicked: {panic_msg}"),
                        std::collections::BTreeSet::new(),
                        std::collections::BTreeSet::new(),
                        crate::graph::nodes::now_ms(),
                    );
                }
            }
            InflightTaskTag::Estate { dispatched_rev } => {
                tracing::warn!(
                    dispatched_rev,
                    "Estate delta projection task exited unexpectedly without advancing watermark"
                );
                self.inflight.estate_busy = false;
                self.sqlite_sync_busy = false;
                self.estate_checked_rev = self.cursors.last_estate_projected_rev;
                self.estate_pending_from_rev = Some(self.cursors.last_estate_projected_rev);
                self.estate_debounce_deadline = Some(
                    tokio::time::Instant::now()
                        + crate::graph::triggers::ESTATE_PROJECTION_DEBOUNCE,
                );
            }
        }
    }

    /// `v4.6.8`: When a `repo:*` `ModuleMap` or `DeepDive` whitebox intent finishes `Exhausted`
    /// with unread target files, automatically spawn at most ONE bounded `<id>-cont` continuation
    /// intent carrying the persisted `LineageCapsule` and up to 4 remaining unread files.
    pub(super) fn maybe_spawn_whitebox_exhausted_continuation(&self, intent_id: &str) {
        if intent_id.ends_with("-cont") {
            return;
        }
        let Ok(st) = self.broker.store().read_arc() else {
            return;
        };
        if !st.has_repo_target() {
            return;
        }
        let Some(intent) = st.intents.get(intent_id) else {
            return;
        };
        if intent.status != IntentStatus::Exhausted
            || !matches!(
                intent.kind,
                holmes_kernel::IntentKind::ModuleMap | holmes_kernel::IntentKind::DeepDive
            )
        {
            return;
        }
        let Some(target_raw) = intent.target.as_deref().map(str::trim) else {
            return;
        };
        if !target_raw.starts_with("repo:") {
            return;
        }
        let cont_id = format!("{intent_id}-cont");
        if st.intents.contains_key(&cont_id) {
            return;
        }
        let repo_id = target_raw
            .strip_prefix("repo:")
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        if repo_id.is_empty() {
            return;
        }
        let cov = self.broker.compute_whitebox_coverage(&st);
        let read_set: std::collections::BTreeSet<&str> = cov
            .inspected_files_by_repo
            .get(repo_id)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let Some(repo_cov) = cov.repos.iter().find(|r| r.repo_id == repo_id) else {
            return;
        };

        let mut remaining: Vec<String> = Vec::new();
        // First collect any explicit files named in the original intent that remain unread.
        let combined = format!("{target_raw} {} {}", intent.title, intent.description);
        for tok in combined.split(|c: char| {
            c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '`' | '"' | '\'')
        }) {
            let clean = tok
                .trim()
                .trim_start_matches(&format!("repo:{repo_id}/"))
                .trim_start_matches("./")
                .trim_end_matches(['.', ':']);
            if (clean.ends_with(".php")
                || clean.ends_with(".vue")
                || clean.ends_with(".ts")
                || clean.ends_with(".js")
                || clean.ends_with(".py")
                || clean.ends_with(".go")
                || clean.ends_with(".java"))
                && !read_set.contains(clean)
                && !remaining.contains(&clean.to_string())
            {
                remaining.push(clean.to_string());
                if remaining.len() >= 4 {
                    break;
                }
            }
        }
        if remaining.is_empty() {
            for f in repo_cov
                .uninspected_sinks_sample
                .iter()
                .chain(repo_cov.uninspected_controllers_sample.iter())
            {
                if !read_set.contains(f.as_str()) && !remaining.contains(f) {
                    remaining.push(f.clone());
                    if remaining.len() >= 4 {
                        break;
                    }
                }
            }
        }
        if remaining.is_empty() {
            return;
        }
        let cont_intent = holmes_kernel::Intent {
            id: cont_id,
            title: format!("Continue whitebox slice: {}", intent.title),
            description: format!(
                "Continuation of exhausted whitebox intent `{}` (prior files already logged in LineageCapsule — do NOT re-read them). Audit the remaining unread files in `repo:{repo_id}`: [{}]. File every confirmed code defect via `propose_finding(verification.kind=\"static_code_proof\")` and settle via `complete_intent`.",
                intent.id,
                remaining.join(", ")
            ),
            kind: intent.kind,
            affinity: intent.affinity.clone(),
            target: Some(format!("repo:{repo_id}")),
            priority: intent.priority,
            status: IntentStatus::Open,
            parent_intent_id: Some(intent.id.clone()),
            lineage_capsule_hash: intent.lineage_capsule_hash.clone(),
            domain_cell: intent.domain_cell.clone(),
            risk_area: intent.risk_area.clone(),
            surface_profile: intent.surface_profile,
            ..holmes_kernel::Intent::default()
        };
        if let Ok(updated) = self.broker.store().upsert_intent(
            ActorRole::Runtime,
            "whitebox-cont",
            cont_intent,
        ) {
            let _ = self
                .broker
                .events()
                .send(holmes_runtime::RuntimeEvent::CaseUpdated {
                    case_id: updated.case_id.clone(),
                    revision: updated.revision,
                });
        }
    }
}

/// `v4.4` `A2`: During active post-worker triage, if the claimable queue already fills all
/// concurrent Worker slots (`claimable_open >= max_concurrent_workers`), do NOT eagerly flood
/// the queue with new Band-3 `AnomalyDeepStrike` intents — keep those `AnomalyLead`s open on
/// the blackboard so `Strategist` has first priority to coalesce/bind them (and `E8` still
/// materializes any remaining unresolved leads once the queue drains). Band-1 fast unlocks
/// (`CapabilityUnlockStrike`) and `ErrorOracleFastVerify` always materialize immediately.
fn defer_band3_anomaly_strikes_when_queue_full(state: &CaseState, plan: &mut TriageSynthesisPlan) {
    let worker_cap = state.policy.max_concurrent_workers.clamp(1, 16) as usize;
    let claimable_open = state
        .intents
        .values()
        .filter(|i| state.is_intent_claimable_open(i))
        .count();
    if claimable_open < worker_cap {
        return;
    }
    let mut deferred_strike_ids = std::collections::BTreeSet::new();
    plan.intents_to_upsert.retain(|intent| {
        let is_deferrable = intent.system1_origin
            == Some(holmes_kernel::System1IntentOrigin::AnomalyDeepStrike)
            || (intent.system1_origin
                == Some(holmes_kernel::System1IntentOrigin::ErrorOracleFastVerify)
                && intent.tactical_phase == holmes_kernel::TacticalPhase::Phase3PerimeterHygiene);
        if is_deferrable {
            deferred_strike_ids.insert(intent.id.clone());
            false
        } else {
            true
        }
    });
    if !deferred_strike_ids.is_empty() {
        plan.resolved_leads.retain(|lead| {
            lead.resolved
                || !lead
                    .spawned_intent_id
                    .as_deref()
                    .is_some_and(|sid| deferred_strike_ids.contains(sid))
        });
    }
}
