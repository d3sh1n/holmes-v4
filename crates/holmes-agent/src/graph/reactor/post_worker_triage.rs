use super::{CuratorMode, GraphReactor, GraphTaskOutcome, NodeCompletion};
use crate::graph::cursors::compute_lead_signatures;
use crate::graph::nodes::{RESUME_SIGNAL_TOKEN, record_system_reply};
use crate::graph::triggers::{
    TriageSynthesisPlan, max_case_finding_or_instance_rev, plan_post_worker_anomaly_triage,
};
use crate::provider::{AmbiguousEnvelopeClass, HolmesSystem1Engine, WireDistillInput};
use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, CalibrationSource, CaseOperationalState, CaseState,
    CaseStore, EndpointObservation, EndpointSignal, EnvelopeVerdict, FiveDimOperationKey,
    IntentStatus, SurfaceProfile, is_static_asset_path, is_synthetic_role, normalize_risk_area,
    normalize_web_origin_url,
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

    // B. Positive Anomaly Recall Boost (`AnomalyLead`), skipped on `int-strike-*` to prevent
    //    recursive strike-to-strike chains.
    if !intent_id.starts_with("int-strike-")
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
            if let Ok(st) = self.broker.store().upsert_blocked_edge(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                edge,
            ) {
                last_updated_state = Some(st);
            }
        }
        for lead in plan.resolved_leads {
            if let Ok(st) = self.broker.store().record_anomaly_lead(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                lead,
            ) {
                last_updated_state = Some(st);
            }
        }
        for intent in plan.intents_to_upsert {
            if let Ok(st) = self.broker.store().upsert_intent(
                holmes_kernel::ActorRole::Runtime,
                "anomaly-triage",
                intent,
            ) {
                last_updated_state = Some(st);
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
        let _ = self.broker.apply_session_wire_footprint(
            holmes_kernel::ActorRole::Runtime,
            "wire-footprint",
            intent_id,
        );
        // Prevent recursive `int-strike-* -> int-strike-*` chains while allowing `ModuleMap`,
        // `Explore`, `Chain`, and Lead/Strategist-authored `DeepStrike` intents to promote
        // unresolved `anomaly_leads` and backend `error_oracles` (`v4.1.1`).
        if intent_id.starts_with("int-strike-") {
            return;
        }
        let footprint = self.broker.extract_session_wire_footprint(intent_id).ok();
        let Ok(cur_state) = self.broker.store().read_arc() else {
            return;
        };
        let plan = plan_post_worker_anomaly_triage(&cur_state, footprint.as_ref());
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
        let _ = self.broker.apply_session_wire_footprint(
            ActorRole::Runtime,
            "wire-footprint",
            intent_id,
        );
        run_system1_wire_post_triage(&self.broker, &self.system1, intent_id).await;
        if intent_id.starts_with("int-strike-") {
            return;
        }
        let footprint = self.broker.extract_session_wire_footprint(intent_id).ok();
        let Ok(cur_state) = self.broker.store().read_arc() else {
            return;
        };
        let plan = plan_post_worker_anomaly_triage(&cur_state, footprint.as_ref());
        if !plan.intents_to_upsert.is_empty()
            || !plan.blocked_edges_to_upsert.is_empty()
            || !plan.resolved_leads.is_empty()
        {
            self.apply_triage_plan(plan);
        }
    }

    pub(super) async fn handle_task_completed(&mut self, outcome: GraphTaskOutcome) {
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

                // Immediately drain any unconsumed chat/steer queued right as Lead finished!
                let cur_op_state = self
                    .broker
                    .store()
                    .read_arc()
                    .map(|s| s.operational_state)
                    .unwrap_or(CaseOperationalState::Active);
                if cur_op_state == CaseOperationalState::Stopped {
                    while let Ok(chat) = out.session.chat_rx.try_recv() {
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
                    while out.session.steer_rx.try_recv().is_ok() {}
                    self.lead_session = Some(out.session);
                } else {
                    let mut next_queued: Option<(String, bool)> = None;
                    while let Ok(chat) = out.session.chat_rx.try_recv() {
                        if chat == RESUME_SIGNAL_TOKEN {
                            self.resume_pending.store(false, Ordering::SeqCst);
                            if cur_op_state == CaseOperationalState::Paused {
                                self.dec_lead_inflight();
                                continue;
                            }
                        }
                        next_queued = Some((chat, false));
                        break;
                    }
                    if next_queued.is_none() {
                        while let Some(overflow) = self.lead_overflow_chats.pop_front() {
                            if overflow == RESUME_SIGNAL_TOKEN {
                                self.resume_pending.store(false, Ordering::SeqCst);
                                if cur_op_state == CaseOperationalState::Paused {
                                    self.dec_lead_inflight();
                                    continue;
                                }
                            }
                            next_queued = Some((overflow, false));
                            break;
                        }
                    }
                    if next_queued.is_none()
                        && let Ok(steer) = out.session.steer_rx.try_recv()
                    {
                        self.lead_inflight.fetch_add(1, Ordering::SeqCst);
                        next_queued = Some((format!("[OPERATOR STEERING] {steer}"), false));
                    }
                    self.lead_session = Some(out.session);
                    if let Some((msg, is_auto)) = next_queued {
                        let rev = self.broker.store().current_revision();
                        self.dispatch_lead(msg, is_auto, "cmd:queued", rev);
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
                if !*self.cancel_rx.borrow()
                    && self.config.mission_mode != Some(holmes_kernel::MissionMode::Solo)
                {
                    if self.system1.is_supported() {
                        self.run_post_worker_triage(&out.intent_id, out.intent_kind)
                            .await;
                    } else {
                        self.run_post_worker_zero_token_triage(&out.intent_id, out.intent_kind);
                    }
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
                        .max(out.post_credential_epoch);
                    self.cursors.last_architect_internal_candidates_count = self
                        .cursors
                        .last_architect_internal_candidates_count
                        .max(out.post_internal_candidates_count);
                    self.cursors.last_module_batch_drained_count = self
                        .cursors
                        .last_module_batch_drained_count
                        .max(out.post_settled_module_maps);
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
                    let should_schedule_retry = if let Some((fid, iid)) = key.split_once('#') {
                        st.findings.get(fid).is_some_and(|f| {
                            f.instances_needing_verification()
                                .into_iter()
                                .find(|(id, _)| id == iid)
                                .is_some_and(|(_, sh)| {
                                    f.instances
                                        .iter()
                                        .find(|inst| inst.id == iid)
                                        .is_some_and(|inst| {
                                            crate::graph::triggers::inconclusive_receipt_count_for_spec(
                                                &inst.verifications,
                                                &sh,
                                            ) == 1
                                        })
                                })
                        })
                    } else {
                        st.findings.get(&key).is_some_and(|f| {
                            f.needs_verification_for_current_spec().is_some_and(|sh| {
                                crate::graph::triggers::inconclusive_receipt_count_for_spec(
                                    &f.verifications,
                                    &sh,
                                ) == 1
                            })
                        })
                    };
                    if should_schedule_retry {
                        let due_ms = crate::graph::nodes::now_ms().saturating_add(
                            crate::graph::triggers::VERIFIER_INCONCLUSIVE_RETRY_BACKOFF_MS,
                        );
                        self.cursors
                            .verifier_retry_not_before_ms
                            .insert(key.clone(), due_ms);
                        self.mark_cursors_dirty();
                        let broker_wake = self.broker.clone();
                        let cancel_wake = self.cancel_rx.clone();
                        let case_id = st.case_id.clone();
                        let rev = st.revision;
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(
                                crate::graph::triggers::VERIFIER_INCONCLUSIVE_RETRY_BACKOFF_MS,
                            ))
                            .await;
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
                }
            }
            GraphTaskOutcome::Curator { res, mode } => {
                self.inflight.curator_busy = false;
                self.curator_busy_atomic.store(false, Ordering::SeqCst);
                if let CuratorMode::DrainAuto { trigger_rev } = mode
                    && res.is_ok()
                {
                    self.cursors.curator_runs_done += 1;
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
                    self.curator_watermark_dirty = true;
                }
                self.flush_cursors_async();
            }
            GraphTaskOutcome::Critic => {
                self.inflight.critic_busy = false;
            }
            NodeCompletion::EstateProjected { projected_rev } => {
                self.inflight.estate_busy = false;
                if let Some(rev) = projected_rev {
                    self.cursors.last_estate_projected_rev =
                        self.cursors.last_estate_projected_rev.max(rev);
                    self.estate_checked_rev = self.estate_checked_rev.max(rev);
                    self.flush_cursors_async();
                }
            }
        }
    }
}
