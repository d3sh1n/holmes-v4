//! Clean-context `VerifierNode` and Tier-2 narrative-blind `LlmSemanticTruthJudge` (`#101`).

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use holmes_kernel::CaseOperationalState;
use holmes_runtime::RuntimeBroker;
use uuid::Uuid;

use crate::loop_engine::{
    BLIND_JUDGE_MAX_WALL_SECS, BLIND_JUDGE_OUTER_BUDGET_SECS, InFlightGuard, SingleShotSpec,
    TokenEscalationPolicy, TurnRunner, effective_max_wall, effective_stream_idle_timeout,
};
use crate::prompts::{BLIND_JUDGE_SYSTEM_PROMPT, parse_blind_judge_json};
use crate::provider::LlmProvider;
use crate::trace::{TraceRecorder, UsageTracker, preview_chars};

/// Sanitize a finding key (`"<finding_id>"` or `"<finding_id>#<instance_id>"`) into
/// `"verify:<sanitized_fid>"` preserving valid ID characters (`ascii_alphanumeric | '_' | '.' | ':' | '-'`).
pub(crate) fn build_verifier_attempt_intent_id(target_key: &str) -> String {
    let base_fid = target_key
        .split_once('#')
        .map(|(fid, _)| fid)
        .unwrap_or(target_key);
    let sanitized_fid: String = base_fid
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':') {
                c
            } else {
                '-'
            }
        })
        .take(100)
        .collect();
    format!(
        "verify:{}",
        if sanitized_fid.is_empty() {
            "finding"
        } else {
            &sanitized_fid
        }
    )
}

fn count_verifier_attempt_executions(broker: &RuntimeBroker, attempt_id: &str) -> u32 {
    broker
        .store()
        .read_arc()
        .ok()
        .and_then(|st| {
            st.executions_by_attempt
                .get(attempt_id)
                .map(|v| v.len() as u32)
        })
        .unwrap_or(0)
}

struct VerifierAttemptFinishGuard {
    broker: RuntimeBroker,
    verifier_id: String,
    attempt_id: String,
    armed: bool,
}

impl VerifierAttemptFinishGuard {
    fn finish(&mut self, outcome: holmes_kernel::AttemptOutcome) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let tool_call_count = count_verifier_attempt_executions(&self.broker, &self.attempt_id);
        let _ = self.broker.store().finish_attempt(
            holmes_kernel::ActorRole::Verifier,
            &self.verifier_id,
            &self.attempt_id,
            outcome,
            holmes_kernel::AttemptTokenUsage::default(),
            tool_call_count,
            None,
        );
    }
}

impl Drop for VerifierAttemptFinishGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let still_running = self
            .broker
            .store()
            .read_arc()
            .ok()
            .and_then(|st| {
                st.attempts
                    .get(&self.attempt_id)
                    .map(|a| !a.status.is_terminal())
            })
            .unwrap_or(false);
        if still_running {
            let tool_call_count = count_verifier_attempt_executions(&self.broker, &self.attempt_id);
            let _ = self.broker.store().finish_attempt(
                holmes_kernel::ActorRole::Verifier,
                &self.verifier_id,
                &self.attempt_id,
                holmes_kernel::AttemptOutcome::Aborted,
                holmes_kernel::AttemptTokenUsage::default(),
                tool_call_count,
                None,
            );
        }
    }
}

/// Execute ONE clean-context independent verification task inside `GraphReactor`'s `JoinSet`.
pub async fn execute_verifier_node(
    broker: RuntimeBroker,
    verifier_model: Option<String>,
    target_key: String,
    inflight: Option<Arc<AtomicUsize>>,
) {
    let _guard = inflight.as_ref().map(InFlightGuard::acquire);
    let still_active = broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
    if !still_active {
        return;
    }
    let verifier_id = format!("verifier-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let attempt_id = format!("att-ver-{}", &Uuid::new_v4().simple().to_string()[..10]);
    let verify_intent_id = build_verifier_attempt_intent_id(&target_key);
    let attempt_started = match broker.store().start_attempt(
        holmes_kernel::ActorRole::Verifier,
        &verifier_id,
        holmes_kernel::Attempt {
            id: attempt_id.clone(),
            intent_id: verify_intent_id,
            worker_id: verifier_id.clone(),
            actor: holmes_kernel::ActorRole::Verifier,
            model_route: verifier_model.clone().unwrap_or_default(),
            started_at_ms: holmes_kernel::unix_millis(),
            status: holmes_kernel::AttemptStatus::Running,
            ..holmes_kernel::Attempt::default()
        },
    ) {
        Ok(_) => true,
        Err(err) => {
            tracing::warn!(
                verifier_id = %verifier_id,
                attempt_id = %attempt_id,
                error = %err,
                "Failed to append AttemptStarted before verifier execution"
            );
            false
        }
    };
    let mut attempt_guard = VerifierAttemptFinishGuard {
        broker: broker.clone(),
        verifier_id: verifier_id.clone(),
        attempt_id: attempt_id.clone(),
        armed: attempt_started,
    };

    let (verified_fid, run_ok) =
        holmes_runtime::with_active_attempt_id(attempt_id.clone(), async {
            if let Some((fid, iid)) = target_key.split_once('#') {
                let res = broker
                    .run_background_instance_verification(
                        &verifier_id,
                        verifier_model.clone(),
                        fid,
                        iid,
                    )
                    .await;
                (fid, res.is_ok())
            } else {
                let res = broker
                    .run_background_verification(&verifier_id, verifier_model.clone(), &target_key)
                    .await;
                (target_key.as_str(), res.is_ok())
            }
        })
        .await;

    let to_promote: Vec<holmes_kernel::Primitive> = broker
        .store()
        .read_arc()
        .ok()
        .and_then(|st| {
            let f = st.findings.get(verified_fid)?;
            if !matches!(
                f.status,
                holmes_kernel::FindingStatus::Verified | holmes_kernel::FindingStatus::Signed
            ) {
                return None;
            }
            Some(
                f.primitive_ids
                    .iter()
                    .filter_map(|pid| st.primitives.get(pid))
                    .filter(|p| !p.invalidated && !p.verified)
                    .map(|p| {
                        let mut upgraded = p.clone();
                        upgraded.verified = true;
                        upgraded
                    })
                    .collect(),
            )
        })
        .unwrap_or_default();
    for prim in to_promote {
        let _ =
            broker
                .store()
                .record_primitive(holmes_kernel::ActorRole::Verifier, &verifier_id, prim);
    }

    let outcome = if run_ok {
        holmes_kernel::AttemptOutcome::Completed
    } else if broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|st| st.operational_state != CaseOperationalState::Active)
    {
        holmes_kernel::AttemptOutcome::Aborted
    } else {
        holmes_kernel::AttemptOutcome::Failed
    };
    attempt_guard.finish(outcome);
    record_finding_verification_experience_telemetry(&broker, verified_fid);
}

fn strip_http_method_prefix(canon: &str) -> &str {
    match canon.split_once(' ') {
        Some(("GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "*", rest)) => {
            rest.trim()
        }
        _ => canon.trim(),
    }
}

fn has_concrete_route_path(canon: &str) -> bool {
    let url_part = strip_http_method_prefix(canon);
    url_part.find("://").is_some_and(|idx| {
        url_part[idx + 3..]
            .find('/')
            .is_some_and(|p| url_part[idx + 3 + p..].len() > 1)
    })
}

fn emit_prior_same_route_false_narrowed(
    broker: &RuntimeBroker,
    st: &holmes_kernel::CaseState,
    finding: &holmes_kernel::Finding,
) {
    let Some(finding_canon) = st.canonicalize_surface_spec(&finding.target, None) else {
        return;
    };
    if !has_concrete_route_path(&finding_canon) {
        return;
    }
    let finding_route = strip_http_method_prefix(&finding_canon);
    let finding_intent_id = finding
        .attempt_id
        .as_deref()
        .and_then(|aid| st.attempts.get(aid))
        .map(|a| a.intent_id.as_str());
    for prior in st.intents.values() {
        if Some(prior.id.as_str()) == finding_intent_id
            || !matches!(
                prior.settlement_verdict,
                Some(holmes_kernel::SettlementVerdict::Narrowed { .. })
            )
        {
            continue;
        }
        // Also match `int-critic-reprobe-*` lineage parent automatically when parent target matches.
        let Some(raw_target) = prior.target.as_deref() else {
            continue;
        };
        let matched_route = holmes_kernel::projection::split_target_spec_atoms(raw_target)
            .into_iter()
            .filter_map(|atom| st.canonicalize_surface_spec(atom, None))
            .filter(|c| has_concrete_route_path(c))
            .any(|c| {
                c.eq_ignore_ascii_case(&finding_canon)
                    || strip_http_method_prefix(&c).eq_ignore_ascii_case(finding_route)
            });
        if matched_route {
            crate::graph::reactor::critic::record_false_narrowed_experience_telemetry(
                broker, st, &prior.id,
            );
        }
    }
}

/// Record `ExperienceTelemetry` verification outcome (`"verified"` | `"falsified"`, or
/// `pending_async = true` with zero `falsified` penalty on `PendingAsyncOob`) when
/// `evolution_store` is attached and the finding carries an `attempt_id` (`WP10`, `v4.5` `G-06`).
pub(crate) fn record_finding_verification_experience_telemetry(
    broker: &RuntimeBroker,
    finding_id: &str,
) {
    let Some(evo_store) = broker.evolution_store() else {
        return;
    };
    let Ok(st) = broker.store().read_arc() else {
        return;
    };
    let Some(finding) = st.findings.get(finding_id) else {
        return;
    };
    let Some(last_receipt) = finding.verifications.last() else {
        return;
    };
    if last_receipt.outcome == holmes_kernel::VerificationOutcome::Verified {
        emit_prior_same_route_false_narrowed(broker, &st, finding);
    }
    let Some(ref aid) = finding.attempt_id else {
        return;
    };
    let Some(attempt) = st.attempts.get(aid) else {
        return;
    };
    let (outcome_opt, pending_async, stage) = match last_receipt.outcome {
        holmes_kernel::VerificationOutcome::Verified => {
            (Some("verified".to_string()), false, "finding_verified")
        }
        holmes_kernel::VerificationOutcome::Falsified => {
            (Some("falsified".to_string()), false, "finding_falsified")
        }
        holmes_kernel::VerificationOutcome::PendingAsyncOob => {
            (None, true, "finding_pending_async")
        }
        holmes_kernel::VerificationOutcome::Inconclusive
        | holmes_kernel::VerificationOutcome::NeedsRepair
        | holmes_kernel::VerificationOutcome::Tier1ReplayedPendingReview => return,
    };
    let snap = evo_store
        .load_snapshot()
        .unwrap_or_else(|_| holmes_kernel::EvolutionSnapshot::default_seeded());
    let digest_by_id: std::collections::BTreeMap<String, String> = snap
        .playbooks
        .iter()
        .map(|p| {
            (
                p.id.clone(),
                holmes_kernel::compute_single_playbook_digest(p),
            )
        })
        .collect();
    let telem_store = holmes_kernel::ExperienceTelemetryStore::new(evo_store.directory());
    let mut all_assets: std::collections::BTreeSet<String> = attempt.mounted_card_ids.clone();
    all_assets.extend(attempt.explicitly_cited_card_ids.iter().cloned());
    if all_assets.is_empty() {
        all_assets.insert(holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.to_string());
    }
    let now = holmes_kernel::unix_millis();
    for asset_id in all_assets {
        let content_digest = digest_by_id
            .get(&asset_id)
            .cloned()
            .or_else(|| {
                st.imported_cards.get(&asset_id).map(|card| {
                    let bytes = serde_json::to_vec(card).unwrap_or_default();
                    blake3::hash(&bytes).to_hex().to_string()
                })
            })
            .unwrap_or_else(|| blake3::hash(asset_id.as_bytes()).to_hex().to_string());
        let rec = holmes_kernel::ExperienceTelemetry {
            asset_id,
            content_digest,
            case_id: st.case_id.clone(),
            attempt_id: attempt.id.clone(),
            intent_id: attempt.intent_id.clone(),
            model_route: attempt.model_route.clone(),
            target_features: std::collections::BTreeMap::new(),
            mission_phase: "verification".into(),
            mounted_card_ids: attempt.mounted_card_ids.clone(),
            explicitly_cited_card_ids: attempt.explicitly_cited_card_ids.clone(),
            coverage_delta: 0,
            unlocked_gap_count: 0,
            duplicate_probe_count: 0,
            token_cost: 0,
            elapsed_ms: 0,
            verified_signed_outcome: outcome_opt.clone(),
            false_narrowed: false,
            pending_async,
            stage: stage.into(),
            idempotency_key: None,
            recorded_at_ms: now,
        };
        let _ = telem_store.record_live(rec, false);
    }
}

/// Standalone fallback verifier spawn used ONLY when no `GraphReactor` is running
/// (e.g. HTTP `/curate` endpoint or standalone `ToolExecutor::new` outside `MissionEngine`).
pub(crate) fn spawn_standalone_verifier(
    broker: RuntimeBroker,
    verifier_model: Option<String>,
    finding_id: String,
    inflight: Option<Arc<AtomicUsize>>,
) {
    let is_active = broker
        .store()
        .read_arc()
        .ok()
        .is_some_and(|s| s.operational_state == CaseOperationalState::Active);
    if !is_active {
        return;
    }
    tokio::spawn(async move {
        execute_verifier_node(broker, verifier_model, finding_id, inflight).await;
    });
}

/// True when `finding_id` is an `Active` Case's `Candidate` finding Ready for OOB wakeup
/// verification (`AsyncOob` findings must already satisfy `causal_hits >= min_hits` so wakeup
/// never triggers live outbound `trigger_spec` replays).
pub fn is_oob_finding_wakeup_ready(broker: &RuntimeBroker, finding_id: &str) -> bool {
    let Ok(state) = broker.store().read_arc() else {
        return false;
    };
    if state.operational_state != CaseOperationalState::Active {
        return false;
    }
    let Some(finding) = state.findings.get(finding_id) else {
        return false;
    };
    if finding.status != holmes_kernel::FindingStatus::Candidate {
        return false;
    }
    match finding.verification {
        holmes_kernel::VerificationSpec::AsyncOob {
            ref token,
            min_hits,
            ..
        } => {
            let Some(canary) = state.oob_canaries.get(token) else {
                return false;
            };
            let causal_hits = canary
                .hits
                .iter()
                .filter(|h| {
                    holmes_runtime::oob_daemon::parse_oob_callback_causal_proof(
                        broker.store(),
                        &state,
                        canary,
                        h,
                    )
                    .causal_verified
                })
                .count();
            causal_hits >= min_hits.max(1) as usize
        }
        _ => true,
    }
}

/// Resolve all `Candidate` `AsyncOob` findings matching `token` (plus optional `hinted_finding_id`)
/// that have accumulated `causal_hits >= min_hits` and are ready for `VerifierNode` dispatch.
pub fn collect_ready_oob_wakeup_finding_ids(
    broker: &RuntimeBroker,
    token: &str,
    hinted_finding_id: Option<&str>,
) -> Vec<String> {
    let Ok(state) = broker.store().read_arc() else {
        return Vec::new();
    };
    if state.operational_state != CaseOperationalState::Active {
        return Vec::new();
    }
    let Some(canary) = state.oob_canaries.get(token) else {
        return Vec::new();
    };
    let causal_hits = canary
        .hits
        .iter()
        .filter(|h| {
            holmes_runtime::oob_daemon::parse_oob_callback_causal_proof(
                broker.store(),
                &state,
                canary,
                h,
            )
            .causal_verified
        })
        .count();
    let mut candidate_ids: Vec<String> = Vec::new();
    let mut consider_id = |fid: &str| {
        if !fid.is_empty() && !candidate_ids.iter().any(|x| x == fid) {
            candidate_ids.push(fid.to_string());
        }
    };
    if let Some(fid) = hinted_finding_id {
        consider_id(fid);
    }
    if let Some(ref fid) = canary.finding_id {
        consider_id(fid);
    }
    for f in state.findings.values() {
        if f.status == holmes_kernel::FindingStatus::Candidate
            && let holmes_kernel::VerificationSpec::AsyncOob {
                token: ref spec_token,
                ..
            } = f.verification
            && spec_token == token
        {
            consider_id(&f.id);
        }
    }
    candidate_ids
        .into_iter()
        .filter(|fid| {
            state.findings.get(fid).is_some_and(|f| {
                f.status == holmes_kernel::FindingStatus::Candidate
                    && matches!(
                        f.verification,
                        holmes_kernel::VerificationSpec::AsyncOob {
                            token: ref spec_token,
                            min_hits,
                            ..
                        } if spec_token == token && causal_hits >= min_hits.max(1) as usize
                    )
            })
        })
        .collect()
}

/// Standalone OOB wakeup verification wrapper used when no active `GraphReactor` `MissionHandle`
/// is running for an `Active` Case (`G-01` + `G-07`), ensuring `AttemptStarted`,
/// `AttemptFinished`, and `ExperienceTelemetry` are recorded identically to `VerifierNode`.
pub async fn run_standalone_oob_verification(
    broker: RuntimeBroker,
    verifier_model: Option<String>,
    finding_id: String,
) {
    if !is_oob_finding_wakeup_ready(&broker, &finding_id) {
        return;
    }
    execute_verifier_node(broker, verifier_model, finding_id, None).await;
}

/// Tier 2 narrative-blind LLM judge implementing [`holmes_runtime::SemanticTruthJudge`] (`#88`).
pub struct LlmSemanticTruthJudge {
    broker: Option<RuntimeBroker>,
    provider: Arc<dyn LlmProvider>,
    model: String,
    usage: Option<Arc<UsageTracker>>,
}

impl LlmSemanticTruthJudge {
    pub(crate) fn new(
        broker: RuntimeBroker,
        provider: Arc<dyn LlmProvider>,
        model: String,
        usage_tracker: Option<Arc<UsageTracker>>,
    ) -> Self {
        Self {
            broker: Some(broker),
            provider,
            model,
            usage: usage_tracker,
        }
    }

    pub fn standalone(provider: Arc<dyn LlmProvider>, model: impl Into<String>) -> Self {
        Self {
            broker: None,
            provider,
            model: model.into(),
            usage: None,
        }
    }
}

impl holmes_runtime::SemanticTruthJudge for LlmSemanticTruthJudge {
    fn judge_model_label(&self) -> String {
        self.model.clone()
    }

    fn judge<'a>(
        &'a self,
        packet: &'a holmes_runtime::BlindJudgePacket,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = holmes_runtime::Result<holmes_runtime::BlindJudgeDecision>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let user_json =
                serde_json::to_string_pretty(packet).map_err(holmes_runtime::RuntimeError::Json)?;
            let case_id = self
                .broker
                .as_ref()
                .and_then(|b| b.store().read_arc().ok())
                .map(|s| s.case_id.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "standalone".into());
            let trace = self
                .broker
                .as_ref()
                .map(|b| TraceRecorder::new(b.clone(), "blind_judge", "blind-judge-1"));
            let policy = TokenEscalationPolicy::blind_judge();
            let outer_budget = effective_max_wall(BLIND_JUDGE_OUTER_BUDGET_SECS);
            let outer_started = std::time::Instant::now();
            tokio::time::timeout(outer_budget, async {
                let first_res = crate::provider::with_llm_session_id(
                    format!("{case_id}:blind-judge"),
                    TurnRunner::run_single_shot(SingleShotSpec {
                        provider: Arc::clone(&self.provider),
                        model: self.model.clone(),
                        system: BLIND_JUDGE_SYSTEM_PROMPT.to_string(),
                        user_prompt: user_json.clone(),
                        temperature: Some(0.0),
                        max_tokens: Some(policy.initial_max_tokens),
                        idle_timeout: effective_stream_idle_timeout(),
                        max_wall: effective_max_wall(BLIND_JUDGE_MAX_WALL_SECS),
                        vip_priority: false,
                        broker: self.broker.clone(),
                        usage: self.usage.clone(),
                        trace: trace.clone(),
                        turn_index: 1,
                    }),
                )
                .await;

                match &first_res {
                    Ok(resp) => {
                        if let Some(parsed) = parse_blind_judge_json(&resp.text) {
                            return Ok(parsed);
                        }
                    }
                    Err(err) if crate::loop_engine::is_llm_queue_wait_timeout_error(err) => {
                        return Err(holmes_runtime::RuntimeError::Sandbox(err.clone()));
                    }
                    Err(_) => {}
                }

                let remaining = outer_budget.saturating_sub(outer_started.elapsed());
                if remaining < std::time::Duration::from_millis(50) {
                    return match first_res {
                        Ok(resp) => Err(holmes_runtime::RuntimeError::Sandbox(format!(
                            "blind judge returned malformed JSON: {}",
                            preview_chars(resp.text.trim(), 180)
                        ))),
                        Err(err) => Err(holmes_runtime::RuntimeError::Sandbox(err)),
                    };
                }
                let retry_wall = remaining.min(effective_max_wall(BLIND_JUDGE_MAX_WALL_SECS));
                let retry_user = format!(
                    "{user_json}\n\n[BLIND JUDGE RETRY] Keep internal reasoning concise (<= 150 words) and output ONLY the final JSON verdict object immediately."
                );
                let second_resp = crate::provider::with_llm_session_id(
                    format!("{case_id}:blind-judge"),
                    TurnRunner::run_single_shot(SingleShotSpec {
                        provider: Arc::clone(&self.provider),
                        model: self.model.clone(),
                        system: BLIND_JUDGE_SYSTEM_PROMPT.to_string(),
                        user_prompt: retry_user,
                        temperature: Some(0.0),
                        max_tokens: Some(policy.escalated_max_tokens),
                        idle_timeout: effective_stream_idle_timeout(),
                        max_wall: retry_wall,
                        vip_priority: false,
                        broker: self.broker.clone(),
                        usage: self.usage.clone(),
                        trace,
                        turn_index: 2,
                    }),
                )
                .await
                .map_err(holmes_runtime::RuntimeError::Sandbox)?;
                parse_blind_judge_json(&second_resp.text).ok_or_else(|| {
                    holmes_runtime::RuntimeError::Sandbox(format!(
                        "blind judge returned malformed JSON after escalated retry: {}",
                        preview_chars(second_resp.text.trim(), 180)
                    ))
                })
            })
            .await
            .map_err(|_| {
                holmes_runtime::RuntimeError::Sandbox(format!(
                    "blind judge exceeded outer wall budget ({BLIND_JUDGE_OUTER_BUDGET_SECS}s)"
                ))
            })?
        })
    }
}
