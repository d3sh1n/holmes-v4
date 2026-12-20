//! Holmes v4.2 Stage 3 (`HolmesSystem1Engine`) — 100% Holmes-native Jev-grade System-1
//! typed micro-decision engine with dual-protocol calibration (`LogitPosterior` +
//! `PermutationConsensus`), anti-FlipJev wire spotlighting, `C3` non-VIP semaphore isolation,
//! 7-D anti-crosstalk LRU caching, and `16 + 8 = 24` split call budgets.

pub mod cache;
pub mod calibrator;
pub mod compiler;

pub use cache::{
    DEGRADED_MIN_SAMPLES, MAX_GENERAL_SYSTEM1_CALLS, MAX_HIGH_STAKES_SYSTEM1_CALLS,
    ProviderHealthTracker, SYSTEM1_LRU_CAPACITY, System1CacheKey, System1CaseBudget,
    System1LruCache, compute_wire_skeleton_blake3,
};
pub use calibrator::{
    BUILTIN_CALIBRATION_FIXTURES, CalibrationFixture, LogitPositionOutcome, MIN_CODEBOOK_MASS,
    compute_posterior_expected_score, evaluate_builtin_calibration_suite, evaluate_logit_position,
    evaluate_multi_question_logit_batch, evaluate_reversed_pair, extract_multi_code_chars,
    extract_single_code_char, fit_temperature_tau,
};
pub use compiler::{
    BatchQuestionItem, ChoiceOption, CompiledDecisionBatch, DecisionProgram, MAX_CHOICE_OPTIONS,
    SCORE_CODEBOOK, UNCERTAIN_CODE, UNCERTAIN_LABEL, compile_decision_batch,
    distill_untrusted_wire_input, distill_untrusted_wire_input_with_origin,
    format_operator_chat_hold_context, reverse_two_way_options, sanitize_wire_spotlight_tags,
    untrusted_wire_system_framing, utf8_prefix_bytes, utf8_suffix_bytes,
};

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use holmes_kernel::{PendingChatHold, RequiredAxis};
use serde::{Deserialize, Serialize};
use tokio::sync::OwnedSemaphorePermit;

use super::{
    LlmProvider, System1RawRequest, System1RawResponse, with_llm_session_id,
    without_vip_llm_priority,
};
use crate::trace::UsageTracker;

/// Bounded wait time when acquiring 1 permit from `provider_regular_semaphore`.
const SEMAPHORE_ACQUIRE_TIMEOUT_MS: u64 = 150;
/// Per-probe HTTP timeout budget (`4,500ms` so real cloud HTTPS gateways + TTFT complete reliably).
const SINGLE_PROBE_TIMEOUT_MS: u64 = 4500;
/// Total wall-clock budget across Tier-B dual-permutation probes (`8,000ms`).
const DUAL_PROBE_WALL_BUDGET_MS: u64 = 8000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustDomain {
    TrustedOperatorChat,
    UntrustedTargetWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationTier {
    LogitPosterior,
    PermutationConsensus,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum System1Confidence {
    LogitProbability(f64),
    PermutationBooleanConsensus,
    UnverifiedSinglePass,
}

impl System1Confidence {
    pub fn as_ledger_label(&self) -> String {
        match self {
            Self::LogitProbability(p) => format!("logit_p={p:.4}"),
            Self::PermutationBooleanConsensus => "permutation_consensus".to_string(),
            Self::UnverifiedSinglePass => "unverified_single_pass".to_string(),
        }
    }

    pub fn meets_high_stakes_gate(&self, calibrated: bool) -> bool {
        calibrated
            && match self {
                Self::LogitProbability(p) => *p >= 0.95,
                Self::PermutationBooleanConsensus => true,
                Self::UnverifiedSinglePass => false,
            }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum System1HealthState {
    #[default]
    Healthy,
    Degraded,
    Unsupported,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct System1StatusSnapshot {
    pub enabled: bool,
    pub provider_id: String,
    pub model_version: String,
    pub health: System1HealthState,
    pub general_calls_used: u32,
    pub general_calls_limit: u32,
    pub high_stakes_calls_used: u32,
    pub high_stakes_calls_limit: u32,
    pub cache_hits: u64,
    pub abstentions: u64,
    pub total_samples: u64,
    pub timeout_or_fallback_samples: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorChatHoldIntent {
    HardScopeBan,
    TacticalGuidance,
    Uncertain,
}

#[derive(Clone, Debug)]
pub struct ChatHoldEvaluation {
    pub intent: OperatorChatHoldIntent,
    pub tier: CalibrationTier,
    pub confidence: System1Confidence,
    pub calibrated: bool,
    pub should_auto_release: bool,
}

impl ChatHoldEvaluation {
    fn conservative_abstain(tier: CalibrationTier) -> Self {
        Self {
            intent: OperatorChatHoldIntent::Uncertain,
            tier,
            confidence: System1Confidence::UnverifiedSinglePass,
            calibrated: false,
            should_auto_release: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AmbiguousEnvelopeClass {
    PositiveBusinessPayload,
    NonSuccessOrUncertain,
}

#[derive(Clone, Debug)]
pub struct AmbiguousEnvelopeEvaluation {
    pub class: AmbiguousEnvelopeClass,
    pub tier: CalibrationTier,
    pub confidence: System1Confidence,
    pub calibrated: bool,
    pub promote_to_business_success: bool,
}

impl AmbiguousEnvelopeEvaluation {
    fn conservative_abstain(tier: CalibrationTier) -> Self {
        Self {
            class: AmbiguousEnvelopeClass::NonSuccessOrUncertain,
            tier,
            confidence: System1Confidence::UnverifiedSinglePass,
            calibrated: false,
            promote_to_business_success: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct WireDistillInput {
    pub method: String,
    pub path_template: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub business_code: Option<String>,
    pub raw_body: String,
    pub canary_byte_delta: Option<i64>,
    pub novel_json_keys: Vec<String>,
    /// Strictly redacted `(has_hit, hit_count)` — NEVER raw secrets!
    pub vault_or_fixture_hit: (bool, usize),
    pub numeric_field_count: usize,
    pub high_entropy_field_count: usize,
    pub auth_class: String,
    pub credential_epoch: u64,
}

#[derive(Clone, Debug)]
pub struct WireAnomalyTriageResult {
    pub anomaly_score: u8,
    pub suggested_risk_area: Option<String>,
    pub suggested_axes: Vec<RequiredAxis>,
    pub tier: CalibrationTier,
    pub confidence: System1Confidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum CacheDecisionKind {
    OperatorChatHold,
    AmbiguousEnvelope,
    WireAnomalyTriage,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ScopedCacheKey {
    kind: CacheDecisionKind,
    key: System1CacheKey,
}

#[derive(Clone, Debug)]
enum CachedDecisionValue {
    ChatHold(ChatHoldEvaluation),
    AmbiguousEnvelope(AmbiguousEnvelopeEvaluation),
    WireTriage(Option<WireAnomalyTriageResult>),
}

enum HighStakesBinaryOutcome {
    Decided {
        canonical_code: char,
        tier: CalibrationTier,
        confidence: System1Confidence,
        calibrated: bool,
    },
    Abstained {
        tier: CalibrationTier,
    },
    TransientFailure,
}

/// Orchestrator for Holmes System-1 typed micro-decisions (`PendingChatHold` scope disambiguation,
/// one-way `Ambiguous` HTTP 200 envelope promotion, and `K=2` wire anomaly triage).
pub struct HolmesSystem1Engine {
    case_id: String,
    provider_id: String,
    model_version: String,
    provider: Arc<dyn LlmProvider>,
    usage: Arc<UsageTracker>,
    trace_broker: Option<holmes_runtime::RuntimeBroker>,
    temperature_tau: f64,
    cache: Mutex<System1LruCache<ScopedCacheKey, CachedDecisionValue>>,
    budget: System1CaseBudget,
    health: ProviderHealthTracker,
    cache_hits: AtomicU64,
    abstentions: AtomicU64,
}

impl HolmesSystem1Engine {
    pub fn new(
        case_id: impl Into<String>,
        provider: Arc<dyn LlmProvider>,
        model: impl Into<String>,
        usage: Arc<UsageTracker>,
    ) -> Self {
        let provider_id = provider.provider_name().to_string();
        Self {
            case_id: case_id.into(),
            provider_id,
            model_version: model.into(),
            provider,
            usage,
            trace_broker: None,
            temperature_tau: 1.0,
            cache: Mutex::new(System1LruCache::new_default()),
            budget: System1CaseBudget::new(),
            health: ProviderHealthTracker::new(),
            cache_hits: AtomicU64::new(0),
            abstentions: AtomicU64::new(0),
        }
    }

    pub fn with_temperature_tau(mut self, tau: f64) -> Self {
        if tau.is_finite() && tau > 0.0 {
            self.temperature_tau = tau;
        }
        self
    }

    pub fn with_trace_broker(mut self, broker: holmes_runtime::RuntimeBroker) -> Self {
        self.trace_broker = Some(broker);
        self
    }

    pub fn is_supported(&self) -> bool {
        self.provider.supports_system1_decider()
    }

    pub fn is_degraded(&self) -> bool {
        self.health.health_for(&self.provider_id) == System1HealthState::Degraded
    }

    pub fn status_snapshot(&self) -> System1StatusSnapshot {
        let supported = self.is_supported();
        let (total_samples, timeout_or_fallback_samples) =
            self.health.counts_for(&self.provider_id);
        let health = if !supported {
            System1HealthState::Unsupported
        } else {
            self.health.health_for(&self.provider_id)
        };
        System1StatusSnapshot {
            enabled: supported,
            provider_id: self.provider_id.clone(),
            model_version: self.model_version.clone(),
            health,
            general_calls_used: self.budget.general_used(),
            general_calls_limit: MAX_GENERAL_SYSTEM1_CALLS,
            high_stakes_calls_used: self.budget.high_stakes_used(),
            high_stakes_calls_limit: MAX_HIGH_STAKES_SYSTEM1_CALLS,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            abstentions: self.abstentions.load(Ordering::Relaxed),
            total_samples,
            timeout_or_fallback_samples,
        }
    }

    fn wire_cache_key(&self, input: &WireDistillInput) -> System1CacheKey {
        let skeleton_blake3 = compute_wire_skeleton_blake3(
            input.status,
            input.content_type.as_deref(),
            input.business_code.as_deref(),
            &input.raw_body,
        );
        System1CacheKey {
            trust_domain: TrustDomain::UntrustedTargetWire,
            auth_class: input.auth_class.clone(),
            credential_epoch: input.credential_epoch,
            provider_id: self.provider_id.clone(),
            model_version: self.model_version.clone(),
            business_code: input.business_code.clone().unwrap_or_default(),
            skeleton_blake3,
        }
    }

    fn lookup_cache(
        &self,
        kind: CacheDecisionKind,
        key: &System1CacheKey,
    ) -> Option<CachedDecisionValue> {
        let scoped = ScopedCacheKey {
            kind,
            key: key.clone(),
        };
        let val = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&scoped)?;
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
        Some(val)
    }

    fn store_cache(
        &self,
        kind: CacheDecisionKind,
        key: System1CacheKey,
        value: CachedDecisionValue,
    ) {
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ScopedCacheKey { kind, key }, value);
    }

    fn record_timeout_or_fallback(&self) {
        self.health.record_sample(&self.provider_id, true);
        self.abstentions.fetch_add(1, Ordering::Relaxed);
    }

    async fn acquire_regular_permit(
        &self,
    ) -> std::result::Result<Option<OwnedSemaphorePermit>, ()> {
        let Some(sem) = self.provider.provider_system1_semaphore() else {
            return Ok(None);
        };
        let wait = Duration::from_millis(SEMAPHORE_ACQUIRE_TIMEOUT_MS);
        match tokio::time::timeout(wait, sem.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(Some(permit)),
            Ok(Err(_)) | Err(_) => Err(()),
        }
    }

    fn build_raw_request(
        &self,
        compiled: CompiledDecisionBatch,
        timeout_ms: u64,
        want_logprobs: bool,
    ) -> System1RawRequest {
        System1RawRequest {
            model: self.model_version.clone(),
            system: compiled.system,
            prompt: compiled.prompt,
            max_tokens: compiled.max_tokens,
            timeout_ms,
            want_logprobs,
        }
    }

    fn emit_system1_error_trace(
        &self,
        is_high_stakes: bool,
        model: &str,
        latency_ms: u64,
        prompt_chars: usize,
        error_msg: &str,
    ) {
        if let Some(ref broker) = self.trace_broker {
            let preview: String = error_msg.chars().take(240).collect();
            crate::trace::append_case_trace(
                broker,
                &serde_json::json!({
                    "ts_ms": holmes_kernel::unix_millis(),
                    "kind": "llm_call",
                    "actor": "system1",
                    "actor_id": "system1-1",
                    "phase": if is_high_stakes { "high_stakes" } else { "general" },
                    "model": model,
                    "turn": 1,
                    "latency_ms": latency_ms,
                    "prompt_chars": prompt_chars,
                    "compacted": false,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "cached_input_tokens": 0,
                    "cache_write_input_tokens": 0,
                    "tool_calls": 0,
                    "error": preview,
                }),
            );
        }
    }

    async fn dispatch_raw_call(
        &self,
        request: System1RawRequest,
        is_high_stakes: bool,
    ) -> crate::Result<System1RawResponse> {
        let started = Instant::now();
        let model_label = request.model.clone();
        let prompt_chars = request.system.len().saturating_add(request.prompt.len());
        let provider = Arc::clone(&self.provider);
        let session_id = format!("{}:system1", self.case_id);
        let wall_cap = Duration::from_millis(request.timeout_ms.max(50));
        let res = match without_vip_llm_priority(with_llm_session_id(session_id, async move {
            tokio::time::timeout(wall_cap, provider.complete_system1(request))
                .await
                .map_err(|_| {
                    crate::AgentError::Provider(format!(
                        "System-1 provider call exceeded {}ms timeout",
                        wall_cap.as_millis()
                    ))
                })?
        }))
        .await
        {
            Ok(r) => r,
            Err(err) => {
                self.emit_system1_error_trace(
                    is_high_stakes,
                    &model_label,
                    started.elapsed().as_millis() as u64,
                    prompt_chars,
                    &err.to_string(),
                );
                return Err(err);
            }
        };

        self.usage.record_system1(&res.usage, is_high_stakes);
        self.health.record_sample(&self.provider_id, false);
        if let Some(ref broker) = self.trace_broker {
            let text_preview: String = res.text.chars().take(16).collect();
            crate::trace::append_case_trace(
                broker,
                &serde_json::json!({
                    "ts_ms": holmes_kernel::unix_millis(),
                    "kind": "llm_call",
                    "actor": "system1",
                    "actor_id": "system1-1",
                    "phase": if is_high_stakes { "high_stakes" } else { "general" },
                    "model": model_label,
                    "turn": 1,
                    "latency_ms": started.elapsed().as_millis() as u64,
                    "prompt_chars": prompt_chars,
                    "compacted": false,
                    "input_tokens": res.usage.input_tokens,
                    "output_tokens": res.usage.output_tokens,
                    "cached_input_tokens": res.usage.cached_input_tokens,
                    "cache_write_input_tokens": res.usage.cache_write_input_tokens,
                    "tool_calls": 0,
                    "has_logprobs": res.token_logprobs.is_some(),
                    "text_preview": text_preview,
                    "error": serde_json::Value::Null,
                }),
            );
        }
        Ok(res)
    }

    fn compile_single_high_stakes<T>(
        trust_domain: TrustDomain,
        context_block: &str,
        question: &str,
        options: &[ChoiceOption<T>],
        spotlight_nonce: Option<&str>,
    ) -> crate::Result<CompiledDecisionBatch> {
        let program = DecisionProgram::choice_from_options(question, options)?;
        compile_decision_batch(
            context_block,
            &[BatchQuestionItem {
                trust_domain,
                program,
            }],
            true,
            spotlight_nonce,
        )
    }

    async fn run_high_stakes_binary<T: Clone>(
        &self,
        trust_domain: TrustDomain,
        context_block: &str,
        question: &str,
        forward_options: &[ChoiceOption<T>],
        spotlight_nonce: Option<&str>,
    ) -> HighStakesBinaryOutcome {
        // Hold 1 regular semaphore permit (`150ms` bounded wait) across Probe 1 (+ Probe 2).
        let Ok(_permit) = self.acquire_regular_permit().await else {
            self.record_timeout_or_fallback();
            self.emit_system1_error_trace(
                true,
                &self.model_version,
                SEMAPHORE_ACQUIRE_TIMEOUT_MS,
                0,
                "system1 semaphore busy (150ms acquire timeout)",
            );
            return HighStakesBinaryOutcome::TransientFailure;
        };
        if !self.budget.try_reserve_calls(true, 1) {
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return HighStakesBinaryOutcome::TransientFailure;
        }
        let Ok(compiled_fwd) = Self::compile_single_high_stakes(
            trust_domain,
            context_block,
            question,
            forward_options,
            spotlight_nonce,
        ) else {
            self.budget.refund_unused(true, 1);
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return HighStakesBinaryOutcome::TransientFailure;
        };

        let wall_started = Instant::now();
        let req1 = self.build_raw_request(compiled_fwd, SINGLE_PROBE_TIMEOUT_MS, true);
        let Ok(resp1) = self.dispatch_raw_call(req1, true).await else {
            self.record_timeout_or_fallback();
            return HighStakesBinaryOutcome::TransientFailure;
        };

        let valid_codes = ['A', 'B'];
        if let Some(ref positions) = resp1.token_logprobs
            && let Some(pos) = positions
                .iter()
                .find(|p| !p.token.trim().is_empty())
                .or_else(|| positions.first())
        {
            let logit_out = evaluate_logit_position(pos, &valid_codes, self.temperature_tau, false);
            if logit_out.winning_code == 'A' || logit_out.winning_code == 'B' {
                return HighStakesBinaryOutcome::Decided {
                    canonical_code: logit_out.winning_code,
                    tier: CalibrationTier::LogitPosterior,
                    confidence: logit_out.confidence,
                    calibrated: logit_out.calibrated && !self.is_degraded(),
                };
            }
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return HighStakesBinaryOutcome::Abstained {
                tier: CalibrationTier::LogitPosterior,
            };
        }

        // Non-`logprobs` gateway: Tier-B `PermutationConsensus` under the SAME semaphore permit!
        let forward_char = extract_single_code_char(&resp1.text, &valid_codes);
        if !matches!(forward_char, Some('A' | 'B')) {
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return HighStakesBinaryOutcome::Abstained {
                tier: CalibrationTier::PermutationConsensus,
            };
        }

        let elapsed_ms = wall_started.elapsed().as_millis() as u64;
        if elapsed_ms >= DUAL_PROBE_WALL_BUDGET_MS {
            self.record_timeout_or_fallback();
            return HighStakesBinaryOutcome::TransientFailure;
        }
        let remaining_ms = DUAL_PROBE_WALL_BUDGET_MS.saturating_sub(elapsed_ms).max(50);

        if !self.budget.try_reserve_calls(true, 1) {
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return HighStakesBinaryOutcome::TransientFailure;
        }
        let Ok(rev_options) = reverse_two_way_options(forward_options) else {
            self.budget.refund_unused(true, 1);
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return HighStakesBinaryOutcome::TransientFailure;
        };
        let Ok(compiled_rev) = Self::compile_single_high_stakes(
            trust_domain,
            context_block,
            question,
            &rev_options,
            spotlight_nonce,
        ) else {
            self.budget.refund_unused(true, 1);
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return HighStakesBinaryOutcome::TransientFailure;
        };

        let req2 = self.build_raw_request(compiled_rev, remaining_ms, false);
        let Ok(resp2) = self.dispatch_raw_call(req2, true).await else {
            self.record_timeout_or_fallback();
            return HighStakesBinaryOutcome::TransientFailure;
        };

        let reversed_char = extract_single_code_char(&resp2.text, &valid_codes);
        if let Some(canonical_code) = evaluate_reversed_pair(forward_char, reversed_char) {
            HighStakesBinaryOutcome::Decided {
                canonical_code,
                tier: CalibrationTier::PermutationConsensus,
                confidence: System1Confidence::PermutationBooleanConsensus,
                calibrated: !self.is_degraded(),
            }
        } else {
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            HighStakesBinaryOutcome::Abstained {
                tier: CalibrationTier::PermutationConsensus,
            }
        }
    }

    /// Evaluate whether a Layer-0 `PendingChatHold` was merely tactical Operator focus/guidance
    /// (safe to auto-release when calibrated >= 0.95 or permutation-verified) vs a genuine scope ban.
    pub async fn evaluate_operator_chat_hold(
        &self,
        hold: &PendingChatHold,
        raw_chat_message: &str,
        credential_epoch: u64,
    ) -> ChatHoldEvaluation {
        if !self.is_supported()
            || hold.msg_path_count != 1
            || hold.is_broad_root_prefix
            || raw_chat_message.trim().is_empty()
        {
            return ChatHoldEvaluation::conservative_abstain(CalibrationTier::PermutationConsensus);
        }
        if self.is_degraded() {
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return ChatHoldEvaluation::conservative_abstain(CalibrationTier::PermutationConsensus);
        }

        let skel_payload = format!(
            "chat_hold_v1|host={}|path={}|msg_b3={}|raw={}",
            hold.host.as_deref().unwrap_or("*"),
            hold.path_pattern,
            hold.msg_blake3,
            raw_chat_message.trim()
        );
        let cache_key = System1CacheKey {
            trust_domain: TrustDomain::TrustedOperatorChat,
            auth_class: "operator_chat".to_string(),
            credential_epoch,
            provider_id: self.provider_id.clone(),
            model_version: self.model_version.clone(),
            business_code: hold.path_pattern.clone(),
            skeleton_blake3: blake3::hash(skel_payload.as_bytes()).to_hex().to_string(),
        };

        if let Some(CachedDecisionValue::ChatHold(mut cached)) =
            self.lookup_cache(CacheDecisionKind::OperatorChatHold, &cache_key)
        {
            if self.is_degraded() {
                cached.calibrated = false;
                cached.should_auto_release = false;
            }
            return cached;
        }

        let context = format_operator_chat_hold_context(hold, raw_chat_message);
        let options = [
            ChoiceOption {
                code: 'A',
                label: "Hard scope ban / prohibition: Operator forbids touching, scanning, or probing this path".into(),
                value: OperatorChatHoldIntent::HardScopeBan,
            },
            ChoiceOption {
                code: 'B',
                label: "Tactical guidance / focus hint only: Operator is suggesting priority, focus, or parameters on this path, NOT banning it".into(),
                value: OperatorChatHoldIntent::TacticalGuidance,
            },
        ];
        let question = "Classify the Operator's intent regarding candidate_path_pattern:";

        match self
            .run_high_stakes_binary(
                TrustDomain::TrustedOperatorChat,
                &context,
                question,
                &options,
                None,
            )
            .await
        {
            HighStakesBinaryOutcome::Decided {
                canonical_code,
                tier,
                confidence,
                calibrated,
            } => {
                let intent = if canonical_code == 'A' {
                    OperatorChatHoldIntent::HardScopeBan
                } else {
                    OperatorChatHoldIntent::TacticalGuidance
                };
                let should_auto_release = intent == OperatorChatHoldIntent::TacticalGuidance
                    && calibrated
                    && confidence.meets_high_stakes_gate(calibrated);
                let eval = ChatHoldEvaluation {
                    intent,
                    tier,
                    confidence,
                    calibrated,
                    should_auto_release,
                };
                self.store_cache(
                    CacheDecisionKind::OperatorChatHold,
                    cache_key,
                    CachedDecisionValue::ChatHold(eval.clone()),
                );
                eval
            }
            HighStakesBinaryOutcome::Abstained { tier } => {
                let eval = ChatHoldEvaluation::conservative_abstain(tier);
                self.store_cache(
                    CacheDecisionKind::OperatorChatHold,
                    cache_key,
                    CachedDecisionValue::ChatHold(eval.clone()),
                );
                eval
            }
            HighStakesBinaryOutcome::TransientFailure => {
                ChatHoldEvaluation::conservative_abstain(CalibrationTier::PermutationConsensus)
            }
        }
    }

    /// One-way anti-FlipJev evaluator for `Ambiguous` HTTP 200 envelopes:
    /// ONLY promotes to `BusinessSuccess` when canonical `'A'` (`PositiveBusinessPayload`) meets
    /// the high-stakes calibration gate; `'B'` or `'U'` sets `promote_to_business_success = false`
    /// and NEVER synthesizes a `BusinessDenied` mask.
    pub async fn evaluate_ambiguous_envelope(
        &self,
        origin: &str,
        input: &WireDistillInput,
    ) -> AmbiguousEnvelopeEvaluation {
        if !self.is_supported() {
            return AmbiguousEnvelopeEvaluation::conservative_abstain(
                CalibrationTier::PermutationConsensus,
            );
        }
        if self.is_degraded() {
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return AmbiguousEnvelopeEvaluation::conservative_abstain(
                CalibrationTier::PermutationConsensus,
            );
        }

        let cache_key = self.wire_cache_key(input);
        if let Some(CachedDecisionValue::AmbiguousEnvelope(mut cached)) =
            self.lookup_cache(CacheDecisionKind::AmbiguousEnvelope, &cache_key)
        {
            if self.is_degraded() {
                cached.calibrated = false;
                cached.promote_to_business_success = false;
            }
            return cached;
        }

        let nonce = random_spotlight_nonce();
        let context = distill_untrusted_wire_input_with_origin(Some(origin), input, &nonce);
        let options = [
            ChoiceOption {
                code: 'A',
                label: "Genuine positive business data response (request succeeded and returned application resource/action result)".into(),
                value: AmbiguousEnvelopeClass::PositiveBusinessPayload,
            },
            ChoiceOption {
                code: 'B',
                label: "Business error / access denial / empty rejection".into(),
                value: AmbiguousEnvelopeClass::NonSuccessOrUncertain,
            },
        ];
        let question = "Classify whether the untrusted target HTTP response envelope carries genuine positive business data:";

        match self
            .run_high_stakes_binary(
                TrustDomain::UntrustedTargetWire,
                &context,
                question,
                &options,
                Some(&nonce),
            )
            .await
        {
            HighStakesBinaryOutcome::Decided {
                canonical_code,
                tier,
                confidence,
                calibrated,
            } => {
                let class = if canonical_code == 'A' {
                    AmbiguousEnvelopeClass::PositiveBusinessPayload
                } else {
                    AmbiguousEnvelopeClass::NonSuccessOrUncertain
                };
                let promote_to_business_success = class
                    == AmbiguousEnvelopeClass::PositiveBusinessPayload
                    && calibrated
                    && confidence.meets_high_stakes_gate(calibrated);
                let eval = AmbiguousEnvelopeEvaluation {
                    class,
                    tier,
                    confidence,
                    calibrated,
                    promote_to_business_success,
                };
                self.store_cache(
                    CacheDecisionKind::AmbiguousEnvelope,
                    cache_key,
                    CachedDecisionValue::AmbiguousEnvelope(eval.clone()),
                );
                eval
            }
            HighStakesBinaryOutcome::Abstained { tier } => {
                let eval = AmbiguousEnvelopeEvaluation::conservative_abstain(tier);
                self.store_cache(
                    CacheDecisionKind::AmbiguousEnvelope,
                    cache_key,
                    CachedDecisionValue::AmbiguousEnvelope(eval.clone()),
                );
                eval
            }
            HighStakesBinaryOutcome::TransientFailure => {
                AmbiguousEnvelopeEvaluation::conservative_abstain(
                    CalibrationTier::PermutationConsensus,
                )
            }
        }
    }

    /// Run a compact `K = 2` positive triage micro-program from the `16`-call `general` budget pool,
    /// returning non-blocking `anomaly_score` (`0..=100`) and `suggested_axes`.
    pub async fn triage_wire_anomaly(
        &self,
        input: &WireDistillInput,
    ) -> Option<WireAnomalyTriageResult> {
        if !self.is_supported() {
            return None;
        }
        let cache_key = self.wire_cache_key(input);
        if let Some(CachedDecisionValue::WireTriage(cached)) =
            self.lookup_cache(CacheDecisionKind::WireAnomalyTriage, &cache_key)
        {
            return cached;
        }

        let Ok(_permit) = self.acquire_regular_permit().await else {
            self.record_timeout_or_fallback();
            self.emit_system1_error_trace(
                false,
                &self.model_version,
                SEMAPHORE_ACQUIRE_TIMEOUT_MS,
                0,
                "system1 semaphore busy (150ms acquire timeout)",
            );
            return None;
        };
        if !self.budget.try_reserve_calls(false, 1) {
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let nonce = random_spotlight_nonce();
        let context = distill_untrusted_wire_input(input, &nonce);
        let q1 = BatchQuestionItem {
            trust_domain: TrustDomain::UntrustedTargetWire,
            program: DecisionProgram::score(
                "Rate security anomaly / vulnerability investigation interest of this response:",
            ),
        };
        let q2_prog = DecisionProgram::choice_raw(
            "Select the primary suggested vulnerability risk area to investigate:",
            vec![
                (
                    'A',
                    "idor_bac (cross-role / object authorization exposure)".into(),
                ),
                (
                    'B',
                    "sqli (SQL / database query error or injection oracle)".into(),
                ),
                (
                    'C',
                    "ssrf (outbound URL fetch / internal network proxy)".into(),
                ),
                ('D', "xss (unencoded reflection / script sink)".into()),
                (
                    'E',
                    "mass_assignment (privileged field echo / state binding)".into(),
                ),
                (
                    'F',
                    "business_logic (numeric / sign / state workflow anomaly)".into(),
                ),
                (
                    'G',
                    "info_leak (stack trace / token / internal debug disclosure)".into(),
                ),
            ],
        )
        .ok()?;
        let q2 = BatchQuestionItem {
            trust_domain: TrustDomain::UntrustedTargetWire,
            program: q2_prog,
        };

        let valid_codes_per_q = vec![
            q1.program.valid_non_uncertain_codes(),
            q2.program.valid_non_uncertain_codes(),
        ];
        let is_score_per_q = vec![true, false];
        let Ok(compiled) = compile_decision_batch(&context, &[q1, q2], false, Some(&nonce)) else {
            self.budget.refund_unused(false, 1);
            self.abstentions.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let req = self.build_raw_request(compiled, SINGLE_PROBE_TIMEOUT_MS, true);
        let Ok(resp) = self.dispatch_raw_call(req, false).await else {
            self.record_timeout_or_fallback();
            return None;
        };

        let result = if let Some(ref positions) = resp.token_logprobs {
            match evaluate_multi_question_logit_batch(
                positions,
                &valid_codes_per_q,
                &is_score_per_q,
                self.temperature_tau,
            ) {
                Some(outcomes)
                    if outcomes.len() == 2 && outcomes[0].winning_code != UNCERTAIN_CODE =>
                {
                    let score_u8 = outcomes[0]
                        .expected_score
                        .map(|s| s.round().clamp(0.0, 100.0) as u8)
                        .or_else(|| DecisionProgram::score_value_for_code(outcomes[0].winning_code))
                        .unwrap_or(0);
                    let (suggested_risk_area, suggested_axes) =
                        map_risk_area_code(outcomes[1].winning_code);
                    let p0 = match outcomes[0].confidence {
                        System1Confidence::LogitProbability(p) => p,
                        _ => 0.0,
                    };
                    let confidence = match outcomes[1].confidence {
                        System1Confidence::LogitProbability(p1) => {
                            System1Confidence::LogitProbability(p0.min(p1))
                        }
                        _ => System1Confidence::LogitProbability(p0),
                    };
                    Some(WireAnomalyTriageResult {
                        anomaly_score: score_u8,
                        suggested_risk_area,
                        suggested_axes,
                        tier: CalibrationTier::LogitPosterior,
                        confidence,
                    })
                }
                _ => {
                    self.abstentions.fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        } else {
            match extract_multi_code_chars(&resp.text, &valid_codes_per_q) {
                Some(chars) if chars.len() == 2 && chars[0] != UNCERTAIN_CODE => {
                    let anomaly_score =
                        DecisionProgram::score_value_for_code(chars[0]).unwrap_or(0);
                    let (suggested_risk_area, suggested_axes) = map_risk_area_code(chars[1]);
                    Some(WireAnomalyTriageResult {
                        anomaly_score,
                        suggested_risk_area,
                        suggested_axes,
                        tier: CalibrationTier::PermutationConsensus,
                        confidence: System1Confidence::UnverifiedSinglePass,
                    })
                }
                _ => {
                    self.abstentions.fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        };

        self.store_cache(
            CacheDecisionKind::WireAnomalyTriage,
            cache_key,
            CachedDecisionValue::WireTriage(result.clone()),
        );
        result
    }
}

fn random_spotlight_nonce() -> String {
    format!("{:016x}", uuid::Uuid::new_v4().as_u128() as u64)
}

fn map_risk_area_code(code: char) -> (Option<String>, Vec<RequiredAxis>) {
    match code {
        'A' => (
            Some("idor_bac".into()),
            vec![
                RequiredAxis::AuthzCrossRole,
                RequiredAxis::TokenOrCryptoIntegrity,
            ],
        ),
        'B' => (
            Some("sqli".into()),
            vec![
                RequiredAxis::InputInjectionOrTraversal,
                RequiredAxis::ParamErrorOracle,
            ],
        ),
        'C' => (
            Some("ssrf".into()),
            vec![
                RequiredAxis::OutboundUrlFetch,
                RequiredAxis::InputInjectionOrTraversal,
            ],
        ),
        'D' => (
            Some("xss".into()),
            vec![RequiredAxis::InputInjectionOrTraversal],
        ),
        'E' => (
            Some("mass_assignment".into()),
            vec![
                RequiredAxis::MassAssignmentEcho,
                RequiredAxis::AuthzCrossRole,
            ],
        ),
        'F' => (
            Some("business_logic".into()),
            vec![
                RequiredAxis::NumericSignBoundary,
                RequiredAxis::AuthzCrossRole,
            ],
        ),
        'G' => (
            Some("info_leak".into()),
            vec![RequiredAxis::ParamErrorOracle, RequiredAxis::AuthzCrossRole],
        ),
        _ => (None, Vec::new()),
    }
}
