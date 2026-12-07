//! Clean-context `VerifierNode` and Tier-2 narrative-blind `LlmSemanticTruthJudge` (`#101`).

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use holmes_kernel::CaseOperationalState;
use holmes_runtime::RuntimeBroker;
use uuid::Uuid;

use crate::loop_engine::{
    BLIND_JUDGE_MAX_WALL_SECS, InFlightGuard, SingleShotSpec, TokenEscalationPolicy, TurnRunner,
    effective_max_wall, effective_stream_idle_timeout,
};
use crate::prompts::{BLIND_JUDGE_SYSTEM_PROMPT, parse_blind_judge_json};
use crate::provider::LlmProvider;
use crate::trace::{TraceRecorder, UsageTracker, preview_chars};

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
    let verified_fid = if let Some((fid, iid)) = target_key.split_once('#') {
        let _ = broker
            .run_background_instance_verification(&verifier_id, verifier_model, fid, iid)
            .await;
        fid
    } else {
        let _ = broker
            .run_background_verification(&verifier_id, verifier_model, &target_key)
            .await;
        target_key.as_str()
    };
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
            let resp = crate::provider::with_llm_session_id(
                format!("{case_id}:blind-judge"),
                TurnRunner::run_single_shot(SingleShotSpec {
                    provider: Arc::clone(&self.provider),
                    model: self.model.clone(),
                    system: BLIND_JUDGE_SYSTEM_PROMPT.to_string(),
                    user_prompt: user_json,
                    temperature: Some(0.0),
                    max_tokens: Some(TokenEscalationPolicy::blind_judge().initial_max_tokens),
                    idle_timeout: effective_stream_idle_timeout(),
                    max_wall: effective_max_wall(BLIND_JUDGE_MAX_WALL_SECS),
                    vip_priority: false,
                    broker: self.broker.clone(),
                    usage: self.usage.clone(),
                    trace,
                }),
            )
            .await
            .map_err(holmes_runtime::RuntimeError::Sandbox)?;
            parse_blind_judge_json(&resp.text).ok_or_else(|| {
                holmes_runtime::RuntimeError::Sandbox(format!(
                    "blind judge returned malformed JSON: {}",
                    preview_chars(resp.text.trim(), 180)
                ))
            })
        })
    }
}
