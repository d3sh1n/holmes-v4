//! Receipt-linked Stage-1 replay persistence & 0-packet Stage-2 `BlindJudge` re-entry (`v4.2.2` `P3.2`).
//!
//! Security & Determinism Invariants:
//! 1. Only looks up `persisted_blind_judge_packet` via `VerificationReceipt.artifact_hashes`
//!    (ledger events restricted to `ActorRole::Verifier | ActorRole::Operator`), never from
//!    writable workspace paths or unverified candidate artifacts.
//! 2. Requires exact `spec_hash` equality AND explicit `"tier1_passed": true` inside the persisted
//!    envelope; any `Spec-Repair` edit changes `spec_hash` and runs fresh Stage-1 replay.
//! 3. When a stateful mutating spec previously passed Stage-1 (`tier1_passed_before_judge` or
//!    Stage-2 judge error receipt) and its persisted packet is missing/cleaned, or after 2
//!    Stage-2 judge failures on the same `spec_hash`, converges deterministically to
//!    `VerificationOutcome::Tier1ReplayedPendingReview` (`0` destructive replay packets).

use holmes_kernel::{CaseStore, VerificationOutcome, VerificationReceipt, VerificationSpec};
use serde_json::{Value, json};

use crate::broker::BlindJudgePacket;

pub(crate) enum Stage1ReentryDisposition {
    RunStage1Normally,
    RehydratePersistedStage1 {
        summary: String,
        raw_report: Value,
        packet: Box<BlindJudgePacket>,
        prior_stage2_failures: usize,
    },
    ConvergePendingReviewMissingStatefulPacket {
        summary: String,
        raw_report: Value,
    },
}

pub(crate) fn is_stateful_mutating_spec(spec: &VerificationSpec) -> bool {
    match spec {
        VerificationSpec::HttpReplay { method, .. } => !matches!(
            method.trim().to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS"
        ),
        VerificationSpec::HttpSequence { steps, .. } => steps.iter().any(|st| {
            !matches!(
                st.method.trim().to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            )
        }),
        VerificationSpec::CommandPoC { .. } => true,
        VerificationSpec::BrowserCheck { steps, .. } => !steps.is_empty(),
        VerificationSpec::StaticCodeProof { .. } => false,
        VerificationSpec::CrashTrace { .. } => false,
        VerificationSpec::HttpRace {
            setup_steps,
            race_requests,
            verify_steps,
            ..
        } => setup_steps
            .iter()
            .chain(race_requests.iter())
            .chain(verify_steps.iter())
            .any(|st| {
                !matches!(
                    st.method.trim().to_ascii_uppercase().as_str(),
                    "GET" | "HEAD" | "OPTIONS"
                )
            }),
        VerificationSpec::AsyncOob { trigger_spec, .. } => is_stateful_mutating_spec(trigger_spec),
        VerificationSpec::AsyncStatePoll { trigger_steps, .. } => trigger_steps.iter().any(|st| {
            !matches!(
                st.method.trim().to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            )
        }),
    }
}

pub(crate) fn inspect_receipt_linked_stage1_reentry(
    store: &CaseStore,
    cur_verifications: &[VerificationReceipt],
    spec: &VerificationSpec,
    spec_hash: &str,
) -> Stage1ReentryDisposition {
    let Some(last) = cur_verifications.last() else {
        return Stage1ReentryDisposition::RunStage1Normally;
    };
    if last.verification_hash.as_deref() != Some(spec_hash)
        || !matches!(
            last.outcome,
            VerificationOutcome::Inconclusive | VerificationOutcome::Tier1ReplayedPendingReview
        )
    {
        return Stage1ReentryDisposition::RunStage1Normally;
    }

    let prior_stage2_failures = cur_verifications
        .iter()
        .filter(|r| {
            r.verification_hash.as_deref() == Some(spec_hash)
                && matches!(
                    r.outcome,
                    VerificationOutcome::Inconclusive
                        | VerificationOutcome::Tier1ReplayedPendingReview
                )
                && r.summary.contains("tier2_blind_judge error")
        })
        .count();

    let mut saw_prior_tier1_passed_marker = last.summary.contains("tier2_blind_judge error");

    for hash in &last.artifact_hashes {
        let Ok(bytes) = store.read_artifact(hash) else {
            continue;
        };
        let Ok(mut report_val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if report_val
            .get("tier1_passed_before_judge")
            .and_then(Value::as_bool)
            == Some(true)
        {
            saw_prior_tier1_passed_marker = true;
        }
        let Some(persisted) = report_val
            .as_object_mut()
            .and_then(|m| m.remove("persisted_blind_judge_packet"))
        else {
            continue;
        };
        let tier1_flag = persisted
            .get("tier1_passed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let persisted_hash = persisted
            .get("spec_hash")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !tier1_flag || persisted_hash != spec_hash {
            continue;
        }
        let Some(pkt_val) = persisted.get("packet").cloned() else {
            continue;
        };
        let Ok(packet) = serde_json::from_value::<BlindJudgePacket>(pkt_val) else {
            continue;
        };
        if !packet.tier1_passed {
            continue;
        }
        let summary = persisted
            .get("summary")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| packet.tier1_summary.clone());
        return Stage1ReentryDisposition::RehydratePersistedStage1 {
            summary,
            raw_report: report_val,
            packet: Box::new(packet),
            prior_stage2_failures: prior_stage2_failures.max(1),
        };
    }

    if saw_prior_tier1_passed_marker && is_stateful_mutating_spec(spec) {
        return Stage1ReentryDisposition::ConvergePendingReviewMissingStatefulPacket {
            summary: format!(
                "{} [tier1_replayed_pending_review: prior Stage-1 stateful replay already executed for spec {}; persisted BlindJudgePacket unavailable so skipping destructive 2nd replay]",
                last.summary,
                &spec_hash[..12.min(spec_hash.len())]
            ),
            raw_report: json!({
                "status": "tier1_replayed_pending_review",
                "reason": "missing_persisted_blind_judge_packet_on_stateful_spec",
                "spec_hash": spec_hash,
            }),
        };
    }

    Stage1ReentryDisposition::RunStage1Normally
}

pub(crate) fn attach_persisted_stage1_packet(
    raw_report: &mut Value,
    spec_hash: &str,
    stage1_summary: &str,
    packet: &BlindJudgePacket,
) {
    if !packet.tier1_passed {
        return;
    }
    if let Some(obj) = raw_report.as_object_mut() {
        obj.insert("tier1_passed_before_judge".into(), Value::Bool(true));
        obj.insert(
            "persisted_blind_judge_packet".into(),
            json!({
                "tier1_passed": true,
                "spec_hash": spec_hash,
                "summary": stage1_summary,
                "packet": packet,
            }),
        );
    }
}
