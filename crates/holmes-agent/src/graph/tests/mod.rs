//! Unit and closed-loop integration regression suites for `GraphReactor`, `E0..E8` triggers,
//! and `GraphCursors` (`#101` Slices 3 & 4).

mod completion_e8;
mod reactor_funnel;
mod triggers_scheduling;

use crate::provider::{ChatRequest, LlmProvider, LlmResponse, TokenUsage};
use holmes_kernel::{
    Finding, FindingClass, FindingGranularity, FindingStatus, SeverityCandidate, VerificationSpec,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct IdleMockProvider;

#[async_trait::async_trait]
impl LlmProvider for IdleMockProvider {
    fn provider_name(&self) -> &str {
        "idle-mock"
    }
    async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
        Ok(LlmResponse {
            text: "done".into(),
            tool_calls: Vec::new(),
            usage: TokenUsage::default(),
            reasoning_exhausted: false,
        })
    }
}

pub(super) fn sample_http_spec(url: &str, needle: &str) -> VerificationSpec {
    VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: url.into(),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some(needle.into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    }
}

pub(super) fn sample_finding(id: &str, target: &str, needle: &str, proposed_rev: u64) -> Finding {
    Finding {
        id: id.into(),
        title: format!("Finding {id}"),
        class: FindingClass::SensitiveDataExposure,
        severity_candidate: SeverityCandidate::High,
        cwe: None,
        target: target.into(),
        summary: "summary".into(),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::new(),
        verification: sample_http_spec(target, needle),
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: proposed_rev,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: Some(SeverityCandidate::High),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    }
}
