use std::collections::BTreeSet;

use crate::model::{
    ActorRole, BoundaryPolicy, EndpointObservation, EndpointSignal, ExecutionRecord,
    ExecutionStatus, Finding, FindingClass, FindingGranularity, FindingStatus, SeverityCandidate,
    TargetSpec, VerificationSpec, WebIntelUsage, endpoint_path_template, endpoint_vector,
};
use crate::store::CaseStore;

pub(super) fn open_default_case(dir: &std::path::Path) -> CaseStore {
    let store = CaseStore::new(dir);
    store
        .open_case(
            "case-v4",
            "Verify multi-tenant order refund invariants and binary helper safety",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://app.example.test:8443".into(),
                    notes: Some("primary web api".into()),
                },
                TargetSpec::RepoPath {
                    id: "order-svc".into(),
                    path: "/srv/repos/order-svc".into(),
                    commit: Some("a1b2c3d".into()),
                    bound_web_origin: None,
                },
                TargetSpec::BinaryFile {
                    id: "signer-bin".into(),
                    path: "/srv/bins/signer".into(),
                    sha256: None,
                    format: Some("elf64".into()),
                },
                TargetSpec::Cidr {
                    cidr: "10.20.0.0/16".into(),
                    notes: Some("lab subnet".into()),
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store
}

// ---------------------------------------------------------------------------
// P4-ENDPOINT-LEDGER: deterministic fold, templates, vectors, projections
// ---------------------------------------------------------------------------

pub(super) fn ledger_obs(
    method: &str,
    path: &str,
    role: &str,
    status: Option<u16>,
    signal: EndpointSignal,
    on_wire: bool,
) -> EndpointObservation {
    // `path` may carry a query for convenience; a real observation never does.
    let raw_target = path;
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    EndpointObservation {
        method: method.into(),
        origin: "http://127.0.0.1:8080".into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::extract_operation(method, raw_target, None),
        role: role.into(),
        vector: endpoint_vector(path, query, None),
        status,
        signal,
        content_type: None,
        body_len: 10,
        actor: ActorRole::Worker,
        execution_id: None,
        artifact_hash: None,
        intent_id: Some("int-1".into()),
        on_wire,
        observed_at_ms: 1,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
    }
}

pub(super) fn ledger_exec(store: &CaseStore, id: u32, observation: EndpointObservation) {
    store
        .record_execution(ExecutionRecord {
            id: format!("exec-{id}"),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: None,
            args_preview: format!("{} {}", observation.method, observation.path),
            status: ExecutionStatus::Succeeded,
            exit_code: observation.status.map(|s| s as i32),
            artifact_hashes: BTreeSet::new(),
            started_at_ms: 0,
            finished_at_ms: Some(1),
            intent_id: None,
            error: None,
            endpoint: Some(observation),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
}

/// Web-only Case (no white-box targets, so the provenance guard is exercised strictly).
pub(super) fn open_intel_case(dir: &std::path::Path) -> CaseStore {
    let store = CaseStore::new(dir);
    store
        .open_case(
            "case-v4",
            "Known-component assessment with external intel",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    store
}

pub(super) fn intel_record(
    id: &str,
    actor: ActorRole,
    tool: &str,
    target: Option<&str>,
    status: ExecutionStatus,
    artifacts: &[&crate::ArtifactMeta],
    usage: Option<WebIntelUsage>,
) -> ExecutionRecord {
    ExecutionRecord {
        id: id.into(),
        actor,
        actor_id: match actor {
            ActorRole::Verifier => "verifier-1",
            _ => "worker-1",
        }
        .into(),
        tool: tool.into(),
        target: target.map(str::to_string),
        args_preview: format!("{tool} probe"),
        status,
        exit_code: None,
        artifact_hashes: artifacts.iter().map(|a| a.hash.clone()).collect(),
        started_at_ms: 0,
        finished_at_ms: Some(1),
        intent_id: None,
        error: None,
        endpoint: None,
        intel_usage: usage,
        denial_kind: None,
        attempt_id: None,
        capability_receipts: Vec::new(),
    }
}

pub(super) fn intel_finding(id: &str, hashes: &[String], script_hash: &str) -> Finding {
    Finding {
        id: id.into(),
        title: format!("Finding {id}"),
        class: FindingClass::BusinessLogicFlaw,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-284".into()),
        target: "https://app.example.test".into(),
        summary: "summary".into(),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: hashes.iter().cloned().collect(),
        verification: VerificationSpec::CommandPoC {
            command: "python3".into(),
            args: vec!["poc.py".into()],
            cwd: None,
            expect_exit_code: Some(0),
            expect_stdout_contains: Some("CONFIRMED".into()),
            expect_stderr_contains: None,
            script_artifact_hash: Some(script_hash.into()),
            timeout_secs: 30,
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    }
}

// ---------------------------------------------------------------------------
// Issue #106 (v4.5): Kernel Settlement Verdicts, FN1/FN2 Wire Parity Gates,
// Honest Completion Audit, TacticalPhase Scheduling & Zero-Stale Guard Lens
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(super) fn record_wire_http_exchange(
    store: &CaseStore,
    exec_id: &str,
    origin: &str,
    method: &str,
    path: &str,
    role: &str,
    status: Option<u16>,
    signal: EndpointSignal,
    req_headers: &[&str],
    req_body: Option<&str>,
    resp_body: &[u8],
) -> String {
    let meta = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            format!("{method} {origin}{path} ({exec_id})"),
            resp_body,
        )
        .unwrap();
    let req_header_names: BTreeSet<String> = req_headers
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let req_body_keys = EndpointObservation::extract_json_body_keys(req_body);
    let response_envelope_deny_hint = status.is_some_and(|st| {
        EndpointObservation::detect_response_envelope_deny_hint(
            st,
            Some("application/json"),
            resp_body,
        )
    });
    let (envelope_verdict, business_code) = match status {
        Some(st) if (200..300).contains(&st) => {
            let (v, code) = EndpointObservation::classify_envelope_physical(
                st,
                Some("application/json"),
                resp_body,
            );
            (Some(v), code)
        }
        _ => (None, None),
    };
    let obs = EndpointObservation {
        method: method.to_ascii_uppercase(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::extract_operation(method, path, req_body),
        role: role.into(),
        vector: endpoint_vector(path, "", req_body),
        status,
        signal,
        content_type: Some("application/json".into()),
        body_len: resp_body.len() as u64,
        actor: ActorRole::Worker,
        execution_id: Some(exec_id.into()),
        artifact_hash: Some(meta.hash.clone()),
        intent_id: None,
        on_wire: status.is_some() && !matches!(signal, EndpointSignal::TransportError),
        observed_at_ms: 1_000,
        req_header_names,
        req_body_keys,
        response_envelope_deny_hint,
        envelope_verdict,
        business_code,
        attempt_id: None,
        explicit_ban_signature: false,
    };
    store
        .record_execution(ExecutionRecord {
            id: exec_id.into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(origin.into()),
            args_preview: format!("{method} {origin}{path}"),
            status: if status.is_some() {
                ExecutionStatus::Succeeded
            } else {
                ExecutionStatus::Failed
            },
            exit_code: status.map(i32::from),
            artifact_hashes: [meta.hash.clone()].into(),
            started_at_ms: 1_000,
            finished_at_ms: Some(1_010),
            intent_id: None,
            error: None,
            endpoint: Some(obs),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    meta.hash
}
