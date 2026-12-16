//! `v4.6.4`: Server tests for `GET /api/cases/{id}/whitebox-coverage`, assurance-level &
//! SARIF `codeFlows` report exports, and lossless legacy ledger replay.

use std::collections::BTreeSet;
use std::path::Path;

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, CodeProofSpan, CodeSpanRole, Finding, FindingClass,
    FindingGranularity, FindingStatus, SeverityCandidate, TargetSpec, VerificationAssurance,
    VerificationOutcome, VerificationReceipt, VerificationSpec,
};
use serde_json::Value;
use tokio::net::TcpListener;

use crate::{AppState, build_router, report};

#[tokio::test]
async fn whitebox_coverage_endpoint_and_reports_with_codeflows() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("demo-php");
    std::fs::create_dir_all(repo.join("api")).unwrap();
    std::fs::write(repo.join("index.php"), "<?php echo $_GET['x']; ?>\n").unwrap();
    std::fs::write(
        repo.join("api/redeem.php"),
        "<?php function redeem($pdo){ return $pdo->query($_POST['code']); } ?>\n",
    )
    .unwrap();

    let token = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app_state = AppState::new(tmp.path().join("root"), token.to_string())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(app_state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let case_dir = app_state.root_dir.join("case-wb-srv");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-wb-srv",
            "Whitebox report test",
            vec![TargetSpec::RepoPath {
                id: "demo-php".into(),
                path: repo.to_string_lossy().into_owned(),
                commit: None,
                bound_web_origin: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let f = Finding {
        id: "f-wb-sql".into(),
        title: "SQL concatenation in redeem".into(),
        class: FindingClass::Injection,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-89".into()),
        target: "repo:demo-php".into(),
        summary: "POST code concatenated into query.".into(),
        impact: "Database read/write.".into(),
        remediation: Some("Use prepared statements.".into()),
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::new(),
        verification: VerificationSpec::StaticCodeProof {
            repo_target_id: "demo-php".into(),
            commit: None,
            file_path: "api/redeem.php".into(),
            start_line: 1,
            end_line: 1,
            dataflow_summary: "POST code -> query".into(),
            harness_command: None,
            expect_harness_stdout_contains: None,
            trace_spans: vec![
                CodeProofSpan {
                    role: CodeSpanRole::Source,
                    repo_target_id: None,
                    file_path: "index.php".into(),
                    start_line: 1,
                    end_line: 1,
                    note: Some("entry".into()),
                },
                CodeProofSpan {
                    role: CodeSpanRole::Sink,
                    repo_target_id: None,
                    file_path: "api/redeem.php".into(),
                    start_line: 1,
                    end_line: 1,
                    note: Some("raw query".into()),
                },
            ],
            preconditions: vec!["authenticated_user".into()],
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: Some("repo://demo-php/api/redeem.php#raw-sql".into()),
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: Some(SeverityCandidate::High),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };
    store
        .propose_finding(ActorRole::Worker, "worker-1", f)
        .unwrap();
    let receipt_art = store
        .store_artifact(
            ActorRole::Verifier,
            "verifier-1",
            "application/vnd.holmes.code-slice+json",
            "code-slice:f-wb-sql",
            b"{\"schema\":\"holmes.code_slice.v1\"}",
        )
        .unwrap();
    let state_after = store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-1".into(),
                finding_id: "f-wb-sql".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: Some("judge".into()),
                verification_hash: None,
                claim_hash: None,
                outcome: VerificationOutcome::Verified,
                expired: false,
                summary: "Verified statically".into(),
                repair_hint: None,
                max_severity: None,
                assurance_level: Some(VerificationAssurance::StaticConditional),
                artifact_hashes: [receipt_art.hash].into(),
                verified_at_ms: 100,
            },
        )
        .unwrap();

    // Read one file through the live broker so coverage reflects it immediately.
    let broker = app_state.ensure_live_broker("case-wb-srv").await.unwrap();
    let _ = broker
        .fs_read("repo:demo-php/index.php", Some(1), Some(1))
        .unwrap();

    let client = reqwest::Client::new();
    let missing = client
        .get(format!(
            "http://{addr}/api/cases/no-such-case/whitebox-coverage"
        ))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);

    let resp = client
        .get(format!(
            "http://{addr}/api/cases/case-wb-srv/whitebox-coverage"
        ))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cov: Value = resp.json().await.unwrap();
    assert_eq!(cov["is_pure_whitebox"], true);
    assert!(cov["inspected_files"].as_u64().unwrap() >= 2); // index.php + api/redeem.php from StaticCodeProof
    assert_eq!(cov["total_verified_conditional"], 1);

    // Markdown report contains Verification Level, Code Trace table, and Preconditions.
    let md = report::markdown_report_with_store(&state_after, Some(&store));
    assert!(md.contains("Verified (Static Conditional)"));
    assert!(md.contains("Code Trace (`StaticCodeProof`)"));
    assert!(md.contains("authenticated_user"));

    // JSON report includes `assurance_level` and `verification_level`.
    let j: Value = serde_json::from_str(&report::json_report(&state_after)).unwrap();
    let jf = j["findings"].as_array().unwrap().first().unwrap();
    assert_eq!(jf["assurance_level"], "static_conditional");
    assert_eq!(jf["verification_level"], "Verified (Static Conditional)");

    // SARIF report includes `codeFlows` and `region`.
    let sarif: Value = serde_json::from_str(&report::sarif_report(&state_after)).unwrap();
    let res0 = &sarif["runs"][0]["results"][0];
    assert_eq!(
        res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "repo:demo-php/api/redeem.php"
    );
    assert_eq!(
        res0["locations"][0]["physicalLocation"]["region"]["startLine"],
        1
    );
    assert_eq!(
        res0["codeFlows"][0]["threadFlows"][0]["locations"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(res0["properties"]["assurance_level"], "static_conditional");

    srv.abort();
}

#[test]
fn cold_replay_allows_empty_artifacts_for_static_code_proof() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("demo-php");
    std::fs::create_dir_all(&repo).unwrap();
    let case_dir = tmp.path().join("case-replay");

    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-replay",
            "pure whitebox replay",
            vec![TargetSpec::RepoPath {
                id: "demo-php".into(),
                path: repo.to_string_lossy().into_owned(),
                commit: None,
                bound_web_origin: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let finding = Finding {
        id: "f-static-empty-arts".into(),
        title: "Sample static finding without pre-captured artifacts".into(),
        class: FindingClass::Injection,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-89".into()),
        target: "repo:demo-php".into(),
        summary: "Static proof citing line span directly.".into(),
        impact: "Query manipulation.".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::new(),
        verification: VerificationSpec::StaticCodeProof {
            repo_target_id: "demo-php".into(),
            commit: None,
            file_path: "index.php".into(),
            start_line: 1,
            end_line: 1,
            dataflow_summary: "Unsanitized GET reaches SQL query.".into(),
            trace_spans: Vec::new(),
            preconditions: Vec::new(),
            harness_command: None,
            expect_harness_stdout_contains: None,
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 1,
        verifications: Vec::new(),
        root_cause_key: None,
        granularity: FindingGranularity::default(),
        claim: None,
        claim_kind: None,
        appends_to: None,
        instances: Vec::new(),
        attempt_id: None,
        signoff: None,
        base_severity_candidate: None,
    };
    store
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap();
    drop(store);

    let reopened = CaseStore::new(&case_dir);
    let state = reopened
        .read_arc()
        .expect("StaticCodeProof with empty artifact_hashes must replay cleanly");
    assert!(state.is_pure_whitebox());
    assert!(state.findings.contains_key("f-static-empty-arts"));
}

#[test]
fn replays_external_whitebox_ledger_when_env_set() {
    let Ok(raw_dir) = std::env::var("HOLMES_TEST_REPLAY_CASE_DIR") else {
        return;
    };
    let dir = Path::new(&raw_dir);
    assert!(
        dir.join("events.jsonl").is_file(),
        "HOLMES_TEST_REPLAY_CASE_DIR must contain events.jsonl"
    );
    let store = CaseStore::new(dir);
    let state = store
        .read_arc()
        .expect("external white-box ledger events.jsonl must replay losslessly");
    assert!(state.is_pure_whitebox());
}
