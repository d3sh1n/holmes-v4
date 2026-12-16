//! Truth Gate #2 multi-domain replay, Gate A/B controls, `HttpSequence`, origin baselines, and Blind Judge tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, Finding, FindingClass, FindingStatus, RiskActionClass,
    SeverityCandidate, TargetSpec, VerificationOutcome, VerificationSpec,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use super::common::{
    ban_rule, open_ban_case, setup_broker, spawn_ban_echo, spawn_mock_http_server,
};
use crate::{ApprovalHub, HttpProbeRequest, RuntimeBroker, RuntimeEvent, ShellExecRequest};

#[tokio::test]
async fn multi_domain_verification_runner_promotes_verified_and_falsifies_fake_findings() {
    let (mock_origin, mock_task) = spawn_mock_http_server().await;
    let temp = tempfile::tempdir().unwrap();
    let broker = setup_broker(
        &temp.path().join("case"),
        vec![TargetSpec::WebOrigin {
            origin: mock_origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );

    let evidence = broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{mock_origin}/secret"),
                headers: BTreeMap::new(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .unwrap();

    // 1. Valid HttpReplay finding with negative control -> Verifier promotes to Verified.
    broker
        .store()
        .propose_finding(
            ActorRole::Lead,
            "lead-1",
            Finding {
                id: "f-http-1".into(),
                title: "Unauthenticated secret token exposure".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: mock_origin.clone(),
                summary: "/secret leaks holmes-canary-99 without auth".into(),
                impact: "Credential disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [evidence.artifact_hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{mock_origin}/secret"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("holmes-canary-99".into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{mock_origin}/control")),
                    negative_control_method: None,
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some("holmes-canary-99".into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "lead-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-1", Some("independent-v1".into()), "f-http-1")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Verified);
    assert_eq!(
        broker.store().read_arc().unwrap().findings["f-http-1"].status,
        FindingStatus::Verified
    );

    // 2. Hallucinated CommandPoC finding -> Verifier falsifies & keeps Candidate.
    broker
        .store()
        .propose_finding(
            ActorRole::Lead,
            "lead-1",
            Finding {
                id: "f-fake-poc".into(),
                title: "Hallucinated command PoC".into(),
                class: FindingClass::RemoteCodeExecution,
                severity_candidate: SeverityCandidate::Critical,
                cwe: None,
                target: mock_origin.clone(),
                summary: "Claims script outputs PWNED".into(),
                impact: "RCE".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [evidence.artifact_hash].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "sh".into(),
                    args: vec!["-c".into(), "echo NOT_VULNERABLE".into()],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("PWNED".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 10,
                },
                status: FindingStatus::Candidate,
                proposed_by: "lead-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let fake_receipt = broker
        .run_verification("verifier-1", None, "f-fake-poc")
        .await
        .unwrap();
    assert_eq!(fake_receipt.outcome, VerificationOutcome::Falsified);
    assert_eq!(
        broker.store().read_arc().unwrap().findings["f-fake-poc"].status,
        FindingStatus::Candidate
    );

    mock_task.abort();
}

#[tokio::test]
async fn verifier_replays_state_changing_requests_only_with_approval() {
    let temp = tempfile::tempdir().unwrap();
    let (port, seen) = spawn_ban_echo().await;
    let store = open_ban_case(&temp.path().join("case-verifier"), "case-verifier", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
        .unwrap()
        .with_approval_timeout(Duration::from_millis(300));
    let base = format!("http://127.0.0.1:{port}");
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "e", b"e")
        .unwrap();
    let propose = |id: &str, method: &str, path: &str| {
        store
            .propose_finding(
                ActorRole::Worker,
                "worker-1",
                Finding {
                    id: id.into(),
                    title: format!("t-{id}"),
                    class: FindingClass::BrokenAccessControl,
                    severity_candidate: SeverityCandidate::High,
                    cwe: None,
                    target: format!("{base}{path}"),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: method.into(),
                        url: format!("{base}{path}"),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(200),
                        expect_body_contains: Some("ok".into()),
                        expect_header_contains: None,
                        negative_control_url: None,
                        negative_control_method: None,
                        negative_control_headers: BTreeMap::new(),
                        negative_control_body: None,
                        negative_control_must_not_contain: None,
                        negative_control_must_not_contain_header: None,
                        object_id_location: None,
                        sentinel_object_id: None,
                    },
                    status: FindingStatus::Candidate,
                    proposed_by: "worker-1".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    base_severity_candidate: None,
                    instances: Vec::new(),
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
    };

    // An idempotent read still verifies without bothering the operator (unchanged behaviour).
    propose("f-read", "GET", "/api/orders/summary");
    let receipt = broker
        .run_verification("verifier-1", None, "f-read")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Verified);

    // A `DELETE` written by the proposer is NOT a free pass anymore: it goes through the
    // Risk Gate (ExploitDelivery => Approve) and, with nobody approving, is Inconclusive.
    propose("f-delete", "DELETE", "/api/orders/1");
    let approvals_before = store.read_arc().unwrap().approvals.len();
    let receipt = broker
        .run_verification("verifier-1", None, "f-delete")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Inconclusive);
    assert!(
        receipt
            .summary
            .contains("verification replay was not executed"),
        "{}",
        receipt.summary
    );
    assert_eq!(
        store.read_arc().unwrap().approvals.len() - approvals_before,
        1,
        "the operator is asked, once"
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-delete"].status,
        FindingStatus::Candidate
    );
    assert!(
        !seen.lock().unwrap().iter().any(|l| l.starts_with("DELETE")),
        "the state-changing replay never reached the target"
    );

    // A replay the runtime refuses for policy reasons is recorded, not dropped.
    let rev = store.read_arc().unwrap().revision;
    store
        .add_deny_rule(rev, ban_rule("ban-order", "/api/orders/2"))
        .unwrap();
    propose("f-banned", "GET", "/api/orders/2");
    let receipt = broker
        .run_verification("verifier-2", None, "f-banned")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Inconclusive);
    assert!(
        receipt.summary.contains("operator ban"),
        "{}",
        receipt.summary
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-banned"]
            .verifications
            .len(),
        1,
        "the refusal is a receipt on the ledger"
    );
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("/api/orders/2")),
        "no request to the banned path reached the target"
    );
}

#[tokio::test]
async fn prefix_artifact_reads_subdir_receipts_proxy_ban_hygiene_and_verifier_contracts() {
    let temp = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let n = match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                        break;
                    }
                }
                let req_line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let (ct, body) = if req_line.contains("/xss-json") {
                    (
                        "application/json",
                        r#"{"echo":"\u003cscript\u003ealert(1)"}"#,
                    )
                } else if req_line.contains("/xss-html") {
                    (
                        "text/html; charset=utf-8",
                        "<html><body><script>alert(1)</script></body></html>",
                    )
                } else {
                    ("application/json", r#"{"ok":true}"#)
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let store = open_ban_case(&temp.path().join("case-fixes"), "case-fixes", port);
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let origin = format!("http://127.0.0.1:{port}");

    // 1. 12-char artifact prefix resolves cleanly through `fs_read("artifact:<prefix>")`.
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "captured",
            b"secret-payload-99",
        )
        .unwrap();
    let prefix = &art.hash[..12];
    let read_back = broker
        .fs_read(&format!("artifact:{prefix}"), None, None)
        .unwrap();
    assert_eq!(read_back, "secret-payload-99");

    // 2. `holmes_http.py` harvests receipts even when `cwd` is a nested subdirectory.
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "intents/int-sub/probe.py",
            format!(
                "import holmes_http\nr = holmes_http.holmes_get('{origin}/api/ping', role='user_a')\nassert r.status_code == 200\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let sub_res = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "python3".into(),
                args: vec!["probe.py".into()],
                cwd: Some("intents/int-sub".into()),
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 15,
                action_class: RiskActionClass::NetworkRead,
                target: Some(origin.clone()),
                intent_id: Some("int-sub".into()),
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        sub_res.exit_code,
        Some(0),
        "stderr={}",
        sub_res.stderr_preview
    );
    assert_eq!(sub_res.receipts_harvested, 1);

    // 3. Proxy-refused banned requests do NOT emit a fake 403 AuthWall script receipt.
    let rev = store.read_arc().unwrap().revision;
    store
        .add_deny_rule(rev, ban_rule("ban-sms", "/sso/sendSms"))
        .unwrap();
    let proxy_url = broker.ensure_proxy().await.unwrap();
    broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "intents/int-ban/ban_probe.py",
            format!(
                "import os, holmes_http\nos.environ['NO_PROXY'] = ''\nos.environ['no_proxy'] = ''\nos.environ['HTTP_PROXY'] = '{proxy_url}'\np = '/' + 'sso/' + 'sendSms'\nr = holmes_http.holmes_get('{origin}' + p, role='user_a')\nassert r.status_code == 403\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let banned_res = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            ShellExecRequest {
                command: "python3".into(),
                args: vec!["ban_probe.py".into()],
                cwd: Some("intents/int-ban".into()),
                env: BTreeMap::new(),
                stdin: None,
                timeout_secs: 15,
                action_class: RiskActionClass::NetworkRead,
                target: Some(origin.clone()),
                intent_id: Some("int-ban".into()),
                session_slot: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        banned_res.exit_code,
        Some(0),
        "stderr={}",
        banned_res.stderr_preview
    );
    assert_eq!(banned_res.receipts_harvested, 0);
    let st = store.read_arc().unwrap();
    let sms_node = &st.endpoints[&format!("{origin}/sso/sendSms")];
    assert!(
        !sms_node.probed(),
        "proxy-blocked endpoint must never count as probed"
    );

    // 4. Verifier falsifies vacuous status-only specs and JSON-escaped XSS, while verifying real HTML XSS.
    let propose = |id: &str, class: FindingClass, path: &str, needle: Option<&str>| {
        store
            .propose_finding(
                ActorRole::Worker,
                "worker-1",
                Finding {
                    id: id.into(),
                    title: format!("Finding {id}"),
                    class,
                    severity_candidate: SeverityCandidate::Medium,
                    cwe: None,
                    target: origin.clone(),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: format!("{origin}{path}"),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(200),
                        expect_body_contains: needle.map(ToOwned::to_owned),
                        expect_header_contains: None,
                        negative_control_url: None,
                        negative_control_method: None,
                        negative_control_headers: BTreeMap::new(),
                        negative_control_body: None,
                        negative_control_must_not_contain: None,
                        negative_control_must_not_contain_header: None,
                        object_id_location: None,
                        sentinel_object_id: None,
                    },
                    status: FindingStatus::Candidate,
                    proposed_by: "worker-1".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    base_severity_candidate: None,
                    instances: Vec::new(),
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
    };
    propose(
        "f-vacuous",
        FindingClass::ServerSideRequestForgery,
        "/api/ping",
        None,
    );
    propose(
        "f-xss-json",
        FindingClass::CrossSiteScripting,
        "/xss-json",
        Some(r#"\u003cscript\u003e"#),
    );
    propose(
        "f-xss-html",
        FindingClass::CrossSiteScripting,
        "/xss-html",
        Some("<script>alert(1)</script>"),
    );

    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-vacuous")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-xss-json")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-xss-html")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    // 5. Public-resource BrokenAccessControl decoy (same 200 body with and without credentials)
    //    and self-echoing CommandPoC are both Falsified by Verifier.
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-public-decoy".into(),
                title: "Fake IDOR on public endpoint".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: origin.clone(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/api/ping"),
                    headers: BTreeMap::from([("Authorization".into(), "Bearer user_a".into())]),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some(r#""ok":true"#.into()),
                    expect_header_contains: None,
                    negative_control_url: None,
                    negative_control_method: None,
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: None,
                    negative_control_must_not_contain: None,
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-public-decoy")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-self-echo-poc".into(),
                title: "Self-printing CommandPoC".into(),
                class: FindingClass::RemoteCodeExecution,
                severity_candidate: SeverityCandidate::Critical,
                cwe: None,
                target: origin.clone(),
                summary: "s".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "echo".into(),
                    args: vec!["VULN-SELF-ECHO-123".into()],
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("VULN-SELF-ECHO-123".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 10,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-self-echo-poc")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    srv.abort();
}

#[tokio::test]
async fn issue_85_verifier_blocks_bac_error_status_and_ignored_path_id_while_verifying_real_idor() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");

    let victim_org = "37ca6f98-90b9-47d9-86c4-4a49c3da1c32";
    let victim_proj = "3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2";
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let authed = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("authorization: bearer "));

                let (status_line, body) = if !authed {
                    ("401 Unauthorized", r#"{"error":"Unauthorized"}"#)
                } else if method == "POST"
                    && path.starts_with("/v1/orgs/")
                    && path.ends_with("/upgrade")
                {
                    // Simulates Lunary `orgs.post("/upgrade")` ignoring `:orgId` and failing in Stripe SDK.
                    (
                        "401 Unauthorized",
                        r#"{"message":"You did not provide an API key"}"#,
                    )
                } else if method == "GET" && path.starts_with("/v1/orgs/") {
                    // Simulates handler mounted at `/v1/orgs/:orgId` that ignores `:orgId` and returns caller's own org.
                    (
                        "200 OK",
                        r#"{"id":"caller-own-org","name":"Caller Own Org","plan":"free"}"#,
                    )
                } else if method == "GET" && path == format!("/v1/projects/{victim_proj}") {
                    // Real IDOR: returns victim's project only for the victim UUID; sentinel UUID returns 404.
                    (
                        "200 OK",
                        r#"{"id":"3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2","name":"Victim Alpha","secret":"alpha-key"}"#,
                    )
                } else {
                    ("404 Not Found", r#"{"error":"Not Found"}"#)
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-85-verifier",
            "Truth Gate #2 BAC anti-FP test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "text/plain",
            "seed-evidence",
            b"captured",
        )
        .unwrap();

    let mut auth_headers = BTreeMap::new();
    auth_headers.insert("Authorization".into(), "Bearer user-b-token".into());

    let propose = |id: &str, method: &str, path: &str, status: u16, needle: &str| {
        store
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("BAC {id}"),
                    class: FindingClass::BrokenAccessControl,
                    severity_candidate: SeverityCandidate::High,
                    cwe: Some("CWE-639".into()),
                    target: origin.clone(),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: method.into(),
                        url: format!("{origin}{path}"),
                        headers: auth_headers.clone(),
                        body: (method == "POST")
                            .then(|| r#"{"plan":"pro","period":"monthly"}"#.to_string()),
                        expect_status: Some(status),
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
                    },
                    status: FindingStatus::Candidate,
                    proposed_by: "w1".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    base_severity_candidate: None,
                    instances: Vec::new(),
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
    };

    propose(
        "f-bac-error-status",
        "POST",
        &format!("/v1/orgs/{victim_org}/upgrade"),
        401,
        "You did not provide an API key",
    );
    propose(
        "f-bac-ignored-id",
        "GET",
        &format!("/v1/orgs/{victim_org}"),
        200,
        "Caller Own Org",
    );
    propose(
        "f-bac-real-idor",
        "GET",
        &format!("/v1/projects/{victim_proj}"),
        200,
        "Victim Alpha",
    );

    let r_err = broker
        .run_verification("verifier-1", None, "f-bac-error-status")
        .await
        .unwrap();
    assert_eq!(
        r_err.outcome,
        VerificationOutcome::Falsified,
        "401 shared downstream error must be Falsified for BrokenAccessControl: {}",
        r_err.summary
    );
    assert!(r_err.summary.contains("returned error status 401"));

    let r_ignored = broker
        .run_verification("verifier-1", None, "f-bac-ignored-id")
        .await
        .unwrap();
    assert_eq!(
        r_ignored.outcome,
        VerificationOutcome::Falsified,
        "ignored path `:orgId` returning caller own org must be Falsified via sentinel ID: {}",
        r_ignored.summary
    );
    assert!(
        r_ignored
            .summary
            .contains("handler ignored path object identifier")
    );

    let r_real = broker
        .run_verification("verifier-1", None, "f-bac-real-idor")
        .await
        .unwrap();
    assert_eq!(
        r_real.outcome,
        VerificationOutcome::Verified,
        "real IDOR returning victim data (sentinel=404) must still Verify cleanly: {}",
        r_real.summary
    );

    srv.abort();
}

#[tokio::test]
async fn issue_87_verifier_fail_closed_sentinel_error_diff_and_declaration_first_gate_b() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");

    let victim_uuid = "37ca6f98-90b9-47d9-86c4-4a49c3da1c32";
    let victim_oid = "65f1a2b3c4d5e6f708192a3b";
    let transient_flaky_hits = Arc::new(AtomicUsize::new(0));
    let transient_hits_srv = Arc::clone(&transient_flaky_hits);
    let req_seq = Arc::new(AtomicUsize::new(1));
    let req_seq_srv = Arc::clone(&req_seq);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let transient_hits_srv = Arc::clone(&transient_hits_srv);
            let req_seq_srv = Arc::clone(&req_seq_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_target = parts.next().unwrap_or("/");
                let has_bypass_hdr = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("x-original-url:"));
                let authed = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("authorization: bearer "));

                // 1a. Sentinel always drops connection -> must become Inconclusive (never Verified!).
                if raw_target.starts_with("/v1/drop-on-sentinel/") {
                    if !authed {
                        let body = r#"{"error":"unauth"}"#;
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if raw_target.ends_with(victim_uuid) {
                        let body = r#"{"email":"victim-drop@acme.test"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    // Otherwise drop socket immediately without HTTP response!
                    return;
                }

                // 1b. Sentinel drops on 1st attempt, succeeds (404) on 1-retry -> Verified!
                if raw_target.starts_with("/v1/flaky-sentinel/") {
                    if !authed {
                        let body = r#"{"error":"unauth"}"#;
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if raw_target.ends_with(victim_uuid) {
                        let body = r#"{"email":"victim-flaky@acme.test"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }
                    if transient_hits_srv.fetch_add(1, Ordering::SeqCst) == 0 {
                        return;
                    }
                    let body = r#"{"error":"not found"}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }

                let (status_line, body): (&str, String) = if method == "POST"
                    && raw_target == "/v1/admin/roles"
                {
                    // 2. Error-code differential auth bypass: normal -> 403, bypass header -> 400 validation error!
                    if has_bypass_hdr {
                        ("400 Bad Request", r#"{"errors":[{"field":"name"}]}"#.into())
                    } else {
                        ("403 Forbidden", r#"{"error":"Forbidden"}"#.into())
                    }
                } else if method == "POST" && raw_target == "/v1/admin/crash" {
                    if has_bypass_hdr {
                        (
                            "500 Internal Server Error",
                            r#"{"error":"db panic"}"#.into(),
                        )
                    } else {
                        ("403 Forbidden", r#"{"error":"Forbidden"}"#.into())
                    }
                } else if raw_target.starts_with("/v1/dyn-len-ignored/") {
                    if !authed {
                        ("401 Unauthorized", r#"{"error":"unauth"}"#.into())
                    } else {
                        // 3a. Handler ignores path ID and embeds variable-length (>40B diff) requestId!
                        let seq = req_seq_srv.fetch_add(1, Ordering::SeqCst);
                        let pad = if seq == 1 {
                            "short"
                        } else {
                            "very-long-dynamic-request-trace-identifier-padding-000000000000"
                        };
                        (
                            "200 OK",
                            format!(
                                r#"{{"id":"caller-org","owner":"shared-tenant@acme.test","requestId":"{pad}"}}"#
                            ),
                        )
                    }
                } else if raw_target.starts_with("/v1/query-ignored?orgId=") {
                    if !authed {
                        ("401 Unauthorized", r#"{"error":"unauth"}"#.into())
                    } else {
                        // 3b. Query-param ID ignored by handler.
                        (
                            "200 OK",
                            r#"{"org":"default-org","contact":"shared-query@acme.test"}"#.into(),
                        )
                    }
                } else if raw_target.starts_with("/v1/docs/") {
                    // 3b-2. 24-hex ObjectId real IDOR: returns victim record for victim_oid, 200 empty record for sentinel!
                    if raw_target == format!("/v1/docs/{victim_oid}") && authed {
                        (
                            "200 OK",
                            r#"{"id":"65f1a2b3c4d5e6f708192a3b","email":"ceo-24hex@acme.test"}"#
                                .into(),
                        )
                    } else if authed {
                        ("200 OK", r#"{"id":null,"email":""}"#.into())
                    } else {
                        ("401 Unauthorized", r#"{"error":"unauth"}"#.into())
                    }
                } else if raw_target.starts_with("/v1/public-ignored/") {
                    // 3c. Unauthenticated GET endpoint (no credential headers) that ignores path ID.
                    (
                        "200 OK",
                        r#"{"banner":"public-default-banner-value"}"#.into(),
                    )
                } else {
                    ("404 Not Found", r#"{"error":"Not Found"}"#.into())
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-87-runtime",
            "Issue #87 Truth Gate #2 acceptance suite",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "seed", b"ok")
        .unwrap();

    let mut auth_hdrs = BTreeMap::new();
    auth_hdrs.insert("Authorization".into(), "Bearer low-priv".into());

    let insert_finding = |id: &str, class: FindingClass, spec: VerificationSpec| {
        store
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("Test {id}"),
                    class,
                    severity_candidate: SeverityCandidate::High,
                    cwe: Some("CWE-639".into()),
                    target: origin.clone(),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: spec,
                    status: FindingStatus::Candidate,
                    proposed_by: "w1".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    base_severity_candidate: None,
                    instances: Vec::new(),
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
    };

    // Case 1a: Sentinel connection drop -> Inconclusive + sentinel_status="not_executed"
    insert_finding(
        "f-sentinel-drop",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/drop-on-sentinel/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("victim-drop@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    let r_drop = broker
        .run_verification("verifier-1", None, "f-sentinel-drop")
        .await
        .unwrap();
    assert_eq!(
        r_drop.outcome,
        VerificationOutcome::Inconclusive,
        "failed sentinel request must NEVER fail-open to Verified: {}",
        r_drop.summary
    );
    let drop_art = store
        .read_artifact(r_drop.artifact_hashes.iter().next().unwrap())
        .unwrap();
    let drop_json: serde_json::Value = serde_json::from_slice(&drop_art).unwrap();
    assert_eq!(drop_json["sentinel_status"], "not_executed");

    // Case 1b: Transient 1st-attempt sentinel failure recovers on 1-retry -> Verified!
    insert_finding(
        "f-sentinel-retry",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/flaky-sentinel/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("victim-flaky@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    let r_retry = broker
        .run_verification("verifier-1", None, "f-sentinel-retry")
        .await
        .unwrap();
    assert_eq!(r_retry.outcome, VerificationOutcome::Verified);

    // Case 2: Error-status differential (pos=400 validation error vs neg=403 -> Verified; pos=500 -> Falsified; pos=404 -> Falsified)
    let mut bypass_hdrs = auth_hdrs.clone();
    bypass_hdrs.insert("X-Original-URL".into(), "/v1/admin/roles".into());
    insert_finding(
        "f-err-diff-ok",
        FindingClass::PrivilegeEscalation,
        VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/v1/admin/roles"),
            headers: bypass_hdrs.clone(),
            body: Some("{}".into()),
            expect_status: Some(400),
            expect_body_contains: Some(r#""field":"name""#.into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/admin/roles")),
            negative_control_method: Some("POST".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: Some("{}".into()),
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    let r_diff_ok = broker
        .run_verification("verifier-1", None, "f-err-diff-ok")
        .await
        .unwrap();
    assert_eq!(
        r_diff_ok.outcome,
        VerificationOutcome::Verified,
        "400 handler validation vs 403 middleware block must Verify: {}",
        r_diff_ok.summary
    );

    insert_finding(
        "f-err-diff-500",
        FindingClass::PrivilegeEscalation,
        VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/v1/admin/crash"),
            headers: bypass_hdrs.clone(),
            body: Some("{}".into()),
            expect_status: Some(500),
            expect_body_contains: Some("db panic".into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/admin/crash")),
            negative_control_method: Some("POST".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: Some("{}".into()),
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-err-diff-500")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        "500 response must remain Falsified even with negative control"
    );

    insert_finding(
        "f-err-diff-404",
        FindingClass::PrivilegeEscalation,
        VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{origin}/v1/admin/roles/..;/miss"),
            headers: bypass_hdrs,
            body: Some("{}".into()),
            expect_status: Some(404),
            expect_body_contains: Some("Not Found".into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/admin/roles")),
            negative_control_method: Some("POST".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: Some("{}".into()),
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-err-diff-404")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        "404 router miss must NOT pass as error-differential auth bypass"
    );

    // Case 3a: Dynamic >40B requestId cannot bypass Gate B when needle is declared!
    insert_finding(
        "f-dyn-len-fp",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/dyn-len-ignored/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("shared-tenant@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-dyn-len-fp")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        ">16B dynamic requestId must not bypass needle-based Gate B"
    );

    // Case 3b: Query param `?orgId=<uuid>` with declared `object_id_location` -> Falsified when ignored!
    insert_finding(
        "f-query-ignored",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/query-ignored?orgId={victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("shared-query@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("query:orgId".into()),
            sentinel_object_id: Some("11111111-2222-4333-8444-555555555555".into()),
        },
    );
    let r_q = broker
        .run_verification("verifier-1", None, "f-query-ignored")
        .await
        .unwrap();
    assert_eq!(r_q.outcome, VerificationOutcome::Falsified);
    assert!(r_q.summary.contains("ignored query object identifier"));

    // Case 3c: Unauthenticated GET (no credential headers) ignoring path ID -> Falsified!
    insert_finding(
        "f-no-cred-ignored",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/public-ignored/{victim_uuid}"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("public-default-banner-value".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-no-cred-ignored")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified,
        "unauthenticated GET endpoint ignoring path ID must trigger Gate B"
    );

    // Case 3d: 24-hex ObjectId real IDOR where sentinel returns `200 {"id":null,"email":""}` -> stays Verified!
    insert_finding(
        "f-24hex-real-idor",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/docs/{victim_oid}"),
            headers: auth_hdrs,
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("ceo-24hex@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:2".into()),
            sentinel_object_id: Some("65f1a2b3c4d5e6f70819dead".into()),
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-24hex-real-idor")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified,
        "real 24-hex IDOR where sentinel returns 200 empty record must remain Verified"
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_88_tier1_http_sequence_header_assertions_and_scoped_browser_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_full_http_req(s: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            let Ok(n) = s.read(&mut tmp).await else {
                return String::from_utf8_lossy(&buf).into_owned();
            };
            if n == 0 {
                return String::from_utf8_lossy(&buf).into_owned();
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 32768 {
                break buf.len();
            }
        };
        let head = String::from_utf8_lossy(&buf[..hdr_end]);
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < hdr_end + content_len {
            let Ok(n) = s.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    let temp = tempfile::tempdir().unwrap();
    let proj_alive = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let proj_alive_srv = Arc::clone(&proj_alive);

    // Primary target server (`srv_app`) on 127.0.0.1:0
    let listener_app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_app = listener_app.local_addr().unwrap();
    let origin_app = format!("http://127.0.0.1:{}", addr_app.port());

    // Companion / cross-origin in-scope server (`srv_other`) on 127.0.0.1:0
    let listener_other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_other = listener_other.local_addr().unwrap();
    let origin_other = format!("http://127.0.0.1:{}", addr_other.port());

    let srv_app = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_app.accept().await {
            let alive = Arc::clone(&proj_alive_srv);
            tokio::spawn(async move {
                let req = read_full_http_req(&mut s).await;
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let path_and_q = if let Ok(u) = reqwest::Url::parse(raw_target) {
                    match u.query() {
                        Some(q) => format!("{}?{q}", u.path()),
                        None => u.path().to_string(),
                    }
                } else {
                    raw_target.to_string()
                };
                let req_lc = req.to_ascii_lowercase();
                let is_user_a = req_lc.contains("authorization: bearer tok_user_a");
                let is_user_b = req_lc.contains("authorization: bearer tok_user_b");

                let resp = match (method, path_and_q.as_str()) {
                    // 1. Stateful cross-tenant DELETE 204 sequence
                    ("POST", "/v1/projects") if is_user_a => {
                        alive.store(true, std::sync::atomic::Ordering::SeqCst);
                        let body = r#"{"id":"proj-8801","owner":"user_a","status":"active"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    ("DELETE", "/v1/projects/proj-8801") => {
                        if is_user_b || is_user_a {
                            // BOLA bug: user_b can delete user_a's project with empty-body 204!
                            alive.store(false, std::sync::atomic::Ordering::SeqCst);
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let body = r#"{"error":"unauthorized"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                    ("GET", "/v1/projects/proj-8801") if is_user_a => {
                        if alive.load(std::sync::atomic::Ordering::SeqCst) {
                            let body = r#"{"id":"proj-8801","owner":"user_a","status":"active"}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        } else {
                            let body = r#"{"error":"project_deleted"}"#;
                            format!(
                                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                    // 2. Fake write IDOR: ignores `:orgId` path param, mutates caller's own org, returns 200 {"ok":true}
                    ("POST", "/v1/orgs/org-victim/settings") if is_user_b => {
                        let body = r#"{"ok":true,"mutatedOrg":"org-b-self"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    ("GET", "/v1/orgs/org-victim/settings") if is_user_a => {
                        let body = r#"{"orgId":"org-victim","plan":"enterprise-locked"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    // 3. Open redirect 302 Location header assertion
                    ("GET", "/v1/redirect?next=https://evil.example.test") => {
                        "HTTP/1.1 302 Found\r\nLocation: https://evil.example.test/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    ("GET", "/v1/redirect?next=/dashboard") => {
                        "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    // 4. Empty-body 204 HttpReplay with 403 negative control vs 204 no-op
                    ("DELETE", "/v1/tokens/tok-victim") => {
                        if is_user_b {
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let body = r#"{"error":"forbidden"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                    }
                    ("DELETE", "/v1/noop-204") => {
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    }
                    // 5. Header echo endpoint for BrowserCheck origin-scoped proxy verification
                    ("GET", "/echo-headers") => {
                        let body = serde_json::json!({ "raw_request": req }).to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string(),
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let srv_other = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_other.accept().await {
            tokio::spawn(async move {
                let req = read_full_http_req(&mut s).await;
                let body = serde_json::json!({ "raw_request": req }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let broker = setup_broker(
        &temp.path().join("case-88-runtime"),
        vec![
            TargetSpec::WebOrigin {
                origin: origin_app.clone(),
                notes: None,
            },
            TargetSpec::WebOrigin {
                origin: origin_other.clone(),
                notes: None,
            },
        ],
        pol,
    );

    // Seed auth_profiles.json with user_a & user_b
    let ws_dir = broker.store().workspace_dir();
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(
        ws_dir.join("auth_profiles.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "user_a": { "headers": { "Authorization": "Bearer tok_user_a" } },
            "user_b": { "headers": { "Authorization": "Bearer tok_user_b" } }
        }))
        .unwrap(),
    )
    .unwrap();

    let seed_art = broker
        .http_request(
            ActorRole::Worker,
            "w1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_app}/echo-headers"),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .artifact_hash;

    let propose = |id: &str, class: FindingClass, spec: VerificationSpec| {
        broker
            .store()
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("Test {id}"),
                    class,
                    severity_candidate: SeverityCandidate::High,
                    cwe: None,
                    target: origin_app.clone(),
                    summary: "Summary".into(),
                    impact: "Impact".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [seed_art.clone()].into(),
                    verification: spec,
                    status: FindingStatus::Candidate,
                    proposed_by: "w1".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    base_severity_candidate: None,
                    instances: Vec::new(),
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
    };

    // Case 1: 3-step stateful cross-tenant DELETE 204 (`user_a` create -> `user_b` DELETE 204 -> `user_a` GET 404) => Verified!
    propose(
        "f-88-seq-delete-204",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpSequence {
            steps: vec![
                holmes_kernel::HttpSequenceStep {
                    step_id: None,
                    method: "POST".into(),
                    url: format!("{origin_app}/v1/projects"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: Some(r#"{"name":"secret-proj"}"#.into()),
                    expect_status: Some(200),
                    expect_body_contains: Some("proj-8801".into()),
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::from([("proj_id".into(), "/id".into())]),
                    expect_json_pointer_equals: Default::default(),
                    expect_json_pointer_ne_var: Default::default(),
                    ..Default::default()
                },
                holmes_kernel::HttpSequenceStep {
                    step_id: None,
                    method: "DELETE".into(),
                    url: format!("{origin_app}/v1/projects/{{{{proj_id}}}}"),
                    auth_profile: Some("user_b".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(204),
                    expect_body_contains: None,
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                    expect_json_pointer_equals: Default::default(),
                    expect_json_pointer_ne_var: Default::default(),
                    ..Default::default()
                },
                holmes_kernel::HttpSequenceStep {
                    step_id: None,
                    method: "GET".into(),
                    url: format!("{origin_app}/v1/projects/{{{{step0.proj_id}}}}"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(404),
                    expect_body_contains: Some("project_deleted".into()),
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                    expect_json_pointer_equals: Default::default(),
                    expect_json_pointer_ne_var: Default::default(),
                    ..Default::default()
                },
            ],
        },
    );
    let r_seq_ok = broker
        .run_verification("verifier-1", None, "f-88-seq-delete-204")
        .await
        .unwrap();
    assert_eq!(
        r_seq_ok.outcome,
        VerificationOutcome::Verified,
        "3-step cross-tenant DELETE 204 sequence must Verify! Summary: {}",
        r_seq_ok.summary
    );
    assert!(
        r_seq_ok.artifact_hashes.len() >= 3,
        "All 3 sequence steps must record artifacts"
    );

    // Case 2: Fake write IDOR (`POST /v1/orgs/org-victim/settings` returns 200 ok, but victim org unchanged!) => Falsified!
    propose(
        "f-88-seq-fake-write-idor",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpSequence {
            steps: vec![
                holmes_kernel::HttpSequenceStep {
                    step_id: None,
                    method: "GET".into(),
                    url: format!("{origin_app}/v1/orgs/org-victim/settings"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("enterprise-locked".into()),
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                    expect_json_pointer_equals: Default::default(),
                    expect_json_pointer_ne_var: Default::default(),
                    ..Default::default()
                },
                holmes_kernel::HttpSequenceStep {
                    step_id: None,
                    method: "POST".into(),
                    url: format!("{origin_app}/v1/orgs/org-victim/settings"),
                    auth_profile: Some("user_b".into()),
                    headers: BTreeMap::new(),
                    body: Some(r#"{"plan":"downgraded"}"#.into()),
                    expect_status: Some(200),
                    expect_body_contains: None,
                    expect_body_not_contains: None,
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                    expect_json_pointer_equals: Default::default(),
                    expect_json_pointer_ne_var: Default::default(),
                    ..Default::default()
                },
                holmes_kernel::HttpSequenceStep {
                    step_id: None,
                    method: "GET".into(),
                    url: format!("{origin_app}/v1/orgs/org-victim/settings"),
                    auth_profile: Some("user_a".into()),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("downgraded".into()),
                    expect_body_not_contains: Some("enterprise-locked".into()),
                    expect_header_contains: None,
                    extract_json_pointers: BTreeMap::new(),
                    expect_json_pointer_equals: Default::default(),
                    expect_json_pointer_ne_var: Default::default(),
                    ..Default::default()
                },
            ],
        },
    );
    let r_fake_write = broker
        .run_verification("verifier-1", None, "f-88-seq-fake-write-idor")
        .await
        .unwrap();
    assert_eq!(
        r_fake_write.outcome,
        VerificationOutcome::Falsified,
        "Fake write IDOR leaving victim unchanged must be Falsified! Summary: {}",
        r_fake_write.summary
    );

    // Case 3a & 3b: HttpReplay `expect_header_contains` (302 Open Redirect hit => Verified, miss => Falsified)
    propose(
        "f-88-redir-hit",
        FindingClass::WebApi,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin_app}/v1/redirect?next=https://evil.example.test"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(302),
            expect_body_contains: None,
            expect_header_contains: Some("location: https://evil.example.test".into()),
            negative_control_url: Some(format!("{origin_app}/v1/redirect?next=/dashboard")),
            negative_control_method: Some("GET".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: Some("evil.example.test".into()),
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-redir-hit")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    propose(
        "f-88-redir-miss",
        FindingClass::WebApi,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin_app}/v1/redirect?next=/dashboard"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(302),
            expect_body_contains: None,
            expect_header_contains: Some("location: https://evil.example.test".into()),
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-redir-miss")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    // Case 4a & 4b: HttpReplay empty-body 204 status differential (403 neg => Verified; 204 neg => Falsified)
    propose(
        "f-88-204-real",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "DELETE".into(),
            url: format!("{origin_app}/v1/tokens/tok-victim"),
            headers: BTreeMap::from([("Authorization".into(), "Bearer tok_user_b".into())]),
            body: None,
            expect_status: Some(204),
            expect_body_contains: None,
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin_app}/v1/tokens/tok-victim")),
            negative_control_method: Some("DELETE".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-204-real")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Verified
    );

    propose(
        "f-88-204-noop",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "DELETE".into(),
            url: format!("{origin_app}/v1/noop-204"),
            headers: BTreeMap::from([("Authorization".into(), "Bearer tok_user_b".into())]),
            body: None,
            expect_status: Some(204),
            expect_body_contains: None,
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin_app}/v1/noop-204")),
            negative_control_method: Some("DELETE".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
    );
    assert_eq!(
        broker
            .run_verification("verifier-1", None, "f-88-204-noop")
            .await
            .unwrap()
            .outcome,
        VerificationOutcome::Falsified
    );

    // Case 5: Origin-scoped BrowserCheck header proxy + MV3 extension never leak credentials cross-origin!
    let egress = crate::proxy::EgressProxy::start(
        broker.store().clone(),
        broker.approvals().clone(),
        broker.events().clone(),
    )
    .await
    .unwrap();
    let target_parsed = reqwest::Url::parse(&format!("{origin_app}/echo-headers")).unwrap();
    let injected_hdrs = BTreeMap::from([
        ("Cookie".into(), "sid=browser_secret_only_app".into()),
        ("Authorization".into(), "Bearer tok_user_a".into()),
    ]);
    let (scoped_proxy_url, scoped_handle) = crate::broker::spawn_ephemeral_origin_header_proxy(
        &target_parsed,
        injected_hdrs.clone(),
        &egress.proxy_url(),
    )
    .await
    .unwrap();

    let px_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&scoped_proxy_url).unwrap())
        .build()
        .unwrap();

    let echo_same: serde_json::Value = px_client
        .get(format!("{origin_app}/echo-headers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let raw_same = echo_same["raw_request"].as_str().unwrap_or("");
    assert!(
        raw_same.contains("browser_secret_only_app") && raw_same.contains("Bearer tok_user_a"),
        "Same-origin request must receive injected BrowserCheck headers! Got: {raw_same}"
    );

    let echo_cross: serde_json::Value = px_client
        .get(format!("{origin_other}/echo-headers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let raw_cross = echo_cross["raw_request"].as_str().unwrap_or("");
    assert!(
        !raw_cross.contains("browser_secret_only_app") && !raw_cross.contains("tok_user_a"),
        "Cross-origin request MUST NEVER receive target-scoped BrowserCheck credentials! Got: {raw_cross}"
    );

    // Verify MV3 declarativeNetRequest manifest/rules strictly pin to exact HTTPS origin + port.
    let https_target = reqwest::Url::parse("https://app.acme.test:8443/admin").unwrap();
    let ext_dir = crate::broker::write_ephemeral_mv3_header_extension(
        temp.path(),
        &https_target,
        &injected_hdrs,
    )
    .unwrap();
    let manifest_txt = std::fs::read_to_string(ext_dir.join("manifest.json")).unwrap();
    let rules_txt = std::fs::read_to_string(ext_dir.join("rules.json")).unwrap();
    assert!(manifest_txt.contains("https://app.acme.test:8443/*"));
    assert!(rules_txt.contains("https://app.acme.test:8443/"));

    scoped_handle.abort();
    drop(egress);
    srv_app.abort();
    srv_other.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_89_error_diff_gate_b_no_conflict_wire_query_bytes_oob_inconclusive_and_weak_needle()
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let seen_request_lines: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen_request_lines);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let victim_uuid = "37ca6f98-90b9-47d9-86c4-4a49c3da1c32";

    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen_c = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("").to_string();
                seen_c.lock().unwrap().push(first_line.clone());

                let mut parts = first_line.split_whitespace();
                let _method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let req_lc = req.to_ascii_lowercase();
                let has_auth = req_lc.contains("authorization: bearer low_priv_tok");

                let (status_line, body): (&str, String) = if raw_target.starts_with("/v1/orgs/")
                    && raw_target.ends_with("/audit-export")
                {
                    // #89.2: Handler checks auth (401 when unauth), then validates query/body params BEFORE
                    // querying `:orgId`, returning `400 {"errors":[{"field":"name"}]}` for BOTH real and sentinel UUIDs!
                    if !has_auth {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.into())
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"errors":[{"field":"name","reason":"required"}]}"#.into(),
                        )
                    }
                } else if raw_target.starts_with("/v1/signed-lookup?") {
                    // #89.4: Strict query signature check — requires exact literal `sig=a%20b%2Fc~d&e=` on the wire!
                    if !raw_target.contains("&sig=a%20b%2Fc~d&e=") {
                        (
                            "403 Forbidden",
                            r#"{"error":"signature_encoding_corrupted"}"#.into(),
                        )
                    } else if raw_target.contains(victim_uuid) {
                        (
                                "200 OK",
                                r#"{"id":"37ca6f98-90b9-47d9-86c4-4a49c3da1c32","email":"ceo-signed@acme.test"}"#
                                    .into(),
                            )
                    } else {
                        ("404 Not Found", r#"{"error":"not_found"}"#.into())
                    }
                } else if raw_target.starts_with("/v1/skeleton-users/") {
                    // #89.5b: Real IDOR that returns `200 {"id":null,"email":""}` skeleton for unknown IDs!
                    if !has_auth {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.into())
                    } else if raw_target.ends_with(victim_uuid) {
                        (
                            "200 OK",
                            r#"{"id":"u-victim","email":"ceo-skeleton@acme.test"}"#.into(),
                        )
                    } else {
                        ("200 OK", r#"{"id":null,"email":""}"#.into())
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not_found"}"#.into())
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.risk_rules.insert(
        RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let broker = setup_broker(
        &temp.path().join("case-89-runtime"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        pol,
    );
    let seed_art = broker
        .store()
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "seed", b"ok")
        .unwrap()
        .hash;
    let auth_hdrs = BTreeMap::from([("Authorization".into(), "Bearer low_priv_tok".into())]);

    let propose = |id: &str, class: FindingClass, spec: VerificationSpec| {
        broker
            .store()
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: id.into(),
                    title: format!("Test {id}"),
                    class,
                    severity_candidate: SeverityCandidate::High,
                    cwe: None,
                    target: origin.clone(),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [seed_art.clone()].into(),
                    verification: spec,
                    status: FindingStatus::Candidate,
                    proposed_by: "w1".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    base_severity_candidate: None,
                    instances: Vec::new(),
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
    };

    // 1. #89 Acceptance #3: `GET` pos=400 (validates params before object lookup) vs neg=401 MUST NOT be killed by Gate B!
    propose(
        "f-89-400-diff-vs-401",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/orgs/{victim_uuid}/audit-export"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(400),
            expect_body_contains: Some(r#""field":"name""#.into()),
            expect_header_contains: None,
            negative_control_url: Some(format!("{origin}/v1/orgs/{victim_uuid}/audit-export")),
            negative_control_method: Some("GET".into()),
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:2".into()),
            sentinel_object_id: None,
        },
    );
    let r_400_diff = broker
        .run_verification("verifier-1", None, "f-89-400-diff-vs-401")
        .await
        .unwrap();
    assert_eq!(
        r_400_diff.outcome,
        VerificationOutcome::Verified,
        "400 parameter-first handler vs 401 negative control must NOT be killed by Gate B! Summary: {}",
        r_400_diff.summary
    );

    // 2. #89 Acceptance #5: Query-param sentinel request on the wire preserves exact bytes (`sig=a%20b%2Fc~d&e=`)!
    seen_request_lines.lock().unwrap().clear();
    propose(
        "f-89-query-byte-exact",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/signed-lookup?orgId={victim_uuid}&sig=a%20b%2Fc~d&e="),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("ceo-signed@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: Some(format!(
                "{origin}/v1/signed-lookup?orgId=00000000-0000-4000-8000-000000000000&sig=a%20b%2Fc~d&e="
            )),
            negative_control_method: Some("GET".into()),
            negative_control_headers: auth_hdrs.clone(),
            negative_control_body: None,
            negative_control_must_not_contain: Some("ceo-signed@acme.test".into()),
            negative_control_must_not_contain_header: None,
            object_id_location: Some("query:orgId".into()),
            sentinel_object_id: Some("11111111-2222-4333-8444-555555555555".into()),
        },
    );
    let r_q_bytes = broker
        .run_verification("verifier-1", None, "f-89-query-byte-exact")
        .await
        .unwrap();
    assert_eq!(r_q_bytes.outcome, VerificationOutcome::Verified);
    let wire_lines = seen_request_lines.lock().unwrap().clone();
    let sentinel_line = wire_lines
        .iter()
        .find(|l| l.contains("11111111-2222-4333-8444-555555555555"))
        .expect("sentinel request must be sent on the wire");
    assert!(
        sentinel_line.contains("orgId=11111111-2222-4333-8444-555555555555&sig=a%20b%2Fc~d&e="),
        "Other query params on the wire must match positive request byte-for-byte! Got: {sentinel_line}"
    );

    // 3. #89 Acceptance #6: Out-of-bounds `object_id_location: "path:7"` returns `Inconclusive` with reason!
    propose(
        "f-89-oob-slot",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/skeleton-users/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("ceo-skeleton@acme.test".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:7".into()),
            sentinel_object_id: None,
        },
    );
    let r_oob = broker
        .run_verification("verifier-1", None, "f-89-oob-slot")
        .await
        .unwrap();
    assert_eq!(
        r_oob.outcome,
        VerificationOutcome::Inconclusive,
        "Out-of-bounds object_id_location must return Inconclusive, not Falsified! Summary: {}",
        r_oob.summary
    );
    assert!(
        r_oob.summary.contains("object_id_location") && r_oob.summary.contains("path:7"),
        "Inconclusive summary must state invalid object_id_location reason! Got: {}",
        r_oob.summary
    );

    // 4. #89.5b: Legacy ledger entry with generic `"email"` needle hitting `200 {"id":null,"email":""}` skeleton
    //    returns `Inconclusive` (never falsely `Falsified`), and verifies once updated to victim-specific needle!
    propose(
        "f-89-legacy-weak-needle",
        FindingClass::BrokenAccessControl,
        VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/v1/skeleton-users/{victim_uuid}"),
            headers: auth_hdrs.clone(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("email".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: Some("path:2".into()),
            sentinel_object_id: None,
        },
    );
    let r_weak = broker
        .run_verification("verifier-1", None, "f-89-legacy-weak-needle")
        .await
        .unwrap();
    assert_eq!(
        r_weak.outcome,
        VerificationOutcome::Inconclusive,
        "Legacy generic 'email' needle on real IDOR with 200 skeleton must be Inconclusive, not Falsified! Summary: {}",
        r_weak.summary
    );

    let rev = broker.store().read_arc().unwrap().revision;
    broker
        .store()
        .curate_finding_cas(
            rev,
            ActorRole::Curator,
            "curator-1",
            holmes_kernel::FindingCurationPatch {
                finding_id: "f-89-legacy-weak-needle".into(),
                verification: Some(VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/v1/skeleton-users/{victim_uuid}"),
                    headers: auth_hdrs,
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("ceo-skeleton@acme.test".into()),
                    expect_header_contains: None,
                    negative_control_url: None,
                    negative_control_method: None,
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: None,
                    negative_control_must_not_contain: None,
                    negative_control_must_not_contain_header: None,
                    object_id_location: Some("path:2".into()),
                    sentinel_object_id: None,
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let r_repaired = broker
        .run_verification("verifier-1", None, "f-89-legacy-weak-needle")
        .await
        .unwrap();
    assert_eq!(r_repaired.outcome, VerificationOutcome::Verified);

    srv.abort();
}

// ===========================================================================
// Slice A2 Part 1: #94 Runtime Primitives & Baseline Guards + #95 Step 3 Traffic Index & HAR Import
// ===========================================================================

#[tokio::test]
async fn slice_a2_runtime_octet_stream_env_utf8_and_blind_judge() {
    use crate::{BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, SemanticTruthJudge};
    use std::sync::atomic::{AtomicBool, Ordering};

    let env_cleartext = "APP_ENV=production\nDB_PASSWORD=super_secret_prod_db_pw\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n";
    let mut bom_env_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_env_bytes.extend_from_slice(env_cleartext.as_bytes());
    let elf_bytes: Vec<u8> = vec![0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0xff];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let bom_clone = bom_env_bytes.clone();
    let elf_clone = elf_bytes.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let bom_body = bom_clone.clone();
            let bin_body = elf_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                let payload = if path.starts_with("/.env") {
                    bom_body
                } else {
                    bin_body
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-octet-env"));
    let origin = format!("http://127.0.0.1:{port}");
    store
        .open_case(
            "case-octet-env",
            "octet-stream UTF-8 .env inspection",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // 1. Nginx-style `application/octet-stream` `/.env` with UTF-8 BOM preserves full cleartext!
    let env_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/.env"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        !env_resp.is_binary,
        "valid UTF-8 /.env served as application/octet-stream must NOT be flagged binary"
    );
    assert!(!env_resp.body_preview.starts_with('\u{feff}'));
    assert!(
        env_resp
            .body_preview
            .contains("DB_PASSWORD=super_secret_prod_db_pw")
    );

    let art_bytes = store.read_artifact(&env_resp.artifact_hash).unwrap();
    let art_json: serde_json::Value = serde_json::from_slice(&art_bytes).unwrap();
    assert_eq!(art_json["response"]["is_binary"], false);
    assert_eq!(
        art_json["response"]["body"].as_str().unwrap(),
        env_cleartext
    );

    // 2. True binary ELF served as `application/octet-stream` still flags `is_binary = true`.
    let bin_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/agent.bin"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(bin_resp.is_binary);

    // 3. Tier-1 & Tier-2 Blind Judge (`verify_finding`) inspect `.env` cleartext directly!
    struct EnvCleartextJudge {
        saw_cleartext: Arc<AtomicBool>,
    }
    impl SemanticTruthJudge for EnvCleartextJudge {
        fn judge_model_label(&self) -> String {
            "mock-blind-judge".into()
        }
        fn judge<'a>(
            &'a self,
            packet: &'a BlindJudgePacket,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::Result<BlindJudgeDecision>> + Send + 'a>,
        > {
            Box::pin(async move {
                let body = packet
                    .tier1_wire_evidence
                    .first()
                    .and_then(|v| v.pointer("/response/body"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if body.contains("DB_PASSWORD=super_secret_prod_db_pw")
                    && !body.contains("[BINARY RESPONSE")
                {
                    self.saw_cleartext.store(true, Ordering::SeqCst);
                    Ok(BlindJudgeDecision {
                        verdict: BlindJudgeVerdict::Verified,
                        reason: "Confirmed production credentials in /.env cleartext".into(),
                        repair_hint: None,
                        max_severity: None,
                        conditional: false,
                    })
                } else {
                    Ok(BlindJudgeDecision {
                        verdict: BlindJudgeVerdict::Falsified,
                        reason: format!("Missing cleartext in body: {body}"),
                        repair_hint: None,
                        max_severity: None,
                        conditional: false,
                    })
                }
            })
        }
    }

    let saw_cleartext = Arc::new(AtomicBool::new(false));
    broker.set_semantic_judge(Some(Arc::new(EnvCleartextJudge {
        saw_cleartext: Arc::clone(&saw_cleartext),
    })));

    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-env-octet".into(),
                title: "Exposed production .env".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: format!("{origin}/.env"),
                summary: "Exposed .env".into(),
                impact: "Credential disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [env_resp.artifact_hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/.env"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("DB_PASSWORD=super_secret_prod_db_pw".into()),
                    expect_header_contains: None,
                    negative_control_url: None,
                    negative_control_method: None,
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: None,
                    negative_control_must_not_contain: None,
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::OriginConfig,
                root_cause_key: Some(format!("origin://{origin}#dotenv")),
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-env", None, "f-env-octet")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Verified,
        "{receipt:?}"
    );
    assert!(saw_cleartext.load(Ordering::SeqCst));

    srv.abort();
}

#[tokio::test]
async fn slice_a2_runtime_verify_finding_falsifies_uniform_origin_500_baseline() {
    use crate::{BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, SemanticTruthJudge};

    let prefix = r#"{"code":500,"error":"UNIFORM_ORIGIN_GATEWAY_FAULT","pad":""#;
    let suffix = r#""}"#;
    let pad_len = 6835usize - prefix.len() - suffix.len();
    let uniform_500_body = format!("{prefix}{}{suffix}", "X".repeat(pad_len));
    assert_eq!(uniform_500_body.len(), 6835);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let body_srv = uniform_500_body.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let b = body_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                    b.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{port}");
    let store = CaseStore::new(temp.path().join("case-soft500"));
    store
        .open_case(
            "case-soft500",
            "TruthGate OriginResponseBaseline uniform 500 guard",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // Trigger >= 3 distinct routes returning identical (500, 6835B) so OriginResponseBaseline auto-clusters.
    let mut last_art = String::new();
    for p in ["/api/route-a", "/api/route-b", "/api/route-c"] {
        let r = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin}{p}"),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!((r.status, r.body_len), (500, 6835));
        last_art = r.artifact_hash;
    }
    assert!(
        store
            .read_arc()
            .unwrap()
            .matches_origin_fault_baseline(&origin, 500, 6835)
    );

    struct BaselinePacketSpy {
        captured: Arc<std::sync::Mutex<Option<serde_json::Value>>>,
    }
    impl SemanticTruthJudge for BaselinePacketSpy {
        fn judge_model_label(&self) -> String {
            "baseline-spy-judge".into()
        }
        fn judge<'a>(
            &'a self,
            packet: &'a BlindJudgePacket,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::Result<BlindJudgeDecision>> + Send + 'a>,
        > {
            let val = serde_json::to_value(packet).unwrap();
            *self.captured.lock().unwrap() = Some(val);
            Box::pin(async move {
                Ok(BlindJudgeDecision {
                    verdict: BlindJudgeVerdict::Falsified,
                    reason: "Uniform 500 origin fault baseline".into(),
                    repair_hint: None,
                    max_severity: None,
                    conditional: false,
                })
            })
        }
    }

    let captured_pkt = Arc::new(std::sync::Mutex::new(None));
    broker.set_semantic_judge(Some(Arc::new(BaselinePacketSpy {
        captured: Arc::clone(&captured_pkt),
    })));

    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-bogus-bac-500".into(),
                title: "Bogus BAC claiming 500 bypass".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-284".into()),
                target: format!("{origin}/api/admin/export"),
                summary: "Claimed auth bypass".into(),
                impact: "Unauthorized export".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [last_art].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/api/admin/export"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(500),
                    expect_body_contains: Some("UNIFORM_ORIGIN_GATEWAY_FAULT".into()),
                    expect_header_contains: None,
                    negative_control_url: None,
                    negative_control_method: None,
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: None,
                    negative_control_must_not_contain: None,
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-soft500", None, "f-bogus-bac-500")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Falsified,
        "{receipt:?}"
    );
    assert!(
        receipt.summary.contains("OriginResponseBaseline"),
        "expected OriginResponseBaseline diagnostic in summary: {}",
        receipt.summary
    );

    let pkt = captured_pkt
        .lock()
        .unwrap()
        .clone()
        .expect("BlindJudgePacket should be captured via original_wire_artifacts");
    let baselines = pkt["origin_fault_baselines"].as_array().unwrap();
    assert_eq!(baselines.len(), 1);
    assert_eq!(baselines[0]["origin"], origin);
    assert!(baselines[0]["distinct_5xx_paths"].as_u64().unwrap() >= 3);
    assert_eq!(baselines[0]["signatures"][0]["body_len"], 6835);

    srv.abort();
}

#[tokio::test]
async fn issue_100_blind_judge_needle_slicing_and_unconditional_supporting_wire_artifacts() {
    use crate::{BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, SemanticTruthJudge};
    use std::sync::Arc;

    // Build a 60 KB JS bundle where the secret key sits at byte offset ~56,000!
    let secret_needle = "sk_live_holmes100_deep_bundle_key_998877";
    let mut big_js = "/* bundle header */\n".to_string();
    while big_js.len() < 56_000 {
        big_js.push_str("const filler_variable_padding = '0123456789abcdef';\n");
    }
    big_js.push_str(&format!(
        "export const PROD_SECRET = \"{secret_needle}\";\n"
    ));
    while big_js.len() < 60_200 {
        big_js.push_str("const tail_padding = true;\n");
    }
    let big_js_srv = Arc::new(big_js);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let js_body = Arc::clone(&big_js_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, ctype, body): (&str, &str, &str) = if first
                    .starts_with("GET /static/app.js")
                {
                    ("200 OK", "application/javascript", js_body.as_str())
                } else if first.starts_with("GET /quiz/sources") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"sources":["internal-hr-bank","partner-pool"]}"#,
                    )
                } else if first.starts_with("GET /quiz/search") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"records":[{"name":"Alice Zhang","phone":"13800138000","id_card":"310101199001011234"}]}"#,
                    )
                } else if first.starts_with("GET /public") {
                    ("200 OK", "text/plain", "public-homepage-ok")
                } else {
                    ("404 Not Found", "text/plain", "not found")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let broker = setup_broker(
        &temp.path().join("case-100-judge"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );

    struct SpyJudge {
        packets: Arc<std::sync::Mutex<Vec<BlindJudgePacket>>>,
    }
    impl SemanticTruthJudge for SpyJudge {
        fn judge_model_label(&self) -> String {
            "spy-judge-100".into()
        }
        fn judge<'a>(
            &'a self,
            packet: &'a BlindJudgePacket,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::Result<BlindJudgeDecision>> + Send + 'a>,
        > {
            self.packets.lock().unwrap().push(packet.clone());
            Box::pin(async move {
                Ok(BlindJudgeDecision {
                    verdict: BlindJudgeVerdict::Verified,
                    reason: "Wire evidence confirmed".into(),
                    repair_hint: None,
                    max_severity: None,
                    conditional: false,
                })
            })
        }
    }
    let captured_packets = Arc::new(std::sync::Mutex::new(Vec::new()));
    broker.set_semantic_judge(Some(Arc::new(SpyJudge {
        packets: Arc::clone(&captured_packets),
    })));

    // Part A: 60 KB JS bundle with needle at offset ~56,000 -> MATCH WINDOW includes key!
    let js_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/static/app.js"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-100-big-js".into(),
                title: "Hardcoded production secret in app.js".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-798".into()),
                target: format!("{origin}/static/app.js"),
                summary: "Prod key in bundle".into(),
                impact: "Credential compromise".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [js_probe.artifact_hash].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/static/app.js"),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some(secret_needle.into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{origin}/public")),
                    negative_control_method: None,
                    negative_control_headers: Default::default(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some(secret_needle.into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::SharedAsset,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let r1 = broker
        .run_verification("verifier-100", None, "f-100-big-js")
        .await
        .unwrap();
    assert_eq!(r1.outcome, VerificationOutcome::Verified);
    {
        let pkts = captured_packets.lock().unwrap();
        let pkt = pkts.last().unwrap();
        let sliced_body = pkt.tier1_wire_evidence[0]
            .pointer("/response/body")
            .and_then(|v| v.as_str())
            .unwrap();
        assert!(
            sliced_body.contains("[MATCH WINDOW @ byte offset"),
            "expected MATCH WINDOW annotation, got: {sliced_body}"
        );
        assert!(
            sliced_body.contains(secret_needle),
            "sliced body must preserve secret at offset ~56,000!"
        );
    }

    // Part B: `tier1_passed == true` on `/quiz/sources` + supporting wire capture `/quiz/search`
    // + self-authored plain-text note -> `original_wire_artifacts` includes `/quiz/search` and
    // strictly excludes the plain-text note!
    let sources_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/quiz/sources"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let search_pii_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/quiz/search"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let plain_note_meta = broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "notes/worker_claim.txt",
            b"WORKER NARRATIVE CLAIM SHOULD NEVER LEAK TO BLIND JUDGE",
        )
        .unwrap();

    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-100-quiz-pii".into(),
                title: "Unauthenticated Quiz PII leak".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-284".into()),
                target: format!("{origin}/quiz/sources"),
                summary: "Unauth sources + search PII".into(),
                impact: "PII exposure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [
                    sources_probe.artifact_hash,
                    search_pii_probe.artifact_hash.clone(),
                    plain_note_meta.hash.clone(),
                ]
                .into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/quiz/sources"),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("internal-hr-bank".into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{origin}/public")),
                    negative_control_method: None,
                    negative_control_headers: Default::default(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some("internal-hr-bank".into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::NamespacePolicy,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let r2 = broker
        .run_verification("verifier-100", None, "f-100-quiz-pii")
        .await
        .unwrap();
    assert_eq!(r2.outcome, VerificationOutcome::Verified);
    {
        let pkts = captured_packets.lock().unwrap();
        let pkt = pkts.last().unwrap();
        assert!(pkt.tier1_passed);
        assert!(
            !pkt.original_wire_artifacts.is_empty(),
            "original_wire_artifacts MUST be populated even when tier1_passed == true!"
        );
        let orig_json = serde_json::to_string(&pkt.original_wire_artifacts).unwrap();
        assert!(
            orig_json.contains(&search_pii_probe.artifact_hash)
                && orig_json.contains("310101199001011234"),
            "supporting /quiz/search PII wire capture must be visible to Blind Judge: {orig_json}"
        );
        assert!(
            !orig_json.contains(&plain_note_meta.hash)
                && !orig_json.contains("WORKER NARRATIVE CLAIM"),
            "plain-text Worker notes must NEVER be included in BlindJudgePacket!"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn issue_100_spoofed_image_jpeg_ssrf_preserves_cleartext_and_verifies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                if first.starts_with("GET /app.php/test/getimage") {
                    let body =
                        b"<!doctype html><title>Example Domain</title><body>SSRF Cleartext</body>";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else if first.starts_with("GET /real.jpg") {
                    let body: &[u8] = &[
                        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01,
                        0x89, 0xFE,
                    ];
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else if first.starts_with("GET /public") {
                    let body = b"public-homepage-ok";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });

    // Direct unit checks on `detect_binary_response` magic-bytes-first contract.
    let mut jpeg_hdrs = BTreeMap::new();
    jpeg_hdrs.insert("content-type".into(), "image/jpeg".into());
    assert!(
        !crate::broker::detect_binary_response(
            &jpeg_hdrs,
            b"<!doctype html><title>Example Domain</title>"
        ),
        "UTF-8 HTML disguised under image/jpeg must detect as text (false)"
    );
    assert!(
        crate::broker::detect_binary_response(
            &jpeg_hdrs,
            &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F']
        ),
        "Real JPEG magic bytes must detect as binary (true)"
    );
    let mut pdf_hdrs = BTreeMap::new();
    pdf_hdrs.insert("content-type".into(), "text/plain".into());
    assert!(
        crate::broker::detect_binary_response(&pdf_hdrs, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj"),
        "PDF magic header must detect as binary even if Content-Type claims text/plain"
    );

    let temp = tempfile::tempdir().unwrap();
    let broker = setup_broker(
        &temp.path().join("case-100-ssrf"),
        vec![TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        }],
        BoundaryPolicy::default(),
    );

    let ssrf_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/app.php/test/getimage?url=https://example.com/a.jpg"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!ssrf_resp.is_binary);
    assert!(ssrf_resp.body_preview.contains("Example Domain"));
    assert!(!ssrf_resp.body_preview.contains("[BINARY RESPONSE"));

    let real_jpg_resp = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/real.jpg"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(real_jpg_resp.is_binary);
    assert!(real_jpg_resp.body_preview.contains("[BINARY RESPONSE"));

    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-100-ssrf-img".into(),
                title: "Unauthenticated SSRF in /app.php/test/getimage".into(),
                class: FindingClass::ServerSideRequestForgery,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-918".into()),
                target: format!("{origin}/app.php/test/getimage"),
                summary: "Full response SSRF returning HTML under image/jpeg".into(),
                impact: "Internal network read".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [ssrf_resp.artifact_hash].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/app.php/test/getimage?url=https://example.com/a.jpg"),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("Example Domain".into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{origin}/public")),
                    negative_control_method: None,
                    negative_control_headers: Default::default(),
                    negative_control_body: None,
                    negative_control_must_not_contain: Some("Example Domain".into()),
                    negative_control_must_not_contain_header: None,
                    object_id_location: None,
                    sentinel_object_id: None,
                },
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let receipt = broker
        .run_verification("verifier-100", None, "f-100-ssrf-img")
        .await
        .unwrap();
    assert_eq!(receipt.outcome, VerificationOutcome::Verified);

    srv.abort();
}

#[tokio::test]
async fn issue_101_slice1_broker_revision_watch_and_verify_singleflight_coalescing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let replay_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&replay_hits);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("GET /slow-vuln ") {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let body = r#"{"leak":"secret-101-token"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let body = r#"{"public":true}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-101-rt"));
    let (tx, _rx) = broadcast::channel(64);
    // Construct broker BEFORE opening the Case so `subscribe_revision` starts at 0!
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mut rev_rx = broker.subscribe_revision();
    assert_eq!(*rev_rx.borrow(), 0);

    store
        .open_case(
            "case-101-rt",
            "Slice 1 singleflight & watch test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), rev_rx.changed())
        .await
        .expect("revision watch timed out")
        .unwrap();
    assert_eq!(*rev_rx.borrow(), 1);

    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            format!("GET {origin}/slow-vuln"),
            br#"{"status":200,"body":"secret-101-token"}"#,
        )
        .unwrap();
    assert_eq!(*rev_rx.borrow(), 2);

    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/slow-vuln"),
        headers: Default::default(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("secret-101-token".into()),
        expect_header_contains: None,
        negative_control_url: Some(format!("{origin}/public")),
        negative_control_method: None,
        negative_control_headers: Default::default(),
        negative_control_body: None,
        negative_control_must_not_contain: Some("secret-101-token".into()),
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-101-sf".into(),
                title: "Exposed secret endpoint".into(),
                class: holmes_kernel::FindingClass::SensitiveDataExposure,
                severity_candidate: holmes_kernel::SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: origin.clone(),
                summary: "Secret leaked".into(),
                impact: "Credential disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: spec,
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 2,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    // Two concurrent background verifiers must coalesce into ONE single replay!
    let b1 = broker.clone();
    let b2 = broker.clone();
    let (r1, r2) = tokio::join!(
        b1.run_background_verification("verifier-a", None, "f-101-sf"),
        b2.run_background_verification("verifier-b", None, "f-101-sf"),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert_eq!(r1.outcome, VerificationOutcome::Verified);
    assert_eq!(
        r1.id, r2.id,
        "second concurrent verifier must coalesce onto first receipt"
    );
    assert_eq!(
        replay_hits.load(Ordering::SeqCst),
        1,
        "concurrent background verifications must send only 1 positive HTTP replay"
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-101-sf"]
            .verifications
            .len(),
        1
    );

    // Manual Operator `run_verification` on an idle finding MUST still re-execute!
    let r3 = broker
        .run_verification("operator-reverify", None, "f-101-sf")
        .await
        .unwrap();
    assert_eq!(r3.outcome, VerificationOutcome::Verified);
    assert_ne!(r3.id, r1.id);
    assert_eq!(replay_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        store.read_arc().unwrap().findings["f-101-sf"]
            .verifications
            .len(),
        2
    );

    srv.abort();
}

#[tokio::test]
async fn v42_stage2_stopped_case_blocks_manual_and_instance_verification_with_zero_hits() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"secret":"should-never-be-hit"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-v42-stopped"));
    store
        .open_case(
            "case-v42-stopped",
            "v4.2 #2 Stopped Case zero-traffic verifier hard block",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            format!("GET {origin}/vuln"),
            br#"{"status":200,"body":"should-never-be-hit"}"#,
        )
        .unwrap();
    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/vuln"),
        headers: Default::default(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("should-never-be-hit".into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: Default::default(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-v42-stopped".into(),
                title: "Stopped case verifier reproducer".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: origin.clone(),
                summary: "Test".into(),
                impact: "Test".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: spec.clone(),
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: vec![holmes_kernel::FindingInstance {
                    id: "inst-1".into(),
                    location: format!("GET {origin}/vuln-inst"),
                    symptom: "child".into(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: Some(spec),
                    status: holmes_kernel::InstanceVerificationStatus::Unverified,
                    severity_candidate: Some(SeverityCandidate::High),
                    proposed_by: "worker-1".into(),
                    proposed_at_revision: 1,
                    proposed_at_ms: 1,
                    verifications: Vec::new(),
                }],
                base_severity_candidate: None,
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    // Transition Case to `CaseOperationalState::Stopped`.
    store
        .append_latest(
            ActorRole::Operator,
            "operator-1",
            holmes_kernel::Event::CaseStopped {
                reason: "Operator stopped Case".into(),
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().operational_state,
        holmes_kernel::CaseOperationalState::Stopped
    );
    hits.store(0, Ordering::SeqCst);

    // 1. Manual finding verification (`require_active_case = false`) MUST return Denied with 0 TCP hits!
    let err_manual = broker
        .run_verification("operator-verifier", None, "f-v42-stopped")
        .await
        .unwrap_err();
    assert!(
        matches!(err_manual, crate::RuntimeError::Denied(ref m) if m.contains("Stopped")),
        "expected Denied(Stopped), got {err_manual:?}"
    );

    // 2. Manual instance verification (`require_active_case = false`) MUST return Denied with 0 TCP hits!
    let err_inst = broker
        .run_instance_verification("operator-verifier", None, "f-v42-stopped", "inst-1")
        .await
        .unwrap_err();
    assert!(
        matches!(err_inst, crate::RuntimeError::Denied(ref m) if m.contains("Stopped")),
        "expected Denied(Stopped), got {err_inst:?}"
    );

    // 3. Direct `ActorRole::Verifier` `http_request` (`ensure_runnable`) MUST ALSO return Denied with 0 TCP hits!
    let err_direct = broker
        .http_request(
            ActorRole::Verifier,
            "verifier-direct",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/vuln"),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_direct, crate::RuntimeError::Denied(ref m) if m.contains("Stopped")),
        "expected ensure_runnable Denied(Stopped) for ActorRole::Verifier, got {err_direct:?}"
    );

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "Stopped Case must receive 0 TCP/HTTP hits across all Verifier entry points"
    );

    srv.abort();
}

#[tokio::test]
async fn v42_stage2_signed_and_rejected_findings_freeze_verification_with_zero_hits() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"secret":"frozen-never-hit"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-v42-frozen"));
    store
        .open_case(
            "case-v42-frozen",
            "v4.2 #3 Signed/Rejected finding freeze test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            format!("GET {origin}/frozen"),
            br#"{"status":200,"body":"frozen-never-hit"}"#,
        )
        .unwrap();
    let mk_spec = || VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/frozen"),
        headers: Default::default(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("frozen-never-hit".into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: Default::default(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    for fid in ["f-v42-signed", "f-v42-rejected"] {
        store
            .propose_finding(
                ActorRole::Worker,
                "worker-1",
                Finding {
                    id: fid.into(),
                    title: format!("Frozen test {fid}"),
                    class: FindingClass::SensitiveDataExposure,
                    severity_candidate: SeverityCandidate::High,
                    cwe: Some("CWE-200".into()),
                    target: origin.clone(),
                    summary: "Test".into(),
                    impact: "Test".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: Default::default(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: mk_spec(),
                    status: FindingStatus::Candidate,
                    proposed_by: "worker-1".into(),
                    proposed_at_revision: 1,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    instances: vec![holmes_kernel::FindingInstance {
                        id: "inst-1".into(),
                        location: format!("GET {origin}/frozen-inst"),
                        symptom: "child".into(),
                        artifact_hashes: [art.hash.clone()].into(),
                        verification: Some(mk_spec()),
                        status: holmes_kernel::InstanceVerificationStatus::Unverified,
                        severity_candidate: Some(SeverityCandidate::High),
                        proposed_by: "worker-1".into(),
                        proposed_at_revision: 1,
                        proposed_at_ms: 1,
                        verifications: Vec::new(),
                    }],
                    base_severity_candidate: None,
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
    }

    // Seed Verified receipt on `f-v42-signed` (0 network traffic) so `Verified -> Signed` lifecycle holds,
    // then transition `f-v42-signed` -> `Signed` and `f-v42-rejected` -> `Rejected`.
    store
        .verify_finding(
            ActorRole::Verifier,
            "v-seed",
            holmes_kernel::VerificationReceipt {
                id: "ver-seed-signed".into(),
                finding_id: "f-v42-signed".into(),
                verifier_id: "v-seed".into(),
                verifier_model: None,
                verification_hash: None,
                outcome: VerificationOutcome::Verified,
                summary: "seed verified".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 1,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();
    store
        .sign_finding_latest("f-v42-signed", true, "Operator signed")
        .unwrap();
    store
        .sign_finding_latest("f-v42-rejected", false, "Operator rejected")
        .unwrap();

    hits.store(0, Ordering::SeqCst);

    for fid in ["f-v42-signed", "f-v42-rejected"] {
        let e1 = broker
            .run_verification("operator-v", None, fid)
            .await
            .unwrap_err();
        assert!(
            matches!(e1, crate::RuntimeError::Denied(ref m) if m.contains("frozen")),
            "{fid} run_verification: {e1:?}"
        );
        let e2 = broker
            .run_background_verification("bg-v", None, fid)
            .await
            .unwrap_err();
        assert!(
            matches!(e2, crate::RuntimeError::Denied(ref m) if m.contains("frozen")),
            "{fid} run_background_verification: {e2:?}"
        );
        let e3 = broker
            .run_instance_verification("operator-v", None, fid, "inst-1")
            .await
            .unwrap_err();
        assert!(
            matches!(e3, crate::RuntimeError::Denied(ref m) if m.contains("frozen")),
            "{fid} run_instance_verification: {e3:?}"
        );
        let e4 = broker
            .run_background_instance_verification("bg-v", None, fid, "inst-1")
            .await
            .unwrap_err();
        assert!(
            matches!(e4, crate::RuntimeError::Denied(ref m) if m.contains("frozen")),
            "{fid} run_background_instance_verification: {e4:?}"
        );
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "Signed and Rejected findings must send 0 outbound hits across finding & instance verifications"
    );

    // Also verify first-class `crypto_facts.rs` deterministic JWT inspection.
    let alg_none_jwt = "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJzdXBlcnVzZXIifQ.";
    let facts = crate::inspect_credential_header_crypto_facts(alg_none_jwt, &BTreeSet::new())
        .expect("alg:none JWT facts");
    assert!(!facts.in_vault);
    assert!(facts.alg_none_unsigned);
    assert!(!facts.empty_secret_hs256_forged);
    assert!(facts.extracted_claims.contains("sub=admin"));
    assert_eq!(
        facts.crypto_tags(),
        vec!["in_vault=false", "alg_none_unsigned=true"]
    );

    srv.abort();
}

#[tokio::test]
async fn v42_stage4_asymmetric_sigma_phys_blind_judge_throttling_and_tier1_pending_review() {
    use crate::broker::{
        BlindJudgeDecision, BlindJudgePacket, BlindJudgeVerdict, SemanticTruthJudge,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (code, body) = if first_line.contains("/api/fail") {
                    (
                        "200 OK",
                        r#"{"code":200,"detail":"harmless_static_response"}"#.to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        r#"{"code":200,"leak_secret":"SHARED_SKELETON_SECRET_TOKEN","table":"records"}"#
                            .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    struct CountingSigmaJudge {
        calls: Arc<AtomicUsize>,
        verdict: BlindJudgeVerdict,
    }
    impl SemanticTruthJudge for CountingSigmaJudge {
        fn judge_model_label(&self) -> String {
            "mock-sigma-judge".into()
        }
        fn judge<'a>(
            &'a self,
            _packet: &'a BlindJudgePacket,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = crate::Result<BlindJudgeDecision>> + Send + 'a>,
        > {
            let c = Arc::clone(&self.calls);
            let v = self.verdict;
            Box::pin(async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok(BlindJudgeDecision {
                    verdict: v,
                    reason: format!("mock sigma decision {v:?}"),
                    repair_hint: None,
                    max_severity: None,
                    conditional: false,
                })
            })
        }
    }

    let mk_finding = |id: &str, path: &str, class: FindingClass, art_hash: &str| Finding {
        id: id.into(),
        title: format!("Leak on {path}"),
        class,
        severity_candidate: SeverityCandidate::High,
        cwe: None,
        target: format!("{origin}{path}"),
        summary: "test".into(),
        impact: "test".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art_hash.to_string()].into(),
        verification: VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}{path}"),
            headers: Default::default(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("SHARED_SKELETON_SECRET_TOKEN".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: Default::default(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 1,
        verifications: Vec::new(),
        signoff: None,
        granularity: holmes_kernel::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: None,
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };

    // Part A: Positive (`Verified`) representative reuse requires Tier-1 physical pass on every sibling!
    {
        let temp = tempfile::tempdir().unwrap();
        let store = CaseStore::new(temp.path().join("case-sigma-pos"));
        store
            .open_case(
                "case-sigma-pos",
                "Sigma positive reuse",
                vec![TargetSpec::WebOrigin {
                    origin: origin.clone(),
                    notes: None,
                }],
                BoundaryPolicy::authorized_assessment_default(),
            )
            .unwrap();
        let (tx, _) = broadcast::channel(64);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
        let judge_calls = Arc::new(AtomicUsize::new(0));
        broker.set_semantic_judge(Some(Arc::new(CountingSigmaJudge {
            calls: Arc::clone(&judge_calls),
            verdict: BlindJudgeVerdict::Verified,
        })));
        let art = store
            .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"seed")
            .unwrap();

        for (fid, path) in [
            ("f-pos-1", "/api/leak-one"),
            ("f-pos-2", "/api/leak-two"),
            ("f-pos-3", "/api/leak-three"),
            ("f-pos-fail", "/api/fail"),
        ] {
            store
                .propose_finding(
                    ActorRole::Worker,
                    "worker-1",
                    mk_finding(fid, path, FindingClass::SensitiveDataExposure, &art.hash),
                )
                .unwrap();
        }

        let r1 = broker
            .run_verification("v-1", None, "f-pos-1")
            .await
            .unwrap();
        let r2 = broker
            .run_verification("v-2", None, "f-pos-2")
            .await
            .unwrap();
        let r3 = broker
            .run_verification("v-3", None, "f-pos-3")
            .await
            .unwrap();
        let r_fail = broker
            .run_verification("v-4", None, "f-pos-fail")
            .await
            .unwrap();

        assert_eq!(r1.outcome, VerificationOutcome::Verified);
        assert_eq!(r2.outcome, VerificationOutcome::Verified);
        assert_eq!(r3.outcome, VerificationOutcome::Verified);
        assert!(r2.summary.contains("verified_representative:f-pos-1"));
        assert!(r3.summary.contains("verified_representative:f-pos-1"));
        assert_eq!(
            judge_calls.load(Ordering::SeqCst),
            1,
            "Positive Verified representative must throttle siblings 2 & 3 to 0 extra BlindJudge calls!"
        );
        assert_eq!(
            r_fail.outcome,
            VerificationOutcome::Falsified,
            "Failed Tier-1 physical replay must NEVER inherit positive representative Verified outcome!"
        );
    }

    // Part B: Asymmetric Negative (`Falsified`) Anti-Reuse + 3rd+ `Tier1ReplayedPendingReview`!
    {
        let temp = tempfile::tempdir().unwrap();
        let store = CaseStore::new(temp.path().join("case-sigma-neg"));
        store
            .open_case(
                "case-sigma-neg",
                "Sigma asymmetric negative anti-reuse",
                vec![TargetSpec::WebOrigin {
                    origin: origin.clone(),
                    notes: None,
                }],
                BoundaryPolicy::authorized_assessment_default(),
            )
            .unwrap();
        let (tx, _) = broadcast::channel(64);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
        let judge_calls = Arc::new(AtomicUsize::new(0));
        broker.set_semantic_judge(Some(Arc::new(CountingSigmaJudge {
            calls: Arc::clone(&judge_calls),
            verdict: BlindJudgeVerdict::Falsified,
        })));
        let art = store
            .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"seed")
            .unwrap();

        for (fid, path) in [
            ("f-neg-1", "/api/route-alpha"),
            ("f-neg-2", "/api/route-beta"),
            ("f-neg-3", "/api/route-gamma"),
        ] {
            store
                .propose_finding(
                    ActorRole::Worker,
                    "worker-1",
                    mk_finding(fid, path, FindingClass::WebApi, &art.hash),
                )
                .unwrap();
        }

        let rn1 = broker
            .run_verification("v-1", None, "f-neg-1")
            .await
            .unwrap();
        assert_eq!(rn1.outcome, VerificationOutcome::Falsified);
        assert_eq!(judge_calls.load(Ordering::SeqCst), 1);

        // `f-neg-2` is on a DIFFERENT endpoint `/api/route-beta`: MUST NOT reuse `f-neg-1`'s Falsified!
        let rn2 = broker
            .run_verification("v-2", None, "f-neg-2")
            .await
            .unwrap();
        assert_eq!(rn2.outcome, VerificationOutcome::Falsified);
        assert_eq!(
            judge_calls.load(Ordering::SeqCst),
            2,
            "2nd distinct endpoint must NOT reuse cross-endpoint Falsified; gets its own 2nd BlindJudge call"
        );

        // `f-neg-3` is the 3rd distinct endpoint `/api/route-gamma` after the 2-call BlindJudge cap:
        // Tier-1 physical replay passed, cross-endpoint Falsified reuse is forbidden, and BlindJudge
        // cap (2) is reached -> records `Tier1ReplayedPendingReview` without blocking `E8`!
        let rn3 = broker
            .run_verification("v-3", None, "f-neg-3")
            .await
            .unwrap();
        assert_eq!(rn3.outcome, VerificationOutcome::Tier1ReplayedPendingReview);
        assert_eq!(
            judge_calls.load(Ordering::SeqCst),
            2,
            "3rd+ candidate sharing sigma_phys must burn 0 extra BlindJudge calls!"
        );
        let st = store.read_arc().unwrap();
        let f3 = &st.findings["f-neg-3"];
        assert_eq!(f3.status, FindingStatus::Candidate);
        assert_eq!(
            f3.needs_verification_for_current_spec(),
            None,
            "Tier1ReplayedPendingReview must be settled for current spec so E3/E8 never spin or block!"
        );
    }

    srv.abort();
}
