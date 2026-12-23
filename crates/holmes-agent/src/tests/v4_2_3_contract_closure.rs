use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, EndpointObservation, EndpointSignal, Event,
    ExecutionRecord, ExecutionStatus, Finding, FindingClaimKind, FindingClass, FindingGranularity,
    FindingStatus, RiskCoverageOutcome, SeverityCandidate, TargetSpec, VerificationOutcome,
    VerificationReceipt, VerificationSpec, endpoint_path_template,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::engine::AblationSwitches;
use crate::graph::nodes::curator::{
    CuratorPassMode, abort_claimed_curator_job, get_curator_status, get_spec_repair_status,
    run_curator_pass_scoped_with_mode, try_claim_curator_job,
};
use crate::graph::nodes::spec_repair::run_spec_repair_pass;
use crate::graph::{
    ACTIVE_VERIFIED_MERGE_COOLDOWN_MS, GraphCursors, TopologyInflight,
    evaluate_e6_active_verified_merge_curator,
};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::tools::{ToolContext, ToolExecutor};

async fn read_full_http_request(sock: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        match tokio::time::timeout(std::time::Duration::from_millis(250), sock.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if expected_total.is_none()
                    && let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                    let cl = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    expected_total = Some(hdr_end + 4 + cl);
                }
                if let Some(tot) = expected_total
                    && buf.len() >= tot
                {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

struct CountingMockProvider {
    calls: AtomicUsize,
    queued_tool_calls: Mutex<Vec<Vec<ToolCall>>>,
}

#[async_trait]
impl LlmProvider for CountingMockProvider {
    fn provider_name(&self) -> &str {
        "counting-mock"
    }

    async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut q = self.queued_tool_calls.lock().unwrap();
        let tcs = if q.is_empty() {
            Vec::new()
        } else {
            q.remove(0)
        };
        Ok(LlmResponse {
            text: "ok".into(),
            reasoning_exhausted: false,
            tool_calls: tcs,
            usage: TokenUsage::default(),
        })
    }
}

#[tokio::test]
async fn v423_sample1_and_walkthrough1_state_mutation_witness_5way_and_attack_only_reported() {
    #[derive(Clone)]
    struct ProjState {
        name: String,
        activated: bool,
    }
    let proj = Arc::new(Mutex::new(ProjState {
        name: "Project B1".into(),
        activated: false,
    }));
    let proj_srv = Arc::clone(&proj);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let proj_id = "11111111-1111-4111-8111-111111111111";
    let _srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&proj_srv);
            tokio::spawn(async move {
                let raw = read_full_http_request(&mut sock).await;
                let first = raw.lines().next().unwrap_or("");
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let resp_body = if first.starts_with(&format!("PATCH /v1/projects/{proj_id}")) {
                    if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                        let mut g = st.lock().unwrap();
                        if let Some(n) = v.get("name").and_then(Value::as_str) {
                            g.name = n.to_string();
                        }
                        if let Some(act) = v.get("activated").and_then(Value::as_bool) {
                            g.activated = act;
                        }
                    }
                    let g = st.lock().unwrap();
                    json!({ "id": proj_id, "name": g.name, "activated": g.activated }).to_string()
                } else if first.starts_with(&format!("GET /v1/projects/{proj_id}")) {
                    let g = st.lock().unwrap();
                    json!({ "id": proj_id, "name": g.name, "activated": g.activated }).to_string()
                } else if first.starts_with("GET /v1/projects") {
                    let g = st.lock().unwrap();
                    json!([{ "id": proj_id, "name": g.name, "activated": g.activated }]).to_string()
                } else {
                    r#"{"error":"not found"}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-s1"));
    store
        .open_case(
            "case-s1",
            "Sample 1 + Walkthrough 1 BOLA mutation witness",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    for (role, tok) in [("user_a", "Bearer tok_a"), ("user_b", "Bearer tok_b")] {
        let out = exec
            .execute(
                &w_ctx,
                "save_auth_profile",
                json!({
                    "role": role,
                    "header_name": "Authorization",
                    "header_value": tok
                }),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
    }

    // Verify `complete_intent` tool schema no longer exposes `verified_surface_coverages` or `verified_risk_areas`!
    let worker_defs = exec.definitions_for(ActorRole::Worker).await;
    let ci_def = worker_defs
        .iter()
        .find(|d| d.name == "complete_intent")
        .unwrap();
    assert!(
        ci_def
            .parameters
            .pointer("/properties/verified_surface_coverages")
            .is_none()
            && ci_def
                .parameters
                .pointer("/properties/verified_risk_areas")
                .is_none(),
        "P0.1: manual NoIssueObserved fields must be removed from complete_intent schema"
    );
    assert!(
        ci_def
            .parameters
            .pointer("/properties/operation_axes")
            .is_some(),
        "P0.1: structured operation_axes must be exposed on complete_intent schema"
    );

    // Capture real wire artifact on PATCH /v1/projects/{id}.
    let probe_out = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "PATCH",
                "url": format!("{origin}/v1/projects/{proj_id}"),
                "auth_profile": "user_a",
                "headers": { "Content-Type": "application/json" },
                "body": "{\"name\":\"Project B1\"}"
            }),
        )
        .await;
    assert!(!probe_out.is_error, "{}", probe_out.content);
    let art_hash = serde_json::from_str::<Value>(&probe_out.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Sample 1 bad submission: 4-step read-only GET sequence claiming `claim_kind = "mutate"` -> REJECTED!
    let bad_s1 = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-cross-tenant-project-patch-3333",
                "title": "Cross-tenant PATCH /v1/projects/{id} BOLA",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/projects/{proj_id}"),
                "summary": "user_a can rename user_b project",
                "impact": "Cross-tenant mutation",
                "artifact_hashes": [art_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        { "method": "GET", "url": format!("{origin}/v1/projects"), "auth_profile": "user_b", "expect_status": 200 },
                        { "method": "GET", "url": format!("{origin}/v1/projects/{proj_id}"), "auth_profile": "user_b", "expect_status": 200 },
                        { "method": "GET", "url": format!("{origin}/v1/projects"), "auth_profile": "user_a", "expect_status": 200 },
                        { "method": "GET", "url": format!("{origin}/v1/projects/{proj_id}"), "auth_profile": "user_b", "expect_status": 200, "expect_body_contains": "\"activated\":false" }
                    ]
                }
            }),
        )
        .await;
    assert!(
        bad_s1.is_error && bad_s1.content.contains("State-Mutation Witness"),
        "4-GET static sequence on claim_kind=mutate must be rejected: {}",
        bad_s1.content
    );

    // 2. Sample 1 fixed submission: 3-step self-restoring `{{random_slug}}` sequence -> ACCEPTED & VERIFIED TWICE!
    let good_s1 = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-cross-tenant-project-patch-3333",
                "title": "Cross-tenant PATCH /v1/projects/{id} BOLA",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/projects/{proj_id}"),
                "summary": "user_a mutates user_b project name",
                "impact": "Cross-tenant integrity breach",
                "artifact_hashes": [art_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{proj_id}"),
                            "auth_profile": "user_a",
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"name\":\"BOLA-{{random_slug}}\"}",
                            "expect_status": 200
                        },
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/projects"),
                            "auth_profile": "user_b",
                            "expect_status": 200,
                            "expect_body_contains": "BOLA-{{random_slug}}"
                        },
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{proj_id}"),
                            "auth_profile": "user_b",
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"name\":\"Project B1\"}",
                            "expect_status": 200
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(!good_s1.is_error, "{}", good_s1.content);

    for run_idx in 1..=2 {
        let rcpt = broker
            .run_verification(
                "verifier-1",
                Some("deterministic".into()),
                "finding-cross-tenant-project-patch-3333",
            )
            .await
            .unwrap();
        assert_eq!(
            rcpt.outcome,
            VerificationOutcome::Verified,
            "Run {run_idx} with run-scoped {{{{random_slug}}}} must verify cleanly: {rcpt:?}"
        );
    }
    assert_eq!(proj.lock().unwrap().name, "Project B1");

    // Verify P0.1 attack-step-only `Reported`: `PATCH /v1/projects/{id}` is `Reported`, `GET /v1/projects` is NOT!
    {
        let st = store.read_arc().unwrap();
        assert_eq!(
            st.risk_coverage
                .get(&format!("PATCH {origin}/v1/projects/{{id}}#idor_bac"))
                .map(|e| e.outcome),
            Some(RiskCoverageOutcome::Reported)
        );
        assert!(
            !st.risk_coverage
                .contains_key(&format!("GET {origin}/v1/projects#idor_bac")),
            "Victim readback GET /v1/projects must NOT be polluted as Reported!"
        );
    }

    // 3. Walkthrough 1: Boolean `{"activated": true}` mutation using Witness C (`expect_json_pointer_equals`)
    //    AND Witness D (`expect_json_pointer_ne_var` comparing boolean `false` vs `true`, ZCode Item #3)!
    let bool_bola = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-cross-tenant-project-activate-bool",
                "title": "Cross-tenant boolean activation via PATCH /v1/projects/{id}",
                "class": "privilege_escalation",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/projects/{proj_id}"),
                "summary": "user_a flips activated boolean on user_b project",
                "impact": "Unauthorized feature activation",
                "artifact_hashes": [art_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/projects/{proj_id}"),
                            "auth_profile": "user_b",
                            "expect_status": 200,
                            "expect_json_pointer_equals": { "/activated": false },
                            "extract_json_pointers": { "orig_act": "/activated" }
                        },
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{proj_id}"),
                            "auth_profile": "user_a",
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"activated\":true}",
                            "expect_status": 200
                        },
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/projects/{proj_id}"),
                            "auth_profile": "user_b",
                            "expect_status": 200,
                            "expect_json_pointer_equals": { "/activated": true },
                            "expect_json_pointer_ne_var": { "/activated": "orig_act" }
                        },
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{proj_id}"),
                            "auth_profile": "user_b",
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"activated\":false}",
                            "expect_status": 200
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(
        !bool_bola.is_error,
        "Boolean mutation with expect_json_pointer_equals + ne_var must pass precheck: {}",
        bool_bola.content
    );
    let bool_rcpt = broker
        .run_verification(
            "verifier-1",
            Some("deterministic".into()),
            "finding-cross-tenant-project-activate-bool",
        )
        .await
        .unwrap();
    assert_eq!(
        bool_rcpt.outcome,
        VerificationOutcome::Verified,
        "{bool_rcpt:?}"
    );
    assert!(!proj.lock().unwrap().activated);
}

#[tokio::test]
async fn v423_sample2_and_sample3_spec_repair_step0_zero_token_split_status_and_command_poc() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let _srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let raw = read_full_http_request(&mut sock).await;
                let first = raw.lines().next().unwrap_or("");
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let (st_line, resp_body) = if first.starts_with("POST /auth/reset-password") {
                    if body_str.contains("VALID_EMPTY_KEY_SIG") {
                        (
                            "200 OK",
                            r#"{"token":"eyJhbGciOiJIUzI1NiJ9.real_reset_ato_session","user":{"role":"admin"}}"#,
                        )
                    } else {
                        (
                            "500 Internal Server Error",
                            r#"{"message":"JsonWebTokenError: invalid signature"}"#,
                        )
                    }
                } else if first.starts_with("POST /auth/signup") {
                    ("200 OK", r#"{"token":"eyJhbGciOiJIUzI1NiJ9.signup_tok"}"#)
                } else if first.starts_with("POST /auth/login") {
                    (
                        "401 Unauthorized",
                        r#"{"error":"invalid credentials","elapsed_us":4210}"#,
                    )
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {st_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-s2-s3"));
    store
        .open_case(
            "case-s2-s3",
            "Sample 2 Spec-Repair Step 0 + Sample 3 CommandPoC",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // Capture 3 real wire artifacts via `http_request`:
    // 1) `/auth/signup` 200 (setup artifact — wrong route for reset-password!)
    // 2) `/auth/reset-password` 500 (`04a6a8ff` equivalent)
    // 3) `/auth/reset-password` 200 (`1b755940` equivalent with `VALID_EMPTY_KEY_SIG`)
    let r_signup = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/auth/signup"),
                "headers": { "Content-Type": "application/json" },
                "body": "{\"email\":\"setup@example.com\"}"
            }),
        )
        .await;
    let h_signup = serde_json::from_str::<Value>(&r_signup.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let r_500 = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/auth/reset-password"),
                "headers": { "Content-Type": "application/json" },
                "body": "{\"token\":\"eyJ.bad\",\"newPassword\":\"P@ss1234\"}"
            }),
        )
        .await;
    let h_500 = serde_json::from_str::<Value>(&r_500.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let r_200 = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/auth/reset-password"),
                "headers": { "Content-Type": "application/json" },
                "body": "{\"token\":\"eyJhbGciOiJIUzI1NiJ9.payload.VALID_EMPTY_KEY_SIG\",\"newPassword\":\"P@ss1234\"}"
            }),
        )
        .await;
    let h_200 = serde_json::from_str::<Value>(&r_200.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Worker submits Sample 2 (`authentication_bypass`, `claim_kind = "mutate"`) with a hand-typed fake signature in `verification`!
    let prop_s2 = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-reset-token-forge-ato-3333",
                "title": "Empty JWT secret allows forging password-reset token for full ATO",
                "class": "authentication_bypass",
                "claim_kind": "mutate",
                "severity_candidate": "critical",
                "target": format!("{origin}/auth/reset-password"),
                "summary": "HS256 empty key signs arbitrary reset token",
                "impact": "1-request unauthenticated ATO",
                "artifact_hashes": [h_signup, h_500.clone(), h_200],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/auth/reset-password"),
                    "headers": { "Content-Type": "application/json" },
                    "body": "{\"token\":\"eyJhbGciOiJIUzI1NiJ9.payload.HAND_TYPED_FAKE_SIG\",\"newPassword\":\"P@ss1234\"}",
                    "expect_status": 200,
                    "expect_body_contains": "\"token\":\"eyJ"
                }
            }),
        )
        .await;
    assert!(
        !prop_s2.is_error,
        "Sample 2 propose_finding must pass: {}",
        prop_s2.content
    );

    // Initial verification fails Tier-1 with 500 (`HAND_TYPED_FAKE_SIG`) -> seed `NeedsRepair` receipt.
    store
        .append_latest(
            ActorRole::Verifier,
            "verifier-1",
            Event::FindingVerified {
                receipt: VerificationReceipt {
                    id: "vr-s2-nr".into(),
                    finding_id: "finding-reset-token-forge-ato-3333".into(),
                    verifier_id: "verifier-1".into(),
                    verifier_model: Some("deterministic".into()),
                    verification_hash: Some(
                        store.read_arc().unwrap().findings["finding-reset-token-forge-ato-3333"]
                            .verification
                            .canonical_hash(),
                    ),
                    outcome: VerificationOutcome::NeedsRepair,
                    summary: "Tier-1 got 500 invalid signature on hand-typed token".into(),
                    repair_hint: Some("Extract exact wire JWS from artifact".into()),
                    assurance_level: None,
                    artifact_hashes: BTreeSet::from([h_500]),
                    verified_at_ms: 1_000,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            },
        )
        .unwrap();

    // Seed `curator_status` to prove `Spec-Repair` uses its dedicated `spec_repair_status` slot and shares the mutex!
    assert!(try_claim_curator_job("case-s2-s3", "Curator idle baseline"));
    // While Curator holds the shared mutex, `run_spec_repair_pass` refuses to collide!
    let prov = Arc::new(CountingMockProvider {
        calls: AtomicUsize::new(0),
        queued_tool_calls: Mutex::new(Vec::new()),
    });
    assert!(
        run_spec_repair_pass(
            broker.clone(),
            prov.clone(),
            "mock-strong".into(),
            None,
            None,
            false,
            None,
            BTreeSet::from(["finding-reset-token-forge-ato-3333".to_string()]),
            AblationSwitches::all_on(),
            None,
        )
        .await
        .is_err(),
        "Shared curation mutex must prevent concurrent Spec-Repair while Curator is running"
    );
    abort_claimed_curator_job("case-s2-s3", "编审基线就绪");

    // Now run `Spec-Repair` -> Step 0 extracts `h_200` (`VALID_EMPTY_KEY_SIG`) in 0 LLM calls!
    let repair_sum = run_spec_repair_pass(
        broker.clone(),
        prov.clone(),
        "mock-strong".into(),
        None,
        None,
        false,
        None,
        BTreeSet::from(["finding-reset-token-forge-ato-3333".to_string()]),
        AblationSwitches::all_on(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        prov.calls.load(Ordering::SeqCst),
        0,
        "P1.6 Step 0 must repair Sample 2 in 0 LLM calls!"
    );
    assert_eq!(repair_sum.updated_count, 1);
    assert!(!repair_sum.had_batch_errors);
    assert_eq!(get_curator_status("case-s2-s3").phase, "编审基线就绪");
    assert!(!get_spec_repair_status("case-s2-s3").running);
    assert_eq!(get_spec_repair_status("case-s2-s3").updated_count, 1);

    let rcpt_s2 = broker
        .run_verification(
            "verifier-1",
            Some("deterministic".into()),
            "finding-reset-token-forge-ato-3333",
        )
        .await
        .unwrap();
    assert_eq!(
        rcpt_s2.outcome,
        VerificationOutcome::Verified,
        "Step 0 extracted exact JWS artifact must verify Verified: {rcpt_s2:?}"
    );

    // Sample 3 (`finding-login-timing-enumeration-3333`): `SensitiveDataExposure` + `claim_kind = "read"` + `CommandPoC`!
    let r_login = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/auth/login"),
                "headers": { "Content-Type": "application/json" },
                "body": "{\"email\":\"user@example.com\",\"password\":\"wrong\"}"
            }),
        )
        .await;
    let h_login = serde_json::from_str::<Value>(&r_login.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = exec
        .execute(
            &w_ctx,
            "fs_write",
            json!({
                "path": "poc_timing.py",
                "content": format!(
                    "import urllib.request, urllib.error\nreq = urllib.request.Request('{origin}/auth/login', data=b'{{\"email\":\"u@e.com\"}}', headers={{'Content-Type':'application/json'}}, method='POST')\ntry:\n    urllib.request.urlopen(req)\nexcept urllib.error.HTTPError as e:\n    print('TIMING_ORACLE_CONFIRMED', e.code, e.read().decode())\n"
                )
            }),
        )
        .await;
    let prop_s3 = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-login-timing-enumeration-3333",
                "title": "POST /auth/login timing account enumeration",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{origin}/auth/login"),
                "summary": "bcrypt timing differential leaks account existence",
                "impact": "Account enumeration",
                "artifact_hashes": [h_login],
                "verification": {
                    "kind": "command_poc",
                    "command": "python3",
                    "args": ["poc_timing.py"],
                    "expect_exit_code": 0,
                    "expect_stdout_contains": "TIMING_ORACLE_CONFIRMED 401"
                }
            }),
        )
        .await;
    assert!(
        !prop_s3.is_error,
        "Sample 3 CommandPoC must suffer zero false rejection: {}",
        prop_s3.content
    );
}

#[tokio::test]
async fn v423_walkthrough3_zcode_item10_cors_equivalence_fold_cookie_free_low_cap_and_active_e6_merge_only()
 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let _srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let raw = read_full_http_request(&mut sock).await;
                let first = raw.lines().next().unwrap_or("");
                let req_origin = raw
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("origin")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_else(|| "*".into());
                let (st_line, body) = if first.starts_with("OPTIONS ") {
                    ("204 No Content", "")
                } else {
                    ("401 Unauthorized", r#"{"message":"Bearer token required"}"#)
                };
                // Cookie-free API: reflects Origin + ACAC: true, NEVER emits Set-Cookie!
                let resp = format!(
                    "HTTP/1.1 {st_line}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: {req_origin}\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-cors"));
    store
        .open_case(
            "case-cors",
            "Walkthrough 3 CORS equivalence fold + cookie-free Low cap",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-cc9dc3-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // Register Bearer-only credential in Vault (no Cookie anywhere on origin!).
    let _ = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "user_a",
                "header_name": "Authorization",
                "header_value": "Bearer eyJhbGciOiJIUzI1NiJ9.user_a"
            }),
        )
        .await;

    let r1 = exec
        .execute(
            &lead_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/"),
                "headers": { "Origin": "http://evil.example.com" }
            }),
        )
        .await;
    let h1 = serde_json::from_str::<Value>(&r1.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let r2 = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "OPTIONS",
                "url": format!("{origin}/v1/projects"),
                "headers": { "Origin": "https://attacker.evil.com" }
            }),
        )
        .await;
    let h2 = serde_json::from_str::<Value>(&r2.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Exact v422 rev-18 CORS submission (`root_cause_key` omitted, `target = "{origin}/"`, `cwe = "CWE-942"`, `severity = "medium"`):
    let f1 = exec
        .execute(
            &lead_ctx,
            "propose_finding",
            json!({
                "id": "cors-origin-reflection-credentials",
                "title": "Arbitrary Origin Reflection with Credentials Allowed (CORS Misconfiguration)",
                "class": "cloud_infra_misconfig",
                "claim_kind": "config",
                "cwe": "CWE-942",
                "severity_candidate": "medium",
                "target": format!("{origin}/"),
                "summary": "Backend reflects arbitrary Origin with ACAC: true",
                "impact": "Cross-origin read",
                "artifact_hashes": [h1],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/"),
                    "headers": { "Origin": "http://evil.example.com" },
                    "expect_status": 401,
                    "expect_header_contains": "Access-Control-Allow-Origin: http://evil.example.com"
                }
            }),
        )
        .await;
    assert!(!f1.is_error, "{}", f1.content);

    // 2. Exact v422 rev-298 CORS submission (different custom `#slug`: `#cors-credentialed-reflection`, `target = "{origin}"`):
    let f2 = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-cors-reflection-3333",
                "title": "CORS Arbitrary Origin Reflection with Credentials Enabled on API",
                "class": "cloud_infra_misconfig",
                "claim_kind": "config",
                "granularity": "origin_config",
                "root_cause_key": format!("origin://{origin}#cors-credentialed-reflection"),
                "cwe": "CWE-942",
                "severity_candidate": "medium",
                "target": origin,
                "summary": "Preflight & API responses reflect arbitrary Origin",
                "impact": "Cross-origin read",
                "artifact_hashes": [h2],
                "verification": {
                    "kind": "http_replay",
                    "method": "OPTIONS",
                    "url": format!("{origin}/v1/projects"),
                    "headers": { "Origin": "https://attacker.evil.com" },
                    "expect_status": 204,
                    "expect_header_contains": "Access-Control-Allow-Origin: https://attacker.evil.com"
                }
            }),
        )
        .await;
    assert!(!f2.is_error, "{}", f2.content);
    let f2_val: Value = serde_json::from_str(&f2.content).unwrap();
    assert_eq!(
        f2_val["consolidated"],
        json!(true),
        "ZCode Item #10: 2nd CORS finding with custom #cors-credentialed-reflection slug MUST fold into 1st CORS finding: {f2_val}"
    );
    assert_eq!(
        f2_val["finding_id"],
        json!("cors-origin-reflection-credentials")
    );
    assert_eq!(store.read_arc().unwrap().findings.len(), 1);
    assert_eq!(
        store.read_arc().unwrap().findings["cors-origin-reflection-credentials"]
            .instances
            .len(),
        1
    );

    // 3. Run Tier-1 verification -> cookie-free Bearer-only origin deterministically caps CWE-942 at `Low`!
    let cors_rcpt = broker
        .run_verification(
            "verifier-1",
            Some("deterministic".into()),
            "cors-origin-reflection-credentials",
        )
        .await
        .unwrap();
    assert_eq!(cors_rcpt.outcome, VerificationOutcome::Verified);
    assert_eq!(cors_rcpt.max_severity, Some(SeverityCandidate::Low));
    assert_eq!(
        store.read_arc().unwrap().findings["cors-origin-reflection-credentials"].severity_candidate,
        SeverityCandidate::Low,
        "ZCode Item #10: Cookie-free Bearer origin must cap CWE-942 CORS at Low!"
    );

    // 4. Test P1.7 Active-Phase E6 `ActiveVerifiedMergeOnly`:
    // Seed 2 more Verified findings on `origin` + 1 in-flight `Candidate` finding, then test trigger & isolation!
    for idx in 2..=3 {
        let fid = format!("finding-verified-extra-{idx}");
        store
            .propose_finding(
                ActorRole::Worker,
                "worker-1",
                Finding {
                    id: fid.clone(),
                    title: format!("Extra verified finding {idx}"),
                    class: FindingClass::SensitiveDataExposure,
                    claim_kind: Some(FindingClaimKind::Read),
                    severity_candidate: SeverityCandidate::Low,
                    cwe: None,
                    target: format!("{origin}/v1/extra-{idx}"),
                    summary: "s".into(),
                    impact: "i".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: BTreeSet::from([h1.clone()]),
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: format!("{origin}/v1/extra-{idx}"),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(401),
                        expect_body_contains: Some("Bearer".into()),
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
                    granularity: FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    instances: Vec::new(),
                    base_severity_candidate: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
        store
            .verify_finding(
                ActorRole::Verifier,
                "verifier-1",
                VerificationReceipt {
                    id: format!("vr-extra-{idx}"),
                    finding_id: fid,
                    verifier_id: "verifier-1".into(),
                    verifier_model: None,
                    verification_hash: None,
                    outcome: VerificationOutcome::Verified,
                    summary: "ok".into(),
                    repair_hint: None,
                    assurance_level: None,
                    artifact_hashes: BTreeSet::from([h1.clone()]),
                    verified_at_ms: 5_000,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            )
            .unwrap();
    }
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "finding-inflight-candidate".into(),
                title: "In-flight candidate untouched by ActiveVerifiedMergeOnly".into(),
                class: FindingClass::SensitiveDataExposure,
                claim_kind: Some(FindingClaimKind::Read),
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: format!("{origin}/v1/cand"),
                summary: "Original candidate summary".into(),
                impact: "i".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: BTreeSet::from([h1.clone()]),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/v1/cand"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(401),
                    expect_body_contains: Some("ORIGINAL_CAND_NEEDLE".into()),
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
                granularity: FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let mut cur = GraphCursors {
        mission_started_ms: 10_000,
        ..GraphCursors::default()
    };
    let busy_workers = TopologyInflight {
        lead_busy: true,
        ..Default::default()
    };
    assert!(
        evaluate_e6_active_verified_merge_curator(
            &store.read_arc().unwrap(),
            true,
            &busy_workers,
            &cur,
            10_000 + 60_000,
        )
        .is_none(),
        "Must NOT fire before 15m cooldown"
    );
    let (_, verified_subset) = evaluate_e6_active_verified_merge_curator(
        &store.read_arc().unwrap(),
        true,
        &busy_workers,
        &cur,
        10_000 + ACTIVE_VERIFIED_MERGE_COOLDOWN_MS + 1,
    )
    .expect("Must fire after 15m when >=3 Verified findings exist on same origin");
    assert!(!verified_subset.contains("finding-inflight-candidate"));
    cur.last_curator_finished_ms = 10_000 + ACTIVE_VERIFIED_MERGE_COOLDOWN_MS + 100;

    // Mock Curator trying to touch `finding-inflight-candidate` AND modify `verification` on `finding-verified-extra-2`:
    let mock_curator = Arc::new(CountingMockProvider {
        calls: AtomicUsize::new(0),
        queued_tool_calls: Mutex::new(vec![vec![ToolCall {
            id: "call-cur-1".into(),
            name: "curate_findings".into(),
            arguments: json!({
                "patches": [
                    {
                        "finding_id": "finding-inflight-candidate",
                        "reject_reason": "SHOULD_BE_BLOCKED"
                    },
                    {
                        "finding_id": "finding-verified-extra-2",
                        "summary": "Polished verified summary",
                        "verification": {
                            "kind": "http_replay",
                            "method": "GET",
                            "url": format!("{origin}/v1/tampered"),
                            "expect_status": 200,
                            "expect_body_contains": "TAMPERED"
                        }
                    }
                ]
            }),
        }]]),
    });
    let _ = run_curator_pass_scoped_with_mode(
        broker.clone(),
        mock_curator,
        "mock-curator".into(),
        None,
        None,
        None,
        None,
        false,
        None,
        true,
        None,
        Some(verified_subset),
        AblationSwitches::all_on(),
        true,
        CuratorPassMode::ActiveVerifiedMergeOnly,
        None,
    )
    .await
    .unwrap();

    let st_after = store.read_arc().unwrap();
    assert_eq!(
        st_after.findings["finding-inflight-candidate"].status,
        FindingStatus::Candidate,
        "ActiveVerifiedMergeOnly must NEVER reject or touch Candidate findings!"
    );
    assert_eq!(
        st_after.findings["finding-verified-extra-2"].summary,
        "Polished verified summary"
    );
    match &st_after.findings["finding-verified-extra-2"].verification {
        VerificationSpec::HttpReplay { url, .. } => {
            assert!(
                url.ends_with("/v1/extra-2"),
                "ActiveVerifiedMergeOnly must strip verification mutations!"
            );
        }
        other => panic!("unexpected spec: {other:?}"),
    }
}

#[tokio::test]
async fn v423_p18_p29_p210_p212_p213_spa_loopback_projection_delete_sentinel_cap_batch_and_fs_hygiene()
 {
    assert_eq!(
        crate::loop_engine::effective_stream_idle_timeout().as_secs(),
        120,
        "v4.6.8: stream idle timeout single source of truth must be 120s"
    );

    // 1. Backend API server on `127.0.0.1:PORT_API`:
    //    - `DELETE /v1/items/<uuid>` returns `204` unconditionally without auth (even on nonexistent sentinel UUIDs -> P2.9 `<= Medium` cap!).
    //    - `POST /auth/signup` tracks registered emails and returns `409` on duplicate email (`P2.10` `{{random_slug}}` negative control!).
    let seen_emails = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    seen_emails
        .lock()
        .unwrap()
        .insert("existing@example.com".into());
    let seen_srv = Arc::clone(&seen_emails);

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let api_origin = format!("http://127.0.0.1:{api_port}");
    let _api_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = api_listener.accept().await {
            let emails = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let raw = read_full_http_request(&mut sock).await;
                let first = raw.lines().next().unwrap_or("");
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let (st_line, body) = if first.starts_with("DELETE /v1/items/") {
                    ("204 No Content", "")
                } else if first.starts_with("POST /auth/signup") {
                    let em = serde_json::from_str::<Value>(body_str)
                        .ok()
                        .and_then(|v| {
                            v.get("email")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned)
                        })
                        .unwrap_or_default();
                    if !emails.lock().unwrap().insert(em) {
                        ("409 Conflict", r#"{"error":"EMAIL_ALREADY_REGISTERED"}"#)
                    } else {
                        ("201 Created", r#"{"status":"created"}"#)
                    }
                } else {
                    ("401 Unauthorized", r#"{"error":"auth required"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {st_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 2. Frontend HTML SPA on `127.0.0.1:PORT_FE` whose JS bundle declares `http://localhost:PORT_API` (`localhost` vs `127.0.0.1`!):
    let fe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fe_origin = format!("http://{}", fe_listener.local_addr().unwrap());
    let bundle_js = format!(
        r#"
        const NEXT_PUBLIC_API_URL = "http://localhost:{api_port}";
        export async function listProjects() {{ return apiFetch(`${{NEXT_PUBLIC_API_URL}}/v1/projects`); }}
        export async function createDataset(b) {{ return axios.post("/v1/datasets", b); }}
        "#
    );
    let _fe_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = fe_listener.accept().await {
            let js = bundle_js.clone();
            tokio::spawn(async move {
                let raw = read_full_http_request(&mut sock).await;
                let first = raw.lines().next().unwrap_or("");
                let (st_line, ct, body) = if first.starts_with("GET /app.js") {
                    ("200 OK", "application/javascript", js)
                } else if first.starts_with("OPTIONS /__holmes_canary") {
                    ("404 Not Found", "text/html", "<html>404</html>".into())
                } else if first.starts_with("OPTIONS ") {
                    // Simulate Next.js returning 405 on OPTIONS for dead routes -> must NOT become `static_confirmed`!
                    (
                        "405 Method Not Allowed",
                        "text/html",
                        "<html>405</html>".into(),
                    )
                } else {
                    (
                        "200 OK",
                        "text/html; charset=utf-8",
                        "<!doctype html><html><head><script src=\"/app.js\"></script></head><body>SPA</body></html>".into(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {st_line}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-p18-p2"));
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.ignore_risk_approvals = true;
    store
        .open_case(
            "case-p18-p2",
            "Verify P1.8, P2.9, P2.10, P2.12, P2.13",
            vec![
                TargetSpec::WebOrigin {
                    origin: fe_origin.clone(),
                    notes: Some("SPA".into()),
                },
                TargetSpec::WebOrigin {
                    origin: api_origin.clone(),
                    notes: Some("API".into()),
                },
            ],
            pol,
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // P1.8: Run `web_surface_probe` on `fe_origin` -> `http://localhost:PORT_API` maps to canonical `http://127.0.0.1:PORT_API`!
    let probe_res = exec
        .execute(&w_ctx, "web_surface_probe", json!({ "origin": fe_origin }))
        .await;
    assert!(!probe_res.is_error, "{}", probe_res.content);
    {
        let st = store.read_arc().unwrap();
        assert!(
            st.endpoints
                .contains_key(&format!("{api_origin}/v1/projects")),
            "P1.8: `http://localhost:{api_port}/v1/projects` must project onto canonical `{api_origin}/v1/projects`: {:?}",
            st.endpoints.keys().collect::<Vec<_>>()
        );
        assert!(
            st.endpoints
                .contains_key(&format!("{api_origin}/v1/datasets")),
            "P1.8: client-wrapper `/v1/datasets` must project onto canonical `{api_origin}/v1/datasets`: {:?}",
            st.endpoints.keys().collect::<Vec<_>>()
        );
    }

    // P2.9: Anonymous `DELETE /v1/items/{uuid} -> 204` where nonexistent sentinel UUID ALSO returns `204` -> capped at `<= Medium`!
    // Record target-measured execution directly (bypassing interactive DELETE approval prompt in tool layer) to test Verifier P2.9 cap.
    let del_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            format!("DELETE {api_origin}/v1/items/11111111-1111-4111-8111-111111111111"),
            br#"{"request":{"method":"DELETE","url":"x"},"response":{"status":204,"body":""}}"#,
        )
        .unwrap();
    store
        .record_execution(ExecutionRecord {
            id: "exec-anon-del".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(format!(
                "{api_origin}/v1/items/11111111-1111-4111-8111-111111111111"
            )),
            args_preview: "DELETE /v1/items/11111111-1111-4111-8111-111111111111".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(204),
            artifact_hashes: BTreeSet::from([del_art.hash.clone()]),
            started_at_ms: 100,
            finished_at_ms: Some(120),
            intent_id: None,
            error: None,
            endpoint: Some(EndpointObservation {
                method: "DELETE".into(),
                origin: api_origin.clone(),
                path: "/v1/items/11111111-1111-4111-8111-111111111111".into(),
                path_template: endpoint_path_template(
                    "/v1/items/11111111-1111-4111-8111-111111111111",
                ),
                operation: EndpointObservation::extract_operation(
                    "DELETE",
                    "/v1/items/11111111-1111-4111-8111-111111111111",
                    None,
                ),
                role: "none".into(),
                vector: String::new(),
                status: Some(204),
                signal: EndpointSignal::Allowed,
                content_type: None,
                body_len: 0,
                actor: ActorRole::Worker,
                execution_id: Some("exec-anon-del".into()),
                artifact_hash: Some(del_art.hash.clone()),
                intent_id: None,
                on_wire: true,
                observed_at_ms: 120,
                req_header_names: BTreeSet::new(),
                req_body_keys: BTreeSet::new(),
                response_envelope_deny_hint: false,
                envelope_verdict: None,
                business_code: None,
                attempt_id: None,
                explicit_ban_signature: false,
            }),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "finding-anon-delete-no-readback".into(),
                title: "Unauthenticated DELETE /v1/items/{id} returns 204".into(),
                class: FindingClass::BrokenAccessControl,
                claim_kind: Some(FindingClaimKind::Read),
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-306".into()),
                target: format!("{api_origin}/v1/items/11111111-1111-4111-8111-111111111111"),
                summary: "Anonymous DELETE returns 204".into(),
                impact: "Missing route auth middleware".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: BTreeSet::from([del_art.hash]),
                verification: VerificationSpec::HttpReplay {
                    method: "DELETE".into(),
                    url: format!("{api_origin}/v1/items/11111111-1111-4111-8111-111111111111"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(204),
                    expect_body_contains: None,
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{api_origin}/v1/items")),
                    negative_control_method: Some("GET".into()),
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
                granularity: FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();
    let del_rcpt = broker
        .run_verification(
            "verifier-1",
            Some("deterministic".into()),
            "finding-anon-delete-no-readback",
        )
        .await
        .unwrap();
    assert_eq!(del_rcpt.outcome, VerificationOutcome::Verified);
    assert_eq!(del_rcpt.max_severity, Some(SeverityCandidate::Medium));
    assert_eq!(
        store.read_arc().unwrap().findings["finding-anon-delete-no-readback"].severity_candidate,
        SeverityCandidate::Medium,
        "P2.9: Anonymous DELETE returning identical 204 on nonexistent sentinel without readback must cap at Medium!"
    );

    // P2.10: `POST /auth/signup` enumeration with static `negative_control_body` -> REJECTED; with `{{random_slug}}` -> VERIFIES TWICE!
    let r_enum = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{api_origin}/auth/signup"),
                "headers": { "Content-Type": "application/json" },
                "body": "{\"email\":\"existing@example.com\"}"
            }),
        )
        .await;
    let h_enum = serde_json::from_str::<Value>(&r_enum.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let bad_neg = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-signup-enum",
                "title": "Signup email enumeration",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{api_origin}/auth/signup"),
                "summary": "409 reveals registered emails",
                "impact": "Account enumeration",
                "artifact_hashes": [h_enum],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{api_origin}/auth/signup"),
                    "headers": { "Content-Type": "application/json" },
                    "body": "{\"email\":\"existing@example.com\"}",
                    "expect_status": 409,
                    "expect_body_contains": "EMAIL_ALREADY_REGISTERED",
                    "negative_control_url": format!("{api_origin}/auth/signup"),
                    "negative_control_method": "POST",
                    "negative_control_headers": { "Content-Type": "application/json" },
                    "negative_control_body": "{\"email\":\"static-once@example.com\"}",
                    "negative_control_must_not_contain": "EMAIL_ALREADY_REGISTERED"
                }
            }),
        )
        .await;
    assert!(
        bad_neg.is_error && bad_neg.content.contains("{{random_slug}}"),
        "Static POST negative control must be rejected by P2.10: {}",
        bad_neg.content
    );

    let good_neg = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-signup-enum",
                "title": "Signup email enumeration",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{api_origin}/auth/signup"),
                "summary": "409 reveals registered emails",
                "impact": "Account enumeration",
                "artifact_hashes": [h_enum],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{api_origin}/auth/signup"),
                    "headers": { "Content-Type": "application/json" },
                    "body": "{\"email\":\"existing@example.com\"}",
                    "expect_status": 409,
                    "expect_body_contains": "EMAIL_ALREADY_REGISTERED",
                    "negative_control_url": format!("{api_origin}/auth/signup"),
                    "negative_control_method": "POST",
                    "negative_control_headers": { "Content-Type": "application/json" },
                    "negative_control_body": "{\"email\":\"neg-{{random_slug}}@example.com\"}",
                    "negative_control_must_not_contain": "EMAIL_ALREADY_REGISTERED"
                }
            }),
        )
        .await;
    assert!(!good_neg.is_error, "{}", good_neg.content);
    for run_idx in 1..=2 {
        let rcpt = broker
            .run_verification(
                "verifier-1",
                Some("deterministic".into()),
                "finding-signup-enum",
            )
            .await
            .unwrap();
        assert_eq!(
            rcpt.outcome,
            VerificationOutcome::Verified,
            "Run {run_idx} POST negative control with {{{{random_slug}}}} must stay idempotent!"
        );
    }

    // P2.12: `http_batch` rejects `17` items and `> 4096`-byte single body!
    let too_many: Vec<Value> = (0..17)
        .map(|i| json!({ "url": format!("{api_origin}/v1/p{i}") }))
        .collect();
    let batch_17 = exec
        .execute(&w_ctx, "http_batch", json!({ "requests": too_many }))
        .await;
    assert!(batch_17.is_error && batch_17.content.contains("limited to 16"));

    let big_body = "A".repeat(4100);
    let batch_big = exec
        .execute(
            &w_ctx,
            "http_batch",
            json!({ "requests": [{ "method": "POST", "url": format!("{api_origin}/v1/p"), "body": big_body }] }),
        )
        .await;
    assert!(batch_big.is_error && batch_big.content.contains("exceeds 4096 bytes"));

    // P2.13: `fs_write` rejects `"|"` & control chars, and `shell_exec` cleans up newly dropped top-level `"|"`!
    let bad_fs = exec
        .execute(
            &w_ctx,
            "fs_write",
            json!({ "path": "|", "content": "oops" }),
        )
        .await;
    assert!(bad_fs.is_error && bad_fs.content.contains("prohibited"));

    let bad_ctrl = exec
        .execute(
            &w_ctx,
            "fs_write",
            json!({ "path": "bad\x07name.txt", "content": "oops" }),
        )
        .await;
    assert!(bad_ctrl.is_error);

    let sh_out = exec
        .execute(
            &w_ctx,
            "shell_exec",
            json!({
                "command": "python3",
                "args": ["-c", "open('|','w').write('stray'); open('legit_note.txt','w').write('keep')"]
            }),
        )
        .await;
    assert!(!sh_out.is_error, "{}", sh_out.content);
    assert!(
        !store.workspace_dir().join("|").exists(),
        "P2.13: shell_exec must automatically clean up stray top-level `|` file!"
    );
    assert!(
        store.workspace_dir().join("legit_note.txt").is_file(),
        "P2.13: shell_exec must preserve legitimate workspace files!"
    );
}
