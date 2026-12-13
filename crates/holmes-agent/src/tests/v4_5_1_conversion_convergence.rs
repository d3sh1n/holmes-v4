//! Holmes v4.5.1 Conversion-Bottleneck Orthogonal Convergence Verification Suite (`C1..C4` & `R1..R6`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, BoundaryPolicy, CaseStore, ErrorOracleTier, Finding,
    FindingClass, FindingStatus, Intent, IntentKind, IntentStatus, SeverityCandidate,
    System1IntentOrigin, TacticalPhase, TargetSpec, VerificationOutcome, VerificationSpec,
    classify_error_oracle,
};
use holmes_runtime::{
    ApprovalHub, DetectedErrorOracle, HttpProbeRequest, RuntimeBroker, RuntimeEvent,
    SessionWireFootprint,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::graph::{
    SESSION_LEASE_MAX_STARVATION_MS, evaluate_e2_worker_intent_claim,
    plan_post_worker_anomaly_triage,
};
use crate::mcp::McpRegistry;
use crate::tools::{ToolContext, ToolExecutor};

fn make_broker(dir: &std::path::Path) -> (Arc<CaseStore>, RuntimeBroker) {
    let store = Arc::new(CaseStore::new(dir));
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new((*store).clone(), ApprovalHub::new(), tx).unwrap();
    (store, broker)
}

async fn read_full_http_request(stream: &mut tokio::net::TcpStream) -> Option<(String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_len = head_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_end = (header_end + content_len).min(buf.len());
    let body_str = String::from_utf8_lossy(&buf[header_end..body_end]).to_string();
    Some((head_str, body_str))
}

fn header_val(raw_head: &str, want: &str) -> Option<String> {
    raw_head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(want) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

#[tokio::test]
async fn test_c1_sequence_variable_alias_canonicalization_and_r1_conservative_scope_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Some((head, _body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let req_line = head.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
                let auth = header_val(&head, "authorization").unwrap_or_default();

                let (status, ctype, resp_body) = match (method, path) {
                    ("POST", "/auth/signup") => (
                        200u16,
                        "application/json",
                        r#"{"token":"jwt_join_cross_org_7788","orgId":"org-victim-3333"}"#
                            .to_string(),
                    ),
                    ("GET", "/v1/users/me") if auth == "Bearer jwt_join_cross_org_7788" => (
                        200u16,
                        "application/json",
                        r#"{"id":"u-99","orgId":"org-victim-3333","role":"member"}"#.to_string(),
                    ),
                    ("GET", "/v1/users/me") => (
                        401u16,
                        "application/json",
                        r#"{"error":"invalid token"}"#.to_string(),
                    ),
                    _ => (
                        404u16,
                        "application/json",
                        r#"{"error":"not found"}"#.into(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    store
        .open_case(
            "case-c1",
            "Verify C1 unified step-variable algebra",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Capture a real on-wire target artifact so Truth Gate #2 provenance passes.
    let seed_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "POST".into(),
                url: format!("{origin}/auth/signup"),
                headers: BTreeMap::from([("Content-Type".into(), "application/json".into())]),
                body: Some(r#"{"signupMethod":"join","orgId":"org-victim-3333"}"#.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        ..Default::default()
    };
    let cur_ctx = ToolContext {
        actor: ActorRole::Curator,
        actor_id: "spec-repair-1".into(),
        ..Default::default()
    };

    // 1. All 5 step-variable dialect aliases (`{{s0.token}}`, `{{step_0.token}}`, `{{steps[0].token}}`,
    //    `{{signup.token}}` via `step_id`, and `{{steps.0.response.body.token}}` when `/token` IS declared)
    //    canonicalize cleanly to `{{step0.token}}` and verify `Verified` on the 1st run!
    for (idx, (step_id_opt, auth_tmpl)) in [
        (None, "Bearer {{s0.token}}"),
        (None, "Bearer {{step_0.token}}"),
        (None, "Bearer {{steps[0].token}}"),
        (Some("signup"), "Bearer {{signup.token}}"),
        (None, "Bearer {{steps.0.response.body.token}}"),
    ]
    .into_iter()
    .enumerate()
    {
        let fid = format!("finding-join-cross-org-{idx}");
        let mut step0 = json!({
            "method": "POST",
            "url": format!("{origin}/auth/signup"),
            "headers": { "Content-Type": "application/json" },
            "body": "{\"email\":\"intruder-{{random_slug}}@test.local\",\"signupMethod\":\"join\",\"orgId\":\"org-victim-3333\"}",
            "expect_status": 200,
            "extract_json_pointers": { "token": "/token" }
        });
        if let Some(sid) = step_id_opt {
            step0["step_id"] = json!(sid);
        }
        let prop = exec
            .execute(
                &w_ctx,
                "propose_finding",
                json!({
                    "id": fid,
                    "title": format!("Unauthorized cross-org signupMethod=join ({idx})"),
                    "class": "broken_access_control",
                    "claim_kind": "read",
                    "severity_candidate": "high",
                    "target": format!("{origin}/auth/signup"),
                    "distinct_root_cause_rationale": format!("distinct dialect case {idx}"),
                    "summary": "Unauthenticated attacker joins arbitrary victim orgId without invite",
                    "impact": "Cross-tenant membership injection",
                    "artifact_hashes": [seed_probe.artifact_hash],
                    "verification": {
                        "kind": "http_sequence",
                        "steps": [
                            step0,
                            {
                                "method": "GET",
                                "url": format!("{origin}/v1/users/me"),
                                "headers": { "Authorization": auth_tmpl },
                                "expect_status": 200,
                                "expect_body_contains": "org-victim-3333"
                            }
                        ]
                    }
                }),
            )
            .await;
        assert!(
            !prop.is_error,
            "Dialect '{auth_tmpl}' must be canonicalized and accepted: {}",
            prop.content
        );
        let saved = &store.read_arc().unwrap().findings[&fid];
        if let VerificationSpec::HttpSequence { ref steps } = saved.verification {
            assert_eq!(
                steps[1].headers.get("Authorization").map(String::as_str),
                Some("Bearer {{step0.token}}"),
                "Dialect '{auth_tmpl}' must normalize to canonical 'Bearer {{{{step0.token}}}}'"
            );
        } else {
            panic!("Expected HttpSequence");
        }
        let rcpt = broker
            .run_verification("verifier-1", Some("deterministic".into()), &fid)
            .await
            .unwrap();
        assert_eq!(
            rcpt.outcome,
            VerificationOutcome::Verified,
            "Dialect '{auth_tmpl}' must verify cleanly on 1st replay: {rcpt:?}"
        );
    }

    // 2. R1 Conservative Guard: `{{steps.0.response.body.token}}` WITHOUT `extract_json_pointers` on Step 0
    //    must NEVER silently mutate the spec — it must be synchronously rejected with bound-var diagnostics!
    let r1_undeclared = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-r1-no-silent-hoist",
                "title": "Undeclared response.body path",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/auth/signup"),
                "distinct_root_cause_rationale": "R1 negative test",
                "summary": "Summary",
                "impact": "Impact",
                "artifact_hashes": [seed_probe.artifact_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "method": "POST",
                            "url": format!("{origin}/auth/signup"),
                            "expect_status": 200
                        },
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/users/me"),
                            "headers": { "Authorization": "Bearer {{steps.0.response.body.token}}" },
                            "expect_status": 200,
                            "expect_body_contains": "org-victim-3333"
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(
        r1_undeclared.is_error && r1_undeclared.content.contains("unbound template variable"),
        "R1: undeclared response.body path must fail synchronously instead of silently mutating spec: {}",
        r1_undeclared.content
    );

    // 3. Static Lexical Scope Gate at BOTH `propose_finding` and `curate_findings`:
    //    - unbound typo `{{typo_var}}`
    //    - forward reference (`Step 0` referencing `{{step1.tok}}`)
    //    - unclosed `{{tok`
    //    - unfrozen `{{graph:org_id@user_a}}`
    for (label, bad_steps) in [
        (
            "unbound_typo",
            json!([
                { "method": "POST", "url": format!("{origin}/auth/signup"), "extract_json_pointers": { "token": "/token" } },
                { "method": "GET", "url": format!("{origin}/v1/users/me"), "headers": { "Authorization": "Bearer {{typo_var}}" }, "expect_body_contains": "org-victim-3333" }
            ]),
        ),
        (
            "forward_ref",
            json!([
                { "method": "POST", "url": format!("{origin}/auth/signup?next={{{{step1.tok}}}}") },
                { "method": "GET", "url": format!("{origin}/v1/users/me"), "extract_json_pointers": { "tok": "/id" }, "expect_body_contains": "org-victim-3333" }
            ]),
        ),
        (
            "unclosed_delim",
            json!([
                { "method": "POST", "url": format!("{origin}/auth/signup"), "extract_json_pointers": { "token": "/token" } },
                { "method": "GET", "url": format!("{origin}/v1/users/me"), "headers": { "Authorization": "Bearer {{token" }, "expect_body_contains": "org-victim-3333" }
            ]),
        ),
        (
            "unfrozen_graph",
            json!([
                { "method": "POST", "url": format!("{origin}/auth/signup") },
                { "method": "GET", "url": format!("{origin}/v1/orgs/{{{{graph:org_id@user_a}}}}"), "expect_body_contains": "org-victim-3333" }
            ]),
        ),
    ] {
        let bad_prop = exec
            .execute(
                &w_ctx,
                "propose_finding",
                json!({
                    "id": format!("finding-bad-{label}"),
                    "title": format!("Bad spec {label}"),
                    "class": "broken_access_control",
                    "claim_kind": "read",
                    "severity_candidate": "high",
                    "target": format!("{origin}/auth/signup"),
                    "distinct_root_cause_rationale": format!("negative scope test {label}"),
                    "summary": "Summary",
                    "impact": "Impact",
                    "artifact_hashes": [seed_probe.artifact_hash],
                    "verification": { "kind": "http_sequence", "steps": bad_steps }
                }),
            )
            .await;
        assert!(
            bad_prop.is_error,
            "Static scope validator must reject '{label}' at propose_finding: {}",
            bad_prop.content
        );

        let bad_cur = exec
            .execute(
                &cur_ctx,
                "curate_findings",
                json!({
                    "patches": [{
                        "finding_id": "finding-join-cross-org-0",
                        "verification": { "kind": "http_sequence", "steps": bad_steps }
                    }]
                }),
            )
            .await;
        let cur_json: serde_json::Value =
            serde_json::from_str(&bad_cur.content).unwrap_or_default();
        assert!(
            bad_cur.is_error
                || cur_json
                    .get("errors")
                    .and_then(|e| e.as_array())
                    .is_some_and(|a| !a.is_empty()),
            "Static scope validator must reject '{label}' at curate_findings: {}",
            bad_cur.content
        );
    }

    srv.abort();
}

#[tokio::test]
async fn test_c2_sequence_level_witness_allows_step0_ok_and_r2_rejects_cross_object_pointer() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");

    let victim_proj_id = "11111111-1111-4111-8111-111111111111";
    let other_proj_id = "22222222-2222-4222-8222-222222222222";
    let project_name = Arc::new(Mutex::new("PreCreation Project".to_string()));
    let project_name_srv = Arc::clone(&project_name);

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let pname = Arc::clone(&project_name_srv);
            tokio::spawn(async move {
                let Some((head, body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let req_line = head.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");

                let (status, ctype, resp_body) = match (method, path) {
                    ("PATCH", "/v1/projects/11111111-1111-4111-8111-111111111111") => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body)
                            && let Some(n) = v.get("name").and_then(|x| x.as_str())
                        {
                            *pname.lock().unwrap() = n.to_string();
                        }
                        // Lunary-style literal `"OK"` plain-text acknowledgment on PATCH!
                        (200u16, "text/plain", "OK".to_string())
                    }
                    ("GET", "/v1/projects/11111111-1111-4111-8111-111111111111") => {
                        let cur = pname.lock().unwrap().clone();
                        (
                            200u16,
                            "application/json",
                            format!(
                                r#"{{"id":"{victim_proj_id}","name":"{cur}","activated":false}}"#
                            ),
                        )
                    }
                    _ => (
                        404u16,
                        "application/json",
                        r#"{"error":"not found"}"#.into(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    store
        .open_case(
            "case-c2",
            "Verify C2 sequence-level witness invariant",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let seed_probe = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/v1/projects/{victim_proj_id}"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        ..Default::default()
    };

    // 1. Live benchmark reproduction: Step 0 `PATCH` asserts `expect_body_contains: "OK"`,
    //    Step 1 `GET` witnesses `"BOLA-{{random_slug}}"`, Step 2 `PATCH` restores and asserts `"OK"`.
    //    Must PASS `propose_finding` on the 1st call and verify `Verified`!
    let ok_seq = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-patch-projects-bola-ok",
                "title": "Cross-tenant PATCH /v1/projects/{id} BOLA",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/projects/{victim_proj_id}"),
                "summary": "Cross-org attacker renames victim project; PATCH returns literal OK",
                "impact": "Cross-tenant project integrity compromise",
                "artifact_hashes": [seed_probe.artifact_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{victim_proj_id}"),
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"name\":\"BOLA-{{random_slug}}\"}",
                            "expect_status": 200,
                            "expect_body_contains": "OK"
                        },
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/projects/{victim_proj_id}"),
                            "expect_status": 200,
                            "expect_body_contains": "BOLA-{{random_slug}}"
                        },
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{victim_proj_id}"),
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"name\":\"PreCreation Project\"}",
                            "expect_status": 200,
                            "expect_body_contains": "OK"
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(
        !ok_seq.is_error,
        "C2: Intermediate PATCH step asserting literal 'OK' with strong readback witness must pass: {}",
        ok_seq.content
    );
    let rcpt = broker
        .run_verification(
            "verifier-1",
            Some("deterministic".into()),
            "finding-patch-projects-bola-ok",
        )
        .await
        .unwrap();
    assert_eq!(rcpt.outcome, VerificationOutcome::Verified);
    assert_eq!(*project_name.lock().unwrap(), "PreCreation Project");

    // 2. Anti-vacuous baseline preserved: all-weak `"OK"` / `"true"` sequence without causal witness -> REJECTED!
    let all_weak = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-all-weak-rejected",
                "title": "Vacuous OK sequence",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": format!("{origin}/v1/projects/{victim_proj_id}"),
                "summary": "Summary",
                "impact": "Impact",
                "artifact_hashes": [seed_probe.artifact_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        { "method": "GET", "url": format!("{origin}/v1/projects/{victim_proj_id}"), "expect_status": 200, "expect_body_contains": "OK" },
                        { "method": "GET", "url": format!("{origin}/v1/projects/{victim_proj_id}"), "expect_status": 200, "expect_body_contains": "true" }
                    ]
                }
            }),
        )
        .await;
    assert!(
        all_weak.is_error && all_weak.content.contains("Rejected by Truth Gate #2"),
        "All-weak HttpSequence must still be rejected: {}",
        all_weak.content
    );

    // 3. R2 Cross-Object Guard: Witness C (`expect_json_pointer_equals`) and Witness D (`expect_json_pointer_ne_var`)
    //    mutating `victim_proj_id` (`1111...`) but reading back `other_proj_id` (`2222...`) -> REJECTED!
    let cross_obj_c = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-r2-cross-object-c",
                "title": "Cross-object pointer equals false pass attempt",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/projects/{victim_proj_id}"),
                "summary": "Summary",
                "impact": "Impact",
                "artifact_hashes": [seed_probe.artifact_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{victim_proj_id}"),
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"activated\":true}",
                            "expect_status": 200
                        },
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/projects/{other_proj_id}"),
                            "expect_status": 200,
                            "expect_json_pointer_equals": { "/activated": true }
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(
        cross_obj_c.is_error && cross_obj_c.content.contains("State-Mutation Witness"),
        "R2: Witness C reading back a different concrete object ID must be rejected: {}",
        cross_obj_c.content
    );

    let cross_obj_d = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-r2-cross-object-d",
                "title": "Cross-object ne_var false pass attempt",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/projects/{victim_proj_id}"),
                "summary": "Summary",
                "impact": "Impact",
                "artifact_hashes": [seed_probe.artifact_hash],
                "verification": {
                    "kind": "http_sequence",
                    "steps": [
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/projects/{victim_proj_id}"),
                            "expect_status": 200,
                            "extract_json_pointers": { "before_act": "/activated" }
                        },
                        {
                            "method": "PATCH",
                            "url": format!("{origin}/v1/projects/{victim_proj_id}"),
                            "headers": { "Content-Type": "application/json" },
                            "body": "{\"activated\":true}",
                            "expect_status": 200
                        },
                        {
                            "method": "GET",
                            "url": format!("{origin}/v1/projects/{other_proj_id}"),
                            "expect_status": 200,
                            "expect_json_pointer_ne_var": { "/activated": "before_act" }
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(
        cross_obj_d.is_error && cross_obj_d.content.contains("State-Mutation Witness"),
        "R2: Witness D comparing two different concrete object IDs must be rejected: {}",
        cross_obj_d.content
    );

    srv.abort();
}

#[test]
fn test_c3_error_oracle_stratification_r3_band_purification_and_r4_cast_sqli_bias() {
    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path());
    let origin = "http://127.0.0.1:3333";

    store
        .open_case(
            "case-c3",
            "Verify C3 error-oracle stratification & Band-1 purification",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/vnd.holmes.http+json",
            "wire",
            b"{\"request\":{\"method\":\"POST\",\"url\":\"http://127.0.0.1:3333/auth/signup\"},\"response\":{\"status\":500,\"body\":\"error\"}}",
        )
        .unwrap();

    // R4 Classifier Guarantees:
    // - Integer CAST conversion oracle (`CAST((SELECT ...) AS int)`) -> ActiveSyntaxOracle (`sqli`)
    let cast_sqli = classify_error_oracle(
        "ERROR: invalid input syntax for type integer: \"PostgreSQL 16.2\"",
        Some("http://127.0.0.1:3333/v1/runs?limit=1"),
    );
    assert_eq!(cast_sqli.tier, ErrorOracleTier::ActiveSyntaxOracle);
    assert_eq!(cast_sqli.risk_area, "sqli");

    // - UUID error WITH SQLi quote metacharacter in URL -> ActiveSyntaxOracle (`sqli`)
    let cued_uuid = classify_error_oracle(
        "ERROR: invalid input syntax for type uuid: \"1' OR '1'='1\"",
        Some("http://127.0.0.1:3333/v1/projects/1'%20OR%201=1"),
    );
    assert_eq!(cued_uuid.tier, ErrorOracleTier::ActiveSyntaxOracle);

    // - Clean passive UUID validator & FK constraint leaks without payload cues -> PassiveVerboseLeak
    let benign_uuid = classify_error_oracle(
        "invalid input syntax for type uuid: \"not-a-uuid\"",
        Some("http://127.0.0.1:3333/v1/projects/not-a-uuid"),
    );
    assert_eq!(benign_uuid.tier, ErrorOracleTier::PassiveVerboseLeak);
    assert_eq!(benign_uuid.family_key, "db_type_validator_leak");

    let benign_fk = classify_error_oracle(
        "insert or update on table \"account\" violates foreign key constraint \"account_org_id_fkey\"",
        Some("http://127.0.0.1:3333/auth/signup"),
    );
    assert_eq!(benign_fk.tier, ErrorOracleTier::PassiveVerboseLeak);
    assert_eq!(benign_fk.family_key, "db_constraint_leak");

    // Coalescing check: 4 FK constraint errors across 4 distinct routes (across BOTH `footprint.error_oracles`
    // AND `AnomalyLeadKind::ErrorOracleFastVerify`) + 1 active SQL syntax error!
    for (idx, route) in ["/auth/signup", "/v1/datasets", "/v1/prompts"]
        .iter()
        .enumerate()
    {
        store
            .record_anomaly_lead(
                ActorRole::Worker,
                "w1",
                AnomalyLead {
                    id: format!("lead-fk-{idx}"),
                    kind: AnomalyLeadKind::ErrorOracleFastVerify,
                    surface_key: format!("POST {origin}{route}"),
                    summary: format!(
                        "insert on {route} violates foreign key constraint \"fk_{idx}\""
                    ),
                    evidence_artifact_hashes: BTreeSet::from([art.hash.clone()]),
                    ..AnomalyLead::default()
                },
            )
            .unwrap();
    }
    let footprint = SessionWireFootprint {
        error_oracles: vec![
            DetectedErrorOracle {
                surface_key: format!("POST {origin}/v1/checklists"),
                artifact_hash: art.hash.clone(),
                status: 500,
                matched_signature: "violates not-null constraint \"checklist_slug_notnull\"".into(),
                method: "POST".into(),
                url: format!("{origin}/v1/checklists"),
                role: "user_a".into(),
            },
            DetectedErrorOracle {
                surface_key: format!("GET {origin}/v1/runs"),
                artifact_hash: art.hash.clone(),
                status: 500,
                matched_signature: "PostgreSQL ERROR: syntax error at or near \"'\"\"".into(),
                method: "GET".into(),
                url: format!("{origin}/v1/runs?search='"),
                role: "user_a".into(),
            },
        ],
        ..SessionWireFootprint::default()
    };

    let st_before = store.read_arc().unwrap();
    let plan = plan_post_worker_anomaly_triage(&st_before, Some(&footprint));
    let verifies: Vec<&Intent> = plan
        .intents_to_upsert
        .iter()
        .filter(|i| i.kind == IntentKind::Verify)
        .collect();
    assert_eq!(
        verifies.len(),
        2,
        "4 passive DB constraint leaks must coalesce into 1 intent alongside 1 active SQL syntax intent, got: {verifies:?}"
    );

    let passive_int = verifies
        .iter()
        .find(|i| i.tactical_phase == TacticalPhase::Phase3PerimeterHygiene)
        .expect("1 passive hygiene verify intent");
    let active_int = verifies
        .iter()
        .find(|i| i.tactical_phase == TacticalPhase::Phase2CoreImpact)
        .expect("1 active syntax oracle verify intent");
    assert_eq!(
        passive_int.escalation_tier, 0,
        "Passive leak must use fast_model tier 0"
    );
    assert_eq!(
        active_int.escalation_tier, 2,
        "Active syntax oracle must use strong_model tier 2"
    );

    // R3 Scheduler Guard: upsert via `ActorRole::Runtime` (`created_by_role = Some(Runtime)`) and
    // verify `ErrorOracleFastVerify` NEVER enters Band 1!
    let cap_unlock = Intent {
        id: "int-cap-strike-jwt".into(),
        title: "CapabilityUnlock on /auth/token".into(),
        description: "Unlock JWT capability".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("{origin}/auth/token")),
        priority: 215,
        status: IntentStatus::Open,
        system1_origin: Some(System1IntentOrigin::CapabilityUnlockStrike),
        ..Intent::default()
    };
    let bola_strike = Intent {
        id: "int-bola-projects".into(),
        title: "Cross-tenant BOLA on /v1/projects/{id}".into(),
        description: "Test PATCH/DELETE cross-org BOLA".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("{origin}/v1/projects/{{id}}")),
        priority: 148,
        status: IntentStatus::Open,
        risk_area: Some("idor_bac".into()),
        tactical_phase: TacticalPhase::Phase2CoreImpact,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Runtime, "anomaly-triage", cap_unlock)
        .unwrap();
    store
        .upsert_intent(ActorRole::Strategist, "strategist-1", bola_strike)
        .unwrap();
    store
        .upsert_intent(ActorRole::Runtime, "anomaly-triage", (*passive_int).clone())
        .unwrap();
    store
        .upsert_intent(ActorRole::Runtime, "anomaly-triage", (*active_int).clone())
        .unwrap();

    let st_sched = store.read_arc().unwrap();
    let stored_cap = &st_sched.intents["int-cap-strike-jwt"];
    let stored_bola = &st_sched.intents["int-bola-projects"];
    let stored_passive = &st_sched.intents[&passive_int.id];
    let stored_active = &st_sched.intents[&active_int.id];

    assert_eq!(st_sched.intent_priority_band(stored_cap), 1);
    assert_eq!(
        st_sched.intent_priority_band(stored_active),
        3,
        "R3: ActiveSyntaxOracle must be Band 3 (not Band 1)"
    );
    assert_eq!(
        st_sched.intent_priority_band(stored_passive),
        4,
        "R3: PassiveVerboseLeak must be Band 4 (not Band 1 or Band 3)"
    );
    assert_eq!(
        st_sched.derive_tactical_phase(stored_passive),
        TacticalPhase::Phase3PerimeterHygiene,
        "'violates foreign key' must stay Phase3PerimeterHygiene and not false-match 'key' into Phase1"
    );
    assert!(
        st_sched.intent_search_score(stored_cap) > st_sched.intent_search_score(stored_bola)
            && st_sched.intent_search_score(stored_bola)
                > st_sched.intent_search_score(stored_passive),
        "Band-1 CapabilityUnlock > Band-3 BOLA > Band-4 PassiveVerboseLeak must hold!"
    );

    // 0-Turn Auto-Suppression: once a non-Rejected DB constraint leak Finding exists on `origin`,
    // fresh passive DB constraint leads auto-resolve with 0 new intents!
    let store2 = CaseStore::new(tempfile::tempdir().unwrap().path());
    store2
        .open_case(
            "case-c3-covered",
            "Verify 0-turn passive leak suppression",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art2 = store2
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/vnd.holmes.http+json",
            "wire",
            b"{\"request\":{\"method\":\"POST\",\"url\":\"http://127.0.0.1:3333/auth/signup\"},\"response\":{\"status\":500,\"body\":\"violates foreign key constraint\"}}",
        )
        .unwrap();
    let art3 = store2
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/vnd.holmes.http+json",
            "wire2",
            b"{\"request\":{\"method\":\"POST\",\"url\":\"http://127.0.0.1:3333/v1/tags\"},\"response\":{\"status\":500,\"body\":\"null value in column\"}}",
        )
        .unwrap();
    store2
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "finding-pg-constraint-leak-3333".into(),
                title: "Raw PostgreSQL violates foreign key constraint error disclosure".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::Low,
                cwe: None,
                target: format!("{origin}/auth/signup"),
                summary: "Unhandled PG violates foreign key constraint leaked to client".into(),
                impact: "Schema disclosure".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: BTreeSet::from([art2.hash]),
                verification: VerificationSpec::HttpReplay {
                    method: "POST".into(),
                    url: format!("{origin}/auth/signup"),
                    headers: BTreeMap::new(),
                    body: Some("{}".into()),
                    expect_status: Some(500),
                    expect_body_contains: Some("violates foreign key constraint".into()),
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
                granularity: holmes_kernel::FindingGranularity::OriginConfig,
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
    store2
        .record_anomaly_lead(
            ActorRole::Worker,
            "w1",
            AnomalyLead {
                id: "lead-already-covered-fk".into(),
                kind: AnomalyLeadKind::ErrorOracleFastVerify,
                surface_key: format!("POST {origin}/v1/tags"),
                summary: "null value in column \"name\" violates not-null constraint".into(),
                evidence_artifact_hashes: BTreeSet::from([art3.hash]),
                ..AnomalyLead::default()
            },
        )
        .unwrap();
    let plan_covered = plan_post_worker_anomaly_triage(&store2.read_arc().unwrap(), None);
    assert!(
        plan_covered.intents_to_upsert.is_empty(),
        "Already-covered passive error family on same origin must spawn 0 new Verify intents"
    );
    assert!(
        plan_covered
            .resolved_leads
            .iter()
            .any(|l| l.id == "lead-already-covered-fk" && l.resolved),
        "Covered passive lead must auto-resolve at 0 turns"
    );
}

#[test]
fn test_c4_origin_drain_barrier_livelock_elimination_and_r5_r6_interactions() {
    let origin_api = "http://127.0.0.1:3333";
    let origin_web = "http://127.0.0.1:18080";

    let mut st = holmes_kernel::CaseState {
        revision: 42,
        ..holmes_kernel::CaseState::default()
    };
    st.policy.max_concurrent_workers = 4;
    st.targets.insert(
        "web_3333".into(),
        TargetSpec::WebOrigin {
            origin: origin_api.into(),
            notes: None,
        },
    );
    st.targets.insert(
        "web_18080".into(),
        TargetSpec::WebOrigin {
            origin: origin_web.into(),
            notes: None,
        },
    );

    // 2 in-flight workers currently active on `:3333`:
    for (idx, wid) in [(1, "worker-1"), (3, "worker-3")] {
        st.intents.insert(
            format!("int-inflight-{idx}"),
            Intent {
                id: format!("int-inflight-{idx}"),
                title: format!("Active reader {idx}"),
                description: "In-flight module probe".into(),
                kind: IntentKind::ModuleMap,
                target: Some(format!("{origin_api}/v1/runs")),
                priority: 95,
                status: IntentStatus::Claimed,
                claimed_by: Some(wid.into()),
                lease_expires_at_ms: Some(120_000),
                ..Intent::default()
            },
        );
    }

    // Band-1 CapabilityUnlock on `/auth/reset-password` (`760` pts, session-mutating on `:3333`):
    st.intents.insert(
        "int-cap-strike-reset".into(),
        Intent {
            id: "int-cap-strike-reset".into(),
            title: "DeepStrike CapabilityUnlock on POST /auth/reset-password".into(),
            description: "Verify reset-password token session minting".into(),
            kind: IntentKind::DeepStrike,
            target: Some(format!("{origin_api}/auth/reset-password")),
            priority: 215,
            status: IntentStatus::Open,
            created_by_role: Some(ActorRole::Runtime),
            system1_origin: Some(System1IntentOrigin::CapabilityUnlockStrike),
            created_at_ms: 10_000,
            ..Intent::default()
        },
    );

    // Multiple Band-3 readers waiting on `:3333` (which previously caused the 39m livelock!):
    for idx in 1..=2 {
        st.intents.insert(
            format!("int-bola-reader-{idx}"),
            Intent {
                id: format!("int-bola-reader-{idx}"),
                title: format!("Band-3 BOLA reader {idx}"),
                description: "Read-only differential check".into(),
                kind: IntentKind::DeepStrike,
                target: Some(format!("{origin_api}/v1/projects")),
                priority: 148,
                status: IntentStatus::Open,
                created_by_role: Some(ActorRole::Strategist),
                created_at_ms: 10_000,
                ..Intent::default()
            },
        );
    }

    // Sibling origin `:18080` has an open `ModuleMap` (`260` pts):
    st.intents.insert(
        "int-web-18080-map".into(),
        Intent {
            id: "int-web-18080-map".into(),
            title: "Map :18080 Next.js routes".into(),
            description: "Map frontend proxy routes".into(),
            kind: IntentKind::ModuleMap,
            target: Some(format!("{origin_web}/api/report")),
            priority: 95,
            status: IntentStatus::Open,
            created_by_role: Some(ActorRole::Strategist),
            created_at_ms: 10_000,
            ..Intent::default()
        },
    );

    // 1. Cross-Origin Work-Conservation + Same-Origin Drain Barrier:
    //    Idle `worker-2` MUST skip `int-bola-reader-*` on draining `:3333` and claim `int-web-18080-map` on `:18080`!
    let claim_w2 = evaluate_e2_worker_intent_claim(&st, "worker-2", None, true, 20_000)
        .expect("Sibling origin :18080 must remain claimable while :3333 drains");
    assert_eq!(claim_w2.0.id, "int-web-18080-map");

    // Once `:18080` has no open work left, idle `worker-4` MUST NOT refill draining `:3333` with `int-bola-reader-*`!
    st.intents.get_mut("int-web-18080-map").unwrap().status = IntentStatus::Claimed;
    st.intents.get_mut("int-web-18080-map").unwrap().claimed_by = Some("worker-2".into());
    st.intents
        .get_mut("int-web-18080-map")
        .unwrap()
        .lease_expires_at_ms = Some(120_000);

    assert!(
        evaluate_e2_worker_intent_claim(&st, "worker-4", None, true, 20_000).is_none(),
        "C4 Drain Barrier must prevent lower-ranked :3333 readers from refilling :3333 ahead of Band-1 /auth/reset-password!"
    );

    // 2. R6 Interaction: A higher-ranked Band-0 Operator command (`priority = 300`, non-mutating) on `:3333`
    //    outranks Band-1 `int-cap-strike-reset` (`rank_idx(op) < rank_idx(w)` and `band == 0`), so Operator P0 CAN run!
    st.intents.insert(
        "int-op-urgent-check".into(),
        Intent {
            id: "int-op-urgent-check".into(),
            title: "Operator urgent check".into(),
            description: "Check health".into(),
            kind: IntentKind::Explore,
            target: Some(format!("{origin_api}/v1/health")),
            priority: 300,
            status: IntentStatus::Open,
            created_by_role: Some(ActorRole::Operator),
            created_at_ms: 15_000,
            ..Intent::default()
        },
    );
    let claim_op = evaluate_e2_worker_intent_claim(&st, "worker-4", None, true, 20_000)
        .expect("R6: Band-0 Operator P0 must not be blocked by Band-1 drain barrier");
    assert_eq!(claim_op.0.id, "int-op-urgent-check");
    st.intents.remove("int-op-urgent-check");

    // 3. As soon as `worker-1` and `worker-3` finish on `:3333` (`active_inflight` on `:3333` -> 0),
    //    `int-cap-strike-reset` IMMEDIATELY claims exclusive access to `:3333` (even while `worker-2` is active on `:18080`)!
    st.intents.get_mut("int-inflight-1").unwrap().status = IntentStatus::Completed;
    st.intents.get_mut("int-inflight-3").unwrap().status = IntentStatus::Completed;

    let claim_reset = evaluate_e2_worker_intent_claim(&st, "worker-4", None, true, 25_000)
        .expect("Band-1 /auth/reset-password must claim exclusive :3333 lease once :3333 drains");
    assert_eq!(claim_reset.0.id, "int-cap-strike-reset");

    // 4. Bounded-Aging Clause: Low-priority Band-4 `/api/logout` (`260` pts) does NOT block higher-ranked
    //    Band-3 BOLA (`450` pts) when fresh (`wait < 10m`), then activates aging drain barrier at `wait >= 10m`!
    st.intents.get_mut("int-cap-strike-reset").unwrap().status = IntentStatus::Completed;
    st.intents.get_mut("int-web-18080-map").unwrap().status = IntentStatus::Completed;
    st.intents.get_mut("int-bola-reader-1").unwrap().status = IntentStatus::Claimed;
    st.intents.get_mut("int-bola-reader-1").unwrap().claimed_by = Some("worker-1".into());
    st.intents
        .get_mut("int-bola-reader-1")
        .unwrap()
        .lease_expires_at_ms = Some(900_000);

    st.intents.insert(
        "int-low-prio-logout".into(),
        Intent {
            id: "int-low-prio-logout".into(),
            title: "Map /api/logout".into(),
            description: "Test session invalidation".into(),
            kind: IntentKind::ModuleMap,
            target: Some(format!("{origin_api}/api/logout")),
            priority: 90,
            status: IntentStatus::Open,
            created_by_role: Some(ActorRole::Strategist),
            created_at_ms: 10_000,
            ..Intent::default()
        },
    );

    // At `now_ms = 60_000` (`wait = 50s < 600s`), higher-ranked Band-3 `int-bola-reader-2` is NOT blocked by Band-4 `/logout`!
    let claim_fresh = evaluate_e2_worker_intent_claim(&st, "worker-3", None, true, 60_000)
        .expect("Fresh Band-4 /logout must NOT prematurely block higher-ranked Band-3 BOLA");
    assert_eq!(claim_fresh.0.id, "int-bola-reader-2");

    // At `now_ms = 10_000 + SESSION_LEASE_MAX_STARVATION_MS + 1_000` (`wait > 10m`), Bounded-Aging activates!
    let aged_now = 10_000 + SESSION_LEASE_MAX_STARVATION_MS + 1_000;
    st.active_clock.last_event_timestamp_ms = aged_now;
    assert!(
        evaluate_e2_worker_intent_claim(&st, "worker-3", None, true, aged_now).is_none(),
        "Aged (>10m) session-mutating intent must activate anti-starvation drain barrier against Band-3 readers!"
    );
    st.intents.get_mut("int-bola-reader-1").unwrap().status = IntentStatus::Completed;
    let claim_aged_logout = evaluate_e2_worker_intent_claim(&st, "worker-3", None, true, aged_now)
        .expect("Once :3333 drains, aged /logout claims lease");
    assert_eq!(claim_aged_logout.0.id, "int-low-prio-logout");
}
