use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseOperationalState, CaseStore, Event, EvolutionSnapshot, Finding,
    FindingClass, FindingGranularity, FindingStatus, FiveDimOperationKey, Intent, IntentKind,
    IntentStatus, PenetrationDepth, RequiredAxis, SeverityCandidate, TargetSpec,
    VerificationOutcome, VerificationReceipt, VerificationSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::context::{ContextCompiler, WorkerCompileParams};
use crate::engine::AblationSwitches;
use crate::graph::nodes::spec_repair::run_spec_repair_pass;
use crate::graph::{
    GraphCursors, TopologyInflight, evaluate_e4_urgent_micro_curator,
    evaluate_e6_drain_auto_curator,
};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::tools::{
    ToolContext, ToolExecutor, contains_hard_captcha_solver_library,
    is_prohibited_captcha_solver_execution,
};

#[tokio::test]
async fn v422_gin_fastify_write_only_route_zero_loss_and_positive_client_wrappers() {
    // Live mock Gin/Fastify + Express API server:
    // - `POST /v1/import-only` exists (returns 200 on POST), but returns `404` on `OPTIONS` (just like
    //   `OPTIONS /__holmes_canary_* -> 404` on Go Gin / Fastify / Koa / Rails!).
    // - `POST /v1/export-jobs` responds `204` + `Allow: POST, OPTIONS` on `OPTIONS` (positively differing from canary!).
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_origin = format!("http://{api_addr}");
    let _api_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = api_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let resp = if first.starts_with("OPTIONS /v1/export-jobs") {
                    "HTTP/1.1 204 No Content\r\nAllow: POST, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if first.starts_with("GET /v1/export-status") {
                    let body = r#"{"queue":"ready","activeJobs":2}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first.starts_with("POST /v1/import-only") {
                    let body = r#"{"imported":true}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = r#"{"error":"404 page not found"}"#;
                    format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Frontend JS bundle mixing real HTTP client wrappers (`fetcher`, `axios`, `orgApi`) with
    // non-HTTP objects (`form.get("/local-field")`, `queryClient.get("/cache-entry")`).
    let bundle_js = format!(
        r#"
        const API_URL = "{api_origin}";
        export function apiBase(p) {{ return `${{API_URL}}/v1${{p}}`; }}
        export function triggerImport(payload) {{ return fetcher.post("/import-only", payload); }}
        export function triggerExport(payload) {{ return axios.post("/export-jobs", payload); }}
        export function pollExportStatus() {{ return axios.get("/export-status"); }}
        export function readForm(form, queryClient) {{
            form.get("/local-field");
            queryClient.get("/cache-entry");
        }}
        "#
    );

    let fe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fe_addr = fe_listener.local_addr().unwrap();
    let fe_origin = format!("http://{fe_addr}");
    let js_copy = bundle_js.clone();
    let _fe_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = fe_listener.accept().await {
            let js = js_copy.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (st, ct, body): (&str, &str, String) = match path {
                    "/" => (
                        "200 OK",
                        "text/html",
                        r#"<html><head><script src="/app.js"></script></head><body>app</body></html>"#
                            .into(),
                    ),
                    "/app.js" => ("200 OK", "application/javascript", js),
                    _ => ("404 Not Found", "text/plain", "not found".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {st}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-gin-fastify"));
    store
        .open_case(
            "case-gin-fastify",
            "Gin/Fastify write-only route zero-loss & StaticConfirmed grading",
            vec![
                TargetSpec::WebOrigin {
                    origin: fe_origin.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: api_origin.clone(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker, McpRegistry::new());
    let ctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-recon".into()));

    let out = exec
        .execute(&ctx, "web_surface_probe", json!({ "origin": fe_origin }))
        .await;
    assert!(!out.is_error, "web_surface_probe failed: {}", out.content);

    let st = store.read_arc().unwrap();
    // 1. Positive HTTP client wrapper check: `form.get("/local-field")` and `queryClient.get("/cache-entry")`
    //    MUST NOT expand to `/v1/local-field` or `/v1/cache-entry` on `api_origin`!
    assert!(
        !st.endpoints
            .values()
            .any(|n| n.path_template == "/v1/local-field" || n.path_template == "/v1/cache-entry"),
        "non-HTTP objects (`form`, `queryClient`) must not expand `/v1` wrapper prefixes: {:?}",
        st.endpoints.keys().collect::<Vec<_>>()
    );

    // 2. Gin/Fastify write-only route `/v1/import-only` (`OPTIONS -> 404` matching canary) is 100%
    //    preserved on `api_origin` as `StaticUnconfirmed` (zero loss!), visible in
    //    `untested_static_candidates_count`, and NOT deadlocking `unprobed_write_endpoints`!
    let import_node = st
        .endpoints
        .values()
        .find(|n| n.origin == api_origin && n.path_template == "/v1/import-only")
        .expect(
            "Gin/Fastify write-only route /v1/import-only must never be deleted on OPTIONS -> 404",
        );
    assert!(import_node.methods.contains_key("POST"));
    assert!(!import_node.methods["POST"].static_confirmed);

    // 3. Per `v4.3` §3.3, write routes (`POST /v1/export-jobs`) stay preserved in `StaticUnconfirmed`
    //    (never promoted via `OPTIONS` so they cannot pollute `unprobed_write_endpoints` / `E8`),
    //    while concrete read-only `GET /v1/export-status` (`200 JSON` vs `404` canary) promotes to `StaticConfirmed`!
    let export_node = st
        .endpoints
        .values()
        .find(|n| n.origin == api_origin && n.path_template == "/v1/export-jobs")
        .expect("/v1/export-jobs must be registered on api_origin");
    assert!(
        !export_node.methods["POST"].static_confirmed,
        "write verb POST must stay StaticUnconfirmed until exercised on wire"
    );
    let status_node = st
        .endpoints
        .values()
        .find(|n| n.origin == api_origin && n.path_template == "/v1/export-status")
        .expect("/v1/export-status must be registered on api_origin");
    assert!(
        status_node.methods["GET"].static_confirmed,
        "canary-differing GET route must promote to StaticConfirmed"
    );

    let audit = st.completion_audit();
    assert!(
        !audit
            .unprobed_write_endpoints
            .iter()
            .any(|s| s.contains("/v1/export-jobs") || s.contains("/v1/import-only"))
            && audit.untested_static_candidates_count >= 2
            && audit
                .untested_static_candidates
                .iter()
                .any(|s| s.contains("/v1/import-only"))
            && audit
                .untested_static_candidates
                .iter()
                .any(|s| s.contains("/v1/export-jobs")),
        "StaticUnconfirmed write routes must stay non-blocking while visible in untested_static_candidates: {audit:?}"
    );
}

#[tokio::test]
async fn v422_concrete_object_id_authz_auto_derivation_and_zero_auto_risk_fabrication() {
    // Live 2-tenant API server:
    // - `user_a` owns `/v1/projects/11111111-1111-1111-1111-111111111111` (200 OK).
    // - `user_b` gets `403 Forbidden` on both `/v1/projects/11111111-...` AND `/v1/projects/99999999-...`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let _srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let is_user_a = req.lines().any(|l| {
                    l.to_ascii_lowercase().starts_with("authorization:") && l.contains("tok-user-a")
                });
                let (st, body) = if first.contains("/v1/auth/me") {
                    if is_user_a {
                        ("200 OK", r#"{"id":"u-a","role":"member"}"#)
                    } else {
                        ("200 OK", r#"{"id":"u-b","role":"member"}"#)
                    }
                } else if first.starts_with("GET /v1/projects/11111111-1111-1111-1111-111111111111")
                    && is_user_a
                {
                    (
                        "200 OK",
                        r#"{"id":"11111111-1111-1111-1111-111111111111","name":"alpha"}"#,
                    )
                } else {
                    ("403 Forbidden", r#"{"error":"forbidden_project_access"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {st}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-concrete-id"));
    store
        .open_case(
            "case-concrete-id",
            "Concrete object ID AuthzCrossRole auto-derivation test",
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

    // Seed 2 live authenticated roles (`user_a` and `user_b`).
    let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);
    for (role, tok) in [
        ("user_a", "Bearer tok-user-a"),
        ("user_b", "Bearer tok-user-b"),
    ] {
        let s_out = exec
            .execute(
                &lead_ctx,
                "save_auth_profile",
                json!({
                    "role": role,
                    "header_name": "Authorization",
                    "header_value": tok,
                    "allowed_origins": [origin.clone()]
                }),
            )
            .await;
        assert!(!s_out.is_error, "{}", s_out.content);
        let me_out = exec
            .execute(
                &lead_ctx,
                "http_request",
                json!({
                    "method": "GET",
                    "url": format!("{origin}/v1/auth/me"),
                    "auth_profile": role
                }),
            )
            .await;
        assert!(!me_out.is_error, "{}", me_out.content);
    }

    // Create & claim Intent `int-proj-bola`
    let ep_epoch = store.read_arc().unwrap().credential_epoch;
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-proj-bola".into(),
                title: "Verify project read authorization".into(),
                kind: IntentKind::ModuleMap,
                target: Some(format!("GET {origin}/v1/projects/{{id}}")),
                description: "Test cross-tenant BOLA on project read.".into(),
                priority: 200,
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-1".into()),
                lease_expires_at_ms: Some(holmes_kernel::unix_millis() + 120_000),
                attempt_count: 1,
                surface_profile: holmes_kernel::SurfaceProfile::HttpCore,
                ..Intent::default()
            },
        )
        .unwrap();

    let w_ctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-proj-bola".into()));
    // 1. Owner (`user_a`) fetches object A (`11111111-...`) -> 200 OK
    let r_owner = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/projects/11111111-1111-1111-1111-111111111111"),
                "auth_profile": "user_a"
            }),
        )
        .await;
    assert!(!r_owner.is_error, "{}", r_owner.content);

    // 2. Non-owner (`user_b`) probes DIFFERENT object B (`99999999-...`) -> 403 Forbidden.
    //    MUST NOT falsely close `AuthzCrossRole`! Calling `complete_intent` triggers the 1-shot reminder!
    let r_wrong_obj = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/projects/99999999-9999-9999-9999-999999999999"),
                "auth_profile": "user_b"
            }),
        )
        .await;
    assert!(!r_wrong_obj.is_error, "{}", r_wrong_obj.content);

    let premature_settle = exec
        .execute(
            &w_ctx,
            "complete_intent",
            json!({
                "disposition": "recon_mapped",
                "summary": "Mapped project GET endpoint."
            }),
        )
        .await;
    assert!(
        premature_settle.is_error
            && premature_settle
                .content
                .contains("Mandatory physical axis reminder"),
        "403 on DIFFERENT object ID must NEVER auto-close AuthzCrossRole! Got: {}",
        premature_settle.content
    );

    // 3. Non-owner (`user_b`) probes the EXACT SAME concrete object A (`11111111-...`) -> 403 Forbidden.
    //    Plain `complete_intent(disposition, summary)` (ZERO `verified_surface_coverages` ceremony!)
    //    now auto-derives BOTH `ParamErrorOracle` and `AuthzCrossRole`, promoting depth to `Evaluated`,
    //    while keeping `risk_coverage` strictly empty (`0` fabricated `NoIssueObserved`)!
    let r_same_obj = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/projects/11111111-1111-1111-1111-111111111111"),
                "auth_profile": "user_b"
            }),
        )
        .await;
    assert!(!r_same_obj.is_error, "{}", r_same_obj.content);

    let clean_settle = exec
        .execute(
            &w_ctx,
            "complete_intent",
            json!({
                "disposition": "recon_mapped",
                "summary": "Verified owner 200 and non-owner 403 on exact project 11111111-1111-1111-1111-111111111111."
            }),
        )
        .await;
    assert!(
        !clean_settle.is_error,
        "plain complete_intent must succeed after same-object cross-role denial: {}",
        clean_settle.content
    );

    let final_st = store.read_arc().unwrap();
    let op_key = FiveDimOperationKey {
        origin: origin.clone(),
        path_template: "/v1/projects/{id}".into(),
        method: "GET".into(),
        operation: holmes_kernel::EndpointObservation::extract_operation(
            "GET",
            "/v1/projects/{id}",
            None,
        ),
        credential_epoch: ep_epoch,
    };
    let pen = final_st
        .penetration_ledger
        .get(&op_key)
        .expect("operation record must exist");
    assert!(pen.evaluated_axes.contains(&RequiredAxis::ParamErrorOracle));
    assert!(pen.evaluated_axes.contains(&RequiredAxis::AuthzCrossRole));
    assert_eq!(pen.depth, PenetrationDepth::Evaluated);
    assert!(
        final_st.risk_coverage.is_empty(),
        "physical auto-derivation must NEVER auto-fabricate semantic RiskCoverageEntry(NoIssueObserved): {:?}",
        final_st.risk_coverage
    );
}

#[tokio::test]
async fn v422_four_way_vault_projection_coverage_delta_hygiene_split_and_target_sanitization() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:18088";
    let store = CaseStore::new(tmp.path().join("case-p1-p2"));
    store
        .open_case(
            "case-p1-p2",
            "4-way credential projection & 5+3 hygiene split",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // Store an issuance artifact and register an HS256 JWT profile referencing it.
    let src_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "POST /auth/signup",
            b"{\"token\":\"issued\"}",
        )
        .unwrap();
    // Precomputed standard HS256 JWT: header={"alg":"HS256","typ":"JWT"},
    // payload={"sub":"u1","orgId":"o1","role":"owner","iat":1700000000,"exp":1800000000}
    let jwt = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1MSIsIm9yZ0lkIjoibzEiLCJyb2xlIjoib3duZXIiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTgwMDAwMDAwMH0.c2lnbmF0dXJl";
    let save_ctx = ToolContext::new(ActorRole::Worker, "worker-1", None);
    let save_out = exec
        .execute(
            &save_ctx,
            "save_auth_profile",
            json!({
                "role": "tenant_a",
                "header_name": "Authorization",
                "header_value": jwt,
                "allowed_origins": [origin],
                "role_tier": "tenant_admin",
                "proof_artifact_hash": src_art.hash,
                "notes": "Self-issued signup token"
            }),
        )
        .await;
    assert!(!save_out.is_error, "{}", save_out.content);
    broker
        .save_vault_auth_profile(
            ActorRole::Worker,
            "worker-1",
            &json!({
                "role": "tenant_a",
                "header_name": "Authorization",
                "header_value": jwt,
                "allowed_origins": [origin],
                "role_tier": "tenant_admin",
                "verified": true,
                "source_artifact_hash": src_art.hash,
                "self_issuable": true,
                "token_structure": holmes_runtime::describe_credential_structure(Some("Authorization"), jwt)
            }),
        )
        .unwrap();

    // 1. Strategist Compact Case Digest projects `active_vault_roles` with `token_structure` & `src=artifact:`
    //    even when `endpoint_ledger == false` (preserving `:558` `vault_roles` ablation invariant!).
    let mut switches = AblationSwitches::all_on();
    switches.endpoint_ledger = false;
    let st = store.read_arc().unwrap();
    let strat_ctx = ContextCompiler::compile_strategist_turn(&st, &broker, switches, None);
    let LlmMessage::User {
        content: strat_user,
    } = &strat_ctx.initial_messages[0]
    else {
        panic!("expected user message");
    };
    assert!(
        strat_user.contains("\"active_vault_roles\"")
            && strat_user.contains("jwt(alg=HS256")
            && strat_user.contains(&src_art.hash[..12])
            && strat_user.contains("\"self_issuable\": true"),
        "Strategist digest must project real-time active_vault_roles envelope & provenance: {strat_user}"
    );

    // 2. Worker initial capsule projects `(jwt(alg=HS256, ...), src=artifact:<12-hex> | self_issuable=true)`!
    let intent = Intent {
        id: "int-auth-check".into(),
        title: "Verify auth token integrity".into(),
        kind: IntentKind::DeepDive,
        target: Some(origin.into()),
        description: "Test token integrity and signup identity boundaries.".into(),
        priority: 240,
        status: IntentStatus::Claimed,
        claimed_by: Some("worker-1".into()),
        attempt_count: 1,
        risk_area: Some("crypto_protocol".into()),
        surface_profile: holmes_kernel::SurfaceProfile::HttpCore,
        ..Intent::default()
    };
    let evo = EvolutionSnapshot::default_seeded();
    let compiled_worker = ContextCompiler::compile_worker_turn(
        &st,
        &broker,
        WorkerCompileParams {
            worker_id: "worker-1",
            intent: &intent,
            intent_ws_rel: "intents/int-auth-check",
            evolution: &evo,
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
    );
    let LlmMessage::User {
        content: worker_capsule,
    } = &compiled_worker.initial_messages[0]
    else {
        panic!("expected worker initial user message");
    };
    assert!(
        worker_capsule.contains("jwt(alg=HS256")
            && worker_capsule.contains(&format!("issued_by=artifact:{}", &src_art.hash[..12]))
            && worker_capsule.contains("self_issuable=true")
            && worker_capsule.contains("headers=[Authorization]"),
        "Worker capsule must project structural token envelope + issuance provenance without leaking metadata into HTTP headers: {worker_capsule}"
    );

    // 3. 5+3 Anti-CAPTCHA split (`P2.2`): natural Chinese planning note in `upsert_intent` / `record_anomaly_lead`
    //    succeeds, while `ddddocr` / OCR execution in `shell_exec` or `crystallize_tool` is hard-rejected!
    let chinese_planning_note =
        "登录页存在图形验证码挑战，本意图改测免挑战的 /v1/auth/signup 与 OAuth 回调状态机";
    assert!(!contains_hard_captcha_solver_library(chinese_planning_note));
    assert!(contains_hard_captcha_solver_library(
        "import ddddocr; ocr = ddddocr.DdddOcr()"
    ));
    assert!(is_prohibited_captcha_solver_execution(
        "python3 -c 'import pytesseract; solve_captcha()'"
    ));

    let strat_tool_ctx = ToolContext::new(ActorRole::Strategist, "strategist-1", None);
    let intent_out = exec
        .execute(
            &strat_tool_ctx,
            "upsert_intent",
            json!({
                "id": "int-signup-state",
                "title": "测试注册接口邮箱归一化",
                "kind": "deep_dive",
                "target": origin,
                "description": chinese_planning_note
            }),
        )
        .await;
    assert!(
        !intent_out.is_error,
        "natural Chinese CAPTCHA-avoidance planning note must not be false-blocked: {}",
        intent_out.content
    );

    let worker_ctx = ToolContext::new(
        ActorRole::Worker,
        "worker-1",
        Some("int-signup-state".into()),
    );
    let blocked_exec = exec
        .execute(
            &worker_ctx,
            "shell_exec",
            json!({
                "command": "python3",
                "args": ["-c", "import ddddocr; print('solve captcha')"]
            }),
        )
        .await;
    assert!(
        blocked_exec.is_error,
        "execution layer must hard-block OCR CAPTCHA solver commands"
    );

    // 4. `propose_finding.target` sanitzes leading HTTP verb prefixes & trailing `[*]` decorations (`P2.1`)!
    let dummy_wire = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "GET /v1/datasets/1",
            format!(
                "{{\"request\":{{\"method\":\"GET\",\"url\":\"{origin}/v1/datasets/1\"}},\"response\":{{\"status\":200,\"body\":\"{{\\\"secret_prompt\\\":\\\"leaked\\\"}}\"}}}}"
            )
            .as_bytes(),
        )
        .unwrap();
    let prop_out = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "finding-dataset-anon",
                "title": "Anonymous dataset read",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("PATCH/DELETE {origin}/v1/datasets/{{id}} [*]"),
                "summary": "Unauthenticated read returned private dataset prompts.",
                "impact": "Cross-tenant dataset disclosure.",
                "artifact_hashes": [dummy_wire.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/v1/datasets/1"),
                    "expect_status": 200,
                    "expect_body_contains": "secret_prompt"
                }
            }),
        )
        .await;
    assert!(
        !prop_out.is_error,
        "propose_finding must strip verb prefixes and `[*]` from target: {}",
        prop_out.content
    );
    let saved_f = store
        .read_arc()
        .unwrap()
        .findings
        .get("finding-dataset-anon")
        .unwrap()
        .clone();
    assert_eq!(saved_f.target, format!("{origin}/v1/datasets/{{id}}"));
}

struct MockSpecRepairProvider {
    calls: AtomicUsize,
    new_url: String,
}

#[async_trait]
impl LlmProvider for MockSpecRepairProvider {
    fn provider_name(&self) -> &str {
        "mock-spec-repair"
    }

    async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(LlmResponse {
            text: String::new(),
            reasoning_exhausted: false,
            tool_calls: vec![ToolCall {
                id: "call-sr-1".into(),
                name: "curate_findings".into(),
                arguments: json!({
                    "patches": [{
                        "finding_id": "f-repair-1",
                        "title": "SHOULD_BE_STRIPPED_BY_SPEC_REPAIR",
                        "summary": "SHOULD_BE_STRIPPED_BY_SPEC_REPAIR",
                        "verification": {
                            "kind": "http_replay",
                            "method": "GET",
                            "url": self.new_url,
                            "expect_status": 200,
                            "expect_body_contains": "LIVE_FIXED_NEEDLE"
                        }
                    }]
                }),
            }],
            usage: TokenUsage::default(),
        })
    }
}

#[tokio::test]
async fn v422_spec_repair_field_isolation_pause_exemption_and_reserved_slot6_e6() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:18099";
    let store = CaseStore::new(tmp.path().join("case-p3-repair"));
    store
        .open_case(
            "case-p3-repair",
            "Spec-Repair field isolation & reserved E6 slot 6",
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
            "w-1",
            "application/json",
            "seed",
            b"{\"response\":{\"status\":200,\"body\":\"LIVE_FIXED_NEEDLE\"}}",
        )
        .unwrap();

    let mk_cand = |id: &str, path: &str| Finding {
        id: id.into(),
        title: format!("Original Title {id}"),
        class: FindingClass::SensitiveDataExposure,
        severity_candidate: SeverityCandidate::Medium,
        base_severity_candidate: Some(SeverityCandidate::Medium),
        cwe: None,
        target: origin.into(),
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        summary: format!("Original Summary {id}"),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        artifact_hashes: BTreeSet::from([art.hash.clone()]),
        primitive_ids: BTreeSet::new(),
        verification: VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}{path}"),
            headers: BTreeMap::new(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("STALE_NEEDLE".into()),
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
        instances: Vec::new(),
        appends_to: None,
        signoff: None,
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };

    store
        .propose_finding(
            ActorRole::Worker,
            "w-1",
            mk_cand("f-repair-1", "/v1/leak-a"),
        )
        .unwrap();
    store
        .propose_finding(ActorRole::Worker, "w-1", mk_cand("f-sib-2", "/v1/leak-b"))
        .unwrap();
    store
        .append_latest(
            ActorRole::Verifier,
            "ver-1",
            Event::FindingVerified {
                receipt: VerificationReceipt {
                    id: "vr-nr-1".into(),
                    finding_id: "f-repair-1".into(),
                    verifier_id: "ver-1".into(),
                    verifier_model: None,
                    verification_hash: None,
                    outcome: VerificationOutcome::NeedsRepair,
                    summary: "needle mismatch".into(),
                    repair_hint: Some("match LIVE_FIXED_NEEDLE".into()),
                    assurance_level: None,
                    artifact_hashes: BTreeSet::from([art.hash.clone()]),
                    verified_at_ms: 1_000,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            },
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let prov = Arc::new(MockSpecRepairProvider {
        calls: AtomicUsize::new(0),
        new_url: format!("{origin}/v1/leak-a"),
    });

    // 1. Paused case: `run_spec_repair_pass` aborts immediately with `aborted_by_pause_or_cancel = true`
    //    and makes 0 LLM calls!
    store
        .append_latest(
            ActorRole::Operator,
            "op",
            Event::CasePaused {
                reason: "test pause".into(),
            },
        )
        .unwrap();
    let paused_sum = run_spec_repair_pass(
        broker.clone(),
        prov.clone(),
        "mock-model".into(),
        None,
        None,
        false,
        None,
        BTreeSet::from(["f-repair-1".to_string()]),
        AblationSwitches::all_on(),
        None,
    )
    .await
    .unwrap();
    assert!(paused_sum.aborted_by_pause_or_cancel);
    assert_eq!(prov.calls.load(Ordering::SeqCst), 0);

    // 2. Resume case: `run_spec_repair_pass` updates `verification` while stripping prose (`title`, `summary`)!
    store
        .append_latest(
            ActorRole::Operator,
            "op",
            Event::CaseResumed {
                reason: "test resume".into(),
            },
        )
        .unwrap();
    let active_sum = run_spec_repair_pass(
        broker.clone(),
        prov.clone(),
        "mock-model".into(),
        None,
        None,
        false,
        None,
        BTreeSet::from(["f-repair-1".to_string()]),
        AblationSwitches::all_on(),
        None,
    )
    .await
    .unwrap();
    assert!(!active_sum.had_batch_errors && active_sum.updated_count == 1);
    let updated_f = store
        .read_arc()
        .unwrap()
        .findings
        .get("f-repair-1")
        .unwrap()
        .clone();
    assert_eq!(
        updated_f.title, "Original Title f-repair-1",
        "Spec-Repair must strip non-verification prose fields"
    );
    assert!(
        format!("{:?}", updated_f.verification).contains("LIVE_FIXED_NEEDLE"),
        "Spec-Repair must update verification spec"
    );

    // 3. Reserved final pre-E8 slot 6 (`curator_runs_done == 5`):
    //    Blocked while `pending_recon_fanout_due_ms` is active, then fires once quiescent!
    let mut st_e6 = (*store.read_arc().unwrap()).clone();
    st_e6.operational_state = CaseOperationalState::Active;
    // Mark both findings Verified so `E3` has 0 pending verifications
    for fid in ["f-repair-1", "f-sib-2"] {
        let sh = st_e6.findings[fid].verification.canonical_hash();
        let f = st_e6.findings.get_mut(fid).unwrap();
        f.status = FindingStatus::Verified;
        f.verifications.push(VerificationReceipt {
            id: format!("vr-ok-{fid}"),
            finding_id: fid.into(),
            verifier_id: "ver-1".into(),
            verifier_model: None,
            verification_hash: Some(sh),
            outcome: VerificationOutcome::Verified,
            summary: "ok".into(),
            repair_hint: None,
            assurance_level: None,
            artifact_hashes: BTreeSet::new(),
            verified_at_ms: 2_000,
            max_severity: None,
            claim_hash: None,
            expired: false,
        });
    }
    let idle = TopologyInflight::default();
    assert!(
        evaluate_e4_urgent_micro_curator(&st_e6, true, &idle, &GraphCursors::default()).is_none()
    );

    let mut cur_slot6 = GraphCursors {
        curator_runs_done: 5,
        last_curated_finding_rev: 0,
        pending_recon_fanout_due_ms: Some(999_999),
        ..GraphCursors::default()
    };
    assert!(
        evaluate_e6_drain_auto_curator(&st_e6, true, &idle, &cur_slot6).is_none(),
        "reserved slot 6 must stay locked while mid-mission fanout/retry timers are pending"
    );
    cur_slot6.pending_recon_fanout_due_ms = None;
    assert!(
        evaluate_e6_drain_auto_curator(&st_e6, true, &idle, &cur_slot6).is_some(),
        "reserved slot 6 must unlock once quiescent right before E8"
    );
    cur_slot6.curator_runs_done = 6;
    assert!(evaluate_e6_drain_auto_curator(&st_e6, true, &idle, &cur_slot6).is_none());
}

struct MockDowngradeSpecRepairProvider {
    calls: Arc<AtomicUsize>,
    severity: &'static str,
    claim: &'static str,
}

#[async_trait]
impl LlmProvider for MockDowngradeSpecRepairProvider {
    fn provider_name(&self) -> &str {
        "mock-downgrade-spec-repair"
    }

    async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(LlmResponse {
            text: String::new(),
            reasoning_exhausted: false,
            tool_calls: vec![ToolCall {
                id: "call-sr-downgrade".into(),
                name: "curate_findings".into(),
                arguments: json!({
                    "patches": [{
                        "finding_id": "f-downgrade-1",
                        "title": "MUST_STILL_BE_STRIPPED",
                        "severity_candidate": self.severity,
                        "claim": self.claim
                    }]
                }),
            }],
            usage: TokenUsage::default(),
        })
    }
}

#[tokio::test]
async fn rsi_cycle7_auth_diff_probe_origin_pinning_filter_and_spec_repair_downgrade() {
    // 1. Live loopback HTTP server verifying `auth_diff_probe` origin-aware filtering on multi-origin Vaults
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let authed = req_str.to_ascii_lowercase().contains("authorization: bearer tok_local_12345678");
                let (status, body) = if authed {
                    ("200 OK", r#"{"user":"local_user","ok":true}"#)
                } else {
                    ("401 Unauthorized", r#"{"error":"not_logged_in"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-cycle7"));
    store
        .open_case(
            "case-cycle7",
            "Verify auth_diff_probe multi-origin filtering and Spec-Repair downward severity recalibration",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://other.example.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::default());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-c7".into(),
        ..Default::default()
    };

    // Save two Vault profiles pinned to two distinct origins.
    let save_local = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "local_user",
                "header_name": "Authorization",
                "header_value": "Bearer tok_local_12345678",
                "allowed_origins": [origin.clone()]
            }),
        )
        .await;
    assert!(!save_local.is_error, "save local_user failed: {}", save_local.content);
    let save_other = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "other_origin_user",
                "header_name": "Authorization",
                "header_value": "Bearer tok_other_99887766",
                "allowed_origins": ["https://other.example.test"]
            }),
        )
        .await;
    assert!(!save_other.is_error, "save other_origin_user failed: {}", save_other.content);

    // 1a. Default profiles (omitted) skips `other_origin_user` cleanly and probes `none` + `local_user`.
    let default_diff = exec
        .execute(
            &w_ctx,
            "auth_diff_probe",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/me")
            }),
        )
        .await;
    assert!(
        !default_diff.is_error,
        "auth_diff_probe with default profiles must skip other-origin profiles cleanly: {}",
        default_diff.content
    );
    let default_val: serde_json::Value = serde_json::from_str(&default_diff.content).unwrap();
    let tested: Vec<&str> = default_val["profiles_tested"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert_eq!(tested, vec!["none", "local_user"]);
    assert_eq!(
        default_val["skipped_profiles"].as_array().unwrap().len(),
        1,
        "other_origin_user must be reported in skipped_profiles: {default_val}"
    );

    // 1b. Explicit mixed profiles skips `other_origin_user` while probing `none` + `local_user`.
    let mixed_diff = exec
        .execute(
            &w_ctx,
            "auth_diff_probe",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/me"),
                "profiles": ["none", "other_origin_user", "local_user"]
            }),
        )
        .await;
    assert!(
        !mixed_diff.is_error,
        "explicit mixed profiles should skip origin-mismatched profile when >=1 auth profile matches: {}",
        mixed_diff.content
    );

    // 1c. Explicit ONLY wrong-origin profile still fails closed with Origin-Pinning denied!
    let wrong_only = exec
        .execute(
            &w_ctx,
            "auth_diff_probe",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/me"),
                "profiles": ["none", "other_origin_user"]
            }),
        )
        .await;
    assert!(
        wrong_only.is_error && wrong_only.content.contains("Origin-Pinning"),
        "explicit wrong-origin-only auth_diff_probe must stay fail-closed: {}",
        wrong_only.content
    );

    // 2. Spec-Repair allows strictly downward `severity_candidate` + narrowed `claim` (never upward)
    //    while continuing to strip prose `title` and queuing re-verification!
    let art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime",
            "application/json",
            "csrf-401.json",
            br#"{"error":"not_logged_in"}"#,
        )
        .unwrap();
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-c7",
            Finding {
                id: "f-downgrade-1".into(),
                title: "Original CSRF Title".into(),
                class: FindingClass::CryptoProtocol,
                severity_candidate: SeverityCandidate::Medium,
                cwe: Some("CWE-352".into()),
                target: origin.clone(),
                summary: "Static pre-login token observed".into(),
                impact: "Over-claimed medium impact".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/api/me"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(401),
                    expect_body_contains: Some("not_logged_in".into()),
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
                proposed_by: "worker-c7".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
                claim_kind: Some(holmes_kernel::FindingClaimKind::Config),
                attempt_id: None,
                claim: Some("Over-claimed unauthenticated CSRF bypass".into()),
            },
        )
        .unwrap();
    let f_cur = store.read_arc().unwrap().findings["f-downgrade-1"].clone();
    store
        .append_latest(
            ActorRole::Verifier,
            "ver-c7",
            Event::FindingVerified {
                receipt: VerificationReceipt {
                    id: "vr-needs-downgrade".into(),
                    finding_id: "f-downgrade-1".into(),
                    verifier_id: "ver-c7".into(),
                    verifier_model: None,
                    verification_hash: Some(f_cur.verification.canonical_hash()),
                    outcome: VerificationOutcome::NeedsRepair,
                    summary: "Wire confirms static pre-login token only".into(),
                    repair_hint: Some("Downgrade to Low/Info as static pre-login token hygiene note".into()),
                    assurance_level: None,
                    artifact_hashes: [art.hash.clone()].into(),
                    verified_at_ms: 1_000,
                    max_severity: None,
                    claim_hash: Some(f_cur.canonical_claim_hash()),
                    expired: false,
                },
            },
        )
        .unwrap();

    // 2a. Upward severity (`medium -> high`) must be stripped by Spec-Repair!
    let prov_up = Arc::new(MockDowngradeSpecRepairProvider {
        calls: Arc::new(AtomicUsize::new(0)),
        severity: "high",
        claim: "Narrowed hygiene claim: static pre-login token only",
    });
    let _ = run_spec_repair_pass(
        broker.clone(),
        prov_up,
        "mock-sr".into(),
        None,
        None,
        false,
        None,
        BTreeSet::from(["f-downgrade-1".to_string()]),
        AblationSwitches::all_on(),
        None,
    )
    .await
    .unwrap();
    let f_after_up = store.read_arc().unwrap().findings["f-downgrade-1"].clone();
    assert_eq!(
        f_after_up.severity_candidate,
        SeverityCandidate::Medium,
        "Spec-Repair must never escalate severity upward"
    );
    assert_eq!(
        f_after_up.title, "Original CSRF Title",
        "Spec-Repair must continue stripping prose title"
    );

    // 2b. Downward severity (`medium -> low`) + narrowed claim applies cleanly and triggers reverify!
    let prov_down = Arc::new(MockDowngradeSpecRepairProvider {
        calls: Arc::new(AtomicUsize::new(0)),
        severity: "low",
        claim: "Pre-login endpoint issues static csrf cookie without session binding (low hygiene anomaly)",
    });
    let down_sum = run_spec_repair_pass(
        broker.clone(),
        prov_down,
        "mock-sr".into(),
        None,
        None,
        false,
        None,
        BTreeSet::from(["f-downgrade-1".to_string()]),
        AblationSwitches::all_on(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(down_sum.updated_count, 1);
    assert!(
        down_sum.reverify_triggered.iter().any(|id| id == "f-downgrade-1"),
        "Narrowed claim must re-trigger verification: {:?}",
        down_sum.reverify_triggered
    );
    let f_after_down = store.read_arc().unwrap().findings["f-downgrade-1"].clone();
    assert_eq!(f_after_down.severity_candidate, SeverityCandidate::Low);
    assert_eq!(
        f_after_down.claim.as_deref(),
        Some("Pre-login endpoint issues static csrf cookie without session binding (low hygiene anomaly)")
    );
    assert_eq!(f_after_down.title, "Original CSRF Title");

    srv.abort();
}

struct MockTruncatedThenOkSpecRepairProvider {
    observed_max_tokens: Arc<std::sync::Mutex<Vec<u32>>>,
    new_url: String,
}

#[async_trait]
impl LlmProvider for MockTruncatedThenOkSpecRepairProvider {
    fn provider_name(&self) -> &str {
        "mock-trunc-spec-repair"
    }

    async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
        let mut guard = self.observed_max_tokens.lock().unwrap();
        let turn = guard.len();
        guard.push(req.max_tokens.unwrap_or(0));
        drop(guard);
        if turn == 0 {
            Ok(LlmResponse {
                text: String::new(),
                reasoning_exhausted: false,
                tool_calls: vec![ToolCall {
                    id: "call-trunc-0".into(),
                    name: "curate_findings".into(),
                    arguments: json!({
                        "__finish_reason": "length",
                        "__truncated_by_max_tokens": true,
                        "__malformed_json_args": "{\"patches\":[{\"finding_id\":\"f-trunc-1\",\"claim\":\"Truncated"
                    }),
                }],
                usage: TokenUsage::default(),
            })
        } else {
            Ok(LlmResponse {
                text: String::new(),
                reasoning_exhausted: false,
                tool_calls: vec![ToolCall {
                    id: "call-ok-1".into(),
                    name: "curate_findings".into(),
                    arguments: json!({
                        "patches": [{
                            "finding_id": "f-trunc-1",
                            "verification": {
                                "kind": "http_replay",
                                "method": "GET",
                                "url": self.new_url,
                                "expect_status": 200,
                                "expect_body_contains": "RECOVERED_OK"
                            }
                        }]
                    }),
                }],
                usage: TokenUsage::default(),
            })
        }
    }
}

#[tokio::test]
async fn rsi_cycle8_web_surface_probe_skips_thirdparty_cdn_auth_and_spec_repair_escalates_truncation() {
    // 1. `web_surface_probe` with an origin-pinned `auth_profile` skips out-of-scope third-party
    //    `<script src="https://thirdparty-cdn.invalid/..." />` (0 Origin-Pinning / OutOfScope denials)
    //    while fetching same-origin `/app.js` with the pinned auth header!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let (status, ct, body) = if path == "/" {
                    (
                        "200 OK",
                        "text/html",
                        r#"<html><head><script src="https://thirdparty-cdn.invalid/vendor.min.js"></script><script src="/app.js"></script></head><body>ok</body></html>"#,
                    )
                } else if path == "/app.js" {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"fetch("/api/v1/internal-orders");"#,
                    )
                } else {
                    ("404 Not Found", "text/plain", "not found")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-cycle8"));
    store
        .open_case(
            "case-cycle8",
            "Verify web_surface_probe subresource scope/auth isolation and Spec-Repair truncation recovery",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::default());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-c8".into(),
        ..Default::default()
    };

    let save = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "pinned_app_user",
                "header_name": "Authorization",
                "header_value": "Bearer tok_cycle8_11223344",
                "allowed_origins": [origin.clone()]
            }),
        )
        .await;
    assert!(!save.is_error, "save_auth_profile failed: {}", save.content);

    let probe_res = exec
        .execute(
            &w_ctx,
            "web_surface_probe",
            json!({
                "origin": origin.clone(),
                "auth_profile": "pinned_app_user"
            }),
        )
        .await;
    assert!(!probe_res.is_error, "web_surface_probe failed: {}", probe_res.content);
    let probe_val: serde_json::Value = serde_json::from_str(&probe_res.content).unwrap();
    let scripts = probe_val["inspected_js_bundles"].as_array().unwrap();
    assert!(
        scripts.iter().any(|s| s.as_str().is_some_and(|u| u.ends_with("/app.js"))),
        "same-origin /app.js must be inspected: {probe_val}"
    );
    let st = store.read_arc().unwrap();
    let denied_thirdparty = st
        .executions
        .values()
        .filter(|e| {
            e.target
                .as_deref()
                .is_some_and(|t| t.contains("thirdparty-cdn.invalid"))
        })
        .count();
    assert_eq!(
        denied_thirdparty, 0,
        "out-of-scope third-party CDN script must be skipped before http_request (0 denials)"
    );
    drop(st);

    // 2. `Spec-Repair` forwards `__malformed_json_args` to `ToolExecutor` so `TurnRunner`
    //    escalates `max_tokens` (8192 -> 16384) and recovers cleanly on the next turn!
    let art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime",
            "text/plain",
            "ok.txt",
            b"RECOVERED_OK",
        )
        .unwrap();
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-c8",
            Finding {
                id: "f-trunc-1".into(),
                title: "Truncated Repair Test".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::Low,
                cwe: None,
                target: origin.clone(),
                summary: "Needs repair".into(),
                impact: "Low".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/old"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("OLD_NEEDLE".into()),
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
                proposed_by: "worker-c8".into(),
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
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Verifier,
            "ver-c8",
            Event::FindingVerified {
                receipt: VerificationReceipt {
                    id: "vr-c8-nr".into(),
                    finding_id: "f-trunc-1".into(),
                    verifier_id: "ver-c8".into(),
                    verifier_model: None,
                    verification_hash: None,
                    outcome: VerificationOutcome::NeedsRepair,
                    summary: "needle mismatch".into(),
                    repair_hint: Some("match RECOVERED_OK".into()),
                    assurance_level: None,
                    artifact_hashes: [art.hash.clone()].into(),
                    verified_at_ms: 1_000,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            },
        )
        .unwrap();

    let observed_max_tokens = Arc::new(std::sync::Mutex::new(Vec::new()));
    let prov = Arc::new(MockTruncatedThenOkSpecRepairProvider {
        observed_max_tokens: Arc::clone(&observed_max_tokens),
        new_url: format!("{origin}/"),
    });
    let sum = run_spec_repair_pass(
        broker.clone(),
        prov,
        "mock-trunc".into(),
        None,
        None,
        false,
        None,
        BTreeSet::from(["f-trunc-1".to_string()]),
        AblationSwitches::all_on(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(sum.updated_count, 1, "Spec-Repair must recover on Turn 1 after truncation");
    let tokens = observed_max_tokens.lock().unwrap().clone();
    assert_eq!(
        tokens,
        vec![8_192, 16_384],
        "Spec-Repair must start at 8192 max_tokens and escalate to 16384 on __malformed_json_args truncation"
    );

    srv.abort();
}

#[tokio::test]
async fn whitebox_dedup_collision_e6_clustering_and_worker_live_steering() {
    let dir = tempfile::tempdir().unwrap();
    let repo_a = dir.path().join("svc-alpha");
    let repo_b = dir.path().join("svc-beta");
    std::fs::create_dir_all(repo_a.join("app/Services/Auth")).unwrap();
    std::fs::create_dir_all(repo_a.join("routes")).unwrap();
    std::fs::create_dir_all(repo_b.join("app/Services/Auth")).unwrap();
    std::fs::create_dir_all(repo_b.join("routes")).unwrap();
    let cipher_src = (1..=45)
        .map(|i| format!("// line {i}: const KEY = 'hardcoded-demo-key';"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(repo_a.join("app/Services/Auth/TokenCipher.php"), &cipher_src).unwrap();
    std::fs::write(repo_b.join("app/Services/Auth/TokenCipher.php"), &cipher_src).unwrap();
    std::fs::write(repo_a.join("routes/api.php"), "<?php\n// alpha routes\n").unwrap();
    std::fs::write(repo_b.join("routes/api.php"), "<?php\n// beta routes\n").unwrap();

    let store = CaseStore::new(dir.path().join("case-wb-dedup"));
    store
        .open_case(
            "case-wb-dedup",
            "White-box code audit across svc-alpha and svc-beta",
            vec![
                TargetSpec::RepoPath {
                    id: "svc-alpha".into(),
                    path: repo_a.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                },
                TargetSpec::RepoPath {
                    id: "svc-beta".into(),
                    path: repo_b.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::default());

    let ctx_w1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-wb-alpha".into()),
        ..Default::default()
    };
    let ctx_w2 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-2".into(),
        active_intent_id: Some("int-wb-alpha-2".into()),
        ..Default::default()
    };

    // 1. Worker-1 files primary white-box AES/cipher finding on svc-alpha lines 8-28 (CWE-798, CryptoProtocol).
    let out1 = exec
        .execute(
            &ctx_w1,
            "propose_finding",
            json!({
                "id": "f-alpha-cipher-1",
                "title": "Hardcoded static cipher key in TokenCipher.php",
                "claim_kind": "config",
                "class": "crypto_protocol",
                "granularity": "shared_asset",
                "root_cause_key": "repo://svc-alpha/app/Services/Auth/TokenCipher.php#static-key",
                "cwe": "CWE-798",
                "severity_candidate": "high",
                "target": "repo:svc-alpha",
                "claim": "Hardcoded cipher key allows forging tokens",
                "summary": "Static key/IV in TokenCipher.php",
                "impact": "Token forgery",
                "remediation": "Load key from secret store",
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "svc-alpha",
                    "file_path": "app/Services/Auth/TokenCipher.php",
                    "start_line": 8,
                    "end_line": 28,
                    "dataflow_summary": "const KEY -> openssl_encrypt"
                }
            }),
        )
        .await;
    assert!(!out1.is_error, "primary whitebox finding must succeed: {}", out1.content);

    // 2. Worker-2 tries to file overlapping slice (lines 14-40) on the SAME file with DIFFERENT CWE/class and NO root_cause_key:
    //    MUST hit 1-shot collision reminder citing `f-alpha-cipher-1` and `same_repo_same_file_overlap`!
    let out2 = exec
        .execute(
            &ctx_w2,
            "propose_finding",
            json!({
                "id": "f-alpha-cipher-dup-2",
                "title": "Session token forgeable via static key",
                "claim_kind": "config",
                "class": "authentication_bypass",
                "cwe": "CWE-321",
                "severity_candidate": "critical",
                "target": "repo:svc-alpha/app/Services/Auth/TokenCipher.php",
                "claim": "Forgeable session token",
                "summary": "Hardcoded key in TokenCipher.php",
                "impact": "Auth bypass",
                "remediation": "Rotate key",
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "svc-alpha",
                    "file_path": "app/Services/Auth/TokenCipher.php",
                    "start_line": 14,
                    "end_line": 40,
                    "dataflow_summary": "hardcoded key -> session verify"
                }
            }),
        )
        .await;
    assert!(
        out2.is_error
            && out2.content.contains("Finding collision reminder")
            && out2.content.contains("f-alpha-cipher-1")
            && out2.content.contains("same_repo_same_file_overlap"),
        "overlapping same-file whitebox finding must trigger 1-shot collision reminder: {}",
        out2.content
    );

    // 3. Sibling-repo copied file (`svc-beta/app/Services/Auth/TokenCipher.php`) MUST trigger
    //    `cross_repo_copied_file` reminder instructing `append_to_finding_id`.
    let out3 = exec
        .execute(
            &ctx_w2,
            "propose_finding",
            json!({
                "id": "f-beta-cipher-copy",
                "title": "Hardcoded cipher key in svc-beta TokenCipher.php",
                "claim_kind": "config",
                "class": "crypto_protocol",
                "cwe": "CWE-321",
                "severity_candidate": "high",
                "target": "repo:svc-beta",
                "claim": "Copied static cipher key in svc-beta",
                "summary": "Identical static key in svc-beta",
                "impact": "Token forgery in svc-beta",
                "remediation": "Remove hardcoded key",
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "svc-beta",
                    "file_path": "app/Services/Auth/TokenCipher.php",
                    "start_line": 8,
                    "end_line": 28,
                    "dataflow_summary": "copied const KEY -> cipher"
                }
            }),
        )
        .await;
    assert!(
        out3.is_error
            && out3.content.contains("cross_repo_copied_file")
            && out3.content.contains("append_to_finding_id"),
        "cross-repo copied service file must trigger sibling collision reminder: {}",
        out3.content
    );

    // 4. Generic framework file (`routes/api.php`) across DISTINCT repos must NOT falsely collide.
    let out_ra = exec
        .execute(
            &ctx_w1,
            "propose_finding",
            json!({
                "id": "f-alpha-routes",
                "title": "Unauthenticated debug route in svc-alpha",
                "claim_kind": "read",
                "class": "broken_access_control",
                "severity_candidate": "high",
                "target": "repo:svc-alpha",
                "claim": "Missing auth middleware on alpha debug route",
                "summary": "Unprotected debug route",
                "impact": "Unauthorized access",
                "remediation": "Add auth middleware",
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "svc-alpha",
                    "file_path": "routes/api.php",
                    "start_line": 1,
                    "end_line": 2,
                    "dataflow_summary": "Route::post -> handler"
                }
            }),
        )
        .await;
    assert!(!out_ra.is_error, "svc-alpha routes finding failed: {}", out_ra.content);
    let out_rb = exec
        .execute(
            &ctx_w2,
            "propose_finding",
            json!({
                "id": "f-beta-routes",
                "title": "Unauthenticated import route in svc-beta",
                "claim_kind": "mutate",
                "class": "broken_access_control",
                "severity_candidate": "high",
                "target": "repo:svc-beta",
                "claim": "Missing auth middleware on beta import route",
                "summary": "Unprotected import route",
                "impact": "Unauthorized import",
                "remediation": "Add auth middleware",
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "svc-beta",
                    "file_path": "routes/api.php",
                    "start_line": 1,
                    "end_line": 2,
                    "dataflow_summary": "Route::post -> import"
                }
            }),
        )
        .await;
    assert!(
        !out_rb.is_error,
        "generic routes/api.php in distinct repo svc-beta must NOT falsely collide: {}",
        out_rb.content
    );

    // 5. E6 active Curator trigger must activate on pure white-box duplicate file (>= 2 verified)
    //    even with zero Web Origins!
    let out_beta_force = exec
        .execute(
            &ctx_w2,
            "propose_finding",
            json!({
                "id": "f-beta-cipher-verified",
                "title": "Hardcoded cipher key in svc-beta TokenCipher.php",
                "claim_kind": "config",
                "class": "crypto_protocol",
                "cwe": "CWE-321",
                "severity_candidate": "high",
                "target": "repo:svc-beta",
                "claim": "Copied static cipher key in svc-beta",
                "summary": "Identical static key in svc-beta",
                "impact": "Token forgery in svc-beta",
                "remediation": "Remove hardcoded key",
                "distinct_root_cause_rationale": "Testing E6 whitebox cross-repo duplicate clustering",
                "verification": {
                    "kind": "static_code_proof",
                    "repo_target_id": "svc-beta",
                    "file_path": "app/Services/Auth/TokenCipher.php",
                    "start_line": 8,
                    "end_line": 28,
                    "dataflow_summary": "copied const KEY -> cipher"
                }
            }),
        )
        .await;
    assert!(!out_beta_force.is_error, "explicit rationale finding failed: {}", out_beta_force.content);

    let ver_art = store
        .store_artifact(
            ActorRole::Verifier,
            "verifier-1",
            "text/plain",
            "slice.txt",
            b"verified source slice",
        )
        .unwrap();
    for fid in ["f-alpha-cipher-1", "f-beta-cipher-verified"] {
        store
            .append_latest(
                ActorRole::Verifier,
                "verifier-1",
                Event::FindingVerified {
                    receipt: VerificationReceipt {
                        id: format!("ver-{fid}"),
                        finding_id: fid.into(),
                        verifier_id: "verifier-1".into(),
                        verifier_model: None,
                        verification_hash: None,
                        claim_hash: None,
                        outcome: VerificationOutcome::Verified,
                        expired: false,
                        summary: "verified slice".into(),
                        repair_hint: None,
                        max_severity: None,
                        assurance_level: None,
                        artifact_hashes: [ver_art.hash.clone()].into(),
                        verified_at_ms: 1_000,
                    },
                },
            )
            .unwrap();
    }

    let st_e6 = store.read_arc().unwrap();
    let mut cursors = crate::graph::cursors::GraphCursors::default();
    cursors.mission_started_ms = 1;
    let e6_res = crate::graph::triggers::evaluate_e6_active_verified_merge_curator(
        &st_e6,
        true,
        &crate::graph::triggers::TopologyInflight::default(),
        &cursors,
        10_000_000,
    );
    assert!(
        e6_res.is_some(),
        "E6 active Curator must fire on pure white-box duplicate copied file (>=2 verified)"
    );

    // 6. Worker Turn-0 context & mid-flight live delta must broadcast white-box repo findings,
    //    Operator steering, and Lead deprioritizations!
    let wb_intent = Intent {
        id: "int-wb-alpha".into(),
        title: "Audit svc-alpha auth config".into(),
        kind: IntentKind::ModuleMap,
        description: "Baseline auth audit".into(),
        target: Some("repo:svc-alpha".into()),
        risk_area: Some("authentication_and_config".into()),
        priority: 100,
        status: IntentStatus::Open,
        surface_profile: holmes_kernel::SurfaceProfile::WhiteboxCode,
        ..Intent::default()
    };
    let mut seen_findings: BTreeSet<String> = BTreeSet::new();
    let mut seen_steering: BTreeSet<String> = BTreeSet::new();
    let mut seen_deferrals: BTreeSet<(String, u64)> = BTreeSet::new();
    let target_repos = crate::graph::nodes::worker::extract_intent_target_repos(&st_e6, &wb_intent);
    assert!(target_repos.contains("svc-alpha") && target_repos.contains("svc-beta"));

    // Record live Operator steering + Lead deprioritization AFTER attempt start.
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            holmes_kernel::ChatMessage {
                id: "msg-steer-stop-cipher".into(),
                role: holmes_kernel::ChatRole::Operator,
                content: "Stop spending turns on hardcoded cipher keys; focus on external auth bypass".into(),
                steering: true,
                timestamp_ms: 2_000,
                artifact_hashes: BTreeSet::new(),
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Lead,
            "lead-1",
            Event::DirectionDeferred {
                deferral: holmes_kernel::DeferredDirection {
                    id: "def-deprioritize-hardcoded-keys".into(),
                    workstream: "Hardcoded keys and secrets".into(),
                    kind: holmes_kernel::DeferralKind::Deprioritized,
                    reason: "Operator steering deprioritized source-only hardcoded secrets".into(),
                    affected_scope: "repo:svc-alpha, repo:svc-beta".into(),
                    related_intent_ids: vec![],
                    actor: ActorRole::Lead,
                    created_at_ms: 2_001,
                    updated_at_ms: 2_001,
                    resolved: false,
                },
            },
        )
        .unwrap();

    let st_live = store.read_arc().unwrap();
    let turn0_findings = crate::context::digest::build_worker_origin_findings_index(&st_live, &wb_intent);
    assert!(
        turn0_findings.contains("f-alpha-cipher-1")
            && turn0_findings.contains("repo:svc-alpha/app/Services/Auth/TokenCipher.php:8-28"),
        "Turn-0 worker context must include active white-box repo findings: {turn0_findings}"
    );
    let turn0_steer = crate::context::digest::build_worker_steering_and_deferrals_block(&st_live);
    assert!(
        turn0_steer.contains("Stop spending turns on hardcoded cipher keys")
            && turn0_steer.contains("Hardcoded keys and secrets"),
        "Turn-0 worker context must include active Operator steering and Lead deprioritizations: {turn0_steer}"
    );

    let (live_f, live_s, live_d) =
        crate::graph::nodes::worker::collect_live_worker_steering_and_finding_lines(
            &st_live,
            &BTreeSet::new(),
            &target_repos,
            &mut seen_findings,
            &mut seen_steering,
            &mut seen_deferrals,
        );
    assert!(
        live_f.iter().any(|l| l.contains("f-alpha-cipher-1")),
        "mid-flight worker delta must include sibling white-box findings: {live_f:?}"
    );
    assert!(
        live_s.iter().any(|l| l.contains("Stop spending turns on hardcoded cipher keys")),
        "mid-flight worker delta must include live Operator steering: {live_s:?}"
    );
    assert!(
        live_d.iter().any(|l| l.contains("Hardcoded keys and secrets")),
        "mid-flight worker delta must include live Lead deprioritization: {live_d:?}"
    );
}
