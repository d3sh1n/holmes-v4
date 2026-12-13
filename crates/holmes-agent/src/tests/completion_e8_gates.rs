use super::common::wait_until;
use crate::engine::{MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::tools::{ToolContext, ToolExecutor};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, Intent, IntentKind, IntentStatus, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn exhausted_dag_capability_unlock_shell_pipeline_autowrap_and_cwd_workspace_poc_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-dag-shell-poc"));
    store
        .open_case(
            "case-dag-shell-poc",
            "Verify Exhausted DAG unlock by capability, shell_exec pipeline auto-wrap, and CommandPoC cwd=workspace normalization",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://pos-uat.corp.test".into(),
                    notes: None,
                },
                TargetSpec::RepoPath {
                    id: "local-poc".into(),
                    path: dir.path().to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Create a legacy real `workspace/workspace` directory BEFORE sandbox prepare to simulate
    // `case-de4c73a230`'s legacy layout where `cwd="workspace"` previously entered `workspace/workspace/`!
    std::fs::create_dir_all(store.workspace_dir().join("workspace")).unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 1. `shell_exec` auto-wraps full shell pipelines in `command` (empty `args`) AND normalizes `cwd="workspace"`!
    let _ = broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "tools/poc_ok.py",
            b"print('3) URL ?ssoSessionId=<valid>')\n",
        )
        .unwrap();
    let pipe_out = exec
        .execute(
            &worker_ctx,
            "shell_exec",
            json!({
                "command": "python3 tools/poc_ok.py > poc_stdout.txt 2>&1 && cat poc_stdout.txt",
                "cwd": "workspace",
                "action_class": "local_analysis"
            }),
        )
        .await;
    assert!(
        !pipe_out.is_error && pipe_out.content.contains("3) URL ?ssoSessionId=<valid>"),
        "shell_exec pipeline + cwd='workspace' failed: {}",
        pipe_out.content
    );

    // 2. `CommandPoC` with `cwd="workspace"` resolves to workspace root and verifies `Verified`,
    //    whereas a missing script (`exit_code=2`) records `Inconclusive` instead of `Falsified`!
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "session url proof",
            b"proof",
        )
        .unwrap();
    let prop_ok = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "finding-session-in-url",
                "title": "Session token accepted in URL query string",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": "repo:local-poc",
                "summary": "Verified cookie-less URL session token auth.",
                "impact": "Token leak via Referer/logs.",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "command_poc",
                    "command": "python3 tools/poc_ok.py",
                    "cwd": "workspace",
                    "expect_exit_code": 0,
                    "expect_stdout_contains": "3) URL ?ssoSessionId=<valid>",
                    "timeout_secs": 30
                }
            }),
        )
        .await;
    assert!(
        !prop_ok.is_error,
        "propose_finding failed: {}",
        prop_ok.content
    );
    let receipt_ok = broker
        .run_verification("verifier-1", None, "finding-session-in-url")
        .await
        .unwrap();
    assert_eq!(
        receipt_ok.outcome,
        holmes_kernel::VerificationOutcome::Verified,
        "CommandPoC with cwd='workspace' should succeed! Summary: {}",
        receipt_ok.summary
    );

    let prop_missing_script = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "finding-broken-poc-path",
                "title": "Valid vuln with typo in PoC script path",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://pos-uat.corp.test/k/pb3/other",
                "summary": "PoC script filename typo.",
                "impact": "High.",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "command_poc",
                    "command": "python3 tools/does_not_exist.py",
                    "cwd": "workspace",
                    "expect_exit_code": 0,
                    "expect_stdout_contains": "OK",
                    "timeout_secs": 30
                }
            }),
        )
        .await;
    assert!(!prop_missing_script.is_error);
    let receipt_inc = broker
        .run_verification("verifier-2", None, "finding-broken-poc-path")
        .await
        .unwrap();
    assert_eq!(
        receipt_inc.outcome,
        holmes_kernel::VerificationOutcome::Inconclusive,
        "Missing script (exit_code=2) must be Inconclusive, never Falsified! Summary: {}",
        receipt_inc.summary
    );

    // 3. `Exhausted` STEP① + satisfied `required_capabilities` (`auth_session`) unlocks STEP② immediately!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-step1".into(),
                title: "STEP 1: Mint session + check redirect".into(),
                description: "Step 1".into(),
                status: IntentStatus::Exhausted,
                escalation_tier: 2,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-step2".into(),
                title: "STEP 2: Authenticated IDOR matrix".into(),
                description: "Step 2".into(),
                status: IntentStatus::Open,
                depends_on_intent_ids: ["int-step1".to_string()].into(),
                required_capabilities: ["auth_session".to_string()].into(),
                escalation_tier: 2,
                ..Intent::default()
            },
        )
        .unwrap();
    // Before `auth_session` primitive exists -> still blocked!
    assert!(
        !store
            .read_arc()
            .unwrap()
            .is_intent_dag_ready(&store.read_arc().unwrap().intents["int-step2"]),
        "STEP 2 must remain blocked while auth_session capability is missing!"
    );
    // Record `auth_session` primitive -> STEP 2 immediately becomes DAG-ready & claimable!
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-5",
            holmes_kernel::Primitive {
                id: "prim-auth-1".into(),
                kind: "auth_session".into(),
                target: "https://pos-uat.corp.test".into(),
                summary: "Minted live session".into(),
                conditions: Vec::new(),
                artifact_hashes: [art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        )
        .unwrap();
    let st_unlocked = store.read_arc().unwrap();
    assert!(
        st_unlocked.is_intent_dag_ready(&st_unlocked.intents["int-step2"]),
        "STEP 2 must unlock once auth_session capability is acquired and STEP 1 is Exhausted!"
    );
    assert_eq!(
        st_unlocked
            .next_claimable_intents("worker-2", 0, 1)
            .first()
            .map(|i| i.id.as_str()),
        Some("int-step2")
    );
}

#[tokio::test]
async fn issue_105_completion_audit_e8_coverage_sweep_churn_breaker_and_semantic_dedup() {
    use holmes_kernel::{
        COMPLETION_GATE_SETTLED_NOTE_ID, CaseExecutionPhase, CaseOperationalState,
        EndpointRoleOutcome, EndpointSignal, Event, Primitive, RiskCoverageEntry,
        RiskCoverageOutcome,
    };
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());

    let tgt_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut parts = req.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let is_tenant_a = req.contains("Bearer tok_tenant_a");
                let (status, ct, body) = match (method, path) {
                    ("GET", "/") => (
                        "200 OK",
                        "text/html",
                        r#"<html><head><script src="/app.js"></script></head><body>portal</body></html>"#,
                    ),
                    ("GET", "/app.js") => (
                        "200 OK",
                        "application/javascript",
                        r#"export async function updateWebhook(cfg) { await fetch("/api/v1/webhooks", { method: "PATCH", body: JSON.stringify(cfg) }); return fetch("/api/v1/webhooks", { method: "DELETE" }); }"#,
                    ),
                    ("PATCH", "/api/v1/webhooks") | ("DELETE", "/api/v1/webhooks") => (
                        "403 Forbidden",
                        "application/json",
                        r#"{"error":"admin role required"}"#,
                    ),
                    ("GET", "/api/v1/orders") if is_tenant_a => (
                        "200 OK",
                        "application/json",
                        r#"{"orders":[{"id":"ord-1","owner":"tenant_a"}]}"#,
                    ),
                    ("GET", "/api/v1/orders") => (
                        "403 Forbidden",
                        "application/json",
                        r#"{"error":"cross-tenant access denied"}"#,
                    ),
                    _ => (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"route_not_found"}"#,
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();

    // =========================================================================
    // 1. Kernel `CaseCompletionAudit` & `CaseOverview.execution_phase` transitions
    // =========================================================================
    let audit_dir = temp.path().join("case-105-audit");
    let audit_store = CaseStore::new(&audit_dir);
    audit_store
        .open_case(
            "case-105-audit",
            "Verify CaseExecutionPhase and coverage-backed CaseCompletionAudit",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (audit_tx, _) = broadcast::channel(64);
    let audit_broker =
        RuntimeBroker::new(audit_store.clone(), ApprovalHub::new(), audit_tx).unwrap();
    let audit_exec = ToolExecutor::new(audit_broker.clone(), McpRegistry::new());

    audit_store
        .upsert_intent(
            ActorRole::Runtime,
            "seed",
            Intent {
                id: "int-seed-1".into(),
                title: "Initial portal recon".into(),
                description: "Map target portal routes".into(),
                kind: IntentKind::Explore,
                target: Some(origin.clone()),
                priority: 80,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let ov0 = audit_store.overview().unwrap();
    assert_eq!(ov0.execution_phase, CaseExecutionPhase::Active);
    assert!(!ov0.completion_audit.is_coverage_satisfied);

    // Park `int-seed-1` (non-guard) -> `BlockedOnPrerequisites`
    let mut seed_parked = audit_store.read_arc().unwrap().intents["int-seed-1"].clone();
    seed_parked.status = IntentStatus::Parked;
    seed_parked.parked_by_guard = false;
    audit_store
        .upsert_intent(ActorRole::Strategist, "strat-1", seed_parked.clone())
        .unwrap();
    assert_eq!(
        audit_store.overview().unwrap().execution_phase,
        CaseExecutionPhase::BlockedOnPrerequisites
    );

    // Guard-park `int-seed-1` -> `Stalled`
    seed_parked.parked_by_guard = true;
    audit_store
        .upsert_intent(ActorRole::Runtime, "stall-guard", seed_parked.clone())
        .unwrap();
    assert_eq!(
        audit_store.overview().unwrap().execution_phase,
        CaseExecutionPhase::Stalled
    );

    // Complete `int-seed-1`, register 2 verified `auth_session` primitives, probe `/api/v1/orders`
    // under only 1 role (`tenant_a`), and leave a `NeedsFollowUp` risk cell -> still `Active`!
    seed_parked.status = IntentStatus::Completed;
    seed_parked.parked_by_guard = false;
    audit_store
        .upsert_intent(ActorRole::Worker, "worker-1", seed_parked)
        .unwrap();
    let op_ctx = ToolContext {
        actor: ActorRole::Operator,
        actor_id: "op-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    for (role, tok) in [("tenant_a", "tok_tenant_a"), ("tenant_b", "tok_tenant_b")] {
        let res = audit_exec
            .execute(
                &op_ctx,
                "save_auth_profile",
                json!({
                    "role": role,
                    "header_name": "Authorization",
                    "header_value": format!("Bearer {tok}"),
                    "origin": origin
                }),
            )
            .await;
        assert!(!res.is_error, "save_auth_profile failed: {}", res.content);
    }
    let _ = audit_exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/v1/orders"),
                "auth_profile": "tenant_a"
            }),
        )
        .await;
    audit_store
        .record_risk_coverage(
            ActorRole::Worker,
            "worker-1",
            RiskCoverageEntry {
                surface_key: format!("{origin}/api/v1/orders"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NeedsFollowUp,
                reason: "Only tested tenant_a; need cross-tenant replay".into(),
                artifact_hashes: Default::default(),
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                finding_id: None,
                recorded_by: "worker-1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    let ov_gap = audit_store.overview().unwrap();
    assert!(
        !ov_gap.completion_audit.is_coverage_satisfied,
        "Single-role auth gap + NeedsFollowUp risk cell must block completion: {:?}",
        ov_gap.completion_audit
    );
    assert!(
        !ov_gap.completion_audit.single_role_auth_gaps.is_empty(),
        "Expected single_role_auth_gaps to flag GET {origin}/api/v1/orders: {:?}",
        ov_gap.completion_audit
    );
    assert_eq!(ov_gap.completion_audit.open_risk_follow_ups.len(), 1);
    assert_eq!(ov_gap.execution_phase, CaseExecutionPhase::Active);

    // Exercise `tenant_b` and settle `idor_bac` risk cell -> transitions cleanly to `Completed`!
    let b_res = audit_exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/v1/orders"),
                "auth_profile": "tenant_b"
            }),
        )
        .await;
    let b_art = serde_json::from_str::<serde_json::Value>(&b_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    audit_store
        .record_risk_coverage(
            ActorRole::Worker,
            "worker-1",
            RiskCoverageEntry {
                surface_key: format!("{origin}/api/v1/orders"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: "Cross-tenant replay under tenant_b returned 403".into(),
                artifact_hashes: [b_art.clone()].into_iter().collect(),
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                finding_id: None,
                recorded_by: "worker-1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let ov_done = audit_store.overview().unwrap();
    assert!(
        ov_done.completion_audit.is_coverage_satisfied,
        "Audit should now be satisfied: {:?}",
        ov_done.completion_audit
    );
    assert_eq!(ov_done.execution_phase, CaseExecutionPhase::Completed);
    assert_eq!(ov_done.operational_state, CaseOperationalState::Active);

    audit_store
        .append_latest(
            ActorRole::Operator,
            "op-1",
            Event::CasePaused {
                reason: "coffee".into(),
            },
        )
        .unwrap();
    assert_eq!(
        audit_store.overview().unwrap().execution_phase,
        CaseExecutionPhase::Paused
    );
    audit_store
        .append_latest(
            ActorRole::Operator,
            "op-1",
            Event::CaseResumed {
                reason: "back".into(),
            },
        )
        .unwrap();
    assert_eq!(
        audit_store.overview().unwrap().execution_phase,
        CaseExecutionPhase::Completed
    );

    // =========================================================================
    // 2. Semantic `Intent` deduplication & settled-churn guard in `upsert_intent`
    // =========================================================================
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let first_intent = audit_exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-invoices-1",
                "title": "Audit /api/v2/billing/invoices tenant export filter",
                "description": "[Known Facts & Tool/Session] tenant_a active. | [Single Mandate] Test /api/v2/billing/invoices export filter parameter manipulation. | [Scope] /api/v2/billing/invoices. | [Deliverable] Finding or safe note.",
                "kind": "explore",
                "target": origin,
                "status": "open"
            }),
        )
        .await;
    assert!(
        !first_intent.is_error,
        "First strategist intent should succeed: {}",
        first_intent.content
    );

    let active_dup = audit_exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-invoices-dup-active",
                "title": "Test tenant export filter on /api/v2/billing/invoices",
                "description": "[Known Facts & Tool/Session] tenant_a active. | [Single Mandate] Probe parameter manipulation on /api/v2/billing/invoices tenant export filter. | [Scope] /api/v2/billing/invoices. | [Deliverable] Finding or safe note.",
                "kind": "explore",
                "target": origin,
                "status": "open"
            }),
        )
        .await;
    assert!(
        active_dup.is_error
            && active_dup
                .content
                .contains("Semantic duplicate intent blocked"),
        "Active semantic duplicate must be rejected: {}",
        active_dup.content
    );

    // Settle two intents on `/api/v2/billing/invoices` without new primitives -> 3rd attempt blocked!
    let mut inv1 = audit_store.read_arc().unwrap().intents["int-strat-invoices-1"].clone();
    inv1.status = IntentStatus::Completed;
    audit_store
        .upsert_intent(ActorRole::Worker, "worker-1", inv1.clone())
        .unwrap();
    let mut inv2 = inv1;
    inv2.id = "int-strat-invoices-2".into();
    inv2.status = IntentStatus::Exhausted;
    audit_store
        .upsert_intent(ActorRole::Worker, "worker-2", inv2)
        .unwrap();

    let settled_churn = audit_exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-invoices-3",
                "title": "Re-audit /api/v2/billing/invoices tenant export filter",
                "description": "[Known Facts & Tool/Session] tenant_a active. | [Single Mandate] Test /api/v2/billing/invoices export filter parameter manipulation. | [Scope] /api/v2/billing/invoices. | [Deliverable] Finding or safe note.",
                "kind": "deep_dive",
                "target": origin,
                "status": "open"
            }),
        )
        .await;
    assert!(
        settled_churn.is_error
            && settled_churn
                .content
                .contains("Diminishing-returns churn guard"),
        "3rd identical-surface intent without new capabilities must be blocked: {}",
        settled_churn.content
    );

    // Unlocking a new primitive (`source_primitive_ids`) legitimizes re-testing the same surface!
    audit_store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-billing-auditor".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "Elevated billing auditor session".into(),
                artifact_hashes: [b_art].into_iter().collect(),
                verified: true,
                ..Primitive::default()
            },
        )
        .unwrap();
    let unlocked_retest = audit_exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-invoices-retest-with-prim",
                "title": "Re-audit /api/v2/billing/invoices tenant export filter",
                "description": "[Known Facts & Tool/Session] prim-billing-auditor unlocked. | [Single Mandate] Test /api/v2/billing/invoices export filter parameter manipulation. | [Scope] /api/v2/billing/invoices. | [Deliverable] Finding or safe note.",
                "kind": "chain",
                "target": origin,
                "source_primitive_ids": ["prim-billing-auditor"],
                "status": "open"
            }),
        )
        .await;
    assert!(
        !unlocked_retest.is_error,
        "Intent backed by a newly unlocked source_primitive_id must be allowed: {}",
        unlocked_retest.content
    );

    // =========================================================================
    // 3. `StallGuard` noise filtering & `DIMINISHING_RETURNS_ATTEMPTS = 6` breaker
    // =========================================================================
    let drip_dir = temp.path().join("case-105-drip");
    let drip_store = CaseStore::new(&drip_dir);
    drip_store
        .open_case(
            "case-105-drip",
            "Verify Soft404/OriginFaultSignature noise filtering and diminishing-returns breaker",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    drip_store
        .calibrate_origin_baseline(
            ActorRole::Worker,
            "worker-1",
            &origin,
            502,
            512,
            Some("gateway_err".into()),
            Some("uniform reverse-proxy 502 page".into()),
        )
        .unwrap();
    {
        let st = drip_store.read_arc().unwrap();
        let soft404_out = EndpointRoleOutcome {
            status: Some(200),
            signal: EndpointSignal::Soft404,
            request_count: 1,
            on_wire: true,
            last_body_len: 1200,
            same_outcome_streak: 0,
            first_seen_revision: 1,
            last_seen_revision: 1,
            last_seen_at_ms: 0,
            artifact_hash: None,
            last_business_code: None,
            last_content_type: None,
            last_envelope_deny_hint: false,
            last_physical_verdict: None,
        };
        assert!(
            !crate::stall_guard::is_meaningful_endpoint_outcome(&st, &origin, &soft404_out),
            "Soft404 must not count as meaningful endpoint progress"
        );
        let calibrated_fault_out = EndpointRoleOutcome {
            status: Some(502),
            signal: EndpointSignal::ServerError,
            request_count: 1,
            on_wire: true,
            last_body_len: 520,
            same_outcome_streak: 0,
            first_seen_revision: 1,
            last_seen_revision: 1,
            last_seen_at_ms: 0,
            artifact_hash: None,
            last_business_code: None,
            last_content_type: None,
            last_envelope_deny_hint: false,
            last_physical_verdict: None,
        };
        assert!(
            !crate::stall_guard::is_meaningful_endpoint_outcome(
                &st,
                &origin,
                &calibrated_fault_out
            ),
            "Calibrated uniform OriginFaultSignature must not count as meaningful progress"
        );
    }

    let (drip_tx, _) = broadcast::channel(128);
    let drip_broker = RuntimeBroker::new(drip_store.clone(), ApprovalHub::new(), drip_tx).unwrap();
    let drip_exec = ToolExecutor::new(drip_broker.clone(), McpRegistry::new());
    // Warm two baseline 404 endpoints outside any intent so each subsequent attempt adds only 1 new 404 path.
    for warm in ["/warm-404-a", "/warm-404-b"] {
        let _ = drip_exec
            .execute(
                &ToolContext {
                    actor: ActorRole::Worker,
                    actor_id: "warmup".into(),
                    active_intent_id: None,
                    ..Default::default()
                },
                "http_request",
                json!({ "method": "GET", "url": format!("{origin}{warm}") }),
            )
            .await;
    }
    // Run 6 micro-drip 404 attempts + 1 open victim intent to be parked.
    for idx in 1..=7 {
        drip_store
            .upsert_intent(
                ActorRole::Strategist,
                "strat-1",
                Intent {
                    id: format!("int-drip-{idx}"),
                    title: format!("Micro-drip crawl {idx}"),
                    description: "Probe unreferenced routes".into(),
                    kind: IntentKind::Explore,
                    target: Some(origin.clone()),
                    priority: 50,
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .unwrap();
    }
    for idx in 1..=6 {
        let intent_id = format!("int-drip-{idx}");
        let rev = drip_store.current_revision();
        let claimed_st = drip_store
            .claim_intent(rev, &intent_id, "worker-1", 60_000)
            .unwrap();
        assert_eq!(claimed_st.intents[&intent_id].status, IntentStatus::Claimed);
        let ctx = ToolContext {
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            active_intent_id: Some(intent_id.clone()),
            ..Default::default()
        };
        for path in [
            "/warm-404-a".to_string(),
            "/warm-404-b".to_string(),
            format!("/drip-unique-{idx}"),
        ] {
            let _ = drip_exec
                .execute(
                    &ctx,
                    "http_request",
                    json!({ "method": "GET", "url": format!("{origin}{path}") }),
                )
                .await;
        }
        let mut done_i = drip_store.read_arc().unwrap().intents[&intent_id].clone();
        done_i.status = IntentStatus::Completed;
        done_i.claimed_by = None;
        done_i.lease_expires_at_ms = None;
        drip_store
            .upsert_intent(ActorRole::Worker, "worker-1", done_i)
            .unwrap();
        if idx == 5 {
            assert_eq!(
                crate::stall_guard::pre_trip_stall_streak(&drip_broker),
                Some(5),
                "At 5 consecutive low-value 404 drip attempts, pre_trip_stall_streak must surface Some(5) for E5-Meta!"
            );
        }
    }
    let mut guard_cache = crate::stall_guard::GuardCache::default();
    let verdict = crate::stall_guard::guard_before_claim(&drip_broker, &mut guard_cache);
    assert_eq!(
        verdict,
        crate::stall_guard::GuardAction::Tripped,
        "6 consecutive 1-endpoint-404 drip attempts with zero security progress must trip StallGuard!"
    );
    assert!(crate::stall_guard::is_guard_parked(
        &drip_store.read_arc().unwrap().intents["int-drip-7"]
    ));
    assert_eq!(
        drip_store.overview().unwrap().execution_phase,
        CaseExecutionPhase::Stalled
    );

    // =========================================================================
    // 4. End-to-End `MissionEngine` `E8:coverage_sweep` -> `E8:completed` gate
    // =========================================================================
    let e8_dir = temp.path().join("case-105-e8");
    let e8_store = CaseStore::new(&e8_dir);
    e8_store
        .open_case(
            "case-105-e8",
            "Verify E8 coverage sweep of unprobed DELETE endpoint and automatic Case completion banner",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (e8_tx, _) = broadcast::channel(128);
    let e8_broker = RuntimeBroker::new(e8_store.clone(), ApprovalHub::new(), e8_tx).unwrap();

    struct E8CoverageProvider {
        origin: String,
        seed_turns: AtomicUsize,
        sweep_turns: AtomicUsize,
        saw_sweep_intent: AtomicBool,
    }

    #[async_trait::async_trait]
    impl LlmProvider for E8CoverageProvider {
        fn provider_name(&self) -> &str {
            "mock-105-e8"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            // Strategist (`E5:metacognitive_pivot`): finish cleanly without spawning duplicate intents.
            if !req.system.contains("Veteran Specialist") {
                return Ok(LlmResponse {
                    text: "Surface clean; deferring final verification to completion gate.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let first_user = req
                .messages
                .first()
                .and_then(|m| match m {
                    LlmMessage::User { content } => Some(content.as_str()),
                    _ => None,
                })
                .unwrap_or("");
            let is_sweep = first_user.contains("int-completion-sweep-1")
                || first_user.contains("Final coverage-gate verification sweep");
            if !is_sweep {
                let step = self.seed_turns.fetch_add(1, Ordering::SeqCst);
                if step == 0 {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "seed-probe".into(),
                            name: "web_surface_probe".into(),
                            arguments: json!({ "origin": self.origin }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                if step == 1 {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "seed-done".into(),
                            name: "complete_intent".into(),
                            arguments: json!({
                                "outcome": "completed",
                                "summary": "Harvested SPA JS routes; initial recon done"
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: "Initial seed done.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            self.saw_sweep_intent.store(true, Ordering::SeqCst);
            let step = self.sweep_turns.fetch_add(1, Ordering::SeqCst);
            if step == 0 {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "sweep-patch".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "PATCH",
                            "url": format!("{}/api/v1/webhooks", self.origin),
                            "body": r#"{"enabled":false}"#
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if step == 1 {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "sweep-done".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "outcome": "completed",
                            "summary": "Verified PATCH /api/v1/webhooks enforces 403 Forbidden"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            Ok(LlmResponse {
                text: "Coverage sweep settled.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let e8_prov = Arc::new(E8CoverageProvider {
        origin: origin.clone(),
        seed_turns: AtomicUsize::new(0),
        sweep_turns: AtomicUsize::new(0),
        saw_sweep_intent: AtomicBool::new(false),
    });
    let mut cfg = MissionConfig::with_single_provider(
        Arc::clone(&e8_prov) as Arc<dyn LlmProvider>,
        "mock-105-model",
    );
    cfg.enable_swarm = true;
    cfg.enable_strategist = true;
    cfg.max_worker_turns_per_intent = 8;

    let handle = MissionEngine::start(e8_broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();
    let settled = wait_until(Duration::from_secs(15), || {
        e8_store.read_arc().is_ok_and(|s| {
            s.notes.contains_key(COMPLETION_GATE_SETTLED_NOTE_ID)
                && s.completion_audit().phase == CaseExecutionPhase::Completed
        })
    })
    .await;
    handle.stop_and_wait(Duration::from_secs(2)).await;
    tgt_srv.abort();

    assert!(
        settled,
        "MissionEngine did not reach E8 Completed gate! overview={:?}",
        e8_store.overview()
    );
    assert!(
        e8_prov.saw_sweep_intent.load(Ordering::SeqCst),
        "E8 must seed `int-completion-sweep-1` when `PATCH /api/v1/webhooks` was discovered in JS but never probed on-wire!"
    );
    let final_st = e8_store.read_arc().unwrap();
    let sweep_intent = final_st
        .intents
        .get("int-completion-sweep-1")
        .expect("int-completion-sweep-1 must exist in ledger");
    assert_eq!(sweep_intent.status, IntentStatus::Completed);
    assert_eq!(sweep_intent.escalation_tier, 2);
    assert!(
        final_st
            .chat_messages
            .iter()
            .any(|m| m.content.contains("案件自动完测结案审计")),
        "E8:completed must emit the Chinese Case completion audit banner in chat_messages!"
    );
    let final_ov = e8_store.overview().unwrap();
    assert_eq!(final_ov.execution_phase, CaseExecutionPhase::Completed);
    assert!(final_ov.completion_audit.is_coverage_satisfied);
}

#[tokio::test]
async fn issue_106_v4_5_truth_gate_3_six_loopholes_e8_honest_convergence_critic_and_tactical_phases()
 {
    use crate::engine::{AblationSwitches, TieredModels, run_tier0_seed_with_options};
    use holmes_kernel::{
        ActorRole, BoundaryPolicy, COMPLETION_GATE_SETTLED_NOTE_ID, CaseExecutionPhase, Goal,
        GoalStatus, IntentStatus, PARTIAL_COMPLETION_GATE_NOTE_ID, TacticalPhase, TargetSpec,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Spin up a local target serving multiple surfaces (200 owner, 405 method-not-allowed,
    // 401 outer auth gate, 403 business deny, and an unprobed write route advertised in JS).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let req_lc = req.to_ascii_lowercase();
                let mut parts = req.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_path = parts.next().unwrap_or("/");
                let p = raw_path.split('?').next().unwrap_or("/");
                let is_owner = req_lc.contains("bearer tok-owner");
                let (status_line, ct, body) = if p == "/" || p == "/index.html" {
                    (
                        "200 OK",
                        "text/html",
                        r#"<html><script src="/app.js"></script><body>v4.5</body></html>"#,
                    )
                } else if p == "/app.js" {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"fetch('/api/v1/webhooks', { method: 'PATCH' });"#,
                    )
                } else if p == "/api/a" {
                    if method.eq_ignore_ascii_case("POST") {
                        (
                            "405 Method Not Allowed",
                            "application/json",
                            r#"{"error":"POST not supported"}"#,
                        )
                    } else {
                        ("200 OK", "application/json", r#"{"ok":true,"items":[]}"#)
                    }
                } else if p == "/api/outer-401" {
                    (
                        "401 Unauthorized",
                        "application/json",
                        r#"{"error":"expired token"}"#,
                    )
                } else if p == "/api/v1/orders/900" {
                    if is_owner {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"ok":true,"id":900,"owner":"owner"}"#,
                        )
                    } else {
                        (
                            "403 Forbidden",
                            "application/json",
                            r#"{"error":"not order owner"}"#,
                        )
                    }
                } else {
                    (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not found"}"#,
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let case_dir = tmp.path().join("case-106-gates");
    let store = CaseStore::new(&case_dir);
    let policy = BoundaryPolicy::authorized_assessment_default();
    store
        .open_case(
            "case-106-gates",
            "Holmes v4.5 Truth Gate #3 & TacticalPhase verification",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy.clone(),
        )
        .unwrap();
    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    std::fs::create_dir_all(case_dir.join("workspace")).unwrap();
    std::fs::write(
        case_dir.join("workspace/auth_profiles.json"),
        serde_json::to_string_pretty(&json!({
            "owner_role": { "headers": { "Authorization": "Bearer tok-owner" } },
            "attacker_role": { "headers": { "Authorization": "Bearer tok-attacker" } }
        }))
        .unwrap(),
    )
    .unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::all_on());

    // =========================================================================
    // 1. `int-seed-recon-*` seeding, `upsert_intent` terminal-status block, &
    //    untouched `complete_intent` block (Assertions 1 & 12)
    // =========================================================================
    run_tier0_seed_with_options(&broker, true).unwrap();
    let st0 = store.read_arc().unwrap();
    let seed_recon = st0
        .intents
        .get("int-seed-recon-1")
        .expect("split_web_recon must seed int-seed-recon-1");
    assert_eq!(
        seed_recon.tactical_phase,
        TacticalPhase::Phase1ReconAndKeyUnlock
    );

    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // Strategist & Lead forbidden from setting `completed` / `exhausted` via `upsert_intent`.
    for (ctx, status_str) in [(&strat_ctx, "completed"), (&lead_ctx, "exhausted")] {
        let bad = exec
            .execute(
                ctx,
                "upsert_intent",
                json!({
                    "id": "int-seed-recon-1",
                    "title": "Bypass attempt",
                    "description": "Try closing without probes",
                    "status": status_str
                }),
            )
            .await;
        assert!(
            bad.is_error,
            "upsert_intent(status={status_str}) must be rejected under falsification_gate: {}",
            bad.content
        );
    }

    // Lead calling `complete_intent` without `verdict` or with fake `Narrowed` on untouched intent is rejected!
    let no_verdict = exec
        .execute(
            &lead_ctx,
            "complete_intent",
            json!({
                "id": "int-seed-recon-1",
                "outcome": "completed",
                "summary": "Unverified close"
            }),
        )
        .await;
    assert!(no_verdict.is_error, "{}", no_verdict.content);

    // =========================================================================
    // 2. `record_dead_end` Opaque block & `(origin, path_template, method)` Pruned
    //    + 11-area `record_risk_coverage` enforcement (Assertion 3)
    // =========================================================================
    for (id, title, target) in [
        (
            "int-post-a",
            "Probe POST /api/a mutation",
            format!("{origin}/api/a"),
        ),
        (
            "int-get-a",
            "Probe GET /api/a query",
            format!("{origin}/api/a"),
        ),
        (
            "int-post-b",
            "Probe POST /api/b mutation",
            format!("{origin}/api/b"),
        ),
    ] {
        let r = exec
            .execute(
                &strat_ctx,
                "upsert_intent",
                json!({
                    "id": id,
                    "title": title,
                    "description": format!("Execute {title}"),
                    "target": target,
                    "risk_area": "business_logic",
                    "status": "open"
                }),
            )
            .await;
        assert!(!r.is_error, "{}", r.content);
    }

    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-seed-recon-1".into()),
        ..Default::default()
    };
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-seed-recon-1",
            "worker-1",
            120_000,
        )
        .unwrap();

    // Probe `/api/outer-401` (401 Opaque) and `POST /api/a` (405 Method Not Allowed).
    let r_401 = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/outer-401") }),
        )
        .await;
    let hash_401 =
        serde_json::from_str::<serde_json::Value>(&r_401.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();

    // `record_risk_coverage` on non-idor_bac (`sqli`) with 401 Opaque artifact MUST be rejected!
    let bad_cov = exec
        .execute(
            &worker_ctx,
            "record_risk_coverage",
            json!({
                "surface_key": format!("{origin}/api/outer-401"),
                "risk_area": "sqli",
                "outcome": "no_issue_observed",
                "reason": "Got 401 so SQLi not observed",
                "artifact_hashes": [&hash_401]
            }),
        )
        .await;
    assert!(
        bad_cov.is_error,
        "401 Opaque artifact must be rejected for sqli NoIssueObserved: {}",
        bad_cov.content
    );

    // `record_dead_end` with 401 Opaque artifact prunes 0 intents!
    let de_401 = exec
        .execute(
            &worker_ctx,
            "record_dead_end",
            json!({
                "target": format!("{origin}/api/a"),
                "fingerprint": "POST /api/a",
                "reason": "Blocked by 401 outer auth wall",
                "artifact_hashes": [&hash_401]
            }),
        )
        .await;
    assert!(!de_401.is_error, "{}", de_401.content);
    assert_eq!(
        store.read_arc().unwrap().intents["int-post-a"].status,
        IntentStatus::Open
    );

    // `record_dead_end` citing `POST /api/a` (405) while claiming `/api/b` in text
    // prunes ONLY `int-post-a` as `Pruned` (not `Completed`!), keeping `int-get-a` & `int-post-b` `Open`!
    let r_405 = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "POST", "url": format!("{origin}/api/a"), "body": "{}" }),
        )
        .await;
    let hash_405 =
        serde_json::from_str::<serde_json::Value>(&r_405.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();

    let settled_before_prune = store
        .read_arc()
        .unwrap()
        .completion_audit()
        .settled_intents_count;
    let de_405 = exec
        .execute(
            &worker_ctx,
            "record_dead_end",
            json!({
                "target": format!("{origin}/api/b"),
                "fingerprint": "POST /api/b /api/a",
                "reason": "POST /api/a returned 405 Method Not Allowed",
                "artifact_hashes": [&hash_405]
            }),
        )
        .await;
    assert!(!de_405.is_error, "{}", de_405.content);
    let st_after_de = store.read_arc().unwrap();
    assert_eq!(
        st_after_de.intents["int-post-a"].status,
        IntentStatus::Pruned
    );
    assert_eq!(st_after_de.intents["int-get-a"].status, IntentStatus::Open);
    assert_eq!(st_after_de.intents["int-post-b"].status, IntentStatus::Open);
    assert_eq!(
        st_after_de.completion_audit().settled_intents_count,
        settled_before_prune,
        "Pruned intents must never inflate settled_intents_count"
    );

    // =========================================================================
    // 3. `ReconMapped` & `Opaque` excluded from semantic dedup + repeated `Narrowed`
    //    zero-stale-cascade + `seam_depth` & `opaque_pivots` budgets (Assertions 6 & 9)
    // =========================================================================
    let recon_ok = exec
        .execute(
            &worker_ctx,
            "complete_intent",
            json!({
                "id": "int-seed-recon-1",
                "verdict": {
                    "kind": "recon_mapped",
                    "surface_artifact_hashes": [&hash_405],
                    "summary": "Initial surface mapped"
                }
            }),
        )
        .await;
    assert!(!recon_ok.is_error, "{}", recon_ok.content);

    // Settle two `Opaque` intents on `/api/outer-401`: 3rd `upsert_intent` on `/api/outer-401` must hit opaque pivot cap & record `DeferredDirection`!
    for idx in 1..=2 {
        let oid = format!("int-opq-{idx}");
        let up = exec
            .execute(
                &strat_ctx,
                "upsert_intent",
                json!({
                    "id": &oid,
                    "title": format!("Probe /api/outer-401 attempt {idx}"),
                    "description": "Test auth wall",
                    "target": format!("{origin}/api/outer-401"),
                    "risk_area": "idor_bac",
                    "status": "open"
                }),
            )
            .await;
        assert!(!up.is_error, "{}", up.content);
        store
            .claim_intent(
                store.read_arc().unwrap().revision,
                &oid,
                "worker-1",
                120_000,
            )
            .unwrap();
        let w_ctx = ToolContext {
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            active_intent_id: Some(oid.clone()),
            ..Default::default()
        };
        let opq_done = exec
            .execute(
                &w_ctx,
                "complete_intent",
                json!({
                    "id": &oid,
                    "verdict": {
                        "kind": "opaque",
                        "blocker": "auth401_expired",
                        "raw_hashes": [&hash_401],
                        "pivot_plan": "Need valid token for /api/outer-401"
                    }
                }),
            )
            .await;
        assert!(!opq_done.is_error, "{}", opq_done.content);
    }
    let third_opq = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-opq-3",
                "title": "Blind retry 3 on /api/outer-401",
                "description": "Retry again",
                "target": format!("{origin}/api/outer-401"),
                "risk_area": "idor_bac",
                "status": "open"
            }),
        )
        .await;
    assert!(
        third_opq.is_error,
        "3rd blind retry after 2 non-transient Opaque verdicts must be blocked: {}",
        third_opq.content
    );
    assert!(
        !store.read_arc().unwrap().deferred_directions.is_empty(),
        "Exceeding max_opaque_pivots_per_surface must persist a DeferredDirection"
    );

    // `max_seam_depth = 2`: parent (0) -> child1 (1) -> child2 (2) succeeds; child3 (3) rejected!
    for (cid, pid, expect_err) in [
        ("int-seam-1", "int-seed-recon-1", false),
        ("int-seam-2", "int-seam-1", false),
        ("int-seam-3", "int-seam-2", true),
    ] {
        let res = exec
            .execute(
                &strat_ctx,
                "upsert_intent",
                json!({
                    "id": cid,
                    "parent_intent_id": pid,
                    "title": format!("Follow seam {cid}"),
                    "description": "Explore guard seam",
                    "target": format!("{origin}/api/v1/orders/900"),
                    "risk_area": "idor_bac",
                    "status": "open"
                }),
            )
            .await;
        assert_eq!(res.is_error, expect_err, "cid={cid}: {}", res.content);
    }

    // Valid `Narrowed` on `/api/v1/orders/900` (`owner_role` 200 vs `attacker_role` 403) leaves `stale_references()` empty and populates `verified_guard_mechanisms`!
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-seam-1",
            "worker-1",
            120_000,
        )
        .unwrap();
    let w_seam = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-seam-1".into()),
        ..Default::default()
    };
    let own_200 = exec
        .execute(
            &w_seam,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/v1/orders/900"),
                "auth_profile": "owner_role"
            }),
        )
        .await;
    let own_hash =
        serde_json::from_str::<serde_json::Value>(&own_200.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let atk_403 = exec
        .execute(
            &w_seam,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/v1/orders/900"),
                "auth_profile": "attacker_role"
            }),
        )
        .await;
    let atk_hash =
        serde_json::from_str::<serde_json::Value>(&atk_403.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let nar_ok = exec
        .execute(
            &w_seam,
            "complete_intent",
            json!({
                "id": "int-seam-1",
                "domain_cell": "cell:orders",
                "risk_area": "idor_bac",
                "verdict": {
                    "kind": "narrowed",
                    "guard_evidence_hashes": [&atk_hash],
                    "owner_control_artifact_hash": &own_hash,
                    "inferred_guard_mechanism": "Order ownership check compares JWT sub against order.owner_id",
                    "open_seams": ["Check batch export endpoint"]
                }
            }),
        )
        .await;
    assert!(!nar_ok.is_error, "{}", nar_ok.content);
    let st_nar = store.read_arc().unwrap();
    assert!(
        st_nar.stale_references().is_empty(),
        "Narrowed must not trigger Assumption version-bump stale_references!"
    );
    let lens = store
        .scoped_lens(&format!("{origin}/api/v1/orders/900"))
        .unwrap();
    assert!(
        lens.verified_guard_mechanisms
            .iter()
            .any(|g| g.contains("JWT sub")),
        "ScopedContextLens must dynamically project verified guard mechanisms: {:?}",
        lens.verified_guard_mechanisms
    );

    // =========================================================================
    // 4. `TacticalPhase` lexicographic order & `Goal.created_by_role` anti-self-grant (Assertion 12)
    // =========================================================================
    let goal_strat = exec
        .execute(
            &strat_ctx,
            "upsert_goal",
            json!({
                "id": "goal-strat-self",
                "title": "Strategist self-created goal",
                "priority": 350,
                "status": "open"
            }),
        )
        .await;
    assert!(!goal_strat.is_error, "{}", goal_strat.content);
    let cors_p3 = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-phase3-cors",
                "title": "Check CORS header reflection",
                "description": "Passive CORS misconfiguration hygiene check",
                "target": origin.clone(),
                "risk_area": "cors_misconfig",
                "goal_id": "goal-strat-self",
                "priority": 350,
                "status": "open"
            }),
        )
        .await;
    assert!(!cors_p3.is_error, "{}", cors_p3.content);
    let ssrf_p2 = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-phase2-ssrf",
                "title": "Test unauthenticated SSRF webhook fetch",
                "description": "Server-side URL fetch sink probe",
                "target": format!("{origin}/api/v1/webhooks"),
                "risk_area": "ssrf",
                "priority": 40,
                "status": "open"
            }),
        )
        .await;
    assert!(!ssrf_p2.is_error, "{}", ssrf_p2.content);
    let st_phase = store.read_arc().unwrap();
    assert!(
        st_phase.intents["int-phase3-cors"].priority <= 110,
        "Strategist-created Goal must NOT exempt priority clamping!"
    );
    let ordered_ids: Vec<&str> = st_phase
        .next_claimable_intents("worker-2", 1_000, 10)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    let pos_ssrf = ordered_ids
        .iter()
        .position(|&id| id == "int-phase2-ssrf")
        .unwrap();
    let pos_cors = ordered_ids
        .iter()
        .position(|&id| id == "int-phase3-cors")
        .unwrap();
    assert!(
        pos_ssrf < pos_cors,
        "Phase2 SSRF (prio 40) MUST strictly precede Phase3 CORS (clamped from 350): {ordered_ids:?}"
    );

    // Operator/Lead Goal DOES grant P0 cross-phase preemption:
    store
        .upsert_goal(
            ActorRole::Operator,
            "op-1",
            Goal {
                id: "goal-op-p0".into(),
                parent_id: None,
                title: "Operator urgent CORS check".into(),
                target: Some(origin.clone()),
                status: GoalStatus::Open,
                assigned_to: None,
                priority: 350,
                created_by_role: Some(ActorRole::Operator),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let cors_op = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-phase3-op-p0",
                "title": "Operator P0 CORS check",
                "description": "Operator-mandated check",
                "target": origin.clone(),
                "risk_area": "cors_misconfig",
                "goal_id": "goal-op-p0",
                "priority": 350,
                "status": "open"
            }),
        )
        .await;
    assert!(!cors_op.is_error, "{}", cors_op.content);
    let top_claim = store
        .read_arc()
        .unwrap()
        .next_claimable_intents("worker-2", 1_000, 1)[0]
        .id
        .clone();
    assert_eq!(top_claim, "int-phase3-op-p0");

    // =========================================================================
    // 5. End-to-End `MissionEngine` under `AblationSwitches::all_on()`:
    //    - Plain-text Worker exit -> Tier-1 capability escalation (`fast_settlement_only == false`) -> Tier-2 `Exhausted` (NEVER `Completed`) (Assertion 2, `G-03`)
    //    - Remaining write debt (`PATCH /api/v1/webhooks`) -> `PARTIAL_COMPLETION_GATE_NOTE_ID` & `NeedsOperatorReview` (NEVER `Completed` banner!) (Assertion 8)
    // =========================================================================
    struct PlainTextExhaustProvider {
        origin: String,
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl LlmProvider for PlainTextExhaustProvider {
        fn provider_name(&self) -> &str {
            "plain-text-exhaust-mock"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            if req.system.contains("FalsificationCritic") {
                return Ok(LlmResponse {
                    text: r#"{"rejections":[]}"#.into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if !req.system.contains("Veteran Specialist") {
                return Ok(LlmResponse {
                    text: "No additional intents from strategist.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let c = self.calls.fetch_add(1, Ordering::SeqCst);
            if c == 0 {
                // First turn: run web_surface_probe (which discovers `PATCH /api/v1/webhooks` in `/app.js`!)
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "probe-1".into(),
                        name: "web_surface_probe".into(),
                        arguments: json!({ "origin": self.origin }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            // All subsequent turns (Active, Settlement, Tier-2 fast settlement, and E8 sweep): return plain text ONLY without `complete_intent`!
            Ok(LlmResponse {
                text: "I checked it and everything looks fine.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let exhaust_dir = tmp.path().join("case-106-exhaust");
    let exhaust_store = CaseStore::new(&exhaust_dir);
    exhaust_store
        .open_case(
            "case-106-exhaust",
            "Verify plain-text exit never settles Completed and residual debt lands NeedsOperatorReview",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy.clone(),
        )
        .unwrap();
    let (ex_tx, _) = broadcast::channel(64);
    let exhaust_broker =
        RuntimeBroker::new(exhaust_store.clone(), ApprovalHub::new(), ex_tx).unwrap();
    let prov_ex: Arc<dyn LlmProvider> = Arc::new(PlainTextExhaustProvider {
        origin: origin.clone(),
        calls: AtomicUsize::new(0),
    });
    let cfg_ex = MissionConfig {
        models: TieredModels {
            strong_provider: Arc::clone(&prov_ex),
            strong_model: "strong-v45".into(),
            fast_provider: Arc::clone(&prov_ex),
            fast_model: "fast-v45".into(),
            verifier_model_label: Some("strong-v45".into()),
        },
        mission_mode: None,
        enable_swarm: true,
        enable_strategist: true,
        enable_proxy: false,
        strategist_cadence_revisions: 36,
        max_lead_turns_per_message: 10,
        max_worker_turns_per_intent: 6,
        auto_verify_findings: false,
        initial_prompt: None,
        system_prompt_appendix: None,
        extra_tools: Vec::new(),
        ablation: AblationSwitches::all_on(),
        web_intel: None,
        disable_trace_rotation: true,
        workstream_stall_notify_ms: crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
    };
    let h_ex = MissionEngine::start(exhaust_broker, McpRegistry::new(), cfg_ex)
        .await
        .unwrap();
    let converged_partial = wait_until(Duration::from_secs(15), || {
        exhaust_store.read_arc().is_ok_and(|s| {
            s.notes.contains_key(PARTIAL_COMPLETION_GATE_NOTE_ID)
                && s.completion_audit().phase == CaseExecutionPhase::NeedsOperatorReview
        })
    })
    .await;
    h_ex.stop_and_wait(Duration::from_secs(2)).await;

    let st_ex = exhaust_store.read_arc().unwrap();
    assert!(
        converged_partial,
        "MissionEngine with unprobed write debt + plain-text exits must land NeedsOperatorReview! audit={:?} intents={:?}",
        st_ex.completion_audit(),
        st_ex
            .intents
            .iter()
            .map(|(k, v)| (k, v.status, v.escalation_tier, v.fast_settlement_only))
            .collect::<Vec<_>>()
    );
    let seed_ex = &st_ex.intents["int-seed-recon-1"];
    assert_eq!(
        seed_ex.status,
        IntentStatus::Exhausted,
        "Plain-text Worker exit must escalate Tier-1 -> Tier-2 and land Exhausted, NEVER Completed!"
    );
    assert_eq!(seed_ex.escalation_tier, 2);
    assert!(
        !seed_ex.fast_settlement_only,
        "G-03: Tier-1 -> Tier-2 capability escalation must preserve fast_settlement_only == false!"
    );
    assert!(
        !st_ex.notes.contains_key(COMPLETION_GATE_SETTLED_NOTE_ID),
        "COMPLETION_GATE_SETTLED_NOTE_ID must NOT be stamped when write debt remains!"
    );
    assert!(
        !st_ex
            .chat_messages
            .iter()
            .any(|m| m.content.contains("案件自动完测结案审计")),
        "Fortified completion banner must NEVER be emitted when debt remains!"
    );
    assert!(
        st_ex
            .chat_messages
            .iter()
            .any(|m| m.content.contains("案件阶段性收敛")),
        "Partial convergence banner must be emitted!"
    );

    // =========================================================================
    // 6. End-to-End `E8 FalsificationCritic` 1x invalid-critique retry & counter-probe (Assertion 10)
    // =========================================================================
    struct CriticRetryProvider {
        origin: String,
        worker_step: AtomicUsize,
        critic_calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl LlmProvider for CriticRetryProvider {
        fn provider_name(&self) -> &str {
            "critic-retry-mock"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            if req.system.contains("FalsificationCritic") {
                let cc = self.critic_calls.fetch_add(1, Ordering::SeqCst);
                if cc == 0 {
                    // Attempt 1: invalid critique missing real `artifact_hash` -> must trigger 1x correction retry!
                    return Ok(LlmResponse {
                        text: r#"{"rejections":[{"intent_id":"int-seed-1","artifact_hash":"0000","reason":"vague","counter_probe":""}]}"#.into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                // Attempt 2 (retry): extract real 64-hex artifact_hash from packet and issue valid counter_probe,
                // OR on subsequent cycle approve `{"rejections":[]}`!
                if cc == 1 {
                    let user_txt = req
                        .messages
                        .iter()
                        .filter_map(|m| match m {
                            LlmMessage::User { content } => Some(content.as_str()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let real_hash = user_txt
                        .split('"')
                        .find(|tok| tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
                        .unwrap_or("")
                        .to_string();
                    return Ok(LlmResponse {
                        text: json!({
                            "rejections": [{
                                "intent_id": "int-seed-1",
                                "artifact_hash": real_hash,
                                "reason": "Verify GET /api/a under owner_role as well",
                                "counter_probe": format!("GET {}/api/a with owner_role", self.origin)
                            }]
                        })
                        .to_string(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: r#"{"rejections":[]}"#.into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            if !req.system.contains("Veteran Specialist") {
                return Ok(LlmResponse {
                    text: "Deferring to E8 FalsificationCritic.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // Worker execution: probe `GET /api/a`, settle `Narrowed`, then exit cleanly with text.
            let settled_ok = req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::ToolResult {
                        name,
                        is_error: false,
                        ..
                    } if name == "complete_intent"
                )
            });
            if settled_ok {
                return Ok(LlmResponse {
                    text: "Intent settled with Narrowed verdict.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let has_tool_res = req.messages.iter().rev().find_map(|m| match m {
                LlmMessage::ToolResult { name, content, .. } if name == "http_request" => {
                    serde_json::from_str::<serde_json::Value>(content)
                        .ok()
                        .and_then(|v| v["artifact_hash"].as_str().map(ToOwned::to_owned))
                }
                _ => None,
            });
            let _ = self.worker_step.fetch_add(1, Ordering::SeqCst);
            if let Some(h) = has_tool_res {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "settle-nar".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "risk_area": "business_logic",
                            "verdict": {
                                "kind": "narrowed",
                                "guard_evidence_hashes": [h],
                                "inferred_guard_mechanism": "GET /api/a returns empty read-only list"
                            }
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            Ok(LlmResponse {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "req-a".into(),
                    name: "http_request".into(),
                    arguments: json!({ "method": "GET", "url": format!("{}/api/a", self.origin) }),
                }],
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let critic_dir = tmp.path().join("case-106-critic-e2e");
    let critic_store = CaseStore::new(&critic_dir);
    critic_store
        .open_case(
            "case-106-critic-e2e",
            "Verify E8 FalsificationCritic 1x retry and counter-probe spawn",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();
    let critic_prov = Arc::new(CriticRetryProvider {
        origin: origin.clone(),
        worker_step: AtomicUsize::new(0),
        critic_calls: AtomicUsize::new(0),
    });
    let critic_llm: Arc<dyn LlmProvider> = critic_prov.clone();
    let mut cfg_cr = MissionConfig::with_single_provider(critic_llm, "critic-v45");
    cfg_cr.enable_strategist = true;
    cfg_cr.auto_verify_findings = false;
    cfg_cr.ablation = AblationSwitches {
        tactical_priority: false,
        ..AblationSwitches::all_on()
    };

    let (cr_tx, _) = broadcast::channel(64);
    let h_cr = MissionEngine::start(
        RuntimeBroker::new(critic_store.clone(), ApprovalHub::new(), cr_tx).unwrap(),
        McpRegistry::new(),
        cfg_cr,
    )
    .await
    .unwrap();
    let done_cr = wait_until(Duration::from_secs(15), || {
        critic_store.read_arc().is_ok_and(|s| {
            s.notes.contains_key(COMPLETION_GATE_SETTLED_NOTE_ID)
                && s.completion_audit().phase == CaseExecutionPhase::Completed
        })
    })
    .await;
    h_cr.stop_and_wait(Duration::from_secs(2)).await;
    srv.abort();

    let st_cr = critic_store.read_arc().unwrap();
    assert!(
        done_cr,
        "Critic counter-probe should settle and reach Completed! audit={:?} intents={:?}",
        st_cr.completion_audit(),
        st_cr.intents.keys().collect::<Vec<_>>()
    );
    assert!(
        critic_prov.critic_calls.load(Ordering::SeqCst) >= 2,
        "Malformed first critique must trigger 1x correction retry!"
    );
    assert!(
        st_cr
            .intents
            .keys()
            .any(|id| id.starts_with("int-critic-reprobe-")),
        "Valid critic rejection on retry must spawn int-critic-reprobe-* follow-up intent!"
    );
}

#[tokio::test]
async fn issue_107_directed_mode_skips_blind_seed_and_enforces_e8_falsification_gate() {
    use crate::engine::AblationSwitches;
    use holmes_kernel::{
        BoundaryPolicy, COMPLETION_GATE_SETTLED_NOTE_ID, CaseExecutionPhase, IntentStatus,
        MissionMode, TargetSpec,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Mock target where `/` + `/app.js` advertise unrequested passive write routes
    // (`PATCH /api/v1/unrequested-webhooks`, `POST /api/v1/unrequested-import`), while
    // `POST /api/v1/target-op` is the Operator/Lead-assigned directed strike endpoint.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut parts = req.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_path = parts.next().unwrap_or("/");
                let p = raw_path.split('?').next().unwrap_or("/");
                let (status_line, ct, body) = if p == "/" || p == "/index.html" {
                    (
                        "200 OK",
                        "text/html",
                        r#"<html><script src="/app.js"></script><body>directed-107</body></html>"#,
                    )
                } else if p == "/app.js" {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"fetch('/api/v1/unrequested-webhooks', { method: 'PATCH' }); fetch('/api/v1/unrequested-import', { method: 'POST' });"#,
                    )
                } else if p == "/api/v1/target-op" && method.eq_ignore_ascii_case("POST") {
                    if req.to_ascii_lowercase().contains("x-probe-phase: baseline") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"ok":true,"tenant_id":"self"}"#,
                        )
                    } else {
                        (
                            "403 Forbidden",
                            "application/json",
                            r#"{"ok":false,"error":"tenant_guard_enforced","code":"TENANT_MISMATCH"}"#,
                        )
                    }
                } else {
                    (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not found"}"#,
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    struct DirectedStrikeProvider {
        origin: String,
        critic_calls: AtomicUsize,
        strategist_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl LlmProvider for DirectedStrikeProvider {
        fn provider_name(&self) -> &str {
            "directed-strike-107-mock"
        }

        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            if req
                .system
                .starts_with("You are Holmes v4.5 FalsificationCritic")
            {
                self.critic_calls.fetch_add(1, Ordering::SeqCst);
                return Ok(LlmResponse {
                    text: r#"{"rejections":[]}"#.into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if req
                .system
                .starts_with("You are Holmes v4 Full-Spectrum Security Strategist")
            {
                self.strategist_calls.fetch_add(1, Ordering::SeqCst);
                return Ok(LlmResponse {
                    text: "Unexpected strategist call in Directed mode.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if req
                .system
                .starts_with("You are Holmes v4 Lead Investigator")
            {
                // Supervisor Lead: dispatch ONLY the explicit `/api/v1/target-op` intent!
                let dispatched = req.messages.iter().any(|m| {
                    matches!(
                        m,
                        LlmMessage::ToolResult {
                            name,
                            is_error: false,
                            ..
                        } if name == "upsert_intent"
                    )
                });
                if dispatched {
                    return Ok(LlmResponse {
                        text: "Dispatched directed strike intent `int-directed-target-op` to Worker pool."
                            .into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "lead-upsert-107".into(),
                        name: "upsert_intent".into(),
                        arguments: json!({
                            "id": "int-directed-target-op",
                            "title": "Verify tenant authorization guard on POST /api/v1/target-op",
                            "description": format!(
                                "[Single Mandate] Probe POST {}/api/v1/target-op and settle with on-wire evidence.",
                                self.origin
                            ),
                            "kind": "deep_dive",
                            "target": format!("{}/api/v1/target-op", self.origin),
                            "priority": 420,
                            "status": "open"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // Worker executing `int-directed-target-op`:
            // 1) `web_surface_probe` (passively ingests `/app.js` unrequested write routes!)
            // 2) `http_request(POST /api/v1/target-op, X-Probe-Phase: baseline)` -> 200 OK positive baseline
            // 3) `http_request(POST /api/v1/target-op)` -> 403 Forbidden tamper guard
            // 4) `complete_intent(verdict=narrowed)`
            let settled_ok = req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::ToolResult {
                        name,
                        is_error: false,
                        ..
                    } if name == "complete_intent"
                )
            });
            if settled_ok {
                return Ok(LlmResponse {
                    text: "Directed target-op intent settled.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let http_hashes: Vec<String> = req
                .messages
                .iter()
                .filter_map(|m| match m {
                    LlmMessage::ToolResult {
                        name,
                        content,
                        is_error: false,
                        ..
                    } if name == "http_request" => {
                        serde_json::from_str::<serde_json::Value>(content)
                            .ok()
                            .and_then(|v| v["artifact_hash"].as_str().map(ToOwned::to_owned))
                    }
                    _ => None,
                })
                .collect();
            if http_hashes.len() >= 2 {
                let baseline_hash = &http_hashes[0];
                let guard_hash = &http_hashes[1];
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "settle-directed-107".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "risk_area": "business_logic",
                            "verdict": {
                                "kind": "narrowed",
                                "guard_evidence_hashes": [guard_hash],
                                "owner_control_artifact_hash": baseline_hash,
                                "inferred_guard_mechanism": "POST /api/v1/target-op returns 200 OK on self-tenant baseline and 403 TENANT_MISMATCH on cross-tenant tamper"
                            }
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let surface_probed = req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::ToolResult {
                        name,
                        is_error: false,
                        ..
                    } if name == "web_surface_probe"
                )
            });
            if !surface_probed {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "surface-107".into(),
                        name: "web_surface_probe".into(),
                        arguments: json!({ "origin": self.origin }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if http_hashes.is_empty() {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "post-target-baseline-107".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "POST",
                            "url": format!("{}/api/v1/target-op", self.origin),
                            "body": r#"{"tenant_id":"self"}"#,
                            "headers": {
                                "Content-Type": "application/json",
                                "X-Probe-Phase": "baseline"
                            }
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            Ok(LlmResponse {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "post-target-107".into(),
                    name: "http_request".into(),
                    arguments: json!({
                        "method": "POST",
                        "url": format!("{}/api/v1/target-op", self.origin),
                        "body": r#"{"tenant_id":"other-tenant"}"#,
                        "headers": { "Content-Type": "application/json" }
                    }),
                }],
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let case_dir = tmp.path().join("case-107-directed");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-107-directed",
            "Verify Issue #107 Directed mode E0 gating & E8 FalsificationCritic convergence",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let prov = Arc::new(DirectedStrikeProvider {
        origin: origin.clone(),
        critic_calls: AtomicUsize::new(0),
        strategist_calls: AtomicUsize::new(0),
    });
    let llm: Arc<dyn LlmProvider> = prov.clone();
    let mut cfg = MissionConfig::with_single_provider(llm, "directed-v45");
    cfg.mission_mode = Some(MissionMode::Directed);
    cfg.auto_verify_findings = false;
    cfg.ablation = AblationSwitches::all_on();

    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let handle = MissionEngine::start(broker, McpRegistry::new(), cfg)
        .await
        .unwrap();

    // 1. Before Operator gives a target command, Directed mode plants ZERO blind `int-seed-*`
    //    and ZERO `int-origin-baseline-*` intents, and updates `policy.mission_mode == Directed`!
    tokio::time::sleep(Duration::from_millis(80)).await;
    {
        let st_idle = store.read_arc().unwrap();
        assert_eq!(st_idle.policy.mission_mode, MissionMode::Directed);
        assert!(
            st_idle.intents.is_empty(),
            "Idle Directed mission must plant 0 blind seed/baseline intents, got: {:?}",
            st_idle.intents.keys().collect::<Vec<_>>()
        );
    }

    // 2. Operator issues explicit strike directive on `/api/v1/target-op`.
    handle
        .send_chat(
            "Focus exclusively on testing POST /api/v1/target-op and verify its tenant guard.",
        )
        .await
        .unwrap();

    let completed = wait_until(Duration::from_secs(15), || {
        store.read_arc().is_ok_and(|s| {
            s.notes.contains_key(COMPLETION_GATE_SETTLED_NOTE_ID)
                && s.completion_audit().phase == CaseExecutionPhase::Completed
        })
    })
    .await;
    handle.stop_and_wait(Duration::from_secs(2)).await;
    srv.abort();

    let st = store.read_arc().unwrap();
    let audit = st.completion_audit();
    assert!(
        completed,
        "Directed mission must pass E8 FalsificationCritic and reach Completed even with passive JS write routes! audit={audit:?} intents={:?} chats={:?} execs={:?} deny={:?}",
        st.intents
            .iter()
            .map(|(k, v)| (k, v.status))
            .collect::<Vec<_>>(),
        st.chat_messages
            .iter()
            .map(|m| (&m.role, &m.content))
            .collect::<Vec<_>>(),
        st.executions
            .values()
            .map(|e| (&e.tool, &e.status, &e.error))
            .collect::<Vec<_>>(),
        st.policy.deny_rules
    );
    assert!(
        !st.intents.keys().any(|id| {
            id.starts_with("int-seed-")
                || id.starts_with("int-origin-baseline-")
                || id.starts_with("int-completion-sweep-")
        }),
        "Directed mode must NEVER plant blind E0 seed or site-wide E8 sweep intents: {:?}",
        st.intents.keys().collect::<Vec<_>>()
    );
    assert_eq!(
        st.intents["int-directed-target-op"].status,
        IntentStatus::Completed
    );
    assert_eq!(
        prov.strategist_calls.load(Ordering::SeqCst),
        0,
        "Strategist must stay disabled in Directed mode"
    );
    assert!(
        prov.critic_calls.load(Ordering::SeqCst) >= 1,
        "E8 FalsificationCritic must still audit Narrowed verdicts in Directed mode!"
    );
    assert!(
        audit.unprobed_write_endpoints.is_empty()
            && audit.untested_static_candidates_count >= 2
            && !audit.untested_static_candidates.is_empty(),
        "Passive unconfirmed JS write candidates must stay out of blocking `unprobed_write_endpoints` while remaining visible in `untested_static_candidates`: {audit:?}"
    );
    assert!(audit.is_coverage_satisfied, "audit={audit:?}");
    assert_eq!(audit.phase, CaseExecutionPhase::Completed);
}
