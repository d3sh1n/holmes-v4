//! Holmes v4.5 Next-Generation Workflow & Execution Architecture Verification Suite (Waves 1A–3).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use holmes_kernel::{
    ActorRole, Attempt, AttemptStatus, BoundaryPolicy, CaseStore, DomainFixture, Event,
    EvidenceRelation, EvidenceSubject, Hypothesis, HypothesisStatus, Intent, IntentKind,
    IntentStatus, TargetSpec, VerificationOutcome, VerificationSpec, WirePlanExecutionStatus,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent, with_active_attempt_id};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::engine::AblationSwitches;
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
async fn wave1a_v4_5_wire_plan_partial_resume_frozen_verification_and_crystallize_bridge() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());

    // Spawn stateful loopback server with rotating one-time HTML CSRF tokens + BOLA approve route.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");

    let csrf_seq = Arc::new(AtomicUsize::new(1));
    let create_order_hits = Arc::new(AtomicUsize::new(0));
    let valid_csrfs: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let orders: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));

    let csrf_seq_srv = Arc::clone(&csrf_seq);
    let create_hits_srv = Arc::clone(&create_order_hits);
    let valid_csrfs_srv = Arc::clone(&valid_csrfs);
    let orders_srv = Arc::clone(&orders);

    let srv_handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let csrf_seq = Arc::clone(&csrf_seq_srv);
            let create_hits = Arc::clone(&create_hits_srv);
            let valid_csrfs = Arc::clone(&valid_csrfs_srv);
            let orders = Arc::clone(&orders_srv);
            tokio::spawn(async move {
                let Some((head, req_body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let req_line = head.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_path = parts.next().unwrap_or("/");
                let path = raw_path.split('?').next().unwrap_or(raw_path);
                let role_hdr = header_val(&head, "x-test-role").unwrap_or_default();
                let csrf_hdr = header_val(&head, "x-csrf-token").unwrap_or_default();

                let (status, ctype, resp_body) = match (method, path) {
                    ("GET", "/checkout/form") => {
                        let n = csrf_seq.fetch_add(1, Ordering::SeqCst);
                        let tok = format!("csrf_rot_{n:04}");
                        valid_csrfs.lock().unwrap().insert(tok.clone());
                        (
                            200u16,
                            "text/html",
                            format!(
                                "<html><head><meta name=\"csrf-token\" content=\"{tok}\"></head><body>Checkout</body></html>"
                            ),
                        )
                    }
                    ("POST", "/api/orders") => {
                        // One-time rotating CSRF check!
                        let consumed = valid_csrfs.lock().unwrap().remove(&csrf_hdr);
                        if !consumed || role_hdr != "user_a" {
                            (
                                403,
                                "application/json",
                                "{\"error\":\"invalid_or_replayed_csrf\"}".to_string(),
                            )
                        } else {
                            let idx = create_hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let oid = format!("ord_{idx:03}");
                            orders.lock().unwrap().insert(oid.clone(), "pending".into());
                            (
                                201,
                                "application/json",
                                format!(
                                    "{{\"order_id\":\"{oid}\",\"owner\":\"user_a\",\"status\":\"pending\"}}"
                                ),
                            )
                        }
                    }
                    ("POST", p) if p.starts_with("/api/orders/") && p.ends_with("/approve") => {
                        let consumed = valid_csrfs.lock().unwrap().remove(&csrf_hdr);
                        let oid = p
                            .trim_start_matches("/api/orders/")
                            .trim_end_matches("/approve");
                        if !consumed {
                            (
                                403,
                                "application/json",
                                "{\"error\":\"missing_csrf\"}".to_string(),
                            )
                        } else if let Some(st) = orders.lock().unwrap().get_mut(oid) {
                            // Intentional BOLA flaw: user_b can approve user_a's order and attach note!
                            let note = serde_json::from_str::<Value>(&req_body)
                                .ok()
                                .and_then(|v| {
                                    v.get("note").and_then(Value::as_str).map(ToOwned::to_owned)
                                })
                                .unwrap_or_default();
                            *st = format!("approved_by_{role_hdr}:{note}");
                            (
                                200,
                                "application/json",
                                format!("{{\"order_id\":\"{oid}\",\"status\":\"{st}\"}}"),
                            )
                        } else {
                            (404, "application/json", "{\"error\":\"not_found\"}".into())
                        }
                    }
                    ("GET", p) if p.starts_with("/api/orders/") => {
                        let oid = p.trim_start_matches("/api/orders/");
                        if let Some(st) = orders.lock().unwrap().get(oid).cloned() {
                            (
                                200,
                                "application/json",
                                format!(
                                    "{{\"order_id\":\"{oid}\",\"owner\":\"user_a\",\"status\":\"{st}\"}}"
                                ),
                            )
                        } else {
                            (404, "application/json", "{\"error\":\"not_found\"}".into())
                        }
                    }
                    _ => (404, "application/json", "{\"error\":\"unknown\"}".into()),
                };

                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Open Case with `user_a` and `user_b` auth profiles + `DomainFixture`.
    store
        .open_case(
            "case-v45-w1a",
            "Holmes v4.5 Wave 1A WirePlanSpec + Crystallize + Frozen Verification",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    std::fs::create_dir_all(store.workspace_dir()).unwrap();
    std::fs::write(
        store.workspace_dir().join("auth_profiles.json"),
        serde_json::to_vec_pretty(&json!({
            "profiles": {
                "user_a": { "headers": { "X-Test-Role": "user_a" } },
                "user_b": { "headers": { "X-Test-Role": "user_b" } }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    store
        .append_latest(
            ActorRole::Worker,
            "w-1",
            Event::DomainFixturesUpdated {
                fixtures: vec![DomainFixture {
                    entity_type: "tenant_code".into(),
                    id_value: "acme_west".into(),
                    owner_role: "user_a".into(),
                    created_by_holmes: true,
                    verified: true,
                    tombstoned: false,
                    credential_epoch: 1,
                }],
                internal_candidates: BTreeSet::new(),
                anonymous_public_callsites: BTreeSet::new(),
            },
        )
        .unwrap();

    // Register Intent + active Attempt so all wire executions bind deterministically.
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead",
            Intent {
                id: "intent-w1a".into(),
                title: "Verify multi-step CSRF BOLA approval workflow".into(),
                description: "Test order creation + cross-role approval".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                status: IntentStatus::Claimed,
                claimed_by: Some("w-1".into()),
                active_attempt_id: Some("att-w1a-1".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "w-1",
            Attempt {
                id: "att-w1a-1".into(),
                intent_id: "intent-w1a".into(),
                worker_id: "w-1".into(),
                actor: ActorRole::Worker,
                model_route: "worker".into(),
                started_at_ms: 1000,
                status: AttemptStatus::Running,
                turn_budget: 8,
                token_budget: Some(32_000),
                ..Attempt::default()
            },
        )
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::default());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-1".into(),
        active_intent_id: Some("intent-w1a".into()),
        ..ToolContext::default()
    };
    for role_name in ["user_a", "user_b"] {
        let saved = exec
            .execute(
                &w_ctx,
                "save_auth_profile",
                json!({
                    "role": role_name,
                    "header_name": "X-Test-Role",
                    "header_value": role_name,
                    "origins": [origin]
                }),
            )
            .await;
        assert!(
            !saved.is_error,
            "save_auth_profile failed: {}",
            saved.content
        );
    }

    // 1. Run a 5-step `WirePlanSpec` that intentionally fails at Step 3 (`s3_approve`) due to wrong expected status 500,
    // verifying `PartiallyExecuted` persistence AND Vault-safe `frozen_bindings` (no CSRF secret persisted!).
    let failing_plan = json!({
        "plan_id": "plan-bola-approve",
        "steps": [
            {
                "step_id": "s0_csrf",
                "auth_profile": "user_a",
                "request": { "method": "GET", "url": format!("{origin}/checkout/form") },
                "extractors": [
                    { "kind": "html_csrf", "var": "csrf1", "selector_name": "csrf-token" }
                ]
            },
            {
                "step_id": "s1_create",
                "auth_profile": "user_a",
                "request": {
                    "method": "POST",
                    "url": format!("{origin}/api/orders?tenant={{{{graph:tenant_code@user_a}}}}"),
                    "headers": { "X-CSRF-Token": "{{s0_csrf.csrf1}}", "Content-Type": "application/json" },
                    "body": "{\"item\":\"pro\"}"
                },
                "extractors": [
                    { "kind": "json_pointer", "var": "order_id", "pointer": "/order_id" }
                ],
                "assertions": [
                    { "kind": "status_in", "statuses": [201] }
                ]
            },
            {
                "step_id": "s2_csrf2",
                "auth_profile": "user_b",
                "request": { "method": "GET", "url": format!("{origin}/checkout/form") },
                "extractors": [
                    { "kind": "html_csrf", "var": "csrf2", "selector_name": "csrf-token" }
                ]
            },
            {
                "step_id": "s3_approve",
                "auth_profile": "user_b",
                "request": {
                    "method": "POST",
                    "url": format!("{origin}/api/orders/{{{{s1_create.order_id}}}}/approve"),
                    "headers": {
                        "X-CSRF-Token": "{{s2_csrf2.csrf2}}",
                        "Content-Type": "application/json"
                    },
                    "body": "{\"note\":\"bola_note_by_user_b\"}"
                },
                "assertions": [
                    { "kind": "status_in", "statuses": [500] }
                ]
            },
            {
                "step_id": "s4_readback",
                "auth_profile": "user_a",
                "request": {
                    "method": "GET",
                    "url": format!("{origin}/api/orders/{{{{s1_create.order_id}}}}")
                },
                "assertions": [
                    { "kind": "body_contains", "needle": "bola_note_by_user_b" }
                ]
            }
        ]
    });

    let partial_out = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(&w_ctx, "http_workflow", json!({ "spec": failing_plan })),
    )
    .await;
    assert!(
        !partial_out.is_error,
        "partial wire plan execution should return structured folded summary: {}",
        partial_out.content
    );
    let partial_json: Value = serde_json::from_str(&partial_out.content).unwrap();
    let partial_wpe_id = partial_json["wire_plan_execution_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(partial_json["status"], "partially_executed");
    assert_eq!(partial_json["failed_or_current_step_id"], "s3_approve");
    assert_eq!(create_order_hits.load(Ordering::SeqCst), 1);

    let st_after_partial = store.read_arc().unwrap();
    let persisted_partial = st_after_partial
        .wire_plan_executions
        .get(&partial_wpe_id)
        .unwrap();
    assert_eq!(
        persisted_partial.status,
        WirePlanExecutionStatus::PartiallyExecuted
    );
    assert_eq!(
        persisted_partial
            .frozen_bindings
            .get("order_id")
            .map(String::as_str),
        Some("ord_001")
    );
    assert_eq!(
        persisted_partial
            .frozen_bindings
            .get("graph:tenant_code@user_a")
            .map(String::as_str),
        Some("acme_west")
    );
    assert!(
        !persisted_partial.frozen_bindings.contains_key("csrf1")
            && !persisted_partial
                .frozen_bindings
                .contains_key("s0_csrf.csrf1"),
        "Vault invariant: ephemeral HTML CSRF tokens must NEVER be persisted in frozen_bindings!"
    );

    // 2. Resume from `partial_wpe_id` with corrected `status_in: [200]` on `s3_approve`:
    // Non-idempotent `POST /api/orders` (`s1_create`) MUST NOT re-execute (`create_order_hits` stays 1!),
    // while `s2_csrf2` (`GET`) re-mints a fresh one-time CSRF token and `s3_approve` + `s4_readback` succeed!
    let fixed_plan = {
        let mut p = failing_plan.clone();
        p["steps"][3]["assertions"] = json!([{ "kind": "status_in", "statuses": [200] }]);
        p
    };
    let resumed_out = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(
            &w_ctx,
            "http_workflow",
            json!({
                "spec": fixed_plan,
                "resume_from_execution_id": partial_wpe_id,
            }),
        ),
    )
    .await;
    assert!(
        !resumed_out.is_error,
        "resume failed: {}",
        resumed_out.content
    );
    let resumed_json: Value = serde_json::from_str(&resumed_out.content).unwrap();
    assert_eq!(resumed_json["status"], "succeeded");
    assert_eq!(
        create_order_hits.load(Ordering::SeqCst),
        1,
        "Idempotent resumption MUST skip already-succeeded non-idempotent POST /api/orders!"
    );
    let succeeded_wpe_id = resumed_json["wire_plan_execution_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. `propose_finding(from_wire_plan_execution_id=...)` -> 1:1 Frozen Verification Compilation ->
    // Independent `Verifier` replay (`run_verification`) with freshly rotating one-time CSRF tokens!
    let prop_out = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "bola-order-approve",
                "title": "Cross-Tenant Order Approval BOLA via /api/orders/{id}/approve",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/api/orders/ord_001/approve"),
                "summary": "user_b can approve user_a's pending order ord_001 and mutate persistent order status.",
                "impact": "Unauthorized cross-user order approval.",
                "artifact_hashes": [],
                "from_wire_plan_execution_id": succeeded_wpe_id
            }),
        ),
    )
    .await;
    assert!(
        !prop_out.is_error,
        "propose_finding(from_wire_plan_execution_id) failed: {}",
        prop_out.content
    );
    let st_proposed = store.read_arc().unwrap();
    let finding = st_proposed.findings.get("bola-order-approve").unwrap();
    assert!(
        finding.artifact_hashes.len() >= 3,
        "from_wire_plan_execution_id must harvest all real on_wire step artifact hashes"
    );
    match &finding.verification {
        VerificationSpec::HttpSequence { steps } => {
            assert_eq!(
                steps.len(),
                3,
                "5-step plan trims non-replayable entity-creation prefix (freezing ord_001) into self-contained 3-step [CSRF -> Approve -> Readback] suffix"
            );
            assert!(
                steps[1].url.contains("/api/orders/ord_001/approve"),
                "frozen entity ID 'ord_001' must be bound in attack step URL: {}",
                steps[1].url
            );
            assert!(
                steps[0]
                    .extract_json_pointers
                    .values()
                    .any(|v| v == "html_csrf:csrf-token"),
                "ephemeral HTML CSRF extractor must remain dynamically re-extracted during verification replay!"
            );
        }
        other => panic!("expected compiled VerificationSpec::HttpSequence, got {other:?}"),
    }

    let receipt = broker
        .run_verification("verifier-1", None, "bola-order-approve")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Verified,
        "Frozen verification replay with rotating one-time HTML CSRF token must pass Truth Gate #2: {}",
        receipt.summary
    );

    // 4. Reactive Exploration -> `crystallize_wire_plan` -> Re-execution (`Review §4.1` adoption bridge).
    let f_out = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/checkout/form"),
                "auth_profile": "user_a",
                "force": true
            }),
        ),
    )
    .await;
    assert!(!f_out.is_error);
    let f_val: Value = serde_json::from_str(&f_out.content).unwrap();
    let f_exec_id = f_val["execution_id"].as_str().unwrap().to_string();
    let f_preview = f_val["body_preview"].as_str().unwrap();
    let manual_csrf = holmes_kernel::extract_html_csrf_token(f_preview, "csrf-token").unwrap();

    let p_out = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/orders"),
                "auth_profile": "user_a",
                "headers": { "X-CSRF-Token": manual_csrf, "Content-Type": "application/json" },
                "body": "{\"item\":\"manual\"}"
            }),
        ),
    )
    .await;
    assert!(!p_out.is_error);
    let p_val: Value = serde_json::from_str(&p_out.content).unwrap();
    let p_exec_id = p_val["execution_id"].as_str().unwrap().to_string();

    let cryst_out = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(
            &w_ctx,
            "crystallize_wire_plan",
            json!({
                "plan_id": "cryst-create-order",
                "execution_ids": [f_exec_id, p_exec_id]
            }),
        ),
    )
    .await;
    assert!(
        !cryst_out.is_error,
        "crystallize_wire_plan failed: {}",
        cryst_out.content
    );
    let cryst_val: Value = serde_json::from_str(&cryst_out.content).unwrap();
    assert_eq!(cryst_val["plan_id"], "cryst-create-order");
    assert_eq!(cryst_val["step_count"], 2);
    let s1_hdr = cryst_val["spec"]["steps"][1]["request"]["headers"]["x-csrf-token"]
        .as_str()
        .or_else(|| cryst_val["spec"]["steps"][1]["request"]["headers"]["X-CSRF-Token"].as_str())
        .unwrap_or("");
    assert!(
        s1_hdr.contains("{{s0."),
        "crystallize_wire_plan must parameterize literal CSRF token into {{{{s0.csrf_token}}}} placeholder, got '{s1_hdr}'"
    );

    // Re-execute the crystallized plan against the live rotating-CSRF server!
    let before_hits = create_order_hits.load(Ordering::SeqCst);
    let rerun_cryst = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(
            &w_ctx,
            "http_workflow",
            json!({ "plan_id": "cryst-create-order" }),
        ),
    )
    .await;
    assert!(
        !rerun_cryst.is_error,
        "rerun crystallized plan failed: {}",
        rerun_cryst.content
    );
    let rerun_val: Value = serde_json::from_str(&rerun_cryst.content).unwrap();
    assert_eq!(rerun_val["status"], "succeeded");
    assert_eq!(create_order_hits.load(Ordering::SeqCst), before_hits + 1);

    // 5. Wave 1B Symmetry-by-Construction `run_differential_experiment` + Dual `EvidenceLink` Indexing check!
    store
        .upsert_hypothesis(
            ActorRole::Lead,
            "lead",
            Hypothesis {
                id: "hyp-bola-1".into(),
                target: format!("{origin}/api/orders/ord_001"),
                title: "Cross-user GET /api/orders/{id} lacks owner check".into(),
                mechanism: "Missing tenant/user ownership predicate on order lookup".into(),
                conditions: Vec::new(),
                status: HypothesisStatus::Active,
                competing_hypothesis_ids: BTreeSet::from(["hyp-enforced-alt".to_string()]),
                expected_observations: Vec::new(),
                falsification_conditions: Vec::new(),
                product_model_ref: None,
                invariant_ref: None,
                assumption_ref: None,
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: BTreeSet::new(),
                deep_required: false,
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_hypothesis(
            ActorRole::Lead,
            "lead",
            Hypothesis {
                id: "hyp-enforced-alt".into(),
                target: format!("{origin}/api/orders/ord_001"),
                title: "GET /api/orders/{id} enforces strict user_a ownership".into(),
                mechanism: "Server filters orders by authenticated session user".into(),
                conditions: Vec::new(),
                status: HypothesisStatus::Active,
                competing_hypothesis_ids: BTreeSet::new(),
                expected_observations: Vec::new(),
                falsification_conditions: Vec::new(),
                product_model_ref: None,
                invariant_ref: None,
                assumption_ref: None,
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: BTreeSet::new(),
                deep_required: false,
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // Wait: our approve endpoint consumes a one-time CSRF per POST, so let's test `CrossObject` or
    // `CrossRole` on `GET /api/orders/ord_001` with required non-auth business header `X-Tenant-Version: 2026-04`!
    let dexp_out = with_active_attempt_id(
        "att-w1a-1".into(),
        exec.execute(
            &w_ctx,
            "run_differential_experiment",
            json!({
                "experiment": {
                    "id": "exp-bola-read",
                    "hypothesis_id": "hyp-bola-1",
                    "competing_hypothesis_ids": ["hyp-enforced-alt"],
                    "baseline_arm": {
                        "step_id": "base_read",
                        "auth_profile": "user_a",
                        "request": {
                            "method": "GET",
                            "url": format!("{origin}/api/orders/ord_001"),
                            "headers": { "X-Tenant-Version": "2026-04" }
                        },
                        "assertions": [
                            { "kind": "status_in", "statuses": [200] },
                            { "kind": "body_contains", "needle": "\"owner\":\"user_a\"" }
                        ]
                    },
                    "perturbation": {
                        "delta_kind": "cross_role",
                        "attacker_auth_profile": "user_b"
                    }
                }
            }),
        ),
    )
    .await;
    assert!(
        !dexp_out.is_error,
        "run_differential_experiment failed: {}",
        dexp_out.content
    );
    let dexp_val: Value = serde_json::from_str(&dexp_out.content).unwrap();
    assert_eq!(dexp_val["verdict"], "supports_hypothesis");

    let final_state = store.read_arc().unwrap();
    let has_support_primary = final_state.evidence_links.iter().any(|l| {
        l.subject
            == (EvidenceSubject::Hypothesis {
                id: "hyp-bola-1".into(),
            })
            && l.relation == EvidenceRelation::Supporting
    });
    let has_contradict_competing = final_state.evidence_links.iter().any(|l| {
        l.subject
            == (EvidenceSubject::Hypothesis {
                id: "hyp-enforced-alt".into(),
            })
            && l.relation == EvidenceRelation::Contradicting
    });
    assert!(
        has_support_primary && has_contradict_competing,
        "DifferentialExperiment must automatically index dual Supporting + Contradicting EvidenceLinks across primary and competing hypotheses!"
    );

    srv_handle.abort();
}

#[tokio::test]
async fn wave1b_v4_5_preflight_ownerless_403_seams_and_persisted_micro_critic() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let post_mutations = Arc::new(AtomicUsize::new(0));
    let post_mutations_srv = Arc::clone(&post_mutations);

    let srv_handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let post_mutations = Arc::clone(&post_mutations_srv);
            tokio::spawn(async move {
                let Some((head, _)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let req_line = head.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_path = parts.next().unwrap_or("/");
                let path = raw_path.split('?').next().unwrap_or(raw_path);
                let role_hdr = header_val(&head, "x-test-role").unwrap_or_default();

                let (status, resp_body) = match (method, path) {
                    ("GET", "/api/admin/audit-export") => {
                        if role_hdr == "user_b" {
                            (
                                200,
                                "{\"audit_rows\":[\"secret_tenant_a_export_v45\"]}".to_string(),
                            )
                        } else {
                            (403, "{\"error\":\"forbidden\"}".to_string())
                        }
                    }
                    ("GET", "/api/internal/locked") => {
                        (403, "{\"error\":\"access_denied\"}".to_string())
                    }
                    ("GET", "/api/invoices/inv_1") => {
                        if role_hdr == "user_a" {
                            (200, "{\"id\":\"inv_1\",\"owner\":\"user_a\"}".to_string())
                        } else {
                            (403, "{\"error\":\"not_owner\"}".to_string())
                        }
                    }
                    ("POST", "/api/billing/refund") => {
                        post_mutations.fetch_add(1, Ordering::SeqCst);
                        (
                            200,
                            "{\"refunded\":true,\"memo\":\"refund_v45_witness\",\"amount\":500}"
                                .to_string(),
                        )
                    }
                    _ => (404, "{\"error\":\"not_found\"}".to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    store
        .open_case(
            "case-w1b-v45",
            "Verify v4.5 Wave 1B preflight, ownerless 403 receipt, open seams & PendingMicroCritic",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    std::fs::create_dir_all(store.workspace_dir()).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::all_on());
    let init_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-1".into(),
        ..ToolContext::default()
    };
    for role_name in ["user_a", "user_b"] {
        let saved = exec
            .execute(
                &init_ctx,
                "save_auth_profile",
                json!({
                    "role": role_name,
                    "header_name": "X-Test-Role",
                    "header_value": role_name,
                    "origins": [origin]
                }),
            )
            .await;
        assert!(
            !saved.is_error,
            "save_auth_profile failed: {}",
            saved.content
        );
    }

    // 1. Ownerless 403 -> Mechanical 0-token `AttemptWireReceipt` MUST classify as
    //    `Opaque(MissingOwnerControl)`, NEVER falsely `Narrowed`!
    let int_403 = Intent {
        id: "int-ownerless-403".into(),
        title: "Probe /api/internal/locked access control".into(),
        description: "Test cross-role access on /api/internal/locked".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("{origin}/api/internal/locked")),
        priority: 80,
        status: IntentStatus::Claimed,
        claimed_by: Some("w-1".into()),
        lease_expires_at_ms: Some(holmes_kernel::unix_millis() + 300_000),
        active_attempt_id: Some("att-w1b-403".into()),
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead", int_403)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "w-1",
            Attempt {
                id: "att-w1b-403".into(),
                intent_id: "int-ownerless-403".into(),
                worker_id: "w-1".into(),
                actor: ActorRole::Worker,
                model_route: "test-v45".into(),
                started_at_ms: 1_000,
                status: AttemptStatus::Running,
                turn_budget: 6,
                ..Attempt::default()
            },
        )
        .unwrap();
    let ctx_403 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-1".into(),
        active_intent_id: Some("int-ownerless-403".into()),
        ..ToolContext::default()
    };
    let r403 = with_active_attempt_id(
        "att-w1b-403".into(),
        exec.execute(
            &ctx_403,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/internal/locked"),
                "auth_profile": "user_b"
            }),
        ),
    )
    .await;
    assert!(!r403.is_error);

    let st_after_403 = store.read_arc().unwrap();
    let receipt_403 = holmes_kernel::AttemptWireReceipt::from_case_state(
        &st_after_403,
        "att-w1b-403",
        "int-ownerless-403",
        &BTreeSet::new(),
    );
    assert!(!receipt_403.has_owner_2xx_baseline);
    let (mech_verdict, mech_sum, _) = receipt_403
        .try_mechanical_zero_token_verdict(
            &st_after_403,
            st_after_403.intents.get("int-ownerless-403").unwrap(),
        )
        .expect("Ownerless 403 must produce mechanical Opaque(MissingOwnerControl) verdict");
    assert!(
        matches!(
            mech_verdict,
            holmes_kernel::SettlementVerdict::Opaque {
                blocker: holmes_kernel::OpaqueBlockerKind::MissingOwnerControl,
                ..
            }
        ),
        "Expected Opaque(MissingOwnerControl), got {mech_verdict:?} ({mech_sum})"
    );

    // 2. Side-effect-safe Hot Tier-1 Preflight:
    //    (a) Read-only `GET` with wrong needle -> `tier1_preflight_needs_repair`, STILL persisted as `Candidate`!
    //    (b) Mutating `POST` -> skips live preflight (`post_mutations` stays at 1, zero duplicate side effect!).
    let int_pf = Intent {
        id: "int-preflight".into(),
        title: "Test audit export & refund".into(),
        description: "Test preflight".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("{origin}/api/admin/audit-export")),
        priority: 85,
        status: IntentStatus::Claimed,
        claimed_by: Some("w-2".into()),
        lease_expires_at_ms: Some(holmes_kernel::unix_millis() + 300_000),
        active_attempt_id: Some("att-w1b-pf".into()),
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead", int_pf)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "w-2",
            Attempt {
                id: "att-w1b-pf".into(),
                intent_id: "int-preflight".into(),
                worker_id: "w-2".into(),
                actor: ActorRole::Worker,
                model_route: "test-v45".into(),
                started_at_ms: 2_000,
                status: AttemptStatus::Running,
                turn_budget: 8,
                ..Attempt::default()
            },
        )
        .unwrap();
    let ctx_pf = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-2".into(),
        active_intent_id: Some("int-preflight".into()),
        ..ToolContext::default()
    };

    let get_audit = with_active_attempt_id(
        "att-w1b-pf".into(),
        exec.execute(
            &ctx_pf,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/admin/audit-export"),
                "auth_profile": "user_b"
            }),
        ),
    )
    .await;
    let get_audit_hash =
        serde_json::from_str::<Value>(&get_audit.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();

    // Propose with wrong status expectation (201 instead of 200) -> `tier1_preflight_needs_repair`,
    // yet Finding MUST still remain persisted as `Candidate` on `CaseState.findings`!
    let pf_needs_repair = with_active_attempt_id(
        "att-w1b-pf".into(),
        exec.execute(
            &ctx_pf,
            "propose_finding",
            json!({
                "id": "find-audit-needs-repair",
                "title": "Unprivileged user_b can export admin audit rows",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/admin/audit-export"),
                "summary": "user_b exported tenant_a audit rows.",
                "impact": "Unauthorized cross-tenant audit disclosure.",
                "artifact_hashes": [get_audit_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/admin/audit-export"),
                    "auth_profile": "user_b",
                    "expect_status": 201,
                    "expect_body_contains": "secret_tenant_a_export_v45",
                    "negative_control_url": format!("{origin}/api/admin/audit-export"),
                    "negative_control_expect_status": 403
                }
            }),
        ),
    )
    .await;
    assert!(
        !pf_needs_repair.is_error,
        "propose_finding failed: {}",
        pf_needs_repair.content
    );
    let pf_nr_val: Value = serde_json::from_str(&pf_needs_repair.content).unwrap();
    assert_eq!(
        pf_nr_val["tier1_preflight"]["stage"],
        "tier1_preflight_needs_repair"
    );
    let st_pf = store.read_arc().unwrap();
    let persisted_draft = st_pf
        .findings
        .get("find-audit-needs-repair")
        .expect("NeedsRepair finding MUST NOT disappear from CaseState.findings!");
    assert_eq!(
        persisted_draft.status,
        holmes_kernel::FindingStatus::Candidate
    );
    assert!(
        persisted_draft.verifications.is_empty(),
        "Worker-turn preflight MUST NOT pollute Truth Gate #2 Finding.verifications!"
    );
    assert!(
        st_pf
            .finding_preflight_receipts
            .get("find-audit-needs-repair")
            .is_some_and(|rs| rs
                .iter()
                .any(|r| r.summary.contains("tier1_preflight_needs_repair"))),
        "Expected persisted tier1_preflight_needs_repair receipt in CaseState.finding_preflight_receipts"
    );

    // Mutating `POST` proposal MUST NOT trigger duplicate side-effect preflight!
    let post_refund = with_active_attempt_id(
        "att-w1b-pf".into(),
        exec.execute(
            &ctx_pf,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/billing/refund"),
                "auth_profile": "user_b",
                "body": "{\"amount\":500,\"memo\":\"refund_v45_witness\"}"
            }),
        ),
    )
    .await;
    assert_eq!(post_mutations.load(Ordering::SeqCst), 1);
    let post_hash = serde_json::from_str::<Value>(&post_refund.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let pf_mutating = with_active_attempt_id(
        "att-w1b-pf".into(),
        exec.execute(
            &ctx_pf,
            "propose_finding",
            json!({
                "id": "find-mutating-refund",
                "title": "Unprivileged user_b can trigger POST /api/billing/refund",
                "class": "broken_access_control",
                "claim_kind": "mutate",
                "severity_candidate": "high",
                "target": format!("{origin}/api/billing/refund"),
                "summary": "user_b triggered billing refund.",
                "impact": "Unauthorized financial refund mutation.",
                "distinct_root_cause_rationale": "Separate billing refund handler",
                "artifact_hashes": [post_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/api/billing/refund"),
                    "auth_profile": "user_b",
                    "body": "{\"amount\":500,\"memo\":\"refund_v45_witness\"}",
                    "expect_status": 200,
                    "expect_body_contains": "refund_v45_witness"
                }
            }),
        ),
    )
    .await;
    assert!(
        !pf_mutating.is_error,
        "mutating propose_finding failed: {}",
        pf_mutating.content
    );
    assert_eq!(
        post_mutations.load(Ordering::SeqCst),
        1,
        "Non-idempotent POST must NEVER be double-executed during synchronous propose_finding preflight!"
    );

    // 3. `complete_intent(disposition="defended", open_seams=[...])` -> bounded pre-teardown seam
    //    materialization (`<= 2` child Intents, `seam_depth = 1`) + persisted `PendingMicroCritic` `E2.5`!
    let int_def = Intent {
        id: "int-invoice-def".into(),
        title: "Test GET /api/invoices/inv_1 cross-user access".into(),
        description: "Check BOLA on invoices".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("{origin}/api/invoices/inv_1")),
        priority: 80,
        status: IntentStatus::Claimed,
        claimed_by: Some("w-3".into()),
        lease_expires_at_ms: Some(holmes_kernel::unix_millis() + 300_000),
        active_attempt_id: Some("att-w1b-def".into()),
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Lead, "lead", int_def)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "w-3",
            Attempt {
                id: "att-w1b-def".into(),
                intent_id: "int-invoice-def".into(),
                worker_id: "w-3".into(),
                actor: ActorRole::Worker,
                model_route: "test-v45".into(),
                started_at_ms: 3_000,
                status: AttemptStatus::Running,
                turn_budget: 6,
                ..Attempt::default()
            },
        )
        .unwrap();
    let ctx_def = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-3".into(),
        active_intent_id: Some("int-invoice-def".into()),
        in_settlement_phase: true,
        ..ToolContext::default()
    };
    let r_owner = with_active_attempt_id(
        "att-w1b-def".into(),
        exec.execute(
            &ctx_def,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/invoices/inv_1"),
                "auth_profile": "user_a"
            }),
        ),
    )
    .await;
    let r_attacker = with_active_attempt_id(
        "att-w1b-def".into(),
        exec.execute(
            &ctx_def,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/invoices/inv_1"),
                "auth_profile": "user_b"
            }),
        ),
    )
    .await;
    let h_owner = serde_json::from_str::<Value>(&r_owner.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let h_att = serde_json::from_str::<Value>(&r_attacker.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let settle_out = with_active_attempt_id(
        "att-w1b-def".into(),
        exec.execute(
            &ctx_def,
            "complete_intent",
            json!({
                "disposition": "defended",
                "summary": "Direct GET /api/invoices/inv_1 enforces user_a ownership (200 vs 403).",
                "evidence_hashes": [h_owner, h_att],
                "open_seams": [
                    {
                        "title": "Test batch invoice PDF export for tenant filter bypass",
                        "target": format!("{origin}/api/invoices/batch-export"),
                        "hypothesis_mechanism": "Batch exporter may query by ID list without per-row owner filter",
                        "priority": 75
                    },
                    {
                        "title": "Test invoice webhook callback replay",
                        "target": format!("{origin}/api/invoices/webhook"),
                        "priority": 65
                    },
                    {
                        "title": "3rd seam over cap must be dropped",
                        "target": format!("{origin}/api/invoices/extra"),
                        "priority": 50
                    }
                ]
            }),
        ),
    )
    .await;
    assert!(
        !settle_out.is_error,
        "complete_intent with open_seams failed: {}",
        settle_out.content
    );
    let settle_val: Value = serde_json::from_str(&settle_out.content).unwrap();
    let spawned = settle_val["spawned_seam_intent_ids"]
        .as_array()
        .expect("Expected spawned_seam_intent_ids");
    assert_eq!(
        spawned.len(),
        2,
        "open_seams must be strictly bounded to <= 2 child Intents"
    );
    assert_eq!(settle_val["e2_5_micro_critic"]["status"], "approved");
    assert_eq!(
        settle_val["e2_5_micro_critic"]["browser_slot_released"],
        true
    );

    let st_final = store.read_arc().unwrap();
    let child_id = spawned[0].as_str().unwrap();
    let child_intent = st_final.intents.get(child_id).unwrap();
    assert_eq!(child_intent.seam_depth, 1);
    assert_eq!(
        child_intent.parent_intent_id.as_deref(),
        Some("int-invoice-def")
    );
    assert_eq!(st_final.pending_micro_critics.len(), 1);

    srv_handle.abort();
}

#[tokio::test]
async fn wave1c_v4_5_vault_safe_dataflow_session_bus_cow_hybrid_login_and_content_addressed_prefix()
{
    let raw_csrf_hdr = "SUPER_SECRET_LIVE_CSRF_998877_DO_NOT_LEAK";
    let raw_csrf_cookie = "SUPER_SECRET_COOKIE_CSRF_112233_DO_NOT_LEAK";

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());

    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && buf.len() >= he + content_len
                    {
                        break;
                    }
                }
                let req_text = String::from_utf8_lossy(&buf);
                let first_line = req_text.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                let (status, extra_hdrs, resp_body) = match (method, path) {
                    ("GET", "/api/login") => (
                        200u16,
                        format!(
                            "Set-Cookie: csrftoken={raw_csrf_cookie}; Path=/\r\nX-CSRF-Token: {raw_csrf_hdr}\r\n"
                        ),
                        r#"{"csrf_token":"SUPER_SECRET_BODY_CSRF_445566"}"#.to_string(),
                    ),
                    ("POST", "/api/users") => (
                        201u16,
                        String::new(),
                        r#"{"id":"42","display_name":"alice"}"#.to_string(),
                    ),
                    ("GET", "/api/users/42") => (
                        200u16,
                        String::new(),
                        r#"{"id":"42","display_name":"alice","is_admin":false,"role":"member","tenant_id":"org_1"}"#
                            .to_string(),
                    ),
                    _ => (404u16, String::new(), r#"{"error":"not_found"}"#.to_string()),
                };

                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    store
        .open_case(
            "case-v45-w1c",
            "Test v4.5 Wave 1C Vault-safe dataflow, OriginSessionBus, and 2-block prefix ContextCompiler",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. Create two sibling intents on the same `(origin, domain_cell)` and claim both so
    // `inflight_sibling_intents` & 2-block prefix sharing are exercised simultaneously.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat",
            Intent {
                id: "int-w1c-1".into(),
                title: "Probe user profile update mass-assignment".into(),
                description: "Test PUT/POST /api/users fields".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                domain_cell: Some("users_domain".into()),
                priority: 80,
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-1".into()),
                lease_expires_at_ms: Some(holmes_kernel::unix_millis() + 300_000),
                active_attempt_id: Some("att-w1c-1".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat",
            Intent {
                id: "int-w1c-2".into(),
                title: "Probe user role privilege escalation".into(),
                description: "Test role/is_admin boundary on /api/users/42".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                domain_cell: Some("users_domain".into()),
                priority: 75,
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-2".into()),
                lease_expires_at_ms: Some(holmes_kernel::unix_millis() + 300_000),
                active_attempt_id: Some("att-w1c-2".into()),
                ..Intent::default()
            },
        )
        .unwrap();

    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-w1c-1".into(),
                intent_id: "int-w1c-1".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "test-v45".into(),
                started_at_ms: 1_000,
                status: AttemptStatus::Running,
                turn_budget: 8,
                ..Attempt::default()
            },
        )
        .unwrap();

    let ctx1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-w1c-1".into()),
        ..ToolContext::default()
    };

    // 2. Drive live HTTP traffic:
    // (a) `GET /api/login` returns ONLY CSRF cookie + CSRF header + CSRF JSON (must NOT mint a fake `auto_session_*` vault profile!).
    let r_csrf_boot = with_active_attempt_id(
        "att-w1c-1".into(),
        exec.execute(
            &ctx1,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/login")
            }),
        ),
    )
    .await;
    assert!(!r_csrf_boot.is_error, "{}", r_csrf_boot.content);

    // (b) `POST /api/users` sends `{"display_name":"alice"}` and `GET /api/users/42` returns privileged read-only fields `is_admin`, `role`, `tenant_id`.
    let r_post = with_active_attempt_id(
        "att-w1c-1".into(),
        exec.execute(
            &ctx1,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/users"),
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"display_name":"alice"}"#
            }),
        ),
    )
    .await;
    assert!(!r_post.is_error, "{}", r_post.content);

    let r_get = with_active_attempt_id(
        "att-w1c-1".into(),
        exec.execute(
            &ctx1,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/users/42")
            }),
        ),
    )
    .await;
    assert!(!r_get.is_error, "{}", r_get.content);

    // Verify Vault-safe `ParameterDataflowGraph` + zero plaintext secret leakage!
    let st_after = store.read_arc().unwrap();
    let skel_key = format!("{origin}/api/users");
    let skel = st_after
        .parameter_dataflow
        .schema_skeletons
        .get(&skel_key)
        .expect("Expected JsonSchemaSkeleton for /api/users");
    assert!(skel.mass_assignment_candidates.contains("is_admin"));
    assert!(skel.mass_assignment_candidates.contains("role"));
    assert!(skel.mass_assignment_candidates.contains("tenant_id"));
    assert!(!skel.mass_assignment_candidates.contains("display_name"));
    assert!(
        !st_after.parameter_dataflow.secret_refs.is_empty(),
        "Expected SecretMaterialRef entries for CSRF header/cookie"
    );

    let state_json = serde_json::to_string(&*st_after).unwrap();
    let raw_ledger = std::fs::read_to_string(tmp.path().join("events.jsonl")).unwrap();
    for forbidden in [
        raw_csrf_hdr,
        raw_csrf_cookie,
        "SUPER_SECRET_BODY_CSRF_445566",
    ] {
        assert!(
            !state_json.contains(forbidden),
            "Plaintext secret `{forbidden}` leaked into CaseState!"
        );
        assert!(
            !raw_ledger.contains(forbidden),
            "Plaintext secret `{forbidden}` leaked into events.jsonl!"
        );
    }

    // Verify `ScopedContextLens` carries `<= 1.5 KiB` `typed_dataflow_slice` AND `inflight_sibling_intents`.
    let lens = st_after.scoped_lens(&origin);
    let slice = lens
        .typed_dataflow_slice
        .as_ref()
        .expect("Expected typed_dataflow_slice in ScopedContextLens");
    let slice_bytes = serde_json::to_string(slice).unwrap();
    assert!(
        slice_bytes.len() <= holmes_kernel::MAX_TYPED_DATAFLOW_SLICE_BYTES,
        "typed_dataflow_slice exceeded 1.5 KiB: {} bytes",
        slice_bytes.len()
    );
    assert!(slice_bytes.contains("is_admin"));
    assert!(!slice_bytes.contains(raw_csrf_hdr));
    assert!(!slice_bytes.contains(raw_csrf_cookie));
    assert!(
        lens.inflight_sibling_intents.len() >= 2,
        "Expected active Claimed sibling intents in ScopedContextLens, got {:?}",
        lens.inflight_sibling_intents
    );

    // 3. Verify Dual-Boundary `OriginSessionBus` CoW + PrincipalWideRevocationRisk + 4-signal hybrid login classification!
    let bus = broker.session_bus();
    let _ = bus.store_set_cookies(
        &origin,
        "base_alice",
        Some("alice"),
        st_after.credential_epoch,
        &["sid=alice_srv_session_1; Path=/; HttpOnly; Max-Age=3600".into()],
        None,
    );
    let warn = broker.fork_session_slot_cow(&origin, "base_alice", "cow_child_1");
    assert_eq!(
        warn,
        holmes_runtime::ServerSessionScopeWarning::SharedServerPrincipalWarning {
            principal: "alice".into(),
            parent_slot_id: "base_alice".into(),
        }
    );
    // Mutating client cookies in `cow_child_1` must NOT mutate `base_alice`.
    let _ = bus.store_set_cookies(
        &origin,
        "cow_child_1",
        Some("alice"),
        st_after.credential_epoch,
        &["sid=child_overwritten; Path=/; HttpOnly".into()],
        None,
    );
    assert_eq!(
        bus.slot_cookies(&origin, "base_alice")
            .unwrap()
            .get("sid")
            .map(String::as_str),
        Some("alice_srv_session_1")
    );
    assert_eq!(
        bus.slot_cookies(&origin, "cow_child_1")
            .unwrap()
            .get("sid")
            .map(String::as_str),
        Some("child_overwritten")
    );
    // Principal-wide revocation endpoints (`/logout`, `/change-password`) must trigger `PrincipalWideRevocationRisk` even on CoW child slot!
    assert!(matches!(
        bus.evaluate_mutation_hazard(&origin, "cow_child_1", "/api/auth/logout"),
        holmes_runtime::ServerSessionScopeWarning::PrincipalWideRevocationRisk { .. }
    ));
    assert!(matches!(
        holmes_runtime::classify_hybrid_login_exchange(
            "/api/login",
            "GET",
            200,
            &[format!("csrftoken={raw_csrf_cookie}; Path=/")],
            r#"{"csrf_token":"high_entropy_csrf_value_1234567890abcdef"}"#,
        ),
        holmes_runtime::HybridLoginVerdict::CsrfOrNonceRejected { .. }
    ));
    assert!(matches!(
        holmes_runtime::classify_hybrid_login_exchange(
            "/api/auth/login",
            "POST",
            200,
            &["sid=live_auth_sess_9988; Path=/; HttpOnly; Max-Age=3600".into()],
            r#"{"ok":true}"#,
        ),
        holmes_runtime::HybridLoginVerdict::TentativeSessionIssued {
            has_httponly_session_cookie: true,
            ..
        }
    ));
    assert!(bus.record_protected_endpoint_2xx(&origin, "base_alice", "/api/orders"));
    assert!(
        bus.slot_snapshot(&origin, "base_alice")
            .unwrap()
            .verified_authenticated
    );

    // 4. Verify Content-Addressed 2-Block Prefix `ContextCompiler` (`Review §4.7`):
    // - Sibling intents on `(origin, "users_domain")` hit the exact same content-addressed prefix cache key and share byte-identical Block 1 at byte `0` of `initial_messages[0]`.
    // - Mutating a stable section (`Invariant`) immediately invalidates `canonical_prefix_content_hash` (zero stale revision-bucket reuse!).
    let evo = holmes_kernel::EvolutionSnapshot::default_seeded();
    let int1_live = st_after.intents.get("int-w1c-1").unwrap();
    let int2_live = st_after.intents.get("int-w1c-2").unwrap();
    let compiled_1 = crate::context::ContextCompiler::compile_worker_turn_with_route(
        &st_after,
        &broker,
        crate::context::WorkerCompileParams {
            worker_id: "worker-1",
            intent: int1_live,
            intent_ws_rel: "intents/int-w1c-1",
            evolution: &evo,
            max_mounted_playbooks: 2,
            ablation: crate::engine::AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
        Some("mock:fast-v45"),
        Some("zone_a_18_hash"),
    );
    let compiled_2 = crate::context::ContextCompiler::compile_worker_turn_with_route(
        &st_after,
        &broker,
        crate::context::WorkerCompileParams {
            worker_id: "worker-2",
            intent: int2_live,
            intent_ws_rel: "intents/int-w1c-2",
            evolution: &evo,
            max_mounted_playbooks: 2,
            ablation: crate::engine::AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
        Some("mock:fast-v45"),
        Some("zone_a_18_hash"),
    );
    assert_eq!(compiled_1.prefix_cache_key, compiled_2.prefix_cache_key);
    assert!(
        compiled_2.prefix_cache_hit,
        "Sibling Attempt on same (origin, domain_cell) must hit content-addressed prefix cache!"
    );
    assert_eq!(
        compiled_1.stable_prefix_block,
        compiled_2.stable_prefix_block
    );
    assert_ne!(
        compiled_1.dynamic_delta_block,
        compiled_2.dynamic_delta_block
    );
    let msg1_u0 = match &compiled_1.initial_messages[0] {
        crate::provider::LlmMessage::User { content } => content.as_str(),
        other => panic!("expected User msg, got {other:?}"),
    };
    let msg2_u0 = match &compiled_2.initial_messages[0] {
        crate::provider::LlmMessage::User { content } => content.as_str(),
        other => panic!("expected User msg, got {other:?}"),
    };
    assert!(msg1_u0.starts_with(&compiled_1.stable_prefix_block));
    assert!(msg2_u0.starts_with(&compiled_1.stable_prefix_block));

    // Mutate stable `ProductModel` + `Invariant` by just +1/+2 revisions -> must immediately compute a new `canonical_prefix_content_hash`!
    store
        .upsert_product_model(
            ActorRole::Strategist,
            "strat",
            holmes_kernel::ProductModel {
                id: "pm-users".into(),
                target: origin.clone(),
                version: 1,
                entries: vec![holmes_kernel::ProductModelEntry {
                    id: "user".into(),
                    kind: holmes_kernel::ProductModelEntryKind::Entity,
                    statement: "Multi-tenant user directory API".into(),
                    basis: holmes_kernel::CognitiveBasis::Observed,
                    artifact_hashes: BTreeSet::new(),
                }],
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_invariant(
            ActorRole::Strategist,
            "strat",
            holmes_kernel::Invariant {
                id: "inv-users-admin".into(),
                target: origin.clone(),
                version: 1,
                product_model_ref: holmes_kernel::VersionedObjectRef {
                    object_id: "pm-users".into(),
                    version: 1,
                },
                subjects: vec!["user".into()],
                statement: "Only tenant admins may mutate is_admin or role on /api/users".into(),
                conditions: vec![],
                requirement_source: holmes_kernel::RequirementSource::ObservableContract,
                artifact_hashes: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let st_mutated = store.read_arc().unwrap();
    let compiled_3 = crate::context::ContextCompiler::compile_worker_turn_with_route(
        &st_mutated,
        &broker,
        crate::context::WorkerCompileParams {
            worker_id: "worker-1",
            intent: st_mutated.intents.get("int-w1c-1").unwrap(),
            intent_ws_rel: "intents/int-w1c-1",
            evolution: &evo,
            max_mounted_playbooks: 2,
            ablation: crate::engine::AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
        Some("mock:fast-v45"),
        Some("zone_a_18_hash"),
    );
    assert_ne!(
        compiled_1.prefix_cache_key.canonical_prefix_content_hash,
        compiled_3.prefix_cache_key.canonical_prefix_content_hash,
        "Stable-section mutation must immediately invalidate canonical_prefix_content_hash (never stale revision-bucket reuse)!"
    );
    assert!(!compiled_3.prefix_cache_hit);

    srv_handle.abort();
}

#[tokio::test]
async fn wave2_v4_5_on_demand_workflow_state_graph_write_a_read_b_and_typed_capability_trust_edge()
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let api_origin = format!("http://{addr}");

    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let idp_origin = format!("http://{idp_addr}");

    let srv_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let Some((head, _body)) = read_full_http_request(&mut stream).await else {
                    return;
                };
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let role = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("x-test-role")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_else(|| "none".into());

                let (status, resp_body) = match (method, path, role.as_str()) {
                    // Stateless CRUD with generic `{"status":"ok"}` envelope -> MUST NOT activate Tier-1 WorkflowStateGraph!
                    ("GET", "/api/products", _) => {
                        (200u16, r#"{"status":"ok","items":[{"id":1,"name":"pen"}]}"#.to_string())
                    }
                    ("POST", "/api/notes", _) => {
                        (201u16, r#"{"status":"ok","note_id":10}"#.to_string())
                    }
                    // Stateful workflow Endpoint A (`POST /api/orders/ord_99/partial-refund`)
                    ("POST", "/api/orders/ord_99/partial-refund", "user_a") => (
                        200u16,
                        r#"{"order_id":"ord_99","order_status":"partially_refunded","refunded":50}"#
                            .to_string(),
                    ),
                    ("POST", "/api/orders/ord_99/partial-refund", "user_b") => (
                        403u16,
                        r#"{"error":"cross_actor_refund_forbidden"}"#.to_string(),
                    ),
                    // Stateful workflow Endpoint B (`GET /api/wallet/ledger`)
                    ("GET", "/api/wallet/ledger", "user_a") => (
                        200u16,
                        r#"{"owner":"user_a","balance":950,"order_status":"partially_refunded"}"#
                            .to_string(),
                    ),
                    _ => (404u16, r#"{"error":"not_found"}"#.to_string()),
                };

                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(tmp.path());
    store
        .open_case(
            "case-v45-w2",
            "Holmes v4.5 Wave 2 On-Demand WorkflowStateGraph + Typed CapabilityContract & TrustEdge",
            vec![
                TargetSpec::WebOrigin {
                    origin: api_origin.clone(),
                    notes: Some("Primary API relying party".into()),
                },
                TargetSpec::WebOrigin {
                    origin: idp_origin.clone(),
                    notes: Some("In-scope federated SSO IdP".into()),
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    std::fs::create_dir_all(store.workspace_dir()).unwrap();
    std::fs::write(
        store.workspace_dir().join("auth_profiles.json"),
        serde_json::to_vec_pretty(&json!({
            "profiles": {
                "user_a": { "headers": { "X-Test-Role": "user_a" } },
                "user_b": { "headers": { "X-Test-Role": "user_b" } }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat",
            Intent {
                id: "int-w2-crud".into(),
                title: "Explore stateless products & notes CRUD".into(),
                description: "Verify Tier-0 zero WorkflowStateGraph bloat".into(),
                kind: IntentKind::Explore,
                target: Some(api_origin.clone()),
                status: IntentStatus::Claimed,
                claimed_by: Some("w-1".into()),
                lease_expires_at_ms: Some(holmes_kernel::unix_millis() + 300_000),
                active_attempt_id: Some("att-w2-1".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "w-1",
            Attempt {
                id: "att-w2-1".into(),
                intent_id: "int-w2-crud".into(),
                worker_id: "w-1".into(),
                actor: ActorRole::Worker,
                model_route: "test-v45".into(),
                started_at_ms: 1_000,
                status: AttemptStatus::Running,
                turn_budget: 8,
                ..Attempt::default()
            },
        )
        .unwrap();
    let ctx_w1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-1".into(),
        active_intent_id: Some("int-w2-crud".into()),
        ..ToolContext::default()
    };

    // 1. Tier-0 Zero-Bloat Guardrail: stateless CRUD (`GET /api/products`, `POST /api/notes` with `{"status":"ok"}`)
    //    MUST allocate ZERO `WorkflowStateGraph` entries!
    let r_prod = with_active_attempt_id(
        "att-w2-1".into(),
        exec.execute(
            &ctx_w1,
            "http_request",
            json!({ "method": "GET", "url": format!("{api_origin}/api/products") }),
        ),
    )
    .await;
    assert!(!r_prod.is_error, "{}", r_prod.content);
    let r_note = with_active_attempt_id(
        "att-w2-1".into(),
        exec.execute(
            &ctx_w1,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{api_origin}/api/notes"),
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"text":"hello"}"#
            }),
        ),
    )
    .await;
    assert!(!r_note.is_error, "{}", r_note.content);
    assert!(
        store.read_arc().unwrap().workflow_state_graphs.is_empty(),
        "Stateless CRUD with generic status:ok envelope MUST allocate 0 WorkflowStateGraph nodes!"
    );

    // 2. Tier-1 On-Demand Activation + Cross-Endpoint `Write-A -> Read-B` Settlement:
    let r_refund_owner = with_active_attempt_id(
        "att-w2-1".into(),
        exec.execute(
            &ctx_w1,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{api_origin}/api/orders/ord_99/partial-refund"),
                "auth_profile": "user_a",
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"lock_token":"lt_01","amount":50}"#
            }),
        ),
    )
    .await;
    assert!(!r_refund_owner.is_error, "{}", r_refund_owner.content);
    let st_auto_wf = store.read_arc().unwrap();
    assert_eq!(
        st_auto_wf.workflow_state_graphs.len(),
        1,
        "Stateful partial-refund with lock_token + order_status must auto-activate 1 Tier-1 WorkflowStateGraph!"
    );
    assert!(
        st_auto_wf.untested_workflow_perturbations_for_target(Some(&api_origin)) >= 4,
        "Expected seeded WorkflowTransitionCoverage perturbation entries"
    );
    drop(st_auto_wf);

    // Register explicit `CrossActorIsolation` invariant pairing Endpoint A (`POST /api/orders/{id}/partial-refund`)
    // with Endpoint B (`GET /api/wallet/ledger`), then verify cross-endpoint `idor_bac` `Narrowed` settlement!
    let epoch = store.read_arc().unwrap().credential_epoch;
    let mut_op = holmes_kernel::FiveDimOperationKey {
        origin: api_origin.clone(),
        path_template: "/api/orders/{id}/partial-refund".into(),
        method: "POST".into(),
        operation: String::new(),
        credential_epoch: epoch,
    };
    let ledger_readback_op = holmes_kernel::FiveDimOperationKey {
        origin: api_origin.clone(),
        path_template: "/api/wallet/ledger".into(),
        method: "GET".into(),
        operation: String::new(),
        credential_epoch: epoch,
    };
    let mut wf_states = BTreeMap::new();
    wf_states.insert(
        "PartiallyRefunded".into(),
        holmes_kernel::EntityLifecycleNode {
            state_name: "PartiallyRefunded".into(),
            readback_op: ledger_readback_op.clone(),
            state_json_pointer: "/balance".into(),
        },
    );
    store
        .upsert_workflow_state_graph(
            ActorRole::Strategist,
            "strat",
            holmes_kernel::WorkflowStateGraph {
                workflow_id: "wf-order-refund-ledger".into(),
                origin: api_origin.clone(),
                entity_family: "order".into(),
                states: wf_states,
                transitions: vec![holmes_kernel::WorkflowTransitionEdge {
                    from_state: "Paid".into(),
                    to_state: "PartiallyRefunded".into(),
                    via_op: mut_op.clone(),
                    required_handles: vec!["lock_token".into()],
                }],
                invariants: vec![holmes_kernel::CrossEndpointInvariant::CrossActorIsolation {
                    mutation_op: mut_op.clone(),
                    owner_readback_op: ledger_readback_op,
                    protected_pointer: "/balance".into(),
                }],
                updated_at_revision: 0,
            },
        )
        .unwrap();

    let r_attacker_mut = with_active_attempt_id(
        "att-w2-1".into(),
        exec.execute(
            &ctx_w1,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{api_origin}/api/orders/ord_99/partial-refund"),
                "auth_profile": "user_b",
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"lock_token":"lt_01","amount":50}"#
            }),
        ),
    )
    .await;
    let h_attacker_mut =
        serde_json::from_str::<Value>(&r_attacker_mut.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();

    let r_owner_ledger = with_active_attempt_id(
        "att-w2-1".into(),
        exec.execute(
            &ctx_w1,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{api_origin}/api/wallet/ledger"),
                "auth_profile": "user_a"
            }),
        ),
    )
    .await;
    let h_owner_ledger =
        serde_json::from_str::<Value>(&r_owner_ledger.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();

    let cross_ep_intent = Intent {
        id: "int-w2-cross-ep".into(),
        title: "Verify cross-actor partial-refund vs wallet ledger isolation".into(),
        description: "Write-A POST /partial-refund -> Read-B GET /wallet/ledger".into(),
        kind: IntentKind::DeepDive,
        target: Some(api_origin.clone()),
        risk_area: Some("idor_bac".into()),
        ..Intent::default()
    };
    let cross_verdict = holmes_kernel::SettlementVerdict::Narrowed {
        charter_ref: None,
        guard_evidence_hashes: [h_attacker_mut.clone()].into_iter().collect(),
        owner_control_artifact_hash: Some(h_owner_ledger.clone()),
        canary_artifact_hash: None,
        readback_artifact_hash: Some(h_owner_ledger.clone()),
        inferred_guard_mechanism: "Order ownership enforced before wallet ledger debit".into(),
        open_seams: Vec::new(),
    };
    let st_check = store.read_arc().unwrap();
    let validated_surfaces = st_check
        .validate_settlement_verdict(ActorRole::Worker, &cross_ep_intent, &cross_verdict, 4)
        .expect("Cross-endpoint Write-A -> Read-B WorkflowStateGraph pair must pass validate_settlement_verdict!");
    assert!(!validated_surfaces.is_empty());
    drop(st_check);

    // 3. Strongly-Typed `CapabilityContract` + Conjunctive `PrerequisiteSet` + Scope-Bounded `CrossOriginTrustEdge`:
    let conjunctive_prereqs = holmes_kernel::PrerequisiteSet {
        all_of: vec![
            holmes_kernel::CapabilityPredicate {
                family: holmes_kernel::CapabilityFamily::AuthSession,
                target_scope: None,
                required_attributes: [
                    ("role".to_string(), "tenant_a_owner".to_string()),
                    ("oauth_scope".to_string(), "payments:write".to_string()),
                ]
                .into_iter()
                .collect(),
                require_verified: true,
            },
            holmes_kernel::CapabilityPredicate {
                family: holmes_kernel::CapabilityFamily::RequestSigner,
                target_scope: None,
                required_attributes: [("alg".to_string(), "hmac-sha256".to_string())]
                    .into_iter()
                    .collect(),
                require_verified: true,
            },
        ],
    };

    let surface_key = format!("POST {api_origin}/api/payouts/settle");
    store
        .append_latest(
            ActorRole::Strategist,
            "strat",
            Event::BlockedEdgeUpserted {
                edge: holmes_kernel::BlockedEdge {
                    surface_key: surface_key.clone(),
                    required_capability: "payments_owner_signed_request".into(),
                    reason: "Requires tenant_a_owner SSO session + HMAC-SHA256 request signer"
                        .into(),
                    credential_epoch: epoch,
                    waived: false,
                },
            },
        )
        .unwrap();
    store
        .upsert_gap(
            ActorRole::Strategist,
            "strat",
            holmes_kernel::Gap {
                id: "gap-w2-payout".into(),
                target: api_origin.clone(),
                target_invariant_id: None,
                description: "Need tenant_a_owner payments:write session + hmac-sha256 signer"
                    .into(),
                required_capability: "auth_session".into(),
                status: holmes_kernel::GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .bind_prerequisite_set(
            ActorRole::Strategist,
            "strat",
            "blocked_edge",
            &surface_key,
            conjunctive_prereqs.clone(),
        )
        .unwrap();
    store
        .bind_prerequisite_set(
            ActorRole::Strategist,
            "strat",
            "gap",
            "gap-w2-payout",
            conjunctive_prereqs.clone(),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat",
            Intent {
                id: "int-w2-parked-payout".into(),
                title: "Execute signed payout settlement chain".into(),
                description:
                    "Test /api/payouts/settle once both SSO session and HMAC signer unlock".into(),
                kind: IntentKind::Chain,
                target: Some(api_origin.clone()),
                priority: 90,
                status: IntentStatus::Parked,
                fills_gap_ids: ["gap-w2-payout".to_string()].into_iter().collect(),
                prerequisites: conjunctive_prereqs.clone(),
                ..Intent::default()
            },
        )
        .unwrap();

    // (a) Negative test 1: low-privilege `guest` AuthSession + `CipherInfoLeak` (`aes-cbc`) MUST NOT bridge Gap or wake Parked Intent!
    store
        .record_primitive(
            ActorRole::Worker,
            "w-1",
            holmes_kernel::Primitive {
                id: "prim-guest-sess".into(),
                kind: "auth_session".into(),
                target: api_origin.clone(),
                summary: "Low-privilege guest session cookie".into(),
                conditions: vec![],
                artifact_hashes: [h_owner_ledger.clone()].into_iter().collect(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .bind_capability_contract(
            ActorRole::Worker,
            "w-1",
            "prim-guest-sess",
            holmes_kernel::CapabilityContract {
                family: holmes_kernel::CapabilityFamily::AuthSession,
                target_scope: holmes_kernel::TargetScope::ExactOrigin {
                    origin: api_origin.clone(),
                    path_prefix: None,
                },
                attributes: [("role".to_string(), "guest".to_string())]
                    .into_iter()
                    .collect(),
                material_ref: None,
                verified: true,
                credential_epoch: store.read_arc().unwrap().credential_epoch,
                expires_at_ms: None,
                layer: None,
                principal: None,
                verification_stage: None,
                proof_kind: None,
                proof_artifacts: std::collections::BTreeSet::new(),
                bypass_proof: None,
                tactical_recipe: None,
                revoked_reason: None,
                created_by_actor: None,
                created_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "w-1",
            holmes_kernel::Primitive {
                id: "prim-aes-leak".into(),
                kind: "cipher_leak".into(),
                target: api_origin.clone(),
                summary: "Passive AES-CBC IV debug info leak".into(),
                conditions: vec![],
                artifact_hashes: [h_owner_ledger.clone()].into_iter().collect(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .bind_capability_contract(
            ActorRole::Worker,
            "w-1",
            "prim-aes-leak",
            holmes_kernel::CapabilityContract {
                family: holmes_kernel::CapabilityFamily::CipherInfoLeak,
                target_scope: holmes_kernel::TargetScope::ExactOrigin {
                    origin: api_origin.clone(),
                    path_prefix: None,
                },
                attributes: [("alg".to_string(), "aes-cbc".to_string())]
                    .into_iter()
                    .collect(),
                material_ref: None,
                verified: true,
                credential_epoch: store.read_arc().unwrap().credential_epoch,
                expires_at_ms: None,
                layer: None,
                principal: None,
                verification_stage: None,
                proof_kind: None,
                proof_artifacts: std::collections::BTreeSet::new(),
                bypass_proof: None,
                tactical_recipe: None,
                revoked_reason: None,
                created_by_actor: None,
                created_at_revision: 0,
            },
        )
        .unwrap();

    let st_neg = store.read_arc().unwrap();
    assert_eq!(
        st_neg.gaps.get("gap-w2-payout").unwrap().status,
        holmes_kernel::GapStatus::Open,
        "Guest session + AES CipherInfoLeak MUST NOT bridge tenant_a_owner + HMAC-SHA256 Gap!"
    );
    assert!(
        !st_neg.blocked_edges.get(&surface_key).unwrap().waived,
        "BlockedEdge MUST remain unwaived until all conjunctive predicates match!"
    );
    assert_eq!(
        st_neg.intents.get("int-w2-parked-payout").unwrap().status,
        IntentStatus::Parked
    );
    drop(st_neg);

    // (b) Negative test 2 (`Review §5.1`): `CrossOriginTrustEdge` referencing out-of-scope origin MUST be rejected!
    let oos_res = store.upsert_cross_origin_trust_edge(
        ActorRole::Strategist,
        "strat",
        "trust-illegal-oos",
        holmes_kernel::CrossOriginTrustEdge::IdpToRelyingParty {
            idp_origin: idp_origin.clone(),
            relying_origins: ["https://evil-out-of-scope.example.com".to_string()]
                .into_iter()
                .collect(),
        },
    );
    assert!(
        oos_res.is_err(),
        "CrossOriginTrustEdge pointing outside Case targets MUST be rejected!"
    );

    // (c) Positive test: In-scope `IdpToRelyingParty` (`idp_origin -> api_origin`, NO `target = "*"` wildcard!)
    //     + verified `tenant_a_owner` (`payments:write`) session minted on `idp_origin`
    //     + verified `hmac-sha256` `RequestSigner` on `api_origin` -> atomically waives BlockedEdge,
    //     bridges Gap, and wakes Parked Intent to `Open`!
    store
        .upsert_cross_origin_trust_edge(
            ActorRole::Strategist,
            "strat",
            "trust-sso-idp-to-api",
            holmes_kernel::CrossOriginTrustEdge::IdpToRelyingParty {
                idp_origin: idp_origin.clone(),
                relying_origins: [api_origin.clone()].into_iter().collect(),
            },
        )
        .unwrap();

    store
        .record_primitive(
            ActorRole::Worker,
            "w-1",
            holmes_kernel::Primitive {
                id: "prim-idp-owner-sso".into(),
                kind: "sso_token".into(),
                target: idp_origin.clone(),
                summary: "Federated SSO token for tenant_a_owner with payments:write".into(),
                conditions: vec![],
                artifact_hashes: [h_owner_ledger.clone()].into_iter().collect(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .bind_capability_contract(
            ActorRole::Worker,
            "w-1",
            "prim-idp-owner-sso",
            holmes_kernel::CapabilityContract {
                family: holmes_kernel::CapabilityFamily::AuthSession,
                target_scope: holmes_kernel::TargetScope::ExactOrigin {
                    origin: idp_origin.clone(),
                    path_prefix: None,
                },
                attributes: [
                    ("role".to_string(), "tenant_a_owner".to_string()),
                    ("oauth_scope".to_string(), "payments:write".to_string()),
                ]
                .into_iter()
                .collect(),
                material_ref: Some(holmes_kernel::CapabilityMaterialRef::SessionBusSlot {
                    origin: idp_origin.clone(),
                    slot_id: "sso_owner".into(),
                }),
                verified: true,
                credential_epoch: store.read_arc().unwrap().credential_epoch,
                expires_at_ms: None,
                layer: None,
                principal: None,
                verification_stage: None,
                proof_kind: None,
                proof_artifacts: std::collections::BTreeSet::new(),
                bypass_proof: None,
                tactical_recipe: None,
                revoked_reason: None,
                created_by_actor: None,
                created_at_revision: 0,
            },
        )
        .unwrap();

    // Still 1 predicate missing (`RequestSigner { alg="hmac-sha256" }`) -> conjunctive `all_of` keeps Intent Parked!
    assert_eq!(
        store
            .read_arc()
            .unwrap()
            .intents
            .get("int-w2-parked-payout")
            .unwrap()
            .status,
        IntentStatus::Parked
    );

    store
        .record_primitive(
            ActorRole::Worker,
            "w-1",
            holmes_kernel::Primitive {
                id: "prim-hmac-signer".into(),
                kind: "hmac_signer".into(),
                target: api_origin.clone(),
                summary: "Verified HMAC-SHA256 request signer".into(),
                conditions: vec![],
                artifact_hashes: [h_owner_ledger].into_iter().collect(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .bind_capability_contract(
            ActorRole::Worker,
            "w-1",
            "prim-hmac-signer",
            holmes_kernel::CapabilityContract {
                family: holmes_kernel::CapabilityFamily::RequestSigner,
                target_scope: holmes_kernel::TargetScope::ExactOrigin {
                    origin: api_origin.clone(),
                    path_prefix: None,
                },
                attributes: [("alg".to_string(), "hmac-sha256".to_string())]
                    .into_iter()
                    .collect(),
                material_ref: None,
                verified: true,
                credential_epoch: store.read_arc().unwrap().credential_epoch,
                expires_at_ms: None,
                layer: None,
                principal: None,
                verification_stage: None,
                proof_kind: None,
                proof_artifacts: std::collections::BTreeSet::new(),
                bypass_proof: None,
                tactical_recipe: None,
                revoked_reason: None,
                created_by_actor: None,
                created_at_revision: 0,
            },
        )
        .unwrap();

    let st_unlocked = store.read_arc().unwrap();
    assert!(
        st_unlocked.blocked_edges.get(&surface_key).unwrap().waived,
        "Conjunctive PrerequisiteSet + single-hop CrossOriginTrustEdge must waive BlockedEdge!"
    );
    assert_eq!(
        st_unlocked.gaps.get("gap-w2-payout").unwrap().status,
        holmes_kernel::GapStatus::Bridged,
        "Conjunctive PrerequisiteSet + single-hop CrossOriginTrustEdge must bridge Gap!"
    );
    assert_eq!(
        st_unlocked
            .intents
            .get("int-w2-parked-payout")
            .unwrap()
            .status,
        IntentStatus::Open,
        "Conjunctive PrerequisiteSet + single-hop CrossOriginTrustEdge must wake Parked Intent to Open!"
    );

    // Cold-replay determinism check (`events.jsonl` -> `CaseStore::new` produces identical revision & unlocked state)!
    let reopened = CaseStore::new(tmp.path());
    let st_replayed = reopened.read_arc().unwrap();
    assert_eq!(st_replayed.revision, st_unlocked.revision);
    assert_eq!(
        st_replayed
            .intents
            .get("int-w2-parked-payout")
            .unwrap()
            .status,
        IntentStatus::Open
    );
    assert_eq!(
        st_replayed.workflow_state_graphs.len(),
        st_unlocked.workflow_state_graphs.len()
    );

    drop(idp_listener);
    srv_handle.abort();
}

#[tokio::test]
async fn wave3_v4_5_voi_scheduler_refuted_stall_guard_e75_synthesizer_and_dr_challenger_gate() {
    let tmp = tempfile::tempdir().unwrap();
    let case_dir = tmp.path().join("case-wave3-e2e");
    let mp_dir = tmp.path().join("mind-palace");
    let estate_dir = tmp.path().join("estate-graph");
    let evo_dir = tmp.path().join("evolution");
    std::fs::create_dir_all(&mp_dir).unwrap();

    // Spawn 2 loopback origins: `idp_origin` (SSO IdP + `/rpc/gateway`) and `admin_origin` (sibling relying party).
    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_origin = format!("http://{}", idp_listener.local_addr().unwrap());
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_origin = format!("http://{}", admin_listener.local_addr().unwrap());

    let spawn_loopback = |listener: TcpListener| {
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Some((head, _req_body)) = read_full_http_request(&mut stream).await else {
                        return;
                    };
                    let req_line = head.lines().next().unwrap_or("");
                    let path = req_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .split('?')
                        .next()
                        .unwrap_or("/");
                    let body = match path {
                        "/sso/v1/assertion" => {
                            r#"{"ok":true,"sso_assertion":"sso_tok_wave3_verified"}"#
                        }
                        "/rpc/gateway" => {
                            r#"{"ok":true,"payout_id":"pay_1001","status":"settled"}"#
                        }
                        "/api/wallet/ledger" => r#"{"ok":true,"balance":500}"#,
                        _ => r#"{"ok":true,"service":"loopback"}"#,
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        })
    };
    let idp_srv = spawn_loopback(idp_listener);
    let admin_srv = spawn_loopback(admin_listener);

    let (store, broker) = make_broker(&case_dir);
    let estate_graph: Arc<dyn holmes_kernel::EstateGraphStore> =
        Arc::new(holmes_kernel::EmbeddedEstateGraph::open(&estate_dir).unwrap());
    broker.set_estate_graph(Some(Arc::clone(&estate_graph)));

    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.isolate_case_scope = false;
    store
        .open_case_in_program(
            "case-wave3-v45-e2e",
            "Wave 2 & Wave 3 v4.5 end-to-end integration verification",
            vec![
                TargetSpec::WebOrigin {
                    origin: idp_origin.clone(),
                    notes: Some("Federated IdP and RPC gateway".into()),
                },
                TargetSpec::WebOrigin {
                    origin: admin_origin.clone(),
                    notes: Some("Sibling admin relying-party origin".into()),
                },
            ],
            policy,
            Some("prog-wave3-v45".into()),
            Some("Holmes v4.5 Verification Program".into()),
            Vec::new(),
        )
        .unwrap();
    store
        .link_mind_palace(store.current_revision(), &mp_dir)
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::all_on());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-1".into(),
        ..ToolContext::default()
    };
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strat-1".into(),
        ..ToolContext::default()
    };
    let op_ctx = ToolContext {
        actor: ActorRole::Operator,
        actor_id: "op-1".into(),
        ..ToolContext::default()
    };

    // -----------------------------------------------------------------------
    // 1. Agent tool calls to `upsert_workflow_state_graph`, `bind_capability_contract`,
    //    `bind_prerequisite_set`, and `upsert_cross_origin_trust_edge` + VoI scoring.
    // -----------------------------------------------------------------------
    let probe_rpc = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{idp_origin}/rpc/gateway"),
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"action":"op:GetPayout","payout_id":"pay_1001"}"#
            }),
        )
        .await;
    assert!(!probe_rpc.is_error, "{}", probe_rpc.content);
    let rpc_hash = serde_json::from_str::<Value>(&probe_rpc.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let wf_tool_out = exec
        .execute(
            &worker_ctx,
            "upsert_workflow_state_graph",
            json!({
                "workflow_id": "wf-payout-settlement-v45",
                "origin": idp_origin,
                "entity_family": "payout",
                "states": {
                    "Approved": {
                        "readback_op": {
                            "origin": idp_origin,
                            "path_template": "/api/wallet/ledger",
                            "method": "GET"
                        },
                        "state_json_pointer": "/balance"
                    }
                },
                "transitions": [
                    {
                        "from_state": "Pending",
                        "to_state": "Approved",
                        "via_op": {
                            "origin": idp_origin,
                            "path_template": "/rpc/gateway",
                            "method": "POST",
                            "operation": "rpc:op:ApprovePayout"
                        },
                        "required_handles": ["payout_id"]
                    }
                ],
                "invariants": [
                    {
                        "invariant_kind": "cross_actor_isolation",
                        "mutation_op": {
                            "origin": idp_origin,
                            "path_template": "/rpc/gateway",
                            "method": "POST",
                            "operation": "rpc:op:ApprovePayout"
                        },
                        "owner_readback_op": {
                            "origin": idp_origin,
                            "path_template": "/api/wallet/ledger",
                            "method": "GET"
                        },
                        "protected_pointer": "/balance"
                    }
                ]
            }),
        )
        .await;
    assert!(!wf_tool_out.is_error, "{}", wf_tool_out.content);
    assert!(
        store
            .read_arc()
            .unwrap()
            .workflow_state_graphs
            .contains_key("wf-payout-settlement-v45")
    );

    // Create a Gap and a Parked Intent on sibling `admin_origin`, then bind conjunctive
    // `PrerequisiteSet` via `bind_prerequisite_set` tool call.
    let gap_out = exec
        .execute(
            &strat_ctx,
            "upsert_gap",
            json!({
                "id": "gap-w3-admin-sso",
                "target": admin_origin,
                "description": "Requires federated tenant_owner SSO session from IdP",
                "required_capability": "auth_session"
            }),
        )
        .await;
    assert!(!gap_out.is_error, "{}", gap_out.content);

    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-w3-parked-admin".into(),
                title: "Pivot onto sibling admin-api with federated SSO assertion".into(),
                description: "Test tenant takeover once federated SSO session is unlocked".into(),
                kind: IntentKind::Chain,
                target: Some(admin_origin.clone()),
                priority: 120,
                status: IntentStatus::Parked,
                ..Intent::default()
            },
        )
        .unwrap();

    let prereq_payload = json!({
        "all_of": [
            {
                "family": "auth_session",
                "required_attributes": {
                    "role": "tenant_owner",
                    "federated": "sso"
                },
                "require_verified": true
            }
        ]
    });
    let bind_gap_ps = exec
        .execute(
            &strat_ctx,
            "bind_prerequisite_set",
            json!({
                "subject_kind": "gap",
                "subject_id": "gap-w3-admin-sso",
                "prerequisites": prereq_payload
            }),
        )
        .await;
    assert!(!bind_gap_ps.is_error, "{}", bind_gap_ps.content);
    let bind_int_ps = exec
        .execute(
            &strat_ctx,
            "bind_prerequisite_set",
            json!({
                "subject_kind": "intent",
                "subject_id": "int-w3-parked-admin",
                "prerequisites": prereq_payload
            }),
        )
        .await;
    assert!(!bind_int_ps.is_error, "{}", bind_int_ps.content);

    // Register cross-origin trust edge (`idp_origin -> admin_origin`) via `upsert_cross_origin_trust_edge`.
    let edge_out = exec
        .execute(
            &strat_ctx,
            "upsert_cross_origin_trust_edge",
            json!({
                "edge_id": "edge-w3-idp-to-admin",
                "trust_kind": "idp_to_relying_party",
                "idp_origin": idp_origin,
                "relying_origins": [admin_origin]
            }),
        )
        .await;
    assert!(!edge_out.is_error, "{}", edge_out.content);

    // Record verified primitive on `idp_origin`, then attach typed `CapabilityContract` via `bind_capability_contract` tool.
    let rec_prim_out = exec
        .execute(
            &op_ctx,
            "record_primitive",
            json!({
                "id": "prim-w3-idp-sso",
                "kind": "auth_session",
                "target": idp_origin,
                "summary": "Verified federated SSO assertion on IdP",
                "artifact_hashes": [rpc_hash],
                "verified": true
            }),
        )
        .await;
    assert!(!rec_prim_out.is_error, "{}", rec_prim_out.content);

    let bind_cc_out = exec
        .execute(
            &worker_ctx,
            "bind_capability_contract",
            json!({
                "primitive_id": "prim-w3-idp-sso",
                "contract": {
                    "family": "auth_session",
                    "target_scope": {
                        "scope_kind": "exact_origin",
                        "origin": idp_origin
                    },
                    "attributes": {
                        "role": "tenant_owner",
                        "federated": "sso"
                    },
                    "verified": true
                }
            }),
        )
        .await;
    assert!(!bind_cc_out.is_error, "{}", bind_cc_out.content);

    {
        let st_after_tools = store.read_arc().unwrap();
        assert_eq!(
            st_after_tools.gaps["gap-w3-admin-sso"].status,
            holmes_kernel::GapStatus::Bridged,
            "bind_capability_contract + bind_prerequisite_set + upsert_cross_origin_trust_edge must bridge Gap!"
        );
        assert_eq!(
            st_after_tools.intents["int-w3-parked-admin"].status,
            IntentStatus::Open,
            "Parked intent on relying-party origin must wake to Open once cross-origin SSO contract binds!"
        );
        assert!(
            st_after_tools.intents.values().any(|i| {
                i.id.starts_with("int-autochain-")
                    && i.priority == 200
                    && i.fills_gap_ids.contains("gap-w3-admin-sso")
            }),
            "Bridging typed Gap must synthesize Band-1 int-autochain-* intent!"
        );
    }

    // -----------------------------------------------------------------------
    // 2. Hypothesis terminal closure auto-pruning residual `Open` intents + VoI ordering
    //    + `StallGuard` granting progress credit across 3 consecutive evidence-backed
    //    `HypothesisStatus::Refuted` attempts (zero false park).
    // -----------------------------------------------------------------------
    store
        .upsert_hypothesis(
            ActorRole::Strategist,
            "strat-1",
            Hypothesis {
                id: "hyp-w3-active-deep".into(),
                target: format!("{idp_origin}/rpc/gateway"),
                title: "RPC op:ApprovePayout skips cross-actor isolation".into(),
                mechanism: "Missing tenant ownership guard".into(),
                conditions: vec![],
                status: HypothesisStatus::Active,
                competing_hypothesis_ids: ["hyp-w3-comp-alt".to_string()].into_iter().collect(),
                expected_observations: vec!["Foreign payout transitions to approved".into()],
                falsification_conditions: vec!["Returns AUTH_DENIED".into()],
                product_model_ref: None,
                invariant_ref: None,
                assumption_ref: None,
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: BTreeSet::new(),
                updated_at_revision: 0,
                deep_required: true,
            },
        )
        .unwrap();
    store
        .upsert_hypothesis(
            ActorRole::Strategist,
            "strat-1",
            Hypothesis {
                id: "hyp-w3-comp-alt".into(),
                target: format!("{idp_origin}/rpc/gateway"),
                title: "Competing soft-deny hypothesis".into(),
                mechanism: "Gateway rejects foreign payout with ok:false".into(),
                conditions: vec![],
                status: HypothesisStatus::Open,
                competing_hypothesis_ids: BTreeSet::new(),
                expected_observations: vec![],
                falsification_conditions: vec![],
                product_model_ref: None,
                invariant_ref: None,
                assumption_ref: None,
                supporting_artifacts: BTreeSet::new(),
                contrary_artifacts: BTreeSet::new(),
                updated_at_revision: 0,
                deep_required: false,
            },
        )
        .unwrap();

    // Seed two equal-priority DeepDive intents: one backed by active deep_required Hypothesis +
    // untested WorkflowStateGraph transitions, and one plain baseline intent; also attach a residual
    // Open intent onto `hyp-w3-comp-alt` to test auto-pruning when `hyp-w3-comp-alt` closes.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-voi-low".into(),
                title: "Routine metadata check".into(),
                description: "Check static endpoint".into(),
                kind: IntentKind::DeepDive,
                target: Some(admin_origin.clone()),
                priority: 110,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-voi-high".into(),
                title: "Test op:ApprovePayout cross-actor isolation".into(),
                description: "Differential check on POST /rpc/gateway".into(),
                kind: IntentKind::DeepDive,
                target: Some(idp_origin.clone()),
                hypothesis_id: Some("hyp-w3-active-deep".into()),
                priority: 110,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-residual-on-comp-hyp".into(),
                title: "Residual unattempted verification on competing hypothesis".into(),
                description: "Should auto-prune when hyp-w3-comp-alt closes".into(),
                kind: IntentKind::Verify,
                target: Some(format!("{idp_origin}/rpc/gateway")),
                hypothesis_id: Some("hyp-w3-comp-alt".into()),
                priority: 105,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    {
        let st_voi = store.read_arc().unwrap();
        let claim_order: Vec<String> = st_voi
            .next_claimable_intents("w-1", 10_000, 16)
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        let pos_high = claim_order
            .iter()
            .position(|id| id == "int-voi-high")
            .unwrap();
        let pos_low = claim_order
            .iter()
            .position(|id| id == "int-voi-low")
            .unwrap();
        assert!(
            pos_high < pos_low,
            "VoI scheduler must rank active deep_required Hypothesis + WorkflowStateGraph intent ahead of equal-priority baseline: {claim_order:?}"
        );
    }

    // Close `hyp-w3-comp-alt` as `DeadEnd` -> verify `int-residual-on-comp-hyp` auto-prunes immediately!
    let mut closed_hyp = store.read_arc().unwrap().hypotheses["hyp-w3-comp-alt"].clone();
    closed_hyp.status = HypothesisStatus::DeadEnd;
    store
        .upsert_hypothesis(ActorRole::Strategist, "strat-1", closed_hyp)
        .unwrap();
    {
        let st_pruned = store.read_arc().unwrap();
        let residual = &st_pruned.intents["int-residual-on-comp-hyp"];
        assert_eq!(
            residual.status,
            IntentStatus::Pruned,
            "Terminal hypothesis closure must auto-prune residual unattempted Open intents!"
        );
        assert!(residual.prune_reason.is_some());
        assert!(!st_pruned.is_intent_claimable_open(residual));
    }

    // Verify StallGuard across 3 consecutive evidence-backed `HypothesisStatus::Refuted` attempts
    // on an isolated Case where every HTTP request hits an already-probed endpoint (0 new endpoints/roles).
    let sg_case_dir = tmp.path().join("case-sg-refuted-v45");
    let (sg_store, sg_broker) = make_broker(&sg_case_dir);
    sg_store
        .open_case(
            "case-sg-refuted-v45",
            "Verify StallGuard progress credit across 3 consecutive Refuted hypotheses",
            vec![TargetSpec::WebOrigin {
                origin: idp_origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    // Seed initial observation on `/api/wallet/ledger` so all subsequent probes discover 0 new surfaces.
    let _ = sg_broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
            holmes_runtime::HttpProbeRequest {
                method: "GET".into(),
                url: format!("{idp_origin}/api/wallet/ledger"),
                timeout_secs: Some(5),
                ..holmes_runtime::HttpProbeRequest::default()
            },
        )
        .await
        .unwrap();

    for idx in 1..=3u64 {
        let iid = format!("int-sg-ref-{idx}");
        let aid = format!("att-sg-ref-{idx}");
        let hid = format!("hyp-sg-ref-{idx}");
        sg_store
            .upsert_intent(
                ActorRole::Lead,
                "lead-1",
                Intent {
                    id: iid.clone(),
                    title: format!("Refute candidate mechanism #{idx}"),
                    description: "Run controlled falsification".into(),
                    kind: IntentKind::DeepDive,
                    target: Some(format!("{idp_origin}/api/wallet/ledger")),
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .unwrap();
        sg_store
            .claim_intent(sg_store.current_revision(), &iid, "w-1", 60_000)
            .unwrap();
        sg_store
            .start_attempt(
                ActorRole::Worker,
                "w-1",
                Attempt {
                    id: aid.clone(),
                    intent_id: iid.clone(),
                    worker_id: "w-1".into(),
                    actor: ActorRole::Worker,
                    model_route: "test-v45".into(),
                    started_at_ms: 20_000 + idx * 200,
                    status: AttemptStatus::Running,
                    turn_budget: 6,
                    ..Attempt::default()
                },
            )
            .unwrap();
        let (last_exec_id, last_art_hash) = with_active_attempt_id(aid.clone(), async {
            let mut pair = (String::new(), String::new());
            for _ in 0..3 {
                let r = sg_broker
                    .http_request(
                        ActorRole::Worker,
                        "w-1",
                        holmes_runtime::HttpProbeRequest {
                            method: "GET".into(),
                            url: format!("{idp_origin}/api/wallet/ledger"),
                            intent_id: Some(iid.clone()),
                            timeout_secs: Some(5),
                            ..holmes_runtime::HttpProbeRequest::default()
                        },
                    )
                    .await
                    .unwrap();
                pair = (r.execution_id, r.artifact_hash);
            }
            pair
        })
        .await;
        sg_store
            .link_evidence(
                ActorRole::Worker,
                "w-1",
                vec![holmes_kernel::EvidenceLink {
                    attempt_id: aid.clone(),
                    execution_id: last_exec_id,
                    artifact_hash: last_art_hash.clone(),
                    relation: EvidenceRelation::Contradicting,
                    subject: EvidenceSubject::Hypothesis { id: hid.clone() },
                    note: Some("Negative control contradicted hypothesis".into()),
                }],
            )
            .unwrap();
        sg_store
            .upsert_hypothesis(
                ActorRole::Worker,
                "w-1",
                Hypothesis {
                    id: hid,
                    target: format!("{idp_origin}/api/wallet/ledger"),
                    title: format!("Candidate mechanism #{idx}"),
                    mechanism: "Balance mutation leak".into(),
                    conditions: vec![],
                    status: HypothesisStatus::Refuted,
                    competing_hypothesis_ids: BTreeSet::new(),
                    expected_observations: vec![],
                    falsification_conditions: vec!["Balance invariant holds".into()],
                    product_model_ref: None,
                    invariant_ref: None,
                    assumption_ref: None,
                    supporting_artifacts: BTreeSet::new(),
                    contrary_artifacts: [last_art_hash].into_iter().collect(),
                    updated_at_revision: 0,
                    deep_required: false,
                },
            )
            .unwrap();
        sg_store
            .commit_attempt_settlement_cas(ActorRole::Worker, "w-1", |st| {
                let mut next = st.intents.get(&iid)?.clone();
                next.status = IntentStatus::Completed;
                next.claimed_by = None;
                next.lease_expires_at_ms = None;
                Some(holmes_kernel::AttemptSettlementCommit {
                    attempt_id: aid.clone(),
                    intent_id: iid.clone(),
                    lease_owner: "w-1".into(),
                    intent_after: next,
                    attempt_outcome: holmes_kernel::AttemptOutcome::Completed,
                    usage: Default::default(),
                    tool_call_count: 3,
                    capsule_hash: None,
                    risk_coverage: vec![],
                    axes_evaluated: vec![],
                    dead_ends: vec![],
                    gaps: vec![],
                    deferred_directions: vec![],
                    blocked_edges: vec![],
                    anomaly_leads: vec![],
                    recon_notes: vec![],
                    evidence_links: vec![],
                })
            })
            .unwrap();
    }
    sg_store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-sg-ready-next".into(),
                title: "Follow-up ready intent".into(),
                description: "Must stay Open and unparked".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{idp_origin}/api/wallet/ledger")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let mut guard_cache = crate::stall_guard::GuardCache::default();
    assert_eq!(
        crate::stall_guard::guard_before_claim(&sg_broker, &mut guard_cache),
        crate::stall_guard::GuardAction::Proceed,
        "3 consecutive evidence-backed Refuted hypotheses must grant cognitive progress credit (zero false park)!"
    );
    assert!(crate::stall_guard::pre_trip_stall_streak(&sg_broker).is_none());
    assert_eq!(
        sg_store.read_arc().unwrap().intents["int-sg-ready-next"].status,
        IntentStatus::Open
    );

    // -----------------------------------------------------------------------
    // 3. `E7.5 EstateChainSynthesizer` auto-spawning cross-origin `IntentKind::Chain`
    //    and `MechanismTemplate` `IntentKind::Verify`.
    // -----------------------------------------------------------------------
    let st_proj = store.read_arc().unwrap();
    estate_graph
        .sync_case_state("prog-wave3-v45", &st_proj)
        .unwrap();
    drop(st_proj);

    let mp_store = holmes_kernel::MindPalaceStore::new(&mp_dir);
    mp_store
        .publish(
            holmes_kernel::MindPalaceKind::EpisodicCard,
            holmes_kernel::EpisodicCard {
                id: "card-v45-rpc-payout-bola".into(),
                source_case_id: "case-historical".into(),
                class: holmes_kernel::FindingClass::BrokenAccessControl,
                title: "Multi-action RPC gateway payout approval BOLA".into(),
                mechanism:
                    "op:ApprovePayout omits tenant ownership check behind shared /rpc/gateway"
                        .into(),
                invariant_pattern: "payout.owner == caller".into(),
                signals: vec!["/rpc/gateway".into(), "op:ApprovePayout".into()],
                verification_hint: "Compare owner vs cross-user op:ApprovePayout response".into(),
                tags: ["rpc".into(), "bola".into()].into_iter().collect(),
                published_at_ms: 1_000,
                mechanism_template: Some(holmes_kernel::MechanismTemplate {
                    route_pattern: "/rpc/*".into(),
                    protocol_extractors: None,
                    invariant_kind: Some("cross_actor_isolation".into()),
                    required_header_names: vec!["Content-Type".into()],
                    wire_plan_skeleton: None,
                }),
            },
            Some("rpc payout bola".into()),
            BTreeSet::new(),
            30,
        )
        .unwrap();

    let spawned_e75 = crate::graph::triggers::run_e75_estate_chain_synthesizer(&broker);
    assert!(
        spawned_e75
            .iter()
            .any(|id| id.starts_with("int-e75-chain-")),
        "E7.5 must auto-spawn cross-origin IntentKind::Chain intent: {spawned_e75:?}"
    );
    assert!(
        spawned_e75.iter().any(|id| id.starts_with("int-e75-mech-")),
        "E7.5 must auto-spawn MechanismTemplate IntentKind::Verify intent: {spawned_e75:?}"
    );
    {
        let st_e75 = store.read_arc().unwrap();
        let chain_intent = st_e75
            .intents
            .values()
            .find(|i| i.id.starts_with("int-e75-chain-"))
            .unwrap();
        assert_eq!(chain_intent.kind, IntentKind::Chain);
        assert_eq!(chain_intent.priority, 155);
        assert_eq!(chain_intent.target.as_deref(), Some(admin_origin.as_str()));

        let mech_intent = st_e75
            .intents
            .values()
            .find(|i| i.id.starts_with("int-e75-mech-"))
            .unwrap();
        assert_eq!(mech_intent.kind, IntentKind::Verify);
        assert_eq!(mech_intent.priority, 145);
        assert!(
            mech_intent
                .target
                .as_deref()
                .is_some_and(|t| t.contains("/rpc/gateway"))
        );
    }
    assert!(
        crate::graph::triggers::run_e75_estate_chain_synthesizer(&broker).is_empty(),
        "Second E7.5 pass with no new topology delta must spawn zero duplicate intents"
    );

    // -----------------------------------------------------------------------
    // 4. `AttemptLifecycleJoiner` + Doubly-Robust maturity-window estimator
    //    + `Champion/Challenger` Operator promotion gate.
    // -----------------------------------------------------------------------
    let evo_store = holmes_kernel::PlatformEvolutionStore::new(&evo_dir);
    evo_store.ensure_seeded().unwrap();
    let staged = evo_store
        .stage_challenger_generation(
            ActorRole::Operator,
            holmes_kernel::ChallengerGenerationSpec {
                generation_id: "gen-challenger-v4.5-e2e".into(),
                holdout_ratio: 0.15,
                playbooks_digest: None,
                tuning_overrides: Some(holmes_kernel::TuningOverrides {
                    max_mounted_playbooks: Some(4),
                    ..Default::default()
                }),
                staged_by: "operator".into(),
                staged_at_ms: 50_000,
                benchmark_passed: false,
            },
        )
        .unwrap();
    let (routed_gen, routed_prop) =
        holmes_kernel::route_case_evolution_generation("case-shadow-sample-1", &staged);
    assert!(
        (routed_gen == "gen-challenger-v4.5-e2e" && (routed_prop - 0.15).abs() < 1e-6)
            || (routed_gen == holmes_kernel::DEFAULT_CHAMPION_GENERATION
                && (routed_prop - 0.85).abs() < 1e-6)
    );

    let telem_store = holmes_kernel::ExperienceTelemetryStore::new(&evo_dir);
    let now_eval_ms = 1_000_000u64;
    let maturity_window_ms = 300_000u64;
    for idx in 1..=4 {
        let treated_case = format!("case-w3-treated-{idx}");
        let tf = BTreeMap::from([
            (
                "evolution_generation".to_string(),
                "gen-challenger-v4.5-e2e".to_string(),
            ),
            ("propensity_score".to_string(), "0.50".to_string()),
            ("protocol_family".to_string(), "rpc".to_string()),
        ]);
        // Multi-stage emissions (`attempt_settled` -> `finding_verified` -> `finding_signed:*`)
        // for the same `(case_id, attempt_id)` must join 1:1 without 3x exposure inflation.
        telem_store
            .record(holmes_kernel::ExperienceTelemetry {
                asset_id: "01-rpc-multi-op-bola".into(),
                content_digest: "dig-v45".into(),
                case_id: treated_case.clone(),
                attempt_id: format!("att-tr-{idx}"),
                intent_id: "int-1".into(),
                model_route: "model-v45".into(),
                target_features: tf.clone(),
                mission_phase: "deep_dive".into(),
                mounted_card_ids: ["01-rpc-multi-op-bola".to_string()].into(),
                explicitly_cited_card_ids: ["01-rpc-multi-op-bola".to_string()].into(),
                coverage_delta: 3,
                unlocked_gap_count: 1,
                token_cost: 10_000,
                elapsed_ms: 1_200,
                stage: "attempt_settled".into(),
                recorded_at_ms: 100_000,
                ..Default::default()
            })
            .unwrap();
        telem_store
            .record(holmes_kernel::ExperienceTelemetry {
                asset_id: "01-rpc-multi-op-bola".into(),
                content_digest: "dig-v45".into(),
                case_id: treated_case.clone(),
                attempt_id: format!("att-tr-{idx}"),
                intent_id: "int-1".into(),
                model_route: "model-v45".into(),
                target_features: tf.clone(),
                mission_phase: "deep_dive".into(),
                mounted_card_ids: ["01-rpc-multi-op-bola".to_string()].into(),
                explicitly_cited_card_ids: ["01-rpc-multi-op-bola".to_string()].into(),
                verified_signed_outcome: Some("verified".into()),
                stage: "finding_verified".into(),
                recorded_at_ms: 110_000,
                ..Default::default()
            })
            .unwrap();
        telem_store
            .record(holmes_kernel::ExperienceTelemetry {
                asset_id: "01-rpc-multi-op-bola".into(),
                content_digest: "dig-v45".into(),
                case_id: treated_case,
                attempt_id: format!("att-tr-{idx}"),
                intent_id: "int-1".into(),
                model_route: "model-v45".into(),
                target_features: tf,
                mission_phase: "deep_dive".into(),
                mounted_card_ids: ["01-rpc-multi-op-bola".to_string()].into(),
                explicitly_cited_card_ids: ["01-rpc-multi-op-bola".to_string()].into(),
                verified_signed_outcome: Some("signed".into()),
                stage: format!("finding_signed:f-tr-{idx}"),
                recorded_at_ms: 120_000,
                ..Default::default()
            })
            .unwrap();

        let ctrl_case = format!("case-w3-control-{idx}");
        let cf = BTreeMap::from([
            (
                "evolution_generation".to_string(),
                holmes_kernel::DEFAULT_CHAMPION_GENERATION.to_string(),
            ),
            ("propensity_score".to_string(), "0.50".to_string()),
            ("protocol_family".to_string(), "rpc".to_string()),
        ]);
        telem_store
            .record(holmes_kernel::ExperienceTelemetry {
                asset_id: holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.into(),
                content_digest: String::new(),
                case_id: ctrl_case,
                attempt_id: format!("att-ct-{idx}"),
                intent_id: "int-2".into(),
                model_route: "model-v45".into(),
                target_features: cf,
                mission_phase: "deep_dive".into(),
                mounted_card_ids: [holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.to_string()].into(),
                coverage_delta: 0,
                unlocked_gap_count: 0,
                token_cost: 26_000,
                elapsed_ms: 1_900,
                stage: "attempt_settled".into(),
                recorded_at_ms: 100_000,
                ..Default::default()
            })
            .unwrap();
    }
    // Add 1 immature recent sample (`recorded_at_ms = 990_000`, inside `300_000ms` window of `1_000_000`).
    telem_store
        .record(holmes_kernel::ExperienceTelemetry {
            asset_id: "01-rpc-multi-op-bola".into(),
            content_digest: "dig-v45".into(),
            case_id: "case-w3-immature".into(),
            attempt_id: "att-immature-1".into(),
            intent_id: "int-imm".into(),
            model_route: "model-v45".into(),
            target_features: BTreeMap::from([
                (
                    "evolution_generation".to_string(),
                    "gen-challenger-v4.5-e2e".to_string(),
                ),
                ("protocol_family".to_string(), "rpc".to_string()),
            ]),
            mission_phase: "deep_dive".into(),
            mounted_card_ids: ["01-rpc-multi-op-bola".to_string()].into(),
            token_cost: 35_000,
            stage: "attempt_settled".into(),
            recorded_at_ms: 990_000,
            ..Default::default()
        })
        .unwrap();

    let raw_telem = telem_store.read_all().unwrap();
    assert_eq!(raw_telem.len(), 17);
    let joined = holmes_kernel::join_attempt_lifecycle_records(&raw_telem);
    assert_eq!(
        joined.len(),
        9,
        "17 raw multi-stage rows across 9 attempts must join into exactly 9 AttemptLifecycleJoinedRecords!"
    );
    let dr_estimates = holmes_kernel::estimate_doubly_robust_asset_utility(
        &joined,
        now_eval_ms,
        maturity_window_ms,
    );
    let chall_est = &dr_estimates["gen-challenger-v4.5-e2e"];
    assert_eq!(chall_est.immature_excluded_count, 1);
    assert_eq!(chall_est.treated_count, 4);
    assert_eq!(chall_est.control_count, 4);
    assert_eq!(chall_est.cluster_count, 8);
    assert!(
        chall_est.lcb_95 > 0.0,
        "expected lcb_95 > 0, got {chall_est:?}"
    );
    assert!(chall_est.false_narrowed_delta <= 0.0);

    // Non-Operator promotion MUST fail, and `benchmark_passed == false` MUST block Operator promotion.
    assert!(
        evo_store
            .promote_challenger_generation(
                ActorRole::Strategist,
                None,
                now_eval_ms,
                maturity_window_ms
            )
            .is_err()
    );
    assert!(
        evo_store
            .promote_challenger_generation(
                ActorRole::Operator,
                None,
                now_eval_ms,
                maturity_window_ms
            )
            .is_err(),
        "Challenger with benchmark_passed=false must be blocked from promotion!"
    );

    // Mark `enterprise-v3` benchmark gate passed and promote as Operator.
    evo_store
        .stage_challenger_generation(
            ActorRole::Operator,
            holmes_kernel::ChallengerGenerationSpec {
                generation_id: "gen-challenger-v4.5-e2e".into(),
                holdout_ratio: 0.15,
                playbooks_digest: None,
                tuning_overrides: Some(holmes_kernel::TuningOverrides {
                    max_mounted_playbooks: Some(4),
                    ..Default::default()
                }),
                staged_by: "operator".into(),
                staged_at_ms: 150_000,
                benchmark_passed: true,
            },
        )
        .unwrap();
    let promoted = evo_store
        .promote_challenger_generation(ActorRole::Operator, None, now_eval_ms, maturity_window_ms)
        .unwrap();
    assert_eq!(promoted.champion_generation, "gen-challenger-v4.5-e2e");
    assert!(promoted.challenger_generation.is_none());
    assert!(
        evo_store
            .verify_audit_chain()
            .unwrap()
            .iter()
            .any(|a| a.action == "challenger_promoted")
    );

    idp_srv.abort();
    admin_srv.abort();
}
