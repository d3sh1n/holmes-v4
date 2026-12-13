//! Wave 3 Cognitive Architecture Optimization Verification Suite (`WP3`, `WP4`, `WP5`, `WP8`, `WP9`, `WP10`).

use std::collections::BTreeSet;
use std::sync::Arc;

use holmes_kernel::{
    ActorRole, Attempt, AttemptStatus, CalibrationSource, EndpointSignal, EnvelopeVerdict, Event,
    EvidenceRelation, EvidenceSubject, HypothesisStatus, Intent, IntentKind, IntentStatus,
    OperationExtractorRule, OriginProtocolExtractors, TacticalPlaybookSpec, TargetSpec,
    VerificationSpec, select_playbooks_for_haystack, select_playbooks_for_haystack_with_meta,
    unix_millis,
};
use holmes_runtime::vault::persist_case_vault_and_projection;
use holmes_runtime::{
    ApprovalHub, PersistentOobConfig, PersistentOobDaemon, RuntimeBroker, RuntimeEvent,
    with_active_attempt_id,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::bench_tsec::benchmark_boundary_policy;
use crate::lineage::{AttemptTrace, persist_capsule_for_attempt};
use crate::mcp::McpRegistry;
use crate::stall_guard::{AttemptStall, note_tool_result};
use crate::tools::{ToolContext, ToolExecutor};

fn make_broker(dir: &std::path::Path) -> (Arc<CaseStoreAlias>, RuntimeBroker) {
    let store = Arc::new(holmes_kernel::CaseStore::new(dir));
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new((*store).clone(), ApprovalHub::new(), tx).unwrap();
    (store, broker)
}

type CaseStoreAlias = holmes_kernel::CaseStore;

async fn spawn_wave3_mock_http_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let origin_for_srv = origin.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let orig = origin_for_srv.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len = 0usize;
                let mut hdr_end_opt = None;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end_opt.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end_opt = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(hend) = hdr_end_opt
                        && buf.len() >= hend + content_len
                    {
                        break;
                    }
                    if buf.len() >= 32_768 {
                        break;
                    }
                }
                let raw = String::from_utf8_lossy(&buf);
                let first_line = raw.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let _method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let body_str = hdr_end_opt
                    .and_then(|h| buf.get(h..))
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default();

                let (status, ct, resp_body) = if path == "/" {
                    (
                        "200 OK",
                        "text/html",
                        format!(
                            "<html><head><script src=\"{orig}/app.js\"></script></head><body>Wave3</body></html>"
                        ),
                    )
                } else if path == "/app.js" {
                    (
                        "200 OK",
                        "application/javascript",
                        "console.log('boot');\n//# sourceMappingURL=app.js.map\n".to_string(),
                    )
                } else if path == "/app.js.map" {
                    let sm = json!({
                        "version": 3,
                        "file": "app.js",
                        "sources": [
                            "webpack:///./node_modules/axios/index.js",
                            "webpack:///./src/services/billingClient.ts"
                        ],
                        "sourcesContent": [
                            "fetch('/api/v1/vendor_noise_should_skip', { method: 'POST' });",
                            "export async function refundOrder() { return fetch('/api/v2/orders/refund', { method: 'POST', body: JSON.stringify({ order_id: 1, refund_cents: 100 }) }); }"
                        ],
                        "mappings": "AAAA"
                    });
                    ("200 OK", "application/json", sm.to_string())
                } else if path.starts_with("/rpc") {
                    if body_str.contains("\"allow\":true") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"code":"0","data":{"record":"authorized-view"}}"#.to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"code":"40301","error":"permission_denied"}"#.to_string(),
                        )
                    }
                } else if path.starts_with("/api/profile?id=owner-1") {
                    let lower = raw.to_ascii_lowercase();
                    if lower.contains("sid=owner") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"account_id":"acc-owner-01","tier":"enterprise"}"#.to_string(),
                        )
                    } else {
                        (
                            "422 Unprocessable Entity",
                            "application/json",
                            r#"{"code":"40301","error":"tenant_ownership_mismatch"}"#.to_string(),
                        )
                    }
                } else if path.starts_with("/api/profile") {
                    let lower = raw.to_ascii_lowercase();
                    if lower.contains("sid=owner") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"account_id":"acc-owner-01","tier":"enterprise"}"#.to_string(),
                        )
                    } else if lower.contains("sid=peer") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"account_id":"acc-peer-02","tier":"standard"}"#.to_string(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            "application/json",
                            r#"{"error":"authentication_required"}"#.to_string(),
                        )
                    }
                } else if path.starts_with("/api/cohort") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"applied":true,"remaining_quota":0}"#.to_string(),
                    )
                } else {
                    (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not_found"}"#.to_string(),
                    )
                };

                let http_resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(http_resp.as_bytes()).await;
            });
        }
    });
    (origin, handle)
}

#[tokio::test]
async fn wave3_wp3_select_playbooks_with_meta_preserves_exact_order_and_lineage_capsule_isolates_executions_by_attempt()
 {
    let playbooks = vec![
        TacticalPlaybookSpec {
            id: "pb-b".into(),
            title: "Playbook B".into(),
            priority: 50,
            enabled: true,
            triggers: vec!["graphql".into()],
            content: "Check GraphQL authorization.".into(),
        },
        TacticalPlaybookSpec {
            id: "pb-a".into(),
            title: "Playbook A".into(),
            priority: 50,
            enabled: true,
            triggers: vec!["graphql".into()],
            content: "Check GraphQL introspection.".into(),
        },
        TacticalPlaybookSpec {
            id: "pb-top".into(),
            title: "Playbook Top".into(),
            priority: 90,
            enabled: true,
            triggers: vec![],
            content: "Baseline checks.".into(),
        },
    ];
    let baseline_contents = select_playbooks_for_haystack(&playbooks, "graphql api", 3);
    let with_meta = select_playbooks_for_haystack_with_meta(&playbooks, "graphql api", 3);
    assert_eq!(with_meta.len(), 3);
    assert_eq!(
        with_meta
            .iter()
            .map(|(id, _, _)| id.as_str())
            .collect::<Vec<_>>(),
        vec!["pb-top", "pb-a", "pb-b"],
        "select_playbooks_for_haystack_with_meta must preserve exact (priority DESC, id ASC) ordering"
    );
    assert_eq!(
        with_meta
            .iter()
            .map(|(_, _, c)| c.clone())
            .collect::<Vec<_>>(),
        baseline_contents
    );
    assert!(with_meta.iter().all(|(_, digest, _)| digest.len() == 64));

    let (origin, srv) = spawn_wave3_mock_http_server().await;
    let dir = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(dir.path());
    let mut pol = benchmark_boundary_policy(2);
    pol.rate_limit_ms = Some(0);
    store
        .open_case(
            "wave3-capsule-iso",
            "Verify exact executions_by_attempt capsule isolation",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol,
        )
        .unwrap();
    let intent = Intent {
        id: "int-iso".into(),
        title: "Probe endpoints".into(),
        description: "Verify attempt isolation".into(),
        kind: IntentKind::ModuleMap,
        target: Some(origin.clone()),
        status: IntentStatus::Open,
        ..Intent::default()
    };
    store
        .upsert_intent(ActorRole::Strategist, "strategist", intent.clone())
        .unwrap();
    let rev_claim = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev_claim, "int-iso", "worker-1", 60_000)
        .unwrap();

    let start_ms = unix_millis();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-int-iso-1".into(),
                intent_id: "int-iso".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "test-model".into(),
                started_at_ms: start_ms,
                status: AttemptStatus::Running,
                ..Attempt::default()
            },
        )
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-iso".into()),
        ..Default::default()
    };
    let art_att1 = with_active_attempt_id("att-int-iso-1".into(), async {
        let r = exec
            .execute(
                &ctx1,
                "http_request",
                json!({ "method": "GET", "url": format!("{origin}/api/profile") }),
            )
            .await;
        assert!(!r.is_error, "att-1 request failed: {}", r.content);
        serde_json::from_str::<Value>(&r.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string()
    })
    .await;

    // Start second attempt on the exact same `intent_id` and run a different endpoint request.
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-int-iso-2".into(),
                intent_id: "int-iso".into(),
                parent_attempt_id: Some("att-int-iso-1".into()),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "test-model".into(),
                started_at_ms: start_ms,
                status: AttemptStatus::Running,
                ..Attempt::default()
            },
        )
        .unwrap();
    let mut trace2 = AttemptTrace::start(start_ms);
    let art_att2 = with_active_attempt_id("att-int-iso-2".into(), async {
        let args = json!({ "method": "POST", "url": format!("{origin}/api/cohort"), "body": "{}" });
        let r = exec.execute(&ctx1, "http_request", args.clone()).await;
        assert!(!r.is_error, "att-2 request failed: {}", r.content);
        // Record a local fs_list call without `art_att2` so `artifact_hashes` proves ledger `executions_by_attempt` lookup!
        trace2.record("fs_list", &json!({}), r#"{"entries":[]}"#, false, 5);
        serde_json::from_str::<Value>(&r.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string()
    })
    .await;

    let cap_hash = persist_capsule_for_attempt(
        &broker,
        "worker-1",
        &intent,
        Some("att-int-iso-2"),
        &trace2,
        IntentStatus::Exhausted,
        "Attempt 2 checkpoint",
        Some("Attempt 2 summary"),
        unix_millis(),
    )
    .expect("capsule persisted");
    let cap_bytes = store.read_artifact(&cap_hash).unwrap();
    let cap_json: Value = serde_json::from_slice(&cap_bytes).unwrap();
    assert_eq!(cap_json["attempt_id"], "att-int-iso-2");
    let cap_arts: Vec<&str> = cap_json["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        cap_arts,
        vec![art_att2.as_str()],
        "LineageCapsule for att-int-iso-2 must contain ONLY att-int-iso-2's execution artifact (excluding att-1 {art_att1}): {cap_json}"
    );

    srv.abort();
}

#[tokio::test]
async fn wave3_wp3_5d_stall_guard_distinguishes_operations_and_allows_http_200_envelope_boundary_shift()
 {
    let (origin, srv) = spawn_wave3_mock_http_server().await;
    let dir = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(dir.path());
    let mut pol = benchmark_boundary_policy(2);
    pol.rate_limit_ms = Some(0);
    store
        .open_case(
            "wave3-stall-5d",
            "Verify 5-D StallGuard operation hashing and HTTP 200 envelope boundary shift",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol,
        )
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        ..Default::default()
    };

    // Capture physical wire anchors for denied ("40301") and allowed ("0") RPC responses.
    let anchor_denied = exec
        .execute(
            &ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/rpc?anchor=0"),
                "body": r#"{"action":"getOrder","allow":false}"#,
                "force": true
            }),
        )
        .await;
    let denied_hash =
        serde_json::from_str::<Value>(&anchor_denied.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let anchor_ok = exec
        .execute(
            &ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/rpc?anchor=1"),
                "body": r#"{"action":"getOrder","allow":true}"#,
                "force": true
            }),
        )
        .await;
    let ok_hash = serde_json::from_str::<Value>(&anchor_ok.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    store
        .calibrate_origin_protocol(
            ActorRole::Operator,
            "operator",
            &origin,
            OriginProtocolExtractors {
                operation_extractors: vec![OperationExtractorRule::JsonPointer {
                    pointer: "/action".into(),
                }],
                code_pointer: Some("/code".into()),
            },
            BTreeSet::from([denied_hash.clone(), ok_hash.clone()]),
            Some("RPC action + code pointer".into()),
        )
        .unwrap();
    store
        .record_origin_envelope_calibrated(
            ActorRole::Operator,
            "operator",
            &origin,
            "40301",
            EnvelopeVerdict::BusinessDenied,
            CalibrationSource::PhysicalAnchor,
            BTreeSet::from([denied_hash]),
        )
        .unwrap();
    store
        .record_origin_envelope_calibrated(
            ActorRole::Operator,
            "operator",
            &origin,
            "0",
            EnvelopeVerdict::BusinessSuccess,
            CalibrationSource::PhysicalAnchor,
            BTreeSet::from([ok_hash]),
        )
        .unwrap();

    let mut stall = AttemptStall::default();

    // Prime `/rpc` (`act:getOrder`) with two denied HTTP 200 responses so the endpoint role outcome is already in the ledger.
    for idx in 0..3 {
        let res = exec
            .execute(
                &ctx,
                "http_request",
                json!({
                    "method": "POST",
                    "url": format!("{origin}/rpc?seq={idx}"),
                    "body": r#"{"action":"getOrder","allow":false}"#,
                    "force": true
                }),
            )
            .await;
        assert!(!res.is_error);
        let _ = note_tool_result(
            Some(&broker),
            "http_request",
            &res.content,
            false,
            &mut stall,
        );
    }

    // Now send an HTTP 200 response on the exact same 5-D surface (`act:getOrder`) that shifts
    // envelope verdict from `BusinessDenied` ("40301") to `BusinessSuccess` ("0") with near-same length:
    // StallGuard MUST recognize the HTTP 200 envelope transition as a valid boundary shift and reset `no_info`!
    let shift_res = exec
        .execute(
            &ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/rpc?seq=99"),
                "body": r#"{"action":"getOrder","allow":true}"#,
                "force": true
            }),
        )
        .await;
    assert!(!shift_res.is_error);
    let trip = note_tool_result(
        Some(&broker),
        "http_request",
        &shift_res.content,
        false,
        &mut stall,
    );
    assert!(
        trip.is_none(),
        "HTTP 200 BusinessDenied -> BusinessSuccess envelope shift must not trip StallGuard"
    );

    // Immediately sending 5 more identical probes (`< NO_INFO_LIMIT = 6`) must NOT trip yet because
    // the envelope boundary shift reset `stall.no_info` back to 0!
    for idx in 100..104 {
        let rep = exec
            .execute(
                &ctx,
                "http_request",
                json!({
                    "method": "POST",
                    "url": format!("{origin}/rpc?seq={idx}"),
                    "body": r#"{"action":"getOrder","allow":true}"#,
                    "force": true
                }),
            )
            .await;
        let t = note_tool_result(
            Some(&broker),
            "http_request",
            &rep.content,
            false,
            &mut stall,
        );
        assert!(
            t.is_none(),
            "no_info counter must have reset to 0 on HTTP-200 envelope boundary shift (failed at {idx})"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn wave3_wp4_atomic_complete_intent_fenced_worker_writes_zero_partial_coverage_leads_or_notes()
 {
    let (origin, srv) = spawn_wave3_mock_http_server().await;
    let dir = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(dir.path());
    let mut pol = benchmark_boundary_policy(2);
    pol.rate_limit_ms = Some(0);
    store
        .open_case(
            "wave3-wp4-fence",
            "Verify fenced-out Worker writes zero partial coverage/leads/notes on complete_intent",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol,
        )
        .unwrap();
    persist_case_vault_and_projection(
        &store,
        &serde_json::to_string(&json!([
            {
                "role": "user_a",
                "header_name": "Cookie",
                "header_value": "sid=owner",
                "allowed_origins": [origin]
            },
            {
                "role": "user_b",
                "header_name": "Cookie",
                "header_value": "sid=peer",
                "allowed_origins": [origin]
            }
        ]))
        .unwrap(),
        false,
    )
    .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist",
            Intent {
                id: "int-fence".into(),
                title: "Test profile access control".into(),
                description: "Check profile endpoint".into(),
                kind: IntentKind::DeepStrike,
                target: Some(format!("{origin}/api/profile")),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    // `worker-1` claims with a tiny 1ms lease and starts `att-w1`.
    let rev_w1 = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev_w1, "int-fence", "worker-1", 1)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-w1".into(),
                intent_id: "int-fence".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "test-model".into(),
                started_at_ms: unix_millis(),
                status: AttemptStatus::Running,
                ..Attempt::default()
            },
        )
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx_w1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-fence".into()),
        in_settlement_phase: true,
        ..Default::default()
    };
    let wire_w1 = with_active_attempt_id("att-w1".into(), async {
        exec.execute(
            &ctx_w1,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/profile") }),
        )
        .await
    })
    .await;
    let art_w1 = serde_json::from_str::<Value>(&wire_w1.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Wait for the minimum 1,000ms kernel lease floor to expire, then `worker-2` reclaims `int-fence` and starts `att-w2`!
    tokio::time::sleep(std::time::Duration::from_millis(1_050)).await;
    let rev_w2 = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev_w2, "int-fence", "worker-2", 60_000)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-2",
            Attempt {
                id: "att-w2".into(),
                intent_id: "int-fence".into(),
                parent_attempt_id: Some("att-w1".into()),
                worker_id: "worker-2".into(),
                actor: ActorRole::Worker,
                model_route: "test-model".into(),
                started_at_ms: unix_millis(),
                status: AttemptStatus::Running,
                ..Attempt::default()
            },
        )
        .unwrap();

    let pre_fence_st = store.read_arc().unwrap();
    let pre_cov_len = pre_fence_st.risk_coverage.len();
    let pre_de_len = pre_fence_st.dead_ends.len();
    let pre_leads_len = pre_fence_st.anomaly_leads.len();
    let pre_notes_len = pre_fence_st.notes.len();

    // Fenced-out `worker-1` tries to settle `int-fence` with coverage, dead_ends, anomaly_leads, and takeaway notes!
    let fenced_res = with_active_attempt_id("att-w1".into(), async {
        exec.execute(
            &ctx_w1,
            "complete_intent",
            json!({
                "verdict": {
                    "kind": "narrowed",
                    "guard_evidence_hashes": [art_w1],
                    "inferred_guard_mechanism": "stale fenced worker guard"
                },
                "summary": "Late stale settlement from fenced-out worker-1",
                "takeaway": "STALE_FENCED_NOTE_MUST_NOT_WRITE",
                "dead_ends": [{
                    "fingerprint": "stale:fenced:deadend",
                    "target": format!("{origin}/api/profile"),
                    "reason": "stale dead end",
                    "artifact_hashes": [art_w1]
                }],
                "anomaly_leads": [{
                    "surface_key": format!("GET {origin}/api/profile [*]"),
                    "summary": "stale anomaly lead",
                    "evidence_hashes": [art_w1]
                }]
            }),
        )
        .await
    })
    .await;
    assert!(
        fenced_res.is_error,
        "fenced-out worker-1 complete_intent must fail closed: {}",
        fenced_res.content
    );

    let after_fenced_st = store.read_arc().unwrap();
    assert_eq!(after_fenced_st.risk_coverage.len(), pre_cov_len);
    assert_eq!(after_fenced_st.dead_ends.len(), pre_de_len);
    assert_eq!(after_fenced_st.anomaly_leads.len(), pre_leads_len);
    assert_eq!(after_fenced_st.notes.len(), pre_notes_len);
    assert_eq!(
        after_fenced_st.intents["int-fence"].claimed_by.as_deref(),
        Some("worker-2")
    );

    // Legitimate lease holder `worker-2` (`att-w2`) settles atomically via `AttemptSettlementCommitted`!
    let ctx_w2 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-2".into(),
        active_intent_id: Some("int-fence".into()),
        in_settlement_phase: true,
        ..Default::default()
    };
    let wire_owner = with_active_attempt_id("att-w2".into(), async {
        exec.execute(
            &ctx_w2,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/profile?id=owner-1"),
                "auth_profile": "user_a"
            }),
        )
        .await
    })
    .await;
    let art_owner = serde_json::from_str::<Value>(&wire_owner.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let wire_w2 = with_active_attempt_id("att-w2".into(), async {
        exec.execute(
            &ctx_w2,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/profile?id=owner-1"),
                "auth_profile": "user_b"
            }),
        )
        .await
    })
    .await;
    let art_w2 = serde_json::from_str::<Value>(&wire_w2.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let pre_settle_rev = store.read_arc().unwrap().revision;
    let ok_res = with_active_attempt_id("att-w2".into(), async {
        exec.execute(
            &ctx_w2,
            "complete_intent",
            json!({
                "verdict": {
                    "kind": "narrowed",
                    "owner_control_artifact_hash": art_owner,
                    "guard_evidence_hashes": [art_w2],
                    "inferred_guard_mechanism": "authentication middleware rejects unauthenticated requests with 401 while owner session receives 200"
                },
                "summary": "Owner baseline returned 200 while unauthenticated probe returned 401.",
                "takeaway": "Profile endpoint enforces authentication middleware."
            }),
        )
        .await
    })
    .await;
    assert!(
        !ok_res.is_error,
        "legitimate worker-2 atomic settlement must succeed: {}",
        ok_res.content
    );
    let ok_val: Value = serde_json::from_str(&ok_res.content).unwrap();
    assert_eq!(
        ok_val["revision"].as_u64().unwrap(),
        pre_settle_rev + 1,
        "atomic AttemptSettlementCommitted must bundle intent, attempt, coverage, notes, and EvidenceLinks into ONE single ledger revision!"
    );

    let final_st = store.read_arc().unwrap();
    assert_eq!(
        final_st.intents["int-fence"].status,
        IntentStatus::Completed
    );
    assert_eq!(final_st.attempts["att-w2"].status, AttemptStatus::Succeeded);
    assert!(
        final_st.evidence_links.iter().any(|l| {
            l.attempt_id == "att-w2"
                && l.artifact_hash == art_owner
                && l.relation == EvidenceRelation::OwnerBaseline
        }),
        "atomic Narrowed settlement must auto-link OwnerBaseline EvidenceLink"
    );
    assert!(
        final_st.evidence_links.iter().any(|l| {
            l.attempt_id == "att-w2"
                && l.artifact_hash == art_w2
                && l.relation == EvidenceRelation::NegativeControl
        }),
        "atomic Narrowed settlement must auto-link NegativeControl EvidenceLink"
    );

    srv.abort();
}

#[tokio::test]
async fn wave3_wp5_wp8_wp9_agent_tools_protocol_calibration_cohort_auth_diff_hypothesis_propose_oob_and_sourcemap()
 {
    let (origin, srv) = spawn_wave3_mock_http_server().await;
    let dir = tempfile::tempdir().unwrap();
    let oob_dir = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(dir.path());
    let mut pol = benchmark_boundary_policy(4);
    pol.rate_limit_ms = Some(0);
    pol.allow_http_race = true;
    store
        .open_case(
            "wave3-tools-e2e",
            "Verify Wave 3 tools: protocol calibration, http_batch race cohort, auth_diff EvidenceLinks, deep hypothesis, persistent oob_probe, propose_finding specs, and greybox_sourcemap",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol,
        )
        .unwrap();

    // Seed two authenticated profiles in the Case vault for `auth_diff_probe`.
    persist_case_vault_and_projection(
        &store,
        &serde_json::to_string(&json!([
            {
                "role": "user_a",
                "header_name": "Cookie",
                "header_value": "sid=owner",
                "allowed_origins": [origin]
            },
            {
                "role": "user_b",
                "header_name": "Cookie",
                "header_value": "sid=peer",
                "allowed_origins": [origin]
            }
        ]))
        .unwrap(),
        false,
    )
    .unwrap();

    // Attach `PersistentOobDaemon` onto `broker`.
    let daemon = PersistentOobDaemon::start(PersistentOobConfig::new(oob_dir.path()))
        .await
        .unwrap();
    broker.set_oob_daemon(Some(Arc::clone(&daemon)));

    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist",
            Intent {
                id: "int-tools".into(),
                title: "Deep-strike API contracts".into(),
                description: "Exercise Wave 3 tools".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let rev_tools = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev_tools, "int-tools", "worker-1", 60_000)
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-tools-1".into(),
                intent_id: "int-tools".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "test-model".into(),
                started_at_ms: unix_millis(),
                status: AttemptStatus::Running,
                ..Attempt::default()
            },
        )
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-tools".into()),
        ..Default::default()
    };

    with_active_attempt_id("att-tools-1".into(), async {
        // 1. Capture an RPC wire exchange and calibrate `operation_extractors` + `code_pointer` WITHOUT `status`.
        let rpc_wire = exec
            .execute(
                &ctx,
                "http_request",
                json!({
                    "method": "POST",
                    "url": format!("{origin}/rpc"),
                    "body": r#"{"action":"refundOrder","allow":false}"#
                }),
            )
            .await;
        assert!(!rpc_wire.is_error);
        let rpc_art = serde_json::from_str::<Value>(&rpc_wire.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();

        let cal_res = exec
            .execute(
                &ctx,
                "calibrate_origin_baseline",
                json!({
                    "origin": origin,
                    "operation_extractors": [
                        { "kind": "json_pointer", "pointer": "/action" }
                    ],
                    "code_pointer": "/code",
                    "evidence_hashes": [rpc_art]
                }),
            )
            .await;
        assert!(!cal_res.is_error, "protocol calibration failed: {}", cal_res.content);
        assert_eq!(
            serde_json::from_str::<Value>(&cal_res.content).unwrap()["protocol_calibrated"],
            true
        );

        // 2. `http_batch` with `race_mode = "concurrent_burst"`, `repeat = 4`, `settle_ms = 20`.
        let race_res = exec
            .execute(
                &ctx,
                "http_batch",
                json!({
                    "requests": [{
                        "method": "POST",
                        "url": format!("{origin}/api/cohort"),
                        "body": "{\"idx\":\"{{race_idx}}\"}"
                    }],
                    "race_mode": "concurrent_burst",
                    "repeat": 4,
                    "settle_ms": 20
                }),
            )
            .await;
        assert!(!race_res.is_error, "http_batch race_mode failed: {}", race_res.content);
        assert!(
            race_res.content.len() < 4_500,
            "cohort clustered JSON must stay < 4,500 chars (got {})",
            race_res.content.len()
        );
        let race_val: Value = serde_json::from_str(&race_res.content).unwrap();
        assert_eq!(race_val["telemetry"]["stream_count"], 4);
        assert!(!race_val["clusters"].as_array().unwrap().is_empty());

        // 3. `auth_diff_probe` auto-links `Anonymous`, `OwnerBaseline`, and `Attacker` onto `EvidenceSubject::CoverageCell`.
        let diff_res = exec
            .execute(
                &ctx,
                "auth_diff_probe",
                json!({
                    "method": "GET",
                    "url": format!("{origin}/api/profile"),
                    "profiles": ["none", "user_a", "user_b"]
                }),
            )
            .await;
        assert!(!diff_res.is_error, "auth_diff_probe failed: {}", diff_res.content);
        let st_after_diff = store.read_arc().unwrap();
        let cell_relations: BTreeSet<EvidenceRelation> = st_after_diff
            .evidence_links
            .iter()
            .filter(|l| matches!(l.subject, EvidenceSubject::CoverageCell { .. }))
            .map(|l| l.relation)
            .collect();
        assert!(cell_relations.contains(&EvidenceRelation::Anonymous));
        assert!(cell_relations.contains(&EvidenceRelation::OwnerBaseline));
        assert!(cell_relations.contains(&EvidenceRelation::Attacker));

        // 4. `upsert_hypothesis`: `"inconclusive"` status + `deep_required` evidence backing + auto `EvidenceLink`s.
        let hyp_inconc = exec
            .execute(
                &ctx,
                "upsert_hypothesis",
                json!({
                    "id": "hyp-deep-1",
                    "target": format!("{origin}/rpc"),
                    "title": "RPC refund lacks tenant binding",
                    "mechanism": "Missing tenant predicate in refund handler",
                    "status": "inconclusive",
                    "deep_required": true
                }),
            )
            .await;
        assert!(!hyp_inconc.is_error, "inconclusive hypothesis failed: {}", hyp_inconc.content);
        assert_eq!(
            store.read_arc().unwrap().hypotheses["hyp-deep-1"].status,
            HypothesisStatus::Inconclusive
        );

        let hyp_unbacked = exec
            .execute(
                &ctx,
                "upsert_hypothesis",
                json!({
                    "id": "hyp-deep-1",
                    "target": format!("{origin}/rpc"),
                    "title": "RPC refund lacks tenant binding",
                    "mechanism": "Missing tenant predicate in refund handler",
                    "status": "supported",
                    "deep_required": true
                }),
            )
            .await;
        assert!(
            hyp_unbacked.is_error,
            "deep_required Supported hypothesis without artifacts/EvidenceLinks must be rejected"
        );

        // Passing explicit `"deep_required": false` inside a `DeepStrike` intent (or on an existing
        // `deep_required: true` hypothesis) MUST NOT weaken `deep_required` (`B2`).
        let hyp_false_bypass = exec
            .execute(
                &ctx,
                "upsert_hypothesis",
                json!({
                    "id": "hyp-deep-bypass-attempt",
                    "target": format!("{origin}/rpc"),
                    "title": "Attempted deep_required=false bypass",
                    "mechanism": "Model tries to disable evidence requirement in DeepStrike",
                    "status": "supported",
                    "deep_required": false
                }),
            )
            .await;
        assert!(
            hyp_false_bypass.is_error,
            "explicit deep_required=false inside DeepStrike intent must still enforce evidence backing: {}",
            hyp_false_bypass.content
        );

        let hyp_backed = exec
            .execute(
                &ctx,
                "upsert_hypothesis",
                json!({
                    "id": "hyp-deep-1",
                    "target": format!("{origin}/rpc"),
                    "title": "RPC refund lacks tenant binding",
                    "mechanism": "Missing tenant predicate in refund handler",
                    "status": "supported",
                    "deep_required": true,
                    "supporting_artifacts": [rpc_art]
                }),
            )
            .await;
        assert!(!hyp_backed.is_error, "backed deep hypothesis failed: {}", hyp_backed.content);
        assert!(
            store.read_arc().unwrap().evidence_links.iter().any(|l| {
                l.subject == EvidenceSubject::Hypothesis { id: "hyp-deep-1".into() }
                    && l.relation == EvidenceRelation::Supporting
            })
        );

        // 5. `oob_probe(action="mint_canary")` via `PersistentOobDaemon` + `propose_finding` with `attempt_id`, `claim`, `async_oob` & `http_race`.
        let oob_mint = exec
            .execute(
                &ctx,
                "oob_probe",
                json!({
                    "action": "mint_canary",
                    "sink_url": format!("{origin}/rpc"),
                    "sink_method": "POST",
                    "sink_param": "callback",
                    "hypothesis_id": "hyp-deep-1",
                    "ttl_secs": 3600
                }),
            )
            .await;
        assert!(!oob_mint.is_error, "oob_probe mint_canary failed: {}", oob_mint.content);
        let oob_json: Value = serde_json::from_str(&oob_mint.content).unwrap();
        let oob_token = oob_json["token"].as_str().unwrap().to_string();
        assert_eq!(oob_json["persistent_daemon"], true);
        assert_eq!(oob_json["attempt_id"], "att-tools-1");

        let oob_poll = exec
            .execute(
                &ctx,
                "oob_probe",
                json!({ "action": "poll_local", "token": oob_token }),
            )
            .await;
        assert!(!oob_poll.is_error);
        assert_eq!(
            serde_json::from_str::<Value>(&oob_poll.content).unwrap()["hit_count"],
            0
        );

        let prop_oob = exec
            .execute(
                &ctx,
                "propose_finding",
                json!({
                    "id": "find-async-oob-1",
                    "title": "Asynchronous webhook callback dispatch",
                    "class": "server_side_request_forgery",
                    "claim_kind": "read",
                    "claim": "Outbound webhook reaches registered OOB callback endpoint",
                    "severity_candidate": "high",
                    "target": format!("{origin}/rpc"),
                    "summary": "Target dispatches outbound callback asynchronously.",
                    "impact": "Internal service interaction.",
                    "artifact_hashes": [rpc_art],
                    "verification": {
                        "kind": "async_oob",
                        "token": oob_token,
                        "min_hits": 1,
                        "sync_wait_secs": 1,
                        "trigger_spec": {
                            "kind": "http_replay",
                            "method": "POST",
                            "url": format!("{origin}/rpc"),
                            "body": "{\"action\":\"webhook\"}",
                            "expect_status": 200
                        }
                    }
                }),
            )
            .await;
        assert!(!prop_oob.is_error, "propose_finding async_oob failed: {}", prop_oob.content);

        let prop_race = exec
            .execute(
                &ctx,
                "propose_finding",
                json!({
                    "id": "find-http-race-1",
                    "title": "Concurrent quota double-apply",
                    "class": "business_logic_flaw",
                    "claim_kind": "mutate",
                    "claim": "Concurrent requests apply quota deduction multiple times",
                    "severity_candidate": "high",
                    "target": format!("{origin}/api/cohort"),
                    "summary": "Concurrent requests bypass non-atomic quota check.",
                    "impact": "Quota bypass under concurrency.",
                    "artifact_hashes": [rpc_art],
                    "verification": {
                        "kind": "http_race",
                        "race_mode": "concurrent_burst",
                        "min_winning_responses": 2,
                        "race_requests": [
                            { "method": "POST", "url": format!("{origin}/api/cohort"), "body": "{\"n\":1}", "expect_status": 200 },
                            { "method": "POST", "url": format!("{origin}/api/cohort"), "body": "{\"n\":2}", "expect_status": 200 }
                        ],
                        "verify_steps": [
                            { "method": "GET", "url": format!("{origin}/api/cohort"), "expect_status": 200, "expect_body_contains": "\"remaining_quota\":0" }
                        ]
                    }
                }),
            )
            .await;
        assert!(!prop_race.is_error, "propose_finding http_race failed: {}", prop_race.content);

        let st_findings = store.read_arc().unwrap();
        let f_oob = &st_findings.findings["find-async-oob-1"];
        assert_eq!(f_oob.attempt_id.as_deref(), Some("att-tools-1"));
        assert_eq!(
            f_oob.claim.as_deref(),
            Some("Outbound webhook reaches registered OOB callback endpoint")
        );
        assert!(matches!(f_oob.verification, VerificationSpec::AsyncOob { .. }));
        let f_race = &st_findings.findings["find-http-race-1"];
        assert_eq!(f_race.attempt_id.as_deref(), Some("att-tools-1"));
        assert!(matches!(f_race.verification, VerificationSpec::HttpRace { .. }));

        // 6. `web_surface_probe`: external `.js.map` `sourcesContent` extracts `/api/v2/orders/refund`
        //    under `provenance = "greybox_sourcemap"` (`on_wire = false`) while filtering out `node_modules/`.
        let probe_res = exec
            .execute(&ctx, "web_surface_probe", json!({ "origin": origin }))
            .await;
        assert!(!probe_res.is_error, "web_surface_probe failed: {}", probe_res.content);
        let st_probe = store.read_arc().unwrap();
        let refund_key = format!("{origin}/api/v2/orders/refund");
        let refund_node = st_probe
            .endpoints
            .get(&refund_key)
            .expect("external .js.map route /api/v2/orders/refund must be recorded");
        assert!(
            refund_node.provenance.contains("greybox_sourcemap"),
            "expected greybox_sourcemap provenance on {refund_key}, got {:?}",
            refund_node.provenance
        );
        assert!(
            !refund_node.probed(),
            "greybox_sourcemap observation must stay on_wire = false"
        );
        assert!(
            !st_probe
                .penetration_ledger
                .keys()
                .any(|k| k.path_template == "/api/v2/orders/refund"),
            "greybox_sourcemap observation must NOT inflate penetration_ledger before wire probing"
        );
        let vendor_key = format!("{origin}/api/v1/vendor_noise_should_skip");
        assert!(
            !st_probe.endpoints.contains_key(&vendor_key),
            "node_modules/ entries in external .js.map must be filtered out"
        );
        assert!(
            st_probe.completion_audit().raw_static_candidates_count >= 1,
            "greybox_sourcemap must increment raw_static_candidates_count"
        );
    })
    .await;

    // Also verify `E0` `RepoPath` greybox seeding works cleanly.
    let repo_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        repo_dir.path().join("routes.py"),
        "from fastapi import APIRouter\nrouter = APIRouter()\n@router.post('/api/v3/invoices/approve')\ndef approve_invoice():\n    return {'ok': True}\n",
    )
    .unwrap();
    store
        .update_targets_latest(
            vec![TargetSpec::RepoPath {
                id: "billing-repo".into(),
                path: repo_dir.path().to_string_lossy().into_owned(),
                commit: None,
                bound_web_origin: Some(origin.clone()),
            }],
            Vec::new(),
            "Mount billing repo for greybox seeding",
        )
        .unwrap();
    crate::graph::nodes::tier0::run_tier0_seed(&broker).unwrap();
    let st_repo = store.read_arc().unwrap();
    let repo_ep_key = format!("{origin}/api/v3/invoices/approve");
    assert!(
        st_repo
            .endpoints
            .get(&repo_ep_key)
            .is_some_and(|n| n.provenance.iter().any(|p| p.starts_with("greybox_repo"))),
        "E0 RepoPath seeding must record greybox_repo endpoint candidate"
    );
    let _ = Event::CaseResumed {
        reason: "noop".into(),
    };
    let _ = EndpointSignal::Discovered;

    daemon.shutdown();
    srv.abort();
}

#[tokio::test]
async fn wave0_v4_5_g01_g02_g03_g06_g07_reactor_verifier_attempt_token_budget_escalation_and_telemetry()
 {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use holmes_kernel::{
        AttemptOutcome, BlockedEdge, CaseExecutionPhase, EvolutionSnapshot, EvolutionTuning,
        ExperienceTelemetryStore, FindingStatus, PARTIAL_COMPLETION_GATE_NOTE_ID,
        PlatformEvolutionStore, ProjectionSqliteIndex, SurfaceProfile, VerificationOutcome,
    };

    use crate::context::StickyBranchState;
    use crate::engine::{AblationSwitches, MissionConfig, TieredModels};
    use crate::graph::nodes::verifier::{execute_verifier_node, run_standalone_oob_verification};
    use crate::graph::nodes::worker::{
        compute_worker_active_turn_budget, effective_worker_sticky_branch, execute_worker_attempt,
        query_attempt_executions_fast,
    };
    use crate::graph::{
        GraphCursors, TopologyInflight, evaluate_e7_projection_delta_sync,
        evaluate_e8_completion_gate_with_options,
    };
    use crate::provider::{
        ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall,
    };
    use crate::trace::UsageTracker;

    // -------------------------------------------------------------------------
    // 1. G-03: Tier-1 -> Tier-2 capability escalation preserves `fast_settlement_only == false`,
    //    full active turn budget, full `SurfaceProfile`, original priority Band, and `sticky_branch`.
    // -------------------------------------------------------------------------
    let (origin, srv) = spawn_wave3_mock_http_server().await;
    let dir_g03 = tempfile::tempdir().unwrap();
    let evo_dir = tempfile::tempdir().unwrap();
    let evo_store = PlatformEvolutionStore::new(evo_dir.path());
    evo_store.ensure_seeded().unwrap();
    if let Ok(entries) = std::fs::read_dir(evo_dir.path().join("playbooks")) {
        for entry in entries.flatten() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    let mut empty_snap = EvolutionSnapshot::default_seeded();
    empty_snap.playbooks.clear();

    let (store_g03, broker_g03) = make_broker(dir_g03.path());
    broker_g03.set_evolution_store(Some(evo_store.clone()));
    let mut pol_g03 = benchmark_boundary_policy(2);
    pol_g03.rate_limit_ms = Some(0);
    store_g03
        .open_case(
            "wave0-g03-g06",
            "Verify G-03 T1->T2 escalation, G-02 token_budget, and G-06 unexposed baseline telemetry",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol_g03,
        )
        .unwrap();

    struct Tier1ToolThenPlainExitProvider {
        origin: String,
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl LlmProvider for Tier1ToolThenPlainExitProvider {
        fn provider_name(&self) -> &str {
            "g03-t1-mock"
        }
        async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
            let c = self.calls.fetch_add(1, Ordering::SeqCst);
            if c == 0 {
                Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-g03-1".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": format!("{}/api/cohort", self.origin)
                        }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 1_200,
                        output_tokens: 80,
                        ..Default::default()
                    },
                    reasoning_exhausted: false,
                })
            } else {
                Ok(LlmResponse {
                    text: "Probed endpoint without structured verdict yet.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage {
                        input_tokens: 800,
                        output_tokens: 40,
                        ..Default::default()
                    },
                    reasoning_exhausted: false,
                })
            }
        }
    }

    let t1_intent = Intent {
        id: "int-g03-modmap".into(),
        title: "Map browser/crypto module".into(),
        description: "Verify T1 -> T2 capability escalation preserves full budget and profile"
            .into(),
        kind: IntentKind::ModuleMap,
        target: Some(origin.clone()),
        priority: 30,
        status: IntentStatus::Open,
        escalation_tier: 0,
        surface_profile: SurfaceProfile::ScriptCrypto,
        ..Intent::default()
    };
    store_g03
        .upsert_intent(ActorRole::Strategist, "strategist", t1_intent)
        .unwrap();
    let pre_band = store_g03
        .read_arc()
        .unwrap()
        .intent_priority_band(&store_g03.read_arc().unwrap().intents["int-g03-modmap"]);
    let rev_claim_g03 = store_g03.read_arc().unwrap().revision;
    let claimed_st = store_g03
        .claim_intent(rev_claim_g03, "int-g03-modmap", "worker-1", 60_000)
        .unwrap();
    let claimed_intent = claimed_st.intents["int-g03-modmap"].clone();

    let prov_g03: Arc<dyn LlmProvider> = Arc::new(Tier1ToolThenPlainExitProvider {
        origin: origin.clone(),
        calls: AtomicUsize::new(0),
    });
    let mut cfg_g03 = MissionConfig::with_single_provider(Arc::clone(&prov_g03), "fast-g03");
    cfg_g03.models = TieredModels {
        strong_provider: Arc::clone(&prov_g03),
        strong_model: "strong-g03".into(),
        fast_provider: Arc::clone(&prov_g03),
        fast_model: "fast-g03".into(),
        verifier_model_label: Some("strong-g03".into()),
    };
    cfg_g03.max_worker_turns_per_intent = 8;
    cfg_g03.ablation = AblationSwitches::all_on();
    let exec_g03 = ToolExecutor::new(broker_g03.clone(), McpRegistry::new())
        .with_ablation(cfg_g03.ablation)
        .with_evolution_snapshot(Some(Arc::new(empty_snap)));
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);

    let out_t1 = execute_worker_attempt(
        "worker-1".into(),
        claimed_intent,
        None,
        0,
        exec_g03.clone(),
        cfg_g03.clone(),
        cancel_rx.clone(),
        Arc::new(UsageTracker::default()),
        Arc::new(Mutex::new(HashMap::new())),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        false,
    )
    .await;

    let st_after_t1 = store_g03.read_arc().unwrap();
    let escalated = &st_after_t1.intents["int-g03-modmap"];
    assert_eq!(escalated.status, IntentStatus::Open);
    assert_eq!(escalated.escalation_tier, 2);
    assert!(
        !escalated.fast_settlement_only,
        "G-03: T1 -> T2 capability escalation must keep fast_settlement_only == false"
    );
    assert_eq!(escalated.surface_profile, SurfaceProfile::ScriptCrypto);
    assert_eq!(
        compute_worker_active_turn_budget(escalated, 8, 8),
        8,
        "G-03: escalated T2 intent must retain full T2 turn budget (8), never capped to 2"
    );
    assert_eq!(
        st_after_t1.intent_priority_band(escalated),
        pre_band,
        "G-03: escalated low-priority intent must NOT be demoted into Band 5"
    );
    assert!(
        effective_worker_sticky_branch(escalated, out_t1.sticky_branch.as_ref()).is_some(),
        "G-03: sticky_branch affinity must be preserved across T1 -> T2 escalation"
    );
    let mut same_intent_t1 = escalated.clone();
    same_intent_t1.escalation_tier = 1;
    assert!(
        effective_worker_sticky_branch(&same_intent_t1, out_t1.sticky_branch.as_ref()).is_some(),
        "G-03: same-intent escalation at tier 1 must also preserve sticky_branch"
    );
    let foreign_sticky = StickyBranchState {
        intent_id: "int-other-parent".into(),
        intent_title: "Other".into(),
        target: Some(origin.clone()),
        primitive_ids: BTreeSet::new(),
        takeaway: "polluted".into(),
        recent_calls: Vec::new(),
    };
    assert!(
        effective_worker_sticky_branch(&same_intent_t1, Some(&foreign_sticky)).is_none(),
        "child Fresh-Eyes tier 1 intent from different parent still suppresses foreign sticky_branch"
    );

    // Verify G-02 `Attempt.token_budget` populated on ledger + Always-On `E7` SQLite sync + reader!
    let t1_attempt = st_after_t1
        .attempts
        .values()
        .find(|a| a.intent_id == "int-g03-modmap")
        .expect("worker attempt persisted");
    assert_eq!(
        t1_attempt.token_budget,
        Some(8 * 32_000),
        "G-02: Worker Attempt must populate token_budget = max(turn_budget * 32_000, 64_000)"
    );
    assert_eq!(t1_attempt.outcome, Some(AttemptOutcome::Escalated));
    let mut iso_pol = st_after_t1.policy.clone();
    iso_pol.isolate_case_scope = true;
    let st_iso = store_g03
        .update_policy(st_after_t1.revision, iso_pol, "isolate case scope")
        .unwrap();
    let e7_sync =
        evaluate_e7_projection_delta_sync(&st_iso, &GraphCursors::default(), false, false);
    assert_eq!(
        e7_sync,
        Some((None, st_iso.revision)),
        "G-02: evaluate_e7_projection_delta_sync must fire even when isolate_case_scope=true and program_id=None"
    );
    ProjectionSqliteIndex::sync_from_store(&store_g03).unwrap();
    let fast_execs = query_attempt_executions_fast(&store_g03, &st_iso, &t1_attempt.id);
    assert_eq!(
        fast_execs.len(),
        1,
        "G-02: query_attempt_executions_fast must read attributed execution via fresh ProjectionSqliteIndex"
    );

    // Verify G-06 unexposed baseline control telemetry (`__baseline_unexposed__`) was recorded!
    let telem_store = ExperienceTelemetryStore::new(evo_dir.path());
    let telem_rows = telem_store.read_all().unwrap();
    assert!(
        telem_rows.iter().any(|r| {
            r.attempt_id == t1_attempt.id
                && r.asset_id == "__baseline_unexposed__"
                && r.is_baseline_unexposed()
                && r.mounted_card_ids.is_empty()
                && r.stage == "attempt_settled"
        }),
        "G-06: unexposed Worker attempt must record `__baseline_unexposed__` baseline telemetry row: {telem_rows:?}"
    );

    // -------------------------------------------------------------------------
    // 2. G-02: `TurnRunner` enforces `PhaseSpec.token_budget` (1x >=85% wrap-up notice + break into Settlement).
    // -------------------------------------------------------------------------
    struct TokenBudgetTestProvider {
        calls: AtomicUsize,
        seen_wrap_up_notices: Arc<Mutex<Vec<usize>>>,
    }
    #[async_trait::async_trait]
    impl LlmProvider for TokenBudgetTestProvider {
        fn provider_name(&self) -> &str {
            "g02-budget-mock"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            let wrap_cnt = req
                .messages
                .iter()
                .filter(|m| {
                    matches!(
                        m,
                        LlmMessage::User { content }
                            if content.contains("[TOKEN BUDGET WRAP-UP NOTICE]")
                    )
                })
                .count();
            self.seen_wrap_up_notices.lock().unwrap().push(wrap_cnt);
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if idx < 5 {
                // Active turns: each turn consumes 45,000 tokens against a 100,000 budget:
                // Turn 0 -> 45,000 (45%, <85%: no notice)
                // Turn 1 -> 90,000 (90%, >=85%: 1x wrap-up notice injected before Turn 2)
                // Turn 2 -> 135,000 (>=100,000: breaks out of Active with BudgetExhausted into Settlement!)
                let is_settle = req.messages.iter().any(|m| {
                    matches!(m, LlmMessage::User { content } if content.contains("[SETTLEMENT_PHASE]"))
                });
                if is_settle {
                    return Ok(LlmResponse {
                        text: "Settled cleanly after token budget exhaustion.".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage {
                            input_tokens: 500,
                            output_tokens: 50,
                            ..Default::default()
                        },
                        reasoning_exhausted: false,
                    });
                }
                Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: format!("tc-bud-{idx}"),
                        name: "noop_tool".into(),
                        arguments: json!({}),
                    }],
                    usage: TokenUsage {
                        input_tokens: 40_000,
                        output_tokens: 5_000,
                        ..Default::default()
                    },
                    reasoning_exhausted: false,
                })
            } else {
                Ok(LlmResponse {
                    text: "Done".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                })
            }
        }
    }

    struct MinimalBudgetHooks;
    #[async_trait::async_trait]
    impl crate::loop_engine::TurnHooks for MinimalBudgetHooks {
        async fn initial_tools(&mut self) -> Vec<crate::provider::ToolDefinition> {
            vec![crate::provider::ToolDefinition {
                name: "noop_tool".into(),
                description: "No-op test tool".into(),
                parameters: json!({"type": "object", "properties": {}}),
            }]
        }
        async fn execute_tool(
            &mut self,
            _phase: crate::loop_engine::LoopPhase,
            _tc: &ToolCall,
        ) -> crate::tools::ToolExecutionOutput {
            crate::tools::ToolExecutionOutput {
                content: r#"{"ok":true}"#.into(),
                is_error: false,
                proposed_finding_id: None,
            }
        }
        async fn prepare_settlement(
            &mut self,
            active_stop: &crate::loop_engine::PhaseStopReason,
            _final_turn_budget: usize,
            messages: &mut Vec<LlmMessage>,
        ) -> bool {
            assert_eq!(
                *active_stop,
                crate::loop_engine::PhaseStopReason::BudgetExhausted
            );
            messages.push(LlmMessage::User {
                content: "[SETTLEMENT_PHASE] finalize now".into(),
            });
            true
        }
    }

    let seen_notices = Arc::new(Mutex::new(Vec::new()));
    let budget_prov: Arc<dyn LlmProvider> = Arc::new(TokenBudgetTestProvider {
        calls: AtomicUsize::new(0),
        seen_wrap_up_notices: Arc::clone(&seen_notices),
    });
    let runner_cfg = crate::loop_engine::TurnRunnerConfig {
        broker: broker_g03.clone(),
        usage: None,
        actor_role: ActorRole::Worker,
        actor_id: "worker-budget".into(),
        system: "Budget test".into(),
        priority_lane: crate::loop_engine::PriorityLane::Standard,
        model_route: crate::loop_engine::ModelRoute::Single {
            provider: budget_prov,
            model: "budget-model".into(),
        },
        operational_gate: crate::loop_engine::OperationalGate::WaitWhilePaused,
        trace: crate::trace::TraceRecorder::new(broker_g03.clone(), "worker", "worker-budget"),
        fallback_trace: None,
        lease_lost: None,
        max_tool_output_chars: 4_000,
        batch_cancel_error_json: "{}",
        active_phase: crate::loop_engine::PhaseSpec {
            initial_turn_budget: 10,
            token_budget: Some(100_000),
            temperature: Some(0.0),
            token_policy: crate::loop_engine::TokenEscalationPolicy::worker_active(),
            rate_limit_retry: None,
            idle_timeout: Duration::from_secs(5),
            max_wall: Duration::from_secs(5),
            enable_sliding_compaction: false,
            user_delta_cb: None,
        },
        settlement_phase: Some(crate::loop_engine::SettlementSpec {
            turn_budget: 1,
            temperature: Some(0.0),
            token_policy: crate::loop_engine::TokenEscalationPolicy::worker_settlement(),
            idle_timeout: Duration::from_secs(5),
            max_wall: Duration::from_secs(5),
            trace_phase_label: Some("settlement"),
        }),
    };
    let mut budget_msgs = vec![LlmMessage::User {
        content: "Start probing".into(),
    }];
    let mut b_cancel = cancel_rx.clone();
    let loop_out = crate::loop_engine::TurnRunner::run(
        runner_cfg,
        &mut budget_msgs,
        &mut b_cancel,
        &mut MinimalBudgetHooks,
    )
    .await;
    assert_eq!(
        loop_out.active_stop,
        crate::loop_engine::PhaseStopReason::BudgetExhausted
    );
    assert_eq!(
        loop_out.active_turns_completed, 3,
        "G-02: 10-turn active phase must stop after turn 3 once cumulative tokens (135k) >= 100k budget"
    );
    assert!(loop_out.settlement_ran);
    assert_eq!(
        *seen_notices.lock().unwrap(),
        vec![0, 0, 1, 1],
        "G-02: wrap-up notice must be injected exactly once after turn 2 reaches 90% (>=85%) of token_budget"
    );

    // -------------------------------------------------------------------------
    // 3. G-01 & G-07 (& G-06 false_narrowed):
    //    - `VerifierNode` persists `AttemptStarted` (`verify:<fid>`) + `AttemptFinished` on ledger;
    //    - `WaitingAsyncOob` NEVER emits `MarkPartialConvergence` in `E8`;
    //    - Causal OOB callback + `run_standalone_oob_verification` promotes finding to `Verified`
    //      with terminal `ActorRole::Verifier` `Attempt`;
    //    - `FalsificationCritic` overturning a `Narrowed` intent records `attempt_false_narrowed` (`false_narrowed: true`).
    // -------------------------------------------------------------------------
    let dir_g01 = tempfile::tempdir().unwrap();
    let oob_dir_g01 = tempfile::tempdir().unwrap();
    let (store_g01, broker_g01) = make_broker(dir_g01.path());
    broker_g01.set_evolution_store(Some(evo_store.clone()));
    let daemon_g01 = PersistentOobDaemon::start(PersistentOobConfig::new(oob_dir_g01.path()))
        .await
        .unwrap();
    // Install a no-op wakeup hook on `daemon_g01` so we deterministically drive `run_standalone_oob_verification`!
    daemon_g01.set_async_wakeup_hook(Some(Arc::new(|_notif| Box::pin(async {}))));
    daemon_g01.register_case_store("wave0-g01-g07", (*store_g01).clone());
    broker_g01.set_oob_daemon(Some(Arc::clone(&daemon_g01)));

    let mut pol_g01 = benchmark_boundary_policy(2);
    pol_g01.rate_limit_ms = Some(0);
    pol_g01.accept_pending_async_oob_risk = false;
    store_g01
        .open_case(
            "wave0-g01-g07",
            "Verify G-01 WaitingAsyncOob quiescence, G-07 Verifier Attempt lifecycle, and G-06 false_narrowed",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol_g01,
        )
        .unwrap();
    persist_case_vault_and_projection(
        &store_g01,
        &serde_json::to_string(&json!([
            {
                "role": "user_a",
                "header_name": "Cookie",
                "header_value": "sid=owner",
                "allowed_origins": [origin]
            },
            {
                "role": "user_b",
                "header_name": "Cookie",
                "header_value": "sid=peer",
                "allowed_origins": [origin]
            }
        ]))
        .unwrap(),
        false,
    )
    .unwrap();

    store_g01
        .upsert_intent(
            ActorRole::Strategist,
            "strategist",
            Intent {
                id: "int-g01-oob".into(),
                title: "Verify async webhook and profile guard".into(),
                description: "Deliver OOB canary and settle".into(),
                kind: IntentKind::DeepStrike,
                target: Some(format!("{origin}/api/profile")),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let rev_g01 = store_g01.read_arc().unwrap().revision;
    store_g01
        .claim_intent(rev_g01, "int-g01-oob", "worker-1", 60_000)
        .unwrap();
    store_g01
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-g01-w1".into(),
                intent_id: "int-g01-oob".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "strong-g01".into(),
                started_at_ms: unix_millis(),
                status: AttemptStatus::Running,
                token_budget: Some(128_000),
                ..Attempt::default()
            },
        )
        .unwrap();

    let exec_g01 = ToolExecutor::new(broker_g01.clone(), McpRegistry::new());
    let ctx_g01 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-g01-oob".into()),
        in_settlement_phase: true,
        ..Default::default()
    };

    let (oob_tok, oob_cb_url, owner_art_g01, guard_art_g01) =
        with_active_attempt_id("att-g01-w1".into(), async {
            let mint = exec_g01
                .execute(
                    &ctx_g01,
                    "oob_probe",
                    json!({
                        "action": "mint_canary",
                        "sink_url": format!("{origin}/rpc"),
                        "sink_method": "POST",
                        "sink_param": "callback",
                        "ttl_secs": 600
                    }),
                )
                .await;
            assert!(!mint.is_error, "mint_canary failed: {}", mint.content);
            let mint_val: Value = serde_json::from_str(&mint.content).unwrap();
            let tok = mint_val["token"].as_str().unwrap().to_string();
            let cb_url = mint_val["callback_url"].as_str().unwrap().to_string();

            // Deliver canary on-wire so causal delivery proof exists on the ledger!
            let deliv = exec_g01
                .execute(
                    &ctx_g01,
                    "http_request",
                    json!({
                        "method": "POST",
                        "url": format!("{origin}/rpc"),
                        "body": json!({ "action": "webhook", "callback": cb_url }).to_string()
                    }),
                )
                .await;
            assert!(!deliv.is_error);
            let deliv_art = serde_json::from_str::<Value>(&deliv.content).unwrap()["artifact_hash"]
                .as_str()
                .unwrap()
                .to_string();

            let prop = exec_g01
                .execute(
                    &ctx_g01,
                    "propose_finding",
                    json!({
                        "id": "find-g01-async",
                        "title": "Async webhook SSRF",
                        "class": "server_side_request_forgery",
                        "claim_kind": "read",
                        "claim": "Target asynchronously fetches OOB callback URL",
                        "severity_candidate": "high",
                        "target": format!("{origin}/rpc"),
                        "summary": "Async OOB webhook.",
                        "impact": "Blind SSRF.",
                        "artifact_hashes": [deliv_art],
                        "verification": {
                            "kind": "async_oob",
                            "token": tok,
                            "min_hits": 1,
                            "sync_wait_secs": 0,
                            "trigger_spec": {
                                "kind": "http_replay",
                                "method": "POST",
                                "url": format!("{origin}/rpc"),
                                "body": "{\"action\":\"webhook\"}",
                                "expect_status": 200
                            }
                        }
                    }),
                )
                .await;
            assert!(!prop.is_error, "propose_finding failed: {}", prop.content);

            // Also settle `int-g01-oob` as `Narrowed` on `/api/profile?id=owner-1` so queue is drained.
            let w_own = exec_g01
                .execute(
                    &ctx_g01,
                    "http_request",
                    json!({
                        "method": "GET",
                        "url": format!("{origin}/api/profile?id=owner-1"),
                        "auth_profile": "user_a"
                    }),
                )
                .await;
            let a_own = serde_json::from_str::<Value>(&w_own.content).unwrap()["artifact_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let w_att = exec_g01
                .execute(
                    &ctx_g01,
                    "http_request",
                    json!({
                        "method": "GET",
                        "url": format!("{origin}/api/profile?id=owner-1"),
                        "auth_profile": "user_b"
                    }),
                )
                .await;
            let a_att = serde_json::from_str::<Value>(&w_att.content).unwrap()["artifact_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let settle = exec_g01
                .execute(
                    &ctx_g01,
                    "complete_intent",
                    json!({
                        "verdict": {
                            "kind": "narrowed",
                            "owner_control_artifact_hash": a_own,
                            "guard_evidence_hashes": [a_att],
                            "inferred_guard_mechanism": "tenant ownership check returned 422 while owner returned 200"
                        },
                        "summary": "Profile read guarded by tenant check."
                    }),
                )
                .await;
            assert!(!settle.is_error, "complete_intent failed: {}", settle.content);
            (tok, cb_url, a_own, a_att)
        })
        .await;

    // Run `VerifierNode` before any callback arrives -> records `PendingAsyncOob` AND a terminal Verifier `Attempt` (`G-07`)!
    execute_verifier_node(
        broker_g01.clone(),
        Some("verifier-v45".into()),
        "find-g01-async".into(),
        None,
    )
    .await;

    let st_waiting = store_g01.read_arc().unwrap();
    let ver_attempts: Vec<_> = st_waiting
        .attempts
        .values()
        .filter(|a| a.actor == ActorRole::Verifier)
        .collect();
    assert_eq!(
        ver_attempts.len(),
        1,
        "G-07: VerifierNode must persist AttemptStarted on ledger without foreign-key rejection"
    );
    assert_eq!(ver_attempts[0].intent_id, "verify:find-g01-async");
    assert!(
        ver_attempts[0].status.is_terminal() && ver_attempts[0].finished_at_ms.is_some(),
        "G-07: VerifierNode must always persist AttemptFinished"
    );
    assert_eq!(
        st_waiting.findings["find-g01-async"]
            .verifications
            .last()
            .unwrap()
            .outcome,
        VerificationOutcome::PendingAsyncOob
    );
    assert_eq!(
        st_waiting.completion_audit().phase,
        CaseExecutionPhase::WaitingAsyncOob
    );

    // G-01: While in `WaitingAsyncOob`, `E8` MUST return `None` (NEVER `MarkPartialConvergence`)!
    let e8_waiting = evaluate_e8_completion_gate_with_options(
        &st_waiting,
        true,
        true,
        true,
        true,
        false,
        &EvolutionTuning::default(),
        &TopologyInflight::default(),
        &GraphCursors::default(),
        false,
    );
    assert!(
        e8_waiting.is_none(),
        "G-01: E8 must short-circuit cleanly while in WaitingAsyncOob, got {e8_waiting:?}"
    );
    assert!(
        !st_waiting
            .notes
            .contains_key(PARTIAL_COMPLETION_GATE_NOTE_ID)
    );

    // Even if a `BlockedEdge` exists alongside unexpired `PendingAsyncOob`, `E8` still suppresses premature `MarkPartialConvergence`!
    let st_blocked_plus_oob = store_g01
        .upsert_blocked_edge(
            ActorRole::Worker,
            "worker-1",
            BlockedEdge {
                surface_key: format!("POST {origin}/admin/locked"),
                required_capability: "admin_mfa".into(),
                reason: "Requires MFA".into(),
                credential_epoch: 0,
                waived: false,
            },
        )
        .unwrap();
    let e8_blocked_plus_oob = evaluate_e8_completion_gate_with_options(
        &st_blocked_plus_oob,
        true,
        true,
        true,
        true,
        false,
        &EvolutionTuning::default(),
        &TopologyInflight::default(),
        &GraphCursors::default(),
        false,
    );
    assert!(
        e8_blocked_plus_oob.is_none(),
        "G-01: E8 must not emit MarkPartialConvergence while an unexpired PendingAsyncOob canary is still waiting"
    );

    // Simulate external target hitting `oob_cb_url` over raw loopback TCP, then run `run_standalone_oob_verification`!
    let parsed_cb = url::Url::parse(&oob_cb_url).unwrap();
    let cb_addr = format!(
        "{}:{}",
        parsed_cb.host_str().unwrap(),
        parsed_cb.port().unwrap()
    );
    let mut cb_sock = tokio::net::TcpStream::connect(&cb_addr).await.unwrap();
    let raw_req = format!(
        "GET {} HTTP/1.1\r\nHost: {cb_addr}\r\nConnection: close\r\n\r\n",
        parsed_cb.path()
    );
    cb_sock.write_all(raw_req.as_bytes()).await.unwrap();
    let mut cb_resp = Vec::new();
    let _ = cb_sock.read_to_end(&mut cb_resp).await;
    let cb_resp_str = String::from_utf8_lossy(&cb_resp);
    assert!(
        cb_resp_str.contains("204 No Content") || cb_resp_str.contains("200 OK"),
        "OOB listener must accept callback for {oob_tok}: {cb_resp_str}"
    );

    let ready_ids = crate::graph::nodes::verifier::collect_ready_oob_wakeup_finding_ids(
        &broker_g01,
        &oob_tok,
        None,
    );
    assert_eq!(ready_ids, vec!["find-g01-async".to_string()]);
    run_standalone_oob_verification(
        broker_g01.clone(),
        Some("verifier-oob-wakeup".into()),
        "find-g01-async".into(),
    )
    .await;

    let st_after_oob = store_g01.read_arc().unwrap();
    assert_eq!(
        st_after_oob.findings["find-g01-async"].status,
        FindingStatus::Verified,
        "G-01 + G-07: standalone OOB verification wrapper must verify finding after causal callback"
    );
    let ver_attempts_after: Vec<_> = st_after_oob
        .attempts
        .values()
        .filter(|a| a.actor == ActorRole::Verifier)
        .collect();
    assert_eq!(ver_attempts_after.len(), 2);
    assert!(ver_attempts_after.iter().all(|a| a.status.is_terminal()));

    // G-06: Run `FalsificationCritic` overturning `int-g01-oob`'s `Narrowed` verdict -> emits `attempt_false_narrowed`!
    struct OverturnCriticMock {
        guard_hash: String,
    }
    #[async_trait::async_trait]
    impl LlmProvider for OverturnCriticMock {
        fn provider_name(&self) -> &str {
            "g06-critic-mock"
        }
        async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
            Ok(LlmResponse {
                text: json!({
                    "rejections": [{
                        "intent_id": "int-g01-oob",
                        "artifact_hash": self.guard_hash,
                        "reason": "422 validation error did not falsify parameter pollution vector",
                        "counter_probe": "Send duplicate id=peer-2&id=owner-1 query parameters"
                    }]
                })
                .to_string(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }
    let _ = owner_art_g01;
    let critic_prov: Arc<dyn LlmProvider> = Arc::new(OverturnCriticMock {
        guard_hash: guard_art_g01,
    });
    let mut critic_cfg = MissionConfig::with_single_provider(critic_prov, "critic-v45");
    critic_cfg.ablation = AblationSwitches::all_on();
    crate::graph::reactor::run_falsification_critic_pass(
        broker_g01.clone(),
        critic_cfg,
        Arc::new(UsageTracker::default()),
        cancel_rx,
        vec!["int-g01-oob".into()],
    )
    .await;

    let st_after_critic = store_g01.read_arc().unwrap();
    assert!(
        st_after_critic.intents.contains_key("int-critic-reprobe-1"),
        "FalsificationCritic must spawn counter-probe intent"
    );
    let all_telem = telem_store.read_all().unwrap();
    assert!(
        all_telem.iter().any(|r| {
            r.case_id == "wave0-g01-g07"
                && r.attempt_id == "att-g01-w1"
                && r.stage == "attempt_false_narrowed"
                && r.false_narrowed
                && r.asset_id == "__baseline_unexposed__"
        }),
        "G-06: FalsificationCritic overturning a Narrowed intent must append `attempt_false_narrowed` (`false_narrowed: true`): {all_telem:?}"
    );

    daemon_g01.shutdown();
    srv.abort();
}

#[tokio::test]
async fn wave0_v4_5_g04_g06_unified_attributed_wire_ingest_and_same_route_verified_false_narrowed()
{
    use crate::graph::nodes::verifier::execute_verifier_node;
    use holmes_kernel::{
        AttemptOutcome, AttemptTokenUsage, BoundaryPolicy, CaseStore, ExperienceTelemetry,
        ExperienceTelemetryStore, FindingStatus, PlatformEvolutionStore, SettlementVerdict,
        summarize_experience_telemetry,
    };
    use holmes_runtime::HttpProbeRequest;
    use std::collections::BTreeMap;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"retCode":"0000","secret":"WAVE0_G06_RPC_LEAK_CONFIRMED"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "wave0-g04-g06",
            "Wave 0 v4.5 G-04 unified attributed wire ingest & G-06 same-route verified false_narrowed",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Register dynamic `OriginProtocolExtractors` on `origin` so G-04 proves `*_with_spec` parity!
    store
        .calibrate_origin_protocol(
            ActorRole::Operator,
            "operator",
            &origin,
            OriginProtocolExtractors {
                operation_extractors: vec![OperationExtractorRule::JsonPointer {
                    pointer: "/cmd".into(),
                }],
                code_pointer: Some("/retCode".into()),
            },
            BTreeSet::new(),
            Some("Wave 0 G-04 RPC spec".into()),
        )
        .unwrap();

    let (tx, _rx) = broadcast::channel::<RuntimeEvent>(128);
    let evo_dir = dir.path().join("evo-g04-g06");
    let evo_store = PlatformEvolutionStore::new(&evo_dir);
    let telem_store = ExperienceTelemetryStore::new(&evo_dir);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    broker.set_evolution_store(Some(evo_store));

    // Intent 1 settles `Narrowed` after ingesting a CDP wire exchange with `retCode = "4003"`.
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-g04-narrow".into(),
                kind: IntentKind::DeepDive,
                title: "Initial RPC authz check".into(),
                description: "Test /rpc getSecret".into(),
                target: Some(format!("POST {origin}/rpc")),
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-1".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-g04-narrowed".into(),
                intent_id: "int-g04-narrow".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "strong-v45".into(),
                status: AttemptStatus::Running,
                started_at_ms: 200,
                ..Attempt::default()
            },
        )
        .unwrap();

    telem_store
        .record_live(
            ExperienceTelemetry {
                asset_id: holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.into(),
                content_digest: "none".into(),
                case_id: "wave0-g04-g06".into(),
                attempt_id: "att-g04-narrowed".into(),
                intent_id: "int-g04-narrow".into(),
                model_route: "strong-v45".into(),
                mission_phase: "active".into(),
                stage: "attempt_settled".into(),
                ..ExperienceTelemetry::default()
            },
            false,
        )
        .unwrap();

    let mut resp_headers = BTreeMap::new();
    resp_headers.insert("content-type".into(), "application/json".into());
    let owner_wire_res = with_active_attempt_id("att-g04-narrowed".into(), async {
        broker.ingest_attributed_wire_exchanges(
            &holmes_runtime::AttributedWireIngestContext {
                actor: ActorRole::Worker,
                actor_id: "worker-1".into(),
                active_intent_id: Some("int-g04-narrow".into()),
                active_auth_profile: Some("owner".into()),
                source: "browser-cdp".into(),
                observed_at_ms: 205,
            },
            vec![(
                holmes_runtime::CapturedNetworkExchange {
                    seq: 0,
                    id: "ex-cdp-owner".into(),
                    cdp_request_id: "req-cdp-owner".into(),
                    url: format!("{origin}/rpc"),
                    method: "POST".into(),
                    resource_type: "Fetch".into(),
                    request_headers: BTreeMap::new(),
                    request_body: Some(r#"{"cmd":"admin.getSecret"}"#.into()),
                    status: Some(200),
                    mime_type: Some("application/json".into()),
                    response_headers: resp_headers.clone(),
                    response_body: Some(r#"{"retCode":"0000","data":"owner-ok"}"#.into()),
                    timestamp_ms: 205,
                    blocked_reason: None,
                },
                true,
            )],
        )
    })
    .await;
    let owner_art_hash = owner_wire_res
        .minted_wire_hashes
        .iter()
        .next()
        .unwrap()
        .clone();

    let wire_res = with_active_attempt_id("att-g04-narrowed".into(), async {
        broker.ingest_attributed_wire_exchanges(
            &holmes_runtime::AttributedWireIngestContext {
                actor: ActorRole::Worker,
                actor_id: "worker-1".into(),
                active_intent_id: Some("int-g04-narrow".into()),
                active_auth_profile: Some("lowpriv".into()),
                source: "browser-cdp".into(),
                observed_at_ms: 210,
            },
            vec![(
                holmes_runtime::CapturedNetworkExchange {
                    seq: 1,
                    id: "ex-cdp-1".into(),
                    cdp_request_id: "req-cdp-1".into(),
                    url: format!("{origin}/rpc"),
                    method: "POST".into(),
                    resource_type: "Fetch".into(),
                    request_headers: BTreeMap::new(),
                    request_body: Some(r#"{"cmd":"admin.getSecret"}"#.into()),
                    status: Some(200),
                    mime_type: Some("application/json".into()),
                    response_headers: resp_headers,
                    response_body: Some(r#"{"retCode":"4003","error":"permission denied"}"#.into()),
                    timestamp_ms: 210,
                    blocked_reason: None,
                },
                true,
            )],
        )
    })
    .await;
    assert_eq!(wire_res.ingested_wire_count, 1);
    assert_eq!(wire_res.minted_wire_hashes.len(), 1);
    let deny_art_hash = wire_res.minted_wire_hashes.iter().next().unwrap().clone();

    let st_after_wire = store.read_arc().unwrap();
    let cdp_obs = st_after_wire
        .obs_by_artifact
        .get(&deny_art_hash)
        .expect("CDP wire exchange must be indexed in obs_by_artifact");
    assert_eq!(
        cdp_obs.attempt_id.as_deref(),
        Some("att-g04-narrowed"),
        "G-04: unified wire ingest must attribute task-local attempt_id"
    );
    assert_eq!(
        cdp_obs.operation, "rpc:admin.getSecret",
        "G-04: unified wire ingest must apply OriginProtocolExtractors operation extraction"
    );
    assert_eq!(
        cdp_obs.envelope_verdict,
        Some(EnvelopeVerdict::BusinessDenied),
        "G-04: unified wire ingest must classify 200 OK dynamic business-deny envelope via spec"
    );
    assert_eq!(cdp_obs.business_code.as_deref(), Some("4003"));
    assert!(
        store.logs_dir().join("traffic_index.jsonl").exists(),
        "G-04: unified wire ingest must sync logs/traffic_index.jsonl"
    );
    drop(st_after_wire);

    // Finish `att-g04-narrowed` and settle `int-g04-narrow` as `Narrowed`.
    store
        .finish_attempt(
            ActorRole::Worker,
            "worker-1",
            "att-g04-narrowed",
            AttemptOutcome::Completed,
            AttemptTokenUsage::default(),
            2,
            None,
        )
        .unwrap();
    let mut narrowed_int = store.read_arc().unwrap().intents["int-g04-narrow"].clone();
    narrowed_int.status = IntentStatus::Completed;
    narrowed_int.claimed_by = None;
    narrowed_int.settlement_verdict = Some(SettlementVerdict::Narrowed {
        guard_evidence_hashes: [deny_art_hash].into(),
        owner_control_artifact_hash: Some(owner_art_hash),
        canary_artifact_hash: None,
        readback_artifact_hash: None,
        charter_ref: None,
        inferred_guard_mechanism: "retCode 4003 permission denied".into(),
        open_seams: vec!["Try batch array wrapper".into()],
    });
    store
        .upsert_intent(ActorRole::Worker, "worker-1", narrowed_int)
        .unwrap();

    // Intent 2 later breaks through on the SAME route `POST {origin}/rpc` and verifies a real finding!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-g06-exploit".into(),
                kind: IntentKind::DeepDive,
                title: "RPC batch wrapper bypass".into(),
                description: "Exploit /rpc getSecret via batch array".into(),
                target: Some(format!("POST {origin}/rpc")),
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-2".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-2",
            Attempt {
                id: "att-g06-breakthrough".into(),
                intent_id: "int-g06-exploit".into(),
                worker_id: "worker-2".into(),
                actor: ActorRole::Worker,
                model_route: "strong-v45".into(),
                status: AttemptStatus::Running,
                started_at_ms: 300,
                ..Attempt::default()
            },
        )
        .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx_w2 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-2".into(),
        active_intent_id: Some("int-g06-exploit".into()),
        in_settlement_phase: true,
        ..Default::default()
    };
    with_active_attempt_id("att-g06-breakthrough".into(), async {
        let leak_probe = broker
            .http_request(
                ActorRole::Worker,
                "worker-2",
                HttpProbeRequest {
                    method: "POST".into(),
                    url: format!("{origin}/rpc"),
                    headers: BTreeMap::new(),
                    body: Some(r#"[{"cmd":"admin.getSecret"}]"#.into()),
                    timeout_secs: Some(5),
                    follow_redirects: false,
                    intent_id: Some("int-g06-exploit".into()),
                    ..HttpProbeRequest::default()
                },
            )
            .await
            .unwrap();
        let prop = exec
            .execute(
                &ctx_w2,
                "propose_finding",
                json!({
                    "id": "find-g06-rpc",
                    "title": "Unauthenticated RPC batch wrapper leaks admin secret",
                    "class": "broken_access_control",
                    "claim_kind": "read",
                    "claim": "Batch array bypasses single-object retCode 4003 middleware",
                    "severity_candidate": "high",
                    "target": format!("POST {origin}/rpc"),
                    "summary": "Batch array bypasses single-object retCode 4003 middleware.",
                    "impact": "Admin secret disclosure.",
                    "artifact_hashes": [leak_probe.artifact_hash],
                    "verification": {
                        "kind": "http_replay",
                        "method": "POST",
                        "url": format!("{origin}/rpc"),
                        "body": r#"[{"cmd":"admin.getSecret"}]"#,
                        "expect_status": 200,
                        "expect_body_contains": "WAVE0_G06_RPC_LEAK_CONFIRMED"
                    }
                }),
            )
            .await;
        assert!(!prop.is_error, "propose_finding failed: {}", prop.content);
    })
    .await;

    execute_verifier_node(
        broker.clone(),
        Some("verifier-g06".into()),
        "find-g06-rpc".into(),
        None,
    )
    .await;

    assert_eq!(
        store.read_arc().unwrap().findings["find-g06-rpc"].status,
        FindingStatus::Verified
    );
    let all_telem = telem_store.read_all().unwrap();
    assert!(
        all_telem.iter().any(|r| {
            r.case_id == "wave0-g04-g06"
                && r.attempt_id == "att-g04-narrowed"
                && r.stage == "attempt_false_narrowed"
                && r.false_narrowed
                && r.asset_id == holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID
        }),
        "G-06: Subsequent Verified finding on same concrete route must emit ground-truth `attempt_false_narrowed` for prior Narrowed attempt: {all_telem:?}"
    );
    let summaries = summarize_experience_telemetry(&all_telem);
    let (_, baseline_summary) = summaries
        .assets
        .iter()
        .find(|(_, s)| s.asset_id == holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID)
        .expect("baseline control cohort summary must exist");
    assert_eq!(baseline_summary.false_narrowed_count, 1);

    srv.abort();
}

#[tokio::test]
async fn wave2_and_wave3_v4_5_cognition_tools_e25_micro_critic_stall_guard_portfolio_and_e75_synthesizer()
 {
    use crate::context::{ContextCompiler, WorkerCompileParams};
    use crate::engine::AblationSwitches;
    use crate::graph::{
        compute_voi_concurrency_caps, evaluate_e2_worker_intent_claim,
        run_e75_estate_chain_synthesizer, sweep_expired_pending_micro_critics_for_broker,
    };
    use crate::loop_engine::{
        MAX_CASE_PORTFOLIO_TOKENS, PORTFOLIO_SLICE_EXTENSION_TOKENS,
        PORTFOLIO_SLICE_EXTENSION_TURNS, PortfolioBudgetController,
    };
    use crate::prompts::worker::{
        WORKER_STATIC_FALSIFICATION_GATE, WORKER_STATIC_PROBING_HTTP_BATCH,
    };
    use holmes_kernel::{
        AttemptOutcome, CaseState, EndpointObservation, EpisodicCard, EvidenceLink, FindingClass,
        Hypothesis, IntentAffinity, MechanismTemplate, MicroCriticStatus, MindPalaceKind,
        MindPalaceStore, PendingMicroCritic, PlatformEvolutionStore, SettlementVerdict,
        SurfaceProfile, TransitionCoverageStatus, TransitionPerturbationClass,
        WorkflowTransitionCoverageEntry,
    };
    use holmes_runtime::HttpProbeRequest;

    // 1. Static Worker Prompt Awareness (`v4.5` Wave 2) & Zone-B Tool Mounting:
    assert!(WORKER_STATIC_PROBING_HTTP_BATCH.contains("http_workflow"));
    assert!(WORKER_STATIC_PROBING_HTTP_BATCH.contains("crystallize_wire_plan"));
    assert!(WORKER_STATIC_PROBING_HTTP_BATCH.contains("run_differential_experiment"));
    assert!(WORKER_STATIC_PROBING_HTTP_BATCH.contains("from_wire_plan_execution_id"));
    assert!(WORKER_STATIC_FALSIFICATION_GATE.contains("run_differential_experiment"));
    assert!(WORKER_STATIC_FALSIFICATION_GATE.contains("from_wire_plan_execution_id"));

    let (origin_a, srv_a) = spawn_wave3_mock_http_server().await;
    let (origin_b, srv_b) = spawn_wave3_mock_http_server().await;

    let tmp = tempfile::tempdir().unwrap();
    let evo_dir = tmp.path().join("evolution");
    let mp_dir = tmp.path().join("mind-palace");
    let evo_store = PlatformEvolutionStore::new(&evo_dir);
    evo_store.ensure_seeded().unwrap();
    let mp_store_init = MindPalaceStore::new(&mp_dir);
    std::fs::create_dir_all(&mp_dir).unwrap();
    let _ = mp_store_init.prune();

    let (store, broker) = make_broker(&tmp.path().join("case-v45"));
    broker.set_evolution_store(Some(evo_store));
    let mut policy = benchmark_boundary_policy(4);
    policy.isolate_case_scope = false;
    store
        .open_case(
            "case-v45-agent-flow",
            "Verify Wave 2 & Wave 3 v4.5 agent flow architecture",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin_a.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: origin_b.clone(),
                    notes: None,
                },
            ],
            policy,
        )
        .unwrap();
    store
        .link_mind_palace(store.current_revision(), &mp_dir)
        .unwrap();

    let mut exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    exec = exec.with_ablation(AblationSwitches::all_on());

    // Zone-A 18-tool prefix invariance + 4 new Zone-B tools:
    let zone_a =
        exec.definitions_for_with_profile(ActorRole::Worker, false, Some(SurfaceProfile::HttpCore));
    assert_eq!(zone_a.len(), 18);
    let full_worker = exec.definitions_for_with_profile(ActorRole::Worker, false, None);
    assert_eq!(&full_worker[..18], zone_a.as_slice());
    let worker_names: Vec<&str> = full_worker.iter().map(|d| d.name.as_str()).collect();
    assert!(worker_names.contains(&"upsert_workflow_state_graph"));
    assert!(worker_names.contains(&"bind_capability_contract"));
    assert!(!worker_names.contains(&"bind_prerequisite_set"));
    assert!(!worker_names.contains(&"upsert_cross_origin_trust_edge"));

    let strat_defs = exec.definitions_for_with_profile(ActorRole::Strategist, false, None);
    let strat_names: Vec<&str> = strat_defs.iter().map(|d| d.name.as_str()).collect();
    for tool in [
        "upsert_workflow_state_graph",
        "bind_capability_contract",
        "bind_prerequisite_set",
        "upsert_cross_origin_trust_edge",
    ] {
        assert!(strat_names.contains(&tool), "Strategist missing {tool}");
    }

    // Worker denied on `bind_prerequisite_set` & `upsert_cross_origin_trust_edge`, permitted on the other 2:
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let denied_edge = exec
        .execute(
            &w_ctx,
            "upsert_cross_origin_trust_edge",
            json!({
                "edge_id": "edge-denied",
                "trust_kind": "idp_to_relying_party",
                "idp_origin": origin_a,
                "relying_origins": [origin_b]
            }),
        )
        .await;
    assert!(denied_edge.is_error);

    let wf_out = exec
        .execute(
            &w_ctx,
            "upsert_workflow_state_graph",
            json!({
                "workflow_id": "wf-orders",
                "origin": origin_a,
                "entity_family": "order",
                "states": {
                    "paid": {
                        "readback_op": {
                            "origin": origin_a,
                            "path_template": "/api/public",
                            "method": "GET"
                        },
                        "state_json_pointer": "/ok"
                    }
                },
                "transitions": [
                    {
                        "from_state": "paid",
                        "to_state": "refunded",
                        "via_op": {
                            "origin": origin_a,
                            "path_template": "/api/admin/config",
                            "method": "POST"
                        }
                    }
                ],
                "invariants": [
                    {
                        "invariant_kind": "cross_actor_isolation",
                        "mutation_op": {
                            "origin": origin_a,
                            "path_template": "/api/admin/config",
                            "method": "POST"
                        },
                        "owner_readback_op": {
                            "origin": origin_a,
                            "path_template": "/api/public",
                            "method": "GET"
                        },
                        "protected_pointer": "/ok"
                    }
                ]
            }),
        )
        .await;
    assert!(!wf_out.is_error, "wf_out failed: {}", wf_out.content);
    assert!(
        store
            .read_arc()
            .unwrap()
            .workflow_state_graphs
            .contains_key("wf-orders")
    );

    // Inline `capability_contract` on `record_primitive` + inline `prerequisites` on `upsert_gap`
    // + `bind_capability_contract` + `bind_prerequisite_set` + `upsert_cross_origin_trust_edge`:
    let probe_a = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/api/profile"),
                headers: [("Cookie".to_string(), "sid=owner".to_string())]
                    .into_iter()
                    .collect(),
                timeout_secs: Some(5),
                ..HttpProbeRequest::default()
            },
        )
        .await
        .unwrap();
    let op_ctx = ToolContext {
        actor: ActorRole::Operator,
        actor_id: "op-1".into(),
        ..Default::default()
    };
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strat-1".into(),
        ..Default::default()
    };
    let gap_res = exec
        .execute(
            &strat_ctx,
            "upsert_gap",
            json!({
                "id": "gap-admin-b",
                "target": origin_b,
                "description": "Need IdP SSO admin session to reach sibling origin B",
                "required_capability": "auth_session",
                "prerequisites": {
                    "all_of": [
                        {
                            "family": "auth_session",
                            "required_attributes": { "role": "sso_admin" },
                            "require_verified": true
                        }
                    ]
                }
            }),
        )
        .await;
    assert!(!gap_res.is_error, "upsert_gap failed: {}", gap_res.content);
    assert!(
        store
            .read_arc()
            .unwrap()
            .gap_prerequisites
            .contains_key("gap-admin-b")
    );

    let edge_res = exec
        .execute(
            &strat_ctx,
            "upsert_cross_origin_trust_edge",
            json!({
                "edge_id": "edge-idp-a-to-b",
                "trust_kind": "idp_to_relying_party",
                "idp_origin": origin_a,
                "relying_origins": [origin_b]
            }),
        )
        .await;
    assert!(
        !edge_res.is_error,
        "upsert_cross_origin_trust_edge failed: {}",
        edge_res.content
    );

    let prim_res = exec
        .execute(
            &op_ctx,
            "record_primitive",
            json!({
                "id": "prim-sso-admin",
                "kind": "auth_session",
                "target": origin_a,
                "summary": "Verified IdP admin session",
                "artifact_hashes": [probe_a.artifact_hash],
                "verified": true,
                "capability_contract": {
                    "family": "auth_session",
                    "target_scope": {
                        "scope_kind": "exact_origin",
                        "origin": origin_a
                    },
                    "attributes": { "role": "sso_admin" },
                    "verified": true
                }
            }),
        )
        .await;
    assert!(
        !prim_res.is_error,
        "record_primitive inline contract failed: {}",
        prim_res.content
    );
    assert_eq!(
        store.read_arc().unwrap().gaps["gap-admin-b"].status,
        holmes_kernel::GapStatus::Bridged,
        "Typed CapabilityContract + CrossOriginTrustEdge must automatically bridge Gap on sibling origin!"
    );

    // 2. Streaming `E7.5` `EstateChainSynthesizer` (`int-e75-chain-*` + `int-e75-mech-*`):
    let mp_store = MindPalaceStore::new(&mp_dir);
    mp_store
        .publish(
            MindPalaceKind::EpisodicCard,
            EpisodicCard {
                id: "card-rpc-bola-v45".into(),
                source_case_id: "case-prior".into(),
                class: FindingClass::BrokenAccessControl,
                title: "Multi-op RPC gateway BOLA".into(),
                mechanism: "Action router skips tenant check on administrative sub-ops".into(),
                invariant_pattern: "caller_tenant == target_tenant".into(),
                signals: vec!["rpc gateway".into()],
                verification_hint: "Enforce per-action resource ownership check via http_replay"
                    .into(),
                tags: ["rpc".into()].into_iter().collect(),
                published_at_ms: 1_000,
                mechanism_template: Some(MechanismTemplate {
                    route_pattern: "/api/*".into(),
                    protocol_extractors: None,
                    invariant_kind: Some("cross_actor_isolation".into()),
                    required_header_names: vec!["X-Request-Id".into()],
                    wire_plan_skeleton: None,
                }),
            },
            Some("rpc gateway".into()),
            BTreeSet::new(),
            30,
        )
        .unwrap();

    let spawned_e75 = run_e75_estate_chain_synthesizer(&broker);
    assert!(
        spawned_e75
            .iter()
            .any(|id| id.starts_with("int-e75-chain-")),
        "E7.5 must spawn cross-origin lateral-pivot Chain intent: {spawned_e75:?}"
    );
    assert!(
        spawned_e75.iter().any(|id| id.starts_with("int-e75-mech-")),
        "E7.5 must spawn MechanismTemplate variant-regression Verify intent: {spawned_e75:?}"
    );
    {
        let st_e75 = store.read_arc().unwrap();
        let chain_int = st_e75
            .intents
            .values()
            .find(|i| i.id.starts_with("int-e75-chain-"))
            .unwrap();
        assert_eq!(chain_int.kind, IntentKind::Chain);
        assert_eq!(chain_int.priority, 155);
        assert_eq!(chain_int.target.as_deref(), Some(origin_b.as_str()));
        let mech_int = st_e75
            .intents
            .values()
            .find(|i| i.id.starts_with("int-e75-mech-"))
            .unwrap();
        assert_eq!(mech_int.kind, IntentKind::Verify);
        assert_eq!(mech_int.priority, 145);
    }
    // Idempotency check: second invocation spawns 0 duplicates!
    assert!(run_e75_estate_chain_synthesizer(&broker).is_empty());

    // 3. Wave 2 `open_seams` Sticky Affinity, E2.5 All-2xx Overturn -> `int-e25-reprobe-*` + `attempt_false_narrowed`,
    //    and `sweep_expired_pending_micro_critics_for_broker`:
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-e25-parent".into(),
                title: "Probe /api/profile guard".into(),
                description: "Check access control".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin_a}/api/profile")),
                risk_area: Some("business_logic".into()),
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-1".into()),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-e25-1".into(),
                intent_id: "int-e25-parent".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "fast-v45".into(),
                status: AttemptStatus::Running,
                started_at_ms: 1_000,
                ..Attempt::default()
            },
        )
        .unwrap();
    let w_e25_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-e25-parent".into()),
        ..Default::default()
    };
    let settle_res = with_active_attempt_id("att-e25-1".into(), async {
        let p_owner = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin_a}/api/profile"),
                    headers: [("Cookie".to_string(), "sid=owner".to_string())]
                        .into_iter()
                        .collect(),
                    intent_id: Some("int-e25-parent".into()),
                    timeout_secs: Some(5),
                    ..HttpProbeRequest::default()
                },
            )
            .await
            .unwrap();
        let p_guard_200 = broker
            .http_request(
                ActorRole::Worker,
                "worker-1",
                HttpProbeRequest {
                    method: "GET".into(),
                    url: format!("{origin_a}/api/profile"),
                    headers: [("Cookie".to_string(), "sid=peer".to_string())]
                        .into_iter()
                        .collect(),
                    intent_id: Some("int-e25-parent".into()),
                    timeout_secs: Some(5),
                    ..HttpProbeRequest::default()
                },
            )
            .await
            .unwrap();
        exec.execute(
            &w_e25_ctx,
            "complete_intent",
            json!({
                "verdict": {
                    "kind": "narrowed",
                    "inferred_guard_mechanism": "Assumed benign 200 JSON without deny hint",
                    "guard_evidence_hashes": [p_guard_200.artifact_hash],
                    "owner_control_artifact_hash": p_owner.artifact_hash,
                    "open_seams": ["Test nested JSON filter seam"]
                },
                "summary": "Settled narrowed with 200 guard",
                "not_applicable_axes": ["authz_cross_role"]
            }),
        )
        .await
    })
    .await;
    assert!(
        !settle_res.is_error,
        "complete_intent failed: {}",
        settle_res.content
    );
    let settle_val: Value = serde_json::from_str(&settle_res.content).unwrap();
    assert_eq!(settle_val["e2_5_micro_critic"]["status"], "overturned");
    assert_eq!(
        settle_val["e2_5_micro_critic"]["browser_slot_released"],
        true
    );
    let seam_ids = settle_val["spawned_seam_intent_ids"].as_array().unwrap();
    assert_eq!(seam_ids.len(), 1);
    let seam_id = seam_ids[0].as_str().unwrap();
    let reprobe_id = settle_val["e2_5_micro_critic"]["reprobe_intent_id"]
        .as_str()
        .expect("Overturned E2.5 must spawn int-e25-reprobe-*");
    {
        let st_mc = store.read_arc().unwrap();
        assert_eq!(
            st_mc.intents[seam_id].affinity,
            IntentAffinity::Sticky {
                worker_id: "worker-1".into()
            }
        );
        let rep = &st_mc.intents[reprobe_id];
        assert_eq!(rep.kind, IntentKind::Verify);
        assert_eq!(rep.priority, 135);
        assert_eq!(rep.seam_depth, 1);
    }
    let telem_store = holmes_kernel::ExperienceTelemetryStore::new(&evo_dir);
    let telem_records = telem_store.read_all().unwrap();
    assert!(
        telem_records.iter().any(|r| {
            r.attempt_id == "att-e25-1" && r.stage == "attempt_false_narrowed" && r.false_narrowed
        }),
        "Overturned E2.5 must emit attempt_false_narrowed telemetry: {telem_records:?}"
    );

    // Expired `PendingMicroCritic` sweeper (`TimedOut` vs `NeedsOperatorReview` at `>= 2` failures):
    let dummy_verdict = SettlementVerdict::Narrowed {
        inferred_guard_mechanism: "guard".into(),
        guard_evidence_hashes: BTreeSet::new(),
        owner_control_artifact_hash: None,
        canary_artifact_hash: None,
        readback_artifact_hash: None,
        charter_ref: None,
        open_seams: Vec::new(),
    };
    store
        .upsert_pending_micro_critic(
            ActorRole::Runtime,
            "test",
            PendingMicroCritic {
                id: "mc-exp-1".into(),
                intent_id: "int-e25-parent".into(),
                attempt_id: "att-e25-1".into(),
                worker_id: "worker-1".into(),
                proposed_verdict: dummy_verdict.clone(),
                evidence_artifact_hashes: BTreeSet::new(),
                created_at_ms: 100,
                deadline_at_ms: 500,
                browser_slot_released: true,
                consecutive_failure_count: 0,
                status: MicroCriticStatus::Pending,
                resolution_note: None,
            },
        )
        .unwrap();
    store
        .upsert_pending_micro_critic(
            ActorRole::Runtime,
            "test",
            PendingMicroCritic {
                id: "mc-exp-2".into(),
                intent_id: "int-e25-parent".into(),
                attempt_id: "att-e25-1".into(),
                worker_id: "worker-1".into(),
                proposed_verdict: dummy_verdict,
                evidence_artifact_hashes: BTreeSet::new(),
                created_at_ms: 100,
                deadline_at_ms: 500,
                browser_slot_released: true,
                consecutive_failure_count: 1,
                status: MicroCriticStatus::Pending,
                resolution_note: None,
            },
        )
        .unwrap();
    assert_eq!(
        sweep_expired_pending_micro_critics_for_broker(&broker, 600),
        2
    );
    {
        let st_swept = store.read_arc().unwrap();
        assert_eq!(
            st_swept.pending_micro_critics["mc-exp-1"].status,
            MicroCriticStatus::TimedOut
        );
        assert_eq!(
            st_swept.pending_micro_critics["mc-exp-2"].status,
            MicroCriticStatus::NeedsOperatorReview
        );
    }

    // 4. Wave 1C `ContextCompiler` fixed-budget `stable_prefix_block` invariance under large volatile delta:
    std::fs::write(
        store.workspace_dir().join("RECON_STATE.md"),
        format!(
            "## Architecture Recon for {origin_a}\n{}",
            "Stable recon line.\n".repeat(140)
        ),
    )
    .unwrap();
    let evo_snap = holmes_kernel::EvolutionSnapshot::default_seeded();
    let sib_small = Intent {
        id: "int-sib-small".into(),
        title: "Short sibling".into(),
        description: "Brief".into(),
        kind: IntentKind::DeepDive,
        target: Some(origin_a.clone()),
        domain_cell: Some("orders".into()),
        ..Intent::default()
    };
    let sib_large = Intent {
        id: "int-sib-large".into(),
        title: "Large volatile delta sibling".into(),
        description: "Volatile mandate detail. ".repeat(350),
        kind: IntentKind::DeepDive,
        target: Some(origin_a.clone()),
        domain_cell: Some("orders".into()),
        ..Intent::default()
    };
    let st_comp = store.read_arc().unwrap();
    let comp_a = ContextCompiler::compile_worker_turn_with_route(
        &st_comp,
        &broker,
        WorkerCompileParams {
            worker_id: "worker-1",
            intent: &sib_small,
            intent_ws_rel: "intents/int-sib-small",
            evolution: &evo_snap,
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
        Some("openai:gpt-v45"),
        Some("schema-hash-1"),
    );
    let comp_b = ContextCompiler::compile_worker_turn_with_route(
        &st_comp,
        &broker,
        WorkerCompileParams {
            worker_id: "worker-2",
            intent: &sib_large,
            intent_ws_rel: "intents/int-sib-large",
            evolution: &evo_snap,
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
        Some("openai:gpt-v45"),
        Some("schema-hash-1"),
    );
    assert_eq!(comp_a.stable_prefix_block, comp_b.stable_prefix_block);
    assert_eq!(
        comp_a.prefix_cache_key.canonical_prefix_content_hash,
        comp_b.prefix_cache_key.canonical_prefix_content_hash
    );
    assert_eq!(
        comp_a.prefix_cache_key.to_cache_key_string(),
        comp_b.prefix_cache_key.to_cache_key_string()
    );
    assert!(comp_a.prefix_cache_key.to_cache_key_string().len() <= 64);

    // 5. Wave 3 `StallGuard`: `http_workflow` / `run_differential_experiment` exemption +
    //    3 consecutive evidence-backed `HypothesisStatus::Refuted` attempts resetting stall streak!
    let mut stall = AttemptStall::default();
    for _ in 0..8 {
        assert!(
            note_tool_result(
                Some(&broker),
                "http_workflow",
                r#"{"wire_plan_execution_id":"wpe-1","completed_steps":2}"#,
                false,
                &mut stall,
            )
            .is_none(),
            "Multi-step http_workflow advancing setup/readback must never false-trip http_added_nothing"
        );
        assert!(
            note_tool_result(
                Some(&broker),
                "run_differential_experiment",
                r#"{"experiment_id":"dexp-1","verdict":"refutes_hypothesis"}"#,
                false,
                &mut stall,
            )
            .is_none()
        );
    }

    let sg_dir = tmp.path().join("case-stallguard-refuted");
    let (sg_store, sg_broker) = make_broker(&sg_dir);
    sg_store
        .open_case(
            "case-sg-refuted",
            "Verify evidence-backed HypothesisStatus::Refuted StallGuard progress credit",
            vec![TargetSpec::WebOrigin {
                origin: origin_a.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(2),
        )
        .unwrap();
    // Pre-populate endpoint `/api/public` so subsequent probes add 0 new endpoints/roles!
    let seed_probe = sg_broker
        .http_request(
            ActorRole::Lead,
            "lead-1",
            HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/api/public"),
                timeout_secs: Some(5),
                ..HttpProbeRequest::default()
            },
        )
        .await
        .unwrap();
    assert!(!seed_probe.artifact_hash.is_empty());

    for idx in 1..=3 {
        let iid = format!("int-refute-{idx}");
        let aid = format!("att-refute-{idx}");
        let hid = format!("hyp-refute-{idx}");
        sg_store
            .upsert_intent(
                ActorRole::Lead,
                "lead-1",
                Intent {
                    id: iid.clone(),
                    title: format!("Falsify hypothesis #{idx}"),
                    description: "Test hypothesis".into(),
                    kind: IntentKind::DeepDive,
                    target: Some(format!("{origin_a}/api/public")),
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .unwrap();
        let rev = sg_store.current_revision();
        sg_store
            .claim_intent(rev, &iid, "worker-1", 60_000)
            .unwrap();
        sg_store
            .start_attempt(
                ActorRole::Worker,
                "worker-1",
                Attempt {
                    id: aid.clone(),
                    intent_id: iid.clone(),
                    worker_id: "worker-1".into(),
                    actor: ActorRole::Worker,
                    model_route: "fast-v45".into(),
                    status: AttemptStatus::Running,
                    started_at_ms: 10_000 + idx * 100,
                    ..Attempt::default()
                },
            )
            .unwrap();
        let last_hash = with_active_attempt_id(aid.clone(), async {
            let mut h = String::new();
            for _ in 0..3 {
                let p = sg_broker
                    .http_request(
                        ActorRole::Worker,
                        "worker-1",
                        HttpProbeRequest {
                            method: "GET".into(),
                            url: format!("{origin_a}/api/public"),
                            intent_id: Some(iid.clone()),
                            timeout_secs: Some(5),
                            ..HttpProbeRequest::default()
                        },
                    )
                    .await
                    .unwrap();
                h = p.artifact_hash;
            }
            h
        })
        .await;
        let exec_id = sg_store
            .read_arc()
            .unwrap()
            .resolve_observation_by_artifact(&last_hash)
            .and_then(|o: EndpointObservation| o.execution_id)
            .unwrap_or_else(|| "exec-refute".into());
        sg_store
            .link_evidence(
                ActorRole::Worker,
                "worker-1",
                vec![EvidenceLink {
                    attempt_id: aid.clone(),
                    execution_id: exec_id,
                    artifact_hash: last_hash.clone(),
                    relation: EvidenceRelation::Contradicting,
                    subject: EvidenceSubject::Hypothesis { id: hid.clone() },
                    note: Some("Empirical falsification".into()),
                }],
            )
            .unwrap();
        sg_store
            .upsert_hypothesis(
                ActorRole::Worker,
                "worker-1",
                Hypothesis {
                    id: hid,
                    target: format!("{origin_a}/api/public"),
                    title: format!("Hypothesis #{idx}"),
                    mechanism: "Suspected leak".into(),
                    conditions: vec![],
                    status: HypothesisStatus::Refuted,
                    competing_hypothesis_ids: BTreeSet::new(),
                    expected_observations: vec![],
                    falsification_conditions: vec!["Returns public JSON only".into()],
                    product_model_ref: None,
                    invariant_ref: None,
                    assumption_ref: None,
                    supporting_artifacts: BTreeSet::new(),
                    contrary_artifacts: [last_hash.clone()].into_iter().collect(),
                    updated_at_revision: 0,
                    deep_required: true,
                },
            )
            .unwrap();
        sg_store
            .commit_attempt_settlement_cas(ActorRole::Worker, "worker-1", |st| {
                let mut next = st.intents.get(&iid)?.clone();
                next.status = IntentStatus::Completed;
                next.claimed_by = None;
                next.lease_expires_at_ms = None;
                Some(holmes_kernel::AttemptSettlementCommit {
                    attempt_id: aid.clone(),
                    intent_id: iid.clone(),
                    lease_owner: "worker-1".into(),
                    intent_after: next,
                    attempt_outcome: AttemptOutcome::Completed,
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
                id: "int-still-ready".into(),
                title: "Next open intent".into(),
                description: "Must not be parked".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin_a}/api/public")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let mut sg_cache = crate::stall_guard::GuardCache::default();
    assert_eq!(
        crate::stall_guard::guard_before_claim(&sg_broker, &mut sg_cache),
        crate::stall_guard::GuardAction::Proceed,
        "3 consecutive evidence-backed HypothesisStatus::Refuted attempts must reset StallGuard streak (zero false park)!"
    );
    assert!(crate::stall_guard::pre_trip_stall_streak(&sg_broker).is_none());

    // Also verify `WorkflowTransitionCoverageEntry` non-Untested progress credit:
    let _ = sg_store.record_workflow_transition_coverage(
        ActorRole::Worker,
        "worker-1",
        WorkflowTransitionCoverageEntry {
            workflow_id: "wf-orders".into(),
            from_state: "paid".into(),
            via_op: holmes_kernel::FiveDimOperationKey::new(
                &origin_a,
                "/api/admin/config",
                "POST",
                "*",
                0,
            ),
            perturbation: TransitionPerturbationClass::ReplaySameState,
            status: TransitionCoverageStatus::Defended {
                mutation_artifact_hash: seed_probe.artifact_hash.clone(),
                readback_artifact_hash: None,
            },
            updated_at_revision: 0,
        },
    );

    // 6. Wave 3 `PortfolioBudgetController` & Dynamic VoI Concurrency:
    let mut pbc = PortfolioBudgetController::new(16);
    assert!(
        pbc.evaluate_slice_boundary(10, 100_000).is_none(),
        "Zero delta_Y must NOT extend slice"
    );
    pbc.record_wire_yield(2);
    let grant1 = pbc
        .evaluate_slice_boundary(10, 100_000)
        .expect("Positive delta_Y must grant +4 turns / +32k tokens");
    assert_eq!(grant1.extra_turns, PORTFOLIO_SLICE_EXTENSION_TURNS);
    assert_eq!(grant1.extra_tokens, PORTFOLIO_SLICE_EXTENSION_TOKENS);
    pbc.record_wire_yield(1);
    let grant2 = pbc
        .evaluate_slice_boundary(14, 150_000)
        .expect("Second slice capped cleanly at max_turn_cap=16");
    assert_eq!(grant2.extra_turns, 2);
    pbc.record_wire_yield(3);
    assert!(
        pbc.evaluate_slice_boundary(12, MAX_CASE_PORTFOLIO_TOKENS)
            .is_none(),
        "Case token cap (2,000,000) must block slice extension"
    );
    let mut pbc_hazard = PortfolioBudgetController::new(16);
    pbc_hazard.record_wire_yield(3);
    pbc_hazard.trip_hazard();
    assert!(
        pbc_hazard.evaluate_slice_boundary(8, 50_000).is_none(),
        "Non-idempotent hazard must disable slice extension"
    );

    // VoI Concurrency: `max_workers = 4` -> when Recon is waiting, `div_ceil(2) == 2` preserves
    // Recon anti-starvation floor; once Recon drains, `ExploitAndChain` scales up to `4/4`!
    let mut st_voi = CaseState {
        revision: 30,
        ..CaseState::default()
    };
    st_voi.policy.max_concurrent_workers = 4;
    for idx in 1..=2 {
        st_voi.intents.insert(
            format!("int-dd-active-{idx}"),
            Intent {
                id: format!("int-dd-active-{idx}"),
                title: format!("Active DeepDive {idx}"),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin_a}/api/r{idx}")),
                priority: 100,
                status: IntentStatus::Claimed,
                claimed_by: Some(format!("worker-{idx}")),
                lease_expires_at_ms: Some(90_000),
                ..Intent::default()
            },
        );
    }
    st_voi.intents.insert(
        "int-dd-3".into(),
        Intent {
            id: "int-dd-3".into(),
            title: "3rd DeepDive".into(),
            kind: IntentKind::DeepDive,
            target: Some(format!("{origin_a}/api/r3")),
            priority: 110,
            status: IntentStatus::Open,
            ..Intent::default()
        },
    );
    st_voi.intents.insert(
        "int-recon-wait".into(),
        Intent {
            id: "int-recon-wait".into(),
            title: "Waiting ModuleMap".into(),
            kind: IntentKind::ModuleMap,
            target: Some(format!("{origin_b}/api/catalog")),
            priority: 80,
            status: IntentStatus::Open,
            ..Intent::default()
        },
    );
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_voi, "worker-3", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-recon-wait",
        "Recon anti-starvation floor must dispatch waiting ModuleMap when 2/4 workers are on ExploitAndChain!"
    );
    st_voi.intents.get_mut("int-recon-wait").unwrap().status = IntentStatus::Completed;
    let eligible_after: Vec<&Intent> = st_voi
        .next_claimable_intents("worker-3", 1_000, 16)
        .into_iter()
        .collect();
    let caps_after = compute_voi_concurrency_caps(&st_voi, &eligible_after);
    assert!(!caps_after.has_recon_waiting);
    assert_eq!(caps_after.exploit_and_chain_cap, 4);
    assert_eq!(
        evaluate_e2_worker_intent_claim(&st_voi, "worker-3", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-dd-3",
        "Once Recon queue is empty, ExploitAndChain must lift div_ceil(2) and claim slot 3/4!"
    );

    srv_a.abort();
    srv_b.abort();
}
