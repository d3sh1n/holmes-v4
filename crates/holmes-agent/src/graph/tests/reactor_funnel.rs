use super::IdleMockProvider;
use crate::engine::{AblationSwitches, MissionConfig, MissionEngine};
use crate::graph::{get_curator_status, is_semantic_estate_event, load_graph_cursors};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::trace::{parse_trace_json_line_lossless, read_merged_case_trace_lines};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, FindingStatus, Intent, IntentKind, IntentStatus,
    Primitive, TargetSpec, VerificationOutcome,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Notify, broadcast};

#[tokio::test]
async fn issue_101_slice4_worker_propose_to_e3_e4_closed_loop_cursor_restart_and_joinset_drain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"secret_token":"SLICE4_LIVE_SECRET_777"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_id = "case-slice4-closed-loop";
    let case_dir = temp.path().join(case_id);
    let store = CaseStore::new(&case_dir);
    let policy = BoundaryPolicy {
        max_concurrent_workers: 1,
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            case_id,
            "Verify Slice 4 Worker -> E3 -> E4 -> E3 closed loop, cursor restart, and JoinSet drain",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    struct ClosedLoopMockProvider {
        origin: String,
        blind_judge_calls: Arc<AtomicUsize>,
        curator_calls: Arc<AtomicUsize>,
        slow_manual_curator: Arc<AtomicBool>,
        slow_curator_entered: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for ClosedLoopMockProvider {
        fn provider_name(&self) -> &str {
            "slice4-closed-loop-mock"
        }

        fn supports_blind_truth_judge(&self) -> bool {
            true
        }

        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            // 1. Tier-2 Prosecutorial Blind Judge (`BLIND_JUDGE_SYSTEM_PROMPT`)
            if req.system.contains("Prosecutorial Blind Judge") {
                self.blind_judge_calls.fetch_add(1, Ordering::SeqCst);
                let user_msg = req
                    .messages
                    .first()
                    .and_then(|m| match m {
                        LlmMessage::User { content } => Some(content.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                let json_reply = if user_msg.contains("\"tier1_passed\": true") {
                    "{\"verdict\":\"verified\",\"reason\":\"SLICE4_LIVE_SECRET_777 confirmed on wire\",\"repair_hint\":null}"
                } else {
                    "{\"verdict\":\"needs_repair\",\"reason\":\"stale expect_body_contains needle\",\"repair_hint\":\"Set expect_body_contains to SLICE4_LIVE_SECRET_777\"}"
                };
                return Ok(LlmResponse {
                    text: json_reply.into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // 2. Curator (`ActorRole::Curator`): E4 Micro-Curator repair OR Step 7 slow manual drain test
            if req.system.contains("ActorRole::Curator") {
                if self.slow_manual_curator.load(Ordering::SeqCst) {
                    self.slow_curator_entered.notify_waiters();
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return Ok(LlmResponse {
                        text: "slow curator finished".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                if req
                    .messages
                    .iter()
                    .any(|m| matches!(m, LlmMessage::ToolResult { .. }))
                {
                    return Ok(LlmResponse {
                        text: "repaired expect_body_contains".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                let call_no = self.curator_calls.fetch_add(1, Ordering::SeqCst) + 1;
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: format!("tc-cur-slice4-{call_no}"),
                        name: "curate_findings".into(),
                        arguments: json!({
                            "patches": [{
                                "finding_id": "f-slice4-reactive",
                                "verification": {
                                    "kind": "http_replay",
                                    "method": "GET",
                                    "url": format!("{}/api/v1/secret", self.origin),
                                    "expect_status": 200,
                                    "expect_body_contains": "SLICE4_LIVE_SECRET_777"
                                }
                            }]
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // 3. Swarm Worker (`Veteran Specialist`): probe -> propose_finding (stale needle) -> done
            if req.system.contains("Veteran Specialist") {
                let mut probe_hash: Option<String> = None;
                let mut proposed = false;
                for m in &req.messages {
                    if let LlmMessage::ToolResult { name, content, .. } = m {
                        if name == "http_request"
                            && let Ok(v) = serde_json::from_str::<serde_json::Value>(content)
                            && let Some(h) = v.get("artifact_hash").and_then(|s| s.as_str())
                        {
                            probe_hash = Some(h.to_string());
                        }
                        if name == "propose_finding" {
                            proposed = true;
                        }
                    }
                }
                if probe_hash.is_none() {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "tc-w-http".into(),
                            name: "http_request".into(),
                            arguments: json!({
                                "method": "GET",
                                "url": format!("{}/api/v1/secret", self.origin),
                                "headers": { "X-Worker-Initial-Probe": "1" },
                                "timeout_secs": 5
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                if !proposed {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "tc-w-propose".into(),
                            name: "propose_finding".into(),
                            arguments: json!({
                                "id": "f-slice4-reactive",
                                "title": "Unauthenticated API secret exposure",
                                "class": "sensitive_data_exposure",
                                "claim_kind": "read",
                                "severity_candidate": "high",
                                "target": format!("{}/api/v1/secret", self.origin),
                                "summary": "GET /api/v1/secret leaks live secret_token.",
                                "impact": "Credential compromise.",
                                "artifact_hashes": [probe_hash.unwrap()],
                                "verification": {
                                    "kind": "http_replay",
                                    "method": "GET",
                                    "url": format!("{}/api/v1/secret", self.origin),
                                    "expect_status": 200,
                                    "expect_body_contains": "STALE_WRONG_NEEDLE_000"
                                }
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: "completed baseline probe and filed finding".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // 4. Lead Investigator: invokes `dispatch_curator` when asked by Operator in Step 7
            let already_dispatched = req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::ToolResult { name, .. } if name == "dispatch_curator"
                )
            });
            if !already_dispatched {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-lead-cur".into(),
                        name: "dispatch_curator".into(),
                        arguments: json!({ "focus": "slow manual drain verification" }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            Ok(LlmResponse {
                text: "Curator dispatched.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let blind_judge_calls = Arc::new(AtomicUsize::new(0));
    let curator_calls = Arc::new(AtomicUsize::new(0));
    let slow_manual_curator = Arc::new(AtomicBool::new(false));
    let slow_curator_entered = Arc::new(Notify::new());

    let mock_prov: Arc<dyn LlmProvider> = Arc::new(ClosedLoopMockProvider {
        origin: origin.clone(),
        blind_judge_calls: Arc::clone(&blind_judge_calls),
        curator_calls: Arc::clone(&curator_calls),
        slow_manual_curator: Arc::clone(&slow_manual_curator),
        slow_curator_entered: Arc::clone(&slow_curator_entered),
    });

    let (ev_tx, _) = broadcast::channel(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let mut cfg1 = MissionConfig::with_single_provider(Arc::clone(&mock_prov), "mock-slice4");
    cfg1.enable_swarm = true;
    cfg1.enable_strategist = false;
    cfg1.ablation = AblationSwitches::v4_baseline();

    // Zero manual `run_background_verification` calls — GraphReactor drives E2 -> E3 -> E4 -> E3!
    let handle1 = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg1)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let st = store.read_arc().unwrap();
            let verified = st
                .findings
                .get("f-slice4-reactive")
                .is_some_and(|f| f.status == FindingStatus::Verified && f.verifications.len() == 2);
            let seed_done = st
                .intents
                .get("int-seed-1")
                .is_some_and(|i| i.status == IntentStatus::Completed);
            if verified && seed_done && !handle1.is_any_actor_busy() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Worker propose_finding -> E3 NeedsRepair -> E4 MicroCurator -> E3 Verified closed loop must converge");

    {
        let st = store.read_arc().unwrap();
        let f = &st.findings["f-slice4-reactive"];
        assert_eq!(f.status, FindingStatus::Verified);
        assert_eq!(f.verifications.len(), 2);
        assert_eq!(f.verifications[0].outcome, VerificationOutcome::NeedsRepair);
        assert!(
            f.verifications[0]
                .repair_hint
                .as_deref()
                .is_some_and(|h| h.contains("SLICE4_LIVE_SECRET_777"))
        );
        assert_eq!(f.verifications[1].outcome, VerificationOutcome::Verified);
    }
    assert_eq!(curator_calls.load(Ordering::SeqCst), 1);
    assert_eq!(blind_judge_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        handle1.auto_repair_counts().get("f-slice4-reactive"),
        Some(&1)
    );

    // Step 5: Inspect `trace.jsonl` and assert `graph_dispatch` records exist for E2, E3, and E4!
    let trace_lines = read_merged_case_trace_lines(&case_dir);
    let dispatches: Vec<serde_json::Value> = trace_lines
        .iter()
        .flat_map(|l| parse_trace_json_line_lossless(l))
        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("graph_dispatch"))
        .collect();
    assert!(
        dispatches.iter().any(|d| d["edge"] == "E2"),
        "missing E2 graph_dispatch in {dispatches:?}"
    );
    assert!(
        dispatches
            .iter()
            .filter(|d| d["edge"] == "E3" && d["node"] == "verifier:f-slice4-reactive")
            .count()
            >= 2,
        "expected >= 2 E3 graph_dispatch records for verifier:f-slice4-reactive, got {dispatches:?}"
    );
    assert!(
        dispatches.iter().any(|d| {
            d["edge"] == "E4" && matches!(d["node"].as_str(), Some("spec-repair-1" | "curator-1"))
        }),
        "missing E4 graph_dispatch in {dispatches:?}"
    );

    // Step 6: Stop MissionEngine, verify `0600` graph_cursors.json, restart on same RuntimeBroker
    handle1.stop_and_wait(Duration::from_secs(3)).await;
    assert!(!handle1.is_any_actor_busy());

    let cursors_path = store.logs_dir().join("graph_cursors.json");
    assert!(cursors_path.exists(), "graph_cursors.json must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cursors_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "graph_cursors.json must have 0600 permissions");
    }

    let curator_before_restart = curator_calls.load(Ordering::SeqCst);
    let ver_before_restart = store.read_arc().unwrap().findings["f-slice4-reactive"]
        .verifications
        .len();

    let mut cfg2 = MissionConfig::with_single_provider(Arc::clone(&mock_prov), "mock-slice4");
    cfg2.enable_swarm = true;
    cfg2.enable_strategist = false;
    cfg2.ablation = AblationSwitches::v4_baseline();
    let handle2 = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg2)
        .await
        .unwrap();
    assert_eq!(
        handle2.auto_repair_counts().get("f-slice4-reactive"),
        Some(&1),
        "restarted MissionEngine must reload GraphCursors from disk"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(curator_calls.load(Ordering::SeqCst), curator_before_restart);
    assert_eq!(
        store.read_arc().unwrap().findings["f-slice4-reactive"]
            .verifications
            .len(),
        ver_before_restart
    );

    // Step 7: Trigger Lead's `dispatch_curator` (slow mock delay) + immediate `stop_and_wait` drain
    slow_manual_curator.store(true, Ordering::SeqCst);
    let entered_fut = slow_curator_entered.notified();
    handle2.send_chat("Run dispatch_curator now").await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), entered_fut)
        .await
        .expect("Lead dispatch_curator must launch CuratorNode into JoinSet");
    assert!(get_curator_status(case_id).running);

    let drain_started = Instant::now();
    handle2.stop_and_wait(Duration::from_secs(3)).await;
    assert!(
        drain_started.elapsed() < Duration::from_secs(2),
        "JoinSet must abort slow Curator immediately instead of waiting out 30s sleep"
    );
    assert!(
        !get_curator_status(case_id).running,
        "Curator status must be cleanly released (!running) after stop_and_wait"
    );
    assert!(!handle2.is_any_actor_busy());

    srv.abort();
}

#[tokio::test]
async fn issue_101_slice6_e7_estate_projection_khop_context_and_cross_case_tool_isolation() {
    use crate::context::{
        ContextCompiler, WorkerCompileParams, compile_estate_neighborhood_prior,
        sync_and_load_program_context_for_test,
    };
    use crate::tools::{ToolContext, ToolExecutor};
    use holmes_kernel::{
        ESTATE_PRIOR_BANNER, EmbeddedEstateGraph, EstateGraphStore, EstateNodeKind,
        EstateNodeRecord, EvolutionSnapshot,
    };

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let api_origin = format!("http://127.0.0.1:{port_a}");

    let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = listener_b.local_addr().unwrap().port();
    let admin_origin = format!("http://127.0.0.1:{port_b}");

    let srv_a = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_a.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, body) = if first.contains("/api/v1/exports/debug") {
                    ("200 OK", r#"{"export_secret":"ACME_CASE_A_SECRET_9001"}"#)
                } else {
                    ("404 Not Found", r#"{"error":"not_found"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    let srv_b = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener_b.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = r#"{"error":"mTLS_enforced_on_admin"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let estate: Arc<dyn EstateGraphStore> =
        Arc::new(EmbeddedEstateGraph::open(temp.path().join("platform/estate")).unwrap());

    // Seed an isolated foreign tenant `prog-victim` in the same physical DB to test tenant isolation.
    estate
        .bulk_upsert_raw(
            "prog-victim",
            &[EstateNodeRecord::new(
                "prog-victim",
                EstateNodeKind::FindingRootCause,
                "finding_rc:victim-secret",
                "VICTIM_TENANT_CROWN_JEWEL_999",
                "Foreign tenant secret VICTIM_TENANT_CROWN_JEWEL_999",
                json!({}),
                1_700_000_000_000,
            )],
            &[],
        )
        .unwrap();

    // 1. Run Case A (`prog-acme`) under `MissionEngine` with `EmbeddedEstateGraph` attached.
    let case_a_dir = temp.path().join("case-acme-a");
    let store_a = CaseStore::new(&case_a_dir);
    store_a
        .open_case(
            "case-acme-a",
            "Audit api.acme.test and project Estate Graph via E7",
            vec![TargetSpec::WebOrigin {
                origin: api_origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store_a
        .link_program(
            ActorRole::Operator,
            "operator",
            "prog-acme",
            Some("Acme Unified Program".into()),
            vec![api_origin.clone()],
        )
        .unwrap();

    let (tx_a, _) = broadcast::channel(64);
    let broker_a = RuntimeBroker::new(store_a.clone(), ApprovalHub::new(), tx_a).unwrap();
    broker_a.set_estate_graph(Some(Arc::clone(&estate)));
    broker_a
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            &json!([{
                "id": "user_a",
                "role": "user_a",
                "headers": { "X-Acme-Role": "user_a" }
            }])
            .to_string(),
            true,
        )
        .unwrap();

    struct CaseASlice6Provider {
        api_origin: String,
    }
    #[async_trait::async_trait]
    impl LlmProvider for CaseASlice6Provider {
        fn provider_name(&self) -> &str {
            "mock-slice6-case-a"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            let is_worker = req.system.contains("Veteran Specialist");
            if !is_worker {
                return Ok(LlmResponse {
                    text: "ack".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let already_completed = req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::ToolResult { name, .. } if name == "complete_intent" || name == "propose_finding"
                )
            });
            if already_completed {
                return Ok(LlmResponse {
                    text: "done".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let found_hash = req.messages.iter().rev().find_map(|m| match m {
                LlmMessage::ToolResult { name, content, .. } if name == "http_request" => {
                    serde_json::from_str::<serde_json::Value>(content)
                        .ok()?
                        .get("artifact_hash")?
                        .as_str()
                        .map(ToOwned::to_owned)
                }
                _ => None,
            });
            let debug_url = format!("{}/api/v1/exports/debug", self.api_origin);
            let calls = match found_hash {
                None => vec![
                    ToolCall {
                        id: "tc-a-http".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": debug_url,
                            "auth_profile": "user_a"
                        }),
                    },
                    ToolCall {
                        id: "tc-a-de".into(),
                        name: "record_dead_end".into(),
                        arguments: json!({
                            "fingerprint": "graphql-introspection-blocked",
                            "target": self.api_origin,
                            "reason": "/graphql introspection returns 403 disabled"
                        }),
                    },
                ],
                Some(art_hash) => vec![
                    ToolCall {
                        id: "tc-a-prim".into(),
                        name: "record_primitive".into(),
                        arguments: json!({
                            "id": "prim-acme-oidc",
                            "kind": "auth_session",
                            "target": self.api_origin,
                            "summary": "Shared Acme OIDC SSO session cookie",
                            "conditions": ["sso:acme-corp-oidc"],
                            "artifact_hashes": [art_hash.clone()],
                            "verified": true
                        }),
                    },
                    ToolCall {
                        id: "tc-a-find".into(),
                        name: "propose_finding".into(),
                        arguments: json!({
                            "id": "f-acme-export-leak",
                            "title": "Unauthenticated Debug Export Secret Exposure",
                            "class": "sensitive_data_exposure",
                            "claim_kind": "read",
                            "severity_candidate": "high",
                            "target": debug_url,
                            "summary": "Debug export endpoint leaks internal export_secret",
                            "impact": "Cross-tenant export secret compromise",
                            "granularity": "namespace_policy",
                            "root_cause_key": format!("ns://{}/api/v1#unauthenticated-debug-export", self.api_origin),
                            "artifact_hashes": [art_hash],
                            "verification": {
                                "kind": "http_replay",
                                "method": "GET",
                                "url": debug_url,
                                "expect_status": 200,
                                "expect_body_contains": "ACME_CASE_A_SECRET_9001"
                            }
                        }),
                    },
                    ToolCall {
                        id: "tc-a-done".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "id": "int-seed-1",
                            "outcome": "Verified debug export leak and recorded SSO boundary + GraphQL dead-end."
                        }),
                    },
                ],
            };
            Ok(LlmResponse {
                text: String::new(),
                tool_calls: calls,
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let mut cfg_a = MissionConfig::with_single_provider(
        Arc::new(CaseASlice6Provider {
            api_origin: api_origin.clone(),
        }),
        "mock-slice6",
    );
    cfg_a.enable_strategist = false;
    cfg_a.ablation.auto_curator = false;

    let handle_a = MissionEngine::start(broker_a.clone(), McpRegistry::new(), cfg_a)
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let st = store_a.read_arc().unwrap();
            let f_verified = st
                .findings
                .get("f-acme-export-leak")
                .is_some_and(|f| f.status == FindingStatus::Verified);
            let seed_done = st
                .intents
                .get("int-seed-1")
                .is_some_and(|i| i.status == IntentStatus::Completed);
            let proj_rev = estate
                .case_projected_revision("prog-acme", "case-acme-a")
                .unwrap_or(0);
            if f_verified && seed_done && proj_rev >= st.revision {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Case A must verify finding, complete intent, and project via E7");

    let final_rev_a = store_a.current_revision();
    let case_a_art_hash = store_a.read_arc().unwrap().findings["f-acme-export-leak"]
        .artifact_hashes
        .iter()
        .next()
        .cloned()
        .unwrap();
    handle_a.stop_and_wait(Duration::from_secs(2)).await;

    let cursors_a = load_graph_cursors(&store_a.logs_dir()).expect("Case A graph_cursors.json");
    assert!(
        cursors_a.last_estate_projected_rev >= final_rev_a,
        "E7 must persist cursors.last_estate_projected_rev ({} vs {})",
        cursors_a.last_estate_projected_rev,
        final_rev_a
    );
    let trace_a = read_merged_case_trace_lines(&case_a_dir);
    let e7_dispatches: Vec<serde_json::Value> = trace_a
        .iter()
        .flat_map(|l| parse_trace_json_line_lossless(l))
        .filter(|v| {
            v.get("kind").and_then(|k| k.as_str()) == Some("graph_dispatch")
                && v.get("edge").and_then(|e| e.as_str()) == Some("E7")
                && v.get("node").and_then(|n| n.as_str()) == Some("estate_projector")
        })
        .collect();
    assert!(
        !e7_dispatches.is_empty(),
        "trace.jsonl must record E7 estate_projector graph_dispatch"
    );

    // 2. Open Case B (`prog-acme`, sibling origin `admin.acme.test`) and verify `< 10ms` k-hop priors!
    let case_b_dir = temp.path().join("case-acme-b");
    let store_b = CaseStore::new(&case_b_dir);
    store_b
        .open_case(
            "case-acme-b",
            "Audit sibling admin.acme.test",
            vec![TargetSpec::WebOrigin {
                origin: admin_origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store_b
        .link_program(
            ActorRole::Operator,
            "operator",
            "prog-acme",
            Some("Acme Unified Program".into()),
            vec![admin_origin.clone()],
        )
        .unwrap();

    let (tx_b, _) = broadcast::channel(64);
    let broker_b = RuntimeBroker::new(store_b.clone(), ApprovalHub::new(), tx_b).unwrap();
    broker_b.set_estate_graph(Some(Arc::clone(&estate)));

    let sample_intent = Intent {
        id: "int-b-recon".into(),
        title: "Triage admin.acme.test".into(),
        description: "Inspect sibling admin portal".into(),
        target: Some(admin_origin.clone()),
        kind: IntentKind::DeepDive,
        ..Intent::default()
    };
    let evo_snap = EvolutionSnapshot::default_seeded();

    let lead_prog_ctx = sync_and_load_program_context_for_test(&broker_b).unwrap();
    assert!(lead_prog_ctx.contains(ESTATE_PRIOR_BANNER));

    let st_b = store_b.read_arc().unwrap();
    let t_prior = Instant::now();
    let direct_prior = compile_estate_neighborhood_prior(
        &st_b,
        &broker_b,
        std::slice::from_ref(&admin_origin),
        2_400,
    )
    .expect("cross-Case k-hop estate prior");
    let prior_elapsed = t_prior.elapsed();
    assert!(
        prior_elapsed < Duration::from_millis(5),
        "compile_estate_neighborhood_prior must run in < 5ms (took {prior_elapsed:?})"
    );
    assert!(direct_prior.starts_with(ESTATE_PRIOR_BANNER));

    let t0 = Instant::now();
    let worker_ctx = ContextCompiler::compile_worker_turn(
        &st_b,
        &broker_b,
        WorkerCompileParams {
            worker_id: "worker-b-1",
            intent: &sample_intent,
            intent_ws_rel: "intents/int-b-recon",
            evolution: &evo_snap,
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
    );
    let strat_ctx = ContextCompiler::compile_strategist_turn(
        &st_b,
        &broker_b,
        AblationSwitches::all_on(),
        None,
    );
    let compile_elapsed = t0.elapsed();
    assert!(
        compile_elapsed < Duration::from_millis(10),
        "k-hop ContextCompiler injection must run in < 10ms (took {compile_elapsed:?})"
    );
    assert!(worker_ctx.system.contains("Veteran Specialist"));
    assert!(!worker_ctx.system.contains("worker-b-1"));
    assert!(!worker_ctx.system.contains("ScopedContextLens"));
    assert!(!worker_ctx.system.contains(ESTATE_PRIOR_BANNER));
    let worker_user = match &worker_ctx.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected User message, got {other:?}"),
    };
    assert!(worker_user.contains("Worker Slot: `worker-b-1`"));
    assert!(worker_user.contains("Focused ScopedContextLens:"));
    assert_eq!(
        worker_user.matches(ESTATE_PRIOR_BANNER).count(),
        1,
        "ESTATE_PRIOR_BANNER must occur exactly once in initial_messages[0]"
    );
    assert!(worker_user.contains("unauthenticated-debug-export"));
    assert!(worker_user.contains("graphql-introspection-blocked"));
    assert!(worker_user.contains("/api/v1/exports/debug"));
    assert!(!worker_user.contains("VICTIM_TENANT_CROWN_JEWEL_999"));

    let strat_user = match &strat_ctx.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected User message, got {other:?}"),
    };
    assert!(strat_user.contains(ESTATE_PRIOR_BANNER));
    assert!(strat_user.contains("unauthenticated-debug-export"));
    assert!(strat_user.contains("graphql-introspection-blocked"));

    // Record shared SSO boundary on Case B and sync Case B into `estate` for `shortest_path` & `shared_siblings`.
    let b_prim_art = store_b
        .store_artifact(
            ActorRole::Worker,
            "worker-b-1",
            "application/json",
            "oidc-discovery",
            br#"{"issuer":"https://sso.acme.test"}"#,
        )
        .unwrap();
    store_b
        .record_primitive(
            ActorRole::Worker,
            "worker-b-1",
            Primitive {
                id: "prim-b-oidc".into(),
                kind: "auth_session".into(),
                target: admin_origin.clone(),
                summary: "Admin portal uses same Acme OIDC SSO".into(),
                conditions: vec!["sso:acme-corp-oidc".into()],
                artifact_hashes: [b_prim_art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    estate
        .sync_case_state("prog-acme", &store_b.read_arc().unwrap())
        .unwrap();

    // 3. Verify `query_estate_graph` tool gating + all 4 modes + malicious `program_id` tenant isolation!
    let exec_b = ToolExecutor::new(broker_b.clone(), McpRegistry::new());
    let cur_st_b = store_b.read_arc().unwrap();
    let worker_tool_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-b-1".into(),
        active_intent_id: Some("int-b-recon".into()),
        ..Default::default()
    };
    assert!(
        exec_b
            .definitions_for_context(&worker_tool_ctx, &cur_st_b, AblationSwitches::all_on())
            .iter()
            .any(|d| d.name == "query_estate_graph")
    );
    assert!(
        exec_b
            .definitions_for_swarm_supervisor()
            .await
            .iter()
            .any(|d| d.name == "query_estate_graph")
    );
    assert!(
        !exec_b
            .settlement_definitions_for_worker()
            .await
            .iter()
            .any(|d| d.name == "query_estate_graph"),
        "settlement_definitions_for_worker must NEVER expose query_estate_graph"
    );

    let nbr_out = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "neighborhood",
                "seeds": [admin_origin],
                "max_hops": 3,
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!nbr_out.is_error, "{}", nbr_out.content);
    let nbr_val: serde_json::Value = serde_json::from_str(&nbr_out.content).unwrap();
    assert_eq!(nbr_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert_eq!(nbr_val["program_id"], "prog-acme");
    assert!(!nbr_out.content.contains("VICTIM_TENANT_CROWN_JEWEL_999"));
    assert!(nbr_out.content.contains(&api_origin));

    let path_out = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "shortest_path",
                "from": admin_origin,
                "to": "unauthenticated-debug-export",
                "max_hops": 6,
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!path_out.is_error, "{}", path_out.content);
    let path_val: serde_json::Value = serde_json::from_str(&path_out.content).unwrap();
    assert_eq!(path_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert!(!path_val["paths"].as_array().unwrap().is_empty());

    let sib_out = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "shared_siblings",
                "target": admin_origin,
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!sib_out.is_error, "{}", sib_out.content);
    let sib_val: serde_json::Value = serde_json::from_str(&sib_out.content).unwrap();
    assert_eq!(sib_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert!(
        sib_val["siblings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["canonical_key"] == api_origin),
        "shared_siblings must discover Case A sibling origin: {sib_val}"
    );

    let search_hit = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "search",
                "query": "unauthenticated-debug-export",
                "kind": "finding_root_cause",
                "program_id": "prog-victim"
            }),
        )
        .await;
    assert!(!search_hit.is_error, "{}", search_hit.content);
    let search_val: serde_json::Value = serde_json::from_str(&search_hit.content).unwrap();
    assert_eq!(search_val["prior_notice"], ESTATE_PRIOR_BANNER);
    assert_eq!(search_val["hits"].as_array().unwrap().len(), 1);

    let victim_leak_search = exec_b
        .execute(
            &worker_tool_ctx,
            "query_estate_graph",
            json!({
                "mode": "search",
                "query": "VICTIM_TENANT_CROWN_JEWEL_999",
                "program_id": "prog-victim"
            }),
        )
        .await;
    let victim_val: serde_json::Value = serde_json::from_str(&victim_leak_search.content).unwrap();
    assert!(
        victim_val["hits"].as_array().unwrap().is_empty(),
        "malicious program_id argument must NEVER bypass ledger tenant isolation"
    );

    // 4. Prove `Prior != Proof`: proposing a Finding in Case B without current-Case on-wire proof fails!
    let admin_debug_url = format!("{admin_origin}/api/v1/exports/debug");
    let reject_foreign_hash = exec_b
        .execute(
            &worker_tool_ctx,
            "propose_finding",
            json!({
                "id": "f-admin-unverified-prior",
                "title": "Claimed Debug Export Leak from Estate Prior",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": admin_debug_url,
                "summary": "Copied from Case A Estate Prior without probing Case B",
                "impact": "Secret exposure",
                "artifact_hashes": [case_a_art_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": admin_debug_url,
                    "expect_status": 200,
                    "expect_body_contains": "ACME_CASE_A_SECRET_9001"
                }
            }),
        )
        .await;
    assert!(
        reject_foreign_hash.is_error,
        "propose_finding in Case B citing Case A's foreign artifact_hash must be rejected: {}",
        reject_foreign_hash.content
    );
    assert!(
        !store_b
            .read_arc()
            .unwrap()
            .findings
            .contains_key("f-admin-unverified-prior")
    );

    // Even if Worker probes Case B (getting 403) and proposes claiming Case A's secret, Truth Gate #2 falsifies it!
    let probe_b = exec_b
        .execute(
            &worker_tool_ctx,
            "http_request",
            json!({ "method": "GET", "url": admin_debug_url }),
        )
        .await;
    let b_hash =
        serde_json::from_str::<serde_json::Value>(&probe_b.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let prop_b = exec_b
        .execute(
            &worker_tool_ctx,
            "propose_finding",
            json!({
                "id": "f-admin-falsified-prior",
                "title": "Claimed Debug Export Leak on Admin",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": admin_debug_url,
                "summary": "Speculative copy of Case A prior onto protected admin origin",
                "impact": "Secret exposure",
                "artifact_hashes": [b_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": admin_debug_url,
                    "expect_status": 200,
                    "expect_body_contains": "ACME_CASE_A_SECRET_9001"
                }
            }),
        )
        .await;
    if !prop_b.is_error {
        let receipt = broker_b
            .run_background_verification(
                "verifier-b",
                Some("test".into()),
                "f-admin-falsified-prior",
            )
            .await
            .unwrap();
        assert_eq!(receipt.outcome, VerificationOutcome::Falsified);
        assert_ne!(
            store_b.read_arc().unwrap().findings["f-admin-falsified-prior"].status,
            FindingStatus::Verified
        );
    }

    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn wave4_e7_semantic_event_filtering_skips_noise_and_flushes_on_idle() {
    use holmes_kernel::{
        BlockedEdge, CognitionNote, DomainFixture, EmbeddedEstateGraph, EstateGraphStore, Event,
        Goal, GoalStatus, NoteKind,
    };

    let temp = tempfile::tempdir().unwrap();
    let estate: Arc<dyn EstateGraphStore> =
        Arc::new(EmbeddedEstateGraph::open(temp.path().join("estate")).unwrap());
    let case_dir = temp.path().join("case-wave4-e7");
    let store = CaseStore::new(&case_dir);
    let origin = "http://127.0.0.1:19999".to_string();
    store
        .open_case(
            "case-wave4-e7",
            "Verify E7 semantic event filtering and immediate idle flush",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    store
        .link_program(
            ActorRole::Operator,
            "operator",
            "prog-wave4-e7",
            Some("Wave 4 E7 Program".into()),
            vec![origin.clone()],
        )
        .unwrap();
    // Pre-seed a Completed intent so E0 does not spawn extra background worker traffic during noise assertions.
    store
        .upsert_intent(
            ActorRole::Runtime,
            "seed",
            Intent {
                id: "int-seed-done".into(),
                title: "Already completed baseline".into(),
                description: "Baseline done".into(),
                target: Some(origin.clone()),
                status: IntentStatus::Completed,
                ..Intent::default()
            },
        )
        .unwrap();

    // Unit-check semantic vs noise event classification directly:
    assert!(!is_semantic_estate_event(&Event::CognitionNoteRecorded {
        note: CognitionNote {
            id: "n1".into(),
            kind: NoteKind::Strategy,
            target: None,
            content: "note".into(),
            artifact_hashes: BTreeSet::new(),
            calibrated_confirmed: None,
            taint_carrying: false,
            recorded_at_revision: 1,
        }
    }));
    assert!(!is_semantic_estate_event(&Event::IntentClaimed {
        intent_id: "int-1".into(),
        worker_id: "w1".into(),
        lease_expires_at_ms: 99_999,
    }));
    assert!(is_semantic_estate_event(&Event::BlockedEdgeUpserted {
        edge: BlockedEdge {
            surface_key: format!("POST {origin}/api/login"),
            required_capability: "auth_session".into(),
            reason: "CAPTCHA".into(),
            credential_epoch: 0,
            waived: false,
        }
    }));
    assert!(is_semantic_estate_event(&Event::DomainFixturesUpdated {
        fixtures: Vec::new(),
        internal_candidates: BTreeSet::from(["http://meta.internal".to_string()]),
        anonymous_public_callsites: BTreeSet::new(),
    }));

    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    broker.set_estate_graph(Some(Arc::clone(&estate)));
    let mut cfg = MissionConfig::with_single_provider(Arc::new(IdleMockProvider), "mock-e7");
    cfg.enable_swarm = false;
    cfg.enable_strategist = false;
    cfg.ablation.auto_curator = false;

    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();

    // Wait for initial cold sync (`last_estate_projected_rev == 0`) to finish immediately on idle.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if estate
                .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
                .unwrap_or(0)
                >= store.current_revision()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("initial E7 sync must flush immediately when idle");

    let count_e7_dispatches = || -> usize {
        read_merged_case_trace_lines(&case_dir)
            .iter()
            .flat_map(|l| parse_trace_json_line_lossless(l))
            .filter(|v| {
                v.get("kind").and_then(|k| k.as_str()) == Some("graph_dispatch")
                    && v.get("edge").and_then(|e| e.as_str()) == Some("E7")
            })
            .count()
    };
    let e7_before_noise = count_e7_dispatches();
    let proj_before_noise = estate
        .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
        .unwrap();

    // Emit pure non-semantic revisions (notes, goal status, open intent upsert, claim lease).
    for idx in 1..=4 {
        store
            .record_note(
                ActorRole::Worker,
                "w1",
                CognitionNote {
                    id: format!("note-noise-{idx}"),
                    kind: NoteKind::Modeling,
                    target: None,
                    content: format!("Intermediate scratch note #{idx}"),
                    artifact_hashes: BTreeSet::new(),
                    calibrated_confirmed: None,
                    taint_carrying: false,
                    recorded_at_revision: 0,
                },
            )
            .unwrap();
    }
    store
        .upsert_goal(
            ActorRole::Strategist,
            "strategist-1",
            Goal {
                id: "goal-noise".into(),
                title: "Check order invariants".into(),
                status: GoalStatus::InProgress,
                ..Goal::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-open-lease".into(),
                title: "Open lease test".into(),
                description: "Pure queue churn".into(),
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .claim_intent(store.current_revision(), "int-open-lease", "w-ext", 60_000)
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        count_e7_dispatches(),
        e7_before_noise,
        "Pure note/goal/claim/lease revisions MUST NOT trigger E7 dispatches!"
    );
    assert_eq!(
        estate
            .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
            .unwrap(),
        proj_before_noise
    );

    // Now emit a semantic estate mutation (`DomainFixturesUpdated`) while all actors are idle ->
    // must flush IMMEDIATELY without waiting out the 3s debounce!
    let t_sem = Instant::now();
    store
        .update_domain_fixtures(
            ActorRole::Runtime,
            "harvester",
            vec![DomainFixture {
                entity_type: "order".into(),
                id_value: "1001".into(),
                owner_role: "user_a".into(),
                created_by_holmes: true,
                verified: true,
                tombstoned: false,
                credential_epoch: 0,
            }],
            BTreeSet::new(),
        )
        .unwrap();
    let expected_rev = store.current_revision();
    tokio::time::timeout(Duration::from_millis(800), async {
        loop {
            if estate
                .case_projected_revision("prog-wave4-e7", "case-wave4-e7")
                .unwrap_or(0)
                >= expected_rev
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Semantic estate event while idle must flush E7 immediately (< 800ms, not 3s)");
    assert!(t_sem.elapsed() < Duration::from_secs(1));
    assert_eq!(count_e7_dispatches(), e7_before_noise + 1);

    handle.stop_and_wait(Duration::from_secs(2)).await;
}
