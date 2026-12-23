use super::common::{
    ScriptedProvider, loopback_origin_target, open_switch_case, spawn_counting_target, wait_until,
};
use crate::bench_tsec::benchmark_boundary_policy;
use crate::engine::{MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{
    ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall, ToolDefinition,
};
use crate::tools::{ToolContext, ToolExecutor};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, FindingClass, FindingStatus, GapStatus, Intent,
    IntentKind, IntentStatus, SeverityCandidate, TargetSpec, VerificationSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn http_telemetry_input_gate_and_complete_intent_reactive_wakeup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let resp = if first.contains("/api/admin/export") {
                    let body = r#"{"error":"unauthorized"}"#;
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = r#"{"ok":true}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nSet-Cookie: session_id=tok_live_999; Path=/; HttpOnly\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "reactive-http-case",
            "Verify HTTP input gate & reactive wakeup",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(2),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead",
            Intent {
                id: "int-admin-export".into(),
                title: "Test /api/admin/export".into(),
                description: "Audit admin export route".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                priority: 72,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker, McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-admin-export".into()),
        ..Default::default()
    };

    // 1. 401 on /api/admin/export auto-records an Open auth_session Gap via HTTP Input Gate.
    let out1 = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/admin/export") }),
        )
        .await;
    assert!(!out1.is_error, "http_request 401 failed: {}", out1.content);
    let snap1 = store.read_arc().unwrap();
    assert!(
        snap1
            .gaps
            .values()
            .any(|g| g.required_capability == "auth_session" && g.status == GapStatus::Open),
        "expected Open auth_session Gap from 401 telemetry"
    );

    // 2. Worker parks its intent waiting for `auth_session`.
    let out_park = exec
        .execute(
            &ctx,
            "complete_intent",
            json!({
                "outcome": "parked",
                "blocker_capability": "auth_session",
                "summary": "Blocked by 401 on /api/admin/export; parked until auth_session acquired."
            }),
        )
        .await;
    assert!(
        !out_park.is_error,
        "complete_intent failed: {}",
        out_park.content
    );
    assert_eq!(
        store.read_arc().unwrap().intents["int-admin-export"].status,
        IntentStatus::Parked
    );

    // 3a. An unverified passive `auth_session` candidate primitive (`verified: false`) wakes the
    //     single-capability `Parked` intent back to `Open` WITHOUT prematurely marking `GapStatus::Bridged` (`G-05`)!
    let seed_art_hash = snap1
        .artifacts
        .keys()
        .next()
        .expect("401 artifact recorded")
        .clone();
    let snap_unver = store
        .record_primitive(
            ActorRole::Runtime,
            "telemetry",
            holmes_kernel::Primitive {
                id: "prim-candidate-cookie".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "Unverified candidate session cookie".into(),
                artifact_hashes: [seed_art_hash].into(),
                verified: false,
                ..holmes_kernel::Primitive::default()
            },
        )
        .unwrap();
    assert_eq!(
        snap_unver.intents["int-admin-export"].status,
        IntentStatus::Open
    );
    assert!(
        snap_unver
            .gaps
            .values()
            .all(|g| g.status == GapStatus::Open),
        "G-05: unverified passive auth_session primitive must wake Parked intent without prematurely marking Gap Bridged"
    );

    // 3b. Re-park `int-admin-export` and hit `POST /login` receiving `200 OK` + `Set-Cookie: HttpOnly` ->
    //     HTTP Input Gate + passive login harvest persists verified `prim-auto-session-*` into Vault,
    //     auto-bridging the Gap (`Open -> Bridged`) AND waking `int-admin-export` back to `Open`!
    let out_repark = exec
        .execute(
            &ctx,
            "complete_intent",
            json!({
                "outcome": "parked",
                "blocker_capability": "auth_session",
                "summary": "Re-parked awaiting verified login session."
            }),
        )
        .await;
    assert!(
        !out_repark.is_error,
        "re-park complete_intent failed: {}",
        out_repark.content
    );
    let out2 = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "POST", "url": format!("{origin}/login") }),
        )
        .await;
    assert!(
        !out2.is_error,
        "http_request login failed: {}",
        out2.content
    );

    let snap2 = store.read_arc().unwrap();
    let woken = &snap2.intents["int-admin-export"];
    assert_eq!(woken.status, IntentStatus::Open);
    assert!(woken.priority >= 85);
    assert!(!woken.source_primitive_ids.is_empty());
    assert!(
        snap2
            .primitives
            .values()
            .any(|p| p.id.starts_with("prim-auto-session-") && p.verified),
        "expected verified auto-persisted login primitive"
    );
    assert!(
        snap2.gaps.values().all(|g| g.status == GapStatus::Bridged),
        "G-05: verified auth_session primitive must transition all matching Gaps Open -> Bridged"
    );
    let war_board = snap2.war_board_summary();
    assert!(war_board.contains("LIVE ATTACK GRAPH WAR-BOARD"));
    assert!(war_board.contains("int-admin-export"));

    srv.abort();
}

#[tokio::test]
async fn worker_mandatory_settlement_phase_exhausted_state_and_upstream_proxy_e2e() {
    // 1. Start a local mock HTTP forward proxy answering requests for synthetic internal host
    //    `http://uat-internal.corp.test/api/v1/debug` (unresolvable without upstream_proxy!).
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&proxy_hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("uat-internal.corp.test/api/v1/debug") {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = "{\"env\":\"uat\",\"debug_mode\":true,\"jwt_alg\":\"none_allowed\"}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad")
                        .await;
                }
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let uat_origin = "http://uat-internal.corp.test".to_string();
    let store = CaseStore::new(dir.path().join("case-settlement-proxy"));
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.max_concurrent_workers = 1;
    store
        .open_case(
            "case-settlement-proxy",
            "Verify upstream_proxy chaining + Worker Mandatory Settlement Phase + IntentStatus::Exhausted",
            vec![TargetSpec::WebOrigin {
                origin: uat_origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    // Seed a Parked intent gated on `authorized_network_vantage` (simulating a proxy-blocked UAT intent).
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "intent-uat-trunc".into(),
                title: "Deep audit UAT debug surface behind upstream proxy".into(),
                description: "[Known Facts] UAT requires corporate proxy | [Single Mandate & Do-Not-Repeat] Audit /api/v1/debug & /api/v1/users | [Scope] uat-internal.corp.test | [Deliverable] Findings + RECON_STATE".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("origin:{uat_origin}")),
                priority: 90,
                status: IntentStatus::Parked,
                required_capabilities: ["authorized_network_vantage".to_string()].into(),
                attempt_count: 1,
                escalation_tier: 2, // Tier-2 Strong worker so truncation produces `Exhausted`!
                ..Intent::default()
            },
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 2. The OPERATOR configures the upstream proxy. Agents used to have a `set_upstream_proxy`
    //    tool, which let the model re-route every Case request through an arbitrary proxy while
    //    the ledger recorded the change as `Operator`; that tool is gone. These are the same two
    //    steps `PATCH /api/cases/{id}/policy` performs: persist `policy.upstream_proxy` and
    //    record the `authorized_network_vantage` primitive that wakes `intent-uat-trunc` -> `Open`.
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let proxy_url = format!("http://127.0.0.1:{}", proxy_addr.port());
    let proxy_art = store
        .store_artifact(
            ActorRole::Operator,
            "operator",
            "application/json",
            "Upstream proxy receipt",
            format!("{{\"upstream_proxy\":\"{proxy_url}\"}}").as_bytes(),
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        let mut policy = st.policy.clone();
        policy.upstream_proxy = Some(proxy_url.clone());
        store
            .update_policy(
                st.revision,
                policy,
                format!("Configured upstream_proxy={proxy_url:?}"),
            )
            .unwrap();
    }
    store
        .record_primitive(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Primitive {
                id: "prim-upstream-proxy-vantage".into(),
                kind: "authorized_network_vantage".into(),
                target: uat_origin.clone(),
                summary: format!("Operator configured upstream proxy {proxy_url}"),
                conditions: Vec::new(),
                artifact_hashes: [proxy_art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        )
        .unwrap();
    // ...and the agent path is closed in BOTH Lead modes.
    for tools in [
        exec.definitions_for(ActorRole::Lead).await,
        exec.definitions_for_swarm_supervisor().await,
    ] {
        assert!(
            !tools.iter().any(|d| d.name == "set_upstream_proxy"),
            "Lead must not be able to change Case policy"
        );
    }
    let ghost = exec
        .execute(
            &lead_ctx,
            "set_upstream_proxy",
            json!({ "proxy": "http://127.0.0.1:9" }),
        )
        .await;
    assert!(
        ghost.is_error,
        "a removed tool must not execute from memory"
    );
    {
        let st = store.read_arc().unwrap();
        assert_eq!(
            st.policy.upstream_proxy.as_deref(),
            Some(proxy_url.as_str())
        );
        assert_eq!(
            st.intents.get("intent-uat-trunc").unwrap().status,
            IntentStatus::Open,
            "the operator's proxy primitive must auto-wake the Parked UAT intent"
        );
    }

    // 3. Run MissionEngine with `max_worker_turns_per_intent = 1`:
    //    - Turn 1 (normal probing): Tier-2 Worker calls `http_request` to `http://uat-internal.corp.test/api/v1/debug`
    //      (routed seamlessly through `upstream_proxy`!) WITHOUT calling `complete_intent`.
    //    - Mandatory Settlement Turn 1: Worker receives `[MANDATORY SETTLEMENT PHASE]`, tries calling
    //      `shell_exec` (rejected as physically disabled!) AND calls `propose_finding` + `fs_write("RECON_STATE.md")`.
    //    - Mandatory Settlement Turn 2: Worker outputs a 1-sentence checkpoint summary without `complete_intent`.
    //    -> Intent MUST transition to `IntentStatus::Exhausted` (NOT `Completed`), finding MUST be saved,
    //       per-intent workspace `intents/intent-uat-trunc` MUST exist, and `war_board_summary()` MUST surface `Exhausted Intents`!
    let saw_settlement_banner = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_settlement_clone = Arc::clone(&saw_settlement_banner);
    let saw_disabled_probe_err = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_disabled_clone = Arc::clone(&saw_disabled_probe_err);

    let active_phase_tools: Arc<Mutex<Vec<ToolDefinition>>> = Arc::new(Mutex::new(Vec::new()));
    let active_tools_t1 = Arc::clone(&active_phase_tools);
    let active_tools_settle = Arc::clone(&active_phase_tools);

    let strong_prov = ScriptedProvider::new(
        "t2-settlement-worker",
        vec![
            // Normal Turn 1 (consumes entire 1-turn probe budget):
            Box::new(move |req| {
                *active_tools_t1.lock().unwrap() = req.tools.clone();
                LlmResponse {
                    text: "Probing UAT debug endpoint via upstream proxy.".into(),
                    tool_calls: vec![ToolCall {
                        id: "tc-probe-1".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": "http://uat-internal.corp.test/api/v1/debug"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
            // Mandatory Settlement Turn 1:
            Box::new(move |req| {
                // Verify `req.tools` stays byte-identical between ActivePhase and SettlementPhase
                // (preserving 100% position-0 KV Cache prefix) while `execute_settlement_only`
                // physically blocks execution/network tools!
                let frozen_t1 = active_tools_settle.lock().unwrap().clone();
                assert_eq!(
                    serde_json::to_string(&req.tools).unwrap(),
                    serde_json::to_string(&frozen_t1).unwrap(),
                    "SettlementPhase must preserve byte-identical tools schema for KV Cache!"
                );
                assert!(req.tools.iter().any(|t| t.name == "shell_exec"));
                assert!(req.tools.iter().any(|t| t.name == "http_request"));
                assert!(req.tools.iter().any(|t| t.name == "propose_finding"));
                // Extract the artifact_hash from the previous http_request ToolResult:
                let mut captured_hash = String::new();
                for m in &req.messages {
                    if let LlmMessage::User { content } = m
                        && content.contains("MANDATORY SETTLEMENT PHASE")
                    {
                        saw_settlement_clone.store(true, Ordering::SeqCst);
                    }
                    if let LlmMessage::ToolResult { name, content, .. } = m
                        && name == "http_request"
                        && let Ok(v) = serde_json::from_str::<Value>(content)
                        && let Some(h) = v.get("artifact_hash").and_then(Value::as_str)
                    {
                        captured_hash = h.to_string();
                    }
                }
                assert!(
                    !captured_hash.is_empty(),
                    "Expected artifact_hash from proxied http_request!"
                );
                LlmResponse {
                    text: "Persisting confirmed UAT debug leak during settlement.".into(),
                    tool_calls: vec![
                        // Attempt a forbidden probe tool from memory -> must be blocked by `execute_settlement_only`!
                        ToolCall {
                            id: "tc-settle-forbidden".into(),
                            name: "shell_exec".into(),
                            arguments: json!({ "command": "id", "action_class": "local_analysis" }),
                        },
                        ToolCall {
                            id: "tc-settle-finding".into(),
                            name: "propose_finding".into(),
                            arguments: json!({
                                "id": "uat-debug-leak",
                                "title": "Unauthenticated UAT /api/v1/debug exposes JWT config",
                                "class": "sensitive_data_exposure",
                                "claim_kind": "read",
                                "severity_candidate": "high",
                                "target": "http://uat-internal.corp.test/api/v1/debug",
                                "summary": "Debug endpoint exposed debug_mode=true and jwt_alg=none_allowed.",
                                "impact": "Allows forging unsigned JWT tokens in UAT.",
                                "artifact_hashes": [captured_hash],
                                "verification": {
                                    "kind": "http_replay",
                                    "method": "GET",
                                    "url": "http://uat-internal.corp.test/api/v1/debug",
                                    "expect_status": 200,
                                    "expect_body_contains": "none_allowed"
                                }
                            }),
                        },
                        ToolCall {
                            id: "tc-settle-recon".into(),
                            name: "fs_write".into(),
                            arguments: json!({
                                "path": "RECON_STATE.md",
                                "mode": "append",
                                "content": "- [OBSERVED] /api/v1/debug leaks jwt_alg=none_allowed\n- [LEAD-FOR-PLANNER] Test /api/v1/users with unsigned JWT\n"
                            }),
                        },
                    ],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
            // Mandatory Settlement Turn 2: verify `shell_exec` was blocked, output checkpoint summary!
            Box::new(move |req| {
                for m in &req.messages {
                    if let LlmMessage::ToolResult {
                        name,
                        content,
                        is_error,
                        ..
                    } = m
                        && name == "shell_exec"
                        && *is_error
                        && content.contains("disabled during Mandatory Settlement Phase")
                    {
                        saw_disabled_clone.store(true, Ordering::SeqCst);
                    }
                }
                LlmResponse {
                    text: "Audited /api/v1/debug (1 High finding saved); /api/v1/users JWT replay still pending.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
        ],
    );
    let fast_noop = ScriptedProvider::new("fast-noop", Vec::new());

    let handle = MissionEngine::start(
        broker.clone(),
        McpRegistry::new(),
        MissionConfig {
            models: crate::engine::TieredModels {
                strong_provider: strong_prov,
                strong_model: "mock-strong".into(),
                fast_provider: fast_noop,
                fast_model: "mock-fast".into(),
                verifier_model_label: None,
            },
            mission_mode: None,
            enable_swarm: true,
            enable_strategist: false,
            enable_proxy: false,
            strategist_cadence_revisions: 20,
            max_lead_turns_per_message: 4,
            max_worker_turns_per_intent: 1,
            auto_verify_findings: false,
            initial_prompt: None,
            system_prompt_appendix: None,
            extra_tools: Vec::new(),
            ablation: crate::engine::AblationSwitches::v4_baseline(),
            web_intel: None,
            disable_trace_rotation: false,
            workstream_stall_notify_ms: crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
        },
    )
    .await
    .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let done = store
            .read_arc()
            .unwrap()
            .intents
            .get("intent-uat-trunc")
            .is_some_and(|i| i.status == IntentStatus::Exhausted);
        if done {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Intent did not transition to Exhausted! Current state: {:?}",
            store.read_arc().unwrap().intents.get("intent-uat-trunc")
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(
        proxy_hits.load(Ordering::SeqCst) >= 1,
        "http_request did not route through upstream_proxy!"
    );
    assert!(
        saw_settlement_banner.load(Ordering::SeqCst),
        "Worker never entered Mandatory Settlement Phase!"
    );
    assert!(
        saw_disabled_probe_err.load(Ordering::SeqCst),
        "Forbidden shell_exec was not blocked during Settlement Phase!"
    );

    // Per-intent isolated workspace directory `workspace/intents/intent-uat-trunc` was auto-created!
    assert!(
        store
            .workspace_dir()
            .join("intents/intent-uat-trunc")
            .is_dir(),
        "Expected per-intent workspace directory intents/intent-uat-trunc!"
    );

    let final_st = store.read_arc().unwrap();
    assert!(
        final_st.findings.contains_key("uat-debug-leak"),
        "Finding persisted during Mandatory Settlement Phase missing from CaseState!"
    );
    let exh = final_st.intents.get("intent-uat-trunc").unwrap();
    assert_eq!(exh.status, IntentStatus::Exhausted);
    assert!(
        exh.outcome_summary
            .as_deref()
            .unwrap_or("")
            .contains("/api/v1/users JWT replay still pending"),
        "Expected settlement checkpoint summary on Exhausted intent, got: {:?}",
        exh.outcome_summary
    );
    let war_board = final_st.war_board_summary();
    assert!(
        war_board.contains("Exhausted Intents"),
        "war_board_summary must highlight Exhausted Intents for Strategist! Got:\n{war_board}"
    );

    handle.stop();
    proxy_srv.abort();
}

#[tokio::test]
async fn issue_104_cognition_loop_split_brain_verifier_cap_worker_escalate_and_sibling_delta() {
    use crate::context::{build_strategist_compact_digest, strategist_cognitive_signature};
    use crate::engine::TieredModels;
    use crate::graph::{
        GraphCursors, MAX_CONCURRENT_VERIFIERS, TopologyInflight, evaluate_e3_pending_verification,
        evaluate_e5_strategist_schedule, has_actionable_breakthrough,
        is_information_scarcity_pivot_ready, run_tier0_seed,
    };
    use crate::tools::{ToolContext, ToolExecutor};
    use holmes_kernel::{
        ActorRole, BoundaryPolicy, CaseState, DeadEnd, Finding, FindingClass, FindingStatus, Gap,
        GapStatus, Intent, IntentKind, IntentStatus, Primitive, SeverityCandidate, TargetSpec,
        VerificationSpec,
    };
    use std::sync::atomic::AtomicBool;

    let temp = tempfile::tempdir().unwrap();
    let (port, _hits, tgt_srv) = spawn_counting_target().await;
    let origin = format!("http://127.0.0.1:{port}");

    let case_dir = temp.path().join("case-104");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-104",
            "Verify Issue #104 cognition loop, split-brain prevention, verifier cap & early escalate",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _rx) = broadcast::channel(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // =========================================================================
    // 1. Tier0 Clean 4-Part Handoff Seed & Cognition Graph -> Strategist Loop
    // =========================================================================
    run_tier0_seed(&broker).unwrap();
    let seed_desc = store.read_arc().unwrap().intents["int-seed-1"]
        .description
        .clone();
    assert!(seed_desc.contains("[Known Facts]"), "{seed_desc}");
    assert!(seed_desc.contains("[Single Mandate]"), "{seed_desc}");
    assert!(!seed_desc.contains("IMMEDIATELY call"), "{seed_desc}");

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-seed-1".into()),
        ..Default::default()
    };

    let art_1 = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "probe1.json",
            br#"{"status":422,"detail":"inner router reached"}"#,
        )
        .unwrap()
        .hash;

    let hyp_create = exec
        .execute(
            &worker_ctx,
            "upsert_hypothesis",
            json!({
                "id": "hyp-104-seam",
                "target": origin.clone(),
                "title": "Matrix parameter bypasses edge guard",
                "mechanism": "Edge checks /admin prefix before stripping ;v=1",
                "status": "open"
            }),
        )
        .await;
    assert!(!hyp_create.is_error, "{}", hyp_create.content);
    let sig_hyp_open = strategist_cognitive_signature(&store.read_arc().unwrap());

    // Mutate existing hypothesis (`len()` stays 1!) -> signature MUST change!
    let hyp_support = exec
        .execute(
            &worker_ctx,
            "upsert_hypothesis",
            json!({
                "id": "hyp-104-seam",
                "target": origin.clone(),
                "title": "Matrix parameter bypasses edge guard",
                "mechanism": "Edge checks /admin prefix before stripping ;v=1",
                "status": "supported",
                "supporting_artifacts": [art_1.clone()]
            }),
        )
        .await;
    assert!(!hyp_support.is_error, "{}", hyp_support.content);
    let sig_hyp_supported = strategist_cognitive_signature(&store.read_arc().unwrap());
    assert_ne!(
        sig_hyp_open, sig_hyp_supported,
        "Hypothesis Open -> Supported transition must update strategist_cognitive_signature even when len() == 1!"
    );

    // Record cognition note, product model, and invariant -> verify full projection in Strategist Digest!
    let _ = exec
        .execute(
            &worker_ctx,
            "record_cognition_note",
            json!({
                "id": "note-104-1",
                "kind": "modeling",
                "target": origin.clone(),
                "content": "Upstream Tomcat normalizes ;jsessionid while CDN forwards raw URI"
            }),
        )
        .await;
    let _ = exec
        .execute(
            &strat_ctx,
            "upsert_product_model",
            json!({
                "id": "pm-104",
                "target": origin.clone(),
                "entries": [{
                    "id": "e1",
                    "kind": "trust_boundary",
                    "statement": "CDN -> Tomcat path parser boundary",
                    "basis": "observed"
                }]
            }),
        )
        .await;
    let sig_pm_v1 = strategist_cognitive_signature(&store.read_arc().unwrap());
    let _ = exec
        .execute(
            &strat_ctx,
            "upsert_product_model",
            json!({
                "id": "pm-104",
                "target": origin.clone(),
                "entries": [
                    {
                        "id": "e1",
                        "kind": "trust_boundary",
                        "statement": "CDN -> Tomcat path parser boundary",
                        "basis": "observed"
                    },
                    {
                        "id": "e2",
                        "kind": "authority_source",
                        "statement": "X-Tenant-Id header trusted after gateway",
                        "basis": "observed"
                    }
                ]
            }),
        )
        .await;
    let sig_pm_v2 = strategist_cognitive_signature(&store.read_arc().unwrap());
    assert_ne!(
        sig_pm_v1, sig_pm_v2,
        "ProductModel version bump must update strategist_cognitive_signature!"
    );

    let _ = exec
        .execute(
            &strat_ctx,
            "upsert_invariant",
            json!({
                "id": "inv-104-tenant",
                "target": origin.clone(),
                "product_model_id": "pm-104",
                "statement": "Tenant A must not export Tenant B invoices"
            }),
        )
        .await;

    let digest_json: Value = serde_json::from_str(&build_strategist_compact_digest(
        &store.read_arc().unwrap(),
        true,
        true,
    ))
    .unwrap();
    assert!(
        digest_json["active_hypotheses"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|h| h["id"] == "hyp-104-seam"
                && h["mechanism"]
                    .as_str()
                    .is_some_and(|m| m.contains("stripping ;v=1")))),
        "Strategist digest must project active_hypotheses details: {digest_json}"
    );
    assert!(
        digest_json["recent_cognition_notes"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|n| n["id"] == "note-104-1"
                && n["content"].as_str().is_some_and(|c| c.contains("Tomcat")))),
        "Strategist digest must project recent_cognition_notes: {digest_json}"
    );
    assert!(
        digest_json["invariants"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|inv| inv["id"] == "inv-104-tenant")),
        "Strategist digest must project invariants: {digest_json}"
    );

    // =========================================================================
    // 2. Kernel `int-autochain-*` 4-Part Handoff & Precision `DeadEnd` Scoring
    // =========================================================================
    store
        .upsert_gap(
            ActorRole::Strategist,
            "strategist-1",
            Gap {
                id: "gap-104-signer".into(),
                target: origin.clone(),
                target_invariant_id: Some("inv-104-tenant".into()),
                description: "Requires HMAC request signer to reach /v2/export".into(),
                required_capability: "request_signer".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-104-signer".into(),
                kind: "request_signer".into(),
                target: origin.clone(),
                summary: "Extracted HMAC-SHA256 key from app.bundle.js".into(),
                artifact_hashes: [art_1.clone()].into(),
                reusable_tool_id: Some("hmac-signer-py".into()),
                verified: true,
                ..Primitive::default()
            },
        )
        .unwrap();
    let st_after_chain = store.read_arc().unwrap();
    let autochain = st_after_chain
        .intents
        .values()
        .find(|i| i.id.starts_with("int-autochain-gap-104-signer"))
        .expect("expected synthesized int-autochain-*");
    assert!(
        autochain
            .description
            .contains("[Known Facts & Tool/Session]")
            && autochain.description.contains("hmac-signer-py")
            && autochain.description.contains("[Single Mandate]"),
        "int-autochain-* must carry 4-part Handoff Packet: {}",
        autochain.description
    );

    let users_bola_intent = Intent {
        id: "int-users-bola".into(),
        title: "Test /api/v1/users/permissions BOLA".into(),
        description: "Verify cross-tenant users role read".into(),
        kind: IntentKind::DeepDive,
        target: Some(origin.clone()),
        priority: 100,
        ..Intent::default()
    };
    let avatar_intent = Intent {
        id: "int-users-avatar".into(),
        title: "Test /api/v1/users/avatar static asset".into(),
        description: "Check avatar CDN".into(),
        kind: IntentKind::Explore,
        target: Some(origin.clone()),
        priority: 100,
        ..Intent::default()
    };
    let base_bola_score = store
        .read_arc()
        .unwrap()
        .intent_search_score(&users_bola_intent);
    let base_avatar_score = store
        .read_arc()
        .unwrap()
        .intent_search_score(&avatar_intent);
    store
        .record_dead_end(
            ActorRole::Worker,
            "worker-1",
            DeadEnd {
                fingerprint: "api:users:avatar:404".into(),
                target: origin.clone(),
                reason: "Static 404 on /api/v1/users/avatar".into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    let post_de_state = store.read_arc().unwrap();
    assert_eq!(
        post_de_state.intent_search_score(&users_bola_intent),
        base_bola_score,
        "Generic stop-word `users` in DeadEnd `api:users:avatar:404` must NOT penalize unrelated users BOLA intent!"
    );
    assert_eq!(
        post_de_state.intent_search_score(&avatar_intent),
        base_avatar_score - 28,
        "Specific token `avatar` in DeadEnd `api:users:avatar:404` must penalize matching avatar intent!"
    );

    // =========================================================================
    // 3. E1/E5 Split-Brain Gate, Broadened E5-Meta Scarcity & E3 Verifier Cap
    // =========================================================================
    let inflight_lead_busy = TopologyInflight {
        lead_busy: true,
        ..TopologyInflight::default()
    };
    assert_eq!(
        evaluate_e5_strategist_schedule(
            &post_de_state,
            true,
            true,
            10,
            &inflight_lead_busy,
            &GraphCursors::default(),
            0,
            Duration::from_secs(60),
            10_000,
        ),
        None,
        "E5 Strategist must defer while Lead is busy (`inflight.lead_busy == true`)!"
    );

    // Broadened `is_information_scarcity_pivot_ready`: `Info` finding + unverified primitive STILL allows E5-Meta!
    let mut st_scarcity = CaseState::default();
    st_scarcity.intents.insert(
        "int-done".into(),
        Intent {
            id: "int-done".into(),
            status: IntentStatus::Completed,
            ..Intent::default()
        },
    );
    let mk_finding = |id: &str, sev: SeverityCandidate, rev: u64| Finding {
        id: id.into(),
        title: format!("Finding {id}"),
        class: FindingClass::WebApi,
        severity_candidate: sev,
        cwe: None,
        target: origin.clone(),
        summary: "obs".into(),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        granularity: holmes_kernel::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art_1.clone()].into(),
        verification: VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{origin}/h/{id}"),
            headers: Default::default(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some(format!("NEEDLE_{id}")),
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
        proposed_at_revision: rev,
        verifications: Vec::new(),
        instances: Vec::new(),
        signoff: None,
        base_severity_candidate: None,
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };
    st_scarcity.findings.insert(
        "f-info-1".into(),
        mk_finding("f-info-1", SeverityCandidate::Info, 2),
    );
    st_scarcity.primitives.insert(
        "auto-prim-anon".into(),
        Primitive {
            id: "auto-prim-anon".into(),
            kind: "auth_session".into(),
            target: origin.clone(),
            summary: "unverified passive cookie".into(),
            verified: false,
            invalidated: false,
            ..Primitive::default()
        },
    );
    assert!(!has_actionable_breakthrough(&st_scarcity));
    assert!(
        is_information_scarcity_pivot_ready(&st_scarcity, &GraphCursors::default()),
        "Info-only finding + unverified cookie must NOT block E5-Meta scarcity pivot!"
    );
    st_scarcity.findings.insert(
        "f-high-1".into(),
        mk_finding("f-high-1", SeverityCandidate::High, 3),
    );
    assert!(has_actionable_breakthrough(&st_scarcity));
    assert!(!is_information_scarcity_pivot_ready(
        &st_scarcity,
        &GraphCursors::default()
    ));

    // E3 concurrency cap (`MAX_CONCURRENT_VERIFIERS == 4`):
    let mut st_ver_cap = CaseState {
        revision: 20,
        ..CaseState::default()
    };
    for idx in 1..=7 {
        let fid = format!("f-cap-{idx}");
        st_ver_cap.findings.insert(
            fid.clone(),
            mk_finding(&fid, SeverityCandidate::Medium, 10 + idx),
        );
    }
    let cur_ver = GraphCursors {
        mission_started_rev: 5,
        ..GraphCursors::default()
    };
    let batch_1 =
        evaluate_e3_pending_verification(&st_ver_cap, true, &TopologyInflight::default(), &cur_ver);
    assert_eq!(batch_1.len(), MAX_CONCURRENT_VERIFIERS);
    let mut inflight_3 = TopologyInflight::default();
    for k in ["f-cap-1", "f-cap-2", "f-cap-3"] {
        inflight_3.active_verifiers.insert(k.into());
    }
    let batch_rem = evaluate_e3_pending_verification(&st_ver_cap, true, &inflight_3, &cur_ver);
    assert_eq!(batch_rem.len(), 1);

    // =========================================================================
    // 4. End-to-End `complete_intent(outcome="escalate")` + `[LIVE SIBLING UPDATE]`
    // =========================================================================
    let esc_case_dir = temp.path().join("case-104-escalate");
    let esc_store = CaseStore::new(&esc_case_dir);
    esc_store
        .open_case(
            "case-104-escalate",
            "Verify early Tier-1 -> Tier-2 escalation with LineageCapsule and live sibling auth delta",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (esc_tx, _) = broadcast::channel(128);
    let esc_broker = RuntimeBroker::new(esc_store.clone(), ApprovalHub::new(), esc_tx).unwrap();

    struct EscalateAndSiblingProvider {
        origin: String,
        broker: RuntimeBroker,
        fast_turns: AtomicUsize,
        strong_turns: AtomicUsize,
        strong_saw_capsule: AtomicBool,
        strong_saw_sibling_update: AtomicBool,
    }

    #[async_trait::async_trait]
    impl LlmProvider for EscalateAndSiblingProvider {
        fn provider_name(&self) -> &str {
            "mock-104-tiered"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            if !req.system.contains("Veteran Specialist") {
                return Ok(LlmResponse {
                    text: "ok".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if req.model == "mock-fast-tier1" {
                let step = self.fast_turns.fetch_add(1, Ordering::SeqCst);
                if step == 0 {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "t1-probe".into(),
                            name: "http_request".into(),
                            arguments: json!({
                                "method": "GET",
                                "url": format!("{}/tier1-probe", self.origin)
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "t1-esc".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "outcome": "escalate",
                            "summary": "Custom JWS request signature required on /v2/settle; escalating to Tier-2"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // Tier-2 `mock-strong-tier2` receives the escalated intent + Tier-1 LineageCapsule!
            let step = self.strong_turns.fetch_add(1, Ordering::SeqCst);
            if let Some(LlmMessage::User { content }) = req.messages.first()
                && content.contains("[LINEAGE CAPSULE")
                && content.contains("/tier1-probe")
            {
                self.strong_saw_capsule.store(true, Ordering::SeqCst);
            }
            if req.messages.iter().any(|m| {
                matches!(
                    m,
                    LlmMessage::User { content }
                        if content.contains("[LIVE SIBLING UPDATE]")
                            && content.contains("sibling_admin")
                )
            }) {
                self.strong_saw_sibling_update.store(true, Ordering::SeqCst);
            }

            if step == 0 {
                // Simulate a sibling Worker (`worker-sibling-99`) unlocking an `auth_session` primitive mid-run!
                let sib_exec = ToolExecutor::new(self.broker.clone(), McpRegistry::new());
                let _ = sib_exec
                    .execute(
                        &ToolContext {
                            actor: ActorRole::Worker,
                            actor_id: "worker-sibling-99".into(),
                            active_intent_id: None,
                            ..Default::default()
                        },
                        "save_auth_profile",
                        json!({
                            "role": "sibling_admin",
                            "header_name": "Authorization",
                            "header_value": "Bearer sib_tok_104",
                            "origin": self.origin
                        }),
                    )
                    .await;
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "t2-probe".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": format!("{}/tier2-verify", self.origin)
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
                        id: "t2-done".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "outcome": "completed",
                            "summary": "Verified signed /tier2-verify with sibling_admin session"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            Ok(LlmResponse {
                text: "Completed Tier-2 verification.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let tiered_prov = Arc::new(EscalateAndSiblingProvider {
        origin: origin.clone(),
        broker: esc_broker.clone(),
        fast_turns: AtomicUsize::new(0),
        strong_turns: AtomicUsize::new(0),
        strong_saw_capsule: AtomicBool::new(false),
        strong_saw_sibling_update: AtomicBool::new(false),
    });
    let mut cfg = MissionConfig::with_single_provider(
        Arc::clone(&tiered_prov) as Arc<dyn LlmProvider>,
        "mock-strong-tier2",
    );
    cfg.models = TieredModels {
        strong_provider: Arc::clone(&tiered_prov) as Arc<dyn LlmProvider>,
        strong_model: "mock-strong-tier2".into(),
        fast_provider: Arc::clone(&tiered_prov) as Arc<dyn LlmProvider>,
        fast_model: "mock-fast-tier1".into(),
        verifier_model_label: Some("mock-strong-tier2".into()),
    };
    cfg.enable_swarm = true;
    cfg.enable_strategist = false;
    cfg.max_worker_turns_per_intent = 12;

    let handle = MissionEngine::start(esc_broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();
    let done = wait_until(Duration::from_secs(15), || {
        esc_store
            .read_arc()
            .is_ok_and(|s| s.intents["int-seed-1"].status == IntentStatus::Completed)
    })
    .await;
    handle.stop_and_wait(Duration::from_secs(2)).await;
    tgt_srv.abort();

    assert!(done, "Escalated intent did not reach Completed!");
    assert_eq!(
        tiered_prov.fast_turns.load(Ordering::SeqCst),
        2,
        "Tier-1 fast_model must exit immediately after complete_intent(outcome='escalate') on Turn 2 instead of burning 12 turns!"
    );
    assert!(
        tiered_prov.strong_saw_capsule.load(Ordering::SeqCst),
        "Tier-2 strong_model must inherit Tier-1 LineageCapsule upon early escalation!"
    );
    assert!(
        tiered_prov.strong_saw_sibling_update.load(Ordering::SeqCst),
        "Active Worker must receive [LIVE SIBLING UPDATE] when a sibling unlocks a new auth_session!"
    );
    assert_eq!(
        esc_store.read_arc().unwrap().intents["int-seed-1"].escalation_tier,
        2
    );
}

#[tokio::test]
async fn issue_108_verdict_ergonomics_auto_broken_settlement_and_origin_mechanism_dedup_matrix() {
    use crate::engine::AblationSwitches;
    use holmes_kernel::{CaseOperationalState, FindingGranularity, MissionMode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let has_forged_jwt = req_str.contains("Bearer eyJhbGciOiJIUzI1NiJ9");
                let (status_line, body) = if first_line.starts_with("GET /v1/users/me ") {
                    if has_forged_jwt {
                        (
                            "200 OK",
                            r#"{"id":"victim-u1","email":"ceo@victim.corp","orgId":"org-victim-99"}"#,
                        )
                    } else {
                        ("401 Unauthorized", r#"{"error":"missing token"}"#)
                    }
                } else if first_line.starts_with("GET /v1/projects ") {
                    if has_forged_jwt {
                        (
                            "200 OK",
                            r#"[{"id":"proj-99","privateApiKey":"sk_live_victim_998877"}]"#,
                        )
                    } else {
                        ("401 Unauthorized", r#"{"error":"missing token"}"#)
                    }
                } else if first_line.starts_with("GET /v1/admin/report") {
                    (
                        "200 OK",
                        r#"{"db_error":"PostgreSQL syntax error near 'UNION SELECT version()'"}"#,
                    )
                } else if first_line.starts_with("PATCH /v1/projects/proj-99 ") {
                    if req_str.contains("X-Role: user_a") {
                        ("200 OK", r#"{"id":"proj-99","name":"tampered_by_user_a"}"#)
                    } else {
                        ("404 Not Found", r#"{"error":"not found"}"#)
                    }
                } else if first_line.starts_with("POST /auth/reset-otp ") {
                    if req_str.contains("000000") {
                        ("200 OK", r#"{"reset_ok":true,"session":"otp_bypass_tok"}"#)
                    } else {
                        ("403 Forbidden", r#"{"error":"invalid otp"}"#)
                    }
                } else {
                    ("404 Not Found", r#"{"error":"not found"}"#)
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // --- Part A: Positive Test 1 — Worker hits turn budget AFTER proposing a Verified finding
    //     WITHOUT calling `complete_intent` -> auto-synthesizes `Broken` (`Completed`), upgrades
    //     `prim-jwt-forge-empty-secret` to `verified = true`, and NEVER leaves a false `Exhausted`! ---
    struct AutoSettleWorkerProvider {
        origin: String,
    }

    #[async_trait::async_trait]
    impl LlmProvider for AutoSettleWorkerProvider {
        fn provider_name(&self) -> &str {
            "issue-108-autosettle-mock"
        }

        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            if req
                .system
                .starts_with("You are Holmes v4.5 FalsificationCritic")
            {
                return Ok(LlmResponse {
                    text: r#"{"rejections":[]}"#.into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if req
                .system
                .starts_with("You are Holmes v4 Lead Investigator")
            {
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
                        text: "Dispatched JWT audit intent.".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "lead-108".into(),
                        name: "upsert_intent".into(),
                        arguments: json!({
                            "id": "int-jwt-hs256-weaksecret-forge",
                            "title": "Audit HS256 JWT signing secret",
                            "description": format!("[Single Mandate] Test empty-secret JWT forgery on {}/v1/users/me", self.origin),
                            "kind": "deep_dive",
                            "target": self.origin,
                            "priority": 410,
                            "status": "open"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // Worker deliberately never calls `complete_intent` before turn cap!
            let mut last_http_hash: Option<String> = None;
            let mut recorded_prim = false;
            let mut proposed_finding = false;
            for m in &req.messages {
                if let LlmMessage::ToolResult {
                    name,
                    content,
                    is_error: false,
                    ..
                } = m
                {
                    if name == "http_request"
                        && let Ok(v) = serde_json::from_str::<serde_json::Value>(content)
                        && let Some(h) = v.get("artifact_hash").and_then(|x| x.as_str())
                    {
                        last_http_hash = Some(h.to_string());
                    } else if name == "record_primitive" {
                        recorded_prim = true;
                    } else if name == "propose_finding" {
                        proposed_finding = true;
                    }
                }
            }

            if last_http_hash.is_none() {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "w-http-108".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": format!("{}/v1/users/me", self.origin),
                            "headers": {
                                "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySWQiOiJ2aWN0aW0tdTEifQ.sig"
                            }
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            let art_h = last_http_hash.unwrap();
            let short_h = &art_h[..12];
            if !recorded_prim {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "w-prim-108".into(),
                        name: "record_primitive".into(),
                        arguments: json!({
                            "id": "prim-jwt-forge-empty-secret",
                            "kind": "auth_session",
                            "target": self.origin,
                            "summary": "Offline HS256 empty-secret JWT forgery mints arbitrary user/org claims",
                            "artifact_hashes": [short_h],
                            "verified": false
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }
            if !proposed_finding {
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "w-prop-108".into(),
                        name: "propose_finding".into(),
                        arguments: json!({
                            "id": "finding-jwt-empty-secret-forge",
                            "title": "Empty-secret HS256 JWT forgery enables arbitrary authentication bypass",
                            "class": "authentication_bypass",
                            "claim_kind": "config",
                            "severity_candidate": "critical",
                            "granularity": "origin_config",
                            "root_cause_key": format!("origin://{}#jwt-empty-secret", self.origin),
                            "target": format!("{}/v1/users/me", self.origin),
                            "summary": "Backend verifies HS256 JWTs with an empty string secret",
                            "impact": "Unauthenticated takeover of any user and org",
                            "primitive_ids": ["prim-jwt-forge-empty-secret"],
                            "artifact_hashes": [short_h],
                            "verification": {
                                "kind": "http_replay",
                                "method": "GET",
                                "url": format!("{}/v1/users/me", self.origin),
                                "headers": {
                                    "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySWQiOiJ2aWN0aW0tdTEifQ.sig"
                                },
                                "expect_status": 200,
                                "expect_body_contains": "ceo@victim.corp",
                                "negative_control_headers": { "Authorization": "" },
                                "negative_control_must_not_contain": "ceo@victim.corp"
                            }
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // Return plain text with NO `complete_intent` call!
            Ok(LlmResponse {
                text: "Confirmed empty-secret HS256 JWT forgery on /v1/users/me.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(tmp.path().join("case-108"));
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.ignore_risk_approvals = true;
    store
        .open_case(
            "case-108",
            "Issue #108 5-case falsifiable verification matrix",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol,
        )
        .unwrap();

    let prov: Arc<dyn LlmProvider> = Arc::new(AutoSettleWorkerProvider {
        origin: origin.clone(),
    });
    let mut cfg = MissionConfig::with_single_provider(prov, "m-108");
    cfg.mission_mode = Some(MissionMode::Directed);
    cfg.max_worker_turns_per_intent = 4;
    cfg.auto_verify_findings = true;
    cfg.ablation = AblationSwitches::all_on();
    cfg.ablation.auto_curator = false;
    cfg.ablation.blind_truth_gate = false;

    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();
    handle
        .send_chat(format!("Audit HS256 JWT secret on {origin}/v1/users/me"))
        .await
        .unwrap();

    let mut auto_settled = false;
    for _ in 0..80 {
        let st = store.read_arc().unwrap();
        if st
            .intents
            .get("int-jwt-hs256-weaksecret-forge")
            .is_some_and(|i| i.status == IntentStatus::Completed)
            && st
                .findings
                .get("finding-jwt-empty-secret-forge")
                .is_some_and(|f| f.status == FindingStatus::Verified)
            && st
                .primitives
                .get("prim-jwt-forge-empty-secret")
                .is_some_and(|p| p.verified)
        {
            auto_settled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    handle.stop_and_wait(Duration::from_secs(2)).await;

    let st1 = store.read_arc().unwrap();
    assert!(
        auto_settled,
        "Worker that produced a Verified finding without calling complete_intent MUST auto-settle as Completed (never Exhausted): intent={:?}",
        st1.intents.get("int-jwt-hs256-weaksecret-forge")
    );
    assert!(
        matches!(
            st1.intents["int-jwt-hs256-weaksecret-forge"].settlement_verdict,
            Some(holmes_kernel::SettlementVerdict::Broken { .. })
        ),
        "Auto-settled intent must carry kernel-validated Broken verdict"
    );
    assert!(
        st1.primitives["prim-jwt-forge-empty-secret"].verified,
        "Linked primitive must auto-upgrade to verified=true once its finding is Verified"
    );
    let wb = st1.war_board_summary();
    assert!(
        wb.contains("OriginConfig")
            && wb.contains("jwt-empty-secret")
            && wb.contains("prim-jwt-forge-empty-secret"),
        "Layer 2 War-Board must project granularity, root_cause_key, and primitive_ids: {wb}"
    );

    // --- Part B: Direct `complete_intent` short-hash expansion (`evidence_hashes`, `surface_artifact_hashes`,
    //     `canary_artifact_hash`), missing inner `evidence_hashes` fallback, `soft_404_or_fault` &
    //     `auth_401_expired` aliases, AND Curator `merged_into` Broken verdict race tolerance! ---
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::all_on());
    let first_art = st1.findings["finding-jwt-empty-secret-forge"]
        .artifact_hashes
        .iter()
        .next()
        .unwrap()
        .clone();
    let short12 = &first_art[..12];

    for (iid, ikind, verdict_payload) in [
        (
            "int-short-recon",
            IntentKind::Explore,
            json!({
                "kind": "recon_mapped",
                "summary": "Mapped endpoints with 12-hex hash",
                "surface_artifact_hashes": [short12]
            }),
        ),
        (
            "int-opaque-soft404",
            IntentKind::DeepDive,
            json!({
                "kind": "opaque",
                "blocker": "soft_404_or_fault",
                "raw_hashes": [short12],
                "pivot_plan": "Switch to API port"
            }),
        ),
        (
            "int-opaque-auth401",
            IntentKind::DeepDive,
            json!({
                "kind": "opaque",
                "blocker": "auth_401_expired",
                "raw_hashes": [short12],
                "pivot_plan": "Refresh session"
            }),
        ),
        (
            "int-broken-short",
            IntentKind::DeepDive,
            json!({
                "kind": "broken",
                "finding_ids": ["finding-jwt-empty-secret-forge"],
                "evidence_hashes": [short12]
            }),
        ),
        (
            "int-broken-omitted-hashes",
            IntentKind::DeepDive,
            json!({
                "kind": "broken",
                "finding_ids": ["finding-jwt-empty-secret-forge"]
            }),
        ),
    ] {
        store
            .upsert_intent(
                ActorRole::Strategist,
                "strategist-1",
                Intent {
                    id: iid.into(),
                    title: iid.into(),
                    description: "Test verdict ergonomics".into(),
                    kind: ikind,
                    target: Some(origin.clone()),
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .unwrap();
        let rev_c = store.read_arc().unwrap().revision;
        store.claim_intent(rev_c, iid, "w-erg", 60_000).unwrap();
        let wctx = ToolContext {
            actor: ActorRole::Worker,
            actor_id: "w-erg".into(),
            active_intent_id: Some(iid.into()),
            ..Default::default()
        };
        let res = exec
            .execute(
                &wctx,
                "complete_intent",
                json!({ "verdict": verdict_payload }),
            )
            .await;
        assert!(
            !res.is_error,
            "complete_intent `{iid}` must succeed without format rejection: {}",
            res.content
        );
    }

    // Curator `merged_into` race: create a duplicate finding, merge it via Curator (`status == Rejected`,
    // `merged_into = Some("finding-jwt-empty-secret-forge")`), then settle Worker's `Broken` verdict citing the merged ID!
    store
        .propose_finding(
            ActorRole::Worker,
            "w-race",
            holmes_kernel::Finding {
                id: "finding-reset-dup-race".into(),
                title: "Reset token uses same empty HS256 secret".into(),
                class: FindingClass::AuthenticationBypass,
                severity_candidate: SeverityCandidate::Critical,
                cwe: None,
                target: format!("{origin}/auth/reset"),
                summary: "Same empty secret".into(),
                impact: "ATO".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [first_art.clone()].into(),
                verification: VerificationSpec::CommandPoC {
                    command: "echo jwt".into(),
                    args: Vec::new(),
                    cwd: None,
                    expect_exit_code: Some(0),
                    expect_stdout_contains: Some("jwt".into()),
                    expect_stderr_contains: None,
                    script_artifact_hash: None,
                    timeout_secs: 10,
                },
                status: FindingStatus::Candidate,
                proposed_by: "w-race".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::EndpointLogic,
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
    let rev_pre_merge = store.read_arc().unwrap().revision;
    store
        .curate_finding_cas(
            rev_pre_merge,
            ActorRole::Curator,
            "curator-1",
            holmes_kernel::FindingCurationPatch {
                finding_id: "finding-reset-dup-race".into(),
                merged_into: Some("finding-jwt-empty-secret-forge".into()),
                archive_reason: Some("Consolidated into empty-secret JWT primary".into()),
                ..holmes_kernel::FindingCurationPatch::default()
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["finding-reset-dup-race"].status,
        FindingStatus::Rejected
    );
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-race-merged".into(),
                title: "Reset token audit".into(),
                description: "Test merged_into race".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let rev_race_claim = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev_race_claim, "int-race-merged", "w-race", 60_000)
        .unwrap();
    let res_race = exec
        .execute(
            &ToolContext {
                actor: ActorRole::Worker,
                actor_id: "w-race".into(),
                active_intent_id: Some("int-race-merged".into()),
                ..Default::default()
            },
            "complete_intent",
            json!({
                "verdict": {
                    "kind": "broken",
                    "finding_ids": ["finding-reset-dup-race"]
                }
            }),
        )
        .await;
    assert!(
        !res_race.is_error,
        "Broken verdict citing a Curator-consolidated secondary finding must succeed: {}",
        res_race.content
    );

    // --- Part C: Positive Test 2 (`blackbox-web-target-v45` Replay Deduplication) ---
    // Downstream `Chain` intent carrying `prim-jwt-forge-empty-secret` proposes `finding-jwt-forge-xtenant-read`
    // on `GET /v1/projects` WITHOUT `granularity` or `root_cause_key` -> MUST consolidate as a child
    // `FindingInstance` on `finding-jwt-empty-secret-forge` (preserving its own VerificationSpec)!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-jwt-forge-xtenant-read".into(),
                title: "Chain forged JWT onto /v1/projects".into(),
                description: "Chain test".into(),
                kind: IntentKind::Chain,
                target: Some(origin.clone()),
                source_primitive_ids: ["prim-jwt-forge-empty-secret".to_string()].into(),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let w_chain = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w-chain".into(),
        active_intent_id: Some("int-jwt-forge-xtenant-read".into()),
        ..Default::default()
    };
    let proj_http = exec
        .execute(
            &w_chain,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/projects"),
                "headers": {
                    "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJvcmdJZCI6Im9yZy12aWN0aW0tOTkifQ.sig"
                }
            }),
        )
        .await;
    let proj_art =
        serde_json::from_str::<serde_json::Value>(&proj_http.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();

    let prop_dup_jwt = exec
        .execute(
            &w_chain,
            "propose_finding",
            json!({
                "id": "finding-jwt-forge-xtenant-read",
                "append_to_finding_id": "finding-jwt-empty-secret-forge",
                "title": "Unauthenticated attacker mints forged session token to read /v1/projects privateApiKey",
                "class": "authentication_bypass",
                "claim_kind": "read",
                "severity_candidate": "critical",
                "target": format!("{origin}/v1/projects"),
                "summary": "Forged token reads victim org projects and privateApiKey",
                "impact": "Cross-tenant API key compromise",
                "artifact_hashes": [proj_art],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/v1/projects"),
                    "headers": {
                        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJvcmdJZCI6Im9yZy12aWN0aW0tOTkifQ.sig"
                    },
                    "expect_status": 200,
                    "expect_body_contains": "sk_live_victim_998877",
                    "negative_control_headers": { "Authorization": "" },
                    "negative_control_must_not_contain": "sk_live_victim_998877"
                }
            }),
        )
        .await;
    assert!(!prop_dup_jwt.is_error, "{}", prop_dup_jwt.content);
    let dup_json: serde_json::Value = serde_json::from_str(&prop_dup_jwt.content).unwrap();
    assert_eq!(
        dup_json["finding_id"], "finding-jwt-empty-secret-forge",
        "Must absorb into primary JWT finding: {dup_json}"
    );
    assert_eq!(dup_json["consolidated"], true);
    {
        let st_after_dup = store.read_arc().unwrap();
        assert!(
            !st_after_dup
                .findings
                .contains_key("finding-jwt-forge-xtenant-read"),
            "Must NOT create a second top-level Critical JWT finding!"
        );
        let prim = &st_after_dup.findings["finding-jwt-empty-secret-forge"];
        assert!(
            prim.instances
                .iter()
                .any(|inst| inst.location.contains("/v1/projects") && inst.verification.is_some()),
            "Absorbed instance must retain its standalone VerificationSpec for reversibility"
        );
    }

    // --- Part D: Negative Anti-Swallow Test 1 — Forged JWT -> Post-Auth Admin SQLi (`Injection`)
    //     MUST remain an independent 2nd Finding! ---
    let sqli_http = exec
        .execute(
            &w_chain,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/admin/report?sort=1'"),
                "headers": {
                    "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.sig"
                }
            }),
        )
        .await;
    let sqli_art =
        serde_json::from_str::<serde_json::Value>(&sqli_http.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let prop_sqli = exec
        .execute(
            &w_chain,
            "propose_finding",
            json!({
                "id": "finding-admin-report-sqli",
                "title": "SQL injection in /v1/admin/report sort parameter",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/admin/report"),
                "summary": "Unparameterized ORDER BY allows SQL injection behind admin route",
                "impact": "Arbitrary database read",
                "artifact_hashes": [sqli_art],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/v1/admin/report?sort=1'"),
                    "headers": {
                        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.sig"
                    },
                    "expect_status": 200,
                    "expect_body_contains": "PostgreSQL syntax error"
                }
            }),
        )
        .await;
    assert!(!prop_sqli.is_error, "{}", prop_sqli.content);
    assert!(
        store
            .read_arc()
            .unwrap()
            .findings
            .contains_key("finding-admin-report-sqli"),
        "Post-auth SQLi (`Injection`) reached via forged JWT MUST remain an independent top-level Finding!"
    );

    // --- Part E: Negative Anti-Swallow Test 2 — Real dual-account BOLA (`BrokenAccessControl`)
    //     MUST remain an independent Finding alongside empty-secret JWT! ---
    let bola_http = exec
        .execute(
            &ToolContext {
                actor: ActorRole::Worker,
                actor_id: "w-bola".into(),
                active_intent_id: None,
                ..Default::default()
            },
            "http_request",
            json!({
                "method": "PATCH",
                "url": format!("{origin}/v1/projects/proj-99"),
                "headers": { "X-Role": "user_a", "Content-Type": "application/json" },
                "body": r#"{"name":"tampered_by_user_a"}"#
            }),
        )
        .await;
    let bola_art =
        serde_json::from_str::<serde_json::Value>(&bola_http.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let prop_bola = exec
        .execute(
            &ToolContext {
                actor: ActorRole::Worker,
                actor_id: "w-bola".into(),
                active_intent_id: None,
                ..Default::default()
            },
            "propose_finding",
            json!({
                "id": "finding-projects-patch-bola",
                "title": "Cross-tenant BOLA on PATCH /v1/projects/{id}",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/v1/projects/proj-99"),
                "summary": "Real authenticated user_a renames user_b's project",
                "impact": "Cross-tenant integrity tampering",
                "artifact_hashes": [bola_art],
                "verification": {
                    "kind": "http_replay",
                    "method": "PATCH",
                    "url": format!("{origin}/v1/projects/proj-99"),
                    "headers": { "X-Role": "user_a", "Content-Type": "application/json" },
                    "body": r#"{"name":"tampered_by_user_a"}"#,
                    "expect_status": 200,
                    "expect_body_contains": "tampered_by_user_a",
                    "object_id_location": "path:-1",
                    "sentinel_object_id": "proj-00",
                    "negative_control_headers": { "X-Role": "anon", "Content-Type": "application/json" },
                    "negative_control_must_not_contain": "tampered_by_user_a"
                }
            }),
        )
        .await;
    assert!(!prop_bola.is_error, "{}", prop_bola.content);
    assert!(
        store
            .read_arc()
            .unwrap()
            .findings
            .contains_key("finding-projects-patch-bola"),
        "Real dual-account BOLA (`BrokenAccessControl`) MUST remain an independent top-level Finding!"
    );

    // --- Part F: Negative Anti-Swallow Test 3 — Second distinct `AuthenticationBypass` mechanism
    //     on the SAME origin (universal OTP `000000` backdoor, even when Worker omits `root_cause_key`!)
    //     MUST remain an independent Finding AND trigger E4 UrgentMicroCurator collision review once! ---
    let otp_http = exec
        .execute(
            &w_chain,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/auth/reset-otp"),
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"email":"ceo@victim.corp","otp":"000000"}"#
            }),
        )
        .await;
    let otp_art =
        serde_json::from_str::<serde_json::Value>(&otp_http.content).unwrap()["artifact_hash"]
            .as_str()
            .unwrap()
            .to_string();
    let prop_otp = exec
        .execute(
            &w_chain,
            "propose_finding",
            json!({
                "id": "finding-reset-static-otp-bypass",
                "title": "Hardcoded universal 000000 OTP bypasses /auth/reset-otp",
                "class": "authentication_bypass",
                "claim_kind": "read",
                "severity_candidate": "critical",
                "target": format!("{origin}/auth/reset-otp"),
                "summary": "Password reset OTP verifier accepts static debug code 000000",
                "impact": "Independent account takeover even after rotating JWT_SECRET",
                "artifact_hashes": [otp_art],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/auth/reset-otp"),
                    "headers": { "Content-Type": "application/json" },
                    "body": r#"{"email":"ceo@victim.corp","otp":"000000"}"#,
                    "expect_status": 200,
                    "expect_body_contains": "otp_bypass_tok",
                    "negative_control_body": r#"{"email":"ceo@victim.corp","otp":"999999"}"#,
                    "negative_control_must_not_contain": "otp_bypass_tok"
                }
            }),
        )
        .await;
    assert!(!prop_otp.is_error, "{}", prop_otp.content);
    assert!(
        store
            .read_arc()
            .unwrap()
            .findings
            .contains_key("finding-reset-static-otp-bypass"),
        "Distinct non-JWT AuthenticationBypass (static OTP 000000) MUST NOT be false-swallowed into JWT primary!"
    );

    // Verify v4.2.2 P3.1 Layer 4: while an intent is still Open, BOTH runtime `E4` (no NeedsRepair hint)
    // and `E6` stay quiet; once the queue drains (`Completed`), quiescent `E6` triggers consolidation
    // and suppresses repeat runs once `last_curated_finding_rev` advances!
    let mut st_e4 = (*store.read_arc().unwrap()).clone();
    st_e4.operational_state = CaseOperationalState::Active;
    let mut cur_e4 = crate::graph::GraphCursors::default();
    let inflight_idle = crate::graph::TopologyInflight::default();
    assert!(
        crate::graph::evaluate_e4_urgent_micro_curator(&st_e4, true, &inflight_idle, &cur_e4)
            .is_none(),
        "v4.2.2 P3.1: runtime E4 must stay quiet when neither finding is NeedsRepair"
    );
    assert!(
        crate::graph::evaluate_e6_drain_auto_curator(&st_e4, true, &inflight_idle, &cur_e4)
            .is_none(),
        "E6 must remain deferred while intents are still Open/Claimed"
    );
    for it in st_e4.intents.values_mut() {
        it.status = IntentStatus::Completed;
    }
    let e6_rev =
        crate::graph::evaluate_e6_drain_auto_curator(&st_e4, true, &inflight_idle, &cur_e4).expect(
            "quiescent E6 must fire on cross-granularity same-origin AuthenticationBypass pair",
        );
    cur_e4.last_curated_finding_rev = e6_rev;
    assert!(
        crate::graph::evaluate_e6_drain_auto_curator(&st_e4, true, &inflight_idle, &cur_e4)
            .is_none(),
        "advancing last_curated_finding_rev must suppress repeated E6 invocations"
    );
}

#[tokio::test]
async fn test_memory_and_dedup_four_layer_closed_loop_matrix() {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let hit_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let room_joined = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");

    let hc_srv = Arc::clone(&hit_counts);
    let rj_srv = Arc::clone(&room_joined);
    let srv_handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hc = Arc::clone(&hc_srv);
            let rj = Arc::clone(&rj_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let mut lines = raw.lines();
                let req_line = lines.next().unwrap_or("GET / HTTP/1.1");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
                let path = parts.next().unwrap_or("/").to_string();
                let auth_hdr = lines
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .map(|l| l.split_once(':').map(|(_, v)| v.trim()).unwrap_or(""))
                    .unwrap_or("")
                    .to_string();
                {
                    let mut g = hc.lock().unwrap();
                    *g.entry(format!("{method} {path}")).or_insert(0) += 1;
                }

                let (status, reason, body) = match (method.as_str(), path.as_str()) {
                    ("GET", "/v1/admin/secret") => {
                        if auth_hdr == "Bearer forged_good" {
                            (200, "OK", r#"{"secret":"crown_jewels"}"#)
                        } else {
                            (401, "Unauthorized", r#"{"error":"auth_required"}"#)
                        }
                    }
                    ("GET", "/v1/projects/00000000-0000-0000-0000-000000000000") => {
                        (404, "Not Found", r#"{"error":"project_not_found"}"#)
                    }
                    ("GET", "/v1/projects/99999999-9999-9999-9999-999999999999") => (
                        200,
                        "OK",
                        r#"{"id":"99999999-9999-9999-9999-999999999999","owner":"victim_org"}"#,
                    ),
                    ("GET", "/v1/projects/stateful-room") => {
                        if rj.load(Ordering::SeqCst) {
                            (200, "OK", r#"{"room":"stateful-room","member":true}"#)
                        } else {
                            (403, "Forbidden", r#"{"error":"not_a_member"}"#)
                        }
                    }
                    ("POST", "/v1/projects/stateful-room/join") => {
                        rj.store(true, Ordering::SeqCst);
                        (200, "OK", r#"{"joined":true}"#)
                    }
                    ("GET", "/v1/users/me") if auth_hdr == "Bearer user_a_tok" => {
                        (200, "OK", r#"{"id":"u-1","email":"a@acme.test"}"#)
                    }
                    _ => (401, "Unauthorized", r#"{"error":"unauthorized"}"#),
                };

                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = open_switch_case(&temp.path().join("case-memdedup"), "case-memdedup", &origin);
    {
        let mut policy = BoundaryPolicy::authorized_assessment_default();
        policy.rate_limit_ms = None;
        let rev = store.read_arc().unwrap().revision;
        store
            .update_policy(
                rev,
                policy,
                "authorized auto write + zero rate limit for test",
            )
            .unwrap();
    }
    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let mut switches = crate::engine::AblationSwitches::all_on();
    switches.auto_curator = false;
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new()).with_ablation(switches);

    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let verifier_ctx = ToolContext {
        actor: ActorRole::Verifier,
        actor_id: "verifier-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // --- Layer 1A: Canary 401 creates 0 Gaps; 4 distinct /v1/* pre-auth 401s coalesce into ONE Gap & ONE autochain ---
    let canary_out = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/v1/holmes-canary-check") }),
        )
        .await;
    assert!(!canary_out.is_error, "{}", canary_out.content);
    assert!(
        store.read_arc().unwrap().gaps.is_empty(),
        "Canary 401 probe must never mint an auth_session Gap"
    );

    let preauth_batch = exec
        .execute(
            &worker_ctx,
            "http_batch",
            json!({
                "requests": [
                    { "method": "GET", "url": format!("{origin}/v1/users/me") },
                    { "method": "GET", "url": format!("{origin}/v1/projects/11111111-1111-1111-1111-111111111111") },
                    { "method": "GET", "url": format!("{origin}/v1/projects/22222222-2222-2222-2222-222222222222") },
                    { "method": "GET", "url": format!("{origin}/v1/runs") }
                ]
            }),
        )
        .await;
    assert!(!preauth_batch.is_error, "{}", preauth_batch.content);
    {
        let st = store.read_arc().unwrap();
        assert_eq!(
            st.gaps.len(),
            1,
            "4 pre-auth /v1/* 401 routes on the same origin must coalesce into 1 realm auth Gap: {:?}",
            st.gaps.keys().collect::<Vec<_>>()
        );
    }

    // Authenticate as user_a and record `auth_session` primitive -> exactly ONE `int-autochain-*`,
    // and completing that `int-autochain-*` closes the Gap (`GapStatus::Closed`)!
    let auth_me = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/users/me"),
                "headers": { "Authorization": "Bearer user_a_tok" }
            }),
        )
        .await;
    assert!(!auth_me.is_error, "{}", auth_me.content);
    let auth_me_val: Value = serde_json::from_str(&auth_me.content).unwrap();
    let auth_art = auth_me_val["artifact_hash"].as_str().unwrap().to_string();

    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::Primitive {
                id: "prim-user-a-session".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "Authenticated user_a bearer token".into(),
                conditions: Vec::new(),
                artifact_hashes: [auth_art.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    let autochain_id = {
        let st = store.read_arc().unwrap();
        let chains: Vec<&Intent> = st
            .intents
            .values()
            .filter(|i| i.id.starts_with("int-autochain-"))
            .collect();
        assert_eq!(
            chains.len(),
            1,
            "Must mint exactly 1 int-autochain-*: {chains:?}"
        );
        let gid = st.gaps.keys().next().unwrap().clone();
        assert_eq!(st.gaps[&gid].status, GapStatus::Bridged);
        chains[0].id.clone()
    };
    let rev_claim = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev_claim, &autochain_id, "worker-1", 60_000)
        .unwrap();
    let settle_chain = exec
        .execute(
            &ToolContext {
                actor: ActorRole::Worker,
                actor_id: "worker-1".into(),
                active_intent_id: Some(autochain_id.clone()),
                ..Default::default()
            },
            "complete_intent",
            json!({
                "intent_id": autochain_id,
                "verdict": {
                    "kind": "narrowed",
                    "summary": "Verified authenticated /v1/users/me returns caller profile only",
                    "inferred_guard_mechanism": "Strict JWT subject binding enforced on /v1/users/me",
                    "owner_control_artifact_hash": &auth_art[..12],
                    "guard_evidence_hashes": [&auth_art[..12]]
                }
            }),
        )
        .await;
    assert!(!settle_chain.is_error, "{}", settle_chain.content);
    {
        let st = store.read_arc().unwrap();
        let gid = st.gaps.keys().next().unwrap();
        assert_eq!(
            st.gaps[gid].status,
            GapStatus::Closed,
            "Completing the bridging intent with a non-Opaque verdict must transition Gap from Bridged -> Closed"
        );
    }

    // --- Layer 1B (`v4.2.3` `P1.5`): Lead is clamped to Band 3 (`160`), while Operator Band 0 (`>= 260`) cannot be demoted by Strategist ---
    let lead_up = exec
        .execute(
            &lead_ctx,
            "upsert_intent",
            json!({
                "id": "int-lead-master-plan",
                "title": "Audit multi-tenant billing authorization matrix",
                "description": "Primary Lead directive",
                "kind": "deep_dive",
                "target": origin,
                "priority": 450
            }),
        )
        .await;
    assert!(!lead_up.is_error, "{}", lead_up.content);
    assert_eq!(
        store.read_arc().unwrap().intents["int-lead-master-plan"].priority,
        160,
        "Lead DeepDive priority must clamp uniformly into Band 3 (`120..=160`)"
    );
    let op_ctx = ToolContext {
        actor: ActorRole::Operator,
        actor_id: "operator".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let op_up = exec
        .execute(
            &op_ctx,
            "upsert_intent",
            json!({
                "id": "int-operator-master-plan",
                "title": "Operator P0 urgent billing directive",
                "description": "Direct Operator command",
                "kind": "deep_dive",
                "target": origin,
                "priority": 300
            }),
        )
        .await;
    assert!(!op_up.is_error, "{}", op_up.content);
    let strat_touch = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-operator-master-plan",
                "description": "Strategist refined handoff details",
                "priority": 105
            }),
        )
        .await;
    assert!(!strat_touch.is_error, "{}", strat_touch.content);
    assert_eq!(
        store.read_arc().unwrap().intents["int-operator-master-plan"].priority,
        300,
        "Strategist MUST NOT clamp or demote Operator Band 0 (`>= 260`) intents!"
    );

    // --- Layer 2: Worker `tested_surface_matrix_brief` & `LineageCapsule` `http_batch` per-row expansion ---
    {
        let st = store.read_arc().unwrap();
        let matrix =
            st.tested_surface_matrix_brief(Some(&origin), &[format!("{origin}/v1/users/me")]);
        assert!(
            matrix.contains("[ALREADY PROBED WIRE MATRIX")
                && matrix.contains("GET /v1/users/me")
                && matrix.contains(&auth_art[..12]),
            "Worker probed matrix must project endpoint, status, and short artifact hash: {matrix}"
        );
    }
    let mut trace = crate::lineage::AttemptTrace::start(1_000);
    trace.record(
        "http_batch",
        &json!({ "requests": [{ "url": format!("{origin}/v1/users/me") }, { "url": format!("{origin}/v1/runs") }] }),
        &preauth_batch.content,
        false,
        12,
    );
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-parent-cap".into(),
                title: "Parent batch probe".into(),
                description: "Probe /v1 routes".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin}/v1/runs")),
                status: IntentStatus::Exhausted,
                ..Intent::default()
            },
        )
        .unwrap();
    let parent_for_cap = store.read_arc().unwrap().intents["int-parent-cap"].clone();
    let cap_hash = crate::lineage::persist_capsule(
        &broker,
        "worker-1",
        &parent_for_cap,
        &trace,
        IntentStatus::Exhausted,
        "Checked initial /v1 auth walls",
        None,
        2_000,
    )
    .expect("capsule persisted");
    let mut parent_with_cap = store.read_arc().unwrap().intents["int-parent-cap"].clone();
    parent_with_cap.lineage_capsule_hash = Some(cap_hash);
    store
        .upsert_intent(ActorRole::Runtime, "runtime", parent_with_cap)
        .unwrap();
    let child_intent = Intent {
        id: "int-child-cap".into(),
        parent_intent_id: Some("int-parent-cap".into()),
        ..Intent::default()
    };
    let rendered_cap = crate::lineage::lineage_prompt(&broker, &child_intent)
        .expect("child must inherit parent capsule");
    assert!(
        rendered_cap.contains("GET /v1/users/me")
            && rendered_cap.contains("GET /v1/projects/{id}")
            && rendered_cap.contains("GET /v1/runs"),
        "LineageCapsule must expand per-row http_batch outcomes instead of truncating at 90 chars: {rendered_cap}"
    );

    // --- Layer 4: Byte-exact 401/403/404/405 dedup cache, `force: true`, Verifier bypass, IDOR concrete-ID safety, and state-mutation epoch invalidation ---
    let admin_1 = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/v1/admin/secret") }),
        )
        .await;
    assert!(!admin_1.is_error);
    let admin_1_val: Value = serde_json::from_str(&admin_1.content).unwrap();
    let admin_art = admin_1_val["artifact_hash"].as_str().unwrap().to_string();
    assert_eq!(
        hit_counts
            .lock()
            .unwrap()
            .get("GET /v1/admin/secret")
            .copied(),
        Some(1)
    );

    // 2nd identical 401 request -> 0 new wire hits, returns `dedup_cached: true` + 1st artifact_hash!
    let admin_2 = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/v1/admin/secret") }),
        )
        .await;
    let admin_2_val: Value = serde_json::from_str(&admin_2.content).unwrap();
    assert_eq!(admin_2_val["dedup_cached"], json!(true));
    assert_eq!(admin_2_val["artifact_hash"], json!(admin_art));
    assert_eq!(
        hit_counts
            .lock()
            .unwrap()
            .get("GET /v1/admin/secret")
            .copied(),
        Some(1),
        "Byte-identical 401 repeat must not send a second wire request"
    );

    // `force: true` -> hits wire (count = 2)!
    let admin_force = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/v1/admin/secret"), "force": true }),
        )
        .await;
    assert!(!admin_force.is_error);
    assert_eq!(
        hit_counts
            .lock()
            .unwrap()
            .get("GET /v1/admin/secret")
            .copied(),
        Some(2)
    );

    // `Verifier` actor -> always hits wire (count = 3)!
    let admin_ver = exec
        .execute(
            &verifier_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/v1/admin/secret") }),
        )
        .await;
    assert!(!admin_ver.is_error);
    assert_eq!(
        hit_counts
            .lock()
            .unwrap()
            .get("GET /v1/admin/secret")
            .copied(),
        Some(3)
    );

    // Different forged Authorization header on same URL -> MUST hit wire and find 200 bypass (count = 4)!
    let admin_forged = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/admin/secret"),
                "headers": { "Authorization": "Bearer forged_good" }
            }),
        )
        .await;
    let admin_forged_val: Value = serde_json::from_str(&admin_forged.content).unwrap();
    assert_eq!(admin_forged_val["status"], json!(200));
    assert_eq!(
        hit_counts
            .lock()
            .unwrap()
            .get("GET /v1/admin/secret")
            .copied(),
        Some(4)
    );

    // IDOR concrete-ID recall safety: 404 on sentinel UUID MUST NOT block 200 on victim UUID sharing `/v1/projects/{id}`!
    let idor_miss = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/projects/00000000-0000-0000-0000-000000000000")
            }),
        )
        .await;
    let idor_miss_val: Value = serde_json::from_str(&idor_miss.content).unwrap();
    assert_eq!(idor_miss_val["status"], json!(404));
    let idor_miss_art = idor_miss_val["artifact_hash"].as_str().unwrap().to_string();

    let idor_hit = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/projects/99999999-9999-9999-9999-999999999999")
            }),
        )
        .await;
    let idor_hit_val: Value = serde_json::from_str(&idor_hit.content).unwrap();
    assert_eq!(
        idor_hit_val["status"],
        json!(200),
        "404 on sentinel UUID must NEVER block different concrete victim UUID on same /v1/projects/{{id}} template!"
    );

    // Stateful exploit mutation-epoch safety: `GET -> 403`, then `POST /join -> 200`, then identical `GET -> 200`!
    let room_before = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/v1/projects/stateful-room") }),
        )
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&room_before.content).unwrap()["status"],
        json!(403)
    );
    let room_join = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "POST", "url": format!("{origin}/v1/projects/stateful-room/join") }),
        )
        .await;
    assert_eq!(
        serde_json::from_str::<Value>(&room_join.content).unwrap()["status"],
        json!(200)
    );
    let room_after = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/v1/projects/stateful-room") }),
        )
        .await;
    let room_after_val: Value = serde_json::from_str(&room_after.content).unwrap();
    assert_eq!(
        room_after_val["status"],
        json!(200),
        "2xx POST mutation on origin must advance mutation_epoch so subsequent byte-identical GET observes 200!"
    );

    // --- Layer 3: Structured DeadEnd dedup, canonical `surface_key`, active intent coalescing, closed-surface rejection, and covered-parent continuation guard ---
    let de1 = exec
        .execute(
            &worker_ctx,
            "record_dead_end",
            json!({
                "fingerprint": "auth-401-prelogin-wall-1",
                "target": origin,
                "reason": "Unauthenticated requests hit global 401 auth wall before business handler"
            }),
        )
        .await;
    assert!(!de1.is_error, "{}", de1.content);
    let de2 = exec
        .execute(
            &worker_ctx,
            "record_dead_end",
            json!({
                "fingerprint": "global-401-unauthorized-gate-duplicate",
                "target": origin,
                "reason": "401 unauthorized auth wall blocks anonymous probes"
            }),
        )
        .await;
    assert!(!de2.is_error, "{}", de2.content);
    assert_eq!(
        serde_json::from_str::<Value>(&de2.content).unwrap()["deduplicated"],
        json!(true),
        "Equivalent origin 401 auth-wall DeadEnds must deduplicate instead of multiplying"
    );

    // Active same-key route intent coalescing across concrete UUIDs -> collapses to `{id}` and returns existing ID!
    let i_first = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-projects-idor-1",
                "title": "Test BOLA on project detail endpoint",
                "description": "Cross-tenant GET /v1/projects/{id}",
                "kind": "deep_dive",
                "target": format!("GET {origin}/v1/projects/11111111-1111-1111-1111-111111111111"),
                "risk_area": "idor_bac"
            }),
        )
        .await;
    assert!(!i_first.is_error, "{}", i_first.content);
    let i_dup = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-projects-idor-2",
                "title": "Verify cross-org read on project UUID",
                "description": "Another wording for GET /v1/projects/{id}",
                "kind": "deep_dive",
                "target": format!("GET {origin}/v1/projects/22222222-2222-2222-2222-222222222222"),
                "risk_area": "idor_bac"
            }),
        )
        .await;
    assert!(!i_dup.is_error, "{}", i_dup.content);
    let i_dup_val: Value = serde_json::from_str(&i_dup.content).unwrap();
    assert_eq!(i_dup_val["deduplicated"], json!(true));
    assert_eq!(
        i_dup_val["merged_into_existing_intent_id"],
        json!("int-projects-idor-1")
    );

    // Close `/v1/projects/{id}` for `not_applicable` (`file_upload`) via concrete UUID -> canonicalized to `{id}`,
    // then `delta: "initial"` new Strategist intent on that closed cell is REJECTED citing closing evidence!
    let rc_close = exec
        .execute(
            &worker_ctx,
            "record_risk_coverage",
            json!({
                "surface_key": format!("GET {origin}/v1/projects/00000000-0000-0000-0000-000000000000"),
                "risk_area": "file_upload",
                "outcome": "not_applicable",
                "reason": "Pure JSON metadata GET endpoint accepts no file uploads",
                "artifact_hashes": [&idor_miss_art[..12]]
            }),
        )
        .await;
    assert!(!rc_close.is_error, "{}", rc_close.content);
    let rc_close_val: Value = serde_json::from_str(&rc_close.content).unwrap();
    assert_eq!(
        rc_close_val["surface_key"],
        json!(format!("GET {origin}/v1/projects/{{id}}")),
        "record_risk_coverage must canonicalize concrete UUID paths to `{{id}}` route templates"
    );

    let closed_reject = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-projects-upload-retest",
                "title": "Test file upload on GET /v1/projects/{id}",
                "description": "Redundant initial test on closed cell",
                "kind": "deep_dive",
                "target": format!("GET {origin}/v1/projects/99999999-9999-9999-9999-999999999999"),
                "risk_area": "file_upload",
                "delta": "initial"
            }),
        )
        .await;
    assert!(
        closed_reject.is_error
            && closed_reject
                .content
                .contains("Closed-surface duplicate blocked")
            && closed_reject.content.contains(&idor_miss_art[..12]),
        "Closed cell must reject delta=initial Strategist intent with evidence hash: {}",
        closed_reject.content
    );

    // Covered-parent continuation guard: `int-parent-cap` targets `{origin}/v1/runs`, which was already
    // probed on wire (`GET /v1/runs`) with 0 unprobed methods and 0 follow-ups -> blind continuation rejected,
    // while `delta: "new_mechanism"` continuation passes!
    let blind_cont = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-runs-blind-cont",
                "title": "Continue probing /v1/runs",
                "description": "Blind continuation with no new delta",
                "kind": "deep_dive",
                "target": format!("{origin}/v1/runs"),
                "parent_intent_id": "int-parent-cap"
            }),
        )
        .await;
    assert!(
        blind_cont.is_error && blind_cont.content.contains("Continuation blocked"),
        "Blind continuation of already-probed route with 0 open items must be rejected: {}",
        blind_cont.content
    );
    assert!(
        store
            .read_arc()
            .unwrap()
            .war_board_summary()
            .contains("[SURFACE COVERED"),
        "War-board must tag covered Exhausted intents with `[SURFACE COVERED` instead of urging continuation"
    );

    let mech_cont = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-runs-new-mech-cont",
                "title": "Test batch NDJSON parser smuggling on /v1/runs",
                "description": "Distinct mechanism hypothesis",
                "kind": "deep_dive",
                "target": format!("{origin}/v1/runs"),
                "parent_intent_id": "int-parent-cap",
                "delta": "new_mechanism",
                "delta_reason": "content-type x-ndjson chunk framing differential"
            }),
        )
        .await;
    assert!(
        !mech_cont.is_error,
        "Continuation with explicit `new_mechanism` delta must be allowed: {}",
        mech_cont.content
    );

    srv_handle.abort();
}

#[tokio::test]
async fn wave3_v41_two_mode_settlement_captcha_gate_lead_probes_profiles_and_context() {
    use crate::context::{
        ContextCompiler, WorkerCompileParams, fold_stale_tool_outputs_in_history,
    };
    use crate::engine::AblationSwitches;
    use crate::tools::{CANONICAL_RISK_AREAS, is_prohibited_captcha_solver_text};
    use holmes_kernel::{
        DomainFixture, EvolutionSnapshot, FiveDimOperationKey, IntentKind,
        OperationPenetrationRecord, PenetrationDepth, RequiredAxis, SettlementVerdict,
        SurfaceProfile,
    };

    assert_eq!(CANONICAL_RISK_AREAS.len(), 13);
    assert!(CANONICAL_RISK_AREAS.contains(&"crypto_protocol"));

    // Spin up a local mock HTTP target supporting CSRF-protected order cancel, canary 404/405, & leak endpoints.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let req_lc = req_str.to_ascii_lowercase();
                let has_csrf = req_lc.contains("x-csrf-token:");
                let is_user_b = req_lc.contains("bearer tok-user-b");

                let (status, body) = if path == "/api/orders/1002/cancel" && method == "POST" {
                    if !has_csrf {
                        (403, "{\"error\":\"missing X-CSRF-Token\"}")
                    } else if is_user_b {
                        (
                            200,
                            "{\"ok\":true,\"order_id\":1002,\"status\":\"cancelled\"}",
                        )
                    } else {
                        (403, "{\"error\":\"order_not_owned\"}")
                    }
                } else if path.contains("canary") || path.contains("404") {
                    (404, "{\"error\":\"route_not_found\"}")
                } else if path == "/api/profile" {
                    (
                        200,
                        "{\"account_email\":\"alice.victim@corp.test\",\"tier\":\"enterprise\"}",
                    )
                } else {
                    (200, "{\"service\":\"wave3-mock\",\"healthy\":true}")
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-wave3"));
    store
        .open_case(
            "case-wave3",
            "Wave 3 v4.1 verification suite",
            vec![loopback_origin_target(&origin)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::all_on());

    // Seed `user_a` and `user_b` vault profiles.
    for (role, tok) in [
        ("user_a", "Bearer tok-user-a"),
        ("user_b", "Bearer tok-user-b"),
    ] {
        let out = exec
            .execute(
                &ToolContext::new(ActorRole::Operator, "operator", None),
                "save_auth_profile",
                json!({
                    "role": role,
                    "header_name": "Authorization",
                    "header_value": tok,
                    "origin": &origin
                }),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
    }

    // =========================================================================
    // 1. Two-Mode `complete_intent` (Explicit `verdict` vs Flat `disposition`)
    // =========================================================================
    for iid in ["int-mode1-legacy", "int-mode2-flat"] {
        store
            .upsert_intent(
                ActorRole::Lead,
                "lead-1",
                Intent {
                    id: iid.into(),
                    title: format!("Test cancel order on {iid}"),
                    description: "Verify cross-role cancel defense".into(),
                    kind: IntentKind::DeepStrike,
                    target: Some(format!("{origin}/api/orders/1002/cancel")),
                    status: IntentStatus::Open,
                    risk_area: Some("idor_bac".into()),
                    ..Intent::default()
                },
            )
            .unwrap();
    }

    // Claim `int-mode1-legacy` and generate owner 200 (with X-CSRF-Token) + attacker 403 (omitting X-CSRF-Token).
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-mode1-legacy",
            "worker-1",
            120_000,
        )
        .unwrap();
    let w1_mode1 = ToolContext::new(
        ActorRole::Worker,
        "worker-1",
        Some("int-mode1-legacy".into()),
    );
    let owner_res = exec
        .execute(
            &w1_mode1,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/orders/1002/cancel"),
                "auth_profile": "user_b",
                "headers": { "X-CSRF-Token": "csrf-valid-b" }
            }),
        )
        .await;
    let owner_hash = serde_json::from_str::<Value>(&owner_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let atk_res = exec
        .execute(
            &w1_mode1,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/orders/1002/cancel"),
                "auth_profile": "user_a"
            }),
        )
        .await;
    let atk_hash = serde_json::from_str::<Value>(&atk_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Mode 1: Explicit `verdict` missing `X-CSRF-Token` MUST STILL return `is_error = true`!
    let mode1_err = exec
        .execute(
            &w1_mode1,
            "complete_intent",
            json!({
                "intent_id": "int-mode1-legacy",
                "verdict": {
                    "kind": "narrowed",
                    "guard_evidence_hashes": [&atk_hash],
                    "owner_control_artifact_hash": &owner_hash,
                    "inferred_guard_mechanism": "403 Forbidden"
                }
            }),
        )
        .await;
    assert!(
        mode1_err.is_error
            && mode1_err
                .content
                .to_ascii_lowercase()
                .contains("x-csrf-token"),
        "Mode 1 explicit verdict must preserve strict error: {}",
        mode1_err.content
    );

    // Mode 2: Flat `disposition = "defended"` missing `X-CSRF-Token`:
    // - Active turn 1st call -> 1-shot anti-masking nudge (`is_error = true`)
    // - Mandatory settlement phase (`execute_settlement_only`) -> auto-downgrades to `Opaque` (`is_error = false`)!
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-mode2-flat",
            "worker-2",
            120_000,
        )
        .unwrap();
    let w2_mode2 = ToolContext::new(ActorRole::Worker, "worker-2", Some("int-mode2-flat".into()));
    let _ = exec
        .execute(
            &w2_mode2,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/orders/1002/cancel"),
                "auth_profile": "user_b",
                "headers": { "X-CSRF-Token": "csrf-valid-b", "X-Tenant-Scope": "t1" }
            }),
        )
        .await;
    let atk2 = exec
        .execute(
            &w2_mode2,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/orders/1002/cancel"),
                "auth_profile": "user_a"
            }),
        )
        .await;
    let atk2_hash = serde_json::from_str::<Value>(&atk2.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let nudge_out = exec
        .execute(
            &w2_mode2,
            "complete_intent",
            json!({
                "disposition": "defended",
                "summary": "Cross-role cancel returned 403",
                "evidence_hashes": [&atk2_hash]
            }),
        )
        .await;
    assert!(
        nudge_out.is_error
            && nudge_out.content.contains("Anti-masking check")
            && nudge_out
                .content
                .to_ascii_lowercase()
                .contains("x-csrf-token"),
        "Active-turn flat defended missing X-CSRF-Token must trigger 1-shot anti-masking nudge: {}",
        nudge_out.content
    );

    let settle_downgrade = exec
        .execute_settlement_only(
            &w2_mode2,
            "complete_intent",
            json!({
                "disposition": "defended",
                "summary": "Turn budget reached before CSRF replay",
                "evidence_hashes": [&atk2_hash],
                "verified_risk_areas": ["crypto_protocol"]
            }),
        )
        .await;
    assert!(
        !settle_downgrade.is_error,
        "execute_settlement_only must auto-downgrade cleanly without deadlock: {}",
        settle_downgrade.content
    );
    let settle_val: Value = serde_json::from_str(&settle_downgrade.content).unwrap();
    assert_eq!(settle_val["auto_downgraded"], json!(true));
    assert!(matches!(
        store.read_arc().unwrap().intents["int-mode2-flat"].settlement_verdict,
        Some(SettlementVerdict::Opaque { .. })
    ));

    // =========================================================================
    // 2. `execute_settlement_only` Whitelist (`search_traffic`, `fs_search`, `fs_list`, `record_anomaly_lead`)
    // =========================================================================
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-map-settle".into(),
                title: "Stage 1 ModuleMap orders".into(),
                description: "Map orders module".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-map-settle",
            "worker-3",
            120_000,
        )
        .unwrap();
    let w3_ctx = ToolContext::new(ActorRole::Worker, "worker-3", Some("int-map-settle".into()));
    let _ = exec
        .execute(
            &w3_ctx,
            "fs_write",
            json!({ "path": "clue.txt", "content": "ORDER_CANCEL_ANOMALY_TOKEN" }),
        )
        .await;

    let st_traffic = exec
        .execute_settlement_only(&w3_ctx, "search_traffic", json!({ "limit": 5 }))
        .await;
    assert!(!st_traffic.is_error, "{}", st_traffic.content);

    let st_list = exec
        .execute_settlement_only(&w3_ctx, "fs_list", json!({}))
        .await;
    assert!(
        !st_list.is_error && st_list.content.contains("clue.txt"),
        "{}",
        st_list.content
    );

    let st_search = exec
        .execute_settlement_only(
            &w3_ctx,
            "fs_search",
            json!({ "pattern": "ORDER_CANCEL_ANOMALY_TOKEN" }),
        )
        .await;
    assert!(
        !st_search.is_error && st_search.content.contains("clue.txt"),
        "{}",
        st_search.content
    );

    for idx in 1..=3 {
        let st_lead = exec
            .execute_settlement_only(
                &w3_ctx,
                "record_anomaly_lead",
                json!({
                    "surface_key": format!("POST {origin}/api/orders/{{id}}/cancel [op_{idx}]"),
                    "summary": format!("State transition anomaly #{idx}"),
                    "kind": "state_transition_anomaly",
                    "suggested_profile": "script_crypto"
                }),
            )
            .await;
        assert!(
            !st_lead.is_error,
            "lead #{idx} should succeed: {}",
            st_lead.content
        );
    }
    // 4th manual lead on `ModuleMap` intent is capped!
    let lead_cap = exec
        .execute_settlement_only(
            &w3_ctx,
            "record_anomaly_lead",
            json!({
                "surface_key": format!("POST {origin}/api/orders/{{id}}/cancel [op_4]"),
                "summary": "4th lead over quota"
            }),
        )
        .await;
    assert!(lead_cap.is_error && lead_cap.content.contains("maximum of 3"));

    // =========================================================================
    // 3. Platform Anti-CAPTCHA Hard Gate
    // =========================================================================
    assert!(!is_prohibited_captcha_solver_text(
        "login has captcha, skipping"
    ));
    assert!(!is_prohibited_captcha_solver_text(
        "bypass captcha via alternative distributed login endpoint"
    ));
    assert!(is_prohibited_captcha_solver_text(
        "Write Python PIL + pytesseract OCR solver to recognize login captcha"
    ));

    let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);
    let cap_intent = exec
        .execute(
            &lead_ctx,
            "upsert_intent",
            json!({
                "id": "int-captcha-ocr",
                "title": "Crack login captcha with PIL OCR",
                "description": "Use pillow and tesseract solver to decode /api/captcha bitmap",
                "target": format!("{origin}/api/login")
            }),
        )
        .await;
    assert!(
        cap_intent.is_error && cap_intent.content.contains("Anti-CAPTCHA Hard Gate"),
        "{}",
        cap_intent.content
    );
    let cap_shell = exec
        .execute(
            &w3_ctx,
            "shell_exec",
            json!({
                "command": "python3",
                "args": ["-c", "from PIL import Image; import pytesseract; # captcha ocr"]
            }),
        )
        .await;
    assert!(
        cap_shell.is_error && cap_shell.content.contains("Anti-CAPTCHA Hard Gate"),
        "{}",
        cap_shell.content
    );
    {
        let st_cap = store.read_arc().unwrap();
        assert!(
            st_cap
                .blocked_edges
                .values()
                .any(|e| e.required_capability == "auth_session"),
            "Anti-CAPTCHA hard gate must record BlockedEdge(required_capability='auth_session')"
        );
        assert!(
            st_cap
                .gaps
                .values()
                .any(|g| g.required_capability == "auth_session"),
            "Anti-CAPTCHA hard gate must record Gap(required_capability='auth_session')"
        );
    }

    // =========================================================================
    // 4. Swarm `Lead` Bounded Direct Probe (`<= 4` Read-Only Probes)
    // =========================================================================
    let swarm_lead_ctx = ToolContext::new(ActorRole::Lead, "lead-swarm", None);
    let blocked_lead_shell = exec
        .execute_swarm_supervisor_only(&swarm_lead_ctx, "shell_exec", json!({ "command": "id" }))
        .await;
    assert!(blocked_lead_shell.is_error);

    let blocked_lead_mut_post = exec
        .execute_swarm_supervisor_only(
            &swarm_lead_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/orders/1002/cancel"),
                "body": "{\"force\":true}"
            }),
        )
        .await;
    assert!(
        blocked_lead_mut_post.is_error && blocked_lead_mut_post.content.contains("Mutating"),
        "Mutating POST must be rejected without consuming probe budget: {}",
        blocked_lead_mut_post.content
    );

    // 3 live read-only / canary network probes + 1 ledger-short-circuited `web_surface_probe`
    // (`int-map-settle` is actively Claimed on `origin`, so v4.6.9 local short-circuit consumes 0
    // of Lead's 4/4 live network probe budget) + 4th live network probe:
    for (idx, (tool, args_v, expect_short_circuit)) in [
        (
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/health") }),
            false,
        ),
        (
            "http_request",
            json!({ "method": "HEAD", "url": format!("{origin}/api/profile") }),
            false,
        ),
        (
            "http_request",
            json!({ "method": "POST", "url": format!("{origin}/api/__holmes_404_canary") }),
            false,
        ),
        (
            "web_surface_probe",
            json!({ "origin": &origin, "max_scripts": 1, "max_dynamic_chunks": 0 }),
            true,
        ),
        (
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/extra") }),
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let out = exec
            .execute_swarm_supervisor_only(&swarm_lead_ctx, tool, args_v)
            .await;
        assert!(
            !out.is_error,
            "Swarm Lead probe #{} ({tool}) must succeed: {}",
            idx + 1,
            out.content
        );
        if expect_short_circuit {
            assert!(
                out.content.contains("\"short_circuited_from_ledger\": true"),
                "Claimed-origin web_surface_probe must short-circuit locally without burning live probe cap: {}",
                out.content
            );
        }
    }
    // 5th live network probe must be rejected!
    let fifth_probe = exec
        .execute_swarm_supervisor_only(
            &swarm_lead_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/extra2") }),
        )
        .await;
    assert!(
        fifth_probe.is_error && fifth_probe.content.contains("4/4"),
        "5th Swarm Lead live probe must hit 4/4 cap: {}",
        fifth_probe.content
    );

    // =========================================================================
    // 5. Strategist Prune, `shell_exec` default `sh`, `fs_write` `..` folding, `noop`, & 3-Tier Profiles
    // =========================================================================
    let strat_ctx = ToolContext::new(ActorRole::Strategist, "strategist-1", None);
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-seed-root".into(),
                title: "Root seed".into(),
                description: "Seed recon".into(),
                kind: IntentKind::Explore,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-strat-redundant".into(),
                title: "Redundant unattempted intent".into(),
                description: "Duplicate shard".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    let seed_prune_err = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-seed-root",
                "status": "pruned",
                "prune_reason": "attempting to prune seed"
            }),
        )
        .await;
    assert!(
        seed_prune_err.is_error,
        "Strategist must NOT prune int-seed-*"
    );

    let strat_prune_ok = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-redundant",
                "status": "pruned",
                "prune_reason": "Consolidated into module batch"
            }),
        )
        .await;
    assert!(
        !strat_prune_ok.is_error
            && store.read_arc().unwrap().intents["int-strat-redundant"].status
                == IntentStatus::Pruned,
        "Strategist must be permitted to prune unattempted non-seed Open intent: {}",
        strat_prune_ok.content
    );

    // `shell_exec` omitting `command` defaults to `"sh"`:
    let sh_default = exec
        .execute(
            &w3_ctx,
            "shell_exec",
            json!({ "args": ["-c", "printf WAVE3_SH_DEFAULT_OK"] }),
        )
        .await;
    assert!(
        !sh_default.is_error && sh_default.content.contains("WAVE3_SH_DEFAULT_OK"),
        "shell_exec without command must default to sh: {}",
        sh_default.content
    );

    // `fs_write` folds internal `..` (`intents/int-map-settle/../RECON_STATE.md` -> `RECON_STATE.md`)
    // while strictly blocking `../../escape`!
    let folded_recon = exec
        .execute(
            &w3_ctx,
            "fs_write",
            json!({
                "path": "intents/int-map-settle/../RECON_STATE.md",
                "mode": "append",
                "content": "- [OBSERVED] Wave 3 folded path append succeeded\n"
            }),
        )
        .await;
    assert!(
        !folded_recon.is_error
            && broker
                .fs_read("RECON_STATE.md", None, None)
                .unwrap()
                .contains("Wave 3 folded path append succeeded"),
        "fs_write must fold internal `..` to RECON_STATE.md: {}",
        folded_recon.content
    );
    let blocked_escape = exec
        .execute(
            &w3_ctx,
            "fs_write",
            json!({ "path": "../../escape.txt", "content": "nope" }),
        )
        .await;
    assert!(
        blocked_escape.is_error
            && blocked_escape
                .content
                .contains("escapes workspace boundary"),
        "fs_write must block ../../escape.txt: {}",
        blocked_escape.content
    );

    // `run_crystallized_tool` `"noop"` / `"none"` returns `is_error = false`:
    let noop_out = exec
        .execute(&w3_ctx, "run_crystallized_tool", json!({ "id": "noop" }))
        .await;
    assert!(
        !noop_out.is_error && noop_out.content.contains("\"noop\": true"),
        "{}",
        noop_out.content
    );

    // 3-Tier Frozen `SurfaceProfile` schema counts & byte-frozen prefix stability:
    let http_core_a =
        exec.definitions_for_with_profile(ActorRole::Worker, false, Some(SurfaceProfile::HttpCore));
    let http_core_b =
        exec.definitions_for_with_profile(ActorRole::Worker, false, Some(SurfaceProfile::HttpCore));
    assert_eq!(
        serde_json::to_string(&http_core_a).unwrap(),
        serde_json::to_string(&http_core_b).unwrap(),
        "HttpCore tool definitions must be 100% deterministically sorted and byte-frozen!"
    );
    let http_core_names: Vec<&str> = http_core_a.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        http_core_names.len(),
        18,
        "HttpCore lean profile should mount exactly 18 Zone-A tools (web_intel=false), got: {http_core_names:?}"
    );
    assert!(http_core_names.contains(&"fs_list"));
    assert!(http_core_names.contains(&"fs_search"));
    assert!(http_core_names.contains(&"upsert_product_model"));
    assert!(http_core_names.contains(&"upsert_invariant"));
    assert!(!http_core_names.contains(&"record_risk_coverage"));
    assert!(!http_core_names.contains(&"shell_exec"));
    assert!(!http_core_names.contains(&"crystallize_tool"));
    assert!(!http_core_names.iter().any(|n| n.starts_with("browser_")));
    assert!(http_core_names.contains(&"record_anomaly_lead"));
    assert!(http_core_names.contains(&"complete_intent"));

    let browser_dom_defs = exec.definitions_for_with_profile(
        ActorRole::Worker,
        false,
        Some(SurfaceProfile::BrowserDom),
    );
    assert!(browser_dom_defs.iter().any(|d| d.name == "browser_launch"));
    assert!(!browser_dom_defs.iter().any(|d| d.name == "shell_exec"));

    let script_crypto_defs = exec.definitions_for_with_profile(
        ActorRole::Worker,
        false,
        Some(SurfaceProfile::ScriptCrypto),
    );
    assert!(script_crypto_defs.iter().any(|d| d.name == "shell_exec"));
    assert!(
        script_crypto_defs
            .iter()
            .any(|d| d.name == "crystallize_tool")
    );
    assert!(
        !script_crypto_defs
            .iter()
            .any(|d| d.name == "browser_launch")
    );

    // `propose_finding` 1-shot dry-run body mismatch diagnostic + preview:
    let prof_res = exec
        .execute(
            &w3_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/profile") }),
        )
        .await;
    let prof_hash = serde_json::from_str::<Value>(&prof_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let dry_mismatch = exec
        .execute(
            &w3_ctx,
            "propose_finding",
            json!({
                "id": "finding-wave3-dryrun",
                "title": "Profile email leak",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": format!("{origin}/api/profile"),
                "summary": "Leaks victim email",
                "impact": "PII exposure",
                "artifact_hashes": [&prof_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/profile"),
                    "expect_status": 200,
                    "expect_body_contains": "HALLUCINATED_SUBSTRING_NOT_IN_BODY"
                }
            }),
        )
        .await;
    assert!(
        dry_mismatch.is_error
            && dry_mismatch.content.contains("Local dry-run precheck")
            && dry_mismatch.content.contains("alice.victim@corp.test"),
        "Dry-run precheck must preview actual response body so Worker fixes it in 1 turn: {}",
        dry_mismatch.content
    );

    // ContextCompiler 5-D Objective Coverage Delta + 3-Line Inline Startup Capsule + 4-turn folding:
    store
        .update_domain_fixtures(
            ActorRole::Runtime,
            "harvester",
            vec![DomainFixture {
                entity_type: "orders".into(),
                id_value: "1002".into(),
                owner_role: "user_b".into(),
                created_by_holmes: false,
                verified: true,
                tombstoned: false,
                credential_epoch: 0,
            }],
            ["http://metadata.internal.corp/v1".to_string()].into(),
        )
        .unwrap();
    let mut state_mut = (*store.read_arc().unwrap()).clone();
    let op_k = FiveDimOperationKey {
        origin: origin.clone(),
        path_template: "/api/orders/{id}/cancel".into(),
        method: "POST".into(),
        operation: "*".into(),
        credential_epoch: 0,
    };
    state_mut.penetration_ledger.insert(
        op_k.clone(),
        OperationPenetrationRecord {
            key: op_k,
            depth: PenetrationDepth::HandlerReached,
            required_axes: [
                RequiredAxis::AuthzCrossRole,
                RequiredAxis::MassAssignmentEcho,
            ]
            .into(),
            evaluated_axes: [RequiredAxis::MassAssignmentEcho].into(),
            ..OperationPenetrationRecord::default()
        },
    );
    let map_intent = state_mut.intents["int-map-settle"].clone();
    let compiled = ContextCompiler::compile_worker_turn(
        &state_mut,
        &broker,
        WorkerCompileParams {
            worker_id: "worker-3",
            intent: &map_intent,
            intent_ws_rel: "intents/int-map-settle",
            evolution: &EvolutionSnapshot::default_seeded(),
            max_mounted_playbooks: 2,
            ablation: AblationSwitches::all_on(),
            appendix: None,
            sticky_branch: None,
        },
    );
    let user_msg = match &compiled.initial_messages[0] {
        LlmMessage::User { content } => content.as_str(),
        other => panic!("expected user msg, got {other:?}"),
    };
    assert!(!user_msg.contains("[VERIFIED CELL GUARD MECHANISMS]"));
    assert!(user_msg.contains("[INLINE STARTUP CAPSULE]"));
    assert!(
        user_msg.contains("user_a(") && user_msg.contains("order@user_b=[1002]"),
        "{user_msg}"
    );
    assert!(user_msg.contains("[5-D OBJECTIVE COVERAGE DELTA]"));
    assert!(user_msg.contains("AuthzCrossRole"));

    // 4-turn stale tool-output folding:
    let mut hist: Vec<LlmMessage> = vec![LlmMessage::User {
        content: "start".into(),
    }];
    for turn in 0..6 {
        hist.push(LlmMessage::Assistant {
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: format!("tc-{turn}"),
                name: "http_request".into(),
                arguments: json!({}),
            }],
        });
        hist.push(LlmMessage::ToolResult {
            tool_call_id: format!("tc-{turn}"),
            name: "http_request".into(),
            content: json!({
                "status": 200,
                "body_len": 2600,
                "artifact_hash": prof_hash,
                "body_preview": format!("{{\"turn\":{turn},\"pad\":\"{}\"}}", "x".repeat(2_200))
            })
            .to_string(),
            is_error: false,
        });
    }
    let folded_n = fold_stale_tool_outputs_in_history(&mut hist, 4);
    assert_eq!(
        folded_n, 2,
        "Turns 0 and 1 (>4 turns old) must fold to 1-line capsules"
    );
    match &hist[2] {
        LlmMessage::ToolResult { content, .. } => {
            assert!(
                content.starts_with("[art:")
                    && content.contains("HTTP 200")
                    && !content.contains('\n'),
                "expected 1-line [art:...] capsule, got: {content}"
            );
        }
        other => panic!("expected ToolResult, got {other:?}"),
    }

    srv.abort();
}

#[tokio::test]
async fn stage1_multi_surface_coverages_mandatory_axis_nudge_and_strategist_reopen_guard() {
    use crate::engine::AblationSwitches;
    use holmes_kernel::{FiveDimOperationKey, PenetrationDepth, RequiredAxis, RiskCoverageOutcome};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_path = parts.next().unwrap_or("/");
                let path = raw_path.split('?').next().unwrap_or(raw_path);
                let req_lc = req_str.to_ascii_lowercase();
                let is_user_a = req_lc.contains("bearer tok-stage1-a");
                let is_user_b = req_lc.contains("bearer tok-stage1-b");

                let (status, body) = match (method, path) {
                    ("GET", "/api/orders/1002") => {
                        if is_user_b {
                            (200, "{\"order_id\":1002,\"owner\":\"user_b\",\"total\":95}")
                        } else if is_user_a {
                            (403, "{\"error\":\"forbidden_not_order_owner\"}")
                        } else {
                            (401, "{\"error\":\"unauthorized\"}")
                        }
                    }
                    ("GET", "/api/invoices/2001") => {
                        if is_user_a {
                            (
                                200,
                                "{\"invoice_id\":2001,\"note\":\"escaped &lt;script&gt;\"}",
                            )
                        } else if is_user_b {
                            (403, "{\"error\":\"forbidden_not_invoice_owner\"}")
                        } else {
                            (401, "{\"error\":\"unauthorized\"}")
                        }
                    }
                    ("GET", "/api/projects/77") => {
                        if is_user_a {
                            (200, "{\"project_id\":77,\"owner\":\"user_a\"}")
                        } else if is_user_b {
                            (403, "{\"error\":\"project_access_denied\"}")
                        } else {
                            (401, "{\"error\":\"unauthorized\"}")
                        }
                    }
                    ("GET", "/api/public/catalog") => {
                        (200, "{\"items\":[\"sku-1\",\"sku-2\"],\"public\":true}")
                    }
                    ("GET", "/api/rate-limited") => (429, "{\"error\":\"too_many_requests\"}"),
                    _ => (404, "{\"error\":\"not_found\"}"),
                };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-stage1"));
    store
        .open_case(
            "case-stage1",
            "Stage 1 explicit closures, 1-shot physical axis reminder, and Strategist reopen guard",
            vec![loopback_origin_target(&origin)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::all_on());

    for (role, tok) in [
        ("user_a", "Bearer tok-stage1-a"),
        ("user_b", "Bearer tok-stage1-b"),
    ] {
        let out = exec
            .execute(
                &ToolContext::new(ActorRole::Operator, "operator", None),
                "save_auth_profile",
                json!({
                    "role": role,
                    "header_name": "Authorization",
                    "header_value": tok,
                    "origin": &origin
                }),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
    }

    // =========================================================================
    // 1. Multi-surface `complete_intent` rejects flat `verified_risk_areas`
    //    while accepting paired `verified_surface_coverages`!
    // =========================================================================
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-multi-surf".into(),
                title: "Map orders and invoices endpoints".into(),
                description: "Test orders & invoices".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-multi-surf",
            "worker-1",
            120_000,
        )
        .unwrap();
    let w_multi = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-multi-surf".into()));

    let ord_owner = exec
        .execute(
            &w_multi,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/orders/1002"),
                "auth_profile": "user_b"
            }),
        )
        .await;
    let h_ord_owner = serde_json::from_str::<Value>(&ord_owner.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let ord_atk = exec
        .execute(
            &w_multi,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/orders/1002"),
                "auth_profile": "user_a"
            }),
        )
        .await;
    let h_ord_atk = serde_json::from_str::<Value>(&ord_atk.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let inv_a = exec
        .execute(
            &w_multi,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/invoices/2001?q=%3Cscript%3E1%3C/script%3E"),
                "auth_profile": "user_a"
            }),
        )
        .await;
    let h_inv_a = serde_json::from_str::<Value>(&inv_a.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let inv_b = exec
        .execute(
            &w_multi,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/invoices/2001"),
                "auth_profile": "user_b"
            }),
        )
        .await;
    let h_inv_b = serde_json::from_str::<Value>(&inv_b.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Flat `verified_risk_areas` MUST fail across 2 distinct touched surfaces:
    let flat_err = exec
        .execute(
            &w_multi,
            "complete_intent",
            json!({
                "disposition": "recon_mapped",
                "summary": "Tested orders and invoices",
                "verified_risk_areas": ["xss"]
            }),
        )
        .await;
    assert!(
        flat_err.is_error
            && flat_err
                .content
                .contains("flat `verified_risk_areas` is forbidden across multiple surfaces"),
        "Multi-surface flat verified_risk_areas must be rejected: {}",
        flat_err.content
    );
    assert!(
        store.read_arc().unwrap().risk_coverage.is_empty(),
        "Rejected multi-surface flat verified_risk_areas must not Cartesian-write risk_coverage"
    );

    // Paired `verified_surface_coverages` + `satisfied_axes` succeeds and records exact pairs:
    let paired_ok = exec
        .execute(
            &w_multi,
            "complete_intent",
            json!({
                "disposition": "recon_mapped",
                "summary": "Verified cross-role 403 on orders and invoices plus HTML-escaped XSS reflection on invoices",
                "verified_surface_coverages": [
                    {
                        "surface_key": format!("GET {origin}/api/orders/{{id}}"),
                        "risk_area": "idor_bac",
                        "evidence_hashes": [&h_ord_owner, &h_ord_atk]
                    },
                    {
                        "surface_key": format!("GET {origin}/api/invoices/{{id}}"),
                        "risk_area": "idor_bac",
                        "evidence_hashes": [&h_inv_a, &h_inv_b]
                    },
                    {
                        "surface_key": format!("GET {origin}/api/invoices/{{id}}"),
                        "risk_area": "xss",
                        "evidence_hashes": [&h_inv_a]
                    }
                ],
                "satisfied_axes": ["authz_cross_role"]
            }),
        )
        .await;
    assert!(
        !paired_ok.is_error,
        "Paired verified_surface_coverages + satisfied_axes must succeed: {}",
        paired_ok.content
    );
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.intents["int-multi-surf"].status, IntentStatus::Completed);
        assert!(st.risk_coverage.values().any(|rc| {
            rc.risk_area == "idor_bac"
                && rc.surface_key.contains("/api/orders/{id}")
                && rc.outcome == RiskCoverageOutcome::NoIssueObserved
        }));
        assert!(st.risk_coverage.values().any(|rc| {
            rc.risk_area == "xss"
                && rc.surface_key.contains("/api/invoices/{id}")
                && rc.outcome == RiskCoverageOutcome::NoIssueObserved
        }));
        assert!(
            !st.risk_coverage
                .values()
                .any(|rc| { rc.risk_area == "xss" && rc.surface_key.contains("/api/orders/{id}") })
        );
    }

    // =========================================================================
    // 2. 1-Shot Mandatory `AuthzCrossRole` Reminder (`B1`) on multi-role `HandlerReached` op
    // =========================================================================
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-axis-nudge".into(),
                title: "Map projects module".into(),
                description: "Map /api/projects/{id}".into(),
                kind: IntentKind::ModuleMap,
                target: Some(format!("{origin}/api/projects/77")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-axis-nudge",
            "worker-2",
            120_000,
        )
        .unwrap();
    let w_nudge = ToolContext::new(ActorRole::Worker, "worker-2", Some("int-axis-nudge".into()));

    let proj_a = exec
        .execute(
            &w_nudge,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/projects/77"),
                "auth_profile": "user_a"
            }),
        )
        .await;
    let h_proj_a = serde_json::from_str::<Value>(&proj_a.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Unverified `satisfied_axes: ["authz_cross_role"]` with only 1 role probed MUST fail:
    let fake_sat_err = exec
        .execute(
            &w_nudge,
            "complete_intent",
            json!({
                "disposition": "recon_mapped",
                "summary": "Only probed user_a",
                "evidence_hashes": [&h_proj_a],
                "satisfied_axes": ["authz_cross_role"]
            }),
        )
        .await;
    assert!(
        fake_sat_err.is_error && fake_sat_err.content.contains("fewer than 2 distinct roles"),
        "Unverified authz_cross_role without 2nd role must fail: {}",
        fake_sat_err.content
    );

    // 1st plain `complete_intent` without closing `AuthzCrossRole` triggers the 1-shot reminder:
    let first_nudge = exec
        .execute(
            &w_nudge,
            "complete_intent",
            json!({
                "disposition": "recon_mapped",
                "summary": "Mapped GET /api/projects/77 under user_a",
                "evidence_hashes": [&h_proj_a]
            }),
        )
        .await;
    assert!(
        first_nudge.is_error
            && first_nudge
                .content
                .contains("Mandatory physical axis reminder (1-shot)"),
        "1st complete_intent on multi-role HandlerReached op with unclosed AuthzCrossRole must nudge: {}",
        first_nudge.content
    );
    assert_eq!(
        store.read_arc().unwrap().intents["int-axis-nudge"].status,
        IntentStatus::Claimed
    );

    // Worker responds to the 1-shot nudge by probing with `user_b` and passing `satisfied_axes`:
    let proj_b = exec
        .execute(
            &w_nudge,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/projects/77"),
                "auth_profile": "user_b"
            }),
        )
        .await;
    let h_proj_b = serde_json::from_str::<Value>(&proj_b.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let after_probe_ok = exec
        .execute(
            &w_nudge,
            "complete_intent",
            json!({
                "disposition": "recon_mapped",
                "summary": "Verified user_a 200 vs user_b 403 on GET /api/projects/{id}",
                "evidence_hashes": [&h_proj_a, &h_proj_b],
                "satisfied_axes": ["authz_cross_role"]
            }),
        )
        .await;
    assert!(
        !after_probe_ok.is_error,
        "complete_intent after cross-role probe must succeed: {}",
        after_probe_ok.content
    );
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.intents["int-axis-nudge"].status, IntentStatus::Completed);
        let proj_key = FiveDimOperationKey::new(
            &origin,
            "/api/projects/{id}",
            "GET",
            "*",
            st.credential_epoch,
        );
        let rec = &st.penetration_ledger[&proj_key];
        assert!(rec.evaluated_axes.contains(&RequiredAxis::AuthzCrossRole));
        assert_eq!(rec.depth, PenetrationDepth::Evaluated);
    }

    // Transient `Opaque` (`WafOrRateLimit` / HTTP 429) retry escalates to `escalation_tier >= 1`:
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-transient-429".into(),
                title: "Probe rate-limited route".into(),
                description: "Check /api/rate-limited".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("{origin}/api/rate-limited")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .claim_intent(
            store.read_arc().unwrap().revision,
            "int-transient-429",
            "worker-3",
            120_000,
        )
        .unwrap();
    let w_429 = ToolContext::new(
        ActorRole::Worker,
        "worker-3",
        Some("int-transient-429".into()),
    );
    let r_429 = exec
        .execute(
            &w_429,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/rate-limited")
            }),
        )
        .await;
    let h_429 = serde_json::from_str::<Value>(&r_429.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let opq_retry = exec
        .execute(
            &w_429,
            "complete_intent",
            json!({
                "verdict": {
                    "kind": "opaque",
                    "blocker": "waf_or_rate_limit",
                    "pivot_plan": "Backoff and retry with clean Fresh-Eyes Tier-1 context",
                    "raw_hashes": [&h_429]
                }
            }),
        )
        .await;
    assert!(!opq_retry.is_error, "{}", opq_retry.content);
    {
        let st = store.read_arc().unwrap();
        let retried = &st.intents["int-transient-429"];
        assert_eq!(retried.status, IntentStatus::Open);
        assert_eq!(retried.attempt_count, 1);
        assert_eq!(retried.escalation_tier, 1);
    }

    // =========================================================================
    // 3. `#6` `Strategist` blocked from reopening terminal `Completed` / `Pruned` intents
    // =========================================================================
    let strat_ctx = ToolContext::new(ActorRole::Strategist, "strategist-1", None);
    let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);

    let reopen_completed = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-axis-nudge",
                "status": "open"
            }),
        )
        .await;
    assert!(
        reopen_completed.is_error
            && reopen_completed
                .content
                .contains("cannot reopen terminal Completed intent"),
        "Strategist must be blocked from reopening Completed intent: {}",
        reopen_completed.content
    );

    let create_to_prune = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-temp",
                "title": "Unattempted duplicate route check",
                "description": "Probe /api/public/catalog",
                "target": format!("{origin}/api/public/catalog"),
                "status": "open"
            }),
        )
        .await;
    assert!(!create_to_prune.is_error, "{}", create_to_prune.content);
    let prune_ok = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-temp",
                "status": "pruned",
                "prune_reason": "Superseded by consolidated module map"
            }),
        )
        .await;
    assert!(!prune_ok.is_error, "{}", prune_ok.content);

    let reopen_pruned = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-temp",
                "status": "open"
            }),
        )
        .await;
    assert!(
        reopen_pruned.is_error
            && reopen_pruned
                .content
                .contains("cannot reopen terminal Pruned intent"),
        "Strategist must be blocked from reopening Pruned intent: {}",
        reopen_pruned.content
    );

    let lead_reopen = exec
        .execute(
            &lead_ctx,
            "upsert_intent",
            json!({
                "id": "int-strat-temp",
                "status": "open"
            }),
        )
        .await;
    assert!(
        !lead_reopen.is_error,
        "Lead must remain authorized to reopen a Pruned intent: {}",
        lead_reopen.content
    );
    assert_eq!(
        store.read_arc().unwrap().intents["int-strat-temp"].status,
        IntentStatus::Open
    );

    srv.abort();
}

#[tokio::test]
async fn complete_intent_finding_logged_accepts_appended_instance_and_capability_attrs_coercion() {
    use holmes_kernel::{Finding, FindingGranularity};
    use std::collections::BTreeMap;
    let temp = tempfile::tempdir().unwrap();
    let origin = "https://api.inst-settle.test";
    let store = open_switch_case(
        &temp.path().join("case-inst-settle"),
        "case-inst-settle",
        origin,
    );
    let (ev_tx, _) = broadcast::channel(32);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. Worker A proposes a parent finding; Worker B appends a new FindingInstance and settles
    //    its own intent with `disposition="finding_logged"` -> MUST succeed!
    let art_a = store
        .store_artifact(
            ActorRole::Worker,
            "worker-a",
            "application/json",
            "art-a",
            br#"{"error":"stack trace A"}"#,
        )
        .unwrap();
    let art_b = store
        .store_artifact(
            ActorRole::Worker,
            "worker-b",
            "application/json",
            "art-b",
            br#"{"error":"stack trace B"}"#,
        )
        .unwrap();
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-a",
            Finding {
                id: "finding-parent-stack".into(),
                title: "Verbose stack trace leak".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::Low,
                cwe: Some("CWE-209".into()),
                target: format!("{origin}/v1/a"),
                summary: "Stack trace leaked".into(),
                impact: "Internal symbols disclosed".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art_a.hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/v1/a"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(500),
                    expect_body_contains: Some("stack trace A".into()),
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
                proposed_by: "worker-a".into(),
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
        .append_finding_instance(
            ActorRole::Worker,
            "worker-b",
            "finding-parent-stack",
            holmes_kernel::FindingInstance {
                id: "inst-b-doubleslash".into(),
                location: format!("{origin}/v1/b//id"),
                symptom: "Double-slash route leaks stack trace".into(),
                artifact_hashes: [art_b.hash.clone()].into(),
                verification: None,
                status: holmes_kernel::InstanceVerificationStatus::Unverified,
                severity_candidate: Some(SeverityCandidate::Medium),
                proposed_by: "worker-b".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();

    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-worker-b-inst".into(),
                title: "Verify double-slash stack trace".into(),
                description: "Test double-slash route".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let rev = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev, "int-worker-b-inst", "worker-b", 60_000)
        .unwrap();

    let wb_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-b".into(),
        active_intent_id: Some("int-worker-b-inst".into()),
        ..Default::default()
    };
    let settle_res = exec
        .execute(
            &wb_ctx,
            "complete_intent",
            json!({
                "intent_id": "int-worker-b-inst",
                "disposition": "finding_logged",
                "summary": "Appended double-slash instance onto finding-parent-stack",
                "evidence_hashes": [art_b.hash]
            }),
        )
        .await;
    assert!(
        !settle_res.is_error,
        "complete_intent(disposition='finding_logged') must recognize appended FindingInstance: {}",
        settle_res.content
    );
    let st_after = store.read_arc().unwrap();
    assert!(
        matches!(
            st_after.intents["int-worker-b-inst"].settlement_verdict,
            Some(holmes_kernel::SettlementVerdict::Broken { ref finding_ids, .. })
                if finding_ids.contains(&"finding-parent-stack".to_string())
        ),
        "expected Broken verdict citing finding-parent-stack, got: {:?}",
        st_after.intents["int-worker-b-inst"].settlement_verdict
    );

    // 2. `record_primitive` with non-string JSON array/number/bool values inside
    //    `capability_contract.attributes` must coerce cleanly into strings instead of failing serde!
    let prim_res = exec
        .execute(
            &wb_ctx,
            "record_primitive",
            json!({
                "id": "prim-attrs-coercion",
                "kind": "auth_session",
                "target": origin,
                "summary": "Live session with structured attributes",
                "verified": true,
                "artifact_hashes": [art_b.hash],
                "capability_contract": {
                    "family": "auth_session",
                    "target_scope": {
                        "scope_kind": "exact_origin",
                        "origin": origin
                    },
                    "attributes": {
                        "cookie_keys": ["session_id", "csrf_token"],
                        "cookie_count": 2,
                        "verified_live": true
                    }
                }
            }),
        )
        .await;
    assert!(
        !prim_res.is_error,
        "record_primitive must coerce array/number/bool CapabilityContract.attributes: {}",
        prim_res.content
    );
    let st_prim = store.read_arc().unwrap();
    let cc = &st_prim.capability_contracts["prim-attrs-coercion"];
    assert_eq!(
        cc.attributes.get("cookie_keys").map(String::as_str),
        Some("session_id, csrf_token")
    );
    assert_eq!(cc.attributes.get("cookie_count").map(String::as_str), Some("2"));
    assert_eq!(
        cc.attributes.get("verified_live").map(String::as_str),
        Some("true")
    );

    // 3. `propose_finding` with explicit `append_to_finding_id` inherits `impact` from the parent
    //    when omitted (eliminating unnecessary retries after collision reminders), while standalone
    //    `propose_finding` still strictly requires `impact`.
    let append_no_impact = exec
        .execute(
            &wb_ctx,
            "propose_finding",
            json!({
                "id": "finding-child-no-impact",
                "append_to_finding_id": "finding-parent-stack",
                "title": "Sibling stack trace route /v1/c",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{origin}/v1/c"),
                "summary": "Unauthenticated /v1/c returns identical stack trace",
                "artifact_hashes": [art_b.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/v1/c"),
                    "expect_status": 500,
                    "expect_body_contains": "stack trace B"
                }
            }),
        )
        .await;
    assert!(
        !append_no_impact.is_error,
        "propose_finding with append_to_finding_id should inherit parent impact when omitted: {}",
        append_no_impact.content
    );
    let standalone_no_impact = exec
        .execute(
            &wb_ctx,
            "propose_finding",
            json!({
                "id": "finding-standalone-no-impact",
                "title": "Standalone without impact",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{origin}/v1/d"),
                "summary": "Summary only",
                "artifact_hashes": [art_b.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/v1/d"),
                    "expect_status": 500,
                    "expect_body_contains": "stack trace B"
                }
            }),
        )
        .await;
    assert!(
        standalone_no_impact.is_error && standalone_no_impact.content.contains("impact"),
        "standalone propose_finding must still require impact: {}",
        standalone_no_impact.content
    );

    // 4. RSI Cycle #5: `upsert_intent` & `complete_intent(spawn_followups)` strip unknown /
    //    intent-ID `prerequisite_plan_id` values while preserving genuine `crystallized_wire_plans` IDs.
    let plan_spec = holmes_kernel::wire_plan::WirePlanSpec {
        plan_id: "plan-valid-auth-seed".into(),
        steps: vec![holmes_kernel::wire_plan::WirePlanStep {
            step_id: "step_1".into(),
            request: holmes_kernel::wire_plan::WireRequestTemplate {
                method: "GET".into(),
                url: format!("{origin}/v1/seed"),
                ..Default::default()
            },
            auth_profile: None,
            via_browser_slot: None,
            when: None,
            extractors: Vec::new(),
            assertions: Vec::new(),
            idempotent_replay_safe: true,
            allow_mutating_rerun: false,
        }],
        terminal_concurrency_cohort: None,
        session_slot: None,
        idempotency_key: None,
    };
    store
        .record_wire_plan_crystallized(ActorRole::Worker, "worker-a", plan_spec, Vec::new())
        .unwrap();

    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        ..Default::default()
    };

    let bad_plan_res = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-bad-prereq-plan",
                "title": "Intent mistakenly referencing another intent ID as prerequisite_plan_id",
                "description": "Should silently drop bogus prerequisite_plan_id",
                "kind": "deep_dive",
                "target": origin,
                "prerequisite_plan_id": "int-worker-b-inst"
            }),
        )
        .await;
    assert!(
        !bad_plan_res.is_error,
        "upsert_intent should succeed while stripping unknown prerequisite_plan_id: {}",
        bad_plan_res.content
    );
    assert_eq!(
        store.read_arc().unwrap().intents["int-bad-prereq-plan"].prerequisite_plan_id,
        None,
        "unknown/intent-ID prerequisite_plan_id must not be persisted"
    );

    let good_plan_res = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-good-prereq-plan",
                "title": "Intent referencing genuine crystallized wire plan",
                "description": "Should preserve valid prerequisite_plan_id",
                "kind": "deep_dive",
                "target": origin,
                "prerequisite_plan_id": "plan-valid-auth-seed"
            }),
        )
        .await;
    assert!(
        !good_plan_res.is_error,
        "upsert_intent should preserve valid prerequisite_plan_id: {}",
        good_plan_res.content
    );
    assert_eq!(
        store.read_arc().unwrap().intents["int-good-prereq-plan"]
            .prerequisite_plan_id
            .as_deref(),
        Some("plan-valid-auth-seed"),
        "genuine crystallized wire plan ID must be preserved"
    );
}
