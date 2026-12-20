use super::common::ScriptedProvider;
use crate::Result;
use crate::bench_tsec::benchmark_boundary_policy;
use crate::engine::{MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::tools::{ToolContext, ToolExecutor};
use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, ChatRole, FindingStatus, Intent, IntentStatus, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn end_to_end_lead_tool_loop_crystallizes_tool_proposes_finding_and_auto_verifies() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case"));
    store
        .open_case(
            "case-e2e",
            "Verify binary parser safety",
            vec![TargetSpec::BinaryFile {
                id: "parser".into(),
                path: temp.path().join("dummy.bin").to_string_lossy().into_owned(),
                sha256: None,
                format: Some("elf64".into()),
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // Scripted Lead turns:
    // Turn 1: crystallize helper + run shell probe to produce real artifact
    // Turn 2: extract artifact hash from tool result and propose CommandPoC finding
    // Turn 3: summarize to operator
    let provider = ScriptedProvider::new(
        "mock-lead",
        vec![
            Box::new(|_| LlmResponse {
                text: String::new(),
                tool_calls: vec![
                    ToolCall {
                        id: "tc1".into(),
                        name: "crystallize_tool".into(),
                        arguments: json!({
                            "id": "tool-poc",
                            "name": "tlv_trigger",
                            "description": "Triggers deterministic PoC marker",
                            "target": "binary:parser",
                            "entrypoint": "tlv_poc.sh",
                            "script": "#!/bin/sh\necho TLV_OVERFLOW_REPRODUCED\n",
                            "usage": "sh tools/tlv_poc.sh"
                        }),
                    },
                    ToolCall {
                        id: "tc2".into(),
                        name: "shell_exec".into(),
                        arguments: json!({
                            "command": "sh",
                            "args": ["tools/tlv_poc.sh"],
                            "target": "binary:parser"
                        }),
                    },
                ],
                usage: TokenUsage {
                    input_tokens: 100,
                    output_tokens: 20,
                    ..TokenUsage::default()
                },
                reasoning_exhausted: false,
            }),
            Box::new(|req| {
                // Pull real artifact_hash returned by shell_exec in turn 1!
                let hash = req
                    .messages
                    .iter()
                    .rev()
                    .find_map(|m| match m {
                        LlmMessage::ToolResult { name, content, .. } if name == "shell_exec" => {
                            serde_json::from_str::<Value>(content)
                                .ok()
                                .and_then(|v| v["artifact_hash"].as_str().map(ToOwned::to_owned))
                        }
                        _ => None,
                    })
                    .unwrap();
                LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc3".into(),
                        name: "propose_finding".into(),
                        arguments: json!({
                            "id": "f-tlv-1",
                            "title": "TLV parser overflow reproduced via crystallized helper",
                            "class": "memory_corruption",
                            "claim_kind": "read",
                            "severity_candidate": "high",
                            "cwe": "CWE-122",
                            "target": "binary:parser",
                            "summary": "Deterministic PoC reproduces TLV overflow marker",
                            "impact": "Heap memory corruption",
                            "artifact_hashes": [hash],
                            "verification": {
                                "kind": "command_poc",
                                "command": "sh",
                                "args": ["tools/tlv_poc.sh"],
                                "expect_exit_code": 0,
                                "expect_stdout_contains": "TLV_OVERFLOW_REPRODUCED",
                                "timeout_secs": 15
                            }
                        }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 150,
                        output_tokens: 30,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                }
            }),
            Box::new(|_| {
                LlmResponse {
                text: "Investigated binary:parser, crystallized tlv_poc.sh, and submitted f-tlv-1 for independent verification.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage {
                    input_tokens: 200,
                    output_tokens: 40,
                    ..TokenUsage::default()
                },
                reasoning_exhausted: false,
            }
            }),
        ],
    );

    let mut cfg = MissionConfig::with_single_provider(provider, "mock-strong");
    cfg.enable_swarm = false;
    cfg.enable_strategist = false;
    let mut rx = broker.subscribe();
    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();

    handle
        .send_chat("Analyze binary:parser and produce a verifiable PoC.")
        .await
        .unwrap();

    // Wait up to 5s for Lead reply + Independent Verifier to promote f-tlv-1 -> Verified!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let state = store.read_arc().unwrap();
        let verified = state
            .findings
            .get("f-tlv-1")
            .is_some_and(|f| f.status == FindingStatus::Verified);
        let replied = state
            .chat_messages
            .iter()
            .any(|m| m.content.contains("submitted f-tlv-1"));
        if verified && replied {
            assert!(state.crystallized_tools.contains_key("tool-poc"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for auto-verification; state findings={:?}",
            state.findings
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let usage = handle.usage();
    assert_eq!(usage.llm_calls, 3);
    assert_eq!(usage.input_tokens, 450);
    assert_eq!(usage.output_tokens, 90);

    let mut saw_delta = false;
    let mut saw_tool_start = false;
    let mut saw_usage_ev = false;
    while let Ok(ev) = rx.try_recv() {
        match ev {
            RuntimeEvent::ChatDelta { delta, .. } if delta.contains("submitted f-tlv-1") => {
                saw_delta = true;
            }
            RuntimeEvent::ToolCallStarted { tool_name, .. } if tool_name == "propose_finding" => {
                saw_tool_start = true;
            }
            RuntimeEvent::TokenUsageUpdated {
                input_tokens: 450,
                output_tokens: 90,
                llm_calls: 3,
                ..
            } => {
                saw_usage_ev = true;
            }
            _ => {}
        }
    }
    assert!(saw_delta, "expected ChatDelta runtime telemetry");
    assert!(saw_tool_start, "expected ToolCallStarted runtime telemetry");
    assert!(saw_usage_ev, "expected TokenUsageUpdated runtime telemetry");

    handle.stop();
}

#[tokio::test]
async fn swarm_claims_seeded_intents_and_completes_with_scoped_lens() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case"));
    store
        .open_case(
            "case-swarm",
            "Swarm concurrency smoke test",
            vec![TargetSpec::HostPort {
                host: "127.0.0.1".into(),
                port: Some(8080),
                protocol: Some("tcp".into()),
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    let provider = ScriptedProvider::new(
        "mock-worker",
        vec![Box::new(|req| {
            // Confirm `#102` 3-tier static-prefix layout: static `req.system` + per-Intent `req.messages[0]`!
            assert!(req.system.contains("Veteran Specialist"));
            assert!(!req.system.contains("ScopedContextLens"));
            assert!(!req.system.contains("worker-"));
            let first_user = match req.messages.first() {
                Some(LlmMessage::User { content }) => content.as_str(),
                other => panic!("expected LlmMessage::User[0], got {other:?}"),
            };
            assert!(first_user.contains("ScopedContextLens"));
            LlmResponse {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "w1".into(),
                    name: "record_dead_end".into(),
                    arguments: json!({
                        "fingerprint": "port:8080:closed",
                        "target": "127.0.0.1:8080",
                        "reason": "Port closed in test fixture"
                    }),
                }],
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            }
        })],
    );

    let mut cfg = MissionConfig::with_single_provider(provider, "mock-fast");
    cfg.enable_swarm = true;
    cfg.enable_strategist = false;
    let handle = MissionEngine::start(broker, McpRegistry::new(), cfg)
        .await
        .unwrap();

    // Tier 0 seeded int-seed-1 and Swarm worker claims, executes, records dead_end, and completes it!
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let state = store.read_arc().unwrap();
        if state
            .intents
            .get("int-seed-1")
            .is_some_and(|i| i.status == IntentStatus::Completed)
        {
            assert!(state.dead_ends.contains_key("port:8080:closed"));
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for swarm worker; intents={:?}",
            state.intents
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    handle.stop();
}

#[tokio::test]
async fn lead_recovers_after_turn_budget_exhaustion_and_llm_error_with_multi_flag_followup() {
    use crate::AgentError;
    use crate::bench_tsec::{TsecRunnerConfig, run_tsec_benchmark};
    use crate::engine::TieredModels;

    // 1. Mock 2-flag TSecBench OpenAPI server returning comma-separated multi-port container_addr.
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let submitted_count = Arc::new(AtomicUsize::new(0));
    let sub_srv = Arc::clone(&submitted_count);
    let api_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = api_listener.accept().await else {
                break;
            };
            let sub_srv = Arc::clone(&sub_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let req_line = head.lines().next().unwrap_or_default();
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path_q = parts.next().unwrap_or_default();

                let (status_line, resp_body) = if method == "GET"
                    && path_q == "/openapi/v1/challenges"
                {
                    (
                        "200 OK",
                        json!([{
                            "unique_code": "multi-flag-1",
                            "description": "Capture 2 flags across services",
                            "difficulty": "medium",
                            "level": 1,
                            "total_score": 200,
                            "flag_count": 2,
                            "correct_flag_count": 0,
                            "is_completed": false,
                            "container_status": "stopped",
                            "container_addr": []
                        }])
                        .to_string(),
                    )
                } else if method == "POST" && path_q.starts_with("/openapi/v1/challenges/start") {
                    (
                        "200 OK",
                        json!({
                            "unique_code": "multi-flag-1",
                            "container_addr": ["10.0.184.105:88,135,389,445"]
                        })
                        .to_string(),
                    )
                } else if method == "POST" && path_q == "/openapi/v1/challenges/submit" {
                    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                    let flag = v["flag"].as_str().unwrap_or_default();
                    if flag == "flag{one}" || flag == "flag{two}" {
                        let got = (sub_srv.fetch_add(1, Ordering::SeqCst) + 1) as u32;
                        (
                            "200 OK",
                            json!({
                                "correct": true,
                                "awarded": 100,
                                "cumulative_score": got * 100,
                                "correct_flag_count": got,
                                "total_flag_count": 2,
                                "matched_flag_index": got - 1
                            })
                            .to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            json!({
                                "correct": false,
                                "awarded": 0,
                                "cumulative_score": 0,
                                "correct_flag_count": 0,
                                "total_flag_count": 2,
                                "matched_flag_index": null
                            })
                            .to_string(),
                        )
                    }
                } else if method == "POST" && path_q.starts_with("/openapi/v1/challenges/close") {
                    (
                        "200 OK",
                        json!({"unique_code": "multi-flag-1", "closed": true}).to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".into())
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    // 2. Provider exercising BOTH previous freeze bugs:
    //   Call 1: tool call hits max_lead_turns_per_message=1 (exits loop WITHOUT ChatRole::Lead!)
    //   Call 2 (after nudge #1): returns Err(Provider) (exits loop with ChatRole::System!)
    //   Call 3 (after nudge #2): submits flag{one} (1/2) -> seeds int-flag-followup-1, continues!
    //   Call 4 (after nudge #3): submits flag{two} (2/2) -> solves challenge immediately!
    struct FreezeRegressionProvider {
        calls: AtomicUsize,
    }
    #[async_trait]
    impl LlmProvider for FreezeRegressionProvider {
        fn provider_name(&self) -> &str {
            "freeze-regression"
        }
        async fn complete(&self, _request: ChatRequest) -> Result<LlmResponse> {
            match self.calls.fetch_add(1, Ordering::SeqCst) {
                0 => Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "c1".into(),
                        name: "read_blackboard".into(),
                        arguments: json!({}),
                    }],
                    usage: TokenUsage {
                        input_tokens: 10,
                        output_tokens: 5,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                }),
                1 => Err(AgentError::Provider(
                    "simulated transient upstream error".into(),
                )),
                2 => Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "c2".into(),
                        name: "tsec_submit_flag".into(),
                        arguments: json!({ "flag": "flag{one}" }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 15,
                        output_tokens: 5,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                }),
                _ => Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "c3".into(),
                        name: "tsec_submit_flag".into(),
                        arguments: json!({ "flag": "flag{two}" }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 20,
                        output_tokens: 5,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                }),
            }
        }
    }

    let provider: Arc<dyn LlmProvider> = Arc::new(FreezeRegressionProvider {
        calls: AtomicUsize::new(0),
    });
    let models = TieredModels {
        strong_provider: Arc::clone(&provider),
        strong_model: "mock-strong".into(),
        fast_provider: provider,
        fast_model: "mock-fast".into(),
        verifier_model_label: None,
    };

    let temp = tempfile::tempdir().unwrap();
    let mut cfg = TsecRunnerConfig::new(
        format!("http://{api_addr}"),
        "tok-freeze",
        temp.path().join("run"),
        models,
    );
    cfg.max_concurrent_challenges = 1;
    cfg.per_challenge_timeout_secs = 20;
    cfg.max_lead_turns_per_message = 1;
    cfg.idle_nudge_secs = 1;
    cfg.enable_swarm = false;
    cfg.enable_strategist = false;
    cfg.enable_proxy = false;
    cfg.skip_vpn_check = true;

    let report = run_tsec_benchmark(cfg).await.unwrap();
    assert_eq!(report.challenges_solved, 1);
    assert_eq!(report.flags_captured, 2);
    assert_eq!(report.flags_total, 2);
    assert_eq!(report.total_awarded_score, 200);

    // Verify consolidated Tier-0 host intent (1 intent for 4 ports on 10.0.184.105!)
    // AND automatic multi-flag follow-up intent after Flag 1!
    let case_state = CaseStore::new(&report.results[0].case_dir)
        .read_arc()
        .unwrap();
    let seed_intents: Vec<_> = case_state
        .intents
        .keys()
        .filter(|k| k.starts_with("int-seed-"))
        .collect();
    assert_eq!(
        seed_intents.len(),
        1,
        "4 ports on one host must consolidate into 1 unified host intent; got {:?}",
        case_state.intents.keys().collect::<Vec<_>>()
    );
    assert!(
        case_state.intents.contains_key("int-flag-followup-1"),
        "expected automatic follow-up intent after capturing Flag 1 of 2"
    );

    api_task.abort();
}

#[tokio::test]
async fn pause_queues_steering_and_resume_wakes_lead_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-pause-resume"));
    store
        .open_case(
            "case-pause-resume",
            "Verify pause queues operator steering and resume wakes Lead",
            vec![TargetSpec::WebOrigin {
                origin: "https://portal.pause.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Start in Paused state to simulate operator pausing before sending steering & clicking Resume.
    store
        .append_latest(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Event::CasePaused {
                reason: "Operator paused".into(),
            },
        )
        .unwrap();

    let saw_paused_governance = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_paused_clone = Arc::clone(&saw_paused_governance);
    let saw_resume_wakeup = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_resume_clone = Arc::clone(&saw_resume_wakeup);
    let lead_prov = ScriptedProvider::new(
        "lead-pause-resume",
        vec![
            Box::new(move |req| {
                let has_paused_banner = req.messages.iter().any(|m| {
                    matches!(
                        m,
                        LlmMessage::User { content }
                            if content.contains("[CASE PAUSED — LEDGER & SCOPE GOVERNANCE ONLY")
                                && content.contains("Check /k/mobile3/free")
                                && !content.contains("QUEUED OPERATOR DIRECTIVES")
                    )
                });
                if has_paused_banner {
                    saw_paused_clone.store(true, Ordering::SeqCst);
                }
                LlmResponse {
                    text: "Noted while paused — please click Resume to begin active testing on /k/mobile3/free."
                        .into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
            Box::new(move |req| {
                let matched_resume = req.messages.iter().any(|m| {
                    matches!(m, LlmMessage::User { content } if content.contains("[CASE RESUMED]"))
                });
                let retained_history = req.messages.iter().any(|m| {
                    matches!(m, LlmMessage::User { content } if content.contains("Check /k/mobile3/free"))
                });
                if matched_resume && retained_history {
                    saw_resume_clone.store(true, Ordering::SeqCst);
                }
                LlmResponse {
                    text: "Resumed and executed queued operator directive.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
        ],
    );
    let fast_noop = ScriptedProvider::new("fast-noop", Vec::new());

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let handle = MissionEngine::start(
        broker,
        McpRegistry::new(),
        MissionConfig {
            models: crate::engine::TieredModels {
                strong_provider: lead_prov,
                strong_model: "mock-strong".into(),
                fast_provider: fast_noop,
                fast_model: "mock-fast".into(),
                verifier_model_label: None,
            },
            mission_mode: None,
            enable_swarm: false,
            enable_strategist: false,
            enable_proxy: false,
            strategist_cadence_revisions: 20,
            max_lead_turns_per_message: 4,
            max_worker_turns_per_intent: 2,
            auto_verify_findings: false,
            initial_prompt: None,
            system_prompt_appendix: None,
            extra_tools: Vec::new(),
            ablation: crate::engine::AblationSwitches::all_on(),
            web_intel: None,
            disable_trace_rotation: false,
            workstream_stall_notify_ms: crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
        },
    )
    .await
    .unwrap();

    // Send steering while Paused -> runs bounded Paused-governance Lead turn immediately (`S5.H-A`).
    handle
        .steer("Check /k/mobile3/free and register finding")
        .await
        .unwrap();
    let paused_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if saw_paused_governance.load(Ordering::SeqCst) && !handle.is_lead_busy() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < paused_deadline,
            "Lead failed to run Paused-governance response turn!"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Resume Case + notify_resumed() -> Lead wakes immediately with full conversation history!
    store
        .append_latest(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Event::CaseResumed {
                reason: "Operator clicked Resume".into(),
            },
        )
        .unwrap();
    handle.notify_resumed().await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if saw_resume_wakeup.load(Ordering::SeqCst) && !handle.is_lead_busy() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Lead failed to wake and execute directive after Resume!"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let st = store.read_arc().unwrap();
    assert!(
        st.chat_messages
            .iter()
            .any(|m| m.role == ChatRole::Lead && m.content.contains("Resumed and executed")),
        "Expected Lead reply on ledger after Resume; messages={:?}",
        st.chat_messages
    );
    handle.stop();
}

#[tokio::test]
async fn worker_crystallize_and_run_automated_enum_tool_plus_zero_ceremony_finding() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let resp = if path == "/k/mobile3/free" {
                    let body = "{\"enableIpWhiteList\":\"No\",\"UserSsoLogin\":\"No\"}";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found".to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let store = CaseStore::new(dir.path().join("case-auto-enum"));
    store
        .open_case(
            "case-auto-enum",
            "Verify built-in holmes_auto_enum.py and Worker crystallize_tool + run_crystallized_tool",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker, McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 1. Worker has BOTH `crystallize_tool` and `run_crystallized_tool` in its tool schema!
    let worker_defs = exec.definitions_for(ActorRole::Worker).await;
    assert!(worker_defs.iter().any(|d| d.name == "crystallize_tool"));
    assert!(
        worker_defs
            .iter()
            .any(|d| d.name == "run_crystallized_tool")
    );

    // 2. Built-in `tools/holmes_auto_enum.py` runs concurrently, filters 404s, flags missing security
    //    headers AND discovers `/k/mobile3/free` in 1 call without spamming `state.executions`!
    let auto_out = exec
        .execute(
            &ctx,
            "shell_exec",
            json!({
                "command": "python3",
                "args": ["tools/holmes_auto_enum.py", &origin, "--threads", "6"],
                "action_class": "network_read",
                "target": &origin
            }),
        )
        .await;
    assert!(
        !auto_out.is_error,
        "holmes_auto_enum.py failed: {}",
        auto_out.content
    );
    assert!(auto_out.content.contains("missing_security_headers"));
    assert!(auto_out.content.contains("/k/mobile3/free"));

    // 3. Worker crystallizes AND executes a custom Python enumerator in ONE call via `run_now_args`!
    let cryst_out = exec
        .execute(
            &ctx,
            "crystallize_tool",
            json!({
                "id": "custom-kk-enum",
                "name": "Custom KK Enumerator",
                "description": "Concurrent probe for KK endpoints",
                "target": &origin,
                "entrypoint": "kk_enum.py",
                "script": "import sys, urllib.request\nu = sys.argv[1] + '/k/mobile3/free'\nprint(urllib.request.urlopen(u, timeout=5).read().decode())\n",
                "usage": "python3 tools/kk_enum.py <origin>",
                "run_now_args": [&origin]
            }),
        )
        .await;
    assert!(
        !cryst_out.is_error,
        "crystallize_tool w/ run_now_args failed: {}",
        cryst_out.content
    );
    let cryst_json: Value = serde_json::from_str(&cryst_out.content).unwrap();
    assert_eq!(cryst_json["executed"], json!(true));
    let art_hash = cryst_json["artifact_hash"].as_str().unwrap().to_string();
    assert!(
        cryst_json["stdout"]
            .as_str()
            .unwrap()
            .contains("enableIpWhiteList"),
        "unexpected cryst_json: {cryst_json}"
    );

    // 4. `propose_finding` succeeds when `verification` is omitted because the cited artifact is
    //    a captured shell run, from which a `command_poc` replay can be derived.
    let prop_out = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "kk-unauth-config",
                "title": "Unauthenticated systemConfig leak on /k/mobile3/free",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": format!("{origin}/k/mobile3/free"),
                "summary": "Exposed internal security configuration without authentication.",
                "impact": "Discloses IP whitelist disabled state and CORS allowlist.",
                "artifact_hashes": [art_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/k/mobile3/free"),
                    "expect_status": 200,
                    "expect_body_contains": "enableIpWhiteList"
                }
            }),
        )
        .await;
    assert!(
        !prop_out.is_error,
        "zero-ceremony propose_finding failed: {}",
        prop_out.content
    );
    assert!(
        store
            .read_arc()
            .unwrap()
            .findings
            .contains_key("kk-unauth-config")
    );

    srv.abort();
}

#[tokio::test]
async fn strategist_commit_turn_finding_dedup_lease_guard_and_workspace_symlink_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-trace-fixes"));
    store
        .open_case(
            "case-trace-fixes",
            "Verify Strategist commit turn, finding dedup, silent lease renewal, active lease hijack guard, and workspace self-symlink",
            vec![TargetSpec::WebOrigin {
                origin: "https://sso-uat.corp.test".into(),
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

    // 1. Self-linking `workspace/workspace -> .` prevents nested `workspace/workspace/` split-brain!
    let sh_out = exec
        .execute(
            &lead_ctx,
            "shell_exec",
            json!({
                "command": "sh",
                "args": ["-c", "cd workspace && printf 'no-split-brain' > sym_probe.txt"],
                "action_class": "local_analysis"
            }),
        )
        .await;
    assert!(!sh_out.is_error, "shell_exec failed: {}", sh_out.content);
    assert_eq!(
        broker.fs_read("sym_probe.txt", None, None).unwrap(),
        "no-split-brain"
    );
    let listed = broker.fs_list(None).unwrap();
    assert!(
        listed.contains(&"sym_probe.txt".to_string())
            && !listed.iter().any(|p| p.starts_with("workspace/")),
        "fs_list should contain sym_probe.txt without recursing into workspace symlink: {listed:?}"
    );

    // 2. `upsert_goal` partial status update inherits existing `title` instead of failing!
    let g1 = exec
        .execute(
            &lead_ctx,
            "upsert_goal",
            json!({ "id": "goal-1", "title": "Map SSO pre-auth oracles", "status": "open" }),
        )
        .await;
    assert!(!g1.is_error, "initial upsert_goal failed: {}", g1.content);
    let g2 = exec
        .execute(
            &lead_ctx,
            "upsert_goal",
            json!({ "id": "goal-1", "status": "completed" }),
        )
        .await;
    assert!(
        !g2.is_error,
        "partial upsert_goal without title must inherit existing title: {}",
        g2.content
    );
    assert_eq!(
        store.read_arc().unwrap().goals["goal-1"].status,
        holmes_kernel::GoalStatus::Completed
    );

    // 3. Silent in-memory `renew_intent_lease` (zero revision bump / zero events.jsonl spam)
    //    AND `complete_intent` blocks cross-actor hijacking of an active worker lease!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-leased".into(),
                title: "Worker active probe".into(),
                description: "Active probe".into(),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let rev_pre_claim = store.read_arc().unwrap().revision;
    let claimed_st = store
        .claim_intent(rev_pre_claim, "int-leased", "worker-1", 60_000)
        .unwrap();
    let rev_after_claim = claimed_st.revision;
    let exp_initial = claimed_st.intents["int-leased"]
        .lease_expires_at_ms
        .unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let renewed_st = store
        .renew_intent_lease("int-leased", "worker-1", 120_000)
        .unwrap();
    assert_eq!(
        renewed_st.revision, rev_after_claim,
        "renew_intent_lease must NOT bump ledger revision or spam events.jsonl!"
    );
    assert!(
        renewed_st.intents["int-leased"]
            .lease_expires_at_ms
            .unwrap()
            > exp_initial
    );

    let hijack = exec
        .execute(
            &lead_ctx,
            "complete_intent",
            json!({
                "intent_id": "int-leased",
                "outcome": "completed",
                "summary": "Lead trying to close worker-1's active lease prematurely"
            }),
        )
        .await;
    assert!(
        hijack.is_error && hijack.content.contains("actively claimed by 'worker-1'"),
        "Lead must be blocked from closing an active worker lease! Got: {}",
        hijack.content
    );

    // 4. `propose_finding` deduplicates re-submissions under different slug IDs on the same endpoint
    //    AND `war_board_summary()` lists `Registered Findings` so compaction retains them!
    let art = store
        .store_artifact(
            ActorRole::Lead,
            "lead-1",
            "application/json",
            "loginChecker no captcha",
            b"{\"code\":200,\"errorCode\":\"USER_NOT_EXIST\"}",
        )
        .unwrap();
    let f1 = exec
        .execute(
            &lead_ctx,
            "propose_finding",
            json!({
                "id": "finding-captcha-not-enforced-login",
                "title": "CAPTCHA not enforced on /sso/ajax/loginChecker",
                "class": "authentication_bypass",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://sso-uat.corp.test/sso/ajax/loginChecker",
                "summary": "12/12 loginChecker calls succeeded without captcha fields.",
                "impact": "Allows credential stuffing.",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": "https://sso-uat.corp.test/sso/ajax/loginChecker",
                    "expect_status": 200
                }
            }),
        )
        .await;
    assert!(!f1.is_error, "first propose_finding failed: {}", f1.content);

    // Second submission with a DIFFERENT slug ID (`finding-captcha-not-enforced`) and byte-identical
    // replay spec on the exact same `/sso/ajax/loginChecker` endpoint deduplicates idempotently:
    let f2 = exec
        .execute(
            &lead_ctx,
            "propose_finding",
            json!({
                "id": "finding-captcha-not-enforced",
                "title": "图形验证码未强制校验：loginChecker 可跳过验证码",
                "class": "authentication_bypass",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": "https://sso-uat.corp.test",
                "summary": "Duplicate post-compaction submission.",
                "impact": "Brute force.",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": "https://sso-uat.corp.test/sso/ajax/loginChecker",
                    "expect_status": 200
                }
            }),
        )
        .await;
    assert!(
        !f2.is_error,
        "dedup propose_finding must return clean receipt: {}",
        f2.content
    );
    let f2_json: Value = serde_json::from_str(&f2.content).unwrap();
    assert_eq!(f2_json["deduplicated"], json!(true));
    assert_eq!(
        f2_json["finding_id"],
        json!("finding-captcha-not-enforced-login")
    );
    assert_eq!(store.read_arc().unwrap().findings.len(), 1);
    assert!(
        store
            .read_arc()
            .unwrap()
            .war_board_summary()
            .contains("Registered Findings"),
        "war_board_summary must list Registered Findings!"
    );

    // 5. Strategist toolset excludes `fs_list`, `fs_search`, and `read_blackboard`, and blocks raw `.js` reads!
    let strat_defs = exec.definitions_for(ActorRole::Strategist).await;
    assert!(
        !strat_defs
            .iter()
            .any(|d| matches!(d.name.as_str(), "fs_list" | "fs_search" | "read_blackboard")),
        "Strategist must not receive fs_list/fs_search/read_blackboard!"
    );
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let js_skip = exec
        .execute(
            &strat_ctx,
            "fs_read",
            json!({ "path": "js/chuck.common.js" }),
        )
        .await;
    assert!(!js_skip.is_error && js_skip.content.contains("\"skipped\": true"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn artex_cyberstrike_supervisor_isolation_backpressure_anti_census_playbooks_and_vault_guard_e2e()
 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let (status, body) =
                    if req.contains("cookie: sid=aaa") || req.contains("cookie: sid=bbb") {
                        (
                            "200 OK",
                            r#"{"data":{"orders":[{"id":"ORD-1","owner":"user_a"}]}}"#,
                        )
                    } else {
                        ("401 Unauthorized", r#"{"error":"login required"}"#)
                    };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
            "case-artex-cs-fixes",
            "Verify 6 ARTEX/CyberStrikeAI structural gates",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(2),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. Lead Swarm Supervisor Hard Tool Isolation + P0 Priority Preemption:
    let sup_defs = exec.definitions_for_swarm_supervisor().await;
    let sup_names: Vec<&str> = sup_defs.iter().map(|d| d.name.as_str()).collect();
    assert!(!sup_names.contains(&"shell_exec"));
    assert!(!sup_names.contains(&"http_batch"));
    assert!(sup_names.contains(&"http_request"));
    assert!(sup_names.contains(&"web_surface_probe"));
    assert!(!sup_names.contains(&"fs_write"));
    assert!(!sup_names.contains(&"fs_search"));
    assert!(sup_names.contains(&"upsert_intent"));
    assert!(sup_names.contains(&"save_auth_profile"));
    assert!(sup_names.contains(&"propose_finding"));
    assert!(sup_names.contains(&"dispatch_curator"));

    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let blocked_shell = exec
        .execute_swarm_supervisor_only(&lead_ctx, "shell_exec", json!({ "command": "ls" }))
        .await;
    assert!(blocked_shell.is_error);
    let blocked_js = exec
        .execute_swarm_supervisor_only(
            &lead_ctx,
            "fs_read",
            json!({ "path": "workspace/js/chuck.core.js" }),
        )
        .await;
    assert!(blocked_js.is_error);

    let p0_intent = exec
        .execute_swarm_supervisor_only(
            &lead_ctx,
            "upsert_intent",
            json!({
                "id": "int-op-graphql-batchexport",
                "title": "Expand /k/integration/page2/batchExport GraphQL testing",
                "description": "[Known Facts] endpoint live | [Single Mandate] GraphQL deep dive | [Scope] /k/integration/page2/batchExport | [Deliverable] findings",
                "kind": "deep_dive",
                "target": format!("{origin}/k/integration/page2/batchExport"),
                "priority": 50
            }),
        )
        .await;
    assert!(!p0_intent.is_error, "p0_intent err: {}", p0_intent.content);
    assert!(
        (120..=160)
            .contains(&store.read_arc().unwrap().intents["int-op-graphql-batchexport"].priority),
        "v4.2.3 P1.5: Lead-created DeepDive Open intents clamp uniformly into Band 3 (`120..=160`)!"
    );

    // 2. Single-Planner Authority: Worker does NOT have `upsert_intent` and cannot spawn sub-intents!
    let worker_defs = exec.definitions_for(ActorRole::Worker).await;
    assert!(worker_defs.iter().all(|d| d.name != "upsert_intent"));
    assert!(worker_defs.iter().any(|d| d.name == "save_auth_profile"));
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-op-graphql-batchexport".into()),
        ..Default::default()
    };
    let worker_fission = exec
        .execute(
            &worker_ctx,
            "upsert_intent",
            json!({ "id": "int-rogue", "title": "rogue", "description": "rogue" }),
        )
        .await;
    assert!(worker_fission.is_error);
    assert!(worker_fission.content.contains("Single-Planner Authority"));

    // 3. Anti-Census Gate + Retest-Isolation Gate + Operator Negative-Scope Ban Gate:
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            holmes_kernel::ChatMessage {
                id: "msg-ban-cap".into(),
                role: holmes_kernel::ChatRole::Operator,
                content: "不要再去爆破验证码了，后台可以测试一下XSS".into(),
                steering: false,
                timestamp_ms: 1000,
                artifact_hashes: std::collections::BTreeSet::new(),
            },
        )
        .unwrap();

    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let census_out = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-prod-bsc-bcrypt-cost-census",
                "title": "PROD read-only bcrypt cost-factor census",
                "description": "statistical sweep"
            }),
        )
        .await;
    assert!(!census_out.is_error, "{}", census_out.content);
    let census_val: Value = serde_json::from_str(&census_out.content).unwrap();
    assert_eq!(census_val["effective_priority"], json!(25));
    assert_eq!(
        store.read_arc().unwrap().intents["int-prod-bsc-bcrypt-cost-census"].priority,
        25
    );
    let _ = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-prod-bsc-bcrypt-cost-census",
                "status": "pruned",
                "prune_reason": "verified post-clamp priority=25 demotion"
            }),
        )
        .await;

    let retest_out = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-bsc-cost4-promote-verify",
                "title": "Promote finding-bsc Candidate→Verified",
                "description": "retest loop"
            }),
        )
        .await;
    assert!(retest_out.is_error && retest_out.content.contains("Retest-Isolation Gate"));

    let banned_cap_out = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-sso-checkcode-enum",
                "title": "Probe /sso/ajax/checkCodeValidate captcha bypass",
                "description": "captcha test"
            }),
        )
        .await;
    assert!(
        banned_cap_out.is_error
            && banned_cap_out
                .content
                .contains("Operator Negative-Scope Ban")
    );

    // 4. Negative-Result Finding Gate: non-vulnerabilities cannot be submitted via `propose_finding`!
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"ok")
        .unwrap();
    let neg_finding = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "finding-sso-sms-code-gate-negative",
                "title": "短信验证码登录腿确实被强校验（无 ATO）",
                "class": "web_api",
                "claim_kind": "read",
                "severity_candidate": "low",
                "is_security_defect": false,
                "target": origin.clone(),
                "summary": "sms code enforced",
                "impact": "none",
                "artifact_hashes": [art.hash]
            }),
        )
        .await;
    assert!(neg_finding.is_error && neg_finding.content.contains("Negative-Result Gate"));

    // 5. Controlled Credential Vault (`fs_write` dict auto-normalization + `save_auth_profile` merge + `auth_diff_probe`):
    let messy_dict_write = exec
        .execute(
            &worker_ctx,
            "fs_write",
            json!({
                "path": "auth_profiles.json",
                "content": r#"{"_comment":"legacy note","_login_contract":{"url":"/sso"},"user_a":{"Cookie":"sid=aaa"}}"#
            }),
        )
        .await;
    assert!(
        !messy_dict_write.is_error,
        "fs_write dict normalization failed: {}",
        messy_dict_write.content
    );
    let save_b = exec
        .execute(
            &worker_ctx,
            "save_auth_profile",
            json!({
                "role": "user_b",
                "header_name": "Cookie",
                "header_value": "sid=bbb",
                "notes": "second operator account"
            }),
        )
        .await;
    assert!(
        !save_b.is_error,
        "save_auth_profile failed: {}",
        save_b.content
    );

    let normalized_raw = broker.fs_read("auth_profiles.json", None, None).unwrap();
    let normalized_val: Value = serde_json::from_str(&normalized_raw).unwrap();
    assert!(
        normalized_val.is_array() && normalized_val.as_array().unwrap().len() == 2,
        "auth_profiles.json must be normalized to a 2-role JSON array without `_comment`: {normalized_raw}"
    );
    assert!(
        store
            .read_arc()
            .unwrap()
            .primitives
            .contains_key("prim-auth-user_b"),
        "`save_auth_profile` must auto-register an `auth_session` Primitive!"
    );

    let diff_res = exec
        .execute(
            &worker_ctx,
            "auth_diff_probe",
            json!({
                "method": "GET",
                "url": format!("{origin}/k/integration/page2/batchExport")
            }),
        )
        .await;
    assert!(
        !diff_res.is_error,
        "auth_diff_probe failed: {}",
        diff_res.content
    );
    let diff_json: Value = serde_json::from_str(&diff_res.content).unwrap();
    assert_eq!(
        diff_json["results"].as_array().unwrap().len(),
        3,
        "auth_diff_probe must cleanly replay `none`, `user_a`, and `user_b` without metadata keys!"
    );

    // 6. Verify Worker Playbook & Pinned Operator Directive injection via Swarm run:
    let saw_graphql_playbook = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_graphql_playbook);
    let w_prov = ScriptedProvider::new(
        "playbook-check",
        vec![Box::new(move |req| {
            assert!(req.system.contains("Veteran Specialist"));
            assert!(!req.system.contains("ScopedContextLens"));
            assert!(!req.system.contains("worker-"));
            assert!(!req.system.contains("PINNED OPERATOR DIRECTIVES & BANS"));
            if let Some(LlmMessage::User { content }) = req.messages.first()
                && content.contains("ScopedContextLens")
                && content.contains("TACTICAL PLAYBOOK — GRAPHQL & DATA EXPORT ASSESSMENT")
                && content.contains("PINNED OPERATOR DIRECTIVES & BANS")
                && content.contains("pageSize: 1")
            {
                saw_flag.store(true, Ordering::SeqCst);
            }
            LlmResponse {
                text: "Completed GraphQL check.".into(),
                tool_calls: vec![ToolCall {
                    id: "tc_done".into(),
                    name: "complete_intent".into(),
                    arguments: json!({
                        "outcome": "completed",
                        "summary": "Verified GraphQL batchExport playbook injection"
                    }),
                }],
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            }
        })],
    );
    let mut cfg = MissionConfig::with_single_provider(w_prov, "mock-fast");
    cfg.enable_swarm = true;
    cfg.enable_strategist = false;
    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if saw_graphql_playbook.load(Ordering::SeqCst) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Worker did not receive GraphQL Playbook & Pinned Operator Directives!"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    handle.stop();
    srv.abort();
}
