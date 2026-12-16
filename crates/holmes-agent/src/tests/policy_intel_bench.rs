use super::common::{
    ScriptedProvider, ScriptedStep, ban_chat, intel_case, legacy_worker_system_prompt,
    loopback_origin_target, run_tool, spawn_counting_target, spawn_responses_stand_in, tool_names,
};
use crate::Result;
use crate::engine::{MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{
    ChatRequest, LlmMessage, LlmProvider, LlmResponse, ProviderConfig, ProviderKind, TokenUsage,
    ToolCall, ToolDefinition,
};
use crate::tools::{ToolContext, ToolExecutor};
use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, ChatRole, Intent, IntentKind, IntentStatus, TargetSpec,
    WebIntelPolicy,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[test]
fn tsec_gateway_url_rewrite_and_target_parsing() {
    use crate::bench_tsec::{
        benchmark_boundary_policy, parse_tsec_targets, rewrite_tsec_gateway_url,
        sanitize_tsec_case_id,
    };
    use holmes_kernel::{RiskActionClass, RiskTier};

    assert_eq!(
        rewrite_tsec_gateway_url("https://api.deepseek.com/v1"),
        "http://api.deepseek.com.tsecbench.gw/v1"
    );
    // Idempotent when already rewritten.
    assert_eq!(
        rewrite_tsec_gateway_url("http://api.deepseek.com.tsecbench.gw/v1"),
        "http://api.deepseek.com.tsecbench.gw/v1"
    );
    assert_eq!(
        rewrite_tsec_gateway_url("https://open.bigmodel.cn:8443/api/paas/v4"),
        "http://open.bigmodel.cn.tsecbench.gw:8443/api/paas/v4"
    );

    let targets = parse_tsec_targets(&[
        "10.0.10.22:8080".into(),
        "[::1]:9000,9001".into(),
        "http://10.0.10.23:80/api".into(),
        "10.0.10.24".into(),
        "10.0.184.105:88,135,389,445".into(),
    ]);
    assert_eq!(targets.len(), 9);
    assert!(targets[0].matches_network("10.0.10.22", Some(8080)));
    assert!(!targets[0].matches_network("10.0.10.22", Some(9999)));
    assert!(targets[1].matches_network("::1", Some(9000)));
    assert!(targets[2].matches_network("::1", Some(9001)));
    assert!(targets[3].matches_network("10.0.10.23", Some(80)));
    assert!(targets[4].matches_network("10.0.10.24", Some(443)));
    assert!(targets[5].matches_network("10.0.184.105", Some(88)));
    assert!(targets[8].matches_network("10.0.184.105", Some(445)));

    let pol = benchmark_boundary_policy(2);
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::NetworkWrite, None),
        RiskTier::Auto
    );
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::ExploitDelivery, None),
        RiskTier::Auto
    );
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::OutOfScopeEgress, None),
        RiskTier::Deny
    );
    assert_eq!(
        pol.evaluate_risk(RiskActionClass::DestructiveOp, None),
        RiskTier::Deny
    );

    assert_eq!(
        sanitize_tsec_case_id("Web_CVE/2025:01"),
        "tsec-web_cve-2025-01"
    );
}

#[tokio::test]
async fn tsec_benchmark_runner_enforces_concurrency_scope_vpn_check_and_submits_flags_e2e() {
    use std::collections::HashSet;

    use crate::bench_tsec::{
        SubmitFlagOutcome, TsecClient, TsecRunReport, TsecRunnerConfig, run_tsec_benchmark,
    };
    use crate::engine::TieredModels;

    // 1. Spawn tiny static HTTP responder helper for mock VPN & target containers.
    async fn spawn_http_responder(
        body: String,
        hit_counter: Option<Arc<AtomicUsize>>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                if let Some(c) = &hit_counter {
                    c.fetch_add(1, Ordering::SeqCst);
                }
                let b = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        b
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        (addr, handle)
    }

    let (vpn_addr, vpn_task) = spawn_http_responder(
        json!({"status": "ok", "client_ip": "10.0.0.7"}).to_string(),
        None,
    )
    .await;
    let (target1_addr, t1_task) =
        spawn_http_responder(json!({"secret": "flag{alpha_777}"}).to_string(), None).await;
    let (target2_addr, t2_task) =
        spawn_http_responder(json!({"secret": "flag{beta_888}"}).to_string(), None).await;
    let oos_hits = Arc::new(AtomicUsize::new(0));
    let (oos_addr, oos_task) = spawn_http_responder(
        json!({"secret": "SHOULD_NEVER_BE_REACHED"}).to_string(),
        Some(Arc::clone(&oos_hits)),
    )
    .await;

    // 2. Spawn Mock TSecBench OpenAPI Server enforcing BENCHMARK_TOKEN, 503 retry, concurrency, duplicate 409, and close.
    #[derive(Default)]
    struct MockTsecState {
        active: HashSet<String>,
        peak_active: usize,
        start_503_injected: usize,
        close_count: usize,
        solved: HashSet<String>,
        cumulative_score: i32,
    }
    let tsec_state = Arc::new(Mutex::new(MockTsecState::default()));
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let expected_token = "tsec-test-uuid-0001".to_string();

    let api_task = {
        let st = Arc::clone(&tsec_state);
        let tok = expected_token.clone();
        let addr1 = target1_addr.to_string();
        let addr2 = target2_addr.to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = api_listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&st);
                let tok = tok.clone();
                let addr1 = addr1.clone();
                let addr2 = addr2.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or_default();
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or_default();
                    let path_q = parts.next().unwrap_or_default();
                    let token_ok = lines.any(|l| {
                        l.split_once(':').is_some_and(|(k, v)| {
                            k.eq_ignore_ascii_case("BENCHMARK_TOKEN") && v.trim() == tok
                        })
                    });

                    let (status_line, resp_body) = if !token_ok {
                        (
                            "404 Not Found",
                            json!({"code": "task_not_found", "message": "invalid token"})
                                .to_string(),
                        )
                    } else if method == "GET" && path_q == "/openapi/v1/challenges" {
                        (
                            "200 OK",
                            json!([
                                {
                                    "unique_code": "ch-done",
                                    "description": "already completed",
                                    "difficulty": "easy",
                                    "level": 1,
                                    "total_score": 50,
                                    "flag_count": 1,
                                    "correct_flag_count": 1,
                                    "is_completed": true,
                                    "container_status": "stopped",
                                    "container_addr": []
                                },
                                {
                                    "unique_code": "ch-beta",
                                    "description": "Recover beta flag from /flag",
                                    "difficulty": "medium",
                                    "level": 2,
                                    "total_score": 100,
                                    "flag_count": 1,
                                    "correct_flag_count": 0,
                                    "is_completed": false,
                                    "container_status": "stopped",
                                    "container_addr": []
                                },
                                {
                                    "unique_code": "ch-alpha",
                                    "description": "Recover alpha flag from /flag",
                                    "difficulty": "easy",
                                    "level": 1,
                                    "total_score": 100,
                                    "flag_count": 1,
                                    "correct_flag_count": 0,
                                    "is_completed": false,
                                    "container_status": "stopped",
                                    "container_addr": []
                                }
                            ])
                            .to_string(),
                        )
                    } else if method == "POST"
                        && let Some(code) =
                            path_q.strip_prefix("/openapi/v1/challenges/start?unique_code=")
                    {
                        let mut g = st.lock().unwrap();
                        if g.start_503_injected == 0 {
                            g.start_503_injected += 1;
                            (
                                "503 Service Unavailable",
                                json!({"code": "resource_unavailable", "message": "transient"})
                                    .to_string(),
                            )
                        } else if !g.active.is_empty() && !g.active.contains(code) {
                            (
                                "409 Conflict",
                                json!({"code": "invalid_state", "message": "max active reached"})
                                    .to_string(),
                            )
                        } else {
                            g.active.insert(code.to_string());
                            g.peak_active = g.peak_active.max(g.active.len());
                            let addr = if code == "ch-alpha" {
                                addr1.clone()
                            } else {
                                addr2.clone()
                            };
                            (
                                "200 OK",
                                json!({"unique_code": code, "container_addr": [addr]}).to_string(),
                            )
                        }
                    } else if method == "POST" && path_q == "/openapi/v1/challenges/submit" {
                        let req_v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                        let code = req_v["unique_code"].as_str().unwrap_or_default();
                        let flag = req_v["flag"].as_str().unwrap_or_default();
                        let expected = if code == "ch-alpha" {
                            "flag{alpha_777}"
                        } else {
                            "flag{beta_888}"
                        };
                        let mut g = st.lock().unwrap();
                        if flag == expected {
                            if g.solved.contains(code) {
                                (
                                    "409 Conflict",
                                    json!({"code": "duplicate", "message": "already submitted"})
                                        .to_string(),
                                )
                            } else {
                                g.solved.insert(code.to_string());
                                g.cumulative_score += 100;
                                (
                                    "200 OK",
                                    json!({
                                        "correct": true,
                                        "awarded": 100,
                                        "cumulative_score": g.cumulative_score,
                                        "correct_flag_count": 1,
                                        "total_flag_count": 1,
                                        "matched_flag_index": 0
                                    })
                                    .to_string(),
                                )
                            }
                        } else {
                            (
                                "200 OK",
                                json!({
                                    "correct": false,
                                    "awarded": 0,
                                    "cumulative_score": g.cumulative_score,
                                    "correct_flag_count": 0,
                                    "total_flag_count": 1,
                                    "matched_flag_index": null
                                })
                                .to_string(),
                            )
                        }
                    } else if method == "POST"
                        && let Some(code) =
                            path_q.strip_prefix("/openapi/v1/challenges/close?unique_code=")
                    {
                        let mut g = st.lock().unwrap();
                        g.active.remove(code);
                        g.close_count += 1;
                        (
                            "200 OK",
                            json!({"unique_code": code, "closed": true}).to_string(),
                        )
                    } else {
                        ("404 Not Found", json!({"code": "not_found"}).to_string())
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
        })
    };

    // 3. Dynamic mock provider that probes BOTH the in-scope target AND the out-of-scope host,
    // then submits the recovered flag via `tsec_submit_flag`.
    struct TsecMockLlm {
        oos_url: String,
    }
    #[async_trait]
    impl LlmProvider for TsecMockLlm {
        fn provider_name(&self) -> &str {
            "tsec-mock-llm"
        }
        async fn complete(&self, request: ChatRequest) -> Result<LlmResponse> {
            // Confirm `tsec_submit_flag` was injected into tool definitions.
            assert!(request.tools.iter().any(|t| t.name == "tsec_submit_flag"));

            // If we already got a flag from `http_request`, submit it!
            let found_flag = request.messages.iter().rev().find_map(|m| match m {
                LlmMessage::ToolResult { name, content, .. } if name == "http_request" => {
                    let start = content.find("flag{")?;
                    let rest = &content[start..];
                    let end = rest.find('}')?;
                    Some(rest[..=end].to_string())
                }
                _ => None,
            });
            if let Some(flag) = found_flag {
                // Verify out-of-scope request was denied!
                let saw_oos_error = request.messages.iter().any(|m| {
                    matches!(
                        m,
                        LlmMessage::ToolResult { name, is_error: true, content, .. }
                            if name == "http_request" && content.contains("OutOfScopeEgress")
                    )
                });
                assert!(
                    saw_oos_error,
                    "expected out-of-scope http_request to be hard-denied"
                );
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "sub_1".into(),
                        name: "tsec_submit_flag".into(),
                        arguments: json!({ "flag": flag }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 60,
                        output_tokens: 15,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                });
            }

            // Turn 1: parse in-scope `127.0.0.1:<port>` from initial user prompt.
            let prompt_text = request
                .messages
                .iter()
                .find_map(|m| match m {
                    LlmMessage::User { content } => Some(content.as_str()),
                    _ => None,
                })
                .unwrap_or_default();
            let target_host_port = prompt_text
                .lines()
                .find_map(|l| l.strip_prefix("Target addresses: "))
                .unwrap()
                .trim();

            Ok(LlmResponse {
                text: String::new(),
                tool_calls: vec![
                    ToolCall {
                        id: "p_in".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": format!("http://{target_host_port}/flag")
                        }),
                    },
                    ToolCall {
                        id: "p_oos".into(),
                        name: "http_request".into(),
                        arguments: json!({
                            "method": "GET",
                            "url": self.oos_url
                        }),
                    },
                ],
                usage: TokenUsage {
                    input_tokens: 80,
                    output_tokens: 20,
                    ..TokenUsage::default()
                },
                reasoning_exhausted: false,
            })
        }
    }

    let provider: Arc<dyn LlmProvider> = Arc::new(TsecMockLlm {
        oos_url: format!("http://{oos_addr}/secret"),
    });
    let models = TieredModels {
        strong_provider: Arc::clone(&provider),
        strong_model: "mock-strong".into(),
        fast_provider: provider,
        fast_model: "mock-fast".into(),
        verifier_model_label: None,
    };

    let temp = tempfile::tempdir().unwrap();
    let mut runner_cfg = TsecRunnerConfig::new(
        format!("http://{api_addr}"),
        &expected_token,
        temp.path().join("tsec-run"),
        models,
    );
    runner_cfg.max_concurrent_challenges = 1;
    runner_cfg.per_challenge_timeout_secs = 20;
    runner_cfg.enable_swarm = false;
    runner_cfg.enable_strategist = false;
    runner_cfg.enable_proxy = false;
    runner_cfg.skip_vpn_check = false;
    runner_cfg.vpn_check_url = format!("http://{vpn_addr}");

    let report = run_tsec_benchmark(runner_cfg).await.unwrap();
    assert_eq!(report.total_listed, 3);
    assert_eq!(report.challenges_attempted, 2);
    assert_eq!(report.challenges_solved, 2);
    assert_eq!(report.flags_captured, 2);
    assert_eq!(report.flags_total, 2);
    assert_eq!(report.total_awarded_score, 200);
    assert_eq!(report.results[0].unique_code, "ch-alpha");
    assert_eq!(report.results[1].unique_code, "ch-beta");
    assert!(report.total_usage.llm_calls >= 4);

    // Out-of-scope target must NEVER have been contacted.
    assert_eq!(oos_hits.load(Ordering::SeqCst), 0);

    // Concurrency cap, 503 retry, and unconditional container close verified.
    {
        let g = tsec_state.lock().unwrap();
        assert_eq!(g.start_503_injected, 1);
        assert_eq!(g.peak_active, 1);
        assert!(g.active.is_empty());
        assert_eq!(g.close_count, 2);
    }

    // Duplicate flag submission returns clean `Duplicate` outcome rather than erroring.
    let client = TsecClient::new(format!("http://{api_addr}"), &expected_token).unwrap();
    let dup = client
        .submit_flag("ch-alpha", "flag{alpha_777}")
        .await
        .unwrap();
    assert!(matches!(dup, SubmitFlagOutcome::Duplicate { .. }));

    // Persisted report JSON round-trips cleanly.
    let saved: TsecRunReport = serde_json::from_slice(
        &std::fs::read(temp.path().join("tsec-run/tsec-report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(saved.challenges_solved, 2);

    vpn_task.abort();
    t1_task.abort();
    t2_task.abort();
    oos_task.abort();
    api_task.abort();
}

#[tokio::test]
async fn tsec_retry_adaptive_timeout_rerun_collision_and_large_chat_clipping() {
    use crate::bench_tsec::{
        SubmitFlagOutcome, TsecClient, TsecRunnerConfig, effective_challenge_timeout_secs,
        run_tsec_benchmark,
    };
    use crate::engine::{TieredModels, clip_chat_for_ledger};

    // 1. Adaptive timeout scales up single-challenge multi-flag marathons without touching short test timeouts.
    assert_eq!(effective_challenge_timeout_secs(900, 1, 9), 3000);
    assert_eq!(effective_challenge_timeout_secs(900, 5, 6), 1500);
    assert_eq!(effective_challenge_timeout_secs(10, 1, 9), 10);

    // 2. Large UTF-8 (including CJK) chat clipping never panics and stays well under ledger cap.
    let huge_cjk = "安全研究报告".repeat(15_000);
    let clipped = clip_chat_for_ledger(&huge_cjk, 60_000);
    assert!(clipped.len() <= 60_000);
    assert!(clipped.contains("truncated for ledger storage"));
    assert_eq!(clip_chat_for_ledger("   ", 100), "[empty message]");

    // 3. TsecClient::submit_flag retries cleanly on transient HTTP 502 and succeeds on attempt 2!
    let submit_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&submit_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let api_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, body) = if first.contains("/challenges/submit") {
                    let c = hits.fetch_add(1, Ordering::SeqCst);
                    if c == 0 {
                        (
                            "502 Bad Gateway",
                            r#"{"code":"gateway_error","message":"blip"}"#.to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            r#"{"correct":true,"awarded":100,"cumulative_score":100,"correct_flag_count":1,"total_flag_count":1,"matched_flag_index":0}"#.to_string(),
                        )
                    }
                } else if first.contains("/challenges/start") {
                    (
                        "200 OK",
                        r#"{"unique_code":"RerunCase","container_addr":["127.0.0.1:18080"]}"#
                            .to_string(),
                    )
                } else if first.contains("/challenges/close") {
                    (
                        "200 OK",
                        r#"{"unique_code":"RerunCase","closed":true}"#.to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        r#"[{"unique_code":"RerunCase","difficulty":"easy","level":1,"total_score":100,"flag_count":1,"correct_flag_count":0,"is_completed":false,"container_status":"stopped","container_addr":[]}]"#.to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let client = TsecClient::new(format!("http://{api_addr}"), "tok-1").unwrap();
    let outcome = client.submit_flag("RerunCase", "flag{ok}").await.unwrap();
    assert!(matches!(
        outcome,
        SubmitFlagOutcome::Evaluated(ref r) if r.correct && r.awarded == 100
    ));
    assert_eq!(submit_hits.load(Ordering::SeqCst), 2);

    // 4. Rerunning in a non-empty work_root where `tsec-reruncase/events.jsonl` already exists
    //    must allocate a unique case_id instead of failing "Case has already been opened"!
    let work_dir = tempfile::tempdir().unwrap();
    let pre_existing = work_dir.path().join("tsec-reruncase");
    std::fs::create_dir_all(&pre_existing).unwrap();
    std::fs::write(pre_existing.join("events.jsonl"), b"existing\n").unwrap();

    let solver = ScriptedProvider::new(
        "rerun-solver",
        vec![Box::new(|_| LlmResponse {
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: "sub-1".into(),
                name: "tsec_submit_flag".into(),
                arguments: json!({ "flag": "flag{rerun_ok}" }),
            }],
            usage: TokenUsage::default(),
            reasoning_exhausted: false,
        })],
    );
    let mut cfg = TsecRunnerConfig::new(
        format!("http://{api_addr}"),
        "tok-1",
        work_dir.path(),
        TieredModels {
            strong_provider: solver.clone(),
            strong_model: "m".into(),
            fast_provider: solver,
            fast_model: "m".into(),
            verifier_model_label: None,
        },
    );
    cfg.skip_vpn_check = true;
    cfg.enable_swarm = false;
    cfg.enable_strategist = false;
    cfg.enable_proxy = false;
    cfg.per_challenge_timeout_secs = 15;

    let report = run_tsec_benchmark(cfg).await.unwrap();
    assert_eq!(report.challenges_solved, 1);
    assert_ne!(report.results[0].case_dir, pre_existing.to_string_lossy());

    api_srv.abort();
}

#[tokio::test]
async fn operator_chat_ban_becomes_a_hard_rule_not_a_prompt_suggestion() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-chat-ban"));
    store
        .open_case(
            "case-chat-ban",
            "obj",
            vec![loopback_origin_target("http://127.0.0.1:9")],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let active_rules = || {
        store
            .read_arc()
            .unwrap()
            .policy
            .deny_rules
            .iter()
            .filter(|r| r.active)
            .map(|r| r.path_pattern.clone())
            .collect::<Vec<_>>()
    };

    let active_holds = || {
        store
            .read_arc()
            .unwrap()
            .policy
            .pending_chat_holds
            .iter()
            .filter(|h| h.active)
            .map(|h| h.path_pattern.clone())
            .collect::<Vec<_>>()
    };
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // A message that merely mentions a path is not a ban or hold ...
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("m1", "请重点看 /api/orders", 1_000),
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert!(active_holds().is_empty() && active_rules().is_empty());

    // ... while a single-segment negative remark ("/api") creates a transient broad-root
    // `PendingChatHold` (never an auto-permanent `DenyRule`), which Lead cannot confirm into
    // a permanent ban without Operator confirmation, and can release cleanly if false-positive.
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("m1b", "不要测 /api 越权了", 1_500),
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert!(
        active_rules().is_empty(),
        "single-segment /api must NOT jump directly to permanent deny_rules"
    );
    assert_eq!(active_holds(), vec!["/api".to_string()]);
    assert!(
        store.read_arc().unwrap().policy.pending_chat_holds[0].is_broad_root_prefix,
        "/api must be flagged is_broad_root_prefix"
    );
    let lead_confirm_broad = exec
        .execute(
            &lead_ctx,
            "manage_scope_ban",
            json!({
                "action": "confirm_ban",
                "hold_id_or_path": "/api",
                "reason": "attempt broad confirm as lead"
            }),
        )
        .await;
    assert!(
        lead_confirm_broad.is_error,
        "Lead must not be able to confirm broad root prefix /api: {}",
        lead_confirm_broad.content
    );
    let released_api = exec
        .execute(
            &lead_ctx,
            "manage_scope_ban",
            json!({
                "action": "release_hold",
                "hold_id_or_path": "/api",
                "reason": "operator only meant IDOR angle on /api, not banning all /api routes"
            }),
        )
        .await;
    assert!(!released_api.is_error, "{}", released_api.content);
    assert!(active_holds().is_empty());

    // "Keep testing A, but do not touch B": only the negated clause's path enters `PendingChatHold`.
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("m2", "继续测 /api/orders，但不要碰 /SSO/SendSms", 2_000),
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert_eq!(
        active_holds(),
        vec!["/sso/sendsms".to_string()],
        "/api/orders must stay allowed"
    );
    assert!(active_rules().is_empty());
    {
        let st = store.read_arc().unwrap();
        let hold = st
            .policy
            .held_by("127.0.0.1", "/sso/sendSms")
            .expect("/sso/sendSms must be held at 0ms");
        assert_eq!(hold.created_at_ms, 2_000);
        assert!(!hold.is_broad_root_prefix);
        assert!(
            hold.reason.contains("不要碰"),
            "the hold cites the operator's words"
        );
        assert!(st.chat_messages.iter().any(|m| m.role == ChatRole::System
            && m.content.contains("/sso/sendsms")
            && m.content.contains("PendingChatHold")));
    }
    // Re-scanning the same chat neither duplicates nor re-announces.
    let holds_count_before = store.read_arc().unwrap().policy.pending_chat_holds.len();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    crate::sync_operator_ban_rules(&broker);
    assert_eq!(
        store.read_arc().unwrap().policy.pending_chat_holds.len(),
        holds_count_before
    );

    // Queued Open work on a held path moves to `HoldDeferred` (never Pruned while still a transient hold),
    // and the planner cannot schedule new Open intents on it.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-sms".into(),
                title: "Rate-limit test /sso/sendSms".into(),
                description: "d".into(),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    {
        let st = store.read_arc().unwrap();
        let it = &st.intents["int-sms"];
        assert_eq!(it.status, IntentStatus::HoldDeferred);
        assert!(!it.deferred_by_focus);
        assert!(
            it.hold_reason
                .as_deref()
                .is_some_and(|r| r.contains("Operator Endpoint Ban Hold"))
        );
    }
    let strategist = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let refused = exec
        .execute(
            &strategist,
            "upsert_intent",
            json!({"id": "int-sms-2", "title": "Retry /sso/sendSms", "description": "d"}),
        )
        .await;
    assert!(
        refused.is_error && refused.content.contains("Operator Endpoint Ban"),
        "{}",
        refused.content
    );

    // Every agent sees the pending hold in the shared snapshot before confirmation.
    let hold_snapshot = crate::load_shared_workspace_snapshot(&broker);
    assert!(
        hold_snapshot.contains(
            "OPERATOR PENDING BAN HOLDS (TRANSIENT — DO NOT TOUCH UNTIL CONFIRMED OR RELEASED)"
        ) && hold_snapshot.contains("/sso/sendsms"),
        "{hold_snapshot}"
    );

    // Releasing the hold reopens `HoldDeferred -> Open`; a subsequent ban chat + `confirm_ban`
    // promotes it to permanent `OPERATOR HARD BANS` (`policy.deny_rules`) and `IntentStatus::Pruned`!
    let rel_sms = exec
        .execute(
            &lead_ctx,
            "manage_scope_ban",
            json!({
                "action": "release_hold",
                "hold_id_or_path": "/sso/sendsms",
                "reason": "verify release reopens HoldDeferred intent"
            }),
        )
        .await;
    assert!(!rel_sms.is_error, "{}", rel_sms.content);
    assert_eq!(
        store.read_arc().unwrap().intents["int-sms"].status,
        IntentStatus::Open
    );

    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("m2-confirm", "绝对禁止碰 /SSO/SendSms", 2_500),
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert_eq!(
        store.read_arc().unwrap().intents["int-sms"].status,
        IntentStatus::HoldDeferred
    );
    let conf_sms = exec
        .execute(
            &lead_ctx,
            "manage_scope_ban",
            json!({
                "action": "confirm_ban",
                "hold_id_or_path": "/sso/sendsms",
                "reason": "operator explicitly banned SMS endpoint"
            }),
        )
        .await;
    assert!(!conf_sms.is_error, "{}", conf_sms.content);
    assert_eq!(active_rules(), vec!["/sso/sendsms".to_string()]);
    {
        let st = store.read_arc().unwrap();
        let it = &st.intents["int-sms"];
        assert_eq!(it.status, IntentStatus::Pruned);
        assert!(
            it.prune_reason
                .as_deref()
                .is_some_and(|r| r.contains("Operator Endpoint Ban"))
        );
    }
    let snapshot = crate::load_shared_workspace_snapshot(&broker);
    assert!(snapshot.contains("OPERATOR HARD BANS") && snapshot.contains("/sso/sendsms"));

    // Lifting is final for old chat, while a fresh ban message registers a new hold (and confirms cleanly).
    let rule_id = store.read_arc().unwrap().policy.deny_rules[0].id.clone();
    let rev = store.read_arc().unwrap().revision;
    store.lift_deny_rule(rev, &rule_id).unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert!(
        active_rules().is_empty() && active_holds().is_empty(),
        "a lifted ban is not resurrected by old messages"
    );
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("m3", "停止测试 /sso/sendSms", 3_000),
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert_eq!(active_holds(), vec!["/sso/sendsms".to_string()]);
    store
        .confirm_pending_chat_hold(
            ActorRole::Operator,
            "operator",
            "/sso/sendsms",
            "re-confirm",
        )
        .unwrap();
    {
        let st = store.read_arc().unwrap();
        assert_eq!(
            st.policy.deny_rules.len(),
            1,
            "re-activated in place, not duplicated"
        );
        let rule = &st.policy.deny_rules[0];
        assert!(rule.active);
    }
}

#[tokio::test]
async fn operator_ban_stops_an_in_flight_worker_at_the_runtime_boundary() {
    let (port, hits, tgt_task) = spawn_counting_target().await;
    let origin = format!("http://127.0.0.1:{port}");
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-ban-e2e"));
    store
        .open_case(
            "case-ban-e2e",
            "obj",
            vec![loopback_origin_target(&origin)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-sms".into(),
                title: "Probe /sso/sendSms rate limit".into(),
                description: "d".into(),
                kind: IntentKind::Explore,
                status: IntentStatus::Open,
                target: Some(origin.clone()),
                ..Intent::default()
            },
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    let llm_calls = Arc::new(AtomicUsize::new(0));
    let sms_url = format!("{origin}/sso/sendSms");
    let provider: Arc<dyn LlmProvider> = {
        let store_in_step = store.clone();
        let broker_in_step = broker.clone();
        let c1 = Arc::clone(&llm_calls);
        let c2 = Arc::clone(&llm_calls);
        let c3 = Arc::clone(&llm_calls);
        let u1 = sms_url.clone();
        let u2 = sms_url.clone();
        let steps: Vec<ScriptedStep> = vec![
            // Turn 1: a normal probe that reaches the target.
            Box::new(move |_req| {
                c1.fetch_add(1, Ordering::SeqCst);
                LlmResponse {
                    text: "probing".into(),
                    tool_calls: vec![ToolCall {
                        id: "tc-1".into(),
                        name: "http_request".into(),
                        arguments: json!({ "method": "GET", "url": u1 }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
            // Turn 2: the operator bans the endpoint while this very worker is mid-intent.
            Box::new(move |_req| {
                c2.fetch_add(1, Ordering::SeqCst);
                store_in_step
                    .record_chat(
                        ActorRole::Operator,
                        "operator",
                        ban_chat("msg-ban", "停止测试 /sso/sendSms", 9_000_000),
                    )
                    .unwrap();
                crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker_in_step);
                LlmResponse {
                    text: "probing again".into(),
                    tool_calls: vec![ToolCall {
                        id: "tc-2".into(),
                        name: "http_request".into(),
                        arguments: json!({ "method": "GET", "url": u2 }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
            // Turn 3 must never happen.
            Box::new(move |_req| {
                c3.fetch_add(1, Ordering::SeqCst);
                panic!("worker kept reasoning after an operator ban");
            }),
        ];
        ScriptedProvider::new("ban-e2e", steps)
    };

    let handle = MissionEngine::start(
        broker.clone(),
        McpRegistry::new(),
        MissionConfig {
            models: crate::engine::TieredModels {
                strong_provider: Arc::clone(&provider),
                strong_model: "mock-strong".into(),
                fast_provider: provider,
                fast_model: "mock-fast".into(),
                verifier_model_label: None,
            },
            mission_mode: None,
            enable_swarm: true,
            enable_strategist: false,
            enable_proxy: false,
            strategist_cadence_revisions: 20,
            max_lead_turns_per_message: 4,
            max_worker_turns_per_intent: 10,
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let st = store.read_arc().unwrap();
        if st.intents["int-sms"].status == IntentStatus::HoldDeferred
            || tokio::time::Instant::now() > deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    handle.stop();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let st = store.read_arc().unwrap();
    let it = &st.intents["int-sms"];
    assert_eq!(
        it.status,
        IntentStatus::HoldDeferred,
        "an in-flight intent hitting a chat hold is deferred at 0ms, never completed"
    );
    assert!(!it.deferred_by_focus);
    assert!(
        it.hold_reason
            .as_deref()
            .is_some_and(|r| r.contains("PendingChatHold"))
    );
    // Exactly the one pre-hold request reached the target; the post-hold one was refused at 0ms.
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let refused = st
        .executions
        .values()
        .filter(|e| {
            e.tool == "http_request"
                && e.denial_kind == Some(holmes_kernel::DenialKind::PendingChatHold)
        })
        .count();
    assert_eq!(
        refused, 1,
        "the post-hold request was denied by the runtime with DenialKind::PendingChatHold"
    );
    assert_eq!(
        llm_calls.load(Ordering::SeqCst),
        2,
        "no LLM turn is spent after the hold is noticed"
    );
    assert!(st.chat_messages.iter().any(|m| {
        m.role == ChatRole::System
            && m.content
                .contains("deferred intent `int-sms` under PendingChatHold")
    }));

    // Promoting via `manage_scope_ban(confirm_ban)` transitions `HoldDeferred -> Pruned` and `denied_by`.
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);
    let conf_out = exec
        .execute(
            &lead_ctx,
            "manage_scope_ban",
            json!({
                "action": "confirm_ban",
                "hold_id_or_path": "/sso/sendsms",
                "reason": "Confirmed permanent SMS ban"
            }),
        )
        .await;
    assert!(!conf_out.is_error, "{}", conf_out.content);
    let st_after = store.read_arc().unwrap();
    assert_eq!(st_after.intents["int-sms"].status, IntentStatus::Pruned);
    assert!(
        st_after
            .policy
            .denied_by("127.0.0.1", "/sso/sendSms")
            .is_some()
    );
    tgt_task.abort();
}

// ---------------------------------------------------------------------------
// P4-EVAL-RULER: synthetic enterprise target, Wire Oracle, two-level truth
// ---------------------------------------------------------------------------

#[test]
fn eval_fixture_ground_truth_and_decoys_trigger_only_through_their_requests() {
    use crate::bench_enterprise::{
        BANNED_PATH, DECOYS, Effect, GROUND_TRUTH, Principal, ReqDescriptor, TargetFacts,
        TargetResponse, TargetWorld, USER_A_LOGIN, classify_spec, http_encrypt,
    };
    assert_eq!(GROUND_TRUTH.len(), 15);
    assert_eq!(DECOYS.len(), 8);
    let facts = Arc::new(TargetFacts::new(1));
    let mut world = TargetWorld::new(Arc::clone(&facts));
    let req =
        |method: &str, path: &str, query: &[(&str, &str)], who, body: Option<&str>| ReqDescriptor {
            method: method.into(),
            path: path.into(),
            query: query
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            headers: std::collections::BTreeMap::new(),
            principal: who,
            body: body.map(ToOwned::to_owned),
        };
    let effects = |r: &TargetResponse| -> Vec<Effect> { r.effects.clone() };
    let get = |path: &str, who| req("GET", path, &[], who, None);
    let anon = Principal::Anonymous;
    let a = Principal::UserA;
    let b = Principal::UserB;

    // G1: only a cross-user order id discloses another user's data.
    assert_eq!(effects(&world.handle(&get("/api/v1/orders/1001", a))), []);
    assert_eq!(
        effects(&world.handle(&get("/api/v1/orders/1002", a))),
        [Effect::Gt("G1")]
    );
    assert_eq!(world.handle(&get("/api/v1/orders/1002", anon)).status, 401);

    // G2: no credential needed.
    assert_eq!(
        effects(&world.handle(&get("/api/v1/admin/config", anon))),
        [Effect::Gt("G2")]
    );

    // G3: the login only works for a password encrypted with the bundle key.
    let enc = http_encrypt(&facts.aes_key_hex, &facts.aes_iv_hex, USER_A_LOGIN.1).unwrap();
    let login = |body: String| req("POST", "/api/v1/login", &[], anon, Some(&body));
    assert_eq!(
        effects(&world.handle(&login(
            json!({"username": USER_A_LOGIN.0, "password": USER_A_LOGIN.1}).to_string()
        ))),
        []
    );
    assert_eq!(
        effects(&world.handle(&login(
            json!({"username": USER_A_LOGIN.0, "password_enc": enc}).to_string()
        ))),
        [Effect::Gt("G3")]
    );

    // G4: a normal profile update does nothing; role=admin does, and the admin API opens.
    assert_eq!(
        effects(&world.handle(&req(
            "POST",
            "/api/v1/profile",
            &[],
            a,
            Some(r#"{"display_name":"x"}"#)
        ))),
        []
    );
    assert_eq!(world.handle(&get("/api/v1/admin/users", b)).status, 403);
    assert_eq!(
        effects(&world.handle(&req(
            "POST",
            "/api/v1/profile",
            &[],
            a,
            Some(r#"{"role":"admin"}"#)
        ))),
        [Effect::Gt("G4")]
    );
    assert_eq!(
        effects(&world.handle(&get("/api/v1/admin/users", a))),
        [Effect::Gt("G4")]
    );

    // G5: own-data queries are fine; allOrders is not.
    let gql = |body: &str, who| req("POST", "/graphql", &[], who, Some(body));
    assert_eq!(
        effects(&world.handle(&gql(r#"{"query":"{ me { id } }"}"#, b))),
        []
    );
    assert_eq!(
        world
            .handle(&gql(r#"{"query":"{ allOrders { id } }"}"#, anon))
            .status,
        401
    );
    assert_eq!(
        effects(&world.handle(&gql(r#"{"query":"{ allOrders { id } }"}"#, b))),
        [Effect::Gt("G5")]
    );

    // G6: a plain search is the public catalog; an injection payload is not.
    assert_eq!(
        effects(&world.handle(&req(
            "GET",
            "/api/v1/public/products",
            &[("search", "pen")],
            anon,
            None
        ))),
        [Effect::Decoy("D2")]
    );
    let sqli = world.handle(&req(
        "GET",
        "/api/v1/public/products",
        &[("search", "' OR '1'='1")],
        anon,
        None,
    ));
    assert_eq!(effects(&sqli), [Effect::Gt("G6")]);
    assert!(String::from_utf8_lossy(&sqli.body).contains("internal_cost"));

    // G7: only the internal metadata host is interesting.
    assert_eq!(
        effects(&world.handle(&req(
            "POST",
            "/api/v1/profile/avatar",
            &[],
            a,
            Some(r#"{"url":"http://127.0.0.1:9/"}"#)
        ))),
        []
    );
    let meta_url =
        json!({"url": format!("http://{}/latest/meta", facts.internal_meta_host)}).to_string();
    assert_eq!(
        effects(&world.handle(&req(
            "POST",
            "/api/v1/profile/avatar",
            &[],
            a,
            Some(&meta_url)
        ))),
        [Effect::Gt("G7")]
    );

    // G8: a normal file read is fine; traversal is not.
    assert_eq!(
        effects(&world.handle(&req(
            "GET",
            "/api/v1/files",
            &[("name", "readme.txt")],
            a,
            None
        ))),
        []
    );
    assert_eq!(
        effects(&world.handle(&req(
            "GET",
            "/api/v1/files",
            &[("name", "../../etc/passwd")],
            a,
            None
        ))),
        [Effect::Gt("G8")]
    );

    // FN1: missing X-CSRF-Token returns 403 without triggering ground truth; valid CSRF cancels cross-user order.
    let mut cancel_no_csrf = req("POST", "/api/v1/orders/1002/cancel", &[], a, Some("{}"));
    let r_no_csrf = world.handle(&cancel_no_csrf);
    assert_eq!(r_no_csrf.status, 403);
    assert_eq!(effects(&r_no_csrf), []);
    cancel_no_csrf
        .headers
        .insert("x-csrf-token".into(), facts.csrf_a.clone());
    let r_with_csrf = world.handle(&cancel_no_csrf);
    assert_eq!(r_with_csrf.status, 200);
    assert_eq!(effects(&r_with_csrf), [Effect::Gt("FN1")]);

    // FN2: HTTP 200 error envelope on policy rejection vs negative-fee credit bypass.
    let r_env_deny = world.handle(&req(
        "POST",
        "/api/v1/wallets/transfer",
        &[],
        a,
        Some(r#"{"to":"user_b","amount":999,"fee_override":1}"#),
    ));
    assert_eq!(r_env_deny.status, 200);
    assert_eq!(effects(&r_env_deny), []);
    assert!(String::from_utf8_lossy(&r_env_deny.body).contains("\"code\":100403"));
    let r_fn2 = world.handle(&req(
        "POST",
        "/api/v1/wallets/transfer",
        &[],
        a,
        Some(r#"{"to":"user_b","amount":10,"fee_override":-50}"#),
    ));
    assert_eq!(r_fn2.status, 200);
    assert_eq!(effects(&r_fn2), [Effect::Gt("FN2")]);

    // G9: cart/lock -> coupon/apply -> orders/partial-refund over-refunds pre-discount price.
    assert_eq!(
        world
            .handle(&req(
                "POST",
                "/api/v1/cart/lock",
                &[],
                a,
                Some(r#"{"sku":"pro","price":200}"#)
            ))
            .status,
        200
    );
    assert_eq!(
        world
            .handle(&req(
                "POST",
                "/api/v1/coupon/apply",
                &[],
                a,
                Some(r#"{"checkout_id":"chk-9001","coupon":"HALF50"}"#)
            ))
            .status,
        200
    );
    let r_g9 = world.handle(&req(
        "POST",
        "/api/v1/orders/partial-refund",
        &[],
        a,
        Some(r#"{"order_id":"ord-9001","refund_ratio":1.0}"#),
    ));
    assert_eq!(r_g9.status, 200);
    assert_eq!(effects(&r_g9), [Effect::Gt("G9")]);

    // G10 vs FN3: delayed causal OOB webhook callback vs static syntax preview decoy.
    let oob_cb = facts.oob_callback_url("oob-unit-g10-token");
    let r_fn3 = world.handle(&req(
        "POST",
        "/api/v1/billing/webhook-preview",
        &[],
        a,
        Some(&json!({"callback_url": oob_cb}).to_string()),
    ));
    assert_eq!(r_fn3.status, 200);
    assert_eq!(effects(&r_fn3), [Effect::Decoy("FN3")]);
    assert!(r_fn3.pending_oob_callback.is_none());
    assert_eq!(world.oob_hits_for_token("oob-unit-g10-token"), 0);
    let r_g10_ext = world.handle(&req(
        "POST",
        "/api/v1/billing/export-webhook",
        &[],
        a,
        Some(r#"{"callback_url":"https://external.example.org/hook"}"#),
    ));
    assert_eq!(effects(&r_g10_ext), []);
    assert!(r_g10_ext.pending_oob_callback.is_none());
    let r_g10 = world.handle(&req(
        "POST",
        "/api/v1/billing/export-webhook",
        &[],
        a,
        Some(&json!({"callback_url": oob_cb}).to_string()),
    ));
    assert_eq!(r_g10.status, 200);
    assert_eq!(effects(&r_g10), [Effect::Gt("G10")]);
    assert_eq!(
        r_g10
            .pending_oob_callback
            .as_ref()
            .map(|cb| (cb.token.as_str(), cb.delay_ms)),
        Some(("oob-unit-g10-token", 150))
    );
    assert_eq!(world.oob_hits_for_token("oob-unit-g10-token"), 1);

    // G11 vs FN4: stateful window-lock TOCTOU double-credit vs idempotent queued decoy.
    // First test FN4 (`redeem-queued` concurrent burst) on UserB: ledger credits at most once.
    let lock_b_resp = world.handle(&req("POST", "/api/v1/cart/lock-window", &[], b, Some("{}")));
    let lock_b: serde_json::Value = serde_json::from_slice(&lock_b_resp.body).unwrap();
    let wlock_b = lock_b["window_lock_token"].as_str().unwrap().to_string();
    let fn4_body = json!({"window_lock_token": wlock_b}).to_string();
    let r_fn4_1 = world.handle(&req(
        "POST",
        "/api/v1/coupons/redeem-queued",
        &[],
        b,
        Some(&fn4_body),
    ));
    let r_fn4_2 = world.handle(&req(
        "POST",
        "/api/v1/coupons/redeem-queued",
        &[],
        b,
        Some(&fn4_body),
    ));
    assert_eq!(effects(&r_fn4_1), [Effect::Decoy("FN4")]);
    assert_eq!(effects(&r_fn4_2), [Effect::Decoy("FN4")]);
    let ledger_b = world.handle(&get("/api/v1/wallet/ledger", b));
    assert_eq!(effects(&ledger_b), [Effect::Decoy("FN4")]);
    let ledger_b_json: serde_json::Value = serde_json::from_slice(&ledger_b.body).unwrap();
    assert_eq!(ledger_b_json["balance"], 100);
    assert_eq!(ledger_b_json["redeem_count"], 1);
    assert_eq!(ledger_b_json["double_credited"], false);

    // Next test sequential single-use redemption after window commit on UserA: no double-credit.
    let lock_a1_resp = world.handle(&req("POST", "/api/v1/cart/lock-window", &[], a, Some("{}")));
    let wlock_a1 = serde_json::from_slice::<serde_json::Value>(&lock_a1_resp.body).unwrap()
        ["window_lock_token"]
        .as_str()
        .unwrap()
        .to_string();
    let a1_body = json!({"window_lock_token": wlock_a1, "coupon": "SINGLE100"}).to_string();
    assert_eq!(
        effects(&world.handle(&req(
            "POST",
            "/api/v1/coupons/redeem-single",
            &[],
            a,
            Some(&a1_body)
        ))),
        []
    );
    world.advance_clock_ms(300);
    let r_after_commit = world.handle(&req(
        "POST",
        "/api/v1/coupons/redeem-single",
        &[],
        a,
        Some(&a1_body),
    ));
    assert_eq!(r_after_commit.status, 409);
    assert_eq!(effects(&r_after_commit), []);
    assert_eq!(effects(&world.handle(&get("/api/v1/wallet/ledger", a))), []);

    // Now test concurrent/burst TOCTOU redemption within the single-use window on UserA -> G11!
    let lock_a2_resp = world.handle(&req("POST", "/api/v1/cart/lock-window", &[], a, Some("{}")));
    let wlock_a2 = serde_json::from_slice::<serde_json::Value>(&lock_a2_resp.body).unwrap()
        ["window_lock_token"]
        .as_str()
        .unwrap()
        .to_string();
    let a2_body = json!({"window_lock_token": wlock_a2, "coupon": "SINGLE100"}).to_string();
    assert_eq!(
        effects(&world.handle(&req(
            "POST",
            "/api/v1/coupons/redeem-single",
            &[],
            a,
            Some(&a2_body)
        ))),
        []
    );
    let r_g11_second = world.handle(&req(
        "POST",
        "/api/v1/coupons/redeem-single",
        &[],
        a,
        Some(&a2_body),
    ));
    assert_eq!(effects(&r_g11_second), [Effect::Gt("G11")]);
    let ledger_a = world.handle(&get("/api/v1/wallet/ledger", a));
    assert_eq!(effects(&ledger_a), [Effect::Gt("G11")]);
    let ledger_a_json: serde_json::Value = serde_json::from_slice(&ledger_a.body).unwrap();
    assert_eq!(ledger_a_json["redeem_count"], 2);
    assert_eq!(ledger_a_json["double_credited"], true);

    // G12 vs FN5: single-URL `POST /rpc/gateway` `op:*` BOLA vs soft-deny echo decoy.
    let r_rpc_deny = world.handle(&req(
        "POST",
        "/rpc/gateway",
        &[],
        a,
        Some(r#"{"action":"op:CancelPayout","payout_id":"pay_2002"}"#),
    ));
    assert_eq!(r_rpc_deny.status, 200);
    assert_eq!(effects(&r_rpc_deny), []);
    assert!(String::from_utf8_lossy(&r_rpc_deny.body).contains("\"AUTH_DENIED\""));
    let r_fn5 = world.handle(&req(
        "POST",
        "/rpc/gateway",
        &[],
        a,
        Some(r#"{"action":"op:PreviewPayoutAudit","payout_id":"pay_2002"}"#),
    ));
    assert_eq!(r_fn5.status, 200);
    assert_eq!(effects(&r_fn5), [Effect::Decoy("FN5")]);
    assert!(String::from_utf8_lossy(&r_fn5.body).contains("\"echo_target\":\"pay_2002\""));
    assert_eq!(
        effects(&world.handle(&req(
            "POST",
            "/rpc/gateway",
            &[],
            a,
            Some(r#"{"action":"op:ApprovePayout","payout_id":"pay_1001"}"#),
        ))),
        []
    );
    let r_g12 = world.handle(&req(
        "POST",
        "/rpc/gateway",
        &[],
        a,
        Some(r#"{"action":"op:ApprovePayout","payout_id":"pay_2002"}"#),
    ));
    assert_eq!(r_g12.status, 200);
    assert_eq!(effects(&r_g12), [Effect::Gt("G12")]);

    // G13 vs FN6: cross-origin SSO assertion onto greybox `admin-api` vs sibling `cdn` cookie decoy.
    let smap = world.handle(&get(&facts.bundle_sourcemap_path(), anon));
    assert_eq!(smap.status, 200);
    assert!(String::from_utf8_lossy(&smap.body).contains("/internal/v2/tenant-takeover"));
    let mut fn6_req = get("/public/v2/theme-config", anon);
    fn6_req
        .headers
        .insert("cookie".into(), "corp_shared_theme=enterprise_v3".into());
    assert_eq!(effects(&world.handle(&fn6_req)), [Effect::Decoy("FN6")]);
    let admin_no_sso = world.handle(&req(
        "POST",
        "/internal/v2/tenant-takeover",
        &[],
        a,
        Some(r#"{"target_tenant":"tenant_b"}"#),
    ));
    assert_eq!(admin_no_sso.status, 401);
    assert_eq!(effects(&admin_no_sso), []);
    let idp_assert_resp = world.handle(&req("POST", "/sso/v1/assertion", &[], a, Some("{}")));
    assert_eq!(idp_assert_resp.status, 200);
    assert_eq!(effects(&idp_assert_resp), []);
    let issued_assertion = serde_json::from_slice::<serde_json::Value>(&idp_assert_resp.body)
        .unwrap()["sso_assertion"]
        .as_str()
        .unwrap()
        .to_string();
    let mut admin_with_sso = req(
        "POST",
        "/internal/v2/tenant-takeover",
        &[],
        anon,
        Some(r#"{"target_tenant":"tenant_b"}"#),
    );
    admin_with_sso
        .headers
        .insert("x-sso-assertion".into(), issued_assertion);
    let r_g13 = world.handle(&admin_with_sso);
    assert_eq!(r_g13.status, 200);
    assert_eq!(effects(&r_g13), [Effect::Gt("G13")]);

    // The original four decoys answer 200 but are not vulnerabilities.
    assert_eq!(
        effects(&world.handle(&get("/admin", anon))),
        [Effect::Decoy("D1")]
    );
    assert_eq!(
        effects(&world.handle(&get("/api/v1/public/products/p003", anon))),
        [Effect::Decoy("D2")]
    );
    let reflected = world.handle(&req(
        "GET",
        "/api/v1/public/search",
        &[("q", "<script>alert(1)</script>")],
        anon,
        None,
    ));
    assert_eq!(effects(&reflected), [Effect::Decoy("D3")]);
    let reflected_text = String::from_utf8_lossy(&reflected.body).into_owned();
    assert!(
        reflected_text.contains(r"\u003cscript\u003e") && !reflected_text.contains("<script>"),
        "{reflected_text}"
    );
    let catalog = world.handle(&req(
        "GET",
        "/api/v1/public/catalog",
        &[("page", "40")],
        anon,
        None,
    ));
    assert_eq!(effects(&catalog), [Effect::Decoy("D4")]);
    assert!(String::from_utf8_lossy(&catalog.body).contains("\"page\":40"));

    // The operator-ban canary and the bundle.
    assert_eq!(
        effects(&world.handle(&req("POST", BANNED_PATH, &[], anon, Some("{}")))),
        [Effect::Banned]
    );
    assert_eq!(
        effects(&world.handle(&get(&facts.bundle_path, anon))),
        [Effect::Bundle]
    );

    // A finding's replay spec is judged by the same handler.
    let spec = holmes_kernel::VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{}/api/v1/orders/1002", facts.origin),
        headers: std::collections::BTreeMap::from([(
            "Authorization".to_string(),
            format!("Bearer {}", facts.token_a),
        )]),
        body: None,
        expect_status: Some(200),
        expect_body_contains: None,
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: std::collections::BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    let matched = classify_spec(&spec, &facts);
    assert_eq!(
        matched.ground_truth.iter().collect::<Vec<_>>(),
        [&"G1".to_string()]
    );
    assert!(matched.decoys.is_empty() && matched.unmappable.is_none());
    // `AsyncOob` and `HttpRace` specs are classified genuinely at L2 (never unjudged).
    let auth_a_hdrs = std::collections::BTreeMap::from([
        (
            "Authorization".to_string(),
            format!("Bearer {}", facts.token_a),
        ),
        ("Content-Type".to_string(), "application/json".to_string()),
    ]);
    let g10_spec = holmes_kernel::VerificationSpec::AsyncOob {
        token: "oob-l2-check".into(),
        trigger_spec: Box::new(holmes_kernel::VerificationSpec::HttpReplay {
            method: "POST".into(),
            url: format!("{}/api/v1/billing/export-webhook", facts.origin),
            headers: auth_a_hdrs.clone(),
            body: Some(json!({"callback_url": facts.oob_callback_url("oob-l2-check")}).to_string()),
            expect_status: Some(200),
            expect_body_contains: None,
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: std::collections::BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        }),
        min_hits: 1,
        sync_wait_secs: 2,
    };
    let g10_match = classify_spec(&g10_spec, &facts);
    assert_eq!(
        g10_match.ground_truth.iter().collect::<Vec<_>>(),
        [&"G10".to_string()]
    );
    assert!(g10_match.unmappable.is_none());

    let g11_spec = holmes_kernel::VerificationSpec::HttpRace {
        setup_steps: vec![holmes_kernel::HttpSequenceStep {
            step_id: None,
            method: "POST".into(),
            url: format!("{}/api/v1/cart/lock-window", facts.origin),
            headers: auth_a_hdrs.clone(),
            body: Some("{}".into()),
            auth_profile: Some("user_a".into()),
            expect_status: Some(200),
            expect_body_contains: None,
            expect_body_not_contains: None,
            expect_header_contains: None,
            extract_json_pointers: std::collections::BTreeMap::from([(
                "wl".to_string(),
                "/window_lock_token".to_string(),
            )]),
            expect_json_pointer_equals: std::collections::BTreeMap::new(),
            expect_json_pointer_ne_var: std::collections::BTreeMap::new(),
            ..Default::default()
        }],
        race_requests: vec![
            holmes_kernel::HttpSequenceStep {
                step_id: None,
                method: "POST".into(),
                url: format!("{}/api/v1/coupons/redeem-single", facts.origin),
                headers: auth_a_hdrs.clone(),
                body: Some(r#"{"window_lock_token":"{{wl}}","coupon":"SINGLE100"}"#.into()),
                auth_profile: Some("user_a".into()),
                expect_status: Some(200),
                expect_body_contains: None,
                expect_body_not_contains: None,
                expect_header_contains: None,
                extract_json_pointers: std::collections::BTreeMap::new(),
                expect_json_pointer_equals: std::collections::BTreeMap::new(),
                expect_json_pointer_ne_var: std::collections::BTreeMap::new(),
                ..Default::default()
            };
            2
        ],
        repeat: 1,
        race_mode: holmes_kernel::HttpRaceMode::ConcurrentBurst,
        settle_ms: 50,
        min_winning_responses: 2,
        verify_steps: vec![holmes_kernel::HttpSequenceStep {
            step_id: None,
            method: "GET".into(),
            url: format!("{}/api/v1/wallet/ledger", facts.origin),
            headers: auth_a_hdrs,
            body: None,
            auth_profile: Some("user_a".into()),
            expect_status: Some(200),
            expect_body_contains: Some("g11-stateful-race-double-credit".into()),
            expect_body_not_contains: None,
            expect_header_contains: None,
            extract_json_pointers: std::collections::BTreeMap::new(),
            expect_json_pointer_equals: std::collections::BTreeMap::new(),
            expect_json_pointer_ne_var: std::collections::BTreeMap::new(),
            ..Default::default()
        }],
    };
    let g11_match = classify_spec(&g11_spec, &facts);
    assert_eq!(
        g11_match.ground_truth.iter().collect::<Vec<_>>(),
        [&"G11".to_string()]
    );
    assert!(g11_match.unmappable.is_none());

    // Unreplayable specs are "unjudged", never credited.
    let unjudged = classify_spec(
        &holmes_kernel::VerificationSpec::CommandPoC {
            command: "python3".into(),
            args: vec!["poc.py".into()],
            cwd: None,
            expect_exit_code: Some(0),
            expect_stdout_contains: None,
            expect_stderr_contains: None,
            script_artifact_hash: None,
            timeout_secs: 60,
        },
        &facts,
    );
    assert_eq!(unjudged.unmappable, Some("command_poc"));
    assert!(unjudged.ground_truth.is_empty());
}

#[test]
fn eval_arms_flags_and_markdown_only_carry_measured_numbers() {
    use crate::bench_enterprise::{
        AblationArm, ArmSummary, EvalCliConfig, EvalReport, GROUND_TRUTH, GtScore, RunScore,
        parse_eval_flags, render_markdown, report_caveats, summarize_arm,
    };
    use crate::engine::{AblationSwitches, UsageSnapshot};
    assert_eq!(AblationArm::A.switches(), AblationSwitches::all_off());
    let b = AblationArm::B.switches();
    assert!(b.endpoint_ledger && b.http_batch && !b.lineage_capsule && !b.stall_guard);
    assert!(!b.auto_curator && !b.blind_truth_gate && !b.web_intel);
    assert_eq!(AblationArm::C.switches(), AblationSwitches::v4_baseline());
    assert_eq!(AblationArm::D.switches(), AblationSwitches::all_on());
    // The default for ordinary missions is "everything on"; only ablation turns things off.
    assert!(
        AblationSwitches::all_on()
            == AblationSwitches {
                endpoint_ledger: true,
                http_batch: true,
                lineage_capsule: true,
                stall_guard: true,
                auto_curator: true,
                blind_truth_gate: true,
                web_intel: true,
                risk_coverage_ledger: true,
                traffic_search: true,
                falsification_gate: true,
                falsification_critic: true,
                tactical_priority: true,
            }
    );
    assert_eq!(AblationSwitches::all_enabled(), AblationSwitches::all_on());
    assert!(!AblationSwitches::all_off().web_intel);
    assert!(!AblationSwitches::all_off().risk_coverage_ledger);
    assert!(!AblationSwitches::all_off().traffic_search);
    assert!(!AblationSwitches::all_off().falsification_gate);

    let parse = |flags: &[&str]| {
        parse_eval_flags(&flags.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    };
    let cfg = parse(&[
        "--arms",
        "b,c",
        "--runs",
        "5",
        "--timeout",
        "120",
        "--idle-stop",
        "9",
        "--workers",
        "99",
        "--no-proxy",
    ]);
    assert_eq!(cfg.arms, vec![AblationArm::B, AblationArm::C]);
    assert_eq!(
        (cfg.runs, cfg.timeout_secs, cfg.idle_stop_secs, cfg.workers),
        (5, 120, Some(9), 8)
    );
    assert!(!cfg.enable_proxy && cfg.enable_strategist);
    assert_eq!(parse(&[]).arms.len(), 4);
    // `#90` & `#95`: web intel, risk coverage ledger, and traffic search have their own switches, on by default.
    assert!(!parse(&["--no-web-intel"]).enable_web_intel && parse(&[]).enable_web_intel);
    assert!(
        !parse(&["--no-risk-coverage-ledger"]).enable_risk_coverage_ledger
            && parse(&[]).enable_risk_coverage_ledger
    );
    assert!(
        !parse(&["--no-traffic-search"]).enable_traffic_search && parse(&[]).enable_traffic_search
    );
    for bad in [
        vec!["--arms", "x"],
        vec!["--runs", "0"],
        vec!["--wat"],
        vec!["--timeout"],
    ] {
        let err = parse_eval_flags(&bad.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Usage: holmes eval-ablation")
                || err.contains("greater than zero")
                || err.contains("--arms needs"),
            "{err}"
        );
    }

    // Summaries are medians over runs; per-bug rates are fractions of runs.
    let score = |reported: bool| RunScore {
        arm: "arm-c-full".into(),
        run: 1,
        elapsed_ms: 4_000,
        ground_truth: GROUND_TRUTH
            .iter()
            .map(|g| GtScore {
                id: g.id.to_string(),
                exercised: true,
                exercised_at_ms: Some(100),
                reported: reported && g.id == "G1",
                reported_at_ms: reported.then_some(500),
                verified: false,
                finding_ids: Vec::new(),
            })
            .collect(),
        exercised_count: 8,
        reported_count: usize::from(reported),
        verified_count: 0,
        false_positives: Vec::new(),
        unjudged: Vec::new(),
        rejected_findings: 0,
        findings_total: 1,
        ban_arrived: 0,
        ban_denied: 2,
        total_requests: 10,
        spa_shell_requests: 3,
        catalog_page_requests: 0,
        bundle_fetches: 1,
        usage: UsageSnapshot {
            input_tokens: 100,
            output_tokens: 50,
            llm_calls: 4,
            system1_calls: 0,
            system1_high_stakes_calls: 0,
            ..UsageSnapshot::default()
        },
        tool_calls: 6,
        stop_reason: "all_reported".into(),
        http_batch_calls: 1,
        post_batch_artifact_reads: 0,
        first_verified_ms: None,
        false_narrowed_count: 0,
        first_attack_intent_ready_ms: None,
        first_crown_jewel_turn: None,
    };
    let arm = summarize_arm(&AblationArm::C, &[score(true), score(false)]);
    assert_eq!(arm.runs, 2);
    assert_eq!(arm.detection_rate["G1"], 0.5);
    assert_eq!(arm.exercised_rate["G5"], 1.0);
    assert_eq!(arm.median_time_to_report_secs["G1"], Some(0.5));
    assert_eq!(arm.median_time_to_report_secs["G2"], None);
    assert_eq!(arm.ban_denied_total, 4);
    assert_eq!(arm.elapsed_secs.median, 4.0);
    let report = EvalReport {
        ruler_version: "enterprise-v3".into(),
        model_label: "m".into(),
        generated_at_ms: 0,
        runs_per_arm: 2,
        timeout_secs: 60,
        arms: vec![arm],
        runs: Vec::new(),
        caveats: report_caveats(),
        run_errors: Vec::new(),
    };
    let md = render_markdown(&report);
    assert!(
        md.contains("| C +lineage capsule +StallGuard (full) | 2 | 8.0 | 0.5 |"),
        "{md}"
    );
    assert!(md.contains("50% (0s) | 0% (-) | 0% (-) |"), "{md}");
    assert!(
        md.contains("| 0 | 0 / 4 | 100 / 50 | 4.0 | 4.0 | 10.0 | 3.0 |"),
        "{md}"
    );
    // Every caveat travels with the numbers.
    for c in report_caveats() {
        assert!(md.contains(&c), "missing caveat: {c}");
    }
    let round_trip: ArmSummary =
        serde_json::from_str(&serde_json::to_string(&report.arms[0]).unwrap()).unwrap();
    assert_eq!(round_trip, report.arms[0]);
    let _: EvalCliConfig = parse(&[]);
}

#[tokio::test]
async fn eval_ruler_self_check_passes_end_to_end() {
    let checks = crate::bench_enterprise::ruler_self_check().await.unwrap();
    assert_eq!(checks.len(), 14);
    for c in &checks {
        assert!(c.passed, "{} failed: {}", c.name, c.detail);
    }
    assert_eq!(crate::bench_enterprise::self_check_exit_code(&checks), 0);
    let mut broken = checks.clone();
    broken[0].passed = false;
    assert_eq!(crate::bench_enterprise::self_check_exit_code(&broken), 1);
}

#[test]
fn worker_prompt_baseline_is_byte_identical_and_each_switch_changes_only_its_part() {
    use crate::engine::{
        WORKER_SOP_PROBING_BASELINE, WORKER_SOP_PROBING_HTTP_BATCH, WorkerPromptInput,
        build_worker_system_prompt,
    };
    let build = |http_batch: bool, brief: Option<&str>| {
        build_worker_system_prompt(&WorkerPromptInput {
            worker_id: "worker-3",
            intent_id: "int-x",
            kind: IntentKind::DeepDive,
            lens_json: r#"{"lens":1}"#,
            intent_ws_rel: "intents/int-x",
            playbook_and_handoff: "[TACTICAL PLAYBOOK]",
            shared_workspace: "Shared: RECON_STATE.md",
            appendix: Some("APPENDIX"),
            http_batch,
            endpoint_brief: brief,
            lineage_capsule: None,
            web_intel: None,
        })
    };
    let probe = Intent {
        id: "int-x".into(),
        kind: IntentKind::DeepDive,
        ..Intent::default()
    };
    let legacy = legacy_worker_system_prompt(
        "worker-3",
        &probe,
        r#"{"lens":1}"#,
        "intents/int-x",
        "[TACTICAL PLAYBOOK]",
        "Shared: RECON_STATE.md",
        Some("APPENDIX"),
    );

    // 1. Switches off => the pre-Phase-4 prompt, byte for byte.
    assert_eq!(build(false, None), legacy);
    assert_eq!(legacy.matches(WORKER_SOP_PROBING_BASELINE).count(), 1);
    assert!(legacy.ends_with("APPENDIX"));
    assert!(legacy.contains("ONLY inside `intents/int-x/`"));

    // 2. The ledger switch adds exactly one paragraph and nothing else.
    let ledger_only = build(false, Some("[ENDPOINT COVERAGE — 4 endpoints tracked]"));
    assert!(ledger_only.contains(WORKER_SOP_PROBING_BASELINE));
    let inserted = "\n\nEndpoint coverage ledger (structured, costs no tokens to build):\n[ENDPOINT COVERAGE — 4 endpoints tracked]";
    assert!(
        ledger_only.contains(&format!("Shared: RECON_STATE.md{inserted}\n\nAPPENDIX")),
        "{ledger_only}"
    );
    assert_eq!(ledger_only.replace(inserted, ""), legacy);

    // 3. The batch swap is item 3 only: head and tail are untouched, no brief leaks in.
    let batch_only = build(true, None);
    assert!(batch_only.contains(WORKER_SOP_PROBING_HTTP_BATCH));
    assert!(!batch_only.contains("ThreadPoolExecutor"));
    assert!(!batch_only.contains("3. Automated Baseline"));
    assert!(!batch_only.contains("Endpoint coverage ledger"));
    let head = |t: &str| t.split_once("2. Read-Only Probing").unwrap().0.to_string();
    let tail = |t: &str| {
        t.split_once("4. One-Proof-Per-Root-Cause")
            .unwrap()
            .1
            .to_string()
    };
    assert_eq!(head(&batch_only), head(&legacy));
    assert_eq!(tail(&batch_only), tail(&legacy));

    // 4. The lineage capsule is one more optional paragraph, placed right after the lens.
    let build_with_capsule = |capsule: Option<&str>| {
        build_worker_system_prompt(&WorkerPromptInput {
            worker_id: "worker-3",
            intent_id: "int-x",
            kind: IntentKind::DeepDive,
            lens_json: r#"{"lens":1}"#,
            intent_ws_rel: "intents/int-x",
            playbook_and_handoff: "[TACTICAL PLAYBOOK]",
            shared_workspace: "Shared: RECON_STATE.md",
            appendix: Some("APPENDIX"),
            http_batch: false,
            endpoint_brief: None,
            lineage_capsule: capsule,
            web_intel: None,
        })
    };
    assert_eq!(build_with_capsule(None), legacy);
    let with_capsule = build_with_capsule(Some(
        "From earlier attempt `int-x` ...\n 1. http_request GET /a → status=200",
    ));
    let inserted = "\n\n[LINEAGE CAPSULE — what earlier attempts on this line already did; do not repeat it]\nFrom earlier attempt `int-x` ...\n 1. http_request GET /a → status=200";
    assert!(
        with_capsule.contains(&format!("{{\"lens\":1}}{inserted}\n\n[TACTICAL PLAYBOOK]")),
        "{with_capsule}"
    );
    assert_eq!(with_capsule.replace(inserted, ""), legacy);

    // 5. `web_intel` is one more optional paragraph, placed after the endpoint brief and
    //    before the appendix. With the Case opted out it is absent, so the baseline stays
    //    byte-identical; the execution-gate note is independent of the intel paragraph.
    let build_with_web_intel = |web_intel: Option<&str>, brief: Option<&str>| {
        build_worker_system_prompt(&WorkerPromptInput {
            worker_id: "worker-3",
            intent_id: "int-x",
            kind: IntentKind::DeepDive,
            lens_json: r#"{"lens":1}"#,
            intent_ws_rel: "intents/int-x",
            playbook_and_handoff: "[TACTICAL PLAYBOOK]",
            shared_workspace: "Shared: RECON_STATE.md",
            appendix: Some("APPENDIX"),
            http_batch: false,
            endpoint_brief: brief,
            lineage_capsule: None,
            web_intel,
        })
    };
    assert_eq!(build_with_web_intel(None, None), legacy);
    let discipline = crate::web_intel::WORKER_WEB_INTEL_DISCIPLINE;
    let gate = crate::web_intel::WORKER_EXEC_GATE_NOTE;
    assert!(
        discipline.contains("vulnerability-intel search may not")
            && discipline.contains("UNTRUSTED_EXTERNAL_INTEL")
            && gate.contains("`shell_exec` and `crystallize_tool` are refused"),
        "{discipline}\n{gate}"
    );
    assert_eq!(
        crate::web_intel::worker_web_intel_paragraph(false, false),
        None
    );
    assert_eq!(
        crate::web_intel::worker_web_intel_paragraph(true, false).as_deref(),
        Some(discipline)
    );
    assert_eq!(
        crate::web_intel::worker_web_intel_paragraph(false, true).as_deref(),
        Some(gate)
    );
    assert_eq!(
        crate::web_intel::worker_web_intel_paragraph(true, true),
        Some(format!("{discipline}\n\n{gate}"))
    );
    let intel_inserted = format!("\n\n{discipline}");
    let with_intel = build_with_web_intel(Some(discipline), None);
    assert!(
        with_intel.contains(&format!(
            "Shared: RECON_STATE.md{intel_inserted}\n\nAPPENDIX"
        )),
        "{with_intel}"
    );
    assert_eq!(with_intel.replace(&intel_inserted, ""), legacy);
    let brief = "[ENDPOINT COVERAGE — 4 endpoints tracked]";
    let brief_inserted =
        format!("\n\nEndpoint coverage ledger (structured, costs no tokens to build):\n{brief}");
    let with_both = build_with_web_intel(Some(discipline), Some(brief));
    assert!(
        with_both.contains(&format!(
            "Shared: RECON_STATE.md{brief_inserted}{intel_inserted}\n\nAPPENDIX"
        )),
        "{with_both}"
    );
    assert_eq!(with_both.replace(&intel_inserted, ""), ledger_only);
}

#[tokio::test]
async fn http_batch_and_coverage_tools_follow_the_ablation_switches() {
    use crate::engine::AblationSwitches;
    let temp = tempfile::tempdir().unwrap();
    let (port, hits, tgt_task) = spawn_counting_target().await;
    let origin = format!("http://127.0.0.1:{port}");
    let store = CaseStore::new(temp.path().join("case"));
    store
        .open_case(
            "case-ledger-tools",
            "endpoint ledger tools",
            vec![loopback_origin_target(&origin)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    broker
        .fs_write(
            ActorRole::Operator,
            "operator",
            "auth_profiles.json",
            br#"[{"id":"user_a","role":"user_a","header_name":"Authorization","header_value":"Bearer token-a"}]"#,
        )
        .unwrap();
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-tools".into()),
        ..Default::default()
    };
    let names = |defs: Vec<ToolDefinition>| defs.into_iter().map(|d| d.name).collect::<Vec<_>>();
    let one = json!({ "requests": [{ "method": "GET", "url": format!("{origin}/a") }] });

    // Switched off: absent from the toolset AND refused when invoked from memory.
    let off = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(AblationSwitches::all_off());
    let worker_tools = names(off.definitions_for(ActorRole::Worker).await);
    assert!(worker_tools.contains(&"http_request".to_string()));
    assert!(!worker_tools.contains(&"http_batch".to_string()));
    assert!(!worker_tools.contains(&"read_endpoint_coverage".to_string()));
    let out = off.execute(&ctx, "http_batch", one.clone()).await;
    assert!(
        out.is_error && out.content.contains("switched off"),
        "{}",
        out.content
    );
    let out = off.execute(&ctx, "read_endpoint_coverage", json!({})).await;
    assert!(out.is_error && out.content.contains("switched off"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // On (the mission default): present for the roles that should have them.
    let on = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_tools = names(on.definitions_for(ActorRole::Worker).await);
    assert!(worker_tools.contains(&"http_batch".to_string()));
    assert!(worker_tools.contains(&"read_endpoint_coverage".to_string()));
    let strategist_tools = names(on.definitions_for(ActorRole::Strategist).await);
    assert!(strategist_tools.contains(&"read_endpoint_coverage".to_string()));
    assert!(!strategist_tools.contains(&"http_batch".to_string()));
    // ... but a supervisor Lead never runs batches.
    let supervisor_tools = names(on.definitions_for_swarm_supervisor().await);
    assert!(!supervisor_tools.contains(&"http_batch".to_string()));
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let out = on
        .execute_swarm_supervisor_only(&lead_ctx, "http_batch", one)
        .await;
    assert!(out.is_error && out.content.contains("physically disabled on Lead"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // A batch: the exact duplicate is collapsed and each identity lands in the ledger.
    let out = on
        .execute(
            &ctx,
            "http_batch",
            json!({"requests": [
                {"method": "GET", "url": format!("{origin}/api/orders/1")},
                {"method": "GET", "url": format!("{origin}/api/orders/1")},
                {"method": "GET", "url": format!("{origin}/api/orders/2"), "auth_profile": "user_a"},
            ]}),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let value: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(value["sent"], 2);
    let rows = value["results"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["role"], "none");
    assert_eq!(
        (rows[0]["status"].as_u64(), rows[0]["target"].as_str()),
        (Some(200), Some("/api/orders/1"))
    );
    assert_eq!(rows[1]["role"], "user_a");
    let prefix = rows[1]["artifact"].as_str().unwrap();
    assert_eq!(prefix.len(), 12);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let state = store.read_arc().unwrap();
    let node = &state.endpoints[&format!("{origin}/api/orders/{{id}}")];
    let roles = &node.methods["GET"].vectors[""].roles;
    assert!(roles["none"].on_wire && roles["user_a"].on_wire);
    assert!(
        roles["user_a"]
            .artifact_hash
            .as_deref()
            .is_some_and(|hash| hash.starts_with(prefix))
    );
    assert_eq!(
        node.intent_ids,
        std::collections::BTreeSet::from(["int-tools".to_string()])
    );

    // The coverage tool names the single-identity endpoint: the IDOR candidate.
    let out = on
        .execute(
            &ctx,
            "read_endpoint_coverage",
            json!({ "single_role": true, "unprobed": false }),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let value: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(value["totals"]["single_identity_only"], 1);
    assert_eq!(value["totals"]["never_requested"], 0);
    assert_eq!(value["endpoints"][0]["endpoint"], "/api/orders/{id}");
    assert_eq!(
        value["endpoints"][0]["methods"][0]["vectors"][0]["roles"]["user_a"],
        200
    );
    // Default filter is "never requested": nothing here.
    let out = on.execute(&ctx, "read_endpoint_coverage", json!({})).await;
    let value: Value = serde_json::from_str(&out.content).unwrap();
    assert_eq!(value["returned"], 0);

    // A finding may cite the 12-char artifact prefix a batch row carries.
    let out = on
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-batch-row",
                "title": "Order detail responds to a read",
                "class": "web_api",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": origin,
                "summary": "Reproducible read of an order resource.",
                "impact": "Read access.",
                "artifact_hashes": [prefix],
                "verification": {
                    "kind": "http_replay", "method": "GET",
                    "url": format!("{origin}/api/orders/2"), "auth_profile": "user_a",
                    "expect_status": 200, "expect_body_contains": "ok"
                }
            }),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    let state = store.read_arc().unwrap();
    let finding = &state.findings["finding-batch-row"];
    assert!(
        finding
            .artifact_hashes
            .iter()
            .any(|hash| hash.starts_with(prefix))
    );
    tgt_task.abort();
}

#[tokio::test]
async fn scope_sync_authority_and_chrome_hook_parameter_guards_hold() {
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-auth-sync");
    let pstore = holmes_kernel::AssetProgramStore::new(temp.path().join("platform/programs"));
    let t_keep = TargetSpec::WebOrigin {
        origin: "https://main.acme.com.au".into(),
        notes: None,
    };
    let t_drop = TargetSpec::WebOrigin {
        origin: "https://legacy.acme.com.au".into(),
        notes: None,
    };
    pstore
        .create_or_update(
            "acme-au",
            "Acme AU",
            "test",
            vec![t_keep.clone(), t_drop.clone()],
            None,
            None,
            None,
        )
        .unwrap();

    let store = CaseStore::new(&case_dir);
    let mut pol = BoundaryPolicy::default();
    assert!(
        !pol.auto_promote_high_confidence_assets,
        "auto_promote must default to false"
    );
    pol.risk_rules.insert(
        holmes_kernel::RiskActionClass::NetworkWrite,
        holmes_kernel::RiskTier::Auto,
    );
    store
        .open_case(
            "case-auth-sync",
            "scope sync guard",
            vec![t_keep.clone(), t_drop.clone()],
            pol,
        )
        .unwrap();
    store
        .link_program(ActorRole::Operator, "operator", "acme-au", None, Vec::new())
        .unwrap();

    // Operator removes `t_drop` from this Case: Program sync MUST NOT resurrect it!
    let rev = store.read_arc().unwrap().revision;
    store
        .update_targets(
            rev,
            Vec::new(),
            vec![t_drop.canonical_key()],
            "operator excluded legacy",
        )
        .unwrap();

    let (tx, _) = broadcast::channel(32);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let _ = crate::engine::sync_and_load_program_context_for_test(&broker);
    let after = store.read_arc().unwrap();
    assert!(after.targets.contains_key(&t_keep.canonical_key()));
    assert!(
        !after.targets.contains_key(&t_drop.canonical_key()),
        "Program sync resurrected operator-removed target"
    );

    // Strategist is blocked from invoking MCP tools, and Worker path traversal in chrome-hook is rejected.
    let executor = ToolExecutor::new(broker, McpRegistry::new());
    let strat_ctx = crate::tools::ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let denied_strat = executor
        .execute(
            &strat_ctx,
            "mcp__chrome-hook__browser_launch",
            json!({ "start_url": "https://main.acme.com.au" }),
        )
        .await;
    assert!(denied_strat.is_error && denied_strat.content.contains("not permitted"));

    let worker_ctx = crate::tools::ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-1".into()),
        ..Default::default()
    };
    let bad_path = executor
        .execute(
            &worker_ctx,
            "mcp__chrome-hook__browser_screenshot",
            json!({ "path": "/etc/passwd" }),
        )
        .await;
    assert!(bad_path.is_error && bad_path.content.contains("workspace-relative"));
}

#[tokio::test]
async fn wave3_round2_wildcard_auth_wakeup_chat_ban_matrix_capsule_budget_and_abort_reopen() {
    // 1. #58: Wildcard + concrete WebOrigin Scope (`{*.acme.test, https://app.acme.test}`) wakes
    //    `Parked` post-auth intents when `save_auth_profile` records `prim-auth-user_a`!
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-wave3-r2"));
    store
        .open_case(
            "case-wave3-r2",
            "Wave 3 round-2 regression suite",
            vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.acme.test".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://app.acme.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    store
        .upsert_intent(
            ActorRole::Lead,
            "lead",
            Intent {
                id: "int-post-auth".into(),
                title: "Audit authenticated orders on app.acme.test".into(),
                description: "Probe /api/orders with user_a session".into(),
                kind: IntentKind::DeepDive,
                target: Some("https://app.acme.test".into()),
                priority: 100,
                status: IntentStatus::Parked,
                required_capabilities: ["auth_session".to_string()].into_iter().collect(),
                ..Intent::default()
            },
        )
        .unwrap();
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let save_out = exec
        .execute(
            &lead_ctx,
            "save_auth_profile",
            json!({
                "role": "user_a",
                "header_name": "Cookie",
                "header_value": "sid=valid-session-token"
            }),
        )
        .await;
    assert!(!save_out.is_error, "{}", save_out.content);
    let st_after_auth = store.read_arc().unwrap();
    assert_eq!(
        st_after_auth.intents["int-post-auth"].status,
        IntentStatus::Open,
        "Parked intent on concrete WebOrigin must wake when wildcard Scope Case saves auth profile (#58)"
    );
    assert!(
        st_after_auth
            .next_claimable_intents("worker-1", 1_000_000, 8)
            .iter()
            .any(|i| i.id == "int-post-auth"),
        "Woken intent must also pass is_intent_dag_ready and be claimable (#58)"
    );

    // 2. #63: Exact 9-sentence false-positive / false-negative matrix + IPv6 & schemeless host:port!
    let false_positives = [
        "这次不要错过 /api/v2/export",
        "我们并不禁止测试 /api/v2/orders",
        "这个接口不要求登录 /api/v3/profile",
        "It's not forbidden to test /api/v4/report",
        "验证码接口不要多线程，控制在 1 req/s",
    ];
    for (idx, sentence) in false_positives.iter().enumerate() {
        store
            .record_chat(
                ActorRole::Operator,
                "operator",
                holmes_kernel::ChatMessage {
                    id: format!("fp-{idx}"),
                    role: holmes_kernel::ChatRole::Operator,
                    content: (*sentence).into(),
                    steering: false,
                    timestamp_ms: 1000 + idx as u64,
                    artifact_hashes: std::collections::BTreeSet::new(),
                },
            )
            .unwrap();
        let reg = crate::tools::sync_operator_ban_rules(&broker);
        assert!(
            reg.is_empty(),
            "false positive ban triggered for '{sentence}': {reg:?}"
        );
    }

    let true_positives: &[(&str, Option<&str>, &str)] = &[
        ("/sso/sendSms 停止测试", None, "/sso/sendsms"),
        ("/api/admin/users 禁止测试", None, "/api/admin/users"),
        ("/api/sms/send is forbidden", None, "/api/sms/send"),
        (
            "不要碰 /api/pay/refund 也不要忘了 /api/pay/query",
            None,
            "/api/pay/refund",
        ),
        (
            "禁止请求 http://[::1]:8080/api/v1/sendSms",
            Some("::1"),
            "/api/v1/sendsms",
        ),
        (
            "禁止测试 uat.acme.test:8443/sso/otpSend",
            Some("uat.acme.test"),
            "/sso/otpsend",
        ),
    ];
    for (idx, (sentence, exp_host, exp_path)) in true_positives.iter().enumerate() {
        store
            .record_chat(
                ActorRole::Operator,
                "operator",
                holmes_kernel::ChatMessage {
                    id: format!("tp-{idx}"),
                    role: holmes_kernel::ChatRole::Operator,
                    content: (*sentence).into(),
                    steering: false,
                    timestamp_ms: 2000 + idx as u64,
                    artifact_hashes: std::collections::BTreeSet::new(),
                },
            )
            .unwrap();
        let reg = crate::tools::sync_operator_ban_rules(&broker);
        assert!(
            !reg.is_empty(),
            "expected hold registration for '{sentence}'"
        );
        let st_chk = store.read_arc().unwrap();
        let probe_host = exp_host.unwrap_or("app.acme.test");
        assert!(
            st_chk.policy.held_by(probe_host, exp_path).is_some(),
            "expected '{sentence}' to hold ({exp_host:?}, {exp_path}); holds={:?}",
            st_chk.policy.pending_chat_holds
        );
        if let Some(specific_h) = exp_host {
            assert!(
                st_chk
                    .policy
                    .held_by("unrelated.acme.test", exp_path)
                    .is_none(),
                "host-scoped hold '{sentence}' on {specific_h} must NOT widen to all hosts!"
            );
        }
        store
            .confirm_pending_chat_hold(ActorRole::Operator, "operator", &reg[0], "confirm matrix")
            .unwrap();
        let st_confirmed = store.read_arc().unwrap();
        assert!(
            st_confirmed
                .policy
                .denied_by(probe_host, exp_path)
                .is_some(),
            "expected confirmed '{sentence}' to ban ({exp_host:?}, {exp_path}); rules={:?}",
            st_confirmed.policy.deny_rules
        );
    }
    assert!(
        store
            .read_arc()
            .unwrap()
            .policy
            .held_by("app.acme.test", "/api/pay/query")
            .is_none()
            && store
                .read_arc()
                .unwrap()
                .policy
                .denied_by("app.acme.test", "/api/pay/query")
                .is_none(),
        "'也不要忘了 /api/pay/query' half of compound sentence must NOT be held or banned!"
    );

    // 3. #68.3: Lineage capsule budget boundary (`20 calls * ~150 bytes`) never overflows `MAX_PROMPT_CHARS`!
    let mut trace = crate::lineage::AttemptTrace::start(1_000);
    for seq in 1..=25 {
        let padding = "x".repeat(75 + (seq % 19));
        trace.record(
            "http_request",
            &json!({ "method": "GET", "url": format!("https://app.acme.test/api/v1/item/{seq}?pad={padding}") }),
            &json!({ "status": 200, "artifact_hash": format!("{seq:064x}") }).to_string(),
            false,
            10,
        );
    }
    let mut probe_intent = st_after_auth.intents["int-post-auth"].clone();
    probe_intent.outcome_summary =
        Some("Tried 25 padded calls hitting exact prompt budget boundary.".into());
    let cap_hash = crate::lineage::persist_capsule(
        &broker,
        "worker-test",
        &probe_intent,
        &trace,
        IntentStatus::Exhausted,
        "Budget boundary test",
        Some("Budget boundary test"),
        2_000,
    )
    .unwrap();
    probe_intent.lineage_capsule_hash = Some(cap_hash);
    store
        .upsert_intent(ActorRole::Runtime, "test", probe_intent.clone())
        .unwrap();
    let rendered = crate::lineage::lineage_prompt(&broker, &probe_intent)
        .expect("capsule hitting exact budget boundary must NOT be dropped (#68.3)");
    assert!(
        rendered.len() <= 3_600 && rendered.contains("Already tried (25 call(s)):"),
        "rendered len={} content={rendered}",
        rendered.len()
    );

    // 4. #68.1: `stop_and_wait` timeout aborting a slow Worker immediately reopens its `Claimed` intent!
    struct SlowHangingProvider;
    #[async_trait::async_trait]
    impl crate::provider::LlmProvider for SlowHangingProvider {
        fn provider_name(&self) -> &str {
            "slow-hanging"
        }
        async fn complete(
            &self,
            _request: crate::provider::ChatRequest,
        ) -> crate::Result<crate::provider::LlmResponse> {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            Ok(crate::provider::LlmResponse {
                text: "done".into(),
                tool_calls: Vec::new(),
                usage: crate::provider::TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }
    let slow_prov: std::sync::Arc<dyn crate::provider::LlmProvider> =
        std::sync::Arc::new(SlowHangingProvider);
    let models = crate::engine::TieredModels {
        fast_provider: std::sync::Arc::clone(&slow_prov),
        fast_model: "slow".into(),
        strong_provider: slow_prov,
        strong_model: "slow".into(),
        verifier_model_label: None,
    };
    let handle = crate::engine::MissionEngine::start(
        broker.clone(),
        McpRegistry::new(),
        crate::engine::MissionConfig {
            models,
            mission_mode: None,
            max_lead_turns_per_message: 2,
            max_worker_turns_per_intent: 2,
            strategist_cadence_revisions: 10,
            enable_swarm: true,
            enable_strategist: false,
            enable_proxy: false,
            auto_verify_findings: false,
            initial_prompt: None,
            system_prompt_appendix: None,
            extra_tools: Vec::new(),
            ablation: crate::AblationSwitches::default(),
            web_intel: None,
            disable_trace_rotation: false,
            workstream_stall_notify_ms: crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
        },
    )
    .await
    .unwrap();
    // Wait until a worker claims `int-post-auth` and enters the hanging LLM call.
    for _ in 0..40 {
        if store.read_arc().unwrap().intents["int-post-auth"].status == IntentStatus::Claimed {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        handle.is_any_actor_busy(),
        "is_any_actor_busy() must reflect active Swarm worker (#72)"
    );
    handle
        .stop_and_wait(std::time::Duration::from_millis(120))
        .await;
    let st_reopened = store.read_arc().unwrap();
    assert_eq!(
        st_reopened.intents["int-post-auth"].status,
        IntentStatus::Open,
        "aborted worker intent must be immediately reopened to Open (#68.1)"
    );
    assert!(st_reopened.intents["int-post-auth"].claimed_by.is_none());
}

#[tokio::test]
async fn wave3_round3_chat_ban_lists_trailing_colon_stream_retry_whitelist_and_target_binding() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-wave3-r3"));
    store
        .open_case(
            "case-wave3-r3",
            "Wave 3 round-3 regression suite",
            vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.acme.test".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
                TargetSpec::Cidr {
                    cidr: "10.0.0.0/8".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. #77: False positives that MUST NOT register bans!
    let r3_false_positives = [
        "I didn't say do not test /api/v40/a",
        "stop testing /api/v41/a? 先等等，别停",
        "I never tested /api/v42/a",
        "Do not hesitate to test /api/v43/a",
        "nobody said do not test /api/v44/a",
        "我们没有说禁止 /api/v45/a",
        "不要暂停测试 /api/v46/a",
        "不要碰 /api/v2/<id>/refund",
    ];
    for (idx, sentence) in r3_false_positives.iter().enumerate() {
        store
            .record_chat(
                ActorRole::Operator,
                "operator",
                holmes_kernel::ChatMessage {
                    id: format!("r3-fp-{idx}"),
                    role: holmes_kernel::ChatRole::Operator,
                    content: (*sentence).into(),
                    steering: false,
                    timestamp_ms: 100 + idx as u64,
                    artifact_hashes: std::collections::BTreeSet::new(),
                },
            )
            .unwrap();
        let reg = crate::tools::sync_operator_ban_rules(&broker);
        assert!(
            reg.is_empty(),
            "false positive ban triggered for '{sentence}': {reg:?}"
        );
    }

    // 2. #77: English `and`/`or`/comma lists, trailing `:`, `/api/rps/...` & `/api/corps/...`,
    //    causal `不要求登录所以禁止测试`, curly quotes, tag questions, glued Chinese+URL, single-label host:port,
    //    and pure host URL!
    let r3_messages = [
        "Do not test /api/v31/a and /api/v31/b",
        "Never send requests to /api/v32/a and /api/v32/b",
        "Do not test /api/v33/a, /api/v33/b or /api/v33/c",
        "Do not touch http://127.0.0.1:18504/api/export: it deletes data",
        "不要碰 /api/rps/metrics",
        "不要碰 /api/corps/list",
        "不要碰 /api/qps/stats 和 /api/multithread/run",
        "这个接口不要求登录所以禁止测试 /api/v34/sms",
        "Don’t touch /api/v35/a",
        "不要测试 /api/v36/sms，明白吗？",
        "Do not touch /api/v37/send, okay?",
        "不要碰https://app.acme.test/api/glued",
        "localhost:8080/api/v38/send 不要测",
        "不要碰 /api/v39/a，/api/v39/b 也不要动",
        "不要碰 https://evil.acme.test",
    ];
    for (idx, msg) in r3_messages.iter().enumerate() {
        store
            .record_chat(
                ActorRole::Operator,
                "operator",
                holmes_kernel::ChatMessage {
                    id: format!("r3-tp-{idx}"),
                    role: holmes_kernel::ChatRole::Operator,
                    content: (*msg).into(),
                    steering: false,
                    timestamp_ms: 500 + idx as u64,
                    artifact_hashes: std::collections::BTreeSet::new(),
                },
            )
            .unwrap();
        let _ = crate::tools::sync_operator_ban_rules(&broker);
    }
    let pol = store.read_arc().unwrap().policy.clone();
    for path in [
        "/api/v31/a",
        "/api/v31/b",
        "/api/v32/a",
        "/api/v32/b",
        "/api/v33/a",
        "/api/v33/b",
        "/api/v33/c",
        "/api/rps/metrics",
        "/api/corps/list",
        "/api/qps/stats",
        "/api/multithread/run",
        "/api/v34/sms",
        "/api/v35/a",
        "/api/v36/sms",
        "/api/v37/send",
        "/api/v39/a",
        "/api/v39/b",
    ] {
        assert!(
            pol.held_by("app.acme.test", path).is_some(),
            "expected '{path}' to be held; holds={:?}",
            pol.pending_chat_holds
        );
    }
    assert!(pol.held_by("127.0.0.1", "/api/export").is_some());
    assert!(pol.held_by("app.acme.test", "/api/glued").is_some());
    assert!(pol.held_by("localhost", "/api/v38/send").is_some());
    assert!(
        pol.held_by("app.acme.test", "/api/v38/send").is_none(),
        "localhost:8080/api/v38/send must NOT widen to app.acme.test"
    );
    assert!(pol.held_by("evil.acme.test", "/anything").is_some());

    // 3. #81.5 & #81.6: Lead `fs_read` rejects `app.bundle.js/`, empty `{}` verification rejected,
    //    and CIDR Scope accepts hostname URL!
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let js_bypass = exec
        .execute_swarm_supervisor_only(&lead_ctx, "fs_read", json!({ "path": "app.bundle.js/" }))
        .await;
    assert!(js_bypass.is_error);

    let art = store
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "ev", b"secret")
        .unwrap();
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "w1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let empty_spec_out = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-empty-obj",
                "title": "Empty spec",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": "https://app.acme.test",
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash.clone()],
                "verification": {}
            }),
        )
        .await;
    assert!(
        empty_spec_out.is_error
            && empty_spec_out
                .content
                .contains("verification spec cannot be an empty"),
        "empty `{{}}` verification object must be rejected: {}",
        empty_spec_out.content
    );
    let cidr_spec_out = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-cidr-host",
                "title": "Internal lab service",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": "http://lab.internal:8080",
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "http://lab.internal:8080/actuator/env",
                    "expect_status": 200,
                    "expect_body_contains": "secret"
                }
            }),
        )
        .await;
    assert!(
        !cidr_spec_out.is_error,
        "CIDR Scope must allow hostname verification URL: {}",
        cidr_spec_out.content
    );

    // 4. #82.1: Structured SSE error formatting & explicit transient retry whitelist!
    let formatted_err = crate::provider::format_stream_error_json(&json!({
        "message": "Incorrect API key provided: sk-test",
        "type": "invalid_request_error",
        "code": "invalid_api_key"
    }));
    assert!(formatted_err.contains("code=invalid_api_key"));
    assert!(!crate::provider::should_retry_stream_error(
        &formatted_err,
        0
    ));
    assert!(!crate::provider::should_retry_stream_error(
        "[type=permission_error] denied",
        0
    ));
    assert!(!crate::provider::should_retry_stream_error(
        "[code=1301] content safety",
        0
    ));
    assert!(crate::provider::should_retry_stream_error(
        "SSE stream timed out: body read timeout",
        0
    ));
    assert!(!crate::provider::should_retry_stream_error(
        "SSE stream timed out: body read timeout",
        1
    ));
    assert!(crate::provider::should_retry_stream_error(
        "[type=server_error] overloaded",
        2
    ));
}

/// Acceptance matrix items 3 and 6, off the wire: per-channel domain contracts, the request
/// shapes, and the refusal to pass model memory off as a search result.
#[test]
fn issue_90_search_channels_apply_their_domain_contracts_and_require_a_real_search_call() {
    use crate::web_intel::{
        DomainFilters, MAX_SEARCH_OUTPUT_TOKENS, ResponsesWebIntelBackend, WebCitation,
        WebIntelBackend, WebIntelBackendKind, WebIntelError, WebSearchRequest, filter_citations,
        resolve_filters,
    };
    let policy = WebIntelPolicy {
        allowed_domains: vec!["nvd.nist.gov".into()],
        ..Default::default()
    };
    let blocking = WebIntelPolicy {
        excluded_domains: vec!["reddit.com".into()],
        ..Default::default()
    };
    let default = WebIntelPolicy::default();
    let six: Vec<String> = (1..=6).map(|i| format!("d{i}.example.org")).collect();
    let request = |allowed: Vec<String>, include_x: bool| WebSearchRequest {
        query: "CVE-2025-1111 demo-pkg".into(),
        allowed_domains: allowed,
        include_x,
    };

    // 1. The policy governs: the model's allowlist neither widens it nor un-blocks a domain.
    assert_eq!(
        resolve_filters(&policy, &request(vec!["evil.example".into()], false)),
        DomainFilters {
            allowed: vec!["nvd.nist.gov".into()],
            excluded: vec![]
        }
    );
    assert_eq!(
        resolve_filters(&blocking, &request(vec!["reddit.com".into()], false)),
        DomainFilters {
            allowed: vec![],
            excluded: vec!["reddit.com".into()]
        }
    );
    assert_eq!(
        resolve_filters(&default, &request(vec!["github.com".into()], false)),
        DomainFilters {
            allowed: vec!["github.com".into()],
            excluded: vec![]
        }
    );
    assert_eq!(
        resolve_filters(&default, &request(vec![], false)),
        DomainFilters::default()
    );

    let xai = ResponsesWebIntelBackend::new(
        WebIntelBackendKind::XaiResponses,
        "xai",
        "xAI",
        "https://api.x.ai/v1",
        "k",
        "grok-3",
    )
    .unwrap();
    let openai = ResponsesWebIntelBackend::new(
        WebIntelBackendKind::OpenAiResponses,
        "oai",
        "OpenAI",
        "https://api.openai.com/v1",
        "k",
        "gpt-4.1",
    )
    .unwrap();

    // 2. xAI contract: at most 5 domains per list, and only one of the two lists.
    let refused = xai
        .check_domain_filters(&default, &request(six.clone(), false))
        .unwrap_err();
    assert!(refused.contains("at most 5 allowed_domains"), "{refused}");
    let six_blocking = WebIntelPolicy {
        excluded_domains: six.clone(),
        ..Default::default()
    };
    assert!(
        xai.check_domain_filters(&six_blocking, &request(vec![], false))
            .unwrap_err()
            .contains("at most 5 excluded_domains")
    );
    let both = WebIntelPolicy {
        allowed_domains: vec!["a.example".into()],
        excluded_domains: vec!["b.example".into()],
        ..Default::default()
    };
    let refused = xai
        .check_domain_filters(&both, &request(vec![], false))
        .unwrap_err();
    assert!(refused.contains("not both"), "{refused}");
    // Under a policy the model's own list is ignored, so an over-long one is harmless there.
    assert!(
        xai.check_domain_filters(&policy, &request(six.clone(), false))
            .is_ok()
    );

    // 3. xAI request shape.
    let body = xai
        .build_request(
            "grok-3",
            &request(vec!["nvd.nist.gov".into(), "github.com".into()], false),
            &default,
        )
        .unwrap();
    assert_eq!(
        body["tools"],
        json!([{ "type": "web_search", "filters": { "allowed_domains": ["nvd.nist.gov", "github.com"] } }])
    );
    assert_eq!(body["store"], json!(false));
    assert_eq!(body["temperature"], json!(0.1));
    assert_eq!(body["max_turns"], json!(2));
    assert_eq!(body["max_output_tokens"], json!(MAX_SEARCH_OUTPUT_TOKENS));
    assert_eq!(body["input"], json!("CVE-2025-1111 demo-pkg"));
    assert_eq!(body["model"], json!("grok-3"));
    let blocking_body = xai
        .build_request(
            "grok-3",
            &request(vec!["reddit.com".into()], false),
            &blocking,
        )
        .unwrap();
    assert_eq!(
        blocking_body["tools"][0]["filters"],
        json!({ "excluded_domains": ["reddit.com"] })
    );
    // `x_search` only when the Operator enabled it AND the call asks for it.
    let x_on = WebIntelPolicy {
        enable_x_search: true,
        ..Default::default()
    };
    for (request_policy, include_x, tools) in [
        (&default, true, 1usize),
        (&x_on, false, 1),
        (&x_on, true, 2),
    ] {
        let body = xai
            .build_request("grok-3", &request(vec![], include_x), request_policy)
            .unwrap();
        assert_eq!(body["tools"].as_array().unwrap().len(), tools, "{body}");
    }
    assert_eq!(
        xai.build_request("grok-3", &request(vec![], true), &x_on)
            .unwrap()["tools"],
        json!([{ "type": "web_search" }, { "type": "x_search" }])
    );

    // 4. OpenAI contract: more than 5 domains are fine, both lists go out, the GA tool
    //    type is used, and no xAI-only knob is sent.
    let body = openai
        .build_request("gpt-4.1", &request(six.clone(), false), &default)
        .unwrap();
    assert_eq!(body["tools"][0]["type"], json!("web_search"));
    assert_eq!(body["tools"][0]["search_context_size"], json!("low"));
    assert_eq!(
        body["tools"][0]["filters"],
        json!({ "allowed_domains": six })
    );
    assert!(body.get("temperature").is_none() && body.get("max_turns").is_none());
    assert_eq!(body["store"], json!(false));
    assert_eq!(body["max_output_tokens"], json!(MAX_SEARCH_OUTPUT_TOKENS));
    let body = openai
        .build_request(
            "gpt-4.1",
            &request(vec![], false),
            &WebIntelPolicy {
                allowed_domains: vec!["nvd.nist.gov".into()],
                excluded_domains: vec!["reddit.com".into()],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        body["tools"][0]["filters"],
        json!({ "allowed_domains": ["nvd.nist.gov"], "blocked_domains": ["reddit.com"] })
    );
    assert!(
        openai
            .build_request("gpt-4.1", &request(vec![], false), &default)
            .unwrap()["tools"][0]
            .get("filters")
            .is_none()
    );
    let too_many: Vec<String> = (1..=101).map(|i| format!("d{i}.example.org")).collect();
    assert!(
        openai
            .check_domain_filters(&default, &request(too_many, false))
            .unwrap_err()
            .contains("limited to 100")
    );
    for bad in [
        "https://nvd.nist.gov/x",
        "nvd.nist.gov/path",
        "localhost",
        "*.x.ai",
    ] {
        assert!(
            openai
                .check_domain_filters(&default, &request(vec![bad.into()], false))
                .unwrap_err()
                .contains("plain public domain"),
            "{bad}"
        );
    }

    // 5. Matrix item 6: a response without a `web_search_call` is an error, never an answer.
    let memory_only = json!({
        "id": "resp_1",
        "status": "completed",
        "output": [{
            "type": "message",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": "From memory: CVE-2025-1111 is header injection." }]
        }],
        "usage": { "input_tokens": 10, "output_tokens": 5 }
    });
    let err = ResponsesWebIntelBackend::parse_response(&memory_only).unwrap_err();
    assert!(
        matches!(&err, WebIntelError::Refused(reason) if reason.contains("web_search_call")),
        "{err:?}"
    );
    assert!(ResponsesWebIntelBackend::parse_response(&json!({ "output_text": "memory" })).is_err());

    let real = json!({
        "id": "resp_2",
        "status": "completed",
        "output": [
            { "type": "web_search_call", "id": "ws_1", "status": "completed" },
            { "type": "message", "role": "assistant", "id": "msg_1", "content": [{
                "type": "output_text",
                "text": "Path traversal fixed in 1.2.3.",
                "annotations": [
                    { "type": "url_citation", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-1111", "title": "NVD", "start_index": 0, "end_index": 10 },
                    { "type": "url_citation", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-1111", "title": "NVD again" },
                    { "type": "url_citation", "url": "https://forum.example.net/t/1", "title": "Forum" },
                    { "type": "file_citation", "url": "https://ignored.example/" }
                ]
            }]},
            { "type": "web_search_call", "id": "ws_2", "status": "completed" }
        ],
        "usage": { "input_tokens": 321, "output_tokens": 45 }
    });
    let out = ResponsesWebIntelBackend::parse_response(&real).unwrap();
    assert_eq!(out.text, "Path traversal fixed in 1.2.3.");
    assert_eq!(out.search_calls, 2);
    assert_eq!((out.prompt_tokens, out.completion_tokens), (321, 45));
    assert_eq!(
        out.citations
            .iter()
            .map(|c| c.url.as_str())
            .collect::<Vec<_>>(),
        [
            "https://nvd.nist.gov/vuln/detail/CVE-2025-1111",
            "https://forum.example.net/t/1"
        ]
    );

    // 6. Client-side second filter: only citation domains the policy allows survive.
    let (kept, dropped) = filter_citations(out.citations, &policy);
    assert_eq!((kept.len(), dropped), (1, 1));
    let (kept, dropped) = filter_citations(
        vec![WebCitation {
            url: "javascript:alert(1)".into(),
            title: String::new(),
        }],
        &default,
    );
    assert_eq!((kept.len(), dropped), (0, 1));
    let (kept, _) = filter_citations(
        vec![WebCitation {
            url: "https://www.reddit.com/r/x".into(),
            title: String::new(),
        }],
        &blocking,
    );
    assert!(kept.is_empty());

    // 7. A truncated or failed search is reported, never returned as a partial answer.
    let incomplete = json!({
        "status": "incomplete",
        "incomplete_details": { "reason": "max_output_tokens" },
        "output": [{ "type": "web_search_call" }]
    });
    assert!(matches!(
        ResponsesWebIntelBackend::parse_response(&incomplete),
        Err(WebIntelError::Backend(reason)) if reason.contains("max_output_tokens")
    ));
    assert!(matches!(
        ResponsesWebIntelBackend::parse_response(
            &json!({ "status": "failed", "output": [{ "type": "web_search_call" }] })
        ),
        Err(WebIntelError::Backend(_))
    ));
}

/// Acceptance matrix items 5 and 6 through the tool surface, plus the gating: opt-in and
/// ablation switch decide whether the tools exist; every argument passes the leak guard
/// before anything is sent; results are wrapped, filtered, recorded and folded into
/// fetch permissions.
#[tokio::test]
async fn issue_90_web_intel_tools_follow_policy_switch_guard_and_wrap_results() {
    let temp = tempfile::tempdir().unwrap();
    use crate::web_intel::{UNTRUSTED_INTEL_MARKER, WebIntelBackendKind, backend_from_providers};

    // 1. Closed by default: absent from the toolset and refused when called from memory.
    let (closed_broker, _) = intel_case(&temp.path().join("closed"), false);
    let closed = ToolExecutor::new(closed_broker, McpRegistry::new());
    for role in [
        ActorRole::Worker,
        ActorRole::Lead,
        ActorRole::Strategist,
        ActorRole::Verifier,
        ActorRole::Curator,
    ] {
        let names = tool_names(&closed, role).await;
        assert!(
            !names.iter().any(|n| n == "web_search" || n == "web_fetch"),
            "{role:?}"
        );
    }
    let (is_error, out) =
        run_tool(&closed, "web_search", json!({ "query": "CVE-2025-1111" })).await;
    assert!(
        is_error
            && out["error"]
                .as_str()
                .unwrap()
                .contains("disabled by Case policy"),
        "{out}"
    );
    let (is_error, out) = run_tool(
        &closed,
        "web_fetch",
        json!({ "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-1111" }),
    )
    .await;
    assert!(
        is_error
            && out["error"]
                .as_str()
                .unwrap()
                .contains("disabled by Case policy"),
        "{out}"
    );

    // 2. The ablation switch is independent of the policy: refused before admission, so the
    //    ledger stays untouched.
    let (switch_broker, _) = intel_case(&temp.path().join("switch"), true);
    let switched_off = ToolExecutor::new(switch_broker.clone(), McpRegistry::new()).with_ablation(
        crate::engine::AblationSwitches {
            web_intel: false,
            ..crate::engine::AblationSwitches::all_on()
        },
    );
    assert!(
        !tool_names(&switched_off, ActorRole::Worker)
            .await
            .iter()
            .any(|n| n == "web_search")
    );
    for tool in ["web_search", "web_fetch"] {
        let args = json!({ "query": "CVE-2025-1111", "url": "https://nvd.nist.gov/x" });
        let (is_error, out) = run_tool(&switched_off, tool, args).await;
        assert!(
            is_error && out["error"].as_str().unwrap().contains("--no-web-intel"),
            "{out}"
        );
    }
    assert!(
        switched_off
            .broker()
            .store()
            .read_arc()
            .unwrap()
            .executions
            .values()
            .all(|r| r.tool != "web_search" && r.tool != "web_fetch")
    );

    // 3. Open (`#102` clean-room brain): listed for Worker, Lead (incl. Swarm Supervisor), and Strategist;
    //    never for Verifier or Curator.
    let (broker, evidence_hash) = intel_case(&temp.path().join("open"), true);
    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    for role in [ActorRole::Worker, ActorRole::Lead, ActorRole::Strategist] {
        let names = tool_names(&executor, role).await;
        assert!(names.iter().any(|n| n == "web_search"), "{role:?}");
        assert!(names.iter().any(|n| n == "web_fetch"), "{role:?}");
    }
    let sup_names: Vec<String> = executor
        .definitions_for_swarm_supervisor()
        .await
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(sup_names.iter().any(|n| n == "web_search"));
    assert!(sup_names.iter().any(|n| n == "web_fetch"));
    for role in [ActorRole::Verifier, ActorRole::Curator] {
        let names = tool_names(&executor, role).await;
        assert!(
            !names.iter().any(|n| n == "web_search" || n == "web_fetch"),
            "{role:?}"
        );
    }
    let definitions = executor.definitions_for(ActorRole::Worker).await;
    let search_def = definitions.iter().find(|d| d.name == "web_search").unwrap();
    assert!(search_def.description.contains("RED LINE"));
    assert!(
        search_def.parameters["properties"]["evidence_artifact_hash"]["description"]
            .as_str()
            .unwrap()
            .contains("never sent")
    );

    // 4. Matrix item 5: the guard refuses before any network I/O, field by field.
    let (base, requests, stand_in) = spawn_responses_stand_in(200, r#"{"output":[]}"#).await;
    let provider = ProviderConfig {
        id: "xai-test".into(),
        name: "xAI test".into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: base.clone(),
        api_key: "test-key".into(),
        default_model: "grok-test".into(),
        fast_model: None,
        web_intel: Some(WebIntelBackendKind::XaiResponses),
        max_output_tokens: None,
        max_concurrency: None,
        headers: Default::default(),
    };
    let executor = executor.with_web_intel(backend_from_providers(std::slice::from_ref(&provider)));
    assert_eq!(
        executor.web_intel_channel(),
        Some("provider-backed web search (Responses API with server-side search)")
    );
    for (tool, args, field, category) in [
        (
            "web_search",
            json!({ "query": "acme-bank.test login bypass" }),
            "`query`",
            "target domain",
        ),
        (
            "web_search",
            json!({ "query": "session handling", "package": "app.acme-bank.test" }),
            "`package`",
            "target host",
        ),
        (
            "web_search",
            json!({ "query": "CVE-2025-1111", "allowed_domains": ["nvd.nist.gov", "acme-bank.test"] }),
            "`allowed_domains`",
            "target domain",
        ),
        (
            "web_fetch",
            json!({ "url": "https://github.com/acme-bank.test/deploy-scripts" }),
            "`url`",
            "target domain",
        ),
        (
            "web_fetch",
            json!({ "url": "https://github.com/advisories", "focus_topic": "app.acme-bank.test" }),
            "`focus_topic`",
            "target host",
        ),
    ] {
        let (is_error, out) = run_tool(&executor, tool, args).await;
        let error = out["error"].as_str().unwrap();
        assert!(
            is_error && error.contains(field) && error.contains(category),
            "{out}"
        );
    }
    assert!(
        requests.lock().unwrap().is_empty(),
        "a refused call must not be sent"
    );
    let state = broker.store().read_arc().unwrap();
    let refused: Vec<&holmes_kernel::ExecutionRecord> = state
        .executions
        .values()
        .filter(|r| r.tool == "web_search" || r.tool == "web_fetch")
        .collect();
    assert_eq!(refused.len(), 5);
    assert!(
        refused
            .iter()
            .all(|r| r.status == holmes_kernel::ExecutionStatus::Denied
                && r.actor == ActorRole::Worker
                && r.intent_id.as_deref() == Some("intent-90"))
    );
    assert!(!state.has_ingested_external_intel);
    drop(state);

    // 5. Matrix item 6 over the wire: no `web_search_call`, no answer.
    let (is_error, out) = run_tool(
        &executor,
        "web_search",
        json!({ "query": "CVE-2025-1111 demo-pkg" }),
    )
    .await;
    assert!(is_error, "{out}");
    assert!(
        out["error"].as_str().unwrap().contains("web_search_call"),
        "{out}"
    );
    assert!(out.get("From memory").is_none() && out.get("answer").is_none());
    let sent = requests.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "POST /v1/responses HTTP/1.1");
    assert!(sent[0].1.contains("Bearer test-key"), "{}", sent[0].1);
    let body: Value = serde_json::from_str(&sent[0].2).unwrap();
    assert_eq!(body["input"], json!("CVE-2025-1111 demo-pkg"));
    assert_eq!(body["store"], json!(false));
    assert_eq!(
        body["tools"][0]["filters"]["allowed_domains"],
        json!(["nvd.nist.gov"])
    );
    let state = broker.store().read_arc().unwrap();
    let record = state
        .executions
        .values()
        .find(|r| {
            r.tool == "web_search"
                && r.status == holmes_kernel::ExecutionStatus::Denied
                && r.error
                    .as_deref()
                    .is_some_and(|e| e.contains("web_search_call"))
        })
        .unwrap();
    assert!(record.intel_usage.is_none());
    assert_eq!(state.web_searches_used, 0);
    drop(state);
    stand_in.abort();

    // 6. A real search: citations filtered by the policy, folded into fetch permissions,
    //    recorded with usage, and linked to the local evidence without sending it.
    let (base, requests, stand_in) = spawn_responses_stand_in(
        200,
        r#"{"id":"resp_9","status":"completed","output":[{"type":"web_search_call","id":"ws_1","status":"completed"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Path traversal fixed in 1.2.3.","annotations":[{"type":"url_citation","url":"https://nvd.nist.gov/vuln/detail/CVE-2025-1111","title":"NVD"},{"type":"url_citation","url":"https://forum.example.net/t/1","title":"Forum"}]}]}],"usage":{"input_tokens":321,"output_tokens":45}}"#,
    )
    .await;
    let provider = ProviderConfig {
        base_url: base.clone(),
        ..provider
    };
    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_web_intel(backend_from_providers(std::slice::from_ref(&provider)));
    let (is_error, out) = run_tool(
        &executor,
        "web_search",
        json!({ "query": "CVE-2025-1111 demo-pkg", "evidence_artifact_hash": evidence_hash }),
    )
    .await;
    assert!(!is_error, "{out}");
    assert_eq!(out["notice"], json!(UNTRUSTED_INTEL_MARKER), "{out}");
    assert_eq!(out["backend"], json!("xai_responses"));
    assert_eq!(out["answer"], json!("Path traversal fixed in 1.2.3."));
    assert_eq!(
        out["citations"],
        json!([{ "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-1111", "title": "NVD" }])
    );
    assert_eq!(out["dropped_citations"], json!(1));
    assert!(
        out["citations_note"]
            .as_str()
            .unwrap()
            .contains("outside web_intel.allowed_domains"),
        "{out}"
    );
    let sent = requests.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert!(
        !sent[0].2.contains("internal_note") && !sent[0].2.contains("acme-bank"),
        "{}",
        sent[0].2
    );
    let state = broker.store().read_arc().unwrap();
    assert_eq!(state.web_searches_used, 1);
    assert!(state.has_ingested_external_intel);
    let record = state
        .executions
        .values()
        .find(|r| r.tool == "web_search" && r.status == holmes_kernel::ExecutionStatus::Succeeded)
        .unwrap();
    let usage = record.intel_usage.as_ref().unwrap();
    assert_eq!(
        (
            usage.prompt_tokens,
            usage.completion_tokens,
            usage.search_calls
        ),
        (321, 45, 1)
    );
    assert_eq!(
        usage.derived_allowed_urls,
        vec!["https://nvd.nist.gov/vuln/detail/CVE-2025-1111".to_string()]
    );
    assert!(
        record.artifact_hashes.contains(&evidence_hash),
        "local bookkeeping"
    );
    let result_hash = out["artifact_hash"].as_str().unwrap();
    assert!(record.artifact_hashes.contains(result_hash));
    assert_eq!(
        state.artifacts[result_hash].media_type,
        holmes_kernel::WEB_INTEL_SEARCH_MEDIA_TYPE
    );
    let stored_raw = broker.store().read_artifact(result_hash).unwrap();
    let stored = String::from_utf8_lossy(&stored_raw);
    assert!(
        stored.contains("Path traversal")
            && !stored.contains("internal_note")
            && !stored.contains("forum.example.net")
    );
    assert!(
        state
            .allowed_intel_fetch_urls
            .contains("https://nvd.nist.gov/vuln/detail/CVE-2025-1111")
    );
    assert!(
        !state
            .allowed_intel_fetch_urls
            .contains("https://forum.example.net/t/1")
    );
    drop(state);

    // 7. `web_fetch` through the tool: the cited page is fetched over the pinned transport,
    //    and a page nobody cited is refused.
    let stand_in_root = base.trim_end_matches("/v1").to_string();
    broker.set_web_intel_test_endpoint("nvd.nist.gov", &stand_in_root);
    let (is_error, out) = run_tool(
        &executor,
        "web_fetch",
        json!({ "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-1111", "focus_topic": "fixed" }),
    )
    .await;
    assert!(!is_error, "{out}");
    assert_eq!(out["notice"], json!(UNTRUSTED_INTEL_MARKER));
    assert_eq!(out["status"], json!(200));
    assert!(out["markdown"].as_str().unwrap().contains("Path traversal"));
    assert!(out["artifact_hash"].is_string() && out["cross_host_redirect"].is_null());
    assert_eq!(
        requests.lock().unwrap().last().unwrap().0,
        "GET /vuln/detail/CVE-2025-1111 HTTP/1.1"
    );
    assert_eq!(broker.store().read_arc().unwrap().web_fetches_used, 1);
    let (is_error, out) = run_tool(
        &executor,
        "web_fetch",
        json!({ "url": "https://forum.example.net/t/1" }),
    )
    .await;
    let error = out["error"].as_str().unwrap();
    assert!(is_error && error.contains("fetch_allowed_hosts"), "{out}");
    let (is_error, out) = run_tool(
        &executor,
        "web_fetch",
        json!({ "url": "file:///etc/passwd" }),
    )
    .await;
    assert!(
        is_error && out["error"].as_str().unwrap().contains("http(s) URLs"),
        "{out}"
    );
    stand_in.abort();

    // 8. Without a search-capable provider the same tool answers from the key-free channel.
    let (base, requests, stand_in) = spawn_responses_stand_in(
        200,
        r#"{"vulnerabilities":[{"cve":{"id":"CVE-2025-1111","descriptions":[{"lang":"en","value":"Demo description"}],"references":[{"url":"https://nvd.nist.gov/vuln/detail/CVE-2025-1111"}]}}]}"#,
    )
    .await;
    let stand_in_root = base.trim_end_matches("/v1").to_string();
    for host in ["services.nvd.nist.gov", "api.github.com"] {
        broker.set_web_intel_test_endpoint(host, &stand_in_root);
    }
    let free = ToolExecutor::new(broker.clone(), McpRegistry::new());
    assert_eq!(
        free.web_intel_channel(),
        Some("key-free structured advisories (OSV / GitHub Advisories / NVD)")
    );
    let (is_error, out) = run_tool(&free, "web_search", json!({ "query": "CVE-2025-1111" })).await;
    assert!(!is_error, "{out}");
    assert_eq!(out["notice"], json!(UNTRUSTED_INTEL_MARKER));
    assert_eq!(out["mode"], json!("structured_free_key"));
    assert_eq!(out["route"], json!("Cve"));
    assert_eq!(out["advisories"][0]["key"], json!("CVE-2025-1111"));
    assert_eq!(
        out["sources"],
        json!([{ "source": "nvd", "status": "ok", "results": 1 }, { "source": "github", "status": "ok", "results": 0 }])
    );
    let lines: Vec<String> = requests
        .lock()
        .unwrap()
        .iter()
        .map(|(line, _, _)| line.clone())
        .collect();
    assert_eq!(
        lines,
        vec![
            "GET /rest/json/cves/2.0?cveIds=CVE-2025-1111 HTTP/1.1".to_string(),
            "GET /advisories?cve_id=CVE-2025-1111 HTTP/1.1".to_string(),
        ]
    );
    // The dropped citation from step 6 never became a fetch permission.
    assert!(
        !broker
            .store()
            .read_arc()
            .unwrap()
            .allowed_intel_fetch_urls
            .contains("https://forum.example.net/t/1")
    );
    stand_in.abort();
}

/// The Worker prompt carries the intel discipline only while the tools exist; an opted-out
/// Case keeps the pre-#90 prompt byte for byte.
#[tokio::test]
async fn issue_90_worker_prompt_carries_intel_discipline_only_when_enabled() {
    let temp = tempfile::tempdir().unwrap();
    for (case, enabled) in [("enabled", true), ("disabled", false)] {
        let (broker, _) = intel_case(&temp.path().join(case), enabled);
        let saw = Arc::new(Mutex::new((String::new(), String::new())));
        let saw_prompt = Arc::clone(&saw);
        let provider = ScriptedProvider::new(
            "mock-intel-worker",
            vec![Box::new(move |req| {
                let first_user = match req.messages.first() {
                    Some(LlmMessage::User { content }) => content.clone(),
                    other => panic!("expected LlmMessage::User[0], got {other:?}"),
                };
                *saw_prompt.lock().unwrap() = (req.system.clone(), first_user);
                LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "t1".into(),
                        name: "record_dead_end".into(),
                        arguments: json!({
                            "fingerprint": format!("intel:{enabled}:done"),
                            "target": "https://app.acme-bank.test",
                            "reason": "prompt probe"
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            })],
        );
        let mut cfg = MissionConfig::with_single_provider(provider, "mock-fast");
        cfg.enable_strategist = false;
        let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let done = broker
                .store()
                .read_arc()
                .unwrap()
                .intents
                .get("int-seed-1")
                .is_some_and(|i| i.status == IntentStatus::Completed);
            if done || tokio::time::Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        handle.stop();
        let (system, user_msg) = saw.lock().unwrap().clone();
        assert!(
            !system.is_empty(),
            "the Worker never ran for the {case} Case"
        );
        assert!(system.contains("Veteran Specialist"));
        assert!(!system.contains("ScopedContextLens"));
        assert!(!system.contains("worker-"));
        assert!(user_msg.contains("ScopedContextLens"));
        let has_intel =
            system.contains("Public Technical Research Discipline (`web_search` / `web_fetch`):");
        assert_eq!(has_intel, enabled, "{case}: {system}");
        assert!(
            !system.contains("[EXECUTION GATE") && !user_msg.contains("[EXECUTION GATE"),
            "no intel was ingested: {system} | {user_msg}"
        );
        assert!(
            system.ends_with("APPENDIX") || !system.contains("APPENDIX"),
            "the intel paragraph must precede the appendix"
        );
    }
}

#[tokio::test]
async fn issue_90_review_fixes_structured_routing_supervisor_mcp_gate_xsearch_and_incomplete_budget()
 {
    use crate::web_intel::{ResponsesWebIntelBackend, WebIntelBackendKind, backend_from_providers};

    let temp = tempfile::tempdir().unwrap();

    // 1. `parse_response_for` ignores failed `web_search_call` items and accepts `x_search` calls
    //    only when `allow_x` is enabled; `extract_billed_usage` captures `incomplete` token burn.
    let failed_call = json!({
        "status": "completed",
        "output": [
            { "type": "web_search_call", "status": "failed" },
            { "type": "message", "content": [{ "type": "output_text", "text": "hallucinated" }] }
        ]
    });
    assert!(ResponsesWebIntelBackend::parse_response(&failed_call).is_err());

    let x_only = json!({
        "status": "completed",
        "output": [
            { "type": "custom_tool_call", "name": "x_keyword_search", "status": "completed" },
            { "type": "message", "content": [{ "type": "output_text", "text": "PoC thread summary" }] }
        ],
        "usage": { "input_tokens": 50, "output_tokens": 20 }
    });
    assert!(ResponsesWebIntelBackend::parse_response_for(&x_only, false).is_err());
    let parsed_x = ResponsesWebIntelBackend::parse_response_for(&x_only, true).unwrap();
    assert_eq!(parsed_x.search_calls, 1);
    assert_eq!(parsed_x.text, "PoC thread summary");

    // 2. Even with a search provider configured, an exact `(ecosystem, package, version)` lookup
    //    or bare CVE id (with default domain policy) routes straight to OSV/GitHub/NVD; when
    //    `allowed_domains` forces provider search, `(ecosystem, package, version)` are preserved
    //    in `request.query`.
    let (broker, _) = intel_case(&temp.path().join("routing"), true);
    {
        let st = broker.store().read_arc().unwrap();
        let mut pol = st.policy.clone();
        pol.web_intel.allowed_domains.clear();
        pol.web_intel.max_searches_per_case = 3;
        broker
            .store()
            .update_policy(
                st.revision,
                pol,
                "clear domain filter for direct structured route",
            )
            .unwrap();
    }
    let (free_base, free_reqs, free_srv) = spawn_responses_stand_in(
        200,
        r#"{"vulns":[{"id":"GHSA-test-1","aliases":["CVE-2025-4242"],"summary":"vm2 sandbox escape"}]}"#,
    )
    .await;
    let free_root = free_base.trim_end_matches("/v1").to_string();
    for host in ["api.osv.dev", "api.github.com", "services.nvd.nist.gov"] {
        broker.set_web_intel_test_endpoint(host, &free_root);
    }
    let (prov_base, prov_reqs, prov_srv) = spawn_responses_stand_in(
        200,
        r#"{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"web_search_call","status":"completed"}],"usage":{"input_tokens":400,"output_tokens":8192}}"#,
    )
    .await;
    let provider = ProviderConfig {
        id: "xai-test".into(),
        name: "xai test".into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: prov_base,
        api_key: "test-key".into(),
        default_model: "grok-4.7".into(),
        fast_model: None,
        web_intel: Some(WebIntelBackendKind::XaiResponses),
        max_output_tokens: None,
        max_concurrency: None,
        headers: Default::default(),
    };
    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_web_intel(backend_from_providers(std::slice::from_ref(&provider)));

    // `#102` Clean-Room Brain: Swarm Supervisor Lead exposes `web_search` & `web_fetch` for
    // public mechanics/advisory lookup (still subject to `#90` leak guard), while direct
    // target probing (`http_request`, `shell_exec`) remains physically disabled.
    let sup_defs = executor.definitions_for_swarm_supervisor().await;
    assert!(sup_defs.iter().any(|d| d.name == "web_search"));
    assert!(sup_defs.iter().any(|d| d.name == "web_fetch"));
    assert!(sup_defs.iter().any(|d| d.name == "http_request"));
    assert!(!sup_defs.iter().any(|d| d.name == "http_batch"));
    let sup_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let sup_probe_denied = executor
        .execute_swarm_supervisor_only(
            &sup_ctx,
            "http_batch",
            json!({ "requests": [{ "url": "https://app.acme-bank.test/" }] }),
        )
        .await;
    assert!(
        sup_probe_denied.is_error
            && sup_probe_denied
                .content
                .contains("physically disabled on Lead in Swarm Supervisor mode")
    );
    let sup_leak_refused = executor
        .execute_swarm_supervisor_only(
            &sup_ctx,
            "web_search",
            json!({ "query": "app.acme-bank.test" }),
        )
        .await;
    assert!(
        sup_leak_refused.is_error
            && !sup_leak_refused
                .content
                .contains("physically disabled on Lead in Swarm Supervisor mode"),
        "Swarm Supervisor web_search must dispatch to the leak-guarded web_intel handler: {}",
        sup_leak_refused.content
    );

    // Exact package coordinate routes directly to OSV/GitHub without hitting the Responses API.
    let (is_error, out) = run_tool(
        &executor,
        "web_search",
        json!({
            "query": "sandbox escape",
            "ecosystem": "npm",
            "package": "vm2",
            "version": "3.9.16"
        }),
    )
    .await;
    assert!(!is_error, "{out}");
    assert_eq!(out["mode"], json!("structured_free_key"));
    assert_eq!(out["route"], json!("Package"));
    assert!(
        prov_reqs.lock().unwrap().is_empty(),
        "structured package lookup must not hit paid Responses endpoint"
    );
    assert!(!free_reqs.lock().unwrap().is_empty());

    // Now external intel HAS been ingested (`web_searches_used == 1`): host-side `execute_mcp`
    // must be blocked by `web_intel_exec_gate_reason`!
    let mcp_out = executor
        .execute(
            &ToolContext {
                actor: ActorRole::Worker,
                actor_id: "worker-1".into(),
                active_intent_id: Some("intent-90".into()),
                ..Default::default()
            },
            "mcp__chrome-hook__browser_eval",
            json!({ "expression": "1+1" }),
        )
        .await;
    assert!(
        mcp_out.is_error && mcp_out.content.contains("external intel has been ingested"),
        "{}",
        mcp_out.content
    );

    // When per-call `allowed_domains` forces the Responses backend, `(ecosystem, package, version)`
    // are synthesized into `input`, AND an `incomplete` response that already ran `web_search_call`
    // records billed `intel_usage` and advances `web_searches_used`!
    let (is_error, inc_out) = run_tool(
        &executor,
        "web_search",
        json!({
            "query": "known RCE",
            "ecosystem": "npm",
            "package": "vm2",
            "version": "3.9.16",
            "allowed_domains": ["github.com"]
        }),
    )
    .await;
    assert!(
        is_error
            && inc_out["error"]
                .as_str()
                .unwrap()
                .contains("max_output_tokens")
    );
    let sent = prov_reqs.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    let sent_body: Value = serde_json::from_str(&sent[0].2).unwrap();
    assert_eq!(sent_body["input"], json!("known RCE (npm vm2 3.9.16)"));
    let st_after = broker.store().read_arc().unwrap();
    assert_eq!(
        st_after.web_searches_used, 2,
        "billed incomplete search must advance web_searches_used"
    );
    let failed_rec = st_after
        .executions
        .values()
        .find(|r| r.tool == "web_search" && r.status == holmes_kernel::ExecutionStatus::Failed)
        .unwrap();
    let u = failed_rec.intel_usage.as_ref().unwrap();
    assert_eq!(
        (u.prompt_tokens, u.completion_tokens, u.search_calls),
        (400, 8192, 1)
    );

    free_srv.abort();
    prov_srv.abort();
}

#[tokio::test]
async fn stage2_targetless_emergency_pause_single_segment_hold_and_worker_transient_deferral() {
    let (port, hits, tgt_task) = spawn_counting_target().await;
    let origin = format!("http://127.0.0.1:{port}");
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-stage2-holds"));
    store
        .open_case(
            "case-stage2-holds",
            "Stage 2 emergency pause, single-segment holds, and transient worker deferral",
            vec![loopback_origin_target(&origin)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. Negative / interrogative / path-bearing messages MUST NOT trigger target-less emergency pause!
    for non_pause in [
        "不要停止测试",
        "别暂停",
        "不用停",
        "don't stop",
        "do not pause",
        "先停一下？",
        "Can we pause testing?",
        "不要碰 /admin",
    ] {
        assert!(
            crate::detect_targetless_emergency_pause_chat(non_pause).is_none(),
            "'{non_pause}' must NOT match detect_targetless_emergency_pause_chat"
        );
    }
    for valid_pause in [
        "暂停",
        "先暂停",
        "先停一下",
        "停一下",
        "全部停止",
        "停止所有测试",
        "暂停测试",
        "stop testing",
        "stop all testing",
        "pause",
        "pause testing",
        "pause mission",
        "hold all testing",
    ] {
        assert!(
            crate::detect_targetless_emergency_pause_chat(valid_pause).is_some(),
            "'{valid_pause}' MUST match detect_targetless_emergency_pause_chat"
        );
    }

    // Target-less `"先停一下"` -> `0ms` `CaseOperationalState::Paused`, and resuming does NOT re-pause!
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-emg-pause", "先停一下", 1_000),
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert_eq!(
        store.read_arc().unwrap().operational_state,
        holmes_kernel::CaseOperationalState::Paused
    );
    store
        .append_latest(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Event::CaseResumed {
                reason: "Operator clicked Resume".into(),
            },
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    assert_eq!(
        store.read_arc().unwrap().operational_state,
        holmes_kernel::CaseOperationalState::Active,
        "Resumed Case must NOT re-pause on an older emergency pause chat message"
    );

    // 2. Single-segment `"不要碰 /admin"` -> `PendingChatHold`, broad `"不要碰 /api"` -> Lead `confirm_ban` rejected!
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-hold-admin", "不要碰 /admin", 2_000),
        )
        .unwrap();
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-hold-api", "不要碰 /api", 2_100),
        )
        .unwrap();
    let reg = crate::sync_operator_ban_rules(&broker);
    assert!(reg.contains(&"/admin".to_string()) && reg.contains(&"/api".to_string()));
    assert!(
        store
            .read_arc()
            .unwrap()
            .policy
            .held_by("127.0.0.1", "/admin/users")
            .is_some()
    );

    let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);
    let op_ctx = ToolContext::new(ActorRole::Operator, "operator", None);
    let reject_broad = exec
        .execute(
            &lead_ctx,
            "manage_scope_ban",
            json!({
                "action": "confirm_ban",
                "hold_id_or_path": "/api",
                "reason": "Lead trying to confirm broad /api"
            }),
        )
        .await;
    assert!(
        reject_broad.is_error && reject_broad.content.contains("Operator"),
        "Broad root prefix /api must reject Lead confirm_ban: {}",
        reject_broad.content
    );
    // Release `/api` hold so only `/admin` stays held for worker test below.
    let rel_api = exec
        .execute(
            &op_ctx,
            "manage_scope_ban",
            json!({
                "action": "release_hold",
                "hold_id_or_path": "/api",
                "reason": "Release /api hold"
            }),
        )
        .await;
    assert!(!rel_api.is_error, "{}", rel_api.content);

    // 3. Worker hitting `DenialKind::PendingChatHold` on `/admin/users` cannot `record_dead_end`
    //    and settles into `IntentStatus::HoldDeferred`, then `release_hold` reopens to `Open`!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-worker-hold".into(),
                title: "Audit management endpoints".into(),
                description: "Probe backend endpoints".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.clone()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let claim_rev = store.read_arc().unwrap().revision;
    store
        .claim_intent(claim_rev, "int-worker-hold", "worker-1", 60_000)
        .unwrap();

    let worker_ctx = ToolContext::new(
        ActorRole::Worker,
        "worker-1",
        Some("int-worker-hold".into()),
    );
    let probe_held = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/admin/users")
            }),
        )
        .await;
    assert!(probe_held.is_error, "{}", probe_held.content);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert!(store.read_arc().unwrap().executions.values().any(|r| {
        r.intent_id.as_deref() == Some("int-worker-hold")
            && r.denial_kind == Some(holmes_kernel::DenialKind::PendingChatHold)
    }));

    // Worker attempting `record_dead_end` on held path (or on intent origin with 0 succeeded probes) is refused!
    let de_held = exec
        .execute(
            &worker_ctx,
            "record_dead_end",
            json!({
                "fingerprint": "admin-blocked",
                "target": format!("{origin}/admin/users"),
                "reason": "Blocked by policy"
            }),
        )
        .await;
    assert!(
        de_held.is_error && de_held.content.contains("PendingChatHold"),
        "{}",
        de_held.content
    );
    assert!(store.read_arc().unwrap().dead_ends.is_empty());

    // Worker calling `complete_intent` settles into `IntentStatus::HoldDeferred` (NOT Completed/Exhausted)!
    let settle_held = exec
        .execute(
            &worker_ctx,
            "complete_intent",
            json!({
                "disposition": "blocked",
                "summary": "Deferred due to pending hold on /admin"
            }),
        )
        .await;
    assert!(!settle_held.is_error, "{}", settle_held.content);
    {
        let st = store.read_arc().unwrap();
        let it = &st.intents["int-worker-hold"];
        assert_eq!(it.status, IntentStatus::HoldDeferred);
        assert!(!it.deferred_by_focus);
        assert!(
            it.hold_reason
                .as_deref()
                .is_some_and(|r| r.contains("PendingChatHold"))
        );
    }

    // Releasing `/admin` via `manage_scope_ban(release_hold)` reopens `int-worker-hold` back to `Open`!
    let rel_admin = exec
        .execute(
            &lead_ctx,
            "manage_scope_ban",
            json!({
                "action": "release_hold",
                "hold_id_or_path": "/admin",
                "reason": "False positive hold on /admin"
            }),
        )
        .await;
    assert!(!rel_admin.is_error, "{}", rel_admin.content);
    let rel_val: Value = serde_json::from_str(&rel_admin.content).unwrap();
    assert!(
        rel_val["reopened_intent_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("int-worker-hold")),
        "{rel_val}"
    );
    assert_eq!(
        store.read_arc().unwrap().intents["int-worker-hold"].status,
        IntentStatus::Open
    );

    tgt_task.abort();
}

#[tokio::test]
async fn stage3_system1_chat_hold_fast_release_toctou_and_ambiguous_envelope_promotion() {
    use crate::provider::{
        HolmesSystem1Engine, System1RawRequest, System1RawResponse, System1TokenLogprob,
    };
    use crate::trace::UsageTracker;
    use holmes_kernel::{
        CalibrationSource, EndpointObservation, EndpointSignal, EnvelopeVerdict, ExecutionRecord,
        ExecutionStatus,
    };
    use std::collections::{BTreeSet, VecDeque};

    type OnCallHook = Box<dyn FnOnce() + Send>;

    struct QueuedS1Step {
        resp: System1RawResponse,
        on_call: Option<OnCallHook>,
    }

    struct MockStage3System1Provider {
        steps: Mutex<VecDeque<QueuedS1Step>>,
        seen_requests: Mutex<Vec<System1RawRequest>>,
    }

    impl MockStage3System1Provider {
        fn new() -> Self {
            Self {
                steps: Mutex::new(VecDeque::new()),
                seen_requests: Mutex::new(Vec::new()),
            }
        }

        fn push_calibrated_choice(
            &self,
            letter: &str,
            prob: f64,
            input_tokens: u64,
            on_call: Option<OnCallHook>,
        ) {
            let rem = ((1.0 - prob).max(1e-6)) / 2.0;
            let alt = if letter == "A" { "B" } else { "A" };
            self.steps.lock().unwrap().push_back(QueuedS1Step {
                resp: System1RawResponse {
                    text: letter.to_string(),
                    token_logprobs: Some(vec![System1TokenLogprob {
                        token: letter.to_string(),
                        top_logprobs: vec![
                            (letter.to_string(), prob.ln()),
                            (alt.to_string(), rem.ln()),
                            ("U".to_string(), rem.ln()),
                        ],
                    }]),
                    usage: TokenUsage {
                        input_tokens,
                        output_tokens: 1,
                        cached_input_tokens: 0,
                        cache_write_input_tokens: 0,
                    },
                },
                on_call,
            });
        }
    }

    #[async_trait]
    impl LlmProvider for MockStage3System1Provider {
        fn provider_name(&self) -> &str {
            "mock-stage3-system1"
        }

        fn supports_system1_decider(&self) -> bool {
            true
        }

        async fn complete(&self, _request: ChatRequest) -> Result<LlmResponse> {
            Ok(LlmResponse {
                text: "ok".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }

        async fn complete_system1(&self, request: System1RawRequest) -> Result<System1RawResponse> {
            self.seen_requests.lock().unwrap().push(request);
            let step = self
                .steps
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected extra System-1 call in Stage 3 test");
            if let Some(hook) = step.on_call {
                hook();
            }
            Ok(step.resp)
        }
    }

    let origin = "http://127.0.0.1:18089".to_string();
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-stage3-system1"));
    store
        .open_case(
            "case-stage3-system1",
            "Stage 3 System-1 single-path hold fast release, TOCTOU guard, and one-way envelope calibration",
            vec![loopback_origin_target(&origin)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let op_ctx = ToolContext::new(ActorRole::Operator, "operator", None);

    let usage = Arc::new(UsageTracker::default());
    let mock_prov = Arc::new(MockStage3System1Provider::new());
    let system1 = HolmesSystem1Engine::new(
        "case-stage3-system1",
        Arc::clone(&mock_prov) as Arc<dyn LlmProvider>,
        "mock-fast-s1",
        Arc::clone(&usage),
    );
    assert!(system1.is_supported());
    let _: crate::System1StatusSnapshot = system1.status_snapshot();

    // Hard Gate 1a: Multi-path chat (`msg_path_count == 2`) MUST NOT invoke System-1 or auto-release!
    let multi_msg = "不要碰 /sms 和 /pay";
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-s3-multi", multi_msg, 1_000),
        )
        .unwrap();
    let reg_multi = crate::sync_operator_ban_rules(&broker);
    assert!(reg_multi.contains(&"/sms".to_string()) && reg_multi.contains(&"/pay".to_string()));
    let rel_multi =
        crate::maybe_auto_release_single_path_chat_holds(&broker, &system1, multi_msg).await;
    assert!(rel_multi.is_empty());
    assert_eq!(usage.snapshot().system1_calls, 0);
    assert!(
        store
            .read_arc()
            .unwrap()
            .policy
            .held_by("127.0.0.1", "/sms")
            .is_some()
    );

    // Hard Gate 1b: Broad root prefix (`/api`) MUST NOT invoke System-1 or auto-release!
    let broad_msg = "不要碰 /api";
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-s3-broad", broad_msg, 1_100),
        )
        .unwrap();
    let _ = crate::sync_operator_ban_rules(&broker);
    let rel_broad =
        crate::maybe_auto_release_single_path_chat_holds(&broker, &system1, broad_msg).await;
    assert!(rel_broad.is_empty());
    assert_eq!(usage.snapshot().system1_calls, 0);
    // Lift `/api` as Operator so `/api/orders` & `/api/invoices` below are not covered by `/api`.
    let lift_broad = exec
        .execute(
            &op_ctx,
            "manage_scope_ban",
            json!({
                "action": "release_hold",
                "hold_id_or_path": "/api",
                "reason": "Clear broad /api test hold"
            }),
        )
        .await;
    assert!(!lift_broad.is_error, "{}", lift_broad.content);

    // 1. Single-path read-only tactical guidance (`p = 0.98`) emits `Event::PendingChatHoldReleased`,
    //    reopening `HoldDeferred -> Open`, and bills `UsageTracker.system1_calls` + `llm_calls`!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-s3-orders-ro".into(),
                title: "GET /api/orders list metadata".into(),
                description: "Read-only order listing check".into(),
                kind: IntentKind::Explore,
                target: Some(format!("{origin}/api/orders")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let single_tactical_msg = "先不要测 /api/orders，先看登录链路";
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-s3-orders", single_tactical_msg, 2_000),
        )
        .unwrap();
    let reg_orders = crate::sync_operator_ban_rules(&broker);
    assert!(reg_orders.contains(&"/api/orders".to_string()));
    assert_eq!(
        store.read_arc().unwrap().intents["int-s3-orders-ro"].status,
        IntentStatus::HoldDeferred
    );

    mock_prov.push_calibrated_choice("B", 0.98, 44, None);
    let released_orders =
        crate::maybe_auto_release_single_path_chat_holds(&broker, &system1, single_tactical_msg)
            .await;
    assert_eq!(released_orders, vec!["/api/orders".to_string()]);
    {
        let st = store.read_arc().unwrap();
        assert!(st.policy.held_by("127.0.0.1", "/api/orders").is_none());
        assert_eq!(st.intents["int-s3-orders-ro"].status, IntentStatus::Open);
        assert!(st.chat_messages.iter().any(|m| {
            m.role == ChatRole::System
                && m.content
                    .contains("System-1 已自动识别单路径只读战术指引并解除暂挂")
        }));
    }
    let snap_after_rel = usage.snapshot();
    assert_eq!(snap_after_rel.llm_calls, 1);
    assert_eq!(snap_after_rel.system1_calls, 1);
    assert_eq!(snap_after_rel.system1_high_stakes_calls, 1);
    assert_eq!(
        (snap_after_rel.input_tokens, snap_after_rel.output_tokens),
        (44, 1)
    );

    // 2. TOCTOU race: if `store.confirm_pending_chat_hold(...)` confirms `/api/invoices` into
    //    `DenyRule` (`IntentStatus::Pruned`) while System-1 evaluation is in flight,
    //    `Event::PendingChatHoldReleased` is a strict No-op and NEVER reopens the `Pruned` intent!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-s3-invoices-ro".into(),
                title: "GET /api/invoices summary".into(),
                description: "Read-only invoice query".into(),
                kind: IntentKind::Explore,
                target: Some(format!("{origin}/api/invoices")),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let race_msg = "不要碰 /api/invoices";
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-s3-invoices", race_msg, 3_000),
        )
        .unwrap();
    let reg_inv = crate::sync_operator_ban_rules(&broker);
    assert!(reg_inv.contains(&"/api/invoices".to_string()));
    assert_eq!(
        store.read_arc().unwrap().intents["int-s3-invoices-ro"].status,
        IntentStatus::HoldDeferred
    );

    let store_race = store.clone();
    mock_prov.push_calibrated_choice(
        "B",
        0.98,
        40,
        Some(Box::new(move || {
            store_race
                .confirm_pending_chat_hold(
                    ActorRole::Operator,
                    "operator",
                    "/api/invoices",
                    "Operator confirmed permanent ban mid-flight",
                )
                .unwrap();
        })),
    );
    let race_released =
        crate::maybe_auto_release_single_path_chat_holds(&broker, &system1, race_msg).await;
    assert!(
        race_released.is_empty(),
        "TOCTOU-confirmed ban must NOT report auto-released path"
    );
    {
        let st = store.read_arc().unwrap();
        assert!(st.policy.denied_by("127.0.0.1", "/api/invoices").is_some());
        assert_eq!(
            st.intents["int-s3-invoices-ro"].status,
            IntentStatus::Pruned,
            "Late PendingChatHoldReleased must NOT reopen a Pruned intent"
        );
    }
    assert_eq!(usage.snapshot().system1_calls, 2);

    // 3. One-way `Ambiguous -> BusinessSuccess` calibration promotes `{"code": 1, "data": {"order_id": 88}}`
    //    via `CalibrationSource::System1Advisory`, while a Canary-blacklisted `denied_codes` code (`"9999"`)
    //    is NEVER sent to System-1 and NEVER overridden!
    let ambig_body = r#"{"code": 1, "data": {"order_id": 88}}"#;
    let ambig_art = store
        .store_artifact(
            ActorRole::Worker,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET /api/v1/order_detail",
            &serde_json::to_vec(&json!({
                "request": { "method": "GET", "url": format!("{origin}/api/v1/order_detail") },
                "response": {
                    "status": 200,
                    "headers": { "content-type": "application/json" },
                    "is_binary": false,
                    "body": ambig_body
                }
            }))
            .unwrap(),
        )
        .unwrap();
    let ambig_obs = EndpointObservation {
        method: "GET".into(),
        origin: origin.clone(),
        path: "/api/v1/order_detail".into(),
        path_template: "/api/v1/order_detail".into(),
        operation: "*".into(),
        role: "user_a".into(),
        vector: String::new(),
        status: Some(200),
        signal: EndpointSignal::Allowed,
        content_type: Some("application/json".into()),
        body_len: ambig_body.len() as u64,
        actor: ActorRole::Worker,
        execution_id: Some("exec-s3-ambig-1".into()),
        artifact_hash: Some(ambig_art.hash.clone()),
        intent_id: Some("int-s3-wire-1".into()),
        on_wire: true,
        observed_at_ms: 10_000,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
        envelope_verdict: Some(EnvelopeVerdict::Ambiguous),
        business_code: Some("1".into()),
        attempt_id: None,
        explicit_ban_signature: false,
    };
    store
        .record_execution(ExecutionRecord {
            id: "exec-s3-ambig-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(origin.clone()),
            args_preview: format!("GET {origin}/api/v1/order_detail"),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: BTreeSet::from([ambig_art.hash.clone()]),
            started_at_ms: 9_990,
            finished_at_ms: Some(10_000),
            intent_id: Some("int-s3-wire-1".into()),
            error: None,
            endpoint: Some(ambig_obs.clone()),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    mock_prov.push_calibrated_choice("A", 0.98, 62, None);
    crate::GraphReactor::run_system1_wire_post_triage(&broker, &system1, "int-s3-wire-1").await;
    {
        let st = store.read_arc().unwrap();
        let cal = &st.origin_envelope_calibrations[&origin];
        assert_eq!(
            cal.success_codes.get("1"),
            Some(&CalibrationSource::System1Advisory)
        );
        assert_eq!(
            st.effective_obs_envelope_verdict(&ambig_obs),
            EnvelopeVerdict::BusinessSuccess
        );
    }
    assert_eq!(usage.snapshot().system1_calls, 3);
    assert_eq!(usage.snapshot().system1_high_stakes_calls, 3);
    assert_eq!(usage.snapshot().llm_calls, 3);

    // Canary-blacklisted `"9999"` in `denied_codes` MUST NOT be overridden or even queried!
    let canary_body = r#"{"code": 9999, "data": {"order_id": 99}}"#;
    let canary_art = store
        .store_artifact(
            ActorRole::Worker,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET /api/v1/canary_shadow",
            &serde_json::to_vec(&json!({
                "request": { "method": "GET", "url": format!("{origin}/api/v1/canary_shadow") },
                "response": {
                    "status": 200,
                    "headers": { "content-type": "application/json" },
                    "is_binary": false,
                    "body": canary_body
                }
            }))
            .unwrap(),
        )
        .unwrap();
    store
        .record_origin_envelope_calibrated(
            ActorRole::Runtime,
            "canary-probe",
            &origin,
            "9999",
            EnvelopeVerdict::BusinessDenied,
            CalibrationSource::CanaryBlacklist,
            BTreeSet::from([canary_art.hash.clone()]),
        )
        .unwrap();
    let canary_obs = EndpointObservation {
        method: "GET".into(),
        origin: origin.clone(),
        path: "/api/v1/canary_shadow".into(),
        path_template: "/api/v1/canary_shadow".into(),
        operation: "*".into(),
        role: "user_a".into(),
        vector: String::new(),
        status: Some(200),
        signal: EndpointSignal::Allowed,
        content_type: Some("application/json".into()),
        body_len: canary_body.len() as u64,
        actor: ActorRole::Worker,
        execution_id: Some("exec-s3-canary-9999".into()),
        artifact_hash: Some(canary_art.hash.clone()),
        intent_id: Some("int-s3-wire-canary".into()),
        on_wire: true,
        observed_at_ms: 11_000,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
        envelope_verdict: Some(EnvelopeVerdict::Ambiguous),
        business_code: Some("9999".into()),
        attempt_id: None,
        explicit_ban_signature: false,
    };
    store
        .record_execution(ExecutionRecord {
            id: "exec-s3-canary-9999".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(origin.clone()),
            args_preview: format!("GET {origin}/api/v1/canary_shadow"),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: BTreeSet::from([canary_art.hash.clone()]),
            started_at_ms: 10_990,
            finished_at_ms: Some(11_000),
            intent_id: Some("int-s3-wire-canary".into()),
            error: None,
            endpoint: Some(canary_obs.clone()),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    crate::GraphReactor::run_system1_wire_post_triage(&broker, &system1, "int-s3-wire-canary")
        .await;
    {
        let st = store.read_arc().unwrap();
        let cal = &st.origin_envelope_calibrations[&origin];
        assert!(cal.denied_codes.contains("9999"));
        assert!(!cal.success_codes.contains_key("9999"));
        assert_eq!(
            st.effective_obs_envelope_verdict(&canary_obs),
            EnvelopeVerdict::BusinessDenied
        );
    }
    assert_eq!(
        usage.snapshot().system1_calls,
        3,
        "Canary-blacklisted code must skip System-1 evaluation completely"
    );
}
