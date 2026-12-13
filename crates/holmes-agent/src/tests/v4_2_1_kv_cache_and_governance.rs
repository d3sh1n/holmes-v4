use super::common::{ScriptedProvider, ban_chat, loopback_origin_target, spawn_counting_target};
use crate::AgentError;
use crate::engine::{AblationSwitches, MissionConfig, MissionEngine, TieredModels};
use crate::loop_engine::{
    LoopPhase, ModelRoute, NoToolCallsDecision, OperationalGate, PhaseSpec, PriorityLane,
    TokenEscalationPolicy, TurnHooks, TurnRunner, TurnRunnerConfig,
    complete_streaming_with_idle_watchdog_tracked, with_test_watchdog_queue_and_backoff_caps_ms,
};
use crate::mcp::{McpRegistry, McpToolInfo};
use crate::provider::{
    AttemptOutputSnapshot, ChatRequest, LlmMessage, LlmResponse,
    MAX_MID_STREAM_RETRY_EMITTED_CHARS, ProviderConfig, ProviderKind, TokenUsage, ToolCall,
    ToolDefinition, build_provider, is_coding_plan_endpoint, resolve_provider_concurrency,
    should_retry_mid_stream_disconnect,
};
use crate::tools::{ToolContext, ToolExecutionOutput, ToolExecutor};
use crate::trace::{TraceRecorder, UsageTracker, estimate_tokens_conservative};
use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CalibrationSource, CaseOperationalState, CaseStore, ChatRole,
    DenialKind, EnvelopeVerdict, Event, ExecutionStatus, Intent, IntentKind, IntentStatus,
    SettlementVerdict, SurfaceProfile,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent, WebFetchRequest};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};

struct PrefixAuditHooks {
    tools: Vec<ToolDefinition>,
}

#[async_trait]
impl TurnHooks for PrefixAuditHooks {
    async fn initial_tools(&mut self) -> Vec<ToolDefinition> {
        self.tools.clone()
    }

    async fn execute_tool(&mut self, _phase: LoopPhase, tc: &ToolCall) -> ToolExecutionOutput {
        // Return a 2,500-char payload per turn (above old 1,800-char stale-fold floor, well below
        // 140,000-char emergency sliding-compaction watermark) to prove historical messages are
        // NEVER rewritten in-place across turns 1..8 (`S1.1`).
        ToolExecutionOutput {
            content: json!({
                "call_id": tc.id,
                "artifact_hash": "a".repeat(64),
                "body": "X".repeat(2500),
            })
            .to_string(),
            is_error: false,
            proposed_finding_id: None,
        }
    }

    fn on_no_tool_calls(
        &mut self,
        _phase: LoopPhase,
        _turn_index: usize,
        resp: &LlmResponse,
        messages: &mut Vec<LlmMessage>,
    ) -> NoToolCallsDecision {
        messages.push(LlmMessage::Assistant {
            text: resp.text.clone(),
            tool_calls: Vec::new(),
        });
        NoToolCallsDecision::FinishPhase
    }
}

#[tokio::test]
async fn s1_historical_messages_stay_byte_invariant_across_eight_turns() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-s1-prefix"));
    store
        .open_case(
            "case-s1-prefix",
            "Verify zero historical message mutation across 8+ turns",
            vec![loopback_origin_target("http://127.0.0.1:18080")],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store, ApprovalHub::new(), tx).unwrap();

    let observed_histories: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let mut steps = Vec::new();
    for idx in 0..9usize {
        let obs = Arc::clone(&observed_histories);
        steps.push(Box::new(move |req: &ChatRequest| {
            let serialized: Vec<String> = req
                .messages
                .iter()
                .map(|m| serde_json::to_string(m).unwrap())
                .collect();
            obs.lock().unwrap().push(serialized);
            if idx < 8 {
                LlmResponse {
                    text: format!("step_{idx}"),
                    tool_calls: vec![ToolCall {
                        id: format!("call_{idx}"),
                        name: "http_request".into(),
                        arguments: json!({"method": "GET", "url": format!("http://127.0.0.1:18080/p{idx}")}),
                    }],
                    usage: TokenUsage {
                        input_tokens: 1000 + (idx as u64 * 700),
                        output_tokens: 50,
                        cached_input_tokens: if idx == 0 { 0 } else { 900 + (idx as u64 * 650) },
                        cache_write_input_tokens: 0,
                    },
                    reasoning_exhausted: false,
                }
            } else {
                LlmResponse {
                    text: "All 8 tool turns completed with append-only prefix.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }
        }) as super::common::ScriptedStep);
    }

    let provider = ScriptedProvider::new("s1-audit", steps);
    let mut hooks = PrefixAuditHooks {
        tools: vec![ToolDefinition {
            name: "http_request".into(),
            description: "probe".into(),
            parameters: json!({"type": "object"}),
        }],
    };
    let mut history = vec![LlmMessage::User {
        content: "Initial prompt".into(),
    }];
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);

    let cfg = TurnRunnerConfig {
        broker: broker.clone(),
        usage: Some(Arc::new(UsageTracker::default())),
        actor_role: ActorRole::Worker,
        actor_id: "worker-1".into(),
        system: "System prompt".into(),
        priority_lane: PriorityLane::Standard,
        model_route: ModelRoute::Single {
            provider,
            model: "mock-glm-5.4".into(),
        },
        operational_gate: OperationalGate::RequireActive,
        trace: TraceRecorder::new(broker, "worker", "worker-1"),
        fallback_trace: None,
        lease_lost: None,
        max_tool_output_chars: 12_000,
        batch_cancel_error_json: "{\"error\":\"cancelled\"}",
        active_phase: PhaseSpec {
            initial_turn_budget: 12,
            token_budget: None,
            temperature: Some(0.2),
            token_policy: TokenEscalationPolicy::worker_active(),
            rate_limit_retry: None,
            idle_timeout: Duration::from_secs(75),
            max_wall: Duration::from_secs(300),
            enable_sliding_compaction: true,
            user_delta_cb: None,
        },
        settlement_phase: None,
    };

    let _ = TurnRunner::run(cfg, &mut history, &mut cancel_rx, &mut hooks).await;
    let recorded = observed_histories.lock().unwrap();
    assert_eq!(recorded.len(), 9, "expected 9 consecutive LLM turns");
    for k in 1..recorded.len() {
        let prev = &recorded[k - 1];
        let curr = &recorded[k];
        assert!(
            curr.len() > prev.len(),
            "turn {k} must strictly append messages"
        );
        assert_eq!(
            &curr[..prev.len()],
            prev.as_slice(),
            "turn {k} mutated historical message prefix bytes (KV cache invalidation!)"
        );
    }
}

#[tokio::test]
async fn s2_three_zone_prefix_invariance_tainted_exec_gate_and_mcp_freeze() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-s2-zones"));
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.web_intel.enabled = true;
    policy.web_intel.allow_local_exec_after_intel = false;
    store
        .open_case(
            "case-s2-zones",
            "Verify 3-zone tool prefix invariance, fail-closed tainted fs_write, and MCP freeze",
            vec![loopback_origin_target("http://127.0.0.1:18080")],
            policy,
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    let mcp = McpRegistry::new();
    mcp.set_cached_tools_for_test(
        "chrome-hook",
        vec![
            McpToolInfo {
                server: "chrome-hook".into(),
                name: "browser_navigate".into(),
                description: "nav".into(),
                input_schema: json!({"type": "object"}),
            },
            McpToolInfo {
                server: "chrome-hook".into(),
                name: "browser_close".into(),
                description: "close".into(),
                input_schema: json!({"type": "object"}),
            },
        ],
    );
    mcp.set_cached_tools_for_test(
        "zeta-mcp",
        vec![McpToolInfo {
            server: "zeta-mcp".into(),
            name: "scan".into(),
            description: "scan".into(),
            input_schema: json!({"type": "object"}),
        }],
    );
    mcp.set_cached_tools_for_test(
        "alpha-mcp",
        vec![McpToolInfo {
            server: "alpha-mcp".into(),
            name: "audit".into(),
            description: "audit".into(),
            input_schema: json!({"type": "object"}),
        }],
    );

    let executor = ToolExecutor::new(broker.clone(), mcp.clone()).with_per_mission_mcp_freeze();
    let clean_state = store.read_arc().unwrap();
    let ablation = AblationSwitches {
        web_intel: false,
        ..AblationSwitches::all_on()
    };

    // 1. Oracle fast-verify (`SurfaceProfile::HttpCore`) is an exact `[0..14]` JSON prefix of full Worker tools!
    let oracle_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-oracle-verify-1".into()),
        surface_profile: Some(SurfaceProfile::HttpCore),
        ..Default::default()
    };
    let regular_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-module-map-1".into()),
        surface_profile: None,
        ..Default::default()
    };
    let oracle_defs = executor.definitions_for_context(&oracle_ctx, &clean_state, ablation);
    let full_defs = executor.definitions_for_context(&regular_ctx, &clean_state, ablation);
    assert_eq!(
        oracle_defs.len(),
        18,
        "Zone A HttpCore without web_intel must be 18 tools (including domain modeling + fs_list/fs_search)"
    );
    assert!(full_defs.len() > oracle_defs.len());
    assert_eq!(
        &full_defs[..oracle_defs.len()],
        oracle_defs.as_slice(),
        "Zone A (`HttpCore`) must be an exact byte-for-byte prefix `[0..18]` of `Zone A + B + C`"
    );

    // 2. External MCP tail in Zone C is deterministically sorted by `(server, name)` and frozen per mission!
    let tail_mcp_names: Vec<&str> = full_defs
        .iter()
        .filter(|t| t.name.starts_with("mcp__") && t.name != "mcp__chrome-hook__browser_close")
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(
        tail_mcp_names,
        vec![
            "mcp__alpha-mcp__audit",
            "mcp__chrome-hook__browser_navigate",
            "mcp__zeta-mcp__scan"
        ]
    );
    mcp.set_cached_tools_for_test(
        "new-dynamic-mcp",
        vec![McpToolInfo {
            server: "new-dynamic-mcp".into(),
            name: "late_tool".into(),
            description: "late".into(),
            input_schema: json!({"type": "object"}),
        }],
    );
    let after_mutation_defs =
        executor.definitions_for_context(&regular_ctx, &clean_state, ablation);
    assert_eq!(
        full_defs, after_mutation_defs,
        "per-mission MCP freeze must prevent mid-mission dynamic MCP additions from shifting tool array"
    );

    // 3. Tainted `web_intel_exec_gate` truncates ONLY `Zone C` tail; `Zone A + B` (including `fs_write`
    //    `run_now_args` schema property and `mcp__chrome-hook__browser_close`) stay 100% byte-identical!
    let tainted_state = store
        .append_latest(
            ActorRole::Runtime,
            "runtime",
            Event::IntelTaintPropagated {
                actor_id: Some("worker-1".into()),
                intent_id: Some("int-module-map-1".into()),
                reason: "tainted by untrusted web_fetch".into(),
            },
        )
        .unwrap();
    let tainted_defs = executor.definitions_for_context(&regular_ctx, &tainted_state, ablation);
    assert!(
        tainted_defs.len() > oracle_defs.len() && tainted_defs.len() < full_defs.len(),
        "tainted defs must keep Zone A + B and drop Zone C"
    );
    assert_eq!(
        &full_defs[..tainted_defs.len()],
        tainted_defs.as_slice(),
        "tainted tool table (`Zone A + B`) must be an exact prefix of clean `Zone A + B + C`"
    );
    let fs_write_tainted = tainted_defs.iter().find(|t| t.name == "fs_write").unwrap();
    assert!(
        fs_write_tainted.parameters["properties"]
            .get("run_now_args")
            .is_some(),
        "`fs_write` JSON schema must NOT mutate `run_now_args` when tainted"
    );
    assert!(
        tainted_defs
            .iter()
            .any(|t| t.name == "mcp__chrome-hook__browser_close"),
        "`browser_close` must remain in Zone B when tainted"
    );
    assert!(
        !tainted_defs
            .iter()
            .any(|t| t.name == "shell_exec" || t.name == "mcp__alpha-mcp__audit"),
        "Zone C exec-gated and external MCP tools must be truncated when tainted"
    );

    // 4. Fail-closed runtime gate: `fs_write(run_now_args)` on tainted context is denied BEFORE writing to disk
    //    and records a `Denied` `ExecutionRecord` on the Case ledger!
    let denied_out = executor
        .execute(
            &regular_ctx,
            "fs_write",
            json!({
                "path": "intents/int-module-map-1/evil.py",
                "content": "print('owned')\n",
                "run_now_args": []
            }),
        )
        .await;
    assert!(
        denied_out.is_error,
        "expected tainted fs_write(run_now_args) denial"
    );
    assert!(
        !store
            .workspace_dir()
            .join("intents/int-module-map-1/evil.py")
            .exists(),
        "tainted `fs_write(run_now_args)` must be rejected BEFORE writing script file to disk!"
    );
    let post_state = store.read_arc().unwrap();
    assert!(
        post_state.executions.values().any(|rec| {
            rec.tool == "fs_write"
                && rec.status == ExecutionStatus::Denied
                && rec.denial_kind == Some(DenialKind::RiskGateDenied)
        }),
        "expected Denied RiskGateDenied ExecutionRecord for blocked tainted fs_write(run_now_args)"
    );
}

#[tokio::test]
async fn s3_s4_four_budget_watchdog_headless_mid_stream_retry_and_coding_plan_concurrency() {
    // 1. Coding Plan path-sensitive concurrency resolution (`S4.2`) & conservative token estimator (`S3.3`).
    assert!(is_coding_plan_endpoint(
        "https://open.bigmodel.cn/api/coding/paas/v4"
    ));
    assert!(is_coding_plan_endpoint(
        "https://api.z.ai/api/coding/paas/v4"
    ));
    assert!(is_coding_plan_endpoint(
        "https://open.bigmodel.cn/api/anthropic"
    ));
    assert!(!is_coding_plan_endpoint(
        "https://open.bigmodel.cn/api/paas/v4"
    ));
    assert_eq!(
        resolve_provider_concurrency("https://open.bigmodel.cn/api/coding/paas/v4", None),
        2
    );
    assert_eq!(
        resolve_provider_concurrency("https://open.bigmodel.cn/api/paas/v4", None),
        4
    );
    assert_eq!(
        resolve_provider_concurrency("https://open.bigmodel.cn/api/coding/paas/v4", Some(5)),
        5
    );
    assert_eq!(
        estimate_tokens_conservative("中文测试ABCD"),
        5,
        "4 CJK chars * 1.0 + 4 ASCII / 4.0 = 5 conservative tokens"
    );

    // 2. Unit-check narrow 3-category mid-stream disconnect whitelist, 16k cost fuse, and blacklists (`S3.2`).
    let reasoning_snap = AttemptOutputSnapshot {
        had_any_progress: true,
        reasoning_only: true,
        degenerated: false,
        emitted_chars: 1200,
        est_output_tokens: 900,
    };
    let text_snap = AttemptOutputSnapshot {
        had_any_progress: true,
        reasoning_only: false,
        degenerated: false,
        emitted_chars: 1200,
        est_output_tokens: 900,
    };
    let eof_err = AgentError::Provider(
        "TestProvider SSE stream ended prematurely before [DONE] or finish_reason".into(),
    );
    assert!(should_retry_mid_stream_disconnect(
        &eof_err,
        &reasoning_snap,
        0
    ));
    assert!(should_retry_mid_stream_disconnect(
        &eof_err,
        &reasoning_snap,
        1
    ));
    assert!(!should_retry_mid_stream_disconnect(
        &eof_err,
        &reasoning_snap,
        2
    ));
    assert!(should_retry_mid_stream_disconnect(&eof_err, &text_snap, 0));
    assert!(!should_retry_mid_stream_disconnect(&eof_err, &text_snap, 1));

    let over_fuse_snap = AttemptOutputSnapshot {
        emitted_chars: MAX_MID_STREAM_RETRY_EMITTED_CHARS + 1,
        ..reasoning_snap
    };
    assert!(!should_retry_mid_stream_disconnect(
        &eof_err,
        &over_fuse_snap,
        0
    ));
    let ctx_err = AgentError::Provider(
        "TestProvider SSE error event: [code=context_length_exceeded] prompt too long".into(),
    );
    assert!(!should_retry_mid_stream_disconnect(
        &ctx_err,
        &reasoning_snap,
        0
    ));

    // 3. Single-attempt semaphore permit release during `429` backoff (`S4.1`):
    //    With `max_concurrency = Some(1)`, request #1 hits `429 Retry-After: 2`, drops its permit
    //    before sleeping 2s, allowing concurrent request #2 to acquire the single permit immediately!
    let listener_429 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_429 = listener_429.local_addr().unwrap();
    let hit_seq = Arc::new(AtomicUsize::new(0));
    let hit_seq_srv = Arc::clone(&hit_seq);
    let srv_429 = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener_429.accept().await else {
                break;
            };
            let seq = hit_seq_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let mut content_len = 0usize;
                let mut hdr_end_opt = None;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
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
                }
                if seq == 0 {
                    let body = r#"{"error":{"message":"rate limit"}}"#;
                    let resp = format!(
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let body = format!(
                        r#"{{"choices":[{{"message":{{"role":"assistant","content":"ok_{seq}"}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":20,"completion_tokens":4}}}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let prov_429 = build_provider(&ProviderConfig {
        id: "p429".into(),
        name: "PermitRelease429".into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: format!("http://{addr_429}/v1"),
        api_key: "key-permit-release-test".into(),
        default_model: "glm-5.4".into(),
        fast_model: None,
        web_intel: None,
        max_output_tokens: None,
        max_concurrency: Some(1),
        headers: Default::default(),
    })
    .unwrap();

    let mk_req = |label: &str| ChatRequest {
        model: "glm-5.4".into(),
        system: "sys".into(),
        messages: vec![LlmMessage::User {
            content: label.into(),
        }],
        tools: Vec::new(),
        tool_choice: Default::default(),
        temperature: Some(0.0),
        max_tokens: Some(64),
    };
    let p_a = Arc::clone(&prov_429);
    let task_a = tokio::spawn(async move { p_a.complete(mk_req("A")).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let t_b_start = Instant::now();
    let resp_b = prov_429.complete(mk_req("B")).await.unwrap();
    let b_elapsed = t_b_start.elapsed();
    assert_eq!(resp_b.text, "ok_1");
    assert!(
        b_elapsed < Duration::from_millis(900),
        "request B waited {:?} — permit was NOT released before request A's 2s 429 backoff sleep!",
        b_elapsed
    );
    let resp_a = task_a.await.unwrap();
    assert_eq!(resp_a.text, "ok_2");
    srv_429.abort();

    // 4. Four-budget monotonic watchdog (`S3.1`):
    //    (a) Holding the 1-permit semaphore for 320ms in `QueueWait`, followed by a 240ms delayed SSE
    //        response in `InPermit` (total 560ms > 450ms `idle_timeout`), MUST succeed because
    //        `QueueWait` never consumes post-permit `idle_timeout` or `active_wall_cap`!
    //    (b) Exceeding `queue_wait_cap` emits `[HOLMES_LLM_QUEUE_WAIT_TIMEOUT]`.
    let q_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let q_addr = q_listener.local_addr().unwrap();
    let q_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = q_listener.accept().await {
            let mut tmp = [0u8; 4096];
            let _ = sock.read(&mut tmp).await;
            tokio::time::sleep(Duration::from_millis(240)).await;
            let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok_queue_isolated\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":3}}\n\ndata: [DONE]\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let prov_q = build_provider(&ProviderConfig {
        id: "pq".into(),
        name: "QueueIsolatedWatchdog".into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: format!("http://{q_addr}/v1"),
        api_key: "key-queue-isolated-watchdog".into(),
        default_model: "glm-5.4".into(),
        fast_model: None,
        web_intel: None,
        max_output_tokens: None,
        max_concurrency: Some(1),
        headers: Default::default(),
    })
    .unwrap();
    let sem = prov_q.provider_regular_semaphore().unwrap();
    let held = sem.clone().acquire_owned().await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(320)).await;
        drop(held);
    });
    let (queued_ok, _) = with_test_watchdog_queue_and_backoff_caps_ms(
        1_500,
        1_500,
        complete_streaming_with_idle_watchdog_tracked(
            prov_q.as_ref(),
            mk_req("queue-isolated"),
            Duration::from_millis(450),
            Duration::from_millis(1_200),
            false,
            None,
        ),
    )
    .await;
    let queued_resp = queued_ok.expect("QueueWait must NOT consume InPermit idle/wall budget");
    assert_eq!(queued_resp.text, "ok_queue_isolated");
    q_srv.abort();

    let held2 = sem.acquire_owned().await.unwrap();
    let (q_timeout_res, _) = with_test_watchdog_queue_and_backoff_caps_ms(
        90,
        1_500,
        complete_streaming_with_idle_watchdog_tracked(
            prov_q.as_ref(),
            mk_req("queue-cap-trip"),
            Duration::from_millis(500),
            Duration::from_millis(500),
            false,
            None,
        ),
    )
    .await;
    drop(held2);
    let q_err = q_timeout_res.expect_err("expected queue wait timeout");
    assert!(
        crate::loop_engine::is_llm_queue_wait_timeout_error(&q_err),
        "expected `[HOLMES_LLM_QUEUE_WAIT_TIMEOUT]` marker, got: {q_err}"
    );

    // 5. Live loopback SSE mid-stream TCP drop (`S3.2` + `S3.3`):
    //    Headless (`user_delta_cb = None`) retries once and records conservative aborted token stats;
    //    Foreground (`user_delta_cb = Some(...)`) does NOT retry after emitting visible text deltas!
    let listener_sse = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_sse = listener_sse.local_addr().unwrap();
    let sse_attempts = Arc::new(AtomicUsize::new(0));
    let sse_attempts_srv = Arc::clone(&sse_attempts);
    let srv_sse = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener_sse.accept().await else {
                break;
            };
            let n = sse_attempts_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(hdr.as_bytes()).await;
                if n == 0 || n == 2 {
                    let partial = "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"正在分析鉴权边界\",\"content\":\"半截输出\"}}]}\n\n";
                    let _ = sock.write_all(partial.as_bytes()).await;
                } else {
                    let ok_frames = concat!(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"完整恢复成功\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":60,\"completion_tokens\":12,\"prompt_tokens_details\":{\"cached_tokens\":48}}}\n\n",
                        "data: [DONE]\n\n"
                    );
                    let _ = sock.write_all(ok_frames.as_bytes()).await;
                }
            });
        }
    });

    let prov_sse = build_provider(&ProviderConfig {
        id: "psse".into(),
        name: "MidStreamSse".into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: format!("http://{addr_sse}/v1"),
        api_key: "key-sse-mid-retry".into(),
        default_model: "glm-5.4".into(),
        fast_model: None,
        web_intel: None,
        max_output_tokens: None,
        max_concurrency: Some(2),
        headers: Default::default(),
    })
    .unwrap();

    // (a) Headless background stream retries mid-stream disconnect and reports aborted token stats:
    let (headless_res, aborted_stats) = complete_streaming_with_idle_watchdog_tracked(
        prov_sse.as_ref(),
        mk_req("请执行深度越权测试"),
        Duration::from_secs(5),
        Duration::from_secs(15),
        false,
        None,
    )
    .await;
    let headless_ok = headless_res.expect("headless stream should recover on retry");
    assert_eq!(headless_ok.text, "完整恢复成功");
    assert_eq!(aborted_stats.retries, 1);
    assert!(aborted_stats.est_input_tokens >= 9);
    assert!(aborted_stats.est_output_tokens >= 12);

    // (b) Foreground stream (`user_delta_cb = Some`) must NOT retry after emitting text delta (`n == 2`):
    let fg_deltas = Arc::new(Mutex::new(String::new()));
    let fg_deltas_cb = Arc::clone(&fg_deltas);
    let (fg_res, fg_aborted) = complete_streaming_with_idle_watchdog_tracked(
        prov_sse.as_ref(),
        mk_req("前台流式对话"),
        Duration::from_secs(5),
        Duration::from_secs(15),
        true,
        Some(Arc::new(move |chunk: &str| {
            fg_deltas_cb.lock().unwrap().push_str(chunk);
        })),
    )
    .await;
    assert!(
        fg_res.is_err(),
        "foreground stream with user_delta_cb must fail fast instead of duplicating UI output"
    );
    assert_eq!(fg_aborted.retries, 0);
    assert_eq!(fg_deltas.lock().unwrap().as_str(), "半截输出");
    assert_eq!(sse_attempts.load(Ordering::SeqCst), 3);
    srv_sse.abort();
}

#[tokio::test]
async fn s5_paused_governance_typed_denials_and_strict_physical_calibration() {
    // --- Part 1 (`S5.H-C`): `System1Advisory` cannot fabricate positive defense baselines for `Narrowed` ---
    let listener_hc = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_hc = listener_hc.local_addr().unwrap();
    let srv_hc = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener_hc.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let resp = if req.contains("bearer tok_owner_a") {
                    // Custom ambiguous business code `2000` (neither standard `0`/`200` nor obvious error keyword)
                    let body = r#"{"code":2000,"payload":{"order_id":42,"amount":99}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = r#"{"error":"forbidden"}"#;
                    format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let origin_hc = format!("http://127.0.0.1:{}", addr_hc.port());
    let store_hc = CaseStore::new(dir.path().join("case-s5-hc"));
    store_hc
        .open_case(
            "case-s5-hc",
            "Verify strict physical calibration on Narrowed & positive baselines",
            vec![loopback_origin_target(&origin_hc)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx_hc, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker_hc = RuntimeBroker::new(store_hc.clone(), ApprovalHub::new(), tx_hc).unwrap();
    broker_hc
        .write_vault_auth_profiles(
            ActorRole::Operator,
            "operator",
            &json!([
                {"role": "user_a", "header_name": "Authorization", "header_value": "Bearer tok_owner_a"},
                {"role": "user_b", "header_name": "Authorization", "header_value": "Bearer tok_other_b"}
            ])
            .to_string(),
            true,
        )
        .unwrap();

    let exec_hc = ToolExecutor::new(broker_hc.clone(), McpRegistry::new());
    let worker_ctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-idor-hc".into()));

    let out_owner = exec_hc
        .execute(
            &worker_ctx,
            "http_request",
            json!({"method": "GET", "url": format!("{origin_hc}/api/orders/42"), "auth_profile": "user_a"}),
        )
        .await;
    assert!(!out_owner.is_error, "{}", out_owner.content);
    let owner_val: serde_json::Value = serde_json::from_str(&out_owner.content).unwrap();
    let owner_hash = owner_val["artifact_hash"].as_str().unwrap().to_string();

    let out_guard = exec_hc
        .execute(
            &worker_ctx,
            "http_request",
            json!({"method": "GET", "url": format!("{origin_hc}/api/orders/42"), "auth_profile": "user_b"}),
        )
        .await;
    assert!(!out_guard.is_error, "{}", out_guard.content);
    let guard_val: serde_json::Value = serde_json::from_str(&out_guard.content).unwrap();
    let guard_hash = guard_val["artifact_hash"].as_str().unwrap().to_string();

    // Note: Anchor B reverse may auto-calibrate when unauth denies; verify specifically with an
    // ambiguous business code on a fresh path `/api/invoices/7` where ONLY `user_a` (`200 code:2000`)
    // and `System1Advisory` exist (no unauth physical anchor)!
    let out_inv_owner = exec_hc
        .execute(
            &worker_ctx,
            "http_request",
            json!({"method": "GET", "url": format!("{origin_hc}/api/invoices/7"), "auth_profile": "user_a"}),
        )
        .await;
    assert!(!out_inv_owner.is_error, "{}", out_inv_owner.content);
    let inv_owner_val: serde_json::Value = serde_json::from_str(&out_inv_owner.content).unwrap();
    let inv_owner_hash = inv_owner_val["artifact_hash"].as_str().unwrap().to_string();
    let inv_obs = store_hc
        .read_arc()
        .unwrap()
        .resolve_observation_by_artifact(&inv_owner_hash)
        .unwrap();
    let biz_code = inv_obs
        .business_code
        .clone()
        .unwrap_or_else(|| "2000".into());

    // Only `user_b` (an authenticated role, NOT unauth Anchor B!) gets `403`:
    let out_inv_guard = exec_hc
        .execute(
            &worker_ctx,
            "http_request",
            json!({"method": "GET", "url": format!("{origin_hc}/api/invoices/7"), "auth_profile": "user_b"}),
        )
        .await;
    assert!(!out_inv_guard.is_error, "{}", out_inv_guard.content);
    let inv_guard_val: serde_json::Value = serde_json::from_str(&out_inv_guard.content).unwrap();
    let inv_guard_hash = inv_guard_val["artifact_hash"].as_str().unwrap().to_string();

    // If `inv_obs` had `Ambiguous` effective verdict, calibrate `biz_code` via `System1Advisory` and prove rejection;
    // also double-check via direct `OriginEnvelopeCalibrated`!
    if inv_obs.effective_envelope_verdict() == EnvelopeVerdict::Ambiguous {
        store_hc
            .append_latest(
                ActorRole::Worker,
                "worker-1",
                Event::OriginEnvelopeCalibrated {
                    origin: origin_hc.clone(),
                    business_code: biz_code.clone(),
                    verdict: EnvelopeVerdict::BusinessSuccess,
                    source: CalibrationSource::System1Advisory,
                    evidence_hashes: BTreeSet::from([inv_owner_hash.clone()]),
                },
            )
            .unwrap();
        let st_adv = store_hc.read_arc().unwrap();
        assert_eq!(
            st_adv.effective_obs_envelope_verdict(&inv_obs),
            EnvelopeVerdict::BusinessSuccess
        );
        assert_eq!(
            st_adv.effective_obs_envelope_verdict_strict_physical(&inv_obs),
            EnvelopeVerdict::Ambiguous,
            "`System1Advisory` must be ignored by `effective_obs_envelope_verdict_strict_physical`"
        );
        assert!(
            !st_adv.has_positive_baseline_for_method(&origin_hc, "/api/invoices/{id}", "GET"),
            "`System1Advisory` must NOT satisfy `has_positive_baseline_for_method`"
        );

        let idor_intent = Intent {
            id: "int-idor-hc".into(),
            title: "Check invoices IDOR".into(),
            description: "Verify cross-role access on /api/invoices/7".into(),
            kind: IntentKind::DeepStrike,
            target: Some(origin_hc.clone()),
            priority: 200,
            status: IntentStatus::Open,
            risk_area: Some("idor_bac".into()),
            ..Intent::default()
        };
        store_hc
            .upsert_intent(ActorRole::Lead, "lead-1", idor_intent.clone())
            .unwrap();

        let mut settled_narrowed = idor_intent;
        settled_narrowed.status = IntentStatus::Completed;
        settled_narrowed.settlement_verdict = Some(SettlementVerdict::Narrowed {
            guard_evidence_hashes: BTreeSet::from([inv_guard_hash]),
            owner_control_artifact_hash: Some(inv_owner_hash.clone()),
            canary_artifact_hash: None,
            readback_artifact_hash: None,
            charter_ref: None,
            inferred_guard_mechanism: "ownership check".into(),
            open_seams: Vec::new(),
        });
        let err_adv = store_hc
            .upsert_intent(ActorRole::Worker, "worker-1", settled_narrowed.clone())
            .expect_err("`System1Advisory` owner_control must be rejected on `Narrowed`!");
        assert!(
            err_adv.to_string().contains("owner_control_artifact_hash"),
            "unexpected error: {err_adv}"
        );

        // Promoting to `PhysicalAnchor` unlocks both positive baseline & `Narrowed`!
        store_hc
            .append_latest(
                ActorRole::Worker,
                "worker-1",
                Event::OriginEnvelopeCalibrated {
                    origin: origin_hc.clone(),
                    business_code: biz_code,
                    verdict: EnvelopeVerdict::BusinessSuccess,
                    source: CalibrationSource::PhysicalAnchor,
                    evidence_hashes: BTreeSet::from([inv_owner_hash]),
                },
            )
            .unwrap();
        assert!(
            store_hc
                .read_arc()
                .unwrap()
                .has_positive_baseline_for_method(&origin_hc, "/api/invoices/{id}", "GET")
        );
        store_hc
            .upsert_intent(ActorRole::Worker, "worker-1", settled_narrowed)
            .expect("`PhysicalAnchor` owner_control must succeed on `Narrowed`");
    } else {
        panic!(
            "expected custom code 2000 response to start as EnvelopeVerdict::Ambiguous (got {:?}); owner_hash={owner_hash}, guard_hash={guard_hash}",
            inv_obs.effective_envelope_verdict()
        );
    }
    srv_hc.abort();

    // --- Part 2 (`S5.H-B`): Typed `DenialKind::PendingChatHold` on `web_fetch` without substring matching ---
    let (port, target_hits, target_srv) = spawn_counting_target().await;
    let origin = format!("http://127.0.0.1:{port}");
    let store_ha = CaseStore::new(dir.path().join("case-s5-ha-hb"));
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.web_intel.enabled = true;
    store_ha
        .open_case(
            "case-s5-ha-hb",
            "Verify typed PendingChatHold and Paused Lead governance",
            vec![loopback_origin_target(&origin)],
            policy,
        )
        .unwrap();
    let (tx_ha, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker_ha = RuntimeBroker::new(store_ha.clone(), ApprovalHub::new(), tx_ha).unwrap();

    store_ha
        .record_chat(
            ActorRole::Operator,
            "operator",
            ban_chat("msg-hold-docs", "不要碰 /internal", 1_000),
        )
        .unwrap();
    crate::sync_operator_ban_rules(&broker_ha);
    let fetch_err = broker_ha
        .web_fetch(
            ActorRole::Worker,
            "worker-1",
            WebFetchRequest {
                url: "https://docs.example.com/internal/spec.json".into(),
                focus_topic: None,
                intent_id: None,
            },
        )
        .await
        .expect_err("held URL must be rejected before network fetch");
    assert!(fetch_err.to_string().to_ascii_lowercase().contains("hold"));
    let st_hb = store_ha.read_arc().unwrap();
    assert!(
        st_hb.executions.values().any(|rec| {
            rec.tool == "web_fetch"
                && rec.status == ExecutionStatus::Denied
                && rec.denial_kind == Some(DenialKind::PendingChatHold)
        }),
        "expected typed DenialKind::PendingChatHold on web_fetch ExecutionRecord"
    );

    // --- Part 3 (`S5.H-A` `A1–A5`): Paused-state explicit operator chat governance & Stopped guard ---
    store_ha
        .append_latest(
            ActorRole::Operator,
            "operator",
            Event::CasePaused {
                reason: "Operator paused for scope review".into(),
            },
        )
        .unwrap();
    let illegal_resume = store_ha.append_latest(
        ActorRole::Lead,
        "lead-1",
        Event::CaseResumed {
            reason: "Lead trying to self-resume".into(),
        },
    );
    assert!(
        illegal_resume.is_err(),
        "`ActorRole::Lead` must NEVER be allowed to emit `Event::CaseResumed`"
    );

    let ref_exec = ToolExecutor::new(broker_ha.clone(), McpRegistry::new());
    let expected_lead_tools = ref_exec.definitions_for_swarm_supervisor_context(
        &ToolContext::new(ActorRole::Lead, "lead-1", None),
        &store_ha.read_arc().unwrap(),
        AblationSwitches::all_on(),
    );

    let active_turns_seen = Arc::new(AtomicUsize::new(0));
    let turns_clone = Arc::clone(&active_turns_seen);
    let saw_curator_refusal = Arc::new(AtomicUsize::new(0));
    let cur_refusal_clone = Arc::clone(&saw_curator_refusal);
    let saw_http_denial = Arc::new(AtomicUsize::new(0));
    let http_denial_clone = Arc::clone(&saw_http_denial);
    let expected_tools_clone = expected_lead_tools.clone();
    let probe_url = format!("{origin}/api/health");

    let mut lead_steps: Vec<super::common::ScriptedStep> = Vec::new();
    for step_idx in 0..6usize {
        let turns_c = Arc::clone(&turns_clone);
        let cur_c = Arc::clone(&cur_refusal_clone);
        let http_c = Arc::clone(&http_denial_clone);
        let exp_tools = expected_tools_clone.clone();
        let url_c = probe_url.clone();
        lead_steps.push(Box::new(move |req: &ChatRequest| {
            if req.tool_choice == crate::provider::ToolChoicePolicy::None {
                return LlmResponse {
                    text: "已完成暂停态账本整理；请点击 Resume 恢复主动测试。".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                };
            }
            let cur_turn = turns_c.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                req.tools, exp_tools,
                "Paused Lead tool schema array must remain 100% byte-identical to Active Lead"
            );
            for m in &req.messages {
                if let LlmMessage::ToolResult { name, content, .. } = m {
                    if name == "dispatch_curator" && content.contains("\"paused\":true") {
                        cur_c.fetch_add(1, Ordering::SeqCst);
                    }
                    if name == "http_request" && content.to_ascii_lowercase().contains("paused") {
                        http_c.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            if cur_turn == 0 {
                assert!(
                    req.messages.iter().any(|m| matches!(
                        m,
                        LlmMessage::User { content }
                            if content.contains("[CASE PAUSED — LEDGER & SCOPE GOVERNANCE ONLY")
                    )),
                    "expected Paused governance banner on first user turn"
                );
                LlmResponse {
                    text: String::new(),
                    tool_calls: vec![
                        ToolCall {
                            id: format!("p_http_{step_idx}"),
                            name: "http_request".into(),
                            arguments: json!({"method": "GET", "url": url_c}),
                        },
                        ToolCall {
                            id: format!("p_cur_{step_idx}"),
                            name: "dispatch_curator".into(),
                            arguments: json!({"focus": "dedup"}),
                        },
                    ],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            } else {
                LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: format!("p_list_{step_idx}"),
                        name: "list_findings_detail".into(),
                        arguments: json!({}),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }
        }));
    }

    let lead_prov = ScriptedProvider::new("paused-lead-gov", lead_steps);
    let fast_noop = ScriptedProvider::new("fast-noop", Vec::new());
    let handle = MissionEngine::start(
        broker_ha.clone(),
        McpRegistry::new(),
        MissionConfig {
            models: TieredModels {
                strong_provider: lead_prov,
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
            max_lead_turns_per_message: 12,
            max_worker_turns_per_intent: 2,
            auto_verify_findings: true,
            initial_prompt: None,
            system_prompt_appendix: None,
            extra_tools: Vec::new(),
            ablation: AblationSwitches::all_on(),
            web_intel: None,
            disable_trace_rotation: false,
            workstream_stall_notify_ms: crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
        },
    )
    .await
    .unwrap();

    handle
        .send_chat("暂停期间帮我看看当前发现并整理账本")
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while handle.is_lead_busy() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "Paused Lead turn did not finish within 5s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert_eq!(
        active_turns_seen.load(Ordering::SeqCst),
        4,
        "Paused Lead active turn budget must be capped at 4 even when max_lead_turns_per_message=12"
    );
    assert!(
        saw_curator_refusal.load(Ordering::SeqCst) >= 1,
        "Paused Lead `dispatch_curator` must return structured paused refusal"
    );
    assert!(
        saw_http_denial.load(Ordering::SeqCst) >= 1,
        "Paused Lead `http_request` must be denied by `ensure_runnable_typed`"
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "ZERO packets may hit the target while Case is Paused!"
    );
    assert_eq!(
        store_ha.read_arc().unwrap().operational_state,
        CaseOperationalState::Paused
    );
    assert!(
        store_ha
            .read_arc()
            .unwrap()
            .chat_messages
            .iter()
            .any(|m| m.role == ChatRole::Lead && m.content.contains("Resume")),
        "expected Lead reply reminding operator to click Resume"
    );
    let trace_raw = std::fs::read_to_string(store_ha.logs_dir().join("trace.jsonl")).unwrap();
    assert!(
        trace_raw.contains("\"kind\":\"graph_dispatch_suppressed\""),
        "expected `graph_dispatch_suppressed` audit trace entry"
    );

    // Transition Case to `Stopped` and verify `dispatch_unrecorded` runs 0 LLM turns and leaks 0 `lead_inflight`!
    let turns_before_stop = active_turns_seen.load(Ordering::SeqCst);
    store_ha
        .append_latest(
            ActorRole::Operator,
            "operator",
            Event::CaseStopped {
                reason: "Operator stopped case".into(),
            },
        )
        .unwrap();
    handle
        .dispatch_unrecorded("unrecorded message after stop")
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !handle.is_lead_busy(),
        "`lead_inflight` must be decremented cleanly when `DispatchUnrecorded` is suppressed on Stopped Case!"
    );
    assert_eq!(
        active_turns_seen.load(Ordering::SeqCst),
        turns_before_stop,
        "Stopped Case must execute 0 LLM turns"
    );

    handle.stop();
    target_srv.abort();
}
