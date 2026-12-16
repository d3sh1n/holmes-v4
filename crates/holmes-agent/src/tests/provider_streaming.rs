use super::common::ScriptedProvider;
use crate::Result;
use crate::bench_tsec::benchmark_boundary_policy;
use crate::engine::{MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{
    AnthropicProvider, AnthropicStreamAccumulator, ChatRequest, DeltaCallback, GeminiProvider,
    GeminiStreamAccumulator, LlmMessage, LlmProvider, LlmResponse, OpenAiCompatibleProvider,
    OpenAiStreamAccumulator, TokenUsage, ToolCall, ToolChoicePolicy, ToolDefinition,
};
use crate::tools::{ToolContext, ToolExecutor};
use async_trait::async_trait;
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, FindingClass, Intent, IntentKind, IntentStatus,
    SeverityCandidate, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[test]
fn provider_wire_formats_round_trip_for_openai_anthropic_and_gemini() {
    let req = ChatRequest {
        model: "test-model".into(),
        system: "You are Holmes.".into(),
        messages: vec![
            LlmMessage::User {
                content: "check auth".into(),
            },
            LlmMessage::Assistant {
                text: "running probe".into(),
                tool_calls: vec![ToolCall {
                    id: "call_1".into(),
                    name: "shell_exec".into(),
                    arguments: json!({"command": "id"}),
                }],
            },
            LlmMessage::ToolResult {
                tool_call_id: "call_1".into(),
                name: "shell_exec".into(),
                content: "{\"ok\":true}".into(),
                is_error: false,
            },
        ],
        tools: vec![ToolDefinition {
            name: "shell_exec".into(),
            description: "run cmd".into(),
            parameters: json!({"type": "object"}),
        }],
        tool_choice: ToolChoicePolicy::Auto,
        temperature: Some(0.1),
        max_tokens: Some(1024),
    };

    // OpenAI-compatible wire format.
    let oa_req = OpenAiCompatibleProvider::build_payload(&req);
    assert_eq!(oa_req["messages"][0]["role"], "system");
    assert_eq!(oa_req["tools"][0]["function"]["name"], "shell_exec");
    let oa_parsed = OpenAiCompatibleProvider::parse_response(&json!({
        "choices": [{
            "message": {
                "content": "found issue",
                "tool_calls": [{
                    "id": "call_9",
                    "type": "function",
                    "function": { "name": "read_blackboard", "arguments": "{}" }
                }]
            }
        }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 5 }
    }))
    .unwrap();
    assert_eq!(oa_parsed.text, "found issue");
    assert_eq!(oa_parsed.tool_calls[0].name, "read_blackboard");
    assert_eq!(oa_parsed.usage.input_tokens, 12);

    // Anthropic Messages wire format.
    let an_req = AnthropicProvider::build_payload(&req);
    assert_eq!(an_req["system"][0]["text"], "You are Holmes.");
    assert_eq!(an_req["system"][0]["cache_control"]["type"], "ephemeral");
    assert_eq!(an_req["tools"][0]["name"], "shell_exec");
    let an_parsed = AnthropicProvider::parse_response(&json!({
        "content": [
            { "type": "text", "text": "checking" },
            { "type": "tool_use", "id": "tu_1", "name": "fs_list", "input": {} }
        ],
        "usage": { "input_tokens": 20, "output_tokens": 8 }
    }))
    .unwrap();
    assert_eq!(an_parsed.text, "checking");
    assert_eq!(an_parsed.tool_calls[0].name, "fs_list");

    // Google Gemini wire format.
    let gm_req = GeminiProvider::build_payload(&req);
    assert_eq!(
        gm_req["tools"][0]["functionDeclarations"][0]["name"],
        "shell_exec"
    );
    let gm_parsed = GeminiProvider::parse_response(&json!({
        "candidates": [{
            "content": {
                "parts": [
                    { "text": "gemini reasoning" },
                    { "functionCall": { "name": "fs_search", "args": { "pattern": "eval" } } }
                ]
            }
        }],
        "usageMetadata": { "promptTokenCount": 30, "candidatesTokenCount": 9 }
    }))
    .unwrap();
    assert_eq!(gm_parsed.text, "gemini reasoning");
    assert_eq!(gm_parsed.tool_calls[0].name, "fs_search");
}

#[test]
fn streaming_accumulators_handle_fragmented_openai_anthropic_and_gemini_sse() {
    let streamed = Arc::new(Mutex::new(String::new()));
    let cb: DeltaCallback = {
        let buf = Arc::clone(&streamed);
        Arc::new(move |s: &str| buf.lock().unwrap().push_str(s))
    };

    // 1. OpenAI fragmented text + split tool arguments + trailing usage chunk.
    let mut oa = OpenAiStreamAccumulator::default();
    oa.push_chunk(
        &json!({ "choices": [{ "delta": { "content": "Audit " } }] }),
        Some(&cb),
    );
    oa.push_chunk(
        &json!({
            "choices": [{
                "delta": {
                    "content": "started",
                    "tool_calls": [{
                        "index": 0,
                        "id": "call_oa_1",
                        "function": { "name": "shell_exec", "arguments": "{\"command\":" }
                    }]
                }
            }]
        }),
        Some(&cb),
    );
    oa.push_chunk(
        &json!({
            "choices": [{
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "function": { "arguments": "\"uname\"}" }
                    }]
                }
            }]
        }),
        Some(&cb),
    );
    oa.push_chunk(
        &json!({ "choices": [], "usage": { "prompt_tokens": 55, "completion_tokens": 19 } }),
        Some(&cb),
    );
    let oa_res = oa.finish();
    assert_eq!(oa_res.text, "Audit started");
    assert_eq!(*streamed.lock().unwrap(), "Audit started");
    assert_eq!(oa_res.tool_calls.len(), 1);
    assert_eq!(oa_res.tool_calls[0].id, "call_oa_1");
    assert_eq!(oa_res.tool_calls[0].arguments["command"], "uname");
    assert_eq!(oa_res.usage.input_tokens, 55);
    assert_eq!(oa_res.usage.output_tokens, 19);

    // 2. Anthropic SSE events (message_start + text_delta + tool_use input_json_delta + message_delta).
    streamed.lock().unwrap().clear();
    let mut an = AnthropicStreamAccumulator::default();
    an.push_event(
        &json!({ "type": "message_start", "message": { "usage": { "input_tokens": 80 } } }),
        Some(&cb),
    );
    an.push_event(
        &json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": "Checking " } }),
        Some(&cb),
    );
    an.push_event(
        &json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": "ACL" } }),
        Some(&cb),
    );
    an.push_event(
        &json!({ "type": "content_block_start", "index": 1, "content_block": { "type": "tool_use", "id": "tu_9", "name": "http_request" } }),
        Some(&cb),
    );
    an.push_event(
        &json!({ "type": "content_block_delta", "index": 1, "delta": { "type": "input_json_delta", "partial_json": "{\"url\":\"http://" } }),
        Some(&cb),
    );
    an.push_event(
        &json!({ "type": "content_block_delta", "index": 1, "delta": { "type": "input_json_delta", "partial_json": "127.0.0.1\"}" } }),
        Some(&cb),
    );
    an.push_event(
        &json!({ "type": "message_delta", "usage": { "output_tokens": 23 } }),
        Some(&cb),
    );
    let an_res = an.finish();
    assert_eq!(an_res.text, "Checking ACL");
    assert_eq!(*streamed.lock().unwrap(), "Checking ACL");
    assert_eq!(an_res.tool_calls[0].id, "tu_9");
    assert_eq!(an_res.tool_calls[0].name, "http_request");
    assert_eq!(an_res.tool_calls[0].arguments["url"], "http://127.0.0.1");
    assert_eq!(an_res.usage.input_tokens, 80);
    assert_eq!(an_res.usage.output_tokens, 23);

    // 3. Gemini SSE chunks.
    streamed.lock().unwrap().clear();
    let mut gm = GeminiStreamAccumulator::default();
    gm.push_chunk(
        &json!({ "candidates": [{ "content": { "parts": [{ "text": "Probing " }] } }] }),
        Some(&cb),
    );
    gm.push_chunk(
        &json!({
            "candidates": [{
                "content": {
                    "parts": [
                        { "text": "parser" },
                        { "functionCall": { "name": "fs_search", "args": { "pattern": "strcpy" } } }
                    ]
                }
            }],
            "usageMetadata": { "promptTokenCount": 91, "candidatesTokenCount": 14 }
        }),
        Some(&cb),
    );
    let gm_res = gm.finish();
    assert_eq!(gm_res.text, "Probing parser");
    assert_eq!(*streamed.lock().unwrap(), "Probing parser");
    assert_eq!(gm_res.tool_calls[0].name, "fs_search");
    assert_eq!(gm_res.tool_calls[0].arguments["pattern"], "strcpy");
    assert_eq!(gm_res.usage.input_tokens, 91);
    assert_eq!(gm_res.usage.output_tokens, 14);
}

#[tokio::test]
async fn provider_retries_transient_429_and_streams_sse_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = Arc::clone(&attempts);

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let n = attempts_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            if n == 1 {
                let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrate_limit";
                let _ = sock.write_all(resp.as_bytes()).await;
            } else {
                let body = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Holmes\",\"tool_calls\":[{\"index\":0,\"id\":\"call_s1\",\"function\":{\"name\":\"shell_exec\",\"arguments\":\"{\\\"cmd\\\":\"}}]}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"id\\\"}\"}}]}}]}\n\n",
                    "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":17}}\n\n",
                    "data: [DONE]\n\n"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
            let _ = sock.shutdown().await;
        }
    });

    let provider = OpenAiCompatibleProvider::new(
        "mock-sse".into(),
        format!("http://{addr}/v1"),
        "sk-test".into(),
    )
    .unwrap();
    let streamed = Arc::new(Mutex::new(String::new()));
    let cb: DeltaCallback = {
        let s = Arc::clone(&streamed);
        Arc::new(move |chunk: &str| s.lock().unwrap().push_str(chunk))
    };

    let res = provider
        .complete_streaming(
            ChatRequest {
                model: "test-stream".into(),
                system: "You are Holmes.".into(),
                messages: vec![LlmMessage::User {
                    content: "run check".into(),
                }],
                tools: Vec::new(),
                tool_choice: ToolChoicePolicy::Auto,
                temperature: Some(0.1),
                max_tokens: Some(128),
            },
            Some(cb),
        )
        .await
        .unwrap();

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(*streamed.lock().unwrap(), "Hello Holmes");
    assert_eq!(res.text, "Hello Holmes");
    assert_eq!(res.tool_calls.len(), 1);
    assert_eq!(res.tool_calls[0].id, "call_s1");
    assert_eq!(res.tool_calls[0].name, "shell_exec");
    assert_eq!(res.tool_calls[0].arguments["cmd"], "id");
    assert_eq!(res.usage.input_tokens, 42);
    assert_eq!(res.usage.output_tokens, 17);

    server.abort();
}

#[tokio::test]
async fn audit_fixes_utf8_sse_split_malformed_args_coalesce_and_tolerant_http_tools() {
    use crate::tools::{ToolContext, ToolExecutor};
    use holmes_kernel::ActorRole;

    // 1. Multi-byte UTF-8 Chinese characters split mid-character across TCP chunks must NOT corrupt!
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_addr = sse_listener.local_addr().unwrap();
    let sse_srv = tokio::spawn(async move {
        let Ok((mut sock, _)) = sse_listener.accept().await else {
            return;
        };
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf).await;
        let payload_line = "data: {\"choices\":[{\"delta\":{\"content\":\"课程管理系统的秘密\"}}]}\n\ndata: [DONE]\n\n";
        let payload_bytes = payload_line.as_bytes();
        // Deliberately slice right in the middle of the 3-byte UTF-8 character '课' (0xE8 0xAF 0xBE)!
        let pos = payload_line.find("课程").unwrap() + 1;
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload_bytes.len()
        );
        let _ = sock.write_all(header.as_bytes()).await;
        let _ = sock.write_all(&payload_bytes[..pos]).await;
        let _ = sock.flush().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = sock.write_all(&payload_bytes[pos..]).await;
        let _ = sock.shutdown().await;
    });

    let provider = OpenAiCompatibleProvider::new(
        "utf8-sse".into(),
        format!("http://{sse_addr}/v1"),
        "sk-test".into(),
    )
    .unwrap();
    let streamed = Arc::new(Mutex::new(String::new()));
    let cb: DeltaCallback = {
        let s = Arc::clone(&streamed);
        Arc::new(move |chunk: &str| s.lock().unwrap().push_str(chunk))
    };
    let resp = provider
        .complete_streaming(
            ChatRequest {
                model: "glm-5.3".into(),
                system: "sys".into(),
                messages: vec![LlmMessage::User {
                    content: "hi".into(),
                }],
                tools: Vec::new(),
                tool_choice: ToolChoicePolicy::Auto,
                temperature: Some(0.1),
                max_tokens: Some(64),
            },
            Some(cb),
        )
        .await
        .unwrap();
    assert_eq!(resp.text, "课程管理系统的秘密");
    assert!(!resp.text.contains('\u{FFFD}'));
    assert_eq!(*streamed.lock().unwrap(), "课程管理系统的秘密");
    sse_srv.abort();

    // 2. Malformed/truncated JSON tool arguments surface an explicit error instead of silent `{}`!
    let mut oa_bad = OpenAiStreamAccumulator::default();
    oa_bad.push_chunk(
        &json!({
            "choices": [{
                "delta": {
                    "tool_calls": [{
                        "index": 0,
                        "id": "call_trunc",
                        "function": { "name": "shell_exec", "arguments": "{\"command\": \"echo unclosed" }
                    }]
                }
            }]
        }),
        None,
    );
    let bad_resp = oa_bad.finish();
    assert!(
        bad_resp.tool_calls[0]
            .arguments
            .get("__malformed_json_args")
            .is_some()
    );

    // 3. Consecutive User / ToolResult messages coalesce cleanly across ALL 3 provider wire formats!
    let coalesce_req = ChatRequest {
        model: "m".into(),
        system: "s".into(),
        messages: vec![
            LlmMessage::User {
                content: "first user".into(),
            },
            LlmMessage::User {
                content: "second user steering".into(),
            },
            LlmMessage::Assistant {
                text: String::new(),
                tool_calls: vec![
                    ToolCall {
                        id: "t1".into(),
                        name: "fs_list".into(),
                        arguments: json!({}),
                    },
                    ToolCall {
                        id: "t2".into(),
                        name: "read_blackboard".into(),
                        arguments: json!({}),
                    },
                ],
            },
            LlmMessage::ToolResult {
                tool_call_id: "t1".into(),
                name: "fs_list".into(),
                content: "r1".into(),
                is_error: false,
            },
            LlmMessage::ToolResult {
                tool_call_id: "t2".into(),
                name: "read_blackboard".into(),
                content: "r2".into(),
                is_error: false,
            },
        ],
        tools: Vec::new(),
        tool_choice: ToolChoicePolicy::Auto,
        temperature: None,
        max_tokens: None,
    };
    let oa_p = OpenAiCompatibleProvider::build_payload(&coalesce_req);
    // system + 1 merged user + 1 assistant + 2 tool = 5 messages (no consecutive user!)
    assert_eq!(oa_p["messages"].as_array().unwrap().len(), 5);
    assert!(
        oa_p["messages"][1]["content"]
            .as_str()
            .unwrap()
            .contains("second user steering")
    );
    let an_p = AnthropicProvider::build_payload(&coalesce_req);
    // 1 merged user + 1 assistant + 1 merged tool_result user = 3 messages!
    assert_eq!(an_p["messages"].as_array().unwrap().len(), 3);
    assert_eq!(an_p["messages"][2]["content"].as_array().unwrap().len(), 2);
    let gm_p = GeminiProvider::build_payload(&coalesce_req);
    assert_eq!(gm_p["contents"].as_array().unwrap().len(), 3);
    assert_eq!(gm_p["contents"][2]["parts"].as_array().unwrap().len(), 2);

    // 4. Tolerant `http_request` (numeric header + JSON object body) & numeric `shell_exec` args!
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let captured_req = Arc::new(Mutex::new(String::new()));
    let cap_srv = Arc::clone(&captured_req);
    let echo_srv = tokio::spawn(async move {
        let Ok((mut sock, _)) = echo_listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        *cap_srv.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = "{\"logged_in\":true}";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.shutdown().await;
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-tolerant"));
    let origin = format!("http://{echo_addr}");
    store
        .open_case(
            "case-tolerant",
            "Verify tolerant tool argument parsing",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            crate::bench_tsec::benchmark_boundary_policy(1),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store, ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker, McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // Malformed tool JSON surfaces explicit error through ToolExecutor::execute.
    let bad_out = exec
        .execute(&ctx, "shell_exec", bad_resp.tool_calls[0].arguments.clone())
        .await;
    assert!(bad_out.is_error);
    assert!(bad_out.content.contains("Malformed or truncated JSON"));

    // Numeric header + JSON object body must preserve Cookie AND send JSON body + Content-Type!
    let http_out = exec
        .execute(
            &ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/api/login"),
                "headers": { "Cookie": "sid=keep_me", "X-Role-Id": 42 },
                "body": { "username": "alice", "password": "secret" }
            }),
        )
        .await;
    assert!(
        !http_out.is_error,
        "http_request failed: {}",
        http_out.content
    );
    let raw_http = captured_req.lock().unwrap().clone();
    let raw_lower = raw_http.to_ascii_lowercase();
    assert!(raw_lower.contains("cookie: sid=keep_me"));
    assert!(raw_lower.contains("x-role-id: 42"));
    assert!(raw_lower.contains("content-type: application/json"));
    assert!(raw_http.contains("\"username\":\"alice\""));

    // Numeric CLI argument in `shell_exec.args` is converted to string rather than silently dropped.
    let sh_out = exec
        .execute(
            &ctx,
            "shell_exec",
            json!({ "command": "printf", "args": ["%s-%s", "num", 99] }),
        )
        .await;
    assert!(!sh_out.is_error);
    assert!(sh_out.content.contains("num-99"));

    echo_srv.abort();
}

#[tokio::test]
async fn reasoning_models_gemini_thought_sig_cookie_jar_recon_dedup_and_worker_escalation_e2e() {
    // 1. OpenAI o3 / gpt-5 omits temperature!=1.0 and uses max_completion_tokens.
    let o3_payload = OpenAiCompatibleProvider::build_payload(&ChatRequest {
        model: "o3-mini".into(),
        system: "sys".into(),
        messages: vec![LlmMessage::User {
            content: "hi".into(),
        }],
        tools: Vec::new(),
        tool_choice: ToolChoicePolicy::Auto,
        temperature: Some(0.2),
        max_tokens: Some(4096),
    });
    assert!(o3_payload.get("temperature").is_none());
    assert!(o3_payload.get("max_tokens").is_none());
    assert_eq!(o3_payload["max_completion_tokens"], 4096);

    // 2. Gemini 2.5/3 `thoughtSignature` round-trips onto `functionCall` and strips `thought: true` blocks.
    let gem_resp = GeminiProvider::parse_response(&json!({
        "candidates": [{
            "content": {
                "parts": [
                    { "text": "internal secret chain of thought", "thought": true },
                    { "text": "Visible reasoning." },
                    {
                        "functionCall": { "name": "fs_list", "args": {} },
                        "thoughtSignature": "sig_xyz_987"
                    }
                ]
            }
        }]
    }))
    .unwrap();
    assert_eq!(gem_resp.text, "Visible reasoning.");
    assert_eq!(gem_resp.tool_calls.len(), 1);
    let gem_next_payload = GeminiProvider::build_payload(&ChatRequest {
        model: "gemini-2.5-pro".into(),
        system: String::new(),
        messages: vec![
            LlmMessage::User {
                content: "go".into(),
            },
            LlmMessage::Assistant {
                text: gem_resp.text,
                tool_calls: gem_resp.tool_calls,
            },
        ],
        tools: Vec::new(),
        tool_choice: ToolChoicePolicy::Auto,
        temperature: None,
        max_tokens: None,
    });
    assert_eq!(
        gem_next_payload["contents"][1]["parts"][1]["thoughtSignature"],
        "sig_xyz_987"
    );

    // 3. Stateful `session_slot` Cookie Jar + `RECON_STATE.md` deduplication + JSON Schema `body.type`.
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
                let resp = if first.contains("/step1-seed") {
                    "HTTP/1.1 200 OK\r\nSet-Cookie: flow_sid=abc777; Path=/\r\nContent-Length: 4\r\nConnection: close\r\n\r\nseed"
                        .to_string()
                } else if req.to_ascii_lowercase().contains("cookie: flow_sid=abc777") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nslot_verified"
                        .to_string()
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 7\r\nConnection: close\r\n\r\nno_slot"
                        .to_string()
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
            "slot-and-escalation",
            "Verify stateful session_slot Cookie Jar & T1->T2 turn-exhaustion escalation",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(1),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let defs = exec.definitions_for(ActorRole::Worker).await;
    let http_def = defs.iter().find(|d| d.name == "http_request").unwrap();
    assert_eq!(
        http_def.parameters["properties"]["body"]["type"], "string",
        "http_request.body must declare JSON Schema type for strict Gemini/OpenAI validators"
    );

    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let _ = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/step1-seed"), "session_slot": "flow1" }),
        )
        .await;
    let step2 = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "POST", "url": format!("{origin}/step2-check"), "session_slot": "flow1" }),
        )
        .await;
    assert!(
        step2.content.contains("slot_verified"),
        "session_slot Cookie Jar failed to persist Set-Cookie: {}",
        step2.content
    );

    // RECON_STATE.md line deduplication.
    broker
        .fs_append(
            ActorRole::Worker,
            "w1",
            "RECON_STATE.md",
            b"# API Map\n- [API] POST /api/v1/pay\n",
        )
        .unwrap();
    broker
        .fs_append(
            ActorRole::Worker,
            "w2",
            "RECON_STATE.md",
            b"- [API] POST /api/v1/pay\n- [API] GET /api/v1/profile\n",
        )
        .unwrap();
    let recon_txt = broker.fs_read("RECON_STATE.md", None, None).unwrap();
    assert_eq!(recon_txt.matches("/api/v1/pay").count(), 1);
    assert_eq!(recon_txt.matches("/api/v1/profile").count(), 1);

    // 4. Worker hitting `max_worker_turns_per_intent = 1` on T1 fast model escalates to T2 General!
    let t1_exhausted = ScriptedProvider::new(
        "t1-exhaust",
        vec![Box::new(|_| LlmResponse {
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: "tc_ex".into(),
                name: "fs_list".into(),
                arguments: json!({}),
            }],
            usage: TokenUsage::default(),
            reasoning_exhausted: false,
        })],
    );
    let t2_called = Arc::new(AtomicUsize::new(0));
    let t2_cnt = Arc::clone(&t2_called);
    let t2_general = ScriptedProvider::new(
        "t2-general",
        vec![Box::new(move |_| {
            t2_cnt.fetch_add(1, Ordering::SeqCst);
            LlmResponse {
                text: "Tier-2 General finished deep exploitation cleanly.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            }
        })],
    );

    let handle = MissionEngine::start(
        broker,
        McpRegistry::new(),
        MissionConfig {
            models: crate::engine::TieredModels {
                strong_provider: t2_general,
                strong_model: "mock-strong".into(),
                fast_provider: t1_exhausted,
                fast_model: "mock-fast".into(),
                verifier_model_label: None,
            },
            mission_mode: None,
            enable_swarm: true,
            enable_strategist: false,
            enable_proxy: false,
            strategist_cadence_revisions: 100,
            max_lead_turns_per_message: 2,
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
        let st = store.read_arc().unwrap();
        if let Some(seed) = st.intents.get("int-seed-1")
            && seed.status == IntentStatus::Completed
            && seed.escalation_tier == 2
        {
            assert_eq!(t2_called.load(Ordering::SeqCst), 1);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for T1->T2 worker escalation; intents={:?}",
            st.intents
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    handle.stop();
    srv.abort();
}

#[tokio::test]
async fn sse_error_truncation_utf8_mask_capsule_budget_and_eval_flags_regressions() {
    use crate::bench_enterprise::{AblationArm, parse_eval_flags};
    use crate::mcp::McpServerConfig;
    use crate::provider::{ProviderConfig, ProviderKind};

    // 1. UTF-8 multi-byte API key masking (#25.10).
    let cfg = ProviderConfig {
        id: "utf8".into(),
        name: "UTF8".into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: "https://api.example.test/v1".into(),
        api_key: "密钥前缀12345后缀测试".into(),
        default_model: "m".into(),
        fast_model: None,
        web_intel: None,
        max_output_tokens: None,
        max_concurrency: None,
        headers: Default::default(),
    };
    assert_eq!(cfg.masked().api_key, "密钥前缀...后缀测试");

    // 2. Gemini thoughtsTokenCount included in output_tokens (#54.4).
    let gm_parsed = GeminiProvider::parse_response(&json!({
        "candidates": [{ "content": { "parts": [{ "text": "ok" }] }, "finishReason": "STOP" }],
        "usageMetadata": { "promptTokenCount": 20, "candidatesTokenCount": 11, "thoughtsTokenCount": 37 }
    }))
    .unwrap();
    assert_eq!(gm_parsed.usage.output_tokens, 48);

    // 3. Anthropic overloaded_error SSE event & truncated SSE without message_stop (#33).
    let mut an_err = AnthropicStreamAccumulator::default();
    let res_err = an_err.push_event_checked(
        "claude",
        &json!({ "type": "error", "error": { "type": "overloaded_error", "message": "Overloaded" } }),
        None,
    );
    assert!(
        res_err.is_err()
            && res_err
                .unwrap_err()
                .to_string()
                .contains("overloaded_error")
    );

    let mut an_trunc = AnthropicStreamAccumulator::default();
    an_trunc
        .push_event_checked(
            "claude",
            &json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": "half" } }),
            None,
        )
        .unwrap();
    assert!(
        an_trunc.finish_checked("claude", false).is_err(),
        "truncated Anthropic stream without message_stop must fail"
    );

    // 4. OpenAI truncated SSE without [DONE]/finish_reason & Gemini promptFeedback.blockReason (#33).
    let mut oa_trunc = OpenAiStreamAccumulator::default();
    oa_trunc
        .push_chunk_checked(
            "openai",
            &json!({ "choices": [{ "delta": { "content": "partial" } }] }),
            None,
        )
        .unwrap();
    assert!(oa_trunc.finish_checked("openai", false).is_err());

    let mut gm_blocked = GeminiStreamAccumulator::default();
    assert!(
        gm_blocked
            .push_chunk_checked(
                "gemini",
                &json!({ "promptFeedback": { "blockReason": "SAFETY" } }),
                None
            )
            .is_err()
    );

    // 5. MCP disabled field honored (#46.3).
    let mcp_cfg: McpServerConfig = serde_json::from_value(json!({
        "name": "chrome-hook",
        "command": "python3",
        "disabled": true
    }))
    .unwrap();
    assert!(!mcp_cfg.is_active());

    // 6. Eval flag validation: unknown arm, duplicate arm, 64-bit workers overflow (#54.19).
    assert!(parse_eval_flags(&["--arms".into(), "A,E".into()]).is_err());
    assert!(parse_eval_flags(&["--arms".into(), "A,A".into()]).is_err());
    let parsed_w = parse_eval_flags(&["--workers".into(), "4294967297".into()]).unwrap();
    assert_eq!(parsed_w.workers, 8);
    assert_eq!(
        parsed_w.arms,
        vec![
            AblationArm::A,
            AblationArm::B,
            AblationArm::C,
            AblationArm::D
        ]
    );

    // 7. Lineage capsule > 3600 bytes truncates cleanly instead of dropping the whole capsule (#45, #54.6, #54.7).
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-cap"));
    store
        .open_case(
            "case-cap",
            "capsule budget check",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(32);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mut trace = crate::lineage::AttemptTrace::start(1_000);
    for idx in 0..35 {
        trace.record(
            "shell_exec",
            &json!({ "command": format!("python3 probe_{idx}_{}.py", "x".repeat(70)) }),
            &json!({
                "exit_code": 0,
                "stdout": format!("probe line {idx} {}", "结果".repeat(35)),
                "artifact_hash": "a日本語nonhexartifact"
            })
            .to_string(),
            false,
            12,
        );
    }
    let mut seed_intent = Intent {
        id: "int-big".into(),
        title: "Big probe".into(),
        description: "desc".into(),
        status: IntentStatus::Exhausted,
        attempt_count: 1,
        escalation_tier: 2,
        ..Intent::default()
    };
    let cap_hash = crate::lineage::persist_capsule(
        &broker,
        "worker-1",
        &seed_intent,
        &trace,
        IntentStatus::Exhausted,
        "checkpoint takeaway",
        None,
        2_000,
    )
    .unwrap();
    seed_intent.lineage_capsule_hash = Some(cap_hash);
    store
        .upsert_intent(ActorRole::Runtime, "test", seed_intent.clone())
        .unwrap();
    let rendered = crate::lineage::lineage_prompt(&broker, &seed_intent)
        .expect("large capsule must be truncated in-budget, never dropped!");
    assert!(rendered.len() <= 3600, "rendered len={}", rendered.len());
    assert!(rendered.contains("exit=0"), "rendered={rendered}");
    assert!(!rendered.contains("Some(Number"));
}

#[tokio::test]
async fn opencode_protocol_and_stream_degeneration_guards_work() {
    use crate::provider::{
        OpenAiCompatibleProvider, OpenAiStreamAccumulator, OpenAiWireProtocol, ProviderConfig,
        ProviderKind, ResponsesStreamAccumulator, build_provider, parse_tool_args_json_with_reason,
        resolve_openai_wire_route, with_llm_session_id,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Multi-route & custom endpoint preservation (`#96`).
    assert_eq!(
        resolve_openai_wire_route("https://opencode.ai/zen/v1", "glm-5", true),
        (
            "https://opencode.ai/zen/v1/chat/completions".into(),
            OpenAiWireProtocol::ChatCompletions
        )
    );
    assert_eq!(
        resolve_openai_wire_route("https://opencode.ai/zen/v1", "claude-sonnet-4-5", true),
        (
            "https://opencode.ai/zen/v1/messages".into(),
            OpenAiWireProtocol::AnthropicMessages
        )
    );
    assert_eq!(
        resolve_openai_wire_route("https://opencode.ai/zen/v1", "gpt-5.4", true),
        (
            "https://opencode.ai/zen/v1/responses".into(),
            OpenAiWireProtocol::Responses
        )
    );
    assert_eq!(
        resolve_openai_wire_route(
            "https://my-gw.example.internal/custom/opencode/chat/completions?ver=2",
            "claude-sonnet-4-5",
            true
        ),
        (
            "https://my-gw.example.internal/custom/opencode/chat/completions?ver=2".into(),
            OpenAiWireProtocol::ChatCompletions
        )
    );

    // 2. Interleaved `reasoning_content` round-tripping across multi-turn `tool_calls` (`#96`).
    let turn1_resp = OpenAiCompatibleProvider::parse_response(&json!({
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": null,
                "reasoning_content": "先检查 .env 再验证鉴权绕过",
                "tool_calls": [{
                    "id": "call_oc_rc_1",
                    "type": "function",
                    "function": { "name": "http_request", "arguments": "{\"method\":\"GET\",\"url\":\"https://t.test/.env\"}" }
                }]
            }
        }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 9 }
    }))
    .unwrap();
    let turn2_payload = OpenAiCompatibleProvider::build_chat_payload(
        &ChatRequest {
            model: "glm-5".into(),
            system: "sys".into(),
            messages: vec![
                LlmMessage::User {
                    content: "audit".into(),
                },
                LlmMessage::Assistant {
                    text: turn1_resp.text,
                    tool_calls: turn1_resp.tool_calls,
                },
                LlmMessage::ToolResult {
                    tool_call_id: "call_oc_rc_1".into(),
                    name: "http_request".into(),
                    content: "{\"status\":200}".into(),
                    is_error: false,
                },
            ],
            tools: Vec::new(),
            tool_choice: ToolChoicePolicy::Auto,
            temperature: Some(0.1),
            max_tokens: Some(1024),
        },
        true,
    );
    assert_eq!(
        turn2_payload["messages"][2]["reasoning_content"].as_str(),
        Some("先检查 .env 再验证鉴权绕过"),
        "historical assistant tool_calls turn must preserve interleaved reasoning_content"
    );

    // 3. Implicit EOF truncation under `finish_reason == "tool_calls"` & streaming degeneration (`#94` Item 7).
    let eof_args = parse_tool_args_json_with_reason("{\"query\":\"unfinished", Some("tool_calls"));
    assert_eq!(
        eof_args
            .get("__truncated_by_max_tokens")
            .and_then(Value::as_bool),
        Some(true),
        "EOF JSON cutoff must be flagged as max_tokens truncation even when gateway reports finish_reason='tool_calls'"
    );

    let mut degen_acc = OpenAiStreamAccumulator::default();
    degen_acc
        .push_chunk_checked(
            "glm-flash",
            &json!({
                "choices": [{
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_good_0",
                                "function": { "name": "http_request", "arguments": "{\"method\":\"GET\",\"url\":\"https://a.test\"}" }
                            },
                            {
                                "index": 1,
                                "id": "call_bad_1",
                                "function": { "name": "web_search", "arguments": format!("{{\"query\":\"x{}", "\n".repeat(1200)) }
                            }
                        ]
                    }
                }]
            }),
            None,
        )
        .unwrap();
    assert!(degen_acc.has_stream_degeneration());
    let degen_done = degen_acc.finish();
    assert_eq!(degen_done.tool_calls.len(), 2);
    assert_eq!(degen_done.tool_calls[0].arguments["method"], "GET");
    assert_eq!(
        degen_done.tool_calls[1].arguments["__stream_degenerated"].as_bool(),
        Some(true)
    );

    // 4. Live loopback wire test: `x-opencode-session` stability, `x-opencode-request` uniqueness,
    //    custom headers, AND `/responses` tool-calling wire round-trip (`#96`).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_reqs: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_reqs);
    let srv = tokio::spawn(async move {
        for i in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let mut total = 0usize;
                loop {
                    let n = sock.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                        let cl = hdr_str
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&buf[..total]).into_owned();
                let (hdrs, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                cap.lock()
                    .unwrap()
                    .push((hdrs.to_ascii_lowercase(), body.to_string()));
                let resp_body = if i == 0 {
                    r#"{"output":[{"type":"function_call","call_id":"call_resp_1","name":"http_request","arguments":"{\"method\":\"GET\",\"url\":\"https://t.test/\"}"}],"usage":{"input_tokens":15,"output_tokens":7}}"#
                } else {
                    r#"{"output":[{"type":"message","content":[{"type":"output_text","text":"DONE_OPENCODE"}]}],"usage":{"input_tokens":20,"output_tokens":4}}"#
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(http.as_bytes()).await;
            });
        }
    });

    let mut hdrs = std::collections::BTreeMap::new();
    hdrs.insert("X-Custom-Gateway".into(), "corp-edge-1".into());
    let cfg = ProviderConfig {
        id: "oc".into(),
        name: "OpenCode Test".into(),
        kind: ProviderKind::OpenCode,
        base_url: format!("http://{addr}/zen/v1"),
        api_key: "oc-secret-key-9999".into(),
        default_model: "gpt-5.4".into(),
        fast_model: Some("glm-4.7-flash".into()),
        web_intel: None,
        max_output_tokens: None,
        max_concurrency: None,
        headers: hdrs,
    };
    let prov = build_provider(&cfg).unwrap();
    with_llm_session_id("case-demo:worker-1".into(), async {
        let r1 = prov
            .complete(ChatRequest {
                model: "gpt-5.4".into(),
                system: "You are a pentester.".into(),
                messages: vec![LlmMessage::User {
                    content: "Start".into(),
                }],
                tools: vec![crate::provider::ToolDefinition {
                    name: "http_request".into(),
                    description: "probe".into(),
                    parameters: json!({"type":"object"}),
                }],
                tool_choice: ToolChoicePolicy::Auto,
                temperature: Some(1.0),
                max_tokens: Some(512),
            })
            .await
            .unwrap();
        assert_eq!(r1.tool_calls.len(), 1);
        assert_eq!(r1.tool_calls[0].name, "http_request");

        let r2 = prov
            .complete(ChatRequest {
                model: "gpt-5.4".into(),
                system: "You are a pentester.".into(),
                messages: vec![
                    LlmMessage::User {
                        content: "Start".into(),
                    },
                    LlmMessage::Assistant {
                        text: r1.text,
                        tool_calls: r1.tool_calls,
                    },
                    LlmMessage::ToolResult {
                        tool_call_id: "call_resp_1".into(),
                        name: "http_request".into(),
                        content: "{\"status\":200}".into(),
                        is_error: false,
                    },
                ],
                tools: Vec::new(),
                tool_choice: ToolChoicePolicy::Auto,
                temperature: Some(1.0),
                max_tokens: Some(512),
            })
            .await
            .unwrap();
        assert_eq!(r2.text, "DONE_OPENCODE");
    })
    .await;

    let seen = captured_reqs.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].0.starts_with("post /zen/v1/responses "));
    assert!(seen[0].0.contains("x-opencode-session: case-demo:worker-1"));
    assert!(seen[1].0.contains("x-opencode-session: case-demo:worker-1"));
    assert!(seen[0].0.contains("x-opencode-project: case-demo"));
    assert!(seen[0].0.contains("x-custom-gateway: corp-edge-1"));
    let extract_req_id = |h: &str| -> String {
        h.lines()
            .find_map(|l| {
                l.strip_prefix("x-opencode-request:")
                    .map(|v| v.trim().to_string())
            })
            .unwrap_or_default()
    };
    let req_id_1 = extract_req_id(&seen[0].0);
    let req_id_2 = extract_req_id(&seen[1].0);
    assert!(req_id_1.starts_with("req_") && req_id_2.starts_with("req_"));
    assert_ne!(
        req_id_1, req_id_2,
        "x-opencode-request must be unique per HTTP call"
    );
    assert!(seen[1].1.contains("\"function_call_output\""));

    let mut resp_acc = ResponsesStreamAccumulator::default();
    resp_acc
        .push_event_checked(
            "oc",
            &json!({"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"fc_1","name":"dns_lookup","arguments":""}}),
            None,
        )
        .unwrap();
    resp_acc
        .push_event_checked(
            "oc",
            &json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"domain\":\"example.com\"}"}),
            None,
        )
        .unwrap();
    resp_acc
        .push_event_checked(
            "oc",
            &json!({"type":"response.completed","response":{"usage":{"input_tokens":5,"output_tokens":6}}}),
            None,
        )
        .unwrap();
    let streamed = resp_acc.finish_checked("oc", false).unwrap();
    assert_eq!(streamed.tool_calls[0].name, "dns_lookup");
    assert_eq!(streamed.tool_calls[0].arguments["domain"], "example.com");
    srv.abort();
}

#[tokio::test]
async fn issue_100_reasoning_exhausted_recovery_in_worker_and_settlement_and_streaming_curator_watchdog()
 {
    // 1. Parser contract across OpenAI, OpenCode `/responses`, Anthropic, and Gemini:
    let oai_exhausted = crate::provider::OpenAiCompatibleProvider::parse_response(&json!({
        "choices": [{
            "finish_reason": "length",
            "message": { "content": "", "reasoning_content": "deep internal chain of thought..." }
        }],
        "usage": { "prompt_tokens": 100, "completion_tokens": 16384 }
    }))
    .unwrap();
    assert!(oai_exhausted.reasoning_exhausted);

    let resp_exhausted = crate::provider::OpenAiCompatibleProvider::parse_responses_body(&json!({
        "status": "incomplete",
        "incomplete_details": { "reason": "max_output_tokens" },
        "output": [{ "type": "reasoning", "summary": [] }],
        "usage": { "input_tokens": 50, "output_tokens": 16384 }
    }))
    .unwrap();
    assert!(resp_exhausted.reasoning_exhausted);

    let anth_exhausted = crate::provider::AnthropicProvider::parse_response(&json!({
        "stop_reason": "max_tokens",
        "content": [{ "type": "thinking", "thinking": "thinking..." }],
        "usage": { "input_tokens": 50, "output_tokens": 16384 }
    }))
    .unwrap();
    assert!(anth_exhausted.reasoning_exhausted);

    let gem_exhausted = crate::provider::GeminiProvider::parse_response(&json!({
        "candidates": [{
            "finishReason": "MAX_TOKENS",
            "content": { "parts": [{ "thought": true, "text": "thinking..." }] }
        }],
        "usageMetadata": { "promptTokenCount": 50, "candidatesTokenCount": 0, "thoughtsTokenCount": 8192 }
    }))
    .unwrap();
    assert!(gem_exhausted.reasoning_exhausted);

    // 2. Worker normal loop + settlement loop `reasoning_exhausted` empty-turn recovery:
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-100-empty-retry");
    let store = CaseStore::new(&case_dir);
    let pol = BoundaryPolicy {
        max_concurrent_workers: 1,
        ..Default::default()
    };
    store
        .open_case(
            "case-100-empty-retry",
            "Worker & settlement reasoning_exhausted recovery",
            vec![TargetSpec::HostPort {
                host: "app.example.test".into(),
                port: Some(443),
                protocol: Some("https".into()),
            }],
            pol,
        )
        .unwrap();

    // Seed two intents: `int-normal` (completes in normal loop after empty turn 1) and
    // `int-settle` (hits max_worker_turns_per_intent=1, then recovers from empty settlement turn 1!).
    let seed_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET /leak",
            br#"{"request":{"method":"GET","url":"https://app.example.test/leak"},"response":{"status":200,"body":"secret=1"}}"#,
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            holmes_kernel::Intent {
                id: "int-normal".into(),
                title: "Normal empty-turn recovery test".into(),
                description: "Test worker_max_tokens doubling on reasoning_exhausted".into(),
                kind: IntentKind::Explore,
                priority: 500,
                status: IntentStatus::Open,
                ..holmes_kernel::Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            holmes_kernel::Intent {
                id: "int-settle".into(),
                title: "Settlement empty-turn recovery test".into(),
                description: "Test settlement 16384 -> 24576 retry on reasoning_exhausted".into(),
                kind: IntentKind::Explore,
                priority: 400,
                status: IntentStatus::Open,
                ..holmes_kernel::Intent::default()
            },
        )
        .unwrap();

    struct RecoveryMockProvider {
        normal_calls: std::sync::Mutex<Vec<Option<u32>>>,
        settle_calls: std::sync::Mutex<Vec<Option<u32>>>,
        art_hash: String,
    }
    #[async_trait::async_trait]
    impl crate::provider::LlmProvider for RecoveryMockProvider {
        fn provider_name(&self) -> &str {
            "recovery-mock"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            let prompt_all = req
                .messages
                .iter()
                .map(|m| match m {
                    LlmMessage::User { content } => content.as_str(),
                    _ => "",
                })
                .collect::<Vec<_>>()
                .join("\n");
            let in_settlement = prompt_all.contains("[MANDATORY SETTLEMENT PHASE");
            if in_settlement {
                let mut g = self.settle_calls.lock().unwrap();
                g.push(req.max_tokens);
                if g.len() == 1 {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage {
                            input_tokens: 100,
                            output_tokens: 16384,
                            ..TokenUsage::default()
                        },
                        reasoning_exhausted: true,
                    });
                }
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-complete-settle".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "intent_id": "int-settle",
                            "outcome": "completed",
                            "summary": "Settlement completed cleanly after 24576 retry",
                            "artifact_hashes": [self.art_hash]
                        }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 120,
                        output_tokens: 64,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                });
            }
            if prompt_all.contains("Execute intent `int-normal`") {
                let mut g = self.normal_calls.lock().unwrap();
                g.push(req.max_tokens);
                if g.len() == 1 {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage {
                            input_tokens: 100,
                            output_tokens: 16384,
                            ..TokenUsage::default()
                        },
                        reasoning_exhausted: true,
                    });
                }
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-complete-normal".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "intent_id": "int-normal",
                            "outcome": "completed",
                            "summary": "Completed after reasoning_exhausted retry",
                            "artifact_hashes": [self.art_hash]
                        }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 120,
                        output_tokens: 80,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                });
            }
            if prompt_all.contains("Execute intent `int-settle`") {
                // Burn the 1 probe turn with a read call so Mandatory Settlement triggers!
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-probe-1".into(),
                        name: "fs_list".into(),
                        arguments: json!({}),
                    }],
                    usage: TokenUsage {
                        input_tokens: 80,
                        output_tokens: 40,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                });
            }
            Ok(LlmResponse {
                text: "done".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mock = Arc::new(RecoveryMockProvider {
        normal_calls: std::sync::Mutex::new(Vec::new()),
        settle_calls: std::sync::Mutex::new(Vec::new()),
        art_hash: seed_art.hash.clone(),
    });
    let prov_dyn: Arc<dyn crate::provider::LlmProvider> = mock.clone();
    let mut cfg = MissionConfig::with_single_provider(prov_dyn, "glm-5.4");
    cfg.enable_swarm = true;
    cfg.enable_strategist = false;
    cfg.max_worker_turns_per_intent = 1;
    cfg.auto_verify_findings = false;

    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();
    let wait_dl = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let st = store.read_arc().unwrap();
        let norm_done = st
            .intents
            .get("int-normal")
            .is_some_and(|i| i.status == IntentStatus::Completed);
        let settle_done = st
            .intents
            .get("int-settle")
            .is_some_and(|i| i.status == IntentStatus::Completed);
        if norm_done && settle_done {
            break;
        }
        assert!(
            tokio::time::Instant::now() < wait_dl,
            "timed out waiting for normal + settlement empty-turn recovery"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    handle.stop_and_wait(Duration::from_secs(2)).await;

    assert_eq!(
        *mock.normal_calls.lock().unwrap(),
        vec![Some(16384), Some(32768)],
        "Worker normal loop must bump max_tokens 16384 -> 32768 on reasoning_exhausted retry"
    );
    assert_eq!(
        *mock.settle_calls.lock().unwrap(),
        vec![Some(16384), Some(24576)],
        "Worker settlement loop must start at 16384 and bump to 24576 on reasoning_exhausted retry"
    );

    // 3. Streaming Curator Idle-Chunk Watchdog: active streaming chunks across multiple ticks
    //    exceeding a single idle window NEVER get cut early!
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::Finding {
                id: "f-cur-stream-100".into(),
                title: "Draft title".into(),
                class: holmes_kernel::FindingClass::CloudInfraMisconfig,
                severity_candidate: holmes_kernel::SeverityCandidate::Low,
                cwe: None,
                target: "https://app.example.test/leak".into(),
                summary: "Draft summary".into(),
                impact: "Draft impact".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [seed_art.hash.clone()].into(),
                verification: holmes_kernel::VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: "https://app.example.test/leak".into(),
                    headers: Default::default(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("secret=1".into()),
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
                status: holmes_kernel::FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 1,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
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

    struct SlowActiveStreamingCurator;
    #[async_trait::async_trait]
    impl crate::provider::LlmProvider for SlowActiveStreamingCurator {
        fn provider_name(&self) -> &str {
            "slow-streaming-curator"
        }
        async fn complete(&self, _req: ChatRequest) -> crate::Result<LlmResponse> {
            panic!("Curator must use complete_streaming, not blocking complete()!");
        }
        async fn complete_streaming(
            &self,
            _req: ChatRequest,
            on_delta: Option<crate::provider::DeltaCallback>,
        ) -> crate::Result<LlmResponse> {
            // Single idle budget is 140ms, total streaming duration is 6 * 55ms = 330ms (> 2x idle budget!),
            // emitting empty reasoning heartbeats `""` on each tick so the watchdog keeps renewing!
            for _ in 0..6 {
                tokio::time::sleep(Duration::from_millis(55)).await;
                if let Some(ref cb) = on_delta {
                    cb("");
                }
            }
            Ok(LlmResponse {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "tc-curate-100".into(),
                    name: "curate_findings".into(),
                    arguments: json!({
                        "patches": [{
                            "finding_id": "f-cur-stream-100",
                            "title": "精修后：接口敏感配置泄露",
                            "summary": "详细根因与响应特征说明",
                            "impact": "泄露内部密钥",
                            "remediation": "移除敏感接口返回字段"
                        }],
                        "curator_summary": "已完成第1批精修"
                    }),
                }],
                usage: TokenUsage {
                    input_tokens: 200,
                    output_tokens: 150,
                    ..TokenUsage::default()
                },
                reasoning_exhausted: false,
            })
        }
    }

    let cur_res = crate::engine::with_test_stream_watchdog_overrides_ms(
        140,
        3000,
        crate::engine::run_curator_pass(
            broker.clone(),
            Arc::new(SlowActiveStreamingCurator),
            "glm-5.4".into(),
            None,
            None,
        ),
    )
    .await;

    let cur_summary =
        cur_res.expect("Active streaming Curator must NOT time out while chunks arrive");
    assert_eq!(cur_summary.updated_count, 1);
    assert_eq!(
        store.read_arc().unwrap().findings["f-cur-stream-100"].title,
        "精修后：接口敏感配置泄露"
    );
}

#[tokio::test]
async fn issue_102_slice1_kv_cache_breakpoints_frozen_tools_and_cached_token_metrics() {
    use std::sync::atomic::AtomicBool;
    use tokio::sync::{mpsc, watch};

    use crate::graph::nodes::{
        LeadSession, LlmSemanticTruthJudge, execute_lead_invocation, execute_strategist_invocation,
    };
    use crate::provider::{
        OpenAiWireProtocol, ResponsesStreamAccumulator, active_llm_session_id,
        supports_openai_prompt_cache_key, with_llm_session_id,
    };
    use crate::trace::{
        TraceRecorder, UsageTracker, parse_trace_json_line_lossless, read_merged_case_trace_lines,
    };

    // 1. Anthropic `build_payload`: exact 3 ephemeral `cache_control` breakpoints + `tool_choice: {"type": "none"}`.
    let base_req = ChatRequest {
        model: "claude-sonnet-4-5".into(),
        system: "System prefix for KV cache.".into(),
        messages: vec![
            LlmMessage::User {
                content: "first user turn".into(),
            },
            LlmMessage::Assistant {
                text: "probing".into(),
                tool_calls: vec![
                    ToolCall {
                        id: "tu_1".into(),
                        name: "fs_list".into(),
                        arguments: json!({"path": "."}),
                    },
                    ToolCall {
                        id: "tu_2".into(),
                        name: "read_blackboard".into(),
                        arguments: json!({}),
                    },
                ],
            },
            LlmMessage::ToolResult {
                tool_call_id: "tu_1".into(),
                name: "fs_list".into(),
                content: "[\"a\"]".into(),
                is_error: false,
            },
            LlmMessage::ToolResult {
                tool_call_id: "tu_2".into(),
                name: "read_blackboard".into(),
                content: "{}".into(),
                is_error: false,
            },
        ],
        tools: vec![
            ToolDefinition {
                name: "fs_list".into(),
                description: "list files".into(),
                parameters: json!({"type": "object"}),
            },
            ToolDefinition {
                name: "read_blackboard".into(),
                description: "read blackboard".into(),
                parameters: json!({"type": "object"}),
            },
        ],
        tool_choice: ToolChoicePolicy::None,
        temperature: Some(0.2),
        max_tokens: Some(2048),
    };
    let an_payload = AnthropicProvider::build_payload(&base_req);
    assert_eq!(an_payload["tools"][0].get("cache_control"), None);
    assert_eq!(an_payload["tools"][1]["cache_control"]["type"], "ephemeral");
    assert_eq!(
        an_payload["system"][0]["text"],
        "System prefix for KV cache."
    );
    assert_eq!(
        an_payload["system"][0]["cache_control"]["type"],
        "ephemeral"
    );
    assert_eq!(an_payload["messages"].as_array().unwrap().len(), 3);
    assert_eq!(
        an_payload["messages"][0]["content"][0].get("cache_control"),
        None
    );
    assert_eq!(
        an_payload["messages"][2]["content"][0].get("cache_control"),
        None
    );
    assert_eq!(
        an_payload["messages"][2]["content"][1]["cache_control"]["type"],
        "ephemeral"
    );
    assert_eq!(an_payload["tool_choice"], json!({"type": "none"}));

    let mut empty_sys_req = base_req.clone();
    empty_sys_req.system.clear();
    empty_sys_req.tool_choice = ToolChoicePolicy::Auto;
    let an_empty_sys = AnthropicProvider::build_payload(&empty_sys_req);
    assert_eq!(an_empty_sys["system"], "");
    assert_eq!(an_empty_sys.get("tool_choice"), None);

    // 2. OpenAI Chat & Responses `prompt_cache_key` + `tool_choice: "none"` + 400 fallback + Gemini `toolConfig`.
    assert_eq!(active_llm_session_id(), None);
    assert!(supports_openai_prompt_cache_key(
        "https://api.openai.com/v1",
        false,
        OpenAiWireProtocol::ChatCompletions
    ));
    assert!(supports_openai_prompt_cache_key(
        "https://gw.example.test/v1",
        true,
        OpenAiWireProtocol::ChatCompletions
    ));
    assert!(supports_openai_prompt_cache_key(
        "https://gw.example.test/v1",
        false,
        OpenAiWireProtocol::Responses
    ));
    assert!(!supports_openai_prompt_cache_key(
        "https://open.bigmodel.cn/api/paas/v4",
        false,
        OpenAiWireProtocol::ChatCompletions
    ));

    with_llm_session_id("case-1:worker-1".into(), async {
        assert_eq!(active_llm_session_id().as_deref(), Some("case-1:worker-1"));
        let oa_chat = OpenAiCompatibleProvider::build_chat_payload(&base_req, true);
        assert_eq!(oa_chat["prompt_cache_key"], "case-1:worker-1");
        assert_eq!(oa_chat["tool_choice"], "none");

        let oa_resp = OpenAiCompatibleProvider::build_responses_payload(&base_req);
        assert_eq!(oa_resp["prompt_cache_key"], "case-1:worker-1");
        assert_eq!(oa_resp["tool_choice"], "none");
    })
    .await;

    let gm_none = GeminiProvider::build_payload(&base_req);
    assert_eq!(
        gm_none["toolConfig"]["functionCallingConfig"]["mode"],
        "NONE"
    );

    // Verify defensive HTTP 400 fallback strips `prompt_cache_key` and retries automatically.
    let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fb_addr = fb_listener.local_addr().unwrap();
    let seen_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_bodies);
    let fb_srv = tokio::spawn(async move {
        for attempt in 0..2 {
            let Ok((mut sock, _)) = fb_listener.accept().await else {
                break;
            };
            let mut buf = Vec::with_capacity(16384);
            let mut tmp = [0u8; 4096];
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
            let body = hdr_end_opt
                .and_then(|hend| buf.get(hend..hend.saturating_add(content_len).min(buf.len())))
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            seen_clone
                .lock()
                .unwrap()
                .push(serde_json::from_str(&body).unwrap_or(Value::Null));
            let (status, resp_body) = if attempt == 0 {
                (
                    "400 Bad Request",
                    r#"{"error":{"message":"Unknown parameter: 'prompt_cache_key'"}}"#,
                )
            } else {
                (
                    "200 OK",
                    r#"{"choices":[{"message":{"role":"assistant","content":"CACHE_KEY_STRIPPED_OK"}}],"usage":{"prompt_tokens":50,"completion_tokens":4,"prompt_tokens_details":{"cached_tokens":32}}}"#,
                )
            };
            let http = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = sock.write_all(http.as_bytes()).await;
        }
    });
    let oc_prov = OpenAiCompatibleProvider::new(
        "oc-fb".into(),
        format!("http://{fb_addr}/v1"),
        "sk-test".into(),
    )
    .unwrap()
    .with_opencode_mode(true);
    let fb_ok = with_llm_session_id("case-1:worker-1".into(), async {
        oc_prov
            .complete(ChatRequest {
                model: "gpt-4.1".into(),
                system: "sys".into(),
                messages: vec![LlmMessage::User {
                    content: "hi".into(),
                }],
                tools: Vec::new(),
                tool_choice: ToolChoicePolicy::Auto,
                temperature: Some(0.0),
                max_tokens: Some(64),
            })
            .await
            .unwrap()
    })
    .await;
    assert_eq!(fb_ok.text, "CACHE_KEY_STRIPPED_OK");
    assert_eq!(fb_ok.usage.cached_input_tokens, 32);
    {
        let bodies = seen_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0]["prompt_cache_key"], "case-1:worker-1");
        assert!(bodies[1].get("prompt_cache_key").is_none());
    }
    fb_srv.abort();

    // 3. `TokenUsage` cache metrics across OpenAI, Responses, Anthropic (sync & SSE), Gemini + `trace.jsonl`.
    let ds_parsed = OpenAiCompatibleProvider::parse_response(&json!({
        "choices": [{ "message": { "content": "ok" } }],
        "usage": {
            "prompt_tokens": 1000,
            "completion_tokens": 40,
            "prompt_cache_hit_tokens": 800,
            "prompt_tokens_details": { "cache_creation_input_tokens": 120 }
        }
    }))
    .unwrap();
    assert_eq!(ds_parsed.usage.input_tokens, 1000);
    assert_eq!(ds_parsed.usage.cached_input_tokens, 800);
    assert_eq!(ds_parsed.usage.cache_write_input_tokens, 120);

    let mut oa_stream = OpenAiStreamAccumulator::default();
    oa_stream.push_chunk(
        &json!({
            "choices": [{ "delta": { "content": "hi" }, "finish_reason": "stop" }],
            "usage": {
                "prompt_tokens": 500,
                "completion_tokens": 10,
                "prompt_tokens_details": { "cached_tokens": 384, "cache_creation_input_tokens": 64 }
            }
        }),
        None,
    );
    let oa_done = oa_stream.finish();
    assert_eq!(oa_done.usage.cached_input_tokens, 384);
    assert_eq!(oa_done.usage.cache_write_input_tokens, 64);

    let resp_parsed = OpenAiCompatibleProvider::parse_responses_body(&json!({
        "output": [{ "type": "message", "content": [{ "type": "output_text", "text": "ok" }] }],
        "usage": { "input_tokens": 600, "output_tokens": 20, "input_tokens_details": { "cached_tokens": 512 } }
    }))
    .unwrap();
    assert_eq!(resp_parsed.usage.input_tokens, 600);
    assert_eq!(resp_parsed.usage.cached_input_tokens, 512);

    let mut resp_stream = ResponsesStreamAccumulator::default();
    resp_stream.push_event(
        &json!({
            "type": "response.completed",
            "response": {
                "usage": { "input_tokens": 700, "output_tokens": 15, "input_tokens_details": { "cached_tokens": 640 } }
            }
        }),
        None,
    );
    assert_eq!(resp_stream.finish().usage.cached_input_tokens, 640);

    // Anthropic: `input_tokens = uncached + cache_read + cache_write` in both sync & SSE!
    let an_sync = AnthropicProvider::parse_response(&json!({
        "content": [{ "type": "text", "text": "cached reply" }],
        "usage": {
            "input_tokens": 50,
            "cache_read_input_tokens": 1200,
            "cache_creation_input_tokens": 300,
            "output_tokens": 45
        }
    }))
    .unwrap();
    assert_eq!(an_sync.usage.input_tokens, 1550);
    assert_eq!(an_sync.usage.cached_input_tokens, 1200);
    assert_eq!(an_sync.usage.cache_write_input_tokens, 300);
    assert_eq!(an_sync.usage.output_tokens, 45);

    let mut an_sse = AnthropicStreamAccumulator::default();
    an_sse.push_event(
        &json!({
            "type": "message_start",
            "message": {
                "usage": {
                    "input_tokens": 40,
                    "cache_read_input_tokens": 900,
                    "cache_creation_input_tokens": 100,
                    "output_tokens": 1
                }
            }
        }),
        None,
    );
    an_sse.push_event(
        &json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": "hello" }
        }),
        None,
    );
    an_sse.push_event(
        &json!({
            "type": "message_delta",
            "delta": { "stop_reason": "end_turn" },
            "usage": { "output_tokens": 33 }
        }),
        None,
    );
    let an_sse_done = an_sse.finish();
    assert_eq!(an_sse_done.usage.input_tokens, 1040);
    assert_eq!(an_sse_done.usage.cached_input_tokens, 900);
    assert_eq!(an_sse_done.usage.cache_write_input_tokens, 100);
    assert_eq!(an_sse_done.usage.output_tokens, 33);

    let gm_sync = GeminiProvider::parse_response(&json!({
        "candidates": [{ "content": { "parts": [{ "text": "ok" }] } }],
        "usageMetadata": { "promptTokenCount": 800, "candidatesTokenCount": 25, "cachedContentTokenCount": 600 }
    }))
    .unwrap();
    assert_eq!(gm_sync.usage.input_tokens, 800);
    assert_eq!(gm_sync.usage.cached_input_tokens, 600);

    let mut gm_sse = GeminiStreamAccumulator::default();
    gm_sse.push_chunk(
        &json!({
            "candidates": [{ "content": { "parts": [{ "text": "ok" }] }, "finishReason": "STOP" }],
            "usageMetadata": { "promptTokenCount": 900, "candidatesTokenCount": 12, "cachedContentTokenCount": 750 }
        }),
        None,
    );
    assert_eq!(gm_sse.finish().usage.cached_input_tokens, 750);

    // 4. `TraceRecorder`, `UsageTracker`, `BlindJudge` session affinity, Lead Settlement, & Strategist Turn 2.
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-102");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-102",
            "Verify Issue #102 Slice 1 frozen tools & cache metrics",
            vec![TargetSpec::HostPort {
                host: "127.0.0.1".into(),
                port: Some(8080),
                protocol: Some("http".into()),
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (ev_tx, _) = broadcast::channel(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    broker
        .fs_write(
            ActorRole::Runtime,
            "runtime-broker",
            "RECON_STATE.md",
            b"# Recon\n- seed\n",
        )
        .unwrap();

    let tracker = Arc::new(UsageTracker::default());
    let snap = tracker.record(&an_sync.usage);
    assert_eq!(snap.input_tokens, 1550);
    assert_eq!(snap.cached_input_tokens, 1200);
    assert_eq!(snap.cache_write_input_tokens, 300);

    let tr = TraceRecorder::new(broker.clone(), "worker", "worker-1");
    tr.record_llm_call("claude-sonnet-4-5", 1, 42, 2048, false, Ok(&an_sync));

    // Verify `LlmSemanticTruthJudge` binds `case-102:blind-judge` session affinity!
    struct JudgeSessionProbeProvider {
        seen_sid: Mutex<Option<String>>,
    }
    #[async_trait]
    impl LlmProvider for JudgeSessionProbeProvider {
        fn provider_name(&self) -> &str {
            "judge-probe"
        }
        async fn complete(&self, _req: ChatRequest) -> Result<LlmResponse> {
            *self.seen_sid.lock().unwrap() = active_llm_session_id();
            Ok(LlmResponse {
                text: r#"{"verdict":"verified","reason":"confirmed"}"#.into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }
    let judge_prov = Arc::new(JudgeSessionProbeProvider {
        seen_sid: Mutex::new(None),
    });
    let judge = LlmSemanticTruthJudge::new(
        broker.clone(),
        Arc::clone(&judge_prov) as Arc<dyn LlmProvider>,
        "judge-m".into(),
        Some(Arc::clone(&tracker)),
    );
    let pkt = holmes_runtime::BlindJudgePacket {
        finding_id: "f-1".into(),
        instance_id: None,
        class: FindingClass::CloudInfraMisconfig,
        severity_candidate: SeverityCandidate::High,
        target: "http://127.0.0.1:8080".into(),
        spec_kind: "http_replay".into(),
        tier1_passed: true,
        tier1_summary: "200 OK".into(),
        role_identity_anchors: BTreeMap::new(),
        tier1_wire_evidence: Vec::new(),
        original_wire_artifacts: Vec::new(),
        command_poc_audit: None,
        origin_fault_baselines: Vec::new(),
        claim_kind: None,
        tier1_witness_audit: None,
        origin_auth_transport: None,
        static_code_audit: None,
    };
    let _ = holmes_runtime::SemanticTruthJudge::judge(&judge, &pkt)
        .await
        .unwrap();
    assert_eq!(
        judge_prov.seen_sid.lock().unwrap().as_deref(),
        Some("case-102:blind-judge")
    );

    // Lead Settlement: 4 active turns + 1 settlement turn -> `tool_choice == None` & 100% identical `tools`!
    struct LeadSettleProbe {
        seen: Mutex<Vec<(Vec<ToolDefinition>, ToolChoicePolicy)>>,
    }
    #[async_trait]
    impl LlmProvider for LeadSettleProbe {
        fn provider_name(&self) -> &str {
            "lead-settle-probe"
        }
        async fn complete(&self, req: ChatRequest) -> Result<LlmResponse> {
            let mut g = self.seen.lock().unwrap();
            let idx = g.len();
            g.push((req.tools.clone(), req.tool_choice));
            if idx < 4 {
                Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: format!("lead_tc_{idx}"),
                        name: "read_blackboard".into(),
                        arguments: json!({}),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                })
            } else {
                Ok(LlmResponse {
                    text: "本轮已完成关键进展同步。\n\n### 被搁置方向\n无".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                })
            }
        }
    }
    let lead_probe = Arc::new(LeadSettleProbe {
        seen: Mutex::new(Vec::new()),
    });
    let mut lead_cfg = MissionConfig::with_single_provider(
        Arc::clone(&lead_probe) as Arc<dyn LlmProvider>,
        "mock-lead",
    );
    lead_cfg.enable_swarm = true;
    lead_cfg.max_lead_turns_per_message = 4;
    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let (_chat_tx, chat_rx) = mpsc::channel(8);
    let (_steer_tx, steer_rx) = mpsc::channel(8);
    let lead_session = LeadSession::new(&broker, &executor, &lead_cfg, chat_rx, steer_rx);
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let lead_inflight = Arc::new(AtomicUsize::new(1));
    let resume_pending = Arc::new(AtomicBool::new(false));
    let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel();
    let _ = execute_lead_invocation(
        lead_session,
        "汇报当前进展".into(),
        false,
        executor.clone(),
        lead_cfg,
        cancel_rx.clone(),
        Arc::clone(&tracker),
        Arc::clone(&lead_inflight),
        resume_pending,
        cmd_tx,
    )
    .await;
    {
        let calls = lead_probe.seen.lock().unwrap();
        assert_eq!(
            calls.len(),
            5,
            "Expected 4 Active turns + 1 Settlement turn"
        );
        for i in 0..4 {
            assert_eq!(calls[i].1, ToolChoicePolicy::Auto);
            assert_eq!(calls[i].0, calls[0].0);
        }
        assert_eq!(calls[4].1, ToolChoicePolicy::None);
        assert_eq!(
            serde_json::to_string(&calls[4].0).unwrap(),
            serde_json::to_string(&calls[0].0).unwrap(),
            "Lead Settlement must send byte-identical tools schema as ActivePhase!"
        );
    }

    // Strategist Turn 2: keeps 100% identical `tools` vector (including `fs_read`) and rejects `fs_read` at execution!
    struct StratCommitProbe {
        seen_tools: Mutex<Vec<Vec<ToolDefinition>>>,
    }
    #[async_trait]
    impl LlmProvider for StratCommitProbe {
        fn provider_name(&self) -> &str {
            "strat-commit-probe"
        }
        async fn complete(&self, req: ChatRequest) -> Result<LlmResponse> {
            let mut g = self.seen_tools.lock().unwrap();
            let turn = g.len();
            g.push(req.tools.clone());
            if turn == 0 {
                Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "st_read_0".into(),
                        name: "fs_read".into(),
                        arguments: json!({"path": "RECON_STATE.md"}),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                })
            } else {
                Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![
                        ToolCall {
                            id: "st_read_blocked".into(),
                            name: "fs_read".into(),
                            arguments: json!({"path": "RECON_STATE.md"}),
                        },
                        ToolCall {
                            id: "st_upsert_1".into(),
                            name: "upsert_intent".into(),
                            arguments: json!({
                                "id": "int-strat-102",
                                "kind": "explore",
                                "title": "Verify frozen strategist schema",
                                "description": "Created on commit turn",
                                "priority": 400
                            }),
                        },
                    ],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                })
            }
        }
    }
    let strat_probe = Arc::new(StratCommitProbe {
        seen_tools: Mutex::new(Vec::new()),
    });
    let strat_cfg = MissionConfig::with_single_provider(
        Arc::clone(&strat_probe) as Arc<dyn LlmProvider>,
        "mock-strat",
    );
    let strat_inflight = Arc::new(AtomicUsize::new(0));
    let _ = execute_strategist_invocation(
        executor,
        strat_cfg,
        cancel_rx,
        Arc::clone(&tracker),
        Arc::new(AtomicUsize::new(0)),
        strat_inflight,
        false,
        None,
    )
    .await;
    {
        let st_tools = strat_probe.seen_tools.lock().unwrap();
        assert_eq!(st_tools.len(), 2);
        assert!(st_tools[1].iter().any(|t| t.name == "fs_read"));
        assert_eq!(
            serde_json::to_string(&st_tools[0]).unwrap(),
            serde_json::to_string(&st_tools[1]).unwrap(),
            "Strategist Turn 2 must preserve byte-identical tools schema as Turn 1!"
        );
    }
    assert!(
        store
            .read_arc()
            .unwrap()
            .intents
            .contains_key("int-strat-102")
    );

    let trace_entries: Vec<Value> = read_merged_case_trace_lines(&case_dir)
        .iter()
        .flat_map(|l| parse_trace_json_line_lossless(l))
        .collect();
    assert!(trace_entries.iter().any(|e| {
        e["kind"] == "llm_call"
            && e["model"] == "claude-sonnet-4-5"
            && e["input_tokens"] == 1550
            && e["cached_input_tokens"] == 1200
            && e["cache_write_input_tokens"] == 300
    }));
    assert!(trace_entries.iter().any(|e| {
        e["kind"] == "tool_exec"
            && e["actor"] == "strategist"
            && e["tool_name"] == "fs_read"
            && e["is_error"] == true
            && e["error_preview"]
                .as_str()
                .is_some_and(|s| s.contains("disabled on Strategist commit turn"))
    }));
}
