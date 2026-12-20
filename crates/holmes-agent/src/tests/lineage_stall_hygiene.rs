use super::common::{
    ScriptedProvider, assistant_turns, intent_status_of, is_worker, loopback_origin_target,
    one_call, open_switch_case, recurring, reply, settlement_notice, spawn_counting_target,
    switched_mission, wait_until,
};
use crate::engine::{MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{
    ChatRequest, LlmMessage, LlmProvider, LlmResponse, OpenAiCompatibleProvider, TokenUsage,
    ToolCall, ToolChoicePolicy,
};
use crate::tools::{ToolContext, ToolExecutor};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, ChatRole, FindingStatus, Intent, IntentKind,
    IntentStatus, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn lineage_capsule_hands_the_tier_two_worker_what_tier_one_already_tried() {
    for capsule_on in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let (port, _hits, tgt_task) = spawn_counting_target().await;
        let origin = format!("http://127.0.0.1:{port}");
        let store = open_switch_case(&temp.path().join("case"), "case-lineage", &origin);
        let (tx, _) = broadcast::channel(64);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
        let systems: Arc<Mutex<Vec<String>>> = Arc::default();

        // Tier 1 spends its whole budget probing four different paths. Tier 2 either
        // continues from the capsule (and stops repeating) or, without one, probes again.
        let brain = {
            let systems = Arc::clone(&systems);
            let origin = origin.clone();
            Arc::new(move |req: &ChatRequest| {
                if !is_worker(req) {
                    return reply("ok");
                }
                assert!(req.system.contains("Veteran Specialist"));
                assert!(!req.system.contains("ScopedContextLens"));
                assert!(!req.system.contains("worker-"));
                assert!(!req.system.contains("[LINEAGE CAPSULE"));
                let first_user = match req.messages.first() {
                    Some(LlmMessage::User { content }) => content.clone(),
                    other => panic!("expected LlmMessage::User[0], got {other:?}"),
                };
                assert!(first_user.contains("ScopedContextLens"));
                systems.lock().unwrap().push(first_user.clone());
                if settlement_notice(req).is_some() {
                    return reply("Checkpoint: four paths probed.");
                }
                if first_user.contains("[LINEAGE CAPSULE") {
                    return reply("Continued from the capsule without repeating anything.");
                }
                let turn = assistant_turns(req);
                one_call(
                    &format!("c{turn}"),
                    "http_request",
                    json!({ "method": "GET", "url": format!("{origin}/p{turn}") }),
                )
            }) as Arc<dyn Fn(&ChatRequest) -> LlmResponse + Send + Sync>
        };
        let cfg = switched_mission(
            recurring(brain),
            crate::engine::AblationSwitches {
                lineage_capsule: capsule_on,
                ..crate::engine::AblationSwitches::all_off()
            },
            4,
        );
        let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
            .await
            .unwrap();
        let settled = wait_until(Duration::from_secs(30), || {
            matches!(
                intent_status_of(&store, "int-seed-1"),
                Some(IntentStatus::Completed | IntentStatus::Exhausted)
            )
        })
        .await;
        handle.stop();
        assert!(settled, "timeout (capsule_on={capsule_on})");
        let state = store.read_arc().unwrap();
        let intent = &state.intents["int-seed-1"];
        let prompts = systems.lock().unwrap().clone();
        let with_capsule: Vec<&String> = prompts
            .iter()
            .filter(|s| s.contains("[LINEAGE CAPSULE"))
            .collect();

        if capsule_on {
            assert_eq!(intent.status, IntentStatus::Completed);
            assert_eq!(with_capsule.len(), 1, "exactly the tier-2 attempt sees it");
            let hash = intent
                .lineage_capsule_hash
                .clone()
                .expect("the tier-1 capsule stays cited");
            assert_eq!(
                state.artifacts[&hash].media_type,
                crate::lineage::CAPSULE_MEDIA_TYPE
            );
            let capsule: Value =
                serde_json::from_slice(&store.read_artifact(&hash).unwrap()).unwrap();
            assert_eq!(capsule["schema"], "holmes.lineage_capsule.v1");
            assert_eq!(capsule["intent_id"], "int-seed-1");
            assert_eq!(capsule["outcome"], "reopened");
            assert_eq!(capsule["turns"], 4);
            assert!(
                capsule["takeaway"]
                    .as_str()
                    .unwrap()
                    .contains("four paths probed")
            );
            let calls = capsule["tool_calls"].as_array().unwrap();
            assert_eq!(calls.len(), 4);
            assert!(calls.iter().enumerate().all(|(idx, c)| {
                c["seq"].as_u64() == Some(idx as u64 + 1)
                    && c["tool"] == "http_request"
                    && c["ok"] == true
                    && c["artifact"].as_str().is_some_and(|h| h.len() == 64)
                    && c["gist"]
                        .as_str()
                        .is_some_and(|g| g.starts_with("status=200"))
            }));
            assert_eq!(capsule["artifacts"].as_array().unwrap().len(), 4);
            assert!(capsule["prior_capsule"].is_null());

            let tier2 = with_capsule[0];
            assert!(
                tier2.contains("From earlier attempt on this intent `int-seed-1`"),
                "{tier2}"
            );
            assert!(
                tier2.contains("ended reopened. Takeaway: Checkpoint: four paths probed."),
                "{tier2}"
            );
            assert!(tier2.contains("Already tried (4 call(s)):"));
            assert!(
                tier2.contains("1. http_request {\"method\":\"GET\",\"url\":\"http://127.0.0.1:")
                    && tier2.contains("/p3\"} → status=200 len=2 artifact="),
                "{tier2}"
            );
            assert!(tier2.contains("Do not repeat these calls unless something changed."));
            assert!(tier2.contains(&format!("fs_read(\"artifact:{hash}\")")));
            // The capsule sits right after the lens and before the playbook.
            assert!(
                tier2.contains(&format!(
                    "Full capsule: fs_read(\"artifact:{hash}\").\n\n[TACTICAL PLAYBOOK"
                )),
                "{tier2}"
            );
        } else {
            assert_eq!(
                intent.status,
                IntentStatus::Exhausted,
                "without a capsule tier 2 repeats the whole budget"
            );
            assert!(with_capsule.is_empty());
            assert!(intent.lineage_capsule_hash.is_none());
            assert!(
                !state
                    .artifacts
                    .values()
                    .any(|m| m.media_type == crate::lineage::CAPSULE_MEDIA_TYPE),
                "switched off writes no capsule"
            );
        }
        tgt_task.abort();
    }
}

#[tokio::test]
async fn parent_intent_id_hands_a_continuation_the_parents_capsule() {
    let temp = tempfile::tempdir().unwrap();
    let (port, _hits, tgt_task) = spawn_counting_target().await;
    let origin = format!("http://127.0.0.1:{port}");
    let store = open_switch_case(&temp.path().join("case"), "case-parent", &origin);
    let (tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let systems: Arc<Mutex<Vec<String>>> = Arc::default();
    let brain = {
        let systems = Arc::clone(&systems);
        let origin = origin.clone();
        Arc::new(move |req: &ChatRequest| {
            if !is_worker(req) {
                return reply("ok");
            }
            assert!(req.system.contains("Veteran Specialist"));
            assert!(!req.system.contains("ScopedContextLens"));
            assert!(!req.system.contains("worker-"));
            let first_user = match req.messages.first() {
                Some(LlmMessage::User { content }) => content.clone(),
                other => panic!("expected LlmMessage::User[0], got {other:?}"),
            };
            assert!(first_user.contains("ScopedContextLens"));
            systems.lock().unwrap().push(first_user.clone());
            if first_user.contains("From parent intent") {
                return reply("Continuation done without repeating the parent's work.");
            }
            let turn = assistant_turns(req);
            match turn {
                0 | 1 => one_call(
                    &format!("p{turn}"),
                    "http_request",
                    json!({ "method": "GET", "url": format!("{origin}/parent{turn}") }),
                ),
                2 => one_call(
                    "close",
                    "complete_intent",
                    json!({ "outcome": "completed", "summary": "Parent checkpoint: two paths probed." }),
                ),
                _ => reply("Parent wrapped up."),
            }
        }) as Arc<dyn Fn(&ChatRequest) -> LlmResponse + Send + Sync>
    };
    let cfg = switched_mission(
        recurring(brain),
        crate::engine::AblationSwitches {
            lineage_capsule: true,
            ..crate::engine::AblationSwitches::all_off()
        },
        12,
    );
    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();

    // The parent closes itself from inside the attempt: its capsule is attached anyway.
    assert!(
        wait_until(Duration::from_secs(20), || {
            intent_status_of(&store, "int-seed-1") == Some(IntentStatus::Completed)
        })
        .await
    );
    wait_until(Duration::from_secs(5), || {
        store
            .read_arc()
            .map(|s| s.intents["int-seed-1"].lineage_capsule_hash.is_some())
            .unwrap_or(false)
    })
    .await;
    let state = store.read_arc().unwrap();
    let parent_hash = state.intents["int-seed-1"]
        .lineage_capsule_hash
        .clone()
        .expect("parent capsule attached after complete_intent");
    let capsule: Value =
        serde_json::from_slice(&store.read_artifact(&parent_hash).unwrap()).unwrap();
    assert_eq!(capsule["outcome"], "completed");
    let tools: Vec<&str> = capsule["tool_calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["tool"].as_str().unwrap())
        .collect();
    assert_eq!(tools, ["http_request", "http_request", "complete_intent"]);
    drop(state);

    let planner = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let strategist = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    // The schema advertises the parameter only while the subsystem is switched on.
    async fn upsert_has_parent_param(executor: &ToolExecutor) -> bool {
        executor
            .definitions_for(ActorRole::Strategist)
            .await
            .into_iter()
            .find(|d| d.name == "upsert_intent")
            .is_some_and(|d| d.parameters["properties"].get("parent_intent_id").is_some())
    }
    assert!(upsert_has_parent_param(&planner).await);
    let off = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(crate::engine::AblationSwitches::all_off());
    assert!(!upsert_has_parent_param(&off).await);

    // 1. Explicit lineage.
    let out = planner
        .execute(
            &strategist,
            "upsert_intent",
            json!({
                "id": "int-child",
                "title": "Continue the surface work",
                "description": "Pick up where the earlier intent stopped.",
                "parent_intent_id": "int-seed-1",
            }),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert!(
        wait_until(Duration::from_secs(20), || {
            intent_status_of(&store, "int-child") == Some(IntentStatus::Completed)
        })
        .await
    );
    {
        let state = store.read_arc().unwrap();
        assert_eq!(
            state.intents["int-child"].parent_intent_id.as_deref(),
            Some("int-seed-1")
        );
        let prompts = systems.lock().unwrap().clone();
        let child_prompt = prompts
            .iter()
            .find(|s| s.contains("From parent intent `int-seed-1`"))
            .expect("the child's worker was handed the parent's capsule");
        assert!(
            child_prompt
                .contains("ended completed. Takeaway: Parent checkpoint: two paths probed.")
        );
        assert!(
            child_prompt
                .contains("2. http_request {\"method\":\"GET\",\"url\":\"http://127.0.0.1:")
        );
    }

    // 2. The planner forgot the parameter but named the intent: linked deterministically.
    let out = planner
        .execute(
            &strategist,
            "upsert_intent",
            json!({
                "id": "int-child-auto",
                "title": "Second pass on the surface",
                "description": "Continue int-seed-1 from its checkpoint; do not re-probe its two paths.",
            }),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert!(
        wait_until(Duration::from_secs(20), || {
            intent_status_of(&store, "int-child-auto") == Some(IntentStatus::Completed)
        })
        .await
    );
    {
        let state = store.read_arc().unwrap();
        assert_eq!(
            state.intents["int-child-auto"].parent_intent_id.as_deref(),
            Some("int-seed-1")
        );
        assert!(
            systems
                .lock()
                .unwrap()
                .iter()
                .filter(|s| s.contains("From parent intent `int-seed-1`"))
                .count()
                >= 2
        );
    }

    // 3. A parent that is not on the blackboard is refused...
    let out = planner
        .execute(
            &strategist,
            "upsert_intent",
            json!({ "id": "int-bad", "title": "t", "description": "d", "parent_intent_id": "int-missing", "status": "parked" }),
        )
        .await;
    assert!(
        out.is_error && out.content.contains("parent_intent_id 'int-missing'"),
        "{}",
        out.content
    );
    assert!(intent_status_of(&store, "int-bad").is_none());
    // ...and switched off the parameter is ignored, not honoured silently.
    let out = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(crate::engine::AblationSwitches::all_off())
        .execute(
            &strategist,
            "upsert_intent",
            json!({ "id": "int-child-off", "title": "t", "description": "d", "parent_intent_id": "int-seed-1", "status": "parked" }),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    assert_eq!(
        store.read_arc().unwrap().intents["int-child-off"].parent_intent_id,
        None
    );
    handle.stop();
    tgt_task.abort();
}

#[tokio::test]
async fn stall_guard_ends_an_attempt_that_keeps_crashing_or_repeating_the_same_probe() {
    // (label, guard on, crashing script, probe calls with the guard, without)
    let matrix = [
        ("crashing script", true, true, 6usize, 20usize),
        ("crashing script", false, true, 6, 20),
        ("repeated probe", true, false, 13, 20),
        ("repeated probe", false, false, 13, 20),
    ];
    for (label, guard_on, crashing, on_calls, off_calls) in matrix {
        let temp = tempfile::tempdir().unwrap();
        let (port, _hits, tgt_task) = spawn_counting_target().await;
        let origin = format!("http://127.0.0.1:{port}");
        let store = open_switch_case(&temp.path().join("case"), "case-stall", &origin);
        let mut policy = store.read_arc().unwrap().policy.clone();
        policy.max_concurrent_workers = 1;
        store
            .update_policy(store.read_arc().unwrap().revision, policy, "one worker")
            .unwrap();
        let (tx, _) = broadcast::channel(64);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
        let notices: Arc<Mutex<Vec<String>>> = Arc::default();
        let brain = {
            let notices = Arc::clone(&notices);
            let origin = origin.clone();
            Arc::new(move |req: &ChatRequest| {
                if !is_worker(req) {
                    return reply("ok");
                }
                if let Some(notice) = settlement_notice(req) {
                    notices.lock().unwrap().push(notice);
                    return reply("Checkpoint: nothing working on this line.");
                }
                if crashing {
                    one_call(
                        "crash",
                        "shell_exec",
                        json!({ "command": "python3", "args": ["-c", "def f(:"] }),
                    )
                } else {
                    one_call(
                        "again",
                        "http_request",
                        json!({ "method": "GET", "url": format!("{origin}/same") }),
                    )
                }
            }) as Arc<dyn Fn(&ChatRequest) -> LlmResponse + Send + Sync>
        };
        let cfg = switched_mission(
            recurring(brain),
            crate::engine::AblationSwitches {
                stall_guard: guard_on,
                ..crate::engine::AblationSwitches::all_off()
            },
            10,
        );
        let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
            .await
            .unwrap();
        let settled = wait_until(Duration::from_secs(60), || {
            matches!(
                intent_status_of(&store, "int-seed-1"),
                Some(IntentStatus::Completed | IntentStatus::Exhausted)
            )
        })
        .await;
        handle.stop();
        assert!(settled, "timeout ({label}, guard_on={guard_on})");
        let state = store.read_arc().unwrap();
        assert_eq!(state.intents["int-seed-1"].status, IntentStatus::Exhausted);
        let tool = if crashing {
            "shell_exec"
        } else {
            "http_request"
        };
        let probe_calls = state
            .executions
            .values()
            .filter(|e| e.tool == tool && e.intent_id.as_deref() == Some("int-seed-1"))
            .count();
        let notices = notices.lock().unwrap().clone();
        let expected = if guard_on { on_calls } else { off_calls };
        assert_eq!(
            probe_calls, expected,
            "{label}, guard_on={guard_on}: turns spent on a dead line"
        );
        let stall_notices = notices
            .iter()
            .filter(|n| n.contains("[STALLGUARD] Probing was stopped early"))
            .count();
        if guard_on {
            assert_eq!(stall_notices, 2, "{label}: both attempts were cut short");
            if crashing {
                assert!(
                    notices.iter().any(
                        |n| n.contains("3 consecutive tool calls failed before doing any work")
                    )
                );
                assert!(notices.iter().any(|n| n.contains("SyntaxError")));
            } else {
                assert!(notices.iter().any(|n| n.contains(
                    "6 consecutive HTTP probes returned nothing not already in the endpoint ledger"
                )));
            }
        } else {
            assert_eq!(stall_notices, 0, "{label}: no guard, nothing to report");
        }
        tgt_task.abort();
    }
}

#[tokio::test]
async fn stall_guard_parks_the_queue_after_three_zero_yield_attempts_and_releases_on_operator_input()
 {
    for guard_on in [true, false] {
        let temp = tempfile::tempdir().unwrap();
        let (port, _hits, tgt_task) = spawn_counting_target().await;
        let origin = format!("http://127.0.0.1:{port}");
        let store = CaseStore::new(temp.path().join("case"));
        let policy = BoundaryPolicy {
            max_concurrent_workers: 1,
            ..BoundaryPolicy::default()
        };
        store
            .open_case(
                "case-queue-stall",
                "queue stall",
                vec![loopback_origin_target(&origin)],
                policy,
            )
            .unwrap();
        // Five ready intents. Each makes four real probes; only the first one can
        // discover anything (the other four hit the very same endpoint).
        for idx in 1..=5 {
            store
                .upsert_intent(
                    ActorRole::Runtime,
                    "test",
                    Intent {
                        id: format!("int-{idx}"),
                        title: format!("Probe the same thing #{idx}"),
                        description: "d".into(),
                        kind: IntentKind::Explore,
                        target: Some(origin.clone()),
                        status: IntentStatus::Open,
                        ..Intent::default()
                    },
                )
                .unwrap();
        }
        let (tx, _) = broadcast::channel(64);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
        let brain = {
            let origin = origin.clone();
            Arc::new(move |req: &ChatRequest| {
                if !is_worker(req) {
                    return reply("Understood.");
                }
                let turn = assistant_turns(req);
                match turn {
                    0..=3 => one_call(
                        "probe",
                        "http_request",
                        json!({ "method": "GET", "url": format!("{origin}/same") }),
                    ),
                    4 => one_call(
                        "close",
                        "complete_intent",
                        json!({ "outcome": "completed", "summary": "Same endpoint, same answer." }),
                    ),
                    _ => reply("Done."),
                }
            }) as Arc<dyn Fn(&ChatRequest) -> LlmResponse + Send + Sync>
        };
        let cfg = switched_mission(
            recurring(brain),
            crate::engine::AblationSwitches {
                stall_guard: guard_on,
                ..crate::engine::AblationSwitches::all_off()
            },
            12,
        );
        let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
            .await
            .unwrap();
        let four_done = wait_until(Duration::from_secs(60), || {
            (1..=4).all(|idx| {
                intent_status_of(&store, &format!("int-{idx}")) == Some(IntentStatus::Completed)
            })
        })
        .await;
        assert!(four_done, "timeout (guard_on={guard_on})");

        if guard_on {
            // The fifth intent is parked instead of claimed, and the operator is told.
            let parked = wait_until(Duration::from_secs(20), || {
                store
                    .read_arc()
                    .map(|s| {
                        let fifth = &s.intents["int-5"];
                        fifth.status == IntentStatus::Parked
                            && fifth
                                .outcome_summary
                                .as_deref()
                                .is_some_and(|summary| summary.starts_with("[STALLGUARD]"))
                    })
                    .unwrap_or(false)
            })
            .await;
            assert!(
                parked,
                "the queue must be parked after three zero-yield attempts"
            );
            let chat = || {
                store
                    .read_arc()
                    .map(|s| {
                        s.chat_messages
                            .iter()
                            .filter(|m| m.role == ChatRole::System)
                            .map(|m| m.content.clone())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            };
            assert!(chat().iter().any(|m| m.contains("🛑 StallGuard tripped")));
            // Hysteresis: waiting longer releases nothing and nothing gets probed.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(
                intent_status_of(&store, "int-5"),
                Some(IntentStatus::Parked)
            );
            let probes_on_fifth = store
                .read_arc()
                .unwrap()
                .executions
                .values()
                .filter(|e| e.intent_id.as_deref() == Some("int-5"))
                .count();
            assert_eq!(probes_on_fifth, 0);
            assert!(!chat().iter().any(|m| m.contains("StallGuard released")));

            // A new operator direction is the evidence that releases it.
            handle
                .send_chat("New direction: compare the two test roles on the orders API.")
                .await
                .unwrap();
            let resumed = wait_until(Duration::from_secs(30), || {
                intent_status_of(&store, "int-5") == Some(IntentStatus::Completed)
            })
            .await;
            assert!(
                resumed,
                "the parked intent must run again after operator input"
            );
            assert!(chat().iter().any(|m| m.contains("🛑 StallGuard released")));
            let fifth = store.read_arc().unwrap().intents["int-5"].clone();
            assert_eq!(
                fifth.outcome_summary.as_deref(),
                Some("Same endpoint, same answer.")
            );
        } else {
            let all_done = wait_until(Duration::from_secs(30), || {
                (1..=5).all(|idx| {
                    intent_status_of(&store, &format!("int-{idx}")) == Some(IntentStatus::Completed)
                })
            })
            .await;
            assert!(all_done);
            assert!(
                !store
                    .read_arc()
                    .unwrap()
                    .chat_messages
                    .iter()
                    .any(|m| m.content.contains("StallGuard"))
            );
        }
        handle.stop();
        tgt_task.abort();
    }
}

#[test]
fn stall_and_lineage_helpers_classify_results_without_a_model() {
    use crate::stall_guard::{AttemptStall, harness_error, note_tool_result, upserted_status};
    // Harness errors: broken invocations and crashing scripts, never a policy refusal.
    assert!(
        harness_error(
            "frobnicate",
            r#"{"error":"unknown tool 'frobnicate'"}"#,
            true
        )
        .is_some()
    );
    assert!(
        harness_error(
            "http_request",
            r#"{"error":"Malformed or truncated JSON arguments for tool 'http_request': EOF"}"#,
            true
        )
        .is_some()
    );
    assert!(
        harness_error(
            "shell_exec",
            r#"{"error":"policy denied: blocked by operator ban `/sso/sendSms` (stop)"}"#,
            true
        )
        .is_none()
    );
    assert!(
        harness_error(
            "http_request",
            r#"{"error":"policy denied: blocked by operator ban `/sso/sendSms` (stop)"}"#,
            true
        )
        .is_none()
    );
    let crash = r#"{"exit_code":1,"stderr_preview":"/dev/null:1: def f(:\n          ^\nSyntaxError: invalid syntax","stdout":""}"#;
    assert_eq!(
        harness_error("shell_exec", crash, false).as_deref(),
        Some("SyntaxError: invalid syntax")
    );
    // A non-zero exit without a crash signature is a result, not a crash.
    assert!(
        harness_error(
            "shell_exec",
            r#"{"exit_code":1,"stderr_preview":"","stdout":""}"#,
            false
        )
        .is_none()
    );
    assert!(harness_error("http_request", r#"{"status":500,"error":null}"#, false).is_none());

    // The breakers count consecutive failures only.
    let mut stall = AttemptStall::default();
    let unknown = r#"{"error":"unknown tool 'x'"}"#;
    assert!(note_tool_result(None, "x", unknown, true, &mut stall).is_none());
    assert!(note_tool_result(None, "x", unknown, true, &mut stall).is_none());
    let tripped = note_tool_result(None, "x", unknown, true, &mut stall);
    assert!(
        tripped
            .as_deref()
            .is_some_and(|r| r.starts_with("3 consecutive tool calls failed")),
        "{tripped:?}"
    );
    let mut stall = AttemptStall::default();
    note_tool_result(None, "x", unknown, true, &mut stall);
    note_tool_result(None, "x", unknown, true, &mut stall);
    // A good call resets the streak.
    note_tool_result(None, "fs_read", r#"{"lines":[]}"#, false, &mut stall);
    assert!(note_tool_result(None, "x", unknown, true, &mut stall).is_none());
    // A failing HTTP probe counts as "nothing new", not as a crash.
    let mut stall = AttemptStall::default();
    let denied = r#"{"error":"policy denied: out of scope"}"#;
    for _ in 0..5 {
        assert!(note_tool_result(None, "http_request", denied, true, &mut stall).is_none());
    }
    assert!(
        note_tool_result(None, "http_request", denied, true, &mut stall)
            .as_deref()
            .is_some_and(|r| r.contains("6 consecutive HTTP probes returned nothing"))
    );

    assert_eq!(upserted_status("[Explore/Open p=60] map"), Some("Open"));
    assert_eq!(
        upserted_status("[DeepDive/Exhausted p=70] dig"),
        Some("Exhausted")
    );
    assert_eq!(upserted_status("claimed by worker-1"), None);
    assert_eq!(upserted_status("[/] x"), None);

    // The attempt trace keeps an index that survives context compaction.
    let mut trace = crate::lineage::AttemptTrace::start(10);
    trace.turns = 2;
    trace.record(
        "http_request",
        &json!({"method":"GET","url":"http://127.0.0.1:1/a"}),
        r#"{"status":200,"body_len":12,"execution_id":"exec-1","artifact_hash":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
        false,
        7,
    );
    trace.record(
        "propose_finding",
        &json!({"id":"finding-x"}),
        r#"{"finding_id":"finding-x","status":"candidate"}"#,
        false,
        3,
    );
    trace.record("bogus", &Value::Null, "not json", true, 1);
    assert!(!trace.is_empty());
    let calls = serde_json::to_value(trace.calls()).unwrap();
    let calls = calls.as_array().unwrap();
    assert_eq!(calls[0]["gist"], "status=200 len=12");
    assert_eq!(calls[0]["artifact"].as_str().unwrap().len(), 64);
    assert!(calls[0]["ok"].as_bool().unwrap());
    assert_eq!(calls[1]["gist"], "finding finding-x");
    assert_eq!(calls[0]["finding_id"], serde_json::Value::Null);
    assert_eq!(calls[2]["gist"], "not json");
    assert_eq!(calls[2]["args"], "");
    assert!(calls[2]["ok"].as_bool() == Some(false));
}

#[tokio::test]
async fn http_batch_headers_prefix_fs_read_differential_stall_guard_and_capsule_order() {
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp = tempfile::tempdir().unwrap();
    let seen_auth: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen_clone = Arc::clone(&seen_auth);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let seen_clone = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let n = match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                for line in head.lines() {
                    if line.to_ascii_lowercase().starts_with("x-custom-token:") {
                        seen_clone.lock().unwrap().push(line.trim().to_string());
                    }
                }
                let first = head.lines().next().unwrap_or("");
                let body = if first.contains("branch=long") {
                    "LONG-BOOLEAN-TRUE-PAYLOAD-0123456789ABCDEF-0123456789ABCDEF"
                } else {
                    "short"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let origin = format!("http://127.0.0.1:{port}");
    let store = open_switch_case(&temp.path().join("case"), "case-batch-fixes", &origin);
    let (tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new())
        .with_ablation(crate::engine::AblationSwitches::all_on());
    let ctx = crate::tools::ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-seed-1".into()),
        ..Default::default()
    };

    // 1. `http_batch` sends unquoted string headers and returns a 12-char artifact id readable via `fs_read`.
    let batch_out = executor
        .execute(
            &ctx,
            "http_batch",
            json!({
                "requests": [{
                    "method": "GET",
                    "url": format!("{origin}/api/check?branch=long"),
                    "headers": { "X-Custom-Token": "Bearer raw-unquoted-token" }
                }]
            }),
        )
        .await;
    assert!(!batch_out.is_error, "{}", batch_out.content);
    let headers_on_wire = seen_auth.lock().unwrap().clone();
    assert_eq!(headers_on_wire.len(), 1);
    assert!(
        headers_on_wire[0].ends_with("Bearer raw-unquoted-token")
            && !headers_on_wire[0].contains('"'),
        "header had literal quotes: {:?}",
        headers_on_wire
    );
    let parsed: Value = serde_json::from_str(&batch_out.content).unwrap();
    let prefix = parsed["results"][0]["artifact"].as_str().unwrap();
    assert_eq!(prefix.len(), 12);
    let fs_out = executor
        .execute(
            &ctx,
            "fs_read",
            json!({ "path": format!("artifact:{prefix}") }),
        )
        .await;
    assert!(!fs_out.is_error, "{}", fs_out.content);
    assert!(fs_out.content.contains("LONG-BOOLEAN-TRUE-PAYLOAD"));

    // 2. Alternating body sizes on the same 200 endpoint (boolean blind SQLi) never trip `no_info`.
    let mut stall = crate::stall_guard::AttemptStall::default();
    for idx in 0..8 {
        let branch = if idx % 2 == 0 { "short" } else { "long" };
        let res = executor
            .execute(
                &ctx,
                "http_request",
                json!({ "method": "GET", "url": format!("{origin}/api/sqli?branch={branch}") }),
            )
            .await;
        assert!(
            crate::stall_guard::note_tool_result(
                Some(&broker),
                "http_request",
                &res.content,
                res.is_error,
                &mut stall,
            )
            .is_none(),
            "differential response sizes must not trip StallGuard at step {idx}"
        );
    }

    // 3. Six repeated `http_batch` calls with identical responses DO trip `StallGuard`.
    let mut batch_stall = crate::stall_guard::AttemptStall::default();
    // Seed the endpoint first, then repeat 6 times.
    let _ = executor
        .execute(
            &ctx,
            "http_batch",
            json!({ "requests": [{ "method": "GET", "url": format!("{origin}/api/fixed") }] }),
        )
        .await;
    let mut tripped_reason = None;
    for _ in 0..6 {
        let rep = executor
            .execute(
                &ctx,
                "http_batch",
                json!({ "requests": [{ "method": "GET", "url": format!("{origin}/api/fixed") }] }),
            )
            .await;
        tripped_reason = crate::stall_guard::note_tool_result(
            Some(&broker),
            "http_batch",
            &rep.content,
            rep.is_error,
            &mut batch_stall,
        );
    }
    assert!(
        tripped_reason.is_some(),
        "repeated identical http_batch must trip StallGuard"
    );

    // 4. `persist_capsule` keeps artifacts in newest-first chronological call order (not hex sort).
    let a1 = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "first",
            b"first-payload",
        )
        .unwrap();
    let a2 = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "second",
            b"second-payload",
        )
        .unwrap();
    let mut trace = crate::lineage::AttemptTrace::start(u64::MAX / 2);
    trace.turns = 2;
    trace.record(
        "http_request",
        &json!({"url": "1"}),
        &json!({"status": 200, "body_len": 1, "artifact_hash": a1.hash}).to_string(),
        false,
        5,
    );
    trace.record(
        "http_request",
        &json!({"url": "2"}),
        &json!({"status": 200, "body_len": 2, "artifact_hash": a2.hash}).to_string(),
        false,
        5,
    );
    let seed = Intent {
        id: "int-seed-1".into(),
        title: "Seed intent".into(),
        ..Intent::default()
    };
    let cap_hash = crate::lineage::persist_capsule(
        &broker,
        "worker-1",
        &seed,
        &trace,
        IntentStatus::Exhausted,
        "checkpoint",
        None,
        u64::MAX / 2 + 10,
    )
    .unwrap();
    let cap_json: Value = serde_json::from_slice(&store.read_artifact(&cap_hash).unwrap()).unwrap();
    let arts = cap_json["artifacts"].as_array().unwrap();
    assert_eq!(arts[0].as_str().unwrap(), a2.hash);
    assert_eq!(arts[1].as_str().unwrap(), a1.hash);

    srv.abort();
}

#[tokio::test]
async fn role_matrix_worker_fs_isolation_chat_bans_and_synthesized_spec_regressions() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("GET /empty ") {
                ""
            } else {
                "{\"secret_key\":\"LEAKED_INTERNAL_TOKEN_777\"}"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-roles"));
    store
        .open_case(
            "case-roles",
            "role matrix & synth spec",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://app.example.com".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. Strategist cannot call `complete_intent` or `shell_exec`; Curator cannot call `http_request` (#42).
    let strat_defs = exec.definitions_for(ActorRole::Strategist).await;
    assert!(!strat_defs.iter().any(|d| d.name == "complete_intent"));
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    assert!(
        exec.execute(
            &strat_ctx,
            "complete_intent",
            json!({"intent_id": "x", "outcome": "completed", "summary": "s"})
        )
        .await
        .is_error
    );
    assert!(
        exec.execute(&strat_ctx, "shell_exec", json!({"command": "id"}))
            .await
            .is_error
    );
    let cur_ctx = ToolContext {
        actor: ActorRole::Curator,
        actor_id: "curator-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    assert!(
        exec.execute(
            &cur_ctx,
            "http_request",
            json!({"method": "GET", "url": &origin})
        )
        .await
        .is_error
    );

    // 2. Worker cannot mutate planner goals, cannot close another intent, and `upsert_intent` preserves active lease (#42).
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let _ = exec
        .execute(
            &lead_ctx,
            "upsert_intent",
            json!({"id": "int-a", "title": "Intent A", "description": "desc"}),
        )
        .await;
    let _ = exec
        .execute(
            &lead_ctx,
            "upsert_intent",
            json!({"id": "int-b", "title": "Intent B", "description": "desc"}),
        )
        .await;
    let rev = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev, "int-a", "worker-1", 60_000)
        .unwrap();

    // Re-prioritizing `int-a` without `status` keeps `Claimed` lease intact!
    let reprio = exec
        .execute(
            &lead_ctx,
            "upsert_intent",
            json!({"id": "int-a", "title": "Intent A", "description": "desc", "priority": 450}),
        )
        .await;
    assert!(!reprio.is_error, "{}", reprio.content);
    let after_reprio = store.read_arc().unwrap();
    assert_eq!(after_reprio.intents["int-a"].status, IntentStatus::Claimed);
    assert_eq!(
        after_reprio.intents["int-a"].claimed_by.as_deref(),
        Some("worker-1")
    );

    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-a".into()),
        ..Default::default()
    };
    assert!(
        exec.execute(
            &worker_ctx,
            "upsert_goal",
            json!({"id": "g1", "title": "t"})
        )
        .await
        .is_error
    );
    assert!(
        exec.execute(
            &worker_ctx,
            "complete_intent",
            json!({"intent_id": "int-b", "outcome": "completed", "summary": "stole"})
        )
        .await
        .is_error
    );

    // 3. Worker `fs_write` is isolated to `intents/int-a/`, and `RECON_STATE.md` overwrite is coerced to append (#43, #54.16, #54.17).
    let _ = exec
        .execute(
            &lead_ctx,
            "fs_write",
            json!({"path": "RECON_STATE.md", "mode": "append", "content": "- [LEAD-FOR-PLANNER] initial clue\n"}),
        )
        .await;
    let w_recon = exec
        .execute(
            &worker_ctx,
            "fs_write",
            json!({"path": "RECON_STATE.md", "content": "- [OBSERVED] worker note\n"}),
        )
        .await;
    assert!(!w_recon.is_error);
    let recon_body = broker.fs_read("RECON_STATE.md", None, None).unwrap();
    assert!(recon_body.contains("initial clue") && recon_body.contains("worker note"));

    let w_other_intent = exec
        .execute(
            &worker_ctx,
            "fs_write",
            json!({"path": "intents/int-b/pwn.py", "content": "bad"}),
        )
        .await;
    assert!(w_other_intent.is_error);
    let w_vault = exec
        .execute(
            &worker_ctx,
            "fs_write",
            json!({"path": "workspace/./auth_profiles.json", "content": "not-json"}),
        )
        .await;
    assert!(w_vault.is_error);
    let sup_json_ws = exec
        .execute_swarm_supervisor_only(&lead_ctx, "fs_read", json!({"path": "dump.json   "}))
        .await;
    assert!(sup_json_ws.is_error);

    // 4. Chat ban extraction ignores reminders/double-negations and parses full URLs with host (#28).
    for non_ban in [
        "不要忘了测 /api/v2/export",
        "不要跳过 /api/admin/users",
        "我没有说不要测 /api/orders/list",
        "验证码接口不要并发",
        "要不要碰 /api/test/ping？",
    ] {
        store
            .record_chat(
                ActorRole::Operator,
                "operator",
                holmes_kernel::ChatMessage {
                    id: format!("msg-{}", uuid::Uuid::new_v4().simple()),
                    role: ChatRole::Operator,
                    content: non_ban.into(),
                    steering: false,
                    timestamp_ms: 1000,
                    artifact_hashes: std::collections::BTreeSet::new(),
                },
            )
            .unwrap();
    }
    assert!(crate::tools::sync_operator_ban_rules(&broker).is_empty());
    let (_, cap_bans) =
        crate::tools::extract_operator_directives_and_bans(&store.read_arc().unwrap());
    assert!(cap_bans.is_empty());

    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            holmes_kernel::ChatMessage {
                id: "msg-url-ban".into(),
                role: ChatRole::Operator,
                content: "不要碰 https://app.example.com/api/sms/send".into(),
                steering: false,
                timestamp_ms: 2000,
                artifact_hashes: std::collections::BTreeSet::new(),
            },
        )
        .unwrap();
    let reg = crate::tools::sync_operator_ban_rules(&broker);
    assert_eq!(reg, vec!["app.example.com/api/sms/send".to_string()]);
    assert!(
        store
            .read_arc()
            .unwrap()
            .policy
            .held_by("app.example.com", "/api/sms/send")
            .is_some()
    );
    store
        .confirm_pending_chat_hold(
            ActorRole::Lead,
            "lead-1",
            "app.example.com/api/sms/send",
            "confirm url hold",
        )
        .unwrap();
    let st_ban = store.read_arc().unwrap();
    assert!(
        st_ban
            .policy
            .denied_by("app.example.com", "/api/sms/send")
            .is_some()
    );

    // 5. Omitted `verification` is ALWAYS rejected upfront even on non-empty HTTP captures (#59),
    //    while an explicit same-origin `verification` spec passes Truth Gate #2 (`Verified`).
    let probe_ok = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({"method": "GET", "url": format!("{origin}/api/leak")}),
        )
        .await;
    let probe_val: Value = serde_json::from_str(&probe_ok.content).unwrap();
    let leak_hash = probe_val["artifact_hash"].as_str().unwrap().to_string();
    let prop_no_spec = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-no-spec-leak",
                "title": "Structured JSON leak auto-synthesizes HttpReplay",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/leak"),
                "summary": "Auto-synthesized from cited on-wire JSON leak artifact",
                "impact": "Auth bypass",
                "artifact_hashes": [leak_hash]
            }),
        )
        .await;
    assert!(
        !prop_no_spec.is_error,
        "structured JSON leak artifact should auto-synthesize HttpReplay in v4.1: {}",
        prop_no_spec.content
    );
    let _ = exec
        .execute(
            &lead_ctx,
            "curate_findings",
            json!({
                "patches": [{
                    "finding_id": "f-no-spec-leak",
                    "archive_reason": "test explicit spec next"
                }]
            }),
        )
        .await;

    let prop = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-synth-leak",
                "title": "Unauthenticated token leak on /api/leak",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/leak"),
                "summary": "Leaks internal token",
                "impact": "Auth bypass",
                "artifact_hashes": [leak_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/leak"),
                    "expect_status": 200,
                    "expect_body_contains": "LEAKED_INTERNAL_TOKEN_777"
                }
            }),
        )
        .await;
    assert!(!prop.is_error, "{}", prop.content);
    let receipt = broker
        .run_verification("verifier-synth", None, "f-synth-leak")
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        holmes_kernel::VerificationOutcome::Verified,
        "explicit same-origin spec must verify cleanly: {}",
        receipt.summary
    );

    let probe_empty = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({"method": "GET", "url": format!("{origin}/empty")}),
        )
        .await;
    let empty_val: Value = serde_json::from_str(&probe_empty.content).unwrap();
    let empty_hash = empty_val["artifact_hash"].as_str().unwrap().to_string();
    let prop_empty = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-synth-empty",
                "title": "Empty response claim",
                "class": "web_api",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{origin}/empty"),
                "summary": "Empty",
                "impact": "Low",
                "artifact_hashes": [empty_hash]
            }),
        )
        .await;
    assert!(
        prop_empty.is_error && prop_empty.content.contains("verification is required"),
        "empty-body HTTP artifact without explicit verification must be refused upfront: {}",
        prop_empty.content
    );

    srv.abort();
}

#[tokio::test]
async fn issue_91_end_to_end_digest_seed_guard_truncation_strategist_and_crystallize_quota() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-91-agent"));
    store
        .open_case(
            "case-91-agent",
            "Issue #91 agent & scheduler regression suite",
            vec![
                TargetSpec::Cidr {
                    cidr: "58.34.165.76/31".into(),
                    notes: Some("PwC ASM /31 block".into()),
                },
                TargetSpec::WebOrigin {
                    origin: "https://jira.corp.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    crate::engine::run_tier0_seed(&broker).unwrap();
    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());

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

    // --- Item 5: Zero-Touch Seed Guard (`58.34.165.76/31`) ---
    // Probing ONLY neighbor `.77` MUST NOT allow Strategist to prune `int-seed-1` (`58.34.165.76/31`)!
    store
        .record_dead_end(
            ActorRole::Worker,
            "worker-2",
            holmes_kernel::DeadEnd {
                fingerprint: "58.34.165.77:filtered".into(),
                target: "58.34.165.77".into(),
                reason: "All ports filtered on .77".into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    let prune_blocked = executor
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-seed-1",
                "status": "pruned",
                "prune_reason": "Neighbor .77 was filtered"
            }),
        )
        .await;
    assert!(
        prune_blocked.is_error
            && prune_blocked.content.contains("Zero-Touch Seed Guard")
            && prune_blocked.content.contains("58.34.165.76"),
        "Strategist must be blocked from pruning 58.34.165.76/31 when only .77 was touched: {}",
        prune_blocked.content
    );
    // Once `.76` also has first-touch evidence, partial `upsert_intent` (WITHOUT `title`/`description` — Item 7.4!) succeeds!
    store
        .record_dead_end(
            ActorRole::Worker,
            "worker-2",
            holmes_kernel::DeadEnd {
                fingerprint: "58.34.165.76:probed".into(),
                target: "58.34.165.76".into(),
                reason: "Initial SYN/HTTPS probe completed".into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    let prune_ok = executor
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-seed-1",
                "status": "pruned",
                "prune_reason": "Both .76 and .77 probed"
            }),
        )
        .await;
    assert!(
        !prune_ok.is_error,
        "Partial upsert_intent prune without title/description must succeed after first touch: {}",
        prune_ok.content
    );
    assert_eq!(
        store.read_arc().unwrap().intents["int-seed-1"].status,
        IntentStatus::Pruned
    );

    // --- Item 7.4: Active `Claimed` lease preserved when Strategist passes `status: "open"` ---
    let rev = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev, "int-seed-2", "worker-1", 120_000)
        .unwrap();
    let boost_claimed = executor
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-seed-2",
                "status": "open",
                "priority": 95,
                "goal_id": "goal-jira"
            }),
        )
        .await;
    assert!(
        !boost_claimed.is_error,
        "Strategist updating priority with stale status='open' must preserve Claimed lease instead of erroring: {}",
        boost_claimed.content
    );
    let claimed_after = store.read_arc().unwrap().intents["int-seed-2"].clone();
    assert_eq!(claimed_after.status, IntentStatus::Claimed);
    assert_eq!(claimed_after.claimed_by.as_deref(), Some("worker-1"));
    assert_eq!(claimed_after.priority, 95);
    assert_eq!(claimed_after.goal_id.as_deref(), Some("goal-jira"));

    // --- Item 4: Strategist Digest retains newest alphabetic `dead_ends` over 20 older numeric IP keys ---
    for i in 0..20 {
        store
            .record_dead_end(
                ActorRole::Worker,
                "worker-1",
                holmes_kernel::DeadEnd {
                    fingerprint: format!("112.64.10.{i}:filtered"),
                    target: "https://jira.corp.test".into(),
                    reason: "old numeric dead end".into(),
                    artifact_hashes: BTreeSet::new(),
                    recorded_at_revision: 0,
                },
            )
            .unwrap();
    }
    store
        .record_dead_end(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::DeadEnd {
                fingerprint: "z_auth_primitives_all_anonymous".into(),
                target: "https://jira.corp.test".into(),
                reason: "All passive cookies verified anonymous".into(),
                artifact_hashes: BTreeSet::new(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    let digest_raw =
        crate::engine::build_strategist_compact_digest(&store.read_arc().unwrap(), true, true);
    assert!(
        digest_raw.contains("z_auth_primitives_all_anonymous"),
        "Newest alphabetic DeadEnd must not be evicted by 20 older numeric IP keys (#91 Item 4): {digest_raw}"
    );

    // --- Item 3: `invalidate_primitive` tool exposed to Worker/Strategist/Lead & enforces >=1 artifact ---
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"401")
        .unwrap();
    store
        .upsert_gap(
            ActorRole::Strategist,
            "strategist-1",
            holmes_kernel::Gap {
                id: "gap-jira-1".into(),
                target: "https://jira.corp.test".into(),
                target_invariant_id: None,
                description: "Jira admin wall".into(),
                required_capability: "auth_session".into(),
                status: holmes_kernel::GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Runtime,
            "telemetry",
            holmes_kernel::Primitive {
                id: "auto-prim-auth-jira".into(),
                kind: "auth_session".into(),
                target: "https://jira.corp.test".into(),
                summary: "Bogus JSESSIONID".into(),
                conditions: Vec::new(),
                artifact_hashes: [art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().gaps["gap-jira-1"].status,
        holmes_kernel::GapStatus::Bridged
    );
    let inv_no_art = executor
        .execute(
            &worker_ctx,
            "invalidate_primitive",
            json!({ "primitive_id": "auto-prim-auth-jira", "reason": "anon", "artifact_hashes": [] }),
        )
        .await;
    assert!(
        inv_no_art.is_error,
        "invalidate_primitive must require >=1 valid artifact_hash"
    );
    let inv_ok = executor
        .execute(
            &worker_ctx,
            "invalidate_primitive",
            json!({
                "primitive_id": "auto-prim-auth-jira",
                "reason": "x-ausername: anonymous",
                "artifact_hashes": [art.hash]
            }),
        )
        .await;
    assert!(!inv_ok.is_error, "{}", inv_ok.content);
    assert_eq!(
        store.read_arc().unwrap().gaps["gap-jira-1"].status,
        holmes_kernel::GapStatus::Open
    );

    // --- Item 7.1 & 7.2: `should_suppress_strategist_wakeup` single-consumption Operator cursor & Goal backpressure ---
    store
        .upsert_goal(
            ActorRole::Lead,
            "lead-1",
            holmes_kernel::Goal {
                id: "goal-2".into(),
                parent_id: None,
                title: "Audit Jira surface".into(),
                target: Some("https://jira.corp.test".into()),
                assigned_to: None,
                status: holmes_kernel::GoalStatus::Open,
                priority: 80,
                created_by_role: None,
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_chat(
            ActorRole::Operator,
            "operator",
            holmes_kernel::ChatMessage {
                id: "msg-op-1".into(),
                role: holmes_kernel::ChatRole::Operator,
                content: "Focus on Jira".into(),
                timestamp_ms: 1,
                steering: false,
                artifact_hashes: BTreeSet::new(),
            },
        )
        .unwrap();
    store
        .record_chat(
            ActorRole::Lead,
            "lead-1",
            holmes_kernel::ChatMessage {
                id: "msg-lead-1".into(),
                role: holmes_kernel::ChatRole::Lead,
                content: "Acknowledged".into(),
                timestamp_ms: 2,
                steering: false,
                artifact_hashes: BTreeSet::new(),
            },
        )
        .unwrap();
    // Fill queue to `2 * max_concurrent_workers` ready Open intents without literal `"goal-2"` in description!
    let wcap = store.read_arc().unwrap().policy.max_concurrent_workers as usize;
    for idx in 0..(wcap * 2) {
        store
            .upsert_intent(
                ActorRole::Strategist,
                "strategist-1",
                Intent {
                    id: format!("int-q-{idx}"),
                    title: format!("Ready task {idx}"),
                    description: "Self-contained handoff packet".into(),
                    target: Some("https://jira.corp.test".into()),
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .unwrap();
    }
    let st_bp = store.read_arc().unwrap();
    let prim_cnt = st_bp.primitives.values().filter(|p| !p.invalidated).count();
    assert!(
        !crate::engine::should_suppress_strategist_wakeup(&st_bp, true, 0, 0, prim_cnt),
        "Unconsumed operator message (0 < 1) must wake Strategist once"
    );
    assert!(
        crate::engine::should_suppress_strategist_wakeup(&st_bp, true, 1, st_bp.revision, prim_cnt),
        "Once Operator message & Goal revision are consumed, ARTEX backpressure must suppress Strategist wakeup (#91 Item 7)"
    );

    // --- Item 8 & Item 6: One-shot `fs_write(..., run_now_args)` + `crystallize_tool(source_path=...)` + quota <= 2 ---
    let one_shot = executor
        .execute(
            &worker_ctx,
            "fs_write",
            json!({
                "path": "quick_diff.py",
                "content": "import sys\nprint('ONESHOT_OK:' + ','.join(sys.argv[1:]))\n",
                "run_now_args": ["alpha", "beta"]
            }),
        )
        .await;
    assert!(!one_shot.is_error, "{}", one_shot.content);
    let one_shot_json: Value = serde_json::from_str(&one_shot.content).unwrap();
    assert_eq!(one_shot_json["executed"], json!(true));
    assert!(
        one_shot_json["stdout"]
            .as_str()
            .unwrap()
            .contains("ONESHOT_OK:alpha,beta")
    );
    assert!(
        store.read_arc().unwrap().crystallized_tools.is_empty(),
        "fs_write(..., run_now_args) must NOT pollute global crystallized_tools (#91 Item 8)"
    );

    // Promote `quick_diff.py` via `source_path` (no inline `script` needed — `#91` Item 6)!
    for idx in 1..=2 {
        let cry = executor
            .execute(
                &worker_ctx,
                "crystallize_tool",
                json!({
                    "id": format!("reusable-tool-{idx}"),
                    "name": format!("reusable_{idx}"),
                    "description": "Promoted via source_path",
                    "entrypoint": format!("reusable_{idx}.py"),
                    "source_path": "quick_diff.py",
                    "usage": format!("python3 tools/reusable_{idx}.py")
                }),
            )
            .await;
        assert!(
            !cry.is_error,
            "tool #{idx} via source_path failed: {}",
            cry.content
        );
    }
    // 3rd distinct tool in the SAME Worker Intent (`int-seed-1`) MUST be rejected by quota (`<= 2`),
    // while updating `reusable-tool-1` in-place remains allowed!
    let cry_3rd = executor
        .execute(
            &worker_ctx,
            "crystallize_tool",
            json!({
                "id": "reusable-tool-3",
                "name": "reusable_3",
                "description": "Exceeds quota",
                "entrypoint": "reusable_3.py",
                "source_path": "quick_diff.py",
                "usage": "python3 tools/reusable_3.py"
            }),
        )
        .await;
    assert!(
        cry_3rd.is_error && cry_3rd.content.contains("quota reached (2/2"),
        "3rd distinct crystallized tool in same Intent must be blocked: {}",
        cry_3rd.content
    );
    let cry_update = executor
        .execute(
            &worker_ctx,
            "crystallize_tool",
            json!({
                "id": "reusable-tool-1",
                "name": "reusable_1_v2",
                "description": "In-place update allowed",
                "entrypoint": "reusable_1.py",
                "source_path": "quick_diff.py",
                "usage": "python3 tools/reusable_1.py"
            }),
        )
        .await;
    assert!(
        !cry_update.is_error,
        "in-place update of existing tool ID must succeed: {}",
        cry_update.content
    );

    // --- Item 6: `finish_reason == "length"` truncation hint + OpenAI `400 max_tokens` auto-fallback to 8192 ---
    let trunc_resp = OpenAiCompatibleProvider::parse_response(&json!({
        "choices": [{
            "finish_reason": "length",
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_trunc",
                    "type": "function",
                    "function": {
                        "name": "crystallize_tool",
                        "arguments": "{\"id\":\"big-script\",\"script\":\"import requests\\n"
                    }
                }]
            }
        }],
        "usage": { "prompt_tokens": 1000, "completion_tokens": 16384 }
    }))
    .unwrap();
    let trunc_err = executor
        .execute(
            &worker_ctx,
            &trunc_resp.tool_calls[0].name,
            trunc_resp.tool_calls[0].arguments.clone(),
        )
        .await;
    assert!(
        trunc_err.is_error
            && trunc_err.content.contains("truncated_by_max_tokens\":true")
            && trunc_err.content.contains("source_path"),
        "Truncated tool call must explicitly report max_tokens truncation and suggest source_path: {}",
        trunc_err.content
    );

    // Verify `OpenAiCompatibleProvider::complete` automatically retries `16384 -> 8192` on HTTP 400 `max_tokens`!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_max_tokens = Arc::new(Mutex::new(Vec::<u64>::new()));
    let seen_srv = Arc::clone(&seen_max_tokens);
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hit_count);
    let gw = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let seen_srv = Arc::clone(&seen_srv);
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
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
                let body_part = hdr_end_opt
                    .and_then(|hend| buf.get(hend..hend.saturating_add(content_len).min(buf.len())))
                    .map(|b| String::from_utf8_lossy(b))
                    .unwrap_or_else(|| "{}".into());
                let parsed: Value = serde_json::from_str(&body_part).unwrap_or_else(|_| json!({}));
                let mt = parsed["max_tokens"].as_u64().unwrap_or(0);
                seen_srv.lock().unwrap().push(mt);
                let idx = hits_srv.fetch_add(1, Ordering::SeqCst);
                let (status_line, resp_body) = if idx == 0 && mt > 8192 {
                    (
                        "400 Bad Request",
                        r#"{"error":{"message":"max_tokens must be <= 8192 for this model"}}"#,
                    )
                } else {
                    (
                        "200 OK",
                        r#"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"fallback_ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}"#,
                    )
                };
                let http = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(http.as_bytes()).await;
            });
        }
    });
    let prov =
        OpenAiCompatibleProvider::new("legacy-gw".into(), format!("http://{addr}/v1"), "k".into())
            .unwrap();
    let ok_resp = prov
        .complete(ChatRequest {
            model: "deepseek-chat".into(),
            system: String::new(),
            messages: vec![LlmMessage::User {
                content: "ping".into(),
            }],
            tools: Vec::new(),
            tool_choice: ToolChoicePolicy::Auto,
            temperature: Some(0.1),
            max_tokens: Some(16384),
        })
        .await
        .unwrap();
    assert_eq!(ok_resp.text, "fallback_ok");
    assert_eq!(*seen_max_tokens.lock().unwrap(), vec![16384, 8192]);
    gw.abort();
}

#[tokio::test]
async fn issue_83_agent_untrusted_preview_post_batch_reduction_trace_merge_and_playbook_lock() {
    use crate::bench_enterprise::{
        count_post_batch_artifact_reads_from_trace_lines, count_tool_calls,
    };
    use crate::engine::{
        build_worker_tactical_playbook_and_context,
        build_worker_tactical_playbook_and_context_with_evolution, read_merged_case_trace_lines,
    };
    use holmes_kernel::{
        CaseState, EvolutionTuning, GlobalOperatorLanguage, PlatformEvolutionStore, RiskActionClass,
    };

    let temp = tempfile::tempdir().unwrap();
    let evo = PlatformEvolutionStore::new(temp.path().join("platform/evolution"));
    let seeded_snap = evo.ensure_seeded().unwrap();

    // 1. Seeded `playbooks/` (`01..06` enabled, `07` disabled) preserve 100% byte-identical rendering,
    //    and `[GLOBAL REUSABLE OPERATORS]` is omitted when 0 operators are enabled!
    let dummy_state = CaseState::default();
    for (iid, title, desc) in [
        ("int-gql", "GraphQL batchExport", "Test graphql endpoints"),
        ("int-xss", "SPA XSS check", "Check xss sinks"),
        ("int-idor", "Multi-tenant IDOR", "Check profile & role"),
        ("int-auth", "Signup & invite", "Check register join"),
        ("int-crypto", "AES bundle", "Reverse login cipher"),
        ("int-ssrf", "Webhook avatar", "Test ssrf & file download"),
        ("int-sqli", "Order search", "Test sql filter"),
        ("int-plain", "Plain ping", "Health check"),
    ] {
        let intent = Intent {
            id: iid.into(),
            title: title.into(),
            description: desc.into(),
            target: Some("http://127.0.0.1:18080".into()),
            ..Intent::default()
        };
        let legacy = build_worker_tactical_playbook_and_context(&dummy_state, &intent);
        let from_disk = build_worker_tactical_playbook_and_context_with_evolution(
            &dummy_state,
            &intent,
            &seeded_snap,
            seeded_snap.tuning.max_mounted_playbooks,
        );
        assert_eq!(
            from_disk, legacy,
            "externalized playbook output must be 100% byte-identical for {iid}"
        );
        assert!(
            !from_disk.contains("[GLOBAL REUSABLE OPERATORS]"),
            "[GLOBAL REUSABLE OPERATORS] must NOT render when 0 global operators are enabled"
        );
    }

    // 2. Two-generation rotated trace merging (`[trace.jsonl.1, trace.1.jsonl, trace.jsonl]`):
    let rot_case = temp.path().join("case-rot-trace");
    let logs_dir = rot_case.join("logs");
    std::fs::create_dir_all(&logs_dir).unwrap();
    std::fs::write(
        logs_dir.join("trace.jsonl.1"),
        concat!(
            r#"{"kind":"tool_exec","actor_id":"w-1","intent_id":"i-1","tool_name":"http_batch","args_preview":"{}"}"#,
            "\n",
            r#"{"kind":"tool_exec","actor_id":"w-1","intent_id":"i-1","tool_name":"fs_read","args_preview":"{\"path\":\"artifact:aaa\"}"}"#,
            "\n"
        ),
    )
    .unwrap();
    std::fs::write(
        logs_dir.join("trace.1.jsonl"),
        concat!(
            r#"{"kind":"tool_exec","actor_id":"w-1","intent_id":"i-1","tool_name":"fs_read","args_preview":"{\"path\":\"artifact:bbb\"}"}"#,
            "\n",
            r#"{"kind":"tool_exec","actor_id":"w-1","intent_id":"i-1","tool_name":"propose_finding","args_preview":"{}"}"#,
            "\n"
        ),
    )
    .unwrap();
    std::fs::write(
        logs_dir.join("trace.jsonl"),
        concat!(
            r#"{"kind":"tool_exec","actor_id":"w-1","intent_id":"i-1","tool_name":"fs_read","args_preview":"{\"path\":\"artifact:ccc\"}"}"#,
            "\n"
        ),
    )
    .unwrap();
    let merged = read_merged_case_trace_lines(&rot_case);
    assert_eq!(merged.len(), 5);
    assert_eq!(count_tool_calls(&rot_case), 5);
    let (batches, streak_reads) =
        count_post_batch_artifact_reads_from_trace_lines(merged.iter().map(String::as_str));
    assert_eq!(batches, 1);
    assert_eq!(
        streak_reads, 2,
        "streak counts consecutive fs_read(artifact:) after http_batch up to propose_finding"
    );

    // 3. `http_batch` `untrusted_preview` strips ANSI CSI + control chars, redacts vault secrets,
    //    omits Soft404/fault rows, AND cuts post-batch `fs_read(artifact:)` calls by >= 50%!
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, ctype, body) = if first.contains("GET /api/v1/debug-leak ") {
                    (
                        "200 OK",
                        "application/json",
                        "\x1b[31m{\"leak_marker\":\"INTERNAL_DEBUG_KEY_42\",\x07\"echo\":\"VaultTopSecret9911\"}\x1b[0m\n\tOK"
                            .to_string(),
                    )
                } else if first.contains("GET /api/v1/health ") {
                    (
                        "200 OK",
                        "application/json",
                        "{\"status\":\"healthy\"}".into(),
                    )
                } else if first.contains("GET /api/v1/items ") {
                    ("200 OK", "application/json", "{\"items\":[1,2,3]}".into())
                } else {
                    (
                        "404 Not Found",
                        "application/json",
                        "{\"error\":\"not_found\"}".into(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Helper running one scripted Worker mission under a given `http_batch_preview_bytes` setting:
    // If `http_batch` already surfaces `"INTERNAL_DEBUG_KEY_42"` in `untrusted_preview`, the Worker
    // immediately proposes the finding (0 post-batch `fs_read(artifact:)`); otherwise (`B0` baseline
    // without preview) it must read each batch artifact via `fs_read(path="artifact:...")` to locate it!
    async fn run_preview_arm(
        root: &std::path::Path,
        arm_name: &str,
        origin: &str,
        preview_bytes: usize,
    ) -> (u64, Value) {
        let arm_evo = PlatformEvolutionStore::new(root.join(arm_name).join("platform/evolution"));
        arm_evo.ensure_seeded().unwrap();
        arm_evo
            .save_tuning(
                ActorRole::Operator,
                EvolutionTuning {
                    http_batch_preview_bytes: preview_bytes,
                    ..EvolutionTuning::default()
                },
            )
            .unwrap();

        let case_dir = root.join(arm_name).join("case");
        let store = CaseStore::new(&case_dir);
        store
            .open_case(
                format!("case-{arm_name}"),
                "Measure post-batch fs_read(artifact:) reduction",
                vec![TargetSpec::WebOrigin {
                    origin: origin.into(),
                    notes: None,
                }],
                BoundaryPolicy::default(),
            )
            .unwrap();
        let (tx, _) = broadcast::channel(128);
        let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx)
            .unwrap()
            .with_evolution_store(Some(arm_evo));
        broker
            .fs_write(
                ActorRole::Operator,
                "operator",
                "auth_profiles.json",
                format!(
                    r#"[{{"role":"user_a","header_name":"Authorization","header_value":"Bearer VaultTopSecret9911","allowed_origins":["{origin}"]}}]"#
                )
                .as_bytes(),
            )
            .unwrap();

        let captured_batch: Arc<Mutex<Value>> = Arc::new(Mutex::new(Value::Null));
        let cap_clone = Arc::clone(&captured_batch);
        let orig_str = origin.to_string();
        let provider = ScriptedProvider::new(
            "preview-ablation-worker",
            vec![
                // Turn 1: send `http_batch` across 3 endpoints.
                Box::new(move |_| LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc_batch".into(),
                        name: "http_batch".into(),
                        arguments: json!({
                            "requests": [
                                { "url": format!("{orig_str}/api/v1/health") },
                                { "url": format!("{orig_str}/api/v1/items") },
                                { "url": format!("{orig_str}/api/v1/debug-leak") }
                            ]
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }),
                // Turn 2: inspect `http_batch` tool result.
                Box::new({
                    let orig_str = origin.to_string();
                    move |req| {
                        let batch_txt = req
                            .messages
                            .iter()
                            .rev()
                            .find_map(|m| match m {
                                LlmMessage::ToolResult { name, content, .. }
                                    if name == "http_batch" =>
                                {
                                    Some(content.clone())
                                }
                                _ => None,
                            })
                            .unwrap_or_default();
                        let parsed: Value = serde_json::from_str(&batch_txt).unwrap_or(Value::Null);
                        *cap_clone.lock().unwrap() = parsed.clone();
                        let rows = parsed["results"].as_array().cloned().unwrap_or_default();
                        if let Some(hit) = rows.iter().find(|r| {
                            r["untrusted_preview"]
                                .as_str()
                                .is_some_and(|p| p.contains("INTERNAL_DEBUG_KEY_42"))
                        }) {
                            let art = hit["artifact"].as_str().unwrap_or_default().to_string();
                            return LlmResponse {
                                text: String::new(),
                                tool_calls: vec![ToolCall {
                                    id: "tc_prop".into(),
                                    name: "propose_finding".into(),
                                    arguments: json!({
                                        "id": "f-debug-leak",
                                        "title": "Debug leak exposed",
                                        "class": "sensitive_data_exposure",
                                        "claim_kind": "read",
                                        "severity_candidate": "high",
                                        "target": orig_str,
                                        "summary": "Debug configuration leaked unauthenticated",
                                        "impact": "Config exposure",
                                        "artifact_hashes": [art],
                                        "verification": {
                                            "kind": "http_replay",
                                            "method": "GET",
                                            "url": format!("{orig_str}/api/v1/debug-leak"),
                                            "expect_status": 200,
                                            "expect_body_contains": "INTERNAL_DEBUG_KEY_42"
                                        }
                                    }),
                                }],
                                usage: TokenUsage::default(),
                                reasoning_exhausted: false,
                            };
                        }
                        // Without preview (`B0`), Worker must read every row's artifact via `fs_read`!
                        let reads: Vec<ToolCall> = rows
                            .iter()
                            .enumerate()
                            .filter_map(|(idx, r)| {
                                r["artifact"].as_str().map(|a| ToolCall {
                                    id: format!("tc_read_{idx}"),
                                    name: "fs_read".into(),
                                    arguments: json!({ "path": format!("artifact:{a}") }),
                                })
                            })
                            .collect();
                        LlmResponse {
                            text: String::new(),
                            tool_calls: reads,
                            usage: TokenUsage::default(),
                            reasoning_exhausted: false,
                        }
                    }
                }),
                // Turn 3+: complete intent.
                Box::new(|_| LlmResponse {
                    text: "Done".into(),
                    tool_calls: vec![ToolCall {
                        id: "tc_done".into(),
                        name: "complete_intent".into(),
                        arguments: json!({ "outcome": "completed", "summary": "done" }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }),
            ],
        );

        let mut cfg = MissionConfig::with_single_provider(provider, "mock-fast");
        cfg.enable_strategist = false;
        cfg.disable_trace_rotation = true;
        let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            let st = store.read_arc().unwrap();
            let done = st
                .intents
                .values()
                .all(|i| i.status == IntentStatus::Completed);
            let verified_ready = preview_bytes == 0
                || st
                    .findings
                    .get("f-debug-leak")
                    .is_some_and(|f| f.status == FindingStatus::Verified);
            if done && verified_ready && !handle.is_any_actor_busy() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        handle.stop_and_wait(Duration::from_secs(2)).await;
        let lines = read_merged_case_trace_lines(&case_dir);
        let (_, post_reads) =
            count_post_batch_artifact_reads_from_trace_lines(lines.iter().map(String::as_str));
        let out_json = captured_batch.lock().unwrap().clone();
        (post_reads, out_json)
    }

    let (b0_reads, b0_batch_json) = run_preview_arm(temp.path(), "b0-no-preview", &origin, 0).await;
    let (v6_reads, v6_batch_json) =
        run_preview_arm(temp.path(), "v6-with-preview", &origin, 240).await;
    assert_eq!(
        b0_reads, 3,
        "B0 without preview requires 3 post-batch fs_read calls"
    );
    assert!(
        b0_batch_json["results"][2]
            .get("untrusted_preview")
            .is_none(),
        "preview_bytes=0 must omit untrusted_preview"
    );
    assert_eq!(
        v6_reads, 0,
        "untrusted_preview reduces post-batch fs_read(artifact:) by 100% (>= 50% required)"
    );
    let leak_preview = v6_batch_json["results"][2]["untrusted_preview"]
        .as_str()
        .expect("200 OK row must carry untrusted_preview");
    assert!(leak_preview.contains("INTERNAL_DEBUG_KEY_42"));
    assert!(
        !leak_preview.contains("\x1b") && !leak_preview.contains('\x07'),
        "ANSI CSI and ASCII control chars (<0x20 except \\n, \\t) must be stripped: {leak_preview:?}"
    );
    assert!(
        leak_preview.contains('\n') && leak_preview.contains('\t'),
        "\\n and \\t must be preserved in untrusted_preview: {leak_preview:?}"
    );
    assert!(
        !leak_preview.contains("VaultTopSecret9911"),
        "vault extra secrets must be redacted in untrusted_preview: {leak_preview:?}"
    );

    // 4. `settlement_definitions_for_worker()` verbatim check + `run_global_operator` visibility & taint gating!
    let check_store = CaseStore::new(temp.path().join("case-op-vis"));
    check_store
        .open_case(
            "case-op-vis",
            "Global operator tool exposure & taint gate",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx2, _) = broadcast::channel(64);
    let broker2 = RuntimeBroker::new(check_store.clone(), ApprovalHub::new(), tx2)
        .unwrap()
        .with_evolution_store(Some(evo.clone()));
    let exec2 = ToolExecutor::new(broker2.clone(), McpRegistry::new());

    let settle_names: Vec<String> = exec2
        .settlement_definitions_for_worker()
        .await
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(!settle_names.iter().any(|n| n == "record_note"));
    assert!(!settle_names.iter().any(|n| n == "run_global_operator"));

    // 0 enabled operators -> `run_global_operator` is NOT exposed!
    let before_names: Vec<String> = exec2
        .definitions_for(ActorRole::Worker)
        .await
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(!before_names.iter().any(|n| n == "run_global_operator"));

    // Register & enable 1 operator -> `run_global_operator` IS exposed, and rejects `stdin`!
    evo.register_operator(
        ActorRole::Operator,
        "banner-op",
        GlobalOperatorLanguage::Bash,
        "Read-only bash operator",
        RiskActionClass::LocalAnalysis,
        "echo BANNER_OK:$1\n",
        None,
        true,
    )
    .unwrap();
    let after_names: Vec<String> = exec2
        .definitions_for(ActorRole::Worker)
        .await
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(after_names.iter().any(|n| n == "run_global_operator"));

    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-83".into(),
        active_intent_id: Some("int-83".into()),
        ..Default::default()
    };
    let stdin_err = exec2
        .execute(
            &w_ctx,
            "run_global_operator",
            json!({ "id": "banner-op", "stdin": "forbidden" }),
        )
        .await;
    assert!(stdin_err.is_error && stdin_err.content.contains("stdin"));

    let ok_op = exec2
        .execute(
            &w_ctx,
            "run_global_operator",
            json!({ "id": "banner-op", "args": ["hello83"] }),
        )
        .await;
    assert!(!ok_op.is_error && ok_op.content.contains("BANNER_OK:hello83"));

    // Propagate external-intel taint to `(worker-83, int-83)` -> `run_global_operator` is stripped!
    check_store
        .propagate_intel_taint(
            ActorRole::Runtime,
            "intel-guard",
            Some("worker-83".into()),
            Some("int-83".into()),
            "ingested advisory",
        )
        .unwrap();
    let tainted_defs = exec2.definitions_for_context(
        &w_ctx,
        &check_store.read_arc().unwrap(),
        crate::engine::AblationSwitches::all_on(),
    );
    assert!(!tainted_defs.iter().any(|d| d.name == "run_global_operator"));

    srv.abort();
}

#[tokio::test]
async fn issue_99_proactive_deferral_notice_stalled_cve_watchdog_and_lead_sitrep_section() {
    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-99");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-99",
            "Issue #99 proactive deferral & stalled CVE watchdog loopback",
            vec![TargetSpec::WebOrigin {
                origin: "https://primary.corp.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Seed an unclaimed CVE verification intent on the primary target.
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-primary-cve-check".into(),
                title: "Verify NVD / CVE range matches for primary Spring & Nginx versions".into(),
                description: "Match detected versions against CVE advisories and verify live PoC"
                    .into(),
                kind: IntentKind::Verify,
                target: Some("https://primary.corp.test".into()),
                priority: 120,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    let (ev_tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let base_ts = store
        .read_arc()
        .unwrap()
        .intent_activity_ms
        .get("int-primary-cve-check")
        .map(|&(_, last)| last)
        .unwrap();

    // 1. Automatic `> 4h` stalled workstream watchdog emits `Event::DirectionDeferred` +
    //    proactive `ChatMessage` (with decision + reason + affected scope) without Operator query!
    let simulated_now = base_ts + crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS + 60_000;
    let emitted = crate::stall_guard::detect_and_notify_stalled_workstreams(
        &broker,
        simulated_now,
        crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
    );
    assert_eq!(emitted.len(), 1, "expected stalled CVE workstream alert");
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.deferred_directions.len(), 1);
        let def = st.deferred_directions.values().next().unwrap();
        assert_eq!(def.kind, holmes_kernel::DeferralKind::Stalled);
        assert!(!def.resolved);
        assert!(def.workstream.contains("CVE"));
        assert!(
            st.chat_messages.iter().any(|m| {
                m.role == holmes_kernel::ChatRole::System
                    && m.content.contains("决定")
                    && m.content.contains("原因")
                    && m.content.contains("影响范围")
                    && m.content.contains("int-primary-cve-check")
            }),
            "expected proactive system chat notice; got {:?}",
            st.chat_messages
        );
    }

    // Re-running watchdog immediately is idempotent (no duplicate spam).
    assert!(
        crate::stall_guard::detect_and_notify_stalled_workstreams(
            &broker,
            simulated_now + 10_000,
            crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
        )
        .is_empty()
    );

    // 2. Explicit `defer_direction` call by Strategist/Lead records deferral + proactive chat notice!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let defer_out = exec
        .execute(
            &strat_ctx,
            "defer_direction",
            json!({
                "id": "def-graphql-deepdive",
                "workstream": "GraphQL 深层批量导出权限矩阵",
                "kind": "deprioritized",
                "reason": "被主站未授权配置泄露与 SSO 绕过两条高危链路挤占并发槽位",
                "affected_scope": "https://primary.corp.test/graphql (2 open intents)"
            }),
        )
        .await;
    assert!(!defer_out.is_error, "{}", defer_out.content);

    // 3. Lead sitrep automatically includes the mandatory `### 被搁置方向` section even if the LLM omits it!
    struct MockSitrepLead;
    #[async_trait::async_trait]
    impl crate::provider::LlmProvider for MockSitrepLead {
        fn provider_name(&self) -> &str {
            "mock-sitrep-lead"
        }
        async fn complete(
            &self,
            _req: crate::provider::ChatRequest,
        ) -> crate::Result<crate::provider::LlmResponse> {
            Ok(crate::provider::LlmResponse {
                text: "当前阶段进展：已完成主站入口测绘与 SSO 会话校验。".into(),
                tool_calls: Vec::new(),
                usage: crate::provider::TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let prov: Arc<dyn crate::provider::LlmProvider> = Arc::new(MockSitrepLead);
    let mut cfg = crate::engine::MissionConfig::with_single_provider(prov, "mock");
    cfg.enable_swarm = false;
    cfg.enable_strategist = false;
    let handle = crate::engine::MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();
    handle.send_chat("请汇报当前阶段战报").await.unwrap();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if store.read_arc().unwrap().chat_messages.iter().any(|m| {
            m.role == holmes_kernel::ChatRole::Lead && m.content.contains("### 被搁置方向")
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Lead sitrep with ### 被搁置方向"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    handle
        .stop_and_wait(std::time::Duration::from_secs(2))
        .await;

    let final_st = store.read_arc().unwrap();
    let lead_msg = final_st
        .chat_messages
        .iter()
        .rev()
        .find(|m| m.role == holmes_kernel::ChatRole::Lead)
        .unwrap();
    assert!(
        lead_msg.content.contains("### 被搁置方向"),
        "{}",
        lead_msg.content
    );
    assert!(
        lead_msg.content.contains("GraphQL 深层批量导出权限矩阵")
            && lead_msg.content.contains("CVE"),
        "{}",
        lead_msg.content
    );

    // 4. Cold replay of `events.jsonl` preserves all `deferred_directions` & chat notifications losslessly!
    let cold_replayed = CaseStore::new(&case_dir).read_arc().unwrap();
    assert_eq!(
        cold_replayed.deferred_directions,
        final_st.deferred_directions
    );
}

#[tokio::test]
async fn issue_100_program_sync_idempotency_set_focus_targets_atomic_trace_and_tool_contracts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let prog_dir = root.join("platform/programs/loreal-prog");
    std::fs::create_dir_all(&prog_dir).unwrap();
    // Write legacy mis-classified `Organization { name: "*.example.com" }` + unfocused sibling `uat.example.com`
    let raw_prog = json!({
        "id": "loreal-prog",
        "name": "Example Corp",
        "description": "",
        "created_at_ms": 1,
        "updated_at_ms": 1,
        "targets": {
            "org:.example.com": {
                "kind": "organization",
                "id": "org-example",
                "name": "*.example.com",
                "aliases": []
            },
            "web:https://uat.example.com": {
                "kind": "web_origin",
                "origin": "https://uat.example.com"
            },
            "web:https://prod.example.com": {
                "kind": "web_origin",
                "origin": "https://prod.example.com"
            }
        }
    });
    std::fs::write(
        prog_dir.join("program.json"),
        serde_json::to_vec_pretty(&raw_prog).unwrap(),
    )
    .unwrap();

    let case_dir = root.join("case-100- contracts".replace(' ', ""));
    let store = CaseStore::new(&case_dir);
    store
        .open_case_in_program(
            "case-100-contracts",
            "ProgramSync idempotency + set_focus_targets + tool contracts",
            vec![TargetSpec::DomainWildcard {
                pattern: "*.example.com".into(),
                exclude_hosts: Vec::new(),
                notes: None,
            }],
            BoundaryPolicy::default(),
            Some("loreal-prog".into()),
            Some("Example Corp".into()),
            Vec::new(),
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // 1. First sync imports canonical targets once; second & third syncs produce ZERO `TargetsUpdated` spam!
    let _ = crate::engine::sync_and_load_program_context_for_test(&broker);
    let rev_after_first = store.read_arc().unwrap().revision;
    let _ = crate::engine::sync_and_load_program_context_for_test(&broker);
    let _ = crate::engine::sync_and_load_program_context_for_test(&broker);
    assert_eq!(
        store.read_arc().unwrap().revision,
        rev_after_first,
        "repeated ProgramSync must be 100% idempotent with 0 extra ledger events"
    );

    // 2. Seed `Open` intents on `uat.example.com` and `prod.example.com`, then call `set_focus_targets`!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            holmes_kernel::Intent {
                id: "int-uat-1".into(),
                title: "Audit UAT portal".into(),
                description: "Enumerate UAT endpoints".into(),
                kind: IntentKind::Explore,
                target: Some("https://uat.example.com".into()),
                priority: 90,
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
                id: "int-prod-1".into(),
                title: "Audit PROD portal".into(),
                description: "Enumerate PROD endpoints".into(),
                kind: IntentKind::Explore,
                target: Some("https://prod.example.com".into()),
                priority: 80,
                status: IntentStatus::Open,
                ..holmes_kernel::Intent::default()
            },
        )
        .unwrap();

    let executor = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let lead_ctx = ToolContext {
        actor: ActorRole::Lead,
        actor_id: "lead-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // Out-of-scope target in `set_focus_targets` MUST be rejected!
    let bad_focus = executor
        .execute(
            &lead_ctx,
            "set_focus_targets",
            json!({
                "targets": ["https://evil-attacker.org"],
                "reason": "must fail scope check"
            }),
        )
        .await;
    assert!(bad_focus.is_error);

    let ok_focus = executor
        .execute(
            &lead_ctx,
            "set_focus_targets",
            json!({
                "targets": ["prod.example.com"],
                "reason": "Operator asked to stop testing UAT and focus on prod"
            }),
        )
        .await;
    assert!(
        !ok_focus.is_error,
        "set_focus_targets failed: {}",
        ok_focus.content
    );
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.focus_targets, vec!["prod.example.com"]);
        assert_eq!(st.intents["int-uat-1"].status, IntentStatus::HoldDeferred);
        assert!(st.intents["int-uat-1"].deferred_by_focus);
        assert!(st.intents["int-uat-1"].hold_reason.is_some());
        assert!(st.intents["int-uat-1"].prune_reason.is_none());
        assert_eq!(st.intents["int-prod-1"].status, IntentStatus::Open);
        assert!(
            !st.deferred_directions.is_empty(),
            "set_focus_targets must record a DeferredDirection for deferred UAT intents"
        );
        let claimable: Vec<&str> = st
            .next_claimable_intents("worker-1", 10_000, 8)
            .into_iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(claimable, vec!["int-prod-1"]);
    }

    let lift_focus = executor
        .execute(
            &lead_ctx,
            "set_focus_targets",
            json!({
                "targets": [],
                "reason": "Operator lifted focus restriction"
            }),
        )
        .await;
    assert!(
        !lift_focus.is_error,
        "lifting focus_targets failed: {}",
        lift_focus.content
    );
    let lift_val: serde_json::Value = serde_json::from_str(&lift_focus.content).unwrap();
    assert_eq!(lift_val["reopened_intents"], json!(["int-uat-1"]));
    {
        let st_lifted = store.read_arc().unwrap();
        assert!(st_lifted.focus_targets.is_empty());
        assert_eq!(st_lifted.intents["int-uat-1"].status, IntentStatus::Open);
        assert!(!st_lifted.intents["int-uat-1"].deferred_by_focus);
        assert!(st_lifted.intents["int-uat-1"].hold_reason.is_none());
    }

    // 3. Atomic 16 threads × 50 calls `append_case_trace_to_dir` + legacy `}{` line recovery!
    let mut handles = Vec::new();
    for tid in 0..16usize {
        let dir_clone = case_dir.clone();
        handles.push(std::thread::spawn(move || {
            let big_pad = "x".repeat(600);
            for seq in 0..50usize {
                crate::engine::append_case_trace_to_dir(
                    &dir_clone,
                    &json!({
                        "ts_ms": 1000 + seq as u64,
                        "kind": "tool_exec",
                        "actor": "worker",
                        "actor_id": format!("worker-{tid}"),
                        "tool_name": "http_request",
                        "seq": seq,
                        "pad": big_pad,
                        "is_error": false
                    }),
                    true,
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let raw_trace = std::fs::read_to_string(case_dir.join("logs/trace.jsonl")).unwrap();
    let phys_lines: Vec<&str> = raw_trace.lines().collect();
    assert_eq!(phys_lines.len(), 800, "expected 800 atomic lines");
    for (idx, line) in phys_lines.iter().enumerate() {
        assert!(
            !line.contains("}{"),
            "line #{idx} suffered concatenated `}}{{` interleaving!"
        );
        serde_json::from_str::<Value>(line)
            .unwrap_or_else(|e| panic!("corrupt JSON on line #{idx}: {e}"));
    }

    // Append a simulated legacy concatenated `}{` line and verify 0 dropped records!
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(case_dir.join("logs/trace.jsonl"))
            .unwrap();
        writeln!(
            f,
            r#"{{"ts_ms":9001,"kind":"tool_exec","actor_id":"legacy-1","tool_name":"fs_read"}}{{"ts_ms":9002,"kind":"tool_exec","actor_id":"legacy-2","tool_name":"http_request"}}"#
        )
        .unwrap();
    }
    let merged = crate::engine::read_merged_case_trace_lines(&case_dir);
    assert_eq!(
        merged.len(),
        802,
        "read_merged_case_trace_lines must recover all 802 JSON objects with 0 drops!"
    );
    assert_eq!(crate::bench_enterprise::count_tool_calls(&case_dir), 802);

    // 4. Lossless Tool Contracts (#100 Item 7.1 .. 7.4):
    // 7.1: 6 KB `upsert_intent` `description` spills cleanly to `intents/<id>/brief.md`!
    let six_kb_desc = format!(
        "Detailed endpoint audit matrix:\n{}\nFINAL_MARKER_6KB_TAIL",
        "1234567890abcdef_endpoint_row_detail\n".repeat(180)
    );
    assert!(six_kb_desc.len() > 6000);
    let spill_out = executor
        .execute(
            &lead_ctx,
            "upsert_intent",
            json!({
                "id": "int-6kb-brief",
                "title": "6KB brief spill test",
                "target": "https://prod.example.com",
                "description": six_kb_desc
            }),
        )
        .await;
    assert!(
        !spill_out.is_error,
        "6KB upsert_intent failed: {}",
        spill_out.content
    );
    let stored_intent = store.read_arc().unwrap().intents["int-6kb-brief"].clone();
    assert!(stored_intent.description.len() <= holmes_kernel::MAX_TEXT_BYTES);
    assert!(
        stored_intent
            .description
            .ends_with("[Full brief spilled to intents/int-6kb-brief/brief.md — read via fs_read]")
    );
    let brief_disk = broker
        .fs_read("intents/int-6kb-brief/brief.md", None, None)
        .unwrap();
    assert!(brief_disk.contains("FINAL_MARKER_6KB_TAIL"));

    // 7.2 & 7.3: 12-char artifact hash prefix + `artifact:<12char>` across cognition tools & `fs_read("binary:<hash>")`!
    let wire_meta = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/vnd.holmes.http+json",
            "GET /app.php/oauth/",
            br#"{"request":{"method":"GET","url":"https://prod.example.com/app.php/oauth/"},"response":{"status":200,"headers":{"content-type":"application/json"},"body":"{\"debug_routes\":[\"oauth\",\"api\",\"test\"]}"}}"#,
        )
        .unwrap();
    let prefix12 = &wire_meta.hash[..12];
    let prefixed_art = format!("artifact:{prefix12}");

    let pm_out = executor
        .execute(
            &lead_ctx,
            "upsert_product_model",
            json!({
                "id": "pm-100",
                "target": "https://prod.example.com",
                "entries": [{
                    "id": "e-1",
                    "kind": "operation",
                    "statement": "OAuth dispatcher",
                    "basis": "observed",
                    "artifact_hashes": [prefix12]
                }]
            }),
        )
        .await;
    assert!(
        !pm_out.is_error,
        "upsert_product_model 12-char prefix failed: {}",
        pm_out.content
    );

    let inv_out = executor
        .execute(
            &lead_ctx,
            "upsert_invariant",
            json!({
                "id": "inv-100",
                "product_model_id": "pm-100",
                "target": "https://prod.example.com",
                "statement": "Debug routes must require admin auth",
                "artifact_hashes": [prefixed_art]
            }),
        )
        .await;
    assert!(
        !inv_out.is_error,
        "upsert_invariant artifact:<12char> failed: {}",
        inv_out.content
    );

    let hyp_out = executor
        .execute(
            &lead_ctx,
            "upsert_hypothesis",
            json!({
                "id": "hyp-100",
                "target": "https://prod.example.com",
                "title": "Exposed Symfony debug routes",
                "mechanism": "Unrestricted app.php front controller",
                "supporting_artifacts": [prefix12]
            }),
        )
        .await;
    assert!(
        !hyp_out.is_error,
        "upsert_hypothesis 12-char prefix failed: {}",
        hyp_out.content
    );
    assert!(
        store.read_arc().unwrap().hypotheses["hyp-100"]
            .supporting_artifacts
            .contains(&wire_meta.hash)
    );

    let bin_fallback_out = executor
        .execute(
            &lead_ctx,
            "fs_read",
            json!({ "path": format!("binary:{}", wire_meta.hash) }),
        )
        .await;
    assert!(
        !bin_fallback_out.is_error && bin_fallback_out.content.contains("debug_routes"),
        "fs_read(binary:<artifact_hash>) failed: {}",
        bin_fallback_out.content
    );

    // 7.4: `propose_finding` with brace-expanded `target: "https://prod.example.com/app.php/{oauth,api,test}/"`!
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-prod-1".into()),
        ..Default::default()
    };
    let prop_out = executor
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-brace-100",
                "title": "Exposed app.php namespace endpoints",
                "class": "cloud_infra_misconfig",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": "https://prod.example.com/app.php/{oauth,api,test}/",
                "summary": "Multiple front-controller sub-namespaces exposed without auth.",
                "impact": "Debug route disclosure.",
                "artifact_hashes": [prefix12],
                "verification": {
                    "domain": "http_replay",
                    "method": "GET",
                    "url": "https://prod.example.com/app.php/oauth/",
                    "expect_status": 200,
                    "expect_body_contains": "debug_routes"
                }
            }),
        )
        .await;
    assert!(
        !prop_out.is_error,
        "propose_finding with brace-group target failed: {}",
        prop_out.content
    );
    let stored_f = store.read_arc().unwrap().findings["f-brace-100"].clone();
    assert_eq!(stored_f.target, "https://prod.example.com/app.php/oauth/");
    assert_eq!(
        stored_f.granularity,
        holmes_kernel::FindingGranularity::NamespacePolicy
    );
    assert!(
        stored_f
            .summary
            .contains("https://prod.example.com/app.php/api/")
    );
    assert!(
        stored_f
            .summary
            .contains("https://prod.example.com/app.php/test/")
    );
}

#[test]
fn stalled_workstreams_ignore_active_origins_and_consolidate_multi_bucket_chat_notices() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-stall-consolidate"));
    store
        .open_case(
            "case-stall-consolidate",
            "Verify origin-wide liveness and single consolidated stall chat notice",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://active.example.test".into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://idle-a.example.test".into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://idle-b.example.test".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Active origin has an old goal-less Open intent PLUS an actively Claimed intent under a goal.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-active-old-open".into(),
                title: "Old open intent on active origin".into(),
                description: "Leftover open intent".into(),
                kind: IntentKind::DeepDive,
                target: Some("https://active.example.test".into()),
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
                id: "int-active-claimed".into(),
                title: "Active claimed intent on active origin".into(),
                description: "Currently running".into(),
                kind: IntentKind::DeepDive,
                target: Some("https://active.example.test/api/v1/items".into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let rev = store.read_arc().unwrap().revision;
    store
        .claim_intent(rev, "int-active-claimed", "worker-1", 60_000)
        .unwrap();

    // Two genuinely idle origins with old Open intents.
    for (id, orig) in [
        ("int-idle-a", "https://idle-a.example.test"),
        ("int-idle-b", "https://idle-b.example.test"),
    ] {
        store
            .upsert_intent(
                ActorRole::Strategist,
                "strategist-1",
                Intent {
                    id: id.into(),
                    title: format!("Idle workstream on {orig}"),
                    description: "Pending audit".into(),
                    kind: IntentKind::DeepDive,
                    target: Some(orig.into()),
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .unwrap();
    }

    let (ev_tx, _) = broadcast::channel::<RuntimeEvent>(32);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let base_ts = store
        .read_arc()
        .unwrap()
        .intent_activity_ms
        .get("int-idle-a")
        .map(|&(_, last)| last)
        .unwrap();
    let simulated_now = base_ts + crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS + 60_000;

    let emitted = crate::stall_guard::detect_and_notify_stalled_workstreams(
        &broker,
        simulated_now,
        crate::stall_guard::DEFAULT_WORKSTREAM_STALL_NOTIFY_MS,
    );
    assert_eq!(
        emitted.len(),
        2,
        "only the 2 genuinely idle origins must be marked stalled; active.example.test must be excluded: {emitted:?}"
    );
    assert!(
        emitted
            .iter()
            .all(|d| !d.workstream.contains("active.example.test")),
        "active origin must never be marked stalled"
    );
    let st = store.read_arc().unwrap();
    let sys_msgs: Vec<_> = st
        .chat_messages
        .iter()
        .filter(|m| m.role == holmes_kernel::ChatRole::System)
        .collect();
    assert_eq!(
        sys_msgs.len(),
        1,
        "multiple stalled workstreams in one tick must produce 1 consolidated chat notice instead of N banners: {sys_msgs:?}"
    );
    assert!(
        sys_msgs[0].content.contains("idle-a.example.test")
            && sys_msgs[0].content.contains("idle-b.example.test"),
        "consolidated notice must list both idle workstreams: {}",
        sys_msgs[0].content
    );
}
