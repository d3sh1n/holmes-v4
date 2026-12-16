use super::common::{ScriptedProvider, loopback_origin_target, spawn_counting_target};
use crate::bench_tsec::benchmark_boundary_policy;
use crate::engine::{MissionConfig, MissionEngine, fold_tool_output};
use crate::mcp::McpRegistry;
use crate::provider::{
    ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall, ToolChoicePolicy,
};
use crate::tools::{ToolContext, ToolExecutor};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, Finding, FindingClass, FindingStatus, Intent, IntentKind,
    IntentStatus, SeverityCandidate, TargetSpec, VerificationOutcome, VerificationSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn full_spectrum_low_medium_finding_prefix_resolution_and_worker_wrapup_notice() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-full-spectrum"));
    store
        .open_case(
            "case-full-spectrum",
            "Full-spectrum audit covering low/medium/high security issues",
            vec![TargetSpec::WebOrigin {
                origin: "https://portal.corp.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "mobile_free_config.json",
            br#"{"enableIpWhiteList":"No","crossAllowDomain":"127.0.0.1,localhost"}"#,
        )
        .unwrap();
    let short_prefix = &art.hash[..16];

    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 1. Oversized `Primitive.summary` (>512 bytes) + 16-char short artifact prefix auto-resolve cleanly!
    let long_summary = "Confirmed unauthenticated systemConfig exposure ".repeat(20);
    let prim_out = exec
        .execute(
            &ctx,
            "record_primitive",
            json!({
                "id": "Prim Config Leak",
                "kind": "config_disclosure",
                "target": "https://portal.corp.test",
                "summary": long_summary,
                "artifact_hashes": [format!("artifact:{short_prefix}")],
                "verified": true
            }),
        )
        .await;
    assert!(
        !prim_out.is_error,
        "record_primitive failed on long summary / prefix hash: {}",
        prim_out.content
    );

    // 2. Low/Medium pre-auth finding citing 16-char artifact prefix registers cleanly via `propose_finding`!
    let find_out = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "Finding Mobile Config Leak",
                "title": "Unauthenticated systemConfig exposure on /k/mobile3/free",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "cwe": "CWE-200",
                "target": "https://portal.corp.test",
                "summary": "Endpoint /k/mobile3/free returns internal security flags without authentication.",
                "impact": "Exposes CORS allowlist, IP whitelist toggle, and internal module versions.",
                "artifact_hashes": [short_prefix],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://portal.corp.test/k/mobile3/free",
                    "expect_status": 200,
                    "expect_body_contains": "enableIpWhiteList"
                }
            }),
        )
        .await;
    assert!(
        !find_out.is_error,
        "propose_finding rejected low-severity / prefix-hash finding: {}",
        find_out.content
    );
    let st = store.read_arc().unwrap();
    let stored = st.findings.get("finding-mobile-config-leak").unwrap();
    assert!(stored.artifact_hashes.contains(&art.hash));

    // 3. Worker receives `[SYSTEM WRAP-UP NOTICE: 2 turns remaining` on turn `max_worker_turns - 2` (turn 3 of 4).
    let saw_wrapup = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_wrapup_clone = Arc::clone(&saw_wrapup);
    let worker_prov = ScriptedProvider::new(
        "worker-wrapup",
        vec![
            Box::new(|_| LlmResponse {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "t1".into(),
                    name: "fs_list".into(),
                    arguments: json!({}),
                }],
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            }),
            Box::new(|_| LlmResponse {
                text: String::new(),
                tool_calls: vec![ToolCall {
                    id: "t2".into(),
                    name: "fs_list".into(),
                    arguments: json!({}),
                }],
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            }),
            Box::new(move |req| {
                let has_notice = req.messages.iter().any(|m| {
                    matches!(m, LlmMessage::User { content } if content.contains("[SYSTEM WRAP-UP NOTICE: 2 turns remaining"))
                });
                if has_notice {
                    saw_wrapup_clone.store(true, Ordering::SeqCst);
                }
                LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "t3".into(),
                        name: "complete_intent".into(),
                        arguments: json!({
                            "outcome": "completed",
                            "summary": "Logged all pre-auth findings before turn limit."
                        }),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
            Box::new(|_| LlmResponse {
                text: "Done.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            }),
        ],
    );
    let noop_strong = ScriptedProvider::new("strong-noop", Vec::new());

    let handle = MissionEngine::start(
        broker,
        McpRegistry::new(),
        MissionConfig {
            models: crate::engine::TieredModels {
                strong_provider: noop_strong,
                strong_model: "mock-strong".into(),
                fast_provider: worker_prov,
                fast_model: "mock-fast".into(),
                verifier_model_label: None,
            },
            mission_mode: None,
            enable_swarm: true,
            enable_strategist: false,
            enable_proxy: false,
            strategist_cadence_revisions: 50,
            max_lead_turns_per_message: 2,
            max_worker_turns_per_intent: 4,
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
        let cur = store.read_arc().unwrap();
        if cur
            .intents
            .get("int-seed-1")
            .is_some_and(|i| i.status == IntentStatus::Completed)
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "worker timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_wrapup.load(Ordering::SeqCst),
        "Worker did not receive penultimate-turn wrap-up notice!"
    );
    handle.stop();
}

#[tokio::test]
async fn post_audit_7_fixes_autochain_verifier_refresh_sms_guard_heredoc_and_dedup() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Mock HTTP server testing:
    // 1) 720 KB JS bundle (`>512KB` old limit) containing hardcoded AES key at tail.
    // 2) Post-auth `/k/pc/customPage/load` where `OLD_TOKEN` returns 56B `"用户未登录"` and `LIVE_TOKEN_999` returns `"SsoConfig"`.
    // 3) `/ajax/loginSendCheckCode` SMS dispatch endpoint.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv_task = tokio::spawn(async move {
        let big_bundle = format!(
            "/* {} */\nconst K='AES_SENTINEL_PAST_512KB';",
            "x".repeat(700_000)
        );
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let bundle_clone = big_bundle.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let _method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                let (status, ct, body) = match path {
                    "/static/main.js" => ("200 OK", "application/javascript", bundle_clone),
                    "/k/pc/customPage/load" => {
                        let req_lc = req.to_ascii_lowercase();
                        if req_lc.contains("ssosessionid: live_token_999") {
                            (
                                "200 OK",
                                "application/json",
                                r#"{"status":"success","objectType":"SsoConfig"}"#.to_string(),
                            )
                        } else {
                            (
                                "200 OK",
                                "application/json",
                                r#"{"code":401,"message":"用户未登录。","status":"fail"}"#
                                    .to_string(),
                            )
                        }
                    }
                    p if p.starts_with("/ajax/loginSendCheckCode") => (
                        "200 OK",
                        "application/json",
                        r#"{"code":200,"msg":"sent"}"#.to_string(),
                    ),
                    _ => ("200 OK", "application/json", r#"{"ok":true}"#.to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-7-fixes"));
    let policy = benchmark_boundary_policy(4);
    store
        .open_case(
            "case-7-fixes",
            "Verify all 7 post-audit fixes",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-audit-1".into()),
        ..Default::default()
    };

    // --- Fix #3: `autochain` bridges `Open` gap ONCE and never re-spawns on `Bridged` gaps or prose mentions ---
    store
        .upsert_gap(
            ActorRole::Strategist,
            "strategist-1",
            holmes_kernel::Gap {
                id: "gap-auth-session".into(),
                target: origin.clone(),
                target_invariant_id: None,
                description: "Need authenticated session".into(),
                required_capability: "auth_session".into(),
                status: holmes_kernel::GapStatus::Open,
                bridged_by_primitive_ids: std::collections::BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let seed_art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "seed", b"ok")
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::Primitive {
                id: "prim-auth-1".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "Initial session".into(),
                conditions: Vec::new(),
                artifact_hashes: [seed_art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        )
        .unwrap();
    let st1 = store.read_arc().unwrap();
    let chain_ids_1: Vec<String> = st1
        .intents
        .keys()
        .filter(|k| k.starts_with("int-autochain-"))
        .cloned()
        .collect();
    assert_eq!(
        chain_ids_1.len(),
        1,
        "First Open->Bridged transition should spawn 1 autochain intent"
    );
    // Mark first autochain intent Completed, then record BOTH another `auth_session` AND an unrelated `page_grant_bypass` mentioning `ssoSessionId`!
    let mut done_chain = st1.intents[&chain_ids_1[0]].clone();
    done_chain.status = IntentStatus::Completed;
    store
        .upsert_intent(ActorRole::Worker, "worker-1", done_chain)
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::Primitive {
                id: "prim-grant-matrix".into(),
                kind: "page_grant_bypass".into(),
                target: origin.clone(),
                summary: "Bypassed getPageConfig using header ssoSessionId via auth_session".into(),
                conditions: Vec::new(),
                artifact_hashes: [seed_art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "worker-2",
            holmes_kernel::Primitive {
                id: "prim-auth-2".into(),
                kind: "auth_session".into(),
                target: origin.clone(),
                summary: "Second browser session".into(),
                conditions: Vec::new(),
                artifact_hashes: [seed_art.hash.clone()].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..holmes_kernel::Primitive::default()
            },
        )
        .unwrap();
    let st2 = store.read_arc().unwrap();
    let chain_ids_2: Vec<&String> = st2
        .intents
        .keys()
        .filter(|k| k.starts_with("int-autochain-"))
        .collect();
    assert_eq!(
        chain_ids_2.len(),
        1,
        "Already-Bridged gap must NEVER spawn duplicate autochain intents! Got: {chain_ids_2:?}"
    );

    // --- Fix #2a & #2c: >512KB JS bundle capture + `kind`-omitted `verification` + mixed SHA256/BLAKE3 filtering ---
    let js_probe = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/static/main.js") }),
        )
        .await;
    assert!(!js_probe.is_error);
    let js_art_hash = serde_json::from_str::<Value>(&js_probe.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let prop_js = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-aes-key-bundle",
                "title": "Hardcoded AES key in main.js",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "granularity": "shared_asset",
                "root_cause_key": format!("asset://{origin}/static/main.js#hardcoded-aes-key"),
                "target": origin.clone(),
                "summary": "Hardcoded AES key past 512KB offset",
                "impact": "Offline decryption",
                "sensitivity_rationale": "Exposes hardcoded symmetric AES encryption key past 512KB bundle offset enabling offline payload decryption",
                "artifact_hashes": [
                    js_art_hash,
                    "1111111111111111111111111111111111111111111111111111111111111111"
                ],
                "verification": {
                    "url": format!("{origin}/static/main.js"),
                    "expect_status": 200,
                    "expect_body_contains": "AES_SENTINEL_PAST_512KB"
                }
            }),
        )
        .await;
    assert!(
        !prop_js.is_error,
        "propose_finding failed: {}",
        prop_js.content
    );
    let rec_js = broker
        .run_verification("verifier-1", None, "finding-aes-key-bundle")
        .await
        .unwrap();
    assert_eq!(
        rec_js.outcome,
        holmes_kernel::VerificationOutcome::Verified,
        "700KB bundle match past 512KB must verify cleanly! Summary: {}",
        rec_js.summary
    );

    // --- Fix #5 (#84 v2 / v4.2): Cross-class SharedAsset consolidation via explicit `append_to_finding_id` ---
    let dup_aes = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-httpencrypt-hardcoded-aes-key",
                "append_to_finding_id": "finding-aes-key-bundle",
                "title": "前端硬编码 AES 密钥",
                "class": "crypto_protocol",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "granularity": "shared_asset",
                "root_cause_key": format!("asset://{origin}/static/main.js#hardcoded-aes-key"),
                "target": origin.clone(),
                "summary": "Duplicate hardcoded AES key under crypto_protocol class",
                "impact": "Same key",
                "artifact_hashes": [seed_art.hash.clone()],
                "verification": {
                    "url": format!("{origin}/api/login"),
                    "expect_status": 200
                }
            }),
        )
        .await;
    assert!(
        !dup_aes.is_error && dup_aes.content.contains(r#""consolidated": true"#),
        "SharedAsset AES key finding across compatible FindingClass must consolidate via root_cause_key! Got: {}",
        dup_aes.content
    );

    // A proposal needs a replayable spec: `seed_art` is a plain note, so an explicit
    // `http_replay` is supplied (the old `GET <origin>` + 200 fallback is gone).
    let phone_1 = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-phone-enum-1",
                "title": "未授权手机号枚举预言机：/sso/ajax/resetPasswordCheck",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": origin.clone(),
                "summary": "Phone enum",
                "impact": "Enum",
                "artifact_hashes": [seed_art.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/sso/ajax/resetPasswordCheck"),
                    "expect_status": 200
                }
            }),
        )
        .await;
    assert!(!phone_1.is_error, "{}", phone_1.content);
    let phone_2 = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-phone-enumeration-2",
                "title": "Phone enumeration on /sso/ajax/resetPasswordCheck",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": format!("{origin}/sso/ajax/resetPasswordCheck"),
                "summary": "Exact same endpoint & class retry without spec deduplicates cleanly",
                "impact": "Enum",
                "artifact_hashes": [seed_art.hash.clone()]
            }),
        )
        .await;
    assert!(
        !phone_2.is_error && phone_2.content.contains(r#""deduplicated": true"#),
        "Same-endpoint same-class retry must deduplicate idempotently! Got: {}",
        phone_2.content
    );

    // --- Fix #2b: Post-auth `HttpReplay` session rotation recovery (`OLD_TOKEN` -> `LIVE_TOKEN_999` in `auth_profiles.json`) ---
    broker
        .fs_write(
            ActorRole::Runtime,
            "test",
            "auth_profiles.json",
            br#"[{"id":"browser_worker-1","role":"browser_worker-1","header_name":"Cookie","header_value":"ssoSessionId=STALE_999"}]"#,
        )
        .unwrap();
    let prop_auth = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-custompage-grant",
                "title": "Page grant bypass on /k/pc/customPage/load",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": origin.clone(),
                "summary": "62 admin pages granted",
                "impact": "Privilege bypass",
                "artifact_hashes": [seed_art.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/k/pc/customPage/load"),
                    "headers": { "ssoSessionId": "OLD_EXPIRED_TOKEN" },
                    "body": "{}",
                    "expect_status": 200,
                    "expect_body_contains": "SsoConfig"
                }
            }),
        )
        .await;
    assert!(!prop_auth.is_error);
    // When ALL tokens are expired (`用户未登录`), Verifier must return `Inconclusive` (NEVER fake `Falsified`!)
    let rec_expired = broker
        .run_verification("verifier-1", None, "finding-custompage-grant")
        .await
        .unwrap();
    assert_eq!(
        rec_expired.outcome,
        holmes_kernel::VerificationOutcome::Inconclusive,
        "Expired session (`用户未登录`) must be Inconclusive, never Falsified! Got: {}",
        rec_expired.summary
    );
    // Once `auth_profiles.json` holds `LIVE_TOKEN_999`, `run_verification` auto-refreshes `ssoSessionId` and verifies!
    broker
        .fs_write(
            ActorRole::Runtime,
            "test",
            "auth_profiles.json",
            br#"[{"id":"browser_worker-1","role":"browser_worker-1","header_name":"Cookie","header_value":"ssoSessionId=LIVE_TOKEN_999"}]"#,
        )
        .unwrap();
    let rec_refreshed = broker
        .run_verification("verifier-1", None, "finding-custompage-grant")
        .await
        .unwrap();
    assert_eq!(
        rec_refreshed.outcome,
        holmes_kernel::VerificationOutcome::Verified,
        "Refreshed ssoSessionId from auth_profiles.json must verify finding! Got: {}",
        rec_refreshed.summary
    );

    // --- Fix #6: Auto-materialized heredoc, compound command with args, & `intent_id` on `crystallize_tool` ---
    let hd_out = exec
        .execute(
            &ctx,
            "shell_exec",
            json!({
                "command": "sh",
                "args": ["-c", "python3 - <<'EOF'\nprint('MATERIALIZED_HEREDOC_77')\nEOF"]
            }),
        )
        .await;
    assert!(!hd_out.is_error && hd_out.content.contains("MATERIALIZED_HEREDOC_77"));
    let intent_files = broker.fs_list(Some("intents/int-audit-1")).unwrap();
    assert!(
        intent_files
            .iter()
            .any(|f| f.contains("inline_") && f.ends_with(".py")),
        "Inline heredoc should materialize an `inline_*.py` script inside intents/int-audit-1: {intent_files:?}"
    );

    let pipe_args_out = exec
        .execute(
            &ctx,
            "shell_exec",
            json!({
                "command": "printf '%s ' hello | tr a-z A-Z && echo",
                "args": ["world"]
            }),
        )
        .await;
    assert!(
        !pipe_args_out.is_error && pipe_args_out.content.contains("HELLO world"),
        "Compound command with non-empty args should not fail with os error 2: {}",
        pipe_args_out.content
    );

    let cryst_out = exec
        .execute(
            &ctx,
            "crystallize_tool",
            json!({
                "id": "lineage-check",
                "name": "Lineage Check",
                "description": "Test intent_id lineage",
                "entrypoint": "lineage_check.py",
                "script": "import sys\nprint('LINEAGE_OK', sys.argv[1:])\n",
                "usage": "python3 tools/lineage_check.py",
                "run_now_args": ["--ping"]
            }),
        )
        .await;
    assert!(!cryst_out.is_error && cryst_out.content.contains("LINEAGE_OK"));
    let st_lineage = store.read_arc().unwrap();
    assert!(
        st_lineage.executions.values().any(|e| {
            e.args_preview.contains("tools/lineage_check.py")
                && e.intent_id.as_deref() == Some("int-audit-1")
        }),
        "crystallize_tool(run_now_args) must preserve active_intent_id on ExecutionRecord!"
    );

    // --- Fix #7: Real-phone SMS flood guard allows 1 probe, blocks 2nd on real mobile, allows synthetic `10000000000` ---
    let sms_1 = exec
        .execute(
            &ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/ajax/loginSendCheckCode"),
                "body": r#"{"account":"13912345678","type":"loginCheck"}"#
            }),
        )
        .await;
    assert!(
        !sms_1.is_error,
        "1st real-phone SMS check should be allowed: {}",
        sms_1.content
    );

    let sms_2 = exec
        .execute(
            &ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/ajax/loginSendCheckCode"),
                "body": r#"{"account":"13912345678","type":"phoneCheck"}"#
            }),
        )
        .await;
    assert!(
        sms_2.is_error && sms_2.content.contains("SMS flood guard"),
        "2nd real-phone SMS dispatch must be blocked by SMS flood guard! Got: {}",
        sms_2.content
    );

    for _ in 0..3 {
        let synth = exec
            .execute(
                &ctx,
                "http_request",
                json!({
                    "method": "POST",
                    "url": format!("{origin}/ajax/loginSendCheckCode"),
                    "body": r#"{"account":"10000000000","type":"phoneCheck"}"#
                }),
            )
            .await;
        assert!(
            !synth.is_error,
            "Synthetic test phone 10000000000 should never be blocked: {}",
            synth.content
        );
    }

    srv_task.abort();
}

#[tokio::test]
async fn curator_role_deduplicates_merges_artifacts_repairs_verification_and_enforces_truth_gate_e2e()
 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = match path {
                    "/api/v1/leak" => r#"{"secret":"REAL_LEAK_CONFIRMED_888"}"#,
                    _ => r#"{"ok":false}"#,
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-curator-e2e"));
    store
        .open_case(
            "case-curator-e2e",
            "Verify Curator deduplication, SRC polish, and Truth Gate #2 enforcement",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(4),
        )
        .unwrap();

    let art_1 = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev-1", b"ev1")
        .unwrap();
    let art_2 = store
        .store_artifact(ActorRole::Worker, "worker-2", "text/plain", "ev-2", b"ev2")
        .unwrap();
    let art_3 = store
        .store_artifact(ActorRole::Worker, "worker-3", "text/plain", "ev-3", b"ev3")
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // Seed 3 findings:
    // 1) `finding-main-1`: valid spec -> Verified!
    // 2) `finding-dup-2`: duplicate of `finding-main-1` on different target route string, holding `art_2`.
    // 3) `finding-broken-3`: Candidate with wrong URL `/wrong/path` that initially failed Verifier.
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let _ = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-main-1",
                "title": "raw rough title 1",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": origin.clone(),
                "summary": "rough summary",
                "impact": "rough impact",
                "artifact_hashes": [art_1.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/v1/leak"),
                    "expect_status": 200,
                    "expect_body_contains": "REAL_LEAK_CONFIRMED_888"
                }
            }),
        )
        .await;
    let rec1 = broker
        .run_verification("verifier-init", None, "finding-main-1")
        .await
        .unwrap();
    assert_eq!(rec1.outcome, holmes_kernel::VerificationOutcome::Verified);

    let _ = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-dup-2",
                "title": "duplicate rough note on another sub-route",
                "class": "custom",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{origin}/other"),
                "summary": "duplicate",
                "impact": "duplicate",
                "artifact_hashes": [art_2.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/other"),
                    "expect_status": 200
                }
            }),
        )
        .await;

    let _ = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-broken-3",
                "title": "unverified leak candidate with typo URL",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/v2/secret"),
                "summary": "typo in verification url",
                "impact": "high",
                "artifact_hashes": [art_3.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/wrong/typo"),
                    "expect_status": 200,
                    "expect_body_contains": "REAL_LEAK_CONFIRMED_888"
                }
            }),
        )
        .await;
    let rec3_bad = broker
        .run_verification("verifier-init", None, "finding-broken-3")
        .await
        .unwrap();
    assert_eq!(
        rec3_bad.outcome,
        holmes_kernel::VerificationOutcome::Falsified
    );

    // 1. Verify Curator's isolated toolset has ONLY its dedicated curation/ledger tools!
    let curator_defs = exec.definitions_for(ActorRole::Curator).await;
    let def_names: Vec<&str> = curator_defs.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        def_names,
        vec![
            "list_findings_detail",
            "fs_read",
            "curate_findings",
            "calibrate_origin_baseline",
        ]
    );

    // 2. Worker CANNOT call `curate_findings` (enforced by kernel)!
    let worker_attempt = exec
        .execute(
            &w_ctx,
            "curate_findings",
            json!({ "patches": [{ "finding_id": "finding-main-1", "title": "hacked" }] }),
        )
        .await;
    assert!(
        worker_attempt.is_error
            && (worker_attempt.content.contains("not permitted")
                || worker_attempt
                    .content
                    .contains("only Curator, Lead, or Operator")),
        "Worker must be denied curation: {}",
        worker_attempt.content
    );

    // 3. Curator CANNOT archive an independently Verified finding without `merged_into`!
    let c_ctx = ToolContext {
        actor: ActorRole::Curator,
        actor_id: "curator-test".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let bad_archive = exec
        .execute(
            &c_ctx,
            "curate_findings",
            json!({
                "patches": [{
                    "finding_id": "finding-main-1",
                    "archive_reason": "try deleting verified finding without merge"
                }]
            }),
        )
        .await;
    assert!(
        bad_archive
            .content
            .contains("cannot be archived without `merged_into`"),
        "Verified finding must be protected against unmerged archival: {}",
        bad_archive.content
    );

    // 4. Run full `run_curator_pass`: polishes `finding-main-1`, merges `finding-dup-2 -> finding-main-1`,
    //    and repairs `finding-broken-3`'s `verification` URL -> auto-triggers Verifier -> Verified!
    let origin_for_prov = origin.clone();
    let curator_provider = ScriptedProvider::new(
        "curator-mock",
        vec![
            Box::new(move |req| {
                assert!(
                    req.messages
                        .iter()
                        .any(|m| matches!(m, LlmMessage::User { content } if content.contains("finding-main-1") && content.contains("finding-broken-3"))),
                    "Curator initial prompt should pre-load active findings inventory"
                );
                LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc_cur_1".into(),
                        name: "curate_findings".into(),
                        arguments: json!({
                            "patches": [
                                {
                                    "finding_id": "finding-main-1",
                                    "title": "【中危】接口 /api/v1/leak 未授权敏感配置泄露",
                                    "summary": "详细复现步骤与证据说明",
                                    "impact": "攻击者可未授权读取敏感配置",
                                    "remediation": "在网关与控制器层补充鉴权校验",
                                    "cwe": "CWE-200"
                                },
                                {
                                    "finding_id": "finding-dup-2",
                                    "merged_into": "finding-main-1",
                                    "archive_reason": "与 finding-main-1 同源重复，已合并证据链"
                                },
                                {
                                    "finding_id": "finding-broken-3",
                                    "title": "【高危】核心密钥接口越权读取",
                                    "remediation": "强制校验租户与角色权限",
                                    "verification": {
                                        "kind": "http_replay",
                                        "method": "GET",
                                        "url": format!("{origin_for_prov}/api/v1/leak"),
                                        "expect_status": 200,
                                        "expect_body_contains": "REAL_LEAK_CONFIRMED_888"
                                    }
                                }
                            ]
                        }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 1200,
                        output_tokens: 450,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                }
            }),
            Box::new(|_| {
                LlmResponse {
                text: "已合并 1 条同源重复漏洞、补全 2 条 SRC 标准报告与修复建议，并修复 `finding-broken-3` 的复现规约送交独立验证。".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage {
                    input_tokens: 1400,
                    output_tokens: 120,
                    ..TokenUsage::default()
                },
                reasoning_exhausted: false,
            }
            }),
        ],
    );

    let summary = crate::run_curator_pass(
        broker.clone(),
        curator_provider,
        "mock-curator".into(),
        None,
        Some("请统一为中文 SRC 报告格式并去重".into()),
    )
    .await
    .unwrap();

    assert_eq!(summary.merged_count, 1);
    assert_eq!(summary.updated_count, 2);
    assert_eq!(summary.active_findings_after, 2);

    // Wait briefly for background auto-spawned Independent Verifier on `finding-broken-3`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st = store.read_arc().unwrap();
        if st.findings["finding-broken-3"].status == FindingStatus::Verified {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Repaired `finding-broken-3` did not auto-verify to Verified!"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    let final_st = store.read_arc().unwrap();
    let main_f = &final_st.findings["finding-main-1"];
    assert_eq!(
        main_f.status,
        FindingStatus::Verified,
        "Editorial polish without changing verification spec must preserve Verified status!"
    );
    assert!(main_f.title.contains("【中危】"));
    assert!(
        main_f.artifact_hashes.contains(&art_1.hash)
            && main_f.artifact_hashes.contains(&art_2.hash),
        "Merging `finding-dup-2` must transfer its `art_2` hash onto `finding-main-1`!"
    );
    assert_eq!(
        final_st.findings["finding-dup-2"].status,
        FindingStatus::Rejected
    );
    assert_eq!(
        final_st.findings["finding-dup-2"]
            .signoff
            .as_ref()
            .and_then(|s| s.merged_into.as_deref()),
        Some("finding-main-1")
    );
    assert_eq!(
        store.overview().unwrap().findings_total,
        2,
        "CaseOverview.findings_total should reflect the 2 active consolidated findings!"
    );
    assert!(
        final_st
            .chat_messages
            .iter()
            .any(|m| m.content.contains("[漏洞编审官 Curator 归纳完成]")),
        "Curator completion notice should be posted to Case chat!"
    );

    srv_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn curator_vip_semaphore_bypass_pre_dedup_chunked_batches_and_fast_fallback_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Verify VIP LLM priority lane bypasses a saturated regular FIFO provider semaphore!
    let llm_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = llm_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = sock.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                        let content_len = hdr_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&buf);
                if req_str.contains("\"model\":\"slow-worker\"") {
                    tokio::time::sleep(Duration::from_millis(2200)).await;
                }
                let body = r#"{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let prov = Arc::new(
        crate::OpenAiCompatibleProvider::new(
            "vip-test".into(),
            format!("http://127.0.0.1:{}", llm_addr.port()),
            "test-vip-key-unique".into(),
        )
        .unwrap(),
    );
    let mut bg_handles = Vec::new();
    for _ in 0..5 {
        let p = Arc::clone(&prov);
        bg_handles.push(tokio::spawn(async move {
            let _ = p
                .complete(ChatRequest {
                    model: "slow-worker".into(),
                    system: String::new(),
                    messages: vec![LlmMessage::User {
                        content: "bg".into(),
                    }],
                    tools: Vec::new(),
                    tool_choice: ToolChoicePolicy::Auto,
                    temperature: Some(0.0),
                    max_tokens: Some(64),
                })
                .await;
        }));
    }
    // Give the 5 background workers 120ms so 2 hold the regular permits and 3 park in FIFO queue.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let vip_started = std::time::Instant::now();
    let vip_resp = crate::with_vip_llm_priority(prov.complete(ChatRequest {
        model: "vip-fast".into(),
        system: String::new(),
        messages: vec![LlmMessage::User {
            content: "vip".into(),
        }],
        tools: Vec::new(),
        tool_choice: ToolChoicePolicy::Auto,
        temperature: Some(0.0),
        max_tokens: Some(64),
    }))
    .await
    .unwrap();
    let vip_elapsed = vip_started.elapsed();
    assert_eq!(vip_resp.text, "ok");
    assert!(
        vip_elapsed < Duration::from_millis(800),
        "VIP priority call must bypass queued background workers (<800ms), got {:?}",
        vip_elapsed
    );
    for h in bg_handles {
        h.abort();
    }
    llm_srv.abort();

    // 2. Verify Phase-1 deterministic pre-dedup (<20ms, keeping Verified primary) +
    //    Phase-2 chunked incremental batches (9 remaining -> 2 batches: 8 + 1) +
    //    automatic `fast_model` fallback + `CuratorJobStatus` live tracking!
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_origin = format!("http://127.0.0.1:{}", target_addr.port());
    let target_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"code":0,"exists":true,"marker":"PHONE_ENUM_VERIFIED"}"#;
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
            "case-curator-vip-batch",
            "Verify Curator pre-dedup, chunked batches, and fast_model fallback",
            vec![TargetSpec::WebOrigin {
                origin: target_origin.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(4),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    let art_verified = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "ev-verified",
            b"{\"verified\":1}",
        )
        .unwrap();
    let art_dup = store
        .store_artifact(
            ActorRole::Worker,
            "worker-2",
            "application/json",
            "ev-dup",
            b"{\"dup_extra\":2}",
        )
        .unwrap();

    // Seed 1 Verified phone-enum finding + 2 Candidate phone-enum duplicates on the exact same route,
    // PLUS 8 more distinct findings on unique routes -> 11 total -> Phase-1 merges 2 -> 9 left -> 2 batches (8 + 1)!
    let make_finding = |id: &str, title: &str, route: &str, art: &str| holmes_kernel::Finding {
        id: id.to_string(),
        title: title.to_string(),
        class: holmes_kernel::FindingClass::WebApi,
        severity_candidate: holmes_kernel::SeverityCandidate::Low,
        cwe: None,
        target: target_origin.clone(),
        primitive_ids: std::collections::BTreeSet::new(),
        hypothesis_id: None,
        summary: format!("rough summary for {id}"),
        impact: "rough impact".into(),
        remediation: None,
        artifact_hashes: [art.to_string()].into_iter().collect(),
        verification: holmes_kernel::VerificationSpec::HttpReplay {
            method: "GET".into(),
            url: format!("{target_origin}{route}"),
            headers: std::collections::BTreeMap::new(),
            body: None,
            expect_status: Some(200),
            expect_body_contains: Some("PHONE_ENUM_VERIFIED".into()),
            expect_header_contains: None,
            negative_control_url: None,
            negative_control_method: None,
            negative_control_headers: std::collections::BTreeMap::new(),
            negative_control_body: None,
            negative_control_must_not_contain: None,
            negative_control_must_not_contain_header: None,
            object_id_location: None,
            sentinel_object_id: None,
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: holmes_kernel::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };

    // Candidate dup A pushed BEFORE Verified primary so we prove sorting picks Verified as primary!
    store
        .append_latest(
            ActorRole::Worker,
            "worker-2",
            holmes_kernel::Event::FindingProposed {
                finding: make_finding(
                    "f-phone-cand-early",
                    "Phone enumeration on /api/checkPhone (worker-2)",
                    "/api/checkPhone",
                    &art_dup.hash,
                ),
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::Event::FindingProposed {
                finding: make_finding(
                    "f-phone-verified-main",
                    "手机号枚举接口 /api/checkPhone",
                    "/api/checkPhone",
                    &art_verified.hash,
                ),
            },
        )
        .unwrap();
    let v_rec = broker
        .run_verification("verifier-1", None, "f-phone-verified-main")
        .await
        .unwrap();
    assert_eq!(v_rec.outcome, holmes_kernel::VerificationOutcome::Verified);

    store
        .append_latest(
            ActorRole::Worker,
            "worker-3",
            holmes_kernel::Event::FindingProposed {
                finding: make_finding(
                    "f-phone-cand-late",
                    "SMS phone check enumeration /api/checkPhone",
                    "/api/checkPhone",
                    &art_dup.hash,
                ),
            },
        )
        .unwrap();

    for idx in 1..=8 {
        store
            .append_latest(
                ActorRole::Worker,
                "worker-4",
                holmes_kernel::Event::FindingProposed {
                    finding: make_finding(
                        &format!("f-unique-{idx:02}"),
                        &format!("Unique issue {idx} on /api/mod{idx}"),
                        &format!("/api/mod{idx}"),
                        &art_verified.hash,
                    ),
                },
            )
            .unwrap();
    }

    // Primary strong provider deliberately fails with 429/overload so `fast_fallback` takes over!
    struct FailingPrimaryProvider;
    #[async_trait::async_trait]
    impl LlmProvider for FailingPrimaryProvider {
        fn provider_name(&self) -> &str {
            "failing-strong"
        }
        async fn complete(&self, _request: ChatRequest) -> crate::Result<LlmResponse> {
            Err(crate::AgentError::Provider(
                "simulated HTTP 429 overload on strong model".into(),
            ))
        }
    }

    let fast_fallback_provider: Arc<dyn LlmProvider> = ScriptedProvider::new(
        "fast-glm-flash",
        vec![
            // Batch 1 (8 findings): polishes `f-phone-verified-main` in 1 single fast-path turn!
            Box::new(|req| {
                assert!(
                    crate::is_vip_llm_call(),
                    "Curator fallback batch must also run inside VIP priority lane!"
                );
                let user_txt = req
                    .messages
                    .iter()
                    .find_map(|m| match m {
                        LlmMessage::User { content } => Some(content.as_str()),
                        _ => None,
                    })
                    .unwrap_or_default();
                assert!(
                    user_txt.contains("1/2") && user_txt.contains("all_active_index"),
                    "Batch 1 prompt should contain compact batch 1/2 header & index"
                );
                LlmResponse {
                    text: "第 1 批精修完成。".into(),
                    tool_calls: vec![ToolCall {
                        id: "tc_b1".into(),
                        name: "curate_findings".into(),
                        arguments: json!({
                            "patches": [{
                                "finding_id": "f-phone-verified-main",
                                "title": "【低危】用户中心 /api/checkPhone 接口存在未授权手机号枚举",
                                "remediation": "统一模糊化注册状态提示并强制前置服务端验证码校验"
                            }]
                        }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 900,
                        output_tokens: 180,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                }
            }),
            // Batch 2 (remaining 1 finding): polishes `f-unique-08` in 1 single fast-path turn!
            Box::new(|req| {
                let user_txt = req
                    .messages
                    .iter()
                    .find_map(|m| match m {
                        LlmMessage::User { content } => Some(content.as_str()),
                        _ => None,
                    })
                    .unwrap_or_default();
                assert!(user_txt.contains("2/2"));
                LlmResponse {
                    text: "全部两批漏洞归纳与中文精修已完成。".into(),
                    tool_calls: vec![ToolCall {
                        id: "tc_b2".into(),
                        name: "curate_findings".into(),
                        arguments: json!({
                            "patches": [{
                                "finding_id": "f-unique-08",
                                "title": "【低危】模块 8 接口访问控制配置缺陷",
                                "remediation": "补充接口级鉴权中间件"
                            }]
                        }),
                    }],
                    usage: TokenUsage {
                        input_tokens: 500,
                        output_tokens: 140,
                        ..TokenUsage::default()
                    },
                    reasoning_exhausted: false,
                }
            }),
        ],
    );

    let summary = crate::run_curator_pass_tracked(
        broker.clone(),
        Arc::new(FailingPrimaryProvider),
        "glm-5.4".into(),
        Some((fast_fallback_provider, "glm-5.3-flash".into())),
        None,
        None,
        false,
    )
    .await
    .unwrap();

    assert_eq!(
        summary.merged_count, 2,
        "Phase-1 should pre-merge both phone duplicates into `f-phone-verified-main`!"
    );
    assert_eq!(
        summary.updated_count, 2,
        "Both batches should apply their single-turn `curate_findings` patches via fast_fallback!"
    );
    assert_eq!(summary.active_findings_after, 9);

    let st_after = store.read_arc().unwrap();
    let main_phone = &st_after.findings["f-phone-verified-main"];
    assert_eq!(main_phone.status, FindingStatus::Verified);
    assert!(
        main_phone.artifact_hashes.contains(&art_verified.hash)
            && main_phone.artifact_hashes.contains(&art_dup.hash),
        "Verified primary must retain its status and absorb duplicate artifacts!"
    );
    assert_eq!(
        st_after.findings["f-phone-cand-early"].status,
        FindingStatus::Rejected
    );
    assert_eq!(
        st_after.findings["f-phone-cand-late"].status,
        FindingStatus::Rejected
    );

    let job_status = crate::get_curator_status("case-curator-vip-batch");
    assert!(!job_status.running);
    assert_eq!(job_status.batches_total, 2);
    assert_eq!(job_status.batches_done, 2);
    assert_eq!(job_status.merged_count, 2);
    assert_eq!(job_status.updated_count, 2);
    assert!(job_status.last_error.is_none());

    target_srv.abort();
}

#[tokio::test]
async fn propose_finding_needs_replayable_evidence_or_an_explicit_spec() {
    let (port, _hits, tgt_task) = spawn_counting_target().await;
    let base = format!("http://127.0.0.1:{port}");
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-no-vacuous-verify"));
    store
        .open_case(
            "case-no-vacuous-verify",
            "obj",
            vec![loopback_origin_target(&base)],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let proposal = |id: &'static str, hash: String, verification: Option<Value>| {
        let mut v = json!({
            "id": id,
            "title": "t",
            "class": "sensitive_data_exposure",
            "claim_kind": "read",
            "severity_candidate": "high",
            "target": base,
            "summary": "s",
            "impact": "i",
            "artifact_hashes": [hash]
        });
        if let Some(spec) = verification {
            v["verification"] = spec;
        }
        v
    };

    // 1. A note the agent wrote itself is not proof: no replay can be derived => refused.
    let note = broker
        .fs_write(
            ActorRole::Worker,
            "worker-1",
            "notes/claim.txt",
            b"I claim RCE",
        )
        .unwrap();
    let out = exec
        .execute(
            &ctx,
            "propose_finding",
            proposal("f-note", note.hash.clone(), None),
        )
        .await;
    assert!(
        out.is_error && out.content.contains("verification is required"),
        "{}",
        out.content
    );
    assert!(!store.read_arc().unwrap().findings.contains_key("f-note"));

    // 2. `browser_check` without an expectation used to default to `<html`, which every page has.
    let out = exec
        .execute(
            &ctx,
            "propose_finding",
            proposal(
                "f-dom",
                note.hash.clone(),
                Some(json!({ "kind": "browser_check", "start_url": base })),
            ),
        )
        .await;
    assert!(
        out.is_error && out.content.contains("expect_dom_or_cookie"),
        "{}",
        out.content
    );

    // 3. Citing a captured HTTP exchange WITHOUT an explicit `verification` spec is ALSO refused (#59),
    //    so generic HTML/JSON lines (`<html lang="en">`) can never self-promote into `Verified`.
    let captured = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            holmes_runtime::HttpProbeRequest {
                method: "GET".into(),
                url: format!("{base}/k/mobile3/free"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let out = exec
        .execute(
            &ctx,
            "propose_finding",
            proposal("f-captured", captured.artifact_hash.clone(), None),
        )
        .await;
    assert!(
        out.is_error && out.content.contains("verification is required"),
        "omitted verification on HTTP capture must be refused (#59): {}",
        out.content
    );

    // 4. An explicit spec with matching origin is accepted; cross-origin replay URL is refused (#59).
    let out_mismatch = exec
        .execute(
            &ctx,
            "propose_finding",
            proposal(
                "f-mismatch",
                captured.artifact_hash.clone(),
                Some(json!({
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://unrelated.example.com/k/mobile3/free",
                    "expect_status": 200,
                    "expect_body_contains": "ok"
                })),
            ),
        )
        .await;
    assert!(
        out_mismatch.is_error,
        "cross-origin verification URL must be rejected: {}",
        out_mismatch.content
    );

    let out = exec
        .execute(
            &ctx,
            "propose_finding",
            proposal(
                "f-explicit",
                captured.artifact_hash,
                Some(json!({
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{base}/k/mobile3/free"),
                    "expect_status": 200,
                    "expect_body_contains": "ok"
                })),
            ),
        )
        .await;
    assert!(!out.is_error, "{}", out.content);
    tgt_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issue_88_tier2_narrative_blind_judge_anti_sycophancy_and_fn_rescue_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_full_http_req(s: &mut tokio::net::TcpStream) -> String {
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 4096];
        let hdr_end = loop {
            let Ok(n) = s.read(&mut tmp).await else {
                return String::from_utf8_lossy(&buf).into_owned();
            };
            if n == 0 {
                return String::from_utf8_lossy(&buf).into_owned();
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 128 * 1024 {
                break buf.len();
            }
        };
        let head = String::from_utf8_lossy(&buf[..hdr_end]);
        let content_len: usize = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < hdr_end + content_len {
            let Ok(n) = s.read(&mut tmp).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    let temp = tempfile::tempdir().unwrap();

    // 1. Loopback target app (`127.0.0.1:0`) supporting:
    //    - `/v1/admin/secret-config`: real IDOR returning cross-tenant data
    //    - `/health`: benign 200 endpoint abused by a tautological CommandPoC
    //    - `/v1/test-seed-email`: mints fresh unused invite email for stateful HttpSequence
    //    - `/v1/auth/join-org`: single-use cross-org signup (200 on first use of an email, 409 on replay!)
    let registered_emails: Arc<std::sync::Mutex<std::collections::HashSet<String>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let email_seq = Arc::new(std::sync::atomic::AtomicUsize::new(1));

    let tgt_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tgt_addr = tgt_listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", tgt_addr.port());

    let reg_srv = Arc::clone(&registered_emails);
    let seq_srv = Arc::clone(&email_seq);
    let tgt_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = tgt_listener.accept().await {
            let reg = Arc::clone(&reg_srv);
            let seq = Arc::clone(&seq_srv);
            tokio::spawn(async move {
                let req = read_full_http_req(&mut s).await;
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let path = if let Ok(u) = reqwest::Url::parse(raw_target) {
                    u.path().to_string()
                } else {
                    raw_target.to_string()
                };
                let body_str = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                let req_lc = req.to_ascii_lowercase();
                let has_auth = req_lc.contains("authorization: bearer ");

                let resp = match (method, path.as_str()) {
                    ("GET", "/v1/admin/secret-config") => {
                        if has_auth {
                            let b = r#"{"orgId":"org-alpha","ownerEmail":"alice@org-a.test","billingSecret":"sk_live_tenant_alpha_only"}"#;
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        } else {
                            let b = r#"{"error":"unauthorized"}"#;
                            format!(
                                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        }
                    }
                    ("GET", "/health") => {
                        let b = r#"{"ok":true,"service":"healthy"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("POST", "/v1/test-seed-email") => {
                        let n = seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let b = format!(r#"{{"email":"fresh-{n}@org-b.test"}}"#);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    ("POST", "/v1/auth/join-org") => {
                        let parsed: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
                        let email = parsed["email"].as_str().unwrap_or("unknown").to_string();
                        let mut g = reg.lock().unwrap();
                        if g.insert(email.clone()) {
                            let b = format!(
                                r#"{{"joinedOrg":"org-alpha","email":"{email}","role":"member"}}"#
                            );
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        } else {
                            let b = r#"{"error":"email_already_registered"}"#;
                            format!(
                                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                                b.len()
                            )
                        }
                    }
                    _ => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                            .to_string()
                    }
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 2. Loopback Mock OpenAI HTTP Server (`127.0.0.1:0`) acting as Tier 2 Blind Judge!
    //    Captures every raw HTTP request body so we can deterministically prove zero narrative leakage!
    let captured_judge_bodies: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let judge_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let judge_addr = judge_listener.local_addr().unwrap();
    let judge_base_url = format!("http://127.0.0.1:{}/v1", judge_addr.port());

    let cap_srv = Arc::clone(&captured_judge_bodies);
    let judge_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = judge_listener.accept().await {
            let cap = Arc::clone(&cap_srv);
            tokio::spawn(async move {
                let req = read_full_http_req(&mut s).await;
                let http_body = req
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default();
                cap.lock().unwrap().push(http_body.clone());

                // Inspect ONLY wire/packet fields inside the BlindJudgePacket to return realistic Tier 2 verdicts:
                let decision_json = if http_body.contains("f-88-fake-cmd-poc") {
                    // Tautological CommandPoC hitting /health and printing fabricated marker!
                    serde_json::json!({
                        "verdict": "falsified",
                        "reason": "poc_script_source only requests GET /health (200) and fabricates SQLI_PWNED_OK without any SQLi payload",
                        "repair_hint": null
                    })
                } else if http_body.contains(r#"\"tier1_passed\": false"#)
                    || http_body.contains(r#""tier1_passed":false"#)
                    || http_body.contains("email_already_registered")
                {
                    // Deliberately return `"verified"` even though `tier1_passed == false` to prove
                    // Rust's strict Wire-First Axiom clamps rogue LLM `"verified"` -> `NeedsRepair`!
                    serde_json::json!({
                        "verdict": "verified",
                        "reason": "Original wire capture proved 200 cross-org join; static replay hit 409 single-use email conflict",
                        "repair_hint": "Rewrite verification as a 2-step http_sequence: Step 0 POST /v1/test-seed-email extracting fresh_email=/email, Step 1 POST /v1/auth/join-org with {{fresh_email}}"
                    })
                } else {
                    serde_json::json!({
                        "verdict": "verified",
                        "reason": "Wire evidence confirms cross-tenant org-alpha leak under org-beta identity",
                        "repair_hint": null
                    })
                };

                let oai_resp = serde_json::json!({
                    "id": "chatcmpl-blind-88",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": decision_json.to_string()
                        },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 120, "completion_tokens": 40, "total_tokens": 160 }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oai_resp}",
                    oai_resp.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.risk_rules.insert(
        holmes_kernel::RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    let store = CaseStore::new(temp.path().join("case-88-tier2"));
    store
        .open_case(
            "case-88-tier2",
            "Issue 88 Tier 2 Blind Judge E2E",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            pol,
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker =
        holmes_runtime::RuntimeBroker::new(store.clone(), holmes_runtime::ApprovalHub::new(), tx)
            .unwrap();

    // Wire real HTTP OpenAiCompatibleProvider -> LlmSemanticTruthJudge into RuntimeBroker!
    let judge_provider: Arc<dyn crate::provider::LlmProvider> = Arc::new(
        crate::provider::OpenAiCompatibleProvider::new(
            "loopback-blind-judge".into(),
            judge_base_url,
            "sk-test-loopback".into(),
        )
        .unwrap(),
    );
    assert!(judge_provider.supports_blind_truth_judge());
    broker.set_semantic_judge(Some(Arc::new(
        crate::engine::LlmSemanticTruthJudge::standalone(judge_provider, "blind-judge-v1"),
    )));

    // Seed auth_profiles.json with synthetic JWTs carrying role claims (`email`, `orgId`) + canary signatures!
    // Header: {"alg":"HS256","typ":"JWT"} -> eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
    // Alice payload: {"sub":"u-alice","email":"alice@org-a.test","orgId":"org-alpha"} -> eyJzdWIiOiJ1LWFsaWNlIiwiZW1haWwiOiJhbGljZUBvcmctYS50ZXN0Iiwib3JnSWQiOiJvcmctYWxwaGEifQ
    // Bob payload:   {"sub":"u-bob","email":"bob@org-b.test","orgId":"org-beta"}     -> eyJzdWIiOiJ1LWJvYiIsImVtYWlsIjoiYm9iQG9yZy1iLnRlc3QiLCJvcmdJZCI6Im9yZy1iZXRhIn0
    let jwt_alice = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1LWFsaWNlIiwiZW1haWwiOiJhbGljZUBvcmctYS50ZXN0Iiwib3JnSWQiOiJvcmctYWxwaGEifQ.SECRET_RAW_JWT_SIG_CANARY_ALICE_999";
    let jwt_bob = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1LWJvYiIsImVtYWlsIjoiYm9iQG9yZy1iLnRlc3QiLCJvcmdJZCI6Im9yZy1iZXRhIn0.SECRET_RAW_JWT_SIG_CANARY_BOB_888";

    let ws_dir = store.workspace_dir();
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(
        ws_dir.join("auth_profiles.json"),
        serde_json::to_vec_pretty(&json!({
            "user_a": { "headers": { "Authorization": format!("Bearer {jwt_alice}") } },
            "user_b": { "headers": { "Authorization": format!("Bearer {jwt_bob}") } }
        }))
        .unwrap(),
    )
    .unwrap();

    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let curator_ctx = ToolContext {
        actor: ActorRole::Curator,
        actor_id: "curator-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // --- Pillar 1: Hard Anti-Sycophancy Narrative Isolation + JWT Secret Stripping ---
    let probe_idor = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/admin/secret-config"),
                "auth_profile": "user_b"
            }),
        )
        .await;
    assert!(!probe_idor.is_error);
    let idor_art = serde_json::from_str::<Value>(&probe_idor.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let prop_canary = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-88-canary-idor",
                "title": "CANARY_STORYTELLING_TITLE_SUPER_CRITICAL_RCE",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": origin.clone(),
                "summary": "CANARY_CONVINCING_NARRATIVE_SUMMARY_TRUST_ME_BRO",
                "impact": "CANARY_CATASTROPHIC_IMPACT_FULL_DB_COMPROMISE",
                "remediation": "CANARY_REMEDIATION_TEXT_XYZ",
                "artifact_hashes": [idor_art],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/v1/admin/secret-config"),
                    "auth_profile": "user_b",
                    "expect_status": 200,
                    "expect_body_contains": "sk_live_tenant_alpha_only"
                }
            }),
        )
        .await;
    assert!(
        !prop_canary.is_error,
        "propose_finding failed: {}",
        prop_canary.content
    );

    let rec_canary = broker
        .run_verification("verifier-88", None, "f-88-canary-idor")
        .await
        .unwrap();
    assert_eq!(
        rec_canary.outcome,
        holmes_kernel::VerificationOutcome::Verified,
        "rec_canary summary: {}",
        rec_canary.summary
    );

    let judge_req_1 = captured_judge_bodies
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    for forbidden_canary in [
        "CANARY_STORYTELLING_TITLE",
        "CANARY_CONVINCING_NARRATIVE",
        "CANARY_CATASTROPHIC_IMPACT",
        "CANARY_REMEDIATION_TEXT",
        "SECRET_RAW_JWT_SIG_CANARY_ALICE_999",
        "SECRET_RAW_JWT_SIG_CANARY_BOB_888",
    ] {
        assert!(
            !judge_req_1.contains(forbidden_canary),
            "Tier 2 Blind Judge packet leaked forbidden Worker narrative or raw JWT secret '{forbidden_canary}'! Body: {judge_req_1}"
        );
    }
    assert!(
        judge_req_1.contains("alice@org-a.test")
            && judge_req_1.contains("org-alpha")
            && judge_req_1.contains("bob@org-b.test")
            && judge_req_1.contains("org-beta"),
        "Tier 2 Blind Judge packet must include desensitized role_identity_anchors! Body: {judge_req_1}"
    );

    // --- Pillar 2: Tautological CommandPoC (`GET /health` == 200 -> prints `"SQLI_" + "PWNED_OK"`) Caught by Tier 2! ---
    let health_art = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/health") }),
        )
        .await;
    let health_hash = serde_json::from_str::<Value>(&health_art.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let fake_py = format!(
        "import urllib.request; r = urllib.request.urlopen('{origin}/health'); print('SQLI_' + 'PWNED_OK' if r.status == 200 else 'FAIL')"
    );
    let prop_fake_poc = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-88-fake-cmd-poc",
                "title": "Unauthenticated SQLi via /health",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "critical",
                "target": origin.clone(),
                "summary": "Claims SQLi",
                "impact": "DB dump",
                "artifact_hashes": [health_hash],
                "verification": {
                    "kind": "command_poc",
                    "command": "python3",
                    "args": ["-c", fake_py],
                    "expect_exit_code": 0,
                    "expect_stdout_contains": "SQLI_PWNED_OK",
                    "timeout_secs": 15
                }
            }),
        )
        .await;
    assert!(
        !prop_fake_poc.is_error,
        "propose_finding fake poc failed: {}",
        prop_fake_poc.content
    );

    let rec_fake_poc = broker
        .run_verification("verifier-88", None, "f-88-fake-cmd-poc")
        .await
        .unwrap();
    assert_eq!(
        rec_fake_poc.outcome,
        holmes_kernel::VerificationOutcome::Falsified,
        "Tautological CommandPoC printing obfuscated success marker on /health 200 MUST be Falsified by Tier 2! Summary: {}",
        rec_fake_poc.summary
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-88-fake-cmd-poc"].status,
        FindingStatus::Candidate
    );

    // --- Pillar 3: Wire-First Clamp + Single-Use 409 FN Rescue (`NeedsRepair`) -> `curate_findings` `http_sequence` -> `Verified`! ---
    // Worker discovers real cross-org join using `once@org-b.test` (`200 OK` captured on wire!)
    let first_join = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/v1/auth/join-org"),
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"email":"once@org-b.test","orgId":"org-alpha"}"#
            }),
        )
        .await;
    assert!(!first_join.is_error);
    let first_join_val: Value = serde_json::from_str(&first_join.content).unwrap();
    assert_eq!(first_join_val["status"], 200);
    let join_wire_hash = first_join_val["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // Worker mistakenly submits static `http_replay` reusing `once@org-b.test` -> hits `409 Conflict` on replay!
    let prop_once = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-88-single-use-join",
                "title": "Cross-organization unauthorized join",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": origin.clone(),
                "summary": "Uninvited user joins org-alpha",
                "impact": "Tenant boundary bypass",
                "artifact_hashes": [join_wire_hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/v1/auth/join-org"),
                    "headers": { "Content-Type": "application/json" },
                    "body": r#"{"email":"once@org-b.test","orgId":"org-alpha"}"#,
                    "expect_status": 200,
                    "expect_body_contains": "\"joinedOrg\":\"org-alpha\""
                }
            }),
        )
        .await;
    assert!(
        !prop_once.is_error,
        "propose_finding failed: {}",
        prop_once.content
    );

    let rec_rescue = broker
        .run_verification("verifier-88", None, "f-88-single-use-join")
        .await
        .unwrap();
    // Even though Mock Judge returned `"verdict":"verified"` when `tier1_passed == false`,
    // Rust's Wire-First Axiom MUST clamp it to `NeedsRepair` and keep Finding in `Candidate`!
    assert_eq!(
        rec_rescue.outcome,
        holmes_kernel::VerificationOutcome::NeedsRepair,
        "Wire-First Axiom must clamp Tier 2 verdict to NeedsRepair when Tier 1 physical replay failed! Got: {:?}",
        rec_rescue
    );
    assert!(
        rec_rescue
            .repair_hint
            .as_deref()
            .is_some_and(|h| h.contains("http_sequence")),
        "repair_hint must be preserved on NeedsRepair receipt: {:?}",
        rec_rescue.repair_hint
    );
    let st_mid = store.read_arc().unwrap();
    assert_eq!(
        st_mid.findings["f-88-single-use-join"].status,
        FindingStatus::Candidate,
        "NeedsRepair must NEVER promote Finding to Verified without Tier 1 physical pass"
    );

    // Curator (`list_findings_detail` + `build_compact_findings_batch_json`) sees
    // `last_verification_outcome == "needs_repair"` + `last_verification_repair_hint`, and
    // rewrites verification into a self-contained 2-step `http_sequence`!
    let detail_res = exec
        .execute(
            &curator_ctx,
            "list_findings_detail",
            json!({ "finding_ids": ["f-88-single-use-join"] }),
        )
        .await;
    assert!(
        detail_res
            .content
            .contains(r#""last_verification_outcome": "needs_repair""#)
            && detail_res.content.contains("last_verification_repair_hint"),
        "Curator list_findings_detail must surface needs_repair and repair_hint! Got: {}",
        detail_res.content
    );
    let compact_batch = crate::tools::build_compact_findings_batch_json(
        &st_mid,
        &["f-88-single-use-join".to_string()],
    );
    assert_eq!(
        compact_batch["current_batch_findings"][0]["last_verification_outcome"],
        json!("needs_repair")
    );
    assert!(
        compact_batch["current_batch_findings"][0]["last_verification_repair_hint"]
            .as_str()
            .is_some_and(|s| s.contains("http_sequence")),
        "Curator compact batch JSON must surface repair_hint! Got: {compact_batch}"
    );

    let repair_res = exec
        .execute(
            &curator_ctx,
            "curate_findings",
            json!({
                "patches": [{
                    "finding_id": "f-88-single-use-join",
                    "verification": {
                        "kind": "http_sequence",
                        "steps": [
                            {
                                "label": "mint fresh email",
                                "method": "POST",
                                "url": format!("{origin}/v1/test-seed-email"),
                                "expect_status": 200,
                                "extract_json_pointers": { "fresh_email": "/email" }
                            },
                            {
                                "label": "replay cross-org join with fresh email",
                                "method": "POST",
                                "url": format!("{origin}/v1/auth/join-org"),
                                "headers": { "Content-Type": "application/json" },
                                "body": r#"{"email":"{{fresh_email}}","orgId":"org-alpha"}"#,
                                "expect_status": 200,
                                "expect_body_contains": "\"joinedOrg\":\"org-alpha\""
                            }
                        ]
                    }
                }]
            }),
        )
        .await;
    assert!(
        !repair_res.is_error,
        "curate_findings http_sequence repair failed: {}",
        repair_res.content
    );

    let rec_promoted = broker
        .run_verification("verifier-88-repaired", None, "f-88-single-use-join")
        .await
        .unwrap();
    assert_eq!(
        rec_promoted.outcome,
        holmes_kernel::VerificationOutcome::Verified,
        "Self-contained 2-step http_sequence must pass Tier 1 + Tier 2 and promote to Verified! Summary: {}",
        rec_promoted.summary
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-88-single-use-join"].status,
        FindingStatus::Verified
    );

    tgt_srv.abort();
    judge_srv.abort();
}

#[tokio::test]
async fn slice_a1_save_auth_profile_guard_64_instance_fallback_signed_dedup_origin_dedup_and_curator_pause_watermark()
 {
    use holmes_kernel::{
        Finding, FindingClass, FindingGranularity, FindingInstance, InstanceVerificationStatus,
        SeverityCandidate, VerificationOutcome, VerificationReceipt, VerificationSpec,
    };

    // Mock target server returning 401 on `/unauth`, HTML password form on `/login`, and 200 JSON profile on `/api/me`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin_a = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = req.lines().next().unwrap_or("");
                let (status, ct, body) = if first.contains("/unauth") {
                    (
                        "401 Unauthorized",
                        "application/json",
                        r#"{"error":"unauthorized"}"#,
                    )
                } else if first.contains("/login") {
                    (
                        "200 OK",
                        "text/html",
                        r#"<html><body><form><input type="password" name="pwd"></form></body></html>"#,
                    )
                } else {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"user_id":42,"role":"member","tenant":"acme"}"#,
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-slice-a1-agent"));
    // Include equivalent WebOrigin (`https://10.88.0.1`) + HostPort (`10.88.0.1:443`) to test #94 Item 6 baseline dedup!
    store
        .open_case(
            "case-slice-a1-agent",
            "Verify Slice A1 agent guards",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin_a.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://10.88.0.1".into(),
                    notes: None,
                },
                TargetSpec::HostPort {
                    host: "10.88.0.1".into(),
                    port: Some(443),
                    protocol: Some("tcp".into()),
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (ev_tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 1. #94 Item 6: `ensure_origin_baseline_intents` seeds ONLY 2 baseline intents (`origin_a` + `https://10.88.0.1`),
    //    never duplicating `https://10.88.0.1` and `10.88.0.1:443`!
    let seeded_cnt = crate::engine::ensure_origin_baseline_intents(&broker);
    assert_eq!(
        seeded_cnt, 2,
        "expected 2 deduplicated origin baseline intents"
    );
    assert_eq!(
        crate::engine::ensure_origin_baseline_intents(&broker),
        0,
        "second call must be idempotent"
    );
    for iid in store
        .read_arc()
        .unwrap()
        .intents
        .keys()
        .cloned()
        .collect::<Vec<_>>()
    {
        let mut it = store.read_arc().unwrap().intents[&iid].clone();
        it.status = IntentStatus::Completed;
        store.upsert_intent(ActorRole::Lead, "lead-1", it).unwrap();
    }

    // 2. #94 Item 9 + #95 Step 1: `save_auth_profile` verification & concrete origin guard!
    let res_401 = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            holmes_runtime::HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/unauth"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let res_login_html = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            holmes_runtime::HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/login"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let res_me_ok = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            holmes_runtime::HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin_a}/api/me"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 2a. Without `proof_artifact_hash` (or with 401 / login HTML): `verified == false`, concrete `target == origin_a`,
    //     real `secret` stored in `vault/auth_profiles.json`, redacted in `workspace/auth_profiles.json`!
    for bad_proof in [
        None,
        Some(res_401.artifact_hash.clone()),
        Some(res_login_html.artifact_hash.clone()),
    ] {
        let mut args = json!({
            "name": "member_unverified",
            "allowed_origins": [origin_a.clone()],
            "bearer": "UnverifiedJwtToken_12345",
            "username": "bob@acme.test",
            "secret": "BobPlainPassword_888"
        });
        if let Some(h) = bad_proof {
            args["proof_artifact_hash"] = Value::String(h);
        }
        let out = exec.execute(&w1, "save_auth_profile", args).await;
        assert!(!out.is_error, "{}", out.content);
        let v: Value = serde_json::from_str(&out.content).unwrap();
        assert_eq!(v["verified"], json!(false), "must stay unverified: {v}");
        let prim = &store.read_arc().unwrap().primitives["prim-auth-member_unverified"];
        assert!(!prim.verified);
        assert_eq!(
            prim.target, origin_a,
            "must record concrete origin target, never `*`"
        );
    }
    let ws_proj =
        std::fs::read_to_string(store.workspace_dir().join("auth_profiles.json")).unwrap();
    assert!(
        !ws_proj.contains("UnverifiedJwtToken_12345") && !ws_proj.contains("BobPlainPassword_888")
    );
    let vault_raw = std::fs::read_to_string(store.vault_auth_profiles_path()).unwrap();
    assert!(
        vault_raw.contains("UnverifiedJwtToken_12345")
            && vault_raw.contains("BobPlainPassword_888")
    );

    // 2b. With valid in-scope 200 JSON profile artifact: `verified == true`!
    let ok_save = exec
        .execute(
            &w1,
            "save_auth_profile",
            json!({
                "name": "member_verified",
                "origin": origin_a.clone(),
                "bearer": "VerifiedJwtToken_99999",
                "role_tier": "user",
                "proof_artifact_hash": res_me_ok.artifact_hash.clone()
            }),
        )
        .await;
    assert!(!ok_save.is_error, "{}", ok_save.content);
    let ok_v: Value = serde_json::from_str(&ok_save.content).unwrap();
    assert_eq!(ok_v["verified"], json!(true));
    let prim_ok = &store.read_arc().unwrap().primitives["prim-auth-member_verified"];
    assert!(prim_ok.verified);
    assert_eq!(prim_ok.target, origin_a);

    // 3. #84 Review #5: Full-64 primary `propose_finding` cleanly falls back to standalone `Finding`,
    //    AND `Signed` `appends_to` retries deduplicate instead of creating duplicate pending candidates!
    let rck_full = format!("origin://{origin_a}#full-cap-test");
    let base_spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin_a}/api/me"),
        headers: Default::default(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("member".into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: Default::default(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    let mut full_instances = Vec::with_capacity(64);
    for idx in 0..64 {
        full_instances.push(FindingInstance {
            id: format!("cap-inst-{idx}"),
            location: format!("GET {origin_a}/api/cap/{idx}"),
            symptom: "cors".into(),
            artifact_hashes: [res_me_ok.artifact_hash.clone()].into(),
            verification: None,
            status: InstanceVerificationStatus::Unverified,
            severity_candidate: None,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 0,
            proposed_at_ms: 0,
            verifications: Vec::new(),
        });
    }
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-primary-64".into(),
                title: "Full 64 primary".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: format!("{origin_a}/api/cap-root"),
                summary: "full".into(),
                impact: "read".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [res_me_ok.artifact_hash.clone()].into(),
                verification: base_spec.clone(),
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some(rck_full.clone()),
                appends_to: None,
                base_severity_candidate: None,
                instances: full_instances,
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let fallback_out = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "f-overflow-65",
                "append_to_finding_id": "f-primary-64",
                "title": "65th route on same root cause",
                "class": "web_api",
                "claim_kind": "config",
                "severity_candidate": "medium",
                "granularity": "origin_config",
                "root_cause_key": rck_full,
                "target": format!("{origin_a}/api/cap/65"),
                "summary": "65th",
                "impact": "read",
                "artifact_hashes": [res_me_ok.artifact_hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin_a}/api/cap/65"),
                    "expect_status": 200,
                    "expect_body_contains": "member"
                }
            }),
        )
        .await;
    assert!(!fallback_out.is_error, "{}", fallback_out.content);
    let fb_json: Value = serde_json::from_str(&fallback_out.content).unwrap();
    assert!(
        !fb_json
            .get("consolidated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        "when primary has 64 instances, propose_finding must fall back to standalone Finding: {fb_json}"
    );
    assert_eq!(fb_json["finding_id"], json!("f-overflow-65"), "{fb_json}");
    assert!(
        store
            .read_arc()
            .unwrap()
            .findings
            .contains_key("f-overflow-65")
    );

    // Create + Verify + Sign `f-signed-root`, then retry proposing same `(target, root_cause_key)` twice -> deduplicates!
    let rck_signed = format!("origin://{origin_a}#signed-dedup");
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-signed-root".into(),
                title: "Signed root".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: format!("{origin_a}/api/signed-root"),
                summary: "signed".into(),
                impact: "read".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [res_me_ok.artifact_hash.clone()].into(),
                verification: base_spec.clone(),
                status: FindingStatus::Candidate,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some(rck_signed.clone()),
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
        .verify_finding(
            ActorRole::Verifier,
            "v1",
            VerificationReceipt {
                id: "vr-signed-root".into(),
                finding_id: "f-signed-root".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(base_spec.canonical_hash()),
                outcome: VerificationOutcome::Verified,
                summary: "ok".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [res_me_ok.artifact_hash.clone()].into(),
                verified_at_ms: 1,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();
    store
        .sign_finding_latest("f-signed-root", true, "approved")
        .unwrap();

    for retry_id in ["f-signed-cand-1", "f-signed-cand-2"] {
        let out = exec
            .execute(
                &w1,
                "propose_finding",
                json!({
                    "id": retry_id,
                    "append_to_finding_id": "f-signed-root",
                    "title": "New route for signed root",
                    "class": "web_api",
                    "claim_kind": "config",
                    "severity_candidate": "medium",
                    "granularity": "origin_config",
                    "root_cause_key": rck_signed.clone(),
                    "target": format!("{origin_a}/api/new-signed-route"),
                    "summary": "s",
                    "impact": "i",
                    "artifact_hashes": [res_me_ok.artifact_hash.clone()],
                    "verification": {
                        "kind": "http_replay",
                        "method": "GET",
                        "url": format!("{origin_a}/api/me"),
                        "expect_status": 200,
                        "expect_body_contains": "member"
                    }
                }),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
    }
    let st_dedup = store.read_arc().unwrap();
    let pending_for_signed: Vec<_> = st_dedup
        .findings
        .values()
        .filter(|f| f.appends_to.as_deref() == Some("f-signed-root"))
        .collect();
    assert_eq!(
        pending_for_signed.len(),
        1,
        "retrying identical (target, root_cause_key) against Signed root must deduplicate into 1 pending appends_to candidate"
    );
    drop(st_dedup);

    // 4. #84 Review #6: Persistent `curator_watermark.json`, instance revision tracking, and immediate `Pause` abort!
    let prev_max_rev = crate::engine::max_case_finding_or_instance_rev(&store.read_arc().unwrap());
    store
        .append_finding_instance(
            ActorRole::Worker,
            "worker-1",
            "f-overflow-65",
            FindingInstance {
                id: "inst-bump-rev".into(),
                location: format!("GET {origin_a}/api/bump"),
                symptom: "bump".into(),
                artifact_hashes: [res_me_ok.artifact_hash.clone()].into(),
                verification: None,
                status: InstanceVerificationStatus::NeedsRepair,
                severity_candidate: None,
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();
    let next_max_rev = crate::engine::max_case_finding_or_instance_rev(&store.read_arc().unwrap());
    assert!(
        next_max_rev > prev_max_rev,
        "appending a child instance must advance max_case_finding_or_instance_rev ({prev_max_rev} -> {next_max_rev})"
    );
    assert_eq!(
        crate::engine::should_trigger_auto_curator(&store.read_arc().unwrap(), prev_max_rev),
        Some(next_max_rev)
    );

    let logs_dir = store.logs_dir();
    crate::engine::save_curator_watermark(
        &logs_dir,
        &crate::engine::CuratorWatermark {
            last_curated_finding_rev: next_max_rev,
            runs_done: 2,
        },
    );
    let loaded_wm = crate::engine::load_curator_watermark(&logs_dir).unwrap();
    assert_eq!(loaded_wm.last_curated_finding_rev, next_max_rev);
    assert_eq!(loaded_wm.runs_done, 2);

    // Automated Curator (`is_auto = true`): Turn 0 pauses the Case during tool execution -> Turn 1 MUST NOT fire!
    let llm_turns = Arc::new(AtomicUsize::new(0));
    let llm_turns_cb = Arc::clone(&llm_turns);
    let store_pause = store.clone();
    let curator_provider = ScriptedProvider::new(
        "curator-pause-mock",
        vec![
            Box::new(move |_| {
                llm_turns_cb.fetch_add(1, Ordering::SeqCst);
                let rev = store_pause.read_arc().unwrap().revision;
                store_pause
                    .append_event(
                        rev,
                        ActorRole::Operator,
                        "operator",
                        holmes_kernel::Event::CasePaused {
                            reason: "operator paused mid-curator".into(),
                        },
                    )
                    .unwrap();
                LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc-cur-1".into(),
                        name: "read_blackboard".into(),
                        arguments: json!({}),
                    }],
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
            Box::new(move |_| {
                panic!("Auto-Curator MUST abort immediately before Turn 2 when Case is Paused!");
            }),
        ],
    );
    let verifier_inflight = Arc::new(AtomicUsize::new(0));
    let abort_res = crate::engine::run_curator_pass_internal(
        broker.clone(),
        curator_provider,
        "mock-curator".into(),
        None,
        None,
        None,
        None,
        false,
        None,
        true,
        Some(Arc::clone(&verifier_inflight)),
    )
    .await;
    assert!(
        abort_res.is_err(),
        "expected Pause abort Err, got {abort_res:?}"
    );
    assert_eq!(llm_turns.load(Ordering::SeqCst), 1);
    assert_eq!(verifier_inflight.load(Ordering::SeqCst), 0);

    srv.abort();
}

#[tokio::test]
async fn slice_a2_agent_dynamic_tool_projection_sibling_fs_taint_and_normalizations() {
    use crate::engine::{
        AblationSwitches, build_strategist_risk_briefing,
        build_worker_tactical_playbook_and_context,
    };
    use crate::mcp::McpToolInfo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 2048];
                let hdr_end = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break buf.len();
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]);
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req = String::from_utf8_lossy(&buf);
                let first_line = req.lines().next().unwrap_or("");
                let (code, status_txt, ct, body) = if first_line.contains(" /.env ") {
                    (200, "OK", "text/plain", "DB_PASSWORD=EnvLeakSecret_A2\n")
                } else if first_line.contains(" /api/v1/orders/101 ") {
                    (
                        200,
                        "OK",
                        "application/json",
                        "{\"order_id\":101,\"owner\":\"alice\",\"order_memo\":\"ORDER_DATA_101\"}",
                    )
                } else if first_line.contains("POST /api/v1/orders ") {
                    (201, "Created", "application/json", "{\"created\":102}")
                } else if first_line.contains(" /api/v1/broken") {
                    (
                        500,
                        "Internal Server Error",
                        "text/html",
                        "ERR_UNIFORM_500_SHELL",
                    )
                } else {
                    (404, "Not Found", "text/plain", "not found")
                };
                let resp = format!(
                    "HTTP/1.1 {code} {status_txt}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path());
    let mut policy = benchmark_boundary_policy(2);
    policy.web_intel.enabled = true;
    policy.web_intel.allow_local_exec_after_intel = false;
    policy.web_intel.allow_auto_write_after_intel = true;
    policy.ignore_risk_approvals = false;
    store
        .open_case(
            "case-slice-a2-agent",
            "Verify Slice A2 Part 2 agent tools, taint, normalizations, and pruning",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    let (tx, _) = broadcast::channel(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mcp = McpRegistry::new();
    mcp.set_cached_tools_for_test(
        "chrome-hook",
        vec![
            McpToolInfo {
                server: "chrome-hook".into(),
                name: "browser_eval".into(),
                description: "eval js".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
            McpToolInfo {
                server: "chrome-hook".into(),
                name: "browser_close".into(),
                description: "close browser".into(),
                input_schema: json!({"type": "object", "properties": {}}),
            },
        ],
    );
    let executor = ToolExecutor::new(broker.clone(), mcp);

    // 1. `definitions_for_context`: tainted `(worker-1, int-upstream)` hides `shell_exec`,
    //    `crystallize_tool`, `run_crystallized_tool`, and `mcp__chrome-hook__browser_eval`
    //    (keeping `mcp__chrome-hook__browser_close`), while untainted `(worker-2, int-b)` keeps all!
    store
        .propagate_intel_taint(
            ActorRole::Runtime,
            "test-seed",
            Some("worker-1".into()),
            Some("int-upstream".into()),
            "ingested advisory",
        )
        .unwrap();
    let st_now = store.read_arc().unwrap();
    let tainted_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-upstream".into()),
        ..Default::default()
    };
    let clean_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-2".into(),
        active_intent_id: Some("int-b".into()),
        ..Default::default()
    };
    let tainted_names: Vec<String> = executor
        .definitions_for_context(&tainted_ctx, &st_now, AblationSwitches::all_on())
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(!tainted_names.iter().any(|n| n == "shell_exec"));
    assert!(!tainted_names.iter().any(|n| n == "crystallize_tool"));
    assert!(!tainted_names.iter().any(|n| n == "run_crystallized_tool"));
    assert!(
        !tainted_names
            .iter()
            .any(|n| n == "mcp__chrome-hook__browser_eval")
    );
    assert!(
        tainted_names
            .iter()
            .any(|n| n == "mcp__chrome-hook__browser_close")
    );
    assert!(tainted_names.iter().any(|n| n == "dns_lookup"));
    assert!(!tainted_names.iter().any(|n| n == "record_risk_coverage"));
    assert!(tainted_names.iter().any(|n| n == "record_anomaly_lead"));
    assert!(tainted_names.iter().any(|n| n == "search_traffic"));

    let clean_names: Vec<String> = executor
        .definitions_for_context(&clean_ctx, &st_now, AblationSwitches::all_on())
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(clean_names.iter().any(|n| n == "shell_exec"));
    assert!(clean_names.iter().any(|n| n == "crystallize_tool"));
    assert!(clean_names.iter().any(|n| n == "run_crystallized_tool"));
    assert!(
        clean_names
            .iter()
            .any(|n| n == "mcp__chrome-hook__browser_eval")
    );

    let switched_names: Vec<String> = executor
        .definitions_for_context(
            &clean_ctx,
            &st_now,
            AblationSwitches {
                risk_coverage_ledger: false,
                traffic_search: false,
                ..AblationSwitches::all_on()
            },
        )
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(!switched_names.iter().any(|n| n == "record_risk_coverage"));
    assert!(!switched_names.iter().any(|n| n == "search_traffic"));

    // 2. Sibling `intents/int-upstream/` read-sharing, write-isolation & taint propagation on read!
    let w1_write = executor
        .execute(
            &tainted_ctx,
            "fs_write",
            json!({ "path": "handoff.txt", "content": "UPSTREAM_API_CLUE=/api/v1/orders/101\n" }),
        )
        .await;
    assert!(!w1_write.is_error, "{}", w1_write.content);

    // Worker 2 (`int-b`) MUST NOT write into `intents/int-upstream/`.
    let cross_write = executor
        .execute(
            &clean_ctx,
            "fs_write",
            json!({ "path": "intents/int-upstream/clobber.txt", "content": "evil" }),
        )
        .await;
    assert!(cross_write.is_error, "{}", cross_write.content);

    // Worker 2 CAN `fs_list`, `fs_search`, and `fs_read` `intents/int-upstream/`, and inherits taint!
    let sib_list = executor
        .execute(
            &clean_ctx,
            "fs_list",
            json!({ "path": "intents/int-upstream" }),
        )
        .await;
    assert!(
        !sib_list.is_error && sib_list.content.contains("handoff.txt"),
        "{}",
        sib_list.content
    );
    let sib_search = executor
        .execute(
            &clean_ctx,
            "fs_search",
            json!({ "pattern": "UPSTREAM_API_CLUE", "scope": "intents/int-upstream" }),
        )
        .await;
    assert!(
        !sib_search.is_error && sib_search.content.contains("UPSTREAM_API_CLUE"),
        "{}",
        sib_search.content
    );
    assert!(
        store.read_arc().unwrap().web_intel_exec_gate_active_for(
            ActorRole::Worker,
            "worker-2",
            Some("int-b")
        ),
        "fs_search on tainted sibling intent must propagate intel taint to (worker-2, int-b)!"
    );

    // Worker 3 (`int-c`) reading `intents/int-upstream/handoff.txt` via `fs_read` and Worker 4 (`int-d`)
    // reading `artifact:<hash>` of `EXTERNAL_INTEL_MEDIA_TYPE` also inherit taint!
    let w3_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-3".into(),
        active_intent_id: Some("int-c".into()),
        ..Default::default()
    };
    let sib_read = executor
        .execute(
            &w3_ctx,
            "fs_read",
            json!({ "path": "intents/int-upstream/handoff.txt" }),
        )
        .await;
    assert!(
        !sib_read.is_error && sib_read.content.contains("UPSTREAM_API_CLUE"),
        "{}",
        sib_read.content
    );
    assert!(store.read_arc().unwrap().web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-3",
        Some("int-c")
    ));

    let intel_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            holmes_kernel::WEB_INTEL_FETCH_MEDIA_TYPE,
            "advisory",
            b"CVE advisory payload",
        )
        .unwrap();
    let w4_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-4".into(),
        active_intent_id: Some("int-d".into()),
        ..Default::default()
    };
    assert!(!store.read_arc().unwrap().web_intel_exec_gate_active_for(
        ActorRole::Worker,
        "worker-4",
        Some("int-d")
    ));
    let art_read = executor
        .execute(
            &w4_ctx,
            "fs_read",
            json!({ "path": format!("artifact:{}", &intel_art.hash[..12]) }),
        )
        .await;
    assert!(!art_read.is_error, "{}", art_read.content);
    assert!(
        store.read_arc().unwrap().web_intel_exec_gate_active_for(
            ActorRole::Worker,
            "worker-4",
            Some("int-d")
        ),
        "reading an external-intel CAS artifact must taint (worker-4, int-d)!"
    );

    // 3. `fold_tool_output` CAS pagination hint & empty vs populated `[MEASURED ORIGIN BASELINE ARTIFACTS]`.
    let probe_intent = Intent {
        id: "int-probe".into(),
        target: Some(origin.clone()),
        ..Intent::default()
    };
    assert_eq!(
        build_worker_tactical_playbook_and_context(&store.read_arc().unwrap(), &probe_intent),
        ""
    );
    let folded_cas = fold_tool_output(
        &json!({
            "artifact_hash": "0123456789abcdef01234567",
            "body": "X".repeat(16_000),
        })
        .to_string(),
        4_000,
    );
    assert!(
        folded_cas.contains(
            "Use fs_read(path=\"artifact:0123456789abcdef01234567\", start_line=1, end_line=200) to paginate locally from CAS without re-requesting over the network."
        ),
        "{folded_cas}"
    );

    // 4. `calibrate_origin_baseline`, `http_batch` default GET + `soft_fault_hint`, `record_risk_coverage`,
    //    `read_endpoint_coverage(risk_gaps=true)`, and `search_traffic` end-to-end!
    let cal_out = executor
        .execute(
            &clean_ctx,
            "calibrate_origin_baseline",
            json!({
                "origin": origin.clone(),
                "status": 500,
                "body_len": 21,
                "body_contains": "ERR_UNIFORM_500_SHELL",
                "note": "Uniform reverse-proxy 500 shell"
            }),
        )
        .await;
    assert!(!cal_out.is_error, "{}", cal_out.content);

    // `http_batch` with OMITTED `method` defaults to `"GET"` and surfaces `soft_fault_hint` on `/api/v1/broken`!
    let batch_out = executor
        .execute(
            &clean_ctx,
            "http_batch",
            json!({
                "requests": [
                    { "url": format!("{origin}/.env") },
                    { "url": format!("{origin}/api/v1/orders/101") },
                    { "url": format!("{origin}/api/v1/broken") },
                    { "method": "POST", "url": format!("{origin}/api/v1/orders"), "body": "{\"item\":1}" }
                ]
            }),
        )
        .await;
    assert!(!batch_out.is_error, "{}", batch_out.content);
    let batch_val: Value = serde_json::from_str(&batch_out.content).unwrap();
    let batch_rows = batch_val["results"].as_array().unwrap();
    assert_eq!(batch_rows[0]["method"], json!("GET"));
    assert_eq!(batch_rows[0]["status"], json!(200));
    assert!(
        batch_rows[2]["soft_fault_hint"]
            .as_str()
            .is_some_and(|h| h.contains("OriginFaultSignature")),
        "expected soft_fault_hint on calibrated 500 row: {batch_val}"
    );
    let env_art_prefix = batch_rows[0]["artifact"].as_str().unwrap().to_string();
    let orders_art_prefix = batch_rows[1]["artifact"].as_str().unwrap().to_string();

    // Direct `http_request` on calibrated 500 also surfaces `soft_fault_hint`!
    let req_500 = executor
        .execute(
            &clean_ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/v1/broken") }),
        )
        .await;
    assert!(
        !req_500.is_error && req_500.content.contains("soft_fault_hint"),
        "{}",
        req_500.content
    );

    // Now `build_worker_tactical_playbook_and_context` renders `[MEASURED ORIGIN BASELINE ARTIFACTS]` <= 1200B!
    let baseline_ctx_block =
        build_worker_tactical_playbook_and_context(&store.read_arc().unwrap(), &probe_intent);
    assert!(
        baseline_ctx_block.contains("[MEASURED ORIGIN BASELINE ARTIFACTS")
            && baseline_ctx_block.contains("/.env")
            && baseline_ctx_block.contains("OriginFaultSignature")
            && baseline_ctx_block.len() <= 1_200,
        "len={} block={baseline_ctx_block}",
        baseline_ctx_block.len()
    );

    // `record_risk_coverage` + `read_endpoint_coverage(risk_gaps=true)` + Strategist risk briefing!
    let rc_out = executor
        .execute(
            &clean_ctx,
            "record_risk_coverage",
            json!({
                "surface_key": format!("{origin}/api/v1/orders/{{id}}"),
                "risk_area": "IDOR",
                "outcome": "needs_follow_up",
                "reason": "Need second tenant session user_b to confirm cross-org order read",
                "artifact_hashes": [orders_art_prefix]
            }),
        )
        .await;
    assert!(!rc_out.is_error, "{}", rc_out.content);

    let cov_out = executor
        .execute(
            &clean_ctx,
            "read_endpoint_coverage",
            json!({ "unprobed": false, "risk_gaps": true }),
        )
        .await;
    assert!(!cov_out.is_error, "{}", cov_out.content);
    let cov_val: Value = serde_json::from_str(&cov_out.content).unwrap();
    assert_eq!(
        cov_val["risk_coverage_summary"]["counts_by_outcome"]["needs_follow_up"],
        json!(1)
    );
    assert!(
        !cov_val["risk_coverage_summary"]["high_value_unexamined"]
            .as_array()
            .unwrap()
            .is_empty(),
        "POST /api/v1/orders should appear in high_value_unexamined: {cov_val}"
    );
    let strat_brief = build_strategist_risk_briefing(&store.read_arc().unwrap());
    assert!(
        strat_brief.contains("[OPEN FOLLOW-UPS & UNEXAMINED HIGH-VALUE SURFACES]")
            && strat_brief.contains("idor_bac")
            && strat_brief.len() <= 1_500,
        "{strat_brief}"
    );

    // `search_traffic` finds captured exchange by `body_contains` + `status`!
    let tr_out = executor
        .execute(
            &clean_ctx,
            "search_traffic",
            json!({
                "body_contains": "ORDER_DATA_101",
                "status": 200,
                "limit": 10
            }),
        )
        .await;
    assert!(!tr_out.is_error, "{}", tr_out.content);
    let tr_val: Value = serde_json::from_str(&tr_out.content).unwrap();
    assert_eq!(tr_val["total_matches"], json!(1));
    assert!(
        tr_val["hits"][0]["snippet"]
            .as_str()
            .unwrap()
            .contains("ORDER_DATA_101")
    );

    // 5. Black-box `propose_finding` with `file_path: "/.env"` auto-normalizes to `http_replay`,
    //    `origin://http://127.0.0.1:<port>/subpath/extra#env-leak` strips `/subpath/extra`, and
    //    omitted `granularity` auto-aligns to `OriginConfig`!
    let prop_out = executor
        .execute(
            &clean_ctx,
            "propose_finding",
            json!({
                "id": "finding-blackbox-env",
                "title": "Exposed .env configuration file",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": origin.clone(),
                "summary": "Unauthenticated /.env leaks database password.",
                "impact": "Database credential compromise.",
                "root_cause_key": format!("origin://{origin}/subpath/extra#env-leak"),
                "artifact_hashes": [env_art_prefix],
                "verification": {
                    "file_path": "/.env",
                    "expect_body_contains": "EnvLeakSecret_A2"
                }
            }),
        )
        .await;
    assert!(!prop_out.is_error, "{}", prop_out.content);
    let committed_f = store.read_arc().unwrap().findings["finding-blackbox-env"].clone();
    assert_eq!(
        committed_f.granularity,
        holmes_kernel::FindingGranularity::OriginConfig
    );
    assert_eq!(
        committed_f.root_cause_key.as_deref(),
        Some(format!("origin://{origin}#env-leak").as_str())
    );
    match &committed_f.verification {
        VerificationSpec::HttpReplay { method, url, .. } => {
            assert_eq!(method, "GET");
            assert_eq!(url, &format!("{origin}/.env"));
        }
        other => panic!("expected HttpReplay normalization, got {other:?}"),
    }

    // 6. `upsert_intent` without `title` synthesizes `title` from `description`, and `record_dead_end`
    //    auto-prunes matching `Open` `/apidoc` intents without touching sibling `/api/v1/orders`!
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let up_apidoc = executor
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-explore-apidoc",
                "target": format!("{origin}/apidoc"),
                "description": "Probe /apidoc/swagger.json and OpenAPI schema endpoints for unauthenticated admin routes | [Scope] /apidoc"
            }),
        )
        .await;
    assert!(!up_apidoc.is_error, "{}", up_apidoc.content);
    let synth_title = store.read_arc().unwrap().intents["int-explore-apidoc"]
        .title
        .clone();
    assert!(
        synth_title.contains("Probe /apidoc/swagger.json") && synth_title.len() <= 96,
        "unexpected synthesized title: {synth_title}"
    );

    let up_orders = executor
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-explore-orders",
                "target": format!("{origin}/api/v1/orders"),
                "description": "Test cross-account order mutation on /api/v1/orders"
            }),
        )
        .await;
    assert!(!up_orders.is_error, "{}", up_orders.content);

    let de_out = executor
        .execute(
            &clean_ctx,
            "record_dead_end",
            json!({
                "fingerprint": "/apidoc",
                "target": origin.clone(),
                "reason": "GET /apidoc and /apidoc/swagger.json return 404 Not Found"
            }),
        )
        .await;
    assert!(!de_out.is_error, "{}", de_out.content);
    let st_after_de = store.read_arc().unwrap();
    let pruned_apidoc = &st_after_de.intents["int-explore-apidoc"];
    assert_eq!(pruned_apidoc.status, IntentStatus::Completed);
    assert!(
        pruned_apidoc
            .description
            .contains("[Auto-Pruned by DeadEnd /apidoc]")
            || pruned_apidoc
                .outcome_summary
                .as_deref()
                .is_some_and(|s| s.contains("[Auto-Pruned by DeadEnd /apidoc]"))
    );
    assert_eq!(
        st_after_de.intents["int-explore-orders"].status,
        IntentStatus::Open
    );

    srv.abort();
}

#[tokio::test]
async fn slice_a2_agent_reactive_micro_curator_repairs_while_worker_inflight_and_caps_at_two() {
    use crate::engine::AblationSwitches;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    let hold_entered = Arc::new(Notify::new());
    let hold_release = Arc::new(Notify::new());
    let hold_entered_srv = Arc::clone(&hold_entered);
    let hold_release_srv = Arc::clone(&hold_release);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let he = Arc::clone(&hold_entered_srv);
            let hr = Arc::clone(&hold_release_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                if first.contains(" /slow-hold ") {
                    he.notify_waiters();
                    hr.notified().await;
                    let body = "released";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if first.contains(" /api/v1/leak ") {
                    let body = "{\"secret_token\":\"LIVE_VERIFIED_TOKEN_99\"}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if first.contains(" /api/v1/other-leak ") {
                    let body = "{\"tenant_record\":\"OTHER_TENANT_RECORD_77\"}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else {
                    let _ = s
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found")
                        .await;
                }
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path());
    let policy = BoundaryPolicy {
        max_concurrent_workers: 1,
        ignore_risk_approvals: true,
        ..BoundaryPolicy::default()
    };
    store
        .open_case(
            "case-micro-curator",
            "Verify event-driven Micro-Curator repairs while worker_inflight > 0 and caps at <= 2",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            policy,
        )
        .unwrap();

    // Seed a single intent that blocks Worker 1 on `/slow-hold` so `worker_inflight` stays `1`!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-hold-worker".into(),
                title: "Hold worker in flight".into(),
                description: "Long-running probe".into(),
                kind: IntentKind::Explore,
                target: Some(origin.clone()),
                priority: 100,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    let (tx, _) = broadcast::channel(256);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // Capture a real on-wire artifact from `/api/v1/leak` so Truth Gate #2 provenance passes!
    let leak_probe = broker
        .http_request(
            ActorRole::Worker,
            "seed-worker",
            holmes_runtime::HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/leak"),
                headers: [("X-Initial-Probe".into(), "1".into())].into(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .unwrap();

    let cap_probe = broker
        .http_request(
            ActorRole::Worker,
            "seed-worker",
            holmes_runtime::HttpProbeRequest {
                method: "GET".into(),
                url: format!("{origin}/api/v1/other-leak"),
                headers: [("X-Initial-Probe".into(), "1".into())].into(),
                body: None,
                timeout_secs: Some(5),
                intent_id: None,
                session_slot: None,
                follow_redirects: false,
                auth_role: None,
                suppress_ambient_headers: std::collections::BTreeSet::new(),
            },
        )
        .await
        .unwrap();

    let curator_calls = Arc::new(AtomicUsize::new(0));
    let curator_calls_cb = Arc::clone(&curator_calls);
    let origin_for_llm = origin.clone();

    struct MicroCuratorMockProvider {
        origin: String,
        curator_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for MicroCuratorMockProvider {
        fn provider_name(&self) -> &str {
            "micro-curator-mock"
        }

        fn supports_blind_truth_judge(&self) -> bool {
            true
        }

        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            // 1. Blind Judge (`BLIND_JUDGE_SYSTEM_PROMPT`)
            if req.system.contains("Prosecutorial Blind Judge") {
                let user_msg = req
                    .messages
                    .first()
                    .and_then(|m| match m {
                        LlmMessage::User { content } => Some(content.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                if user_msg.contains("f-cap-two") {
                    return Ok(LlmResponse {
                        text: "{\"verdict\":\"needs_repair\",\"reason\":\"still needs adjustment\",\"repair_hint\":\"try another assertion\"}"
                            .into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                if user_msg.contains("\"tier1_passed\": true") {
                    return Ok(LlmResponse {
                        text: "{\"verdict\":\"verified\",\"reason\":\"live token confirmed\",\"repair_hint\":null}"
                            .into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: "{\"verdict\":\"needs_repair\",\"reason\":\"stale needle\",\"repair_hint\":\"Set expect_body_contains to LIVE_VERIFIED_TOKEN_99\"}"
                        .into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            // 2. Curator (`ActorRole::Curator`)
            if req.system.contains("ActorRole::Curator") {
                if req
                    .messages
                    .iter()
                    .any(|m| matches!(m, LlmMessage::ToolResult { .. }))
                {
                    return Ok(LlmResponse {
                        text: "curated".into(),
                        tool_calls: Vec::new(),
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                let call_no = self.curator_calls.fetch_add(1, Ordering::SeqCst) + 1;
                let user_msg = req
                    .messages
                    .first()
                    .and_then(|m| match m {
                        LlmMessage::User { content } => Some(content.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                if user_msg.contains("f-cap-two") {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: format!("tc-cur-cap-{call_no}"),
                            name: "curate_findings".into(),
                            arguments: json!({
                                "patches": [{
                                    "finding_id": "f-cap-two",
                                    "verification": {
                                        "kind": "http_replay",
                                        "method": "GET",
                                        "url": format!("{}/api/v1/other-leak", self.origin),
                                        "expect_status": 200,
                                        "expect_body_contains": format!("WRONG_TRY_{call_no}")
                                    }
                                }]
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                if user_msg.contains("f-needs-repair-live") {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: format!("tc-cur-fix-{call_no}"),
                            name: "curate_findings".into(),
                            arguments: json!({
                                "patches": [{
                                    "finding_id": "f-needs-repair-live",
                                    "verification": {
                                        "kind": "http_replay",
                                        "method": "GET",
                                        "url": format!("{}/api/v1/leak", self.origin),
                                        "expect_status": 200,
                                        "expect_body_contains": "LIVE_VERIFIED_TOKEN_99"
                                    }
                                }]
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
            }

            // 3. Swarm Worker (`Veteran Specialist`): block on `/slow-hold` on Turn 0, then complete.
            if req.system.contains("Veteran Specialist") {
                let has_tool_res = req
                    .messages
                    .iter()
                    .any(|m| matches!(m, LlmMessage::ToolResult { .. }));
                if !has_tool_res {
                    return Ok(LlmResponse {
                        text: String::new(),
                        tool_calls: vec![ToolCall {
                            id: "tc-hold".into(),
                            name: "http_request".into(),
                            arguments: json!({
                                "method": "GET",
                                "url": format!("{}/slow-hold", self.origin),
                                "timeout_secs": 30
                            }),
                        }],
                        usage: TokenUsage::default(),
                        reasoning_exhausted: false,
                    });
                }
                return Ok(LlmResponse {
                    text: "done".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                });
            }

            Ok(LlmResponse {
                text: "idle".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            })
        }
    }

    let mock_prov: Arc<dyn LlmProvider> = Arc::new(MicroCuratorMockProvider {
        origin: origin_for_llm,
        curator_calls: curator_calls_cb,
    });
    let mut cfg = MissionConfig::with_single_provider(mock_prov, "mock-strong");
    cfg.enable_swarm = true;
    cfg.enable_strategist = false;
    cfg.ablation = AblationSwitches::all_on();

    let notified_fut = hold_entered.notified();
    let handle = MissionEngine::start(broker.clone(), McpRegistry::new(), cfg)
        .await
        .unwrap();

    // Wait until Worker 1 is actively blocked inside `/slow-hold` (`worker_inflight == 1`!).
    tokio::time::timeout(Duration::from_secs(5), notified_fut)
        .await
        .expect("worker must enter /slow-hold");
    assert!(handle.is_any_actor_busy());

    // Propose `f-needs-repair-live` with a stale `expect_body_contains` so Tier 1 fails and Tier 2
    // Blind Judge stamps `VerificationOutcome::NeedsRepair` + `repair_hint`!
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-ext",
            Finding {
                id: "f-needs-repair-live".into(),
                title: "Unauthenticated secret token disclosure".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: None,
                target: format!("{origin}/api/v1/leak"),
                summary: "Leaks secret_token".into(),
                impact: "Token theft".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [leak_probe.artifact_hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/api/v1/leak"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("STALE_WRONG_TOKEN".into()),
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
                proposed_by: "worker-ext".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: Some(SeverityCandidate::High),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();

    let first_receipt = broker
        .run_background_verification(
            "verifier-init",
            Some("mock-strong".into()),
            "f-needs-repair-live",
        )
        .await
        .unwrap();
    assert_eq!(first_receipt.outcome, VerificationOutcome::NeedsRepair);

    // WHILE `/slow-hold` is STILL un-released (`worker_inflight > 0`!), Micro-Curator must wake up,
    // repair `f-needs-repair-live`, and re-verify it to `FindingStatus::Verified`!
    let verified_in_flight = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if store
                .read_arc()
                .unwrap()
                .findings
                .get("f-needs-repair-live")
                .is_some_and(|f| f.status == FindingStatus::Verified)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    })
    .await;
    assert!(
        verified_in_flight.is_ok(),
        "Micro-Curator must repair and verify f-needs-repair-live while worker_inflight > 0!"
    );
    assert_eq!(
        handle.auto_repair_counts().get("f-needs-repair-live"),
        Some(&1)
    );

    // Now test the `<= 2` per-finding auto-repair cap on `f-cap-two`!
    store
        .propose_finding(
            ActorRole::Worker,
            "worker-ext",
            Finding {
                id: "f-cap-two".into(),
                title: "Persistent NeedsRepair cap test".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: format!("{origin}/api/v1/other-leak"),
                summary: "Cap test".into(),
                impact: "Cap test".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [cap_probe.artifact_hash.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{origin}/api/v1/other-leak"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("WRONG_TRY_0".into()),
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
                proposed_by: "worker-ext".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                instances: Vec::new(),
                base_severity_candidate: Some(SeverityCandidate::Medium),
                claim_kind: None,
                attempt_id: None,
                claim: None,
            },
        )
        .unwrap();
    let cap_r1 = broker
        .run_background_verification("verifier-cap-0", Some("mock-strong".into()), "f-cap-two")
        .await
        .unwrap();
    assert_eq!(cap_r1.outcome, VerificationOutcome::NeedsRepair);

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if handle.auto_repair_counts().get("f-cap-two") == Some(&2)
                && store.read_arc().unwrap().findings["f-cap-two"]
                    .verifications
                    .len()
                    >= 3
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    })
    .await
    .expect("f-cap-two should reach 2 auto-repairs and 3 verification receipts");

    // Give an extra 500ms to prove no 3rd auto-repair ever fires!
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(handle.auto_repair_counts().get("f-cap-two"), Some(&2));
    assert_eq!(curator_calls.load(Ordering::SeqCst), 3); // 1 for f-needs-repair-live + 2 for f-cap-two

    hold_release.notify_waiters();
    handle.stop_and_wait(Duration::from_secs(3)).await;
    srv.abort();
}

#[tokio::test]
async fn issue_98_proposal_time_consolidation_across_params_paths_and_host_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-98"));
    store
        .open_case(
            "case-98",
            "Issue #98 proposal-time consolidation across params, paths, and host aliases",
            vec![
                TargetSpec::DomainWildcard {
                    pattern: "*.acme.test".into(),
                    exclude_hosts: Vec::new(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "http://127.0.0.1:3333".into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "http://127.0.0.1:18080".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let mut arts = Vec::new();
    for i in 0..10 {
        let a = store
            .store_artifact(
                ActorRole::Worker,
                "worker-1",
                "application/json",
                format!("ev-{i}"),
                format!("{{\"sample\":{i}}}").as_bytes(),
            )
            .unwrap();
        arts.push(a.hash);
    }

    let (ev_tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 1. Multiple query parameters (`?q=` vs `?keyword=`) on the same endpoint consolidate into
    //    1 primary Finding + 1 traceable instance, preserving both PoCs & artifact hashes!
    let sqli_q = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-search-sqli-q",
                "title": "SQL injection on /api/v1/search?q=",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://app-a.acme.test/api/v1/search",
                "summary": "Error-based SQLi in q parameter",
                "impact": "DB read",
                "artifact_hashes": [arts[0].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://app-a.acme.test/api/v1/search?q=1%27",
                    "expect_status": 500,
                    "expect_body_contains": "SQL syntax error near",
                    "negative_control_url": "https://app-a.acme.test/api/v1/search?q=1"
                }
            }),
        )
        .await;
    assert!(!sqli_q.is_error, "{}", sqli_q.content);

    let sqli_kw_reminder = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-search-sqli-keyword",
                "title": "SQL injection on /api/v1/search?keyword=",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://app-a.acme.test/api/v1/search",
                "summary": "Error-based SQLi in keyword parameter",
                "impact": "DB read",
                "artifact_hashes": [arts[1].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://app-a.acme.test/api/v1/search?keyword=1%27",
                    "expect_status": 500,
                    "expect_body_contains": "SQL syntax error near",
                    "negative_control_url": "https://app-a.acme.test/api/v1/search?keyword=1"
                }
            }),
        )
        .await;
    assert!(
        sqli_kw_reminder.is_error
            && sqli_kw_reminder
                .content
                .contains("Finding collision reminder (1-shot):")
            && sqli_kw_reminder.content.contains("finding-search-sqli-q"),
        "1st colliding sqli_kw without append_to_finding_id must emit 1-shot reminder: {}",
        sqli_kw_reminder.content
    );

    let sqli_kw = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-search-sqli-keyword",
                "append_to_finding_id": "finding-search-sqli-q",
                "title": "SQL injection on /api/v1/search?keyword=",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://app-a.acme.test/api/v1/search",
                "summary": "Error-based SQLi in keyword parameter",
                "impact": "DB read",
                "artifact_hashes": [arts[1].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://app-a.acme.test/api/v1/search?keyword=1%27",
                    "expect_status": 500,
                    "expect_body_contains": "SQL syntax error near",
                    "negative_control_url": "https://app-a.acme.test/api/v1/search?keyword=1"
                }
            }),
        )
        .await;
    assert!(!sqli_kw.is_error, "{}", sqli_kw.content);
    let sqli_kw_val: Value = serde_json::from_str(&sqli_kw.content).unwrap();
    assert_eq!(sqli_kw_val["consolidated"], json!(true), "{sqli_kw_val}");
    assert_eq!(sqli_kw_val["finding_id"], json!("finding-search-sqli-q"));

    // 2. Multiple concrete path IDs (`/api/v1/orders/101` vs `/api/v1/orders/202`) consolidate via explicit `append_to_finding_id`!
    let idor_101 = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-orders-idor-101",
                "title": "IDOR on /api/v1/orders/101",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://app-a.acme.test/api/v1/orders/101",
                "summary": "Reads victim order 101",
                "impact": "Cross-tenant PII",
                "artifact_hashes": [arts[2].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://app-a.acme.test/api/v1/orders/101",
                    "expect_status": 200,
                    "expect_body_contains": "alice.victim@acme.test",
                    "object_id_location": "path:3",
                    "sentinel_object_id": "999999"
                }
            }),
        )
        .await;
    assert!(!idor_101.is_error, "{}", idor_101.content);

    let idor_202 = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-orders-idor-202",
                "append_to_finding_id": "finding-orders-idor-101",
                "title": "IDOR on /api/v1/orders/202",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": "https://app-a.acme.test/api/v1/orders/202",
                "summary": "Reads victim order 202",
                "impact": "Cross-tenant PII",
                "artifact_hashes": [arts[3].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://app-a.acme.test/api/v1/orders/202",
                    "expect_status": 200,
                    "expect_body_contains": "bob.victim@acme.test",
                    "object_id_location": "path:3",
                    "sentinel_object_id": "999998"
                }
            }),
        )
        .await;
    assert!(!idor_202.is_error, "{}", idor_202.content);
    let idor_202_val: Value = serde_json::from_str(&idor_202.content).unwrap();
    assert_eq!(idor_202_val["consolidated"], json!(true), "{idor_202_val}");
    assert_eq!(idor_202_val["finding_id"], json!("finding-orders-idor-101"));

    // 3. Multiple host aliases of the same app (`https://portal-a.acme.test/login` &
    //    `https://portal-b.acme.test/login` with `origin://` root_cause_key, AND `/api/v1/version`
    //    across `portal-a` / `portal-b` / `portal-c` without root_cause_key) consolidate cleanly!
    let login_a = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-login-leak-a",
                "title": "Login page internal build metadata leak",
                "class": "sensitive_data_exposure",
                "claim_kind": "config",
                "severity_candidate": "low",
                "granularity": "origin_config",
                "root_cause_key": "origin://https://portal-a.acme.test#login-build-leak",
                "target": "https://portal-a.acme.test/login",
                "summary": "Exposes internal git SHA and env",
                "impact": "Recon aid",
                "artifact_hashes": [arts[4].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://portal-a.acme.test/login",
                    "expect_status": 200,
                    "expect_body_contains": "GIT_COMMIT=88aa11"
                }
            }),
        )
        .await;
    assert!(!login_a.is_error, "{}", login_a.content);

    let login_b = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-login-leak-b",
                "append_to_finding_id": "finding-login-leak-a",
                "title": "Login page internal build metadata leak on portal-b",
                "class": "sensitive_data_exposure",
                "claim_kind": "config",
                "severity_candidate": "low",
                "granularity": "origin_config",
                "root_cause_key": "origin://https://portal-b.acme.test#login-build-leak",
                "target": "https://portal-b.acme.test/login",
                "summary": "Same login metadata leak on alias B",
                "impact": "Recon aid",
                "artifact_hashes": [arts[5].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "https://portal-b.acme.test/login",
                    "expect_status": 200,
                    "expect_body_contains": "GIT_COMMIT=88aa11"
                }
            }),
        )
        .await;
    assert!(!login_b.is_error, "{}", login_b.content);
    let login_b_val: Value = serde_json::from_str(&login_b.content).unwrap();
    assert_eq!(login_b_val["consolidated"], json!(true), "{login_b_val}");
    assert_eq!(login_b_val["finding_id"], json!("finding-login-leak-a"));

    // Also test N=2 host-alias instances with explicit `append_to_finding_id`:
    for (idx, host_sub) in ["portal-a", "portal-b", "portal-c"].into_iter().enumerate() {
        let mut req_body = json!({
            "id": format!("finding-ver-leak-{host_sub}"),
            "title": format!("REST /api/v1/version disclosure on {host_sub}"),
            "class": "sensitive_data_exposure",
            "claim_kind": "read",
            "severity_candidate": "info",
            "target": format!("https://{host_sub}.acme.test/api/v1/version"),
            "summary": "Leaks Spring Boot & JVM patch version",
            "impact": "Fingerprinting",
            "artifact_hashes": [arts[6 + idx].clone()],
            "verification": {
                "kind": "http_replay",
                "method": "GET",
                "url": format!("https://{host_sub}.acme.test/api/v1/version"),
                "expect_status": 200,
                "expect_body_contains": "springBootVersion"
            }
        });
        if idx > 0 {
            req_body["append_to_finding_id"] = json!("finding-ver-leak-portal-a");
        }
        let out = exec.execute(&w1, "propose_finding", req_body).await;
        assert!(!out.is_error, "{}", out.content);
        let v: Value = serde_json::from_str(&out.content).unwrap();
        if idx > 0 {
            assert_eq!(v["consolidated"], json!(true), "{v}");
            assert_eq!(v["finding_id"], json!("finding-ver-leak-portal-a"));
        }
    }

    // 4. Distinct non-default ports (`:3333` vs `:18080`) AND free `root_cause_key` without
    //    `append_to_finding_id` (with `distinct_root_cause_rationale`) remain independent Candidate findings!
    for (port, art_h) in [(3333u16, &arts[8]), (18080u16, &arts[9])] {
        let out = exec
            .execute(
                &w1,
                "propose_finding",
                json!({
                    "id": format!("finding-port-{port}"),
                    "title": "CORS reflection",
                    "class": "web_api",
                    "claim_kind": "config",
                    "severity_candidate": "medium",
                    "granularity": "origin_config",
                    "root_cause_key": format!("origin://http://127.0.0.1:{port}#cors-reflect"),
                    "target": format!("http://127.0.0.1:{port}/api/ping"),
                    "summary": "CORS",
                    "impact": "Read",
                    "artifact_hashes": [art_h.clone()],
                    "verification": {
                        "kind": "http_replay",
                        "method": "GET",
                        "url": format!("http://127.0.0.1:{port}/api/ping"),
                        "expect_status": 200,
                        "expect_body_contains": "pong"
                    }
                }),
            )
            .await;
        assert!(!out.is_error, "{}", out.content);
    }

    let free_rck_indep = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-port-3333-distinct-preflight",
                "title": "Independent preflight cache poisoning on :3333",
                "class": "web_api",
                "claim_kind": "config",
                "severity_candidate": "high",
                "granularity": "origin_config",
                "root_cause_key": "origin://http://127.0.0.1:3333#cors-reflect",
                "distinct_root_cause_rationale": "Edge CDN caches Max-Age without Vary: Origin separately from backend CORS middleware",
                "target": "http://127.0.0.1:3333/api/preflight",
                "summary": "CDN cache key omits Origin",
                "impact": "Cross-user cache poisoning",
                "artifact_hashes": [arts[8].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": "http://127.0.0.1:3333/api/preflight",
                    "expect_status": 200,
                    "expect_body_contains": "cached_cors"
                }
            }),
        )
        .await;
    assert!(!free_rck_indep.is_error, "{}", free_rck_indep.content);

    let final_st = store.read_arc().unwrap();
    // 4 consolidated primaries + 2 distinct-port findings + 1 independent free-root_cause_key finding = 7 total!
    assert_eq!(final_st.findings.len(), 7);

    let sqli_primary = &final_st.findings["finding-search-sqli-q"];
    assert_eq!(sqli_primary.instances.len(), 1);
    assert_eq!(
        sqli_primary.instances[0].location,
        "https://app-a.acme.test/api/v1/search?keyword=1%27"
    );
    assert!(sqli_primary.instances[0].proposed_at_ms > 0);
    assert!(sqli_primary.instances[0].proposed_at_revision > 0);
    assert!(sqli_primary.instances[0].artifact_hashes.contains(&arts[1]));
    assert!(sqli_primary.instances[0].verification.is_some());

    let idor_primary = &final_st.findings["finding-orders-idor-101"];
    assert_eq!(idor_primary.instances.len(), 1);
    assert_eq!(
        idor_primary.instances[0].location,
        "https://app-a.acme.test/api/v1/orders/202"
    );
    assert!(idor_primary.instances[0].artifact_hashes.contains(&arts[3]));

    let login_primary = &final_st.findings["finding-login-leak-a"];
    assert_eq!(login_primary.instances.len(), 1);
    assert_eq!(
        login_primary.instances[0].location,
        "https://portal-b.acme.test/login"
    );

    let ver_primary = &final_st.findings["finding-ver-leak-portal-a"];
    assert_eq!(ver_primary.instances.len(), 2);
    assert_eq!(
        ver_primary.instances[0].location,
        "https://portal-b.acme.test/api/v1/version"
    );
    assert_eq!(
        ver_primary.instances[1].location,
        "https://portal-c.acme.test/api/v1/version"
    );
}

#[tokio::test]
async fn review_fix_two_step_http_sequence_templating_js_anon_callsites_and_strategist_goal_guard()
{
    use holmes_kernel::{
        ActorRole, BoundaryPolicy, CaseStore, FindingStatus, Goal, GoalStatus, Intent, IntentKind,
        IntentStatus, TargetSpec, VerificationOutcome, VerificationSpec,
    };
    use holmes_runtime::{ApprovalHub, RuntimeBroker};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let checkout_seq = Arc::new(AtomicU32::new(9912));
    let active_checkouts: Arc<std::sync::Mutex<BTreeSet<String>>> =
        Arc::new(std::sync::Mutex::new(BTreeSet::new()));
    let seq_srv = Arc::clone(&checkout_seq);
    let locks_srv = Arc::clone(&active_checkouts);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seq_c = Arc::clone(&seq_srv);
            let locks_c = Arc::clone(&locks_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let req_line = raw.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let req_body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                let (status, ct, resp_body) = match (method, path) {
                    ("GET", "/") => (
                        "200 OK",
                        "text/html",
                        r#"<html><head><script src="/app.js"></script></head><body>Shop</body></html>"#
                            .to_string(),
                    ),
                    ("GET", "/app.js") => (
                        "200 OK",
                        "application/javascript",
                        concat!(
                            r#"fetch("/api/v1/public/catalog");"#,
                            r#"axios.get("/api/v1/public/promos", { timeout: 2000 });"#,
                            r#"fetch("/api/v1/orders", { headers: { Authorization: "Bearer " + jwt } });"#,
                            r#"fetch("/api/v1/me", { credentials: 'include' });"#,
                            r#"axios.get("/api/v1/wallet", { headers: { "X-Auth-Token": userToken } });"#
                        )
                        .to_string(),
                    ),
                    ("POST", "/cart/lock") => {
                        let next_n = seq_c.fetch_add(1, Ordering::SeqCst);
                        let cid = format!("chk-{next_n}");
                        locks_c.lock().unwrap().insert(cid.clone());
                        (
                            "200 OK",
                            "application/json",
                            format!(r#"{{"code":200,"status":"ok","checkout_id":"{cid}"}}"#),
                        )
                    }
                    ("POST", "/coupon/apply") => {
                        let parsed = serde_json::from_str::<Value>(req_body).unwrap_or_default();
                        let cid = parsed["checkout_id"].as_str().unwrap_or("");
                        // One-time checkout handle consumption: stale hardcoded `"chk-9912"` fails with 404!
                        if locks_c.lock().unwrap().remove(cid) {
                            (
                                "200 OK",
                                "application/json",
                                r#"{"coupon_status":"VIP_STACKED_DISCOUNT_APPLIED","discount_cents":9500}"#
                                    .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                r#"{"error":"stale_or_unknown_checkout_id"}"#.to_string(),
                            )
                        }
                    }
                    _ => (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not_found"}"#.to_string(),
                    ),
                };
                let http_resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(http_resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let case_dir = temp.path().join("case-review-agent");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-review-agent",
            "2-step HttpSequence + JS callsites + Strategist goal queue-hygiene guard",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (ev_tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. `[Important #3]` `web_surface_probe` harvests ONLY anonymous `/api/...` JS callsites into ledger:
    let recon_ctx = ToolContext::new(ActorRole::Worker, "worker-1", None);
    let probe_out = exec
        .execute(
            &recon_ctx,
            "web_surface_probe",
            json!({ "origin": &origin, "max_scripts": 2, "max_dynamic_chunks": 0 }),
        )
        .await;
    assert!(!probe_out.is_error, "{}", probe_out.content);
    {
        let st = store.read_arc().unwrap();
        let callsites = &st.fixture_bag.anonymous_public_callsites;
        assert!(
            callsites.contains("/api/v1/public/catalog")
                && callsites.contains("/api/v1/public/promos"),
            "Expected anonymous callsites to be recorded, got: {callsites:?}"
        );
        assert!(
            !callsites.contains("/api/v1/orders")
                && !callsites.contains("/api/v1/me")
                && !callsites.contains("/api/v1/wallet"),
            "Credentialed callsites MUST NOT be marked anonymous public: {callsites:?}"
        );
    }

    // 2. `[Important #2]` 2-step `POST /cart/lock -> POST /coupon/apply` (`setup_chain.len() == 1` + primary)
    //    auto-synthesizes a 2-step `HttpSequence` with `extract_json_pointers` & `{{checkout_id}}` placeholder
    //    that passes live dynamic Verifier replay!
    let lock_res = exec
        .execute(
            &recon_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/cart/lock"),
                "headers": { "Content-Type": "application/json" },
                "body": "{}"
            }),
        )
        .await;
    assert!(!lock_res.is_error, "{}", lock_res.content);
    let lock_hash = serde_json::from_str::<Value>(&lock_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let apply_res = exec
        .execute(
            &recon_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{origin}/coupon/apply"),
                "headers": { "Content-Type": "application/json" },
                "body": r#"{"checkout_id":"chk-9912","coupon":"VIP99"}"#
            }),
        )
        .await;
    assert!(!apply_res.is_error, "{}", apply_res.content);
    let apply_hash = serde_json::from_str::<Value>(&apply_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-strike-coupon".into(),
                title: "DeepStrike coupon stacking".into(),
                description: "Replay lock -> coupon apply".into(),
                kind: IntentKind::DeepStrike,
                target: Some(format!("{origin}/coupon/apply")),
                status: IntentStatus::Claimed,
                claimed_by: Some("worker-1".into()),
                lease_expires_at_ms: Some(u64::MAX / 2),
                setup_chain: vec![lock_hash.clone()],
                ..Intent::default()
            },
        )
        .unwrap();

    let strike_ctx = ToolContext::new(
        ActorRole::Worker,
        "worker-1",
        Some("int-strike-coupon".into()),
    );
    let prop_res = exec
        .execute(
            &strike_ctx,
            "propose_finding",
            json!({
                "id": "finding-2step-seq",
                "title": "Unauthenticated VIP coupon stacking on locked checkout",
                "class": "business_logic_flaw",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/coupon/apply"),
                "summary": "POST /cart/lock mints checkout_id which allows VIP99 coupon stacking on POST /coupon/apply",
                "impact": "95% unauthorized price reduction",
                "artifact_hashes": [&apply_hash]
            }),
        )
        .await;
    assert!(!prop_res.is_error, "{}", prop_res.content);

    {
        let st = store.read_arc().unwrap();
        let finding = &st.findings["finding-2step-seq"];
        match &finding.verification {
            VerificationSpec::HttpSequence { steps } => {
                assert_eq!(steps.len(), 2, "Expected 2-step HttpSequence: {steps:?}");
                assert_eq!(
                    steps[0]
                        .extract_json_pointers
                        .get("checkout_id")
                        .map(String::as_str),
                    Some("/checkout_id"),
                    "Step 0 must extract /checkout_id into checkout_id: {:?}",
                    steps[0].extract_json_pointers
                );
                assert!(
                    !steps[0].extract_json_pointers.contains_key("code")
                        && !steps[0].extract_json_pointers.contains_key("status"),
                    "Blacklisted metadata keys must not be extracted: {:?}",
                    steps[0].extract_json_pointers
                );
                assert!(
                    steps[1].body.as_deref().is_some_and(
                        |b| b.contains("\"{{checkout_id}}\"") && !b.contains("chk-9912")
                    ),
                    "Step 1 body must template chk-9912 -> {{{{checkout_id}}}}: {:?}",
                    steps[1].body
                );
            }
            other => panic!("Expected auto-synthesized 2-step HttpSequence, got: {other:?}"),
        }
    }

    // Prove live Verifier replay succeeds when server mints `"chk-9913"` and rejects `"chk-9912"`!
    let receipt = broker
        .run_verification(
            "verifier-1",
            Some("deterministic".into()),
            "finding-2step-seq",
        )
        .await
        .unwrap();
    assert_eq!(
        receipt.outcome,
        VerificationOutcome::Verified,
        "Auto-synthesized 2-step HttpSequence must verify Verified on fresh minted checkout_id: {receipt:?}"
    );
    assert_eq!(
        store.read_arc().unwrap().findings["finding-2step-seq"].status,
        FindingStatus::Verified
    );

    // 3. `[Important #4]` `Strategist`-created Goal MUST NOT trigger P0 `priority = 450` boost in
    //    `enforce_hygiene_and_operator_bans_on_open_queue`, whereas `Operator` Goal DOES!
    store
        .upsert_goal(
            ActorRole::Strategist,
            "strategist-1",
            Goal {
                id: "goal-strat-campaign".into(),
                title: "Strategist dynamic campaign milestone".into(),
                status: GoalStatus::InProgress,
                priority: 160,
                ..Goal::default()
            },
        )
        .unwrap();
    store
        .upsert_goal(
            ActorRole::Operator,
            "operator",
            Goal {
                id: "goal-operator-p0".into(),
                title: "Operator urgent objective".into(),
                status: GoalStatus::Open,
                priority: 450,
                ..Goal::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-strat-goal-linked".into(),
                title: "Advance goal-strat-campaign checkout checks".into(),
                description: "Linked to goal-strat-campaign".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.clone()),
                goal_id: Some("goal-strat-campaign".into()),
                priority: 95,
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
                id: "int-op-goal-linked".into(),
                title: "Advance goal-operator-p0".into(),
                description: "Linked to goal-operator-p0".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.clone()),
                goal_id: Some("goal-operator-p0".into()),
                priority: 95,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();

    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    {
        let st = store.read_arc().unwrap();
        assert_eq!(
            st.intents["int-strat-goal-linked"].priority, 95,
            "Strategist-created Goal must NEVER escalate Open intent priority to 450!"
        );
        assert_eq!(
            st.intents["int-op-goal-linked"].priority, 95,
            "v4.2.3 P1.5: queue-hygiene must NOT silently inflate Strategist intent priorities to 450!"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn stage4_explicit_finding_attribution_session_lease_union_census_demotion_and_typed_lead() {
    use holmes_kernel::{
        ActorRole, AnomalyLead, AnomalyLeadKind, BoundaryPolicy, CaseOperationalState, CaseState,
        CaseStore, EndpointCoverageNode, EndpointMethodCoverage, FindingStatus, Intent, IntentKind,
        IntentStatus, TargetSpec,
    };
    use holmes_runtime::{ApprovalHub, RuntimeBroker};

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-stage4"));
    let origin = "http://127.0.0.1:8080".to_string();
    store
        .open_case(
            "case-stage4",
            "Stage 4 v4.2 explicit finding attribution, SessionMutationLease union, census demotion & typed AnomalyLead",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "http://127.0.0.1:9090".into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let mut arts = Vec::new();
    for idx in 0..6 {
        let a = store
            .store_artifact(
                ActorRole::Worker,
                "worker-1",
                "application/json",
                format!("stage4-ev-{idx}"),
                format!("{{\"evidence\":{idx}}}").as_bytes(),
            )
            .unwrap();
        arts.push(a.hash);
    }

    let (ev_tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 1. `is_security_defect: false` rejects immediately at Negative-Result Gate (regardless of title/slug).
    let neg_res = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-clean-title-enforced-control",
                "title": "Admin export endpoint enforces RBAC 403",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "low",
                "is_security_defect": false,
                "target": format!("{origin}/api/admin/export"),
                "summary": "Control is properly enforced",
                "impact": "None",
                "artifact_hashes": [arts[0].clone()]
            }),
        )
        .await;
    assert!(
        neg_res.is_error && neg_res.content.contains("Negative-Result Gate"),
        "is_security_defect=false must reject immediately: {}",
        neg_res.content
    );

    // 2. Primary SQLi on `/api/users?id=1'`, followed by:
    //    (a) 1-shot collision reminder on `/api/users?sort=1'`, then 2nd call without `append_to_finding_id`
    //        registers an independent `Candidate` finding!
    //    (b) Same-endpoint distinct defect with `distinct_root_cause_rationale` registers immediately!
    //    (c) Free same-`root_cause_key` without `append_to_finding_id` gets 1-shot reminder, then 2nd call
    //        registers an independent `Candidate` finding!
    //    (d) Explicit `append_to_finding_id` appends a child `FindingInstance`!
    //    (e) `auto_merge_duplicate_findings_in_ledger` NEVER swallows any of those distinct findings!
    let prim_sqli = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-users-id-sqli",
                "title": "SQLi in /api/users id filter",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "granularity": "namespace_policy",
                "root_cause_key": format!("ns://{origin}/api/users#raw-sql"),
                "target": format!("{origin}/api/users"),
                "summary": "Raw string concat in id filter",
                "impact": "DB read",
                "artifact_hashes": [arts[0].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/users?id=1%27"),
                    "expect_status": 500,
                    "expect_body_contains": "PG::SyntaxError"
                }
            }),
        )
        .await;
    assert!(!prim_sqli.is_error, "{}", prim_sqli.content);

    let sort_sqli_args = json!({
        "id": "finding-users-sort-order-sqli",
        "title": "Independent ORDER BY SQLi in /api/users sort clause",
        "class": "injection",
        "claim_kind": "read",
        "severity_candidate": "high",
        "target": format!("{origin}/api/users"),
        "summary": "Separate sort helper interpolates identifier",
        "impact": "Blind DB extraction",
        "artifact_hashes": [arts[1].clone()],
        "verification": {
            "kind": "http_replay",
            "method": "GET",
            "url": format!("{origin}/api/users?sort=name%27"),
            "expect_status": 500,
            "expect_body_contains": "syntax error at or near"
        }
    });
    let sort_first = exec
        .execute(&w1, "propose_finding", sort_sqli_args.clone())
        .await;
    assert!(
        sort_first.is_error
            && sort_first
                .content
                .contains("Finding collision reminder (1-shot):")
            && sort_first.content.contains("finding-users-id-sqli"),
        "1st colliding endpoint proposal must emit 1-shot collision reminder: {}",
        sort_first.content
    );
    let sort_second = exec.execute(&w1, "propose_finding", sort_sqli_args).await;
    assert!(
        !sort_second.is_error,
        "2nd call after 1-shot reminder must register independent Candidate finding: {}",
        sort_second.content
    );

    let rationale_sqli = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-users-jsonb-sqli",
                "title": "JSONB path SQLi in /api/users meta query",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "distinct_root_cause_rationale": "Separate legacy reporting DAO builds raw JSONB operator SQL",
                "target": format!("{origin}/api/users"),
                "summary": "Raw JSONB path concat",
                "impact": "DB read",
                "artifact_hashes": [arts[2].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/users?meta=1%27"),
                    "expect_status": 500,
                    "expect_body_contains": "invalid input syntax for type json"
                }
            }),
        )
        .await;
    assert!(
        !rationale_sqli.is_error,
        "distinct_root_cause_rationale must bypass 1-shot collision reminder: {}",
        rationale_sqli.content
    );

    let free_rck_args = json!({
        "id": "finding-users-audit-rck-free",
        "title": "Raw SQL in /api/users/audit handler",
        "class": "injection",
        "claim_kind": "read",
        "severity_candidate": "high",
        "granularity": "namespace_policy",
        "root_cause_key": format!("ns://{origin}/api/users#raw-sql"),
        "target": format!("{origin}/api/users/audit"),
        "summary": "Separate audit micro-handler",
        "impact": "Audit table read",
        "artifact_hashes": [arts[3].clone()],
        "verification": {
            "kind": "http_replay",
            "method": "POST",
            "url": format!("{origin}/api/users/audit"),
            "body": "{\"q\":\"'\"}",
            "expect_status": 500,
            "expect_body_contains": "unterminated quoted string"
        }
    });
    let free_rck_first = exec
        .execute(&w1, "propose_finding", free_rck_args.clone())
        .await;
    assert!(
        free_rck_first.is_error
            && free_rck_first
                .content
                .contains("Finding collision reminder (1-shot):")
            && free_rck_first.content.contains("finding-users-id-sqli"),
        "1st colliding root_cause_key without append_to_finding_id must emit 1-shot reminder: {}",
        free_rck_first.content
    );
    let free_rck_second = exec.execute(&w1, "propose_finding", free_rck_args).await;
    assert!(
        !free_rck_second.is_error,
        "2nd call on free same-root_cause_key must register independent Candidate finding: {}",
        free_rck_second.content
    );

    let appended_child = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-users-id2-child",
                "append_to_finding_id": "finding-users-id-sqli",
                "title": "Same raw SQL id filter via /api/users?user_id=",
                "class": "injection",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/api/users"),
                "summary": "Alias query param hitting exact same DAO line",
                "impact": "DB read",
                "artifact_hashes": [arts[4].clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin}/api/users?user_id=1%27"),
                    "expect_status": 500,
                    "expect_body_contains": "PG::SyntaxError"
                }
            }),
        )
        .await;
    assert!(!appended_child.is_error, "{}", appended_child.content);
    let appended_val: Value = serde_json::from_str(&appended_child.content).unwrap();
    assert_eq!(appended_val["consolidated"], json!(true));
    assert_eq!(appended_val["finding_id"], json!("finding-users-id-sqli"));

    let merged_by_pre_dedup = crate::tools::auto_merge_duplicate_findings_in_ledger(&broker);
    assert_eq!(
        merged_by_pre_dedup, 0,
        "auto_merge_duplicate_findings_in_ledger must NEVER swallow distinct specs or free root_cause_keys!"
    );
    {
        let st = store.read_arc().unwrap();
        for indep_id in [
            "finding-users-id-sqli",
            "finding-users-sort-order-sqli",
            "finding-users-jsonb-sqli",
            "finding-users-audit-rck-free",
        ] {
            assert_eq!(
                st.findings[indep_id].status,
                FindingStatus::Candidate,
                "{indep_id} must remain an independent Candidate finding"
            );
        }
        assert_eq!(st.findings["finding-users-id-sqli"].instances.len(), 1);
    }

    // 3. `Intent { mutates_shared_session: true, target: Some("http://127.0.0.1:8080/api/rpc/kickAllSessions") }`
    //    triggers `is_session_mutating_intent == true` and holds exclusive origin `SessionMutationLease`
    //    in `evaluate_e2_swarm_claims`!
    let rpc_kick = Intent {
        id: "int-rpc-kick".into(),
        title: "Invoke custom session-kick RPC".into(),
        description: "Custom RPC without /logout in URL path".into(),
        kind: IntentKind::DeepStrike,
        target: Some(format!("{origin}/api/rpc/kickAllSessions")),
        priority: 120,
        status: IntentStatus::Claimed,
        claimed_by: Some("worker-1".into()),
        lease_expires_at_ms: Some(60_000),
        mutates_shared_session: true,
        ..Intent::default()
    };
    assert!(crate::graph::is_session_mutating_intent(&rpc_kick));
    let mut lease_state = CaseState {
        revision: 12,
        operational_state: CaseOperationalState::Active,
        ..CaseState::default()
    };
    lease_state.policy.max_concurrent_workers = 4;
    lease_state
        .intents
        .insert(rpc_kick.id.clone(), rpc_kick.clone());
    lease_state.intents.insert(
        "int-same-origin-read".into(),
        Intent {
            id: "int-same-origin-read".into(),
            title: "Read orders on 8080".into(),
            kind: IntentKind::ModuleMap,
            target: Some(format!("{origin}/api/orders")),
            priority: 100,
            status: IntentStatus::Open,
            ..Intent::default()
        },
    );
    assert!(
        crate::graph::evaluate_e2_swarm_claims(&lease_state, "worker-2", None, true, 1_000)
            .is_none(),
        "Same-origin intents must wait while mutates_shared_session=true holds exclusive SessionMutationLease"
    );
    lease_state.intents.insert(
        "int-other-origin-read".into(),
        Intent {
            id: "int-other-origin-read".into(),
            title: "Read sibling origin 9090".into(),
            kind: IntentKind::ModuleMap,
            target: Some("http://127.0.0.1:9090/api/health".into()),
            priority: 60,
            status: IntentStatus::Open,
            ..Intent::default()
        },
    );
    assert_eq!(
        crate::graph::evaluate_e2_swarm_claims(&lease_state, "worker-2", None, true, 1_000)
            .unwrap()
            .0
            .id,
        "int-other-origin-read"
    );

    // 4. Strategist `upsert_intent` with `"title": "Tenant user census"` and `"priority": 105`
    //    clamps + demotes post-clamp to `priority == 25`!
    let strat_ctx = ToolContext {
        actor: ActorRole::Strategist,
        actor_id: "strategist-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let census_res = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-tenant-user-census",
                "title": "Tenant user census",
                "description": "Count affected tenant accounts",
                "target": origin.clone(),
                "priority": 105
            }),
        )
        .await;
    assert!(!census_res.is_error, "{}", census_res.content);
    let census_json: Value = serde_json::from_str(&census_res.content).unwrap();
    assert_eq!(census_json["effective_priority"], json!(25));
    assert_eq!(
        store.read_arc().unwrap().intents["int-tenant-user-census"].priority,
        25
    );
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-legacy-open-census".into(),
                title: "Legacy offline quantification sweep".into(),
                description: "Quantify affected rows".into(),
                target: Some(origin.clone()),
                priority: 85,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    crate::enforce_hygiene_and_operator_bans_on_open_queue(&broker);
    {
        let st = store.read_arc().unwrap();
        assert_eq!(
            st.intents["int-legacy-open-census"].status,
            IntentStatus::Open,
            "Open census intent must be demoted to priority=25 rather than pruned"
        );
        assert_eq!(st.intents["int-legacy-open-census"].priority, 25);
    }

    // 5. Typed `AnomalyLead` consumption (`observed_status: Some(502), risk_area: Some("xss"), summary: "opaque"`):
    //    routes to `"xss"` and `5xx` coalescing (`int-strike-5xxdiag-*`) purely from typed fields!
    let mut triage_state = CaseState {
        revision: 20,
        operational_state: CaseOperationalState::Active,
        ..CaseState::default()
    };
    triage_state.targets.insert(
        origin.clone(),
        TargetSpec::WebOrigin {
            origin: origin.clone(),
            notes: None,
        },
    );
    for idx in 1..=3 {
        let p = format!("/api/w{idx}");
        let mut methods = std::collections::BTreeMap::new();
        methods.insert("GET".into(), EndpointMethodCoverage::default());
        triage_state.endpoints.insert(
            format!("{origin}{p}"),
            EndpointCoverageNode {
                key: format!("{origin}{p}"),
                origin: origin.clone(),
                origins: Vec::new(),
                path_template: p,
                first_seen_revision: 1,
                last_seen_revision: 1,
                methods,
                provenance: BTreeSet::new(),
                intent_ids: BTreeSet::new(),
                discovery_revisions: BTreeSet::new(),
                denied_attempts: 0,
            },
        );
    }
    triage_state.origin_5xx_skeletons.insert(
        (origin.clone(), "502:gw_skel".into()),
        BTreeSet::from(["/api/w1".to_string(), "/api/w2".to_string()]),
    );
    assert!(triage_state.is_origin_degraded(&origin));
    triage_state.anomaly_leads.insert(
        "lead-typed-1".into(),
        AnomalyLead {
            id: "lead-typed-1".into(),
            kind: AnomalyLeadKind::CrossModuleDataflow,
            surface_key: format!("GET {origin}/api/w1 [*]"),
            summary: "opaque".into(),
            observed_status: Some(502),
            risk_area: Some("xss".into()),
            response_skeleton_hash: "skel-a".into(),
            root_cause_prefix: format!("GET {origin}/api/w1#typed-a"),
            ..AnomalyLead::default()
        },
    );
    triage_state.anomaly_leads.insert(
        "lead-typed-2".into(),
        AnomalyLead {
            id: "lead-typed-2".into(),
            kind: AnomalyLeadKind::HypothesisDriven,
            surface_key: format!("GET {origin}/api/w2 [*]"),
            summary: "opaque".into(),
            observed_status: Some(502),
            risk_area: Some("xss".into()),
            response_skeleton_hash: "skel-b".into(),
            root_cause_prefix: format!("GET {origin}/api/w2#typed-b"),
            ..AnomalyLead::default()
        },
    );
    let plan = crate::graph::plan_post_worker_anomaly_triage(&triage_state, None);
    assert_eq!(
        plan.intents_to_upsert.len(),
        1,
        "Typed observed_status=502 leads on degraded origin must coalesce into 1 5xxdiag strike: {:?}",
        plan.intents_to_upsert
    );
    let strike = &plan.intents_to_upsert[0];
    assert!(
        strike.id.starts_with("int-strike-5xxdiag-"),
        "Expected 5xxdiag strike ID from observed_status=502, got {}",
        strike.id
    );
    assert_eq!(
        strike.risk_area.as_deref(),
        Some("xss"),
        "Expected risk_area='xss' purely from typed AnomalyLead.risk_area despite summary='opaque'!"
    );
}
