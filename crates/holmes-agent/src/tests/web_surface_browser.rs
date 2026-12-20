use super::common::ScriptedProvider;
use crate::bench_tsec::benchmark_boundary_policy;
use crate::engine::{MissionConfig, MissionEngine};
use crate::mcp::McpRegistry;
use crate::provider::{ChatRequest, LlmMessage, LlmProvider, LlmResponse, TokenUsage, ToolCall};
use crate::tools::{ToolContext, ToolExecutor};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, FindingStatus, Intent, IntentKind, IntentStatus,
    TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker, RuntimeEvent};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[tokio::test]
async fn veteran_slimming_spa_probe_waf_immunity_auth_diff_and_lead_auto_wakeup_e2e() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let req_lc = req.to_ascii_lowercase();
                let (status, ct, body) = if first.contains("GET /assets/app.js.map") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"version":3,"sources":["src/api/orders.ts"],"mappings":"AAAA"}"#
                            .to_string(),
                    )
                } else if first.contains("GET /assets/app.js") {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"const api="/api/v1/orders/1001"; const adm="/admin/users/export"; headers["X-Sign"]=sign(appSecret);"#
                            .to_string(),
                    )
                } else if first.contains("/api/waf-trap") {
                    (
                        "403 Forbidden",
                        "text/html",
                        "<html><body><h1>SafeLine WAF</h1><p>Your request has been blocked by SafeLine.</p></body></html>"
                            .to_string(),
                    )
                } else if first.contains("/api/v1/orders/1001") {
                    if req_lc.contains("cookie: sid=user_a")
                        || req_lc.contains("cookie: sid=user_b")
                    {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"order_id":1001,"owner":"user_a","amount":9900}"#.to_string(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            "application/json",
                            r#"{"code":401,"msg":"login required"}"#.to_string(),
                        )
                    }
                } else {
                    // SPA catch-all: returns 200 OK HTML shell on `/` AND any unknown path!
                    (
                        "200 OK",
                        "text/html; charset=utf-8",
                        r#"<!doctype html><html><body><div id="app"></div><script src="/assets/app.js"></script></body></html>"#
                            .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "veteran-e2e",
            "Verify veteran SPA recon, WAF immunity, auth_diff_probe & Lead wakeup",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(1),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // 1. Worker tool schema is de-academicized: includes veteran tools, excludes academic paperwork.
    let worker_defs = exec.definitions_for(ActorRole::Worker).await;
    let worker_names: Vec<&str> = worker_defs.iter().map(|d| d.name.as_str()).collect();
    assert!(worker_names.contains(&"web_surface_probe"));
    assert!(worker_names.contains(&"auth_diff_probe"));
    assert!(worker_names.contains(&"upsert_product_model"));
    assert!(worker_names.contains(&"upsert_invariant"));
    assert!(!worker_names.contains(&"upsert_intent"));
    assert!(!worker_names.contains(&"upsert_assumption"));
    assert!(!worker_names.contains(&"read_blackboard"));

    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 2. `web_surface_probe` catches SPA catch-all 200, extracts JS routes + X-Sign + .js.map!
    let probe_out = exec
        .execute(&ctx, "web_surface_probe", json!({ "origin": origin }))
        .await;
    assert!(
        !probe_out.is_error,
        "web_surface_probe failed: {}",
        probe_out.content
    );
    let probe_val: Value = serde_json::from_str(&probe_out.content).unwrap();
    assert_eq!(probe_val["spa_catch_all_200"], true);
    let routes_str = probe_val["extracted_api_routes"].to_string();
    assert!(routes_str.contains("/api/v1/orders/1001"));
    assert!(routes_str.contains("/admin/users/export"));
    assert_eq!(probe_val["exposed_sourcemaps"].as_array().unwrap().len(), 1);
    assert!(
        probe_val["auth_and_signing_hints"]
            .to_string()
            .contains("X-Sign")
    );

    // 3. WAF 403 block triggers `waf_warning` + `waf-block:*` DeadEnd WITHOUT polluting Gaps!
    let gaps_before = store.read_arc().unwrap().gaps.len();
    let waf_out = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/waf-trap") }),
        )
        .await;
    let waf_val: Value = serde_json::from_str(&waf_out.content).unwrap();
    assert!(
        waf_val["waf_warning"]
            .as_str()
            .unwrap()
            .contains("SafeLine")
    );
    let st_after_waf = store.read_arc().unwrap();
    assert_eq!(
        st_after_waf.gaps.len(),
        gaps_before,
        "WAF 403 must NOT create bogus auth_session Gaps!"
    );
    assert!(
        st_after_waf
            .dead_ends
            .keys()
            .any(|k| k.starts_with("waf-block:"))
    );

    // 4. `auth_diff_probe` compares `none`, `user_a`, and `user_b` from `auth_profiles.json` in 1 call!
    broker
        .fs_write(
            ActorRole::Operator,
            "operator",
            "auth_profiles.json",
            br#"[
                {"id":"user_a","role":"user_a","header_name":"Cookie","header_value":"sid=user_a"},
                {"id":"user_b","role":"user_b","header_name":"Cookie","header_value":"sid=user_b"}
            ]"#,
        )
        .unwrap();
    let diff_out = exec
        .execute(
            &ctx,
            "auth_diff_probe",
            json!({ "method": "GET", "url": format!("{origin}/api/v1/orders/1001") }),
        )
        .await;
    assert!(
        !diff_out.is_error,
        "auth_diff_probe failed: {}",
        diff_out.content
    );
    let diff_val: Value = serde_json::from_str(&diff_out.content).unwrap();
    assert_eq!(diff_val["results"].as_array().unwrap().len(), 3);
    assert!(
        diff_val["differential_alerts"]
            .to_string()
            .contains("IDOR (BOLA)"),
        "expected multi-account IDOR alert: {diff_val}"
    );

    // 5. Autonomous Lead Wakeup: when Swarm worker parks on `auth_session`, Lead wakes up without
    //    requiring a manual Operator message and requests `user_a` / `user_b` Vault credentials!
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = CaseStore::new(dir2.path());
    store2
        .open_case(
            "lead-wakeup-e2e",
            "Verify Lead wakes autonomously when Swarm parks on auth wall",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            benchmark_boundary_policy(1),
        )
        .unwrap();
    let (tx2, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker2 = RuntimeBroker::new(store2.clone(), ApprovalHub::new(), tx2).unwrap();

    let lead_prov = ScriptedProvider::new(
        "lead-auto-wake",
        vec![
            Box::new(|_| LlmResponse {
                text: "Initial coordinator triage complete; Swarm is probing.".into(),
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                reasoning_exhausted: false,
            }),
            Box::new(|req| {
                let last_user = req
                    .messages
                    .iter()
                    .rev()
                    .find_map(|m| match m {
                        LlmMessage::User { content } => Some(content.as_str()),
                        _ => None,
                    })
                    .unwrap_or("");
                assert!(
                    last_user.contains("AUTONOMOUS CHECKPOINT"),
                    "expected autonomous checkpoint prompt, got: {last_user}"
                );
                LlmResponse {
                    text: "Mapped `/api/v1/orders/1001` behind SSO; please add `user_a` and `user_b` in Auth Credential Vault.".into(),
                    tool_calls: Vec::new(),
                    usage: TokenUsage::default(),
                    reasoning_exhausted: false,
                }
            }),
        ],
    );
    let worker_prov = ScriptedProvider::new(
        "worker-parks",
        vec![Box::new(|_| LlmResponse {
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: "wp1".into(),
                name: "complete_intent".into(),
                arguments: json!({
                    "outcome": "parked",
                    "blocker_capability": "auth_session",
                    "summary": "Mapped /api/v1/orders/1001 from JS bundle; blocked by 401 SSO."
                }),
            }],
            usage: TokenUsage::default(),
            reasoning_exhausted: false,
        })],
    );

    let handle2 = MissionEngine::start(
        broker2,
        McpRegistry::new(),
        MissionConfig {
            models: crate::engine::TieredModels {
                strong_provider: lead_prov,
                strong_model: "mock-strong".into(),
                fast_provider: worker_prov,
                fast_model: "mock-fast".into(),
                verifier_model_label: None,
            },
            mission_mode: None,
            enable_swarm: true,
            enable_strategist: false,
            enable_proxy: false,
            strategist_cadence_revisions: 100,
            max_lead_turns_per_message: 4,
            max_worker_turns_per_intent: 4,
            auto_verify_findings: false,
            initial_prompt: Some("Start assessment".into()),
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

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let st = store2.read_arc().unwrap();
        let asked_vault = st
            .chat_messages
            .iter()
            .any(|m| m.content.contains("user_a") && m.content.contains("Auth Credential Vault"));
        if asked_vault {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for autonomous Lead wakeup; chat={:?}, intents={:?}",
            st.chat_messages,
            st.intents
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    handle2.stop();
    srv.abort();
}

#[tokio::test]
async fn bundled_chromium_chrome_hook_jev_xhr_hook_replay_and_session_sync_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().unwrap();
    // Skip gracefully only in minimal CI containers with no driver python or local browser.
    let probe_rt = holmes_runtime::ensure_bundled_browser_runtime(dir.path(), false).unwrap();
    if probe_rt.python_bin.is_none() || probe_rt.browser_bin.is_none() {
        return;
    }
    assert!(
        probe_rt.server_py.is_file(),
        "embedded chrome-hook server.py was not extracted"
    );
    assert!(
        probe_rt.browser_bin.as_ref().unwrap().is_file(),
        "packaged bundled Chromium executable missing"
    );

    // Spin up a local mini-SPA server on 127.0.0.1:0 with login XHR, cookie + JWT, and IDOR order API.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let mut total = 0usize;
                loop {
                    let Ok(n) = sock.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                        let cl = hdr_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            break;
                        }
                    }
                    if total == buf.len() {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&buf[..total]);
                let first_line = req_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let body_part = req_str.split("\r\n\r\n").nth(1).unwrap_or("");

                let (status_line, extra_hdrs, resp_ct, resp_body) = match (method, path) {
                    ("GET", "/") => (
                        "200 OK",
                        String::new(),
                        "text/html; charset=utf-8",
                        r#"<!doctype html><html><body>
                          <h1>Holmes Bundled SPA Portal</h1>
                          <input id="user-input" placeholder="Enter username" />
                          <button id="login-btn" onclick="doLogin()">Sign In</button>
                          <pre id="out"></pre>
                          <script>
                            function doLogin() {
                              var u = document.getElementById('user-input').value || 'guest';
                              var xhr = new XMLHttpRequest();
                              xhr.open('POST', '/api/v1/login', true);
                              xhr.setRequestHeader('Content-Type', 'application/json');
                              xhr.onload = function() {
                                var data = JSON.parse(xhr.responseText);
                                localStorage.setItem('jwt', data.token);
                                var x2 = new XMLHttpRequest();
                                x2.open('GET', '/api/v1/orders?owner=101', true);
                                x2.onload = function() {
                                  document.getElementById('out').textContent = x2.responseText;
                                };
                                x2.send();
                              };
                              xhr.send(JSON.stringify({ username: u, secret_probe: 'hook_visible_payload' }));
                            }
                          </script>
                        </body></html>"#
                            .to_string(),
                    ),
                    ("POST", "/api/v1/login") => (
                        "200 OK",
                        "Set-Cookie: holmes_sid=sid_alice_777; Path=/; HttpOnly\r\n".to_string(),
                        "application/json",
                        format!(
                            r#"{{"ok":true,"token":"jwt_alice_999","echo_len":{}}}"#,
                            body_part.len()
                        ),
                    ),
                    ("GET", p) if p.starts_with("/api/v1/orders") => {
                        let owner = p.split("owner=").nth(1).unwrap_or("unknown");
                        let has_cookie = req_str.contains("holmes_sid=sid_alice_777");
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            format!(
                                r#"{{"owner":"{owner}","authed":{has_cookie},"record":"ORDER_SECRET_{owner}"}}"#
                            ),
                        )
                    }
                    ("GET", "/api/v1/whoami") => {
                        let has_cookie = req_str.contains("holmes_sid=sid_alice_777");
                        let has_bearer = req_str.contains("Bearer jwt_alice_999");
                        (
                            "200 OK",
                            String::new(),
                            "application/json",
                            format!(r#"{{"cookie_ok":{has_cookie},"bearer_ok":{has_bearer}}}"#),
                        )
                    }
                    _ => ("404 Not Found", String::new(), "text/plain", "not found".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: {resp_ct}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_hdrs}\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let case_dir = dir.path().join("case-browser-e2e");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-browser-e2e",
            "Verify bundled Chromium + chrome-hook jev + JS hook + session sync",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let (tx, _) = broadcast::channel::<RuntimeEvent>(128);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let mcp = McpRegistry::new();
    let connected_rt = mcp.connect_bundled_chrome_hook(dir.path()).await.unwrap();
    assert!(connected_rt.browser_bin.is_some());

    let exec = ToolExecutor::new(broker.clone(), mcp.clone());
    let worker_defs = exec.definitions_for(ActorRole::Worker).await;
    let hook_defs: Vec<&str> = worker_defs
        .iter()
        .map(|d| d.name.as_str())
        .filter(|n| n.starts_with("mcp__chrome-hook__"))
        .collect();
    assert_eq!(
        hook_defs.len(),
        crate::tools::CURATED_CHROME_HOOK_TOOLS.len(),
        "Worker should receive exactly the 13 curated chrome-hook tools, got: {hook_defs:?}"
    );
    let strat_defs = exec.definitions_for(ActorRole::Strategist).await;
    assert!(
        strat_defs
            .iter()
            .all(|d| !d.name.starts_with("mcp__chrome-hook__")),
        "Strategist must remain strictly read-only with zero chrome-hook tools"
    );

    // Pre-seeded workspace browser hook scripts & js_search.py must exist automatically!
    let xhr_hook_js = broker
        .fs_read("tools/hooks/xhr_log.js", None, None)
        .expect("tools/hooks/xhr_log.js should be pre-seeded in Case workspace");
    assert!(xhr_hook_js.contains("__hookDump"));
    assert!(
        broker
            .fs_read("tools/js_search.py", None, None)
            .is_ok_and(|s| s.contains("argparse"))
    );

    let ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // Out-of-scope URL must fail closed BEFORE reaching Chromium!
    let denied = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_launch",
            json!({
                "headless": true,
                "start_url": "http://evil.out-of-scope.invalid/"
            }),
        )
        .await;
    assert!(denied.is_error);
    assert!(denied.content.contains("outside authorized Case Scope"));

    // Launch real bundled headless Chromium on the in-scope SPA!
    let launched = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_launch",
            json!({
                "headless": true,
                "start_url": format!("{origin}/")
            }),
        )
        .await;
    assert!(
        !launched.is_error,
        "browser_launch failed: {}",
        launched.content
    );
    // Issue #35.2: anonymous landing page visit without real session cookies/JWT must NOT mint a false `auth_session` primitive!
    assert!(
        !store
            .read_arc()
            .unwrap()
            .primitives
            .contains_key("prim-browser-session-worker-1"),
        "anonymous landing page without auth cookies/tokens must not synthesize prim-browser-session-worker-1!"
    );

    // Inject non-intrusive `tools/hooks/xhr_log.js` via `browser_eval` (also exercises `expression` -> `js` alias normalization!).
    let injected = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_eval",
            json!({ "expression": xhr_hook_js }),
        )
        .await;
    assert!(
        !injected.is_error,
        "xhr_log.js injection failed: {}",
        injected.content
    );

    // Capture indexed `jev` DOM snapshot (`e1..eN`) and locate fill + click action IDs dynamically.
    let snap = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_snapshot_actions",
            json!({}),
        )
        .await;
    assert!(!snap.is_error, "snapshot_actions failed: {}", snap.content);
    let snap_outer: Value = serde_json::from_str(&snap.content).unwrap();
    let snap_text = snap_outer["content"][0]["text"].as_str().unwrap_or("");
    let snap_json: Value = serde_json::from_str(snap_text).unwrap();
    let actions = snap_json["actions"].as_array().expect("jev actions array");
    let input_eid = actions
        .iter()
        .find(|a| a["kind"].as_str() == Some("fill"))
        .and_then(|a| a["id"].as_str())
        .expect("fill action id")
        .to_string();

    // Fill username (`observe=true` returns fresh action IDs after DOM mutation!).
    let fill_out = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_action",
            json!({ "action_id": input_eid, "text": "alice", "submit": false }),
        )
        .await;
    assert!(!fill_out.is_error, "fill failed: {}", fill_out.content);
    let fill_outer: Value = serde_json::from_str(&fill_out.content).unwrap();
    let fill_json: Value =
        serde_json::from_str(fill_outer["content"][0]["text"].as_str().unwrap_or("{}")).unwrap();
    let fresh_actions = fill_json
        .pointer("/next/actions")
        .and_then(Value::as_array)
        .expect("fresh /next/actions after fill");
    let btn_eid = fresh_actions
        .iter()
        .find(|a| {
            a["kind"].as_str() == Some("click")
                && a["label"].as_str().unwrap_or("").contains("Sign In")
        })
        .and_then(|a| a["id"].as_str())
        .expect("Sign In click action id")
        .to_string();

    let click_out = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_action",
            json!({ "action_id": btn_eid }),
        )
        .await;
    assert!(!click_out.is_error, "click failed: {}", click_out.content);
    let click_outer: Value = serde_json::from_str(&click_out.content).unwrap();
    let click_json: Value =
        serde_json::from_str(click_outer["content"][0]["text"].as_str().unwrap_or("{}")).unwrap();
    assert_eq!(
        click_json["ok"].as_bool(),
        Some(true),
        "click not ok: {click_json}"
    );

    // Give async chained XHR 400ms to settle, exercise SubtleCrypto hook (#11), then verify `window.__hookDump()`, `browser_sitemap`, `browser_network_dump` + `browser_replay`, and auto session sync!
    tokio::time::sleep(Duration::from_millis(400)).await;

    let subtle_eval = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_eval",
            json!({
                "js": "(async () => { const k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt', 'decrypt']); const iv = new Uint8Array(12); const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode('subtle_probe_payload')); return ct.byteLength; })()"
            }),
        )
        .await;
    assert!(
        !subtle_eval.is_error,
        "subtle_eval failed: {}",
        subtle_eval.content
    );

    let hook_dump = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_eval",
            json!({ "js": "window.__hookDump()" }),
        )
        .await;
    assert!(!hook_dump.is_error);
    assert!(
        hook_dump.content.contains("hook_visible_payload"),
        "xhr_log.js hook should capture plaintext XHR request body! Got: {}",
        hook_dump.content
    );
    assert!(
        hook_dump.content.contains("crypto.subtle.encrypt")
            && hook_dump.content.contains("subtle_probe_payload"),
        "crypto_log.js hook should capture WebCrypto crypto.subtle.encrypt without corrupting Promise return! Got: {}",
        hook_dump.content
    );

    let sitemap = exec
        .execute(&ctx, "mcp__chrome-hook__browser_sitemap", json!({}))
        .await;
    assert!(!sitemap.is_error);
    assert!(
        sitemap.content.contains("/api/v1/login") && sitemap.content.contains("/api/v1/orders"),
        "browser_sitemap should record SPA XHR endpoints! Got: {}",
        sitemap.content
    );

    // Find captured `/api/v1/orders?owner=101` event_id via `browser_network_dump` and replay IDOR (`owner=102`) via `browser_replay`!
    let net_dump = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_network_dump",
            json!({ "contains": "/api/v1/orders" }),
        )
        .await;
    assert!(!net_dump.is_error);
    let net_outer: Value = serde_json::from_str(&net_dump.content).unwrap();
    let net_json: Value =
        serde_json::from_str(net_outer["content"][0]["text"].as_str().unwrap_or("{}")).unwrap();
    let orders_ev_id = net_json["hits"]
        .as_array()
        .and_then(|arr| arr.last())
        .and_then(|ev| ev["id"].as_str())
        .expect("captured /api/v1/orders event_id")
        .to_string();

    // Issue #13: out-of-scope `browser_replay` mutation must be blocked by preflight BEFORE reaching Chromium!
    let oos_replay = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_replay",
            json!({
                "event_id": orders_ev_id,
                "url": "http://evil.out-of-scope.invalid/exfil"
            }),
        )
        .await;
    assert!(oos_replay.is_error);
    assert!(
        oos_replay.content.contains("outside authorized Case Scope"),
        "out-of-scope browser_replay should be denied by preflight: {}",
        oos_replay.content
    );

    let replay = exec
        .execute(
            &ctx,
            "mcp__chrome-hook__browser_replay",
            json!({
                "event_id": orders_ev_id,
                "find": "owner=101",
                "replace_with": "owner=102"
            }),
        )
        .await;
    assert!(
        !replay.is_error,
        "browser_replay failed: {}",
        replay.content
    );
    assert!(
        replay.content.contains("ORDER_SECRET_102") && replay.content.contains("true"),
        "browser_replay should replay authenticated request and capture ORDER_SECRET_102: {}",
        replay.content
    );

    // Close browser slot cleanly (`persist=true` syncs final cookies + localStorage JWT into `auth_profiles.json`!).
    let closed = exec
        .execute(&ctx, "mcp__chrome-hook__browser_close", json!({}))
        .await;
    assert!(!closed.is_error);
    assert!(
        closed.content.contains("browser_worker-1"),
        "browser_close should report synced profile `browser_worker-1`: {}",
        closed.content
    );

    // Verify native `http_request(auth_profile="browser_worker-1")` automatically carries BOTH Cookie and Bearer JWT!
    let whoami = exec
        .execute(
            &ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/api/v1/whoami"),
                "auth_profile": "browser_worker-1"
            }),
        )
        .await;
    assert!(
        !whoami.is_error,
        "http_request with synced browser_worker-1 failed: {}",
        whoami.content
    );
    assert!(
        whoami.content.contains(r#"\"cookie_ok\":true"#)
            || whoami.content.contains(r#""cookie_ok":true"#),
        "synced auth_profile should inject Set-Cookie! Got: {}",
        whoami.content
    );
    assert!(
        whoami.content.contains(r#"\"bearer_ok\":true"#)
            || whoami.content.contains(r#""bearer_ok":true"#),
        "synced auth_profile should inject localStorage Bearer JWT! Got: {}",
        whoami.content
    );

    let final_state = store.read_arc().unwrap();
    assert!(
        final_state
            .primitives
            .contains_key("prim-browser-session-worker-1"),
        "CaseState.primitives should record verified `prim-browser-session-worker-1` (`auth_session`)!"
    );

    // Verify Fix #4: `worker-7` passing wrong `project: "acme-corp"` and trying to hijack `"slot": "worker-1"`
    // is forced onto `project = case-browser-e2e` and `slot = "worker-7"`, gets auto-preloaded hooks (`dump_hooks=true`),
    // and is cleaned up automatically via `close_actor_chrome_hook_slots`!
    let ctx_w7 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-7".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let w7_launch = exec
        .execute(
            &ctx_w7,
            "mcp__chrome-hook__browser_launch",
            json!({
                "headless": true,
                "project": "acme-corp",
                "slot": "worker-1",
                "start_url": format!("{origin}/")
            }),
        )
        .await;
    assert!(
        !w7_launch.is_error,
        "w7 launch failed: {}",
        w7_launch.content
    );
    assert!(
        w7_launch
            .content
            .contains(r#"\"project\": \"case-browser-e2e\""#)
            && w7_launch.content.contains(r#"\"slot\": \"worker-7\""#),
        "worker-7 must be isolated into project=case-browser-e2e & slot=worker-7! Got: {}",
        w7_launch.content
    );
    let w7_dump = exec
        .execute(
            &ctx_w7,
            "mcp__chrome-hook__browser_eval",
            json!({ "dump_hooks": true }),
        )
        .await;
    assert!(
        !w7_dump.is_error && w7_dump.content.contains("[]"),
        "auto-preloaded hooks should expose window.__hookDump() via dump_hooks=true without manual injection! Got: {}",
        w7_dump.content
    );
    mcp.close_actor_chrome_hook_slots("case-browser-e2e", "worker-7")
        .await;

    srv_task.abort();
}

#[tokio::test]
async fn issue_85_frontend_contract_inline_sourcemap_extraction_and_bac_precheck() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Build an inline base64 SourceMap containing realistic frontend TypeScript call sites
    // (DELETE /v1/projects/${projectId} and POST /auth/signup with signupMethod: "join" + orgId).
    let ts_join = r#"
export async function joinTeam(email: string, password: string, orgId: string) {
  return fetch("/auth/signup", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password, orgId, signupMethod: "join" }),
  })
}
export async function signupNormal(email: string, password: string) {
  return fetch("/auth/signup", {
    method: "POST",
    body: JSON.stringify({ email, password, signupMethod: "signup" }),
  })
}
export async function removeProject(projectId: string) {
  return fetcher.delete(`/v1/projects/${projectId}`)
}
"#;
    let map_json = serde_json::json!({
        "version": 3,
        "sources": ["webpack://app/pages/join.tsx", "webpack://app/node_modules/pkg/index.js"],
        "sourcesContent": [ts_join, "export const ignored = 1;"]
    })
    .to_string();
    // Tiny standard base64 encoder for the test fixture.
    fn b64_encode(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TBL[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TBL[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }
    let vendor_map = serde_json::json!({
        "version": 3,
        "sources": ["webpack://app/node_modules/vendor/lib.js"],
        "sourcesContent": ["export const vendor = 1;"]
    })
    .to_string();
    let vendor_evals: String = (0..20)
        .map(|i| {
            format!(
                "eval(\"// v{i}\\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{}\");\n",
                b64_encode(vendor_map.as_bytes())
            )
        })
        .collect();
    let bundle_body = format!(
        "/* padding {} */\n{vendor_evals}eval(\"//# sourceMappingURL=data:application/json;charset=utf-8;base64,{}\");\n",
        "x".repeat(6000),
        b64_encode(map_json.as_bytes())
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let bundle_clone = bundle_body.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let js = bundle_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, ct, body): (&str, &str, String) = match path {
                    "/" => (
                        "200 OK",
                        "text/html",
                        r#"<html><head><script src="/app.js"></script></head><body>ok</body></html>"#
                            .into(),
                    ),
                    "/app.js" => ("200 OK", "application/javascript", js),
                    _ => ("404 Not Found", "application/json", r#"{"error":"not found"}"#.into()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-85-agent",
            "frontend contract extraction test",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-seed-1".into()),
        ..Default::default()
    };

    // 1. `web_surface_probe` decodes the inline base64 SourceMap past the 4KB preview boundary
    //    and harvests concrete write methods + payload keys/enums.
    let probe_res = exec
        .execute(
            &worker_ctx,
            "web_surface_probe",
            json!({ "origin": origin }),
        )
        .await;
    assert!(!probe_res.is_error, "probe failed: {}", probe_res.content);
    let parsed: serde_json::Value = serde_json::from_str(&probe_res.content).unwrap();
    let maps = parsed["exposed_sourcemaps"].as_array().unwrap();
    assert!(
        maps.iter().any(|m| {
            m["map_url"]
                .as_str()
                .is_some_and(|u| u.ends_with("#inline-sourcemap"))
        }),
        "inline base64 sourcemap must be reported: {parsed}"
    );
    let contracts = parsed["extracted_api_contracts"].as_array().unwrap();
    assert!(
        contracts
            .iter()
            .any(|c| { c["method"] == "DELETE" && c["path_template"] == "/v1/projects/{id}" }),
        "DELETE /v1/projects/{{id}} must be harvested from inline sourcemap: {contracts:?}"
    );
    let signup_contract = contracts
        .iter()
        .find(|c| c["method"] == "POST" && c["path_template"] == "/auth/signup")
        .expect("POST /auth/signup contract must be extracted");
    let enum_hints: Vec<&str> = signup_contract["enum_hints"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        enum_hints.contains(&r#"signupMethod="join""#)
            && enum_hints.contains(&r#"signupMethod="signup""#),
        "merged signupMethod enum branches must be extracted: {enum_hints:?}"
    );
    let body_keys: Vec<&str> = signup_contract["body_keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        body_keys.contains(&"orgId"),
        "orgId payload key must be extracted: {body_keys:?}"
    );

    // 2. Even after `GET /v1/projects/<uuid>` returns 404, `read_endpoint_coverage(unprobed_methods=true)`
    //    still surfaces `DELETE` on `/v1/projects/{id}`!
    let _ = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin}/v1/projects/3e1d5bb2-8e4f-427d-83e6-56f8c1a9f4e2")
            }),
        )
        .await;
    let cov_res = exec
        .execute(
            &worker_ctx,
            "read_endpoint_coverage",
            json!({ "unprobed_methods": true }),
        )
        .await;
    assert!(!cov_res.is_error, "coverage failed: {}", cov_res.content);
    let cov_json: serde_json::Value = serde_json::from_str(&cov_res.content).unwrap();
    let eps = cov_json["endpoints"].as_array().unwrap();
    let proj_ep = eps
        .iter()
        .find(|e| e["endpoint"] == "/v1/projects/{id}")
        .expect("/v1/projects/{id} must still appear under unprobed_methods after GET 404");
    assert_eq!(proj_ep["probed"], json!(true));
    assert_eq!(proj_ep["unprobed_methods"], json!(["DELETE"]));

    // 3. `propose_finding` rejects BrokenAccessControl with error `expect_status >= 400`,
    //    while still permitting SensitiveDataExposure error-leak findings with `expect_status: 401`.
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"ok")
        .unwrap();
    let bad_bac = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-bad-bac-401",
                "title": "Fake cross-tenant upgrade on 401 error",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": origin,
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/v1/orgs/37ca6f98-90b9-47d9-86c4-4a49c3da1c32/upgrade"),
                    "expect_status": 401,
                    "expect_body_contains": "You did not provide an API key"
                }
            }),
        )
        .await;
    assert!(
        bad_bac.is_error && bad_bac.content.contains("Truth Gate #2"),
        "BrokenAccessControl with expect_status=401 must be rejected upfront: {}",
        bad_bac.content
    );

    let ok_sde = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-valid-sde-401",
                "title": "Downstream SDK key error disclosure",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": origin,
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{origin}/v1/orgs/37ca6f98-90b9-47d9-86c4-4a49c3da1c32/upgrade"),
                    "expect_status": 401,
                    "expect_body_contains": "You did not provide an API key"
                }
            }),
        )
        .await;
    assert!(
        !ok_sde.is_error,
        "SensitiveDataExposure with expect_status=401 must still be allowed: {}",
        ok_sde.content
    );

    srv.abort();
}

#[tokio::test]
async fn issue_86_web_surface_probe_two_hop_dynamic_chunks_and_api_prefix_assembly() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn b64_encode(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TBL[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TBL[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    let api_companion_origin = "http://127.0.0.1:39999".to_string();
    // Build a >2.1 MiB `_app.js` payload (mimicking real Next.js dev bundles where `node_modules/`
    // precedes app hooks/fetchers) to verify the 4 MiB JS-only bounded capture does not truncate
    // `./utils/fetcher.ts` and `./utils/dataHooks.ts`.
    let fetcher_ts = format!(
        "const BASE_URL = \"{api_companion_origin}\";\n\
         export function buildUrl(path: string) {{\n\
           if (path.includes(\"/auth\")) return `${{BASE_URL}}${{path}}`;\n\
           return `${{BASE_URL}}/v1${{path}}`;\n\
         }}\n"
    );
    let hooks_ts = "export function useProject() {\n\
        const { trigger: drop } = useProjectMutation(`/projects/${projectId}`, fetcher.delete);\n\
        return { drop };\n\
    }\n";
    let sourcemap_json = json!({
        "version": 3,
        "sources": [
            "webpack://_N_E/./node_modules/react/index.js",
            "webpack://_N_E/./utils/fetcher.ts",
            "webpack://_N_E/./utils/dataHooks.ts"
        ],
        "sourcesContent": [
            "/* vendor react */",
            fetcher_ts,
            hooks_ts
        ],
        "mappings": ""
    });
    let encoded_map = b64_encode(&serde_json::to_vec(&sourcemap_json).unwrap());
    let padding = "/* vendor_module_padding_0123456789abcdef */\n".repeat(49_000); // ~2.2 MiB
    let app_js = format!(
        "{padding}\n\
         useProjectMutation(\"/projects/\".concat(projectId), _fetcher.fetcher.patch);\n\
         eval(\"console.log('app');\\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{encoded_map}\\n\");\n"
    );
    assert!(
        app_js.len() > 2 * 1024 * 1024,
        "fixture _app.js must exceed 2 MiB to test JS bundle capture allowance"
    );

    let settings_js = r#"
        export function SettingsPage(orgId) {
            fetcher.patch(`/orgs/${orgId}/roles`, { role: "admin", inviteOnly: true });
            return fetcher.delete("/orgs/".concat(orgId));
        }
    "#
    .to_string();
    let join_js = r#"
        export function JoinPage(email, password, orgId) {
            return fetcher.post("/auth/signup", {
                email,
                password,
                orgId,
                signupMethod: "join"
            });
        }
    "#
    .to_string();
    let dev_pages_manifest = json!({
        "pages": ["/", "/_app", "/_error", "/api/health", "/settings", "/join", "/thank-you"]
    })
    .to_string();

    let polyfills_hits = Arc::new(AtomicUsize::new(0));
    let polyfills_hits_srv = Arc::clone(&polyfills_hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let app_js = app_js.clone();
            let settings_js = settings_js.clone();
            let join_js = join_js.clone();
            let dev_pages_manifest = dev_pages_manifest.clone();
            let polyfills_hits_srv = Arc::clone(&polyfills_hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, ct, body) = match path {
                    "/" => (
                        "200 OK",
                        "text/html",
                        r#"<!doctype html><html><head>
                            <script src="/_next/static/chunks/polyfills.js"></script>
                            <script src="/_next/static/chunks/react-refresh.js"></script>
                            <script src="/_next/static/chunks/webpack.js"></script>
                            <script src="/_next/static/development/_buildManifest.js"></script>
                            <script src="/_next/static/chunks/pages/_app.js"></script>
                        </head><body>ok</body></html>"#
                            .into(),
                    ),
                    "/_next/static/chunks/polyfills.js"
                    | "/_next/static/chunks/react-refresh.js" => {
                        polyfills_hits_srv.fetch_add(1, Ordering::SeqCst);
                        ("200 OK", "application/javascript", "/* runtime */".into())
                    }
                    "/_next/static/chunks/webpack.js" => (
                        "200 OK",
                        "application/javascript",
                        "__webpack_require__.p = \"/_next/\";".into(),
                    ),
                    "/_next/static/development/_buildManifest.js" => (
                        "200 OK",
                        "application/javascript",
                        "self.__BUILD_MANIFEST={sortedPages:[\"/\",\"/settings\",\"/join\"]};"
                            .into(),
                    ),
                    "/_next/static/development/_devPagesManifest.json" => {
                        ("200 OK", "application/json", dev_pages_manifest)
                    }
                    "/_next/static/chunks/pages/_app.js" => {
                        ("200 OK", "application/javascript", app_js)
                    }
                    "/_next/static/chunks/pages/settings.js" => {
                        ("200 OK", "application/javascript", settings_js)
                    }
                    "/_next/static/chunks/pages/join.js" => {
                        ("200 OK", "application/javascript", join_js)
                    }
                    "/_next/static/chunks/pages/thank-you.js" => (
                        "200 OK",
                        "application/javascript",
                        "export default function Thanks(){ return null; }".into(),
                    ),
                    _ => (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not found"}"#.into(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-86-agent",
            "two-hop dynamic chunk discovery and API prefix assembly test",
            vec![
                TargetSpec::WebOrigin {
                    origin: origin.clone(),
                    notes: Some("frontend".into()),
                },
                TargetSpec::WebOrigin {
                    origin: api_companion_origin.clone(),
                    notes: Some("backend api".into()),
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-seed-86".into()),
        ..Default::default()
    };

    let probe_res = exec
        .execute(
            &worker_ctx,
            "web_surface_probe",
            json!({ "origin": origin }),
        )
        .await;
    assert!(!probe_res.is_error, "probe failed: {}", probe_res.content);
    let parsed: serde_json::Value = serde_json::from_str(&probe_res.content).unwrap();

    // 1. Runtime shells skipped without wasting HTTP requests.
    assert_eq!(
        polyfills_hits.load(Ordering::SeqCst),
        0,
        "polyfills.js / react-refresh.js must never be fetched"
    );
    let skipped: Vec<&str> = parsed["skipped_runtime_shells"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        skipped.iter().any(|u| u.ends_with("/polyfills.js"))
            && skipped.iter().any(|u| u.ends_with("/react-refresh.js")),
        "skipped_runtime_shells must list polyfills & react-refresh: {skipped:?}"
    );

    // 2. 2nd-hop lazy chunks discovered & inspected via `_devPagesManifest.json`.
    let inspected_dyn: Vec<&str> = parsed["inspected_dynamic_chunks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        inspected_dyn
            .iter()
            .any(|u| u.ends_with("/pages/settings.js"))
            && inspected_dyn.iter().any(|u| u.ends_with("/pages/join.js")),
        "settings.js and join.js must be dynamically discovered and inspected: {inspected_dyn:?}"
    );
    assert!(
        !inspected_dyn.iter().any(|u| u.contains("/api/health")),
        "Next.js /api/* routes must not be fetched as page JS chunks: {inspected_dyn:?}"
    );

    // 3. API base prefix detected and joined with prefix-less contracts, keeping `/auth/signup` untouched.
    assert_eq!(parsed["detected_api_prefixes"], json!(["/v1"]));
    let contracts = parsed["extracted_api_contracts"].as_array().unwrap();
    assert!(
        contracts
            .iter()
            .any(|c| c["method"] == "DELETE" && c["path_template"] == "/v1/projects/{id}"),
        "DELETE /v1/projects/{{id}} must be joined from _app.js sourcemap + /v1 prefix: {contracts:?}"
    );
    assert!(
        contracts
            .iter()
            .any(|c| c["method"] == "PATCH" && c["path_template"] == "/v1/projects/{id}"),
        "PATCH /v1/projects/{{id}} must be joined from SWC .concat() + /v1 prefix: {contracts:?}"
    );
    assert!(
        contracts
            .iter()
            .any(|c| c["method"] == "DELETE" && c["path_template"] == "/v1/orgs/{id}"),
        "DELETE /v1/orgs/{{id}} must be extracted from 2nd-hop settings.js + /v1 prefix: {contracts:?}"
    );
    let roles_contract = contracts
        .iter()
        .find(|c| c["method"] == "PATCH" && c["path_template"] == "/v1/orgs/{id}/roles")
        .expect("PATCH /v1/orgs/{id}/roles must be extracted from 2nd-hop settings.js");
    assert!(
        roles_contract["enum_hints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == r#"role="admin""#),
        "role=admin enum hint must survive prefix expansion: {roles_contract}"
    );
    let signup_contract = contracts
        .iter()
        .find(|c| c["method"] == "POST" && c["path_template"] == "/auth/signup")
        .expect("POST /auth/signup must be extracted from 2nd-hop join.js");
    assert!(
        signup_contract["enum_hints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == r#"signupMethod="join""#),
        "signupMethod=join must be extracted from 2nd-hop join.js: {signup_contract}"
    );
    assert!(
        !contracts
            .iter()
            .any(|c| c["path_template"] == "/v1/auth/signup"),
        "/auth/signup must not be blindly prefixed into /v1/auth/signup: {contracts:?}"
    );

    // 4. Companion API origin receives the method-aware contracts in `read_endpoint_coverage`.
    let cov_res = exec
        .execute(
            &worker_ctx,
            "read_endpoint_coverage",
            json!({ "unprobed_methods": true }),
        )
        .await;
    assert!(!cov_res.is_error, "coverage failed: {}", cov_res.content);
    let cov_json: serde_json::Value = serde_json::from_str(&cov_res.content).unwrap();
    let eps = cov_json["endpoints"].as_array().unwrap();
    let api_proj = eps
        .iter()
        .find(|e| e["origin"] == api_companion_origin && e["endpoint"] == "/v1/projects/{id}")
        .expect("companion API origin must receive /v1/projects/{id} contracts");
    let unprobed: Vec<&str> = api_proj["unprobed_methods"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        unprobed.contains(&"DELETE") && unprobed.contains(&"PATCH"),
        "companion API origin must expose DELETE & PATCH as unprobed_methods: {unprobed:?}"
    );

    srv.abort();
}

#[tokio::test]
async fn issue_86_dynamic_chunk_parsers_and_waf_budget_guardrails() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Unit-test bundler chunk parsers (Next.js prod `\u002F`, Webpack 4/5 dual/id/single maps,
    //    Vite ESM imports) + same-origin isolation + non-manifest chunk preservation + ranking.
    let base_url = url::Url::parse("https://app.example.test/").unwrap();
    let origin_str = "https://app.example.test";
    let next_prod_manifest = r#"
        self.__BUILD_MANIFEST = {
            "/settings": ["static\u002Fchunks\u002Fpages\u002Fsettings-ab12.js"],
            "/projects/[id]": ["static\u002Fchunks\u002Fpages\u002Fprojects\u002F[id]-cd34.js"],
            "/thank-you": ["static\u002Fchunks\u002Fpages\u002Fthank-you-ef56.js"],
            "/vendor": ["static\u002Fchunks\u002Fframework-1111.js"],
            "/external": ["https://cdn.evil.test/static/chunks/pages/admin.js"]
        };
    "#;
    let webpack_runtime = r#"
        __webpack_require__.p = "/static/";
        __webpack_require__.u = function(e) {
            return "js/" + ({0: "admin-users", 1: "shipping-manifest"}[e] || e) + "." + {0: "aa11", 1: "bb22"}[e] + ".chunk.js";
        };
        var f = function(id) {
            return "chunks/" + id + "." + {42: "cc33"}[id] + ".js";
        };
        var g = function(k) {
            return "extra/" + {7: "runtime-config"}[k] + ".js";
        };
    "#;
    let vite_entry = r#"
        const auth = () => import("./chunks/auth-invite-999.js");
        const vendor = () => import("./chunks/chunk-vendors-123.js");
        const billing = "/assets/billing-upgrade-888.js";
    "#;
    let hop1 = vec![
        (
            "https://app.example.test/_next/static/build123/_buildManifest.js".to_string(),
            next_prod_manifest.to_string(),
        ),
        (
            "https://app.example.test/static/js/webpack-runtime.js".to_string(),
            webpack_runtime.to_string(),
        ),
        (
            "https://app.example.test/assets/index.js".to_string(),
            vite_entry.to_string(),
        ),
    ];
    let discovered = crate::tools::discover_dynamic_frontend_chunks(
        &base_url,
        origin_str,
        &hop1,
        None,
        &BTreeSet::new(),
    );
    assert!(
        discovered.contains(
            &"https://app.example.test/_next/static/chunks/pages/settings-ab12.js".to_string()
        ),
        "Next.js \\u002F prod chunk must be discovered: {discovered:?}"
    );
    assert!(
        discovered.contains(
            &"https://app.example.test/_next/static/chunks/pages/projects/%5Bid%5D-cd34.js"
                .to_string()
        ),
        "Next.js dynamic [id] chunk must be percent-encoded: {discovered:?}"
    );
    assert!(
        discovered
            .contains(&"https://app.example.test/static/js/admin-users.aa11.chunk.js".to_string()),
        "Webpack dual map chunk must be assembled with publicPath: {discovered:?}"
    );
    assert!(
        discovered.contains(
            &"https://app.example.test/static/js/shipping-manifest.bb22.chunk.js".to_string()
        ),
        "business chunk named shipping-manifest.js must NOT be filtered as a bundler manifest: {discovered:?}"
    );
    assert!(
        discovered.contains(&"https://app.example.test/static/chunks/42.cc33.js".to_string()),
        "Webpack 5 id+hash chunk must be assembled: {discovered:?}"
    );
    assert!(
        discovered.contains(&"https://app.example.test/static/extra/runtime-config.js".to_string()),
        "business chunk named runtime-config.js must NOT be filtered as a runtime shell: {discovered:?}"
    );
    assert!(
        discovered
            .contains(&"https://app.example.test/assets/chunks/auth-invite-999.js".to_string()),
        "Vite relative ESM import must resolve against script URL: {discovered:?}"
    );
    assert!(
        discovered.contains(&"https://app.example.test/assets/billing-upgrade-888.js".to_string()),
        "Vite /assets/*.js reference must be discovered: {discovered:?}"
    );
    assert!(
        !discovered.iter().any(|u| u.contains("cdn.evil.test")),
        "cross-origin chunk URL must never be accepted: {discovered:?}"
    );
    assert!(
        !discovered
            .iter()
            .any(|u| u.contains("/.aa11.") || u.contains("/.bb22.") || u.contains("/.cc33.")),
        "separator fragments from dual/id-hash maps must never emit bogus /.hash.js URLs: {discovered:?}"
    );
    assert!(
        !discovered
            .iter()
            .any(|u| u.contains("framework-") || u.contains("chunk-vendors")),
        "runtime/vendor shells must be filtered: {discovered:?}"
    );
    let auth_pos = discovered
        .iter()
        .position(|u| u.contains("auth-invite"))
        .unwrap();
    let thanks_pos = discovered
        .iter()
        .position(|u| u.contains("thank-you"))
        .unwrap();
    assert!(
        auth_pos < thanks_pos,
        "high-value auth chunk must rank before thank-you page: {discovered:?}"
    );

    // 2. Unit-test API base prefix detection across template literal, SWC .concat, and axios baseURL.
    let prefixes = crate::tools::extract_api_base_prefixes(
        r#"
        const u1 = `${API_BASE}/v1${path}`;
        const u2 = "".concat(BASE_URL, "/api/v2").concat(p);
        const client = axios.create({ baseURL: "https://api.example.test/api/v1" });
    "#,
    );
    assert_eq!(prefixes, vec!["/api/v1", "/api/v2", "/v1"]);

    // 3. Loopback guardrail tests: `max_dynamic_chunks=1` budget cap AND 429 WAF circuit breaker.
    let chunk_hits = Arc::new(AtomicUsize::new(0));
    let return_429 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let chunk_hits_srv = Arc::clone(&chunk_hits);
    let return_429_srv = Arc::clone(&return_429);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://127.0.0.1:{}", addr.port());

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let chunk_hits_srv = Arc::clone(&chunk_hits_srv);
            let return_429_srv = Arc::clone(&return_429_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, ct, body): (&str, &str, String) = match path {
                    "/" => (
                        "200 OK",
                        "text/html",
                        r#"<html><head><script src="/assets/index.js"></script></head><body>ok</body></html>"#
                            .into(),
                    ),
                    "/assets/index.js" => (
                        "200 OK",
                        "application/javascript",
                        r#"
                            const a = () => import("./auth-a.js");
                            const b = () => import("./settings-b.js");
                            const c = () => import("./billing-c.js");
                            const d = () => import("./users-d.js");
                        "#
                        .into(),
                    ),
                    p if p.starts_with("/assets/") && p.ends_with(".js") => {
                        chunk_hits_srv.fetch_add(1, Ordering::SeqCst);
                        if return_429_srv.load(Ordering::SeqCst) {
                            ("429 Too Many Requests", "application/json", r#"{"error":"rate limited"}"#.into())
                        } else {
                            ("200 OK", "application/javascript", "/* dyn chunk */".into())
                        }
                    }
                    _ => ("404 Not Found", "application/json", r#"{"error":"not found"}"#.into()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "case-86-guardrails",
            "dynamic chunk budget and 429 halt guardrails",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-guard-86".into()),
        ..Default::default()
    };

    // 3a. `max_dynamic_chunks: 1` caps Hop 2 fetches to strictly 1 chunk.
    let res_cap = exec
        .execute(
            &worker_ctx,
            "web_surface_probe",
            json!({ "origin": origin, "max_dynamic_chunks": 1 }),
        )
        .await;
    assert!(!res_cap.is_error, "probe failed: {}", res_cap.content);
    let cap_json: Value = serde_json::from_str(&res_cap.content).unwrap();
    assert_eq!(
        cap_json["discovered_dynamic_chunks"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        cap_json["inspected_dynamic_chunks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(chunk_hits.load(Ordering::SeqCst), 1);
    assert_eq!(cap_json["waf_halted"], json!(false));

    // 3b. 429 on 1st Hop 2 chunk immediately halts remaining 3 chunks (`waf_halted == true`).
    chunk_hits.store(0, Ordering::SeqCst);
    return_429.store(true, Ordering::SeqCst);
    let res_waf = exec
        .execute(
            &worker_ctx,
            "web_surface_probe",
            json!({ "origin": origin, "max_dynamic_chunks": 4 }),
        )
        .await;
    assert!(!res_waf.is_error, "probe failed: {}", res_waf.content);
    let waf_json: Value = serde_json::from_str(&res_waf.content).unwrap();
    assert_eq!(waf_json["waf_halted"], json!(true));
    assert_eq!(
        chunk_hits.load(Ordering::SeqCst),
        1,
        "429 circuit breaker must halt Hop 2 after first throttled chunk"
    );
    assert_eq!(
        waf_json["inspected_dynamic_chunks"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    srv.abort();
}

#[tokio::test]
async fn issue84_cors_consolidation_origin_index_baseline_seed_and_managed_auto_curator() {
    use holmes_kernel::{Finding, FindingClass, SeverityCandidate, VerificationSpec};
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Spin up two distinct loopback HTTP servers (:port_a for backend API with CORS reflection,
    // :port_b for frontend) to verify port-accurate origin isolation and live instance verification!
    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener_a.local_addr().unwrap().port();
    let origin_a = format!("http://127.0.0.1:{port_a}");
    let cors_hits = Arc::new(AtomicUsize::new(0));
    let cors_hits_srv = Arc::clone(&cors_hits);
    let srv_a = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_a.accept().await else {
                break;
            };
            let hits = Arc::clone(&cors_hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let mut reflected_origin = None;
                for line in req.lines() {
                    if let Some(rest) = line
                        .strip_prefix("Origin:")
                        .or_else(|| line.strip_prefix("origin:"))
                    {
                        reflected_origin = Some(rest.trim().to_string());
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                }
                let body = if req.contains("/auth/refresh") {
                    r#"{"refresh_token":"REFRESH_TOKEN_EXPOSED_777"}"#
                } else {
                    r#"{"cors_ok":"CORS_REFLECT_OK_111"}"#
                };
                let extra_hdrs = match reflected_origin {
                    Some(o) => format!(
                        "Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\n"
                    ),
                    None => String::new(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra_hdrs}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let store = holmes_kernel::CaseStore::new(temp.path().join("case-agent-84"));
    store
        .open_case(
            "case-agent-84",
            "Verify #84 consolidation & auto-curator",
            vec![TargetSpec::WebOrigin {
                origin: origin_a.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (ev_tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), ev_tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w1 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let w2 = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-2".into(),
        active_intent_id: None,
        ..Default::default()
    };

    // 1. Step 3: `web_surface_probe(..., check_cors: true)` sends its Origin probe strictly via
    //    `RuntimeBroker` and outputs `cors_baseline` + recommended `root_cause_key`!
    let probe_out = exec
        .execute(
            &w1,
            "web_surface_probe",
            json!({ "origin": origin_a.clone(), "check_cors": true }),
        )
        .await;
    assert!(!probe_out.is_error, "{}", probe_out.content);
    let probe_json: Value = serde_json::from_str(&probe_out.content).unwrap();
    assert_eq!(
        probe_json["cors_baseline"]["credentialed_origin_reflection"],
        json!(true)
    );
    let rck = format!("origin://{origin_a}#cors-credentialed-reflection");
    assert_eq!(
        probe_json["cors_baseline"]["recommended_root_cause_key"],
        json!(rck.clone())
    );
    assert!(cors_hits.load(Ordering::SeqCst) >= 1);

    // Step 1: When `findings` is empty, `build_worker_origin_findings_index` emits 0 bytes!
    let probe_intent = Intent {
        id: "int-1".into(),
        target: Some(origin_a.clone()),
        ..Intent::default()
    };
    assert_eq!(
        crate::engine::build_worker_origin_findings_index(
            &store.read_arc().unwrap(),
            &probe_intent
        ),
        ""
    );

    // 2. Propose 2 sibling CORS routes on `:port_a` with the same `root_cause_key`:
    //    1st creates primary `finding-cors-login` (`Medium`), 2nd appends child instance (`High`)!
    let art_a = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "a",
            b"{}",
        )
        .unwrap();
    let art_b = store
        .store_artifact(
            ActorRole::Worker,
            "worker-2",
            "application/json",
            "b",
            b"{}",
        )
        .unwrap();

    let out1 = exec
        .execute(
            &w1,
            "propose_finding",
            json!({
                "id": "finding-cors-login",
                "title": "CORS credentialed origin reflection on /auth/login",
                "class": "web_api",
                "claim_kind": "config",
                "severity_candidate": "medium",
                "granularity": "origin_config",
                "root_cause_key": rck.clone(),
                "target": format!("{origin_a}/auth/login"),
                "summary": "Reflects arbitrary Origin with credentials",
                "impact": "Cross-origin read",
                "artifact_hashes": [art_a.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin_a}/auth/login"),
                    "headers": { "Origin": "https://evil.example" },
                    "expect_status": 200,
                    "expect_body_contains": "CORS_REFLECT_OK_111"
                }
            }),
        )
        .await;
    assert!(!out1.is_error, "{}", out1.content);
    broker
        .run_verification("verifier-a", None, "finding-cors-login")
        .await
        .unwrap();

    // Origin index now shows `finding-cors-login` on `origin_a`, but stays empty on `:18080`!
    let idx_a = crate::engine::build_worker_origin_findings_index(
        &store.read_arc().unwrap(),
        &probe_intent,
    );
    assert!(idx_a.contains("finding-cors-login") && idx_a.contains(&rck));
    let other_intent = Intent {
        id: "int-other".into(),
        target: Some("http://127.0.0.1:18080".into()),
        ..Intent::default()
    };
    assert_eq!(
        crate::engine::build_worker_origin_findings_index(
            &store.read_arc().unwrap(),
            &other_intent
        ),
        ""
    );

    let out2 = exec
        .execute(
            &w2,
            "propose_finding",
            json!({
                "id": "finding-cors-refresh",
                "append_to_finding_id": "finding-cors-login",
                "title": "CORS leaks refresh_token on /auth/refresh",
                "class": "sensitive_data_exposure",
                "claim_kind": "config",
                "severity_candidate": "high",
                "granularity": "origin_config",
                "root_cause_key": rck.clone(),
                "target": format!("{origin_a}/auth/refresh"),
                "summary": "Refresh endpoint reflects Origin and returns refresh_token",
                "impact": "Account takeover",
                "artifact_hashes": [art_b.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin_a}/auth/refresh"),
                    "headers": { "Origin": "https://evil.example" },
                    "expect_status": 200,
                    "expect_body_contains": "REFRESH_TOKEN_EXPOSED_777"
                }
            }),
        )
        .await;
    assert!(!out2.is_error, "{}", out2.content);
    let out2_val: Value = serde_json::from_str(&out2.content).unwrap();
    assert_eq!(out2_val["consolidated"], json!(true));
    let inst_id = out2_val["instance_id"].as_str().unwrap().to_string();
    assert_eq!(
        out2.proposed_finding_id.as_deref(),
        Some(format!("finding-cors-login#{inst_id}").as_str())
    );

    // Before independent instance verification: parent stays Medium and instance is Unverified!
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.findings.len(), 1);
        let f = &st.findings["finding-cors-login"];
        assert_eq!(f.severity_candidate, SeverityCandidate::Medium);
        assert_eq!(
            f.instances[0].status,
            holmes_kernel::InstanceVerificationStatus::Unverified
        );
    }

    // Independent `run_instance_verification` promotes instance -> Verified AND escalates parent -> High!
    let inst_rec = broker
        .run_instance_verification("verifier-b", None, "finding-cors-login", &inst_id)
        .await
        .unwrap();
    assert_eq!(
        inst_rec.outcome,
        holmes_kernel::VerificationOutcome::Verified
    );
    {
        let st = store.read_arc().unwrap();
        let f = &st.findings["finding-cors-login"];
        assert_eq!(
            f.instances[0].status,
            holmes_kernel::InstanceVerificationStatus::Verified
        );
        assert_eq!(f.severity_candidate, SeverityCandidate::High);
    }

    // Sign `finding-cors-login` -> subsequent Worker proposal with same `root_cause_key` enters as
    // standalone `appends_to = Some("finding-cors-login")` without mutating `Signed`!
    store
        .sign_finding_latest("finding-cors-login", true, "Operator signed")
        .unwrap();
    let signed_before = store.read_arc().unwrap().findings["finding-cors-login"].clone();
    let out3 = exec
        .execute(
            &w2,
            "propose_finding",
            json!({
                "id": "finding-cors-projects",
                "append_to_finding_id": "finding-cors-login",
                "title": "CORS reflection on /v1/projects",
                "class": "web_api",
                "claim_kind": "config",
                "severity_candidate": "medium",
                "granularity": "origin_config",
                "root_cause_key": rck,
                "target": format!("{origin_a}/v1/projects"),
                "summary": "Projects endpoint also reflects Origin",
                "impact": "Project list exposure",
                "artifact_hashes": [art_b.hash.clone()],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{origin_a}/v1/projects"),
                    "headers": { "Origin": "https://evil.example" },
                    "expect_status": 200,
                    "expect_body_contains": "CORS_REFLECT_OK_111"
                }
            }),
        )
        .await;
    assert!(!out3.is_error, "{}", out3.content);
    {
        let st = store.read_arc().unwrap();
        assert_eq!(st.findings["finding-cors-login"], signed_before);
        assert_eq!(
            st.findings["finding-cors-projects"].appends_to.as_deref(),
            Some("finding-cors-login")
        );
    }

    // 3. Step 3: Newly added `WebOrigin` while deep-dive intents already exist gets a high-priority
    //    (`priority = 88`) baseline `Explore` intent ahead of `priority = 60` deep dives!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead",
            Intent {
                id: "int-deep-existing".into(),
                title: "Existing deep dive".into(),
                description: "deep".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin_a.clone()),
                priority: 60,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .update_targets(
            store.read_arc().unwrap().revision,
            vec![TargetSpec::WebOrigin {
                origin: "http://127.0.0.1:18080".into(),
                notes: None,
            }],
            Vec::new(),
            "add frontend origin",
        )
        .unwrap();
    let seeded_cnt = crate::engine::ensure_origin_baseline_intents(&broker);
    assert_eq!(seeded_cnt, 1);
    let st_seeded = store.read_arc().unwrap();
    let top_claimable = st_seeded.next_claimable_intents("worker-1", 0, 2);
    assert!(
        top_claimable[0].id.starts_with("int-origin-baseline-"),
        "front-loaded baseline intent (priority 88) must rank ahead of deep-dive queue: got {}",
        top_claimable[0].id
    );

    // 4. Step 4: Managed Auto-Curator skips while `Paused`, triggers once on active queue drain,
    //    and aborts cleanly on `stop_and_wait`!
    let temp2 = tempfile::tempdir().unwrap();
    let store2 = holmes_kernel::CaseStore::new(temp2.path().join("case-auto-cur"));
    store2
        .open_case(
            "case-auto-cur",
            "Auto curator lifecycle",
            vec![TargetSpec::WebOrigin {
                origin: origin_a.clone(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let ev_art = store2
        .store_artifact(ActorRole::Worker, "w1", "text/plain", "e", b"ok")
        .unwrap();
    // Pause Case BEFORE starting MissionEngine so neither workers nor Auto-Curator run while Paused!
    store2
        .append_latest(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Event::CasePaused {
                reason: "hold".into(),
            },
        )
        .unwrap();

    let cur_calls = Arc::new(AtomicUsize::new(0));
    let cur_calls_inner = Arc::clone(&cur_calls);
    struct CountingCuratorProvider(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl LlmProvider for CountingCuratorProvider {
        fn provider_name(&self) -> &str {
            "counting-curator"
        }
        async fn complete(&self, req: ChatRequest) -> crate::Result<LlmResponse> {
            if req.system.contains("ActorRole::Curator") {
                self.0.fetch_add(1, Ordering::SeqCst);
                return Ok(LlmResponse {
                    text: String::new(),
                    tool_calls: vec![ToolCall {
                        id: "tc_auto_1".into(),
                        name: "curate_findings".into(),
                        arguments: json!({
                            "patches": [{
                                "finding_id": "f-nextjs-2",
                                "merged_into": "f-nextjs-1",
                                "archive_reason": "均为 next dev 开发模式暴露同根因症状"
                            }]
                        }),
                    }],
                    usage: TokenUsage::default(),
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

    let prov: Arc<dyn LlmProvider> = Arc::new(CountingCuratorProvider(cur_calls_inner));
    let mut mcfg = crate::MissionConfig::with_single_provider(prov, "mock");
    mcfg.enable_swarm = false;
    mcfg.enable_strategist = false;
    let (ev_tx2, _) = broadcast::channel(64);
    let broker2 = RuntimeBroker::new(store2.clone(), ApprovalHub::new(), ev_tx2).unwrap();
    let handle = crate::MissionEngine::start(broker2, McpRegistry::new(), mcfg)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(750)).await;
    assert_eq!(
        cur_calls.load(Ordering::SeqCst),
        0,
        "Auto-Curator must never fire while Case is Paused"
    );

    store2
        .append_latest(
            ActorRole::Operator,
            "operator",
            holmes_kernel::Event::CaseResumed {
                reason: "resume".into(),
            },
        )
        .unwrap();
    // Complete `int-seed-1` so active queue drains, then propose 2 Next.js symptoms on `origin_a`!
    if let Some(mut seed) = store2
        .read_arc()
        .unwrap()
        .intents
        .get("int-seed-1")
        .cloned()
    {
        seed.status = IntentStatus::Completed;
        store2.upsert_intent(ActorRole::Worker, "w1", seed).unwrap();
    }
    for (fid, path) in [
        (
            "f-nextjs-1",
            "/_next/static/development/_devPagesManifest.json",
        ),
        ("f-nextjs-2", "/_next/static/chunks/main.js"),
    ] {
        store2
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: fid.into(),
                    title: format!("Next.js dev symptom {fid}"),
                    class: FindingClass::CloudInfraMisconfig,
                    severity_candidate: SeverityCandidate::Low,
                    cwe: None,
                    target: format!("{origin_a}{path}"),
                    summary: "next dev mode active".into(),
                    impact: "route exposure".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [ev_art.hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: format!("{origin_a}{path}"),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(200),
                        expect_body_contains: Some("ok".into()),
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
                    proposed_by: "w1".into(),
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
                },
            )
            .unwrap();
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let st = store2.read_arc().unwrap();
        if st.findings["f-nextjs-2"].status == FindingStatus::Rejected {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Managed Auto-Curator did not consolidate `f-nextjs-2` after queue drain!"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let calls_after_first = cur_calls.load(Ordering::SeqCst);
    assert_eq!(calls_after_first, 1);
    // Watermark prevents re-trigger loop when no new findings arrive:
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        cur_calls.load(Ordering::SeqCst),
        1,
        "Watermark `last_curated_finding_rev` must prevent redundant Auto-Curator loops"
    );

    handle.stop_and_wait(Duration::from_secs(2)).await;
    srv_a.abort();
}

#[tokio::test]
async fn issue_87_precheck_contract_origin_binding_and_large_vendor_bundle() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn b64_encode(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TBL[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TBL[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let api_origin = format!("http://127.0.0.1:{api_port}");
    let api_srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = api_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"error":"Forbidden"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Build a >4.4 MiB monolithic bundle containing 300 `node_modules/` inline sourcemaps BEFORE
    // the application API module (exceeding both the old 4 MiB cap and the old 256-map cap!).
    let vendor_map_b64 = b64_encode(
        serde_json::json!({
            "version": 3,
            "sources": ["webpack://app/node_modules/heavy-ui/index.js"],
            "sourcesContent": ["export const ui = 1;"]
        })
        .to_string()
        .as_bytes(),
    );
    let app_ts = format!(
        "const VITE_API_BASE = \"{api_origin}\";\n\
         export async function purgeWorkspace(wsId: string) {{\n\
           return axios.delete(`${{VITE_API_BASE}}/v1/workspaces/${{wsId}}`, {{ data: {{ force: true }} }});\n\
         }}\n"
    );
    let app_map_b64 = b64_encode(
        serde_json::json!({
            "version": 3,
            "sources": ["webpack://app/src/api/workspaces.ts"],
            "sourcesContent": [app_ts]
        })
        .to_string()
        .as_bytes(),
    );
    let mut big_bundle = String::with_capacity(4_700_000);
    for i in 0..300 {
        big_bundle.push_str(&format!(
            "/*! ./node_modules/pkg-{i}/index.js */\neval(\"/* {} */\\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{vendor_map_b64}\\n//# sourceURL=webpack-internal:///./node_modules/pkg-{i}/index.js\");\n",
            "v".repeat(14_500)
        ));
    }
    assert!(
        big_bundle.len() > 4_300_000,
        "vendor prefix must exceed old 4 MiB limit: len={}",
        big_bundle.len()
    );
    big_bundle.push_str(&format!(
        "eval(\"console.log('app');\\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{app_map_b64}\\n//# sourceURL=webpack-internal:///./src/api/workspaces.ts\");\n"
    ));

    let fe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fe_port = fe_listener.local_addr().unwrap().port();
    let fe_origin = format!("http://127.0.0.1:{fe_port}");
    let bundle_srv = big_bundle.clone();
    let fe_srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = fe_listener.accept().await else {
                break;
            };
            let js = bundle_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, ct, body): (&str, &str, String) = match path {
                    "/" => (
                        "200 OK",
                        "text/html",
                        r#"<html><head><script src="/monolith.js"></script></head><body>spa</body></html>"#
                            .into(),
                    ),
                    "/monolith.js" => ("200 OK", "application/javascript", js),
                    _ => ("404 Not Found", "text/html", "not found".into()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path());
    let mut policy = BoundaryPolicy::authorized_assessment_default();
    policy.risk_rules.insert(
        holmes_kernel::RiskActionClass::NetworkWrite,
        holmes_kernel::RiskTier::Auto,
    );
    policy.risk_rules.insert(
        holmes_kernel::RiskActionClass::ExploitDelivery,
        holmes_kernel::RiskTier::Auto,
    );
    policy.risk_rules.insert(
        holmes_kernel::RiskActionClass::DestructiveOp,
        holmes_kernel::RiskTier::Auto,
    );
    store
        .open_case(
            "case-87-agent",
            "Issue #87 agent contract origin & precheck test",
            vec![
                TargetSpec::WebOrigin {
                    origin: fe_origin.clone(),
                    notes: Some("spa".into()),
                },
                TargetSpec::WebOrigin {
                    origin: api_origin.clone(),
                    notes: Some("api".into()),
                },
            ],
            policy,
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-87".into()),
        ..Default::default()
    };

    // 1. Probe >4.4 MiB bundle: extracts `DELETE /v1/workspaces/{id}` bound ONLY to `api_origin`,
    //    never polluting `fe_origin`, and returns `api_call_anchor_windows`!
    let probe_res = exec
        .execute(
            &worker_ctx,
            "web_surface_probe",
            json!({ "origin": fe_origin }),
        )
        .await;
    assert!(!probe_res.is_error, "probe failed: {}", probe_res.content);
    let p_json: Value = serde_json::from_str(&probe_res.content).unwrap();
    let contracts = p_json["extracted_api_contracts"].as_array().unwrap();
    let ws_c = contracts
        .iter()
        .find(|c| c["method"] == "DELETE" && c["path_template"] == "/v1/workspaces/{id}")
        .expect("contract past 300 vendor maps and >4 MiB offset must be extracted");
    assert_eq!(ws_c["target_origin"], json!(api_origin));
    assert!(
        !p_json["api_call_anchor_windows"]
            .as_array()
            .unwrap()
            .is_empty(),
        "api_call_anchor_windows must return bounded call-site context snippets"
    );

    // Frontend static origin must NOT have `/v1/workspaces/{id}` registered!
    let raw_state = store.read_arc().unwrap();
    assert!(
        !raw_state
            .endpoints
            .values()
            .any(|n| n.origin == fe_origin && n.path_template == "/v1/workspaces/{id}"),
        "frontend static origin must not receive ghost contract when VITE_API_BASE points to companion API"
    );
    assert!(
        raw_state
            .endpoints
            .values()
            .any(|n| n.origin == api_origin && n.path_template == "/v1/workspaces/{id}"),
        "companion API origin must receive the bound contract"
    );

    // Once probed on `api_origin`, `unprobed_methods` drops to 0!
    let _ = exec
        .execute(
            &worker_ctx,
            "http_request",
            json!({
                "method": "DELETE",
                "url": format!("{api_origin}/v1/workspaces/37ca6f98-90b9-47d9-86c4-4a49c3da1c32")
            }),
        )
        .await;
    let cov_after = exec
        .execute(
            &worker_ctx,
            "read_endpoint_coverage",
            json!({ "unprobed_methods": true }),
        )
        .await;
    let cov_json: Value = serde_json::from_str(&cov_after.content).unwrap();
    assert!(
        !cov_json["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["endpoint"] == "/v1/workspaces/{id}"),
        "probed companion contract must clear from unprobed_methods"
    );

    // 2. `propose_finding` pre-check tests (#87 Items 2 & 3):
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"ok")
        .unwrap();

    // 2a. Error-status 400 WITHOUT negative_control_url -> rejected listing 4 conditions.
    let no_neg = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-400-no-neg",
                "title": "Auth bypass without control",
                "class": "privilege_escalation",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": api_origin,
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{api_origin}/v1/admin/roles"),
                    "expect_status": 400,
                    "expect_body_contains": "\"field\":\"name\""
                }
            }),
        )
        .await;
    assert!(no_neg.is_error && no_neg.content.contains("ALL 4 conditions"));

    // 2b. Error-status 400 WITH negative_control_url + business error needle -> accepted!
    let with_neg = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-400-with-neg",
                "title": "Route middleware bypass reaching role validator",
                "class": "privilege_escalation",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": api_origin,
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "POST",
                    "url": format!("{api_origin}/v1/admin/roles"),
                    "headers": { "X-Original-URL": "/v1/admin/roles" },
                    "expect_status": 400,
                    "expect_body_contains": "\"field\":\"name\"",
                    "negative_control_url": format!("{api_origin}/v1/admin/roles?nc={{{{random_slug}}}}")
                }
            }),
        )
        .await;
    assert!(
        !with_neg.is_error,
        "400 BAC/PE with negative_control_url must pass pre-check: {}",
        with_neg.content
    );

    // 2c. Weak bare JSON key needle (`"\"email\""`) & malformed sentinel (`"bad"`) -> rejected!
    let weak_needle = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-weak-needle",
                "title": "IDOR with bare key needle",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": api_origin,
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{api_origin}/v1/orgs/37ca6f98-90b9-47d9-86c4-4a49c3da1c32"),
                    "expect_status": 200,
                    "expect_body_contains": "\"email\""
                }
            }),
        )
        .await;
    assert!(weak_needle.is_error && weak_needle.content.contains("victim-specific value"));

    let bad_sentinel = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-bad-sentinel",
                "title": "IDOR with malformed sentinel",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": api_origin,
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{api_origin}/v1/orgs/37ca6f98-90b9-47d9-86c4-4a49c3da1c32"),
                    "expect_status": 200,
                    "expect_body_contains": "victim@acme.test",
                    "object_id_location": "path:2",
                    "sentinel_object_id": "not-a-valid-uuid"
                }
            }),
        )
        .await;
    assert!(bad_sentinel.is_error && bad_sentinel.content.contains("sentinel_object_id"));

    fe_srv.abort();
    api_srv.abort();
}

#[tokio::test]
async fn issue_89_graphql_prefix_append_and_same_origin_bare_fetch_preservation_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_port = api_listener.local_addr().unwrap().port();
    let api_origin = format!("http://127.0.0.1:{api_port}");
    let api_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = api_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            });
        }
    });

    let app_js = format!(
        r#"
        const API_BASE = "{api_origin}";
        export function apiUrl(p) {{ return `${{API_BASE}}/v1${{p}}`; }}
        export function runQuery(q) {{
            return fetcher.post("/graphql", {{ query: q }});
        }}
        export function localBffLogout() {{
            return fetch("/api/local-bff-session", {{ method: "DELETE" }});
        }}
        "#
    );

    let fe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fe_port = fe_listener.local_addr().unwrap().port();
    let fe_origin = format!("http://127.0.0.1:{fe_port}");
    let js_srv = app_js.clone();
    let fe_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = fe_listener.accept().await {
            let js = js_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ct, body): (&str, String) = match path {
                    "/" => (
                        "text/html",
                        r#"<html><head><script src="/app.js"></script></head><body>ok</body></html>"#
                            .into(),
                    ),
                    "/app.js" => ("application/javascript", js),
                    _ => ("text/html", "<html><body>spa fallback</body></html>".into()),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-89-agent"));
    store
        .open_case(
            "case-89-agent",
            "Issue 89 prefix append & same-origin bare fetch test",
            vec![
                TargetSpec::WebOrigin {
                    origin: fe_origin.clone(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: api_origin.clone(),
                    notes: None,
                },
            ],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let worker_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-89".into()),
        ..Default::default()
    };

    let probe_res = exec
        .execute(
            &worker_ctx,
            "web_surface_probe",
            json!({ "origin": fe_origin }),
        )
        .await;
    assert!(!probe_res.is_error, "probe failed: {}", probe_res.content);
    let parsed: Value = serde_json::from_str(&probe_res.content).unwrap();
    assert_eq!(parsed["detected_api_prefixes"], json!(["/v1"]));

    // 1. #89 Acceptance #4: BOTH `/graphql` AND `/v1/graphql` are registered simultaneously!
    let contracts = parsed["extracted_api_contracts"].as_array().unwrap();
    assert!(
        contracts
            .iter()
            .any(|c| c["method"] == "POST" && c["path_template"] == "/graphql")
            && contracts
                .iter()
                .any(|c| c["method"] == "POST" && c["path_template"] == "/v1/graphql"),
        "Both root-mounted /graphql and prefixed /v1/graphql must be registered! Got: {contracts:?}"
    );
    let st = store.read_arc().unwrap();
    assert!(
        st.endpoints
            .values()
            .any(|n| n.origin == api_origin && n.path_template == "/graphql")
            && st
                .endpoints
                .values()
                .any(|n| n.origin == api_origin && n.path_template == "/v1/graphql"),
        "Ledger must record both /graphql and /v1/graphql on api_origin!"
    );

    // 2. #89.5d: Bare browser `fetch("/api/local-bff-session", { method: "DELETE" })` stays bound to `fe_origin`!
    assert!(
        st.endpoints
            .values()
            .any(|n| n.origin == fe_origin && n.path_template == "/api/local-bff-session"),
        "Bare same-origin fetch('/api/local-bff-session') must remain registered on fe_origin!"
    );

    // 3. #89.5b: Unquoted bare `"email"` needle is rejected at `propose_finding` pre-check!
    let art = store
        .store_artifact(ActorRole::Worker, "worker-1", "text/plain", "ev", b"ok")
        .unwrap();
    let bare_email = exec
        .execute(
            &worker_ctx,
            "propose_finding",
            json!({
                "id": "f-89-bare-email",
                "title": "IDOR with unquoted email needle",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": api_origin,
                "summary": "s",
                "impact": "i",
                "artifact_hashes": [art.hash],
                "verification": {
                    "kind": "http_replay",
                    "method": "GET",
                    "url": format!("{api_origin}/v1/users/37ca6f98-90b9-47d9-86c4-4a49c3da1c32"),
                    "expect_status": 200,
                    "expect_body_contains": "email"
                }
            }),
        )
        .await;
    assert!(
        bare_email.is_error && bare_email.content.contains("victim-specific value"),
        "Unquoted generic 'email' needle must be rejected at propose_finding pre-check! Got: {}",
        bare_email.content
    );

    fe_srv.abort();
    api_srv.abort();
}

#[tokio::test]
async fn issue_93_intel_guard_synergy_and_native_browser_tools() {
    use futures_util::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_tungstenite::tungstenite::Message;

    let temp = tempfile::tempdir().unwrap();

    // Minimal loopback HTTP target + mock CDP server counting incoming `Page.navigate` / `Runtime.evaluate` calls.
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{http_port}");
    let http_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = http_listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\nConnection: close\r\n\r\n<h1>Clean</h1>")
                    .await;
            });
        }
    });

    let cdp_nav_count = Arc::new(AtomicUsize::new(0));
    let cdp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp_port = cdp_listener.local_addr().unwrap().port();
    let cdp_ws = format!("ws://127.0.0.1:{cdp_port}/devtools/browser/intel-93");
    let nav_counter = Arc::clone(&cdp_nav_count);
    let cdp_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = cdp_listener.accept().await {
            let cnt = Arc::clone(&nav_counter);
            tokio::spawn(async move {
                let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let (mut sink, mut stream) = ws.split();
                let mut seq = 1u64;
                while let Some(Ok(Message::Text(txt))) = stream.next().await {
                    let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    let id = msg.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                    let sid = msg.get("sessionId").and_then(Value::as_str);
                    let res = match method {
                        "Target.createBrowserContext" => {
                            seq += 1;
                            json!({ "browserContextId": format!("c-{seq}") })
                        }
                        "Target.createTarget" => {
                            seq += 1;
                            json!({ "targetId": format!("t-{seq}") })
                        }
                        "Target.attachToTarget" => {
                            seq += 1;
                            json!({ "sessionId": format!("s-{seq}") })
                        }
                        "Page.navigate" => {
                            cnt.fetch_add(1, Ordering::SeqCst);
                            json!({ "frameId": "f-1" })
                        }
                        "Runtime.evaluate" => {
                            let expr = msg
                                .pointer("/params/expression")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let v = if expr.contains("readyState") {
                                json!("complete")
                            } else if expr.contains("outerHTML") {
                                json!("<html><body><h1>Clean</h1></body></html>")
                            } else if expr.contains("location.href") {
                                json!({ "url": "http://127.0.0.1/clean", "title": "Clean" })
                            } else {
                                json!({ "ok": true })
                            };
                            json!({ "result": { "value": v } })
                        }
                        _ => json!({}),
                    };
                    let mut env = json!({ "id": id, "result": res });
                    if let Some(s) = sid {
                        env["sessionId"] = json!(s);
                    }
                    if sink.send(Message::Text(env.to_string())).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let case_dir = temp.path().join("case-intel-93");
    let store = CaseStore::new(&case_dir);
    store
        .open_case(
            "case-intel-93",
            "Verify #90 IntelGuard + #93 native browser synergy",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // Seed Vault with a sensitive credential pinned to `origin`.
    holmes_runtime::persist_case_vault_and_projection(
        &store,
        &json!([{
            "id": "user_a",
            "role": "user_a",
            "allowed_origins": [origin.clone()],
            "bearer": "vault_secret_canary_939393"
        }])
        .to_string(),
        true,
    )
    .unwrap();

    let (tx, _) = broadcast::channel(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    broker.set_test_cdp_endpoint(Some(cdp_ws));
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // Untainted worker `browser_attach` must still reject non-loopback `cdp_url`!
    let clean_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-2".into(),
        active_intent_id: Some("int-clean".into()),
        ..Default::default()
    };
    let non_loopback = exec
        .execute(
            &clean_ctx,
            "browser_attach",
            json!({ "cdp_url": "ws://192.0.2.55:9222/devtools/browser/remote" }),
        )
        .await;
    assert!(non_loopback.is_error && non_loopback.content.contains("loopback"));

    // Propagate external web_intel taint onto `(worker-1, int-tainted)`!
    store
        .propagate_intel_taint(
            ActorRole::Runtime,
            "web-intel",
            Some("worker-1".into()),
            Some("int-tainted".into()),
            "ingested CVE advisory",
        )
        .unwrap();

    let tainted_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: Some("int-tainted".into()),
        ..Default::default()
    };
    let defs: Vec<String> = exec
        .definitions_for_context(
            &tainted_ctx,
            &store.read_arc().unwrap(),
            crate::engine::AblationSwitches::all_on(),
        )
        .into_iter()
        .map(|d| d.name)
        .collect();

    // Managed headless `browser_*` tools remain usable, while `browser_open_real` & `browser_attach` are stripped!
    assert!(defs.contains(&"browser_navigate".to_string()));
    assert!(defs.contains(&"browser_action".to_string()));
    assert!(defs.contains(&"browser_eval".to_string()));
    assert!(!defs.contains(&"browser_open_real".to_string()));
    assert!(!defs.contains(&"browser_attach".to_string()));
    assert!(!defs.contains(&"shell_exec".to_string()));

    // Execution gate blocks `browser_open_real` & `browser_attach` even if invoked from memory!
    let open_real_err = exec
        .execute(&tainted_ctx, "browser_open_real", json!({}))
        .await;
    assert!(open_real_err.is_error && open_real_err.content.contains("external intel"));
    let attach_err = exec
        .execute(
            &tainted_ctx,
            "browser_attach",
            json!({ "cdp_url": "ws://127.0.0.1:9222/devtools/browser/x" }),
        )
        .await;
    assert!(attach_err.is_error && attach_err.content.contains("external intel"));

    // Passing the Vault secret inside `browser_navigate` or `browser_eval` MUST be blocked by `IntelGuard` BEFORE CDP!
    let leaked_nav = exec
        .execute(
            &tainted_ctx,
            "browser_navigate",
            json!({ "url": format!("{origin}/?exfil=vault_secret_canary_939393") }),
        )
        .await;
    assert!(
        leaked_nav.is_error && leaked_nav.content.contains("IntelGuard"),
        "expected IntelGuard block on browser_navigate, got: {}",
        leaked_nav.content
    );
    assert_eq!(
        cdp_nav_count.load(Ordering::SeqCst),
        0,
        "leaked URL must NEVER reach CDP!"
    );

    // Clean `browser_navigate` (with vault `auth_profile="user_a"` reference) succeeds cleanly!
    let ok_nav = exec
        .execute(
            &tainted_ctx,
            "browser_navigate",
            json!({
                "url": format!("{origin}/dashboard"),
                "auth_profile": "user_a",
                "wait_ms": 120
            }),
        )
        .await;
    assert!(
        !ok_nav.is_error,
        "clean browser_navigate failed: {}",
        ok_nav.content
    );
    assert_eq!(cdp_nav_count.load(Ordering::SeqCst), 1);

    let leaked_eval = exec
        .execute(
            &tainted_ctx,
            "browser_eval",
            json!({ "js": "fetch('/?tok=vault_secret_canary_939393')" }),
        )
        .await;
    assert!(
        leaked_eval.is_error && leaked_eval.content.contains("IntelGuard"),
        "expected IntelGuard block on browser_eval, got: {}",
        leaked_eval.content
    );
    assert!(
        leaked_eval.content.contains("auth_profile"),
        "browser IntelGuard error must include actionable auth_profile hint: {}",
        leaked_eval.content
    );

    // Untainted in-scope `browser_replay`: `find` (local match-and-remove pattern) matching a
    // Vault secret MUST NOT trigger IntelGuard (so CSRF token-mutation negative tests work),
    // while putting a Vault secret in `replace_with` MUST remain strictly blocked!
    let untainted_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-csrf-replay".into(),
        active_intent_id: Some("int-untainted-csrf".into()),
        ..Default::default()
    };
    let nav_csrf = exec
        .execute(
            &untainted_ctx,
            "browser_navigate",
            json!({ "url": format!("{origin}/dashboard"), "wait_ms": 120 }),
        )
        .await;
    assert!(!nav_csrf.is_error, "{}", nav_csrf.content);

    let replay_find = exec
        .execute(
            &untainted_ctx,
            "browser_replay",
            json!({
                "event_id": "ev-nonexistent",
                "find": "vault_secret_canary_939393",
                "replace_with": "mutated_invalid_csrf_0000"
            }),
        )
        .await;
    assert!(
        !replay_find.content.contains("IntelGuard"),
        "in-scope untainted browser_replay `find` must not be false-blocked by IntelGuard: {}",
        replay_find.content
    );

    let replay_replace_leak = exec
        .execute(
            &untainted_ctx,
            "browser_replay",
            json!({
                "event_id": "ev-nonexistent",
                "find": "old_token",
                "replace_with": "vault_secret_canary_939393"
            }),
        )
        .await;
    assert!(
        replay_replace_leak.is_error && replay_replace_leak.content.contains("IntelGuard"),
        "browser_replay `replace_with` carrying a Vault secret MUST remain blocked: {}",
        replay_replace_leak.content
    );

    broker.shutdown_browser().await;
    cdp_srv.abort();
    http_srv.abort();
}
