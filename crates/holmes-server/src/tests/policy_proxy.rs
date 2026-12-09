use holmes_agent::McpServerConfig;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::common::raw_http_status;
use crate::{AppState, build_router};

#[tokio::test]
async fn dns_rebinding_non_loopback_and_wrong_port_hosts_are_rejected_with_403() {
    let temp = tempfile::tempdir().unwrap();
    let token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token)
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    assert_eq!(
        raw_http_status(addr, &format!("evil.attacker:{}", addr.port())).await,
        403
    );
    assert_eq!(raw_http_status(addr, "127.0.0.1:1").await, 403);
    assert_eq!(
        raw_http_status(addr, &format!("localhost:{}", addr.port())).await,
        200
    );
    assert_eq!(
        raw_http_status(addr, &format!("[::1]:{}", addr.port())).await,
        200
    );

    server.abort();
}

#[tokio::test]
async fn save_provider_preserves_secret_on_blank_or_masked_update_and_mcp_persists() {
    let temp = tempfile::tempdir().unwrap();
    let token = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Initial save with real secret.
    assert_eq!(
        client
            .post(format!("{base}/api/settings/providers"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "glm",
                "name": "BigModel",
                "kind": "open_ai_compatible",
                "base_url": "https://open.bigmodel.cn/api/paas/v4",
                "api_key": "sk-super-secret-value-9999",
                "default_model": "glm-4.5",
                "fast_model": "glm-4-air"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let masked_key: String = client
        .get(format!("{base}/api/settings/providers"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["providers"][0]["api_key"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Update model with blank api_key -> original secret preserved on disk.
    assert_eq!(
        client
            .post(format!("{base}/api/settings/providers"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "glm",
                "name": "BigModel",
                "kind": "open_ai_compatible",
                "base_url": "https://open.bigmodel.cn/api/paas/v4",
                "api_key": "",
                "default_model": "glm-4.6",
                "fast_model": "glm-4-air"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let disk: Value = serde_json::from_slice(
        &std::fs::read(temp.path().join("platform/providers.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(disk[0]["default_model"], "glm-4.6");
    assert_eq!(disk[0]["api_key"], "sk-super-secret-value-9999");

    // 3. Update model echoing back masked api_key -> original secret STILL preserved.
    assert_eq!(
        client
            .post(format!("{base}/api/settings/providers"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "glm",
                "name": "BigModel",
                "kind": "open_ai_compatible",
                "base_url": "https://open.bigmodel.cn/api/paas/v4",
                "api_key": masked_key,
                "default_model": "glm-4.7",
                "fast_model": "glm-4-air"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let disk2: Value = serde_json::from_slice(
        &std::fs::read(temp.path().join("platform/providers.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(disk2[0]["default_model"], "glm-4.7");
    assert_eq!(disk2[0]["api_key"], "sk-super-secret-value-9999");

    // 4. Persisted MCP config survives restart & keeps 0o600 permissions on Unix.
    state
        .save_mcp_configs_disk(&[McpServerConfig {
            name: "droid-asc".into(),
            command: "python3".into(),
            args: vec!["server.py".into()],
            env: Default::default(),
            enabled: true,
            disabled: false,
        }])
        .unwrap();
    let mcp_path = temp.path().join("platform/mcp.json");
    assert!(mcp_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&mcp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let reloaded = AppState::new(temp.path(), token).unwrap();
    let loaded_mcps = reloaded.mcp_configs.lock().await;
    assert_eq!(loaded_mcps.len(), 1);
    assert_eq!(loaded_mcps[0].name, "droid-asc");

    server.abort();
}

#[tokio::test]
async fn bans_api_is_operator_only_and_wired_into_the_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Loopback target that counts what actually reaches it.
    let tgt = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tgt_port = tgt.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_srv = std::sync::Arc::clone(&hits);
    let tgt_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tgt.accept().await else {
                break;
            };
            let h = std::sync::Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                        break;
                    }
                }
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let origin = format!("http://127.0.0.1:{tgt_port}");
    let banned_url = format!("{origin}/sso/sendSms");
    let replay = |url: String| json!({ "method": "GET", "url": url });

    let created = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-bans-api",
            "objective": "o",
            "targets": [{ "kind": "web_origin", "origin": origin, "notes": null }],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let case_url = format!("{base}/api/cases/case-bans-api");

    // Control: the operator's repeater reaches the target before any ban.
    let ok = client
        .post(format!("{case_url}/http"))
        .bearer_auth(&token)
        .json(&replay(banned_url.clone()))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    let seen_before = hits.load(std::sync::atomic::Ordering::SeqCst);

    // The ban API needs the operator token and a well-formed path.
    let anon = client
        .post(format!("{case_url}/bans"))
        .json(&json!({ "path_pattern": "/sso/sendSms" }))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status().as_u16(), 401);
    let bad = client
        .post(format!("{case_url}/bans"))
        .bearer_auth(&token)
        .json(&json!({ "path_pattern": "sso/sendSms" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400);

    // Add: the rule is normalized and stamped `api`.
    let added = client
        .post(format!("{case_url}/bans"))
        .bearer_auth(&token)
        .json(&json!({ "path_pattern": "/SSO/SendSms/", "reason": "stop SMS" }))
        .send()
        .await
        .unwrap();
    assert_eq!(added.status().as_u16(), 200);
    let added: Value = added.json().await.unwrap();
    assert_eq!(added["rule"]["path_pattern"], "/sso/sendsms");
    assert_eq!(added["rule"]["source"], "api");

    // ... and it binds the operator's own repeater: refused, nothing reaches the target.
    let refused = client
        .post(format!("{case_url}/http"))
        .bearer_auth(&token)
        .json(&replay(banned_url.clone()))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 409);
    let body: Value = refused.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap().contains("operator ban"),
        "{body}"
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), seen_before);

    // A ban typed into the chat is registered immediately, without waiting for a Lead turn.
    let chat = client
        .post(format!("{case_url}/chat"))
        .bearer_auth(&token)
        .json(&json!({ "content": "继续测 /api/orders，但不要碰 /api/orders/detail" }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat.status().as_u16(), 200);
    let case: Value = client
        .get(&case_url)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rules = case["state"]["policy"]["deny_rules"].as_array().unwrap();
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(rules[0]["source"], "api");
    let holds = case["state"]["policy"]["pending_chat_holds"]
        .as_array()
        .unwrap();
    assert_eq!(holds.len(), 1, "{holds:?}");
    assert!(
        holds
            .iter()
            .any(|h| h["path_pattern"] == "/api/orders/detail" && h["active"] == true),
        "{holds:?}"
    );
    assert!(
        !holds.iter().any(|h| h["path_pattern"] == "/api/orders"),
        "the clause without a negation cue is not held"
    );
    let held_replay = client
        .post(format!("{case_url}/http"))
        .bearer_auth(&token)
        .json(&replay(format!(
            "http://127.0.0.1:{tgt_port}/api/orders/detail"
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(held_replay.status().as_u16(), 409);

    // Lift: the rule stays as inactive history and access is restored.
    let rule_id = added["rule"]["id"].as_str().unwrap().to_string();
    let lifted = client
        .delete(format!("{case_url}/bans/{rule_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(lifted.status().as_u16(), 200);
    let again = client
        .delete(format!("{case_url}/bans/{rule_id}"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(again.status().as_u16(), 409, "a ban cannot be lifted twice");
    let ok = client
        .post(format!("{case_url}/http"))
        .bearer_auth(&token)
        .json(&replay(banned_url))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status().as_u16(), 200);
    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        seen_before + 1
    );
    let case: Value = client
        .get(&case_url)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lifted_rule = case["state"]["policy"]["deny_rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == rule_id)
        .cloned()
        .unwrap();
    assert_eq!(lifted_rule["active"], false);

    server.abort();
    tgt_srv.abort();
}

#[tokio::test]
async fn program_routes_reject_dot_traversal_and_host_scoped_bans_stay_distinct() {
    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Seed a real program and verify `%2e%2e` / `.` cannot touch `<root>/platform/`.
    let created_prog = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "acme-src",
            "name": "Acme SRC",
            "description": "test",
            "targets": [{ "kind": "web_origin", "origin": "https://app.acme.com.au", "notes": null }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_prog.status().as_u16(), 201);

    // Send raw un-normalized HTTP paths over TCP (like `curl --path-as-is`) so `%2e%2e`
    // reaches the server route directly instead of being collapsed by client URL parsing.
    for encoded in ["%2e%2e", "%2e", ".hidden"] {
        let mut raw_sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let raw_req = format!(
            "DELETE /api/programs/{encoded}?delete_cases=true HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        raw_sock.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        raw_sock.read_to_end(&mut resp_buf).await.unwrap();
        let status_line = String::from_utf8_lossy(&resp_buf)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        assert!(
            status_line.starts_with("HTTP/1.1 400"),
            "DELETE accepted '{encoded}': {status_line}"
        );
    }
    assert!(
        temp.path()
            .join("platform/programs/acme-src/program.json")
            .is_file()
    );

    // Host-scoped `/*` bans get distinct rule IDs instead of colliding on `ban-`.
    let created_case = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-host-bans",
            "objective": "o",
            "targets": [
                { "kind": "web_origin", "origin": "https://a.acme.com.au", "notes": null },
                { "kind": "web_origin", "origin": "https://b.acme.com.au", "notes": null }
            ],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_case.status().as_u16(), 201);

    let b1: Value = client
        .post(format!("{base}/api/cases/case-host-bans/bans"))
        .bearer_auth(&token)
        .json(&json!({ "host": "a.acme.com.au", "path_pattern": "/*" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let b2: Value = client
        .post(format!("{base}/api/cases/case-host-bans/bans"))
        .bearer_auth(&token)
        .json(&json!({ "host": "b.acme.com.au", "path_pattern": "/*" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(b1["rule"]["id"], b2["rule"]["id"]);

    server.abort();
}

/// `#90` acceptance matrix item 7 (provider registration) plus the policy API: a program
/// carries a default web-intel policy, Cases inherit or override it, an existing Case can be
/// opted in later, and every setting survives a restart through the ledger.
#[tokio::test]
async fn issue_90_search_provider_appends_at_end_and_web_intel_policy_round_trips() {
    use crate::CaseStore;
    use holmes_agent::{ProviderConfig, ProviderKind, WebIntelBackendKind};

    let entry = crate::xai_search_provider("xai-key".into(), None, None);
    assert_eq!(entry.id, "xai");
    assert_eq!(entry.default_model, "grok-4.7");
    assert_eq!(entry.base_url, "https://api.x.ai/v1");
    assert_eq!(entry.kind, ProviderKind::OpenAiCompatible);
    assert_eq!(entry.web_intel, Some(WebIntelBackendKind::XaiResponses));
    let custom = crate::xai_search_provider(
        "k".into(),
        Some("grok-custom".into()),
        Some("https://llm-gateway.example/v1".into()),
    );
    assert_eq!(custom.default_model, "grok-custom");
    assert_eq!(custom.base_url, "https://llm-gateway.example/v1");

    // Appended last, never twice, and the main (first) provider is never displaced.
    let main = |id: &str| ProviderConfig {
        id: id.into(),
        name: id.into(),
        kind: ProviderKind::OpenAiCompatible,
        base_url: "http://127.0.0.1:9/v1".into(),
        api_key: String::new(),
        default_model: "m".into(),
        fast_model: None,
        web_intel: None,
        max_output_tokens: None,
        max_concurrency: None,
        headers: Default::default(),
    };
    let ids = |providers: &[ProviderConfig]| -> Vec<String> {
        providers.iter().map(|p| p.id.clone()).collect()
    };
    let mut providers = vec![main("openai"), main("bigmodel")];
    crate::append_search_provider(&mut providers, Some(entry.clone()));
    assert_eq!(ids(&providers), vec!["openai", "bigmodel", "xai"]);
    crate::append_search_provider(&mut providers, Some(entry.clone()));
    assert_eq!(ids(&providers), vec!["openai", "bigmodel", "xai"]);
    crate::append_search_provider(&mut providers, None);
    assert_eq!(providers.len(), 3);
    let mut saved = vec![ProviderConfig {
        web_intel: None,
        ..entry.clone()
    }];
    crate::append_search_provider(&mut saved, Some(entry));
    assert_eq!(saved.len(), 1);
    assert_eq!(
        saved[0].web_intel, None,
        "an operator-saved entry is left as saved"
    );

    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let post_case = |case_id: &str, extra: Value| {
        let mut body = json!({
            "case_id": case_id,
            "objective": "#90 web intel policy fixture",
            "targets": [{ "kind": "web_origin", "origin": "https://app.acme-bank.test" }]
        });
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&body)
            .send()
    };

    // 1. Program-level default; Cases inherit it, override it, or stay closed without one.
    let prog_res = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "acme-intel",
            "name": "Acme intel program",
            "targets": [{ "kind": "web_origin", "origin": "https://app.acme-bank.test" }],
            "web_intel": {
                "enabled": true,
                "max_searches_per_case": 7,
                "fetch_allowed_hosts": ["nvd.nist.gov", "github.com"]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        prog_res.status().as_u16(),
        201,
        "{}",
        prog_res.text().await.unwrap()
    );
    let prog_snap: Value = client
        .get(format!("{base}/api/programs/acme-intel"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prog_snap["program"]["web_intel"]["enabled"], json!(true));
    assert_eq!(
        prog_snap["program"]["web_intel"]["max_searches_per_case"],
        json!(7)
    );

    let inherited = post_case("acme-intel-a", json!({ "program_id": "acme-intel" }))
        .await
        .unwrap();
    assert_eq!(
        inherited.status().as_u16(),
        201,
        "{}",
        inherited.text().await.unwrap()
    );
    let policy = CaseStore::new(temp.path().join("acme-intel-a"))
        .read_arc()
        .unwrap()
        .policy
        .clone();
    assert!(policy.web_intel.enabled);
    assert_eq!(policy.web_intel.max_searches_per_case, 7);
    assert_eq!(
        policy.web_intel.fetch_allowed_hosts,
        vec!["nvd.nist.gov", "github.com"]
    );
    assert!(!policy.web_intel.allow_local_exec_after_intel);

    let overridden = post_case(
        "acme-intel-b",
        json!({ "program_id": "acme-intel", "web_intel": { "enabled": false } }),
    )
    .await
    .unwrap();
    assert_eq!(overridden.status().as_u16(), 201);
    let policy = CaseStore::new(temp.path().join("acme-intel-b"))
        .read_arc()
        .unwrap()
        .policy
        .clone();
    assert!(!policy.web_intel.enabled);
    assert_eq!(
        policy.web_intel.max_searches_per_case, 32,
        "an override is a whole policy"
    );

    let unlinked = post_case("acme-intel-c", json!({})).await.unwrap();
    assert_eq!(unlinked.status().as_u16(), 201);
    let policy = CaseStore::new(temp.path().join("acme-intel-c"))
        .read_arc()
        .unwrap()
        .policy
        .clone();
    assert!(!policy.web_intel.enabled, "opt-in: closed by default");

    let invalid = post_case(
        "acme-intel-bad",
        json!({ "web_intel": { "allowed_domains": ["not a domain"] } }),
    )
    .await
    .unwrap();
    assert_eq!(
        invalid.status().as_u16(),
        400,
        "{}",
        invalid.text().await.unwrap()
    );

    // 2. An existing Case can be opted in later; the patch round-trips the whole policy.
    let before: Value = client
        .get(format!("{base}/api/cases/acme-intel-c"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        before["state"]["policy"]["web_intel"]["enabled"],
        json!(false)
    );
    let mut policy = before["state"]["policy"].clone();
    policy["web_intel"] = json!({
        "enabled": true,
        "enable_x_search": true,
        "search_model": "grok-4.7",
        "allowed_domains": ["nvd.nist.gov", "github.com"],
        "excluded_domains": [],
        "fetch_allowed_hosts": ["nvd.nist.gov", "github.com", "osv.dev"],
        "max_searches_per_case": 12,
        "max_fetches_per_case": 20
    });
    let patched = client
        .patch(format!("{base}/api/cases/acme-intel-c/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": before["state"]["revision"],
            "policy": policy,
            "reason": "#90: enable web intel on an existing Case"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        patched.status().as_u16(),
        200,
        "{}",
        patched.text().await.unwrap()
    );
    let after: Value = client
        .get(format!("{base}/api/cases/acme-intel-c"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for (key, expected) in policy["web_intel"].as_object().unwrap() {
        assert_eq!(
            after["state"]["policy"]["web_intel"][key], *expected,
            "{key}"
        );
    }
    // The two risk-acceptance switches stay closed unless the Operator names them.
    assert_eq!(
        after["state"]["policy"]["web_intel"]["allow_local_exec_after_intel"],
        json!(false)
    );
    assert_eq!(
        after["state"]["policy"]["web_intel"]["allow_auto_write_after_intel"],
        json!(false)
    );
    assert_eq!(
        after["state"]["policy"]["osint_allowed_hosts"],
        before["state"]["policy"]["osint_allowed_hosts"],
        "the rest of the policy is untouched"
    );

    // 3. A malformed policy is refused at the patch endpoint too.
    let mut bad = policy.clone();
    bad["web_intel"]["fetch_allowed_hosts"] =
        json!((0..101).map(|i| format!("h{i}.test")).collect::<Vec<_>>());
    let rejected = client
        .patch(format!("{base}/api/cases/acme-intel-c/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": after["state"]["revision"],
            "policy": bad,
            "reason": "#90: invalid"
        }))
        .send()
        .await
        .unwrap();
    assert_ne!(rejected.status().as_u16(), 200);

    // 4. The program's display name is ledger state too (`#90` leak guard): recorded when a
    //    Case is created under the program, extended on a rename (the old name stays refused),
    //    and filled in by the sync for a Case written before the name was recorded.
    let names = |case_id: &str| -> Vec<String> {
        CaseStore::new(temp.path().join(case_id))
            .read_arc()
            .unwrap()
            .program_names
            .iter()
            .cloned()
            .collect()
    };
    assert_eq!(names("acme-intel-a"), ["Acme intel program".to_string()]);
    assert_eq!(
        names("acme-intel-c"),
        ["acme-bank.test".to_string()],
        "a Case opened without a program carries the derived program's name"
    );
    let renamed = client
        .patch(format!("{base}/api/programs/acme-intel"))
        .bearer_auth(&token)
        .json(&json!({
            "name": "Acme intel program 2027",
            "targets": [{ "kind": "web_origin", "origin": "https://app.acme-bank.test" }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        renamed.status().as_u16(),
        200,
        "{}",
        renamed.text().await.unwrap()
    );
    for case_id in ["acme-intel-a", "acme-intel-b"] {
        assert_eq!(
            names(case_id),
            [
                "Acme intel program".to_string(),
                "Acme intel program 2027".to_string()
            ],
            "{case_id}"
        );
    }
    CaseStore::new(temp.path().join("acme-intel-legacy"))
        .open_case_in_program(
            "acme-intel-legacy",
            "legacy",
            vec![holmes_kernel::TargetSpec::WebOrigin {
                origin: "https://legacy.acme-bank.test".into(),
                notes: None,
            }],
            holmes_kernel::BoundaryPolicy::default(),
            Some("acme-intel".into()),
            None,
            Vec::new(),
        )
        .unwrap();
    assert!(names("acme-intel-legacy").is_empty());

    // 5. Everything above survives a restart: it is all ledger state, and the startup sync
    //    brings the older Case up to date.
    server.abort();
    let _ = AppState::new(temp.path(), token.clone()).unwrap();
    assert_eq!(
        names("acme-intel-legacy"),
        ["Acme intel program 2027".to_string()]
    );
    let reopened = CaseStore::new(temp.path().join("acme-intel-c"))
        .read_arc()
        .unwrap();
    assert_eq!(
        serde_json::to_value(&reopened.policy.web_intel).unwrap(),
        after["state"]["policy"]["web_intel"]
    );
    let fresh = CaseStore::new(temp.path().join("acme-intel-a"))
        .read_arc()
        .unwrap();
    assert!(fresh.policy.web_intel.enabled);
}

#[tokio::test]
async fn issue_90_save_provider_preserves_or_updates_web_intel_capability() {
    use holmes_agent::WebIntelBackendKind;

    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    {
        let mut list = state.providers.lock().await;
        list.push(crate::xai_search_provider(
            "xai-secret-key".into(),
            None,
            None,
        ));
    }
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Editing an existing provider without sending `web_intel` preserves its capability.
    let res = client
        .post(format!("{base}/api/settings/providers"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "xai",
            "name": "xAI Grok Edited",
            "kind": "open_ai_compatible",
            "base_url": "https://api.x.ai/v1",
            "api_key": "",
            "default_model": "grok-4.7-fast"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    {
        let list = state.providers.lock().await;
        let xai = list.iter().find(|p| p.id == "xai").unwrap();
        assert_eq!(xai.api_key, "xai-secret-key");
        assert_eq!(xai.default_model, "grok-4.7-fast");
        assert_eq!(xai.web_intel, Some(WebIntelBackendKind::XaiResponses));
    }

    // 2. Explicitly configuring `openai_responses` or clearing with `null` takes effect.
    let res = client
        .post(format!("{base}/api/settings/providers?create=1"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "openai-search",
            "name": "OpenAI Search",
            "kind": "open_ai_compatible",
            "base_url": "https://api.openai.com/v1",
            "api_key": "sk-openai",
            "default_model": "gpt-4.1",
            "web_intel": "openai_responses"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    {
        let list = state.providers.lock().await;
        let oa = list.iter().find(|p| p.id == "openai-search").unwrap();
        assert_eq!(oa.web_intel, Some(WebIntelBackendKind::OpenAiResponses));
    }

    let res = client
        .post(format!("{base}/api/settings/providers"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "xai",
            "name": "xAI Chat Only",
            "kind": "open_ai_compatible",
            "base_url": "https://api.x.ai/v1",
            "api_key": "",
            "default_model": "grok-4.7-fast",
            "web_intel": null
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 200);
    {
        let list = state.providers.lock().await;
        let xai = list.iter().find(|p| p.id == "xai").unwrap();
        assert_eq!(xai.web_intel, None);
    }
    server.abort();
}

#[tokio::test]
async fn ignore_risk_program_inheritance_and_live_pending_approval_auto_drain() {
    use holmes_kernel::{
        ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, RiskActionClass,
    };
    use std::time::Duration;

    let temp = tempfile::tempdir().unwrap();
    let token = "tok-ignore-risk-e2e".to_string();
    let state = AppState::new(temp.path(), token.clone()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = crate::build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Create an AssetProgram with `ignore_risk_approvals: true` and verify child Case inherits it,
    //    while explicit per-Case `ignore_risk_approvals: false` overrides it.
    let prog_res = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "yolo-prog",
            "name": "YOLO SRC",
            "targets": [{ "kind": "web_origin", "origin": "https://app.yolo.test" }],
            "ignore_risk_approvals": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prog_res.status().as_u16(), 201);
    let prog_json: Value = prog_res.json().await.unwrap();
    assert_eq!(prog_json["ignore_risk_approvals"], true);

    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "case-inherited",
                "program_id": "yolo-prog",
                "objective": "Inherited ignore risk"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let inherited_snap: Value = client
        .get(format!("{base}/api/cases/case-inherited"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        inherited_snap["state"]["policy"]["ignore_risk_approvals"],
        true
    );

    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "case-gated",
                "program_id": "yolo-prog",
                "objective": "Starts gated, then toggled mid-run",
                "ignore_risk_approvals": false
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    // 2. Park a live approval request on `case-gated`, then flip `ignore_risk_approvals: true`
    //    via PATCH /api/cases/:id/policy and verify the parked waiter wakes immediately!
    let broker = state.ensure_live_broker("case-gated").await.unwrap();
    let broker_wait = broker.clone();
    let waiter = tokio::spawn(async move {
        let req = ApprovalRequest {
            id: "appr-live-1".into(),
            execution_id: "exec-live-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            action_class: RiskActionClass::ExploitDelivery,
            target: Some("app.yolo.test".into()),
            pattern_key: "DELETE https://app.yolo.test/api/v1/items/42".into(),
            summary: "DELETE https://app.yolo.test/api/v1/items/42".into(),
            details_artifact_hash: None,
            requested_at_ms: 1_000,
            status: ApprovalStatus::Pending,
            resolved_at_ms: None,
            operator_note: None,
        };
        broker_wait
            .approvals()
            .request_and_wait(
                broker_wait.store(),
                broker_wait.events(),
                req,
                Duration::from_secs(10),
            )
            .await
    });

    for _ in 0..50 {
        if broker.store().read_arc().unwrap().pending_approvals_count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        broker.store().read_arc().unwrap().pending_approvals_count(),
        1
    );

    let snap_before: Value = client
        .get(format!("{base}/api/cases/case-gated"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev_before = snap_before["overview"]["revision"].as_u64().unwrap();
    let mut pol = snap_before["state"]["policy"].clone();
    pol["ignore_risk_approvals"] = json!(true);

    let patch_res: Value = client
        .patch(format!("{base}/api/cases/case-gated/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev_before,
            "policy": pol,
            "reason": "Enable Ignore Risk mid-run"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patch_res["auto_approved_count"], 1);

    let decision = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must wake immediately")
        .unwrap()
        .unwrap();
    assert_eq!(decision, ApprovalDecision::ApprovedOnce);
    assert_eq!(
        broker.store().read_arc().unwrap().pending_approvals_count(),
        0
    );

    // 3. Verify explicit operator hard bans (`deny_rules`) and out-of-scope hosts remain blocked!
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-gated/bans"))
            .bearer_auth(&token)
            .json(&json!({ "path_pattern": "/sso/sendSms" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let banned_err = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            holmes_runtime::ShellExecRequest {
                command: "echo".into(),
                args: vec!["touching /sso/sendSms".into()],
                cwd: None,
                env: Default::default(),
                stdin: None,
                timeout_secs: 5,
                action_class: RiskActionClass::DestructiveOp,
                target: None,
                session_slot: None,
                intent_id: None,
            },
        )
        .await
        .expect_err("explicit deny_rule must still block even when ignore_risk_approvals is true");
    assert!(
        banned_err.to_string().contains("blocked by operator ban")
            && banned_err
                .to_string()
                .to_ascii_lowercase()
                .contains("/sso/sendsms"),
        "unexpected ban error: {banned_err}"
    );

    // Out-of-scope HTTP request is ALSO still strictly denied!
    let oos_err = broker
        .http_request(
            ActorRole::Worker,
            "worker-1",
            holmes_runtime::HttpProbeRequest {
                method: "POST".into(),
                url: "https://evil.out-of-scope.test/exfil".into(),
                body: Some("secret".into()),
                timeout_secs: Some(5),
                ..Default::default()
            },
        )
        .await
        .expect_err("out-of-scope host must still be strictly denied");
    assert!(
        oos_err.to_string().to_ascii_lowercase().contains("scope")
            || oos_err.to_string().to_ascii_lowercase().contains("denied"),
        "unexpected out-of-scope error: {oos_err}"
    );

    // Non-banned DestructiveOp command passes without approval!
    let ok_res = broker
        .exec_shell(
            ActorRole::Worker,
            "worker-1",
            holmes_runtime::ShellExecRequest {
                command: "echo".into(),
                args: vec!["destructive-op-allowed".into()],
                cwd: None,
                env: Default::default(),
                stdin: None,
                timeout_secs: 5,
                action_class: RiskActionClass::DestructiveOp,
                target: None,
                session_slot: None,
                intent_id: None,
            },
        )
        .await
        .expect("DestructiveOp must auto-pass when ignore_risk_approvals is true");
    assert_eq!(ok_res.exit_code, Some(0));

    server.abort();
}

#[tokio::test]
async fn custom_auth_header_vault_projection_placeholder_rejection_and_cross_case_origin_expansion()
{
    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Create Program + Case A (`https://a.vendor.test`) and Case B (`https://b.vendor.test`).
    let prog_res: Value = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "vendor-prog",
            "name": "Vendor SRC",
            "targets": [
                { "kind": "web_origin", "origin": "https://a.vendor.test", "notes": null },
                { "kind": "web_origin", "origin": "https://b.vendor.test", "notes": null }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prog_res["id"], "vendor-prog");

    for (cid, focus) in [
        ("case-a", "https://a.vendor.test"),
        ("case-b", "https://b.vendor.test"),
    ] {
        let cr = client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": cid,
                "program_id": "vendor-prog",
                "focus_target_keys": [focus],
                "objective": "Custom header auth test"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(cr.status().as_u16(), 201);
    }

    // 2. Truncated/redacted placeholder in `header_value` must return 400 Bad Request (never silent 200).
    let bad_placeholder = client
        .post(format!("{base}/api/cases/case-a/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "auth_profiles.json",
            "content": serde_json::to_string(&json!([{
                "id": "user_a",
                "role": "user_a",
                "header_name": "X-Loreal-Custom",
                "header_value": "Bearer eyJhbGci..."
            }])).unwrap()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_placeholder.status().as_u16(), 400);

    // 3. Save a custom HTTP header credential (`X-Loreal-Custom` — name does NOT match standard sensitive keywords!)
    //    initially pinned to `https://a.vendor.test`.
    let custom_secret = "CustomOpaqueHeaderSecret_987654321";
    let ok_save = client
        .post(format!("{base}/api/cases/case-a/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "auth_profiles.json",
            "content": serde_json::to_string(&json!([{
                "id": "user_a",
                "role": "user_a",
                "header_name": "X-Loreal-Custom",
                "header_value": custom_secret,
                "allowed_origins": ["https://a.vendor.test"]
            }])).unwrap()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_save.status().as_u16(), 200);

    // `/trace` projection must expose `header_name = "X-Loreal-Custom"` + `secret_fingerprint`,
    // while NEVER leaking `custom_secret` in `workspace/auth_profiles.json` or `headers`!
    let trace_a: Value = client
        .get(format!("{base}/api/cases/case-a/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proj_raw = trace_a["auth_profiles"].as_str().unwrap();
    assert!(
        !proj_raw.contains(custom_secret),
        "custom header secret leaked into workspace projection: {proj_raw}"
    );
    let proj_arr: Value = serde_json::from_str(proj_raw).unwrap();
    assert_eq!(proj_arr[0]["role"], "user_a");
    assert_eq!(proj_arr[0]["header_name"], "X-Loreal-Custom");
    assert!(
        !proj_arr[0]["secret_fingerprint"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    // Vault secret literal harvester must include `custom_secret` AND `"none"` must strip `X-Loreal-Custom`!
    let broker_a = state.ensure_live_broker("case-a").await.unwrap();
    assert!(
        broker_a
            .vault_secret_literals()
            .iter()
            .any(|s| s == custom_secret),
        "custom header value must be harvested for outbound leak redaction"
    );
    let st_a = broker_a.store().read_arc().unwrap();
    let mut hdrs = std::collections::BTreeMap::new();
    broker_a
        .resolve_auth_profile_headers_for_url(
            "user_a",
            "https://a.vendor.test/api/me",
            &st_a,
            &mut hdrs,
        )
        .unwrap();
    assert_eq!(
        hdrs.get("X-Loreal-Custom").map(String::as_str),
        Some(custom_secret)
    );
    broker_a
        .resolve_auth_profile_headers_for_url(
            "none",
            "https://a.vendor.test/api/me",
            &st_a,
            &mut hdrs,
        )
        .unwrap();
    assert!(
        !hdrs.contains_key("X-Loreal-Custom"),
        "`none` profile must strip custom vault auth headers during differential probing"
    );

    // 4. Operator updates `user_a` in `case-b` via Web Console (no explicit `allowed_origins` field):
    //    inherited `allowed_origins` must expand to authorize `https://b.vendor.test`!
    let new_b_secret = "UpdatedCaseBCustomSecret_11223344";
    let ok_save_b = client
        .post(format!("{base}/api/cases/case-b/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "auth_profiles.json",
            "content": serde_json::to_string(&json!([{
                "id": "user_a",
                "role": "user_a",
                "header_name": "ssoSessionId",
                "header_value": new_b_secret
            }])).unwrap()
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_save_b.status().as_u16(), 200);

    let broker_b = state.ensure_live_broker("case-b").await.unwrap();
    let st_b = broker_b.store().read_arc().unwrap();
    let mut hdrs_b = std::collections::BTreeMap::new();
    broker_b
        .resolve_auth_profile_headers_for_url(
            "user_a",
            "https://b.vendor.test/api/orders",
            &st_b,
            &mut hdrs_b,
        )
        .expect("Case B operator-updated credential must be usable on Case B targets");
    assert_eq!(
        hdrs_b.get("ssoSessionId").map(String::as_str),
        Some(new_b_secret)
    );

    server.abort();
}

#[tokio::test]
async fn upstream_proxy_account_auth_inheritance_masking_connectivity_test_and_runtime_routing() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn b64_encode(input: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[(n & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    // Spin up a real loopback HTTP upstream proxy enforcing either Basic (`sec_ops:P@ss:w0rd#2026%ok`)
    // or CustomHeader (`Bearer CorpGatewayToken_XYZ987`).
    let basic_secret = "P@ss:w0rd#2026%ok";
    let expected_basic = format!(
        "Basic {}",
        b64_encode(format!("sec_ops:{basic_secret}").as_bytes())
    );
    let custom_hdr_secret = "Bearer CorpGatewayToken_XYZ987";

    let basic_hits = Arc::new(AtomicUsize::new(0));
    let custom_hits = Arc::new(AtomicUsize::new(0));
    let auth_fail_hits = Arc::new(AtomicUsize::new(0));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let bh = Arc::clone(&basic_hits);
    let ch = Arc::clone(&custom_hits);
    let fh = Arc::clone(&auth_fail_hits);
    let exp_b = expected_basic.clone();
    let exp_c = custom_hdr_secret.to_string();

    let proxy_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = proxy_listener.accept().await else {
                break;
            };
            let bh = Arc::clone(&bh);
            let ch = Arc::clone(&ch);
            let fh = Arc::clone(&fh);
            let exp_b = exp_b.clone();
            let exp_c = exp_c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(2048);
                let mut tmp = [0u8; 1024];
                while buf.len() < 16384 {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req_text = String::from_utf8_lossy(&buf);
                let proxy_auth = req_text.lines().find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("proxy-authorization")
                        .then(|| v.trim().to_string())
                });
                let auth_mode_matched = match proxy_auth.as_deref() {
                    Some(v) if v == exp_b => {
                        bh.fetch_add(1, Ordering::SeqCst);
                        Some("basic")
                    }
                    Some(v) if v == exp_c => {
                        ch.fetch_add(1, Ordering::SeqCst);
                        Some("custom_header")
                    }
                    _ => None,
                };
                if let Some(mode) = auth_mode_matched {
                    let body = format!(r#"{{"proxied":true,"auth_mode":"{mode}"}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else {
                    fh.fetch_add(1, Ordering::SeqCst);
                    let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"HolmesCorp\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Create a Case targeting intranet-only hostname `http://intranet-portal.corp.test:8080`
    //    (unresolvable in local DNS; requires `trust_proxy_dns: true`).
    let cr = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-proxy",
            "objective": "Proxy auth & inheritance verification",
            "targets": [
                { "kind": "web_origin", "origin": "http://intranet-portal.corp.test:8080", "notes": null }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cr.status().as_u16(), 201);

    // 2. Connectivity probe with wrong password must report `ok: false` + `status: 407`.
    let bad_probe: Value = client
        .post(format!("{base}/api/settings/proxy/test"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-proxy",
            "test_url": "http://intranet-portal.corp.test:8080/health",
            "config": {
                "enabled": true,
                "scheme": "http",
                "host": "127.0.0.1",
                "port": proxy_addr.port(),
                "auth_mode": "basic",
                "username": "sec_ops",
                "password": "wrong-password",
                "tls_insecure": true,
                "trust_proxy_dns": true
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_probe["ok"], false);
    assert_eq!(bad_probe["status"], 407);
    assert_eq!(bad_probe["error_kind"], "proxy_auth_required");
    assert!(auth_fail_hits.load(Ordering::SeqCst) >= 1);

    // 3. Save Global Default Proxy with special-character password (`@`, `:`, `#`, `%`).
    let put_global: Value = client
        .put(format!("{base}/api/settings/proxy"))
        .bearer_auth(&token)
        .json(&json!({
            "config": {
                "enabled": true,
                "scheme": "http",
                "host": "127.0.0.1",
                "port": proxy_addr.port(),
                "auth_mode": "basic",
                "username": "sec_ops",
                "password": basic_secret,
                "tls_insecure": true,
                "trust_proxy_dns": true
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_global["has_saved_secret"], true);
    assert_eq!(put_global["config"]["password"], "***");
    let expected_masked = format!("http://sec_ops:***@127.0.0.1:{}", proxy_addr.port());
    assert_eq!(put_global["masked_url"], expected_masked);

    // `GET /api/settings/proxy` must never leak the raw password, and re-saving with `"***"` must preserve it.
    let get_global_raw = client
        .get(format!("{base}/api/settings/proxy"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!get_global_raw.contains(basic_secret));

    let resaved_global: Value = client
        .put(format!("{base}/api/settings/proxy"))
        .bearer_auth(&token)
        .json(&json!({
            "config": {
                "enabled": true,
                "scheme": "http",
                "host": "127.0.0.1",
                "port": proxy_addr.port(),
                "auth_mode": "basic",
                "username": "sec_ops",
                "password": "***",
                "tls_insecure": false,
                "trust_proxy_dns": true
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resaved_global["has_saved_secret"], true);

    // Live connectivity probe using saved `"***"` secret must restore real password and succeed!
    let ok_probe: Value = client
        .post(format!("{base}/api/settings/proxy/test"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-proxy",
            "test_url": "http://intranet-portal.corp.test:8080/health",
            "config": resaved_global["config"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_probe["ok"], true, "probe failed: {ok_probe}");
    assert_eq!(ok_probe["status"], 200);

    // 4. Case in default `Inherit Global` mode routes both `RuntimeBroker::http_probe` (`/http`)
    //    and `EgressProxy` sandbox traffic through the authenticated global proxy!
    let case_snap_inherit: Value = client
        .get(format!("{base}/api/cases/case-proxy"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        case_snap_inherit["effective_global_proxy_masked"],
        expected_masked
    );

    let hits_before = basic_hits.load(Ordering::SeqCst);
    let replay_res: Value = client
        .post(format!("{base}/api/cases/case-proxy/http"))
        .bearer_auth(&token)
        .json(&json!({
            "method": "GET",
            "url": "http://intranet-portal.corp.test:8080/api/v1/whoami"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        replay_res["status"], 200,
        "http replay failed: {replay_res}"
    );
    assert!(
        replay_res["body_preview"]
            .as_str()
            .unwrap_or("")
            .contains(r#""auth_mode":"basic""#)
    );
    assert!(basic_hits.load(Ordering::SeqCst) > hits_before);

    // Also verify `EgressProxy` plain-HTTP forwarding injects the global proxy Basic credentials!
    let broker = state.ensure_live_broker("case-proxy").await.unwrap();
    let egress_url = broker.ensure_proxy().await.unwrap();
    let egress_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&egress_url).unwrap())
        .build()
        .unwrap();
    let egress_resp = egress_client
        .get("http://intranet-portal.corp.test:8080/egress-check")
        .send()
        .await
        .unwrap();
    assert_eq!(egress_resp.status().as_u16(), 200);
    let egress_body = egress_resp.text().await.unwrap();
    assert!(egress_body.contains(r#""auth_mode":"basic""#));
    assert!(
        broker
            .vault_secret_literals()
            .iter()
            .any(|s| s == basic_secret),
        "global proxy secret must be harvested by vault secret literal scrubber"
    );

    // 5. Override `case-proxy` with a per-Case CustomHeader proxy (`Proxy-Authorization: Bearer ...`),
    //    verify API masking, artifact/primitive redaction, and conflict-free subsequent policy saves!
    let rev1 = case_snap_inherit["overview"]["revision"].as_u64().unwrap();
    let mut custom_policy = case_snap_inherit["state"]["policy"].clone();
    custom_policy["upstream_proxy_config"] = json!({
        "enabled": true,
        "scheme": "http",
        "host": "127.0.0.1",
        "port": proxy_addr.port(),
        "auth_mode": "custom_header",
        "custom_auth_header": custom_hdr_secret,
        "tls_insecure": true,
        "trust_proxy_dns": true
    });
    let save_pol1 = client
        .put(format!("{base}/api/cases/case-proxy/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev1,
            "policy": custom_policy,
            "base_policy": case_snap_inherit["state"]["policy"],
            "reason": "Set per-case custom proxy auth header"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_pol1.status().as_u16(), 200);

    let case_snap_custom_text = client
        .get(format!("{base}/api/cases/case-proxy"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !case_snap_custom_text.contains("CorpGatewayToken_XYZ987"),
        "per-case custom proxy auth header leaked in GET /api/cases/case-proxy"
    );
    let case_snap_custom: Value = serde_json::from_str(&case_snap_custom_text).unwrap();
    assert_eq!(
        case_snap_custom["state"]["policy"]["upstream_proxy_config"]["custom_auth_header"],
        "***"
    );

    // Subsequent unrelated policy edit (`rate_limit_ms: 120`) echoing masked `policy` & `base_policy`
    // must NOT fail with 409 Conflict and must NOT overwrite the real secret with `"***"`!
    let rev2 = case_snap_custom["overview"]["revision"].as_u64().unwrap();
    let mut edited_masked_pol = case_snap_custom["state"]["policy"].clone();
    edited_masked_pol["rate_limit_ms"] = json!(120);
    let save_pol2 = client
        .put(format!("{base}/api/cases/case-proxy/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev2,
            "policy": edited_masked_pol,
            "base_policy": case_snap_custom["state"]["policy"],
            "reason": "Adjust rate limit while keeping proxy secret masked"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_pol2.status().as_u16(), 200);

    let replay_custom: Value = client
        .post(format!("{base}/api/cases/case-proxy/http"))
        .bearer_auth(&token)
        .json(&json!({
            "method": "GET",
            "url": "http://intranet-portal.corp.test:8080/api/v1/custom-gw"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay_custom["status"], 200);
    assert!(
        replay_custom["body_preview"]
            .as_str()
            .unwrap_or("")
            .contains(r#""auth_mode":"custom_header""#)
    );
    assert!(custom_hits.load(Ordering::SeqCst) >= 1);

    // 6. Switching Case policy to `Force Direct` (`enabled: false`) overrides the global proxy.
    let snap3: Value = client
        .get(format!("{base}/api/cases/case-proxy"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev3 = snap3["overview"]["revision"].as_u64().unwrap();
    let mut direct_pol = snap3["state"]["policy"].clone();
    direct_pol["upstream_proxy_config"]["enabled"] = json!(false);
    direct_pol["upstream_proxy"] = Value::Null;
    let save_pol3 = client
        .put(format!("{base}/api/cases/case-proxy/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev3,
            "policy": direct_pol,
            "base_policy": snap3["state"]["policy"],
            "reason": "Force direct egress on this Case"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(save_pol3.status().as_u16(), 200);
    let st_after_direct = broker.store().read_arc().unwrap();
    assert!(
        st_after_direct.policy.has_explicit_direct_proxy_override(),
        "Case must record explicit Force Direct override"
    );

    server.abort();
    proxy_task.abort();
}

#[tokio::test]
async fn socks5h_rfc1929_account_auth_and_smart_url_parsing_e2e() {
    use holmes_kernel::{UpstreamProxyAuthMode, UpstreamProxyConfig};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Smart proxy string parser edge cases: unescaped `@`/`:`/`#` in passwords + residential 4-tuple.
    let parsed_special =
        UpstreamProxyConfig::parse_smart("http://corp_user:P@ss:w0rd#2026@10.0.0.5:8080").unwrap();
    assert_eq!(parsed_special.scheme, "http");
    assert_eq!(parsed_special.host, "10.0.0.5");
    assert_eq!(parsed_special.port, 8080);
    assert_eq!(parsed_special.auth_mode, UpstreamProxyAuthMode::Basic);
    assert_eq!(parsed_special.username.as_deref(), Some("corp_user"));
    assert_eq!(parsed_special.password.as_deref(), Some("P@ss:w0rd#2026"));

    let mut parsed_res =
        UpstreamProxyConfig::parse_smart("gate.proxy.example:7000:res_user:res_p@ss:99").unwrap();
    assert_eq!(parsed_res.host, "gate.proxy.example");
    assert_eq!(parsed_res.port, 7000);
    assert_eq!(parsed_res.username.as_deref(), Some("res_user"));
    assert_eq!(parsed_res.password.as_deref(), Some("res_p@ss:99"));
    parsed_res.bypass_hosts = vec!["*.corp.local, 192.168.10.0/24".into()];
    assert!(parsed_res.should_bypass_host("git.corp.local"));
    assert!(parsed_res.should_bypass_host("192.168.10.42"));
    assert!(parsed_res.should_bypass_host("127.0.0.1"));
    assert!(!parsed_res.should_bypass_host("api.external.example"));

    // 2. Spin up a real RFC 1928 + RFC 1929 SOCKS5h server requiring `socks_u` / `S0cks@Pass:77!`.
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    let domain_atyp_hits = Arc::new(AtomicUsize::new(0));
    let dh = Arc::clone(&domain_atyp_hits);

    let socks_task = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = socks_listener.accept().await else {
                break;
            };
            let dh = Arc::clone(&dh);
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if s.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if s.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if !methods.contains(&0x02) {
                    let _ = s.write_all(&[0x05, 0xff]).await;
                    return;
                }
                if s.write_all(&[0x05, 0x02]).await.is_err() {
                    return;
                }
                let mut auth_ver = [0u8; 2];
                if s.read_exact(&mut auth_ver).await.is_err() || auth_ver[0] != 0x01 {
                    return;
                }
                let mut u_bytes = vec![0u8; auth_ver[1] as usize];
                if s.read_exact(&mut u_bytes).await.is_err() {
                    return;
                }
                let mut plen = [0u8; 1];
                if s.read_exact(&mut plen).await.is_err() {
                    return;
                }
                let mut p_bytes = vec![0u8; plen[0] as usize];
                if s.read_exact(&mut p_bytes).await.is_err() {
                    return;
                }
                if u_bytes != b"socks_u" || p_bytes != b"S0cks@Pass:77!" {
                    let _ = s.write_all(&[0x01, 0x01]).await;
                    return;
                }
                if s.write_all(&[0x01, 0x00]).await.is_err() {
                    return;
                }
                let mut cmd = [0u8; 4];
                if s.read_exact(&mut cmd).await.is_err() || cmd[1] != 0x01 {
                    return;
                }
                match cmd[3] {
                    0x03 => {
                        dh.fetch_add(1, Ordering::SeqCst);
                        let mut dlen = [0u8; 1];
                        if s.read_exact(&mut dlen).await.is_err() {
                            return;
                        }
                        let mut dom_and_port = vec![0u8; dlen[0] as usize + 2];
                        if s.read_exact(&mut dom_and_port).await.is_err() {
                            return;
                        }
                    }
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = s.read_exact(&mut skip).await;
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        let _ = s.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                if s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let mut req_buf = [0u8; 1024];
                let _ = s.read(&mut req_buf).await;
                let body = r#"{"via":"socks5h-rfc1929","ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let cr = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-socks5h",
            "objective": "SOCKS5h RFC 1929 verification",
            "targets": [
                { "kind": "web_origin", "origin": "http://intranet-socks.corp.test:8080", "notes": null }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cr.status().as_u16(), 201);

    // Wrong SOCKS5 password must fail cleanly via `/api/settings/proxy/test`.
    let bad_socks: Value = client
        .post(format!("{base}/api/settings/proxy/test"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-socks5h",
            "test_url": "http://intranet-socks.corp.test:8080/ping",
            "config": {
                "enabled": true,
                "scheme": "socks5h",
                "host": "127.0.0.1",
                "port": socks_addr.port(),
                "auth_mode": "basic",
                "username": "socks_u",
                "password": "bad_password",
                "tls_insecure": false,
                "trust_proxy_dns": true
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_socks["ok"], false);

    // Save valid SOCKS5h proxy globally and verify both connectivity probe & Case HTTP replay
    // send ATYP=0x03 domain over RFC 1929 authenticated SOCKS5h!
    let _ = client
        .put(format!("{base}/api/settings/proxy"))
        .bearer_auth(&token)
        .json(&json!({
            "config": {
                "enabled": true,
                "scheme": "socks5h",
                "host": "127.0.0.1",
                "port": socks_addr.port(),
                "auth_mode": "basic",
                "username": "socks_u",
                "password": "S0cks@Pass:77!",
                "tls_insecure": false,
                "trust_proxy_dns": true
            }
        }))
        .send()
        .await
        .unwrap();

    let ok_socks: Value = client
        .post(format!("{base}/api/settings/proxy/test"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-socks5h",
            "test_url": "http://intranet-socks.corp.test:8080/ping"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_socks["ok"], true, "socks5h probe failed: {ok_socks}");

    let replay_socks: Value = client
        .post(format!("{base}/api/cases/case-socks5h/http"))
        .bearer_auth(&token)
        .json(&json!({
            "method": "GET",
            "url": "http://intranet-socks.corp.test:8080/api/secret"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay_socks["status"], 200);
    assert!(
        replay_socks["body_preview"]
            .as_str()
            .unwrap_or("")
            .contains("socks5h-rfc1929")
    );
    assert!(
        domain_atyp_hits.load(Ordering::SeqCst) >= 2,
        "socks5h must send ATYP=0x03 domain name to remote SOCKS5 proxy"
    );

    server.abort();
    socks_task.abort();
}
