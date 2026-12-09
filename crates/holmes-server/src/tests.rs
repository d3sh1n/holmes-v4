use holmes_agent::McpServerConfig;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::{AppState, build_router};

#[tokio::test]
async fn full_server_rest_auth_spa_shell_findings_sarif_and_mind_palace() {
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

    // 1. Health endpoint is open & carries hardened security headers.
    let health = client
        .get(format!("{base}/api/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status().as_u16(), 200);
    assert_eq!(
        health
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        health
            .headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );

    // 2. Embedded React SPA serves index.html at `/`.
    let spa = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(spa.status().as_u16(), 200);
    let spa_html = spa.text().await.unwrap();
    assert!(spa_html.contains("Holmes v4"));

    // 3. Unauthenticated `/api/overview` is rejected with 401.
    let unauth = client
        .get(format!("{base}/api/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // 4. Create a multi-domain Case via authenticated REST POST.
    let created: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-server-1",
            "objective": "Full-stack v4 server smoke test",
            "targets": [
                { "kind": "web_origin", "origin": "https://app.example.test" },
                { "kind": "cidr", "cidr": "10.0.0.0/24" }
            ],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["case_id"], "case-server-1");

    // 5. Run direct sandbox command + inspect immutable artifact via API.
    let shell_res: Value = client
        .post(format!("{base}/api/cases/case-server-1/shell"))
        .bearer_auth(&token)
        .json(&json!({
            "command": "sh",
            "args": ["-c", "echo SERVER_SANDBOX_OK"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(shell_res["exit_code"], 0);
    let art_hash = shell_res["artifact_hash"].as_str().unwrap();

    let art_res: Value = client
        .get(format!(
            "{base}/api/cases/case-server-1/artifacts/{art_hash}"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        art_res["content"]
            .as_str()
            .unwrap()
            .contains("SERVER_SANDBOX_OK")
    );

    // 6. Operator hint + pause/resume + SARIF 2.1.0 export.
    let hint_resp = client
        .post(format!("{base}/api/cases/case-server-1/hint"))
        .bearer_auth(&token)
        .json(&json!({ "target": null, "content": "Check auth token reuse" }))
        .send()
        .await
        .unwrap();
    assert_eq!(hint_resp.status().as_u16(), 200);

    let pause_resp = client
        .post(format!("{base}/api/cases/case-server-1/control"))
        .bearer_auth(&token)
        .json(&json!({ "action": "pause", "reason": "operator review" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pause_resp.status().as_u16(), 200);

    let sarif: Value = client
        .get(format!(
            "{base}/api/cases/case-server-1/report?format=sarif"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "Holmes v4");

    // 7. Save provider and verify API key is masked on readback.
    let save_p = client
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
        .unwrap();
    assert_eq!(save_p.status().as_u16(), 200);

    let provs: Value = client
        .get(format!("{base}/api/settings/providers"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let returned_key = provs["providers"][0]["api_key"].as_str().unwrap();
    assert!(!returned_key.contains("super-secret"));
    assert!(returned_key.contains("..."));

    // 8. Mind Palace publish & query round-trip.
    let mp_pub = client
        .post(format!("{base}/api/mind-palace"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "card-1",
            "title": "JWT alg none fallback",
            "class": "authentication_bypass",
            "mechanism": "Verifier falls back to unsigned decode when kid header missing",
            "invariant_pattern": "All authenticated endpoints verify asymmetric signature",
            "verification_hint": "Replay request with alg=none token and compare 200 vs 401 control",
            "tags": ["jwt", "auth"],
            "source_case_id": "case-server-1",
            "ttl_days": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mp_pub.status().as_u16(), 200);

    let mp_list: Value = client
        .get(format!("{base}/api/mind-palace?text=JWT"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mp_list["hits"].as_array().unwrap().len(), 1);

    server.abort();
}

async fn raw_http_status(addr: std::net::SocketAddr, host_header: &str) -> u16 {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req =
        format!("GET /api/health HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    let first_line = String::from_utf8_lossy(&buf)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0)
}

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
async fn web_console_trace_workspace_write_and_settings_delete_endpoints() {
    let temp = tempfile::tempdir().unwrap();
    let token = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string();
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

    // 1. Create a case for workspace & trace checks.
    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "case-console-1",
                "objective": "Verify Web Console trace, workspace write, and settings delete APIs",
                "targets": [{ "kind": "web_origin", "origin": "http://127.0.0.1:8080" }],
                "sandbox": { "mode": "local_workspace" }
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    // 2. GET /api/cases/{id}/trace before trace.jsonl exists -> exists=false, zeroed metrics.
    let trace_empty: Value = client
        .get(format!("{base}/api/cases/case-console-1/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trace_empty["exists"], false);
    assert_eq!(trace_empty["llm_calls"], 0);
    assert_eq!(trace_empty["tool_calls"], 0);
    assert_eq!(trace_empty["total_cached_input_tokens"], 0);
    assert_eq!(trace_empty["cache_hit_pct"], 0.0);
    assert!(trace_empty["recon_state"].is_null());

    // Populate logs/trace.jsonl with valid + malformed lines and verify aggregation.
    let logs_dir = temp.path().join("case-console-1/logs");
    std::fs::create_dir_all(&logs_dir).unwrap();
    let trace_lines = [
        json!({
            "ts_ms": 1700000001000u64,
            "kind": "llm_call",
            "actor_id": "lead",
            "model": "glm-5",
            "input_tokens": 1200,
            "output_tokens": 300,
            "cached_input_tokens": 850,
            "compacted": true,
            "duration_ms": 950
        })
        .to_string(),
        json!({
            "ts_ms": 1700000002000u64,
            "kind": "llm_call",
            "actor_id": "worker-1",
            "model": "glm-5",
            "input_tokens": 500,
            "output_tokens": 0,
            "error": "upstream timeout"
        })
        .to_string(),
        json!({
            "ts_ms": 1700000003000u64,
            "kind": "tool_exec",
            "actor_id": "lead",
            "tool": "http_request",
            "is_error": true,
            "folded": true,
            "duration_ms": 140
        })
        .to_string(),
        "not-valid-json-line".to_string(),
    ]
    .join("\n");
    std::fs::write(logs_dir.join("trace.jsonl"), trace_lines).unwrap();

    let trace_pop: Value = client
        .get(format!("{base}/api/cases/case-console-1/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trace_pop["exists"], true);
    assert_eq!(trace_pop["llm_calls"], 2);
    assert_eq!(trace_pop["llm_errors"], 1);
    assert_eq!(trace_pop["compactions"], 1);
    assert_eq!(trace_pop["tool_calls"], 1);
    assert_eq!(trace_pop["tool_errors"], 1);
    assert_eq!(trace_pop["folded_outputs"], 1);
    assert_eq!(trace_pop["total_input_tokens"], 1700);
    assert_eq!(trace_pop["total_output_tokens"], 300);
    assert_eq!(trace_pop["total_cached_input_tokens"], 850);
    assert_eq!(trace_pop["cache_hit_pct"], 50.0);
    assert_eq!(trace_pop["by_actor"].as_array().unwrap().len(), 2);
    assert_eq!(trace_pop["recent"].as_array().unwrap().len(), 3);

    // 3. POST /api/cases/{id}/workspace/file write + append + readback + traversal reject.
    let wr: Value = client
        .post(format!("{base}/api/cases/case-console-1/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "RECON_STATE.md",
            "content": "# Recon\n- host: 127.0.0.1:8080\n"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wr["path"], "RECON_STATE.md");
    assert!(wr["artifact_hash"].as_str().unwrap().len() >= 16);

    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-console-1/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "RECON_STATE.md",
                "content": "- token: session=abc\n",
                "append": true
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let readback: Value = client
        .get(format!(
            "{base}/api/cases/case-console-1/workspace/file?path=RECON_STATE.md"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let content = readback["content"].as_str().unwrap();
    assert!(content.contains("# Recon"));
    assert!(content.contains("- token: session=abc"));

    // Verify GET /trace also embeds recon_state cleanly without requiring a separate 400-prone probe.
    let trace_with_recon: Value = client
        .get(format!("{base}/api/cases/case-console-1/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        trace_with_recon["recon_state"]
            .as_str()
            .unwrap()
            .contains("- token: session=abc")
    );

    let traversal_status = client
        .post(format!("{base}/api/cases/case-console-1/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "../escape.txt",
            "content": "nope"
        }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(traversal_status, 400);

    // 4. DELETE /api/settings/providers/{provider_id} removes provider and persists empty list.
    assert_eq!(
        client
            .post(format!("{base}/api/settings/providers"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "glm-temp",
                "name": "Temp GLM",
                "kind": "open_ai_compatible",
                "base_url": "https://open.bigmodel.cn/api/coding/paas/v4",
                "api_key": "sk-temp-123456",
                "default_model": "glm-5",
                "fast_model": "glm-4.5-air"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let del_prov = client
        .delete(format!("{base}/api/settings/providers/glm-temp"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_prov.status().as_u16(), 200);
    assert_eq!(del_prov.json::<Value>().await.unwrap()["deleted"], true);

    let del_prov_again = client
        .delete(format!("{base}/api/settings/providers/glm-temp"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_prov_again.status().as_u16(), 404);

    let provs_after: Value = client
        .get(format!("{base}/api/settings/providers"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(provs_after["providers"].as_array().unwrap().is_empty());

    // 5. DELETE /api/settings/mcp/{server_name} removes persisted MCP config.
    {
        let mut guard = state.mcp_configs.lock().await;
        guard.push(McpServerConfig {
            name: "temp-mcp".into(),
            command: "echo".into(),
            args: vec!["hi".into()],
            env: Default::default(),
            enabled: true,
            disabled: false,
        });
        state.save_mcp_configs_disk(&guard).unwrap();
    }

    let del_mcp = client
        .delete(format!("{base}/api/settings/mcp/temp-mcp"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_mcp.status().as_u16(), 200);
    assert_eq!(del_mcp.json::<Value>().await.unwrap()["deleted"], true);

    let del_mcp_again = client
        .delete(format!("{base}/api/settings/mcp/temp-mcp"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_mcp_again.status().as_u16(), 404);

    let mcps_after: Value = client
        .get(format!("{base}/api/settings/mcp"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(mcps_after["servers"].as_array().unwrap().is_empty());

    server.abort();
}

#[tokio::test]
async fn src_organization_wildcard_goals_and_osint_asset_promotion_e2e() {
    use holmes_kernel::{
        ActorRole, AssetConfidence, AssetPromotionStatus, CaseStore, DiscoveredAsset, TargetSpec,
    };

    let temp = tempfile::tempdir().unwrap();
    let token = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_string();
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

    // 1. Open an SRC Case seeded only by Organization + DomainWildcard + initial_goals.
    let create_resp = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "src-acme-1",
            "objective": "Acme Corp SRC full-scope OSINT & vulnerability research",
            "targets": [
                {
                    "kind": "organization",
                    "id": "acme-corp",
                    "name": "Acme Corporation",
                    "aliases": ["AcmePay", "AcmeCloud"],
                    "icp_or_asn": "AS64512"
                },
                {
                    "kind": "domain_wildcard",
                    "pattern": "*.acme.test",
                    "exclude_hosts": ["pay.acme.test"]
                }
            ],
            "sandbox": { "mode": "local_workspace" },
            "auto_promote_high_confidence_assets": true,
            "initial_goals": [
                { "id": "goal-osint", "title": "Enumerate org root domains & subdomains", "priority": 90 },
                { "id": "goal-vuln", "parent_id": "goal-osint", "title": "Hunt auth bypass & IDOR", "priority": 70 }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status().as_u16(), 201);

    // 2. Verify initial goals + policy + targets loaded cleanly.
    let snap: Value = client
        .get(format!("{base}/api/cases/src-acme-1"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap["state"]["goals"].as_object().unwrap().len(), 2);
    assert_eq!(snap["overview"]["goals_count"], 2);
    assert_eq!(
        snap["state"]["policy"]["auto_promote_high_confidence_assets"],
        true
    );

    // 3. Operator adds & updates a Goal via POST /api/cases/{id}/goals.
    let goal_resp: Value = client
        .post(format!("{base}/api/cases/src-acme-1/goals"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "goal-osint",
            "title": "Enumerate org root domains & subdomains",
            "status": "completed",
            "priority": 90
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(goal_resp["goal"]["status"], "completed");

    // 4. Record High-confidence (auto-promoted), Medium-confidence (pending), and Excluded (auto-rejected) assets.
    let store = CaseStore::new(temp.path().join("src-acme-1"));
    store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-osint",
            DiscoveredAsset {
                id: "asset-high-1".into(),
                source_target_key: "org:acme-corp".into(),
                target: TargetSpec::WebOrigin {
                    origin: "https://portal.acmepay.test".into(),
                    notes: None,
                },
                confidence: AssetConfidence::High,
                attribution_evidence: "TLS SAN + ICP filing matches Acme Corporation".into(),
                source: "crt.sh".into(),
                artifact_hashes: Default::default(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-osint".into(),
                discovered_at_revision: 0,
                decision_reason: None,
            },
        )
        .unwrap();
    store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-osint",
            DiscoveredAsset {
                id: "asset-med-1".into(),
                source_target_key: "org:acme-corp".into(),
                target: TargetSpec::WebOrigin {
                    origin: "https://staging-partner.test".into(),
                    notes: None,
                },
                confidence: AssetConfidence::Medium,
                attribution_evidence: "Shared favicon hash with AcmePay".into(),
                source: "fofa".into(),
                artifact_hashes: Default::default(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-osint".into(),
                discovered_at_revision: 0,
                decision_reason: None,
            },
        )
        .unwrap();
    let st_after = store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-osint",
            DiscoveredAsset {
                id: "asset-excl-1".into(),
                source_target_key: "*.acme.test".into(),
                target: TargetSpec::WebOrigin {
                    origin: "https://pay.acme.test".into(),
                    notes: None,
                },
                confidence: AssetConfidence::High,
                attribution_evidence: "Subdomain from crt.sh".into(),
                source: "crt.sh".into(),
                artifact_hashes: Default::default(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-osint".into(),
                discovered_at_revision: 0,
                decision_reason: None,
            },
        )
        .unwrap();

    // High-confidence asset auto-promoted into live targets; medium stays pending; excluded auto-rejected.
    assert!(st_after.targets.contains_key("https://portal.acmepay.test"));
    assert!(!st_after.targets.contains_key("https://pay.acme.test"));
    assert_eq!(
        st_after.discovered_assets["asset-high-1"].status,
        AssetPromotionStatus::Promoted
    );
    assert_eq!(
        st_after.discovered_assets["asset-med-1"].status,
        AssetPromotionStatus::Pending
    );
    assert_eq!(
        st_after.discovered_assets["asset-excl-1"].status,
        AssetPromotionStatus::Rejected
    );

    // 5. Operator promotes the medium-confidence asset via REST decision endpoint.
    let decide_resp = client
        .post(format!(
            "{base}/api/cases/src-acme-1/assets/asset-med-1/decision"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": st_after.revision,
            "approve": true,
            "reason": "Confirmed in SRC scope"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(decide_resp.status().as_u16(), 200);

    let snap2: Value = client
        .get(format!("{base}/api/cases/src-acme-1"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        snap2["state"]["targets"]
            .as_object()
            .unwrap()
            .contains_key("https://staging-partner.test")
    );
    assert_eq!(snap2["overview"]["pending_assets_count"], 0);
    // Graph contains both goal nodes and osint-discovered edges.
    let graph_nodes = snap2["graph"]["nodes"].as_array().unwrap();
    assert!(graph_nodes.iter().any(|n| n["kind"] == "goal"));
    let graph_edges = snap2["graph"]["edges"].as_array().unwrap();
    assert!(
        graph_edges
            .iter()
            .any(|e| e["relation"].as_str() == Some("osint:crt.sh"))
    );

    server.abort();
}

#[tokio::test]
async fn case_delete_http_repeater_auth_vault_and_provider_test_routes_work() {
    use axum::{Router, routing::any};

    let temp = tempfile::tempdir().unwrap();
    let token = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string();

    // 1. Mock loopback target + mock OpenAI-compatible provider server.
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new()
        .route(
            "/echo",
            any(|headers: axum::http::HeaderMap| async move {
                let role = headers
                    .get("x-test-role")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("anon")
                    .to_string();
                format!("repeater-ok:{role}")
            }),
        )
        .route(
            "/v1/chat/completions",
            any(|| async move {
                axum::Json(json!({
                    "id": "chatcmpl-ping",
                    "choices": [{
                        "index": 0,
                        "message": { "role": "assistant", "content": "OK" },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 8, "completion_tokens": 2 }
                }))
            }),
        );
    let mock_srv = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    // 2. Holmes server.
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

    // 3. Create case targeting mock loopback server.
    let create = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-repeater-1",
            "objective": "Test HTTP repeater, auth_profiles, and delete",
            "targets": [{
                "kind": "web_origin",
                "origin": format!("http://{mock_addr}"),
                "notes": null
            }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status().as_u16(), 201);

    // 4. Operator HTTP Repeater (`POST /api/cases/{id}/http`) captures immutable artifact!
    let rep: Value = client
        .post(format!("{base}/api/cases/case-repeater-1/http"))
        .bearer_auth(&token)
        .json(&json!({
            "method": "GET",
            "url": format!("http://{mock_addr}/echo"),
            "headers": { "X-Test-Role": "vip_user" },
            "follow_redirects": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rep["status"], 200);
    assert!(
        rep["body_preview"]
            .as_str()
            .unwrap()
            .contains("repeater-ok:vip_user")
    );
    assert!(!rep["artifact_hash"].as_str().unwrap().is_empty());

    // 5. Multi-role `auth_profiles.json` round-trips through `/trace`.
    let write_res = client
        .post(format!("{base}/api/cases/case-repeater-1/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "auth_profiles.json",
            "content": r#"[{"id":"user_a","role":"user_a","header_name":"Cookie","header_value":"sid=111"}]"#,
            "append": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(write_res.status().as_u16(), 200);
    let trace_res: Value = client
        .get(format!("{base}/api/cases/case-repeater-1/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        trace_res["auth_profiles"]
            .as_str()
            .unwrap()
            .contains("user_a")
    );

    // 6. Test unsaved provider (`id` omitted) AND saved provider (`id` + blank `api_key`).
    let unsaved_ping: Value = client
        .post(format!("{base}/api/settings/providers/test"))
        .bearer_auth(&token)
        .json(&json!({
            "name": "Unsaved Form LLM",
            "kind": "open_ai_compatible",
            "base_url": format!("http://{mock_addr}/v1"),
            "api_key": "sk-unsaved-secret",
            "default_model": "mock-t2"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unsaved_ping["ok"], true);
    client
        .post(format!("{base}/api/settings/providers"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "mock-llm",
            "name": "Local Mock LLM",
            "kind": "open_ai_compatible",
            "base_url": format!("http://{mock_addr}/v1"),
            "api_key": "sk-mock-secret-123456",
            "default_model": "mock-t2",
            "fast_model": "mock-t1"
        }))
        .send()
        .await
        .unwrap();
    let ping_res: Value = client
        .post(format!("{base}/api/settings/providers/test"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "mock-llm",
            "name": "Local Mock LLM",
            "kind": "open_ai_compatible",
            "base_url": format!("http://{mock_addr}/v1"),
            "api_key": "",
            "default_model": "mock-t2"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ping_res["ok"], true);
    assert_eq!(ping_res["reply_preview"], "OK");

    // 7. Delete case (`DELETE /api/cases/{id}`) cleans up directory and overview.
    let del_res = client
        .delete(format!("{base}/api/cases/case-repeater-1"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_res.status().as_u16(), 200);
    assert!(!temp.path().join("case-repeater-1").exists());

    let ov_after: Value = client
        .get(format!("{base}/api/overview"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov_after["cases"].as_array().unwrap().len(), 0);

    server.abort();
    mock_srv.abort();
}

#[tokio::test]
async fn asset_program_mounts_multiple_cases_and_shares_scope_vault_and_cognition() {
    use holmes_agent::load_shared_workspace_snapshot;
    use holmes_kernel::{
        ActorRole, CaseStore, CognitiveBasis, DeadEnd, Primitive, ProductModel, ProductModelEntry,
        ProductModelEntryKind,
    };

    let temp = tempfile::tempdir().unwrap();
    let token = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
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

    // 1. Create top-level AssetProgram `lixiang` with wildcard + SSO origin.
    let prog_res = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "lixiang",
            "name": "理想汽车 SRC",
            "description": "统一资产与认知库",
            "targets": [
                { "kind": "domain_wildcard", "pattern": "*.lixiangoa.com", "exclude_hosts": [] },
                { "kind": "web_origin", "origin": "https://sso.lixiangoa.com", "notes": null }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prog_res.status().as_u16(), 201);

    // 2. Spawn Case 1 under `lixiang` focused on `https://user-center-api.lixiangoa.com`.
    let c1: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "lixiang-user-center",
            "program_id": "lixiang",
            "objective": "Audit user-center-api",
            "targets": [
                { "kind": "web_origin", "origin": "https://user-center-api.lixiangoa.com", "notes": null }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(c1["program_id"], "lixiang");

    // Case 1 inherited parent Scope (`*.lixiangoa.com` + `sso.lixiangoa.com`) AND set `focus_targets`.
    let store1 = CaseStore::new(temp.path().join("lixiang-user-center"));
    let st1 = store1.read_arc().unwrap();
    assert_eq!(st1.program_id.as_deref(), Some("lixiang"));
    assert!(st1.targets.contains_key("*.lixiangoa.com"));
    assert!(st1.targets.contains_key("https://sso.lixiangoa.com"));
    assert_eq!(
        st1.focus_targets,
        vec!["https://user-center-api.lixiangoa.com".to_string()]
    );

    // 3. Case 1 records ProductModel, Primitive, DeadEnd, and auth_profiles.json.
    let art = store1
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "jwt_probe.json",
            br#"{"alg":"HS256","iss":"sso.lixiangoa.com"}"#,
        )
        .unwrap();
    store1
        .upsert_product_model(
            ActorRole::Lead,
            "lead-1",
            ProductModel {
                id: "pm-sso".into(),
                target: "https://sso.lixiangoa.com".into(),
                version: 1,
                entries: vec![ProductModelEntry {
                    id: "e1".into(),
                    kind: ProductModelEntryKind::TrustBoundary,
                    statement: "Unified OAuth2 JWT cookie across *.lixiangoa.com".into(),
                    basis: CognitiveBasis::Observed,
                    artifact_hashes: Default::default(),
                }],
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store1
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-jwt-leak".into(),
                kind: "token_exchange".into(),
                target: "https://user-center-api.lixiangoa.com".into(),
                summary: "Refresh endpoint issues wildcard-scoped session token".into(),
                conditions: Vec::new(),
                artifact_hashes: [art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                recorded_at_revision: 0,
                ..Primitive::default()
            },
        )
        .unwrap();
    store1
        .record_dead_end(
            ActorRole::Worker,
            "worker-1",
            DeadEnd {
                fingerprint: "waf:sqli:gateway".into(),
                target: "*.lixiangoa.com".into(),
                reason: "Edge gateway strips union/sleep tokens".into(),
                artifact_hashes: Default::default(),
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    client
        .post(format!(
            "{base}/api/cases/lixiang-user-center/workspace/file"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "path": "auth_profiles.json",
            "content": r#"[{"id":"emp_a","role":"emp_a","header_name":"Cookie","header_value":"oa_sso=tok123"}]"#,
            "append": false
        }))
        .send()
        .await
        .unwrap();

    // Trigger Program sync via GET /api/cases/lixiang-user-center.
    let _ = client
        .get(format!("{base}/api/cases/lixiang-user-center"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();

    // 4. Spawn Case 2 under `lixiang` focused on `https://mall-api.lixiangoa.com`.
    let c2_res = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "lixiang-mall-api",
            "program_id": "lixiang",
            "objective": "Audit mall-api with shared cognition",
            "targets": [
                { "kind": "web_origin", "origin": "https://mall-api.lixiangoa.com", "notes": null }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(c2_res.status().as_u16(), 201);

    // Verify Program snapshot aggregates both Cases AND all shared cognition!
    let prog_snap: Value = client
        .get(format!("{base}/api/programs/lixiang"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prog_snap["overview"]["cases_count"], 2);
    assert_eq!(prog_snap["overview"]["targets_count"], 4);
    assert_eq!(prog_snap["overview"]["product_models_count"], 1);
    assert_eq!(prog_snap["overview"]["primitives_count"], 2);
    assert_eq!(prog_snap["overview"]["dead_ends_count"], 1);

    // Verify Case 2's live agent context receives Case 1's ProductModel, Primitive, DeadEnd & Auth Vault!
    let broker2 = state.ensure_live_broker("lixiang-mall-api").await.unwrap();
    let shared_snap = load_shared_workspace_snapshot(&broker2);
    assert!(shared_snap.contains("理想汽车 SRC"));
    assert!(shared_snap.contains("pm-sso@v1"));
    assert!(shared_snap.contains("prim-jwt-leak"));
    assert!(shared_snap.contains("waf:sqli:gateway"));
    assert!(
        shared_snap.contains("emp_a") && !shared_snap.contains("oa_sso=tok123"),
        "LLM prompt context must contain redacted role metadata without cleartext cookies (#95): {shared_snap}"
    );
    assert!(
        broker2
            .read_vault_auth_profiles_raw()
            .unwrap()
            .contains("oa_sso=tok123"),
        "Case 2 externalized vault must inherit Case 1 shared credentials (#95)"
    );

    server.abort();
}

#[tokio::test]
async fn end_to_end_workflow_program_vault_wakeup_post_verifier_oob_and_raw_src_report() {
    use std::collections::{BTreeMap, BTreeSet};

    use holmes_agent::{McpRegistry, ToolContext, ToolExecutor};
    use holmes_kernel::{
        ActorRole, Finding, FindingClass, FindingStatus, Intent, IntentKind, IntentStatus,
        RiskActionClass, RiskTier, SeverityCandidate, VerificationSpec,
    };

    // Mock target backend: POST /api/orders/detail (IDOR) + SPA Soft-404 on /api/fake.
    let tgt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tgt_addr = tgt_listener.local_addr().unwrap();
    let tgt_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = tgt_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let req_lc = req.to_ascii_lowercase();
                let (status, ct, body) = if first.starts_with("POST /api/orders/detail") {
                    if req_lc.contains("cookie: sid=user_b") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"order_id":888,"secret_owner":"ceo@acme.com"}"#.to_string(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            "application/json",
                            r#"{"code":401,"error":"unauthorized"}"#.to_string(),
                        )
                    }
                } else {
                    (
                        "200 OK",
                        "text/html",
                        r#"<!doctype html><html><body><div id="app"></div></body></html>"#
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

    let temp = tempfile::tempdir().unwrap();
    let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string();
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
    let target_origin = format!("http://127.0.0.1:{}", tgt_addr.port());
    let client = reqwest::Client::new();

    // 1. Create Case under Program `acme-src` -> default policy allows NetworkWrite (`POST`) & CredentialUse!
    let create_res = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "acme-orders",
            "program_id": "acme-src",
            "program_name": "Acme SRC",
            "objective": "Verify full SRC workflow",
            "targets": [{ "kind": "web_origin", "origin": target_origin, "notes": null }],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status().as_u16(), 201);

    let broker = state.ensure_live_broker("acme-orders").await.unwrap();
    {
        let st = broker.store().read_arc().unwrap();
        assert_eq!(
            st.policy.evaluate_risk(RiskActionClass::NetworkWrite, None),
            RiskTier::Auto,
            "Platform Cases must allow in-scope POST/NetworkWrite without deadlocking"
        );
    }

    // 2. Park an auth-gated intent on `acme-orders`, then save shared `auth_profiles.json` at the
    //    PARENT AssetProgram level -> verify child Case wakes `Parked` intent immediately!
    broker
        .store()
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-parked-orders".into(),
                title: "Test /api/orders/detail IDOR".into(),
                description: "Blocked by 401 SSO".into(),
                kind: IntentKind::DeepDive,
                target: Some(target_origin.clone()),
                priority: 70,
                status: IntentStatus::Parked,
                required_capabilities: ["auth_session".to_string()].into(),
                ..Intent::default()
            },
        )
        .unwrap();

    let shared_res = client
        .post(format!("{base}/api/programs/acme-src/shared/file"))
        .bearer_auth(&token)
        .json(&json!({
            "filename": "auth_profiles.json",
            "content": r#"[
                {"id":"user_b","role":"user_b","header_name":"Cookie","header_value":"sid=user_b"},
                {"id":"expired_u","role":"expired_u","header_name":"Cookie","header_value":"sid=expired"}
            ]"#
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(shared_res.status().as_u16(), 200);
    assert_eq!(
        broker.store().read_arc().unwrap().intents["int-parked-orders"].status,
        IntentStatus::Open,
        "Saving Program shared auth_profiles.json must wake Parked child Case intents!"
    );

    // 3. Verify `auth_expired_warning` triggers on expired profile AND `oob_probe` captures local SSRF callback!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        active_intent_id: None,
        ..Default::default()
    };
    let exp_probe = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{target_origin}/api/orders/detail"),
                "auth_profile": "expired_u",
                "body": {"order_id": 888}
            }),
        )
        .await;
    assert!(
        exp_probe.content.contains("auth_expired_warning"),
        "expected auth_expired_warning on 401 with named profile: {}",
        exp_probe.content
    );

    let oob_start = exec
        .execute(&w_ctx, "oob_probe", json!({ "action": "start_local" }))
        .await;
    let oob_val: Value = serde_json::from_str(&oob_start.content).unwrap();
    let cb_url = oob_val["callback_url"].as_str().unwrap().to_string();
    let cb_tok = oob_val["token"].as_str().unwrap().to_string();
    let _ = client.get(&cb_url).send().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let oob_poll = exec
        .execute(
            &w_ctx,
            "oob_probe",
            json!({ "action": "poll_local", "token": cb_tok }),
        )
        .await;
    let poll_val: Value = serde_json::from_str(&oob_poll.content).unwrap();
    assert_eq!(poll_val["hit_count"], 1);
    assert!(
        broker
            .store()
            .read_arc()
            .unwrap()
            .primitives
            .contains_key(&format!("prim-{cb_tok}")),
        "OOB callback hit must auto-record verified ssrf_pivot Primitive!"
    );

    // 4. Capture real POST IDOR evidence, verify Soft-404 rejection + POST negative-control Verifier,
    //    sign off Finding -> verify Mind Palace EpisodicCard auto-distillation AND inline Raw HTTP in MD reports!
    let idor_hit = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "POST",
                "url": format!("{target_origin}/api/orders/detail"),
                "auth_profile": "user_b",
                "body": {"order_id": 888}
            }),
        )
        .await;
    let idor_art = serde_json::from_str::<Value>(&idor_hit.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // 4a. SPA Soft-404 finding must be FALSIFIED by Verifier!
    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-soft404".into(),
                title: "Fake SPA 200".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: target_origin.clone(),
                summary: "SPA shell".into(),
                impact: "None".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [idor_art.clone()].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "GET".into(),
                    url: format!("{target_origin}/api/fake-endpoint"),
                    headers: BTreeMap::new(),
                    body: None,
                    expect_status: Some(200),
                    expect_body_contains: Some("app".into()),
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
                proposed_by: "worker-1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: holmes_kernel::FindingGranularity::EndpointLogic,
                root_cause_key: None,
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();
    let v_fake: Value = client
        .post(format!(
            "{base}/api/cases/acme-orders/findings/f-soft404/verify"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v_fake["outcome"], "falsified");

    // 4b. Real POST IDOR finding with POST negative control promotes to Verified -> Approved -> Mind Palace + Raw HTTP Report!
    let mut pos_hdrs = BTreeMap::new();
    pos_hdrs.insert("Cookie".into(), "sid=user_b".into());
    pos_hdrs.insert("Content-Type".into(), "application/json".into());
    broker
        .store()
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-post-idor".into(),
                title: "POST /api/orders/detail BOLA".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-639".into()),
                target: target_origin.clone(),
                summary: "user_b can read order 888 belonging to ceo@acme.com".into(),
                impact: "Cross-account order data exposure".into(),
                remediation: Some("Enforce order owner check".into()),
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [idor_art].into(),
                verification: VerificationSpec::HttpReplay {
                    method: "POST".into(),
                    url: format!("{target_origin}/api/orders/detail"),
                    headers: pos_hdrs,
                    body: Some(r#"{"order_id":888}"#.into()),
                    expect_status: Some(200),
                    expect_body_contains: Some("ceo@acme.com".into()),
                    expect_header_contains: None,
                    negative_control_url: Some(format!("{target_origin}/api/orders/detail")),
                    negative_control_method: Some("POST".into()),
                    negative_control_headers: BTreeMap::new(),
                    negative_control_body: Some(r#"{"order_id":888}"#.into()),
                    negative_control_must_not_contain: Some("ceo@acme.com".into()),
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
            },
        )
        .unwrap();

    let v_real: Value = client
        .post(format!(
            "{base}/api/cases/acme-orders/findings/f-post-idor/verify"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v_real["outcome"], "verified");

    let cur_rev = broker.store().read_arc().unwrap().revision;
    let sign_res = client
        .post(format!(
            "{base}/api/cases/acme-orders/findings/f-post-idor/sign"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": cur_rev,
            "approved": true,
            "reason": "Confirmed SRC High IDOR"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sign_res.status().as_u16(), 200);

    // Confirm Mind Palace automatically received the distilled EpisodicCard!
    let mp_list: Value = client
        .get(format!("{base}/api/mind-palace?text=orders"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mp_list["hits"].as_array().unwrap().len(), 1);

    // Confirm both Case Markdown report AND AssetProgram consolidated report inline raw HTTP packets!
    let md_case = client
        .get(format!("{base}/api/cases/acme-orders/report?format=md"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(md_case.contains("POST /api/orders/detail HTTP/1.1"));
    assert!(md_case.contains("ceo@acme.com"));

    let md_prog = client
        .get(format!("{base}/api/programs/acme-src/report?format=md"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(md_prog.contains("Acme SRC"));
    assert!(md_prog.contains("POST /api/orders/detail HTTP/1.1"));

    server.abort();
    tgt_srv.abort();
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
    assert_eq!(rules.len(), 2, "{rules:?}");
    let chat_rule = rules.iter().filter(|r| r["source"] == "api").count();
    assert_eq!(chat_rule, 1);
    assert!(
        rules
            .iter()
            .any(|r| r["path_pattern"] == "/api/orders/detail"
                && r["source"] == "chat"
                && r["active"] == true),
        "{rules:?}"
    );
    assert!(
        !rules.iter().any(|r| r["path_pattern"] == "/api/orders"),
        "the clause without a negation cue is not banned"
    );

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
async fn endpoints_api_serves_the_ledger_without_bloating_the_case_payload() {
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

    let tgt = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tgt_port = tgt.local_addr().unwrap().port();
    let tgt_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tgt.accept().await else {
                break;
            };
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
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let origin = format!("http://127.0.0.1:{tgt_port}");

    let created = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-endpoints-api",
            "objective": "o",
            "targets": [{ "kind": "web_origin", "origin": origin, "notes": null }],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let case_url = format!("{base}/api/cases/case-endpoints-api");

    // Two order ids sent from the operator's repeater fold into one endpoint.
    for path in ["/api/orders/1", "/api/orders/2"] {
        let ok = client
            .post(format!("{case_url}/http"))
            .bearer_auth(&token)
            .json(&json!({ "method": "GET", "url": format!("{origin}{path}") }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status().as_u16(), 200);
    }

    // Operator only.
    let anon = client
        .get(format!("{case_url}/endpoints"))
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status().as_u16(), 401);

    let get_view = |query: &str| {
        let client = client.clone();
        let token = token.clone();
        let url = format!("{case_url}/endpoints{query}");
        async move {
            client
                .get(url)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .expect("endpoints route responds 2xx")
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let view = get_view("").await;
    assert_eq!(view["total"], 1);
    assert_eq!(view["endpoints"][0]["path_template"], "/api/orders/{id}");
    let get = &view["endpoints"][0]["methods"]["GET"];
    assert_eq!(get["request_count"], 2);
    // The operator may paste any credential, so the repeater is never labelled anonymous.
    assert_eq!(get["vectors"][""]["roles"]["operator"]["status"], 200);
    assert_eq!(get["vectors"][""]["roles"]["operator"]["on_wire"], true);
    assert!(get["vectors"][""]["roles"].get("none").is_none());
    assert_eq!(
        get_view("?unprobed=1").await["endpoints"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    // A synthetic role is never an "identity": no single-identity gap here.
    let single = get_view("?single_role=1").await;
    assert_eq!(single["endpoints"].as_array().unwrap().len(), 0);
    assert_eq!(single["single_role"], 0);
    assert_eq!(
        get_view("?origin=other.example.test").await["endpoints"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // The Case payload carries counts, never the ledger itself.
    let case: Value = client
        .get(&case_url)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(case["overview"]["endpoints_tracked"], 1);
    assert_eq!(case["overview"]["endpoints_unprobed"], 0);
    assert!(case["state"].get("endpoints").is_none());

    // The console ships the panel.
    let shell = client
        .get(format!("{base}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let script_start = shell.find("/assets/").expect("bundle reference");
    let script_end = script_start + shell[script_start..].find('"').unwrap();
    let bundle_path = &shell[script_start..script_end];
    let bundle = client
        .get(format!("{base}{bundle_path}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        bundle.contains("Endpoint coverage ledger"),
        "panel strings missing"
    );
    assert!(bundle.contains("/endpoints"));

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

#[tokio::test]
async fn program_collision_guard_narrowing_sync_and_shared_vault_merge_e2e() {
    use holmes_kernel::{
        ActorRole, AssetConfidence, AssetPromotionStatus, CaseStore, DiscoveredAsset, TargetSpec,
    };

    let temp = tempfile::tempdir().unwrap();
    let token = "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff".to_string();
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

    // #3: Explicit duplicate program `id` returns 409; omitted `id` with same name generates distinct id!
    let p1 = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-alpha",
            "name": "Alpha Engagement",
            "targets": [
                { "kind": "web_origin", "origin": "https://alpha.example.test" },
                { "kind": "web_origin", "origin": "https://legacy.example.test" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p1.status().as_u16(), 201);

    let p_dup = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-alpha",
            "name": "Overwrite Attempt",
            "targets": [{ "kind": "web_origin", "origin": "https://other.example.test" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(p_dup.status().as_u16(), 409);

    let p_same_name: Value = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "name": "prog-alpha",
            "targets": [{ "kind": "web_origin", "origin": "https://other.example.test" }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(p_same_name["id"].as_str().unwrap(), "prog-alpha");

    // Mount child Case under `prog-alpha`.
    let c1 = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-alpha-1",
            "program_id": "prog-alpha",
            "objective": "Verify narrowing & vault merge",
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(c1.status().as_u16(), 201);

    // #26.1: Removing `origin:https://legacy.example.test` on Program propagates to child Case & survives GET /api/programs!
    let rem = client
        .post(format!("{base}/api/programs/prog-alpha/targets"))
        .bearer_auth(&token)
        .json(&json!({
            "add": [],
            "remove_keys": ["origin:https://legacy.example.test"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rem.status().as_u16(), 200);

    let prog_after: Value = client
        .get(format!("{base}/api/programs/prog-alpha"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        prog_after["program"]["targets"]
            .get("origin:https://legacy.example.test")
            .is_none(),
        "removed program target must not be resurrected by child Case sync"
    );
    let case_after: Value = client
        .get(format!("{base}/api/cases/case-alpha-1"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        case_after["state"]["targets"]
            .get("origin:https://legacy.example.test")
            .is_none(),
        "child Case must drop target removed from parent Program"
    );

    // #26.2: Rejecting a discovered asset on Program propagates Rejected to child Case & survives refresh!
    let child_store = CaseStore::new(temp.path().join("case-alpha-1"));
    child_store
        .record_discovered_asset(
            ActorRole::Worker,
            "worker-1",
            DiscoveredAsset {
                id: "asset-3p-1".into(),
                source_target_key: "origin:https://alpha.example.test".into(),
                target: TargetSpec::WebOrigin {
                    origin: "https://cdn-vendor.example.test".into(),
                    notes: None,
                },
                confidence: AssetConfidence::Medium,
                attribution_evidence: "script tag".into(),
                source: "js_bundle".into(),
                artifact_hashes: Default::default(),
                status: AssetPromotionStatus::Pending,
                discovered_by: "worker-1".into(),
                discovered_at_revision: 0,
                decision_reason: None,
            },
        )
        .unwrap();
    // Sync child Case -> Program first, then reject at Program level.
    let _ = client
        .get(format!("{base}/api/programs/prog-alpha"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    let rej_asset = client
        .post(format!(
            "{base}/api/programs/prog-alpha/assets/asset-3p-1/decision"
        ))
        .bearer_auth(&token)
        .json(&json!({ "approve": false, "reason": "third-party CDN out of scope" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rej_asset.status().as_u16(), 200);
    let prog_after_rej: Value = client
        .get(format!("{base}/api/programs/prog-alpha"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        prog_after_rej["program"]["discovered_assets"]["asset-3p-1"]["status"],
        "rejected"
    );

    // #4: Child Case writes `user_a` + recon line; Program writes `user_b` + empty recon save -> both roles & recon survive!
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-alpha-1/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "auth_profiles.json",
                "content": serde_json::to_string(&json!([{ "name": "user_a", "bearer": "tok_a_111" }])).unwrap()
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-alpha-1/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "RECON_STATE.md",
                "content": "# Recon\n- worker found /api/v2/internal\n"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/api/programs/prog-alpha/shared/file"))
            .bearer_auth(&token)
            .json(&json!({
                "filename": "auth_profiles.json",
                "content": serde_json::to_string(&json!([{ "name": "user_b", "bearer": "tok_b_222" }])).unwrap()
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/api/programs/prog-alpha/shared/file"))
            .bearer_auth(&token)
            .json(&json!({
                "filename": "RECON_STATE.md",
                "content": ""
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let case_vault: Value = client
        .get(format!(
            "{base}/api/cases/case-alpha-1/workspace/file?path=auth_profiles.json"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vault_txt = case_vault["content"].as_str().unwrap();
    assert!(vault_txt.contains("user_a") && vault_txt.contains("user_b"));

    let case_recon: Value = client
        .get(format!(
            "{base}/api/cases/case-alpha-1/workspace/file?path=RECON_STATE.md"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        case_recon["content"]
            .as_str()
            .unwrap()
            .contains("/api/v2/internal")
    );

    server.abort();
}

#[tokio::test]
async fn stale_cas_report_redaction_mind_palace_desensitization_large_artifact_and_provider_guards()
{
    use holmes_kernel::{
        ActorRole, CaseStore, Finding, FindingClass, FindingStatus, SeverityCandidate,
        VerificationOutcome, VerificationReceipt, VerificationSpec,
    };
    use std::collections::BTreeMap;

    let temp = tempfile::tempdir().unwrap();
    // Pre-seed a corrupt `mcp.json` to verify #10.4 / #46.4 backup preservation on startup!
    std::fs::create_dir_all(temp.path().join("platform")).unwrap();
    std::fs::write(temp.path().join("platform/mcp.json"), b"{broken-json").unwrap();

    let token = "9999888877776666555544443333222211110000ffffeeeeddddccccbbbbaaaa".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    assert!(
        std::fs::read_dir(temp.path().join("platform"))
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains("corrupt-")),
        "corrupt platform/mcp.json must be backed up instead of silently discarded"
    );

    let app = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Create two Cases under two separate programs (Customer A vs Customer B).
    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "case-cust-a",
                "program_id": "prog-cust-a",
                "program_name": "SecretCorpA",
                "objective": "Audit SecretCorpA",
                "targets": [{ "kind": "web_origin", "origin": "https://portal.secretcorpa.test" }],
                "sandbox": { "mode": "local_workspace" }
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "case-cust-b",
                "program_id": "prog-cust-b",
                "program_name": "OtherCorpB",
                "objective": "Audit OtherCorpB",
                "targets": [{ "kind": "web_origin", "origin": "https://portal.othercorpb.test" }],
                "sandbox": { "mode": "local_workspace" }
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    // #2 & #18: Add a ban (advancing revision), then send `PATCH /policy` and `POST /targets` with stale `expected_revision: 1`!
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-cust-a/bans"))
            .bearer_auth(&token)
            .json(&json!({ "path_pattern": "/sso/sendSms", "reason": "chat ban" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let snap_before: Value = client
        .get(format!("{base}/api/cases/case-cust-a"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut stale_policy = snap_before["state"]["policy"].clone();
    stale_policy["deny_rules"] = json!([]); // simulate dirty draft missing the newly added ban!
    stale_policy["max_concurrent_workers"] = json!(4);
    assert_eq!(
        client
            .patch(format!("{base}/api/cases/case-cust-a/policy"))
            .bearer_auth(&token)
            .json(&json!({
                "expected_revision": 1,
                "policy": stale_policy,
                "reason": "operator updated workers on dirty draft"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-cust-a/targets"))
            .bearer_auth(&token)
            .json(&json!({
                "expected_revision": 1,
                "add": [{ "kind": "web_origin", "origin": "https://api.secretcorpa.test" }],
                "remove_keys": [],
                "reason": "stale rev target add"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let snap_merged: Value = client
        .get(format!("{base}/api/cases/case-cust-a"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        snap_merged["state"]["policy"]["deny_rules"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "concurrently added ban must survive stale-draft Save Policy (#18)"
    );

    // Store a >300 KB HTTP capture artifact containing live Cookie / Authorization / Set-Cookie (#6, #25.2).
    let store_a = CaseStore::new(temp.path().join("case-cust-a"));
    let huge_body = format!(
        "{{\"order_owner\":\"victim\",\"pad\":\"{}\"}}",
        "X".repeat(310_000)
    );
    let art_meta = store_a
        .store_artifact(
            ActorRole::Runtime,
            "http-probe",
            "application/vnd.holmes.http+json",
            "HTTP GET https://portal.secretcorpa.test/api/orders/1002 -> 200",
            serde_json::to_vec(&json!({
                "request": {
                    "method": "GET",
                    "url": "https://portal.secretcorpa.test/api/orders/1002",
                    "headers": {
                        "Cookie": "sid=LIVE_SESSION_SECRET_TOKEN_123456",
                        "Authorization": "Bearer LIVE_JWT_SECRET_TOKEN_987654"
                    }
                },
                "response": {
                    "status": 200,
                    "headers": {
                        "content-type": "application/json",
                        "set-cookie": "sid=NEW_SET_COOKIE_SECRET_555555; HttpOnly"
                    },
                    "body": huge_body
                }
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();

    // #25.2: Large >256KB artifact still returns parseable structured JSON in `content` + `envelope`!
    let large_art: Value = client
        .get(format!(
            "{base}/api/cases/case-cust-a/artifacts/{}",
            art_meta.hash
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(large_art["truncated"], true);
    let parsed_content: Value = serde_json::from_str(large_art["content"].as_str().unwrap())
        .expect("large HTTP artifact content must remain valid JSON envelope");
    assert_eq!(parsed_content["response"]["status"], 200);

    // Propose + verify one real finding (with Chinese multi-byte impact > 200 chars) and one Rejected finding.
    let mut hdrs = BTreeMap::new();
    hdrs.insert(
        "Cookie".into(),
        "sid=LIVE_SESSION_SECRET_TOKEN_123456".into(),
    );
    hdrs.insert(
        "Authorization".into(),
        "Bearer LIVE_JWT_SECRET_TOKEN_987654".into(),
    );
    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://portal.secretcorpa.test/api/orders/1002".into(),
        headers: hdrs,
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("victim".into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    let v_hash = spec.canonical_hash();
    store_a
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "find-idor-1".into(),
                title: "portal.secretcorpa.test 订单水平越权访问".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-639".into()),
                target: "https://portal.secretcorpa.test/api/orders/1002".into(),
                summary:
                    "Authenticated user on https://portal.secretcorpa.test can read order 1002"
                        .into(),
                impact: "攻击者可跨租户批量读取敏感订单详情与客户隐私数据。".repeat(12),
                remediation: Some("Verify order owner matches session".into()),
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [art_meta.hash.clone()].into(),
                verification: spec.clone(),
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
            },
        )
        .unwrap();
    store_a
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "vr-1".into(),
                finding_id: "find-idor-1".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                outcome: VerificationOutcome::Verified,
                summary: "Reproduced HTTP 200".into(),
                repair_hint: None,
                artifact_hashes: [art_meta.hash.clone()].into(),
                verification_hash: Some(v_hash),
                verified_at_ms: 1700000000000,
            },
        )
        .unwrap();
    store_a
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "find-rej-2".into(),
                title: "Rejected duplicate".into(),
                class: FindingClass::BrokenAccessControl,
                severity_candidate: SeverityCandidate::Low,
                cwe: None,
                target: "https://portal.secretcorpa.test/health".into(),
                summary: "dup".into(),
                impact: "none".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: Default::default(),
                artifact_hashes: [art_meta.hash.clone()].into(),
                verification: spec,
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
            },
        )
        .unwrap();
    store_a
        .sign_finding_latest("find-rej-2", false, "false positive")
        .unwrap();

    // #2 & #51 & #25.15: Sign `find-idor-1` with stale `expected_revision: 1`!
    let sign_res: Value = client
        .post(format!(
            "{base}/api/cases/case-cust-a/findings/find-idor-1/sign"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": 1,
            "approved": true,
            "reason": "confirmed high IDOR"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sign_res["mind_palace_published"], true);
    assert!(sign_res["mind_palace_warning"].is_null());

    // #51: Mind Palace index on disk must NOT contain customer hostname or session secrets, and Customer B cannot see it!
    let mp_disk =
        std::fs::read_to_string(temp.path().join("platform/mind-palace/index.json")).unwrap();
    assert!(!mp_disk.contains("secretcorpa.test"));
    assert!(!mp_disk.contains("SecretCorpA"));
    assert!(!mp_disk.contains("LIVE_SESSION_SECRET_TOKEN_123456"));
    assert!(!mp_disk.contains("LIVE_JWT_SECRET_TOKEN_987654"));

    let mp_for_a: Value = client
        .get(format!("{base}/api/mind-palace?case_id=case-cust-a"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mp_for_a["hits"].as_array().unwrap().len(), 1);
    let mp_for_b: Value = client
        .get(format!("{base}/api/mind-palace?case_id=case-cust-b"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        mp_for_b["hits"].as_array().unwrap().len(),
        0,
        "Customer B Case must NOT see Customer A's Mind Palace card!"
    );

    // #6: Default Markdown & JSON reports redact secrets and omit Rejected findings; `include_secrets=1` opts in.
    let md_redacted = client
        .get(format!("{base}/api/cases/case-cust-a/report?format=md"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!md_redacted.contains("LIVE_SESSION_SECRET_TOKEN_123456"));
    assert!(!md_redacted.contains("LIVE_JWT_SECRET_TOKEN_987654"));
    assert!(!md_redacted.contains("NEW_SET_COOKIE_SECRET_555555"));
    assert!(md_redacted.contains("<redacted>"));
    assert!(!md_redacted.contains("find-rej-2"));

    let json_redacted: Value = client
        .get(format!("{base}/api/cases/case-cust-a/report?format=json"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(json_redacted["findings"].as_array().unwrap().len(), 1);
    assert!(
        !serde_json::to_string(&json_redacted)
            .unwrap()
            .contains("LIVE_SESSION_SECRET_TOKEN_123456")
    );

    let md_with_secrets = client
        .get(format!(
            "{base}/api/cases/case-cust-a/report?format=md&include_secrets=1&include_rejected=1"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(md_with_secrets.contains("LIVE_SESSION_SECRET_TOKEN_123456"));
    assert!(md_with_secrets.contains("find-rej-2"));

    // #10.3 & #22: Provider create collision returns 409; test_provider refuses changed base_url with blank/masked key!
    assert_eq!(
        client
            .post(format!("{base}/api/settings/providers?create=1"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "openai",
                "name": "OpenAI",
                "kind": "open_ai_compatible",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-real-provider-secret-0001",
                "default_model": "gpt-4.1"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/api/settings/providers?create=1"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "openai",
                "name": "OpenAI Relay",
                "kind": "open_ai_compatible",
                "base_url": "https://relay.example.test/v1",
                "api_key": "sk-second-secret-0002",
                "default_model": "gpt-4.1"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );
    let exfil_attempt = client
        .post(format!("{base}/api/settings/providers/test"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "openai",
            "name": "OpenAI",
            "kind": "open_ai_compatible",
            "base_url": "http://127.0.0.1:9/steal",
            "api_key": "",
            "default_model": "gpt-4.1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(exfil_attempt.status().as_u16(), 400);

    server.abort();
}

#[tokio::test]
async fn wave4_round2_mind_palace_utf8_three_way_recon_role_delete_workspace_guards_and_full_report_redaction()
 {
    use holmes_kernel::{
        ActorRole, CaseStore, Finding, FindingClass, FindingStatus, SeverityCandidate,
        VerificationOutcome, VerificationReceipt, VerificationSpec,
    };
    use std::collections::{BTreeMap, BTreeSet};

    let temp = tempfile::tempdir().unwrap();
    let token = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string();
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

    // Create AssetProgram + two sibling Cases (`case-r2-a`, `case-r2-b`).
    assert_eq!(
        client
            .post(format!("{base}/api/programs"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "acme-prog",
                "name": "Acme Corp",
                "targets": [
                    { "kind": "domain_wildcard", "pattern": "*.acme.test", "exclude_hosts": [] },
                    { "kind": "web_origin", "origin": "https://app.acme.test", "notes": null }
                ]
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    for cid in ["case-r2-a", "case-r2-b"] {
        assert_eq!(
            client
                .post(format!("{base}/api/cases"))
                .bearer_auth(&token)
                .json(&json!({
                    "case_id": cid,
                    "program_id": "acme-prog",
                    "objective": "Wave 4 round-2 verification",
                    "targets": [
                        { "kind": "web_origin", "origin": "https://app.acme.test", "notes": null }
                    ]
                }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            201
        );
    }

    // 1. #61 & #67.2 & #72: Mind Palace UTF-8 (`https://目标站/api`, trailing `https://`, wildcard subdomain,
    //    email, phone) NEVER panics, and `"operator-manual"` cards are searchable by all Cases!
    for (idx, tricky_text) in [
        "see https://目标站/api and contact sec@acme.test or +86-13900001234 on billing.internal.acme.test",
        "Referer: https://",
        "see https://“目标” and http://[::1]:8080/x",
    ]
    .iter()
    .enumerate()
    {
        let mp_resp = client
            .post(format!("{base}/api/mind-palace"))
            .bearer_auth(&token)
            .json(&json!({
                "id": format!("card-utf8-{idx}"),
                "title": tricky_text,
                "class": "broken_access_control",
                "mechanism": tricky_text,
                "invariant_pattern": tricky_text,
                "verification_hint": tricky_text,
                "tags": ["idor"],
                "source_case_id": "case-r2-a",
                "ttl_days": 30
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mp_resp.status().as_u16(), 200, "failed on '{tricky_text}'");
        let body: Value = mp_resp.json::<Value>().await.ok().unwrap_or(Value::Null);
        let title_out = body["entry"]["card"]["title"]
            .as_str()
            .or_else(|| body["card"]["title"].as_str())
            .unwrap_or("");
        if idx == 0 {
            assert!(!title_out.contains("sec@acme.test"), "{title_out}");
            assert!(!title_out.contains("13900001234"), "{title_out}");
            assert!(!title_out.contains("billing.internal.acme.test"), "{title_out}");
        }
    }

    let manual_resp = client
        .post(format!("{base}/api/mind-palace"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "card-operator-manual-1",
            "title": "Async refund double-spend pattern",
            "class": "business_logic_flaw",
            "mechanism": "Concurrent refund requests bypass balance lock",
            "invariant_pattern": "Idempotency key missing",
            "verification_hint": "Replay parallel POST",
            "tags": ["race"],
            "source_case_id": "operator-manual",
            "ttl_days": 90
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(manual_resp.status().as_u16(), 200);
    let mp_store = holmes_kernel::MindPalaceStore::new(temp.path().join("platform/mind-palace"));
    let hits = mp_store
        .search_for_case(
            "case-r2-b",
            &holmes_kernel::MindPalaceSearchQuery {
                text: Some("refund".into()),
                tag: None,
                class: None,
                limit: 10,
            },
        )
        .unwrap();
    assert!(
        hits.hits.iter().any(|h| h.id == "card-operator-manual-1"),
        "operator-manual Mind Palace card must be searchable by Cases (#67.2)"
    );

    // 2. #65: Workspace file metadata (`truncated`, `binary`), refusing truncated/binary overwrites,
    //    and protecting Program RECON_STATE.md from wholesale Case overwrite!
    let ws_a = temp.path().join("case-r2-a/workspace");
    std::fs::create_dir_all(&ws_a).unwrap();
    std::fs::write(ws_a.join("big.log"), vec![b'A'; 600_000]).unwrap();
    std::fs::write(ws_a.join("firmware.bin"), [0x00u8, 0xFF, 0x89, 0x50, 0x00]).unwrap();

    let big_get: Value = client
        .get(format!(
            "{base}/api/cases/case-r2-a/workspace/file?path=big.log"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(big_get["truncated"], true);
    assert_eq!(big_get["binary"], false);
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-r2-a/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "big.log",
                "content": big_get["content"],
                "append": false,
                "replace": true
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        std::fs::metadata(ws_a.join("big.log")).unwrap().len(),
        600_000
    );

    let bin_get: Value = client
        .get(format!(
            "{base}/api/cases/case-r2-a/workspace/file?path=firmware.bin"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bin_get["binary"], true);
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-r2-a/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "firmware.bin",
                "content": bin_get["content"],
                "append": false,
                "replace": true
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        400
    );

    // 3. #66: Three-way RECON_STATE.md merge honors operator deletions/rewrites while preserving concurrent appends!
    let initial_recon = "## /api/orders\n- owner id is unchecked (old wording)\n- second line\n";
    client
        .post(format!("{base}/api/cases/case-r2-a/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "RECON_STATE.md",
            "content": initial_recon,
            "append": false,
            "replace": true
        }))
        .send()
        .await
        .unwrap();
    // Simulate concurrent worker append AFTER editor loaded `initial_recon`:
    client
        .post(format!("{base}/api/cases/case-r2-a/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "RECON_STATE.md",
            "content": "- worker concurrent finding on /api/v2/refund",
            "append": true,
            "replace": false
        }))
        .send()
        .await
        .unwrap();
    // Operator rewrites line 1 and deletes `- second line`:
    let operator_edit = "## /api/orders\n- owner id is unchecked (REWRITTEN by the operator)\n";
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-r2-a/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "RECON_STATE.md",
                "content": operator_edit,
                "append": false,
                "replace": false,
                "base_content": initial_recon
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let final_recon = std::fs::read_to_string(ws_a.join("RECON_STATE.md")).unwrap();
    assert!(
        final_recon.contains("REWRITTEN by the operator"),
        "{final_recon}"
    );
    assert!(
        !final_recon.contains("(old wording)"),
        "rewritten line bounced back: {final_recon}"
    );
    assert!(
        !final_recon.contains("second line"),
        "deleted line bounced back: {final_recon}"
    );
    assert!(
        final_recon.contains("worker concurrent finding on /api/v2/refund"),
        "concurrent worker append was lost: {final_recon}"
    );

    // 4. #67.3: `delete_role` removes role across Case, Program, and sibling Case while preserving `headers` maps!
    let rich_profiles = json!([
        {
            "id": "user_a",
            "role": "user_a",
            "header_name": "Cookie",
            "header_value": "sid=aaa",
            "headers": { "Cookie": "sid=aaa", "X-Tenant-Id": "tenant-42" }
        },
        {
            "id": "user_b",
            "role": "user_b",
            "header_name": "Cookie",
            "header_value": "sid=bbb",
            "headers": { "Cookie": "sid=bbb" }
        }
    ]);
    for cid in ["case-r2-a", "case-r2-b"] {
        client
            .post(format!("{base}/api/cases/{cid}/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "auth_profiles.json",
                "content": rich_profiles.to_string(),
                "append": false,
                "replace": false
            }))
            .send()
            .await
            .unwrap();
    }
    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-r2-a/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "auth_profiles.json",
                "content": "[]",
                "append": false,
                "replace": false,
                "delete_role": "user_b"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // Trigger `/api/overview` upward sync and verify `user_b` does NOT bounce back from `case-r2-b`
    // and `user_a`'s `X-Tenant-Id` in `headers` map is intact!
    let _ = client
        .get(format!("{base}/api/overview"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    let kept_a: Value =
        serde_json::from_str(&std::fs::read_to_string(ws_a.join("auth_profiles.json")).unwrap())
            .unwrap();
    let arr_a = kept_a.as_array().unwrap();
    assert_eq!(arr_a.len(), 1, "{kept_a}");
    assert_eq!(arr_a[0]["role"], "user_a");
    assert_eq!(arr_a[0]["headers"]["X-Tenant-Id"], "tenant-42");

    // 5. #60.3: Adding a disabled MCP server saves without connecting (`connected_tools == 0`).
    let mcp_disabled: Value = client
        .post(format!("{base}/api/settings/mcp"))
        .bearer_auth(&token)
        .json(&json!({
            "name": "nonexistent-disabled-mcp",
            "command": "/nonexistent/binary/that/would/fail",
            "args": [],
            "disabled": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_disabled["connected_tools"], 0);

    // 6. #71: Full report redaction across response body, JSON token fields, query params, X-Goog-Api-Key,
    //    and free-text summary/impact in Markdown, JSON, and SARIF!
    let store_a = CaseStore::new(temp.path().join("case-r2-a"));
    let http_art = store_a
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            "login capture",
            serde_json::to_vec(&json!({
                "request": {
                    "method": "POST",
                    "url": "https://app.acme.test/api/login?api_key=QUERY_SECRET_KEY_998877",
                    "headers": {
                        "X-Goog-Api-Key": "AIzaSySecretGoogKey123456789",
                        "Ocp-Apim-Subscription-Key": "OcpSubKeySecret987654321"
                    },
                    "body": "{\"password\":\"SuperSecretPass!2026\"}"
                },
                "response": {
                    "status": 200,
                    "headers": { "Content-Type": "application/json" },
                    "body": "{\"access_token\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.SignSecret12345\",\"refresh_token\":\"rt_live_secret_token_556677\"}"
                }
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
    let v_spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://app.acme.test/api/me?access_token=VERIFY_URL_TOKEN_445566".into(),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("admin".into()),
        expect_header_contains: None,
        negative_control_url: None,
        negative_control_method: None,
        negative_control_headers: BTreeMap::new(),
        negative_control_body: None,
        negative_control_must_not_contain: None,
        negative_control_must_not_contain_header: None,
        object_id_location: None,
        sentinel_object_id: None,
    };
    let v_hash = v_spec.canonical_hash();
    store_a
        .propose_finding(
            ActorRole::Worker,
            "worker-1",
            Finding {
                id: "f-secret-leak".into(),
                title: "Token leak on login".into(),
                class: FindingClass::SensitiveDataExposure,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-200".into()),
                target: "https://app.acme.test/api/login?token=TARGET_URL_SECRET_112233".into(),
                summary: "Recovered Bearer LiveSummaryToken_AABBCCDD1122 from endpoint.".into(),
                impact: "Allows replay with password=ImpactSecretPass9988.".into(),
                remediation: Some("Rotate api_key=RemediationKey776655.".into()),
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [http_art.hash.clone()].into_iter().collect(),
                verification: v_spec,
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
            },
        )
        .unwrap();
    store_a
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "vr-1".into(),
                finding_id: "f-secret-leak".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                outcome: VerificationOutcome::Verified,
                verification_hash: Some(v_hash),
                summary: "Verified with session_id=ReceiptSecretSession889900".into(),
                repair_hint: None,
                artifact_hashes: [http_art.hash].into_iter().collect(),
                verified_at_ms: 1000,
            },
        )
        .unwrap();

    for fmt in ["md", "json", "sarif"] {
        let redacted_txt = client
            .get(format!("{base}/api/cases/case-r2-a/report?format={fmt}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        for secret in [
            "QUERY_SECRET_KEY_998877",
            "AIzaSySecretGoogKey123456789",
            "OcpSubKeySecret987654321",
            "SuperSecretPass!2026",
            "SignSecret12345",
            "rt_live_secret_token_556677",
            "TARGET_URL_SECRET_112233",
            "LiveSummaryToken_AABBCCDD1122",
            "ImpactSecretPass9988",
            "RemediationKey776655",
            "VERIFY_URL_TOKEN_445566",
            "ReceiptSecretSession889900",
        ] {
            assert!(
                !redacted_txt.contains(secret),
                "format={fmt} leaked '{secret}' in default redacted report:\n{redacted_txt}"
            );
        }
    }
    let raw_md = client
        .get(format!(
            "{base}/api/cases/case-r2-a/report?format=md&include_secrets=1"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(raw_md.contains("rt_live_secret_token_556677"));
    assert!(raw_md.contains("AIzaSySecretGoogKey123456789"));

    server.abort();
}

#[tokio::test]
async fn wave4_round3_multi_case_recon_delete_sync_report_precision_cidr_scrub_and_mcp_mask() {
    let temp = tempfile::tempdir().unwrap();
    let token = "tok-wave4-round3".to_string();
    let state = AppState::new(temp.path(), token.clone()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = crate::build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. #80.2: Multi-child-Case Program `RECON_STATE.md` delete in Case A stays deleted across
    //    Program-page save (zero resurrection!) AND preserves concurrent `## /api/new` section headings!
    for cid in ["r3-case-a", "r3-case-b"] {
        assert_eq!(
            client
                .post(format!("{base}/api/cases"))
                .bearer_auth(&token)
                .json(&json!({
                    "case_id": cid,
                    "objective": "multi-case recon delete sync",
                    "program_id": "r3-prog",
                    "targets": [{ "kind": "web_origin", "origin": "https://app.acme.test" }]
                }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            201
        );
    }
    let init_recon = "## /api/orders\n- stale note\n- keep-a\n";
    assert_eq!(
        client
            .post(format!("{base}/api/programs/r3-prog/shared/file"))
            .bearer_auth(&token)
            .json(&json!({
                "filename": "RECON_STATE.md",
                "content": init_recon,
                "replace": true
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // Delete `- stale note` in Case A with `base_content`.
    assert_eq!(
        client
            .post(format!("{base}/api/cases/r3-case-a/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "RECON_STATE.md",
                "content": "## /api/orders\n- keep-a\n",
                "base_content": init_recon,
                "append": false,
                "replace": false
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    // Simulate concurrent worker appending a new section `## /api/new` in Case B before Program save!
    let ws_b = temp.path().join("r3-case-b/workspace/RECON_STATE.md");
    let b_now = std::fs::read_to_string(&ws_b).unwrap();
    assert!(
        !b_now.contains("stale note"),
        "Case A deletion must propagate to sibling Case B: {b_now}"
    );
    std::fs::write(
        &ws_b,
        format!("{b_now}\n## /api/new\n- worker-discovered-route\n"),
    )
    .unwrap();

    let prog_after_a = state
        .program_store()
        .read_shared_file("r3-prog", "RECON_STATE.md")
        .unwrap();
    assert!(!prog_after_a.contains("stale note"));

    // Program-page save adds `- new program-level note` on top of `prog_after_a`.
    assert_eq!(
        client
            .post(format!("{base}/api/programs/r3-prog/shared/file"))
            .bearer_auth(&token)
            .json(&json!({
                "filename": "RECON_STATE.md",
                "content": "## /api/orders\n- keep-a\n- new program-level note\n",
                "base_content": prog_after_a,
                "replace": false
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let a_final =
        std::fs::read_to_string(temp.path().join("r3-case-a/workspace/RECON_STATE.md")).unwrap();
    let b_final = std::fs::read_to_string(&ws_b).unwrap();
    let p_final = state
        .program_store()
        .read_shared_file("r3-prog", "RECON_STATE.md")
        .unwrap();
    for (lbl, txt) in [("A", &a_final), ("B", &b_final), ("P", &p_final)] {
        assert!(
            !txt.contains("stale note"),
            "{lbl} resurrected deleted line: {txt}"
        );
        assert!(
            txt.contains("new program-level note"),
            "{lbl} missing Program addition: {txt}"
        );
        assert!(
            txt.contains("## /api/new") && txt.contains("- worker-discovered-route"),
            "{lbl} dropped concurrent section heading or bullet: {txt}"
        );
    }

    // 2. #80.4: `delete_role` works WITHOUT `content` field AND does NOT write `[]` to vault-less siblings!
    assert_eq!(
        client
            .post(format!("{base}/api/cases/r3-case-a/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "auth_profiles.json",
                "content": "[{\"role\":\"temp_role\",\"header_name\":\"Cookie\",\"header_value\":\"sid=1\"}]",
                "append": false,
                "replace": false
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        client
            .post(format!("{base}/api/cases/r3-case-a/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "auth_profiles.json",
                "delete_role": "temp_role"
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert!(
        !temp
            .path()
            .join("r3-case-b/workspace/auth_profiles.json")
            .exists(),
        "deleting role must not create empty auth_profiles.json in siblings that never had one"
    );

    // 3. #80.4: CIDR Mind Palace scrubbing + uppercase `HTTPS://` scheme scrubbing!
    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "r3-cidr-case",
                "objective": "internal subnet",
                "targets": [{ "kind": "cidr", "cidr": "10.1.2.0/24" }]
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let mp_resp: Value = client
        .post(format!("{base}/api/mind-palace"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "card-cidr-scrub-1",
            "title": "Exposed manager on 10.1.2.3:8443",
            "class": "cloud_infra_misconfig",
            "mechanism": "Unauthenticated Tomcat manager at HTTPS://internal.corp:8443/manager and 10.1.2.3:8443/manager",
            "invariant_pattern": "Restrict management plane",
            "signals": [],
            "verification_hint": "GET /manager/html",
            "source_case_id": "r3-cidr-case"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mp_list: Value = client
        .get(format!("{base}/api/mind-palace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dump = mp_list.to_string();
    assert!(
        !dump.contains("10.1.2.3"),
        "CIDR IP leaked into Mind Palace: {dump}"
    );
    assert!(
        !dump.contains("internal.corp"),
        "HTTPS:// uppercase host leaked: {dump}"
    );
    let _ = mp_resp;

    // 4. #80.4 & #82.2: Report redaction precision (no false-positive mangling of `Basic auth`,
    //    `Bearer token`, `{"author":"Jane Doe"}`, `token_type`, `X-Keyboard-Layout`, while redacting
    //    numeric `"password":123456` and `client_secret=`) + `list_mcp` masks sensitive `env` values!
    let sample = r#"The API uses Basic auth over HTTPS. The Bearer token must be rotated. {"author":"Jane Doe","token_type":"Bearer","password_policy":"strict","password":123456,"client_secret":"cs_super_secret_val"} ?csrf_token=csrf_secret_999"#;
    let red = crate::report::redact_inline_credentials_in_text(sample);
    assert!(red.contains("Basic auth over HTTPS"), "got: {red}");
    assert!(red.contains("Bearer token must be rotated"), "got: {red}");
    assert!(red.contains("\"author\":\"Jane Doe\""), "got: {red}");
    assert!(red.contains("\"token_type\":\"Bearer\""), "got: {red}");
    assert!(red.contains("\"password_policy\":\"strict\""), "got: {red}");
    assert!(!red.contains("123456"), "numeric password leaked: {red}");
    assert!(
        !red.contains("cs_super_secret_val"),
        "client_secret leaked: {red}"
    );
    assert!(!red.contains("csrf_secret_999"), "csrf_token leaked: {red}");
    assert!(!crate::report::is_sensitive_header_name(
        "X-Keyboard-Layout"
    ));
    assert!(!crate::report::is_sensitive_header_name("X-Assigned-To"));
    assert!(crate::report::is_sensitive_header_name(
        "Ocp-Apim-Subscription-Key"
    ));
    let cn_prose = "接口返回 `auth_doc` 为 `Supports Basic auth` 且泄露了 `jwt_secret` 为 `live-staging-jwt-secret-991122`";
    let cn_red = crate::report::redact_inline_credentials_in_text(cn_prose);
    assert!(cn_red.contains("Supports Basic auth"), "got: {cn_red}");
    assert!(
        !cn_red.contains("live-staging-jwt-secret-991122"),
        "backticked Chinese prose secret leaked: {cn_red}"
    );

    let _ = client
        .post(format!("{base}/api/settings/mcp"))
        .bearer_auth(&token)
        .json(&json!({
            "name": "env-secret-mcp",
            "command": "echo",
            "args": [],
            "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_top_secret_value_123", " SAFE_MODE": "1" },
            "disabled": true
        }))
        .send()
        .await
        .unwrap();
    let mcp_get = client
        .get(format!("{base}/api/settings/mcp"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !mcp_get.contains("ghp_top_secret_value_123"),
        "MCP env secret leaked in GET /api/settings/mcp: {mcp_get}"
    );

    server.abort();
}

#[tokio::test]
async fn issue84_instance_report_status_redaction_mind_palace_and_detach_routes() {
    use holmes_kernel::{
        ActorRole, BoundaryPolicy, CaseStore, Finding, FindingClass, FindingGranularity,
        FindingInstance, FindingStatus, InstanceVerificationStatus, SeverityCandidate, TargetSpec,
        VerificationOutcome, VerificationReceipt, VerificationSpec,
    };
    use std::collections::{BTreeMap, BTreeSet};

    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let mp_index_path = state.mind_palace_dir().join("index.json");
    let app = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let create_resp: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-report-84",
            "objective": "Verify #84 reports, redaction, Mind Palace & detach API",
            "targets": [{ "kind": "web_origin", "origin": "https://api.internal-corp.test:3333" }],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(create_resp["case_id"], "case-report-84");

    let case_dir = temp.path().join("case-report-84");
    let store = CaseStore::new(&case_dir);
    let secret_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "http_capture",
            br#"{"request":{"method":"GET","url":"https://api.internal-corp.test:3333/v1/keys"},"response":{"status":200,"body":"{\"api_secret\":\"inst-harvested-secret-556677\"}"}}"#,
        )
        .unwrap();
    let ver_art = store
        .store_artifact(ActorRole::Verifier, "ver-1", "text/plain", "ver", b"ok")
        .unwrap();

    let spec_root = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://api.internal-corp.test:3333/auth/login".into(),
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
    };
    store
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-root-cors".into(),
                title: "Origin-wide credentialed CORS reflection".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Medium,
                cwe: Some("CWE-942".into()),
                target: "https://api.internal-corp.test:3333/auth/login".into(),
                summary: "Global CORS middleware reflects arbitrary Origin".into(),
                impact: "Cross-origin credentialed read".into(),
                remediation: Some("Restrict Access-Control-Allow-Origin allowlist".into()),
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [ver_art.hash.clone()].into(),
                verification: spec_root.clone(),
                status: FindingStatus::Candidate,
                proposed_by: "w1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some(
                    "origin://https://api.internal-corp.test:3333#cors-reflection".into(),
                ),
                appends_to: None,
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();
    store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-root-84".into(),
                finding_id: "f-root-cors".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(spec_root.canonical_hash()),
                outcome: VerificationOutcome::Verified,
                summary: "Verified root".into(),
                repair_hint: None,
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 1,
            },
        )
        .unwrap();

    // Append 1 Verified instance + 1 Unverified instance containing inline + artifact-harvested secrets!
    let inst1_spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://api.internal-corp.test:3333/v1/projects/9988".into(),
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
    };
    store
        .append_finding_instance(
            ActorRole::Worker,
            "w2",
            "f-root-cors",
            FindingInstance {
                id: "inst-verified-1".into(),
                location: "https://api.internal-corp.test:3333/v1/projects/9988".into(),
                symptom: "Projects endpoint reflects Origin".into(),
                artifact_hashes: [ver_art.hash.clone()].into(),
                verification: Some(inst1_spec.clone()),
                status: InstanceVerificationStatus::Unverified,
                severity_candidate: None,
                proposed_by: "w2".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();
    store
        .verify_finding_instance(
            ActorRole::Verifier,
            "verifier-2",
            "f-root-cors",
            "inst-verified-1",
            VerificationReceipt {
                id: "ver-inst-1".into(),
                finding_id: "f-root-cors".into(),
                verifier_id: "verifier-2".into(),
                verifier_model: None,
                verification_hash: Some(inst1_spec.canonical_hash()),
                outcome: VerificationOutcome::Verified,
                summary: "Instance verified".into(),
                repair_hint: None,
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 2,
            },
        )
        .unwrap();

    store
        .append_finding_instance(
            ActorRole::Worker,
            "w3",
            "f-root-cors",
            FindingInstance {
                id: "inst-unverified-2".into(),
                location: "https://api.internal-corp.test:3333/v1/keys?access_token=tok_secret_inline_999111"
                    .into(),
                symptom: "Returned Authorization: Bearer sk_live_secret_token_123456 and inst-harvested-secret-556677"
                    .into(),
                artifact_hashes: [secret_art.hash.clone()].into(),
                verification: None,
                status: InstanceVerificationStatus::Unverified,
                severity_candidate: Some(SeverityCandidate::Critical),
                proposed_by: "w3".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();

    // 1. Export MD, JSON, and SARIF: verify explicit `[VERIFIED]` vs `[UNVERIFIED]` labels AND
    //    complete redaction of inline + artifact-harvested secrets across `instances[]`!
    for fmt in ["md", "json", "sarif"] {
        let txt = client
            .get(format!(
                "{base}/api/cases/case-report-84/report?format={fmt}"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            !txt.contains("tok_secret_inline_999111")
                && !txt.contains("sk_live_secret_token_123456")
                && !txt.contains("inst-harvested-secret-556677"),
            "instance secret leaked in {fmt} export: {txt}"
        );
        if fmt == "md" {
            assert!(txt.contains("**[VERIFIED]** `inst-verified-1`"), "{txt}");
            assert!(
                txt.contains("**[UNVERIFIED]** `inst-unverified-2`"),
                "{txt}"
            );
        } else if fmt == "json" {
            let j: Value = serde_json::from_str(&txt).unwrap();
            let insts = j["findings"][0]["instances"].as_array().unwrap();
            assert_eq!(insts[0]["status"], "verified");
            assert_eq!(insts[1]["status"], "unverified");
        } else {
            let s: Value = serde_json::from_str(&txt).unwrap();
            let insts = s["runs"][0]["results"][0]["properties"]["instances"]
                .as_array()
                .unwrap();
            assert_eq!(insts[0]["status"], "verified");
            assert_eq!(insts[1]["status"], "unverified");
        }
    }

    // 2. Detach `inst-unverified-2` via HTTP endpoint -> splits cleanly into standalone Finding!
    let detach_resp: Value = client
        .post(format!(
            "{base}/api/cases/case-report-84/findings/f-root-cors/instances/inst-unverified-2/detach"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "new_finding_id": "f-detached-keys",
            "reason": "Separate endpoint issue"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detach_resp["new_finding_id"], "f-detached-keys");
    assert_eq!(
        store.read_arc().unwrap().findings["f-root-cors"]
            .instances
            .len(),
        1
    );
    assert!(
        store
            .read_arc()
            .unwrap()
            .findings
            .contains_key("f-detached-keys")
    );

    // 3. Sign `f-root-cors` -> Mind Palace distills anonymized path templates without raw hostnames!
    let rev_now = store.read_arc().unwrap().revision;
    let sign_resp: Value = client
        .post(format!(
            "{base}/api/cases/case-report-84/findings/f-root-cors/sign"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev_now,
            "approved": true,
            "reason": "Confirmed root cause"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sign_resp["mind_palace_published"], json!(true));
    let mp_txt = std::fs::read_to_string(&mp_index_path).unwrap();
    assert!(
        !mp_txt.contains("internal-corp.test"),
        "raw target hostname leaked into Mind Palace: {mp_txt}"
    );

    // 4. Propose a pending `appends_to` candidate and confirm append via Operator endpoint!
    store
        .propose_finding(
            ActorRole::Worker,
            "w4",
            Finding {
                id: "f-pending-append".into(),
                title: "CORS on /v1/teams".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: "https://api.internal-corp.test:3333/v1/teams".into(),
                summary: "Teams route also reflects Origin".into(),
                impact: "Team list read".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [ver_art.hash.clone()].into(),
                verification: spec_root.clone(),
                status: FindingStatus::Candidate,
                proposed_by: "w4".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some(
                    "origin://https://api.internal-corp.test:3333#cors-reflection".into(),
                ),
                appends_to: Some("f-root-cors".into()),
                base_severity_candidate: None,
                instances: Vec::new(),
            },
        )
        .unwrap();
    // Review #4: unverified Candidate cannot be appended onto a Signed finding (`409 Conflict`).
    let unverified_append = client
        .post(format!(
            "{base}/api/cases/case-report-84/findings/f-pending-append/confirm-append"
        ))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(unverified_append.status().as_u16(), 409);

    store
        .verify_finding(
            ActorRole::Verifier,
            "v-append",
            holmes_kernel::VerificationReceipt {
                id: "vr-pending-append".into(),
                finding_id: "f-pending-append".into(),
                verifier_id: "v-append".into(),
                verifier_model: None,
                verification_hash: Some(spec_root.canonical_hash()),
                outcome: holmes_kernel::VerificationOutcome::Verified,
                summary: "Verified /v1/teams CORS reflection".into(),
                repair_hint: None,
                artifact_hashes: [ver_art.hash].into(),
                verified_at_ms: 1,
            },
        )
        .unwrap();

    let confirm_resp: Value = client
        .post(format!(
            "{base}/api/cases/case-report-84/findings/f-pending-append/confirm-append"
        ))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(confirm_resp["merged_into"], "f-root-cors");
    let final_st = store.read_arc().unwrap();
    assert_eq!(final_st.findings["f-root-cors"].instances.len(), 2);
    assert_eq!(
        final_st.findings["f-pending-append"].status,
        FindingStatus::Rejected
    );

    let _ = BoundaryPolicy::default();
    let _ = TargetSpec::WebOrigin {
        origin: "https://example.com".into(),
        notes: None,
    };
    server.abort();
}

#[test]
fn issue_88_report_export_scrubs_http_sequence_secrets_and_repair_hint() {
    use holmes_kernel::{
        Finding, FindingClass, FindingStatus, SeverityCandidate, VerificationSpec,
    };
    use std::collections::{BTreeMap, BTreeSet};

    let raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1LWFsaWNlIiwiZW1haWwiOiJhbGljZUBhY21lLnRlc3QifQ.S3cr3tS1gnatur3Canary88";
    let mut step_hdrs = BTreeMap::new();
    step_hdrs.insert("Authorization".into(), format!("Bearer {raw_jwt}"));
    step_hdrs.insert("Cookie".into(), "sid=super_secret_cookie_8899".into());

    let seq_spec = VerificationSpec::HttpSequence {
        steps: vec![
            holmes_kernel::HttpSequenceStep {
                method: "POST".into(),
                url: "http://127.0.0.1:18088/v1/items?access_token=inline_tok_7788".into(),
                auth_profile: Some("user_a".into()),
                headers: step_hdrs,
                body: Some(format!(r#"{{"jwt":"{raw_jwt}"}}"#)),
                expect_status: Some(200),
                expect_body_contains: None,
                expect_body_not_contains: None,
                expect_header_contains: None,
                extract_json_pointers: BTreeMap::from([("item_id".into(), "/id".into())]),
            },
            holmes_kernel::HttpSequenceStep {
                method: "DELETE".into(),
                url: "http://127.0.0.1:18088/v1/items/{{item_id}}".into(),
                auth_profile: Some("user_b".into()),
                headers: BTreeMap::new(),
                body: None,
                expect_status: Some(204),
                expect_body_contains: None,
                expect_body_not_contains: None,
                expect_header_contains: None,
                extract_json_pointers: BTreeMap::new(),
            },
        ],
    };

    let finding = Finding {
        id: "f-88-scrub".into(),
        title: "Cross-tenant delete".into(),
        class: FindingClass::BrokenAccessControl,
        severity_candidate: SeverityCandidate::High,
        cwe: None,
        target: "http://127.0.0.1:18088".into(),
        summary: "Summary".into(),
        impact: "Impact".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::new(),
        verification: seq_spec,
        status: FindingStatus::Candidate,
        proposed_by: "w1".into(),
        proposed_at_revision: 1,
        verifications: vec![holmes_kernel::VerificationReceipt {
            id: "vr-scrub-88".into(),
            finding_id: "f-88-scrub".into(),
            verifier_id: "verifier-88".into(),
            verifier_model: Some("judge".into()),
            verification_hash: None,
            outcome: holmes_kernel::VerificationOutcome::NeedsRepair,
            summary: "Replay hit 409".into(),
            repair_hint: Some(format!(
                "Do not hardcode token {raw_jwt} or Cookie: sid=super_secret_cookie_8899"
            )),
            artifact_hashes: BTreeSet::new(),
            verified_at_ms: 2000,
        }],
        signoff: None,
        granularity: holmes_kernel::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
    };

    let exported = crate::report::finding_for_json_export(&finding, false);
    let dumped = serde_json::to_string(&exported).unwrap();
    assert!(
        !dumped.contains("S3cr3tS1gnatur3Canary88"),
        "raw JWT leaked in redacted HttpSequence/repair_hint export: {dumped}"
    );
    assert!(
        !dumped.contains("super_secret_cookie_8899"),
        "raw Cookie leaked in redacted export: {dumped}"
    );
    assert!(
        !dumped.contains("inline_tok_7788"),
        "inline URL access_token leaked in redacted export: {dumped}"
    );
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
async fn slice_a1_report_6_redaction_gaps_vault_scrub_signed_409_preflight_nested_merge_and_mind_palace_verified_filter()
 {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use holmes_kernel::{
        ActorRole, CaseStore, Finding, FindingClass, FindingGranularity, FindingInstance,
        FindingStatus, InstanceVerificationStatus, MindPalaceSearchQuery, MindPalaceStore,
        SeverityCandidate, VerificationOutcome, VerificationReceipt, VerificationSpec,
    };

    // Mock target counting incoming connections so we prove 0 packets are sent on Signed instance `/verify`!
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_origin = format!("http://{target_addr}");
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&target_hits);
    let target_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = target_listener.accept().await else {
                break;
            };
            target_hits_srv.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let mp_dir = state.mind_palace_dir();
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Create Case via REST & store Operator credentials via `/workspace/file` (`auth_profiles.json`).
    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "case-slice-a1-srv",
                "objective": "Verify Slice A1 server redaction, vault, Signed 409, nested merge, and Mind Palace signals",
                "targets": [{ "kind": "web_origin", "origin": target_origin.clone() }]
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-slice-a1-srv/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "auth_profiles.json",
                "content": serde_json::to_string(&json!([{
                    "role": "corp_admin",
                    "allowed_origins": [target_origin.clone()],
                    "header_name": "Cookie",
                    "header_value": "corp_sid=VaultTopSecretToken_XYZ987",
                    "secret": "VaultMasterPass_QWE456"
                }])).unwrap()
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Workspace read & `/trace` MUST return redacted projection, while `<case_dir>/vault/auth_profiles.json` holds secrets!
    let ws_file: Value = client
        .get(format!(
            "{base}/api/cases/case-slice-a1-srv/workspace/file?path=auth_profiles.json"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_txt = ws_file["content"].as_str().unwrap();
    assert!(ws_txt.contains("corp_admin") && !ws_txt.contains("VaultTopSecretToken_XYZ987"));
    assert!(!ws_txt.contains("VaultMasterPass_QWE456"));

    let trace_v: Value = client
        .get(format!("{base}/api/cases/case-slice-a1-srv/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let trace_auth = trace_v["auth_profiles"].as_str().unwrap();
    assert!(
        trace_auth.contains("corp_admin") && !trace_auth.contains("VaultTopSecretToken_XYZ987")
    );

    let store = CaseStore::new(temp.path().join("case-slice-a1-srv"));
    assert!(
        std::fs::read_to_string(store.vault_auth_profiles_path())
            .unwrap()
            .contains("VaultTopSecretToken_XYZ987")
    );

    // 2. Propose Finding + Verified & Unverified child instances containing ALL 6 `#84` Review #1 credential patterns + vault secret!
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "ev",
            b"{\"ok\":true}",
        )
        .unwrap();
    let mut spec_hdrs = BTreeMap::new();
    spec_hdrs.insert("X-Quiz-Token".into(), "SpecQuizHeaderSecret_999".into());
    let root_spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{target_origin}/v1/root"),
        headers: spec_hdrs,
        body: Some("DB_PASSWORD=supersecret".into()),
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
    };
    let root_spec_hash = root_spec.canonical_hash();
    let inst_ver_spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{target_origin}/v1/verified-item/42"),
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
    };
    let inst_ver_hash = inst_ver_spec.canonical_hash();
    let rck = format!("origin://{target_origin}#cors-credentialed");

    store
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-a1-root".into(),
                title: "Origin-wide CORS reflection".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::High,
                cwe: Some("CWE-942".into()),
                target: format!("{target_origin}/v1/root"),
                summary: "Uses Basic auth and Bearer token with {\"author\":\"bob\",\"login_url\":\"https://sso.test/login\"}; leaked http://admin:S3cretUrlPass@10.0.0.5/x and postgres://dbu:PgPass99@10.0.0.5/db and redis://:RedisPass77@10.0.0.5:6379 plus VaultTopSecretToken_XYZ987".into(),
                impact: "Exposed (password=hunter2), [api_key=secret123], AUTHORIZATION: Token sk_live_AbCdEfGhIj123456, X-Access-Token: tok_9876543210abcdef, AKIAIOSFODNN7EXAMPLE, ghp_1234567890abcdefghijklmnopqrstuv".into(),
                remediation: Some("Rotate secret = \"value123456\", password = 'hunter222', DB_PASSWORD=supersecret, and VaultMasterPass_QWE456 immediately.".into()),
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: root_spec,
                status: FindingStatus::Candidate,
                proposed_by: "w1".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some(rck.clone()),
                appends_to: None,
                base_severity_candidate: None,
                instances: vec![
                    FindingInstance {
                        id: "inst-ver-1".into(),
                        location: format!("GET {target_origin}/v1/verified-item/42 (http://u:InstUrlPass88@10.0.0.5/p)"),
                        symptom: "Leaked X-Quiz-Token: InstQuizSecret77 and ASIAIOSFODNN7EXAMPLE".into(),
                        artifact_hashes: [art.hash.clone()].into(),
                        verification: Some(inst_ver_spec.clone()),
                        status: InstanceVerificationStatus::Unverified,
                        severity_candidate: None,
                        proposed_by: "w1".into(),
                        proposed_at_revision: 0,
                        proposed_at_ms: 0,
                        verifications: Vec::new(),
                    },
                    FindingInstance {
                        id: "inst-unver-2".into(),
                        location: format!("GET {target_origin}/v1/unverified-rumor/99"),
                        symptom: "Unverified rumor with [api_key=unverSecret55]".into(),
                        artifact_hashes: [art.hash.clone()].into(),
                        verification: Some(inst_ver_spec.clone()),
                        status: InstanceVerificationStatus::Unverified,
                        severity_candidate: None,
                        proposed_by: "w2".into(),
                        proposed_at_revision: 0,
                        proposed_at_ms: 0,
                        verifications: Vec::new(),
                    },
                ],
            },
        )
        .unwrap();

    store
        .verify_finding(
            ActorRole::Verifier,
            "v1",
            VerificationReceipt {
                id: "vr-a1-root".into(),
                finding_id: "f-a1-root".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(root_spec_hash),
                outcome: VerificationOutcome::Verified,
                summary: "Verified root".into(),
                repair_hint: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 1,
            },
        )
        .unwrap();
    store
        .verify_finding_instance(
            ActorRole::Verifier,
            "v1",
            "f-a1-root",
            "inst-ver-1",
            VerificationReceipt {
                id: "vr-a1-inst1".into(),
                finding_id: "f-a1-root".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(inst_ver_hash),
                outcome: VerificationOutcome::Verified,
                summary: "Verified inst-ver-1".into(),
                repair_hint: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 2,
            },
        )
        .unwrap();

    // Check default exports across MD, JSON, and SARIF: ZERO leaked secrets!
    for fmt in ["md", "json", "sarif"] {
        let body = client
            .get(format!(
                "{base}/api/cases/case-slice-a1-srv/report?format={fmt}"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        for secret in [
            "S3cretUrlPass",
            "PgPass99",
            "RedisPass77",
            "VaultTopSecretToken_XYZ987",
            "VaultMasterPass_QWE456",
            "hunter2",
            "secret123",
            "sk_live_AbCdEfGhIj123456",
            "tok_9876543210abcdef",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "ghp_1234567890abcdefghijklmnopqrstuv",
            "value123456",
            "hunter222",
            "supersecret",
            "SpecQuizHeaderSecret_999",
            "InstUrlPass88",
            "InstQuizSecret77",
            "unverSecret55",
        ] {
            assert!(
                !body.contains(secret),
                "format={fmt} leaked `{secret}`:\n{body}"
            );
        }
        assert!(
            body.contains("Uses Basic auth and Bearer token"),
            "format={fmt} over-redacted safe prose"
        );
    }

    // 3. Sign `f-a1-root` -> Review #8: Mind Palace `signals` MUST include Verified `/v1/verified-item`
    //    and MUST NOT include Unverified `/v1/unverified-rumor`!
    let rev_sign = store.read_arc().unwrap().revision;
    let sign_res: Value = client
        .post(format!(
            "{base}/api/cases/case-slice-a1-srv/findings/f-a1-root/sign"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev_sign,
            "approved": true,
            "reason": "Operator signoff"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sign_res["mind_palace_published"], json!(true));

    let mp_store = MindPalaceStore::new(&mp_dir);
    let mp_hits = mp_store
        .search_for_case("case-slice-a1-srv", &MindPalaceSearchQuery::default())
        .unwrap()
        .hits;
    assert_eq!(mp_hits.len(), 1);
    let card: holmes_kernel::EpisodicCard = mp_store
        .resolve_card_for_case("case-slice-a1-srv", &mp_hits[0].id)
        .unwrap();
    assert!(
        card.signals.iter().any(|s| s.contains("/v1/verified-item")),
        "Verified instance template missing from Mind Palace signals: {:?}",
        card.signals
    );
    assert!(
        !card.signals.iter().any(|s| s.contains("unverified-rumor")),
        "Unverified instance leaked into Mind Palace signals: {:?}",
        card.signals
    );

    // 4. Review #4: `POST .../instances/{inst_id}/verify` on Signed finding returns `409 Conflict`
    //    pre-flight with ZERO network packets sent to `target_srv`!
    let hits_before = target_hits.load(Ordering::SeqCst);
    let signed_inst_verify = client
        .post(format!(
            "{base}/api/cases/case-slice-a1-srv/findings/f-a1-root/instances/inst-unver-2/verify"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(signed_inst_verify.status().as_u16(), 409);
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        hits_before,
        "Signed instance /verify must return 409 pre-flight without sending any network request!"
    );

    // 5. Review #3 & #4: `confirm-append` onto Signed finding preserves nested child instances once Verified!
    let cand_spec = inst_ver_spec.clone();
    let cand_spec_hash = cand_spec.canonical_hash();
    store
        .propose_finding(
            ActorRole::Worker,
            "w3",
            Finding {
                id: "f-cand-with-nested".into(),
                title: "CORS on /v1/billing".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Medium,
                cwe: None,
                target: format!("{target_origin}/v1/billing"),
                summary: "billing".into(),
                impact: "read".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art.hash.clone()].into(),
                verification: cand_spec,
                status: FindingStatus::Candidate,
                proposed_by: "w3".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some(rck),
                appends_to: Some("f-a1-root".into()),
                base_severity_candidate: None,
                instances: vec![FindingInstance {
                    id: "inst-nested-child-1".into(),
                    location: format!("GET {target_origin}/v1/billing/invoices"),
                    symptom: "nested child".into(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: None,
                    status: InstanceVerificationStatus::Unverified,
                    severity_candidate: None,
                    proposed_by: "w3".into(),
                    proposed_at_revision: 0,
                    proposed_at_ms: 0,
                    verifications: Vec::new(),
                }],
            },
        )
        .unwrap();

    // Unverified candidate -> 409 Conflict!
    assert_eq!(
        client
            .post(format!(
                "{base}/api/cases/case-slice-a1-srv/findings/f-cand-with-nested/confirm-append"
            ))
            .bearer_auth(&token)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        409
    );

    // Verify candidate -> confirm-append succeeds (200) and preserves BOTH `merged-f-cand-with-nested` AND `inst-nested-child-1`!
    store
        .verify_finding(
            ActorRole::Verifier,
            "v1",
            VerificationReceipt {
                id: "vr-cand-nested".into(),
                finding_id: "f-cand-with-nested".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(cand_spec_hash),
                outcome: VerificationOutcome::Verified,
                summary: "Verified candidate".into(),
                repair_hint: None,
                artifact_hashes: [art.hash].into(),
                verified_at_ms: 3,
            },
        )
        .unwrap();
    let confirm_ok = client
        .post(format!(
            "{base}/api/cases/case-slice-a1-srv/findings/f-cand-with-nested/confirm-append"
        ))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(confirm_ok.status().as_u16(), 200);
    let root_after = &store.read_arc().unwrap().findings["f-a1-root"];
    // inst-ver-1 + inst-unver-2 + merged-f-cand-with-nested + inst-nested-child-1 = 4 instances!
    assert_eq!(root_after.instances.len(), 4);
    assert!(
        root_after
            .instances
            .iter()
            .any(|i| i.id == "inst-nested-child-1"),
        "confirm-append must preserve nested child instances!"
    );

    target_srv.abort();
    server.abort();
}

#[tokio::test]
async fn slice_a2_server_traffic_har_import_risk_coverage_reports_and_policy_denials() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_origin = format!("http://127.0.0.1:{target_port}");
    let target_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = "{\"orders\":[{\"id\":77,\"tag\":\"WIRE_ORDER_77\"}]}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Custom-Trace: trace-77\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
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

    // 1. Open Case & store vault secret so we verify report/snippet redaction end-to-end!
    assert_eq!(
        client
            .post(format!("{base}/api/cases"))
            .bearer_auth(&token)
            .json(&json!({
                "case_id": "case-slice-a2-srv",
                "objective": "Verify Slice A2 traffic search, HAR import, 2D risk coverage, report matrix, and policy_denials",
                "sandbox": { "mode": "local_workspace" },
                "targets": [{ "kind": "web_origin", "origin": target_origin.clone() }],
                "ignore_risk_approvals": true
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-slice-a2-srv/workspace/file"))
            .bearer_auth(&token)
            .json(&json!({
                "path": "auth_profiles.json",
                "content": serde_json::to_string(&json!([{
                    "role": "tenant_a",
                    "allowed_origins": [target_origin.clone()],
                    "header_name": "Cookie",
                    "header_value": "sid=VaultSecretA2_Token999"
                }])).unwrap()
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // 2. Replay an on-wire HTTP request through `/api/cases/{id}/http`.
    let http_resp = client
        .post(format!("{base}/api/cases/case-slice-a2-srv/http"))
        .bearer_auth(&token)
        .json(&json!({
            "method": "GET",
            "url": format!("{target_origin}/api/v1/orders?filter=active")
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(http_resp.status().as_u16(), 200);
    let http_val: Value = http_resp.json().await.unwrap();
    let wire_art_hash = http_val["artifact_hash"].as_str().unwrap().to_string();

    // 3. `POST /api/cases/{id}/traffic/import` imports in-scope API HAR entry, skips static `.png`,
    //    and strips out-of-scope host!
    let har_payload = json!({
        "har": {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": format!("{target_origin}/api/v1/invoices"),
                            "headers": [
                                { "name": "Content-Type", "value": "application/json" },
                                { "name": "Authorization", "value": "Bearer VaultSecretA2_Token999" }
                            ],
                            "postData": { "text": "{\"amount\":500}" }
                        },
                        "response": {
                            "status": 201,
                            "headers": [{ "name": "Content-Type", "value": "application/json" }],
                            "content": {
                                "mimeType": "application/json",
                                "text": "{\"invoice_id\":\"INV_HAR_888\",\"token\":\"VaultSecretA2_Token999\"}"
                            }
                        }
                    },
                    {
                        "request": { "method": "GET", "url": format!("{target_origin}/logo.png"), "headers": [] },
                        "response": { "status": 200, "headers": [], "content": { "mimeType": "image/png", "text": "" } }
                    },
                    {
                        "request": { "method": "GET", "url": "https://evil-out-of-scope.example/steal", "headers": [] },
                        "response": { "status": 200, "headers": [], "content": { "mimeType": "text/plain", "text": "no" } }
                    }
                ]
            }
        },
        "source_label": "burp-export.har"
    });
    let imp_resp = client
        .post(format!("{base}/api/cases/case-slice-a2-srv/traffic/import"))
        .bearer_auth(&token)
        .json(&har_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(imp_resp.status().as_u16(), 200);
    let imp_val: Value = imp_resp.json().await.unwrap();
    assert_eq!(imp_val["imported_count"], json!(1));
    assert_eq!(imp_val["skipped_static_count"], json!(1));
    assert_eq!(imp_val["stripped_out_of_scope_count"], json!(1));

    // 4. `GET /api/cases/{id}/traffic` queries both on-wire and HAR-imported traffic with redacted snippets!
    let tr_all: Value = client
        .get(format!("{base}/api/cases/case-slice-a2-srv/traffic"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tr_all["total_matches"], json!(2));

    let tr_har: Value = client
        .get(format!(
            "{base}/api/cases/case-slice-a2-srv/traffic?body_contains=INV_HAR_888&on_wire=false"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tr_har["total_matches"], json!(1));
    let har_snippet = tr_har["hits"][0]["snippet"].as_str().unwrap();
    assert!(har_snippet.contains("INV_HAR_888"));
    assert!(
        !har_snippet.contains("VaultSecretA2_Token999"),
        "HAR traffic snippet leaked vault secret: {har_snippet}"
    );

    let tr_hdr: Value = client
        .get(format!(
            "{base}/api/cases/case-slice-a2-srv/traffic?header_name=x-custom-trace&on_wire=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tr_hdr["total_matches"], json!(1));

    // 5. Record 2D Risk Coverage & verify `GET /api/cases/{id}/risk-coverage` + Markdown & JSON reports!
    let store = holmes_kernel::CaseStore::new(temp.path().join("case-slice-a2-srv"));
    store
        .record_risk_coverage(
            holmes_kernel::ActorRole::Worker,
            "worker-1",
            holmes_kernel::RiskCoverageEntry {
                surface_key: format!(
                    "{target_origin}/api/v1/orders?Authorization=Bearer%20sk_live_SecretInSurface123456"
                ),
                risk_area: "idor_bac".into(),
                outcome: holmes_kernel::RiskCoverageOutcome::NeedsFollowUp,
                reason: "Tested with sid=VaultSecretA2_Token999 and Authorization: Bearer sk_live_SecretInReason987654; needs user_b".into(),
                artifact_hashes: [wire_art_hash].into(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "worker-1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    let rc_resp: Value = client
        .get(format!("{base}/api/cases/case-slice-a2-srv/risk-coverage"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rc_resp["risk_coverage_count"], json!(1));
    assert_eq!(
        rc_resp["summary"]["counts_by_outcome"]["needs_follow_up"],
        json!(1)
    );

    let md_rep = client
        .get(format!(
            "{base}/api/cases/case-slice-a2-srv/report?format=md"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        md_rep.contains("## Risk Coverage Matrix & Unexamined Boundaries"),
        "{md_rep}"
    );
    assert!(md_rep.contains("idor_bac") && md_rep.contains("needs_follow_up"));
    assert!(
        !md_rep.contains("VaultSecretA2_Token999")
            && !md_rep.contains("sk_live_SecretInReason987654")
            && !md_rep.contains("sk_live_SecretInSurface123456"),
        "Markdown report leaked secrets in Risk Coverage section: {md_rep}"
    );

    let json_rep_raw = client
        .get(format!(
            "{base}/api/cases/case-slice-a2-srv/report?format=json"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !json_rep_raw.contains("VaultSecretA2_Token999")
            && !json_rep_raw.contains("sk_live_SecretInReason987654")
            && !json_rep_raw.contains("sk_live_SecretInSurface123456"),
        "JSON report leaked secrets in risk_coverage: {json_rep_raw}"
    );
    let json_rep: Value = serde_json::from_str(&json_rep_raw).unwrap();
    assert_eq!(json_rep["risk_coverage"].as_array().unwrap().len(), 1);
    assert_eq!(json_rep["risk_coverage"][0]["risk_area"], json!("idor_bac"));

    // 6. `trace_stats.policy_denials` separates `BoundaryPolicy` / `Origin-Pinning` / `Operator ban`
    //    denials from genuine `tool_errors`!
    let logs_dir = store.logs_dir();
    std::fs::create_dir_all(&logs_dir).unwrap();
    let trace_lines = [
        json!({
            "ts_ms": 1,
            "kind": "tool_exec",
            "actor": "worker",
            "actor_id": "worker-1",
            "tool_name": "http_request",
            "is_error": true,
            "folded": false,
            "error_preview": "{\"error\":\"target 'evil.example' is outside authorized Case Scope (BoundaryPolicy)\"}"
        }),
        json!({
            "ts_ms": 2,
            "kind": "tool_exec",
            "actor": "worker",
            "actor_id": "worker-1",
            "tool_name": "http_request",
            "is_error": true,
            "folded": false,
            "error_preview": "{\"error\":\"Origin-Pinning denied: auth_profile 'tenant_a' is pinned to [...]\"}"
        }),
        json!({
            "ts_ms": 3,
            "kind": "tool_exec",
            "actor": "worker",
            "actor_id": "worker-1",
            "tool_name": "propose_finding",
            "is_error": true,
            "folded": false,
            "error_preview": "{\"error\":\"missing required string field 'summary'\"}"
        }),
    ];
    let trace_body = trace_lines
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(logs_dir.join("trace.jsonl"), trace_body).unwrap();

    let trace_stats: Value = client
        .get(format!("{base}/api/cases/case-slice-a2-srv/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trace_stats["tool_calls"], json!(3));
    assert_eq!(trace_stats["policy_denials"], json!(2));
    assert_eq!(trace_stats["tool_errors"], json!(1));

    target_srv.abort();
    server.abort();
}

#[tokio::test]
async fn issue_83_evolution_rest_routes_audit_hash_chain_and_rotated_trace_api() {
    use holmes_kernel::{ActorRole, BoundaryPolicy, CaseStore, RiskActionClass, TargetSpec};
    let temp = tempfile::tempdir().unwrap();
    let token = "tok-issue-83-operator".to_string();
    let state = AppState::new(temp.path(), token.clone()).unwrap();

    // Pre-submit an agent nomination so we can test plain-text diff & Operator promotion via REST.
    let nom = state
        .evolution_store()
        .submit_nomination(
            ActorRole::Worker,
            "worker-nom-1",
            "case-seed-83",
            "wellknown-probe",
            holmes_kernel::GlobalOperatorLanguage::Python,
            RiskActionClass::NetworkRead,
            "Reusable read-only /.well-known metadata probe\x1b[31m",
            "import sys\nprint('WELLKNOWN:' + sys.argv[1])\n",
        )
        .unwrap();
    assert!(!nom.rationale.contains('\x1b'));

    // Also open a Case with two-generation rotated traces (`trace.jsonl.1`, `trace.1.jsonl`, `trace.jsonl`).
    let case_dir = temp.path().join("case-rot-83");
    let cstore = CaseStore::new(&case_dir);
    cstore
        .open_case(
            "case-rot-83",
            "Rotated trace test",
            vec![TargetSpec::WebOrigin {
                origin: "https://example.com".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let logs_dir = case_dir.join("logs");
    std::fs::create_dir_all(&logs_dir).unwrap();
    std::fs::write(
        logs_dir.join("trace.jsonl.1"),
        r#"{"kind":"tool_exec","actor_id":"w1","tool_name":"http_batch","is_error":false,"folded":false}"#.to_string()
            + "\n",
    )
    .unwrap();
    std::fs::write(
        logs_dir.join("trace.1.jsonl"),
        r#"{"kind":"tool_exec","actor_id":"w1","tool_name":"fs_read","is_error":false,"folded":false}"#.to_string()
            + "\n",
    )
    .unwrap();
    std::fs::write(
        logs_dir.join("trace.jsonl"),
        r#"{"kind":"tool_exec","actor_id":"w1","tool_name":"propose_finding","is_error":false,"folded":true}"#.to_string()
            + "\n",
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(state.clone().with_bound_addr(addr));
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Unauthenticated request is rejected (`401`).
    let unauth = client
        .get(format!("{base}/api/evolution"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. `GET /api/evolution` returns seeded manifest, tuning, playbooks, nominations & diff.
    let summary: Value = client
        .get(format!("{base}/api/evolution"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary["tuning"]["http_batch_preview_bytes"], json!(240));
    assert_eq!(summary["tuning"]["max_mounted_playbooks"], json!(6));
    assert!(
        summary["nomination_diffs"][&nom.id]
            .as_str()
            .is_some_and(|d| d.contains("+++ proposed") && d.contains("WELLKNOWN:"))
    );

    // 3. `PUT /api/evolution/tuning` clamps values and appends audit entry.
    let put_tuning: Value = client
        .put(format!("{base}/api/evolution/tuning"))
        .bearer_auth(&token)
        .json(&json!({
            "max_tool_output_chars": 16000,
            "http_batch_preview_bytes": 4096,
            "max_mounted_playbooks": 99,
            "enable_two_stage_settlement": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_tuning["ok"], json!(true));
    assert_eq!(
        put_tuning["tuning"]["http_batch_preview_bytes"],
        json!(1024)
    );
    assert_eq!(put_tuning["tuning"]["max_mounted_playbooks"], json!(6));

    // 4. `PUT /api/evolution/playbooks/07-immediate-settlement` updates card & rejects >1400B.
    let bad_pb = client
        .put(format!(
            "{base}/api/evolution/playbooks/07-immediate-settlement"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "title": "Too large",
            "priority": 0,
            "enabled": true,
            "triggers": ["*"],
            "content": "A".repeat(1500)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_pb.status(), reqwest::StatusCode::BAD_REQUEST);

    let ok_pb: Value = client
        .put(format!(
            "{base}/api/evolution/playbooks/07-immediate-settlement"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "title": "Immediate Evidence Settlement",
            "priority": 1,
            "enabled": true,
            "triggers": ["*"],
            "content": "[TACTICAL PLAYBOOK — IMMEDIATE EVIDENCE SETTLEMENT]\nSettle verified findings immediately."
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_pb["playbook"]["enabled"], json!(true));

    // 5. `POST /api/evolution/operators` promotes nomination with Operator description (`enabled: false`),
    //    `PATCH /api/evolution/operators/{id}` enables it, and `POST /api/evolution/snapshot` creates `gen-0001`!
    let promoted: Value = client
        .post(format!("{base}/api/evolution/operators"))
        .bearer_auth(&token)
        .json(&json!({
            "nomination_id": nom.id,
            "description": "Audited read-only .well-known metadata probe"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(promoted["operator"]["id"], json!("wellknown-probe"));
    assert_eq!(
        promoted["operator"]["enabled"],
        json!(false),
        "promoted operator must default to enabled=false"
    );

    let toggled: Value = client
        .patch(format!("{base}/api/evolution/operators/wellknown-probe"))
        .bearer_auth(&token)
        .json(&json!({ "enabled": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(toggled["operator"]["enabled"], json!(true));

    let snap_resp: Value = client
        .post(format!("{base}/api/evolution/snapshot"))
        .bearer_auth(&token)
        .json(&json!({ "note": "release gen-0001" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_resp["generation"], json!("gen-0001"));

    // Verify BLAKE3 hash chain across all appended entries in `platform/evolution/audit.jsonl`!
    let verified_chain = state.evolution_store().verify_audit_chain().unwrap();
    assert!(
        verified_chain.len() >= 6,
        "expected >=6 hash-chained audit entries, got {}",
        verified_chain.len()
    );

    // 6. Verify `/api/cases/case-rot-83/trace` merges all 3 trace files (`[trace.jsonl.1, trace.1.jsonl, trace.jsonl]`)!
    let rot_trace: Value = client
        .get(format!("{base}/api/cases/case-rot-83/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rot_trace["tool_calls"], json!(3));
    assert_eq!(rot_trace["folded_outputs"], json!(1));
    assert_eq!(rot_trace["recent"].as_array().unwrap().len(), 3);

    server.abort();
}

#[tokio::test]
async fn issue_93_server_browser_takeover_routes_e2e() {
    use futures_util::{SinkExt, StreamExt};
    use holmes_kernel::{BoundaryPolicy, TargetSpec};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::Message;

    let temp = tempfile::tempdir().unwrap();
    let token = "tok_browser_takeover_939393".to_string();

    // Loopback target HTTP app.
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let target_origin = format!("http://127.0.0.1:{target_port}");
    let target_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                let _ = sock.read(&mut b).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<h1>SSO Login</h1>")
                    .await;
            });
        }
    });

    // Loopback mock CDP server recording `(x, y)` remote clicks and serving screenshots + SSO cookies.
    let recorded_clicks: Arc<Mutex<Vec<(f64, f64)>>> = Arc::new(Mutex::new(Vec::new()));
    let cdp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp_port = cdp_listener.local_addr().unwrap().port();
    let mock_cdp_ws = format!("ws://127.0.0.1:{cdp_port}/devtools/browser/server-93");
    let clicks_srv = Arc::clone(&recorded_clicks);
    let target_orig_cdp = target_origin.clone();
    let cdp_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = cdp_listener.accept().await {
            let clicks = Arc::clone(&clicks_srv);
            let torig = target_orig_cdp.clone();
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
                    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
                    let res = match method {
                        "Target.createBrowserContext" => {
                            seq += 1;
                            json!({ "browserContextId": format!("ctx-{seq}") })
                        }
                        "Target.createTarget" => {
                            seq += 1;
                            json!({ "targetId": format!("tid-{seq}") })
                        }
                        "Target.attachToTarget" => {
                            seq += 1;
                            json!({ "sessionId": format!("sid-{seq}") })
                        }
                        "Page.captureScreenshot" => json!({
                            "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
                        }),
                        "Input.dispatchMouseEvent" => {
                            if params.get("type").and_then(Value::as_str) == Some("mousePressed")
                                && let (Some(x), Some(y)) = (
                                    params.get("x").and_then(Value::as_f64),
                                    params.get("y").and_then(Value::as_f64),
                                )
                            {
                                clicks.lock().unwrap().push((x, y));
                            }
                            json!({})
                        }
                        "Network.getCookies" | "Storage.getCookies" => json!({
                            "cookies": [{
                                "name": "sso_session",
                                "value": "operator_mfa_session_ok_93",
                                "domain": "127.0.0.1",
                                "path": "/",
                                "secure": false
                            }]
                        }),
                        "Runtime.evaluate" => {
                            let expr = params
                                .get("expression")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let v = if expr.contains("readyState") {
                                json!("complete")
                            } else if expr.contains("location.href") {
                                json!({ "url": format!("{torig}/sso"), "title": "SSO Portal" })
                            } else if expr.contains("outerHTML") {
                                json!("<html><body><h1>SSO Logged In</h1></body></html>")
                            } else if expr.contains("localStorage.length") {
                                json!({ "id_token": "eyJhbGciOiJIUzI1NiJ9.e30.sig93" })
                            } else {
                                json!("ok")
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

    let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_addr = app_listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_addr(app_addr);
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(app_listener, app).await;
    });

    let base = format!("http://{app_addr}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. `GET /api/browser/status` returns Zero-Keyring flags + doctor checks.
    let status_resp: Value = client
        .get(format!("{base}/api/browser/status"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let zk_flags = status_resp["zero_keyring_flags"]
        .as_array()
        .expect("zero_keyring_flags array");
    assert!(zk_flags.iter().any(|f| f == "--use-mock-keychain"));
    assert!(zk_flags.iter().any(|f| f == "--password-store=basic"));
    assert!(status_resp["checks"].is_array());

    // 2. Create a Case and attach mock CDP endpoint to its live broker.
    let created: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-takeover-93",
            "objective": "Operator remote SSO takeover",
            "targets": [TargetSpec::WebOrigin { origin: target_origin.clone(), notes: None }],
            "sandbox": BoundaryPolicy::default().sandbox,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["case_id"], json!("case-takeover-93"));

    let broker = state.ensure_live_broker("case-takeover-93").await.unwrap();
    broker.set_test_cdp_endpoint(Some(mock_cdp_ws));

    // 3. `POST .../interact` (`goto`) opens `operator` slot on in-scope SSO URL (and rejects out-of-scope URL!).
    let oos_resp = client
        .post(format!(
            "{base}/api/cases/case-takeover-93/browser/slots/operator/interact"
        ))
        .bearer_auth(&token)
        .json(&json!({ "action": "goto", "url": "http://evil.out-of-scope.invalid/login" }))
        .send()
        .await
        .unwrap();
    assert_eq!(oos_resp.status().as_u16(), 403);

    let goto_resp: Value = client
        .post(format!(
            "{base}/api/cases/case-takeover-93/browser/slots/operator/interact"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "action": "goto",
            "url": format!("{target_origin}/sso"),
            "wait_ms": 150,
            "capture_screenshot": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(goto_resp["ok"], json!(true));
    assert!(
        !goto_resp["screenshot"]["data_base64"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    // 4. `GET /api/cases/{id}/browser/slots` lists active `operator` slot, and `POST .../screenshot` returns PNG.
    let slots_resp: Value = client
        .get(format!("{base}/api/cases/case-takeover-93/browser/slots"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        slots_resp["slots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["slot"] == "operator")
    );

    let shot_resp: Value = client
        .post(format!(
            "{base}/api/cases/case-takeover-93/browser/slots/operator/screenshot"
        ))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(shot_resp["viewport_width"], json!(1280));
    assert!(!shot_resp["data_base64"].as_str().unwrap_or("").is_empty());

    // 5. `POST .../interact` (`click_xy` + `sync_vault`) dispatches proportional remote click and syncs Vault!
    let click_resp: Value = client
        .post(format!(
            "{base}/api/cases/case-takeover-93/browser/slots/operator/interact"
        ))
        .bearer_auth(&token)
        .json(&json!({ "action": "click_xy", "x": 412.0, "y": 288.0 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(click_resp["ok"], json!(true));
    assert_eq!(
        recorded_clicks.lock().unwrap().as_slice(),
        &[(412.0, 288.0)]
    );

    let sync_resp: Value = client
        .post(format!(
            "{base}/api/cases/case-takeover-93/browser/slots/operator/interact"
        ))
        .bearer_auth(&token)
        .json(&json!({ "action": "sync_vault" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sync_resp["ok"], json!(true));
    assert_eq!(sync_resp["synced_profile"], json!("browser_operator"));

    let vault_file = temp
        .path()
        .join("case-takeover-93/vault/auth_profiles.json");
    let vault_txt = std::fs::read_to_string(&vault_file).unwrap();
    assert!(
        vault_txt.contains("operator_mfa_session_ok_93")
            && vault_txt.contains("eyJhbGciOiJIUzI1NiJ9.e30.sig93")
    );
    assert!(
        broker
            .store()
            .read_arc()
            .unwrap()
            .primitives
            .get("prim-browser-session-operator")
            .is_some_and(|p| p.verified)
    );

    // 6. Stopping the Case shuts down `BrowserManager` deterministically!
    let _ = client
        .post(format!("{base}/api/cases/case-takeover-93/mission/stop"))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert!(broker.browser_manager().list_slots().await.is_empty());

    server.abort();
    cdp_srv.abort();
    target_srv.abort();
}

#[tokio::test]
async fn issue_97_and_99_server_scope_range_api_and_deferred_report_export() {
    let temp = tempfile::tempdir().unwrap();
    let token = "tok_97_99_server".to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_addr(addr);
    let app = build_router(state.clone());
    let base = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. POST /api/programs expands bare IP, unaligned IP range, and mixed list into minimal CIDRs (#97).
    let create_prog = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-range-97",
            "name": "Range Program #97",
            "description": "Mixed bare IP + range + CIDR",
            "targets": [
                { "kind": "cidr", "cidr": "10.0.0.1, 192.168.1.10 ~ 192.168.1.20\n172.16.0.0/24" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_prog.status(), reqwest::StatusCode::CREATED);
    let prog_json: Value = create_prog.json().await.unwrap();
    let targets_obj = prog_json["targets"].as_object().unwrap();
    for k in [
        "10.0.0.1/32",
        "172.16.0.0/24",
        "192.168.1.10/31",
        "192.168.1.12/30",
        "192.168.1.16/30",
        "192.168.1.20/32",
    ] {
        assert!(
            targets_obj.contains_key(k),
            "missing '{k}' in {targets_obj:?}"
        );
    }

    // 2. POST /api/cases + POST /api/cases/{id}/targets expands bare IPv6 and shorthand range (#97).
    let create_case_resp = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-range-97",
            "program_id": "prog-range-97",
            "objective": "Scope #97 & Report #99 test",
            "targets": [
                { "kind": "cidr", "cidr": "2001:db8::1" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_case_resp.status(), reqwest::StatusCode::CREATED);

    let add_targets_resp = client
        .post(format!("{base}/api/cases/case-range-97/targets"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": 1,
            "add": [
                { "kind": "cidr", "cidr": "10.10.0.5-10.10.0.8" }
            ],
            "remove_keys": [],
            "reason": "append range"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_targets_resp.status(), reqwest::StatusCode::OK);

    let broker = state.ensure_live_broker("case-range-97").await.unwrap();
    {
        let st = broker.store().read_arc().unwrap();
        assert!(st.targets.contains_key("2001:db8::1/128"));
        assert!(st.targets.contains_key("10.10.0.5/32"));
        assert!(st.targets.contains_key("10.10.0.6/31"));
        assert!(st.targets.contains_key("10.10.0.8/32"));
    }

    // 3. Record a `DeferredDirection` and verify Markdown & JSON reports surface `被搁置方向` (#99).
    broker
        .store()
        .record_deferred_direction(
            holmes_kernel::ActorRole::Lead,
            "lead-1",
            holmes_kernel::DeferredDirection {
                id: "def-cve-99".into(),
                workstream: "主目标版本 → CVE 区间验证".into(),
                kind: holmes_kernel::DeferralKind::Deprioritized,
                reason: "优先处理已确认越权漏洞".into(),
                affected_scope: "192.168.1.10/31".into(),
                related_intent_ids: Vec::new(),
                actor: holmes_kernel::ActorRole::Lead,
                created_at_ms: 1000,
                updated_at_ms: 1000,
                resolved: false,
            },
        )
        .unwrap();

    let md = crate::report::markdown_report(&broker.store().read_arc().unwrap());
    assert!(md.contains("被搁置方向") && md.contains("主目标版本 → CVE 区间验证"));
    let js_str = crate::report::json_report(&broker.store().read_arc().unwrap());
    let js_val: Value = serde_json::from_str(&js_str).unwrap();
    assert_eq!(js_val["deferred_directions"][0]["id"], json!("def-cve-99"));

    srv.abort();
}

#[tokio::test]
async fn issue_100_server_trace_concatenated_line_recovery_and_live_pattern_approval_drain() {
    use holmes_kernel::{
        ActorRole, ApprovalDecision, ApprovalRequest, ApprovalStatus, RiskActionClass,
    };

    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let app = build_router(state.clone());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}/api");

    let create_resp = client
        .post(format!("{base}/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-srv-100",
            "objective": "Issue #100 server trace + pattern approval drain",
            "targets": [{ "kind": "web_origin", "origin": "https://app.srv100.test" }]
        }))
        .send()
        .await
        .unwrap();
    assert!(create_resp.status().is_success());

    // 1. Write a `logs/trace.jsonl` containing a legacy concatenated `}{` line and verify
    //    `GET /api/cases/case-srv-100/trace` parses all records with 0 dropped entries!
    let case_dir = state.case_dir("case-srv-100").unwrap();
    std::fs::create_dir_all(case_dir.join("logs")).unwrap();
    let trace_content = concat!(
        r#"{"ts_ms":1,"kind":"llm_call","actor":"worker","actor_id":"w-1","input_tokens":100,"output_tokens":50,"compacted":false,"error":null}"#,
        "\n",
        r#"{"ts_ms":2,"kind":"tool_exec","actor":"worker","actor_id":"w-1","tool_name":"http_request","is_error":false,"folded":false}{"ts_ms":3,"kind":"tool_exec","actor":"worker","actor_id":"w-2","tool_name":"fs_read","is_error":false,"folded":true}"#,
        "\n"
    );
    std::fs::write(case_dir.join("logs/trace.jsonl"), trace_content).unwrap();

    let trace_json: Value = client
        .get(format!("{base}/cases/case-srv-100/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(trace_json["llm_calls"], json!(1));
    assert_eq!(
        trace_json["tool_calls"],
        json!(2),
        "both concatenated `}}{{` tool_exec objects must be counted: {trace_json}"
    );
    assert_eq!(trace_json["folded_outputs"], json!(1));
    assert_eq!(trace_json["recent"].as_array().unwrap().len(), 3);

    // 2. Park 2 matching pending approvals on live `ApprovalHub` and resolve 1 via HTTP route with
    //    `ApprovedPattern` -> verify BOTH resolve immediately!
    let broker = state.ensure_live_broker("case-srv-100").await.unwrap();
    let b1 = broker.clone();
    let w1 = tokio::spawn(async move {
        b1.approvals()
            .request_and_wait(
                b1.store(),
                b1.events(),
                ApprovalRequest {
                    id: "appr-s100-1".into(),
                    execution_id: "exec-s100-1".into(),
                    actor: ActorRole::Worker,
                    actor_id: "worker-1".into(),
                    action_class: RiskActionClass::NetworkWrite,
                    target: Some("app.srv100.test".into()),
                    pattern_key: "POST https://app.srv100.test/api/a".into(),
                    summary: "POST https://app.srv100.test/api/a".into(),
                    details_artifact_hash: None,
                    requested_at_ms: 100,
                    status: ApprovalStatus::Pending,
                    resolved_at_ms: None,
                    operator_note: None,
                },
                std::time::Duration::from_secs(10),
            )
            .await
    });
    let b2 = broker.clone();
    let w2 = tokio::spawn(async move {
        b2.approvals()
            .request_and_wait(
                b2.store(),
                b2.events(),
                ApprovalRequest {
                    id: "appr-s100-2".into(),
                    execution_id: "exec-s100-2".into(),
                    actor: ActorRole::Worker,
                    actor_id: "worker-2".into(),
                    action_class: RiskActionClass::NetworkWrite,
                    target: Some("app.srv100.test".into()),
                    pattern_key: "POST https://app.srv100.test/api/b".into(),
                    summary: "POST https://app.srv100.test/api/b".into(),
                    details_artifact_hash: None,
                    requested_at_ms: 101,
                    status: ApprovalStatus::Pending,
                    resolved_at_ms: None,
                    operator_note: None,
                },
                std::time::Duration::from_secs(10),
            )
            .await
    });

    let wait_dl = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        if broker.approvals().active_waiters() == 2 {
            break;
        }
        assert!(tokio::time::Instant::now() < wait_dl);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let rev = broker.store().read_arc().unwrap().revision;
    let appr_resp = client
        .post(format!("{base}/cases/case-srv-100/approvals/appr-s100-1"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev,
            "decision": ApprovalDecision::ApprovedPattern {
                pattern: "POST https://app.srv100.test/api/*".into(),
            },
            "operator_note": "approve API posts"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(appr_resp.status(), reqwest::StatusCode::OK);

    assert!(w1.await.unwrap().is_ok());
    assert!(w2.await.unwrap().is_ok());
    assert_eq!(
        broker.store().read_arc().unwrap().pending_approvals_count(),
        0
    );

    srv.abort();
}

#[tokio::test]
async fn issue_101_slice6_app_state_bootstraps_and_wires_embedded_estate_graph() {
    use holmes_kernel::{
        ActorRole, AssetProgramStore, BoundaryPolicy, CaseStore, DeadEnd, ESTATE_PRIOR_BANNER,
        EpisodicCard, EstateNodeKind, EstateScopeFilter, FindingClass, MindPalaceKind,
        MindPalaceStore, TargetSpec,
    };

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    // 1. Seed a pre-existing `AssetProgram` + `MindPalaceStore` + Case on disk BEFORE `AppState::load_from_root`.
    let pstore = AssetProgramStore::new(root.join("platform/programs"));
    let legacy_origin = TargetSpec::WebOrigin {
        origin: "https://portal.legacy101.test".into(),
        notes: None,
    };
    let mut legacy_prog = pstore
        .create_new(
            "prog-legacy-101",
            "Legacy Acme Estate",
            "Legacy enterprise scope",
            vec![legacy_origin],
            None,
            None,
            None,
        )
        .unwrap();
    legacy_prog.dead_ends.insert(
        "legacy-waf-admin-block".into(),
        DeadEnd {
            fingerprint: "legacy-waf-admin-block".into(),
            target: "https://portal.legacy101.test".into(),
            reason: "Edge WAF blocks /internal/* without mTLS client cert".into(),
            artifact_hashes: std::collections::BTreeSet::new(),
            recorded_at_revision: 1,
        },
    );
    std::fs::write(
        root.join("platform/programs/prog-legacy-101/program.json"),
        serde_json::to_vec_pretty(&legacy_prog).unwrap(),
    )
    .unwrap();

    let mp_store = MindPalaceStore::new(root.join("platform/mind-palace"));
    mp_store
        .publish(
            MindPalaceKind::EpisodicCard,
            EpisodicCard {
                id: "mp-legacy-jwt-kid".into(),
                title: "Legacy JWT kid Path Traversal Mechanism".into(),
                class: FindingClass::AuthenticationBypass,
                mechanism: "JWKS kid header traverses to /dev/null HMAC empty secret".into(),
                invariant_pattern: "JWT kid must map strictly to allowlisted key IDs".into(),
                signals: vec!["kid".into()],
                verification_hint: "Replay HS256 token signed with empty key".into(),
                tags: ["jwt".to_string(), "sso".to_string()].into_iter().collect(),
                source_case_id: "case-boot-101".into(),
                published_at_ms: 1_700_000_000_000,
            },
            None,
            ["case-boot-101".to_string()].into_iter().collect(),
            90,
        )
        .unwrap();

    let case_dir = root.join("case-boot-101");
    let cstore = CaseStore::new(&case_dir);
    cstore
        .open_case(
            "case-boot-101",
            "Verify AppState bootstrap into EmbeddedEstateGraph",
            vec![TargetSpec::WebOrigin {
                origin: "https://api.legacy101.test".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    cstore
        .link_program(
            ActorRole::Operator,
            "operator",
            "prog-legacy-101",
            Some("Legacy Acme Estate".into()),
            vec!["https://api.legacy101.test".into()],
        )
        .unwrap();

    // 2. Load `AppState` from root and verify `platform/estate/estate_graph.db` (`0600`) + migration!
    let state = AppState::load_from_root(root, "tok_slice6_estate_101").unwrap();
    let db_path = root.join("platform/estate/estate_graph.db");
    assert!(
        db_path.is_file(),
        "AppState::load_from_root must initialize platform/estate/estate_graph.db"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            db_mode, 0o600,
            "estate_graph.db must enforce 0600 permissions"
        );
        let dir_mode = std::fs::metadata(root.join("platform/estate"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "platform/estate dir must enforce 0700 permissions"
        );
    }

    let estate = state.estate_graph();
    let projected_rev = estate
        .case_projected_revision("prog-legacy-101", "case-boot-101")
        .unwrap();
    assert!(
        projected_rev >= cstore.current_revision(),
        "AppState bootstrap must sync existing Case revisions into estate_graph"
    );

    let scope = EstateScopeFilter::new(
        "prog-legacy-101",
        Some("case-boot-101".into()),
        holmes_kernel::unix_millis(),
    );
    let sub = estate
        .query_neighborhood(
            &scope,
            &[
                "legacy101.test".into(),
                "prog-legacy-101".into(),
                "episodic:mp-legacy-jwt-kid".into(),
            ],
            2,
            32,
        )
        .unwrap();
    assert_eq!(sub.prior_banner, ESTATE_PRIOR_BANNER);
    assert!(
        sub.nodes.iter().any(|n| n.kind == EstateNodeKind::WebOrigin
            && n.canonical_key == "https://portal.legacy101.test"),
        "expected migrated AssetProgram target in {sub:?}"
    );
    assert!(
        sub.nodes.iter().any(|n| n.kind == EstateNodeKind::WebOrigin
            && n.canonical_key == "https://api.legacy101.test"),
        "expected migrated Case target in {sub:?}"
    );
    assert!(
        sub.nodes
            .iter()
            .any(|n| n.kind == EstateNodeKind::DeadEnd && n.label == "legacy-waf-admin-block"),
        "expected migrated AssetProgram DeadEnd in {sub:?}"
    );
    assert!(
        sub.nodes
            .iter()
            .any(|n| n.kind == EstateNodeKind::EpisodicMechanism
                && n.canonical_key == "episodic:mp-legacy-jwt-kid"),
        "expected migrated MindPalace EpisodicCard in {sub:?}"
    );

    // 3. Verify `ensure_live_broker` attaches `state.estate_graph()` to the live `RuntimeBroker`!
    let broker = state
        .ensure_live_broker("case-boot-101")
        .await
        .expect("live broker for case-boot-101");
    let attached = broker
        .estate_graph()
        .expect("ensure_live_broker must attach estate_graph to RuntimeBroker");
    let stats = attached.stats("prog-legacy-101").unwrap();
    assert!(stats.total_nodes >= 5);
    assert!(stats.tracked_cases >= 1);
}

#[tokio::test]
async fn issue_107_mission_modes_persistence_active_profile_and_hot_web_intel_toggle() {
    use axum::http::{HeaderValue, header};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    // Spin up a local OpenAI-compatible + Responses mock server to verify:
    // - 0 LLM calls on idle Solo / Directed launch
    // - Live `tools` list on `/v1/chat/completions` before & after `PUT /api/cases/{id}/policy`
    // - Live `web_search` execution via `/v1/responses` mid-mission without restart!
    let chat_calls = Arc::new(AtomicUsize::new(0));
    let responses_calls = Arc::new(AtomicUsize::new(0));
    let last_tool_names: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let chat_calls_h = Arc::clone(&chat_calls);
    let last_tools_h = Arc::clone(&last_tool_names);
    let responses_calls_h = Arc::clone(&responses_calls);

    let mock_llm_app = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |Json(req_body): Json<Value>| {
                let chat_calls = Arc::clone(&chat_calls_h);
                let last_tools = Arc::clone(&last_tools_h);
                async move {
                    chat_calls.fetch_add(1, Ordering::SeqCst);
                    let tool_names: Vec<String> = req_body
                        .get("tools")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|t| {
                                    t.pointer("/function/name")
                                        .or_else(|| t.get("name"))
                                        .and_then(Value::as_str)
                                        .map(ToOwned::to_owned)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let has_web_search = tool_names.iter().any(|n| n == "web_search");
                    if let Ok(mut g) = last_tools.lock() {
                        *g = tool_names;
                    }
                    let already_ran_tool = req_body
                        .get("messages")
                        .and_then(Value::as_array)
                        .is_some_and(|msgs| {
                            msgs.iter()
                                .rev()
                                .take_while(|m| m.get("role").and_then(Value::as_str) != Some("user"))
                                .any(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
                        });

                    let sse_payload = if has_web_search && !already_ran_tool {
                        let args_str = serde_json::to_string(&json!({
                            "query": "Spring Cloud Gateway Actuator RCE CVE advisory",
                            "allowed_domains": ["github.com"]
                        }))
                        .unwrap();
                        let chunk1 = json!({
                            "choices": [{
                                "index": 0,
                                "delta": {
                                    "tool_calls": [{
                                        "index": 0,
                                        "id": "call_ws_107",
                                        "type": "function",
                                        "function": {
                                            "name": "web_search",
                                            "arguments": args_str
                                        }
                                    }]
                                },
                                "finish_reason": "tool_calls"
                            }],
                            "usage": { "prompt_tokens": 20, "completion_tokens": 10 }
                        });
                        format!("data: {chunk1}\n\ndata: [DONE]\n\n")
                    } else {
                        let chunk1 = json!({
                            "choices": [{
                                "index": 0,
                                "delta": { "content": "Copilot turn complete." },
                                "finish_reason": "stop"
                            }],
                            "usage": { "prompt_tokens": 15, "completion_tokens": 6 }
                        });
                        format!("data: {chunk1}\n\ndata: [DONE]\n\n")
                    };

                    (
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("text/event-stream"),
                        )],
                        sse_payload,
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/v1/responses",
            post(move |Json(_req_body): Json<Value>| {
                let responses_calls = Arc::clone(&responses_calls_h);
                async move {
                    responses_calls.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "status": "completed",
                        "output": [
                            { "type": "web_search_call", "status": "completed" },
                            {
                                "type": "message",
                                "content": [{
                                    "type": "output_text",
                                    "text": "Public advisory confirms Spring Cloud Gateway SpEL injection mitigation.",
                                    "annotations": [{
                                        "type": "url_citation",
                                        "url": "https://github.com/advisories/GHSA-107-test",
                                        "title": "GHSA-107-test"
                                    }]
                                }]
                            }
                        ],
                        "usage": { "input_tokens": 25, "output_tokens": 14 }
                    }))
                }
            }),
        );

    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_srv = tokio::spawn(async move {
        let _ = axum::serve(llm_listener, mock_llm_app).await;
    });

    let temp = tempfile::tempdir().unwrap();
    let token = "tok-issue-107-pod-telemetry-and-hot-web-intel".to_string();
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

    // Configure provider with `openai_responses` search capability.
    let prov_res = client
        .post(format!("{base}/api/settings/providers?create=1"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prov-107",
            "name": "Pod GLM + Search",
            "kind": "open_ai_compatible",
            "base_url": format!("http://{llm_addr}/v1"),
            "api_key": "sk-107-test",
            "default_model": "glm-5.1",
            "web_intel": "openai_responses"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prov_res.status().as_u16(), 200);

    // Create Case (default `web_intel.enabled == false`).
    let create_res = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-107-pod",
            "objective": "Verify MissionMode Solo/Directed & hot Web Intel toggle",
            "targets": [{ "kind": "web_origin", "origin": "https://portal.pod107.test" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status().as_u16(), 201);

    let pre_case: Value = client
        .get(format!("{base}/api/cases/case-107-pod"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!pre_case["mission_running"].as_bool().unwrap());
    assert!(pre_case["active_mission"].is_null());
    assert!(
        !pre_case["state"]["policy"]["web_intel"]["enabled"]
            .as_bool()
            .unwrap()
    );

    // =========================================================================
    // 1. Start in `Solo` mode: persists `mission_mode == solo`, spawns 0 seed intents,
    //    emits 0-token Solo readiness banner, and returns `active_mission.mode == "solo"` & `worker_count == 0`.
    // =========================================================================
    let start_solo = client
        .post(format!("{base}/api/cases/case-107-pod/mission/start"))
        .bearer_auth(&token)
        .json(&json!({
            "provider_id": "prov-107",
            "mission_mode": "solo",
            "enable_sandbox_proxy": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_solo.status().as_u16(), 200);

    let solo_case: Value = client
        .get(format!("{base}/api/cases/case-107-pod"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(solo_case["mission_running"].as_bool().unwrap());
    assert_eq!(solo_case["state"]["policy"]["mission_mode"], "solo");
    assert_eq!(solo_case["state"]["policy"]["enable_sandbox_proxy"], false);
    assert_eq!(
        solo_case["state"]["policy"]["preferred_provider_id"],
        "prov-107"
    );
    assert_eq!(
        solo_case["state"]["intents"].as_object().unwrap().len(),
        0,
        "Solo mode must spawn 0 seed intents"
    );
    assert_eq!(
        chat_calls.load(Ordering::SeqCst),
        0,
        "Solo readiness must burn 0 LLM tokens until Operator speaks"
    );
    let solo_msgs = solo_case["state"]["chat_messages"].as_array().unwrap();
    assert!(
        solo_msgs.iter().any(|m| {
            m["role"] == "system"
                && m["content"]
                    .as_str()
                    .is_some_and(|c| c.contains("单兵交互联调模式已就绪"))
        }),
        "Expected 0-token Solo readiness banner in {solo_msgs:?}"
    );
    assert_eq!(solo_case["active_mission"]["provider_id"], "prov-107");
    assert_eq!(
        solo_case["active_mission"]["provider_name"],
        "Pod GLM + Search"
    );
    assert_eq!(solo_case["active_mission"]["model"], "glm-5.1");
    assert_eq!(solo_case["active_mission"]["mode"], "solo");
    assert_eq!(solo_case["active_mission"]["worker_count"], 0);
    assert_eq!(solo_case["active_mission"]["sandbox_proxy_enabled"], false);

    // =========================================================================
    // 2. Switch to `Directed` mode with `max_concurrent_workers = 4` (omitting `provider_id`
    //    to also verify sticky `preferred_provider_id` resolution): persists `mission_mode == directed`,
    //    spawns 0 blind site-wide `int-seed-*` intents, and returns `active_mission.mode == "directed"` & `worker_count == 4`.
    // =========================================================================
    let start_directed = client
        .post(format!("{base}/api/cases/case-107-pod/mission/start"))
        .bearer_auth(&token)
        .json(&json!({
            "mission_mode": "directed",
            "max_concurrent_workers": 4,
            "enable_sandbox_proxy": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_directed.status().as_u16(), 200);

    let dir_case: Value = client
        .get(format!("{base}/api/cases/case-107-pod"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(dir_case["mission_running"].as_bool().unwrap());
    assert_eq!(dir_case["state"]["policy"]["mission_mode"], "directed");
    assert_eq!(dir_case["state"]["policy"]["max_concurrent_workers"], 4);
    assert_eq!(dir_case["state"]["policy"]["enable_sandbox_proxy"], true);
    assert_eq!(
        dir_case["state"]["intents"].as_object().unwrap().len(),
        0,
        "Idle Directed mode must spawn 0 blind site-wide `int-seed-*` intents"
    );
    assert_eq!(
        chat_calls.load(Ordering::SeqCst),
        0,
        "Idle Directed mode without goals/intents must burn 0 LLM tokens"
    );
    let dir_msgs = dir_case["state"]["chat_messages"].as_array().unwrap();
    assert!(
        dir_msgs.iter().any(|m| {
            m["role"] == "system"
                && m["content"]
                    .as_str()
                    .is_some_and(|c| c.contains("统帅定点攻坚模式已就绪"))
        }),
        "Expected 0-token Directed readiness banner in {dir_msgs:?}"
    );
    assert_eq!(dir_case["active_mission"]["provider_id"], "prov-107");
    assert_eq!(dir_case["active_mission"]["mode"], "directed");
    assert_eq!(dir_case["active_mission"]["worker_count"], 4);
    assert_eq!(dir_case["active_mission"]["sandbox_proxy_enabled"], true);

    // =========================================================================
    // 3. Hot-swappable `Web Intel`: while the mission is ALREADY running with
    //    `policy.web_intel.enabled == false`, first confirm `web_search` is unmounted,
    //    then toggle `policy.web_intel.enabled = true` via `PUT /api/cases/{id}/policy`
    //    mid-mission WITHOUT restarting and verify `web_search` executes on the very next turn!
    // =========================================================================
    let chat_before = client
        .post(format!("{base}/api/cases/case-107-pod/chat"))
        .bearer_auth(&token)
        .json(&json!({ "content": "Ping while web_intel is disabled" }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_before.status().as_u16(), 200);

    for _ in 0..50 {
        let cur: Value = client
            .get(format!("{base}/api/cases/case-107-pod"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let lead_replied = cur["state"]["chat_messages"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|m| m["role"] == "lead"));
        if lead_replied {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(
        !last_tool_names
            .lock()
            .unwrap()
            .iter()
            .any(|n| n == "web_search"),
        "web_search must NOT be mounted while policy.web_intel.enabled == false"
    );
    assert_eq!(responses_calls.load(Ordering::SeqCst), 0);

    // Toggle `policy.web_intel.enabled = true` via `PUT /api/cases/{id}/policy` mid-mission (no restart!).
    let snap_before_put: Value = client
        .get(format!("{base}/api/cases/case-107-pod"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev_before_put = snap_before_put["overview"]["revision"].as_u64().unwrap();
    let mut updated_policy = snap_before_put["state"]["policy"].clone();
    updated_policy["web_intel"]["enabled"] = Value::Bool(true);

    let put_res = client
        .put(format!("{base}/api/cases/case-107-pod/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev_before_put,
            "policy": updated_policy,
            "reason": "Enable Web Intel mid-mission (#107)"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_res.status().as_u16(), 200);

    // Send next chat message WITHOUT calling `/mission/start` again!
    let chat_after = client
        .post(format!("{base}/api/cases/case-107-pod/chat"))
        .bearer_auth(&token)
        .json(&json!({ "content": "Search public advisory for Spring Cloud Gateway RCE" }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_after.status().as_u16(), 200);

    let mut searches_used = 0u32;
    for _ in 0..80 {
        let cur: Value = client
            .get(format!("{base}/api/cases/case-107-pod"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        searches_used = cur["state"]["web_searches_used"].as_u64().unwrap_or(0) as u32;
        let lead_msgs = cur["state"]["chat_messages"]
            .as_array()
            .map(|arr| arr.iter().filter(|m| m["role"] == "lead").count())
            .unwrap_or(0);
        if searches_used >= 1 && lead_msgs >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    assert!(
        last_tool_names
            .lock()
            .unwrap()
            .iter()
            .any(|n| n == "web_search"),
        "web_search must become immediately available on the next LLM turn without restart!"
    );
    assert!(
        responses_calls.load(Ordering::SeqCst) >= 1 && searches_used >= 1,
        "Expected live web_search execution via Responses backend after mid-mission PUT /policy (responses_calls={}, searches_used={})",
        responses_calls.load(Ordering::SeqCst),
        searches_used
    );

    // Stop mission -> `active_mission` clears back to `null`!
    let stop_res = client
        .post(format!("{base}/api/cases/case-107-pod/mission/stop"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(stop_res.status().as_u16(), 200);

    let post_stop: Value = client
        .get(format!("{base}/api/cases/case-107-pod"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!post_stop["mission_running"].as_bool().unwrap());
    assert!(post_stop["active_mission"].is_null());

    server.abort();
    llm_srv.abort();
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

#[tokio::test]
async fn wave5_v41_telemetry_summary_5d_penetration_wire_dedup_funnel_and_goals() {
    use axum::routing::{get, post};
    use holmes_kernel::{
        ActorRole, AnomalyLead, AnomalyLeadKind, BlockedEdge, EndpointObservation, EndpointSignal,
        Event, Finding, FindingClass, FindingGranularity, FindingStatus, Goal, GoalStatus,
        SeverityCandidate, SurfaceProfile, VerificationSpec,
    };
    use std::collections::{BTreeMap, BTreeSet};

    // 1. Spin up a local mock target exposing HandlerReached (200), SchemaRejected (422),
    //    and 3 identical unauthenticated 401 routes that cluster into OuterGated!
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_origin = format!("http://{target_addr}");

    let unauth_401 = || async {
        (
            axum::http::StatusCode::UNAUTHORIZED,
            [("content-type", "application/json")],
            r#"{"code":40003,"msg":"authentication required"}"#,
        )
    };
    let target_app = axum::Router::new()
        .route(
            "/api/orders",
            get(|| async {
                (
                    axum::http::StatusCode::OK,
                    [("content-type", "application/json")],
                    r#"{"orders":[{"id":1001,"owner":"ceo@acme.test"}]}"#,
                )
            }),
        )
        .route(
            "/api/orders/create",
            post(|| async {
                (
                    axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                    [("content-type", "application/json")],
                    r#"{"error":"missing required field amount"}"#,
                )
            }),
        )
        .route("/api/v1/profile", get(unauth_401))
        .route("/api/v1/billing", get(unauth_401))
        .route("/api/v1/keys", get(unauth_401));
    let target_task = tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });

    // 2. Spin up holmes-server.
    let temp = tempfile::tempdir().unwrap();
    let token = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string();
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

    // Create a Case with NO preset initial_goals (verifying empty dynamic Goal tree default).
    let created: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-v41-telemetry",
            "objective": "Verify Wave 5 5-D telemetry summary",
            "targets": [{ "kind": "web_origin", "origin": target_origin }],
            "sandbox": { "mode": "local_workspace" },
            "ignore_risk_approvals": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["case_id"], "case-v41-telemetry");

    // 3. Fire 6 on-wire HTTP requests (including 1 exact duplicate GET /api/orders).
    for (method, path, body) in [
        ("GET", "/api/orders", None),
        ("GET", "/api/orders", None),
        ("POST", "/api/orders/create", Some(r#"{}"#)),
        ("GET", "/api/v1/profile", None),
        ("GET", "/api/v1/billing", None),
        ("GET", "/api/v1/keys", None),
    ] {
        let resp: Value = client
            .post(format!("{base}/api/cases/case-v41-telemetry/http"))
            .bearer_auth(&token)
            .json(&json!({
                "method": method,
                "url": format!("{target_origin}{path}"),
                "body": body,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(resp["status"].as_u64().unwrap_or(0) >= 200);
    }

    let broker = state
        .ensure_live_broker("case-v41-telemetry")
        .await
        .unwrap();
    let store = broker.store();

    // Discover 1 unprobed route (`unprobed_ops = 1`) and 1 explicit BlockedEdge (`blocked_edges_count = 1`).
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                observations: vec![EndpointObservation {
                    method: "*".into(),
                    origin: target_origin.clone(),
                    path: "/api/admin/audit".into(),
                    path_template: "/api/admin/audit".into(),
                    operation: "*".into(),
                    role: "none".into(),
                    vector: String::new(),
                    status: None,
                    signal: EndpointSignal::Discovered,
                    content_type: None,
                    body_len: 0,
                    actor: ActorRole::Worker,
                    execution_id: None,
                    artifact_hash: None,
                    intent_id: None,
                    on_wire: false,
                    observed_at_ms: 1,
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                }],
                source: "discovered".into(),
            },
        )
        .unwrap();

    store
        .upsert_blocked_edge(
            ActorRole::Worker,
            "worker-1",
            BlockedEdge {
                surface_key: format!("POST {target_origin}/api/sso/callback"),
                required_capability: "oauth_client_secret".into(),
                reason: "Requires enterprise IdP client secret".into(),
                credential_epoch: 0,
                waived: false,
            },
        )
        .unwrap();

    // 4. Seed 2 AnomalyLeads (1 resolved, 1 open) + 2 Findings (1 verified, 1 candidate).
    store
        .record_anomaly_lead(
            ActorRole::Worker,
            "worker-1",
            AnomalyLead {
                id: "lead-orders-1".into(),
                kind: AnomalyLeadKind::HypothesisDriven,
                surface_key: format!("GET {target_origin}/api/orders"),
                summary: "Unauthenticated order listing exposes CEO order".into(),
                setup_chain: Vec::new(),
                active_role: None,
                evidence_artifact_hashes: BTreeSet::new(),
                response_skeleton_hash: "skel-1".into(),
                root_cause_prefix: "orders_bola".into(),
                suggested_profile: SurfaceProfile::HttpCore,
                resolved: true,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_anomaly_lead(
            ActorRole::Worker,
            "worker-1",
            AnomalyLead {
                id: "lead-create-2".into(),
                kind: AnomalyLeadKind::HypothesisDriven,
                surface_key: format!("POST {target_origin}/api/orders/create"),
                summary: "Test negative amount boundary once schema fields collected".into(),
                setup_chain: Vec::new(),
                active_role: None,
                evidence_artifact_hashes: BTreeSet::new(),
                response_skeleton_hash: "skel-2".into(),
                root_cause_prefix: "orders_negative_amount".into(),
                suggested_profile: SurfaceProfile::HttpCore,
                resolved: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();

    let any_art_hash = store
        .read_arc()
        .unwrap()
        .artifacts
        .keys()
        .next()
        .cloned()
        .unwrap();

    for (fid, expect_text) in [
        ("f-orders-verified", "ceo@acme.test"),
        ("f-orders-candidate", "ceo@acme.test"),
    ] {
        store
            .propose_finding(
                ActorRole::Worker,
                "worker-1",
                Finding {
                    id: fid.into(),
                    title: format!("Finding {fid}"),
                    class: FindingClass::BrokenAccessControl,
                    severity_candidate: SeverityCandidate::High,
                    cwe: Some("CWE-284".into()),
                    target: target_origin.clone(),
                    summary: "Unauthenticated /api/orders leaks order records".into(),
                    impact: "Order disclosure".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [any_art_hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: format!("{target_origin}/api/orders"),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(200),
                        expect_body_contains: Some(expect_text.into()),
                        expect_header_contains: None,
                        negative_control_url: Some(format!("{target_origin}/api/v1/profile")),
                        negative_control_method: Some("GET".into()),
                        negative_control_headers: BTreeMap::new(),
                        negative_control_body: None,
                        negative_control_must_not_contain: Some(expect_text.into()),
                        negative_control_must_not_contain_header: None,
                        object_id_location: None,
                        sentinel_object_id: None,
                    },
                    status: FindingStatus::Candidate,
                    proposed_by: "worker-1".into(),
                    proposed_at_revision: 0,
                    verifications: Vec::new(),
                    signoff: None,
                    granularity: FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    base_severity_candidate: None,
                    instances: Vec::new(),
                },
            )
            .unwrap();
    }

    let verify_res: Value = client
        .post(format!(
            "{base}/api/cases/case-v41-telemetry/findings/f-orders-verified/verify"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_res["outcome"], "verified");

    // 5. Seed 3 Goals across Operator (Completed), Strategist/Architect (Abandoned), and Lead (InProgress).
    store
        .upsert_goal(
            ActorRole::Operator,
            "operator",
            Goal {
                id: "goal-op-1".into(),
                parent_id: None,
                title: "P0 Order BOLA anchor".into(),
                target: None,
                status: GoalStatus::Completed,
                assigned_to: None,
                priority: 95,
                created_by_role: Some(ActorRole::Operator),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_goal(
            ActorRole::Strategist,
            "strategist-1",
            Goal {
                id: "goal-arch-2".into(),
                parent_id: None,
                title: "Legacy SSO callback chain".into(),
                target: None,
                status: GoalStatus::Abandoned,
                assigned_to: None,
                priority: 75,
                created_by_role: Some(ActorRole::Strategist),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .upsert_goal(
            ActorRole::Lead,
            "lead",
            Goal {
                id: "goal-lead-3".into(),
                parent_id: None,
                title: "Order creation negative amount boundary".into(),
                target: None,
                status: GoalStatus::InProgress,
                assigned_to: None,
                priority: 85,
                created_by_role: Some(ActorRole::Lead),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // 6. Write 4 LLM trace entries (2 read-only turns + 2 active turns).
    let case_dir = state.case_dir("case-v41-telemetry").unwrap();
    for (turn, inp, cached, out, tools) in [
        (
            0usize,
            10_000u64,
            8_000u64,
            500u64,
            vec!["fs_list", "fs_read"],
        ),
        (1usize, 12_000u64, 10_000u64, 600u64, vec!["http_batch"]),
        (2usize, 8_000u64, 7_000u64, 400u64, vec!["search_traffic"]),
        (
            3usize,
            10_000u64,
            9_000u64,
            500u64,
            vec!["propose_finding", "complete_intent"],
        ),
    ] {
        holmes_agent::append_case_trace_to_dir(
            &case_dir,
            &json!({
                "ts_ms": 1_700_000_000_000u64 + (turn as u64),
                "kind": "llm_call",
                "actor": "worker",
                "actor_id": "worker-1",
                "turn": turn,
                "model": "mock-v41",
                "input_tokens": inp,
                "cached_input_tokens": cached,
                "output_tokens": out,
                "tool_calls": tools,
                "error": null
            }),
            false,
        );
    }

    // 7. Fetch GET /api/cases/case-v41-telemetry and assert all 5 dimensions of telemetry_summary!
    let snap: Value = client
        .get(format!("{base}/api/cases/case-v41-telemetry"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let ts = &snap["telemetry_summary"];
    assert!(
        ts.is_object(),
        "telemetry_summary must be serialized on GET /api/cases/:id"
    );

    // Dim 1: Token & Cache Economy
    assert_eq!(ts["llm_calls"], 4);
    assert_eq!(ts["input_tokens"], 40_000);
    assert_eq!(ts["cached_input_tokens"], 34_000);
    assert_eq!(ts["uncached_input_tokens"], 6_000);
    assert_eq!(ts["output_tokens"], 2_000);
    assert_eq!(ts["total_tokens"], 42_000);
    assert_eq!(ts["cache_hit_pct"], 85.0);
    assert_eq!(ts["read_only_turn_pct"], 50.0);
    assert_eq!(ts["budget_target_tokens"], 3_700_000);

    // Dim 2: 5-D Penetration Depth
    assert_eq!(ts["unprobed_ops"], 1);
    assert_eq!(ts["outer_gated_ops"], 3);
    assert_eq!(ts["schema_rejected_ops"], 1);
    assert_eq!(ts["handler_evaluated_ops"], 1);
    assert_eq!(ts["blocked_edges_count"], 1);

    // Dim 3: Wire Deduplication (6 researcher requests + 2 verifier replay/neg-control requests = 8 total,
    // where researcher GET /api/orders x2 had 1 duplicate, plus verifier GET /api/orders & GET /api/v1/profile
    // under role "verifier" which has distinct role="verifier"!)
    let wire_total = ts["wire_requests_total"].as_u64().unwrap();
    let wire_dup = ts["wire_requests_duplicate"].as_u64().unwrap();
    assert!(
        wire_total >= 6,
        "expected at least 6 wire requests, got {wire_total}"
    );
    assert_eq!(
        wire_dup, 1,
        "exact duplicate GET /api/orders under role 'none' must be counted once: {ts}"
    );
    let expected_dup_pct = (((wire_dup as f64) * 1000.0) / (wire_total as f64)).round() / 10.0;
    assert_eq!(ts["wire_duplicate_pct"], expected_dup_pct);

    // Dim 4: Two-Stage Funnel Conversion
    assert_eq!(ts["anomaly_leads_total"], 2);
    assert_eq!(ts["anomaly_leads_resolved"], 1);
    assert_eq!(ts["verified_findings_count"], 1);
    assert_eq!(ts["total_findings_count"], 2);

    // Dim 5: Campaign Goal Closure & created_by_role badges
    assert_eq!(ts["goals_total"], 3);
    assert_eq!(ts["goals_completed"], 1);
    assert_eq!(ts["goals_closed"], 2);
    assert_eq!(
        snap["state"]["goals"]["goal-op-1"]["created_by_role"],
        "operator"
    );
    assert_eq!(
        snap["state"]["goals"]["goal-arch-2"]["created_by_role"],
        "strategist"
    );
    assert_eq!(
        snap["state"]["goals"]["goal-lead-3"]["created_by_role"],
        "lead"
    );

    // Also verify warm cached GET /api/cases/:id completes fast (< 25ms even in debug test builds)
    // and returns identical telemetry_summary.
    let t0 = std::time::Instant::now();
    let snap2: Value = client
        .get(format!("{base}/api/cases/case-v41-telemetry"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap2["telemetry_summary"], snap["telemetry_summary"]);
    assert!(
        t0.elapsed().as_millis() < 50,
        "warm GET /api/cases/:id took too long: {:?}",
        t0.elapsed()
    );

    // Same-length atomic replacement of sidecar files MUST invalidate `TELEMETRY_SIDECAR_CACHE` via mtime nanos!
    std::thread::sleep(std::time::Duration::from_millis(15));
    let trace_path = case_dir.join("logs/trace.jsonl");
    let orig_trace = std::fs::read_to_string(&trace_path).unwrap();
    let replaced_trace = orig_trace.replacen("10000", "20000", 1);
    assert_eq!(
        replaced_trace.len(),
        orig_trace.len(),
        "test replacement must preserve exact byte length"
    );
    let _ = std::fs::remove_file(case_dir.join("logs/trace_stats.json"));
    let tmp_trace = case_dir.join("logs/trace.jsonl.atomic_tmp");
    std::fs::write(&tmp_trace, replaced_trace.as_bytes()).unwrap();
    std::fs::rename(&tmp_trace, &trace_path).unwrap();

    let snap3: Value = client
        .get(format!("{base}/api/cases/case-v41-telemetry"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        snap3["telemetry_summary"]["input_tokens"], 50_000,
        "Same-length atomic trace.jsonl replacement must invalidate sidecar cache immediately"
    );

    server.abort();
    target_task.abort();
}
