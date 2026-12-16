use holmes_agent::McpServerConfig;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{AppState, build_router};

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
                step_id: None,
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
                expect_json_pointer_equals: Default::default(),
                expect_json_pointer_ne_var: Default::default(),
                ..Default::default()
            },
            holmes_kernel::HttpSequenceStep {
                step_id: None,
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
                expect_json_pointer_equals: Default::default(),
                expect_json_pointer_ne_var: Default::default(),
                ..Default::default()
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
            assurance_level: None,
            artifact_hashes: BTreeSet::new(),
            verified_at_ms: 2000,
            max_severity: None,
            claim_hash: None,
            expired: false,
        }],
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
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: None,
                    explicit_ban_signature: false,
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
                ..AnomalyLead::default()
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
                ..AnomalyLead::default()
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
                    claim_kind: None,
                    attempt_id: None,
                    claim: None,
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
