use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
                mechanism_template: None,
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
async fn stage2_control_plane_idempotent_pause_atomic_stop_and_start_mission_resume() {
    use std::time::Duration;

    // Minimal mock LLM server so `/mission/start` in Solo mode validates provider config cleanly.
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = llm_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"id":"cmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let token = "tok-stage2-control-plane-hardening-0123456789abcdef".to_string();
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

    let prov_res = client
        .post(format!("{base}/api/settings/providers?create=1"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prov-stage2",
            "name": "Stage 2 Mock Provider",
            "kind": "open_ai_compatible",
            "base_url": format!("http://{llm_addr}/v1"),
            "api_key": "sk-stage2-test",
            "default_model": "mock-model"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prov_res.status().as_u16(), 200);

    let create_res = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-stage2-ctrl",
            "objective": "Verify #9, #10, #14 control-plane hardening",
            "targets": [{ "kind": "web_origin", "origin": "https://ctrl.stage2.test" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status().as_u16(), 201);

    let start_res = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/mission/start"))
        .bearer_auth(&token)
        .json(&json!({
            "provider_id": "prov-stage2",
            "mission_mode": "solo",
            "enable_sandbox_proxy": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_res.status().as_u16(), 200);

    // 1. `#14`: `control_case("pause")` pauses Active Case, and duplicate `"pause"` is idempotent (same revision)!
    let pause1: Value = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/control"))
        .bearer_auth(&token)
        .json(&json!({ "action": "pause", "reason": "first pause" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev_paused = pause1["revision"].as_u64().unwrap();

    let pause2_res = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/control"))
        .bearer_auth(&token)
        .json(&json!({ "action": "pause", "reason": "duplicate pause click" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pause2_res.status().as_u16(), 200);
    let pause2: Value = pause2_res.json().await.unwrap();
    assert_eq!(
        pause2["revision"].as_u64().unwrap(),
        rev_paused,
        "Duplicate pause must NOT append a duplicate CasePaused event"
    );
    assert_eq!(pause2["idempotent"], Value::Bool(true));

    // 2. `#9`: `control_case("stop")` stops the live MissionHandle FIRST, commits `CaseStopped`,
    //    and clears `mission_running` / `active_mission` (and duplicate stop is also idempotent)!
    let stop1_res = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/control"))
        .bearer_auth(&token)
        .json(&json!({ "action": "stop", "reason": "operator stop" }))
        .send()
        .await
        .unwrap();
    assert_eq!(stop1_res.status().as_u16(), 200);
    let stop1: Value = stop1_res.json().await.unwrap();
    let rev_stopped = stop1["revision"].as_u64().unwrap();
    assert!(rev_stopped > rev_paused);

    let snap_stopped: Value = client
        .get(format!("{base}/api/cases/case-stage2-ctrl"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!snap_stopped["mission_running"].as_bool().unwrap());
    assert!(snap_stopped["active_mission"].is_null());
    assert_eq!(snap_stopped["state"]["operational_state"], "stopped");

    let stop2: Value = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/control"))
        .bearer_auth(&token)
        .json(&json!({ "action": "stop", "reason": "duplicate stop" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stop2["revision"].as_u64().unwrap(), rev_stopped);
    assert_eq!(stop2["idempotent"], Value::Bool(true));

    // Pausing an already-Stopped Case still returns 409 Conflict from kernel guard.
    let pause_on_stopped = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/control"))
        .bearer_auth(&token)
        .json(&json!({ "action": "pause", "reason": "cannot pause stopped" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pause_on_stopped.status().as_u16(), 409);

    // 3. `#10`: Starting a mission on a Stopped Case checks and persists `CaseReopened` cleanly!
    let restart_res = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/mission/start"))
        .bearer_auth(&token)
        .json(&json!({
            "provider_id": "prov-stage2",
            "mission_mode": "solo",
            "enable_sandbox_proxy": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(restart_res.status().as_u16(), 200);

    let snap_reopened: Value = client
        .get(format!("{base}/api/cases/case-stage2-ctrl"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(snap_reopened["mission_running"].as_bool().unwrap());
    assert_eq!(snap_reopened["state"]["operational_state"], "active");

    let _ = client
        .post(format!("{base}/api/cases/case-stage2-ctrl/mission/stop"))
        .bearer_auth(&token)
        .send()
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    server.abort();
    llm_srv.abort();
}

#[tokio::test]
async fn a6_single_point_web_case_scope_vault_cognition_palace_isolation_and_retract_e2e() {
    use std::collections::{BTreeMap, BTreeSet};

    use holmes_agent::{
        AblationSwitches, ContextCompiler, ToolContext, ToolExecutor,
        context::compaction::{
            compile_estate_neighborhood_prior, load_worker_workspace_snapshot,
            sync_and_load_program_context,
        },
        mcp::McpRegistry,
    };
    use holmes_kernel::{
        ActorRole, CaseStore, CognitiveBasis, Finding, FindingClass, FindingGranularity,
        FindingStatus, Intent, IntentKind, IntentStatus, Primitive, ProductModel,
        ProductModelEntry, ProductModelEntryKind, SeverityCandidate, VerificationOutcome,
        VerificationReceipt, VerificationSpec,
    };

    let temp = tempfile::tempdir().unwrap();
    let token = "a6_isolation_token_0123456789abcdef0123456789abcdef0123456789abcd".to_string();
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

    // =========================================================================
    // 1. Same registrable apex domain (`corp.example.com`) standalone single-point
    //    Cases get dedicated `solo-*` containers, `isolate_case_scope == true`,
    //    `auto_promote_high_confidence_assets == false`, `"corp.example.com"` in
    //    `program_names` (#90), and ZERO Scope/Vault/MindPalace bleed across restart!
    // =========================================================================
    let created_a: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-solo-a",
            "objective": "Audit app-a only",
            "targets": [{ "kind": "web_origin", "origin": "https://app-a.corp.example.com" }],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created_a["program_id"], "solo-case-solo-a");
    assert_eq!(created_a["isolate_case_scope"], true);

    // Save `cred_a` in Case A's Vault and sign a finding in Case A to publish an EpisodicCard.
    let write_cred_a = client
        .post(format!("{base}/api/cases/case-solo-a/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "auth_profiles.json",
            "content": serde_json::to_string(&json!([{
                "id": "cred_a",
                "role": "cred_a",
                "header_name": "Cookie",
                "header_value": "sid=SecretCookieOnlyForCaseA9911"
            }])).unwrap(),
            "replace": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(write_cred_a.status().as_u16(), 200);

    {
        let store_a = CaseStore::new(temp.path().join("case-solo-a"));
        let art_a = store_a
            .store_artifact(
                ActorRole::Worker,
                "w1",
                "text/plain",
                "ev",
                b"HTTP/1.1 200 OK",
            )
            .unwrap();
        store_a
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: "find-solo-a-1".into(),
                    title: "Case A Exclusive Token Leak".into(),
                    class: FindingClass::BrokenAccessControl,
                    severity_candidate: SeverityCandidate::High,
                    claim_kind: None,
                    cwe: Some("CWE-200".into()),
                    target: "https://app-a.corp.example.com/api/debug".into(),
                    summary: "Case A debug endpoint exposes SOLO_A_UNIQUE_MECHANISM_77".into(),
                    impact: "Info leak".into(),
                    remediation: None,
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art_a.hash.clone()].into(),
                    verification: VerificationSpec::HttpReplay {
                        method: "GET".into(),
                        url: "https://app-a.corp.example.com/api/debug".into(),
                        headers: BTreeMap::new(),
                        body: None,
                        expect_status: Some(200),
                        expect_body_contains: Some("debug".into()),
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
                    granularity: FindingGranularity::EndpointLogic,
                    root_cause_key: None,
                    appends_to: None,
                    instances: Vec::new(),
                    base_severity_candidate: None,
                    attempt_id: None,
                    claim: None,
                },
            )
            .unwrap();
        store_a
            .verify_finding(
                ActorRole::Verifier,
                "verifier-1",
                VerificationReceipt {
                    id: "vr-solo-a-1".into(),
                    finding_id: "find-solo-a-1".into(),
                    verifier_id: "verifier-1".into(),
                    verifier_model: None,
                    verification_hash: None,
                    outcome: VerificationOutcome::Verified,
                    summary: "Verified".into(),
                    repair_hint: None,
                    max_severity: None,
                    assurance_level: None,
                    artifact_hashes: [art_a.hash].into(),
                    verified_at_ms: 1_700_000_000_000,
                    claim_hash: None,
                    expired: false,
                },
            )
            .unwrap();
    }
    let sign_a: Value = client
        .post(format!(
            "{base}/api/cases/case-solo-a/findings/find-solo-a-1/sign"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": 1,
            "approved": true,
            "reason": "Confirmed on app-a"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sign_a["mind_palace_published"], true);

    // Create standalone Case B on sibling subdomain `app-b.corp.example.com` without `program_id`:
    let created_b: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-solo-b",
            "objective": "Audit app-b only",
            "targets": [{ "kind": "web_origin", "origin": "https://app-b.corp.example.com" }],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created_b["program_id"], "solo-case-solo-b");
    assert_eq!(created_b["isolate_case_scope"], true);

    let st_a = CaseStore::new(temp.path().join("case-solo-a"))
        .read_arc()
        .unwrap();
    let st_b = CaseStore::new(temp.path().join("case-solo-b"))
        .read_arc()
        .unwrap();
    assert!(st_a.policy.isolate_case_scope && !st_a.policy.auto_promote_high_confidence_assets);
    assert!(st_b.policy.isolate_case_scope && !st_b.policy.auto_promote_high_confidence_assets);
    assert_eq!(
        st_b.targets.keys().cloned().collect::<Vec<_>>(),
        vec!["https://app-b.corp.example.com"]
    );
    assert!(
        holmes_runtime::read_vault_file_raw(&temp.path().join("case-solo-b")).is_none(),
        "Case B real Vault must NOT inherit Case A's cred_a!"
    );
    assert!(
        st_a.program_names.contains("example.com") && st_b.program_names.contains("example.com"),
        "#90 web_intel leak guard program_names must preserve derived apex domain 'example.com' (got a={:?}, b={:?})",
        st_a.program_names,
        st_b.program_names
    );

    // Rebuild `AppState::new` (running `sync_programs_and_migrate_orphans` & `import_legacy_program_and_palace`)!
    let restarted_state = AppState::new(temp.path(), token.clone()).unwrap();
    restarted_state.sync_programs_and_migrate_orphans();
    let st_b_after_boot = CaseStore::new(temp.path().join("case-solo-b"))
        .read_arc()
        .unwrap();
    assert_eq!(
        st_b_after_boot.targets.keys().cloned().collect::<Vec<_>>(),
        vec!["https://app-b.corp.example.com"],
        "Server restart migration must NOT merge app-a into app-b!"
    );

    // =========================================================================
    // 2. Broad Organization + DomainWildcard SRC Case defaults to `isolate_case_scope == false`
    // =========================================================================
    let created_d: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-src-d",
            "objective": "Corp-wide SRC campaign",
            "targets": [
                { "kind": "organization", "id": "org-corp", "name": "Corp Example" },
                { "kind": "domain_wildcard", "pattern": "*.corp.example.com" }
            ],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created_d["isolate_case_scope"], false);
    assert!(
        !created_d["program_id"]
            .as_str()
            .unwrap()
            .starts_with("solo-")
    );

    // =========================================================================
    // 3. Explicit parent `AssetProgram` (`prog-brand`) with `isolate_case_scope: true`
    //    (`R2` bidirectional target & Vault non-pollution!)
    // =========================================================================
    let create_prog = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-brand",
            "name": "Brand Group SRC",
            "targets": [
                { "kind": "web_origin", "origin": "https://app-1.brand.com" },
                { "kind": "web_origin", "origin": "https://app-2.brand.com" }
            ],
            "auto_promote_high_confidence_assets": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_prog.status().as_u16(), 201);

    // Write shared credential `shared_brand_cookie` + shared RECON_STATE.md on `prog-brand`,
    // and create a non-isolated sibling `case-brand-shared` with ProductModel/Primitive/EpisodicCard.
    client
        .post(format!("{base}/api/programs/prog-brand/shared/file"))
        .bearer_auth(&token)
        .json(&json!({
            "filename": "auth_profiles.json",
            "content": serde_json::to_string(&json!([{
                "id": "shared_brand_user",
                "role": "shared_brand_user",
                "header_name": "Cookie",
                "header_value": "brand_sid=SharedBrandSecret8822"
            }])).unwrap()
        }))
        .send()
        .await
        .unwrap();
    client
        .post(format!("{base}/api/programs/prog-brand/shared/file"))
        .bearer_auth(&token)
        .json(&json!({
            "filename": "RECON_STATE.md",
            "content": "SHARED_BRAND_RECON_MARKER_99"
        }))
        .send()
        .await
        .unwrap();

    let _ = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-brand-shared",
            "program_id": "prog-brand",
            "objective": "Shared brand campaign",
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap();
    {
        let store_sh = CaseStore::new(temp.path().join("case-brand-shared"));
        let art_sh = store_sh
            .store_artifact(ActorRole::Worker, "w1", "text/plain", "sh", b"200")
            .unwrap();
        store_sh
            .upsert_product_model(
                ActorRole::Worker,
                "w1",
                ProductModel {
                    id: "pm-shared-brand".into(),
                    version: 1,
                    target: "https://app-1.brand.com".into(),
                    entries: vec![ProductModelEntry {
                        id: "e1".into(),
                        kind: ProductModelEntryKind::TrustBoundary,
                        statement: "SHARED_SIBLING_PRODUCT_MODEL_LEAK_CHECK".into(),
                        basis: CognitiveBasis::Observed,
                        artifact_hashes: [art_sh.hash.clone()].into(),
                    }],
                    updated_at_revision: 0,
                },
            )
            .unwrap();
        store_sh
            .record_primitive(
                ActorRole::Worker,
                "w1",
                Primitive {
                    id: "prim-shared-brand".into(),
                    kind: "hmac_key".into(),
                    target: "https://app-1.brand.com".into(),
                    summary: "SHARED_SIBLING_PRIMITIVE_LEAK_CHECK".into(),
                    conditions: Vec::new(),
                    artifact_hashes: [art_sh.hash].into(),
                    reusable_tool_id: None,
                    verified: true,
                    recorded_at_revision: 0,
                    ..Primitive::default()
                },
            )
            .unwrap();
        let _ = client
            .get(format!("{base}/api/cases/case-brand-shared"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
    }

    // Spawn isolated Case C under `prog-brand` selecting ONLY `app-1.brand.com` + private target `private-c.brand.com`!
    let created_c: Value = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-isolated-c",
            "program_id": "prog-brand",
            "focus_target_keys": ["https://app-1.brand.com"],
            "targets": [{ "kind": "web_origin", "origin": "https://private-c.brand.com" }],
            "isolate_case_scope": true,
            "objective": "Isolated assessment on app-1 and private-c",
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created_c["isolate_case_scope"], true);

    let st_c = CaseStore::new(temp.path().join("case-isolated-c"))
        .read_arc()
        .unwrap();
    assert!(!st_c.targets.contains_key("https://app-2.brand.com"));
    assert!(st_c.targets.contains_key("https://app-1.brand.com"));
    assert!(st_c.targets.contains_key("https://private-c.brand.com"));
    assert!(
        holmes_runtime::read_vault_file_raw(&temp.path().join("case-isolated-c")).is_none(),
        "Isolated child Case C must NOT inherit parent prog-brand shared Vault!"
    );

    // R2: Verify `prog-brand`'s `targets` was NOT polluted with `https://private-c.brand.com`!
    let prog_snap: Value = client
        .get(format!("{base}/api/programs/prog-brand"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        prog_snap["program"]["targets"]
            .get("https://private-c.brand.com")
            .is_none(),
        "R2: Isolated child Case C private targets must NEVER be written into parent prog-brand.targets!"
    );

    // Parent `post_program_targets` and `write_program_shared_file` must NOT push down into isolated Case C!
    client
        .post(format!("{base}/api/programs/prog-brand/targets"))
        .bearer_auth(&token)
        .json(&json!({
            "add": [{ "kind": "web_origin", "origin": "https://app-3.brand.com" }],
            "remove_keys": []
        }))
        .send()
        .await
        .unwrap();
    client
        .post(format!("{base}/api/programs/prog-brand/shared/file"))
        .bearer_auth(&token)
        .json(&json!({
            "filename": "auth_profiles.json",
            "content": serde_json::to_string(&json!([{
                "id": "pushed_role",
                "role": "pushed_role",
                "header_name": "Cookie",
                "header_value": "brand_sid=PushedDownSecret"
            }])).unwrap()
        }))
        .send()
        .await
        .unwrap();

    let broker_c = state.ensure_live_broker("case-isolated-c").await.unwrap();
    assert!(sync_and_load_program_context(&broker_c, true, true).is_none());
    let st_c_after_push = broker_c.store().read_arc().unwrap();
    assert!(
        !st_c_after_push
            .targets
            .contains_key("https://app-3.brand.com")
    );
    assert!(broker_c.read_vault_auth_profiles_raw().is_none());

    // Isolated Case C writes `isolated_only_cred` -> parent `prog-brand` shared Vault stays untouched even after restart!
    client
        .post(format!("{base}/api/cases/case-isolated-c/workspace/file"))
        .bearer_auth(&token)
        .json(&json!({
            "path": "auth_profiles.json",
            "content": serde_json::to_string(&json!([{
                "id": "isolated_only_cred",
                "role": "isolated_only_cred",
                "header_name": "Cookie",
                "header_value": "c_sid=IsolatedCaseCPrivateSecret4455"
            }])).unwrap()
        }))
        .send()
        .await
        .unwrap();
    let check_boot = AppState::new(temp.path(), token.clone()).unwrap();
    check_boot.sync_programs_and_migrate_orphans();
    let prog_shared_auth = check_boot
        .program_store()
        .read_shared_file("prog-brand", "auth_profiles.json")
        .unwrap_or_default();
    assert!(
        !prog_shared_auth.contains("isolated_only_cred")
            && !prog_shared_auth.contains("IsolatedCaseCPrivateSecret4455"),
        "Isolated Case C credentials must NEVER merge upward into parent prog-brand!"
    );

    // =========================================================================
    // 4. Bidirectional `EstateGraph` & `Mind Palace` Isolation (`R1, R3`)
    // =========================================================================
    let st_c_live = broker_c.store().read_arc().unwrap();
    let ws_snap_c = load_worker_workspace_snapshot(&st_c_live, &broker_c);
    assert!(!ws_snap_c.contains("SHARED_BRAND_RECON_MARKER_99"));
    assert!(!ws_snap_c.contains("SHARED_SIBLING_PRODUCT_MODEL_LEAK_CHECK"));
    assert!(!ws_snap_c.contains("SHARED_SIBLING_PRIMITIVE_LEAK_CHECK"));

    let strat_c = ContextCompiler::compile_strategist_turn(
        &st_c_live,
        &broker_c,
        AblationSwitches::all_on(),
        None,
    );
    let strat_c_text = format!("{:?}", strat_c.initial_messages);
    assert!(!strat_c_text.contains("SHARED_SIBLING_PRODUCT_MODEL_LEAK_CHECK"));

    let exec_c = ToolExecutor::new(broker_c.clone(), McpRegistry::new());
    let ctx_w = ToolContext {
        actor: ActorRole::Worker,
        actor_id: "worker-1".into(),
        ..Default::default()
    };
    let eg_c = exec_c
        .execute(
            &ctx_w,
            "query_estate_graph",
            json!({ "mode": "search", "query": "brand.com" }),
        )
        .await;
    assert!(!eg_c.is_error);
    let eg_c_val: Value = serde_json::from_str(&eg_c.content).unwrap();
    assert_eq!(eg_c_val["isolated_case_scope"], true);

    let mp_c = exec_c
        .execute(&ctx_w, "search_mind_palace", json!({ "text": "SOLO_A" }))
        .await;
    assert!(!mp_c.is_error);
    assert!(
        !mp_c.content.contains("SOLO_A_UNIQUE_MECHANISM_77"),
        "Isolated Case C must NOT see Case A's EpisodicCard!"
    );

    // Reverse assertions (`R1, R3`): non-isolated `case-src-d` and `case-brand-shared` must NEVER see
    // isolated `app-a.corp.example.com`, `private-c.brand.com`, or `SOLO_A_UNIQUE_MECHANISM_77`!
    let broker_d = state.ensure_live_broker("case-src-d").await.unwrap();
    let broker_sh = state.ensure_live_broker("case-brand-shared").await.unwrap();
    let prior_d = compile_estate_neighborhood_prior(
        &broker_d.store().read_arc().unwrap(),
        &broker_d,
        &[],
        3_200,
    )
    .unwrap_or_default();
    assert!(!prior_d.contains("app-a.corp.example.com"));
    assert!(!prior_d.contains("SOLO_A_UNIQUE_MECHANISM_77"));

    let exec_sh = ToolExecutor::new(broker_sh.clone(), McpRegistry::new());
    let eg_sh = exec_sh
        .execute(
            &ctx_w,
            "query_estate_graph",
            json!({ "mode": "search", "query": "private-c" }),
        )
        .await;
    assert!(!eg_sh.content.contains("private-c.brand.com"));
    let mp_sh = exec_sh
        .execute(&ctx_w, "search_mind_palace", json!({ "text": "SOLO_A" }))
        .await;
    assert!(!mp_sh.content.contains("SOLO_A_UNIQUE_MECHANISM_77"));

    // =========================================================================
    // 5. `PATCH /policy` omitting `isolate_case_scope` preserves `true` (`M1`)
    // =========================================================================
    let snap_c_before: Value = client
        .get(format!("{base}/api/cases/case-isolated-c"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut pol_payload = snap_c_before["state"]["policy"].clone();
    if let Some(obj) = pol_payload.as_object_mut() {
        obj.remove("isolate_case_scope");
        obj.insert("rate_limit_ms".into(), json!(150));
    }
    let patch_pol_res = client
        .patch(format!("{base}/api/cases/case-isolated-c/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "policy": pol_payload,
            "reason": "Adjust rate limit without clobbering isolate_case_scope"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_pol_res.status().as_u16(), 200);
    assert!(
        broker_c
            .store()
            .read_arc()
            .unwrap()
            .policy
            .isolate_case_scope,
        "M1: PATCH /policy omitting isolate_case_scope must preserve isolate_case_scope == true!"
    );

    // =========================================================================
    // 6. Legacy multi-target Case retraction (`S1`): 409 if Mission running,
    //    retracts targets to focus, parks removed-target intents in HoldDeferred
    //    (`deferred_by_focus == true`) without blocking `completion_audit()`!
    // =========================================================================
    client
        .post(format!("{base}/api/settings/providers?create=1"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prov-a6-mock",
            "name": "A6 Mock Provider",
            "kind": "open_ai_compatible",
            "base_url": "http://127.0.0.1:9/v1",
            "api_key": "sk-a6-test",
            "default_model": "mock-model"
        }))
        .send()
        .await
        .unwrap();
    let start_sh = client
        .post(format!("{base}/api/cases/case-brand-shared/mission/start"))
        .bearer_auth(&token)
        .json(&json!({
            "provider_id": "prov-a6-mock",
            "mission_mode": "solo",
            "enable_sandbox_proxy": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(start_sh.status().as_u16(), 200);

    let retract_while_running = client
        .post(format!("{base}/api/cases/case-brand-shared/scope/isolate"))
        .bearer_auth(&token)
        .json(&json!({
            "isolate_case_scope": true,
            "retract_to_focus_targets": true,
            "retain_target_keys": ["https://app-1.brand.com"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        retract_while_running.status().as_u16(),
        409,
        "S1: /scope/isolate must return 409 Conflict while a Mission is actively running!"
    );
    let stop_sh = client
        .post(format!("{base}/api/cases/case-brand-shared/mission/stop"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(stop_sh.status().as_u16(), 200);

    {
        let store_sh = broker_sh.store();
        store_sh
            .upsert_intent(
                ActorRole::Strategist,
                "strategist-1",
                Intent {
                    id: "int-app2-open".into(),
                    title: "Audit app-2 endpoint".into(),
                    description: "Probe https://app-2.brand.com/api".into(),
                    kind: IntentKind::DeepDive,
                    target: Some("https://app-2.brand.com".into()),
                    priority: 120,
                    status: IntentStatus::Open,
                    ..Intent::default()
                },
            )
            .unwrap();
    }
    let retract_res: Value = client
        .post(format!("{base}/api/cases/case-brand-shared/scope/isolate"))
        .bearer_auth(&token)
        .json(&json!({
            "isolate_case_scope": true,
            "retract_to_focus_targets": true,
            "retain_target_keys": ["https://app-1.brand.com"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(retract_res["ok"], true);
    assert_eq!(
        retract_res["retained_target_keys"],
        json!(["https://app-1.brand.com"])
    );
    assert_eq!(retract_res["deferred_intent_ids"], json!(["int-app2-open"]));
    let st_retracted = broker_sh.store().read_arc().unwrap();
    assert!(st_retracted.policy.isolate_case_scope);
    assert_eq!(st_retracted.targets.len(), 1);
    let def_int = &st_retracted.intents["int-app2-open"];
    assert_eq!(def_int.status, IntentStatus::HoldDeferred);
    assert!(def_int.deferred_by_focus);
    let audit = st_retracted.completion_audit();
    assert!(
        audit.gate_blocked_intents.is_empty(),
        "Focus-deferred retracted intents must NOT block completion_audit: {:?}",
        audit.gate_blocked_intents
    );

    // =========================================================================
    // 7. Deleting `case-solo-a` cleans up `solo-case-solo-a` container (`S4`)
    // =========================================================================
    assert!(
        temp.path()
            .join("platform/programs/solo-case-solo-a")
            .is_dir()
    );
    let del_a = client
        .delete(format!("{base}/api/cases/case-solo-a"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_a.status().as_u16(), 200);
    assert!(
        !temp
            .path()
            .join("platform/programs/solo-case-solo-a")
            .exists(),
        "Deleting standalone single-point Case A must clean up its dedicated solo-case-solo-a directory!"
    );

    server.abort();
}
