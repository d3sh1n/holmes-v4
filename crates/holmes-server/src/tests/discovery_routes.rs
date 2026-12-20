use holmes_agent::{ProviderConfig, ProviderKind};
use holmes_kernel::{
    AssetConfidence, AssetKind, AssetLifecycle, AssetRecord, AttributionEvidence, DiscoveryPolicy,
    DiscoveryRun, DiscoveryRunDiff, DiscoveryRunStatus, DiscoveryStore, LivenessFacts, TargetSpec,
    new_asset_record, new_discovery_run_id, unix_millis,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{AppState, build_router};

#[tokio::test]
async fn program_discovery_inventory_routes_precise_projection_batch_and_launch_scan() {
    let temp = tempfile::tempdir().unwrap();
    let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    // Make the no-provider branch deterministic regardless of operator environment.
    state.providers.lock().await.clear();
    let store: DiscoveryStore = state.discovery_store();
    let app = build_router(state);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Create program with auto_start_discovery=true and NO provider -> partial-success 201!
    let created = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-disc",
            "name": "Acme Discovery",
            "auto_start_discovery": true,
            "targets": [{ "kind": "organization", "id": "org-acme", "name": "Acme" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let program: Value = created.json().await.unwrap();
    assert_eq!(program["id"], "prog-disc");
    assert_eq!(program["discovery_launch"]["started"], false);
    assert_eq!(program["discovery_launch"]["reason"], "no_provider");

    let start: Value = client
        .post(format!("{base}/api/programs/prog-disc/discovery/start"))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(start["started"], false);
    assert_eq!(start["reason"], "no_provider");

    // Seed the inventory with 3 subdomains:
    // 1. unprobed subdomain -> default HostPort projection
    let mut api: AssetRecord = new_asset_record(
        "prog-disc",
        AssetKind::Subdomain,
        "api.acme.example",
        AssetConfidence::High,
    )
    .unwrap();
    api.lifecycle = AssetLifecycle::Verified;
    api.attribution.push(AttributionEvidence {
        kind: "rdap_org".into(),
        summary: "registrant org matches Acme".into(),
        source_url: None,
        artifact_hashes: Default::default(),
    });
    let api = store.upsert_asset(api).unwrap().record;

    // 2. live subdomain with probed https URL -> default WebOrigin projection
    let mut portal: AssetRecord = new_asset_record(
        "prog-disc",
        AssetKind::Subdomain,
        "portal.acme.example",
        AssetConfidence::High,
    )
    .unwrap();
    portal.lifecycle = AssetLifecycle::Verified;
    portal.liveness = LivenessFacts {
        probed: true,
        alive: true,
        status: Some(200),
        title: Some("Acme Portal".into()),
        url: Some("https://portal.acme.example/".into()),
        server: Some("nginx".into()),
        redirect_location: None,
        checked_at_ms: unix_millis(),
    };
    let portal = store.upsert_asset(portal).unwrap().record;

    // 3. wildcard-approved subdomain (explicit as_wildcard: true)
    let wild_sub: AssetRecord = new_asset_record(
        "prog-disc",
        AssetKind::Subdomain,
        "edge.acme.example",
        AssetConfidence::Medium,
    )
    .unwrap();
    let wild_sub = store.upsert_asset(wild_sub).unwrap().record;

    // 4. pending subdomain to reject
    let pending: AssetRecord = new_asset_record(
        "prog-disc",
        AssetKind::Subdomain,
        "staging.acme.example",
        AssetConfidence::Low,
    )
    .unwrap();
    let pending = store.upsert_asset(pending).unwrap().record;

    let discovery: Value = client
        .get(format!("{base}/api/programs/prog-disc/discovery"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(discovery["stats"]["total"], 4);

    // Approve unprobed subdomain -> precise HostPort (not *.api.acme.example)
    let approve: Value = client
        .post(format!(
            "{base}/api/programs/prog-disc/inventory/{}/decision",
            api.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "decision": "approve" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approve["decision"], "approved");
    assert_eq!(approve["asset"]["lifecycle"], "approved");
    let targets = approve["program"]["targets"].as_object().unwrap();
    assert!(
        targets
            .values()
            .any(|t| t["kind"] == "host_port" && t["host"] == "api.acme.example"),
        "unprobed subdomain should project to precise host_port: {targets:?}"
    );

    // Explicit as_wildcard=true -> DomainWildcard *.edge.acme.example
    let approve_wc: Value = client
        .post(format!(
            "{base}/api/programs/prog-disc/inventory/{}/decision",
            wild_sub.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "decision": "approve", "as_wildcard": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let targets_wc = approve_wc["program"]["targets"].as_object().unwrap();
    assert!(
        targets_wc
            .values()
            .any(|t| t["kind"] == "domain_wildcard" && t["pattern"] == "*.edge.acme.example"),
        "as_wildcard=true should project to domain_wildcard: {targets_wc:?}"
    );

    // Reject -> Rejected asset cannot later be approved.
    let reject: Value = client
        .post(format!(
            "{base}/api/programs/prog-disc/inventory/{}/decision",
            pending.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "decision": "reject", "reason": "not owned" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reject["asset"]["lifecycle"], "rejected");

    let reapprove = client
        .post(format!(
            "{base}/api/programs/prog-disc/inventory/{}/decision",
            pending.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "decision": "approve" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reapprove.status().as_u16(), 409);

    // Batch approve [portal, pending] -> approves portal as WebOrigin, skips rejected pending
    let batch: Value = client
        .post(format!(
            "{base}/api/programs/prog-disc/inventory/batch-decision"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "asset_ids": [portal.id, pending.id],
            "decision": "approve"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch["approved_ids"].as_array().unwrap().len(), 1);
    assert_eq!(batch["skipped"].as_array().unwrap().len(), 1);
    let targets_b = batch["program"]["targets"].as_object().unwrap();
    assert!(
        targets_b
            .values()
            .any(|t| t["kind"] == "web_origin" && t["origin"] == "https://portal.acme.example"),
        "live subdomain should project to web_origin: {targets_b:?}"
    );

    // Launch scan Case from portal asset (auto_start=false since no LLM provider configured)
    let launch_resp = client
        .post(format!(
            "{base}/api/programs/prog-disc/discovery/launch-scan"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "asset_ids": [portal.id],
            "auto_start": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(launch_resp.status().as_u16(), 201);
    let launched: Value = launch_resp.json().await.unwrap();
    let case_id = launched["case_id"].as_str().unwrap().to_string();
    assert!(!case_id.is_empty());
    assert_eq!(launched["mission_started"], false);

    // Verify linked_case_ids recorded on portal asset
    let inv_after = store.load_inventory("prog-disc").unwrap();
    assert!(
        inv_after
            .assets
            .get(&portal.id)
            .unwrap()
            .linked_case_ids
            .contains(&case_id)
    );

    server.abort();
}

#[tokio::test]
async fn startup_reconciles_stale_running_runs_and_auto_start_runs_mock_llm_and_delete_cancels() {
    let temp = tempfile::tempdir().unwrap();
    let token = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789".to_string();

    // Seed a program and a stale Running discovery run on disk BEFORE creating AppState.
    {
        let boot_state = AppState::new(temp.path(), token.clone()).unwrap();
        boot_state
            .program_store()
            .create_new_with_risk(
                "prog-stale",
                "Stale Program",
                String::new(),
                vec![TargetSpec::Organization {
                    id: "org-stale".into(),
                    name: "Stale".into(),
                    aliases: Vec::new(),
                    icp_or_asn: None,
                    notes: None,
                }],
                None,
                None,
                None,
                None,
            )
            .unwrap();
        let stale_run = DiscoveryRun {
            id: new_discovery_run_id(),
            program_id: "prog-stale".into(),
            status: DiscoveryRunStatus::Running,
            seeds: vec![TargetSpec::Organization {
                id: "org-stale".into(),
                name: "Stale".into(),
                aliases: Vec::new(),
                icp_or_asn: None,
                notes: None,
            }],
            policy: DiscoveryPolicy::default(),
            provider_id: Some("p1".into()),
            provider_name: Some("mock".into()),
            model: Some("m1".into()),
            spawned_case_id: None,
            schedule_id: None,
            diff_summary: None,
            pipeline_stages: Vec::new(),
            candidate_cross_domain_roots: Vec::new(),
            used_tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            summary: String::new(),
            error: None,
            created_at_ms: unix_millis(),
            started_at_ms: Some(unix_millis()),
            finished_at_ms: None,
            tool_log: Vec::new(),
        };
        boot_state.discovery_store().create_run(&stale_run).unwrap();
    }

    // Boot a fresh AppState (simulating server restart) -> stale run MUST be marked Failed!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    let healed_runs = state.discovery_store().list_runs("prog-stale").unwrap();
    assert_eq!(healed_runs.len(), 1);
    assert_eq!(healed_runs[0].status, DiscoveryRunStatus::Failed);
    assert!(
        healed_runs[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("server restart")
    );

    // Start a tiny mock OpenAI-compatible server that immediately finishes the discovery run.
    let mock_llm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_llm.local_addr().unwrap();
    let mock_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = mock_llm.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let _ = sock.read(&mut buf).await;
                let payload = json!({
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "tc_1",
                                "type": "function",
                                "function": {
                                    "name": "finish_discovery_run",
                                    "arguments": "{\"summary\":\"mock auto-start finished\"}"
                                }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }],
                    "usage": { "prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20 }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    {
        let mut provs = state.providers.lock().await;
        provs.clear();
        provs.push(ProviderConfig {
            id: "mock-prov".into(),
            name: "Mock Provider".into(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: format!("http://{mock_addr}/v1"),
            api_key: "sk-test".into(),
            default_model: "mock-model".into(),
            ..Default::default()
        });
    }

    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Create program with auto_start_discovery=true -> starts immediately!
    let created = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-auto",
            "name": "Byte Auto Test",
            "auto_start_discovery": true,
            "targets": [{ "kind": "organization", "id": "org-byte", "name": "ByteTest" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let body: Value = created.json().await.unwrap();
    assert_eq!(body["discovery_launch"]["started"], true);

    // Poll until completed (should take < 1s).
    let mut completed = false;
    for _ in 0..40 {
        let disc: Value = client
            .get(format!("{base}/api/programs/prog-auto/discovery"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if disc["runs"][0]["status"] == "completed" {
            assert_eq!(disc["runs"][0]["summary"], "mock auto-start finished");
            assert_eq!(disc["runs"][0]["provider_id"], "mock-prov");
            completed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(completed, "auto-started discovery run should complete");

    // Delete program cleanly (cancels any active tasks and removes disk dir).
    let del = client
        .delete(format!("{base}/api/programs/prog-auto"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 200);
    assert!(!state.programs_dir().join("prog-auto").exists());

    server.abort();
    mock_server.abort();
}

#[tokio::test]
async fn v467_pipeline_only_reversible_decisions_schedules_settings_and_scopesentry_sync() {
    let temp = tempfile::tempdir().unwrap();
    let token = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());
    state.providers.lock().await.clear();

    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Create a program with an Organization seed and NO LLM providers.
    let created = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-v467",
            "name": "Local V467 Corp",
            "targets": [
                { "kind": "organization", "id": "org-v467", "name": "Local V467 Corp" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);

    // 2. Start a 0-token pipeline_only discovery run with NO LLM provider configured -> MUST succeed!
    let start: Value = client
        .post(format!("{base}/api/programs/prog-v467/discovery/start"))
        .bearer_auth(&token)
        .json(&json!({
            "ai_mode": "pipeline_only",
            "run_profile": "incremental",
            "wordlist_tier": "off",
            "allow_ct_search": false,
            "allow_alt_sources": false,
            "allow_dns_enum": false,
            "allow_http_probe": false,
            "enable_alterx": false,
            "enable_tlsx": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        start["started"], true,
        "pipeline_only should start without LLM provider: {start}"
    );

    // Wait for 0-token run to complete.
    let mut run_done = false;
    for _ in 0..60 {
        let disc: Value = client
            .get(format!("{base}/api/programs/prog-v467/discovery"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if disc["runs"][0]["status"] == "completed" {
            assert_eq!(disc["runs"][0]["input_tokens"], 0);
            assert_eq!(disc["runs"][0]["output_tokens"], 0);
            run_done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        run_done,
        "pipeline_only run should finish cleanly at 0 tokens"
    );

    // 3. Seed assets & test server-side filtering + reversible approve -> revoke_scope -> restore + mark-reviewed.
    let store = state.discovery_store();
    let mut a1 = new_asset_record(
        "prog-v467",
        AssetKind::Subdomain,
        "pay.v467.example",
        AssetConfidence::High,
    )
    .unwrap();
    a1.lifecycle = AssetLifecycle::Verified;
    a1.liveness.probed = true;
    a1.liveness.alive = true;
    a1.liveness.status = Some(200);
    a1.liveness.url = Some("https://pay.v467.example/".into());
    a1.discovered_endpoints = vec!["/api/v1/checkout".into()];
    let a1 = store.upsert_asset(a1).unwrap().record;

    let mut a2 = new_asset_record(
        "prog-v467",
        AssetKind::Subdomain,
        "dead.v467.example",
        AssetConfidence::Low,
    )
    .unwrap();
    a2.liveness.probed = true;
    a2.liveness.alive = false;
    let _a2 = store.upsert_asset(a2).unwrap().record;

    let filtered: Value = client
        .get(format!(
            "{base}/api/programs/prog-v467/discovery?q=checkout&alive_only=true&page=1&page_size=10"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(filtered["page"]["total_filtered"], 1);
    assert_eq!(filtered["page"]["items"][0]["value"], "pay.v467.example");

    // Approve -> projects WebOrigin into program targets
    let app_res: Value = client
        .post(format!(
            "{base}/api/programs/prog-v467/inventory/{}/decision",
            a1.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "decision": "approve" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app_res["decision"], "approved");
    assert_eq!(app_res["asset"]["lifecycle"], "approved");

    // Revoke Scope -> removes projected target & marks archived
    let rev_res: Value = client
        .post(format!(
            "{base}/api/programs/prog-v467/inventory/{}/decision",
            a1.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "decision": "revoke_scope", "reason": "out of scope" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_res["decision"], "revoked_scope");
    assert_eq!(rev_res["asset"]["lifecycle"], "archived");
    let prog_after_rev = state.program_store().load("prog-v467").unwrap();
    assert!(
        !prog_after_rev
            .targets
            .values()
            .any(|t| matches!(t, TargetSpec::WebOrigin { origin, .. } if origin.contains("pay.v467.example"))),
        "revoked target should be removed from program targets"
    );

    // Restore -> moves archived back into verifying/verified with review_history preserved
    let rest_res: Value = client
        .post(format!(
            "{base}/api/programs/prog-v467/inventory/{}/decision",
            a1.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "decision": "restore", "reason": "re-check" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rest_res["decision"], "restored");
    assert_eq!(
        rest_res["asset"]["review_history"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // Mark reviewed
    let mr: Value = client
        .post(format!(
            "{base}/api/programs/prog-v467/inventory/mark-reviewed"
        ))
        .bearer_auth(&token)
        .json(&json!({ "asset_ids": [a1.id] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mr["marked_reviewed"], 1);

    // 4. Cron schedules CRUD + validation + run-now
    let bad_cron = client
        .post(format!("{base}/api/programs/prog-v467/discovery/schedules"))
        .bearer_auth(&token)
        .json(&json!({ "name": "Bad", "cron_expr": "99 * * * *" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cron.status().as_u16(), 400);

    let sched_created: Value = client
        .post(format!("{base}/api/programs/prog-v467/discovery/schedules"))
        .bearer_auth(&token)
        .json(&json!({
            "name": "Nightly Incremental",
            "cron_expr": "0 3 * * *",
            "run_profile": "incremental",
            "wordlist_tier": "off",
            "ai_mode": "pipeline_only",
            "enable_spa_js_harvest": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sched_id = sched_created["schedule"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(sched_created["schedule"]["next_run_ms"].as_u64().is_some());

    let del_sched: Value = client
        .delete(format!(
            "{base}/api/programs/prog-v467/discovery/schedules/{sched_id}"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_sched["deleted"], true);

    // 5. Settings routes: Local toolchain status, Declared shell tools, Asset Intercept Gate, External Sources (redacted)
    let local_tools: Value = client
        .get(format!("{base}/api/settings/tools/local"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(local_tools["tools"].as_array().unwrap().len(), 8);

    let decl_saved: Value = client
        .put(format!("{base}/api/settings/tools/declared"))
        .bearer_auth(&token)
        .json(&json!({
            "tools": [{
                "key": "nmap",
                "binary": "nmap",
                "description": "Local nmap port & service fingerprinting",
                "enabled": true
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(decl_saved["statuses"].as_array().unwrap().len(), 1);

    let gate_get: Value = client
        .get(format!("{base}/api/settings/asset-gate"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        gate_get["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["pattern"] == ".gov.cn"),
        "default built-in asset gate should block .gov.cn"
    );

    // Mock ScopeSentry Streamable HTTP MCP server to verify secret-redacted settings + sync + asset gate filtering!
    let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_addr = ss_listener.local_addr().unwrap();
    let ss_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = ss_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let payload = if req_str.contains("\"tools/list\"") {
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "tools": [
                                { "name": "list_projects_data" },
                                { "name": "list_assets" }
                            ]
                        }
                    })
                } else {
                    let list_json = json!({
                        "list": [
                            { "host": "portal.v467.example", "ip": ["1.2.3.4"] },
                            { "host": "secret.gov.cn", "ip": ["5.6.7.8"] }
                        ]
                    })
                    .to_string();
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "content": [{ "type": "text", "text": list_json }]
                        }
                    })
                }
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let saved_sources: Value = client
        .put(format!("{base}/api/settings/discovery-sources"))
        .bearer_auth(&token)
        .json(&json!({
            "scopesentry_enabled": true,
            "scopesentry_url": format!("http://{ss_addr}/mcp"),
            "scopesentry_api_key": "ss-secret-token-xyz",
            "fofa_enabled": true,
            "fofa_email": "ops@example.com",
            "fofa_api_key": "fofa-secret-key"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(saved_sources["scopesentry_has_api_key"], true);
    assert_eq!(saved_sources["fofa_has_api_key"], true);
    assert!(
        !saved_sources.to_string().contains("ss-secret-token-xyz"),
        "API response must never leak raw secrets"
    );

    let ss_status: Value = client
        .get(format!(
            "{base}/api/settings/discovery-sources/scopesentry/status"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ss_status["reachable"], true);

    let ss_sync: Value = client
        .post(format!(
            "{base}/api/programs/prog-v467/discovery/sync/scopesentry"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "dimension": "project",
            "targets": ["demo-proj"],
            "asset_types": ["subdomain"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ss_sync["report"]["blocked_by_gate"], 1);
    assert_eq!(
        ss_sync["report"]["batch_outcome"]["created_ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    ss_server.abort();
    server.abort();
}

#[tokio::test]
async fn discovery_pt_handoff_export_manual_and_metadata_roundtrip() {
    use reqwest::StatusCode;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let token = "test-handoff-token".to_string();
    let state = AppState::new(root.clone(), token.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let app = crate::routes::router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::new();

    // 1. Create Program with wildcard seed
    let create_prog = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-handoff",
            "name": "Handoff Demo",
            "targets": [{ "kind": "domain_wildcard", "pattern": "*.handoff.example" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_prog.status(), StatusCode::CREATED);

    // 2. Manual add: .gov.cn MUST be blocked by Asset Intercept Gate (403)
    let blocked = client
        .post(format!("{base}/api/programs/prog-handoff/inventory/manual"))
        .bearer_auth(&token)
        .json(&json!({
            "kind": "domain",
            "value": "portal.gov.cn",
            "notes": "should be denied"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    // Valid manual add succeeds
    let manual_resp = client
        .post(format!("{base}/api/programs/prog-handoff/inventory/manual"))
        .bearer_auth(&token)
        .json(&json!({
            "kind": "subdomain",
            "value": "console.handoff.example",
            "tags": ["manual", "auth"],
            "notes": "Primary SSO portal"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(manual_resp.status(), StatusCode::CREATED);
    let manual_json: Value = manual_resp.json().await.unwrap();
    let asset_id = manual_json["asset"]["id"].as_str().unwrap().to_string();

    // Enrich asset with liveness, tech, ports, TLS org, and SPA API endpoints
    let mut enriched = holmes_kernel::new_asset_record(
        "prog-handoff",
        holmes_kernel::AssetKind::Subdomain,
        "console.handoff.example",
        holmes_kernel::AssetConfidence::High,
    )
    .unwrap();
    enriched.root_domain = Some("handoff.example".into());
    enriched.dns.ips = vec!["93.184.216.34".into()];
    enriched.liveness = holmes_kernel::LivenessFacts {
        probed: true,
        alive: true,
        status: Some(200),
        title: Some("Console Portal".into()),
        url: Some("https://console.handoff.example".into()),
        server: Some("Tengine".into()),
        checked_at_ms: 5000,
        ..Default::default()
    };
    enriched.tech = vec!["React".into(), "Envoy".into()];
    enriched.waf_or_cdn = Some("CloudFront".into());
    enriched.tls_org = Some("Handoff Corp".into());
    enriched.open_ports = vec![443, 8443];
    enriched.discovered_endpoints = vec![
        "/api/v1/auth/login".into(),
        "/api/v1/billing/invoices".into(),
        "/api/v1/users/profile".into(),
        "/healthz".into(),
    ];
    state
        .discovery_store()
        .upsert_assets_batch("prog-handoff", vec![enriched], Some("disc-seed"))
        .unwrap();

    // 3. PATCH metadata (notes + tags)
    let patched: Value = client
        .patch(format!(
            "{base}/api/programs/prog-handoff/inventory/{asset_id}"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "notes": "Updated SSO note",
            "tags": ["sso", "tier1"],
            "review_flag": "reviewed"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patched["asset"]["notes"], "Updated SSO note");
    assert_eq!(patched["asset"]["review_flag"], "reviewed");

    // 4. Export CSV + endpoints + urls
    let csv_resp = client
        .get(format!(
            "{base}/api/programs/prog-handoff/discovery/export?format=csv&has_endpoints_only=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(csv_resp.status(), StatusCode::OK);
    let csv_text = csv_resp.text().await.unwrap();
    assert!(csv_text.contains("console.handoff.example"));
    assert!(csv_text.contains("Updated SSO note"));

    let ep_resp = client
        .get(format!(
            "{base}/api/programs/prog-handoff/discovery/export?format=endpoints"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(ep_resp.status(), StatusCode::OK);
    let ep_text = ep_resp.text().await.unwrap();
    assert!(ep_text.contains("https://console.handoff.example/api/v1/auth/login"));
    assert!(ep_text.contains("https://console.handoff.example/api/v1/billing/invoices"));

    // 5. Launch PT Case with auto_start=false and verify deep Discovery -> PT handoff!
    let launch_resp = client
        .post(format!(
            "{base}/api/programs/prog-handoff/discovery/launch-scan"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "asset_ids": [asset_id],
            "case_id": "case-handoff-verify",
            "auto_start": false,
            "max_concurrent_workers": 3,
            "seed_handoff_context": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(launch_resp.status(), StatusCode::CREATED);
    let launch_json: Value = launch_resp.json().await.unwrap();
    assert_eq!(launch_json["case_id"], "case-handoff-verify");
    assert_eq!(launch_json["handoff_summary"]["seeded"], true);
    assert_eq!(launch_json["handoff_summary"]["endpoints_seeded"], 4);
    assert_eq!(launch_json["handoff_summary"]["goals_seeded"], 1);
    assert!(
        launch_json["handoff_summary"]["notes_seeded"]
            .as_u64()
            .unwrap()
            >= 3
    );
    assert_eq!(
        launch_json["handoff_summary"]["handoff_file"],
        "discovery_handoff.json"
    );

    // Verify workspace files were materialized cleanly
    let case_ws = root.join("case-handoff-verify").join("workspace");
    let handoff_file = std::fs::read_to_string(case_ws.join("discovery_handoff.json")).unwrap();
    assert!(handoff_file.contains("/api/v1/billing/invoices"));
    let recon_md = std::fs::read_to_string(case_ws.join("RECON_STATE.md")).unwrap();
    assert!(recon_md.starts_with(holmes_kernel::RECON_VIEW_WATERMARK_PREFIX));
    assert!(recon_md.contains("console.handoff.example"));
    assert!(recon_md.contains("/api/v1/auth/login"));

    // Verify Case EndpointLedger has 4 unprobed discovered endpoints and 0 wire-probed fakes!
    let case_detail: Value = client
        .get(format!("{base}/api/cases/case-handoff-verify"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(case_detail["overview"]["endpoints_tracked"], 4);
    assert_eq!(case_detail["overview"]["endpoints_unprobed"], 4);
    assert_eq!(case_detail["overview"]["goals_count"], 1);

    // 6. Reverse feedback on GET /discovery includes case_summaries
    let disc_after: Value = client
        .get(format!("{base}/api/programs/prog-handoff/discovery"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cs = &disc_after["case_summaries"]["case-handoff-verify"];
    assert_eq!(cs["case_id"], "case-handoff-verify");
    assert_eq!(cs["endpoints_tracked"], 4);
    assert_eq!(cs["endpoints_unprobed"], 4);
    assert_eq!(cs["findings_total"], 0);

    // 7. Compact poll omits full inventory.assets while returning full page + stats!
    let disc_compact: Value = client
        .get(format!(
            "{base}/api/programs/prog-handoff/discovery?compact=true&tag=sso"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        disc_compact["inventory"]["assets"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    assert_eq!(disc_compact["page"]["total_filtered"], 1);

    // 8. Bulk manual import enforces Asset Intercept Gate & auto-detects kinds
    let batch_add: Value = client
        .post(format!(
            "{base}/api/programs/prog-handoff/inventory/manual-batch"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "entries": [
                "admin-stg.handoff.example",
                "https://portal.handoff.example",
                "secret.gov.cn"
            ],
            "tags": ["scope-paste"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch_add["added_count"], 2);
    assert_eq!(batch_add["blocked_by_gate"].as_array().unwrap().len(), 1);

    // 9. Deleting the Case MUST immediately unlink ghost linked_case_ids!
    let del_case = client
        .delete(format!("{base}/api/cases/case-handoff-verify"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(del_case.status(), StatusCode::OK);

    let disc_post_del: Value = client
        .get(format!(
            "{base}/api/programs/prog-handoff/discovery?compact=true&q=console.handoff.example"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let linked = disc_post_del["page"]["items"][0]["linked_case_ids"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    assert_eq!(
        linked, 0,
        "deleted case must not remain as ghost linked_case_id"
    );

    server.abort();
}

#[tokio::test]
async fn discovery_compact_diff_summary_and_triage_async_lock() {
    use reqwest::StatusCode;

    let temp = tempfile::tempdir().unwrap();
    let token = "3333333333333333333333333333333333333333333333333333333333333333".to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AppState::new(temp.path(), token.clone())
        .unwrap()
        .with_bound_port(addr.port());

    // Mock OpenAI-compatible server that sleeps briefly so a concurrent POST hits the triage lock.
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = mock_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                let triage_json = json!({
                    "executive_brief": "Mock red-team triage completed.",
                    "surface_clusters": [],
                    "recommended_campaigns": [{
                        "id": "camp-portal",
                        "priority": "P0",
                        "title": "Portal Auth & API Key BOLA",
                        "rationale": "Primary live portal exposed.",
                        "attack_vectors": [
                            "Check unauthenticated /api/keys enumeration",
                            "Test cross-tenant object ID tampering"
                        ],
                        "asset_ids": ["portal.triage-lock.example"],
                        "suggested_objective": "Audit portal.triage-lock.example auth and tenant isolation",
                        "preconditions": ["Prepare baseline account token"]
                    }],
                    "shadow_env_pairs": [],
                    "noise_exclusions": [],
                    "expansion_leads": [],
                    "annotations": []
                })
                .to_string();
                let payload = json!({
                    "id": "chatcmpl-triage-mock",
                    "object": "chat.completion",
                    "model": "mock-model",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": triage_json
                        },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 100, "completion_tokens": 40, "total_tokens": 140 }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    {
        let mut provs = state.providers.lock().await;
        provs.clear();
        provs.push(ProviderConfig {
            id: "mock-triage-prov".into(),
            name: "Mock Triage Provider".into(),
            kind: ProviderKind::OpenAiCompatible,
            base_url: format!("http://{mock_addr}/v1"),
            api_key: "sk-test".into(),
            default_model: "mock-model".into(),
            ..Default::default()
        });
    }

    let store = state.discovery_store();
    let app = build_router(state.clone());
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Create program and seed one alive asset + a completed run with a large diff_summary.
    let create = client
        .post(format!("{base}/api/programs"))
        .bearer_auth(&token)
        .json(&json!({
            "id": "prog-triage-lock",
            "name": "Triage Lock Program",
            "targets": [{ "kind": "domain_wildcard", "pattern": "*.triage-lock.example" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::CREATED);

    let mut rec = new_asset_record(
        "prog-triage-lock",
        AssetKind::Subdomain,
        "portal.triage-lock.example",
        AssetConfidence::High,
    )
    .unwrap();
    rec.lifecycle = AssetLifecycle::Verified;
    rec.liveness = LivenessFacts {
        probed: true,
        alive: true,
        url: Some("https://portal.triage-lock.example".into()),
        status: Some(200),
        title: Some("Portal".into()),
        ..Default::default()
    };
    let rec_id = rec.id.clone();
    store
        .upsert_assets_batch("prog-triage-lock", vec![rec], None)
        .unwrap();

    let run_id = new_discovery_run_id();
    let run = DiscoveryRun {
        id: run_id.clone(),
        program_id: "prog-triage-lock".into(),
        status: DiscoveryRunStatus::Completed,
        seeds: vec![TargetSpec::DomainWildcard {
            pattern: "*.triage-lock.example".into(),
            exclude_hosts: Vec::new(),
            notes: None,
        }],
        policy: DiscoveryPolicy::default(),
        provider_id: Some("mock-triage-prov".into()),
        provider_name: Some("Mock Triage Provider".into()),
        model: Some("mock-model".into()),
        spawned_case_id: None,
        schedule_id: None,
        diff_summary: Some(DiscoveryRunDiff {
            run_id,
            baseline_run_id: None,
            computed_at_ms: unix_millis(),
            new_asset_ids: vec!["a1".into(), "a2".into(), "a3".into()],
            newly_alive_ids: vec!["a1".into(), "a2".into()],
            changed_asset_ids: vec!["a3".into()],
            went_offline_ids: vec![],
            promoted_verified_ids: vec!["a1".into()],
            total_after: 5,
            high_signal_changes: 6,
        }),
        pipeline_stages: Vec::new(),
        candidate_cross_domain_roots: Vec::new(),
        used_tool_calls: 0,
        input_tokens: 0,
        output_tokens: 0,
        summary: "seed run".into(),
        error: None,
        created_at_ms: unix_millis(),
        started_at_ms: Some(unix_millis()),
        finished_at_ms: Some(unix_millis()),
        tool_log: Vec::new(),
    };
    store.create_run(&run).unwrap();

    // 2. Verify compact=true trims diff_summary ID arrays into counts while non-compact preserves them.
    let compact: Value = client
        .get(format!(
            "{base}/api/programs/prog-triage-lock/discovery?compact=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cdiff = &compact["runs"][0]["diff_summary"];
    assert!(cdiff.get("new_asset_ids").is_none());
    assert!(cdiff.get("changed_asset_ids").is_none());
    assert_eq!(cdiff["new_count"], 3);
    assert_eq!(cdiff["newly_alive_count"], 2);
    assert_eq!(cdiff["changed_count"], 1);
    assert_eq!(cdiff["promoted_verified_count"], 1);
    assert_eq!(cdiff["total_after"], 5);

    let full: Value = client
        .get(format!("{base}/api/programs/prog-triage-lock/discovery"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        full["runs"][0]["diff_summary"]["new_asset_ids"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // 3. Trigger async triage -> 202 Accepted immediately; concurrent 2nd call -> already_running!
    let r1 = client
        .post(format!(
            "{base}/api/programs/prog-triage-lock/discovery/triage"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "provider_id": "mock-triage-prov",
            "async_mode": true,
            "auto_annotate": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::ACCEPTED);
    let b1: Value = r1.json().await.unwrap();
    assert_eq!(b1["started"], true);
    assert_eq!(b1["already_running"], false);
    assert_eq!(b1["triage_status"]["running"], true);

    let r2 = client
        .post(format!(
            "{base}/api/programs/prog-triage-lock/discovery/triage"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "provider_id": "mock-triage-prov",
            "async_mode": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let b2: Value = r2.json().await.unwrap();
    assert_eq!(b2["started"], false);
    assert_eq!(b2["already_running"], true);
    assert_eq!(b2["triage_status"]["running"], true);

    // 4. Poll GET /discovery?compact=true until background triage finishes and persists report.
    let mut finished_report_id: Option<String> = None;
    for _ in 0..40 {
        let snap: Value = client
            .get(format!(
                "{base}/api/programs/prog-triage-lock/discovery?compact=true"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if snap["triage_status"]["running"] == false {
            finished_report_id = snap["triage_status"]["last_report_id"]
                .as_str()
                .map(ToOwned::to_owned);
            assert_eq!(
                snap["triage_report"]["id"].as_str(),
                finished_report_id.as_deref()
            );
            assert_eq!(
                snap["triage_report"]["executive_brief"],
                "Mock red-team triage completed."
            );
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        finished_report_id.is_some(),
        "background triage should finish and populate last_report_id"
    );

    // 5. Zero-form 1-click Case creation using ONLY campaign_id (backend reads triage_report.json!).
    let launch_resp = client
        .post(format!(
            "{base}/api/programs/prog-triage-lock/discovery/launch-scan"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "campaign_id": "camp-portal",
            "case_id": "case-campaign-direct",
            "auto_start": false,
            "web_intel": { "enabled": true }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(launch_resp.status(), StatusCode::CREATED);
    let launch_body: Value = launch_resp.json().await.unwrap();
    assert_eq!(launch_body["case_id"], "case-campaign-direct");
    assert_eq!(launch_body["mission_started"], false);
    assert_eq!(launch_body["approved_asset_ids"][0], rec_id);
    assert!(
        launch_body["handoff_summary"]["goals_seeded"]
            .as_u64()
            .unwrap()
            >= 2
    );

    // Verify compact=true returns asset_case_links so campaign cards show live linked-Case badges.
    let snap_after: Value = client
        .get(format!(
            "{base}/api/programs/prog-triage-lock/discovery?compact=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let linked_cases = snap_after["asset_case_links"][&rec_id]
        .as_array()
        .expect("asset_case_links should contain rec_id");
    assert!(
        linked_cases.iter().any(|v| v == "case-campaign-direct"),
        "expected case-campaign-direct in asset_case_links: {linked_cases:?}"
    );
    assert!(
        snap_after["case_summaries"]
            .get("case-campaign-direct")
            .is_some()
    );

    mock_server.abort();
    server.abort();
}
