use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use std::path::Path;

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseState, CaseStore, CognitiveBasis, EndpointObservation,
    EndpointSignal, EnvelopeVerdict, Event, ExecutionRecord, ExecutionStatus, Intent, IntentKind,
    IntentStatus, LedgerEntry, ProductModelEntryKind, SurfaceProfile, System1IntentOrigin,
    TargetSpec, endpoint_path_template,
};
use holmes_runtime::{
    ApprovalHub, MAX_SLOT_NETWORK_EXCHANGES, NetworkCaptureRing, RuntimeBroker, RuntimeEvent,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::bench_tsec::benchmark_boundary_policy;
use crate::graph::GraphCursors;
use crate::graph::nodes::ensure_epoch_surface_recon_intents;
use crate::graph::triggers::is_architect_capability_unlock_ready_at;
use crate::mcp::McpRegistry;
use crate::tools::{ToolContext, ToolExecutor};

async fn read_http_req_head(sock: &mut tokio::net::TcpStream) -> String {
    let mut buf = [0u8; 8192];
    let n = tokio::time::timeout(std::time::Duration::from_millis(500), sock.read(&mut buf))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[tokio::test]
async fn v43_pillar1_worker_zone_a_settlement_modeling_and_target_sourced_provenance_gate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let _srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let req = read_http_req_head(&mut sock).await;
                let first = req.lines().next().unwrap_or("");
                let (status, ct, body) = if first.contains("GET /auth-wall") {
                    (
                        "401 Unauthorized",
                        "text/plain",
                        "Basic Auth Required".to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"orderId":"ORD-9001","status":"PAID","ownerId":"u-100"}"#.to_string(),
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
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "v43-pillar1",
            "Verify Worker Zone A domain modeling & target-sourced provenance gate",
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

    // 1.1 Worker receives `upsert_product_model` & `upsert_invariant` in Zone A across ALL SurfaceProfiles
    // and during settlement, while NEVER receiving `upsert_intent`.
    for profile in [
        None,
        Some(SurfaceProfile::HttpCore),
        Some(SurfaceProfile::BrowserDom),
        Some(SurfaceProfile::ScriptCrypto),
    ] {
        let defs = exec.definitions_for_with_profile(ActorRole::Worker, false, profile);
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert!(
            names.contains(&"upsert_product_model") && names.contains(&"upsert_invariant"),
            "Worker profile {profile:?} must include domain modeling tools in Zone A"
        );
        assert!(
            !names.contains(&"upsert_intent"),
            "Worker profile {profile:?} must NEVER include orchestration tool `upsert_intent`"
        );
    }
    let settle_defs = exec.settlement_definitions_for_worker().await;
    let settle_names: Vec<&str> = settle_defs.iter().map(|d| d.name.as_str()).collect();
    assert!(settle_names.contains(&"upsert_product_model"));
    assert!(settle_names.contains(&"upsert_invariant"));

    let ctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-recon-1".into()));

    // Capture a self-authored workspace file (`fs_write`), a 401 Basic Auth shell, a real 200 wire capture,
    // and a runtime `application/vnd.holmes.dom+json` capture.
    let fs_out = exec
        .execute(
            &ctx,
            "fs_write",
            json!({
                "path": "intents/int-recon-1/notes.md",
                "content": "Hypothesized Order entity with totalAmount"
            }),
        )
        .await;
    assert!(!fs_out.is_error, "fs_write failed: {}", fs_out.content);
    let ws_hash = serde_json::from_str::<Value>(&fs_out.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let res_401 = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/auth-wall") }),
        )
        .await;
    assert!(!res_401.is_error);
    let hash_401 = serde_json::from_str::<Value>(&res_401.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let res_200 = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/api/orders/ORD-9001") }),
        )
        .await;
    assert!(!res_200.is_error);
    let hash_200 = serde_json::from_str::<Value>(&res_200.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let dom_meta = store
        .store_artifact(
            ActorRole::Runtime,
            "browser-render",
            "application/vnd.holmes.dom+json",
            "DOM snapshot /checkout",
            br#"{"url":"http://127.0.0.1/checkout","forms":["couponCode"]}"#,
        )
        .unwrap();

    // 1.2 Local `fs_write` and `401` auth-wall shells cited as `observed` (across both direct & alias schemas)
    // must downgrade 100% to `CognitiveBasis::Inferred`, whereas `TrustBoundary` on `401`, `200` wire JSON,
    // and `dom+json` retain `CognitiveBasis::Observed`!
    let pm_out = exec
        .execute(
            &ctx,
            "upsert_product_model",
            json!({
                "id": "pm-orders",
                "target": origin,
                "entries": [
                    {
                        "id": "ent-self-note-order",
                        "kind": "entity",
                        "statement": "Self-authored fs_write file cannot self-certify Observed",
                        "basis": "observed",
                        "artifact_hashes": [ws_hash]
                    },
                    {
                        "id": "ent-401-shell-cart",
                        "type": "entity",
                        "description": "Alias branch citing only 401 Basic Auth shell must downgrade",
                        "basis": "observed",
                        "artifact_hashes": [hash_401.clone()]
                    },
                    {
                        "id": "tb-edge-basic-auth",
                        "kind": "trust_boundary",
                        "statement": "401 wire response legitimately proves existence of edge auth gate",
                        "basis": "observed",
                        "artifact_hashes": [hash_401]
                    },
                    {
                        "id": "ent-real-wire-order",
                        "kind": "entity",
                        "statement": "Backed by HTTP 200 JSON wire artifact",
                        "basis": "observed",
                        "artifact_hashes": [hash_200]
                    },
                    {
                        "id": "op-dom-coupon",
                        "kind": "operation",
                        "statement": "Backed by runtime dom+json target snapshot",
                        "basis": "observed",
                        "artifact_hashes": [dom_meta.hash]
                    }
                ]
            }),
        )
        .await;
    assert!(
        !pm_out.is_error,
        "upsert_product_model failed: {}",
        pm_out.content
    );
    let pm_json: Value = serde_json::from_str(&pm_out.content).unwrap();
    assert_eq!(
        pm_json["downgraded_to_inferred"].as_array().map(Vec::len),
        Some(2),
        "Expected 2 entries downgraded to Inferred: {pm_json}"
    );

    let st = store.read_arc().unwrap();
    let cur_pm = st.product_models["pm-orders"].current().unwrap();
    let by_id: BTreeMap<&str, (ProductModelEntryKind, CognitiveBasis)> = cur_pm
        .entries
        .iter()
        .map(|e| (e.id.as_str(), (e.kind, e.basis)))
        .collect();
    assert_eq!(by_id["ent-self-note-order"].1, CognitiveBasis::Inferred);
    assert_eq!(by_id["ent-401-shell-cart"].1, CognitiveBasis::Inferred);
    assert_eq!(by_id["tb-edge-basic-auth"].1, CognitiveBasis::Observed);
    assert_eq!(by_id["ent-real-wire-order"].1, CognitiveBasis::Observed);
    assert_eq!(by_id["op-dom-coupon"].1, CognitiveBasis::Observed);
}

#[tokio::test]
async fn v43_pillar2_epoch_surface_recon_barrier_skip_and_policy_zero_wire_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let origin = "https://shop-stg.acme.test";
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "v43-pillar2-epochs",
            "Verify Band-2 EpochSurfaceRecon lifecycle, Milestone-2 barrier, and substantive skip",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();

    // Seed initial Tier-0 recon intent (`epoch == 0`) and settle it as Exhausted with 0 on-wire exchanges.
    store
        .upsert_intent(
            ActorRole::Runtime,
            "tier0-seeder",
            Intent {
                id: "int-seed-recon-shop".into(),
                title: "Initial Tier-0 Recon".into(),
                description: "Initial surface mapping and JS bundle extraction".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.into()),
                priority: 100,
                status: IntentStatus::Exhausted,
                system1_origin: Some(System1IntentOrigin::Tier0SeedRecon),
                ..Intent::default()
            },
        )
        .unwrap();

    // Before Operator policy update, Scenario B must NOT re-seed `e0`.
    assert_eq!(ensure_epoch_surface_recon_intents(&broker), 0);

    // Operator updates policy (e.g. configures upstream proxy) -> Scenario B seeds `int-epoch-recon-e0-*` once!
    let rev_before_policy = store.read_arc().unwrap().revision;
    store
        .update_policy(
            rev_before_policy,
            BoundaryPolicy::default(),
            "configured proxy for staging access",
        )
        .unwrap();
    assert_eq!(ensure_epoch_surface_recon_intents(&broker), 1);
    assert_eq!(
        ensure_epoch_surface_recon_intents(&broker),
        0,
        "idempotent within epoch 0"
    );
    let e0_id = store
        .read_arc()
        .unwrap()
        .intents
        .keys()
        .find(|k| k.starts_with("int-epoch-recon-e0-"))
        .cloned()
        .expect("e0 recovery intent must exist");
    {
        let st = store.read_arc().unwrap();
        let e0 = &st.intents[&e0_id];
        assert_eq!(st.intent_priority_band(e0), 2);
        assert_eq!(
            e0.system1_origin,
            Some(System1IntentOrigin::EpochSurfaceRecon)
        );
        assert!(st.intent_search_score_at(e0, e0.created_at_ms) >= 625);
    }
    // Complete e0.
    let mut e0_done = store.read_arc().unwrap().intents[&e0_id].clone();
    e0_done.status = IntentStatus::Completed;
    store
        .upsert_intent(ActorRole::Runtime, "worker-1", e0_done)
        .unwrap();

    // Epoch 1 (`ba` edge credential added) -> seeds `int-epoch-recon-e1-*` and holds Milestone 2!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let op_ctx = ToolContext::new(ActorRole::Operator, "operator", None);
    let save_ba = exec
        .execute(
            &op_ctx,
            "save_auth_profile",
            json!({
                "role": "ba",
                "header_name": "Authorization",
                "header_value": "Basic dGVzdDp0ZXN0",
                "origins": [origin]
            }),
        )
        .await;
    assert!(
        !save_ba.is_error,
        "save_auth_profile ba failed: {}",
        save_ba.content
    );
    assert_eq!(store.read_arc().unwrap().credential_epoch, 1);

    let mut cursors = GraphCursors {
        last_architect_credential_epoch: 0,
        ..GraphCursors::default()
    };
    assert_eq!(ensure_epoch_surface_recon_intents(&broker), 1);
    let e1_id = store
        .read_arc()
        .unwrap()
        .intents
        .keys()
        .find(|k| k.starts_with("int-epoch-recon-e1-"))
        .cloned()
        .expect("e1 recon intent must exist");
    let st_e1_open = store.read_arc().unwrap();
    let created_ms = st_e1_open.intents[&e1_id].created_at_ms;
    assert!(
        !is_architect_capability_unlock_ready_at(&st_e1_open, &cursors, created_ms + 30_000),
        "Milestone 2 must wait while Band-2 EpochSurfaceRecon is Open (< 10 min)"
    );
    assert!(
        is_architect_capability_unlock_ready_at(&st_e1_open, &cursors, created_ms + 605_000),
        "Milestone 2 must Fail-Open once unclaimed wait reaches 10 minutes"
    );

    // Complete e1 with only 1 SSO redirect (`< 3` substantive business ops).
    let mut e1_done = st_e1_open.intents[&e1_id].clone();
    e1_done.status = IntentStatus::Completed;
    store
        .upsert_intent(ActorRole::Runtime, "worker-1", e1_done)
        .unwrap();
    let st_e1_done = store.read_arc().unwrap();
    assert!(
        is_architect_capability_unlock_ready_at(&st_e1_done, &cursors, created_ms + 40_000),
        "Milestone 2 must fire immediately once e1 Band-2 recon completes"
    );
    assert!(
        st_e1_done.is_target_surface_starved(Some(origin)),
        "Origin with 0 substantive ops after `ba` must remain surface-starved"
    );
    cursors.last_architect_credential_epoch = 1;

    // Epoch 2 (`frontent-auth` session added): origin still has `< 3` ops in prev epoch (1),
    // so `int-epoch-recon-e2-*` MUST seed!
    let save_fe = exec
        .execute(
            &op_ctx,
            "save_auth_profile",
            json!({
                "role": "frontent-auth",
                "header_name": "Cookie",
                "header_value": "dwsid=real_authenticated_session_xyz",
                "origins": [origin]
            }),
        )
        .await;
    assert!(!save_fe.is_error);
    assert_eq!(store.read_arc().unwrap().credential_epoch, 2);
    assert_eq!(ensure_epoch_surface_recon_intents(&broker), 1);
    let e2_id = store
        .read_arc()
        .unwrap()
        .intents
        .keys()
        .find(|k| k.starts_with("int-epoch-recon-e2-"))
        .cloned()
        .expect("e2 recon intent must exist");

    // Simulate e2 discovering and reaching 5 substantive business handlers (`200 application/json`).
    for idx in 1..=5 {
        let path = format!("/api/v1/orders/action-{idx}");
        let obs = EndpointObservation {
            method: "POST".into(),
            origin: origin.into(),
            path: path.clone(),
            path_template: endpoint_path_template(&path),
            operation: format!("POST {path}"),
            role: "frontent-auth".into(),
            vector: "json:itemId".into(),
            status: Some(200),
            signal: EndpointSignal::Allowed,
            content_type: Some("application/json".into()),
            body_len: 128,
            actor: ActorRole::Worker,
            execution_id: Some(format!("exec-e2-{idx}")),
            artifact_hash: None,
            intent_id: Some(e2_id.clone()),
            on_wire: true,
            observed_at_ms: 1_700_000_000_000 + idx,
            req_header_names: ["cookie".to_string(), "content-type".to_string()]
                .into_iter()
                .collect(),
            req_body_keys: ["itemId".to_string()].into_iter().collect(),
            response_envelope_deny_hint: false,
            envelope_verdict: Some(EnvelopeVerdict::BusinessSuccess),
            business_code: None,
            attempt_id: None,
            explicit_ban_signature: false,
        };
        store
            .record_execution(ExecutionRecord {
                id: format!("exec-e2-{idx}"),
                actor: ActorRole::Worker,
                actor_id: "worker-1".into(),
                tool: "http_request".into(),
                target: Some(origin.into()),
                args_preview: format!("POST {origin}{path}"),
                status: ExecutionStatus::Succeeded,
                exit_code: Some(200),
                artifact_hashes: BTreeSet::new(),
                started_at_ms: 1_700_000_000_000,
                finished_at_ms: Some(1_700_000_000_100),
                intent_id: Some(e2_id.clone()),
                error: None,
                endpoint: Some(obs),
                intel_usage: None,
                denial_kind: None,
                attempt_id: None,
                capability_receipts: Vec::new(),
            })
            .unwrap();
    }
    let mut e2_done = store.read_arc().unwrap().intents[&e2_id].clone();
    e2_done.status = IntentStatus::Completed;
    store
        .upsert_intent(ActorRole::Runtime, "worker-1", e2_done)
        .unwrap();

    // Epoch 3 (`user_b` parallel account added): `prev_epoch == 2` already reached 5 >= 3 substantive ops
    // and cumulative == 5 >= 5, so `is_origin_already_substantively_mapped` skips redundant e3 recon!
    let save_ub = exec
        .execute(
            &op_ctx,
            "save_auth_profile",
            json!({
                "role": "user_b",
                "header_name": "Cookie",
                "header_value": "dwsid=second_user_session_abc",
                "origins": [origin]
            }),
        )
        .await;
    assert!(!save_ub.is_error);
    assert_eq!(store.read_arc().unwrap().credential_epoch, 3);
    assert!(
        store
            .read_arc()
            .unwrap()
            .is_origin_already_substantively_mapped(origin)
    );
    assert_eq!(
        ensure_epoch_surface_recon_intents(&broker),
        0,
        "Epoch 3 parallel account must skip redundant EpochSurfaceRecon when Epoch 2 already mapped >= 5 business ops!"
    );
}

#[tokio::test]
async fn v43_pillar2_starved_origin_intent_clamp_priority_boost_and_census_hygiene() {
    let dir = tempfile::tempdir().unwrap();
    let starved_origin = "https://starved.acme.test";
    let rich_origin = "https://rich.acme.test";
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "v43-pillar2-clamp",
            "Verify starved-origin attack clamp, scheduler boost, and structural census hygiene",
            vec![
                TargetSpec::WebOrigin {
                    origin: starved_origin.into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: rich_origin.into(),
                    notes: None,
                },
            ],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());

    // Mark Tier-0 seed completed on `starved_origin` (with 0 substantive ops -> starved)
    // and populate 5 substantive ops on `rich_origin` (not starved).
    store
        .upsert_intent(
            ActorRole::Runtime,
            "tier0-seeder",
            Intent {
                id: "int-seed-recon-starved".into(),
                title: "Initial Recon".into(),
                description: "Initial surface mapping on starved target".into(),
                kind: IntentKind::ModuleMap,
                target: Some(starved_origin.into()),
                priority: 100,
                status: IntentStatus::Completed,
                system1_origin: Some(System1IntentOrigin::Tier0SeedRecon),
                ..Intent::default()
            },
        )
        .unwrap();
    for idx in 1..=5 {
        let path = format!("/api/v1/projects/op-{idx}");
        let obs = EndpointObservation {
            method: "POST".into(),
            origin: rich_origin.into(),
            path: path.clone(),
            path_template: endpoint_path_template(&path),
            operation: format!("POST {path}"),
            role: "user_a".into(),
            vector: "json:name".into(),
            status: Some(200),
            signal: EndpointSignal::Allowed,
            content_type: Some("application/json".into()),
            body_len: 96,
            actor: ActorRole::Worker,
            execution_id: Some(format!("exec-rich-{idx}")),
            artifact_hash: None,
            intent_id: None,
            on_wire: true,
            observed_at_ms: 1_700_000_000_000 + idx,
            req_header_names: ["content-type".to_string()].into_iter().collect(),
            req_body_keys: ["name".to_string()].into_iter().collect(),
            response_envelope_deny_hint: false,
            envelope_verdict: Some(EnvelopeVerdict::BusinessSuccess),
            business_code: None,
            attempt_id: None,
            explicit_ban_signature: false,
        };
        store
            .append_latest(
                ActorRole::Runtime,
                "seed",
                Event::EndpointsObserved {
                    observations: vec![obs],
                    source: "runtime".into(),
                },
            )
            .unwrap();
    }

    let strat_ctx = ToolContext::new(ActorRole::Strategist, "strategist", None);

    // 1. Ungrounded `deep_dive` on `starved_origin` citing hallucinated `/api/orders/{id}` must clamp to `ModuleMap`
    // AND even if titled `"前端路由普查与 route census"` must NOT be demoted to priority 25!
    let clamp_out = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-hallucinated-order-idor",
                "title": "POST /api/orders/{id} 越权测试与前端路由普查 (route census)",
                "description": "Test hallucinated order route before JS modeling",
                "kind": "deep_dive",
                "target": starved_origin,
                "priority": 88
            }),
        )
        .await;
    assert!(
        !clamp_out.is_error,
        "clamped upsert_intent failed: {}",
        clamp_out.content
    );
    {
        let st = store.read_arc().unwrap();
        let clamped = &st.intents["int-hallucinated-order-idor"];
        assert_eq!(
            clamped.kind,
            IntentKind::ModuleMap,
            "Ungrounded DeepDive on starved origin must clamp to ModuleMap!"
        );
        assert!(
            clamped.priority > 25,
            "ModuleMap / `路由普查` / `route census` must NEVER be demoted to 25! Got {}",
            clamped.priority
        );
    }

    // 2. High-specificity sweep / `-census` slug on `rich_origin` MUST still demote to `<= 25`!
    let sweep_out = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-tenant-user-census",
                "title": "Tenant-wide cost-factor census across /api/v1/projects/op-1",
                "description": "Run offline quantification across all accounts",
                "kind": "deep_dive",
                "target": rich_origin,
                "priority": 90
            }),
        )
        .await;
    assert!(!sweep_out.is_error);
    assert!(
        store.read_arc().unwrap().intents["int-tenant-user-census"].priority <= 25,
        "`-census` slug and `cost-factor census` must remain demoted to <= 25"
    );

    // 3. Regular Band-3 `DeepDive` on `rich_origin` vs `starved_map` `ModuleMap` on `starved_origin`:
    // `next_claimable_intents` must schedule the starved origin's `ModuleMap` ahead of `rich_origin` Band-3!
    let rich_dd = exec
        .execute(
            &strat_ctx,
            "upsert_intent",
            json!({
                "id": "int-rich-op1-deepdive",
                "title": "Test BOLA on POST /api/v1/projects/op-1",
                "description": "Grounded route on rich_origin",
                "kind": "deep_dive",
                "target": rich_origin,
                "priority": 95
            }),
        )
        .await;
    assert!(!rich_dd.is_error);
    let st = store.read_arc().unwrap();
    assert_eq!(
        st.intent_priority_band(&st.intents["int-rich-op1-deepdive"]),
        3
    );
    assert_eq!(
        st.intent_priority_band(&st.intents["int-hallucinated-order-idor"]),
        4,
        "intent_priority_band return value itself stays Band 4"
    );
    let ordered: Vec<&str> = st
        .next_claimable_intents("worker-1", 1_800_000_000_000, 10)
        .into_iter()
        .map(|i| i.id.as_str())
        .collect();
    let pos_starved = ordered
        .iter()
        .position(|id| *id == "int-hallucinated-order-idor")
        .unwrap();
    let pos_rich = ordered
        .iter()
        .position(|id| *id == "int-rich-op1-deepdive")
        .unwrap();
    assert!(
        pos_starved < pos_rich,
        "`starved_map` must sort ahead of regular Band-3 intents across all phases! Order: {ordered:?}"
    );
}

#[tokio::test]
async fn v43_pillar3_esm_3hop_html_unescape_placeholder_templates_and_zero_delete_canary() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let _srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let req = read_http_req_head(&mut sock).await;
                let first = req.lines().next().unwrap_or("");
                let req_lc = req.to_ascii_lowercase();
                let has_vip = req_lc.contains("x-custom-auth: vip-secret-token");
                let (status, ct, body) = if first.starts_with("GET / ") {
                    (
                        "200 OK",
                        "text/html; charset=utf-8",
                        r#"<!doctype html><html><body>
                            <div id="boot" data-config="{&quot;serviceTpl&quot;:&quot;/portal/svc/_endpoint_&quot;,&quot;profileUrl&quot;:&quot;/portal/account/Profile-Show?view=full&quot;}"></div>
                            <script type="module" src="/js/app.mjs"></script>
                        </body></html>"#
                            .to_string(),
                    )
                } else if first.starts_with("GET /js/app.mjs") {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"import { initRegistry } from "./core/ComponentRegistry.js"; initRegistry();"#
                            .to_string(),
                    )
                } else if first.starts_with("GET /js/core/ComponentRegistry.js") {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"export { CheckoutService } from "../services/DataLayer.js";"#
                            .to_string(),
                    )
                } else if first.starts_with("GET /js/services/DataLayer.js") {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"
                        const BASE_TPL = "/portal/svc/_endpoint_";
                        function resolveEndpointUrl(name) { return BASE_TPL.replace("_endpoint_", name); }
                        export const CheckoutService = {
                            add: () => fetch(resolveEndpointUrl("Cart-AddProduct"), { method: "POST" }),
                            summary: () => fetch("/api/orders/summary", { method: "GET" }),
                            submit: (sku) => fetch("/api/orders/submit", { method: "POST", body: JSON.stringify({ sku }) })
                        };
                        "#
                        .to_string(),
                    )
                } else if first.starts_with("GET /api/orders/summary") {
                    if has_vip {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"orders":[{"id":"O-1","total":8800}]}"#.to_string(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            "application/json",
                            r#"{"error":"missing X-Custom-Auth"}"#.to_string(),
                        )
                    }
                } else {
                    // Express/Fastify-style server: unknown routes AND `OPTIONS /api/orders/submit` return 404!
                    (
                        "404 Not Found",
                        "application/json",
                        r#"{"error":"not_found"}"#.to_string(),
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
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "v43-pillar3",
            "Verify 3-hop ESM, HTML unescape, placeholder binding & credentialed GET-only canary promotion",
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

    let op_ctx = ToolContext::new(ActorRole::Operator, "operator", None);
    let _ = exec
        .execute(
            &op_ctx,
            "save_auth_profile",
            json!({
                "role": "vip",
                "header_name": "X-Custom-Auth",
                "header_value": "vip-secret-token",
                "origins": [origin.clone()]
            }),
        )
        .await;

    let worker_ctx = ToolContext::new(ActorRole::Worker, "worker-1", Some("int-recon-esm".into()));
    let probe_out = exec
        .execute(
            &worker_ctx,
            "web_surface_probe",
            json!({
                "origin": origin.clone(),
                "auth_profile": "vip"
            }),
        )
        .await;
    assert!(
        !probe_out.is_error,
        "web_surface_probe failed: {}",
        probe_out.content
    );
    let report: Value = serde_json::from_str(&probe_out.content).unwrap();

    // 1. Verify Hop-1 (`app.mjs`) -> Hop-2 (`core/ComponentRegistry.js`) -> Hop-3 (`services/DataLayer.js`) traversal!
    let dyn_inspected: Vec<&str> = report["inspected_dynamic_chunks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        dyn_inspected
            .iter()
            .any(|u| u.ends_with("/js/core/ComponentRegistry.js")),
        "Hop-2 ESM relative import must be fetched: {dyn_inspected:?}"
    );
    assert!(
        dyn_inspected
            .iter()
            .any(|u| u.ends_with("/js/services/DataLayer.js")),
        "Hop-3 `../services/DataLayer.js` ESM relative import must be penetrated: {dyn_inspected:?}"
    );

    // 2. Verify HTML `data-config` `&quot;` decoding + `_endpoint_` placeholder binding!
    let routes: BTreeSet<&str> = report["extracted_api_routes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        routes.contains("/portal/account/Profile-Show"),
        "HTML entity-encoded `data-config` route must be decoded: {routes:?}"
    );
    assert!(
        routes.contains("/portal/svc/Cart-AddProduct"),
        "Single-placeholder `_endpoint_` template must bind `Cart-AddProduct`: {routes:?}"
    );
    assert!(routes.contains("/api/orders/submit"));

    // 3. Verify credentialed GET `/api/orders/summary` promoted to `static_confirmed == true`,
    // while `POST /api/orders/submit` (whose server `OPTIONS` would return 404) is 100% preserved
    // in unconfirmed `"discovered"` (`static_confirmed == false`) without polluting `unprobed_write_endpoints`!
    let st = store.read_arc().unwrap();
    let summary_node = st
        .endpoints
        .values()
        .find(|n| n.path_template == "/api/orders/summary")
        .expect("/api/orders/summary must exist on ledger");
    assert!(
        summary_node
            .methods
            .get("GET")
            .is_some_and(|m| m.static_confirmed),
        "Credentialed GET /api/orders/summary returning 200 JSON must promote to static_confirmed!"
    );

    let submit_node = st
        .endpoints
        .values()
        .find(|n| n.path_template == "/api/orders/submit")
        .expect("POST /api/orders/submit must NEVER be deleted by canary preflight!");
    let post_cov = submit_node
        .methods
        .get("POST")
        .expect("POST method must be preserved on /api/orders/submit");
    assert!(
        !post_cov.static_confirmed,
        "Write verb POST must NEVER promote to static_confirmed without real wire traffic!"
    );

    let audit = st.completion_audit();
    assert!(
        !audit
            .unprobed_write_endpoints
            .iter()
            .any(|s| s.contains("/api/orders/submit")),
        "Unconfirmed static POST must not enter `unprobed_write_endpoints` or block E8: {:?}",
        audit.unprobed_write_endpoints
    );
    assert!(
        !audit.untested_static_candidates.is_empty()
            && audit.untested_static_candidates[0].starts_with("POST "),
        "Confidence-tier sorting must surface concrete POST candidates ahead of wildcard `*` shapes: {:?}",
        audit.untested_static_candidates
    );
}

#[tokio::test]
async fn v43_pillar4_browser_cdp_dual_watermark_body_wait_and_zero_empty_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let origin = "https://portal.acme.test";
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "v43-pillar4",
            "Verify Browser CDP dual-watermark body gate, static `?v=` skip, and zero fake empty artifacts",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();
    let (tx, _) = broadcast::channel::<RuntimeEvent>(64);
    let broker = RuntimeBroker::new(store.clone(), ApprovalHub::new(), tx).unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let ctx = ToolContext::new(
        ActorRole::Worker,
        "worker-1",
        Some("int-browser-map".into()),
    );

    let mut ring = NetworkCaptureRing::new(MAX_SLOT_NETWORK_EXCHANGES);
    let t0 = 1_700_000_000_000u64;

    // 1) Versioned static Script (`app.js?v=123`) & Font (`font.woff2?v=1`):
    // Must be skipped by Path 1 (`wire_cursor`) despite `?v=...`, while `app.js?v=123` is harvested by Path 2!
    ring.record_request(
        "cdp-1",
        "GET",
        &format!("{origin}/static/checkout-module.js?v=123"),
        BTreeMap::new(),
        None,
        "Script",
        t0,
    );
    ring.record_response(
        "cdp-1",
        200,
        [("content-type".into(), "application/javascript".into())]
            .into_iter()
            .collect(),
        Some("application/javascript".into()),
    );
    ring.attach_response_body(
        "cdp-1",
        r#"export function pay() { return axios.post("/api/v2/checkout/confirm", { couponCode: "VIP" }); }"#
            .into(),
    );

    ring.record_request(
        "cdp-2",
        "GET",
        &format!("{origin}/static/brand.woff2?v=1"),
        BTreeMap::new(),
        None,
        "Font",
        t0,
    );
    ring.record_response("cdp-2", 200, BTreeMap::new(), Some("font/woff2".into()));

    // 2) `XHR GET /api/config.json?v=1` -> ends in `.json`, MUST NOT be skipped because `resource_type == "XHR"`!
    ring.record_request(
        "cdp-3",
        "GET",
        &format!("{origin}/api/config.json?v=1"),
        BTreeMap::new(),
        None,
        "XHR",
        t0,
    );
    ring.record_response(
        "cdp-3",
        200,
        [("content-type".into(), "application/json".into())]
            .into_iter()
            .collect(),
        Some("application/json".into()),
    );
    ring.attach_response_body(
        "cdp-3",
        r#"{"merchantEnv":"staging","betaCheckout":true}"#.into(),
    );

    // 3) `302` redirect carrying `Location` header AND HTML body (waits for body rather than treating 302 as protocol-zero-body!):
    ring.record_request(
        "cdp-4",
        "GET",
        &format!("{origin}/account/sso-start"),
        BTreeMap::new(),
        None,
        "Document",
        t0,
    );
    ring.record_response(
        "cdp-4",
        302,
        [
            (
                "location".into(),
                "/sso/oauth2/authorize?client_id=portal".into(),
            ),
            ("content-type".into(), "text/html".into()),
        ]
        .into_iter()
        .collect(),
        Some("text/html".into()),
    );

    // 4) Delayed `XHR POST /api/v2/cart/update` (`response_body` arrives 2s later) and permanently unattached `/api/v2/slow/hanging`:
    ring.record_request(
        "cdp-5",
        "POST",
        &format!("{origin}/api/v2/cart/update"),
        [("content-type".into(), "application/json".into())]
            .into_iter()
            .collect(),
        Some(r#"{"sku":"SKU-9","qty":2}"#.into()),
        "Fetch",
        t0,
    );
    ring.record_response(
        "cdp-5",
        200,
        [("content-type".into(), "application/json".into())]
            .into_iter()
            .collect(),
        Some("application/json".into()),
    );

    ring.record_request(
        "cdp-6",
        "POST",
        &format!("{origin}/api/v2/slow/hanging"),
        BTreeMap::new(),
        Some(r#"{"ping":1}"#.into()),
        "XHR",
        t0,
    );
    ring.record_response(
        "cdp-6",
        200,
        BTreeMap::new(),
        Some("application/json".into()),
    );

    // --- Drain #1 at `t0 + 500ms` (302 body, cart/update body, and slow/hanging body NOT yet arrived!) ---
    assert!(ring.has_inflight_ledger_bodies(t0 + 500));
    let wire_1 = ring.drain_ready_for_wire_ledger(t0 + 500, false);
    let body_1 = ring.drain_ready_for_body_harvest(t0 + 500, false);
    assert_eq!(
        wire_1.len(),
        1,
        "Only `/api/config.json?v=1` should drain on Path 1 at +500ms (static `?v=` skipped; 302 & delayed POSTs held for body!)"
    );
    assert_eq!(wire_1[0].0.cdp_request_id, "cdp-3");
    assert!(wire_1[0].1);

    let (sum_1, hashes_1) = exec
        .sync_drained_browser_captures_to_case_ledger(
            &ctx,
            Some("frontent-auth"),
            wire_1,
            body_1,
            t0 + 500,
        )
        .expect("Drain #1 must yield harvest summary");
    assert_eq!(hashes_1.len(), 1);
    assert_eq!(sum_1["ingested_wire_count"].as_u64(), Some(1));
    assert!(
        sum_1["discovered_js_routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v
                .as_str()
                .unwrap_or("")
                .contains("POST https://portal.acme.test/api/v2/checkout/confirm")),
        "Path 2 must extract `POST /api/v2/checkout/confirm` from in-memory `checkout-module.js?v=123`: {sum_1}"
    );

    // --- Attach bodies for `302 /account/sso-start` and `POST /api/v2/cart/update` at `t0 + 2000ms` ---
    ring.attach_response_body(
        "cdp-4",
        r#"<html><body>Redirecting to <a href="/sso/oauth2/authorize">SSO</a></body></html>"#
            .into(),
    );
    ring.attach_response_body("cdp-5", r#"{"cartId":"C-77","cartTotal":19800}"#.into());

    let wire_2 = ring.drain_ready_for_wire_ledger(t0 + 2_000, false);
    let body_2 = ring.drain_ready_for_body_harvest(t0 + 2_000, false);
    assert_eq!(
        wire_2.len(),
        2,
        "302 and delayed POST must drain once bodies attach"
    );
    let (_, hashes_2) = exec
        .sync_drained_browser_captures_to_case_ledger(
            &ctx,
            Some("frontent-auth"),
            wire_2,
            body_2,
            t0 + 2_000,
        )
        .unwrap();
    assert_eq!(hashes_2.len(), 2);

    // Verify minted artifacts contain the full non-empty HTML redirect body + Location AND JSON cart body!
    for h in &hashes_2 {
        let parsed_art: Value = serde_json::from_slice(&store.read_artifact(h).unwrap()).unwrap();
        let body_str = parsed_art["response"]["body"].as_str().unwrap_or("");
        assert!(
            body_str.contains("/sso/oauth2/authorize") || body_str.contains(r#""cartTotal":19800"#),
            "Minted browser-cdp artifact must preserve complete response body & headers: {parsed_art}"
        );
    }

    // --- Drain #3 at `t0 + 4_000ms` (`>= 3_500ms` timeout on `cdp-6` `/api/v2/slow/hanging`) ---
    let artifacts_before = store.read_arc().unwrap().artifacts.len();
    let wire_3 = ring.drain_ready_for_wire_ledger(t0 + 4_000, false);
    let body_3 = ring.drain_ready_for_body_harvest(t0 + 4_000, false);
    assert_eq!(wire_3.len(), 1);
    assert!(
        !wire_3[0].1,
        "Timed-out exchange without body must emit `should_register_artifact == false`!"
    );
    let (_, hashes_3) = exec
        .sync_drained_browser_captures_to_case_ledger(
            &ctx,
            Some("frontent-auth"),
            wire_3,
            body_3,
            t0 + 4_000,
        )
        .unwrap();
    assert!(hashes_3.is_empty());
    let st_final = store.read_arc().unwrap();
    assert_eq!(
        st_final.artifacts.len(),
        artifacts_before,
        "Timed-out exchange without body must NEVER store a fake empty-body artifact!"
    );
    assert!(
        st_final
            .endpoints
            .values()
            .any(|n| n.path_template == "/api/v2/slow/hanging" && n.method_probed("POST")),
        "Timed-out exchange must still record `on_wire: true` route telemetry on `state.endpoints`"
    );
}

#[tokio::test]
async fn v43_pillar5_static_asset_finding_structural_witness_and_rationale_gate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let _srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let req = read_http_req_head(&mut sock).await;
                let first = req.lines().next().unwrap_or("");
                let (status, ct, body) = if first.contains("GET /styles/theme.css.map") {
                    (
                        "200 OK",
                        "application/json",
                        r#"{"version":3,"sources":["theme.scss"],"mappings":"AAAA"}"#.to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        "application/javascript",
                        r#"window.__ENV__={"STRIPE_SECRET_KEY":"sk_live_holmes_test_witness_9988"};"#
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
    let store = CaseStore::new(dir.path());
    store
        .open_case(
            "v43-pillar5",
            "Verify structural static-asset finding gate",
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
    let ctx = ToolContext::new(
        ActorRole::Worker,
        "worker-1",
        Some("int-audit-static".into()),
    );

    let css_res = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/styles/theme.css.map") }),
        )
        .await;
    let css_hash = serde_json::from_str::<Value>(&css_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Public `.css.map` proposal without `sensitivity_rationale` -> REJECTED!
    let rej_css = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-public-css-map",
                "title": "Exposed CSS SourceMap file",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": format!("{origin}/styles/theme.css.map"),
                "summary": "theme.css.map returns 200",
                "impact": "Exposes SCSS filenames",
                "artifact_hashes": [css_hash],
                "verification": {
                    "url": format!("{origin}/styles/theme.css.map"),
                    "expect_status": 200,
                    "expect_body_contains": "theme.scss"
                }
            }),
        )
        .await;
    assert!(
        rej_css.is_error && rej_css.content.contains("sensitivity_rationale"),
        "Static `.css.map` finding without `sensitivity_rationale` must be rejected! Got: {}",
        rej_css.content
    );

    // 2. Real `runtime-config.js` secret leak WITH verified 200 wire body substring AND `sensitivity_rationale` -> ACCEPTED!
    let cfg_res = exec
        .execute(
            &ctx,
            "http_request",
            json!({ "method": "GET", "url": format!("{origin}/assets/runtime-config.js") }),
        )
        .await;
    let cfg_hash = serde_json::from_str::<Value>(&cfg_res.content).unwrap()["artifact_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let acc_cfg = exec
        .execute(
            &ctx,
            "propose_finding",
            json!({
                "id": "finding-live-stripe-secret-js",
                "title": "Production Stripe secret key leaked in runtime-config.js",
                "class": "sensitive_data_exposure",
                "claim_kind": "read",
                "severity_candidate": "high",
                "target": format!("{origin}/assets/runtime-config.js"),
                "summary": "Unauthenticated runtime-config.js leaks live payment API secret key",
                "impact": "Full Stripe merchant API takeover",
                "sensitivity_rationale": "Exposes non-public server-side sk_live Stripe secret API key enabling direct merchant charge/refund abuse",
                "artifact_hashes": [cfg_hash],
                "verification": {
                    "url": format!("{origin}/assets/runtime-config.js"),
                    "expect_status": 200,
                    "expect_body_contains": "sk_live_holmes_test_witness_9988"
                }
            }),
        )
        .await;
    assert!(
        !acc_cfg.is_error,
        "Genuine static JS secret leak with 200 wire witness & rationale must pass! Got: {}",
        acc_cfg.content
    );
    assert!(
        store.read_arc().unwrap().findings["finding-live-stripe-secret-js"]
            .summary
            .contains("[Static Asset Sensitivity Rationale]:")
    );
}

#[test]
fn v43_readonly_cold_replay_frozen_benchmarks_v45_v421_v422() {
    let frozen_ledgers = [
        "/Users/sh1n/.gemini/antigravity/brain/f1c137b9-b9fc-437c-89a6-2182f54e2760/scratch/holmes-preview-root/blackbox-web-target-v45/events.jsonl",
        "/Users/sh1n/.gemini/antigravity/brain/f1c137b9-b9fc-437c-89a6-2182f54e2760/scratch/holmes-preview-root/blackbox-web-target-v421/events.jsonl",
        "/Users/sh1n/.gemini/antigravity/brain/f1c137b9-b9fc-437c-89a6-2182f54e2760/scratch/holmes-preview-root/blackbox-web-target-v422/events.jsonl",
    ];
    for raw_path in frozen_ledgers {
        let p = Path::new(raw_path);
        if !p.exists() {
            continue;
        }
        let file = std::fs::File::open(p)
            .unwrap_or_else(|e| panic!("failed read-only open of {raw_path}: {e}"));
        let reader = BufReader::new(file);
        let mut state = CaseState::default();
        let mut count = 0usize;
        for (line_idx, line_res) in reader.lines().enumerate() {
            let line = line_res.unwrap();
            if line.trim().is_empty() {
                continue;
            }
            let entry: LedgerEntry = serde_json::from_str(&line).unwrap_or_else(|e| {
                panic!(
                    "cold-replay deserialization failed at {}:{}: {e}",
                    raw_path,
                    line_idx + 1
                )
            });
            state
                .apply_replay_with_raw(&entry, Some(&line))
                .unwrap_or_else(|e| {
                    panic!(
                        "cold-replay apply failed at {}:{}: {e}",
                        raw_path,
                        line_idx + 1
                    )
                });
            count += 1;
        }
        assert!(
            count > 0 && state.revision > 0,
            "cold-replayed {raw_path} must advance revision (entries={count})"
        );
    }
}
