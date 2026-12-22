use std::collections::BTreeSet;

use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, Intent, IntentKind, IntentStatus, OperatorActionStatus,
    OperatorActionSubmission, SurfaceProfile, TargetSpec,
};
use holmes_runtime::{ApprovalHub, RuntimeBroker};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::context::build_operator_action_inbox_digest;
use crate::graph::nodes::verify_operator_action_once;
use crate::mcp::McpRegistry;
use crate::tools::{ToolContext, ToolExecutor};

fn make_test_broker(store: CaseStore) -> RuntimeBroker {
    let (tx, _rx) = tokio::sync::broadcast::channel(64);
    RuntimeBroker::new(store, ApprovalHub::default(), tx).unwrap()
}

async fn spawn_auth_check_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (status_line, body) = if req.contains("sid=valid_session_token_999") {
                    ("HTTP/1.1 200 OK", "{\"user\":\"tester_b\",\"role\":\"user\"}")
                } else {
                    ("HTTP/1.1 401 Unauthorized", "{\"error\":\"login_required\"}")
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[tokio::test]
async fn v467_zone_a_prefix_preserved_and_worker_evidence_pregate_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-v467-tools"));
    store
        .open_case(
            "case-v467-tools",
            "Verify Zone A invariance and Worker evidence pre-gate",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.example.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let broker = make_test_broker(store.clone());
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::default());

    // 1. Zone A `HttpCore` MUST remain strictly 18 tools and an exact `[0..18]` prefix of full Worker tools.
    let http_core = exec.definitions_for_with_profile(
        ActorRole::Worker,
        false,
        Some(SurfaceProfile::HttpCore),
    );
    let full_worker = exec.definitions_for_with_profile(ActorRole::Worker, false, None);
    let http_core_names: Vec<&str> = http_core.iter().map(|d| d.name.as_str()).collect();
    let full_names: Vec<&str> = full_worker.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(http_core_names.len(), 18, "Zone A HttpCore count must remain 18");
    assert_eq!(
        &full_names[..18],
        http_core_names.as_slice(),
        "Zone A prefix must stay byte-exact ahead of Zone B"
    );
    assert!(
        full_names.contains(&"upsert_operator_action"),
        "Full Worker must expose upsert_operator_action in Zone B"
    );
    assert!(
        !full_names.contains(&"close_operator_action"),
        "Worker must NOT expose close_operator_action"
    );
    let settlement_names: Vec<String> = exec
        .settlement_definitions_for_worker()
        .await
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert!(
        settlement_names.iter().any(|n| n == "upsert_operator_action"),
        "Settlement phase must allow Workers to file Operator Action cards"
    );

    // 2. Worker evidence pre-gate rejects credential_delivery with zero evidence artifacts.
    let worker_ctx = ToolContext::new(
        ActorRole::Worker,
        "worker-1",
        Some("int-auth-1".into()),
    );
    let missing_ev = exec
        .execute(
            &worker_ctx,
            "upsert_operator_action",
            json!({
                "kind": {
                    "kind": "credential_delivery",
                    "role_name": "user_b",
                    "target_origin": "https://app.example.test",
                    "required_privilege": "second standard user"
                },
                "title": "Provide user_b session",
                "why_blocked": "MFA prevents self-registration",
                "expected_unlock_value": "Unlocks cross-tenant BOLA diff",
                "instructions": ["Sign in as user_b and paste Cookie"]
            }),
        )
        .await;
    assert!(
        missing_ev.is_error,
        "Worker credential_delivery without evidence artifact must be rejected"
    );

    // 3. Once evidence artifact exists, Worker upsert succeeds, auto-attaches active_intent_id,
    //    and canonicalizes dedup_key.
    let ev_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "401.txt",
            b"HTTP/1.1 401 Unauthorized - MFA required",
        )
        .unwrap();
    let ok_res = exec
        .execute(
            &worker_ctx,
            "upsert_operator_action",
            json!({
                "kind": {
                    "kind": "credential_delivery",
                    "role_name": "User_B",
                    "target_origin": "https://APP.EXAMPLE.TEST:443/login",
                    "required_privilege": "second standard user"
                },
                "dedup_key": "random-worker-key",
                "title": "Provide user_b session",
                "why_blocked": "MFA prevents self-registration",
                "expected_unlock_value": "Unlocks cross-tenant BOLA diff",
                "instructions": ["Sign in as user_b and paste Cookie"],
                "evidence_artifact_hashes": [ev_art.hash]
            }),
        )
        .await;
    assert!(!ok_res.is_error, "expected success, got: {}", ok_res.content);
    let parsed: serde_json::Value = serde_json::from_str(&ok_res.content).unwrap();
    assert_eq!(parsed["dedup_key"], "cred:https://app.example.test:user_b");
    let aid = parsed["action_id"].as_str().unwrap().to_string();
    let st = store.read_arc().unwrap();
    assert!(st.operator_actions[&aid].blocked_intent_ids.contains("int-auth-1"));

    // 4. Worker cannot close; Lead can mark obsolete, but Lead cannot mark declined.
    let worker_close = exec
        .execute(
            &worker_ctx,
            "close_operator_action",
            json!({ "action_id": aid, "status": "obsolete", "reason": "nope" }),
        )
        .await;
    assert!(worker_close.is_error);
    let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);
    let lead_decline = exec
        .execute(
            &lead_ctx,
            "close_operator_action",
            json!({ "action_id": aid, "status": "declined", "reason": "agent cannot decline" }),
        )
        .await;
    assert!(lead_decline.is_error);
    let lead_obs = exec
        .execute(
            &lead_ctx,
            "close_operator_action",
            json!({ "action_id": aid, "status": "obsolete", "reason": "superseded" }),
        )
        .await;
    assert!(!lead_obs.is_error, "Lead obsolete failed: {}", lead_obs.content);
    assert_eq!(
        store.read_arc().unwrap().operator_actions[&aid].status,
        OperatorActionStatus::Obsolete
    );
}

#[tokio::test]
async fn v467_verifier_handles_grant_vault_live_http_and_context_delivery() {
    let (origin, server_handle) = spawn_auth_check_server().await;
    let dir = tempfile::tempdir().unwrap();
    let store = CaseStore::new(dir.path().join("case-v467-verify"));
    store
        .open_case(
            "case-v467-verify",
            "Verify operator_action_verifier modes",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let broker = make_test_broker(store.clone());
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::default());
    let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);

    // Park an intent waiting on `operator_billable_consent`.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-grant-parked".into(),
                title: "Billable chain".into(),
                description: "Needs operator grant".into(),
                kind: IntentKind::Chain,
                target: Some(origin.clone()),
                status: IntentStatus::Parked,
                required_capabilities: ["operator_billable_consent".to_string()].into(),
                ..Intent::default()
            },
        )
        .unwrap();

    // 1. GrantImmediate -> mints verified primitive and unparks `int-grant-parked`.
    let grant_out = exec
        .execute(
            &lead_ctx,
            "upsert_operator_action",
            json!({
                "kind": {
                    "kind": "explicit_grant",
                    "grant_key": "billable_chain",
                    "capability_name": "operator_billable_consent",
                    "target_scope_hint": origin,
                    "cost_or_risk_note": "1 minimal API call"
                },
                "priority": "critical",
                "title": "Confirm billable chain",
                "why_blocked": "Requires explicit cost approval",
                "expected_unlock_value": "Unlocks data-plane escalation",
                "instructions": ["Click confirm to approve 1 minimal test call"],
                "blocked_intent_ids": ["int-grant-parked"]
            }),
        )
        .await;
    assert!(!grant_out.is_error, "{}", grant_out.content);
    let grant_id = serde_json::from_str::<serde_json::Value>(&grant_out.content).unwrap()
        ["action_id"]
        .as_str()
        .unwrap()
        .to_string();
    store
        .submit_operator_action(
            ActorRole::Operator,
            "operator",
            &grant_id,
            OperatorActionSubmission {
                submitted_at_ms: 100,
                operator_note: Some("Confirmed".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let passed = verify_operator_action_once(&broker, None, &grant_id)
        .await
        .unwrap();
    assert!(passed);
    let st_after_grant = store.read_arc().unwrap();
    assert_eq!(
        st_after_grant.operator_actions[&grant_id].status,
        OperatorActionStatus::Verified
    );
    assert_eq!(
        st_after_grant.intents["int-grant-parked"].status,
        IntentStatus::Open
    );

    // 2. VaultRoleActive: bad cookie -> NeedsRetry (HTTP 401); good cookie -> Verified (HTTP 200).
    let cred_out = exec
        .execute(
            &lead_ctx,
            "upsert_operator_action",
            json!({
                "kind": {
                    "kind": "credential_delivery",
                    "role_name": "user_b",
                    "target_origin": origin,
                    "required_privilege": "second user"
                },
                "verify_spec": {
                    "mode": "vault_role_active",
                    "role_name": "user_b",
                    "target_origin": origin,
                    "check_url": format!("{origin}/api/me"),
                    "expected_status_in": [200]
                },
                "title": "Supply user_b cookie",
                "why_blocked": "Need second role",
                "expected_unlock_value": "BOLA test",
                "instructions": ["Paste cookie"]
            }),
        )
        .await;
    assert!(!cred_out.is_error, "{}", cred_out.content);
    let cred_id = serde_json::from_str::<serde_json::Value>(&cred_out.content).unwrap()
        ["action_id"]
        .as_str()
        .unwrap()
        .to_string();

    broker
        .save_vault_auth_profile(
            ActorRole::Operator,
            "operator",
            &json!({
                "role": "user_b",
                "header_name": "Cookie",
                "header_value": "sid=expired_invalid_000",
                "allowed_origins": [origin],
                "status": "active"
            }),
        )
        .unwrap();
    store
        .submit_operator_action(
            ActorRole::Operator,
            "operator",
            &cred_id,
            OperatorActionSubmission {
                submitted_at_ms: 200,
                vault_profile_name: Some("user_b".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let passed_bad = verify_operator_action_once(&broker, None, &cred_id)
        .await
        .unwrap();
    assert!(!passed_bad, "401 cookie must fail verification");
    assert_eq!(
        store.read_arc().unwrap().operator_actions[&cred_id].status,
        OperatorActionStatus::NeedsRetry
    );

    // Replace with valid cookie -> verify passes and mints `prim-auth-user_b`.
    broker
        .save_vault_auth_profile(
            ActorRole::Operator,
            "operator",
            &json!({
                "role": "user_b",
                "header_name": "Cookie",
                "header_value": "sid=valid_session_token_999",
                "allowed_origins": [origin],
                "status": "active"
            }),
        )
        .unwrap();
    store
        .submit_operator_action(
            ActorRole::Operator,
            "operator",
            &cred_id,
            OperatorActionSubmission {
                submitted_at_ms: 250,
                vault_profile_name: Some("user_b".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let passed_good = verify_operator_action_once(&broker, None, &cred_id)
        .await
        .unwrap();
    let st_good = store.read_arc().unwrap();
    assert!(
        passed_good,
        "200 cookie must pass verification, got: {:?}",
        st_good.operator_actions[&cred_id].close_or_expiry_reason
    );
    assert_eq!(
        st_good.operator_actions[&cred_id].status,
        OperatorActionStatus::Verified
    );
    assert!(st_good.primitives.contains_key("prim-auth-user_b"));

    // 3. ContextOrFileDelivery -> records OperatorHint and appears in inbox digest.
    let ctx_out = exec
        .execute(
            &lead_ctx,
            "upsert_operator_action",
            json!({
                "kind": {
                    "kind": "context_or_file_delivery",
                    "target": "repo:demo",
                    "question_or_file_spec": "Which WAF header is stripped at ingress?"
                },
                "title": "Confirm ingress header stripping",
                "why_blocked": "Ingress config not in repository",
                "expected_unlock_value": "Avoids false positive on X-Internal-User",
                "instructions": ["Reply with ingress strip rule"]
            }),
        )
        .await;
    assert!(!ctx_out.is_error, "{}", ctx_out.content);
    let ctx_id = serde_json::from_str::<serde_json::Value>(&ctx_out.content).unwrap()["action_id"]
        .as_str()
        .unwrap()
        .to_string();
    store
        .submit_operator_action(
            ActorRole::Operator,
            "operator",
            &ctx_id,
            OperatorActionSubmission {
                submitted_at_ms: 300,
                context_answer: Some("Ingress strips X-Internal-User on /external/*".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(
        verify_operator_action_once(&broker, None, &ctx_id)
            .await
            .unwrap()
    );
    let final_st = store.read_arc().unwrap();
    assert!(
        final_st
            .notes
            .values()
            .any(|n| n.content.contains("Ingress strips X-Internal-User"))
    );
    let digest = build_operator_action_inbox_digest(&final_st);
    assert!(digest.contains("[OPERATOR ACTION INBOX]"));
    assert!(digest.contains(&cred_id));
    let _ = BTreeSet::<String>::new();
    server_handle.abort();
}
