use axum::body::Body;
use axum::http::{Request, StatusCode};
use holmes_kernel::{
    ActorRole, BoundaryPolicy, CaseStore, Intent, IntentKind, IntentStatus, OperatorActionItem,
    OperatorActionKind, OperatorActionPriority, OperatorActionStatus, OperatorActionVerifySpec,
    SurfaceProfile, TargetSpec, canonical_operator_action_id,
    canonicalize_operator_action_dedup_key,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::{AppState, build_router};

async fn spawn_cookie_verify_server(expected_token: String) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let token = expected_token.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 16_384];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (status_line, body) = if req.contains(&token) {
                    ("HTTP/1.1 200 OK", "{\"authenticated\":1}")
                } else {
                    ("HTTP/1.1 401 Unauthorized", "{\"authenticated\":0}")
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

async fn send_json(
    router: &axum::Router,
    method: &str,
    uri: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("Host", "127.0.0.1:18090")
        .header("Authorization", format!("Bearer {token}"));
    let req = if let Some(b) = body {
        builder = builder.header("Content-Type", "application/json");
        builder
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

#[tokio::test]
async fn server_operator_action_vault_slim_program_sync_zero_secret_ledger_and_offline_verify() {
    let secret_needle = "holmes_super_secret_session_value_884422";
    let (origin, server_handle) = spawn_cookie_verify_server(secret_needle.to_string()).await;

    let tmp = tempfile::tempdir().unwrap();
    let token = "test-opact-token";
    let state = AppState::new(tmp.path(), token.into()).unwrap();
    let router = build_router(state.clone());

    // Create an owning AssetProgram so we can verify shared Vault sync.
    state
        .program_store()
        .create_new(
            "prog-demo",
            "Demo Program",
            "Test asset program",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            None,
            None,
            None,
        )
        .unwrap();

    // Open a Case linked to `prog-demo` with `!isolate_case_scope`.
    let case_id = "case-opact-srv";
    let case_dir = tmp.path().join(case_id);
    let store = CaseStore::new(&case_dir);
    store
        .open_case_in_program(
            case_id,
            "Verify Operator Action Inbox APIs",
            vec![TargetSpec::WebOrigin {
                origin: origin.clone(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
            Some("prog-demo".into()),
            Some("Demo Program".into()),
            Vec::new(),
        )
        .unwrap();

    // Park a blocked intent awaiting `auth_session`.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-blocked-cred".into(),
                title: "Test cross-role API".into(),
                description: "Needs user_b session".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.clone()),
                status: IntentStatus::Parked,
                required_capabilities: ["auth_session".to_string()].into(),
                ..Intent::default()
            },
        )
        .unwrap();

    // Seed CredentialDelivery card on the ledger.
    let cred_kind = OperatorActionKind::CredentialDelivery {
        role_name: "user_b".into(),
        target_origin: origin.clone(),
        login_url: Some(format!("{origin}/login")),
        required_privilege: "second user".into(),
        header_hint: Some("Cookie".into()),
        browser_slot_hint: None,
    };
    let cred_dedup = canonicalize_operator_action_dedup_key(&cred_kind, "");
    let cred_id = canonical_operator_action_id(&cred_dedup);
    store
        .upsert_operator_action(
            ActorRole::Lead,
            "lead-1",
            OperatorActionItem {
                id: cred_id.clone(),
                dedup_key: cred_dedup,
                kind: cred_kind,
                priority: OperatorActionPriority::Critical,
                title: "Provide user_b session".into(),
                why_blocked: "MFA blocks automated login".into(),
                expected_unlock_value: "Unlocks cross-role BOLA testing".into(),
                instructions: vec!["Paste curl or Cookie header".into()],
                blocked_intent_ids: ["int-blocked-cred".to_string()].into(),
                blocked_goal_ids: Default::default(),
                blocked_gap_ids: Default::default(),
                evidence_artifact_hashes: Default::default(),
                verify_spec: OperatorActionVerifySpec::VaultRoleActive {
                    role_name: "user_b".into(),
                    target_origin: origin.clone(),
                    check_url: Some(format!("{origin}/api/me")),
                    expected_status_in: vec![200],
                    must_not_contain: None,
                },
                status: OperatorActionStatus::Open,
                submission: None,
                verification_history: vec![],
                granted_primitive_ids: Default::default(),
                unparked_intent_ids: Default::default(),
                close_or_expiry_reason: None,
                created_by: "lead-1".into(),
                created_at_revision: 0,
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // 1. GET /api/cases/{id}/operator-actions
    let (st_get, body_get) = send_json(
        &router,
        "GET",
        &format!("/api/cases/{case_id}/operator-actions"),
        token,
        None,
    )
    .await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(body_get["pending_count"], 1);
    assert_eq!(body_get["can_share_with_program"], true);

    // 2. Submit an oversized (> 3,500 B) curl command containing tracker cookies + real session secret!
    let huge_tracker = "x".repeat(3_600);
    let raw_curl = format!(
        "curl '{origin}/api/me' \\\n  -H 'Cookie: _ga=GA1.2.{huge_tracker}; _gid=GA1.2.999; sid={secret_needle}; _fbp=fb.1.12345'"
    );
    let (st_sub, body_sub) = send_json(
        &router,
        "POST",
        &format!("/api/cases/{case_id}/operator-actions/{cred_id}/submit"),
        token,
        Some(json!({
            "raw_cookie_or_header_or_curl": raw_curl,
            "auto_slim_cookie": true,
            "share_with_program": true,
            "operator_note": "Delivered user_b cookie"
        })),
    )
    .await;
    assert_eq!(st_sub, StatusCode::OK, "submit failed: {body_sub}");
    assert_eq!(body_sub["verified_sync"], true, "offline verify must pass: {body_sub}");
    assert!(
        body_sub["cookie_slim_warning"].is_string(),
        "oversized cookie must produce slim warning"
    );
    assert_eq!(body_sub["item"]["status"], "verified");
    assert_eq!(body_sub["item"]["submission"]["slim_profile_name"], "user_b_slim");
    assert_eq!(body_sub["item"]["submission"]["shared_with_program"], true);

    // Verify ZERO raw secret bytes appear anywhere in `events.jsonl`!
    let ledger_raw = std::fs::read_to_string(store.ledger_path()).unwrap();
    assert!(
        !ledger_raw.contains(secret_needle),
        "SECURITY VIOLATION: raw secret leaked into events.jsonl!"
    );

    // Verify both `user_b` and `user_b_slim` are synced to the Case Vault AND AssetProgram shared Vault!
    let prog_auth = state
        .program_store()
        .read_shared_file("prog-demo", "auth_profiles.json")
        .expect("AssetProgram auth_profiles.json should be synced");
    assert!(prog_auth.contains("user_b"));
    assert!(prog_auth.contains("user_b_slim"));

    // Verify blocked intent was automatically unparked!
    let post_state = store.read_arc().unwrap();
    assert_eq!(
        post_state.intents["int-blocked-cred"].status,
        IntentStatus::Open
    );

    // 3. Test ContextOrFileDelivery file upload + ScopeExpansion greybox upgrade + decline & reopen.
    let ctx_kind = OperatorActionKind::ContextOrFileDelivery {
        target: "repo:app".into(),
        question_or_file_spec: "Upload nginx.conf".into(),
        target_workspace_path: Some("nginx.conf".into()),
    };
    let ctx_dedup = canonicalize_operator_action_dedup_key(&ctx_kind, "");
    let ctx_id = canonical_operator_action_id(&ctx_dedup);
    store
        .upsert_operator_action(
            ActorRole::Lead,
            "lead-1",
            OperatorActionItem {
                id: ctx_id.clone(),
                dedup_key: ctx_dedup,
                kind: ctx_kind,
                priority: OperatorActionPriority::High,
                title: "Provide nginx.conf".into(),
                why_blocked: "Missing ingress rewrite rules".into(),
                expected_unlock_value: "Confirms path traversal reachability".into(),
                instructions: vec!["Upload nginx.conf".into()],
                blocked_intent_ids: Default::default(),
                blocked_goal_ids: Default::default(),
                blocked_gap_ids: Default::default(),
                evidence_artifact_hashes: Default::default(),
                verify_spec: OperatorActionVerifySpec::ContextAcceptedImmediate,
                status: OperatorActionStatus::Open,
                submission: None,
                verification_history: vec![],
                granted_primitive_ids: Default::default(),
                unparked_intent_ids: Default::default(),
                close_or_expiry_reason: None,
                created_by: "lead-1".into(),
                created_at_revision: 0,
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let (st_ctx, body_ctx) = send_json(
        &router,
        "POST",
        &format!("/api/cases/{case_id}/operator-actions/{ctx_id}/submit"),
        token,
        Some(json!({
            "context_answer": "Proxy strips /internal prefix",
            "upload_filename": "nginx.conf",
            "upload_content_utf8": "location /api/ { proxy_pass http://backend; }"
        })),
    )
    .await;
    assert_eq!(st_ctx, StatusCode::OK, "{body_ctx}");
    assert_eq!(body_ctx["item"]["status"], "verified");
    assert_eq!(
        body_ctx["item"]["submission"]["saved_workspace_path"],
        "operator_context/nginx.conf"
    );
    assert!(
        store
            .workspace_dir()
            .join("operator_context/nginx.conf")
            .is_file()
    );

    // Test decline + reopen on a third card with a parked WhiteboxCode intent.
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strat-1",
            Intent {
                id: "int-wb-1".into(),
                title: "Whitebox SQLi check".into(),
                description: "Needs staging URL".into(),
                kind: IntentKind::Verify,
                target: Some("repo:app".into()),
                status: IntentStatus::Parked,
                surface_profile: SurfaceProfile::WhiteboxCode,
                ..Intent::default()
            },
        )
        .unwrap();
    let scope_kind = OperatorActionKind::ScopeExpansion {
        proposed_targets: vec![TargetSpec::WebOrigin {
            origin: "https://staging.example.test".into(),
            notes: None,
        }],
        justification: "Confirm static SQLi live".into(),
        allow_greybox_online_upgrade: true,
    };
    let scope_dedup = canonicalize_operator_action_dedup_key(&scope_kind, "");
    let scope_id = canonical_operator_action_id(&scope_dedup);
    store
        .upsert_operator_action(
            ActorRole::Lead,
            "lead-1",
            OperatorActionItem {
                id: scope_id.clone(),
                dedup_key: scope_dedup,
                kind: scope_kind,
                priority: OperatorActionPriority::Medium,
                title: "Approve staging URL".into(),
                why_blocked: "Only repo target in scope".into(),
                expected_unlock_value: "Upgrades whitebox to greybox".into(),
                instructions: vec!["Approve staging origin".into()],
                blocked_intent_ids: ["int-wb-1".to_string()].into(),
                blocked_goal_ids: Default::default(),
                blocked_gap_ids: Default::default(),
                evidence_artifact_hashes: Default::default(),
                verify_spec: OperatorActionVerifySpec::ScopeContainsTargets,
                status: OperatorActionStatus::Open,
                submission: None,
                verification_history: vec![],
                granted_primitive_ids: Default::default(),
                unparked_intent_ids: Default::default(),
                close_or_expiry_reason: None,
                created_by: "lead-1".into(),
                created_at_revision: 0,
                updated_at_revision: 0,
            },
        )
        .unwrap();

    let (st_dec, body_dec) = send_json(
        &router,
        "POST",
        &format!("/api/cases/{case_id}/operator-actions/{scope_id}/decline"),
        token,
        Some(json!({ "reason": "Keep audit purely offline" })),
    )
    .await;
    assert_eq!(st_dec, StatusCode::OK, "{body_dec}");
    assert_eq!(body_dec["item"]["status"], "declined");
    assert_eq!(
        store.read_arc().unwrap().intents["int-wb-1"].status,
        IntentStatus::Pruned
    );

    let (st_reopen, body_reopen) = send_json(
        &router,
        "POST",
        &format!("/api/cases/{case_id}/operator-actions/{scope_id}/reopen"),
        token,
        Some(json!({ "reason": "Staging env is ready now" })),
    )
    .await;
    assert_eq!(st_reopen, StatusCode::OK, "{body_reopen}");
    assert_eq!(body_reopen["item"]["status"], "open");

    server_handle.abort();
}
