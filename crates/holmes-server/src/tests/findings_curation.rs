use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use crate::{AppState, build_router};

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
                claim_kind: None,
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
                id: "vr-1".into(),
                finding_id: "find-idor-1".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                outcome: VerificationOutcome::Verified,
                summary: "Reproduced HTTP 200".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art_meta.hash.clone()].into(),
                verification_hash: Some(v_hash),
                verified_at_ms: 1700000000000,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
                claim_kind: None,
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
                id: "vr-1".into(),
                finding_id: "f-secret-leak".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                outcome: VerificationOutcome::Verified,
                verification_hash: Some(v_hash),
                summary: "Verified with session_id=ReceiptSecretSession889900".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [http_art.hash].into_iter().collect(),
                verified_at_ms: 1000,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
                assurance_level: None,
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 1,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                assurance_level: None,
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 2,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
                assurance_level: None,
                artifact_hashes: [ver_art.hash].into(),
                verified_at_ms: 1,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                id: "vr-a1-root".into(),
                finding_id: "f-a1-root".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(root_spec_hash),
                outcome: VerificationOutcome::Verified,
                summary: "Verified root".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 1,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                assurance_level: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 2,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
                claim_kind: None,
                attempt_id: None,
                claim: None,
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
                assurance_level: None,
                artifact_hashes: [art.hash].into(),
                verified_at_ms: 3,
                max_severity: None,
                claim_hash: None,
                expired: false,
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
async fn stage4_pending_hold_rest_routes_system1_telemetry_and_verified_only_reports() {
    use holmes_kernel::{
        ActorRole, CaseStore, Finding, FindingClass, FindingGranularity, FindingStatus, Intent,
        IntentKind, IntentStatus, PendingChatHold, SeverityCandidate, VerificationOutcome,
        VerificationReceipt, VerificationSpec, normalize_pending_chat_hold,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use tokio::io::AsyncReadExt;

    // Minimal mock LLM server so Solo-mode `/mission/start` initializes live `system1_status`.
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = llm_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"id":"cmpl-s4","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let temp = tempfile::tempdir().unwrap();
    let token = "tok-stage4-server-holds-system1-verified-only-0123456789ab".to_string();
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

    // Create a Case bound to `prog-stage4`.
    let created = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-stage4",
            "program_id": "prog-stage4",
            "program_name": "Stage 4 Security Program",
            "objective": "Verify Stage 4 hold REST endpoints, system1_status, and verified_only exports",
            "targets": [{ "kind": "web_origin", "origin": "https://portal.stage4.test" }],
            "sandbox": { "mode": "local_workspace" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);

    // Before mission start, `system1_status` is present and null in both `/cases/{id}` and `/trace`.
    let case_pre: Value = client
        .get(format!("{base}/api/cases/case-stage4"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(case_pre.get("system1_status").is_some());
    assert!(case_pre["system1_status"].is_null());

    let trace_pre: Value = client
        .get(format!("{base}/api/cases/case-stage4/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(trace_pre.get("system1_status").is_some());
    assert!(trace_pre["system1_status"].is_null());

    // Start and stop a Solo mission to verify live `system1_status` exposure (`16+8=24` caps + health).
    assert_eq!(
        client
            .post(format!("{base}/api/settings/providers?create=1"))
            .bearer_auth(&token)
            .json(&json!({
                "id": "prov-stage4",
                "name": "Stage 4 Mock Provider",
                "kind": "open_ai_compatible",
                "base_url": format!("http://{llm_addr}/v1"),
                "api_key": "sk-stage4-test",
                "default_model": "mock-model"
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
            .post(format!("{base}/api/cases/case-stage4/mission/start"))
            .bearer_auth(&token)
            .json(&json!({
                "provider_id": "prov-stage4",
                "mission_mode": "solo",
                "enable_sandbox_proxy": false
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let case_live: Value = client
        .get(format!("{base}/api/cases/case-stage4"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        case_live["system1_status"]["provider_id"],
        "Stage 4 Mock Provider"
    );
    assert_eq!(case_live["system1_status"]["general_calls_limit"], 16);
    assert_eq!(case_live["system1_status"]["high_stakes_calls_limit"], 8);
    assert_eq!(case_live["system1_status"]["health"], "healthy");

    let trace_live: Value = client
        .get(format!("{base}/api/cases/case-stage4/trace"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        trace_live["system1_status"]["provider_id"],
        "Stage 4 Mock Provider"
    );
    assert_eq!(trace_live["system1_status"]["general_calls_limit"], 16);
    assert_eq!(trace_live["system1_status"]["high_stakes_calls_limit"], 8);

    assert_eq!(
        client
            .post(format!("{base}/api/cases/case-stage4/mission/stop"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let store = CaseStore::new(temp.path().join("case-stage4"));

    // Unknown hold ID returns 404 on both confirm and release.
    assert_eq!(
        client
            .post(format!(
                "{base}/api/cases/case-stage4/holds/hold-does-not-exist/release"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    assert_eq!(
        client
            .post(format!(
                "{base}/api/cases/case-stage4/holds/hold-does-not-exist/confirm"
            ))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    // 1a. Seed `PendingChatHold` #1 + matching intent -> transitions to `HoldDeferred`, then
    //     `POST /api/cases/{id}/holds/{hold_id}/release` (empty POST body) removes active hold
    //     and deterministically reopens the `HoldDeferred` intent back to `IntentStatus::Open`!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-s4-release".into(),
                title: "Probe /api/v1/sms endpoint".into(),
                description: "Inspect SMS OTP response".into(),
                kind: IntentKind::Explore,
                target: Some("https://portal.stage4.test/api/v1/sms".into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let hold1 = normalize_pending_chat_hold(PendingChatHold {
        id: "hold-s4-sms".into(),
        label: "portal.stage4.test/api/v1/sms".into(),
        host: Some("portal.stage4.test".into()),
        path_pattern: "/api/v1/sms".into(),
        reason: "Operator mentioned /api/v1/sms in chat".into(),
        msg_blake3: "msg_hash_stage4_sms".into(),
        msg_path_count: 1,
        is_broad_root_prefix: false,
        created_at_ms: 100_000,
        active: true,
    });
    let st_held1 = store
        .add_pending_chat_hold_from_chat(store.current_revision(), hold1)
        .unwrap()
        .expect("hold1 must be appended");
    assert_eq!(
        st_held1.intents["int-s4-release"].status,
        IntentStatus::HoldDeferred
    );
    assert!(
        st_held1
            .policy
            .held_by("portal.stage4.test", "/api/v1/sms")
            .is_some()
    );

    let rel_res = client
        .post(format!(
            "{base}/api/cases/case-stage4/holds/hold-s4-sms/release"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(rel_res.status().as_u16(), 200);
    let rel_json: Value = rel_res.json().await.unwrap();
    assert_eq!(rel_json["released_hold_id"], "hold-s4-sms");
    let st_after_rel = store.read_arc().unwrap();
    assert!(
        st_after_rel
            .policy
            .held_by("portal.stage4.test", "/api/v1/sms")
            .is_none(),
        "released hold must no longer block held_by"
    );
    assert!(
        !st_after_rel
            .policy
            .pending_chat_holds
            .iter()
            .any(|h| h.active && h.id == "hold-s4-sms"),
        "released hold must be marked inactive"
    );
    assert_eq!(
        st_after_rel.intents["int-s4-release"].status,
        IntentStatus::Open,
        "releasing hold must reopen HoldDeferred intent to Open"
    );

    // 1b. Seed `PendingChatHold` #2 + matching intent -> transitions to `HoldDeferred`, then
    //     `POST /api/cases/{id}/holds/{hold_id}/confirm` (with JSON reason) promotes to an
    //     active `DenyRule`, removes active hold, and transitions intent to `IntentStatus::Pruned`!
    store
        .upsert_intent(
            ActorRole::Lead,
            "lead-1",
            Intent {
                id: "int-s4-confirm".into(),
                title: "Probe /api/admin/wipe endpoint".into(),
                description: "Inspect destructive admin endpoint".into(),
                kind: IntentKind::DeepDive,
                target: Some("https://portal.stage4.test/api/admin/wipe".into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let hold2 = normalize_pending_chat_hold(PendingChatHold {
        id: "hold-s4-admin".into(),
        label: "portal.stage4.test/api/admin".into(),
        host: Some("portal.stage4.test".into()),
        path_pattern: "/api/admin".into(),
        reason: "Operator warned not to touch /api/admin".into(),
        msg_blake3: "msg_hash_stage4_admin".into(),
        msg_path_count: 1,
        is_broad_root_prefix: false,
        created_at_ms: 200_000,
        active: true,
    });
    let st_held2 = store
        .add_pending_chat_hold_from_chat(store.current_revision(), hold2)
        .unwrap()
        .expect("hold2 must be appended");
    assert_eq!(
        st_held2.intents["int-s4-confirm"].status,
        IntentStatus::HoldDeferred
    );

    let conf_res = client
        .post(format!(
            "{base}/api/cases/case-stage4/holds/hold-s4-admin/confirm"
        ))
        .bearer_auth(&token)
        .json(&json!({ "reason": "Operator confirmed destructive /api/admin ban" }))
        .send()
        .await
        .unwrap();
    assert_eq!(conf_res.status().as_u16(), 200);
    let conf_json: Value = conf_res.json().await.unwrap();
    assert_eq!(conf_json["confirmed_hold_id"], "hold-s4-admin");
    let st_after_conf = store.read_arc().unwrap();
    assert!(
        !st_after_conf
            .policy
            .pending_chat_holds
            .iter()
            .any(|h| h.active && h.id == "hold-s4-admin"),
        "confirmed hold must no longer remain active in pending_chat_holds"
    );
    assert!(
        st_after_conf
            .policy
            .denied_by("portal.stage4.test", "/api/admin/wipe")
            .is_some(),
        "confirming hold must install an active DenyRule covering /api/admin/wipe"
    );
    assert_eq!(
        st_after_conf.intents["int-s4-confirm"].status,
        IntentStatus::Pruned,
        "confirming hold must transition HoldDeferred intent to Pruned"
    );

    // 2. Seed 4 findings (`Candidate` with `Tier1ReplayedPendingReview`, `Verified`, `Signed`, `Rejected`)
    //    and test `verified_only` across Case JSON/MD/SARIF and Program JSON/MD reports!
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "Stage 4 HTTP evidence",
            br#"{"request":{"method":"GET","url":"https://portal.stage4.test/api/orders/1"},"response":{"status":200,"body":"ok"}}"#,
        )
        .unwrap();

    let make_spec = |path: &str| VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("https://portal.stage4.test{path}"),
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

    for (fid, title, path, sev) in [
        (
            "f-s4-cand",
            "Stage4 Candidate Pending Review",
            "/api/cand",
            SeverityCandidate::Medium,
        ),
        (
            "f-s4-ver",
            "Stage4 Verified IDOR",
            "/api/orders/1",
            SeverityCandidate::High,
        ),
        (
            "f-s4-signed",
            "Stage4 Signed Auth Bypass",
            "/api/auth/bypass",
            SeverityCandidate::Critical,
        ),
        (
            "f-s4-rej",
            "Stage4 Rejected False Positive",
            "/api/public/ping",
            SeverityCandidate::Low,
        ),
    ] {
        let spec = make_spec(path);
        store
            .propose_finding(
                ActorRole::Worker,
                "w1",
                Finding {
                    id: fid.into(),
                    title: title.into(),
                    class: FindingClass::WebApi,
                    severity_candidate: sev,
                    cwe: Some("CWE-639".into()),
                    target: format!("https://portal.stage4.test{path}"),
                    summary: format!("Summary for {fid}"),
                    impact: format!("Impact for {fid}"),
                    remediation: Some("Enforce authorization".into()),
                    hypothesis_id: None,
                    primitive_ids: BTreeSet::new(),
                    artifact_hashes: [art.hash.clone()].into(),
                    verification: spec,
                    status: FindingStatus::Candidate,
                    proposed_by: "w1".into(),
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

    // Attach `Tier1ReplayedPendingReview` receipt to `f-s4-cand` (remains `FindingStatus::Candidate`).
    let cand_hash = make_spec("/api/cand").canonical_hash();
    store
        .verify_finding(
            ActorRole::Verifier,
            "v1",
            VerificationReceipt {
                id: "vr-s4-cand-pending".into(),
                finding_id: "f-s4-cand".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(cand_hash),
                outcome: VerificationOutcome::Tier1ReplayedPendingReview,
                summary: "Tier-1 replayed; BlindJudge budget exhausted".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art.hash.clone()].into(),
                verified_at_ms: 10,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();

    // Verify `f-s4-ver` and `f-s4-signed`, sign `f-s4-signed`, and reject `f-s4-rej`.
    for (fid, path) in [
        ("f-s4-ver", "/api/orders/1"),
        ("f-s4-signed", "/api/auth/bypass"),
    ] {
        let h = make_spec(path).canonical_hash();
        store
            .verify_finding(
                ActorRole::Verifier,
                "v1",
                VerificationReceipt {
                    id: format!("vr-{fid}"),
                    finding_id: fid.into(),
                    verifier_id: "v1".into(),
                    verifier_model: None,
                    verification_hash: Some(h),
                    outcome: VerificationOutcome::Verified,
                    summary: "Independently verified".into(),
                    repair_hint: None,
                    assurance_level: None,
                    artifact_hashes: [art.hash.clone()].into(),
                    verified_at_ms: 20,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            )
            .unwrap();
    }
    store
        .sign_finding(
            store.current_revision(),
            "f-s4-signed",
            true,
            "Confirmed critical auth bypass",
        )
        .unwrap();
    store
        .sign_finding(
            store.current_revision(),
            "f-s4-rej",
            false,
            "Intended public health endpoint",
        )
        .unwrap();

    let st_seeded = store.read_arc().unwrap();
    assert_eq!(
        st_seeded.findings["f-s4-cand"].status,
        FindingStatus::Candidate
    );
    assert_eq!(
        st_seeded.findings["f-s4-ver"].status,
        FindingStatus::Verified
    );
    assert_eq!(
        st_seeded.findings["f-s4-signed"].status,
        FindingStatus::Signed
    );
    assert_eq!(
        st_seeded.findings["f-s4-rej"].status,
        FindingStatus::Rejected
    );

    // Default `verified_only=false` JSON report includes `Candidate`, `Verified`, and `Signed` (3 findings).
    let default_json: Value = client
        .get(format!("{base}/api/cases/case-stage4/report?format=json"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(default_json["verified_only"], false);
    let mut default_ids: Vec<String> = default_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap().to_string())
        .collect();
    default_ids.sort();
    assert_eq!(
        default_ids,
        vec!["f-s4-cand", "f-s4-signed", "f-s4-ver"],
        "default report must preserve Candidate + Verified + Signed"
    );

    // `verified_only=true` Case JSON report -> ONLY `Verified` and `Signed` (2 findings), even if `include_rejected=true`!
    let vo_json: Value = client
        .get(format!(
            "{base}/api/cases/case-stage4/report?format=json&verified_only=true&include_rejected=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(vo_json["verified_only"], true);
    assert_eq!(vo_json["rejected_included"], false);
    let mut vo_ids: Vec<String> = vo_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap().to_string())
        .collect();
    vo_ids.sort();
    assert_eq!(vo_ids, vec!["f-s4-signed", "f-s4-ver"]);

    // `verified_only=true` Case Markdown report -> ONLY `Verified` and `Signed` (stats show `2 findings`).
    let vo_md = client
        .get(format!(
            "{base}/api/cases/case-stage4/report?format=md&verified_only=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        vo_md.contains("2 findings"),
        "expected 2 findings in MD stats: {vo_md}"
    );
    assert!(vo_md.contains("f-s4-ver"));
    assert!(vo_md.contains("f-s4-signed"));
    assert!(!vo_md.contains("f-s4-cand"));
    assert!(!vo_md.contains("[CANDIDATE]"));
    assert!(!vo_md.contains("f-s4-rej"));
    assert!(!vo_md.contains("[REJECTED]"));

    // `verified_only=true` Case SARIF report -> ONLY `Verified` and `Signed` (2 results).
    let vo_sarif: Value = client
        .get(format!(
            "{base}/api/cases/case-stage4/report?format=sarif&verified_only=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut sarif_ids: Vec<String> = vo_sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["properties"]["finding_id"].as_str().unwrap().to_string())
        .collect();
    sarif_ids.sort();
    assert_eq!(sarif_ids, vec!["f-s4-signed", "f-s4-ver"]);

    // `verified_only=true` Program JSON report -> ONLY `Verified` and `Signed` (2 findings).
    let prog_vo_json: Value = client
        .get(format!(
            "{base}/api/programs/prog-stage4/report?format=json&verified_only=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prog_vo_json["verified_only"], true);
    assert_eq!(prog_vo_json["total_findings"], 2);
    let mut prog_ids: Vec<String> = prog_vo_json["cases"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap().to_string())
        .collect();
    prog_ids.sort();
    assert_eq!(prog_ids, vec!["f-s4-signed", "f-s4-ver"]);

    // `verified_only=true` Program Markdown report -> ONLY `Verified` and `Signed` (`Consolidated Findings (2)`).
    let prog_vo_md = client
        .get(format!(
            "{base}/api/programs/prog-stage4/report?format=md&verified_only=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        prog_vo_md.contains("## Consolidated Findings (2)"),
        "expected Consolidated Findings (2) in Program MD: {prog_vo_md}"
    );
    assert!(prog_vo_md.contains("f-s4-ver"));
    assert!(prog_vo_md.contains("f-s4-signed"));
    assert!(!prog_vo_md.contains("f-s4-cand"));
    assert!(!prog_vo_md.contains("[CANDIDATE]"));
    assert!(!prog_vo_md.contains("f-s4-rej"));
    assert!(!prog_vo_md.contains("[REJECTED]"));

    llm_srv.abort();
    server.abort();
}
