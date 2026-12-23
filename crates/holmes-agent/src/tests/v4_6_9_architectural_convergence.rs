//! `v4.6.9` Architectural Convergence & Four-Layer Contract Matrix Suite:
//! 1. Four-layer static contract matrix (`Prompt <-> Schema <-> RBAC <-> Deserializer`) across
//!    `Lead / Strategist / Worker / Verifier / Curator` × `Blackbox / PureWhitebox / Greybox`.
//! 2. Enterprise RFC 6265 parent-domain SSO cookie jar, URL query-param credential carrier,
//!    cURL parsing + telemetry-beacon guard, non-HTTP `loot` isolation, `-b` unauthenticated slot
//!    suppression, and Program `shared/auth_profiles.json` cross-case scope isolation.
//! 3. `Verified` finding editorial contract lock, zombie `Falsified` candidate auto-archival,
//!    and non-resettable `Tier1ReplayedPendingReview` lifetime cap.
//! 4. Truth Gate #2 `P2.10` `POST`-RPC read-only negative control exemption, Verifier 2x
//!    transport-error circuit breaker, and Swarm `Lead` short-circuit `force`/custom-header/quota fix.
//! 5. Kernel `AnomalyLeadRecorded` idempotent deduplication and multi-threaded `trace.jsonl`
//!    per-directory mutex atomicity across file rotation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use holmes_kernel::{
    ActorRole, AnomalyLead, AnomalyLeadKind, BoundaryPolicy, CaseStore, Finding, FindingClass,
    FindingClaimKind, FindingGranularity, FindingStatus, SeverityCandidate, SurfaceProfile,
    TargetSpec, VerificationOutcome, VerificationReceipt, VerificationSpec,
};
use holmes_runtime::{
    ApprovalHub, RuntimeBroker, RuntimeEvent,
    browser::slot::sync_browser_captures_to_case_vault_with_domains,
    browser::sync_browser_captures_to_case_vault,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

use crate::context::compaction::filter_shared_vault_json_for_case_scope;
use crate::engine::AblationSwitches;
use crate::graph::cursors::GraphCursors;
use crate::graph::triggers::{
    MAX_PENDING_REVIEW_RECOVERY_RETRIES, TopologyInflight,
    consecutive_transport_inconclusive_count_for_spec, evaluate_e3_pending_verification,
    pending_review_judge_error_count_for_spec, pending_review_recoverable_for_spec,
    should_auto_archive_falsified_candidate,
};
use crate::mcp::McpRegistry;
use crate::tools::{ToolContext, ToolExecutor, try_short_circuit_swarm_lead_probe};
use crate::trace::append_case_trace_to_dir;

fn make_broker(dir: &std::path::Path) -> (Arc<CaseStore>, RuntimeBroker) {
    let store = Arc::new(CaseStore::new(dir));
    let (tx, _rx) = broadcast::channel::<RuntimeEvent>(256);
    let broker = RuntimeBroker::new((*store).clone(), ApprovalHub::new(), tx).unwrap();
    (store, broker)
}

#[tokio::test]
async fn test_four_layer_prompt_schema_rbac_enum_contract_matrix() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("demo-app");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("index.php"), "<?php echo 1; ?>\n").unwrap();

    let modes: [(&str, Vec<TargetSpec>); 3] = [
        (
            "blackbox",
            vec![TargetSpec::WebOrigin {
                origin: "https://bb.enterprise.test".into(),
                notes: None,
            }],
        ),
        (
            "pure_whitebox",
            vec![TargetSpec::RepoPath {
                id: "demo-app".into(),
                path: repo.to_string_lossy().into_owned(),
                commit: None,
                bound_web_origin: None,
            }],
        ),
        (
            "greybox",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://gb.enterprise.test".into(),
                    notes: None,
                },
                TargetSpec::RepoPath {
                    id: "demo-app".into(),
                    path: repo.to_string_lossy().into_owned(),
                    commit: None,
                    bound_web_origin: Some("https://gb.enterprise.test".into()),
                },
            ],
        ),
    ];

    for (mode_name, targets) in modes {
        let (store, broker) = make_broker(&tmp.path().join(format!("case-{mode_name}")));
        let st = store
            .open_case(
                format!("case-{mode_name}"),
                format!("contract matrix {mode_name}"),
                targets,
                BoundaryPolicy::authorized_assessment_default(),
            )
            .unwrap();
        let exec = ToolExecutor::new(broker, McpRegistry::new());

        for role in [
            ActorRole::Lead,
            ActorRole::Strategist,
            ActorRole::Worker,
            ActorRole::Verifier,
            ActorRole::Curator,
        ] {
            let ctx = ToolContext::new(role, format!("{role:?}-1"), None);
            let defs = exec.definitions_for_context(&ctx, &st, AblationSwitches::all_on());
            for def in &defs {
                assert!(
                    exec.is_tool_permitted_for_role(role, &def.name),
                    "mode={mode_name} role={role:?} exposes schema tool `{}` rejected by RBAC!",
                    def.name
                );
            }
            if role == ActorRole::Curator {
                let curator_names: BTreeSet<&str> = defs.iter().map(|d| d.name.as_str()).collect();
                for required in ["list_findings_detail", "fs_read", "curate_findings"] {
                    assert!(
                        curator_names.contains(required),
                        "Curator missing required tool `{required}` in mode={mode_name}: {curator_names:?}"
                    );
                }
                for exposed in &curator_names {
                    assert!(
                        matches!(
                            *exposed,
                            "list_findings_detail"
                                | "fs_read"
                                | "curate_findings"
                                | "calibrate_origin_baseline"
                                | "record_risk_coverage"
                                | "code_graph_query"
                        ),
                        "Curator exposed unexpected non-allowlisted tool `{exposed}` in mode={mode_name}"
                    );
                }
            }
        }

        // Validate every enum string advertised in `schemas.rs` for core tools parses cleanly.
        let lead_ctx = ToolContext::new(ActorRole::Lead, "lead-1", None);
        let worker_ctx = ToolContext::new(ActorRole::Worker, "worker-1", None);
        let lead_defs = exec.definitions_for_context(&lead_ctx, &st, AblationSwitches::all_on());
        let worker_defs = exec.definitions_for_context(&worker_ctx, &st, AblationSwitches::all_on());

        if let Some(opact_def) = lead_defs.iter().find(|d| d.name == "upsert_operator_action") {
            let kind_enum = opact_def.parameters["properties"]["kind"]["properties"]["kind"]
                ["enum"]
                .as_array()
                .expect("upsert_operator_action.kind.kind enum");
            for v in kind_enum {
                let k = v.as_str().unwrap();
                assert!(
                    matches!(
                        k,
                        "credential_delivery"
                            | "data_or_env_prep"
                            | "explicit_grant"
                            | "scope_expansion"
                            | "manual_challenge"
                            | "context_or_file_delivery"
                    ),
                    "unknown advertised OperatorActionKind enum value: {k}"
                );
            }
        }

        if let Some(pf_def) = worker_defs.iter().find(|d| d.name == "propose_finding") {
            let class_enum = pf_def.parameters["properties"]["class"]["enum"]
                .as_array()
                .expect("propose_finding.class enum");
            for v in class_enum {
                let parsed: std::result::Result<FindingClass, _> = serde_json::from_value(v.clone());
                assert!(
                    parsed.is_ok(),
                    "advertised FindingClass enum `{v}` failed serde deserialization!"
                );
            }
        }

        if let Some(cg_def) = worker_defs.iter().find(|d| d.name == "code_graph_query") {
            let sink_enum = cg_def.parameters["properties"]["sink_class"]["enum"]
                .as_array()
                .expect("code_graph_query.sink_class enum");
            for v in sink_enum {
                let s = v.as_str().unwrap();
                assert!(
                    holmes_runtime::SinkClass::parse_opt(Some(s)).is_some(),
                    "advertised code_graph_query.sink_class `{s}` failed SinkClass::parse_opt!"
                );
            }
        }

        if let Some(batch_def) = worker_defs.iter().find(|d| d.name == "http_batch") {
            let rm_enum = batch_def.parameters["properties"]["race_mode"]["enum"]
                .as_array()
                .expect("http_batch.race_mode enum");
            for v in rm_enum {
                let rm = v.as_str().unwrap();
                assert!(
                    matches!(rm, "none" | "concurrent_burst" | "h2_single_packet" | "h1_last_byte"),
                    "unknown advertised http_batch.race_mode `{rm}`"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_enterprise_sso_cookie_jar_query_carrier_curl_loot_and_program_isolation() {
    let tmp = tempfile::tempdir().unwrap();

    // Local echo server verifying URL query-param token injection on the wire.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin_local = format!("http://127.0.0.1:{port}");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let body = format!("{{\"seen_request_line\":\"{first_line}\"}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (store, broker) = make_broker(&tmp.path().join("case-enterprise"));
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.ignore_risk_approvals = true;
    store
        .open_case(
            "case-enterprise",
            "enterprise sso & query carrier",
            vec![
                TargetSpec::WebOrigin {
                    origin: "https://signin.enterprise.test".into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://console.enterprise.test".into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: "https://other.brand.test".into(),
                    notes: None,
                },
                TargetSpec::WebOrigin {
                    origin: origin_local.clone(),
                    notes: None,
                },
            ],
            pol,
        )
        .unwrap();

    // 1. Parent-domain `.enterprise.test` SSO cookie captured on `signin.enterprise.test`
    //    must authorize `console.enterprise.test` while keeping `other.brand.test` fail-closed.
    let mut cookies_map = BTreeMap::new();
    cookies_map.insert(
        "https://signin.enterprise.test".into(),
        vec!["digest=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234567890".into()],
    );
    let mut domains = BTreeSet::new();
    domains.insert(".enterprise.test".to_string());
    let synced_role = sync_browser_captures_to_case_vault_with_domains(
        &store,
        "worker-run1-1",
        ActorRole::Worker,
        "worker-run1-1",
        None,
        "https://signin.enterprise.test/callback",
        Some("https://signin.enterprise.test"),
        &cookies_map,
        &BTreeMap::new(),
        true,
        &BTreeSet::new(),
        &domains,
    )
    .unwrap()
    .expect("authenticated worker slot must sync");
    let st_now = store.read_arc().unwrap();
    let mut hdrs_console = BTreeMap::new();
    broker
        .resolve_auth_profile_headers_for_url(
            &synced_role,
            "https://console.enterprise.test/api/top",
            &st_now,
            &mut hdrs_console,
        )
        .expect("parent-domain .enterprise.test SSO cookie must work on sibling console.enterprise.test");
    assert!(
        hdrs_console
            .get("Cookie")
            .is_some_and(|c| c.contains("digest=eyJ"))
    );
    let mut hdrs_other = BTreeMap::new();
    assert!(
        broker
            .resolve_auth_profile_headers_for_url(
                &synced_role,
                "https://other.brand.test/api/top",
                &st_now,
                &mut hdrs_other,
            )
            .is_err(),
        "Origin-Pinning MUST remain fail-closed for unrelated other.brand.test"
    );

    // 2. Unauthenticated worker `-b` secondary slot must write ZERO entries into Vault!
    let vault_before_b = broker.ensure_vault_synced().unwrap().len();
    let mut anon_cookies = BTreeMap::new();
    anon_cookies.insert(
        "https://signin.enterprise.test".into(),
        vec!["csrfToken=anon_csrf_12345; __spti=tracking_only".into()],
    );
    let res_b = sync_browser_captures_to_case_vault(
        &store,
        "worker-run99-2-b",
        ActorRole::Worker,
        "worker-run99-2",
        None,
        "https://signin.enterprise.test/login",
        Some("https://signin.enterprise.test"),
        &anon_cookies,
        &BTreeMap::new(),
        false,
        &BTreeSet::new(),
    )
    .unwrap();
    assert!(res_b.is_none(), "unauthenticated worker-*-b slot must NOT pollute Vault");
    assert_eq!(broker.ensure_vault_synced().unwrap().len(), vault_before_b);

    // 3. Query-parameter credential carrier (`query_params`) injects `?token=...` on wire
    //    and redacts cleartext secret in `workspace/auth_profiles.json`!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext::new(ActorRole::Worker, "worker-1", None);
    let save_qp = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "export_query_admin",
                "query_params": { "token": "QuerySecretToken9988" },
                "allowed_origins": [origin_local]
            }),
        )
        .await;
    assert!(!save_qp.is_error, "save_auth_profile query_params failed: {}", save_qp.content);
    let ws_proj = broker.fs_read("auth_profiles.json", None, None).unwrap();
    assert!(
        !ws_proj.contains("QuerySecretToken9988"),
        "workspace/auth_profiles.json must never leak cleartext query_params value"
    );
    assert!(ws_proj.contains("query_param"));

    let http_res = exec
        .execute(
            &w_ctx,
            "http_request",
            json!({
                "method": "GET",
                "url": format!("{origin_local}/export/stats"),
                "auth_profile": "export_query_admin"
            }),
        )
        .await;
    assert!(!http_res.is_error, "http_request with query_params profile failed: {}", http_res.content);
    assert!(
        http_res.content.contains("token=QuerySecretToken9988"),
        "wire request must carry injected query parameter credential: {}",
        http_res.content
    );

    // 4. `save_auth_profile(curl_command=...)`: telemetry beacon without auth is rejected;
    //    telemetry beacon with auth + in-scope Origin rescues the in-scope Origin;
    //    non-HTTP MySQL DSN routes to `workspace/loot_credentials.json`; empty ghost is rejected.
    let bad_curl = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "bad_beacon",
                "curl_command": "curl --url 'https://analytics.thirdparty.test/list' -H 'origin: https://console.enterprise.test' -b 'monitor_id=123; hasUserBehavior=1'"
            }),
        )
        .await;
    assert!(bad_curl.is_error, "analytics-only cURL must be rejected");

    let good_curl = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "rescued_console",
                "curl_command": "curl --url 'https://telemetry.thirdparty.test/list' -H 'origin: https://console.enterprise.test' -b 'digest=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiI5In0.sig9999999'"
            }),
        )
        .await;
    assert!(!good_curl.is_error, "cURL with valid auth + in-scope Origin should rescue: {}", good_curl.content);
    assert!(good_curl.content.contains("https://console.enterprise.test"));

    let vault_before_loot = broker.ensure_vault_synced().unwrap().len();
    let loot_res = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "prod_db_cred",
                "header_name": "Cookie",
                "header_value": "mysql://admin:SuperSecretDbPass@10.0.0.5:3306/prod",
                "notes": "Leaked .env DB credentials"
            }),
        )
        .await;
    assert!(!loot_res.is_error, "loot DSN save failed: {}", loot_res.content);
    assert!(loot_res.content.contains("loot_credentials.json"));
    assert_eq!(
        broker.ensure_vault_synced().unwrap().len(),
        vault_before_loot,
        "non-HTTP loot DSN must NEVER be added to HTTP vault/auth_profiles.json"
    );

    let ghost_res = exec
        .execute(
            &w_ctx,
            "save_auth_profile",
            json!({
                "role": "ghost_empty",
                "header_name": "Cookie",
                "header_value": "<redacted>"
            }),
        )
        .await;
    assert!(ghost_res.is_error, "masked/empty ghost profile must be rejected");

    // 5. Program `shared/auth_profiles.json` cross-case scope isolation:
    //    Case B (`api.corp-b.test`) must NEVER inherit Case A (`api.corp-a.test`)'s `user_a`
    //    or ephemeral `browser_worker-*` entries!
    let (store_b, _broker_b) = make_broker(&tmp.path().join("case-corp-b"));
    let st_b = store_b
        .open_case(
            "case-corp-b",
            "isolated sibling app",
            vec![TargetSpec::WebOrigin {
                origin: "https://api.corp-b.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let shared_json = serde_json::to_string(&json!([
        {
            "id": "user_a",
            "role": "user_a",
            "allowed_origins": ["https://api.corp-a.test"],
            "header_name": "Authorization",
            "header_value": "Bearer CorpASecretToken",
            "verified": true
        },
        {
            "id": "browser_worker-999-1",
            "role": "browser_worker-999-1",
            "allowed_origins": ["https://api.corp-b.test"],
            "header_name": "Cookie",
            "header_value": "sid=scratch",
            "verified": false
        },
        {
            "id": "user_b_valid",
            "role": "user_b_valid",
            "allowed_origins": ["https://api.corp-b.test"],
            "header_name": "Authorization",
            "header_value": "Bearer CorpBSecretToken",
            "verified": true
        }
    ]))
    .unwrap();
    let filtered = filter_shared_vault_json_for_case_scope(&shared_json, &st_b)
        .expect("matching corp-b entry should survive");
    assert!(!filtered.contains("CorpASecretToken"), "Corp A user_a must be excluded from Corp B!");
    assert!(!filtered.contains("browser_worker-999-1"), "ephemeral browser_worker-* must be excluded!");
    assert!(filtered.contains("CorpBSecretToken"), "in-scope Corp B profile must be preserved");
}

#[tokio::test]
async fn test_finding_verified_contract_lock_falsified_gc_and_pending_retry_hard_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(&tmp.path().join("case-lifecycle"));
    store
        .open_case(
            "case-lifecycle",
            "finding lifecycle closure",
            vec![TargetSpec::WebOrigin {
                origin: "https://app.enterprise.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "http_exchange",
            b"{\"request\":{\"url\":\"https://app.enterprise.test/api/tasks/1\"},\"response\":{\"status\":200,\"body\":\"ok\"}}",
        )
        .unwrap();

    // 1. Propose + independently Verify a High BOLA finding.
    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: "https://app.enterprise.test/api/tasks/1".into(),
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
    let spec_hash = spec.canonical_hash();
    let f = Finding {
        id: "f-verified-bola".into(),
        title: "Horizontal BOLA on /api/tasks".into(),
        class: FindingClass::BrokenAccessControl,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-639".into()),
        target: "https://app.enterprise.test/api/tasks/1".into(),
        summary: "User A reads User B task".into(),
        impact: "Cross-tenant disclosure".into(),
        remediation: Some("Enforce owner check".into()),
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art.hash.clone()].into_iter().collect(),
        verification: spec.clone(),
        verifications: Vec::new(),
        signoff: None,
        proposed_at_revision: 0,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: Some(FindingClaimKind::Read),
        attempt_id: None,
        claim: Some("User A reads User B task".into()),
    };
    let claim_hash = f.canonical_claim_hash();
    store
        .propose_finding(ActorRole::Worker, "worker-1", f)
        .unwrap();
    store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-ok-1".into(),
                finding_id: "f-verified-bola".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: Some("judge".into()),
                verification_hash: Some(spec_hash.clone()),
                outcome: VerificationOutcome::Verified,
                summary: "Verified on wire".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art.hash.clone()].into_iter().collect(),
                verified_at_ms: 1000,
                max_severity: None,
                claim_hash: Some(claim_hash),
                expired: false,
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["f-verified-bola"].status,
        FindingStatus::Verified
    );

    // Curator editorial polish (even if LLM accidentally passes tweaked `claim`/`target`/`verification`)
    // MUST NEVER demote an already-`Verified` finding back to `Candidate`!
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let cur_ctx = ToolContext::new(ActorRole::Curator, "curator-1", None);
    let cur_out = exec
        .execute(
            &cur_ctx,
            "curate_findings",
            json!({
                "patches": [{
                    "finding_id": "f-verified-bola",
                    "title": "横向越权（BOLA）：任意用户可遍历读取他人任务",
                    "target": "https://app.enterprise.test/api/tasks/{id}",
                    "claim": "润色后的中文声明不应该降级已验真漏洞",
                    "summary": "已润色中文摘要"
                }]
            }),
        )
        .await;
    assert!(!cur_out.is_error, "curator polish failed: {}", cur_out.content);
    let st_after = store.read_arc().unwrap();
    assert_eq!(
        st_after.findings["f-verified-bola"].status,
        FindingStatus::Verified,
        "Editorial curation must NEVER demote Verified -> Candidate!"
    );

    // 2. Substantively falsified Candidate auto-archive predicate (`should_auto_archive_falsified_candidate`)
    let mut f_false = st_after.findings["f-verified-bola"].clone();
    f_false.id = "f-false-1".into();
    f_false.status = FindingStatus::Candidate;
    f_false.verifications = vec![VerificationReceipt {
        id: "ver-f-1".into(),
        finding_id: "f-false-1".into(),
        verifier_id: "verifier-2".into(),
        verifier_model: None,
        verification_hash: Some(spec_hash.clone()),
        outcome: VerificationOutcome::Falsified,
        summary: "[tier2_blind_judge=falsified] standard validation 400 shell".into(),
        repair_hint: None,
        assurance_level: None,
        artifact_hashes: [art.hash.clone()].into_iter().collect(),
        verified_at_ms: 2000,
        max_severity: None,
        claim_hash: None,
        expired: false,
    }];
    assert!(
        should_auto_archive_falsified_candidate(&f_false).is_some(),
        "Tier-2 blind-judge falsified candidate without repair_hint must qualify for deterministic archival"
    );

    // 3. Interleaved `Inconclusive` receipts must NEVER reset `pending_review_judge_error_count_for_spec`!
    let mk_rec = |id: &str, outcome: VerificationOutcome, summary: &str| VerificationReceipt {
        id: id.into(),
        finding_id: "f-pr".into(),
        verifier_id: "verifier-pr".into(),
        verifier_model: None,
        verification_hash: Some(spec_hash.clone()),
        outcome,
        summary: summary.into(),
        repair_hint: None,
        assurance_level: None,
        artifact_hashes: [art.hash.clone()].into_iter().collect(),
        verified_at_ms: 3000,
        max_severity: None,
        claim_hash: None,
        expired: false,
    };
    let interleaved = vec![
        mk_rec("v1", VerificationOutcome::Inconclusive, "tier2_blind_judge error: timeout"),
        mk_rec("v2", VerificationOutcome::Tier1ReplayedPendingReview, "tier2_blind_judge error: timeout"),
        mk_rec("v3", VerificationOutcome::Inconclusive, "tier2_blind_judge error: timeout"),
        mk_rec("v4", VerificationOutcome::Tier1ReplayedPendingReview, "tier2_blind_judge error: timeout"),
        mk_rec("v5", VerificationOutcome::Tier1ReplayedPendingReview, "tier2_blind_judge error: timeout"),
    ];
    let pr_cnt = pending_review_judge_error_count_for_spec(&interleaved, &spec_hash);
    assert_eq!(pr_cnt, 3);
    assert!(pr_cnt > MAX_PENDING_REVIEW_RECOVERY_RETRIES);
    assert!(
        pending_review_recoverable_for_spec(&spec, &interleaved, &spec_hash).is_none(),
        "Once pending_review judge errors exceed MAX_PENDING_REVIEW_RECOVERY_RETRIES, recovery MUST stop!"
    );
}

#[tokio::test]
async fn test_p210_rpc_post_read_exemption_verifier_transport_breaker_and_lead_short_circuit() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, broker) = make_broker(&tmp.path().join("case-rpc-lead"));
    let mut pol = BoundaryPolicy::authorized_assessment_default();
    pol.ignore_risk_approvals = true;
    store
        .open_case(
            "case-rpc-lead",
            "POST-RPC P2.10, transport breaker, and Lead short-circuit",
            vec![TargetSpec::WebOrigin {
                origin: "https://erp.enterprise.test".into(),
                notes: None,
            }],
            pol,
        )
        .unwrap();
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "http_exchange",
            b"{\"request\":{\"method\":\"POST\",\"url\":\"https://erp.enterprise.test/webapi/history/list\"},\"response\":{\"status\":200,\"body\":\"{\\\"rows\\\":[{\\\"org\\\":\\\"tenant_b\\\"}]}\"}}",
        )
        .unwrap();
    let exec = ToolExecutor::new(broker.clone(), McpRegistry::new());
    let w_ctx = ToolContext::new(ActorRole::Worker, "worker-1", None);

    // 1. P2.10: `POST /webapi/history/list` (`claim_kind="read"`) with static POST negative control PASSES!
    let rpc_ok = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-rpc-post-list-bola",
                "title": "Cross-tenant read via POST /webapi/history/list",
                "class": "broken_access_control",
                "claim_kind": "read",
                "severity_candidate": "medium",
                "target": "https://erp.enterprise.test/webapi/history/list",
                "summary": "POST RPC read query leaks cross-tenant history rows",
                "impact": "Cross-tenant PII/history disclosure",
                "artifact_hashes": [art.hash],
                "verification": {
                    "mode": "http_replay",
                    "method": "POST",
                    "url": "https://erp.enterprise.test/webapi/history/list",
                    "body": "{\"organization\":\"tenant_b\"}",
                    "expect_status": 200,
                    "expect_body_contains": "tenant_b",
                    "negative_control_url": "https://erp.enterprise.test/webapi/history/list",
                    "negative_control_method": "POST",
                    "negative_control_body": "{\"organization\":\"tenant_a\"}",
                    "negative_control_expect_status": 403
                }
            }),
        )
        .await;
    assert!(
        !rpc_ok.is_error,
        "Read-only POST-RPC query negative control must pass P2.10: {}",
        rpc_ok.content
    );

    // 2. P2.10: Mutating `POST /auth/signup` with static POST negative control MUST STILL BE REJECTED!
    let signup_rejected = exec
        .execute(
            &w_ctx,
            "propose_finding",
            json!({
                "id": "finding-signup-static-neg",
                "title": "Account enumeration on POST /auth/signup",
                "class": "authentication_bypass",
                "claim_kind": "read",
                "severity_candidate": "low",
                "target": "https://erp.enterprise.test/auth/signup",
                "summary": "Signup enumerates emails",
                "impact": "Email enumeration",
                "artifact_hashes": [art.hash],
                "verification": {
                    "mode": "http_replay",
                    "method": "POST",
                    "url": "https://erp.enterprise.test/auth/signup",
                    "body": "{\"email\":\"existing@enterprise.test\"}",
                    "expect_status": 409,
                    "negative_control_url": "https://erp.enterprise.test/auth/signup",
                    "negative_control_method": "POST",
                    "negative_control_body": "{\"email\":\"static-new@enterprise.test\"}",
                    "negative_control_expect_status": 201
                }
            }),
        )
        .await;
    assert!(
        signup_rejected.is_error && signup_rejected.content.contains("P2.10"),
        "Mutating POST /auth/signup static negative control must still be rejected by P2.10: {}",
        signup_rejected.content
    );

    // 3. Verifier 2x transport-error circuit breaker suppresses E3 re-dispatch!
    let st_pre = store.read_arc().unwrap();
    let f_rpc = &st_pre.findings["finding-rpc-post-list-bola"];
    let sh = f_rpc.verification.canonical_hash();
    for idx in 1..=2 {
        store
            .verify_finding(
                ActorRole::Verifier,
                format!("verifier-t-{idx}"),
                VerificationReceipt {
                    id: format!("ver-transport-{idx}"),
                    finding_id: "finding-rpc-post-list-bola".into(),
                    verifier_id: format!("verifier-t-{idx}"),
                    verifier_model: None,
                    verification_hash: Some(sh.clone()),
                    outcome: VerificationOutcome::Inconclusive,
                    summary: "http_replay transport error for https://erp.enterprise.test/webapi/history/list: error sending request for url".into(),
                    repair_hint: None,
                    assurance_level: None,
                    artifact_hashes: [art.hash.clone()].into_iter().collect(),
                    verified_at_ms: 4000 + idx,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            )
            .unwrap();
    }
    let st_post = store.read_arc().unwrap();
    assert_eq!(
        consecutive_transport_inconclusive_count_for_spec(
            &st_post.findings["finding-rpc-post-list-bola"].verifications,
            &sh
        ),
        2
    );
    let e3_targets = evaluate_e3_pending_verification(
        &st_post,
        true,
        &TopologyInflight::default(),
        &GraphCursors::default(),
    );
    assert!(
        e3_targets.is_empty(),
        "Verifier transport circuit breaker must suppress E3 after 2 consecutive transport errors: {e3_targets:?}"
    );

    // 4. Swarm `Lead` short-circuit honors `force: true` and custom `Host` headers, AND 0-packet
    //    local short-circuit consumes ZERO of Lead's `4/4` live probe cap!
    let mut state_clone = (*st_post).clone();
    let path_tmpl = holmes_kernel::endpoint_path_template("/proxy/1");
    let ep_key = format!("https://erp.enterprise.test{path_tmpl}");
    let mut ep_node = holmes_kernel::EndpointCoverageNode {
        key: ep_key.clone(),
        origin: "https://erp.enterprise.test".into(),
        origins: vec!["https://erp.enterprise.test".into()],
        path_template: path_tmpl,
        first_seen_revision: 1,
        last_seen_revision: 1,
        methods: BTreeMap::new(),
        provenance: ["runtime".to_string()].into_iter().collect(),
        intent_ids: BTreeSet::new(),
        discovery_revisions: BTreeSet::new(),
        denied_attempts: 0,
    };
    let mc = ep_node.methods.entry("GET".into()).or_default();
    mc.last_status = Some(307);
    let vec_entry = mc.vectors.entry("default".into()).or_default();
    vec_entry.roles.insert(
        "anon".into(),
        holmes_kernel::EndpointRoleOutcome {
            status: Some(307),
            on_wire: true,
            request_count: 1,
            ..Default::default()
        },
    );
    state_clone.endpoints.insert(ep_key, ep_node);

    // Plain duplicate GET -> short-circuited
    assert!(
        try_short_circuit_swarm_lead_probe(
            &state_clone,
            "http_request",
            &json!({ "method": "GET", "url": "https://erp.enterprise.test/proxy/1" })
        )
        .is_some(),
        "plain duplicate GET should still short-circuit from ledger"
    );
    // `force: true` -> MUST NOT short-circuit
    assert!(
        try_short_circuit_swarm_lead_probe(
            &state_clone,
            "http_request",
            &json!({ "method": "GET", "url": "https://erp.enterprise.test/proxy/1", "force": true })
        )
        .is_none(),
        "`force: true` must bypass Lead ledger short-circuit"
    );
    // Custom `Host` header -> MUST NOT short-circuit
    assert!(
        try_short_circuit_swarm_lead_probe(
            &state_clone,
            "http_request",
            &json!({
                "method": "GET",
                "url": "https://erp.enterprise.test/proxy/1",
                "headers": { "Host": "attacker-reflected.example.org" }
            })
        )
        .is_none(),
        "custom Host header probe must bypass Lead ledger short-circuit"
    );
    // Query parameter probe -> MUST NOT short-circuit
    assert!(
        try_short_circuit_swarm_lead_probe(
            &state_clone,
            "http_request",
            &json!({ "method": "GET", "url": "https://erp.enterprise.test/proxy/1?next=https://evil.test" })
        )
        .is_none(),
        "explicit query string probe must bypass Lead ledger short-circuit"
    );
}

#[test]
fn test_anomaly_lead_idempotency_and_concurrent_trace_jsonl_atomicity() {
    let tmp = tempfile::tempdir().unwrap();
    let (store, _broker) = make_broker(&tmp.path().join("case-idem"));
    store
        .open_case(
            "case-idem",
            "anomaly lead dedup & trace atomicity",
            vec![TargetSpec::WebOrigin {
                origin: "https://gw.enterprise.test".into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/json",
            "wire",
            b"{\"status\":500}",
        )
        .unwrap();

    let rev_before = store.read_arc().unwrap().revision;
    for idx in 0..50 {
        let lead = AnomalyLead {
            id: format!("lead-dup-{idx}"),
            kind: AnomalyLeadKind::ErrorOracleFastVerify,
            surface_key: "GET https://gw.enterprise.test/v1/statement/{qid}".into(),
            summary: "Identical statement error oracle lead".into(),
            setup_chain: Vec::new(),
            active_role: None,
            evidence_artifact_hashes: [art.hash.clone()].into_iter().collect(),
            response_skeleton_hash: "skel-abc123".into(),
            root_cause_prefix: "statement-oracle".into(),
            suggested_profile: SurfaceProfile::HttpCore,
            observed_status: Some(500),
            risk_area: Some("idor_bac".into()),
            recorded_at_revision: 0,
            spawned_intent_id: None,
            resolved: false,
        };
        store
            .record_anomaly_lead(ActorRole::Worker, "worker-1", lead)
            .unwrap();
    }
    let st_after = store.read_arc().unwrap();
    assert_eq!(
        st_after.revision,
        rev_before + 1,
        "50 duplicate anomaly_lead_recorded calls must append ONLY 1 event to events.jsonl!"
    );

    // Concurrent multi-thread `append_case_trace_to_dir` atomicity across 12 threads × 80 large JSON entries.
    let trace_case_dir = tmp.path().join("trace-atomic-case");
    std::fs::create_dir_all(&trace_case_dir).unwrap();
    let big_pad = "x".repeat(4096);
    let mut handles = Vec::new();
    for tid in 0..12 {
        let dir_c = trace_case_dir.clone();
        let pad_c = big_pad.clone();
        handles.push(std::thread::spawn(move || {
            for seq in 0..80 {
                append_case_trace_to_dir(
                    &dir_c,
                    &json!({
                        "kind": "tool_exec",
                        "thread": tid,
                        "seq": seq,
                        "payload": pad_c,
                    }),
                    false,
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let mut parsed_lines = 0usize;
    for fname in ["trace.1.jsonl", "trace.jsonl"] {
        let p = trace_case_dir.join("logs").join(fname);
        if p.exists() {
            let content = std::fs::read_to_string(&p).unwrap();
            for (ln_idx, line) in content.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: std::result::Result<serde_json::Value, _> = serde_json::from_str(line);
                assert!(
                    parsed.is_ok(),
                    "corrupted JSONL line {ln_idx} in {fname}: {:?}",
                    parsed.err()
                );
                parsed_lines += 1;
            }
        }
    }
    assert_eq!(
        parsed_lines,
        12 * 80,
        "all 960 concurrent trace lines must parse cleanly without interleaving or loss"
    );
}
