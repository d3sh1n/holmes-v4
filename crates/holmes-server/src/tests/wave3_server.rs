//! Wave 3 `holmes-server` Verification Suite:
//! - `PersistentOobDaemon` bootstrap under `<root>/platform/oob` (`require_exact_port: false`) + broker wiring
//! - `origin_session_peers`, `allow_http_race`, and `accept_pending_async_oob_risk` preservation across partial `PATCH /policy` and `/scope/isolate` peer pruning
//! - `PendingAsyncOob` separation from `Verified/Signed` and `Falsified` report sections + greybox static candidate counts
//! - `sign_finding` `"signed"` `ExperienceTelemetry` + `GET /api/evolution/experience-telemetry`

use std::collections::{BTreeMap, BTreeSet};

use holmes_kernel::{
    ActorRole, Attempt, AttemptStatus, EndpointObservation, EndpointSignal, Event, Finding,
    FindingClaimKind, FindingClass, FindingGranularity, FindingStatus, Intent, IntentKind,
    IntentStatus, SeverityCandidate, VerificationOutcome, VerificationReceipt, VerificationSpec,
    unix_millis,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::{AppState, build_router};

#[tokio::test]
async fn wave3_server_policy_preservation_isolate_peer_pruning_oob_report_separation_and_experience_telemetry()
 {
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

    // 1. Create a Case with two WebOrigins (`https://app.wave3.test` and `https://api.wave3.test`) + an out-of-focus third origin `https://legacy.wave3.test`.
    let create_res = client
        .post(format!("{base}/api/cases"))
        .bearer_auth(&token)
        .json(&json!({
            "case_id": "case-wave3-srv",
            "objective": "Wave 3 server policy, OOB report, and telemetry verification",
            "targets": [
                { "kind": "web_origin", "origin": "https://app.wave3.test" },
                { "kind": "web_origin", "origin": "https://api.wave3.test" },
                { "kind": "web_origin", "origin": "https://legacy.wave3.test" }
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status().as_u16(), 201);

    let broker = state.ensure_live_broker("case-wave3-srv").await.unwrap();
    assert!(
        broker.oob_daemon().is_some(),
        "AppState::ensure_live_broker must attach PersistentOobDaemon"
    );
    assert!(
        temp.path().join("platform/oob/listener.json").is_file(),
        "PersistentOobDaemon must persist listener.json under <root>/platform/oob"
    );

    // 2. Configure `origin_session_peers`, `allow_http_race: true`, and `accept_pending_async_oob_risk: true`.
    let snap0: Value = client
        .get(format!("{base}/api/cases/case-wave3-srv"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rev0 = snap0["overview"]["revision"].as_u64().unwrap();
    let mut full_pol = snap0["state"]["policy"].clone();
    full_pol["allow_http_race"] = json!(true);
    full_pol["accept_pending_async_oob_risk"] = json!(true);
    full_pol["origin_session_peers"] = json!({
        "https://app.wave3.test": ["https://api.wave3.test", "https://legacy.wave3.test"],
        "https://legacy.wave3.test": ["https://app.wave3.test"]
    });

    let patch_full = client
        .patch(format!("{base}/api/cases/case-wave3-srv/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "expected_revision": rev0,
            "policy": full_pol,
            "reason": "Enable Wave 3 race, async OOB risk, and session peers"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_full.status().as_u16(), 200);

    // 3. Send a partial `PATCH /api/cases/{id}/policy` OMITTING `origin_session_peers`, `allow_http_race`, and `accept_pending_async_oob_risk`!
    let partial_patch = client
        .patch(format!("{base}/api/cases/case-wave3-srv/policy"))
        .bearer_auth(&token)
        .json(&json!({
            "policy": {
                "max_concurrent_workers": 6,
                "rate_limit_ms": 25
            },
            "reason": "Partial policy update adjusting workers and rate limit"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(partial_patch.status().as_u16(), 200);

    let st_after_partial = broker.store().read_arc().unwrap();
    assert!(
        st_after_partial.policy.allow_http_race,
        "partial PATCH /policy must preserve allow_http_race = true"
    );
    assert!(
        st_after_partial.policy.accept_pending_async_oob_risk,
        "partial PATCH /policy must preserve accept_pending_async_oob_risk = true"
    );
    assert_eq!(st_after_partial.policy.origin_session_peers.len(), 2);

    // 4. Call `POST /api/cases/{id}/scope/isolate` retaining ONLY `app.wave3.test` and `api.wave3.test`
    //    (retracting `legacy.wave3.test`), and verify out-of-focus `legacy.wave3.test` is pruned from
    //    `origin_session_peers` while `allow_http_race` & `accept_pending_async_oob_risk` remain `true`!
    let retained: Vec<String> = st_after_partial
        .targets
        .keys()
        .filter(|k| !k.contains("legacy.wave3.test"))
        .cloned()
        .collect();
    assert_eq!(retained.len(), 2);
    let iso_res = client
        .post(format!("{base}/api/cases/case-wave3-srv/scope/isolate"))
        .bearer_auth(&token)
        .json(&json!({
            "isolate_case_scope": true,
            "retract_to_focus_targets": true,
            "retain_target_keys": retained,
            "reason": "Retract legacy origin out of isolated scope"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(iso_res.status().as_u16(), 200);

    let st_after_iso = broker.store().read_arc().unwrap();
    assert!(st_after_iso.policy.allow_http_race);
    assert!(st_after_iso.policy.accept_pending_async_oob_risk);
    assert!(
        !st_after_iso
            .policy
            .origin_session_peers
            .contains_key("https://legacy.wave3.test"),
        "retracted origin key must be pruned from origin_session_peers"
    );
    assert_eq!(
        st_after_iso
            .policy
            .origin_session_peers
            .get("https://app.wave3.test"),
        Some(&BTreeSet::from(["https://api.wave3.test".to_string()])),
        "retracted peer origin must be pruned while in-focus peer remains intact"
    );

    // 5. Record a `greybox_sourcemap` static candidate, start a Worker `Attempt` with a seeded playbook mounted,
    //    propose + verify + sign a primary finding, and record two `PendingAsyncOob` (`expired: false` & `expired: true`) findings + one `Rejected` finding.
    let seeded_snap = state.evolution_store().load_snapshot().unwrap();
    let first_pb_id = seeded_snap.playbooks[0].id.clone();
    let playbook_order_before: Vec<String> =
        seeded_snap.playbooks.iter().map(|p| p.id.clone()).collect();

    broker
        .store()
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                observations: vec![EndpointObservation {
                    method: "POST".into(),
                    origin: "https://api.wave3.test".into(),
                    path: "/api/v2/internal/reconcile".into(),
                    path_template: "/api/v2/internal/reconcile".into(),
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
                    observed_at_ms: unix_millis(),
                    req_header_names: BTreeSet::new(),
                    req_body_keys: BTreeSet::new(),
                    response_envelope_deny_hint: false,
                    envelope_verdict: None,
                    business_code: None,
                    attempt_id: None,
                    explicit_ban_signature: false,
                }],
                source: "greybox_sourcemap".into(),
            },
        )
        .unwrap();

    broker
        .store()
        .upsert_intent(
            ActorRole::Strategist,
            "strategist",
            Intent {
                id: "int-srv-1".into(),
                title: "Verify order access control".into(),
                description: "Check order tenant check".into(),
                kind: IntentKind::DeepStrike,
                target: Some("https://api.wave3.test".into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    broker
        .store()
        .start_attempt(
            ActorRole::Worker,
            "worker-1",
            Attempt {
                id: "att-srv-sign-1".into(),
                intent_id: "int-srv-1".into(),
                worker_id: "worker-1".into(),
                actor: ActorRole::Worker,
                model_route: "gpt-test".into(),
                started_at_ms: unix_millis(),
                status: AttemptStatus::Running,
                mounted_card_ids: BTreeSet::from([first_pb_id.clone()]),
                ..Attempt::default()
            },
        )
        .unwrap();

    let ev_art = broker
        .store()
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            "GET https://api.wave3.test/api/orders/1",
            br#"{"request":{"method":"GET","url":"https://api.wave3.test/api/orders/1","headers":{}},"response":{"status":200,"headers":{},"body":"{\"order_secret\":\"ORD_LIVE_7788\"}"}}"#,
        )
        .unwrap();

    let make_spec = |path: &str| VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("https://api.wave3.test{path}"),
        headers: BTreeMap::new(),
        body: None,
        expect_status: Some(200),
        expect_body_contains: Some("ORD_LIVE_7788".into()),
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

    // Verified finding (`find-verified-1`) -> will be signed via REST.
    let spec_ver = make_spec("/api/orders/1");
    let spec_ver_hash = spec_ver.canonical_hash();
    let f_ver = Finding {
        id: "find-verified-1".into(),
        title: "Cross-tenant order read".into(),
        class: FindingClass::BrokenAccessControl,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-639".into()),
        target: "https://api.wave3.test/api/orders/1".into(),
        summary: "Tenant B reads Tenant A order details.".into(),
        impact: "Cross-tenant order disclosure.".into(),
        remediation: Some("Enforce tenant ownership check.".into()),
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [ev_art.hash.clone()].into(),
        verification: spec_ver,
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: Some(SeverityCandidate::High),
        claim_kind: Some(FindingClaimKind::Read),
        attempt_id: Some("att-srv-sign-1".into()),
        claim: Some("Unauthorized tenant reads victim order".into()),
    };
    let f_ver_claim_hash = f_ver.canonical_claim_hash();
    broker
        .store()
        .propose_finding(ActorRole::Worker, "worker-1", f_ver)
        .unwrap();
    broker
        .store()
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-ok-1".into(),
                finding_id: "find-verified-1".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(spec_ver_hash),
                claim_hash: Some(f_ver_claim_hash),
                outcome: VerificationOutcome::Verified,
                expired: false,
                summary: "Reproduced cross-tenant 200 read.".into(),
                repair_hint: None,
                max_severity: None,
                assurance_level: None,
                artifact_hashes: [ev_art.hash.clone()].into(),
                verified_at_ms: unix_millis(),
            },
        )
        .unwrap();

    // Pending async OOB finding (`find-oob-pending`, `expired: false`) and expired async OOB finding (`find-oob-expired`, `expired: true`).
    for (fid, is_exp) in [("find-oob-pending", false), ("find-oob-expired", true)] {
        let oob_spec = VerificationSpec::AsyncOob {
            token: format!(
                "oob-00112233445566778899aabb{}",
                if is_exp { "cc" } else { "dd" }
            ),
            trigger_spec: Box::new(make_spec("/api/webhook")),
            min_hits: 1,
            sync_wait_secs: 1,
        };
        let oob_spec_hash = oob_spec.canonical_hash();
        let f_oob = Finding {
            id: fid.into(),
            title: format!("Async OOB candidate ({fid})"),
            class: FindingClass::ServerSideRequestForgery,
            severity_candidate: SeverityCandidate::Medium,
            cwe: Some("CWE-918".into()),
            target: "https://api.wave3.test/api/webhook".into(),
            summary: "Webhook callback queued asynchronously.".into(),
            impact: "Potential blind outbound HTTP interaction.".into(),
            remediation: None,
            hypothesis_id: None,
            primitive_ids: BTreeSet::new(),
            artifact_hashes: [ev_art.hash.clone()].into(),
            verification: oob_spec,
            status: FindingStatus::Candidate,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 0,
            verifications: Vec::new(),
            signoff: None,
            granularity: FindingGranularity::EndpointLogic,
            root_cause_key: None,
            appends_to: None,
            instances: Vec::new(),
            base_severity_candidate: Some(SeverityCandidate::Medium),
            claim_kind: Some(FindingClaimKind::Read),
            attempt_id: Some("att-srv-sign-1".into()),
            claim: None,
        };
        let claim_h = f_oob.canonical_claim_hash();
        broker
            .store()
            .propose_finding(ActorRole::Worker, "worker-1", f_oob)
            .unwrap();
        broker
            .store()
            .verify_finding(
                ActorRole::Verifier,
                "verifier-1",
                VerificationReceipt {
                    id: format!("ver-{fid}"),
                    finding_id: fid.into(),
                    verifier_id: "verifier-1".into(),
                    verifier_model: None,
                    verification_hash: Some(oob_spec_hash),
                    claim_hash: Some(claim_h),
                    outcome: VerificationOutcome::PendingAsyncOob,
                    expired: is_exp,
                    summary: if is_exp {
                        "Canary TTL expired without callback".into()
                    } else {
                        "Awaiting asynchronous OOB callback".into()
                    },
                    repair_hint: None,
                    max_severity: None,
                    assurance_level: None,
                    artifact_hashes: [ev_art.hash.clone()].into(),
                    verified_at_ms: unix_millis(),
                },
            )
            .unwrap();
    }

    // Sign `find-verified-1` -> must record `"signed"` in `ExperienceTelemetryStore`.
    let sign_res = client
        .post(format!(
            "{base}/api/cases/case-wave3-srv/findings/find-verified-1/sign"
        ))
        .bearer_auth(&token)
        .json(&json!({
            "approved": true,
            "reason": "Confirmed by Operator"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sign_res.status().as_u16(), 200);

    let telem_res: Value = client
        .get(format!("{base}/api/evolution/experience-telemetry"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        telem_res["total_records"].as_u64().unwrap_or(0) >= 1,
        "sign_finding must record ExperienceTelemetry: {telem_res}"
    );
    let assets_map = telem_res["assets"].as_object().unwrap();
    let matching_asset = assets_map
        .values()
        .find(|a| a["asset_id"].as_str() == Some(first_pb_id.as_str()))
        .expect("mounted playbook asset must appear in experience-telemetry summary");
    assert!(
        matching_asset["verified_or_signed_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let playbook_order_after: Vec<String> = state
        .evolution_store()
        .load_snapshot()
        .unwrap()
        .playbooks
        .iter()
        .map(|p| p.id.clone())
        .collect();
    assert_eq!(
        playbook_order_before, playbook_order_after,
        "ExperienceTelemetry must never mutate playbook ordering"
    );

    // 6. Verify Markdown (`verified_only=true` vs full) & JSON reports strictly separate `PendingAsyncOob`
    //    from `Verified/Signed` AND `Falsified`, and include static candidate counts!
    let vo_md = client
        .get(format!(
            "{base}/api/cases/case-wave3-srv/report?format=md&verified_only=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(vo_md.contains("1 findings"));
    assert!(vo_md.contains("- **ID**: `find-verified-1`"));
    assert!(
        !vo_md.contains("- **ID**: `find-oob-pending`")
            && !vo_md.contains("- **ID**: `find-oob-expired`"),
        "Pending/Expired Async OOB findings must NEVER enter Verified/Signed Findings section: {vo_md}"
    );
    assert!(vo_md.contains("raw_static_candidates_count"));
    assert!(vo_md.contains("verified_static_candidates_count"));
    assert!(vo_md.contains("unexamined_static_candidates_count"));

    let full_md = client
        .get(format!("{base}/api/cases/case-wave3-srv/report?format=md"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        full_md.contains("## Pending / Expired Async OOB"),
        "full Markdown report must render dedicated Pending / Expired Async OOB section: {full_md}"
    );
    let (_, after_oob_heading) = full_md
        .split_once("## Pending / Expired Async OOB")
        .unwrap();
    assert!(after_oob_heading.contains("find-oob-pending"));
    assert!(after_oob_heading.contains("find-oob-expired"));
    let (before_oob_heading, _) = full_md
        .split_once("## Pending / Expired Async OOB")
        .unwrap();
    assert!(
        !before_oob_heading.contains("- **ID**: `find-oob-pending`")
            && !before_oob_heading.contains("- **ID**: `find-oob-expired`"),
        "PendingAsyncOob findings must NOT appear in main ## Findings section before ## Pending / Expired Async OOB"
    );

    let full_json: Value = client
        .get(format!(
            "{base}/api/cases/case-wave3-srv/report?format=json&include_rejected=true"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(full_json["raw_static_candidates_count"], 1);
    assert_eq!(full_json["verified_static_candidates_count"], 0);
    assert_eq!(full_json["unexamined_static_candidates_count"], 1);
    assert_eq!(full_json["pending_async_oob_findings_count"], 1);
    assert_eq!(full_json["expired_async_oob_findings_count"], 1);
    let main_ids: Vec<&str> = full_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect();
    assert_eq!(main_ids, vec!["find-verified-1"]);
    let falsified_ids: Vec<&str> = full_json["falsified_findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect();
    assert!(
        falsified_ids.is_empty(),
        "PendingAsyncOob (pending or expired) must NEVER enter falsified_findings"
    );
    let pending_oob_ids: BTreeSet<&str> = full_json["pending_async_oob_findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect();
    assert_eq!(
        pending_oob_ids,
        BTreeSet::from(["find-oob-pending", "find-oob-expired"])
    );

    server.abort();
}

#[tokio::test]
async fn wave3_v4_5_evolution_dr_report_and_challenger_promotion_http_gates() {
    let temp = tempfile::tempdir().unwrap();
    let token = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_string();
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

    // 1. Unauthenticated access to new `/api/evolution/*` routes MUST be rejected with 401.
    let unauth_res = client
        .post(format!("{base}/api/evolution/challenger"))
        .json(&json!({ "generation_id": "gen-challenger-v4.5-http" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_res.status().as_u16(), 401);

    // 2. Stage challenger with `benchmark_passed: false` via `POST /api/evolution/challenger`.
    let stage_res = client
        .post(format!("{base}/api/evolution/challenger"))
        .bearer_auth(&token)
        .json(&json!({
            "generation_id": "gen-challenger-v4.5-http",
            "holdout_ratio": 0.15,
            "tuning_overrides": {
                "max_mounted_playbooks": 5
            },
            "benchmark_passed": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stage_res.status().as_u16(), 200);
    let stage_body: Value = stage_res.json().await.unwrap();
    assert_eq!(
        stage_body["manifest"]["challenger_generation"]["generation_id"],
        "gen-challenger-v4.5-http"
    );

    // 3. Seed multi-Case mature treated vs control telemetry + 1 immature unsettled sample.
    let telem_store = holmes_kernel::ExperienceTelemetryStore::new(state.evolution_dir());
    for idx in 0..3 {
        let mut tf = BTreeMap::new();
        tf.insert(
            "evolution_generation".to_string(),
            "gen-challenger-v4.5-http".to_string(),
        );
        tf.insert("propensity_score".to_string(), "0.15".to_string());
        telem_store
            .record(holmes_kernel::ExperienceTelemetry {
                asset_id: "02-rpc-bola".into(),
                content_digest: "dig-http".into(),
                case_id: format!("case-http-t-{idx}"),
                attempt_id: format!("att-http-t-{idx}"),
                intent_id: "int-1".into(),
                model_route: "claude-sonnet-4-5".into(),
                target_features: tf.clone(),
                mission_phase: "deep_dive".into(),
                mounted_card_ids: ["02-rpc-bola".into()].into(),
                explicitly_cited_card_ids: ["02-rpc-bola".into()].into(),
                coverage_delta: 4,
                unlocked_gap_count: 1,
                token_cost: 9_000,
                elapsed_ms: 1_200,
                verified_signed_outcome: Some("signed".into()),
                stage: format!("finding_signed:f-http-{idx}"),
                recorded_at_ms: 100_000,
                ..Default::default()
            })
            .unwrap();

        let mut cf = BTreeMap::new();
        cf.insert(
            "evolution_generation".to_string(),
            holmes_kernel::DEFAULT_CHAMPION_GENERATION.to_string(),
        );
        cf.insert("propensity_score".to_string(), "0.85".to_string());
        telem_store
            .record(holmes_kernel::ExperienceTelemetry {
                asset_id: holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.into(),
                content_digest: String::new(),
                case_id: format!("case-http-c-{idx}"),
                attempt_id: format!("att-http-c-{idx}"),
                intent_id: "int-2".into(),
                model_route: "claude-sonnet-4-5".into(),
                target_features: cf,
                mission_phase: "deep_dive".into(),
                mounted_card_ids: [holmes_kernel::BASELINE_UNEXPOSED_ASSET_ID.into()].into(),
                coverage_delta: 0,
                token_cost: 25_000,
                elapsed_ms: 2_000,
                stage: "attempt_settled".into(),
                recorded_at_ms: 100_000,
                ..Default::default()
            })
            .unwrap();
    }
    telem_store
        .record(holmes_kernel::ExperienceTelemetry {
            asset_id: "02-rpc-bola".into(),
            content_digest: "dig-http".into(),
            case_id: "case-http-immature".into(),
            attempt_id: "att-http-imm".into(),
            intent_id: "int-3".into(),
            model_route: "claude-sonnet-4-5".into(),
            mission_phase: "deep_dive".into(),
            mounted_card_ids: ["02-rpc-bola".into()].into(),
            token_cost: 30_000,
            stage: "attempt_settled".into(),
            recorded_at_ms: 990_000,
            ..Default::default()
        })
        .unwrap();

    // 4. `GET /api/evolution/dr-report` excludes immature sample and reports positive `lcb_95`.
    let dr_res: Value = client
        .get(format!(
            "{base}/api/evolution/dr-report?now_ms=1000000&min_maturity_window_ms=300000"
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dr_res["immature_excluded_count"], 1);
    assert_eq!(dr_res["mature_attempts"], 6);
    assert!(
        dr_res["estimates"]["gen-challenger-v4.5-http"]["lcb_95"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0,
        "expected positive DR LCB in report: {dr_res}"
    );

    // 5. `POST /api/evolution/challenger/promote` MUST reject (`409`) while `benchmark_passed == false`.
    let blocked_prom = client
        .post(format!("{base}/api/evolution/challenger/promote"))
        .bearer_auth(&token)
        .json(&json!({
            "now_ms": 1_000_000,
            "min_maturity_window_ms": 300_000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_prom.status().as_u16(), 409);

    // 6. Stage `benchmark_passed: true` and promote -> `200 OK`, `champion_generation` updated!
    client
        .post(format!("{base}/api/evolution/challenger"))
        .bearer_auth(&token)
        .json(&json!({
            "generation_id": "gen-challenger-v4.5-http",
            "holdout_ratio": 0.15,
            "tuning_overrides": {
                "max_mounted_playbooks": 5
            },
            "benchmark_passed": true
        }))
        .send()
        .await
        .unwrap();

    let prom_res = client
        .post(format!("{base}/api/evolution/challenger/promote"))
        .bearer_auth(&token)
        .json(&json!({
            "now_ms": 1_000_000,
            "min_maturity_window_ms": 300_000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(prom_res.status().as_u16(), 200);
    let prom_body: Value = prom_res.json().await.unwrap();
    assert_eq!(prom_body["champion_generation"], "gen-challenger-v4.5-http");
    assert!(prom_body["manifest"]["challenger_generation"].is_null());

    server.abort();
}
