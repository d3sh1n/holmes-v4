use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;
use std::path::Path;

use crate::cognition::{
    AnomalyLead, AnomalyLeadKind, Gap, GapStatus, Intent, IntentKind, IntentStatus, Primitive,
    SurfaceProfile, System1IntentOrigin, TacticalPhase,
};
use crate::events::LedgerEntry;
use crate::model::{
    ActorRole, BoundaryPolicy, EndpointObservation, EndpointSignal, ExecutionRecord,
    ExecutionStatus, Finding, FindingClaimKind, FindingClass, FindingGranularity, FindingInstance,
    FindingStatus, FiveDimOperationKey, HttpSequenceStep, InstanceVerificationStatus,
    PenetrationDepth, RequiredAxis, RiskCoverageEntry, RiskCoverageOutcome, SeverityCandidate,
    TargetSpec, VerificationOutcome, VerificationReceipt, VerificationSpec, endpoint_path_template,
};
use crate::state::CaseState;
use crate::store::CaseStore;

#[allow(clippy::too_many_arguments)]
fn record_target_wire_exchange(
    store: &CaseStore,
    exec_id: &str,
    origin: &str,
    method: &str,
    path: &str,
    role: &str,
    status: u16,
    signal: EndpointSignal,
    content_type: &str,
    body_bytes: &[u8],
) -> String {
    let art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "application/vnd.holmes.http+json",
            format!("{method} {origin}{path}"),
            body_bytes,
        )
        .unwrap();
    let obs = EndpointObservation {
        method: method.into(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::extract_operation(method, path, None),
        role: role.into(),
        vector: String::new(),
        status: Some(status),
        signal,
        content_type: Some(content_type.into()),
        body_len: body_bytes.len() as u64,
        actor: ActorRole::Worker,
        execution_id: Some(exec_id.into()),
        artifact_hash: Some(art.hash.clone()),
        intent_id: None,
        on_wire: true,
        observed_at_ms: 1_000,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
    };
    store
        .record_execution(ExecutionRecord {
            id: exec_id.into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(format!("{origin}{path}")),
            args_preview: format!("{method} {path}"),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(status as i32),
            artifact_hashes: BTreeSet::from([art.hash.clone()]),
            started_at_ms: 900,
            finished_at_ms: Some(1_000),
            intent_id: None,
            error: None,
            endpoint: Some(obs),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();
    art.hash
}

#[test]
fn v423_p01_mutate_sequence_attack_step_only_reported_and_active_finding_no_issue_denial() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:3333";
    let store = CaseStore::new(tmp.path());
    store
        .open_case(
            "case-v423-p01",
            "Verify P0.1 coverage truth contract",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let setup_hash = record_target_wire_exchange(
        &store,
        "exec-signup",
        origin,
        "POST",
        "/auth/signup",
        "none",
        200,
        EndpointSignal::Allowed,
        "application/json",
        br#"{"token":"eyJ.setup"}"#,
    );
    let patch_hash = record_target_wire_exchange(
        &store,
        "exec-patch-bola",
        origin,
        "PATCH",
        "/v1/projects/11111111-1111-4111-8111-111111111111",
        "user_a",
        200,
        EndpointSignal::Allowed,
        "application/json",
        br#"{"id":"11111111-1111-4111-8111-111111111111","name":"BOLA-hlm1234567890"}"#,
    );
    let get_hash = record_target_wire_exchange(
        &store,
        "exec-get-projects",
        origin,
        "GET",
        "/v1/projects",
        "user_b",
        200,
        EndpointSignal::Allowed,
        "application/json",
        br#"[{"id":"11111111-1111-4111-8111-111111111111","name":"BOLA-hlm1234567890"}]"#,
    );

    let seq = VerificationSpec::HttpSequence {
        steps: vec![
            HttpSequenceStep {
                step_id: None,
                method: "PATCH".into(),
                url: format!("{origin}/v1/projects/11111111-1111-4111-8111-111111111111"),
                auth_profile: Some("user_a".into()),
                headers: BTreeMap::new(),
                body: Some(r#"{"name":"BOLA-{{random_slug}}"}"#.into()),
                expect_status: Some(200),
                expect_body_contains: None,
                expect_body_not_contains: None,
                expect_header_contains: None,
                extract_json_pointers: BTreeMap::new(),
                expect_json_pointer_equals: BTreeMap::new(),
                expect_json_pointer_ne_var: BTreeMap::new(),
                ..Default::default()
            },
            HttpSequenceStep {
                step_id: None,
                method: "GET".into(),
                url: format!("{origin}/v1/projects"),
                auth_profile: Some("user_b".into()),
                headers: BTreeMap::new(),
                body: None,
                expect_status: Some(200),
                expect_body_contains: Some("BOLA-{{random_slug}}".into()),
                expect_body_not_contains: None,
                expect_header_contains: None,
                extract_json_pointers: BTreeMap::new(),
                expect_json_pointer_equals: BTreeMap::new(),
                expect_json_pointer_ne_var: BTreeMap::new(),
                ..Default::default()
            },
            HttpSequenceStep {
                step_id: None,
                method: "PATCH".into(),
                url: format!("{origin}/v1/projects/11111111-1111-4111-8111-111111111111"),
                auth_profile: Some("user_b".into()),
                headers: BTreeMap::new(),
                body: Some(r#"{"name":"Project B1"}"#.into()),
                expect_status: Some(200),
                expect_body_contains: None,
                expect_body_not_contains: None,
                expect_header_contains: None,
                extract_json_pointers: BTreeMap::new(),
                expect_json_pointer_equals: BTreeMap::new(),
                expect_json_pointer_ne_var: BTreeMap::new(),
                ..Default::default()
            },
        ],
    };

    let finding = Finding {
        id: "finding-cross-tenant-project-patch-3333".into(),
        title: "Cross-tenant PATCH /v1/projects/{id} BOLA".into(),
        class: FindingClass::BrokenAccessControl,
        claim_kind: Some(FindingClaimKind::Mutate),
        granularity: FindingGranularity::EndpointLogic,
        root_cause_key: None,
        cwe: Some("CWE-639".into()),
        severity_candidate: SeverityCandidate::High,
        target: format!("{origin}/v1/projects/11111111-1111-4111-8111-111111111111"),
        summary: "user_a mutates user_b project name".into(),
        impact: "Cross-tenant project modification".into(),
        remediation: Some("Check orgId ownership".into()),
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::from([setup_hash, patch_hash.clone()]),
        verification: seq,
        status: FindingStatus::Candidate,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: None,
        attempt_id: None,
        claim: None,
    };

    let covered = finding.covered_concrete_operation_surfaces();
    assert!(
        covered.contains(&format!("PATCH {origin}/v1/projects/{{id}}")),
        "Mutate sequence must cover write attack step: {covered:?}"
    );
    assert!(
        !covered.contains(&format!("GET {origin}/v1/projects")),
        "Mutate sequence MUST NOT mark victim readback GET step as Reported: {covered:?}"
    );

    let st = store
        .propose_finding(ActorRole::Worker, "worker-1", finding)
        .unwrap();
    let patch_rk = format!("PATCH {origin}/v1/projects/{{id}}#idor_bac");
    let get_rk = format!("GET {origin}/v1/projects#idor_bac");
    assert_eq!(
        st.risk_coverage.get(&patch_rk).map(|e| e.outcome),
        Some(RiskCoverageOutcome::Reported)
    );
    assert!(
        !st.risk_coverage.contains_key(&get_rk),
        "Readback GET /v1/projects must not receive Reported idor_bac"
    );

    let signup_op = FiveDimOperationKey::new(
        origin,
        "/auth/signup",
        "POST",
        EndpointObservation::extract_operation("POST", "/auth/signup", None),
        0,
    );
    assert!(
        !st.penetration_ledger
            .get(&signup_op)
            .is_some_and(|r| r.evaluated_axes.contains(&RequiredAxis::AuthzCrossRole)),
        "Citing setup artifact POST /auth/signup in finding.artifact_hashes must not stamp AuthzCrossRole on /auth/signup!"
    );

    let rev_before = store.current_revision();
    let deny_res = store.record_risk_coverage(
        ActorRole::Worker,
        "worker-2",
        RiskCoverageEntry {
            surface_key: format!("PATCH {origin}/v1/projects/{{id}}"),
            risk_area: "idor_bac".into(),
            outcome: RiskCoverageOutcome::NoIssueObserved,
            reason: "Checked PATCH authz".into(),
            artifact_hashes: BTreeSet::from([patch_hash]),
            finding_id: None,
            owner_control_artifact_hash: None,
            readback_artifact_hash: None,
            inferred_guard_mechanism: None,
            recorded_by: "worker-2".into(),
            updated_at_revision: 0,
        },
    );
    assert!(
        deny_res.is_err(),
        "Active Finding surface must deny NoIssueObserved"
    );
    assert_eq!(
        store.current_revision(),
        rev_before,
        "Denied NoIssueObserved must append 0 dirty events"
    );

    let st2 = store
        .record_risk_coverage(
            ActorRole::Worker,
            "worker-2",
            RiskCoverageEntry {
                surface_key: format!("GET {origin}/v1/projects"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NoIssueObserved,
                reason: "axes:param_error_oracle,business_state_invariant".into(),
                artifact_hashes: BTreeSet::from([get_hash]),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "worker-2".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let get_op = FiveDimOperationKey::new(
        origin,
        "/v1/projects",
        "GET",
        EndpointObservation::extract_operation("GET", "/v1/projects", None),
        0,
    );
    assert!(
        !st2.penetration_ledger
            .get(&get_op)
            .is_some_and(|r| r.evaluated_axes.contains(&RequiredAxis::ParamErrorOracle)),
        "Free-text `axes:` in RiskCoverageEntry.reason must be completely ignored"
    );
}

#[test]
fn v423_p02_business_operation_filter_and_single_identity_authz_auto_exemption() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:3333";
    let store = CaseStore::new(tmp.path());
    store
        .open_case(
            "case-v423-p02",
            "Verify P0.2 penetration ledger scope & single-identity auto-exemption",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    record_target_wire_exchange(
        &store,
        "exec-opt",
        origin,
        "OPTIONS",
        "/v1/projects",
        "none",
        204,
        EndpointSignal::Allowed,
        "text/plain",
        b"",
    );
    record_target_wire_exchange(
        &store,
        "exec-static",
        origin,
        "GET",
        "/_next/static/chunks/main.js",
        "none",
        200,
        EndpointSignal::Allowed,
        "application/javascript",
        b"console.log(1);",
    );
    record_target_wire_exchange(
        &store,
        "exec-soft404",
        origin,
        "GET",
        "/v1/nonexistent-route",
        "none",
        200,
        EndpointSignal::Soft404,
        "text/html",
        b"<html>not found</html>",
    );
    record_target_wire_exchange(
        &store,
        "exec-tgif",
        origin,
        "POST",
        "/t.gif",
        "none",
        200,
        EndpointSignal::Allowed,
        "image/gif",
        b"GIF89a",
    );
    let proj_1role_hash = record_target_wire_exchange(
        &store,
        "exec-proj-1role",
        origin,
        "GET",
        "/v1/projects/11111111-1111-4111-8111-111111111111",
        "user_a",
        200,
        EndpointSignal::Allowed,
        "application/json",
        br#"{"id":"11111111-1111-4111-8111-111111111111"}"#,
    );
    record_target_wire_exchange(
        &store,
        "exec-proj-404",
        origin,
        "GET",
        "/v1/projects/00000000-0000-4000-8000-000000000000",
        "user_a",
        404,
        EndpointSignal::NotFound,
        "application/json",
        br#"{"error":"project not found"}"#,
    );

    let st = store.read_arc().unwrap();
    let opt_key = FiveDimOperationKey::new(
        origin,
        "/v1/projects",
        "OPTIONS",
        EndpointObservation::extract_operation("OPTIONS", "/v1/projects", None),
        0,
    );
    let static_key = FiveDimOperationKey::new(
        origin,
        "/_next/static/chunks/main.js",
        "GET",
        EndpointObservation::extract_operation("GET", "/_next/static/chunks/main.js", None),
        0,
    );
    let miss_key = FiveDimOperationKey::new(
        origin,
        "/v1/nonexistent-route",
        "GET",
        EndpointObservation::extract_operation("GET", "/v1/nonexistent-route", None),
        0,
    );
    let tgif_key = FiveDimOperationKey::new(
        origin,
        "/t.gif",
        "POST",
        EndpointObservation::extract_operation("POST", "/t.gif", None),
        0,
    );
    let proj_key = FiveDimOperationKey::new(
        origin,
        "/v1/projects/{id}",
        "GET",
        EndpointObservation::extract_operation("GET", "/v1/projects/{id}", None),
        0,
    );

    assert!(!st.is_business_operation_eligible_for_axes(&opt_key));
    assert!(!st.is_business_operation_eligible_for_axes(&static_key));
    assert!(!st.is_business_operation_eligible_for_axes(&miss_key));
    assert!(st.is_business_operation_eligible_for_axes(&tgif_key));
    assert!(st.is_business_operation_eligible_for_axes(&proj_key));

    assert_eq!(st.known_auth_roles_count_for_origin(origin), 1);
    let st_eval = store
        .record_operation_axes_evaluated(
            ActorRole::Worker,
            "worker-1",
            proj_key.clone(),
            BTreeSet::from([RequiredAxis::ParamErrorOracle]),
            BTreeSet::from([proj_1role_hash]),
        )
        .unwrap();
    assert_eq!(
        st_eval.penetration_ledger[&proj_key].depth,
        PenetrationDepth::Evaluated,
        "Single-identity origin (<2 auth roles) must auto-exempt AuthzCrossRole so ParamErrorOracle reaches Evaluated"
    );

    record_target_wire_exchange(
        &store,
        "exec-user-b",
        origin,
        "GET",
        "/v1/datasets/22222222-2222-4222-8222-222222222222",
        "user_b",
        200,
        EndpointSignal::Allowed,
        "application/json",
        br#"{"id":"22222222-2222-4222-8222-222222222222"}"#,
    );
    let st_two = store.read_arc().unwrap();
    assert_eq!(st_two.known_auth_roles_count_for_origin(origin), 2);
    let ds_key = FiveDimOperationKey::new(
        origin,
        "/v1/datasets/{id}",
        "GET",
        EndpointObservation::extract_operation("GET", "/v1/datasets/{id}", None),
        0,
    );
    assert!(
        st_two.penetration_ledger[&ds_key]
            .required_axes
            .contains(&RequiredAxis::AuthzCrossRole),
        "With >=2 authenticated roles on origin, AuthzCrossRole must be required"
    );
}

#[test]
fn v423_p04_receipt_max_severity_ceiling_monotonic_across_parent_and_instances() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:3333";
    let store = CaseStore::new(tmp.path());
    store
        .open_case(
            "case-v423-p04",
            "Verify P0.4 receipt max_severity ceiling",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art_hash = record_target_wire_exchange(
        &store,
        "exec-cors",
        origin,
        "GET",
        "/",
        "none",
        401,
        EndpointSignal::AuthWall,
        "application/json",
        br#"{"message":"Unauthorized"}"#,
    );
    let spec = VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("{origin}/"),
        headers: BTreeMap::from([("Origin".into(), "http://evil.example.com".into())]),
        body: None,
        expect_status: Some(401),
        expect_body_contains: None,
        expect_header_contains: Some("Access-Control-Allow-Origin: http://evil.example.com".into()),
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
    let finding = Finding {
        id: "cors-origin-reflection-credentials".into(),
        title: "CORS reflection with credentials".into(),
        class: FindingClass::CloudInfraMisconfig,
        claim_kind: Some(FindingClaimKind::Config),
        granularity: FindingGranularity::OriginConfig,
        root_cause_key: Some(format!("origin://{origin}#cwe-942-cors-reflection")),
        cwe: Some("CWE-942".into()),
        severity_candidate: SeverityCandidate::High,
        target: format!("{origin}/"),
        summary: "Reflects arbitrary Origin with ACAC: true".into(),
        impact: "Cross-origin read if cookie auth used".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: BTreeSet::from([art_hash.clone()]),
        verification: spec.clone(),
        status: FindingStatus::Candidate,
        proposed_by: "lead-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        appends_to: None,
        instances: Vec::new(),
        base_severity_candidate: None,
        attempt_id: None,
        claim: None,
    };
    store
        .propose_finding(ActorRole::Lead, "lead-1", finding)
        .unwrap();

    let st1 = store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "rcpt-parent-1".into(),
                finding_id: "cors-origin-reflection-credentials".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: Some("deterministic".into()),
                outcome: VerificationOutcome::Verified,
                summary: "Cookie-free Bearer origin caps CWE-942 at Low".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: BTreeSet::from([art_hash.clone()]),
                verified_at_ms: 2_000,
                verification_hash: Some(spec_hash.clone()),
                max_severity: Some(SeverityCandidate::Low),
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();
    assert_eq!(
        st1.findings["cors-origin-reflection-credentials"].severity_candidate,
        SeverityCandidate::Low
    );

    store
        .append_finding_instance(
            ActorRole::Worker,
            "worker-2",
            "cors-origin-reflection-credentials",
            FindingInstance {
                id: "inst-cookie-sub".into(),
                location: format!("GET {origin}/legacy-cookie-session"),
                symptom: "Cookie-authenticated endpoint reflects Origin".into(),
                artifact_hashes: BTreeSet::from([art_hash.clone()]),
                severity_candidate: Some(SeverityCandidate::High),
                verification: Some(spec),
                status: InstanceVerificationStatus::Unverified,
                verifications: Vec::new(),
                proposed_by: "worker-2".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 2_500,
            },
        )
        .unwrap();
    store
        .verify_finding_instance(
            ActorRole::Verifier,
            "verifier-1",
            "cors-origin-reflection-credentials",
            "inst-cookie-sub",
            VerificationReceipt {
                id: "rcpt-inst-1".into(),
                finding_id: "cors-origin-reflection-credentials".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: Some("deterministic".into()),
                outcome: VerificationOutcome::Verified,
                summary: "Cookie-bearing endpoint confirmed exploitable".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: BTreeSet::from([art_hash]),
                verified_at_ms: 3_000,
                verification_hash: Some(spec_hash),
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();
    let st3 = store
        .escalate_finding_severity(
            ActorRole::Verifier,
            "verifier-1",
            "cors-origin-reflection-credentials",
            "inst-cookie-sub",
            SeverityCandidate::Low,
            SeverityCandidate::High,
            "Verified cookie-bearing instance relaxes ceiling to High",
        )
        .unwrap();
    assert_eq!(
        st3.findings["cors-origin-reflection-credentials"].severity_candidate,
        SeverityCandidate::High
    );
}

#[test]
fn v423_p15_six_band_kernel_provenance_no_prefix_spoof_and_zcode_item9_runtime_unstamped() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:3333";
    let store = CaseStore::new(tmp.path());
    store
        .open_case(
            "case-v423-p15",
            "Verify 6-band kernel provenance scheduler",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    let art_hash = record_target_wire_exchange(
        &store,
        "exec-jwt",
        origin,
        "POST",
        "/auth/reset-password",
        "none",
        200,
        EndpointSignal::Allowed,
        "application/json",
        br#"{"token":"eyJ.forged"}"#,
    );

    store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-jwt-forge-empty-secret-3333".into(),
                kind: "auth_bypass".into(),
                target: origin.into(),
                summary: "HS256 empty secret forges valid reset tokens".into(),
                conditions: Vec::new(),
                artifact_hashes: BTreeSet::from([art_hash]),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();

    // 1. Operator intent -> Band 0 (`1000..=1100`)
    store
        .upsert_intent(
            ActorRole::Operator,
            "operator",
            Intent {
                id: "int-op-cmd".into(),
                title: "Operator P0 check".into(),
                description: "Direct operator order".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                priority: 300,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                ..Intent::default()
            },
        )
        .unwrap();

    // 2a. Real Runtime + CapabilityUnlockStrike -> Band 1 (`700..=790`)
    store
        .upsert_intent(
            ActorRole::Runtime,
            "anomaly-triage",
            Intent {
                id: "int-cap-strike-real-s1".into(),
                title: "Real System-1 CapabilityUnlockStrike".into(),
                description: "Escalated from capability unlock anomaly".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.into()),
                priority: 215,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                system1_origin: Some(System1IntentOrigin::CapabilityUnlockStrike),
                ..Intent::default()
            },
        )
        .unwrap();

    // 2b. Real Runtime + AnomalyDeepStrike -> Band 3 (`357..=525`) per v4.4 A2 convergence
    store
        .upsert_intent(
            ActorRole::Runtime,
            "anomaly-triage",
            Intent {
                id: "int-strike-real-s1".into(),
                title: "Real System-1 AnomalyDeepStrike".into(),
                description: "Escalated from wire anomaly".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.into()),
                priority: 155,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                system1_origin: Some(System1IntentOrigin::AnomalyDeepStrike),
                ..Intent::default()
            },
        )
        .unwrap();

    // 3. Real Runtime + Tier0SeedRecon -> Band 2 (`600..=640`)
    store
        .upsert_intent(
            ActorRole::Runtime,
            "tier0-seeder",
            Intent {
                id: "int-seed-recon-1".into(),
                title: "Tier-0 seed recon".into(),
                description: "Initial surface probe".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                priority: 82,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                tactical_phase: TacticalPhase::Phase1ReconAndKeyUnlock,
                system1_origin: Some(System1IntentOrigin::Tier0SeedRecon),
                ..Intent::default()
            },
        )
        .unwrap();

    // 4. Walkthrough 2: Strategist names intent `"int-strike-x"`, attaches verified primitive, tries `system1_origin`!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-strike-x".into(),
                title: "Strategist spoofed strike id with verified primitive".into(),
                description: "Should stay strictly in Band 3 <= 525".into(),
                kind: IntentKind::Chain,
                target: Some(origin.into()),
                priority: 160,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                source_primitive_ids: BTreeSet::from(["prim-jwt-forge-empty-secret-3333".into()]),
                system1_origin: Some(System1IntentOrigin::AnomalyDeepStrike),
                ..Intent::default()
            },
        )
        .unwrap();

    // 5. ZCode Checklist Items #1, #2, #9: Tool-derived `Runtime` intent WITH `id = "int-seed-recon-spoof"` and `Phase1`,
    //    but `system1_origin == None` -> MUST NOT enter Band 2 (`600..=640`)! Falls into Band 4 (`Explore`) / Band 3 (`DeepDive`).
    store
        .upsert_intent(
            ActorRole::Runtime,
            "osint-promoter",
            Intent {
                id: "int-seed-recon-spoof".into(),
                title: "Runtime tool-derived unstamped explore".into(),
                description: "Must fall into Band 4, never Band 2".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                priority: 85,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                tactical_phase: TacticalPhase::Phase1ReconAndKeyUnlock,
                system1_origin: None,
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Runtime,
            "osint-promoter",
            Intent {
                id: "int-runtime-unstamped-deep".into(),
                title: "Runtime tool-derived unstamped deep dive".into(),
                description: "Must fall into Band 3".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                priority: 145,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                system1_origin: None,
                ..Intent::default()
            },
        )
        .unwrap();

    // 6. Runtime + CompletionSweep -> Band 5 (`100..=130`)
    store
        .upsert_intent(
            ActorRole::Runtime,
            "completion-gate",
            Intent {
                id: "int-completion-sweep-0".into(),
                title: "E8 completion sweep".into(),
                description: "Final residual sweep".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                priority: 120,
                status: IntentStatus::Open,
                created_at_ms: 1_000,
                system1_origin: Some(System1IntentOrigin::CompletionSweep),
                ..Intent::default()
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    assert_eq!(
        st.intents["int-strike-x"].created_by_role,
        Some(ActorRole::Strategist)
    );
    assert_eq!(
        st.intents["int-strike-x"].system1_origin, None,
        "Kernel must strip forged system1_origin from non-Runtime actor"
    );

    let aged_now = 50_000_000;
    let check_band = |id: &str, expected_band: u8, min_s: i64, max_s: i64| {
        let it = &st.intents[id];
        assert_eq!(
            st.intent_priority_band(it),
            expected_band,
            "wrong band for {id}"
        );
        for ts in [1_000u64, aged_now] {
            let sc = st.intent_search_score_at(it, ts);
            assert!(
                (min_s..=max_s).contains(&sc),
                "{id} score {sc} at ts={ts} escaped Band {expected_band} [{min_s}..={max_s}]"
            );
        }
    };

    check_band("int-op-cmd", 0, 1000, 1100);
    check_band("int-cap-strike-real-s1", 1, 700, 790);
    check_band("int-seed-recon-1", 2, 600, 640);
    check_band("int-strike-real-s1", 3, 357, 525);
    check_band("int-strike-x", 3, 357, 525);
    check_band("int-runtime-unstamped-deep", 3, 357, 525);
    check_band("int-seed-recon-spoof", 4, 202, 325);
    check_band("int-completion-sweep-0", 5, 100, 130);

    let ordered: Vec<String> = st
        .next_claimable_intents("worker-1", 2_000, 10)
        .into_iter()
        .map(|i| i.id.clone())
        .collect();
    assert_eq!(ordered[0], "int-op-cmd");
    assert_eq!(ordered[1], "int-cap-strike-real-s1");
    assert_eq!(ordered[2], "int-seed-recon-1");
    assert_eq!(
        ordered.last().map(String::as_str),
        Some("int-completion-sweep-0")
    );

    // 7. ZCode Checklist Item #6: Non-Runtime ID squatting denial!
    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-autochain-squatted".into(),
                title: "Squatted autochain ID".into(),
                description: "Pre-created by Strategist".into(),
                kind: IntentKind::Chain,
                target: Some(origin.into()),
                priority: 150,
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let hijack_res = store.upsert_intent(
        ActorRole::Runtime,
        "anomaly-triage",
        Intent {
            id: "int-autochain-squatted".into(),
            title: "System-1 attempted overwrite".into(),
            description: "Should be rejected".into(),
            kind: IntentKind::DeepStrike,
            target: Some(origin.into()),
            priority: 200,
            status: IntentStatus::Open,
            system1_origin: Some(System1IntentOrigin::AnomalyDeepStrike),
            ..Intent::default()
        },
    );
    assert!(
        hijack_res.is_err(),
        "Kernel must deny stamping system1_origin onto an ID pre-created by a non-Runtime actor"
    );

    // 8. ZCode Checklist Item #7: `record_primitive` with `verified: true` bridging an Open Gap stamps `KernelAutoBridgedGapChain` (Band 1).
    let bridge_art = record_target_wire_exchange(
        &store,
        "exec-admin-tok",
        origin,
        "GET",
        "/v1/admin/users",
        "admin",
        200,
        EndpointSignal::Allowed,
        "application/json",
        br#"{"users":[]}"#,
    );
    store
        .upsert_gap(
            ActorRole::Strategist,
            "strategist-1",
            Gap {
                id: "gap-admin-token".into(),
                target: origin.into(),
                target_invariant_id: None,
                description: "Need admin_token to reach /v1/admin/users".into(),
                required_capability: "admin_token".into(),
                status: GapStatus::Open,
                bridged_by_primitive_ids: BTreeSet::new(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    let st_after_bridge = store
        .record_primitive(
            ActorRole::Worker,
            "worker-1",
            Primitive {
                id: "prim-admin-tok".into(),
                kind: "admin_token".into(),
                target: origin.into(),
                summary: "Minted verified admin_token".into(),
                conditions: Vec::new(),
                artifact_hashes: BTreeSet::from([bridge_art]),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    let autochain = st_after_bridge
        .intents
        .values()
        .find(|i| i.id.starts_with("int-autochain-"))
        .expect("Verified primitive bridging Open Gap must spawn int-autochain-*");
    assert_eq!(
        autochain.system1_origin,
        Some(System1IntentOrigin::KernelAutoBridgedGapChain)
    );
    assert_eq!(st_after_bridge.intent_priority_band(autochain), 1);
}

#[test]
fn v423_p211_anomaly_lead_spawned_intent_lifecycle_and_zcode_item10_cold_replay() {
    let tmp = tempfile::tempdir().unwrap();
    let origin = "http://127.0.0.1:3333";
    let store = CaseStore::new(tmp.path());
    store
        .open_case(
            "case-v423-p211",
            "Verify AnomalyLead lifecycle & cold replay",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    store
        .upsert_intent(
            ActorRole::Runtime,
            "anomaly-triage",
            Intent {
                id: "int-strike-lead1".into(),
                title: "DeepStrike on /v1/projects".into(),
                description: "Verify cross-role PATCH".into(),
                kind: IntentKind::DeepStrike,
                target: Some(origin.into()),
                priority: 200,
                status: IntentStatus::Open,
                system1_origin: Some(System1IntentOrigin::AnomalyDeepStrike),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .record_anomaly_lead(
            ActorRole::Runtime,
            "anomaly-triage",
            AnomalyLead {
                id: "lead-bola-1".into(),
                kind: AnomalyLeadKind::HypothesisDriven,
                surface_key: format!("PATCH {origin}/v1/projects/{{id}}"),
                summary: "200 returned to user_a on user_b project".into(),
                setup_chain: Vec::new(),
                active_role: Some("user_a".into()),
                evidence_artifact_hashes: BTreeSet::new(),
                response_skeleton_hash: "skel-200".into(),
                root_cause_prefix: format!("PATCH {origin}/v1/projects/{{id}}#idor_bac"),
                suggested_profile: SurfaceProfile::HttpCore,
                observed_status: Some(200),
                risk_area: Some("idor_bac".into()),
                resolved: false,
                recorded_at_revision: 0,
                spawned_intent_id: Some("int-strike-lead1".into()),
            },
        )
        .unwrap();

    assert!(!store.read_arc().unwrap().anomaly_leads["lead-bola-1"].resolved);
    let rev = store.current_revision();
    store
        .claim_intent(rev, "int-strike-lead1", "worker-1", 60_000)
        .unwrap();
    assert!(!store.read_arc().unwrap().anomaly_leads["lead-bola-1"].resolved);

    store
        .finish_or_reopen_intent("worker-1", "int-strike-lead1", IntentStatus::Completed)
        .unwrap();
    assert!(
        store.read_arc().unwrap().anomaly_leads["lead-bola-1"].resolved,
        "AnomalyLead must auto-resolve only when its spawned_intent_id reaches a terminal state"
    );

    // ZCode Checklist Item #10: Read-only cold-replay of frozen historical ledgers (`v45`, `v421`, `v422`)
    // if present on this workstation (zero writes to frozen benchmark directories!).
    let preview_root = Path::new(
        "/Users/sh1n/.gemini/antigravity/brain/f1c137b9-b9fc-437c-89a6-2182f54e2760/scratch/holmes-preview-root",
    );
    for case_dir_name in [
        "blackbox-web-target-v45",
        "blackbox-web-target-v421",
        "blackbox-web-target-v422",
    ] {
        let ledger_file = preview_root.join(case_dir_name).join("events.jsonl");
        if !ledger_file.is_file() {
            continue;
        }
        let file = std::fs::File::open(&ledger_file).unwrap();
        let reader = std::io::BufReader::new(file);
        let mut st = CaseState::default();
        let mut count = 0usize;
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res.unwrap();
            if line.trim().is_empty() {
                continue;
            }
            let entry: LedgerEntry = serde_json::from_str(&line).unwrap_or_else(|e| {
                panic!("{case_dir_name} line {} JSON parse error: {e}", idx + 1)
            });
            st.apply_replay_with_raw(&entry, Some(&line))
                .unwrap_or_else(|e| {
                    panic!(
                        "{case_dir_name} line {} (rev={}) cold-replay apply error: {e}",
                        idx + 1,
                        entry.revision
                    )
                });
            count += 1;
        }
        assert!(
            count > 100,
            "{case_dir_name} should have >100 replayed events (got {count})"
        );
        if case_dir_name == "blackbox-web-target-v422" {
            let strike = st
                .intents
                .get("int-strike-003fb9a16bfb")
                .expect("v422 ledger must contain int-strike-003fb9a16bfb");
            assert_eq!(
                st.intent_priority_band(strike),
                3,
                "v4.4 A2: cold-replayed v422 `int-strike-003fb9a16bfb` (`AnomalyDeepStrike`) converges into Band 3!"
            );
            let sc = st.intent_search_score_at(strike, 0);
            assert!(
                (357..=525).contains(&sc),
                "v4.4 A2: `int-strike-003fb9a16bfb` score {sc} must stay in Band 3 [357..=525]"
            );
        }
    }
}
