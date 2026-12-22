use std::collections::{BTreeMap, BTreeSet};

use super::common::{open_default_case, record_wire_http_exchange};
use crate::cognition::{CognitionNote, Intent, IntentKind, IntentStatus, NoteKind};
use crate::events::Event;
use crate::model::{
    ActorRole, BoundaryPolicy, EndpointObservation, EndpointSignal, ExecutionRecord,
    ExecutionStatus, Finding, FindingClass, FindingCurationPatch, FindingGranularity,
    FindingInstance, FindingStatus, InstanceVerificationStatus, SeverityCandidate, TargetSpec,
    VerificationOutcome, VerificationReceipt, VerificationSpec, endpoint_path_template,
};
use crate::store::CaseStore;
use crate::{Error, unix_millis};

#[test]
fn truth_gate_enforces_artifact_grounding_independent_verifier_and_operator_signoff() {
    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case"));

    let poc_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/x-python",
            "refund_race_poc.py",
            b"print('DOUBLE_REFUND_CONFIRMED')\n",
        )
        .unwrap();
    let bogus_hash = "f".repeat(64);

    // 1. Finding citing an unregistered artifact hash is rejected.
    let bad_finding = Finding {
        id: "f-bad".into(),
        title: "Forged finding".into(),
        class: FindingClass::BusinessLogicFlaw,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-362".into()),
        target: "https://app.example.test:8443".into(),
        summary: "claimed without real evidence".into(),
        impact: "double credit".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [bogus_hash].into(),
        verification: VerificationSpec::CommandPoC {
            command: "python3".into(),
            args: vec!["refund_race_poc.py".into()],
            cwd: None,
            expect_exit_code: Some(0),
            expect_stdout_contains: Some("DOUBLE_REFUND_CONFIRMED".into()),
            expect_stderr_contains: None,
            script_artifact_hash: Some(poc_art.hash.clone()),
            timeout_secs: 30,
        },
        status: FindingStatus::Signed, // must be forced to Candidate!
        proposed_by: "lead-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: crate::model::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };
    assert!(
        store
            .propose_finding(ActorRole::Lead, "lead-1", bad_finding)
            .is_err()
    );

    // 2. Valid multi-domain CommandPoC finding enters strictly as Candidate.
    let finding = Finding {
        id: "f-race-1".into(),
        title: "Async refund worker double-credits under concurrent requests".into(),
        class: FindingClass::BusinessLogicFlaw,
        severity_candidate: SeverityCandidate::Critical,
        cwe: Some("CWE-362".into()),
        target: "https://app.example.test:8443".into(),
        summary: "Two concurrent POST /api/refund calls bypass entry status check".into(),
        impact: "Attacker duplicates refund payout".into(),
        remediation: Some(
            "Use atomic DB CAS status transition + unique refund idempotency key".into(),
        ),
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [poc_art.hash.clone()].into(),
        verification: VerificationSpec::CommandPoC {
            command: "python3".into(),
            args: vec!["refund_race_poc.py".into()],
            cwd: None,
            expect_exit_code: Some(0),
            expect_stdout_contains: Some("DOUBLE_REFUND_CONFIRMED".into()),
            expect_stderr_contains: None,
            script_artifact_hash: Some(poc_art.hash.clone()),
            timeout_secs: 30,
        },
        status: FindingStatus::Signed,
        proposed_by: "lead-1".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: crate::model::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };
    let state = store
        .propose_finding(ActorRole::Lead, "lead-1", finding)
        .unwrap();
    assert_eq!(state.findings["f-race-1"].status, FindingStatus::Candidate);

    // 3. Operator CANNOT approve-sign before independent verification.
    assert!(
        store
            .sign_finding(state.revision, "f-race-1", true, "premature sign")
            .is_err()
    );

    // 4. Proposer CANNOT self-verify, neither as Lead nor by reusing actor_id as Verifier.
    let verify_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "text/plain",
            "verifier_stdout.txt",
            b"DOUBLE_REFUND_CONFIRMED\n",
        )
        .unwrap();
    let self_receipt = VerificationReceipt {
        id: "ver-self".into(),
        finding_id: "f-race-1".into(),
        verifier_id: "lead-1".into(),
        verifier_model: Some("model-a".into()),
        verification_hash: None,
        outcome: VerificationOutcome::Verified,
        summary: "self check".into(),
        repair_hint: None,
        assurance_level: None,
        artifact_hashes: [verify_art.hash.clone()].into(),
        verified_at_ms: unix_millis(),
        max_severity: None,
        claim_hash: None,
        expired: false,
    };
    assert!(
        store
            .verify_finding(ActorRole::Lead, "lead-1", self_receipt.clone())
            .is_err()
    );
    assert!(
        store
            .verify_finding(ActorRole::Verifier, "lead-1", self_receipt)
            .is_err()
    );

    // 5. Independent Verifier promotes Candidate -> Verified.
    let ok_receipt = VerificationReceipt {
        id: "ver-1".into(),
        finding_id: "f-race-1".into(),
        verifier_id: "verifier-clean-1".into(),
        verifier_model: Some("independent-model".into()),
        verification_hash: None,
        outcome: VerificationOutcome::Verified,
        summary: "Fresh sandbox run reproduced DOUBLE_REFUND_CONFIRMED deterministically".into(),
        repair_hint: None,
        assurance_level: None,
        artifact_hashes: [verify_art.hash.clone()].into(),
        verified_at_ms: unix_millis(),
        max_severity: None,
        claim_hash: None,
        expired: false,
    };
    let state = store
        .verify_finding(ActorRole::Verifier, "verifier-clean-1", ok_receipt)
        .unwrap();
    assert_eq!(state.findings["f-race-1"].status, FindingStatus::Verified);

    // 6. Operator signs the verified finding -> Signed!
    let state = store
        .sign_finding(
            state.revision,
            "f-race-1",
            true,
            "Reviewed PoC and verifier output; confirmed critical race",
        )
        .unwrap();
    assert_eq!(state.findings["f-race-1"].status, FindingStatus::Signed);
    assert!(
        state.findings["f-race-1"]
            .signoff
            .as_ref()
            .unwrap()
            .approved
    );

    // 7. Also validate non-Web StaticCodeProof & CrashTrace specs pass cleanly.
    let seed_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime-broker",
            "application/octet-stream",
            "crash_seed.bin",
            b"\xde\xad\xbe\xef",
        )
        .unwrap();
    let crash_finding = Finding {
        id: "f-heap-1".into(),
        title: "Heap buffer overflow in signer TLV parser".into(),
        class: FindingClass::MemoryCorruption,
        severity_candidate: SeverityCandidate::High,
        cwe: Some("CWE-122".into()),
        target: "binary:signer-bin".into(),
        summary: "Oversized TLV length triggers 32-byte heap OOB write".into(),
        impact: "Arbitrary code execution in signer daemon".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [seed_art.hash.clone()].into(),
        verification: VerificationSpec::CrashTrace {
            binary_target_id: "signer-bin".into(),
            input_artifact_hash: seed_art.hash.clone(),
            runner_command: "./signer --verify crash_seed.bin".into(),
            expected_signal_or_sanitizer: "AddressSanitizer: heap-buffer-overflow".into(),
        },
        status: FindingStatus::Candidate,
        proposed_by: "worker-re".into(),
        proposed_at_revision: 0,
        verifications: Vec::new(),
        signoff: None,
        granularity: crate::model::FindingGranularity::EndpointLogic,
        root_cause_key: None,
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };
    let state = store
        .propose_finding(ActorRole::Worker, "worker-re", crash_finding)
        .unwrap();
    assert_eq!(
        state.findings["f-heap-1"].class,
        FindingClass::MemoryCorruption
    );
}

#[test]
fn issue84_root_cause_consolidation_signed_immutability_truth_gate_detach_and_replay() {
    use crate::model::{
        FindingCurationPatch, FindingGranularity, FindingInstance, InstanceVerificationStatus,
        MAX_FINDING_INSTANCES, can_auto_append_to_primary, extract_single_finding_origin,
        matches_same_root_cause, normalize_web_origin_url, validate_root_cause_key,
    };

    // 1. Exact Web Origin normalization: port preservation (:3333 vs :18080), default ports,
    //    IPv6 brackets, punycode IDN, and rejection of `*` / bare paths / org: / cidr: / "a.com,b.com".
    assert_eq!(
        normalize_web_origin_url("HTTP://Example.COM:80/auth/login?x=1").as_deref(),
        Some("http://example.com")
    );
    assert_eq!(
        normalize_web_origin_url("https://[::1]:443/v1").as_deref(),
        Some("https://[::1]")
    );
    assert_eq!(
        normalize_web_origin_url("http://[::1]:3333/v1").as_deref(),
        Some("http://[::1]:3333")
    );
    assert_eq!(
        normalize_web_origin_url("https://例え.テスト:443/api").as_deref(),
        Some("https://xn--r8jz45g.xn--zckzah")
    );
    assert!(normalize_web_origin_url("a.com,b.com").is_none());
    assert!(normalize_web_origin_url("https://*.acme.com").is_none());

    let temp = tempfile::tempdir().unwrap();
    let store = open_default_case(&temp.path().join("case-84"));
    let art1 = store
        .store_artifact(ActorRole::Worker, "w1", "application/json", "ev1", b"{}")
        .unwrap();
    let art2 = store
        .store_artifact(ActorRole::Worker, "w2", "application/json", "ev2", b"{}")
        .unwrap();
    let ver_art = store
        .store_artifact(ActorRole::Verifier, "ver-1", "text/plain", "ver", b"ok")
        .unwrap();

    let mk_spec = |url: &str| VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: url.into(),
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
    let mk_finding = |id: &str,
                      target: &str,
                      url: &str,
                      class: FindingClass,
                      gran: FindingGranularity,
                      rck: Option<&str>| Finding {
        id: id.into(),
        title: format!("Title {id}"),
        class,
        severity_candidate: SeverityCandidate::Medium,
        cwe: None,
        target: target.into(),
        summary: "summary".into(),
        impact: "impact".into(),
        remediation: None,
        hypothesis_id: None,
        primitive_ids: BTreeSet::new(),
        artifact_hashes: [art1.hash.clone()].into(),
        verification: mk_spec(url),
        status: FindingStatus::Verified,
        proposed_by: "worker-1".into(),
        proposed_at_revision: 1,
        verifications: Vec::new(),
        signoff: None,
        granularity: gran,
        root_cause_key: rck.map(ToOwned::to_owned),
        appends_to: None,
        base_severity_candidate: None,
        instances: Vec::new(),
        claim_kind: None,
        attempt_id: None,
        claim: None,
    };

    let f_3333_a = mk_finding(
        "f-cors-a",
        "http://127.0.0.1:3333/auth/login",
        "http://127.0.0.1:3333/auth/login",
        FindingClass::WebApi,
        FindingGranularity::OriginConfig,
        Some("origin://http://127.0.0.1:3333#cors-credentialed-reflection"),
    );
    let f_3333_b = mk_finding(
        "f-cors-b",
        "http://127.0.0.1:3333/v1/projects",
        "http://127.0.0.1:3333/v1/projects",
        FindingClass::CloudInfraMisconfig,
        FindingGranularity::OriginConfig,
        Some("origin://http://127.0.0.1:3333#cors-credentialed-reflection"),
    );
    assert!(can_auto_append_to_primary(&f_3333_a, &f_3333_b));

    // Distinct port `:18080`, `EndpointLogic`, incompatible `FindingClass`, `"a.com,b.com"`,
    // `*`, `/bare`, `org:`, `cidr:` MUST NEVER match or auto-append!
    let f_18080 = mk_finding(
        "f-18080",
        "http://127.0.0.1:18080/v1/projects",
        "http://127.0.0.1:18080/v1/projects",
        FindingClass::WebApi,
        FindingGranularity::OriginConfig,
        Some("origin://http://127.0.0.1:18080#cors-credentialed-reflection"),
    );
    assert!(!matches_same_root_cause(&f_3333_a, &f_18080));

    let f_endpoint_logic = mk_finding(
        "f-ep",
        "http://127.0.0.1:3333/v1/projects",
        "http://127.0.0.1:3333/v1/projects",
        FindingClass::WebApi,
        FindingGranularity::EndpointLogic,
        Some("origin://http://127.0.0.1:3333#cors-credentialed-reflection"),
    );
    assert!(!matches_same_root_cause(&f_3333_a, &f_endpoint_logic));

    let f_incompatible_class = mk_finding(
        "f-sqli",
        "http://127.0.0.1:3333/v1/projects",
        "http://127.0.0.1:3333/v1/projects",
        FindingClass::Injection,
        FindingGranularity::OriginConfig,
        Some("origin://http://127.0.0.1:3333#cors-credentialed-reflection"),
    );
    assert!(!matches_same_root_cause(&f_3333_a, &f_incompatible_class));

    for bad_target in [
        "a.com,b.com",
        "https://a.com,https://b.com",
        "*",
        "*.acme.com",
        "/api/v1/projects",
        "org:acme",
        "cidr:10.0.0.0/8",
        "repo:backend",
        "binary:daemon",
    ] {
        let probe = mk_finding(
            "f-bad-tgt",
            bad_target,
            "http://127.0.0.1:3333/v1/projects",
            FindingClass::WebApi,
            FindingGranularity::OriginConfig,
            None,
        );
        assert!(
            extract_single_finding_origin(&probe).is_none(),
            "non-concrete or multi-host target '{bad_target}' must yield None origin"
        );
    }
    assert!(validate_root_cause_key("bad://http://127.0.0.1:3333#cors", None, None).is_err());
    assert!(
        validate_root_cause_key(
            "origin://http://127.0.0.1:3333/extra/path#cors",
            Some(FindingGranularity::OriginConfig),
            Some("http://127.0.0.1:3333")
        )
        .is_err()
    );

    // 2. Propose & verify primary finding (`Medium`), append `Unverified` child instance (`High`),
    //    prove Truth Gate #2 blocks severity escalation before instance verification, then allow
    //    monotonic escalation after independent Verifier receipt!
    store
        .propose_finding(ActorRole::Worker, "worker-1", f_3333_a.clone())
        .unwrap();
    store
        .verify_finding(
            ActorRole::Verifier,
            "verifier-1",
            VerificationReceipt {
                id: "ver-root".into(),
                finding_id: "f-cors-a".into(),
                verifier_id: "verifier-1".into(),
                verifier_model: None,
                verification_hash: Some(f_3333_a.verification.canonical_hash()),
                outcome: VerificationOutcome::Verified,
                summary: "root verified".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 10,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();

    let inst_spec = mk_spec("http://127.0.0.1:3333/auth/refresh");
    store
        .append_finding_instance(
            ActorRole::Worker,
            "worker-2",
            "f-cors-a",
            FindingInstance {
                id: "inst-refresh".into(),
                location: "http://127.0.0.1:3333/auth/refresh".into(),
                symptom: "Refresh token leaked over CORS".into(),
                artifact_hashes: [art2.hash.clone()].into(),
                verification: Some(inst_spec.clone()),
                status: InstanceVerificationStatus::Verified, // must be forced to Unverified!
                severity_candidate: Some(SeverityCandidate::High),
                proposed_by: "worker-2".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();
    let st_after_append = store.read_arc().unwrap();
    assert_eq!(
        st_after_append.findings["f-cors-a"].instances[0].status,
        InstanceVerificationStatus::Unverified,
        "appended instance must enter strictly as Unverified even on a Verified parent"
    );
    assert!(
        store
            .escalate_finding_severity(
                ActorRole::Verifier,
                "verifier-2",
                "f-cors-a",
                "inst-refresh",
                SeverityCandidate::Medium,
                SeverityCandidate::High,
                "premature escalation before instance verification",
            )
            .is_err(),
        "Unverified instance must never escalate parent severity"
    );

    // Self-verification by `worker-2` is rejected; independent `verifier-2` succeeds -> escalate!
    assert!(
        store
            .verify_finding_instance(
                ActorRole::Verifier,
                "worker-2",
                "f-cors-a",
                "inst-refresh",
                VerificationReceipt {
                    id: "ver-self-inst".into(),
                    finding_id: "f-cors-a".into(),
                    verifier_id: "worker-2".into(),
                    verifier_model: None,
                    verification_hash: Some(inst_spec.canonical_hash()),
                    outcome: VerificationOutcome::Verified,
                    summary: "self".into(),
                    repair_hint: None,
                    assurance_level: None,
                    artifact_hashes: [ver_art.hash.clone()].into(),
                    verified_at_ms: 11,
                    max_severity: None,
                    claim_hash: None,
                    expired: false,
                },
            )
            .is_err()
    );
    store
        .verify_finding_instance(
            ActorRole::Verifier,
            "verifier-2",
            "f-cors-a",
            "inst-refresh",
            VerificationReceipt {
                id: "ver-inst-ok".into(),
                finding_id: "f-cors-a".into(),
                verifier_id: "verifier-2".into(),
                verifier_model: None,
                verification_hash: Some(inst_spec.canonical_hash()),
                outcome: VerificationOutcome::Verified,
                summary: "instance verified".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [ver_art.hash.clone()].into(),
                verified_at_ms: 12,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();
    store
        .escalate_finding_severity(
            ActorRole::Verifier,
            "verifier-2",
            "f-cors-a",
            "inst-refresh",
            SeverityCandidate::Medium,
            SeverityCandidate::High,
            "Verified refresh-token exposure instance",
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["f-cors-a"].severity_candidate,
        SeverityCandidate::High
    );
    // Severity downgrade (`High -> Low`) is strictly rejected!
    assert!(
        store
            .escalate_finding_severity(
                ActorRole::Verifier,
                "verifier-2",
                "f-cors-a",
                "inst-refresh",
                SeverityCandidate::High,
                SeverityCandidate::Low,
                "attempt downgrade",
            )
            .is_err()
    );

    // 3. Enforce hard 64-instance cap (`MAX_FINDING_INSTANCES`) and lossless `detach_finding_instance`!
    for idx in 2..=MAX_FINDING_INSTANCES {
        store
            .append_finding_instance(
                ActorRole::Worker,
                "worker-bulk",
                "f-cors-a",
                FindingInstance {
                    id: format!("inst-{idx}"),
                    location: format!("http://127.0.0.1:3333/r/{idx}"),
                    symptom: format!("route {idx}"),
                    artifact_hashes: [art1.hash.clone()].into(),
                    verification: None,
                    status: InstanceVerificationStatus::Unverified,
                    severity_candidate: None,
                    proposed_by: "worker-bulk".into(),
                    proposed_at_revision: 0,
                    proposed_at_ms: 0,
                    verifications: Vec::new(),
                },
            )
            .unwrap();
    }
    assert_eq!(
        store.read_arc().unwrap().findings["f-cors-a"]
            .instances
            .len(),
        64
    );
    assert!(
        store
            .append_finding_instance(
                ActorRole::Worker,
                "worker-bulk",
                "f-cors-a",
                FindingInstance {
                    id: "inst-65-overflow".into(),
                    location: "http://127.0.0.1:3333/r/65".into(),
                    symptom: "overflow".into(),
                    artifact_hashes: [art1.hash.clone()].into(),
                    verification: None,
                    status: InstanceVerificationStatus::Unverified,
                    severity_candidate: None,
                    proposed_by: "worker-bulk".into(),
                    proposed_at_revision: 0,
                    proposed_at_ms: 0,
                    verifications: Vec::new(),
                },
            )
            .is_err(),
        "65th instance must be rejected by strict apply"
    );

    let after_detach = store
        .detach_finding_instance(
            None,
            ActorRole::Operator,
            "operator",
            "f-cors-a",
            "inst-2",
            "f-detached-2",
            "split out route 2",
        )
        .unwrap();
    assert_eq!(after_detach.findings["f-cors-a"].instances.len(), 63);
    assert_eq!(
        after_detach.findings["f-detached-2"].granularity,
        FindingGranularity::EndpointLogic
    );
    assert!(
        after_detach.findings["f-detached-2"]
            .root_cause_key
            .is_none()
    );

    // 4. `Signed` immutability: Curator/Worker CANNOT merge into or append onto a `Signed` finding,
    //    and `curate_finding_cas` converts concurrent `Signed` target merges into `appends_to`!
    let pre_sign_rev = after_detach.revision;
    store
        .propose_finding(ActorRole::Worker, "worker-3", f_3333_b.clone())
        .unwrap();
    let rev_before_op_sign = store.read_arc().unwrap().revision;
    store
        .sign_finding_latest("f-cors-a", true, "Operator signed root cause")
        .unwrap();
    let signed_snapshot = store.read_arc().unwrap().findings["f-cors-a"].clone();
    assert!(
        store
            .curate_finding(
                ActorRole::Curator,
                "curator-1",
                FindingCurationPatch {
                    finding_id: "f-cors-b".into(),
                    merged_into: Some("f-cors-a".into()),
                    archive_reason: Some("try mutating signed".into()),
                    ..Default::default()
                },
            )
            .is_err(),
        "direct Curator merged_into onto Signed finding must be denied"
    );
    assert!(
        store
            .append_finding_instance(
                ActorRole::Worker,
                "worker-3",
                "f-cors-a",
                FindingInstance {
                    id: "inst-after-sign".into(),
                    location: "http://127.0.0.1:3333/after-sign".into(),
                    symptom: "after sign".into(),
                    artifact_hashes: [art2.hash.clone()].into(),
                    verification: None,
                    status: InstanceVerificationStatus::Unverified,
                    severity_candidate: None,
                    proposed_by: "worker-3".into(),
                    proposed_at_revision: 0,
                    proposed_at_ms: 0,
                    verifications: Vec::new(),
                },
            )
            .is_err(),
        "Worker cannot append directly onto Signed finding"
    );
    // Simulate stale Curator snapshot (`rev_before_op_sign`) racing with Operator signoff:
    let cas_st = store
        .curate_finding_cas(
            rev_before_op_sign,
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "f-cors-b".into(),
                merged_into: Some("f-cors-a".into()),
                archive_reason: Some("stale merge".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let _ = pre_sign_rev;
    assert_eq!(
        cas_st.findings["f-cors-a"], signed_snapshot,
        "Signed finding must remain 100% untouched after concurrent Curator CAS!"
    );
    assert_eq!(
        cas_st.findings["f-cors-b"].appends_to.as_deref(),
        Some("f-cors-a"),
        "Concurrent merge onto Signed finding must degrade to `appends_to`"
    );

    // 5. Full fresh replay equivalence (`*replayed == *live_state`) & legacy pre-#84 JSON compat!
    let copy_dir = temp.path().join("case-84-replayed");
    std::fs::create_dir_all(&copy_dir).unwrap();
    std::fs::copy(
        store.directory().join("events.jsonl"),
        copy_dir.join("events.jsonl"),
    )
    .unwrap();
    let replayed = CaseStore::new(&copy_dir).read_arc().unwrap();
    assert_eq!(
        *replayed, *cas_st,
        "full replay of all #84 finding/instance events must match live state byte-for-byte"
    );
}

#[test]
fn slice_a1_issue84_review_guards_severity_cap_child_merge_64_cap_root_cause_lock_and_detach_recompute()
 {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-84-guards"));
    store
        .open_case(
            "case-84-guards",
            "Verify #84 Review #2, #3, #5, #8 Kernel invariants",
            vec![TargetSpec::WebOrigin {
                origin: "https://api.guard84.test".into(),
                notes: None,
            }],
            BoundaryPolicy::default(),
        )
        .unwrap();

    let art1 = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "a1",
            b"{\"ok\":1}",
        )
        .unwrap();
    let art2 = store
        .store_artifact(
            ActorRole::Worker,
            "w2",
            "application/json",
            "a2",
            b"{\"ok\":2}",
        )
        .unwrap();
    let art3 = store
        .store_artifact(
            ActorRole::Worker,
            "w3",
            "application/json",
            "a3",
            b"{\"ok\":3}",
        )
        .unwrap();

    let mk_spec = |path: &str| VerificationSpec::HttpReplay {
        method: "GET".into(),
        url: format!("https://api.guard84.test{path}"),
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

    // Propose a Candidate Info finding.
    let spec_root = mk_spec("/v1/info");
    let spec_root_hash = spec_root.canonical_hash();
    store
        .propose_finding(
            ActorRole::Worker,
            "w1",
            Finding {
                id: "f-parent".into(),
                title: "CORS baseline".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Info,
                cwe: None,
                target: "https://api.guard84.test/v1/info".into(),
                summary: "Reflects Origin".into(),
                impact: "Read".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art1.hash.clone()].into(),
                verification: spec_root,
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

    // Review #2a: Candidate parent CANNOT be escalated by Verifier/Curator before parent is Verified!
    let cand_esc_err = store
        .append_latest(
            ActorRole::Verifier,
            "v1",
            Event::FindingSeverityEscalated {
                finding_id: "f-parent".into(),
                instance_id: "inst-x".into(),
                from: SeverityCandidate::Info,
                to: SeverityCandidate::Low,
                reason: "premature instance escalation".into(),
            },
        )
        .unwrap_err();
    assert!(
        matches!(cand_esc_err, Error::Denied(ref msg) if msg.contains("Candidate")),
        "{cand_esc_err:?}"
    );

    // Verify `f-parent` (`Info`).
    store
        .verify_finding(
            ActorRole::Verifier,
            "v1",
            VerificationReceipt {
                id: "vr-parent".into(),
                finding_id: "f-parent".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(spec_root_hash),
                outcome: VerificationOutcome::Verified,
                summary: "Verified parent".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art1.hash.clone()].into(),
                verified_at_ms: 10,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();

    // Review #2b: Verifier cannot jump > +1 rank (`Info -> High`), but +1 (`Info -> Low`) succeeds!
    let inst_low_spec = mk_spec("/v1/low");
    let inst_low_hash = inst_low_spec.canonical_hash();
    store
        .append_finding_instance(
            ActorRole::Worker,
            "w1",
            "f-parent",
            FindingInstance {
                id: "inst-low".into(),
                location: "GET https://api.guard84.test/v1/low".into(),
                symptom: "low".into(),
                artifact_hashes: [art1.hash.clone()].into(),
                verification: Some(inst_low_spec),
                status: InstanceVerificationStatus::Unverified,
                severity_candidate: Some(SeverityCandidate::Low),
                proposed_by: "w1".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();
    store
        .verify_finding_instance(
            ActorRole::Verifier,
            "v1",
            "f-parent",
            "inst-low",
            VerificationReceipt {
                id: "vr-low".into(),
                finding_id: "f-parent".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(inst_low_hash),
                outcome: VerificationOutcome::Verified,
                summary: "low ok".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art1.hash.clone()].into(),
                verified_at_ms: 10,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();
    let jump_err = store
        .append_latest(
            ActorRole::Verifier,
            "v1",
            Event::FindingSeverityEscalated {
                finding_id: "f-parent".into(),
                instance_id: "inst-low".into(),
                from: SeverityCandidate::Info,
                to: SeverityCandidate::High,
                reason: "uncurated jump".into(),
            },
        )
        .unwrap_err();
    assert!(
        matches!(jump_err, Error::Denied(ref msg) if msg.contains("+1")),
        "{jump_err:?}"
    );

    store
        .append_latest(
            ActorRole::Verifier,
            "v1",
            Event::FindingSeverityEscalated {
                finding_id: "f-parent".into(),
                instance_id: "inst-low".into(),
                from: SeverityCandidate::Info,
                to: SeverityCandidate::Low,
                reason: "step +1".into(),
            },
        )
        .unwrap();
    let st_after_step = store.read_arc().unwrap();
    assert_eq!(
        st_after_step.findings["f-parent"].severity_candidate,
        SeverityCandidate::Low
    );
    assert_eq!(
        st_after_step.findings["f-parent"].base_severity_candidate,
        Some(SeverityCandidate::Info)
    );
    drop(st_after_step);

    // Review #5: On a Verified finding with `root_cause_key == None`, Curator MAY fill in None -> Some,
    // and once Some is set, Curator CANNOT overwrite `root_cause_key` or `granularity`!
    let rev = store.read_arc().unwrap().revision;
    store
        .curate_finding_cas(
            rev,
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "f-parent".into(),
                granularity: Some(FindingGranularity::OriginConfig),
                root_cause_key: Some("origin://https://api.guard84.test#cors-reflect".into()),
                ..FindingCurationPatch::default()
            },
        )
        .unwrap();
    let rev = store.read_arc().unwrap().revision;
    let overwrite_err = store
        .curate_finding_cas(
            rev,
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "f-parent".into(),
                root_cause_key: Some("origin://https://api.guard84.test#different-key".into()),
                ..FindingCurationPatch::default()
            },
        )
        .unwrap_err();
    assert!(
        matches!(overwrite_err, Error::Denied(ref msg) if msg.contains("root_cause_key")),
        "{overwrite_err:?}"
    );

    // Change `inst-low` to `Low` or remember `inst-low` had `Some(SeverityCandidate::High)` — wait! Let's check:
    // inst-low had `Some(SeverityCandidate::Low)` on the instance so after detaching `inst-high`, max(base Info, inst-low Low, inst-med Medium) == Medium!
    // instance, then detach the `High` instance -> parent recomputes down to `Medium`!
    let inst_med_spec = mk_spec("/v1/med");
    let inst_med_hash = inst_med_spec.canonical_hash();
    let inst_high_spec = mk_spec("/v1/high");
    let inst_high_hash = inst_high_spec.canonical_hash();
    store
        .append_finding_instance(
            ActorRole::Worker,
            "w2",
            "f-parent",
            FindingInstance {
                id: "inst-med".into(),
                location: "GET https://api.guard84.test/v1/med".into(),
                symptom: "med".into(),
                artifact_hashes: [art2.hash.clone()].into(),
                verification: Some(inst_med_spec),
                status: InstanceVerificationStatus::Unverified,
                severity_candidate: Some(SeverityCandidate::Medium),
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
            "v1",
            "f-parent",
            "inst-med",
            VerificationReceipt {
                id: "vr-med".into(),
                finding_id: "f-parent".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(inst_med_hash),
                outcome: VerificationOutcome::Verified,
                summary: "med ok".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art2.hash.clone()].into(),
                verified_at_ms: 11,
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
            "f-parent",
            FindingInstance {
                id: "inst-high".into(),
                location: "GET https://api.guard84.test/v1/high".into(),
                symptom: "high".into(),
                artifact_hashes: [art3.hash.clone()].into(),
                verification: Some(inst_high_spec),
                status: InstanceVerificationStatus::Unverified,
                severity_candidate: Some(SeverityCandidate::High),
                proposed_by: "w3".into(),
                proposed_at_revision: 0,
                proposed_at_ms: 0,
                verifications: Vec::new(),
            },
        )
        .unwrap();
    store
        .verify_finding_instance(
            ActorRole::Verifier,
            "v1",
            "f-parent",
            "inst-high",
            VerificationReceipt {
                id: "vr-high".into(),
                finding_id: "f-parent".into(),
                verifier_id: "v1".into(),
                verifier_model: None,
                verification_hash: Some(inst_high_hash),
                outcome: VerificationOutcome::Verified,
                summary: "high ok".into(),
                repair_hint: None,
                assurance_level: None,
                artifact_hashes: [art3.hash.clone()].into(),
                verified_at_ms: 12,
                max_severity: None,
                claim_hash: None,
                expired: false,
            },
        )
        .unwrap();
    store
        .append_latest(
            ActorRole::Curator,
            "curator-1",
            Event::FindingSeverityEscalated {
                finding_id: "f-parent".into(),
                instance_id: "inst-high".into(),
                from: SeverityCandidate::Low,
                to: SeverityCandidate::High,
                reason: "Curator promoted to High for inst-high".into(),
            },
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["f-parent"].severity_candidate,
        SeverityCandidate::High
    );

    store
        .detach_finding_instance(
            None,
            ActorRole::Operator,
            "operator",
            "f-parent",
            "inst-high",
            "f-detached-high",
            "split high route",
        )
        .unwrap();
    assert_eq!(
        store.read_arc().unwrap().findings["f-parent"].severity_candidate,
        SeverityCandidate::Medium,
        "detaching inst-high must recompute parent severity from base (Info) + remaining Verified inst-med (Medium)"
    );

    // Review #3: Merging a duplicate Finding that has child instances preserves ALL child instances
    // + artifact_hashes, AND rejects exceeding 64 instances!
    store
        .propose_finding(
            ActorRole::Worker,
            "w2",
            Finding {
                id: "f-dup-with-kids".into(),
                title: "Duplicate CORS group".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Low,
                cwe: None,
                target: "https://api.guard84.test/v1/dup-root".into(),
                summary: "dup".into(),
                impact: "dup".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art2.hash.clone()].into(),
                verification: mk_spec("/v1/dup-root"),
                status: FindingStatus::Candidate,
                proposed_by: "w2".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some("origin://https://api.guard84.test#cors-reflect".into()),
                appends_to: None,
                base_severity_candidate: None,
                instances: vec![
                    FindingInstance {
                        id: "kid-1".into(),
                        location: "GET https://api.guard84.test/v1/kid-1".into(),
                        symptom: "kid 1".into(),
                        artifact_hashes: [art3.hash.clone()].into(),
                        verification: Some(mk_spec("/v1/kid-1")),
                        status: InstanceVerificationStatus::Unverified,
                        severity_candidate: None,
                        proposed_by: "w2".into(),
                        proposed_at_revision: 0,
                        proposed_at_ms: 0,
                        verifications: Vec::new(),
                    },
                    FindingInstance {
                        id: "kid-2".into(),
                        location: "GET https://api.guard84.test/v1/kid-2".into(),
                        symptom: "kid 2".into(),
                        artifact_hashes: [art3.hash.clone()].into(),
                        verification: Some(mk_spec("/v1/kid-2")),
                        status: InstanceVerificationStatus::Unverified,
                        severity_candidate: None,
                        proposed_by: "w3".into(),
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
    let rev = store.read_arc().unwrap().revision;
    store
        .curate_finding_cas(
            rev,
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "f-dup-with-kids".into(),
                merged_into: Some("f-parent".into()),
                archive_reason: Some("consolidate with kids".into()),
                ..FindingCurationPatch::default()
            },
        )
        .unwrap();
    let st_merged = store.read_arc().unwrap();
    let parent = &st_merged.findings["f-parent"];
    // inst-low + inst-med + merged-f-dup-with-kids + kid-1 + kid-2 = 5 instances!
    assert_eq!(parent.instances.len(), 5);
    assert!(parent.instances.iter().any(|i| i.id == "kid-1"));
    assert!(parent.instances.iter().any(|i| i.id == "kid-2"));
    assert!(parent.artifact_hashes.contains(&art3.hash));
    drop(st_merged);

    // Fill `f-parent` to 63 instances, then attempt merging a finding with 1 child (= +2 instances -> 65 > 64) -> Denied!
    for idx in 0..58 {
        store
            .append_finding_instance(
                ActorRole::Worker,
                "w1",
                "f-parent",
                FindingInstance {
                    id: format!("fill-{idx}"),
                    location: format!("GET https://api.guard84.test/v1/fill/{idx}"),
                    symptom: "fill".into(),
                    artifact_hashes: [art1.hash.clone()].into(),
                    verification: None,
                    status: InstanceVerificationStatus::Unverified,
                    severity_candidate: None,
                    proposed_by: "w1".into(),
                    proposed_at_revision: 0,
                    proposed_at_ms: 0,
                    verifications: Vec::new(),
                },
            )
            .unwrap();
    }
    assert_eq!(
        store.read_arc().unwrap().findings["f-parent"]
            .instances
            .len(),
        63
    );
    store
        .propose_finding(
            ActorRole::Worker,
            "w2",
            Finding {
                id: "f-overflow".into(),
                title: "Overflow merge".into(),
                class: FindingClass::WebApi,
                severity_candidate: SeverityCandidate::Low,
                cwe: None,
                target: "https://api.guard84.test/v1/over".into(),
                summary: "over".into(),
                impact: "over".into(),
                remediation: None,
                hypothesis_id: None,
                primitive_ids: BTreeSet::new(),
                artifact_hashes: [art1.hash.clone()].into(),
                verification: mk_spec("/v1/over"),
                status: FindingStatus::Candidate,
                proposed_by: "w2".into(),
                proposed_at_revision: 0,
                verifications: Vec::new(),
                signoff: None,
                granularity: FindingGranularity::OriginConfig,
                root_cause_key: Some("origin://https://api.guard84.test#cors-reflect".into()),
                appends_to: None,
                base_severity_candidate: None,
                instances: vec![FindingInstance {
                    id: "over-kid-1".into(),
                    location: "GET https://api.guard84.test/v1/over-kid".into(),
                    symptom: "over kid".into(),
                    artifact_hashes: [art1.hash.clone()].into(),
                    verification: None,
                    status: InstanceVerificationStatus::Unverified,
                    severity_candidate: None,
                    proposed_by: "w2".into(),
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
    let rev = store.read_arc().unwrap().revision;
    let over_err = store
        .curate_finding_cas(
            rev,
            ActorRole::Curator,
            "curator-1",
            FindingCurationPatch {
                finding_id: "f-overflow".into(),
                merged_into: Some("f-parent".into()),
                archive_reason: Some("would exceed 64".into()),
                ..FindingCurationPatch::default()
            },
        )
        .unwrap_err();
    assert!(
        matches!(over_err, Error::Denied(ref msg) if msg.contains("64")),
        "{over_err:?}"
    );
    assert_eq!(
        store.read_arc().unwrap().findings["f-parent"]
            .instances
            .len(),
        63
    );
}

#[test]
fn issue_106_fn1_idor_bac_header_and_body_parity_gate() {
    use crate::{RiskCoverageEntry, RiskCoverageOutcome, SettlementVerdict};

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-106-fn1"));
    let origin = "https://api.acme.test";
    store
        .open_case(
            "case-106-fn1",
            "FN1 anti-CSRF header & JSON body key parity on idor_bac Narrowed",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let owner_hash = record_wire_http_exchange(
        &store,
        "exec-owner-refund",
        origin,
        "POST",
        "/api/v1/orders/1001/refund",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        &["cookie", "content-type", "x-csrf-token", "user-agent"],
        Some(r#"{"amount":100,"reason":"dup"}"#),
        br#"{"ok":true,"refund_id":"rf-1"}"#,
    );

    // 1. Attacker omits `x-csrf-token` -> gets 403 from CSRF middleware, NOT object ownership guard!
    let guard_missing_csrf = record_wire_http_exchange(
        &store,
        "exec-guard-no-csrf",
        origin,
        "POST",
        "/api/v1/orders/1001/refund",
        "user_b",
        Some(403),
        EndpointSignal::AuthWall,
        &["cookie", "content-type", "user-agent"],
        Some(r#"{"amount":100,"reason":"dup"}"#),
        br#"{"error":"CSRF token missing"}"#,
    );

    let err_csrf = store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-idor-no-csrf".into(),
                title: "Test cross-tenant refund IDOR".into(),
                description: "Verify user_b cannot refund user_a order".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [guard_missing_csrf.clone()].into(),
                    owner_control_artifact_hash: Some(owner_hash.clone()),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism: "Order ownership check".into(),
                    open_seams: Vec::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap_err();
    let msg_csrf = err_csrf.to_string();
    assert!(
        msg_csrf.contains("x-csrf-token") && msg_csrf.contains("omitted custom/anti-CSRF"),
        "Expected explicit missing x-csrf-token parity rejection, got: {msg_csrf}"
    );

    // 2. Attacker includes `x-csrf-token` but omits `"reason"` JSON body key -> also rejected!
    let guard_missing_key = record_wire_http_exchange(
        &store,
        "exec-guard-no-key",
        origin,
        "POST",
        "/api/v1/orders/1001/refund",
        "user_b",
        Some(422),
        EndpointSignal::ClientError,
        &["cookie", "content-type", "x-csrf-token", "user-agent"],
        Some(r#"{"amount":100}"#),
        br#"{"error":"missing reason"}"#,
    );
    let err_key = store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-idor-no-key".into(),
                title: "Test cross-tenant refund IDOR".into(),
                description: "Verify user_b cannot refund user_a order".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [guard_missing_key].into(),
                    owner_control_artifact_hash: Some(owner_hash.clone()),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism: "Order ownership check".into(),
                    open_seams: Vec::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap_err();
    assert!(
        err_key.to_string().contains("reason"),
        "Expected missing body key 'reason' error, got: {err_key}"
    );

    // 3. Attacker includes matching `x-csrf-token` AND body keys -> accepted cleanly!
    let guard_matched = record_wire_http_exchange(
        &store,
        "exec-guard-matched",
        origin,
        "POST",
        "/api/v1/orders/1001/refund",
        "user_b",
        Some(403),
        EndpointSignal::AuthWall,
        &["cookie", "content-type", "x-csrf-token", "user-agent"],
        Some(r#"{"amount":100,"reason":"dup"}"#),
        br#"{"error":"not order owner"}"#,
    );
    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-idor-matched".into(),
                title: "Test cross-tenant refund IDOR".into(),
                description: "Verify user_b cannot refund user_a order".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [guard_matched.clone()].into(),
                    owner_control_artifact_hash: Some(owner_hash.clone()),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism:
                        "Server-side order.owner_id == session.uid check before refund".into(),
                    open_seams: Vec::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    assert!(
        st.validate_risk_coverage_wire_evidence(&RiskCoverageEntry {
            surface_key: format!("POST {origin}/api/v1/orders/{{id}}/refund"),
            risk_area: "idor_bac".into(),
            outcome: RiskCoverageOutcome::NoIssueObserved,
            reason: "CSRF failed".into(),
            artifact_hashes: [guard_missing_csrf].into(),
            owner_control_artifact_hash: Some(owner_hash.clone()),
            ..RiskCoverageEntry::default()
        })
        .is_err()
    );
    assert!(
        st.validate_risk_coverage_wire_evidence(&RiskCoverageEntry {
            surface_key: format!("POST {origin}/api/v1/orders/{{id}}/refund"),
            risk_area: "idor_bac".into(),
            outcome: RiskCoverageOutcome::RuledOut,
            reason: "Matched CSRF + body keys; 403 ownership check".into(),
            artifact_hashes: [guard_matched].into(),
            owner_control_artifact_hash: Some(owner_hash),
            ..RiskCoverageEntry::default()
        })
        .is_ok()
    );
}

#[test]
fn issue_106_hidden_object_404_requires_exact_same_concrete_path_and_vector() {
    use crate::SettlementVerdict;

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-106-404"));
    let origin = "https://api.acme.test";
    store
        .open_case(
            "case-106-404",
            "Hidden-object 404 requires exact same path & vector on owner_control",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let owner_1001 = record_wire_http_exchange(
        &store,
        "exec-owner-1001",
        origin,
        "GET",
        "/api/v1/orders/1001",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"id":1001,"owner":"user_a"}"#,
    );
    let guard_1002 = record_wire_http_exchange(
        &store,
        "exec-guard-1002",
        origin,
        "GET",
        "/api/v1/orders/1002",
        "user_b",
        Some(404),
        EndpointSignal::NotFound,
        &["authorization"],
        None,
        br#"{"error":"not found"}"#,
    );

    // Mismatched concrete object IDs (1001 vs 1002) -> cannot prove 1002 even exists!
    let mismatch_err = store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-404-mismatch".into(),
                title: "Order 404 IDOR check".into(),
                description: "Probe /api/v1/orders/{id}".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [guard_1002.clone()].into(),
                    owner_control_artifact_hash: Some(owner_1001),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism: "Scoped tenant query hides foreign orders as 404"
                        .into(),
                    open_seams: Vec::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap_err();
    assert!(
        mismatch_err
            .to_string()
            .contains("exact same concrete path"),
        "Expected exact-path 404 rejection, got: {mismatch_err}"
    );

    // Owner confirms `/api/v1/orders/1002` returns 200 -> 404 under `user_b` on `/api/v1/orders/1002` is accepted!
    let owner_1002 = record_wire_http_exchange(
        &store,
        "exec-owner-1002",
        origin,
        "GET",
        "/api/v1/orders/1002",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        &["authorization"],
        None,
        br#"{"id":1002,"owner":"user_a"}"#,
    );
    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-404-exact".into(),
                title: "Order 404 IDOR check".into(),
                description: "Probe /api/v1/orders/{id}".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [guard_1002].into(),
                    owner_control_artifact_hash: Some(owner_1002),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism: "Scoped tenant query hides foreign orders as 404"
                        .into(),
                    open_seams: Vec::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
}

#[test]
fn issue_106_completion_audit_write_debt_and_needs_operator_review() {
    use crate::{
        COMPLETION_GATE_SETTLED_NOTE_ID, CRITIC_INCONCLUSIVE_NOTE_ID, CaseExecutionPhase,
        PARTIAL_COMPLETION_GATE_NOTE_ID, SettlementVerdict,
    };

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-106-audit"));
    let origin = "https://app.acme.test";
    store
        .open_case(
            "case-106-audit",
            "Honest completion gate & evidence-derived write debt clearing",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let disc = |method: &str, path: &str| EndpointObservation {
        method: method.into(),
        origin: origin.into(),
        path: path.into(),
        path_template: endpoint_path_template(path),
        operation: EndpointObservation::default_operation(),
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
        observed_at_ms: 100,
        req_header_names: BTreeSet::new(),
        req_body_keys: BTreeSet::new(),
        response_envelope_deny_hint: false,
        envelope_verdict: None,
        business_code: None,
        attempt_id: None,
        explicit_ban_signature: false,
    };
    store
        .append_latest(
            ActorRole::Worker,
            "worker-1",
            Event::EndpointsObserved {
                source: "discovered".into(),
                observations: vec![
                    disc("POST", "/api/v1/redir"),
                    disc("PUT", "/api/v1/unauth"),
                    disc("PATCH", "/api/v1/waf"),
                    disc("POST", "/api/v1/soft404"),
                    disc("POST", "/api/v1/timeout"),
                    disc("POST", "/api/v1/readonly"),
                    disc("POST", "/api/v1/orders"),
                ],
            },
        )
        .unwrap();

    // Outer-gate blocks (`302`, `401`, `WafBlock`, `Soft404`, `TransportError`) MUST NOT clear write debt!
    let _ = record_wire_http_exchange(
        &store,
        "ex-302",
        origin,
        "POST",
        "/api/v1/redir",
        "anon",
        Some(302),
        EndpointSignal::Allowed,
        &[],
        None,
        b"",
    );
    let _ = record_wire_http_exchange(
        &store,
        "ex-401",
        origin,
        "PUT",
        "/api/v1/unauth",
        "anon",
        Some(401),
        EndpointSignal::AuthWall,
        &[],
        None,
        br#"{"error":"login required"}"#,
    );
    let _ = record_wire_http_exchange(
        &store,
        "ex-waf",
        origin,
        "PATCH",
        "/api/v1/waf",
        "user_a",
        Some(403),
        EndpointSignal::WafBlock,
        &["cookie"],
        None,
        b"Cloudflare Ray ID blocked",
    );
    let _ = record_wire_http_exchange(
        &store,
        "ex-soft404",
        origin,
        "POST",
        "/api/v1/soft404",
        "user_a",
        Some(200),
        EndpointSignal::Soft404,
        &["cookie"],
        None,
        b"<html>SPA shell</html>",
    );
    let _ = record_wire_http_exchange(
        &store,
        "ex-timeout",
        origin,
        "POST",
        "/api/v1/timeout",
        "user_a",
        None,
        EndpointSignal::TransportError,
        &["cookie"],
        None,
        b"",
    );

    // `405 Method Not Allowed` DOES clear `/api/v1/readonly`, and valid `Narrowed` clears `/api/v1/orders`!
    let _ = record_wire_http_exchange(
        &store,
        "ex-405",
        origin,
        "POST",
        "/api/v1/readonly",
        "user_a",
        Some(405),
        EndpointSignal::ClientError,
        &["cookie"],
        None,
        br#"{"error":"method not allowed"}"#,
    );
    let owner_ord = record_wire_http_exchange(
        &store,
        "ex-ord-owner",
        origin,
        "POST",
        "/api/v1/orders",
        "user_a",
        Some(201),
        EndpointSignal::Allowed,
        &["cookie", "content-type"],
        Some(r#"{"item":"book"}"#),
        br#"{"id":"ord-1"}"#,
    );
    let guard_ord = record_wire_http_exchange(
        &store,
        "ex-ord-guard",
        origin,
        "POST",
        "/api/v1/orders",
        "user_b",
        Some(403),
        EndpointSignal::AuthWall,
        &["cookie", "content-type"],
        Some(r#"{"item":"book"}"#),
        br#"{"error":"read-only tenant role"}"#,
    );
    store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-orders-settled".into(),
                title: "Settle POST /api/v1/orders RBAC".into(),
                description: "Verify write RBAC".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                risk_area: Some("idor_bac".into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [guard_ord].into(),
                    owner_control_artifact_hash: Some(owner_ord),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism: "Viewer role denied POST /api/v1/orders".into(),
                    open_seams: Vec::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();

    // Even if `COMPLETION_GATE_SETTLED_NOTE_ID` is written, remaining debt forces `NeedsOperatorReview` (NEVER `Completed`!)
    store
        .record_note(
            ActorRole::Lead,
            "lead-1",
            CognitionNote {
                id: COMPLETION_GATE_SETTLED_NOTE_ID.into(),
                kind: NoteKind::IntentCalibration,
                target: None,
                content: "Gate check".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();

    let audit = store.read_arc().unwrap().completion_audit();
    assert_eq!(audit.unprobed_write_endpoints.len(), 5, "{audit:?}");
    assert!(
        !audit
            .unprobed_write_endpoints
            .iter()
            .any(|e| e.contains("/readonly") || e.contains("/orders"))
    );
    assert!(!audit.is_coverage_satisfied);
    assert_eq!(
        audit.phase,
        CaseExecutionPhase::NeedsOperatorReview,
        "COMPLETION_GATE_SETTLED_NOTE_ID must NEVER force Completed when write debt remains!"
    );

    // Also verify `PARTIAL_COMPLETION_GATE_NOTE_ID` + `CRITIC_INCONCLUSIVE_NOTE_ID` behavior on a clean surface:
    let clean_store = CaseStore::new(temp.path().join("case-106-critic"));
    clean_store
        .open_case(
            "case-106-critic",
            "Critic inconclusive gate test",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();
    clean_store
        .upsert_intent(
            ActorRole::Worker,
            "worker-1",
            Intent {
                id: "int-seed-recon-1".into(),
                title: "Initial surface probe".into(),
                description: "web_surface_probe".into(),
                kind: IntentKind::Explore,
                target: Some(origin.into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::ReconMapped {
                    surface_artifact_hashes: BTreeSet::new(),
                    summary: "Mapped public landing page with zero write endpoints".into(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    assert_eq!(
        clean_store.read_arc().unwrap().completion_audit().phase,
        CaseExecutionPhase::Completed
    );

    clean_store
        .record_note(
            ActorRole::Lead,
            "critic",
            CognitionNote {
                id: CRITIC_INCONCLUSIVE_NOTE_ID.into(),
                kind: NoteKind::IntentCalibration,
                target: None,
                content: "E8 critic timed out before sampling".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    clean_store
        .record_note(
            ActorRole::Lead,
            "engine",
            CognitionNote {
                id: PARTIAL_COMPLETION_GATE_NOTE_ID.into(),
                kind: NoteKind::IntentCalibration,
                target: None,
                content: "Partial completion".into(),
                artifact_hashes: BTreeSet::new(),
                calibrated_confirmed: None,
                taint_carrying: false,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    let critic_audit = clean_store.read_arc().unwrap().completion_audit();
    assert!(critic_audit.critic_inconclusive);
    assert!(!critic_audit.is_coverage_satisfied);
    assert_eq!(critic_audit.phase, CaseExecutionPhase::NeedsOperatorReview);
}

#[test]
fn wave1_module_map_recon_mapped_and_narrowed_csrf_strictness() {
    use crate::SettlementVerdict;

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-wave1-verdict"));
    let origin = "https://app.acme.test";
    store
        .open_case(
            "case-wave1-verdict",
            "ModuleMap ReconMapped & FN1 Narrowed CSRF strictness",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let surf_art = store
        .store_artifact(ActorRole::Worker, "w1", "application/json", "probe", b"{}")
        .unwrap();

    // 1. `IntentKind::ModuleMap` MUST be accepted for `SettlementVerdict::ReconMapped`.
    store
        .upsert_intent(
            ActorRole::Worker,
            "w1",
            Intent {
                id: "int-modmap-1".into(),
                title: "Stage 1 module penetration map".into(),
                description: "Map /api/v1/orders module".into(),
                kind: IntentKind::ModuleMap,
                target: Some(origin.into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::ReconMapped {
                    surface_artifact_hashes: [surf_art.hash.clone()].into(),
                    summary: "Mapped 6 endpoints in orders module".into(),
                }),
                ..Intent::default()
            },
        )
        .expect("IntentKind::ModuleMap must be allowed to settle with ReconMapped");

    // `DeepStrike` must still be rejected for `ReconMapped`.
    let bad_recon = store.upsert_intent(
        ActorRole::Worker,
        "w1",
        Intent {
            id: "int-strike-recon".into(),
            title: "DeepStrike misusing ReconMapped".into(),
            description: "Should fail".into(),
            kind: IntentKind::DeepStrike,
            target: Some(origin.into()),
            status: IntentStatus::Completed,
            settlement_verdict: Some(SettlementVerdict::ReconMapped {
                surface_artifact_hashes: [surf_art.hash].into(),
                summary: "Invalid".into(),
            }),
            ..Intent::default()
        },
    );
    assert!(bad_recon.is_err());

    // 2. `SettlementVerdict::Narrowed` missing `X-CSRF-Token` present on owner control MUST still return `Err`!
    let owner_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "owner-200",
            br#"{"cancelled":true}"#,
        )
        .unwrap();
    let guard_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "attacker-403-no-csrf",
            br#"{"error":"missing X-CSRF-Token"}"#,
        )
        .unwrap();

    store
        .record_execution(ExecutionRecord {
            id: "exec-owner-csrf".into(),
            actor: ActorRole::Worker,
            actor_id: "w1".into(),
            tool: "http_request".into(),
            target: Some(origin.into()),
            args_preview: "POST /api/v1/orders/1002/cancel".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [owner_art.hash.clone()].into(),
            started_at_ms: 100,
            finished_at_ms: Some(110),
            intent_id: Some("int-fn1".into()),
            error: None,
            endpoint: Some(EndpointObservation {
                method: "POST".into(),
                origin: origin.into(),
                path: "/api/v1/orders/1002/cancel".into(),
                path_template: "/api/v1/orders/{id}/cancel".into(),
                operation: "*".into(),
                role: "user_b".into(),
                vector: String::new(),
                status: Some(200),
                signal: EndpointSignal::Allowed,
                content_type: Some("application/json".into()),
                body_len: 18,
                actor: ActorRole::Worker,
                execution_id: Some("exec-owner-csrf".into()),
                artifact_hash: Some(owner_art.hash.clone()),
                intent_id: Some("int-fn1".into()),
                on_wire: true,
                observed_at_ms: 110,
                req_header_names: ["Content-Type".to_string(), "X-CSRF-Token".to_string()].into(),
                req_body_keys: ["reason".to_string()].into(),
                response_envelope_deny_hint: false,
                envelope_verdict: None,
                business_code: None,
                attempt_id: None,
                explicit_ban_signature: false,
            }),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    store
        .record_execution(ExecutionRecord {
            id: "exec-guard-nocsrf".into(),
            actor: ActorRole::Worker,
            actor_id: "w1".into(),
            tool: "http_request".into(),
            target: Some(origin.into()),
            args_preview: "POST /api/v1/orders/1002/cancel".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(0),
            artifact_hashes: [guard_art.hash.clone()].into(),
            started_at_ms: 120,
            finished_at_ms: Some(130),
            intent_id: Some("int-fn1".into()),
            error: None,
            endpoint: Some(EndpointObservation {
                method: "POST".into(),
                origin: origin.into(),
                path: "/api/v1/orders/1002/cancel".into(),
                path_template: "/api/v1/orders/{id}/cancel".into(),
                operation: "*".into(),
                role: "user_a".into(),
                vector: String::new(),
                status: Some(403),
                signal: EndpointSignal::AuthWall,
                content_type: Some("application/json".into()),
                body_len: 32,
                actor: ActorRole::Worker,
                execution_id: Some("exec-guard-nocsrf".into()),
                artifact_hash: Some(guard_art.hash.clone()),
                intent_id: Some("int-fn1".into()),
                on_wire: true,
                observed_at_ms: 130,
                req_header_names: ["Content-Type".to_string()].into(),
                req_body_keys: ["reason".to_string()].into(),
                response_envelope_deny_hint: false,
                envelope_verdict: None,
                business_code: None,
                attempt_id: None,
                explicit_ban_signature: false,
            }),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let narrowed_missing_csrf = store.upsert_intent(
        ActorRole::Worker,
        "w1",
        Intent {
            id: "int-fn1".into(),
            title: "Cross-role cancel order".into(),
            description: "Test FN1".into(),
            kind: IntentKind::DeepStrike,
            target: Some(format!("{origin}/api/v1/orders/1002/cancel")),
            risk_area: Some("idor_bac".into()),
            status: IntentStatus::Completed,
            settlement_verdict: Some(SettlementVerdict::Narrowed {
                guard_evidence_hashes: [guard_art.hash].into(),
                owner_control_artifact_hash: Some(owner_art.hash),
                canary_artifact_hash: None,
                readback_artifact_hash: None,
                charter_ref: None,
                inferred_guard_mechanism: "403 Forbidden".into(),
                open_seams: Vec::new(),
            }),
            ..Intent::default()
        },
    );
    let err_msg = narrowed_missing_csrf
        .expect_err("Narrowed missing X-CSRF-Token MUST remain a strict kernel error")
        .to_string();
    assert!(
        err_msg.contains("x-csrf-token"),
        "Expected missing x-csrf-token rejection, got: {err_msg}"
    );
}

#[test]
fn non_secret_cookie_pair_and_opaque_pivot_auth_breakthrough_reset() {
    use crate::{
        OpaqueBlockerKind, Primitive, SettlementVerdict, extract_auth_profiles_secret_literals,
        is_non_secret_cookie_pair,
    };

    // 1. Multi-cookie secret extraction skips preference/region/locale/telemetry pairs
    //    while preserving real session/CSRF/JWT tokens.
    assert!(is_non_secret_cookie_pair("iaas_global_region", "eu-west"));
    assert!(is_non_secret_cookie_pair("user_locale", "en-US"));
    assert!(is_non_secret_cookie_pair("utm_campaign", "spring-launch"));
    assert!(is_non_secret_cookie_pair("Path", "/admin"));
    assert!(!is_non_secret_cookie_pair(
        "session_id",
        "tok_live_9f8a7b6c5d4e"
    ));
    assert!(!is_non_secret_cookie_pair(
        "region_note",
        "eyJhbGciOiJSUzI1NiJ9.cGF5bG9hZDEyMzQ1Njc4.signature999"
    ));

    let vault_json = serde_json::json!([{
        "id": "root_a",
        "header_name": "Cookie",
        "header_value": "iaas_global_region=eu-central; user_locale=en-US; csrfToken=csrf_val_99887766; userInfo=eyJhbGciOiJSUzI1NiJ9.cGF5bG9hZDEyMzQ1Njc4.signature999"
    }]);
    let lits = extract_auth_profiles_secret_literals(&vault_json, 6);
    assert!(
        !lits.iter().any(|s| s == "eu-central" || s == "en-US"),
        "Non-secret region/locale cookie values must not be extracted as secrets: {lits:?}"
    );
    assert!(
        !lits.iter().any(|s| s == "csrfToken" || s == "userInfo"),
        "Cookie names must not be extracted as secrets: {lits:?}"
    );
    assert!(
        lits.iter().any(|s| s == "csrf_val_99887766"),
        "Real CSRF secret must remain protected: {lits:?}"
    );
    assert!(
        lits.iter()
            .any(|s| s == "eyJhbGciOiJSUzI1NiJ9.cGF5bG9hZDEyMzQ1Njc4.signature999"),
        "Real JWT secret must remain protected: {lits:?}"
    );

    // 2. Pre-auth Opaque settlements do NOT burn surface retry quota after a verified AuthSession
    //    primitive lands on the same origin.
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-opaque-auth-reset"));
    let origin = "https://console.example.test";
    store
        .open_case(
            "case-opaque-auth-reset",
            "Verify opaque_pivot_count_for_surface resets after verified AuthSession breakthrough",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    for idx in 1..=2 {
        store
            .upsert_intent(
                ActorRole::Worker,
                "w1",
                Intent {
                    id: format!("int-preauth-opaque-{idx}"),
                    title: format!("Pre-auth probe {idx}"),
                    description: "Hit pre-auth wall".into(),
                    kind: IntentKind::DeepDive,
                    target: Some(origin.into()),
                    status: IntentStatus::Completed,
                    settlement_verdict: Some(SettlementVerdict::Opaque {
                        blocker: OpaqueBlockerKind::Auth401Expired,
                        pivot_plan: "Need valid console session".into(),
                        raw_hashes: BTreeSet::new(),
                    }),
                    ..Intent::default()
                },
            )
            .unwrap();
    }
    assert_eq!(
        store
            .read_arc()
            .unwrap()
            .opaque_pivot_count_for_surface(origin),
        2
    );

    let auth_art = store
        .store_artifact(
            ActorRole::Worker,
            "w1",
            "application/json",
            "identity-200",
            br#"{"ok":true,"role":"admin"}"#,
        )
        .unwrap();
    store
        .record_primitive(
            ActorRole::Worker,
            "w1",
            Primitive {
                id: "prim-auth-console-live".into(),
                kind: "auth_session".into(),
                target: origin.into(),
                summary: "Verified live console session".into(),
                conditions: Vec::new(),
                artifact_hashes: [auth_art.hash].into(),
                reusable_tool_id: None,
                verified: true,
                invalidated: false,
                invalidated_reason: None,
                recorded_at_revision: 0,
            },
        )
        .unwrap();
    assert_eq!(
        store
            .read_arc()
            .unwrap()
            .opaque_pivot_count_for_surface(origin),
        0,
        "Verified AuthSession primitive must reset pre-auth Opaque pivot count on the origin"
    );
}

#[test]
fn rsi_cycle5_overview_memoization_and_o1_artifact_observation_lookup() {
    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-overview-memo"));
    let origin = "https://perf.example.test";
    store
        .open_case(
            "case-overview-memo",
            "Verify overview OnceLock memoization and O(1) resolve_observation_by_artifact",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    // 1. Store one HTTP observation artifact + one auxiliary execution artifact + one non-HTTP artifact.
    let http_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime",
            "application/json",
            "http-resp.json",
            br#"{"status":"ok"}"#,
        )
        .unwrap();
    let aux_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime",
            "text/plain",
            "http-trace.txt",
            b"trace line",
        )
        .unwrap();
    let non_http_art = store
        .store_artifact(
            ActorRole::Worker,
            "worker-1",
            "text/plain",
            "local-note.txt",
            b"non-http artifact",
        )
        .unwrap();

    let mut obs = super::common::ledger_obs(
        "GET",
        "/api/ping",
        "anon",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    obs.origin = origin.into();
    obs.artifact_hash = Some(http_art.hash.clone());
    obs.execution_id = Some("exec-http-1".into());

    store
        .record_execution(ExecutionRecord {
            id: "exec-http-1".into(),
            actor: ActorRole::Worker,
            actor_id: "worker-1".into(),
            tool: "http_request".into(),
            target: Some(format!("{origin}/api/ping")),
            args_preview: "GET /api/ping".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: [http_art.hash.clone(), aux_art.hash.clone()].into(),
            started_at_ms: 0,
            finished_at_ms: Some(1),
            intent_id: None,
            error: None,
            endpoint: Some(obs),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let st = store.read_arc().unwrap();
    assert!(st.initialized);
    assert_eq!(
        st.resolve_observation_by_artifact(&http_art.hash)
            .map(|o| o.path_template),
        Some("/api/ping".to_string()),
        "primary observation artifact hash must resolve in O(1)"
    );
    assert_eq!(
        st.resolve_observation_by_artifact(&aux_art.hash)
            .map(|o| o.path_template),
        Some("/api/ping".to_string()),
        "secondary execution artifact hash must resolve in O(1)"
    );
    assert!(
        st.resolve_observation_by_artifact(&non_http_art.hash)
            .is_none(),
        "non-HTTP artifact hash must return None immediately on initialized state"
    );

    // 2. `CaseStore::overview()` memoizes per ledger stamp and invalidates immediately on append.
    let ov1 = store.overview().unwrap();
    let ov2 = store.overview().unwrap();
    assert_eq!(ov1.revision, ov2.revision);
    assert_eq!(ov1.open_intents_count, ov2.open_intents_count);
    assert_eq!(ov1.open_intents_count, 0);

    store
        .upsert_intent(
            ActorRole::Strategist,
            "strategist-1",
            Intent {
                id: "int-memo-check".into(),
                title: "Audit /api/ping".into(),
                description: "Verify cache invalidates when ledger grows".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                status: IntentStatus::Open,
                ..Intent::default()
            },
        )
        .unwrap();
    let ov3 = store.overview().unwrap();
    assert!(
        ov3.revision > ov1.revision,
        "overview revision must advance after ledger append"
    );
    assert_eq!(
        ov3.open_intents_count, 1,
        "overview cache must invalidate immediately on ledger append"
    );
}

#[test]
fn rsi_cycle6_surface_coverage_preindex_matches_direct_evaluation_across_all_levels() {
    use crate::attempt::{
        CoverageEvidenceLevel, EvidenceLink, EvidenceRelation, EvidenceSubject,
    };
    use crate::cognition::{OpaqueBlockerKind, SettlementVerdict};
    use crate::model::{RiskCoverageEntry, RiskCoverageOutcome};

    let temp = tempfile::tempdir().unwrap();
    let store = CaseStore::new(temp.path().join("case-preindex-parity"));
    let origin = "https://parity.example.test";
    store
        .open_case(
            "case-preindex-parity",
            "Verify SurfaceCoveragePreindex matches direct evaluate_surface_coverage_level",
            vec![TargetSpec::WebOrigin {
                origin: origin.into(),
                notes: None,
            }],
            BoundaryPolicy::authorized_assessment_default(),
        )
        .unwrap();

    let ok_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime",
            "application/json",
            "ok-200.json",
            br#"{"ok":true}"#,
        )
        .unwrap();
    let ok_post_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime",
            "application/json",
            "ok-post-200.json",
            br#"{"updated":true}"#,
        )
        .unwrap();
    let deny_art = store
        .store_artifact(
            ActorRole::Runtime,
            "runtime",
            "application/json",
            "deny-403.json",
            br#"{"error":"forbidden"}"#,
        )
        .unwrap();

    // 1. Wire observation on GET /api/orders/{id} (200), POST /api/orders/{id} (owner 200 + cross-user 403)
    let mut obs_ok = super::common::ledger_obs(
        "GET",
        "/api/orders/123",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    obs_ok.origin = origin.into();
    obs_ok.artifact_hash = Some(ok_art.hash.clone());
    store
        .record_execution(ExecutionRecord {
            id: "exec-ok".into(),
            actor: ActorRole::Worker,
            actor_id: "w1".into(),
            tool: "http_request".into(),
            target: Some(format!("{origin}/api/orders/123")),
            args_preview: "GET /api/orders/123".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: [ok_art.hash.clone()].into(),
            started_at_ms: 1,
            finished_at_ms: Some(2),
            intent_id: None,
            error: None,
            endpoint: Some(obs_ok),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let mut obs_post_ok = super::common::ledger_obs(
        "POST",
        "/api/orders/123",
        "user_a",
        Some(200),
        EndpointSignal::Allowed,
        true,
    );
    obs_post_ok.origin = origin.into();
    obs_post_ok.artifact_hash = Some(ok_post_art.hash.clone());
    store
        .record_execution(ExecutionRecord {
            id: "exec-post-ok".into(),
            actor: ActorRole::Worker,
            actor_id: "w1".into(),
            tool: "http_request".into(),
            target: Some(format!("{origin}/api/orders/123")),
            args_preview: "POST /api/orders/123".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(200),
            artifact_hashes: [ok_post_art.hash.clone()].into(),
            started_at_ms: 2,
            finished_at_ms: Some(3),
            intent_id: None,
            error: None,
            endpoint: Some(obs_post_ok),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    let mut obs_deny = super::common::ledger_obs(
        "POST",
        "/api/orders/123",
        "user_b",
        Some(403),
        EndpointSignal::AuthWall,
        true,
    );
    obs_deny.origin = origin.into();
    obs_deny.artifact_hash = Some(deny_art.hash.clone());
    store
        .record_execution(ExecutionRecord {
            id: "exec-deny".into(),
            actor: ActorRole::Worker,
            actor_id: "w1".into(),
            tool: "http_request".into(),
            target: Some(format!("{origin}/api/orders/123")),
            args_preview: "POST /api/orders/123".into(),
            status: ExecutionStatus::Succeeded,
            exit_code: Some(403),
            artifact_hashes: [deny_art.hash.clone()].into(),
            started_at_ms: 3,
            finished_at_ms: Some(4),
            intent_id: None,
            error: None,
            endpoint: Some(obs_deny),
            intel_usage: None,
            denial_kind: None,
            attempt_id: None,
            capability_receipts: Vec::new(),
        })
        .unwrap();

    // 2. RiskCoverage entries: RuledOut (absolute URL), NotApplicable (path-only), NeedsFollowUp
    store
        .record_risk_coverage(
            ActorRole::Worker,
            "w1",
            RiskCoverageEntry {
                surface_key: format!("POST {origin}/api/orders/{{id}}"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::RuledOut,
                reason: "Owner control 200 vs cross-user 403".into(),
                artifact_hashes: [deny_art.hash.clone()].into(),
                finding_id: None,
                owner_control_artifact_hash: Some(ok_post_art.hash.clone()),
                readback_artifact_hash: None,
                inferred_guard_mechanism: Some("owner_check".into()),
                recorded_by: "w1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_risk_coverage(
            ActorRole::Worker,
            "w1",
            RiskCoverageEntry {
                surface_key: "GET /api/health".into(),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NotApplicable,
                reason: "Public health endpoint".into(),
                artifact_hashes: BTreeSet::new(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "w1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();
    store
        .record_risk_coverage(
            ActorRole::Worker,
            "w1",
            RiskCoverageEntry {
                surface_key: format!("PUT {origin}/api/settings"),
                risk_area: "idor_bac".into(),
                outcome: RiskCoverageOutcome::NeedsFollowUp,
                reason: "Needs second principal".into(),
                artifact_hashes: BTreeSet::new(),
                finding_id: None,
                owner_control_artifact_hash: None,
                readback_artifact_hash: None,
                inferred_guard_mechanism: None,
                recorded_by: "w1".into(),
                updated_at_revision: 0,
            },
        )
        .unwrap();

    // 3. Settled Narrowed intent via guard_evidence_hashes + Opaque intent via target
    store
        .upsert_intent(
            ActorRole::Strategist,
            "s1",
            Intent {
                id: "int-narrowed-hash".into(),
                title: "Narrowed by artifact hash".into(),
                description: "Settled".into(),
                kind: IntentKind::DeepDive,
                target: Some(origin.into()),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Narrowed {
                    guard_evidence_hashes: [deny_art.hash.clone()].into(),
                    owner_control_artifact_hash: Some(ok_post_art.hash.clone()),
                    canary_artifact_hash: None,
                    readback_artifact_hash: None,
                    charter_ref: None,
                    inferred_guard_mechanism: "Owner check enforced".into(),
                    open_seams: Vec::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();
    store
        .upsert_intent(
            ActorRole::Strategist,
            "s1",
            Intent {
                id: "int-opaque-surface".into(),
                title: "Opaque surface".into(),
                description: "Blocked".into(),
                kind: IntentKind::DeepDive,
                target: Some(format!("DELETE {origin}/api/secret")),
                status: IntentStatus::Completed,
                settlement_verdict: Some(SettlementVerdict::Opaque {
                    blocker: OpaqueBlockerKind::Auth401Expired,
                    pivot_plan: "Refresh".into(),
                    raw_hashes: BTreeSet::new(),
                }),
                ..Intent::default()
            },
        )
        .unwrap();

    // 4. CoverageCell EvidenceLinks (OwnerBaseline + Attacker -> Differentiated)
    store
        .link_evidence(
            ActorRole::Worker,
            "w1",
            vec![
                EvidenceLink {
                    attempt_id: "att-parity-1".into(),
                    execution_id: "exec-ok".into(),
                    subject: EvidenceSubject::CoverageCell {
                        key: format!("GET {origin}/api/invoices/42#idor_bac"),
                    },
                    artifact_hash: ok_art.hash.clone(),
                    relation: EvidenceRelation::OwnerBaseline,
                    note: None,
                },
                EvidenceLink {
                    attempt_id: "att-parity-1".into(),
                    execution_id: "exec-deny".into(),
                    subject: EvidenceSubject::CoverageCell {
                        key: format!("GET {origin}/api/invoices/42#idor_bac"),
                    },
                    artifact_hash: deny_art.hash.clone(),
                    relation: EvidenceRelation::Attacker,
                    note: None,
                },
            ],
        )
        .unwrap();

    let st = store.read_arc().unwrap();
    let preindex = st.build_surface_coverage_preindex();
    assert!(st.has_positive_baseline_for_method(origin, "/api/orders/{id}", "GET"));
    assert!(!st.has_positive_baseline_for_method(origin, "/api/orders/{id}", "DELETE"));

    let cases = [
        (origin, "/api/orders/{id}", "POST", "*", None, CoverageEvidenceLevel::RuledOut),
        (origin, "/api/orders/{id}", "GET", "*", None, CoverageEvidenceLevel::Reached),
        (origin, "/api/orders/{id}", "*", "*", None, CoverageEvidenceLevel::RuledOut),
        (origin, "/api/health", "GET", "*", None, CoverageEvidenceLevel::NotApplicable),
        (origin, "/api/settings", "PUT", "*", None, CoverageEvidenceLevel::Inconclusive),
        (origin, "/api/secret", "DELETE", "*", None, CoverageEvidenceLevel::Inconclusive),
        (origin, "/api/invoices/{id}", "GET", "*", None, CoverageEvidenceLevel::Differentiated),
        (origin, "/static/app.js", "GET", "*", None, CoverageEvidenceLevel::NotApplicable),
        (origin, "/api/unseen", "GET", "*", None, CoverageEvidenceLevel::Discovered),
    ];
    for (orig, pt, meth, op, area, expected) in cases {
        let direct = st.evaluate_surface_coverage_level(orig, pt, meth, op, area);
        let indexed = st.evaluate_surface_coverage_level_with_preindex(
            orig,
            pt,
            meth,
            op,
            area,
            Some(&preindex),
        );
        assert_eq!(
            direct, indexed,
            "Preindex diverged from direct evaluation for ({orig}, {pt}, {meth}, {op})"
        );
        assert_eq!(
            indexed, expected,
            "Unexpected coverage level for ({orig}, {pt}, {meth}, {op})"
        );
    }
}

#[test]
fn whitebox_repo_root_cause_matching_and_code_location_extraction() {
    use crate::{
        Finding, FindingClass, FindingGranularity, FindingStatus, SeverityCandidate,
        VerificationSpec, extract_finding_code_location, extract_single_finding_repo_id,
        is_generic_framework_code_path, matches_same_root_cause,
    };

    let make_wb = |id: &str,
                   repo: &str,
                   file: &str,
                   start: u32,
                   end: u32,
                   rck: Option<&str>,
                   class: FindingClass| {
        Finding {
            id: id.into(),
            title: "Static token codec uses hardcoded key".into(),
            class,
            severity_candidate: SeverityCandidate::High,
            cwe: Some("CWE-321".into()),
            target: format!("repo:{repo}"),
            summary: "Static key and IV".into(),
            impact: "Session forgery".into(),
            remediation: Some("Load key from KMS".into()),
            hypothesis_id: None,
            primitive_ids: BTreeSet::new(),
            artifact_hashes: BTreeSet::new(),
            verification: VerificationSpec::StaticCodeProof {
                repo_target_id: repo.into(),
                commit: None,
                file_path: file.into(),
                start_line: start,
                end_line: end,
                dataflow_summary: "const key -> cipher".into(),
                harness_command: None,
                expect_harness_stdout_contains: None,
                trace_spans: vec![],
                preconditions: vec![],
            },
            status: FindingStatus::Verified,
            proposed_by: "worker-1".into(),
            proposed_at_revision: 10,
            verifications: vec![],
            signoff: None,
            granularity: FindingGranularity::SharedAsset,
            root_cause_key: rck.map(ToOwned::to_owned),
            appends_to: None,
            base_severity_candidate: None,
            instances: vec![],
            claim_kind: None,
            attempt_id: None,
            claim: Some("Hardcoded key allows forging session tokens".into()),
        }
    };

    let f_alpha = make_wb(
        "f-alpha",
        "svc-alpha",
        "app/Services/Auth/TokenCipher.php",
        8,
        28,
        Some("repo://svc-alpha/app/Services/Auth/TokenCipher.php#static-cipher-key"),
        FindingClass::CryptoProtocol,
    );
    let f_alpha_dup = make_wb(
        "f-alpha-dup",
        "svc-alpha",
        "svc-alpha/app/Services/Auth/TokenCipher.php",
        14,
        35,
        Some("repo://svc-alpha/app/Services/Auth/TokenCipher.php#static-cipher-key"),
        FindingClass::SensitiveDataExposure,
    );
    let f_beta_copied = make_wb(
        "f-beta-copied",
        "svc-beta",
        "app/Services/Auth/TokenCipher.php",
        8,
        28,
        Some("repo://svc-beta/app/Services/Auth/TokenCipher.php#static-cipher-key"),
        FindingClass::CryptoProtocol,
    );
    let f_alpha_routes = make_wb(
        "f-alpha-routes",
        "svc-alpha",
        "routes/api.php",
        10,
        20,
        Some("repo://svc-alpha/routes/api.php#missing-auth"),
        FindingClass::BrokenAccessControl,
    );
    let f_beta_routes = make_wb(
        "f-beta-routes",
        "svc-beta",
        "routes/api.php",
        10,
        20,
        Some("repo://svc-beta/routes/api.php#missing-auth"),
        FindingClass::BrokenAccessControl,
    );

    assert_eq!(extract_single_finding_repo_id(&f_alpha).as_deref(), Some("svc-alpha"));
    assert_eq!(
        extract_finding_code_location(&f_alpha_dup),
        Some((
            "svc-alpha".into(),
            "app/Services/Auth/TokenCipher.php".into(),
            Some((14, 35))
        )),
        "duplicate repo prefix inside StaticCodeProof.file_path must be stripped"
    );
    assert!(!is_generic_framework_code_path("app/Services/Auth/TokenCipher.php"));
    assert!(is_generic_framework_code_path("routes/api.php"));
    assert!(is_generic_framework_code_path(".env"));

    assert!(
        matches_same_root_cause(&f_alpha, &f_alpha_dup),
        "same-repo repo:// root_cause_key with compatible class must match"
    );
    assert!(
        matches_same_root_cause(&f_alpha, &f_beta_copied),
        "non-generic copied service file with identical repo:// path+slug across sibling repos must match"
    );
    assert!(
        !matches_same_root_cause(&f_alpha_routes, &f_beta_routes),
        "generic framework entrypoint routes/api.php across distinct repos must NOT auto-match"
    );
}
